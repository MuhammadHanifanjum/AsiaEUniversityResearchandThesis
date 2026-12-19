import sqlite3
import json
import time
from typing import Dict, List, Optional, Any, Tuple
from contextlib import contextmanager
from dataclasses import dataclass
import threading

from transaction import Transaction
from block import Block
from receipt import TransactionReceipt, Log


@dataclass
class DatabaseConfig:
    """Configuration for database connection."""
    db_type: str = "sqlite"
    db_path: str = "blockchain.db"
    host: str = "localhost"
    port: int = 3306
    username: str = ""
    password: str = ""
    database: str = "blockchain"
    max_connections: int = 10
    connection_timeout: int = 30


class Database:
    """Database abstraction layer for blockchain storage."""
    
    def __init__(self, config: DatabaseConfig):
        self.config = config
        self.connection_pool = []
        self.lock = threading.RLock()
        self._initialize_database()
    
    @contextmanager
    def get_connection(self):
        """Get a database connection from the pool."""
        with self.lock:
            if self.config.db_type == "sqlite":
                conn = sqlite3.connect(self.config.db_path)
                conn.row_factory = sqlite3.Row
                # Enable foreign keys
                conn.execute("PRAGMA foreign_keys = ON")
                # Enable WAL mode for better concurrency
                conn.execute("PRAGMA journal_mode = WAL")
                # Increase cache size
                conn.execute("PRAGMA cache_size = 1000000")
                
                try:
                    yield conn
                finally:
                    conn.close()
            else:
                # Future MySQL/PostgreSQL support
                raise NotImplementedError(f"Database type {self.config.db_type} not yet implemented")
    
    def _initialize_database(self):
        """Create all necessary tables."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Create blocks table - difficulty_target as TEXT (not INTEGER)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS blocks (
                    hash TEXT PRIMARY KEY,
                    version INTEGER NOT NULL,
                    timestamp REAL NOT NULL,
                    previous_hash TEXT NOT NULL,
                    merkle_root TEXT NOT NULL,
                    state_root TEXT NOT NULL,
                    nonce INTEGER NOT NULL,
                    difficulty_target TEXT NOT NULL,
                    height INTEGER NOT NULL UNIQUE,
                    size INTEGER NOT NULL,
                    transaction_count INTEGER NOT NULL,
                    created_at REAL NOT NULL
                )
            """)
            
            # Create transactions table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS transactions (
                    hash TEXT PRIMARY KEY,
                    block_hash TEXT NOT NULL,
                    index_in_block INTEGER NOT NULL,
                    sender TEXT NOT NULL,
                    receiver TEXT NOT NULL,
                    amount REAL NOT NULL,
                    nonce INTEGER NOT NULL,
                    data TEXT,
                    timestamp REAL NOT NULL,
                    chain_id INTEGER NOT NULL,
                    signature TEXT NOT NULL,
                    FOREIGN KEY (block_hash) REFERENCES blocks (hash) ON DELETE CASCADE
                )
            """)
            
            # Create receipts table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS receipts (
                    transaction_hash TEXT PRIMARY KEY,
                    block_hash TEXT NOT NULL,
                    block_number INTEGER NOT NULL,
                    transaction_index INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    gas_used INTEGER NOT NULL,
                    cumulative_gas_used INTEGER NOT NULL,
                    contract_address TEXT,
                    logs_bloom TEXT NOT NULL,
                    return_data TEXT,
                    effective_gas_price REAL NOT NULL,
                    created_at REAL NOT NULL,
                    FOREIGN KEY (transaction_hash) REFERENCES transactions (hash) ON DELETE CASCADE
                )
            """)
            
            # Create logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transaction_hash TEXT NOT NULL,
                    log_index INTEGER NOT NULL,
                    address TEXT NOT NULL,
                    topics TEXT NOT NULL,  -- JSON array
                    data TEXT NOT NULL,
                    block_number INTEGER NOT NULL,
                    FOREIGN KEY (transaction_hash) REFERENCES transactions (hash) ON DELETE CASCADE
                )
            """)
            
            # Create state table (balances and nonces)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS state (
                    address TEXT PRIMARY KEY,
                    balance REAL NOT NULL,
                    nonce INTEGER NOT NULL,
                    updated_at REAL NOT NULL
                )
            """)
            
            # Create peers table (for P2P)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS peers (
                    address TEXT PRIMARY KEY,
                    port INTEGER NOT NULL,
                    node_id TEXT NOT NULL,
                    last_seen REAL NOT NULL,
                    is_connected INTEGER DEFAULT 0,
                    version INTEGER DEFAULT 1,
                    latency REAL DEFAULT 0,
                    score INTEGER DEFAULT 0,
                    first_seen REAL NOT NULL
                )
            """)
            
            # Create sync state table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sync_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
            """)

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS contract_storage (
                contract_address TEXT NOT NULL,
                storage_key TEXT NOT NULL,
                storage_value TEXT NOT NULL,
                updated_at REAL NOT NULL,
                PRIMARY KEY (contract_address, storage_key)
                )
            """)
        
            # Add contracts table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS contracts (
                    address TEXT PRIMARY KEY,
                    bytecode TEXT NOT NULL,
                    abi TEXT,
                    deployer TEXT NOT NULL,
                    deployed_at REAL NOT NULL,
                    is_active INTEGER DEFAULT 1
                )
            """)
            
            # Create indexes for performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tx_block_hash ON transactions(block_hash)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tx_sender ON transactions(sender)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_tx_receiver ON transactions(receiver)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_receipts_block_hash ON receipts(block_hash)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_receipts_contract ON receipts(contract_address)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_address ON logs(address)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_tx_hash ON logs(transaction_hash)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocks_height ON blocks(height)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocks_timestamp ON blocks(timestamp)")
             # Add contract storage indexes
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_contract_storage_address ON contract_storage(contract_address)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_contracts_address ON contracts(address)")
            
            conn.commit()
            print("✅ Database initialized successfully")
    
    # ---------- BLOCK OPERATIONS ----------
    
    def save_block(self, block: Block, height: int) -> None:
        """Save a block and its transactions to the database."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Convert difficulty_target to hex string for storage
            difficulty_target_hex = hex(block.difficulty_target)
            
            # Save block
            cursor.execute("""
                INSERT OR REPLACE INTO blocks (
                    hash, version, timestamp, previous_hash, merkle_root,
                    state_root, nonce, difficulty_target, height, size,
                    transaction_count, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                block.hash,
                block.version,
                block.timestamp,
                block.previous_block_hash,
                block.merkle_root,
                block.state_root,
                block.nonce,
                difficulty_target_hex,  # Store as hex string
                height,
                block.size,
                len(block.transactions),
                time.time()
            ))
            
            # Save transactions
            for idx, tx in enumerate(block.transactions):
                cursor.execute("""
                    INSERT OR REPLACE INTO transactions (
                        hash, block_hash, index_in_block, sender, receiver,
                        amount, nonce, data, timestamp, chain_id, signature
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    tx.hash(),
                    block.hash,
                    idx,
                    tx.sender,
                    tx.receiver,
                    tx.amount,
                    tx.nonce,
                    tx.data,
                    tx.timestamp,
                    tx.chain_id,
                    tx.signature
                ))
            
            conn.commit()
    
    def get_block(self, block_hash: str) -> Optional[Dict[str, Any]]:
        """Get a block by hash."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM blocks WHERE hash = ?", (block_hash,))
            row = cursor.fetchone()
            
            if not row:
                return None
            
            result = dict(row)
            # Convert difficulty_target back to int
            if 'difficulty_target' in result and result['difficulty_target']:
                result['difficulty_target'] = int(result['difficulty_target'], 16)
            
            return result
    
    def get_block_by_height(self, height: int) -> Optional[Dict[str, Any]]:
        """Get a block by height."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM blocks WHERE height = ?", (height,))
            row = cursor.fetchone()
            
            if not row:
                return None
            
            result = dict(row)
            if 'difficulty_target' in result and result['difficulty_target']:
                result['difficulty_target'] = int(result['difficulty_target'], 16)
            
            return result
    
    def get_latest_block(self) -> Optional[Dict[str, Any]]:
        """Get the latest block (highest height)."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM blocks 
                ORDER BY height DESC 
                LIMIT 1
            """)
            row = cursor.fetchone()
            
            if not row:
                return None
            
            result = dict(row)
            if 'difficulty_target' in result and result['difficulty_target']:
                result['difficulty_target'] = int(result['difficulty_target'], 16)
            
            return result
    
    def get_blocks_range(self, start_height: int, end_height: int) -> List[Dict[str, Any]]:
        """Get blocks in a height range."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM blocks 
                WHERE height >= ? AND height <= ?
                ORDER BY height ASC
            """, (start_height, end_height))
            
            results = []
            for row in cursor.fetchall():
                result = dict(row)
                if 'difficulty_target' in result and result['difficulty_target']:
                    result['difficulty_target'] = int(result['difficulty_target'], 16)
                results.append(result)
            
            return results
    
    def get_block_height(self) -> int:
        """Get the current block height."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT MAX(height) as max_height FROM blocks")
            row = cursor.fetchone()
            return row['max_height'] if row and row['max_height'] is not None else -1
    
    # ---------- TRANSACTION OPERATIONS ----------
    
    def save_transaction(self, tx: Transaction, block_hash: str, index: int) -> None:
        """Save a transaction to the database."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO transactions (
                    hash, block_hash, index_in_block, sender, receiver,
                    amount, nonce, data, timestamp, chain_id, signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                tx.hash(),
                block_hash,
                index,
                tx.sender,
                tx.receiver,
                tx.amount,
                tx.nonce,
                tx.data,
                tx.timestamp,
                tx.chain_id,
                tx.signature
            ))
            conn.commit()
    
    def get_transaction(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        """Get a transaction by hash."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM transactions WHERE hash = ?", (tx_hash,))
            row = cursor.fetchone()
            
            if not row:
                return None
            
            return dict(row)
    
    def get_transactions_by_block(self, block_hash: str) -> List[Dict[str, Any]]:
        """Get all transactions in a block."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM transactions 
                WHERE block_hash = ?
                ORDER BY index_in_block ASC
            """, (block_hash,))
            
            return [dict(row) for row in cursor.fetchall()]
    
    def get_transactions_by_address(self, address: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Get transactions involving an address."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM transactions 
                WHERE sender = ? OR receiver = ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (address, address, limit))
            
            return [dict(row) for row in cursor.fetchall()]
    
    # ---------- RECEIPT OPERATIONS ----------
    
    def save_receipt(self, receipt: TransactionReceipt) -> None:
        """Save a transaction receipt."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Save receipt
            cursor.execute("""
                INSERT OR REPLACE INTO receipts (
                    transaction_hash, block_hash, block_number, transaction_index,
                    status, gas_used, cumulative_gas_used, contract_address,
                    logs_bloom, return_data, effective_gas_price, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                receipt.transaction_hash,
                receipt.block_hash,
                receipt.block_number,
                receipt.transaction_index,
                1 if receipt.status else 0,
                receipt.gas_used,
                receipt.cumulative_gas_used,
                receipt.contract_address,
                receipt.logs_bloom,
                receipt.return_data,
                receipt.effective_gas_price,
                time.time()
            ))
            
            # Save logs
            for log in receipt.logs:
                cursor.execute("""
                    INSERT OR REPLACE INTO logs (
                        transaction_hash, log_index, address, topics, data, block_number
                    ) VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    receipt.transaction_hash,
                    log.log_index,
                    log.address,
                    json.dumps(log.topics),
                    log.data,
                    receipt.block_number
                ))
            
            conn.commit()
    
    def get_receipt(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        """Get a receipt by transaction hash."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM receipts WHERE transaction_hash = ?", (tx_hash,))
            row = cursor.fetchone()
            
            if not row:
                return None
            
            result = dict(row)
            
            # Get logs
            cursor.execute("""
                SELECT * FROM logs 
                WHERE transaction_hash = ?
                ORDER BY log_index ASC
            """, (tx_hash,))
            result['logs'] = [dict(row) for row in cursor.fetchall()]
            
            return result
    
    def get_receipts_by_block(self, block_hash: str) -> List[Dict[str, Any]]:
        """Get all receipts in a block."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM receipts 
                WHERE block_hash = ?
                ORDER BY transaction_index ASC
            """, (block_hash,))
            
            return [dict(row) for row in cursor.fetchall()]
    
    # ---------- STATE OPERATIONS ----------
    
    def save_state(self, address: str, balance: float, nonce: int) -> None:
        """Save or update the state for an address."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO state (address, balance, nonce, updated_at)
                VALUES (?, ?, ?, ?)
            """, (address, balance, nonce, time.time()))
            conn.commit()
    
    def get_state(self, address: str) -> Optional[Dict[str, Any]]:
        """Get the state for an address."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM state WHERE address = ?", (address,))
            row = cursor.fetchone()
            
            if not row:
                return None
            
            return dict(row)
    
    def get_all_state(self) -> Dict[str, Dict[str, Any]]:
        """Get all state entries."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM state")
            rows = cursor.fetchall()
            
            return {row['address']: dict(row) for row in rows}
    
    def clear_state(self) -> None:
        """Clear all state (used for reorgs)."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM state")
            conn.commit()
    
    # ---------- PEER OPERATIONS ----------
    
    def save_peer(self, address: str, port: int, node_id: str, version: int = 1) -> None:
        """Save or update a peer."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO peers (
                    address, port, node_id, last_seen, version, first_seen
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                address,
                port,
                node_id,
                time.time(),
                version,
                time.time()
            ))
            conn.commit()
    
    def get_peers(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get list of known peers."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM peers 
                ORDER BY score DESC, last_seen DESC
                LIMIT ?
            """, (limit,))
            
            return [dict(row) for row in cursor.fetchall()]
    
    def update_peer_score(self, address: str, delta: int) -> None:
        """Update a peer's score."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE peers 
                SET score = score + ?, last_seen = ?
                WHERE address = ?
            """, (delta, time.time(), address))
            conn.commit()
    
    # ---------- SYNC STATE OPERATIONS ----------
    
    def set_sync_state(self, key: str, value: str) -> None:
        """Set a sync state value."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO sync_state (key, value, updated_at)
                VALUES (?, ?, ?)
            """, (key, value, time.time()))
            conn.commit()
    
    def get_sync_state(self, key: str) -> Optional[str]:
        """Get a sync state value."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT value FROM sync_state WHERE key = ?", (key,))
            row = cursor.fetchone()
            
            if not row:
                return None
            
            return row['value']
    
    # ---------- CLEANUP ----------
    
    def clear_orphaned_data(self) -> int:
        """
        Remove orphaned data (transactions without blocks, etc.).
        Returns the number of records removed.
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Remove transactions without blocks
            cursor.execute("""
                DELETE FROM transactions 
                WHERE block_hash NOT IN (SELECT hash FROM blocks)
            """)
            removed_tx = cursor.rowcount
            
            # Remove receipts without transactions
            cursor.execute("""
                DELETE FROM receipts 
                WHERE transaction_hash NOT IN (SELECT hash FROM transactions)
            """)
            removed_receipts = cursor.rowcount
            
            # Remove logs without receipts
            cursor.execute("""
                DELETE FROM logs 
                WHERE transaction_hash NOT IN (SELECT hash FROM transactions)
            """)
            removed_logs = cursor.rowcount
            
            conn.commit()
            
            return removed_tx + removed_receipts + removed_logs
    
    # ---------- STATISTICS ----------
    
    def get_stats(self) -> Dict[str, Any]:
        """Get database statistics."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            stats = {}
            
            # Block count
            cursor.execute("SELECT COUNT(*) as count FROM blocks")
            stats['blocks'] = cursor.fetchone()['count']
            
            # Transaction count
            cursor.execute("SELECT COUNT(*) as count FROM transactions")
            stats['transactions'] = cursor.fetchone()['count']
            
            # Receipt count
            cursor.execute("SELECT COUNT(*) as count FROM receipts")
            stats['receipts'] = cursor.fetchone()['count']
            
            # Address count
            cursor.execute("SELECT COUNT(*) as count FROM state")
            stats['addresses'] = cursor.fetchone()['count']
            
            # Peer count
            cursor.execute("SELECT COUNT(*) as count FROM peers")
            stats['peers'] = cursor.fetchone()['count']
            
            # Database size (SQLite specific)
            if self.config.db_type == "sqlite":
                cursor.execute("SELECT page_count * page_size as size FROM pragma_page_count(), pragma_page_size()")
                row = cursor.fetchone()
                stats['database_size'] = row['size'] if row else 0
            else:
                stats['database_size'] = 0
            
            return stats

    # Add to database.py - Contract Storage Methods

    def save_contract(self, address: str, bytecode: bytes, deployer: str, abi: Dict = None) -> None:
        """
        Save a deployed contract to the database.
        
        Args:
            address: Contract address
            bytecode: Contract bytecode
            deployer: Address that deployed the contract
            abi: Contract ABI (optional)
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO contracts (
                    address, bytecode, abi, deployer, deployed_at, is_active
                ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                address,
                bytecode.hex(),
                json.dumps(abi) if abi else None,
                deployer,
                time.time(),
                1
            ))
            conn.commit()

    def get_contract(self, address: str) -> Optional[Dict[str, Any]]:
        """
        Get contract data from the database.
        
        Args:
            address: Contract address
        
        Returns:
            Contract data or None if not found
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM contracts WHERE address = ? AND is_active = 1", (address,))
            row = cursor.fetchone()
            
            if not row:
                return None
            
            result = dict(row)
            result['bytecode'] = bytes.fromhex(result['bytecode'])
            if result.get('abi'):
                result['abi'] = json.loads(result['abi'])
            
            return result

    def save_contract_storage(self, address: str, storage: Dict[str, Any]) -> None:
        """
        Save contract storage to the database.
        
        Args:
            address: Contract address
            storage: Dictionary of key-value pairs
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Delete existing storage for this contract
            cursor.execute("DELETE FROM contract_storage WHERE contract_address = ?", (address,))
            
            # Insert new storage
            for key, value in storage.items():
                cursor.execute("""
                    INSERT INTO contract_storage (
                        contract_address, storage_key, storage_value, updated_at
                    ) VALUES (?, ?, ?, ?)
                """, (
                    address,
                    str(key),
                    str(value),
                    time.time()
                ))
            
            conn.commit()

    def get_contract_storage(self, address: str) -> Dict[str, Any]:
        """
        Get contract storage from the database.
        
        Args:
            address: Contract address
        
        Returns:
            Dictionary of key-value pairs
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT storage_key, storage_value FROM contract_storage WHERE contract_address = ?",
                (address,)
            )
            rows = cursor.fetchall()
            
            storage = {}
            for row in rows:
                # Convert back to appropriate types
                key = row['storage_key']
                value = row['storage_value']
                # Try to convert to int if possible
                try:
                    if value.isdigit():
                        storage[key] = int(value)
                    else:
                        storage[key] = value
                except:
                    storage[key] = value
            
            return storage

    def delete_contract(self, address: str) -> None:
        """
        Delete a contract (SELFDESTRUCT).
        
        Args:
            address: Contract address
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            # Deactivate contract
            cursor.execute("UPDATE contracts SET is_active = 0 WHERE address = ?", (address,))
            # Delete storage
            cursor.execute("DELETE FROM contract_storage WHERE contract_address = ?", (address,))
            conn.commit()

    def get_all_contracts(self) -> List[Dict[str, Any]]:
        """Get all active contracts."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM contracts WHERE is_active = 1")
            rows = cursor.fetchall()
            
            contracts = []
            for row in rows:
                contract = dict(row)
                contract['bytecode'] = bytes.fromhex(contract['bytecode'])
                if contract.get('abi'):
                    contract['abi'] = json.loads(contract['abi'])
                contracts.append(contract)
            
            return contracts