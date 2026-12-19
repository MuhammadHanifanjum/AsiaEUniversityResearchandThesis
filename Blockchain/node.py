import time
import threading
import json
import logging
import os
from typing import Optional, List, Dict, Any, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

from blockchain import Blockchain, BlockchainConfig
from mempool import Mempool, MempoolConfig
from database import Database, DatabaseConfig
from transaction import Transaction
from block import Block
from receipt import TransactionReceipt, Log
from p2p_network import P2PNetwork
from consensus import ConsensusEngine, ConsensusConfig, ConsensusType
from vm import VirtualMachine
from smart_contract import ContractDeployer


@dataclass
class NodeConfig:
    """Configuration for a blockchain node."""
    node_id: str = "node_" + str(time.time())
    listen_address: str = "0.0.0.0"
    listen_port: int = 8333
    max_peers: int = 50
    sync_interval: int = 5  # seconds between sync attempts
    block_production_interval: int = 60  # seconds between block production attempts
    enable_mining: bool = True
    miner_address: str = ""
    log_level: str = "INFO"
    data_dir: str = "./data"


class Node:
    """
    A full blockchain node.
    
    Responsibilities:
    1. Maintain blockchain state
    2. Validate and store blocks
    3. Manage mempool
    4. Produce blocks (mining)
    5. Sync with peers
    6. Provide API access
    """
    
    def __init__(self, config: NodeConfig):
        self.config = config

        # Create data directories
    
        os.makedirs(config.data_dir, exist_ok=True)
        os.makedirs(f"{config.data_dir}/blocks", exist_ok=True)
        os.makedirs(f"{config.data_dir}/state", exist_ok=True)
        
        # Setup logging
        logging.basicConfig(
            level=getattr(logging, config.log_level),
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        self.logger = logging.getLogger(f"Node-{config.node_id[:8]}")
        
        # Initialize database with proper path
        db_path = os.path.join(config.data_dir, "blockchain.db")
        db_config = DatabaseConfig(
            db_path=db_path
        )
        self.database = Database(db_config)
        
        # Setup logging
        logging.basicConfig(
            level=getattr(logging, config.log_level),
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        self.logger = logging.getLogger(f"Node-{config.node_id[:8]}")
        
        # Initialize database
        db_config = DatabaseConfig(
            db_path=f"{config.data_dir}/blockchain.db"
        )
        self.database = Database(db_config)
        
        # Initialize blockchain
        blockchain_config = BlockchainConfig()
        self.blockchain = Blockchain(blockchain_config)

        self.p2p = P2PNetwork(
        self,
        port=config.listen_port,
        max_peers=config.max_peers
        )
        
        # Load existing blockchain from database
        self._load_from_database()
        
        # Initialize mempool
        mempool_config = MempoolConfig()
        self.mempool = Mempool(mempool_config)

        # Initialize consensus engine
        consensus_config = ConsensusConfig(
            consensus_type=ConsensusType.PROOF_OF_WORK,  # Default
            block_time=config.block_production_interval,
            difficulty_adjustment_interval=10
    )
        self.consensus = ConsensusEngine(self.blockchain, consensus_config)
        
        # Node state
        self.is_running = False
        self.is_syncing = False
        self.known_peers = {}  # address -> peer_info
        self.connected_peers = {}  # address -> connection
        
        # Stats
        self.stats = {
            "started_at": time.time(),
            "blocks_processed": 0,
            "transactions_processed": 0,
            "sync_count": 0,
            "blocks_mined": 0,
            "errors": 0
        }
        
        # Threads
        self.sync_thread = None
        self.mining_thread = None
        self.maintenance_thread = None
        self._stop_event = threading.Event()

        # Initialize VM
    
        self.vm = VirtualMachine()
        
        # Initialize contract deployer
        
        self.contract_deployer = ContractDeployer(
            self.blockchain,
            self.vm,
            self.database
        )
        
        # Load contracts into blockchain
        self._load_contracts()
    
    # ---------- INITIALIZATION ----------
    
    def _load_from_database(self) -> None:
        """Load blockchain state from database."""
        self.logger.info("Loading blockchain from database...")
        
        # Check if database has blocks
        height = self.database.get_block_height()
        
        if height >= 0:
            self.logger.info(f"Found {height + 1} blocks in database")
            
            # Load blocks into blockchain
            # In production, you'd load blocks more efficiently
            # For now, we assume the blockchain was properly saved
            blocks = self.database.get_blocks_range(0, height)
            
            # Rebuild blockchain state from blocks
            # This is simplified - in production you'd have proper state snapshots
            for block_data in blocks:
                # Reconstruct block
                transactions = []
                for tx_data in self.database.get_transactions_by_block(block_data['hash']):
                    tx = Transaction(
                        sender=tx_data['sender'],
                        receiver=tx_data['receiver'],
                        amount=tx_data['amount'],
                        nonce=tx_data['nonce'],
                        data=tx_data['data'],
                        timestamp=tx_data['timestamp'],
                        chain_id=tx_data['chain_id'],
                        signature=tx_data['signature']
                    )
                    transactions.append(tx)
                
                block = Block(
                    version=block_data['version'],
                    timestamp=block_data['timestamp'],
                    previous_block_hash=block_data['previous_hash'],
                    merkle_root=block_data['merkle_root'],
                    state_root=block_data['state_root'],
                    nonce=block_data['nonce'],
                    difficulty_target=block_data['difficulty_target'],
                    transactions=transactions
                )
                
                # Add to blockchain (skip validation for loaded blocks)
                # We use a special flag to bypass validation
                if not self.blockchain.chain:
                    # First block (genesis)
                    self.blockchain.chain.append(block)
                    self.blockchain.block_index[block.hash] = block
                    self.blockchain.block_by_height[0] = block
                    self.blockchain.best_chain_hash = block.hash
                else:
                    # Add to chain
                    self.blockchain.chain.append(block)
                    self.blockchain.block_index[block.hash] = block
                    self.blockchain.block_by_height[len(self.blockchain.chain) - 1] = block
                    self.blockchain.best_chain_hash = block.hash
                
                # Apply block to state (if not genesis)
                if block_data['height'] > 0:
                    # We need to rebuild state from blocks
                    # For simplicity, we just apply the block
                    self.blockchain._apply_block(block)
            
            self.logger.info(f"Loaded {len(self.blockchain.chain)} blocks")
        else:
            self.logger.info("No blocks found in database, starting fresh")
            # Save genesis block to database
            genesis = self.blockchain.chain[0]
            self.database.save_block(genesis, 0)
            self.logger.info("Genesis block saved to database")
    
    # ---------- NODE LIFECYCLE ----------
    
    def start(self) -> None:
        """Start the node."""
        if self.is_running:
            self.logger.warning("Node is already running")
            return
        
        self.is_running = True
        self._stop_event.clear()
        
        self.logger.info(f"Starting node {self.config.node_id} on {self.config.listen_address}:{self.config.listen_port}")
        
        # Start background threads
        self.sync_thread = threading.Thread(target=self._sync_loop, daemon=True)
        self.sync_thread.start()
        
        if self.config.enable_mining:
            self.mining_thread = threading.Thread(target=self._mining_loop, daemon=True)
            self.mining_thread.start()
        
        self.maintenance_thread = threading.Thread(target=self._maintenance_loop, daemon=True)
        self.maintenance_thread.start()
        
        self.logger.info("Node started successfully")

        self.p2p.start()
        self.logger.info(f"P2P network started on port {self.config.listen_port}")

        # Start consensus engine
        self.consensus.start()
        self.logger.info(f"Consensus engine started ({self.consensus.config.consensus_type.value})")
    
    def stop(self) -> None:
        """Stop the node."""
        if not self.is_running:
            return
        
        self.logger.info("Stopping node...")
        self._stop_event.set()
        self.is_running = False
        
        # Wait for threads to finish
        if self.sync_thread and self.sync_thread.is_alive():
            self.sync_thread.join(timeout=10)
        
        if self.mining_thread and self.mining_thread.is_alive():
            self.mining_thread.join(timeout=10)
        
        if self.maintenance_thread and self.maintenance_thread.is_alive():
            self.maintenance_thread.join(timeout=10)

        self.p2p.stop()
        self.logger.info("P2P network stopped")

        # Stop consensus engine
        self.consensus.stop()
        self.logger.info("Consensus engine stopped")
        
        self.logger.info("Node stopped")
    
    # ---------- SYNC LOOP ----------
    
    def _sync_loop(self) -> None:
        """Background loop for syncing with peers."""
        while not self._stop_event.is_set():
            try:
                self._sync_with_peers()
            except Exception as e:
                self.logger.error(f"Sync error: {str(e)}")
                self.stats["errors"] += 1
            
            # Wait before next sync attempt
            time.sleep(self.config.sync_interval)
    
    def _sync_with_peers(self) -> None:
        """Synchronize blockchain with peers."""
        if not self.connected_peers:
            # No peers connected, try to discover
            self._discover_peers()
            return
        
        if self.is_syncing:
            return
        
        self.is_syncing = True
        
        try:
            self.logger.debug(f"Syncing with {len(self.connected_peers)} peers...")
            
            # Get current chain height
            local_height = self.blockchain.get_current_height()
            
            # Ask peers for their height
            # In production, you'd have proper P2P messaging
            # For now, we just simulate with a local check
            
            # If we're behind, download missing blocks
            # This is where you'd implement:
            # 1. Get headers from peers
            # 2. Compare chain tips
            # 3. Download missing blocks
            # 4. Validate and apply them
            
            # Simulate downloading blocks (for demonstration)
            # In production, this would use actual P2P messages
            
            self.stats["sync_count"] += 1
            
        finally:
            self.is_syncing = False
    
    def _discover_peers(self) -> None:
        """Discover new peers on the network."""
        # In production, you'd use:
        # 1. DNS seeds (like Bitcoin)
        # 2. Hardcoded bootstrap nodes
        # 3. Peer exchange with connected peers
        
        # For now, we just log that we need peers
        self.logger.debug("Discovering peers...")
        
        # Read known peers from database
        known_peers = self.database.get_peers()
        
        if known_peers:
            self.logger.info(f"Found {len(known_peers)} known peers in database")
            for peer in known_peers:
                self.known_peers[peer['address']] = peer
                # In production, you'd attempt to connect
        
        # If no peers, use hardcoded bootstrap nodes (none for now)
        # In production, you'd have a list of reliable bootstrap nodes
    
    # ---------- MINING LOOP ----------
    
    def _mining_loop(self) -> None:
        """Background loop for mining blocks."""
        if not self.config.enable_mining:
            return
        
        self.logger.info("Mining loop started")
        
        while not self._stop_event.is_set():
            try:
                if self.mempool.get_pending_count() > 0:
                    self._produce_block()
                else:
                    self.logger.debug("No pending transactions, skipping mining")
            except Exception as e:
                self.logger.error(f"Mining error: {str(e)}")
                self.stats["errors"] += 1
            
            # Wait before next mining attempt
            time.sleep(self.config.block_production_interval)
    
    def _produce_block(self) -> bool:
        """Produce a new block from mempool transactions."""
        self.logger.info("Producing new block...")
        
        # Get transactions from mempool
        max_tx = self.blockchain.config.max_transactions_per_block
        transactions = self.mempool.get_transactions_for_block(max_tx)
        
        if not transactions:
            self.logger.info("No transactions to mine")
            return False
        
        # Check miner address
        if not self.config.miner_address:
            self.logger.warning("No miner address configured, skipping mining")
            return False
        
        # Mine block
        block = self.blockchain.mine_block(
            self.config.miner_address,
            transactions
        )
        
        if block:

             # Validate with consensus
            is_valid, message = self.consensus.validate_block_consensus(block)
            if not is_valid:
                self.logger.error(f"Block rejected by consensus: {message}")
                return False
            
            # Start consensus round
            self.consensus.start_consensus_round(block)

            self.logger.info(f"✅ Block mined! Hash: {block.hash[:16]}...")
            self.stats["blocks_mined"] += 1
            
            # Save block to database
            height = self.blockchain.get_block_height(block.hash)
            self.database.save_block(block, height)
            
            # Save receipts
            for tx in block.transactions:
                receipt = self.blockchain.get_transaction_receipt(tx.hash())
                if receipt:
                    self.database.save_receipt(receipt)
            
            # Remove transactions from mempool
            tx_hashes = [tx.hash() for tx in block.transactions]
            self.mempool.remove_transactions(tx_hashes)
            
            if self.p2p.is_running:
                self.p2p.propagate_block(block)
            
            return True
        
        return False
    
    # ---------- MAINTENANCE LOOP ----------
    
    def _maintenance_loop(self) -> None:
        """Background loop for maintenance tasks."""
        self.logger.info("Maintenance loop started")
        
        maintenance_interval = 60  # seconds
        
        while not self._stop_event.is_set():
            try:
                # Clean up old data
                self._perform_maintenance()
            except Exception as e:
                self.logger.error(f"Maintenance error: {str(e)}")
            
            # Wait before next maintenance
            for _ in range(maintenance_interval):
                if self._stop_event.is_set():
                    break
                time.sleep(1)
    
    def _perform_maintenance(self) -> None:
        """Perform maintenance tasks."""
        # 1. Clean up expired mempool transactions
        # (Mempool does this automatically)
        
        # 2. Process orphan blocks
        if hasattr(self.blockchain, 'process_orphans'):
            processed = self.blockchain.process_orphans()
            if processed:
                self.logger.info(f"Processed {processed} orphan blocks")
        
        # 3. Clean up database
        removed = self.database.clear_orphaned_data()
        if removed:
            self.logger.info(f"Cleaned up {removed} orphaned records")
        
        # 4. Update peer scores
        # In production, you'd update peer scores based on reliability
        
        # 5. Save state to database periodically
        # We save state whenever we add blocks, so this is just a checkpoint
    
    # ---------- TRANSACTION HANDLING ----------
    
    def submit_transaction(self, tx: Transaction) -> Tuple[bool, str]:
        """
        Submit a transaction to the node.
        Returns (success, message).
        """
        self.logger.info(f"Received transaction: {tx.hash()[:16]}...")
        
        # Get current balances for validation
        current_balances = {}
        for address in self.blockchain.balances:
            current_balances[address] = self.blockchain.balances[address]
        
        # Add to mempool
        success = self.mempool.add_transaction(tx, current_balances)
        
        if success:
            self.logger.info(f"Transaction {tx.hash()[:16]}... added to mempool")
            self.stats["transactions_processed"] += 1
            
            if self.p2p.is_running:
                self.p2p.propagate_transaction(tx)
            
            return True, "Transaction added to mempool"
        else:
            self.logger.warning(f"Transaction {tx.hash()[:16]}... rejected")
            return False, "Transaction rejected"

    def _load_contracts(self) -> None:
        """Load contracts from database into blockchain."""
        try:
            contracts = self.database.get_all_contracts()
            for contract in contracts:
                address = contract['address']
                bytecode = contract['bytecode']
                self.blockchain.contracts[address] = bytecode
                self.vm.contracts[address] = bytecode
                
                # Load storage
                storage = self.database.get_contract_storage(address)
                for key, value in storage.items():
                    self.vm.storage.set(address, key, value)
                self.logger.debug(f"Loaded contract {address[:16]}... with {len(storage)} storage entries")
            self.logger.info(f"Loaded {len(contracts)} contracts from database")
        except Exception as e:
            self.logger.warning(f"Error loading contracts: {e}")

    def deploy_token(self, name: str = "MyToken", symbol: str = "MTK", supply: int = 1000000) -> Tuple[bool, str, str]:
        """
        Deploy a token contract.
        
        Args:
            name: Token name
            symbol: Token symbol
            supply: Initial supply
        
        Returns:
            (success, address, message)
        """
        if not self.config.miner_address:
            return False, "", "No miner address configured"
        
        return self.contract_deployer.deploy_token(
            self.config.miner_address,
            name,
            symbol,
            supply
        )

    def deploy_crowdfunding(self, goal: int = 1000, duration: int = 86400) -> Tuple[bool, str, str]:
        """
        Deploy a crowdfunding contract.
        
        Args:
            goal: Funding goal
            duration: Campaign duration in seconds
        
        Returns:
            (success, address, message)
        """
        if not self.config.miner_address:
            return False, "", "No miner address configured"
        
        return self.contract_deployer.deploy_crowdfunding(
            self.config.miner_address,
            goal,
            duration
        )

    # Update _produce_block to use VM
    def _produce_block(self) -> bool:
        """Produce a new block using VM for smart contracts."""
        max_tx = self.blockchain.config.max_transactions_per_block
        transactions = self.mempool.get_transactions_for_block(max_tx)
        
        if not transactions:
            return False
        
        if not self.config.miner_address:
            return False
        
        # Add coinbase transaction
        coinbase = self.blockchain.create_coinbase_transaction(self.config.miner_address)
        all_transactions = [coinbase] + transactions
        
        # Create block
        previous_block = self.blockchain.chain[-1]
        block = Block(
            previous_block_hash=previous_block.hash,
            transactions=all_transactions,
            difficulty_target=self.blockchain.difficulty_target,
            state_root=self.blockchain._calculate_state_root()
        )
        
        # Mine block
        block.mine(self.blockchain.difficulty_target)
        
        # Apply block with VM
        success = self.blockchain.apply_block_with_vm(block, self.vm)
        
        if success:
            self.logger.info(f"✅ Block mined! Hash: {block.hash[:16]}...")
            self.stats["blocks_mined"] += 1
            
            # Save block
            height = self.blockchain.get_block_height(block.hash)
            self.database.save_block(block, height)
            
            # Remove from mempool
            tx_hashes = [tx.hash() for tx in transactions]
            self.mempool.remove_transactions(tx_hashes)
            
            # Propagate
            if self.p2p.is_running:
                self.p2p.propagate_block(block)
            
            return True
        
        return False
    
    # ---------- QUERY METHODS ----------
    
    def get_block_by_hash(self, block_hash: str) -> Optional[Dict[str, Any]]:
        """Get a block by hash."""
        block = self.blockchain.get_block(block_hash)
        if block:
            return self._block_to_dict(block)
        return None
    
    def get_block_by_height(self, height: int) -> Optional[Dict[str, Any]]:
        """Get a block by height."""
        block = self.blockchain.get_block_by_height(height)
        if block:
            return self._block_to_dict(block)
        return None
    
    def get_transaction(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        """Get a transaction by hash."""
        result = self.blockchain.get_transaction(tx_hash)
        if result:
            tx, block_hash, index = result
            return {
                "transaction": self._transaction_to_dict(tx),
                "block_hash": block_hash,
                "index": index
            }
        return None
    
    def get_transaction_receipt(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        """Get a transaction receipt."""
        receipt = self.blockchain.get_transaction_receipt(tx_hash)
        if receipt:
            return receipt.to_dict()
        return None
    
    def get_balance(self, address: str) -> float:
        """Get balance of an address."""
        return self.blockchain.get_balance(address)
    
    def get_nonce(self, address: str) -> int:
        """Get nonce of an address."""
        return self.blockchain.get_nonce(address)
    
    def get_chain_height(self) -> int:
        """Get current chain height."""
        return self.blockchain.get_current_height()
    
    def get_mempool_stats(self) -> Dict[str, Any]:
        """Get mempool statistics."""
        return self.mempool.get_stats()
    
    def get_node_stats(self) -> Dict[str, Any]:
        """Get node statistics."""
        return {
            "node_id": self.config.node_id,
            "uptime": time.time() - self.stats["started_at"],
            "is_running": self.is_running,
            "is_syncing": self.is_syncing,
            "peers": len(self.connected_peers),
            "known_peers": len(self.known_peers),
            "stats": self.stats,
            "blockchain_stats": self.blockchain.get_stats(),
            "mempool_stats": self.mempool.get_stats(),
            "database_stats": self.database.get_stats()
        }
    
    # ---------- HELPERS ----------
    
    def _block_to_dict(self, block: Block) -> Dict[str, Any]:
        """Convert a block to a dictionary."""
        return {
            "hash": block.hash,
            "version": block.version,
            "timestamp": block.timestamp,
            "previous_block_hash": block.previous_block_hash,
            "merkle_root": block.merkle_root,
            "state_root": block.state_root,
            "nonce": block.nonce,
            "difficulty_target": block.difficulty_target,
            "size": block.size,
            "transaction_count": len(block.transactions),
            "height": self.blockchain.get_block_height(block.hash)
        }
    
    def _transaction_to_dict(self, tx: Transaction) -> Dict[str, Any]:
        """Convert a transaction to a dictionary."""
        return {
            "hash": tx.hash(),
            "sender": tx.sender,
            "receiver": tx.receiver,
            "amount": tx.amount,
            "nonce": tx.nonce,
            "data": tx.data,
            "timestamp": tx.timestamp,
            "chain_id": tx.chain_id,
            "signature": tx.signature[:32] + "..." if tx.signature else None
        }
    
    # ---------- REPRESENTATION ----------
    
    def __repr__(self) -> str:
        return f"Node(id={self.config.node_id[:8]}, height={self.get_chain_height()}, peers={len(self.connected_peers)})"