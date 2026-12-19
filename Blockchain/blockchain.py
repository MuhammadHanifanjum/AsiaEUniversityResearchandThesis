import json
import time
import threading
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict
import hashlib
from transaction import Transaction
from block import Block
from mempool import Mempool, MempoolConfig
 # Add to the imports at the top of blockchain.py
from receipt import TransactionReceipt, Log, ReceiptStore
from vm import VirtualMachine


@dataclass
class BlockchainConfig:
    """Configuration for the blockchain."""
    genesis_coinbase_amount: float = 50.0  # Initial block reward
    mining_reward: float = 2.5  # Block reward per block
    max_block_size: int = 1024 * 1024  # 1 MB
    target_block_time: int = 60  # 60 seconds (for testing)
    difficulty_adjustment_interval: int = 10  # Adjust difficulty every 10 blocks
    max_transactions_per_block: int = 200
    min_difficulty: int = 0x0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF


class Blockchain:
    """
    A production-grade Blockchain implementation.
    
    Features:
    1. Chain management (add blocks, handle forks)
    2. State management (balances, nonces)
    3. Fork choice rule (longest chain wins)
    4. Full block validation
    5. Transaction lookup
    6. Mining rewards (coinbase transactions)
    7. Persistence (in-memory with optional disk storage)
    8. Thread-safe operations
    """
    
    def __init__(self, config: Optional[BlockchainConfig] = None):
        self.config = config or BlockchainConfig()
        
        # Main chain storage
        self.chain: List[Block] = []
        self.block_index: Dict[str, Block] = {}  # hash -> Block
        self.block_by_height: Dict[int, Block] = {}  # height -> Block
        self.transaction_index: Dict[str, Tuple[str, int]] = {}  # tx_hash -> (block_hash, index)
        
        # State (balances and nonces)
        self.balances: Dict[str, float] = defaultdict(float)
        self.nonces: Dict[str, int] = defaultdict(int)
        
        # Forks and orphan blocks
        self.orphan_blocks: Dict[str, Block] = {}  # hash -> Block (blocks we can't connect yet)
        self.fork_chains: Dict[str, List[Block]] = {}  # head_hash -> chain (alternative chains)
        
        # Consensus tracking
        self.difficulty_target = self.config.min_difficulty
        self.total_difficulty: Dict[str, int] = defaultdict(int)  # chain_hash -> cumulative difficulty
        self.best_chain_hash: str = ""
        
        # Thread safety
        self.lock = threading.RLock()
        self.receipt_store = ReceiptStore()

        # Initialize VM for smart contracts
        
        self.vm = VirtualMachine()
        
        # Track contracts
        self.contracts: Dict[str, bytes] = {}  # address -> bytecode
        
        # Load contracts from database (if available)
        self._load_contracts()
        
        # ---------- FIX: Initialize stats BEFORE genesis ----------
        self.stats = {
            "blocks_added": 0,
            "blocks_rejected": 0,
            "forks_handled": 0,
            "orphans_adopted": 0,
            "total_transactions": 0
        }
        
        # Initialize the blockchain with genesis block
        self._initialize_genesis_block()
    
    # ---------- INITIALIZATION ----------
    
    def _initialize_genesis_block(self) -> None:
        """Create and add the genesis block."""
        # Genesis block has no transactions
        genesis = Block(
            previous_block_hash="0" * 64,
            transactions=[],
            difficulty_target=self.config.min_difficulty,
            state_root=self._calculate_state_root()
        )
        
        # Mine the genesis block (with very low difficulty)
        genesis.mine(self.config.min_difficulty)
        
        # Add genesis to the chain
        with self.lock:
            self.chain.append(genesis)
            self.block_index[genesis.hash] = genesis
            self.block_by_height[0] = genesis
            self.best_chain_hash = genesis.hash
            self.total_difficulty[genesis.hash] = self.config.min_difficulty
            
            # Add coinbase reward for genesis (pre-mine)
            genesis_coinbase = Transaction(
                sender="0x0",  # Coinbase
                receiver="0x" + "0" * 40,  # Genesis address (placeholder)
                amount=self.config.genesis_coinbase_amount,
                nonce=0
            )
            self.balances[genesis_coinbase.receiver] = self.config.genesis_coinbase_amount
            
            self.stats["blocks_added"] += 1
            self.stats["total_transactions"] += 1  # Count coinbase as transaction
    
    # ---------- CHAIN MANAGEMENT ----------
    
    def add_block(self, block: Block, verify_work: bool = True) -> Tuple[bool, str]:
        """
        Add a block to the blockchain.
        
        Args:
            block: The block to add
            verify_work: Whether to verify proof of work (set False for testing)
        
        Returns:
            Tuple of (success, message)
        """
        with self.lock:
            # 1. Check if block already exists
            if block.hash in self.block_index:
                return False, "Block already exists in chain"
            
            # 2. Get the parent block
            parent = self.block_index.get(block.previous_block_hash)
            
            # 3. If parent not found, store as orphan
            if not parent:
                self.orphan_blocks[block.hash] = block
                return False, f"Parent block not found (orphan stored: {block.previous_block_hash[:16]}...)"
            
            # 4. Validate the block
            is_valid, message = self._validate_block(block, parent)
            if not is_valid:
                self.stats["blocks_rejected"] += 1
                return False, f"Block validation failed: {message}"
            
            # 5. Check if this extends the best chain
            is_best_chain = (block.previous_block_hash == self.best_chain_hash)
            
            if is_best_chain:
                # Simple case: extending the best chain
                return self._add_to_best_chain(block)
            else:
                # Fork case: extending a different chain
                return self._handle_fork(block)
    
    def _add_to_best_chain(self, block: Block) -> Tuple[bool, str]:
        """Add a block to the best chain (simple extension)."""
        # Add to main chain
        self.chain.append(block)
        self.block_index[block.hash] = block
        self.block_by_height[len(self.chain) - 1] = block
        self.best_chain_hash = block.hash
        
        # Update cumulative difficulty
        parent_hash = block.previous_block_hash
        self.total_difficulty[block.hash] = self.total_difficulty[parent_hash] + block.difficulty_target
        
        # Update state
        self._apply_block(block)
        
        # Update stats
        self.stats["blocks_added"] += 1
        self.stats["total_transactions"] += len(block.transactions)
        
        # Adjust difficulty if needed
        if len(self.chain) % self.config.difficulty_adjustment_interval == 0:
            self._adjust_difficulty()
        
        return True, f"Block added successfully (height: {len(self.chain) - 1})"
    
    def _handle_fork(self, block: Block) -> Tuple[bool, str]:
        """
        Handle a fork by comparing chain difficulty.
        Returns True if fork became the new best chain.
        """
        # Build the chain of this fork
        fork_chain = self._build_fork_chain(block)
        
        if not fork_chain:
            return False, "Could not build fork chain"
        
        # Calculate total difficulty of the fork
        fork_head = fork_chain[-1]
        fork_difficulty = self.total_difficulty[fork_head.hash]
        
        # Compare with current best chain
        current_difficulty = self.total_difficulty[self.best_chain_hash]
        
        # Store the fork for future reference
        self.fork_chains[fork_head.hash] = fork_chain
        
        if fork_difficulty > current_difficulty:
            # Fork is heavier! Reorganize to this chain
            self.stats["forks_handled"] += 1
            return self._reorganize_chain(fork_chain)
        else:
            # Fork is shorter/lighter, ignore it
            return False, f"Fork is lighter (fork: {fork_difficulty}, best: {current_difficulty})"
    
    def _build_fork_chain(self, block: Block) -> List[Block]:
        """
        Build a complete chain from the block back to a common ancestor.
        """
        chain = [block]
        current_hash = block.previous_block_hash
        
        # Walk backwards until we hit a block in the main chain
        while current_hash not in self.block_index:
            # Check if this block is in our stored forks
            if current_hash in self.fork_chains:
                # Prepend the fork chain
                fork = self.fork_chains[current_hash]
                chain = fork + chain
                break
            
            # Check if it's an orphan
            if current_hash in self.orphan_blocks:
                orphan = self.orphan_blocks[current_hash]
                chain = [orphan] + chain
                current_hash = orphan.previous_block_hash
            else:
                # Missing blocks, can't build full chain
                return []
        
        # Add the main chain blocks up to the common ancestor
        main_chain_blocks = []
        current_hash = chain[0].previous_block_hash
        
        # Find the height of the parent in the main chain
        parent = self.block_index.get(current_hash)
        if not parent:
            return []  # Parent not in main chain (shouldn't happen)
        
        parent_height = self.get_block_height(parent.hash)
        if parent_height == -1:
            return []  # Parent not found
        
        # Add blocks from main chain from parent back to genesis
        for i in range(parent_height, -1, -1):
            main_chain_blocks.insert(0, self.block_by_height[i])
        
        # Combine: main chain up to parent + fork chain
        return main_chain_blocks + chain
    
    def _reorganize_chain(self, new_chain: List[Block]) -> Tuple[bool, str]:
        """
        Reorganize the chain to a new best chain (fork).
        This is the most complex operation - it rolls back the old chain
        and applies the new one.
        """
        # Find the common ancestor
        common_ancestor = self._find_common_ancestor(new_chain)
        if not common_ancestor:
            return False, "No common ancestor found"
        
        # Get the height of the common ancestor
        common_height = self.get_block_height(common_ancestor.hash)
        if common_height == -1:
            return False, "Common ancestor not in chain"
        
        print(f"🔄 Reorganizing chain from height {common_height}...")
        
        try:
            # 1. Roll back state to the common ancestor
            self._rollback_state(common_height + 1)
            
            # 2. Remove blocks after common ancestor from main chain
            while len(self.chain) > common_height + 1:
                old_block = self.chain.pop()
                # Keep the block in index for lookup (but mark as non-best)
                # We keep it for reference
            
            # 3. Add the new fork blocks
            for block in new_chain[common_height + 1:]:
                # Add to main chain
                self.chain.append(block)
                self.block_index[block.hash] = block
                self.block_by_height[len(self.chain) - 1] = block
                self.best_chain_hash = block.hash
                
                # Update cumulative difficulty
                parent_hash = block.previous_block_hash
                self.total_difficulty[block.hash] = self.total_difficulty[parent_hash] + block.difficulty_target
                
                # Apply block to state
                self._apply_block(block)
            
            print(f"✅ Chain reorganized! New height: {len(self.chain) - 1}")
            return True, f"Chain reorganized successfully (new height: {len(self.chain) - 1})"
            
        except Exception as e:
            print(f"❌ Reorganization failed: {str(e)}")
            return False, f"Reorganization failed: {str(e)}"
    
    def _find_common_ancestor(self, chain: List[Block]) -> Optional[Block]:
        """Find the common ancestor between the current chain and a fork chain."""
        # Map of hashes in the fork chain (for quick lookup)
        fork_hashes = {block.hash: block for block in chain}
        
        # Walk backwards from the end of the main chain
        for i in range(len(self.chain) - 1, -1, -1):
            block = self.chain[i]
            if block.hash in fork_hashes:
                return block
        
        return None
    
    # ---------- BLOCK VALIDATION ----------
    
    def _validate_block(self, block: Block, parent: Block) -> Tuple[bool, str]:
        """
        Validate a block against the current chain.
        """
        # 1. Validate block internally
        current_balances = self._get_state_at_block(parent.hash)
        is_valid, message = block.validate(parent, current_balances)
        if not is_valid:
            return False, message
        
        # 2. Check block size
        if block.size > self.config.max_block_size:
            return False, f"Block too large: {block.size} > {self.config.max_block_size}"
        
        # 3. Check transaction count
        if len(block.transactions) > self.config.max_transactions_per_block:
            return False, f"Too many transactions: {len(block.transactions)} > {self.config.max_transactions_per_block}"
        
        # 4. Verify all transactions are valid
        # This is already checked in block.validate()
        
        # 5. Check timestamp (must be after parent)
        if block.timestamp <= parent.timestamp:
            return False, f"Block timestamp {block.timestamp} not after parent {parent.timestamp}"
        
        # 6. Check difficulty target matches current network difficulty
        if block.difficulty_target != self.difficulty_target:
            return False, "Difficulty target doesn't match network target"
        
        # 7. Verify coinbase transaction (if any)
        if block.transactions and block.transactions[0].sender == "0x0":
            coinbase = block.transactions[0]
            if coinbase.amount != self.config.mining_reward:
                return False, f"Invalid coinbase amount: {coinbase.amount} != {self.config.mining_reward}"
        
        return True, "Block is valid"

    # Add receipt query methods to Blockchain
    def get_transaction_receipt(self, tx_hash: str) -> Optional[TransactionReceipt]:
        """Get the receipt for a transaction."""
        return self.receipt_store.get_receipt(tx_hash)

    def get_receipts_by_block(self, block_hash: str) -> List[TransactionReceipt]:
        """Get all receipts for a block."""
        return self.receipt_store.get_receipts_by_block(block_hash)

    def get_receipts_by_address(self, address: str) -> List[TransactionReceipt]:
        """Get all receipts involving an address."""
        return self.receipt_store.get_receipts_by_address(address)
    
    # ---------- STATE MANAGEMENT ----------
    
    def _apply_block(self, block: Block) -> None:
        """Apply a block's transactions to the state and generate receipts."""
        address_nonces = {}
        receipts = []
        
        for idx, tx in enumerate(block.transactions):
            if tx.sender == "0x0":
                # Coinbase transaction
                self.balances[tx.receiver] += tx.amount
                # Coinbase doesn't get a receipt in most blockchains
                continue
            
            # Check nonce continuity
            if tx.sender not in address_nonces:
                expected_nonce = self.nonces.get(tx.sender, 0)
            else:
                expected_nonce = address_nonces[tx.sender] + 1
            
            if tx.nonce != expected_nonce:
                print(f"⚠️  Nonce mismatch for {tx.sender[:10]}...: expected {expected_nonce}, got {tx.nonce}")
                # In production, this would reject the transaction
                # For now, we still process it
                success = False
                gas_used = 21000
                logs = []
                return_data = "Nonce mismatch"
            else:
                # Check balance
                if self.balances.get(tx.sender, 0) < tx.amount:
                    success = False
                    gas_used = 21000
                    logs = []
                    return_data = "Insufficient balance"
                else:
                    # Successful transaction
                    self.balances[tx.sender] -= tx.amount
                    self.balances[tx.receiver] += tx.amount
                    self.nonces[tx.sender] = tx.nonce
                    address_nonces[tx.sender] = tx.nonce
                    
                    success = True
                    gas_used = 21000  # Simple transfer
                    logs = []
                    return_data = "Success"
                    
                    # If this is a contract deployment (for future use)
                    if tx.data and tx.data.startswith("contract:"):
                        # In production, this would deploy a contract
                        contract_address = hashlib.sha256(tx.hash().encode()).hexdigest()[:40]
                        logs.append(Log(
                            address=contract_address,
                            topics=["0x" + "0" * 63 + "1"],  # ContractDeployed event
                            data=tx.data
                        ))
            
            # Create receipt
            receipt = self.create_receipt(
                tx=tx,
                tx_index=idx,
                block=block,
                success=success,
                gas_used=gas_used,
                logs=logs,
                contract_address=contract_address if 'contract_address' in locals() else None,
                return_data=return_data
            )
            
            # Store receipt
            self.receipt_store.add_receipt(receipt)
            
            # Index transaction in transaction_index
            self.transaction_index[tx.hash()] = (block.hash, idx)
        
        # Update state root
        block.state_root = self._calculate_state_root()
    
    def _rollback_state(self, from_height: int) -> None:
        """
        Rollback the state to a specific height.
        This is used during chain reorganizations.
        """
        print(f"🔄 Rolling back state to height {from_height}...")
        
        # Rebuild state from genesis to the rollback point
        self.balances = defaultdict(float)
        self.nonces = defaultdict(int)
        
        # Apply all blocks up to from_height
        for i in range(min(from_height + 1, len(self.chain))):
            block = self.chain[i]
            if i == 0:
                # Genesis coinbase (already applied in initialization)
                # We need to re-apply the genesis coinbase
                genesis_coinbase = Transaction(
                    sender="0x0",
                    receiver="0x" + "0" * 40,
                    amount=self.config.genesis_coinbase_amount,
                    nonce=0
                )
                self.balances[genesis_coinbase.receiver] = self.config.genesis_coinbase_amount
            else:
                self._apply_block(block)
        
        print("✅ State rollback complete")
    
    def _get_state_at_block(self, block_hash: str) -> Dict[str, float]:
        """
        Get the state (balances) at a specific block.
        """
        return dict(self.balances)
    
    def _calculate_state_root(self) -> str:
        """
        Calculate state root including contracts and storage.
        """
              
        # Build state dict with contracts
        state_dict = {
            "balances": dict(self.balances),
            "nonces": dict(self.nonces),
            "contracts": {}
        }
        
        # Add contracts and their storage
        for addr, code in getattr(self, 'contracts', {}).items():
            state_dict["contracts"][addr] = {
                "bytecode": code.hex() if isinstance(code, bytes) else str(code),
                "storage": {}
            }
            
            # Get storage from VM
            if hasattr(self, 'vm') and self.vm:
                storage = self.vm.get_contract_storage(addr)
                state_dict["contracts"][addr]["storage"] = storage
        
        # Hash the state
        json_string = json.dumps(state_dict, sort_keys=True)
        return hashlib.sha256(json_string.encode()).hexdigest()
    
    # ---------- DIFFICULTY ADJUSTMENT ----------
    
    def _adjust_difficulty(self) -> None:
        """
        Adjust the mining difficulty based on block times.
        """
        if len(self.chain) < self.config.difficulty_adjustment_interval:
            return
        
        current_height = len(self.chain) - 1
        start_height = current_height - self.config.difficulty_adjustment_interval + 1
        
        start_block = self.chain[start_height]
        end_block = self.chain[current_height]
        
        time_taken = end_block.timestamp - start_block.timestamp
        expected_time = self.config.difficulty_adjustment_interval * self.config.target_block_time
        
        if time_taken > expected_time * 1.5:
            self.difficulty_target = min(
                self.difficulty_target * 2,
                self.config.min_difficulty
            )
            print(f"📉 Difficulty decreased: {self.difficulty_target:064x}")
        elif time_taken < expected_time * 0.5:
            self.difficulty_target = max(
                self.difficulty_target // 2,
                0x0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
            )
            print(f"📈 Difficulty increased: {self.difficulty_target:064x}")
        else:
            print(f"✅ Difficulty unchanged: {self.difficulty_target:064x}")
    
    # ---------- QUERY METHODS ----------
    
    def get_block(self, block_hash: str) -> Optional[Block]:
        """Get a block by hash."""
        with self.lock:
            return self.block_index.get(block_hash)
    
    def get_block_by_height(self, height: int) -> Optional[Block]:
        """Get a block by height."""
        with self.lock:
            return self.block_by_height.get(height)
    
    def get_block_height(self, block_hash: str) -> int:
        """Get the height of a block in the main chain."""
        with self.lock:
            for i, block in enumerate(self.chain):
                if block.hash == block_hash:
                    return i
            return -1
    
    def get_transaction(self, tx_hash: str) -> Optional[Tuple[Transaction, str, int]]:
        """
        Get a transaction by hash.
        Returns (transaction, block_hash, index_in_block)
        """
        with self.lock:
            if tx_hash not in self.transaction_index:
                return None
            block_hash, index = self.transaction_index[tx_hash]
            block = self.block_index.get(block_hash)
            if not block or index >= len(block.transactions):
                return None
            return block.transactions[index], block_hash, index
    
    def get_balance(self, address: str) -> float:
        """Get the balance of an address."""
        with self.lock:
            return self.balances.get(address, 0.0)
    
    def get_nonce(self, address: str) -> int:
        """Get the nonce of an address."""
        with self.lock:
            return self.nonces.get(address, 0)
    
    def get_current_height(self) -> int:
        """Get the current block height."""
        with self.lock:
            return len(self.chain) - 1
    
    def get_best_block(self) -> Optional[Block]:
        """Get the current best block (tip of the chain)."""
        with self.lock:
            if self.chain:
                return self.chain[-1]
            return None
    
    def get_chain_tip_hash(self) -> str:
        """Get the hash of the current chain tip."""
        with self.lock:
            return self.best_chain_hash
    
    # ---------- MINING ----------
    
    def create_coinbase_transaction(self, miner_address: str) -> Transaction:
        """
        Create a coinbase transaction for the current block reward.
        """
        return Transaction(
            sender="0x0",
            receiver=miner_address,
            amount=self.config.mining_reward,
            nonce=0
        )
    
    def mine_block(self, miner_address: str, transactions: List[Transaction]) -> Optional[Block]:
        """
        Create and mine a new block.
        """
        with self.lock:
            # Get current best block
            previous_block = self.chain[-1]
            
            # Create coinbase transaction
            coinbase = self.create_coinbase_transaction(miner_address)
            
            # Combine coinbase with other transactions
            all_transactions = [coinbase] + transactions
            
            # Create new block
            block = Block(
                previous_block_hash=previous_block.hash,
                transactions=all_transactions,
                difficulty_target=self.difficulty_target,
                state_root=self._calculate_state_root()
            )
            
            # Mine the block
            block.mine(self.difficulty_target)
            
            # Add to chain
            success, message = self.add_block(block)
            if not success:
                print(f"❌ Failed to add mined block: {message}")
                return None
            
            return block
    
    # ---------- ORPHAN MANAGEMENT ----------
    
    def process_orphans(self) -> int:
        """
        Try to process orphan blocks that were previously unable to connect.
        Returns the number of orphans successfully processed.
        """
        with self.lock:
            processed = 0
            
            while True:
                orphans_processed = 0
                orphan_hashes = list(self.orphan_blocks.keys())
                
                for orphan_hash in orphan_hashes:
                    orphan = self.orphan_blocks[orphan_hash]
                    
                    success, _ = self.add_block(orphan)
                    if success:
                        del self.orphan_blocks[orphan_hash]
                        orphans_processed += 1
                        self.stats["orphans_adopted"] += 1
                
                if orphans_processed == 0:
                    break
                
                processed += orphans_processed
            
            return processed
    
    # ---------- CHAIN VALIDATION ----------
    
    def validate_chain(self) -> Tuple[bool, str]:
        """
        Validate the entire blockchain.
        """
        with self.lock:
            print("🔍 Validating entire blockchain...")
            print(f"   Chain length: {len(self.chain)}")
            
            for i in range(1, len(self.chain)):
                current = self.chain[i]
                previous = self.chain[i-1]
                
                if current.previous_block_hash != previous.hash:
                    return False, f"Block {i} has invalid previous hash"
                
                if current.hash != current.calculate_hash():
                    return False, f"Block {i} has invalid hash"
                
                if not current.verify_proof_of_work():
                    return False, f"Block {i} has invalid proof of work"
                
                if not current.verify_merkle_root():
                    return False, f"Block {i} has invalid merkle root"
            
            print("✅ Blockchain is valid!")
            return True, "Blockchain is valid"
    
    # ---------- STATISTICS ----------
    
    def get_stats(self) -> Dict[str, Any]:
        """Get blockchain statistics."""
        with self.lock:
            total_balance = sum(self.balances.values())
            
            return {
                **self.stats,
                "chain_height": len(self.chain) - 1,
                "blocks_in_chain": len(self.chain),
                "total_balance": total_balance,
                "unique_addresses": len(self.balances),
                "difficulty_target": self.difficulty_target,
                "best_block_hash": self.best_chain_hash[:16] + "...",
                "orphans": len(self.orphan_blocks),
                "forks": len(self.fork_chains),
                "mempool_size": 0,
                "total_transactions": self.stats["total_transactions"]
            }
    
    # ---------- PERSISTENCE ----------
    
    def save_to_file(self, filename: str = "blockchain.json") -> None:
        """
        Save the blockchain to a file.
        """
        with self.lock:
            data = {
                "blocks": [],
                "balances": dict(self.balances),
                "nonces": dict(self.nonces),
                "best_chain_hash": self.best_chain_hash,
                "difficulty_target": self.difficulty_target
            }
            
            for block in self.chain:
                block_data = {
                    "version": block.version,
                    "timestamp": block.timestamp,
                    "previous_block_hash": block.previous_block_hash,
                    "merkle_root": block.merkle_root,
                    "state_root": block.state_root,
                    "nonce": block.nonce,
                    "difficulty_target": block.difficulty_target,
                    "hash": block.hash,
                    "transactions": []
                }
                
                for tx in block.transactions:
                    tx_data = {
                        "sender": tx.sender,
                        "receiver": tx.receiver,
                        "amount": tx.amount,
                        "nonce": tx.nonce,
                        "data": tx.data,
                        "timestamp": tx.timestamp,
                        "chain_id": tx.chain_id,
                        "signature": tx.signature
                    }
                    block_data["transactions"].append(tx_data)
                
                data["blocks"].append(block_data)
            
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            
            print(f"💾 Blockchain saved to {filename}")
    
    def load_from_file(self, filename: str = "blockchain.json") -> bool:
        """
        Load the blockchain from a file.
        """
        try:
            with open(filename, 'r') as f:
                data = json.load(f)
            
            with self.lock:
                self.chain = []
                self.block_index = {}
                self.block_by_height = {}
                self.balances = defaultdict(float)
                self.nonces = defaultdict(int)
                
                for block_data in data["blocks"]:
                    transactions = []
                    for tx_data in block_data["transactions"]:
                        tx = Transaction(
                            sender=tx_data["sender"],
                            receiver=tx_data["receiver"],
                            amount=tx_data["amount"],
                            nonce=tx_data["nonce"],
                            data=tx_data.get("data"),
                            timestamp=tx_data["timestamp"],
                            chain_id=tx_data.get("chain_id", 1),
                            signature=tx_data.get("signature")
                        )
                        transactions.append(tx)
                    
                    block = Block(
                        version=block_data["version"],
                        timestamp=block_data["timestamp"],
                        previous_block_hash=block_data["previous_block_hash"],
                        merkle_root=block_data["merkle_root"],
                        state_root=block_data["state_root"],
                        nonce=block_data["nonce"],
                        difficulty_target=block_data["difficulty_target"],
                        transactions=transactions
                    )
                    
                    self.chain.append(block)
                    self.block_index[block.hash] = block
                    self.block_by_height[len(self.chain) - 1] = block
                    self.best_chain_hash = block.hash
                    self._apply_block(block)
                
                self.balances.update(data["balances"])
                self.nonces.update(data["nonces"])
                self.best_chain_hash = data["best_chain_hash"]
                self.difficulty_target = data["difficulty_target"]
                
                print(f"📂 Blockchain loaded from {filename} ({len(self.chain)} blocks)")
                return True
                
        except FileNotFoundError:
            print(f"⚠️  File {filename} not found")
            return False
        except Exception as e:
            print(f"❌ Failed to load blockchain: {str(e)}")
            return False

       

    # Add to Blockchain.__init__
    

    # Add this method to Blockchain class
    def create_receipt(
        self, 
        tx: Transaction, 
        tx_index: int, 
        block: Block,
        success: bool = True,
        gas_used: int = 21000,  # Default gas for simple transfer
        logs: List[Log] = None,
        contract_address: Optional[str] = None,
        return_data: str = ""
    ) -> TransactionReceipt:
        """
        Create a transaction receipt after execution.
        """
        # Calculate cumulative gas
        cumulative_gas = 0
        for i in range(tx_index + 1):
            # In production, you'd calculate actual gas per transaction
            cumulative_gas += 21000  # Simplified
        
        receipt = TransactionReceipt(
            transaction_hash=tx.hash(),
            block_hash=block.hash,
            block_number=self.get_block_height(block.hash),
            transaction_index=tx_index,
            status=success,
            gas_used=gas_used,
            cumulative_gas_used=cumulative_gas,
            contract_address=contract_address,
            logs=logs or [],
            logs_bloom="",  # Will be calculated
            return_data=return_data,
            effective_gas_price=0.001  # Simplified
        )
        
        # Calculate bloom filter
        receipt.logs_bloom = receipt.calculate_logs_bloom()
        
        return receipt

    def _load_contracts(self) -> None:
        """Load contracts from database."""
        if hasattr(self, 'database') and self.database:
            contracts = self.database.get_all_contracts()
            for contract in contracts:
                self.contracts[contract['address']] = contract['bytecode']
                # Load storage into VM
                storage = self.database.get_contract_storage(contract['address'])
                for key, value in storage.items():
                    self.vm.storage.set(contract['address'], key, value)

    def process_transaction_with_vm(
        self,
        tx: Transaction,
        vm: 'VirtualMachine'
    ) -> Tuple[bool, bytes, int, List[Dict]]:
        """
        Process a transaction using the Virtual Machine.
        
        Args:
            tx: The transaction to process
            vm: The Virtual Machine instance
        
        Returns:
            (success, return_data, gas_used, logs)
        """
        # Check if it's a contract deployment
        if tx.is_contract_deployment():
            return self._deploy_contract(tx, vm)
        
        # Check if it's a contract call
        if tx.is_contract_call():
            return self._call_contract(tx, vm)
        
        # Regular transfer (no VM)
        return self._process_regular_transfer(tx)

    def _deploy_contract(
        self,
        tx: Transaction,
        vm: 'VirtualMachine'
    ) -> Tuple[bool, bytes, int, List[Dict]]:
        """
        Deploy a new contract.
        
        Args:
            tx: The deployment transaction
            vm: The Virtual Machine
        
        Returns:
            (success, contract_address, gas_used, logs)
        """
        # Extract bytecode from transaction data
        bytecode_hex = tx.data
        if bytecode_hex.startswith('0x'):
            bytecode_hex = bytecode_hex[2:]
        
        try:
            bytecode = bytes.fromhex(bytecode_hex)
        except:
            return False, b"Invalid bytecode", 0, []
        
        # Deploy contract
        success, address, gas_used, logs = vm.deploy_contract(
            bytecode,
            tx.sender,
            tx.amount
        )
        
        if success:
            # Store contract in blockchain
            self.contracts[address] = bytecode
            
            # Save to database (if available)
            if hasattr(self, 'database') and self.database:
                self.database.save_contract(address, bytecode, tx.sender)
                storage = vm.get_contract_storage(address)
                self.database.save_contract_storage(address, storage)
            
            # Update state root
            self.state_root = self._calculate_state_root()
            
            return True, address.encode(), gas_used, logs
        
        return False, b"Deployment failed", gas_used, logs

    def _call_contract(
        self,
        tx: Transaction,
        vm: 'VirtualMachine'
    ) -> Tuple[bool, bytes, int, List[Dict]]:
        """
        Call an existing contract.
        
        Args:
            tx: The transaction
            vm: The Virtual Machine
        
        Returns:
            (success, return_data, gas_used, logs)
        """
        # Check if contract exists
        if tx.receiver not in self.contracts:
            return False, b"Contract not found", 0, []
        
        # Extract function data
        data = bytes.fromhex(tx.data[2:]) if tx.data.startswith('0x') else tx.data.encode()
        
        # Call contract
        success, return_data, gas_used, logs = vm.call_contract(
            tx.receiver,
            data,
            tx.sender,
            tx.amount,
            tx.gas_limit
        )
        
        if success:
            # Update storage in database
            if hasattr(self, 'database') and self.database:
                storage = vm.get_contract_storage(tx.receiver)
                self.database.save_contract_storage(tx.receiver, storage)
            
            # Update state root
            self.state_root = self._calculate_state_root()
        
        return success, return_data, gas_used, logs

    def _process_regular_transfer(self, tx: Transaction) -> Tuple[bool, bytes, int, List[Dict]]:
        """
        Process a regular transfer (no VM).
        
        Args:
            tx: The transaction
        
        Returns:
            (success, return_data, gas_used, logs)
        """
        # Check balance
        if self.balances.get(tx.sender, 0) < tx.amount:
            return False, b"Insufficient balance", 21000, []
        
        # Transfer
        self.balances[tx.sender] -= tx.amount
        self.balances[tx.receiver] = self.balances.get(tx.receiver, 0) + tx.amount
        self.nonces[tx.sender] = tx.nonce
        
        return True, b"Transfer successful", 21000, []

    def apply_block_with_vm(self, block: Block, vm: 'VirtualMachine') -> bool:
        """
        Apply a block using the VM for smart contracts.
        
        Args:
            block: The block to apply
            vm: The Virtual Machine
        
        Returns:
            True if successful
        """
        for idx, tx in enumerate(block.transactions):
            # Skip coinbase
            if tx.sender == "0x0":
                continue
            
            # Process transaction
            success, return_data, gas_used, logs = self.process_transaction_with_vm(tx, vm)
            
            # Create receipt
            from receipt import TransactionReceipt, Log
            receipt = TransactionReceipt(
                transaction_hash=tx.hash(),
                block_hash=block.hash,
                block_number=self.get_block_height(block.hash),
                transaction_index=idx,
                status=success,
                gas_used=gas_used,
                cumulative_gas_used=gas_used,  # Simplified
                return_data=return_data.hex() if return_data else "",
                contract_logs=logs
            )
            
            # Store receipt (if database available)
            if hasattr(self, 'database') and self.database:
                self.database.save_receipt(receipt)
        
        # Update state root
        self.state_root = self._calculate_state_root()
        
        return True

    def _calculate_state_root(self) -> str:
        """
        Calculate state root including contracts and storage.
        
        Returns:
            State root hash
        """
        import hashlib
        import json
        
        # Build state dict with contracts
        state_dict = {
            "balances": dict(self.balances),
            "nonces": dict(self.nonces),
            "contracts": {
                addr: {
                    "bytecode": code.hex(),
                    "storage": self.vm.get_contract_storage(addr) if hasattr(self, 'vm') else {}
                }
                for addr, code in getattr(self, 'contracts', {}).items()
            }
        }
        
        # Hash the state
        json_string = json.dumps(state_dict, sort_keys=True)
        return hashlib.sha256(json_string.encode()).hexdigest()
    
    # ---------- REPRESENTATION ----------
    
    def __repr__(self) -> str:
        return f"Blockchain(height={len(self.chain)-1}, best_hash={self.best_chain_hash[:16]}...)"
    
    def pretty_print(self, max_blocks: int = 10) -> None:
        """Pretty print the blockchain."""
        print("=" * 80)
        print("BLOCKCHAIN")
        print("=" * 80)
        print(f"Height: {len(self.chain) - 1}")
        print(f"Best Block: {self.best_chain_hash[:16]}...")
        print(f"Difficulty Target: {self.difficulty_target:064x}")
        print(f"Total Balance: {sum(self.balances.values()):.2f}")
        print(f"Addresses: {len(self.balances)}")
        print("-" * 40)
        
        start = max(0, len(self.chain) - max_blocks)
        for i in range(start, len(self.chain)):
            block = self.chain[i]
            coinbase_amount = 0
            if block.transactions and block.transactions[0].sender == "0x0":
                coinbase_amount = block.transactions[0].amount
            
            print(f"Block #{i}: {block.hash[:16]}... | Tx: {len(block.transactions)} | Nonce: {block.nonce} | Coinbase: {coinbase_amount}")
        
        print("=" * 80)