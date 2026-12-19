import hashlib
import json
import time
from typing import List, Optional, Dict, Any, Tuple
from dataclasses import dataclass, field
from transaction import Transaction

class MerkleTree:
    """
    A binary Merkle Tree implementation.
    Used to create a cryptographic commitment to all transactions in a block.
    """
    
    def __init__(self, transactions: List[Transaction]):
        self.transactions = transactions
        self.root = self._build_tree()
    
    def _build_tree(self) -> str:
        """
        Build a Merkle tree from transactions.
        Returns the root hash.
        """
        if not self.transactions:
            # Empty block: return 32 zeros (standard in many blockchains)
            return "0" * 64
        
        # Step 1: Hash all transactions
        current_level = []
        for tx in self.transactions:
            # In production, you'd hash the entire serialized transaction
            # For simplicity, we use the tx hash
            current_level.append(tx.hash())
        
        # Step 2: Build tree upwards
        while len(current_level) > 1:
            next_level = []
            
            # Pair up hashes and hash them together
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                
                # If odd number of nodes, duplicate the last one
                right = current_level[i + 1] if i + 1 < len(current_level) else left
                
                # Hash the concatenation of left + right
                combined = left + right
                next_level.append(hashlib.sha256(combined.encode()).hexdigest())
            
            current_level = next_level
        
        return current_level[0] if current_level else "0" * 64
    
    def get_proof(self, tx_hash: str) -> List[Dict[str, str]]:
        """
        Generate a Merkle proof for a transaction.
        Returns a list of sibling hashes needed to verify the transaction.
        """
        if not self.transactions:
            return []
        
        # Find the index of the transaction
        tx_indices = [i for i, tx in enumerate(self.transactions) if tx.hash() == tx_hash]
        if not tx_indices:
            return []
        
        index = tx_indices[0]
        proof = []
        
        # Build the tree level by level
        current_level = [tx.hash() for tx in self.transactions]
        
        while len(current_level) > 1:
            # Determine if this is a left or right node
            is_left = index % 2 == 0
            sibling_index = index + 1 if is_left else index - 1
            
            # Get sibling hash (or duplicate if out of bounds)
            if sibling_index < len(current_level):
                sibling_hash = current_level[sibling_index]
            else:
                # For odd nodes, duplicate the node itself
                sibling_hash = current_level[index]
            
            # Store the proof element
            proof.append({
                "hash": sibling_hash,
                "is_left": not is_left  # If the node is left, sibling is right (and vice versa)
            })
            
            # Move to next level
            if is_left:
                # If left, hash with right sibling
                combined = current_level[index] + sibling_hash
            else:
                # If right, hash with left sibling (order matters!)
                combined = sibling_hash + current_level[index]
            
            # Add to next level
            next_level = []
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                right = current_level[i + 1] if i + 1 < len(current_level) else left
                combined = left + right
                next_level.append(hashlib.sha256(combined.encode()).hexdigest())
            
            current_level = next_level
            index = index // 2
        
        return proof
    
    def verify_proof(self, tx_hash: str, proof: List[Dict[str, str]]) -> bool:
        """
        Verify a Merkle proof for a transaction.
        """
        current_hash = tx_hash
        
        for element in proof:
            sibling_hash = element["hash"]
            is_left = element["is_left"]
            
            # Hash in the correct order
            if is_left:
                combined = sibling_hash + current_hash
            else:
                combined = current_hash + sibling_hash
            
            current_hash = hashlib.sha256(combined.encode()).hexdigest()
        
        return current_hash == self.root


@dataclass
class Block:
    """
    A production-grade Block for a modern blockchain.
    
    Contains:
    1. Header: Metadata (version, timestamp, hashes, nonce, roots)
    2. Body: List of transactions
    3. Validation: Full block validation logic
    4. Mining: Proof of Work implementation
    """
    
    # ---------- HEADER FIELDS ----------
    version: int = 1                    # Block version (for upgrades)
    timestamp: float = field(default_factory=time.time)  # Unix timestamp
    previous_block_hash: str = "0" * 64  # Hash of the parent block (genesis = all zeros)
    
    # Cryptographic commitments
    merkle_root: str = ""               # Root of the transaction Merkle tree
    state_root: str = ""               # Root hash of the entire blockchain state (balances, contracts)
    
    # Consensus fields
    nonce: int = 0                     # Used for Proof of Work mining
    difficulty_target: int = 0x0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF  # Target for PoW
    
    # ---------- BODY ----------
    transactions: List[Transaction] = field(default_factory=list)
    
    # ---------- METADATA (Generated, not serialized) ----------
    hash: str = field(default="", init=False)  # Block hash (calculated)
    size: int = field(default=0, init=False)   # Block size in bytes
    
    def __post_init__(self):
        """Auto-calculate fields after initialization."""
        # Calculate the Merkle root if transactions are provided
        if self.transactions and not self.merkle_root:
            self.merkle_root = self.calculate_merkle_root()
        
        # Calculate the block hash
        self.hash = self.calculate_hash()
        
        # Calculate block size
        self.size = self.calculate_size()
    
    # ---------- MERKLE TREE ----------
    
    def calculate_merkle_root(self) -> str:
        """Calculate the Merkle root of all transactions in this block."""
        tree = MerkleTree(self.transactions)
        return tree.root
    
    def verify_merkle_root(self) -> bool:
        """Verify that the stored merkle_root matches the computed one."""
        if not self.transactions:
            return self.merkle_root == "0" * 64
        return self.merkle_root == self.calculate_merkle_root()
    
    def get_merkle_proof(self, tx_hash: str) -> List[Dict[str, str]]:
        """Get a Merkle proof for a transaction in this block."""
        tree = MerkleTree(self.transactions)
        return tree.get_proof(tx_hash)
    
    # ---------- BLOCK HASHING ----------
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert the block header to a dictionary for serialization.
        Excludes transactions and hash (which is derived).
        """
        return {
            "version": self.version,
            "timestamp": self.timestamp,
            "previous_block_hash": self.previous_block_hash,
            "merkle_root": self.merkle_root,
            "state_root": self.state_root,
            "nonce": self.nonce,
            "difficulty_target": self.difficulty_target
        }
    
    def header_to_bytes(self) -> bytes:
        """
        Serialize the block header to bytes.
        This is what gets hashed for Proof of Work.
        """
        header_dict = self.to_dict()
        json_string = json.dumps(header_dict, sort_keys=True, separators=(',', ':'))
        return json_string.encode('utf-8')
    
    def calculate_hash(self) -> str:
        """
        Calculate the hash of the block header.
        This is the block's unique identifier.
        """
        return hashlib.sha256(self.header_to_bytes()).hexdigest()
    
    def calculate_size(self) -> int:
        """Calculate the total size of the block in bytes."""
        # Header size
        header_size = len(self.header_to_bytes())
        
        # Transactions size
        tx_size = sum(len(tx.to_bytes()) for tx in self.transactions)
        
        return header_size + tx_size
    
    # ---------- PROOF OF WORK ----------
    
    def mine(self, target: Optional[int] = None) -> Tuple[int, int]:
        """
        Mine the block by finding a valid nonce.
        
        Args:
            target: Optional difficulty target (defaults to current target)
        
        Returns:
            Tuple of (nonce, iterations)
        """
        if target is None:
            target = self.difficulty_target
        
        print(f"⛏️  Mining block with target: {target:064x}")
        print(f"   Previous block: {self.previous_block_hash[:16]}...")
        print(f"   Transactions: {len(self.transactions)}")
        
        self.nonce = 0
        iterations = 0
        start_time = time.time()
        
        while True:
            iterations += 1
            
            # Calculate current hash
            current_hash = self.calculate_hash()
            
            # Check if hash meets the target
            hash_int = int(current_hash, 16)
            if hash_int < target:
                self.hash = current_hash
                elapsed = time.time() - start_time
                print(f"✅ Block mined! Nonce: {self.nonce}, Hash: {current_hash[:16]}...")
                print(f"   Time: {elapsed:.2f}s, Iterations: {iterations:,}")
                return self.nonce, iterations
            
            # Increment nonce for next iteration
            self.nonce += 1
            
            # Safety check: don't mine forever
            if self.nonce >= 2**64:
                raise Exception("Nonce overflow! Difficulty too high.")
    
    def verify_proof_of_work(self) -> bool:
        """
        Verify that the block's proof of work is valid.
        """
        # Calculate the hash with current nonce
        hash_int = int(self.calculate_hash(), 16)
        return hash_int < self.difficulty_target
    
    # ---------- BLOCK VALIDATION ----------
    
    def validate(self, previous_block: Optional['Block'] = None, current_balances: Dict[str, float] = None) -> Tuple[bool, str]:
        """
        Validate the entire block.
        
        Args:
            previous_block: The parent block (to verify chain continuity)
            current_balances: Current state balances (to validate transactions)
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        try:
            # 1. Check block version
            if self.version < 1:
                return False, "Invalid block version"
            
            # 2. Check timestamp (not too far in future)
            current_time = time.time()
            if self.timestamp > current_time + 60:
                return False, f"Block timestamp too far in future: {self.timestamp} > {current_time + 60}"
            
            if self.timestamp < current_time - 3600:
                return False, f"Block timestamp too old: {self.timestamp} < {current_time - 3600}"
            
            # 3. Validate previous block hash
            if previous_block:
                if self.previous_block_hash != previous_block.hash:
                    return False, "Previous block hash mismatch"
            else:
                # Genesis block check
                if self.previous_block_hash != "0" * 64:
                    return False, "Genesis block must have all-zero previous hash"
            
            # 4. Validate Merkle root
            if not self.verify_merkle_root():
                return False, "Merkle root verification failed"
            
            # 5. Validate Proof of Work
            if not self.verify_proof_of_work():
                return False, "Proof of work failed"
            
            # 6. Validate block hash
            if self.hash != self.calculate_hash():
                return False, "Stored hash doesn't match computed hash"
            
            # 7. Validate transactions (if current_balances provided)
            if current_balances is not None:
                # Track nonces per address to prevent double-spending within the block
                address_nonces: Dict[str, int] = {}
                total_fees = 0
                
                # First pass: verify all transactions are valid
                for i, tx in enumerate(self.transactions):
                    # Verify signature
                    if not tx.verify_signature():
                        return False, f"Transaction {i} has invalid signature"
                    
                    # Verify nonce continuity
                    sender = tx.sender
                    if sender in address_nonces:
                        expected_nonce = address_nonces[sender] + 1
                        if tx.nonce != expected_nonce:
                            return False, f"Transaction {i} has nonce {tx.nonce}, expected {expected_nonce}"
                    else:
                        # First transaction from this address
                        if tx.sender != "0x0":  # Coinbase tx
                            expected_nonce = 0
                            if tx.nonce != expected_nonce:
                                return False, f"Transaction {i} has nonce {tx.nonce}, expected {expected_nonce}"
                    
                    address_nonces[sender] = tx.nonce
                    
                    # Verify balance (if not coinbase)
                    if tx.sender != "0x0":
                        balance = current_balances.get(tx.sender, 0)
                        if balance < tx.amount:
                            return False, f"Transaction {i} insufficient balance"
                        
                        # For simplicity, we deduct from balances as we go
                        current_balances[tx.sender] = balance - tx.amount
                    
                    # Add to recipient's balance
                    if tx.receiver != "0x0":
                        current_balances[tx.receiver] = current_balances.get(tx.receiver, 0) + tx.amount
                    
                    # Accumulate fees (for miner reward)
                    # In production, you'd calculate gas fees here
                    total_fees += 0.001
            
            return True, "Block is valid"
            
        except Exception as e:
            return False, f"Validation error: {str(e)}"
    
    # ---------- BLOCK COMPARISON ----------
    
    def is_genesis(self) -> bool:
        """Check if this is the genesis block."""
        return self.previous_block_hash == "0" * 64
    
    def __lt__(self, other: 'Block') -> bool:
        """Compare blocks by height (for chain selection)."""
        # For simplicity, we compare by timestamp (in production, use block height)
        return self.timestamp < other.timestamp
    
    # ---------- REPRESENTATION ----------
    
    def __repr__(self) -> str:
        return (f"Block(hash={self.hash[:16]}..., "
                f"prev={self.previous_block_hash[:16]}..., "
                f"tx_count={len(self.transactions)}, "
                f"nonce={self.nonce}, "
                f"size={self.size})")
    
    def pretty_print(self) -> None:
        """Pretty print block details."""
        print("=" * 80)
        print("BLOCK DETAILS")
        print("=" * 80)
        print(f"Hash:              {self.hash}")
        print(f"Previous Hash:     {self.previous_block_hash}")
        print(f"Version:           {self.version}")
        print(f"Timestamp:         {time.ctime(self.timestamp)}")
        print(f"Merkle Root:       {self.merkle_root}")
        print(f"State Root:        {self.state_root}")
        print(f"Nonce:             {self.nonce}")
        print(f"Difficulty Target: {self.difficulty_target:064x}")
        print(f"Block Size:        {self.size} bytes")
        print(f"Transactions:      {len(self.transactions)}")
        print("-" * 40)
        for i, tx in enumerate(self.transactions):
            print(f"  {i+1}. {tx.sender[:10]}... -> {tx.receiver[:10]}... [{tx.amount}] (nonce={tx.nonce})")
        print("=" * 80)