import time
import heapq
import threading
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from collections import defaultdict
from transaction import Transaction

@dataclass
class MempoolConfig:
    """Configuration parameters for the mempool."""
    max_size: int = 10000              # Maximum transactions in mempool
    max_tx_per_address: int = 100       # Prevent spam from one address
    min_fee: float = 0.0001            # Minimum fee per byte (in native coin)
    max_tx_age: int = 3600             # Remove transactions after 1 hour
    eviction_check_interval: int = 60  # Check for expired txs every 60 seconds
    max_mempool_memory_mb: int = 300   # Approximate memory limit


class Mempool:
    """
    A production-grade Mempool for a blockchain node.
    
    Features:
    1. Transaction validation (signatures, nonces, balances)
    2. Fee-based prioritization (highest fee/byte first)
    3. Double-spend protection (tracking nonces per address)
    4. Automatic eviction (expired txs, size limits)
    5. Thread-safe operations (locking)
    6. Atomic transaction replacement (higher fee replaces lower fee)
    """
    
    def __init__(self, config: Optional[MempoolConfig] = None):
        self.config = config or MempoolConfig()
        
        # Core storage
        self.transactions: Dict[str, Transaction] = {}  # tx_hash -> Transaction
        self.by_address: Dict[str, Set[str]] = defaultdict(set)  # address -> set(tx_hashes)
        
        # Priority queue: (fee_per_byte, -timestamp, tx_hash)
        # Using negative timestamp so newer transactions come first when fees are equal
        self.priority_queue: List[Tuple[float, float, str]] = []
        
        # Nonce tracking for double-spend protection
        # address -> last_seen_nonce
        self.last_nonce: Dict[str, int] = {}
        
        # For fast fee lookups
        self.tx_fee: Dict[str, float] = {}  # tx_hash -> total fee
        
        # Lock for thread safety
        self.lock = threading.RLock()
        
        # Eviction timer (starts background thread)
        self._stop_eviction = threading.Event()
        self._eviction_thread = threading.Thread(target=self._eviction_loop, daemon=True)
        self._eviction_thread.start()
        
        # Stats
        self.stats = {
            "total_added": 0,
            "total_evicted": 0,
            "total_expired": 0,
            "total_rejected": 0
        }
    
    # ---------- CORE OPERATIONS ----------
    
    def add_transaction(self, tx: Transaction, current_balance: Dict[str, float] = None) -> bool:
        """
        Add a transaction to the mempool if it's valid.
        
        Args:
            tx: The transaction to add
            current_balance: Optional dict of address -> balance (for validation)
        
        Returns:
            bool: True if added successfully, False otherwise
        """
        with self.lock:
            tx_hash = tx.hash()
            
            # 1. Basic validation
            if not self._validate_basic(tx):
                self.stats["total_rejected"] += 1
                return False
            
            # 2. Check if already in mempool
            if tx_hash in self.transactions:
                return False
            
            # 3. Check if we can replace an existing transaction from the same sender
            if self._can_replace(tx):
                # Remove the old transaction
                self._remove_transaction(self._find_duplicate(tx))
            
            # 4. Check mempool size limits
            if len(self.transactions) >= self.config.max_size:
                # Try to evict low-fee transactions
                self._evict_lowest_fee()
                
                # If still full, reject
                if len(self.transactions) >= self.config.max_size:
                    self.stats["total_rejected"] += 1
                    return False
            
            # 5. Check per-address limit
            if len(self.by_address[tx.sender]) >= self.config.max_tx_per_address:
                self.stats["total_rejected"] += 1
                return False
            
            # 6. Check nonce continuity (if we have previous txs from this address)
            if tx.sender in self.last_nonce:
                expected_nonce = self.last_nonce[tx.sender] + 1
                if tx.nonce < expected_nonce:
                    # Transaction is old, reject it
                    self.stats["total_rejected"] += 1
                    return False
                elif tx.nonce > expected_nonce + 10:
                    # Gap is too large (maybe lost transactions)
                    # In production, you'd accept with a warning
                    pass
            
            # 7. Check balance (if provided)
            if current_balance and tx.sender != "0x0":
                if not self._has_sufficient_balance(tx, current_balance):
                    self.stats["total_rejected"] += 1
                    return False
            
            # 8. Calculate fee
            fee = self._calculate_fee(tx)
            fee_per_byte = fee / self._calculate_size(tx)
            
            # 9. Minimum fee check
            if fee_per_byte < self.config.min_fee and tx.sender != "0x0":
                self.stats["total_rejected"] += 1
                return False
            
            # 10. Add to mempool
            self.transactions[tx_hash] = tx
            self.by_address[tx.sender].add(tx_hash)
            
            # Update nonce tracking
            if tx.sender not in self.last_nonce or tx.nonce > self.last_nonce[tx.sender]:
                self.last_nonce[tx.sender] = tx.nonce
            
            # Add to priority queue
            # Use negative timestamp so newer txs come first when fees are equal
            heapq.heappush(self.priority_queue, (-fee_per_byte, -tx.timestamp, tx_hash))
            
            # Store fee for quick lookups
            self.tx_fee[tx_hash] = fee
            
            self.stats["total_added"] += 1
            return True
    
    def get_transactions_for_block(self, max_count: int = 100, max_size_bytes: int = 1024 * 1024) -> List[Transaction]:
        """
        Get the highest-fee transactions for block production.
        This is what the block producer calls when building a block.
        
        Args:
            max_count: Maximum number of transactions
            max_size_bytes: Maximum total size in bytes
        
        Returns:
            List of transactions (already validated and sorted by fee)
        """
        with self.lock:
            if not self.priority_queue:
                return []
            
            # Create a copy of the priority queue to work with
            # (we don't want to remove transactions until they're actually mined)
            temp_queue = self.priority_queue.copy()
            heapq.heapify(temp_queue)
            
            selected_txs = []
            total_size = 0
            seen_hashes = set()
            processed_hashes = set()  # Track all hashes we've looked at
            
            while temp_queue and len(selected_txs) < max_count:
                # Pop the highest priority transaction
                neg_fee_per_byte, neg_timestamp, tx_hash = heapq.heappop(temp_queue)
                
                # Check if we've already processed this hash
                if tx_hash in processed_hashes:
                    continue
                processed_hashes.add(tx_hash)
                
                # Check if transaction still exists in mempool
                if tx_hash not in self.transactions:
                    continue
                
                tx = self.transactions[tx_hash]
                tx_size = self._calculate_size(tx)
                
                # Check size limit
                if total_size + tx_size > max_size_bytes:
                    # Transaction too big for this block, but we still mark it as processed
                    continue
                
                # Check if we already selected this tx (shouldn't happen, but safety)
                if tx_hash in seen_hashes:
                    continue
                
                seen_hashes.add(tx_hash)
                selected_txs.append(tx)
                total_size += tx_size
                
                # Also check that no duplicate nonces for same address
                # This prevents double-spending within the same block
                # We track by address:nonce
                address_nonces = {}
                conflict = False
                for selected_tx in selected_txs:
                    key = f"{selected_tx.sender}:{selected_tx.nonce}"
                    if key in address_nonces:
                        conflict = True
                        break
                    address_nonces[key] = True
                
                if conflict:
                    # If we have a conflict, remove the last added transaction
                    # (which has the lowest fee since we're going in fee order)
                    removed = selected_txs.pop()
                    total_size -= self._calculate_size(removed)
                    # We don't add it back to temp_queue to avoid infinite loops
            
            return selected_txs
    
    def remove_transactions(self, tx_hashes: List[str]) -> None:
        """
        Remove transactions from mempool (e.g., after they're mined into a block).
        
        Args:
            tx_hashes: List of transaction hashes to remove
        """
        with self.lock:
            for tx_hash in tx_hashes:
                if tx_hash in self.transactions:
                    self._remove_transaction(tx_hash)
    
    def get_transaction(self, tx_hash: str) -> Optional[Transaction]:
        """Get a specific transaction by hash."""
        with self.lock:
            return self.transactions.get(tx_hash)
    
    def contains(self, tx_hash: str) -> bool:
        """Check if a transaction is in the mempool."""
        with self.lock:
            return tx_hash in self.transactions
    
    def get_pending_count(self) -> int:
        """Get the number of pending transactions."""
        with self.lock:
            return len(self.transactions)
    
    def clear(self) -> None:
        """Clear the entire mempool (useful for testing)."""
        with self.lock:
            self.transactions.clear()
            self.by_address.clear()
            self.priority_queue.clear()
            self.tx_fee.clear()
            self.last_nonce.clear()
    
    # ---------- INTERNAL VALIDATION ----------
    
    def _validate_basic(self, tx: Transaction) -> bool:
        """Basic validation that doesn't need external data."""
        try:
            # Check signature (most important!)
            if not tx.verify_signature():
                return False
            
            # Check basic fields
            if tx.amount < 0:
                return False
            
            if tx.nonce < 0:
                return False
            
            # Check timestamp (not too far in the future)
            if tx.timestamp > time.time() + 60:
                return False
            
            # Check data size
            if tx.data and len(tx.data) > 512:
                return False
            
            return True
        except Exception:
            return False
    
    def _has_sufficient_balance(self, tx: Transaction, balances: Dict[str, float]) -> bool:
        """Check if sender has enough balance for this transaction."""
        if tx.sender == "0x0":  # Coinbase transaction
            return True
        
        current_balance = balances.get(tx.sender, 0)
        
        # Include pending transactions from this address in the balance calculation
        # This prevents double-spending
        pending_spent = 0
        for pending_hash in self.by_address.get(tx.sender, set()):
            pending_tx = self.transactions.get(pending_hash)
            if pending_tx and pending_tx.nonce < tx.nonce:
                pending_spent += pending_tx.amount
        
        # Include the fee for this transaction
        total_cost = tx.amount + self._calculate_fee(tx)
        
        return current_balance - pending_spent >= total_cost
    
    def _can_replace(self, new_tx: Transaction) -> bool:
        """Check if we can replace an existing transaction with a higher-fee one."""
        if new_tx.sender not in self.last_nonce:
            return False
        
        # Find the existing transaction with the same nonce
        for tx_hash in self.by_address.get(new_tx.sender, set()):
            existing_tx = self.transactions[tx_hash]
            if existing_tx.nonce == new_tx.nonce:
                # Check if new transaction has higher fee
                new_fee = self._calculate_fee(new_tx)
                existing_fee = self._calculate_fee(existing_tx)
                if new_fee > existing_fee * 1.25:  # Must be at least 25% higher
                    return True
        return False
    
    def _find_duplicate(self, tx: Transaction) -> Optional[str]:
        """Find a transaction with the same sender and nonce."""
        for tx_hash in self.by_address.get(tx.sender, set()):
            existing_tx = self.transactions[tx_hash]
            if existing_tx.nonce == tx.nonce:
                return tx_hash
        return None
    
    def _remove_transaction(self, tx_hash: str) -> None:
        """Internal method to remove a transaction."""
        if tx_hash not in self.transactions:
            return
        
        tx = self.transactions[tx_hash]
        
        # Remove from by_address index
        self.by_address[tx.sender].discard(tx_hash)
        if not self.by_address[tx.sender]:
            del self.by_address[tx.sender]
        
        # Remove from transactions dict
        del self.transactions[tx_hash]
        
        # Remove fee
        if tx_hash in self.tx_fee:
            del self.tx_fee[tx_hash]
        
        # We don't remove from priority_queue immediately (lazy removal)
        # It will be skipped when popped and checked against self.transactions
    
    # ---------- FEE CALCULATION ----------
    
    def _calculate_fee(self, tx: Transaction) -> float:
        """Calculate the total fee for a transaction."""
        # In production, this would be: GasPrice * GasUsed
        # For simplicity, we use a fixed fee + data-based fee
        base_fee = 0.001
        data_fee = (len(tx.data or "") / 1000) * 0.0005
        return base_fee + data_fee
    
    def _calculate_size(self, tx: Transaction) -> int:
        """Calculate the size of a transaction in bytes."""
        return len(tx.to_bytes())
    
    # ---------- EVICTION ----------
    
    def _evict_lowest_fee(self) -> None:
        """Evict the lowest fee transactions to make room."""
        if not self.priority_queue:
            return
        
        to_remove = []
        
        # Remove the lowest 10% of transactions
        evict_count = int(len(self.transactions) * 0.1)
        
        # We need to actually look at the queue
        # The heap is sorted by fee, so the last ones are the lowest
        sorted_items = sorted(self.priority_queue, key=lambda x: (-x[0], x[1]))
        
        for i in range(min(evict_count, len(sorted_items))):
            _, _, tx_hash = sorted_items[i]
            if tx_hash in self.transactions:
                to_remove.append(tx_hash)
        
        for tx_hash in to_remove:
            self._remove_transaction(tx_hash)
            self.stats["total_evicted"] += 1
    
    def _evict_expired(self) -> None:
        """Remove expired transactions."""
        current_time = time.time()
        to_remove = []
        
        for tx_hash, tx in self.transactions.items():
            if current_time - tx.timestamp > self.config.max_tx_age:
                to_remove.append(tx_hash)
        
        for tx_hash in to_remove:
            self._remove_transaction(tx_hash)
            self.stats["total_expired"] += 1
    
    def _eviction_loop(self) -> None:
        """Background thread for periodic eviction."""
        while not self._stop_eviction.is_set():
            time.sleep(self.config.eviction_check_interval)
            with self.lock:
                if self.transactions:
                    self._evict_expired()
                    # Also clean up priority queue (remove stale entries)
                    self._clean_priority_queue()
    
    def _clean_priority_queue(self) -> None:
        """Remove stale entries from the priority queue."""
        # Rebuild the heap without stale entries
        clean_queue = []
        for fee_per_byte, neg_timestamp, tx_hash in self.priority_queue:
            if tx_hash in self.transactions:
                clean_queue.append((fee_per_byte, neg_timestamp, tx_hash))
        
        heapq.heapify(clean_queue)
        self.priority_queue = clean_queue
    
    def stop(self) -> None:
        """Stop the eviction thread."""
        self._stop_eviction.set()
        self._eviction_thread.join()
    
    # ---------- STATISTICS ----------
    
    def get_stats(self) -> Dict:
        """Get mempool statistics."""
        with self.lock:
            return {
                **self.stats,
                "current_size": len(self.transactions),
                "addresses": len(self.by_address),
                "priority_queue_size": len(self.priority_queue),
                "avg_fee": sum(self.tx_fee.values()) / len(self.tx_fee) if self.tx_fee else 0,
                "total_fees": sum(self.tx_fee.values()),
                "oldest_tx": min([tx.timestamp for tx in self.transactions.values()]) if self.transactions else 0,
                "newest_tx": max([tx.timestamp for tx in self.transactions.values()]) if self.transactions else 0,
            }
    
    def __repr__(self) -> str:
        return f"Mempool(size={len(self.transactions)}, addresses={len(self.by_address)})"