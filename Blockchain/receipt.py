from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
import json
import hashlib
from datetime import datetime

@dataclass
class Log:
    """
    A log entry emitted by a smart contract during execution.
    Similar to Ethereum's event logs.
    """
    address: str  # Contract address that emitted the log
    topics: List[str]  # Indexed event parameters (for fast filtering)
    data: str  # Non-indexed event data
    block_number: int = 0
    transaction_hash: str = ""
    transaction_index: int = 0
    log_index: int = 0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "topics": self.topics,
            "data": self.data,
            "block_number": self.block_number,
            "transaction_hash": self.transaction_hash,
            "transaction_index": self.transaction_index,
            "log_index": self.log_index
        }


@dataclass
class TransactionReceipt:
    """
    A receipt for a transaction execution.
    Contains all information about what happened during execution.
    """
    
    # Core fields
    transaction_hash: str
    block_hash: str
    block_number: int
    transaction_index: int
    
    # Execution results
    status: bool  # True = success, False = failure
    gas_used: int
    cumulative_gas_used: int
    
    # Smart contract related
    contract_address: Optional[str] = None  # If a contract was deployed
    logs: List[Log] = field(default_factory=list)
    logs_bloom: str = ""  # Bloom filter for fast log searching
    
    # Output
    return_data: str = ""  # Return data from the transaction
    
    # Fee information
    effective_gas_price: float = 0.0

    # New fields for VM
    contract_address: Optional[str] = None  # If contract was deployed
    contract_result: Optional[str] = None  # Return data from VM
    contract_logs: List[Dict] = field(default_factory=list)  # Logs from VM
    gas_used: int = 0
    cumulative_gas_used: int = 0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "transaction_hash": self.transaction_hash,
            "block_hash": self.block_hash,
            "block_number": self.block_number,
            "transaction_index": self.transaction_index,
            "status": self.status,
            "gas_used": self.gas_used,
            "cumulative_gas_used": self.cumulative_gas_used,
            "contract_address": self.contract_address,
            "logs": [log.to_dict() for log in self.logs],
            "logs_bloom": self.logs_bloom,
            "return_data": self.return_data,
            "effective_gas_price": self.effective_gas_price,
            "contract_address": self.contract_address,
            "contract_result": self.contract_result,
            "contract_logs": self.contract_logs,
            "gas_used": self.gas_used,
            "cumulative_gas_used": self.cumulative_gas_used
        }
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
    
    def calculate_logs_bloom(self) -> str:
        """
        Calculate a Bloom filter from the logs for fast searching.
        """
        if not self.logs:
            return "0" * 512  # Empty bloom filter
        
        # In production, this would be a proper Bloom filter
        # For now, we create a simple hash of all logs
        combined = ""
        for log in self.logs:
            combined += log.address + "".join(log.topics) + log.data
        
        return hashlib.sha256(combined.encode()).hexdigest()
    
    def __repr__(self) -> str:
        status_str = "✅ SUCCESS" if self.status else "❌ FAILED"
        return (f"Receipt(tx={self.transaction_hash[:10]}..., "
                f"status={status_str}, "
                f"gas_used={self.gas_used}, "
                f"logs={len(self.logs)})")


class ReceiptStore:
    """
    Manages storage and retrieval of transaction receipts.
    """
    
    def __init__(self):
        self.receipts: Dict[str, TransactionReceipt] = {}  # tx_hash -> Receipt
        self.receipts_by_block: Dict[str, List[str]] = {}  # block_hash -> [tx_hashes]
        self.receipts_by_address: Dict[str, List[str]] = {}  # address -> [tx_hashes]
    
    def add_receipt(self, receipt: TransactionReceipt) -> None:
        """Add a receipt to the store."""
        self.receipts[receipt.transaction_hash] = receipt
        
        # Index by block
        if receipt.block_hash not in self.receipts_by_block:
            self.receipts_by_block[receipt.block_hash] = []
        self.receipts_by_block[receipt.block_hash].append(receipt.transaction_hash)
        
        # Index by contract address (if deployed)
        if receipt.contract_address:
            if receipt.contract_address not in self.receipts_by_address:
                self.receipts_by_address[receipt.contract_address] = []
            self.receipts_by_address[receipt.contract_address].append(receipt.transaction_hash)
        
        # Index by log addresses
        for log in receipt.logs:
            if log.address not in self.receipts_by_address:
                self.receipts_by_address[log.address] = []
            if receipt.transaction_hash not in self.receipts_by_address[log.address]:
                self.receipts_by_address[log.address].append(receipt.transaction_hash)
    
    def get_receipt(self, tx_hash: str) -> Optional[TransactionReceipt]:
        """Get a receipt by transaction hash."""
        return self.receipts.get(tx_hash)
    
    def get_receipts_by_block(self, block_hash: str) -> List[TransactionReceipt]:
        """Get all receipts for a block."""
        tx_hashes = self.receipts_by_block.get(block_hash, [])
        return [self.receipts[tx_hash] for tx_hash in tx_hashes if tx_hash in self.receipts]
    
    def get_receipts_by_address(self, address: str) -> List[TransactionReceipt]:
        """Get all receipts involving an address (as contract or log emitter)."""
        tx_hashes = self.receipts_by_address.get(address, [])
        return [self.receipts[tx_hash] for tx_hash in tx_hashes if tx_hash in self.receipts]
    
    def get_receipts_by_status(self, status: bool) -> List[TransactionReceipt]:
        """Get all receipts with a specific status."""
        return [r for r in self.receipts.values() if r.status == status]
    
    def clear(self) -> None:
        """Clear all receipts."""
        self.receipts.clear()
        self.receipts_by_block.clear()
        self.receipts_by_address.clear()
    
    def get_stats(self) -> Dict[str, Any]:
        """Get statistics about the receipt store."""
        if not self.receipts:
            return {"total": 0}
        
        success_count = sum(1 for r in self.receipts.values() if r.status)
        total_gas = sum(r.gas_used for r in self.receipts.values())
        
        return {
            "total": len(self.receipts),
            "successful": success_count,
            "failed": len(self.receipts) - success_count,
            "total_gas_used": total_gas,
            "average_gas": total_gas / len(self.receipts) if self.receipts else 0,
            "blocks": len(self.receipts_by_block),
            "unique_contracts": len(self.receipts_by_address)
        }