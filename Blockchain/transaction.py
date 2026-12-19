import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Optional, Any, Dict, List
from ecdsa import SigningKey, VerifyingKey, SECP256k1
from ecdsa.util import sigencode_der, sigdecode_der
import base58

@dataclass
class Transaction:
    """
    A fully-featured Transaction for a modern blockchain.
    Supports payments, smart contract calls, and signature verification.
    """
    
    # ---------- CORE FIELDS ----------
    sender: str                    # Public key (hex string) or "0x0" for coinbase (miner rewards)
    receiver: str                  # Public key (hex string) of recipient
    amount: float                  # Amount of cryptocurrency to send
    nonce: int                     # Incremental counter (prevents double-spending & replay attacks)
    
    # ---------- SMART CONTRACT / DATA ----------
    data: Optional[str] = None     # Optional: contract function call or memo (max 512 bytes in production)
    
    # ---------- METADATA ----------
    timestamp: float = field(default_factory=time.time)  # Unix timestamp
    chain_id: int = 1              # Prevents cross-chain replay attacks (1 = mainnet, 1337 = testnet)
    
    # ---------- CRYPTOGRAPHIC FIELDS ----------
    signature: Optional[str] = None  # Digital signature (hex string) - set after signing

    # New fields for smart contracts
    gas_limit: int = 100000  # Maximum gas for execution
    gas_price: float = 0.001  # Gas price
    contract_call: bool = False  # Is this a contract call?
    function_selector: Optional[str] = None  # Which function to call
    function_params: Optional[List[Any]] = None  # Function parameters
    
    def __post_init__(self):
        """Auto-validate basic fields when object is created."""
        if self.amount < 0:
            raise ValueError("Amount cannot be negative")
        if self.nonce < 0:
            raise ValueError("Nonce cannot be negative")
        if self.data and len(self.data) > 512:
            raise ValueError("Data field exceeds 512 bytes")
        if self.sender == "0x0" and self.amount < 0:
            raise ValueError("Coinbase transaction cannot have negative amount")
    
    # ---------- SERIALIZATION (Critical for Hashing) ----------
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert transaction to a dictionary.
        NOTE: Excludes signature because you sign the data, not the signature itself.
        """
        return {
            "sender": self.sender,
            "receiver": self.receiver,
            "amount": self.amount,
            "nonce": self.nonce,
            "data": self.data,
            "timestamp": self.timestamp,
            "chain_id": self.chain_id
        }
    
    def to_bytes(self) -> bytes:
        """
        Convert the transaction to a deterministic byte array.
        This is what gets hashed and signed.
        """
        # Sort keys to ensure deterministic serialization across all nodes
        json_string = json.dumps(self.to_dict(), sort_keys=True, separators=(',', ':'))
        return json_string.encode('utf-8')
    
    def hash(self) -> str:
        """Calculate the SHA-256 hash of the transaction (used as TxID)."""
        return hashlib.sha256(self.to_bytes()).hexdigest()
    
    # ---------- DIGITAL SIGNATURES ----------
    def sign(self, private_key_hex: str) -> 'Transaction':
        """
        Sign the transaction using the sender's private key.
        Returns the transaction object with the signature attached.
        """
        if self.sender == "0x0":
            # Coinbase transactions (miner rewards) don't need signatures
            return self
        
        # Convert hex private key to a SigningKey object
        private_key_bytes = bytes.fromhex(private_key_hex)
        signing_key = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
        
        # Sign the transaction bytes
        signature_bytes = signing_key.sign(
            self.to_bytes(),
            hashfunc=hashlib.sha256,
            sigencode=sigencode_der
        )
        
        # Store signature as hex string
        self.signature = signature_bytes.hex()
        return self
    
    def verify_signature(self) -> bool:
        """
        Verify the digital signature against the sender's public key.
        This is the MOST IMPORTANT security check in the entire blockchain.
        """
        # Coinbase transactions (miner rewards) don't have signatures
        if self.sender == "0x0":
            return True
        
        if not self.signature:
            return False
        
        try:
            # Convert sender's public key from hex to a VerifyingKey object
            public_key_bytes = bytes.fromhex(self.sender)
            verifying_key = VerifyingKey.from_string(public_key_bytes, curve=SECP256k1)
            
            # Verify the signature against the transaction bytes
            return verifying_key.verify(
                bytes.fromhex(self.signature),
                self.to_bytes(),
                hashfunc=hashlib.sha256,
                sigdecode=sigdecode_der
            )
        except Exception as e:
            # Any error (malformed key, invalid signature) = verification fails
            print(f"Signature verification error: {e}")
            return False
    
    # ---------- KEY GENERATION (Helper for testing) ----------
    @staticmethod
    def generate_keypair() -> Dict[str, str]:
        """
        Generate a new ECDSA keypair (Private + Public).
        This is the equivalent of creating a new wallet.
        """
        private_key = SigningKey.generate(curve=SECP256k1)
        public_key = private_key.get_verifying_key()
        
        return {
            "private_key": private_key.to_string().hex(),
            "public_key": public_key.to_string().hex()
        }
    
    # ---------- HUMAN READABLE ----------
    def __repr__(self) -> str:
        return (f"Transaction(sender={self.sender[:10]}..., "
                f"receiver={self.receiver[:10]}..., "
                f"amount={self.amount}, nonce={self.nonce}, "
                f"txid={self.hash()[:10]}...)")

    def is_contract_deployment(self) -> bool:
        """Check if this is a contract deployment."""
        return self.receiver == "0x0" and self.data and self.data.startswith("0x")
    
    def is_contract_call(self) -> bool:
        """Check if this is a contract call."""
        return self.receiver != "0x0" and self.data and len(self.data) > 4
    
    def get_function_signature(self) -> str:
        """Extract function signature from data."""
        if self.data and len(self.data) >= 10:
            return self.data[:10]  # First 4 bytes (8 hex chars)
        return ""