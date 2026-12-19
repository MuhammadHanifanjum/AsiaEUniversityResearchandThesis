import json
import time
from typing import Optional, Dict, Any, List, Tuple
from dataclasses import dataclass, field
from transaction import Transaction
from node import Node


@dataclass
class WalletConfig:
    """Configuration for the wallet."""
    name: str = "My Wallet"
    password: str = ""  # In production, use encryption
    data_dir: str = "./wallet_data"


class Wallet:
    """
    A wallet attached to a blockchain node.
    
    Responsibilities:
    1. Generate and manage keypairs
    2. Create and sign transactions
    3. Submit transactions to node's mempool
    4. Query node for balances and nonces
    5. Store keys securely (encrypted)
    6. Manage multiple accounts/addresses
    """
    
    def __init__(self, node: Node, config: Optional[WalletConfig] = None):
        """
        Attach wallet to a node.
        
        Args:
            node: The full node this wallet connects to
            config: Wallet configuration
        """
        self.node = node
        self.config = config or WalletConfig()
        
        # Key storage
        self.private_keys: Dict[str, str] = {}  # address -> private_key
        self.public_keys: Dict[str, str] = {}   # address -> public_key
        self.current_address: Optional[str] = None
        
        # Load existing wallet data
        self._load_wallet()
        
        # If no keys exist, create a new wallet
        if not self.public_keys:
            self.create_wallet()
    
    # ---------- KEY MANAGEMENT ----------
    
    def create_wallet(self, password: Optional[str] = None) -> str:
        """
        Create a new wallet with a fresh keypair.
        
        Returns:
            The new wallet address
        """
        # Generate keypair
        keys = Transaction.generate_keypair()
        private_key = keys["private_key"]
        public_key = keys["public_key"]
        
        # Store keys
        self.private_keys[public_key] = private_key
        self.public_keys[public_key] = public_key
        self.current_address = public_key
        
        # Save to disk
        self._save_wallet()
        
        print(f"✅ Wallet created!")
        print(f"   Address: {public_key[:20]}...")
        print(f"   Private Key: {private_key[:20]}... (KEEP SAFE!)")
        
        return public_key
    
    def import_private_key(self, private_key: str) -> str:
        """
        Import an existing private key (for recovery).
        
        Args:
            private_key: The private key in hex format
        
        Returns:
            The corresponding public address
        """
        # Derive public key from private key
        from ecdsa import SigningKey, SECP256k1
        signing_key = SigningKey.from_string(bytes.fromhex(private_key), curve=SECP256k1)
        verifying_key = signing_key.get_verifying_key()
        public_key = verifying_key.to_string().hex()
        
        # Store keys
        self.private_keys[public_key] = private_key
        self.public_keys[public_key] = public_key
        self.current_address = public_key
        
        # Save to disk
        self._save_wallet()
        
        print(f"✅ Private key imported!")
        print(f"   Address: {public_key[:20]}...")
        
        return public_key
    
    def switch_address(self, address: str) -> bool:
        """
        Switch to a different address in the wallet.
        
        Args:
            address: The address to switch to
        
        Returns:
            True if successful
        """
        if address in self.public_keys:
            self.current_address = address
            print(f"✅ Switched to address: {address[:20]}...")
            return True
        else:
            print(f"❌ Address not found in wallet")
            return False
    
    def get_addresses(self) -> List[str]:
        """Get all addresses in the wallet."""
        return list(self.public_keys.keys())
    
    # ---------- TRANSACTION CREATION ----------
    
    def create_transaction(
        self,
        to_address: str,
        amount: float,
        data: str = "",
        from_address: Optional[str] = None
    ) -> Optional[Transaction]:
        """
        Create and sign a transaction.
        
        Args:
            to_address: Recipient's public address
            amount: Amount to send
            data: Optional data/memo
            from_address: Sender's address (uses current if None)
        
        Returns:
            Signed transaction ready to submit
        """
        # Use current address if not specified
        if from_address is None:
            from_address = self.current_address
        
        if from_address is None:
            print("❌ No address selected! Use switch_address() or create_wallet()")
            return None
        
        # Check if we have the private key for this address
        if from_address not in self.private_keys:
            print(f"❌ Private key not found for address {from_address[:20]}...")
            return None
        
        # Get current nonce from the node
        nonce = self.node.get_nonce(from_address) + 1
        
        # Get balance to verify we have enough
        balance = self.node.get_balance(from_address)
        if balance < amount:
            print(f"❌ Insufficient balance: {balance} < {amount}")
            return None
        
        # Create the transaction
        tx = Transaction(
            sender=from_address,
            receiver=to_address,
            amount=amount,
            nonce=nonce,
            data=data
        )
        
        # Sign the transaction with the private key
        private_key = self.private_keys[from_address]
        tx.sign(private_key)
        
        print(f"✅ Transaction created!")
        print(f"   From: {from_address[:20]}...")
        print(f"   To: {to_address[:20]}...")
        print(f"   Amount: {amount}")
        print(f"   Nonce: {nonce}")
        print(f"   TX Hash: {tx.hash()[:20]}...")
        
        return tx
    
    def create_coinbase_transaction(self, address: Optional[str] = None) -> Optional[Transaction]:
        """
        Create a coinbase transaction (mining reward).
        This is a special transaction that the node needs.
        
        Args:
            address: Address to receive the mining reward
        
        Returns:
            Coinbase transaction
        """
        if address is None:
            address = self.current_address
        
        if address is None:
            print("❌ No address selected!")
            return None
        
        # Create coinbase transaction
        tx = Transaction(
            sender="0x0",  # Special: system generates new coins
            receiver=address,
            amount=self.node.blockchain.config.mining_reward,
            nonce=0
        )
        
        return tx
    
    # ---------- SUBMIT TO NODE ----------
    
    def submit_transaction(self, tx: Transaction) -> Tuple[bool, str]:
        """
        Submit a signed transaction to the attached node's mempool.
        
        Args:
            tx: The signed transaction
        
        Returns:
            (success, message)
        """
        print(f"📤 Submitting transaction to node...")
        success, message = self.node.submit_transaction(tx)
        
        if success:
            print(f"✅ Transaction submitted successfully!")
            print(f"   TX Hash: {tx.hash()[:20]}...")
            print(f"   Status: {message}")
        else:
            print(f"❌ Transaction rejected!")
            print(f"   Reason: {message}")
        
        return success, message
    
    def send_coins(
        self,
        to_address: str,
        amount: float,
        data: str = "",
        from_address: Optional[str] = None
    ) -> Tuple[bool, str, Optional[str]]:
        """
        Complete flow: Create, sign, and submit a transaction.
        
        Returns:
            (success, message, tx_hash)
        """
        # 1. Create transaction
        tx = self.create_transaction(to_address, amount, data, from_address)
        if tx is None:
            return False, "Failed to create transaction", None
        
        # 2. Submit to node
        success, message = self.submit_transaction(tx)
        
        if success:
            return True, message, tx.hash()
        else:
            return False, message, None
    
    # ---------- QUERY NODE ----------
    
    def get_balance(self, address: Optional[str] = None) -> float:
        """
        Get balance for an address.
        
        Args:
            address: The address to check (uses current if None)
        """
        if address is None:
            address = self.current_address
        
        if address is None:
            return 0.0
        
        return self.node.get_balance(address)
    
    def get_nonce(self, address: Optional[str] = None) -> int:
        """
        Get nonce for an address.
        
        Args:
            address: The address to check (uses current if None)
        """
        if address is None:
            address = self.current_address
        
        if address is None:
            return 0
        
        return self.node.get_nonce(address)
    
    def get_transaction_receipt(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        """Get receipt for a transaction."""
        return self.node.get_transaction_receipt(tx_hash)
    
    def get_transaction(self, tx_hash: str) -> Optional[Dict[str, Any]]:
        """Get transaction details."""
        return self.node.get_transaction(tx_hash)
    
    # ---------- WALLET PERSISTENCE ----------
    
    def _save_wallet(self) -> None:
        """Save wallet data to disk."""
        import os
        os.makedirs(self.config.data_dir, exist_ok=True)
        
        file_path = f"{self.config.data_dir}/wallet.json"
        
        data = {
            "name": self.config.name,
            "private_keys": self.private_keys,
            "public_keys": self.public_keys,
            "current_address": self.current_address,
            "created_at": time.time()
        }
        
        # In production, encrypt this file!
        with open(file_path, 'w') as f:
            json.dump(data, f, indent=2)
        
        # Set secure permissions (Unix only)
        try:
            os.chmod(file_path, 0o600)  # Read/write only for owner
        except:
            pass  # Windows doesn't support chmod
    
    def _load_wallet(self) -> None:
        """Load wallet data from disk."""
        import os
        file_path = f"{self.config.data_dir}/wallet.json"
        
        if not os.path.exists(file_path):
            return
        
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
            
            self.private_keys = data.get("private_keys", {})
            self.public_keys = data.get("public_keys", {})
            self.current_address = data.get("current_address")
            self.config.name = data.get("name", self.config.name)
            
            print(f"✅ Wallet loaded: {self.config.name}")
            print(f"   Addresses: {len(self.public_keys)}")
            
        except Exception as e:
            print(f"❌ Failed to load wallet: {e}")
    
    # ---------- DISPLAY ----------
    
    def show_info(self) -> None:
        """Display wallet information."""
        print("\n" + "=" * 50)
        print("WALLET INFORMATION")
        print("=" * 50)
        print(f"Name: {self.config.name}")
        print(f"Current Address: {self.current_address[:20]}..." if self.current_address else "No address")
        print(f"Total Addresses: {len(self.public_keys)}")
        print("-" * 50)
        
        for i, address in enumerate(self.public_keys.keys()):
            balance = self.get_balance(address)
            nonce = self.get_nonce(address)
            is_current = "← CURRENT" if address == self.current_address else ""
            print(f"{i+1}. {address[:20]}... Balance: {balance:.2f}, Nonce: {nonce} {is_current}")
        
        print("=" * 50)
    
    def __repr__(self) -> str:
        return f"Wallet(name={self.config.name}, addresses={len(self.public_keys)})"