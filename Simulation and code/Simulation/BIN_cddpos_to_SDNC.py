import json
import hashlib
import time
import socket
import threading
from datetime import datetime
from typing import List, Dict, Set, Tuple, Any, Optional

class NetworkPort:
    """Simulates a network port that receives blocks"""
    def __init__(self, port_number: int):
        self.port_number = port_number
        self.blocks_queue = []
        self.running = True
    
    def receive_block(self, block_data: Dict[str, Any]):
        """Receive a block on this port"""
        print(f"Port {self.port_number}: Received block {block_data.get('index', 'unknown')}")
        self.blocks_queue.append(block_data)
    
    def get_block(self) -> Optional[Dict[str, Any]]:
        """Get a block from the port if available"""
        if self.blocks_queue:
            return self.blocks_queue.pop(0)
        return None
    
    def close(self):
        """Close the port"""
        self.running = False

class Transaction:
    """Represents a transaction containing network device information"""
    def __init__(self, ip_address: str, mac_address: str, status: str, timestamp: float = None):
        self.ip_address = ip_address
        self.mac_address = mac_address
        self.status = status  # "normal", "downgraded", "malicious"
        self.timestamp = timestamp or time.time()
        self.tx_id = self.generate_id()
    
    def generate_id(self) -> str:
        """Generate a unique ID for this transaction"""
        data = f"{self.ip_address}{self.mac_address}{self.timestamp}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert transaction to dictionary"""
        return {
            'tx_id': self.tx_id,
            'ip_address': self.ip_address,
            'mac_address': self.mac_address,
            'status': self.status,
            'timestamp': self.timestamp,
            'datetime': datetime.fromtimestamp(self.timestamp).strftime('%Y-%m-%d %H:%M:%S')
        }
    
    def __str__(self):
        return f"Transaction {self.tx_id}: {self.ip_address} ({self.mac_address}) - {self.status}"

class Block:
    """Represents a block in the blockchain"""
    def __init__(self, index: int, previous_hash: str, timestamp: float = None):
        self.index = index
        self.previous_hash = previous_hash
        self.timestamp = timestamp or time.time()
        self.transactions: List[Transaction] = []
        self.hash = self.calculate_hash()
    
    def calculate_hash(self) -> str:
        """Calculate the hash of this block"""
        data = f"{self.index}{self.previous_hash}{self.timestamp}{len(self.transactions)}"
        return hashlib.sha256(data.encode()).hexdigest()
    
    def add_transaction(self, transaction: Transaction) -> bool:
        """Add a transaction to this block"""
        self.transactions.append(transaction)
        self.hash = self.calculate_hash()
        return True
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert block to dictionary"""
        return {
            'index': self.index,
            'previous_hash': self.previous_hash,
            'timestamp': self.timestamp,
            'datetime': datetime.fromtimestamp(self.timestamp).strftime('%Y-%m-%d %H:%M:%S'),
            'hash': self.hash,
            'transactions': [tx.to_dict() for tx in self.transactions]
        }
    
    def __str__(self):
        return f"Block {self.index} ({self.hash[:8]}...): {len(self.transactions)} transactions"

class CDDPoS:
    """Cybernetic Dual-Delegated Proof-of-Stake consensus mechanism"""
    def __init__(self, port: NetworkPort):
        self.port = port
        self.chain: List[Block] = []
        self.downgraded_nodes: Set[Tuple[str, str]] = set()  # Set of (IP, MAC) tuples
        self.create_genesis_block()
    
    def create_genesis_block(self):
        """Create the first block in the chain"""
        genesis_block = Block(0, "0", time.time())
        self.chain.append(genesis_block)
    
    def get_latest_block(self) -> Block:
        """Get the latest block in the chain"""
        return self.chain[-1]
    
    def process_blocks_from_port(self):
        """Continuously process blocks from the port"""
        print("CDDPoS started processing blocks from port...")
        while self.port.running:
            block_data = self.port.get_block()
            if block_data:
                self.process_block(block_data)
            time.sleep(1)  # Simulate processing time
    
    def process_block(self, block_data: Dict[str, Any]):
        """Process a block: extract IP and MAC, update downgraded nodes"""
        print(f"\nCDDPoS processing block {block_data.get('index', 'unknown')}")
        
        # Extract transactions from the block
        transactions_data = block_data.get('transactions', [])
        
        for tx_data in transactions_data:
            ip_address = tx_data.get('ip_address')
            mac_address = tx_data.get('mac_address')
            status = tx_data.get('status', 'normal')
            
            if ip_address and mac_address:
                print(f"Extracted: {ip_address} ({mac_address}) - Status: {status}")
                
                # Update downgraded nodes set
                if status == "downgraded":
                    self.downgraded_nodes.add((ip_address, mac_address))
                    print(f"Added to downgraded nodes: {ip_address} ({mac_address})")
                elif status == "normal" and (ip_address, mac_address) in self.downgraded_nodes:
                    self.downgraded_nodes.remove((ip_address, mac_address))
                    print(f"Removed from downgraded nodes: {ip_address} ({mac_address})")
    
    def get_downgraded_nodes(self) -> List[Dict[str, str]]:
        """Get the list of downgraded nodes"""
        return [{'ip_address': ip, 'mac_address': mac} for ip, mac in self.downgraded_nodes]
    
    def is_chain_valid(self) -> bool:
        """Check if the blockchain is valid"""
        for i in range(1, len(self.chain)):
            current_block = self.chain[i]
            previous_block = self.chain[i-1]
            
            # Check if the current block hash is correct
            if current_block.hash != current_block.calculate_hash():
                return False
            
            # Check if the previous hash matches
            if current_block.previous_hash != previous_block.hash:
                return False
        
        return True

class SDNCController:
    """Software-Defined Networking Controller"""
    def __init__(self):
        self.known_devices = {}
        self.network_policies = []
        self.downgraded_nodes = set()
    
    def receive_downgraded_nodes(self, nodes: List[Dict[str, str]]):
        """Receive downgraded nodes information from CDDPoS"""
        print("\nSDNC received downgraded nodes list:")
        
        # Update the downgraded nodes set
        new_downgraded_nodes = set()
        for node in nodes:
            ip = node.get('ip_address')
            mac = node.get('mac_address')
            if ip and mac:
                new_downgraded_nodes.add((ip, mac))
                print(f"  - {ip} ({mac})")
        
        self.downgraded_nodes = new_downgraded_nodes
        
        # Apply network policies to downgraded nodes
        self.apply_downgrade_policies()
    
    def apply_downgrade_policies(self):
        """Apply network policies to downgraded nodes"""
        print("\nApplying network policies to downgraded nodes:")
        
        for ip, mac in self.downgraded_nodes:
            policy = {
                'type': 'restricted',
                'bandwidth': 'limited',
                'access': 'controlled',
                'monitoring': 'enhanced'
            }
            
            # Store the policy
            policy_id = f"{ip}_{mac}_{int(time.time())}"
            policy['ip_address'] = ip
            policy['mac_address'] = mac
            policy['applied_at'] = time.time()
            
            self.network_policies.append(policy)
            print(f"Applied restricted policy to {ip} ({mac})")
    
    def show_downgraded_nodes(self):
        """Display all downgraded nodes"""
        print("\n=== SDNC Downgraded Nodes ===")
        if not self.downgraded_nodes:
            print("No downgraded nodes")
            return
            
        for ip, mac in self.downgraded_nodes:
            print(f"{ip} ({mac})")

class BlockchainToSDNCBridge:
    """Bridge between CDDPoS and SDNC"""
    def __init__(self, cdpos: CDDPoS, sdnc: SDNCController, update_interval: int = 5):
        self.cdpos = cdpos
        self.sdnc = sdnc
        self.update_interval = update_interval
        self.running = True
    
    def start(self):
        """Start the bridge to periodically send data to SDNC"""
        print("Starting CDDPoS to SDNC bridge...")
        while self.running:
            # Get downgraded nodes from CDDPoS
            downgraded_nodes = self.cdpos.get_downgraded_nodes()
            
            # Send to SDNC
            self.sdnc.receive_downgraded_nodes(downgraded_nodes)
            
            # Wait for next update
            time.sleep(self.update_interval)
    
    def stop(self):
        """Stop the bridge"""
        self.running = False

def create_sample_blocks(port: NetworkPort):
    """Create and send some sample blocks to the port for demonstration"""
    print("Generating sample blocks...")
    
    # Block 1 with some normal and downgraded nodes
    block1 = {
        'index': 1,
        'previous_hash': '0',
        'timestamp': time.time(),
        'transactions': [
            {'ip_address': '192.168.1.10', 'mac_address': '00:1A:2B:3C:4D:5E', 'status': 'normal'},
            {'ip_address': '192.168.1.20', 'mac_address': '00:1B:2C:3D:4E:5F', 'status': 'downgraded'},
            {'ip_address': '192.168.1.30', 'mac_address': '00:1C:2D:3E:4F:5A', 'status': 'normal'}
        ]
    }
    port.receive_block(block1)
    
    time.sleep(2)
    
    # Block 2 with more nodes and status changes
    block2 = {
        'index': 2,
        'previous_hash': block1['hash'] if 'hash' in block1 else 'abc123',
        'timestamp': time.time(),
        'transactions': [
            {'ip_address': '192.168.1.40', 'mac_address': '00:1D:2E:3F:4A:5B', 'status': 'downgraded'},
            {'ip_address': '192.168.1.20', 'mac_address': '00:1B:2C:3D:4E:5F', 'status': 'normal'},  # Now normal
            {'ip_address': '192.168.1.50', 'mac_address': '00:1E:2F:3A:4B:5C', 'status': 'downgraded'}
        ]
    }
    port.receive_block(block2)
    
    time.sleep(2)
    
    # Block 3 with more changes
    block3 = {
        'index': 3,
        'previous_hash': block2['hash'] if 'hash' in block2 else 'def456',
        'timestamp': time.time(),
        'transactions': [
            {'ip_address': '192.168.1.60', 'mac_address': '00:2A:3B:4C:5D:6E', 'status': 'downgraded'},
            {'ip_address': '192.168.1.50', 'mac_address': '00:1E:2F:3A:4B:5C', 'status': 'normal'},  # Now normal
            {'ip_address': '192.168.1.70', 'mac_address': '00:2B:3C:4D:5E:6F', 'status': 'downgraded'}
        ]
    }
    port.receive_block(block3)

def main():
    """Main simulation function"""
    print("=== CDDPoS to SDNC Integration with Downgraded Nodes ===\n")
    
    # Initialize the components
    port = NetworkPort(8080)
    cdpos = CDDPoS(port)
    sdnc = SDNCController()
    bridge = BlockchainToSDNCBridge(cdpos, sdnc)
    
    # Start CDDPoS processing in a separate thread
    cdpos_thread = threading.Thread(target=cdpos.process_blocks_from_port)
    cdpos_thread.daemon = True
    cdpos_thread.start()
    
    # Start the bridge in a separate thread
    bridge_thread = threading.Thread(target=bridge.start)
    bridge_thread.daemon = True
    bridge_thread.start()
    
    # Create and send sample blocks
    create_sample_blocks(port)
    
    # Give time for processing
    time.sleep(3)
    
    # Show the downgraded nodes known to SDNC
    sdnc.show_downgraded_nodes()
    
    # Keep the simulation running for a bit
    time.sleep(5)
    
    # Stop the components
    bridge.stop()
    port.close()
    
    print("\n=== Simulation Complete ===")

if __name__ == "__main__":
    main()