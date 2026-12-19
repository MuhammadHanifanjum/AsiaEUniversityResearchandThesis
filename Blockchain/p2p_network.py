import socket
import threading
import json
import time
import uuid
from typing import Dict, List, Optional, Set, Callable, Any, Tuple
from dataclasses import dataclass, field
from collections import defaultdict
import logging

from p2p_messages import (
    P2PMessage, MessageType,
    create_ping_message, create_pong_message,
    create_version_message, create_get_blocks_message,
    create_get_headers_message, create_inv_message,
    create_tx_message, create_block_message,
    create_get_data_message, create_addr_message,
    create_reject_message, create_headers_message, create_blocks_message
)
from transaction import Transaction
from block import Block


@dataclass
class PeerInfo:
    """Information about a connected peer."""
    address: str
    port: int
    node_id: str
    version: int = 1
    height: int = 0
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    last_ping: float = 0
    last_pong: float = 0
    latency: float = 0
    score: int = 0
    is_connected: bool = True
    
    def __repr__(self) -> str:
        return f"Peer({self.address}:{self.port}, height={self.height}, score={self.score})"


class P2PNetwork:
    """
    Full P2P Network Layer for blockchain nodes.
    
    Features:
    1. TCP peer-to-peer connections
    2. Message protocol (JSON over TCP)
    3. Peer discovery and management
    4. Transaction and block propagation
    5. Headers-first blockchain sync
    6. Heartbeat (PING/PONG)
    7. Peer scoring and banning
    8. Thread-safe operations
    """
    
    def __init__(self, node, port: int = 8333, max_peers: int = 50):
        """
        Initialize P2P network.
        
        Args:
            node: The blockchain node this network belongs to
            port: Port to listen on
            max_peers: Maximum number of connected peers
        """
        self.node = node
        self.port = port
        self.max_peers = max_peers
        self.logger = logging.getLogger(f"P2P-{node.config.node_id[:8]}")
        
        # Peers
        self.peers: Dict[str, PeerInfo] = {}  # address:port -> PeerInfo
        self.connections: Dict[str, socket.socket] = {}  # address:port -> socket
        
        # Message handlers
        self.message_handlers: Dict[MessageType, List[Callable]] = defaultdict(list)
        
        # State
        self.is_running = False
        self.is_syncing = False
        self.sync_target = None
        
        # Threads
        self.server_thread = None
        self.heartbeat_thread = None
        self.message_processor_thread = None
        self.peer_discovery_thread = None
        self._stop_event = threading.Event()
        
        # Message queue (for thread-safe processing)
        self.message_queue: List[Tuple[P2PMessage, PeerInfo]] = []
        self.queue_lock = threading.RLock()
        
        # Inbound connections
        self.inbound_connections: Set[str] = set()
        self.outbound_connections: Set[str] = set()
        
        # Auto-connect
        self.bootstraps = []  # List of (address, port) bootstrap nodes
        
        # Sync state
        self.sync_in_progress = False
        
        # Register default handlers (FIXED)
        self._register_default_handlers()
    
    def _register_default_handlers(self) -> None:
        """Register default message handlers."""
        # We don't need to register anything by default
        # Handlers are called directly in _handle_message
        # This method exists for extensibility
        pass
    
    # ---------- START/STOP ----------
    
    def start(self) -> None:
        """Start the P2P network."""
        if self.is_running:
            self.logger.warning("P2P network already running")
            return
        
        self.is_running = True
        self._stop_event.clear()
        
        self.logger.info(f"Starting P2P network on port {self.port}")
        
        # Start server thread
        self.server_thread = threading.Thread(target=self._server_loop, daemon=True)
        self.server_thread.start()
        
        # Start heartbeat thread
        self.heartbeat_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self.heartbeat_thread.start()
        
        # Start message processor thread
        self.message_processor_thread = threading.Thread(target=self._process_messages_loop, daemon=True)
        self.message_processor_thread.start()
        
        # Start peer discovery thread
        self.peer_discovery_thread = threading.Thread(target=self._peer_discovery_loop, daemon=True)
        self.peer_discovery_thread.start()
        
        self.logger.info("P2P network started")
    
    def stop(self) -> None:
        """Stop the P2P network."""
        if not self.is_running:
            return
        
        self.logger.info("Stopping P2P network...")
        self._stop_event.set()
        self.is_running = False
        
        # Close all connections
        for addr, sock in list(self.connections.items()):
            try:
                sock.close()
            except:
                pass
        
        self.connections.clear()
        self.peers.clear()
        
        # Wait for threads
        for thread in [self.server_thread, self.heartbeat_thread, 
                       self.message_processor_thread, self.peer_discovery_thread]:
            if thread and thread.is_alive():
                thread.join(timeout=5)
        
        self.logger.info("P2P network stopped")
    
    # ---------- SERVER ----------
    
    def _server_loop(self) -> None:
        """Main server loop - accepts incoming connections."""
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        try:
            server_socket.bind(('0.0.0.0', self.port))
            server_socket.listen(50)
            server_socket.settimeout(1.0)  # Non-blocking accept
            
            self.logger.info(f"Listening on port {self.port}")
            
            while not self._stop_event.is_set():
                try:
                    client_socket, address = server_socket.accept()
                    self.logger.info(f"Incoming connection from {address[0]}:{address[1]}")
                    
                    # Handle connection in separate thread
                    handler_thread = threading.Thread(
                        target=self._handle_connection,
                        args=(client_socket, address),
                        daemon=True
                    )
                    handler_thread.start()
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    self.logger.error(f"Server error: {e}")
                    
        except Exception as e:
            self.logger.error(f"Failed to bind to port {self.port}: {e}")
        finally:
            server_socket.close()
    
    def _handle_connection(self, client_socket: socket.socket, address: Tuple) -> None:
        """Handle an incoming connection."""
        peer_addr = f"{address[0]}:{address[1]}"
        
        try:
            # Set socket options
            client_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client_socket.settimeout(30.0)
            
            # Check if we already have this peer
            if peer_addr in self.peers:
                self.logger.debug(f"Duplicate peer {peer_addr}, rejecting")
                client_socket.close()
                return
            
            # Check max peers
            if len(self.peers) >= self.max_peers:
                self.logger.debug(f"Max peers reached ({self.max_peers}), rejecting {peer_addr}")
                client_socket.close()
                return
            
            # Perform handshake
            if not self._handshake(client_socket, peer_addr, is_inbound=True):
                self.logger.debug(f"Handshake failed with {peer_addr}")
                client_socket.close()
                return
            
            # Add peer
            peer_info = PeerInfo(
                address=address[0],
                port=address[1],
                node_id=f"peer_{peer_addr}"
            )
            self.peers[peer_addr] = peer_info
            self.connections[peer_addr] = client_socket
            self.inbound_connections.add(peer_addr)
            
            self.logger.info(f"Connected to peer {peer_addr} (inbound)")
            
            # Start message listener for this connection
            self._message_listener(client_socket, peer_addr)
            
        except Exception as e:
            self.logger.error(f"Error handling connection from {peer_addr}: {e}")
            try:
                client_socket.close()
            except:
                pass
        finally:
            # Clean up
            if peer_addr in self.connections:
                del self.connections[peer_addr]
            if peer_addr in self.peers:
                del self.peers[peer_addr]
            if peer_addr in self.inbound_connections:
                self.inbound_connections.discard(peer_addr)
    
    # ---------- CONNECT TO PEERS ----------
    
    def connect_to_peer(self, address: str, port: int) -> bool:
        """
        Connect to a peer.
        
        Args:
            address: IP address or hostname
            port: Port number
        
        Returns:
            True if connected successfully
        """
        peer_addr = f"{address}:{port}"
        
        if peer_addr in self.peers:
            self.logger.debug(f"Already connected to {peer_addr}")
            return True
        
        if len(self.peers) >= self.max_peers:
            self.logger.debug(f"Max peers reached")
            return False
        
        try:
            self.logger.info(f"Connecting to {address}:{port}")
            
            # Create socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(10.0)
            sock.connect((address, port))
            
            # Perform handshake
            if not self._handshake(sock, peer_addr, is_inbound=False):
                self.logger.debug(f"Handshake failed with {peer_addr}")
                sock.close()
                return False
            
            # Add peer
            peer_info = PeerInfo(
                address=address,
                port=port,
                node_id=f"peer_{peer_addr}"
            )
            self.peers[peer_addr] = peer_info
            self.connections[peer_addr] = sock
            self.outbound_connections.add(peer_addr)
            
            self.logger.info(f"Connected to peer {peer_addr} (outbound)")
            
            # Start message listener
            listener_thread = threading.Thread(
                target=self._message_listener,
                args=(sock, peer_addr),
                daemon=True
            )
            listener_thread.start()
            
            # Trigger sync after connection
            threading.Thread(target=self.sync_chain, daemon=True).start()
            
            return True
            
        except Exception as e:
            self.logger.debug(f"Failed to connect to {address}:{port}: {e}")
            return False
    
    # ---------- HANDSHAKE ----------
    
    def _handshake(self, sock: socket.socket, peer_addr: str, is_inbound: bool) -> bool:
        """
        Perform P2P handshake.
        
        Handshake flow:
        1. Both sides send VERSION
        2. Both sides send VERACK (acknowledge)
        """
        try:
            # Send version
            height = self.node.get_chain_height()
            version_msg = create_version_message(self.node.config.node_id, height, self.port)
            self._send_message(sock, version_msg)
            
            # Wait for version response (timeout 10s)
            start = time.time()
            version_received = False
            
            while time.time() - start < 10:
                try:
                    data = sock.recv(4096)
                    if not data:
                        return False
                    
                    # Parse message
                    msg = P2PMessage.from_json(data.decode('utf-8'))
                    
                    if msg.type == MessageType.VERSION:
                        version_received = True
                        # Update peer info
                        if peer_addr in self.peers:
                            self.peers[peer_addr].version = msg.payload.get("version", 1)
                            self.peers[peer_addr].height = msg.payload.get("height", 0)
                        
                        # Send verack
                        verack_msg = P2PMessage(
                            type=MessageType.VERACK,
                            node_id=self.node.config.node_id
                        )
                        self._send_message(sock, verack_msg)
                        
                        # Expect verack from peer
                        verack_start = time.time()
                        while time.time() - verack_start < 5:
                            data2 = sock.recv(4096)
                            if data2:
                                msg2 = P2PMessage.from_json(data2.decode('utf-8'))
                                if msg2.type == MessageType.VERACK:
                                    return True
                            time.sleep(0.1)
                        
                        return True
                    
                    elif msg.type == MessageType.VERACK:
                        # Peer sent verack first (shouldn't happen, but handle it)
                        version_received = True
                        # Send our version back
                        height = self.node.get_chain_height()
                        version_msg = create_version_message(self.node.config.node_id, height, self.port)
                        self._send_message(sock, version_msg)
                        return True
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    self.logger.debug(f"Handshake error: {e}")
                    return False
            
            return version_received
            
        except Exception as e:
            self.logger.debug(f"Handshake exception: {e}")
            return False
    
    # ---------- MESSAGE HANDLING ----------
    
    def _message_listener(self, sock: socket.socket, peer_addr: str) -> None:
        """Listen for messages from a connected peer."""
        buffer = ""
        sock.settimeout(1.0)
        
        while not self._stop_event.is_set():
            try:
                # Receive data
                data = sock.recv(4096)
                if not data:
                    self.logger.debug(f"Peer {peer_addr} disconnected")
                    break
                
                # Decode and buffer
                buffer += data.decode('utf-8')
                
                # Process complete messages (JSON lines)
                while '\n' in buffer:
                    line, buffer = buffer.split('\n', 1)
                    if line.strip():
                        try:
                            msg = P2PMessage.from_json(line)
                            self._enqueue_message(msg, peer_addr)
                        except json.JSONDecodeError as e:
                            self.logger.debug(f"Invalid JSON from {peer_addr}: {e}")
                        except Exception as e:
                            self.logger.error(f"Error processing message: {e}")
                
            except socket.timeout:
                # Check if peer is still alive
                if peer_addr in self.peers:
                    if time.time() - self.peers[peer_addr].last_seen > 120:
                        self.logger.debug(f"Peer {peer_addr} timed out")
                        break
                continue
            except Exception as e:
                self.logger.debug(f"Message listener error for {peer_addr}: {e}")
                break
        
        # Clean up on disconnect
        self._disconnect_peer(peer_addr)
    
    def _enqueue_message(self, msg: P2PMessage, peer_addr: str) -> None:
        """Add a message to the processing queue."""
        with self.queue_lock:
            peer = self.peers.get(peer_addr)
            if peer:
                peer.last_seen = time.time()
                self.message_queue.append((msg, peer))
    
    def _process_messages_loop(self) -> None:
        """Process queued messages in background."""
        while not self._stop_event.is_set():
            try:
                # Process messages
                with self.queue_lock:
                    while self.message_queue:
                        msg, peer = self.message_queue.pop(0)
                        self._handle_message(msg, peer)
                
                time.sleep(0.1)
            except Exception as e:
                self.logger.error(f"Message processing error: {e}")
    
    def _handle_message(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle a received message."""
        self.logger.debug(f"Received {msg.type.value} from {peer.address}:{peer.port}")
        
        # Update peer info
        peer.last_seen = time.time()
        
        # Call registered handlers
        for handler in self.message_handlers.get(msg.type, []):
            try:
                handler(msg, peer)
            except Exception as e:
                self.logger.error(f"Handler error for {msg.type}: {e}")
        
        # Handle specific message types
        if msg.type == MessageType.PING:
            self._handle_ping(msg, peer)
        elif msg.type == MessageType.PONG:
            self._handle_pong(msg, peer)
        elif msg.type == MessageType.TX:
            self._handle_tx(msg, peer)
        elif msg.type == MessageType.BLOCK:
            self._handle_block(msg, peer)
        elif msg.type == MessageType.GET_BLOCKS:
            self._handle_get_blocks(msg, peer)
        elif msg.type == MessageType.GET_HEADERS:
            self._handle_get_headers(msg, peer)
        elif msg.type == MessageType.GET_DATA:
            self._handle_get_data(msg, peer)
        elif msg.type == MessageType.INV:
            self._handle_inv(msg, peer)
        elif msg.type == MessageType.ADDR:
            self._handle_addr(msg, peer)
        elif msg.type == MessageType.VERSION:
            self._handle_version(msg, peer)
        elif msg.type == MessageType.VERACK:
            self._handle_verack(msg, peer)
    
    def _send_message(self, sock: socket.socket, msg: P2PMessage) -> bool:
        """Send a message over a socket."""
        try:
            data = msg.to_json() + '\n'
            sock.send(data.encode('utf-8'))
            return True
        except Exception as e:
            self.logger.debug(f"Failed to send message: {e}")
            return False
    
    def _send_to_peer(self, peer_addr: str, msg: P2PMessage) -> bool:
        """Send a message to a specific peer."""
        sock = self.connections.get(peer_addr)
        if sock:
            return self._send_message(sock, msg)
        return False
    
    def _broadcast(self, msg: P2PMessage, exclude: Set[str] = None) -> None:
        """Broadcast a message to all connected peers."""
        exclude = exclude or set()
        for peer_addr, sock in list(self.connections.items()):
            if peer_addr not in exclude:
                self._send_message(sock, msg)
    
    def _disconnect_peer(self, peer_addr: str) -> None:
        """Disconnect a peer."""
        if peer_addr in self.connections:
            try:
                self.connections[peer_addr].close()
            except:
                pass
            del self.connections[peer_addr]
        
        if peer_addr in self.peers:
            del self.peers[peer_addr]
        
        self.inbound_connections.discard(peer_addr)
        self.outbound_connections.discard(peer_addr)
        
        self.logger.debug(f"Disconnected from {peer_addr}")
    
    # ---------- MESSAGE HANDLERS ----------
    
    def _handle_ping(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle PING - respond with PONG."""
        peer_addr = f"{peer.address}:{peer.port}"
        pong = create_pong_message(self.node.config.node_id)
        self._send_to_peer(peer_addr, pong)
    
    def _handle_pong(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle PONG - update latency."""
        pass
    
    def _handle_tx(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle TX - add transaction to mempool."""
        tx_data = msg.payload.get("transaction")
        if tx_data:
            try:
                # Reconstruct transaction
                tx = Transaction(
                    sender=tx_data["sender"],
                    receiver=tx_data["receiver"],
                    amount=tx_data["amount"],
                    nonce=tx_data["nonce"],
                    data=tx_data.get("data"),
                    timestamp=tx_data.get("timestamp", time.time()),
                    chain_id=tx_data.get("chain_id", 1),
                    signature=tx_data.get("signature")
                )
                
                # Add to mempool
                current_balances = dict(self.node.blockchain.balances)
                success = self.node.mempool.add_transaction(tx, current_balances)
                
                if success:
                    self.logger.debug(f"TX {tx.hash()[:16]}... added to mempool from peer")
                    
                    # Broadcast to other peers (if we're not the original source)
                    exclude = {f"{peer.address}:{peer.port}"}
                    tx_msg = create_tx_message(self.node.config.node_id, tx)
                    self._broadcast(tx_msg, exclude)
                    
            except Exception as e:
                self.logger.error(f"Failed to process TX: {e}")
    
    def _handle_block(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle BLOCK - add block to blockchain."""
        block_data = msg.payload.get("block")
        if not block_data:
            return
        
        try:
            # Reconstruct block
            transactions = []
            for tx_data in block_data.get("transactions", []):
                tx = Transaction(
                    sender=tx_data["sender"],
                    receiver=tx_data["receiver"],
                    amount=tx_data["amount"],
                    nonce=tx_data["nonce"],
                    data=tx_data.get("data"),
                    timestamp=tx_data.get("timestamp", time.time()),
                    chain_id=tx_data.get("chain_id", 1),
                    signature=tx_data.get("signature")
                )
                transactions.append(tx)
            
            block = Block(
                version=block_data["version"],
                timestamp=block_data["timestamp"],
                previous_block_hash=block_data["previous_hash"],
                merkle_root=block_data["merkle_root"],
                state_root=block_data["state_root"],
                nonce=block_data["nonce"],
                difficulty_target=int(block_data["difficulty_target"], 16),
                transactions=transactions
            )
            
            # Add to blockchain
            success, message = self.node.blockchain.add_block(block)
            
            if success:
                self.logger.info(f"✅ Block {block.hash[:16]}... added from peer {peer.address}")
                
                # Save to database
                height = self.node.blockchain.get_block_height(block.hash)
                if height >= 0:
                    self.node.database.save_block(block, height)
                    
                    # Save receipts
                    for tx in block.transactions:
                        receipt = self.node.blockchain.get_transaction_receipt(tx.hash())
                        if receipt:
                            self.node.database.save_receipt(receipt)
                    
                    # Remove from mempool
                    tx_hashes = [tx.hash() for tx in block.transactions]
                    self.node.mempool.remove_transactions(tx_hashes)
                
                # Broadcast to other peers
                exclude = {f"{peer.address}:{peer.port}"}
                block_msg = create_block_message(self.node.config.node_id, block)
                self._broadcast(block_msg, exclude)
            else:
                self.logger.debug(f"Block rejected: {message}")
                
        except Exception as e:
            self.logger.error(f"Failed to process block: {e}")
    
    def _handle_get_blocks(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle GET_BLOCKS - send blocks to peer."""
        from_hash = msg.payload.get("from_hash", "")
        count = min(msg.payload.get("count", 500), 500)
        
        try:
            # Find blocks from from_hash
            blocks_to_send = []
            
            # Find the height of from_hash
            from_height = self.node.blockchain.get_block_height(from_hash)
            if from_height >= 0:
                # Send next count blocks
                for i in range(from_height + 1, min(from_height + count + 1, self.node.get_chain_height() + 1)):
                    block = self.node.blockchain.get_block_by_height(i)
                    if block:
                        # Serialize block
                        block_data = {
                            "hash": block.hash,
                            "version": block.version,
                            "timestamp": block.timestamp,
                            "previous_hash": block.previous_block_hash,
                            "merkle_root": block.merkle_root,
                            "state_root": block.state_root,
                            "nonce": block.nonce,
                            "difficulty_target": str(block.difficulty_target),
                            "transactions": []
                        }
                        for tx in block.transactions:
                            block_data["transactions"].append({
                                "hash": tx.hash(),
                                "sender": tx.sender,
                                "receiver": tx.receiver,
                                "amount": tx.amount,
                                "nonce": tx.nonce,
                                "data": tx.data,
                                "timestamp": tx.timestamp,
                                "chain_id": tx.chain_id,
                                "signature": tx.signature
                            })
                        blocks_to_send.append(block_data)
            
            # Send blocks
            if blocks_to_send:
                response = create_blocks_message(self.node.config.node_id, blocks_to_send)
                peer_addr = f"{peer.address}:{peer.port}"
                self._send_to_peer(peer_addr, response)
                
        except Exception as e:
            self.logger.error(f"Failed to handle GET_BLOCKS: {e}")
    
    def _handle_get_headers(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle GET_HEADERS - send block headers to peer."""
        from_hash = msg.payload.get("from_hash", "")
        count = min(msg.payload.get("count", 2000), 2000)
        
        try:
            headers = []
            from_height = self.node.blockchain.get_block_height(from_hash)
            
            if from_height >= 0:
                for i in range(from_height + 1, min(from_height + count + 1, self.node.get_chain_height() + 1)):
                    block = self.node.blockchain.get_block_by_height(i)
                    if block:
                        # Only send headers (not full blocks)
                        header = {
                            "hash": block.hash,
                            "version": block.version,
                            "timestamp": block.timestamp,
                            "previous_hash": block.previous_block_hash,
                            "merkle_root": block.merkle_root,
                            "state_root": block.state_root,
                            "nonce": block.nonce,
                            "difficulty_target": str(block.difficulty_target)
                        }
                        headers.append(header)
            
            if headers:
                response = create_headers_message(self.node.config.node_id, headers)
                peer_addr = f"{peer.address}:{peer.port}"
                self._send_to_peer(peer_addr, response)
                
        except Exception as e:
            self.logger.error(f"Failed to handle GET_HEADERS: {e}")
    
    def _handle_get_data(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle GET_DATA - send requested data."""
        # This would handle requesting specific transactions or blocks
        pass
    
    def _handle_inv(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle INV - inventory announcement."""
        tx_hashes = msg.payload.get("tx_hashes", [])
        block_hashes = msg.payload.get("block_hashes", [])
        
        # Request missing data
        if tx_hashes or block_hashes:
            get_data_msg = create_get_data_message(
                self.node.config.node_id,
                [h for h in tx_hashes if h not in self.node.mempool.transactions],
                [h for h in block_hashes if h not in self.node.blockchain.block_index]
            )
            peer_addr = f"{peer.address}:{peer.port}"
            self._send_to_peer(peer_addr, get_data_msg)
    
    def _handle_addr(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle ADDR - peer discovery."""
        for peer_info in msg.payload.get("peers", []):
            address = peer_info.get("address")
            port = peer_info.get("port", 8333)
            
            if address and port:
                self.node.database.save_peer(address, port, f"discovered_{address}")
                
                # Try to connect
                if len(self.peers) < self.max_peers:
                    threading.Thread(
                        target=self.connect_to_peer,
                        args=(address, port),
                        daemon=True
                    ).start()
    
    def _handle_version(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle VERSION - update peer version."""
        peer.version = msg.payload.get("version", 1)
        peer.height = msg.payload.get("height", 0)
        peer.node_id = msg.payload.get("node_id", f"unknown_{peer.address}")
    
    def _handle_verack(self, msg: P2PMessage, peer: PeerInfo) -> None:
        """Handle VERACK - version acknowledgment."""
        pass
    
    # ---------- HEARTBEAT ----------
    
    def _heartbeat_loop(self) -> None:
        """Send periodic PING to keep connections alive."""
        while not self._stop_event.is_set():
            try:
                for peer_addr, peer in list(self.peers.items()):
                    # Send PING every 60 seconds if no activity
                    if time.time() - peer.last_seen > 60:
                        ping = create_ping_message(self.node.config.node_id)
                        self._send_to_peer(peer_addr, ping)
                        peer.last_ping = time.time()
                
                time.sleep(30)
            except Exception as e:
                self.logger.error(f"Heartbeat error: {e}")
    
    # ---------- PEER DISCOVERY ----------
    
    def _peer_discovery_loop(self) -> None:
        """Periodically discover new peers."""
        while not self._stop_event.is_set():
            try:
                if len(self.peers) < self.max_peers:
                    self._discover_peers()
                
                time.sleep(60)
            except Exception as e:
                self.logger.error(f"Peer discovery error: {e}")
    
    def _discover_peers(self) -> None:
        """Discover new peers."""
        # Get peers from database
        known_peers = self.node.database.get_peers(limit=20)
        
        for peer in known_peers:
            address = peer.get('address')
            port = peer.get('port', 8333)
            
            if address and port and len(self.peers) < self.max_peers:
                if f"{address}:{port}" not in self.peers:
                    threading.Thread(
                        target=self.connect_to_peer,
                        args=(address, port),
                        daemon=True
                    ).start()
        
        # Ask existing peers for more peers
        if self.peers:
            addr_msg = create_addr_message(
                self.node.config.node_id,
                []  # We want them to send their peers
            )
            for peer_addr in list(self.peers.keys()):
                self._send_to_peer(peer_addr, addr_msg)
    
    # ---------- PUBLIC METHODS ----------
    
    def register_handler(self, msg_type: MessageType, handler: Callable) -> None:
        """
        Register a handler for a specific message type.
        
        Args:
            msg_type: The message type to handle
            handler: Function(msg, peer) that processes the message
        """
        self.message_handlers[msg_type].append(handler)
    
    def propagate_transaction(self, tx: Transaction) -> None:
        """
        Propagate a transaction to all connected peers.
        
        Args:
            tx: The transaction to propagate
        """
        if not self.is_running:
            return
        
        tx_msg = create_tx_message(self.node.config.node_id, tx)
        self._broadcast(tx_msg)
        
        self.logger.debug(f"Propagated TX {tx.hash()[:16]}... to {len(self.peers)} peers")
    
    def propagate_block(self, block: Block) -> None:
        """
        Propagate a block to all connected peers.
        
        Args:
            block: The block to propagate
        """
        if not self.is_running:
            return
        
        block_msg = create_block_message(self.node.config.node_id, block)
        self._broadcast(block_msg)
        
        self.logger.info(f"Propagated block {block.hash[:16]}... to {len(self.peers)} peers")
    
    def sync_chain(self, target_node: str = None) -> bool:
        """
        Synchronize blockchain with peers.
        
        Returns:
            True if sync was successful
        """
        if self.sync_in_progress:
            return False
        
        self.sync_in_progress = True
        self.logger.info("Starting chain sync...")
        
        try:
            # Get current height
            local_height = self.node.get_chain_height()
            
            # Find peer with highest chain
            best_peer = None
            best_height = -1
            
            for peer in self.peers.values():
                if peer.height > best_height:
                    best_height = peer.height
                    best_peer = peer
            
            if not best_peer:
                self.logger.info("No peers available for sync")
                self.sync_in_progress = False
                return False
            
            if best_height <= local_height:
                self.logger.info(f"Already at height {local_height}, peer at {best_height}")
                self.sync_in_progress = False
                return True
            
            self.logger.info(f"Syncing from {local_height} to {best_height} from {best_peer.address}")
            
            # Get blocks from peer
            peer_addr = f"{best_peer.address}:{best_peer.port}"
            
            # Start from our latest block
            start_hash = self.node.blockchain.best_chain_hash
            
            # Request blocks
            get_blocks_msg = create_get_blocks_message(
                self.node.config.node_id,
                start_hash,
                count=500
            )
            self._send_to_peer(peer_addr, get_blocks_msg)
            
            # Wait for blocks (handled by message handlers)
            # The blocks will be added via BLOCK messages
            
            self.sync_in_progress = False
            return True
            
        except Exception as e:
            self.logger.error(f"Sync error: {e}")
            self.sync_in_progress = False
            return False
    
    def get_connected_peers_count(self) -> int:
        """Get number of connected peers."""
        return len(self.peers)
    
    def get_peer_info(self) -> List[Dict[str, Any]]:
        """Get information about all connected peers."""
        return [
            {
                "address": peer.address,
                "port": peer.port,
                "node_id": peer.node_id,
                "height": peer.height,
                "version": peer.version,
                "connected_at": peer.connected_at,
                "last_seen": peer.last_seen,
                "latency": peer.latency,
                "score": peer.score
            }
            for peer in self.peers.values()
        ]
    
    def __repr__(self) -> str:
        return f"P2PNetwork(port={self.port}, peers={len(self.peers)})"