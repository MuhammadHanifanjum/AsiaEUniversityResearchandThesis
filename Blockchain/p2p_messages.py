import json
import time
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from transaction import Transaction
from block import Block


class MessageType(Enum):
    """P2P message types."""
    PING = "ping"
    PONG = "pong"
    GET_BLOCKS = "get_blocks"
    GET_HEADERS = "get_headers"
    INV = "inv"  # Inventory (announce we have something)
    TX = "tx"  # Transaction propagation
    BLOCK = "block"  # Block propagation
    GET_DATA = "get_data"  # Request specific data
    HEADERS = "headers"  # Block headers response
    BLOCKS = "blocks"  # Blocks response
    REJECT = "reject"  # Reject message
    ADDR = "addr"  # Address (peer discovery)
    VERSION = "version"  # Handshake version
    VERACK = "verack"  # Version acknowledgment


@dataclass
class P2PMessage:
    """Base P2P message structure."""
    type: MessageType
    payload: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    node_id: str = ""
    
    def to_json(self) -> str:
        """Serialize message to JSON."""
        return json.dumps({
            "type": self.type.value,
            "payload": self.payload,
            "timestamp": self.timestamp,
            "node_id": self.node_id
    })
    
    @classmethod
    def from_json(cls, data: str) -> 'P2PMessage':
        """Deserialize message from JSON."""
        obj = json.loads(data)
        return cls(
            type=MessageType(obj["type"]),
            payload=obj.get("payload", {}),
            timestamp=obj.get("timestamp", time.time()),
            node_id=obj.get("node_id", "")
        )
    
    def __repr__(self) -> str:
        return f"P2PMessage(type={self.type.value}, node={self.node_id[:8]}...)"


# ---------- MESSAGE FACTORIES ----------

def create_ping_message(node_id: str) -> P2PMessage:
    """Create a PING message."""
    return P2PMessage(
        type=MessageType.PING,
        payload={"version": 1},
        node_id=node_id
    )


def create_pong_message(node_id: str) -> P2PMessage:
    """Create a PONG message."""
    return P2PMessage(
        type=MessageType.PONG,
        payload={"version": 1},
        node_id=node_id
    )


def create_version_message(node_id: str, height: int, port: int) -> P2PMessage:
    """Create a VERSION message (handshake)."""
    return P2PMessage(
        type=MessageType.VERSION,
        payload={
            "version": 1,
            "height": height,
            "port": port,
            "node_id": node_id,
            "timestamp": time.time()
        },
        node_id=node_id
    )


def create_get_blocks_message(node_id: str, from_hash: str, count: int = 500) -> P2PMessage:
    """Create a GET_BLOCKS message."""
    return P2PMessage(
        type=MessageType.GET_BLOCKS,
        payload={
            "from_hash": from_hash,
            "count": count
        },
        node_id=node_id
    )


def create_get_headers_message(node_id: str, from_hash: str, count: int = 2000) -> P2PMessage:
    """Create a GET_HEADERS message."""
    return P2PMessage(
        type=MessageType.GET_HEADERS,
        payload={
            "from_hash": from_hash,
            "count": count
        },
        node_id=node_id
    )


def create_inv_message(node_id: str, tx_hashes: List[str], block_hashes: List[str]) -> P2PMessage:
    """Create an INV (inventory) message."""
    return P2PMessage(
        type=MessageType.INV,
        payload={
            "tx_hashes": tx_hashes,
            "block_hashes": block_hashes
        },
        node_id=node_id
    )


def create_tx_message(node_id: str, tx: Transaction) -> P2PMessage:
    """Create a TX propagation message."""
    return P2PMessage(
        type=MessageType.TX,
        payload={
            "transaction": {
                "hash": tx.hash(),
                "sender": tx.sender,
                "receiver": tx.receiver,
                "amount": tx.amount,
                "nonce": tx.nonce,
                "data": tx.data,
                "timestamp": tx.timestamp,
                "chain_id": tx.chain_id,
                "signature": tx.signature
            }
        },
        node_id=node_id
    )


def create_block_message(node_id: str, block: Block) -> P2PMessage:
    """Create a BLOCK propagation message."""
    # Serialize block (simplified)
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
    
    return P2PMessage(
        type=MessageType.BLOCK,
        payload={"block": block_data},
        node_id=node_id
    )


def create_get_data_message(node_id: str, tx_hashes: List[str], block_hashes: List[str]) -> P2PMessage:
    """Create a GET_DATA message (request specific data)."""
    return P2PMessage(
        type=MessageType.GET_DATA,
        payload={
            "tx_hashes": tx_hashes,
            "block_hashes": block_hashes
        },
        node_id=node_id
    )


def create_headers_message(node_id: str, headers: List[Dict]) -> P2PMessage:
    """Create a HEADERS response message."""
    return P2PMessage(
        type=MessageType.HEADERS,
        payload={"headers": headers},
        node_id=node_id
    )


def create_blocks_message(node_id: str, blocks: List[Dict]) -> P2PMessage:
    """Create a BLOCKS response message."""
    return P2PMessage(
        type=MessageType.BLOCKS,
        payload={"blocks": blocks},
        node_id=node_id
    )


def create_addr_message(node_id: str, peers: List[Dict]) -> P2PMessage:
    """Create an ADDR message (peer discovery)."""
    return P2PMessage(
        type=MessageType.ADDR,
        payload={"peers": peers},
        node_id=node_id
    )


def create_reject_message(node_id: str, message_hash: str, reason: str) -> P2PMessage:
    """Create a REJECT message."""
    return P2PMessage(
        type=MessageType.REJECT,
        payload={
            "message_hash": message_hash,
            "reason": reason
        },
        node_id=node_id
    )