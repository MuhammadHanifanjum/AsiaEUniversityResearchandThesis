"""
Layer 4: Execution & Virtual Machines
Complete Virtual Machine implementation with:
1. EVM-like instruction set
2. Stack-based execution
3. Memory management
4. Gas metering
5. Storage access
6. Smart contract deployment
7. Function calling
"""

import hashlib
import json
import time
from typing import Dict, List, Optional, Any, Tuple, Union
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
import logging


# ---------- OPCODES (Instructions) ----------

class OpCode(Enum):
    """EVM-like opcodes for our virtual machine."""
    # Stack operations
    PUSH = 0x00
    POP = 0x01
    DUP = 0x02
    SWAP = 0x03
    
    # Arithmetic
    ADD = 0x10
    SUB = 0x11
    MUL = 0x12
    DIV = 0x13
    MOD = 0x14
    
    # Comparison
    LT = 0x20
    GT = 0x21
    EQ = 0x22
    AND = 0x23
    OR = 0x24
    NOT = 0x25
    
    # Memory
    MLOAD = 0x30
    MSTORE = 0x31
    MSTORE8 = 0x32
    
    # Storage
    SLOAD = 0x40
    SSTORE = 0x41
    
    # Flow control
    JUMP = 0x50
    JUMPI = 0x51
    JUMPDEST = 0x52
    RETURN = 0x53
    REVERT = 0x54
    STOP = 0x55
    
    # Environment
    CALLER = 0x60
    CALLVALUE = 0x61
    CALLDATALOAD = 0x62
    CALLDATASIZE = 0x63
    TIMESTAMP = 0x64
    BLOCK_NUMBER = 0x65
    
    # Contract
    CREATE = 0x70
    CALL = 0x71
    DELEGATECALL = 0x72
    SELFDESTRUCT = 0x73
    
    # Logging
    LOG0 = 0x80
    LOG1 = 0x81
    LOG2 = 0x82
    LOG3 = 0x83
    LOG4 = 0x84
    
    # Utility
    SHA3 = 0x90
    ADDRESS = 0x91
    BALANCE = 0x92
    GAS = 0x93


# ---------- GAS COSTS ----------

class GasCosts:
    """Gas costs for each operation."""
    # Base costs
    BASE = 2
    VERY_LOW = 3
    LOW = 5
    MID = 8
    HIGH = 10
    
    # Specific operations
    PUSH = 3
    POP = 2
    DUP = 3
    SWAP = 3
    
    ADD = 3
    SUB = 3
    MUL = 5
    DIV = 5
    MOD = 5
    
    LT = 3
    GT = 3
    EQ = 3
    AND = 3
    OR = 3
    NOT = 3
    
    MLOAD = 3
    MSTORE = 3
    MSTORE8 = 3
    
    SLOAD = 200  # Storage read is expensive
    SSTORE = 20000  # Storage write is very expensive
    
    JUMP = 8
    JUMPI = 10
    JUMPDEST = 1
    RETURN = 0
    REVERT = 0
    STOP = 0
    
    CALLER = 2
    CALLVALUE = 2
    CALLDATALOAD = 3
    CALLDATASIZE = 2
    TIMESTAMP = 2
    BLOCK_NUMBER = 2
    
    CREATE = 32000
    CALL = 700
    DELEGATECALL = 700
    SELFDESTRUCT = 5000
    
    LOG0 = 375
    LOG1 = 750
    LOG2 = 1125
    LOG3 = 1500
    LOG4 = 1875
    
    SHA3 = 30
    ADDRESS = 2
    BALANCE = 400
    GAS = 2
    
    # Additional costs
    MEMORY_EXPANSION = 3  # Per word
    CONTRACT_CREATION = 32000
    TX_DATA = 68  # Per byte


# ---------- VM EXCEPTIONS ----------

class VMException(Exception):
    """Base VM exception."""
    pass


class OutOfGasException(VMException):
    """Insufficient gas for execution."""
    pass


class InvalidOpCodeException(VMException):
    """Invalid opcode encountered."""
    pass


class StackOverflowException(VMException):
    """Stack limit exceeded."""
    pass


class StackUnderflowException(VMException):
    """Stack underflow (pop from empty stack)."""
    pass


class RevertException(VMException):
    """Execution reverted."""
    pass


# ---------- CONTRACT STORAGE ----------

@dataclass
class ContractStorage:
    """Persistent storage for smart contracts."""
    storage: Dict[str, Dict[str, Any]] = field(default_factory=lambda: defaultdict(dict))
    
    def get(self, address: str, key: str) -> Any:
        """Get a value from storage."""
        key_str = str(key)
        result = self.storage[address].get(key_str, 0)
        return result
    
    def set(self, address: str, key: str, value: Any) -> None:
        """Set a value in storage."""
        key_str = str(key)
        self.storage[address][key_str] = value
        print(f"   📝 STORAGE SET: {address[:16]}... [{key_str}] = {value}")
    
    def get_all(self, address: str) -> Dict[str, Any]:
        """Get all storage for an address."""
        return dict(self.storage.get(address, {}))
    
    def clear(self, address: str) -> None:
        """Clear all storage for an address."""
        if address in self.storage:
            self.storage[address].clear()
    
    def to_dict(self) -> Dict:
        """Convert to dict for serialization."""
        return {addr: dict(storage) for addr, storage in self.storage.items()}


# ---------- VM STATE ----------

@dataclass
class VMState:
    """Current state of the virtual machine."""
    # Stack (256-bit words)
    stack: List[int] = field(default_factory=list)
    stack_limit: int = 1024
    
    # Memory (byte array)
    memory: bytearray = field(default_factory=bytearray)
    memory_limit: int = 1024 * 1024  # 1MB
    
    # Program counter
    pc: int = 0
    
    # Gas
    gas_remaining: int = 0
    gas_used: int = 0
    
    # Execution context
    address: str = ""
    caller: str = ""
    value: int = 0
    data: bytes = b""
    data_offset: int = 0
    data_size: int = 0
    
    # Return data
    return_data: bytes = b""
    
    # Logs
    logs: List[Dict] = field(default_factory=list)
    
    # Contract creation
    is_creating: bool = False
    created_address: str = ""
    
    # Status
    success: bool = True
    error: Optional[str] = None


# ---------- VIRTUAL MACHINE ----------

class VirtualMachine:
    """
    Complete Virtual Machine for executing smart contracts.
    
    Features:
    1. EVM-like instruction set
    2. Stack-based execution (256-bit words)
    3. Memory management
    4. Gas metering
    5. Storage access (persistent)
    6. Smart contract deployment
    7. Function calling (CALL, DELEGATECALL)
    8. Event logging
    9. Error handling (REVERT, exceptions)
    10. Sandboxed environment
    """
    
    def __init__(self):
        self.logger = logging.getLogger("VirtualMachine")
        
        # Persistent storage
        self.storage = ContractStorage()
        
        # Contract code storage
        self.contracts: Dict[str, bytes] = {}  # address -> bytecode
        self.contract_abis: Dict[str, Dict] = {}  # address -> ABI
        
        # Current execution state
        self.state: Optional[VMState] = None
        
        # Statistics
        self.stats = {
            "contracts_deployed": 0,
            "contracts_called": 0,
            "total_gas_used": 0,
            "total_operations": 0,
            "errors": 0
        }
        
        # Opcode handlers
        self.opcode_handlers = self._init_opcode_handlers()
    
    # ---------- INITIALIZATION ----------
    
    def _init_opcode_handlers(self) -> Dict[int, callable]:
        """Initialize opcode handler mapping."""
        # Note: PUSH instructions (0x60-0x7F) are handled directly in _execute_bytecode
        return {
            # Stack operations (excluding PUSH)
            OpCode.POP.value: self._handle_pop,
            OpCode.DUP.value: self._handle_dup,
            OpCode.SWAP.value: self._handle_swap,
            
            # Arithmetic
            OpCode.ADD.value: self._handle_add,
            OpCode.SUB.value: self._handle_sub,
            OpCode.MUL.value: self._handle_mul,
            OpCode.DIV.value: self._handle_div,
            OpCode.MOD.value: self._handle_mod,
            
            # Comparison
            OpCode.LT.value: self._handle_lt,
            OpCode.GT.value: self._handle_gt,
            OpCode.EQ.value: self._handle_eq,
            OpCode.AND.value: self._handle_and,
            OpCode.OR.value: self._handle_or,
            OpCode.NOT.value: self._handle_not,
            
            # Memory
            OpCode.MLOAD.value: self._handle_mload,
            OpCode.MSTORE.value: self._handle_mstore,
            OpCode.MSTORE8.value: self._handle_mstore8,
            
            # Storage
            OpCode.SLOAD.value: self._handle_sload,
            OpCode.SSTORE.value: self._handle_sstore,
            
            # Flow control
            OpCode.JUMP.value: self._handle_jump,
            OpCode.JUMPI.value: self._handle_jumpi,
            OpCode.JUMPDEST.value: self._handle_jumpdest,
            OpCode.RETURN.value: self._handle_return,
            OpCode.REVERT.value: self._handle_revert,
            OpCode.STOP.value: self._handle_stop,
            
            # Environment
            OpCode.CALLER.value: self._handle_caller,
            OpCode.CALLVALUE.value: self._handle_callvalue,
            OpCode.CALLDATALOAD.value: self._handle_calldataload,
            OpCode.CALLDATASIZE.value: self._handle_calldatasize,
            OpCode.TIMESTAMP.value: self._handle_timestamp,
            OpCode.BLOCK_NUMBER.value: self._handle_block_number,
            
            # Contract
            OpCode.CREATE.value: self._handle_create,
            OpCode.CALL.value: self._handle_call,
            OpCode.DELEGATECALL.value: self._handle_delegatecall,
            OpCode.SELFDESTRUCT.value: self._handle_selfdestruct,
            
            # Logging
            OpCode.LOG0.value: self._handle_log0,
            OpCode.LOG1.value: self._handle_log1,
            OpCode.LOG2.value: self._handle_log2,
            OpCode.LOG3.value: self._handle_log3,
            OpCode.LOG4.value: self._handle_log4,
            
            # Utility
            OpCode.SHA3.value: self._handle_sha3,
            OpCode.ADDRESS.value: self._handle_address,
            OpCode.BALANCE.value: self._handle_balance,
            OpCode.GAS.value: self._handle_gas,
        }
        
    # ---------- MAIN EXECUTION ----------
    
    def execute(
        self,
        code: bytes,
        context: Dict[str, Any],
        gas_limit: int = 1000000,
        storage: Optional[ContractStorage] = None
    ) -> Tuple[bool, bytes, int, Dict]:
        """
        Execute smart contract bytecode.
        
        Args:
            code: Contract bytecode to execute
            context: Execution context (caller, value, data, address)
            gas_limit: Maximum gas allowed
            storage: Optional storage (uses global if not provided)
        
        Returns:
            (success, return_data, gas_used, logs)
        """
        # Initialize state
        self.state = VMState(
            gas_remaining=gas_limit,
            address=context.get('address', ''),
            caller=context.get('caller', ''),
            value=context.get('value', 0),
            data=context.get('data', b''),
            is_creating=context.get('is_creating', False),
            created_address=context.get('created_address', '')
        )
        
        # Use provided storage or global
        if storage:
            self.storage = storage
        
        try:
            self.logger.info(f"Executing contract at {self.state.address[:16]}...")
            self.logger.info(f"  Caller: {self.state.caller[:16]}...")
            self.logger.info(f"  Value: {self.state.value}")
            self.logger.info(f"  Gas limit: {gas_limit}")
            self.logger.info(f"  Code size: {len(code)} bytes")
            
            # Execute bytecode
            self._execute_bytecode(code)
            
            self.logger.info(f"✅ Execution successful!")
            self.logger.info(f"  Gas used: {self.state.gas_used}")
            self.logger.info(f"  Return data size: {len(self.state.return_data)}")
            
            return (
                True,
                self.state.return_data,
                self.state.gas_used,
                self.state.logs
            )
            
        except OutOfGasException as e:
            self.state.success = False
            self.state.error = str(e)
            self.stats["errors"] += 1
            self.logger.error(f"❌ Out of gas: {e}")
            return (False, b"", self.state.gas_used, self.state.logs)
            
        except RevertException as e:
            self.state.success = False
            self.state.error = str(e)
            self.stats["errors"] += 1
            self.logger.error(f"❌ Reverted: {e}")
            return (False, b"", self.state.gas_used, self.state.logs)
            
        except Exception as e:
            self.state.success = False
            self.state.error = str(e)
            self.stats["errors"] += 1
            self.logger.error(f"❌ VM error: {e}")
            return (False, b"", self.state.gas_used, self.state.logs)
    
    def _execute_bytecode(self, code: bytes) -> None:
        """
        Execute bytecode instruction by instruction.
        """
        self.state.pc = 0
        
        while self.state.pc < len(code):
            # Get opcode
            opcode = code[self.state.pc]
            self.state.pc += 1
            
            # Check gas
            self._charge_gas(opcode)
            
            # Handle PUSH instructions directly (0x60 - 0x7F)
            if 0x60 <= opcode <= 0x7F:
                # PUSH1 = 0x60 (96), PUSH32 = 0x7F (127)
                size = (opcode - 0x60) + 1  # 1-32 bytes
                
                # Get the value bytes
                if self.state.pc + size <= len(code):
                    value_bytes = code[self.state.pc:self.state.pc + size]
                    self.state.pc += size
                else:
                    # If not enough bytes, pad with zeros
                    remaining = len(code) - self.state.pc
                    if remaining > 0:
                        value_bytes = code[self.state.pc:] + b'\x00' * (size - remaining)
                    else:
                        value_bytes = b'\x00' * size
                    self.state.pc = len(code)
                
                # Convert to integer and push
                value = int.from_bytes(value_bytes, byteorder='big')
                self._push(value)
                self.stats["total_operations"] += 1
                continue
            
            # Handle other opcodes
            handler = self.opcode_handlers.get(opcode)
            if handler:
                handler(code)
                self.stats["total_operations"] += 1
            else:
                raise InvalidOpCodeException(f"Invalid opcode: 0x{opcode:02x}")
            
            # Check if stopped
            if opcode in [OpCode.STOP.value, OpCode.RETURN.value, OpCode.REVERT.value]:
                break
        
        self.stats["total_gas_used"] += self.state.gas_used
        # ---------- GAS MANAGEMENT ----------
    
    def _charge_gas(self, opcode: int) -> None:
        """Charge gas for an operation."""
        gas_cost = self._get_gas_cost(opcode)
        
        # Memory expansion cost
        if opcode in [OpCode.MLOAD.value, OpCode.MSTORE.value, OpCode.MSTORE8.value]:
            if self.state.pc < len(self.state.memory):
                memory_cost = self._calculate_memory_cost()
                gas_cost += memory_cost
        
        if self.state.gas_remaining < gas_cost:
            raise OutOfGasException(
                f"Need {gas_cost} gas, have {self.state.gas_remaining}"
            )
        
        self.state.gas_remaining -= gas_cost
        self.state.gas_used += gas_cost
    
    def _get_gas_cost(self, opcode: int) -> int:
        """Get gas cost for an opcode."""
        # PUSH instructions (0x60-0x7F) cost 3 gas
        if 0x60 <= opcode <= 0x7F:
            return GasCosts.PUSH
        
        costs = {
            # Stack
            OpCode.POP.value: GasCosts.POP,
            OpCode.DUP.value: GasCosts.DUP,
            OpCode.SWAP.value: GasCosts.SWAP,
            
            # Arithmetic
            OpCode.ADD.value: GasCosts.ADD,
            OpCode.SUB.value: GasCosts.SUB,
            OpCode.MUL.value: GasCosts.MUL,
            OpCode.DIV.value: GasCosts.DIV,
            OpCode.MOD.value: GasCosts.MOD,
            
            # Comparison
            OpCode.LT.value: GasCosts.LT,
            OpCode.GT.value: GasCosts.GT,
            OpCode.EQ.value: GasCosts.EQ,
            OpCode.AND.value: GasCosts.AND,
            OpCode.OR.value: GasCosts.OR,
            OpCode.NOT.value: GasCosts.NOT,
            
            # Memory
            OpCode.MLOAD.value: GasCosts.MLOAD,
            OpCode.MSTORE.value: GasCosts.MSTORE,
            OpCode.MSTORE8.value: GasCosts.MSTORE8,
            
            # Storage
            OpCode.SLOAD.value: GasCosts.SLOAD,
            OpCode.SSTORE.value: GasCosts.SSTORE,
            
            # Flow control
            OpCode.JUMP.value: GasCosts.JUMP,
            OpCode.JUMPI.value: GasCosts.JUMPI,
            OpCode.JUMPDEST.value: GasCosts.JUMPDEST,
            OpCode.RETURN.value: GasCosts.RETURN,
            OpCode.REVERT.value: GasCosts.REVERT,
            OpCode.STOP.value: GasCosts.STOP,
            
            # Environment
            OpCode.CALLER.value: GasCosts.CALLER,
            OpCode.CALLVALUE.value: GasCosts.CALLVALUE,
            OpCode.CALLDATALOAD.value: GasCosts.CALLDATALOAD,
            OpCode.CALLDATASIZE.value: GasCosts.CALLDATASIZE,
            OpCode.TIMESTAMP.value: GasCosts.TIMESTAMP,
            OpCode.BLOCK_NUMBER.value: GasCosts.BLOCK_NUMBER,
            
            # Contract
            OpCode.CREATE.value: GasCosts.CREATE,
            OpCode.CALL.value: GasCosts.CALL,
            OpCode.DELEGATECALL.value: GasCosts.DELEGATECALL,
            OpCode.SELFDESTRUCT.value: GasCosts.SELFDESTRUCT,
            
            # Logging
            OpCode.LOG0.value: GasCosts.LOG0,
            OpCode.LOG1.value: GasCosts.LOG1,
            OpCode.LOG2.value: GasCosts.LOG2,
            OpCode.LOG3.value: GasCosts.LOG3,
            OpCode.LOG4.value: GasCosts.LOG4,
            
            # Utility
            OpCode.SHA3.value: GasCosts.SHA3,
            OpCode.ADDRESS.value: GasCosts.ADDRESS,
            OpCode.BALANCE.value: GasCosts.BALANCE,
            OpCode.GAS.value: GasCosts.GAS,
        }
        
        return costs.get(opcode, GasCosts.BASE)
    
    def _calculate_memory_cost(self) -> int:
        """Calculate memory expansion cost."""
        # Simple memory cost: 3 gas per word
        words = (len(self.state.memory) + 31) // 32
        return words * GasCosts.MEMORY_EXPANSION
    
    # ---------- STACK OPERATIONS ----------
    
    def _push(self, value: int) -> None:
        """Push a value onto the stack."""
        if len(self.state.stack) >= self.state.stack_limit:
            raise StackOverflowException("Stack overflow")
        self.state.stack.append(value & ((1 << 256) - 1))  # 256-bit mask
    
    def _pop(self) -> int:
        """Pop a value from the stack."""
        if not self.state.stack:
            raise StackUnderflowException("Stack underflow")
        return self.state.stack.pop()
    
    def _peek(self, index: int = 0) -> int:
        """Peek at a value on the stack."""
        if len(self.state.stack) <= index:
            raise StackUnderflowException("Stack underflow")
        return self.state.stack[-1 - index]
    
    # ---------- OPCODE HANDLERS ----------
    
    # --- Stack Operations ---
    
    def _handle_push(self, code: bytes) -> None:
       """ PUSH - Push a value onto the stack.
        # Get size of push (1-32 bytes)
        # PUSH1 = 0x60 (96), PUSH32 = 0x7F (127)
        size = code[self.state.pc - 1] & 0x1F
        if size == 0:
            size = 32
        
        # Get value bytes
        if self.state.pc + size <= len(code):
            value_bytes = code[self.state.pc:self.state.pc + size]
            self.state.pc += size
        else:
            # End of code, use zeros
            value_bytes = b'\x00' * size
            self.state.pc = len(code)
        
        # Convert to integer
        value = int.from_bytes(value_bytes, byteorder='big')
        self._push(value)
        self.logger.debug(f"PUSH {value} (size={size})") """
       pass
    
    def _handle_pop(self, code: bytes) -> None:
        """POP - Pop a value from the stack."""
        self._pop()
    
    def _handle_dup(self, code: bytes) -> None:
        """DUP - Duplicate stack item."""
        n = code[self.state.pc - 1] - 0x7F  # DUP1 = 0x80
        value = self._peek(n - 1)
        self._push(value)
    
    def _handle_swap(self, code: bytes) -> None:
        """SWAP - Swap stack items."""
        n = code[self.state.pc - 1] - 0x8F  # SWAP1 = 0x90
        if len(self.state.stack) <= n:
            raise StackUnderflowException("Stack underflow")
        
        idx = -1 - n
        self.state.stack[-1], self.state.stack[idx] = self.state.stack[idx], self.state.stack[-1]
    
    # --- Arithmetic ---
    
    def _handle_add(self, code: bytes) -> None:
        """ADD - Add two numbers."""
        a = self._pop()
        b = self._pop()
        self._push((a + b) & ((1 << 256) - 1))
    
    def _handle_sub(self, code: bytes) -> None:
        """SUB - Subtract two numbers."""
        a = self._pop()
        b = self._pop()
        self._push((a - b) & ((1 << 256) - 1))
    
    def _handle_mul(self, code: bytes) -> None:
        """MUL - Multiply two numbers."""
        a = self._pop()
        b = self._pop()
        self._push((a * b) & ((1 << 256) - 1))
    
    def _handle_div(self, code: bytes) -> None:
        """DIV - Divide two numbers."""
        a = self._pop()
        b = self._pop()
        if b == 0:
            self._push(0)
        else:
            self._push(a // b)
    
    def _handle_mod(self, code: bytes) -> None:
        """MOD - Modulo operation."""
        a = self._pop()
        b = self._pop()
        if b == 0:
            self._push(0)
        else:
            self._push(a % b)
    
    # --- Comparison ---
    
    def _handle_lt(self, code: bytes) -> None:
        """LT - Less than."""
        a = self._pop()
        b = self._pop()
        self._push(1 if a < b else 0)
    
    def _handle_gt(self, code: bytes) -> None:
        """GT - Greater than."""
        a = self._pop()
        b = self._pop()
        self._push(1 if a > b else 0)
    
    def _handle_eq(self, code: bytes) -> None:
        """EQ - Equal."""
        a = self._pop()
        b = self._pop()
        self._push(1 if a == b else 0)
    
    def _handle_and(self, code: bytes) -> None:
        """AND - Bitwise AND."""
        a = self._pop()
        b = self._pop()
        self._push(a & b)
    
    def _handle_or(self, code: bytes) -> None:
        """OR - Bitwise OR."""
        a = self._pop()
        b = self._pop()
        self._push(a | b)
    
    def _handle_not(self, code: bytes) -> None:
        """NOT - Bitwise NOT."""
        a = self._pop()
        self._push((~a) & ((1 << 256) - 1))
    
    # --- Memory ---
    
    def _handle_mload(self, code: bytes) -> None:
        """MLOAD - Load from memory."""
        offset = self._pop()
        
        # Expand memory if needed
        if offset + 32 > len(self.state.memory):
            self.state.memory.extend(b'\x00' * (offset + 32 - len(self.state.memory)))
        
        # Load 32 bytes
        value = int.from_bytes(self.state.memory[offset:offset + 32], byteorder='big')
        self._push(value)
    
    def _handle_mstore(self, code: bytes) -> None:
        """MSTORE - Store in memory."""
        offset = self._pop()
        value = self._pop()
        
        # Expand memory if needed
        if offset + 32 > len(self.state.memory):
            self.state.memory.extend(b'\x00' * (offset + 32 - len(self.state.memory)))
        
        # Store 32 bytes
        self.state.memory[offset:offset + 32] = value.to_bytes(32, byteorder='big')
    
    def _handle_mstore8(self, code: bytes) -> None:
        """MSTORE8 - Store byte in memory."""
        offset = self._pop()
        value = self._pop() & 0xFF
        
        # Expand memory if needed
        if offset + 1 > len(self.state.memory):
            self.state.memory.extend(b'\x00' * (offset + 1 - len(self.state.memory)))
        
        # Store byte
        self.state.memory[offset] = value
    
    # --- Storage ---
    
    def _handle_sstore(self, code: bytes) -> None:
        """SSTORE - Store in storage."""
        # Check if we have enough values on stack
        if len(self.state.stack) < 2:
            self.logger.warning("SSTORE: Not enough values on stack")
            return
        
        # POP key and value from stack
        value = self._pop()
        key = self._pop()
        
        # Convert key to string for storage
        key_str = str(key)
        
        # Store in storage
        self.storage.set(self.state.address, key_str, value)
        self.logger.debug(f"SSTORE key={key_str}, value={value} at {self.state.address[:16]}...")


# In vm.py - Update _handle_sload

    def _handle_sload(self, code: bytes) -> None:
        """SLOAD - Load from storage."""
        # Check if we have a key on stack
        if len(self.state.stack) < 1:
            self.logger.warning("SLOAD: Not enough values on stack")
            self._push(0)
            return
        
        # POP key from stack
        key = self._pop()
        key_str = str(key)
        
        # Load from storage
        value = self.storage.get(self.state.address, key_str)
        self._push(value)
        self.logger.debug(f"SLOAD key={key_str}, value={value} at {self.state.address[:16]}...")

    def _handle_jump(self, code: bytes) -> None:
        """JUMP - Unconditional jump."""
        dest = self._pop()
        if dest >= len(code) or code[dest] != OpCode.JUMPDEST.value:
            raise InvalidOpCodeException(f"Invalid jump destination: {dest}")
        self.state.pc = dest
    
    def _handle_jumpi(self, code: bytes) -> None:
        """JUMPI - Conditional jump."""
        dest = self._pop()
        condition = self._pop()
        if condition != 0:
            if dest >= len(code) or code[dest] != OpCode.JUMPDEST.value:
                raise InvalidOpCodeException(f"Invalid jump destination: {dest}")
            self.state.pc = dest
    
    def _handle_jumpdest(self, code: bytes) -> None:
        """JUMPDEST - Jump destination marker."""
        pass  # Just a marker, no operation
    
    def _handle_return(self, code: bytes) -> None:
        """RETURN - Return from execution."""
        # POP offset and size from stack
        if len(self.state.stack) < 2:
            # If not enough values on stack, return empty data
            self.state.return_data = b''
            self.state.pc = len(code)  # End execution
            return
        
        offset = self._pop()
        size = self._pop()
        
        # Validate memory range
        if offset > len(self.state.memory):
            self.state.return_data = b''
            return
        
        # Get return data
        end = min(offset + size, len(self.state.memory))
        if end > offset:
            self.state.return_data = bytes(self.state.memory[offset:end])
        else:
            self.state.return_data = b''
    
    def _handle_revert(self, code: bytes) -> None:
        """REVERT - Revert execution."""
        offset = self._pop()
        size = self._pop()
        raise RevertException("Execution reverted")
    
    def _handle_stop(self, code: bytes) -> None:
        """STOP - Stop execution."""
        pass  # Execution stops naturally
    
    # --- Environment ---
    
    def _handle_caller(self, code: bytes) -> None:
        """CALLER - Get caller address."""
        # Convert hex string to int, handling invalid addresses
        caller = self.state.caller if self.state.caller else '0x0'
        
        # Remove '0x' prefix if present
        if caller.startswith('0x'):
            caller = caller[2:]
        
        # If it's not a valid hex string, use a default
        try:
            caller_int = int(caller, 16) if caller else 0
        except ValueError:
            # Invalid hex, use a hash of the string
            import hashlib
            hash_bytes = hashlib.sha256(caller.encode()).digest()
            caller_int = int.from_bytes(hash_bytes[:4], 'big')
        
        self._push(caller_int)
    
    def _handle_callvalue(self, code: bytes) -> None:
        """CALLVALUE - Get value sent with call."""
        self._push(self.state.value)
    
    def _handle_calldataload(self, code: bytes) -> None:
        """CALLDATALOAD - Load from calldata."""
        offset = self._pop()
        
        # Get 32 bytes from calldata
        data = self.state.data[offset:offset + 32]
        if len(data) < 32:
            data = data.ljust(32, b'\x00')
        
        value = int.from_bytes(data, byteorder='big')
        self._push(value)
    
    def _handle_calldatasize(self, code: bytes) -> None:
        """CALLDATASIZE - Get calldata size."""
        self._push(len(self.state.data))
    
    def _handle_timestamp(self, code: bytes) -> None:
        """TIMESTAMP - Get block timestamp."""
        self._push(int(time.time()))
    
    def _handle_block_number(self, code: bytes) -> None:
        """BLOCK_NUMBER - Get block number."""
        self._push(0)  # Placeholder
    
    # --- Contract ---
    
    def _handle_create(self, code: bytes) -> None:
        """CREATE - Create a new contract."""
        # Pop parameters
        value = self._pop()
        offset = self._pop()
        size = self._pop()
        
        # Get contract code from memory
        if offset + size > len(self.state.memory):
            raise RevertException("Invalid memory range for contract creation")
        
        contract_code = bytes(self.state.memory[offset:offset + size])
        
        # Generate contract address
        contract_address = self._generate_contract_address(
            self.state.address, self.state.nonce or 0
        )
        
        # Deploy contract
        context = {
            'address': contract_address,
            'caller': self.state.address,
            'value': value,
            'data': b'',
            'is_creating': True,
            'created_address': contract_address
        }
        
        # Execute contract creation
        success, return_data, gas_used, logs = self.execute(
            contract_code,
            context,
            self.state.gas_remaining,
            self.storage
        )
        
        if success:
            # Store contract
            self.contracts[contract_address] = contract_code
            self.stats["contracts_deployed"] += 1
            
            # Push contract address to stack
            self._push(int(contract_address, 16))
        else:
            self._push(0)  # Creation failed
    
    def _handle_call(self, code: bytes) -> None:
        """CALL - Call another contract."""
        # Pop parameters
        gas = self._pop()
        address = self._pop()
        value = self._pop()
        args_offset = self._pop()
        args_size = self._pop()
        ret_offset = self._pop()
        ret_size = self._pop()
        
        # Get contract address
        address_hex = hex(address)[2:].zfill(40)
        if not address_hex.startswith('0x'):
            address_hex = '0x' + address_hex
        
        # Get calldata from memory
        if args_offset + args_size > len(self.state.memory):
            raise RevertException("Invalid calldata range")
        
        calldata = bytes(self.state.memory[args_offset:args_offset + args_size])
        
        # Check if contract exists
        if address_hex not in self.contracts:
            self._push(0)  # Contract doesn't exist
            return
        
        # Execute call
        context = {
            'address': address_hex,
            'caller': self.state.address,
            'value': value,
            'data': calldata
        }
        
        success, return_data, gas_used, logs = self.execute(
            self.contracts[address_hex],
            context,
            gas,
            self.storage
        )
        
        if success:
            # Store return data in memory
            if ret_offset + ret_size > len(self.state.memory):
                self.state.memory.extend(b'\x00' * (ret_offset + ret_size - len(self.state.memory)))
            
            if len(return_data) > ret_size:
                return_data = return_data[:ret_size]
            
            self.state.memory[ret_offset:ret_offset + len(return_data)] = return_data
            
            self._push(1)  # Success
        else:
            self._push(0)  # Failed
    
    def _handle_delegatecall(self, code: bytes) -> None:
        """DELEGATECALL - Call with caller's context."""
        # Similar to CALL but preserves caller and value
        gas = self._pop()
        address = self._pop()
        args_offset = self._pop()
        args_size = self._pop()
        ret_offset = self._pop()
        ret_size = self._pop()
        
        address_hex = hex(address)[2:].zfill(40)
        if not address_hex.startswith('0x'):
            address_hex = '0x' + address_hex
        
        if address_hex not in self.contracts:
            self._push(0)
            return
        
        # Execute with caller's context
        context = {
            'address': address_hex,
            'caller': self.state.caller,  # Preserve caller
            'value': self.state.value,  # Preserve value
            'data': bytes(self.state.memory[args_offset:args_offset + args_size])
        }
        
        success, return_data, gas_used, logs = self.execute(
            self.contracts[address_hex],
            context,
            gas,
            self.storage
        )
        
        if success and ret_offset + ret_size <= len(self.state.memory):
            if len(return_data) > ret_size:
                return_data = return_data[:ret_size]
            self.state.memory[ret_offset:ret_offset + len(return_data)] = return_data
            self._push(1)
        else:
            self._push(0)
    
    def _handle_selfdestruct(self, code: bytes) -> None:
        """SELFDESTRUCT - Destroy contract."""
        recipient = self._pop()
        # Transfer remaining balance to recipient
        # In production, this would transfer the contract's balance
        self.contracts.pop(self.state.address, None)
        self.storage.clear(self.state.address)
    
    # --- Logging ---
    
    def _handle_log0(self, code: bytes) -> None:
        """LOG0 - Log with no topics."""
        offset = self._pop()
        size = self._pop()
        
        if offset + size > len(self.state.memory):
            raise RevertException("Invalid memory range for log")
        
        data = bytes(self.state.memory[offset:offset + size])
        
        self.state.logs.append({
            'address': self.state.address,
            'topics': [],
            'data': data.hex()
        })
    
    def _handle_log1(self, code: bytes) -> None:
        """LOG1 - Log with one topic."""
        offset = self._pop()
        size = self._pop()
        topic1 = hex(self._pop())[2:].zfill(64)
        
        self._handle_log_with_topics(offset, size, [topic1])
    
    def _handle_log2(self, code: bytes) -> None:
        """LOG2 - Log with two topics."""
        offset = self._pop()
        size = self._pop()
        topic1 = hex(self._pop())[2:].zfill(64)
        topic2 = hex(self._pop())[2:].zfill(64)
        
        self._handle_log_with_topics(offset, size, [topic1, topic2])
    
    def _handle_log3(self, code: bytes) -> None:
        """LOG3 - Log with three topics."""
        offset = self._pop()
        size = self._pop()
        topic1 = hex(self._pop())[2:].zfill(64)
        topic2 = hex(self._pop())[2:].zfill(64)
        topic3 = hex(self._pop())[2:].zfill(64)
        
        self._handle_log_with_topics(offset, size, [topic1, topic2, topic3])
    
    def _handle_log4(self, code: bytes) -> None:
        """LOG4 - Log with four topics."""
        offset = self._pop()
        size = self._pop()
        topic1 = hex(self._pop())[2:].zfill(64)
        topic2 = hex(self._pop())[2:].zfill(64)
        topic3 = hex(self._pop())[2:].zfill(64)
        topic4 = hex(self._pop())[2:].zfill(64)
        
        self._handle_log_with_topics(offset, size, [topic1, topic2, topic3, topic4])
    
    def _handle_log_with_topics(self, offset: int, size: int, topics: List[str]) -> None:
        """Helper for LOG operations."""
        if offset + size > len(self.state.memory):
            raise RevertException("Invalid memory range for log")
        
        data = bytes(self.state.memory[offset:offset + size])
        
        self.state.logs.append({
            'address': self.state.address,
            'topics': topics,
            'data': data.hex()
        })
    
    # --- Utility ---
    
    def _handle_sha3(self, code: bytes) -> None:
        """SHA3 - Compute SHA3 hash."""
        offset = self._pop()
        size = self._pop()
        
        if offset + size > len(self.state.memory):
            raise RevertException("Invalid memory range for SHA3")
        
        data = bytes(self.state.memory[offset:offset + size])
        hash_value = hashlib.sha3_256(data).digest()
        self._push(int.from_bytes(hash_value, byteorder='big'))
    
    def _handle_address(self, code: bytes) -> None:
        """ADDRESS - Get current contract address."""
        address_int = int(self.state.address, 16) if self.state.address else 0
        self._push(address_int)
    
    def _handle_balance(self, code: bytes) -> None:
        """BALANCE - Get balance of an address."""
        address = self._pop()
        # In production, this would query the blockchain state
        self._push(0)  # Placeholder
    
    def _handle_gas(self, code: bytes) -> None:
        """GAS - Get remaining gas."""
        self._push(self.state.gas_remaining)
    
    # ---------- UTILITY METHODS ----------
    
    def _generate_contract_address(self, address: str, nonce: int) -> str:
        """Generate a contract address (like Ethereum's CREATE)."""
        # Use SHA3-256 and take first 20 bytes
        combined = f"{address}{nonce}".encode()
        hash_bytes = hashlib.sha3_256(combined).digest()[:20]
        return '0x' + hash_bytes.hex()

    def _increment_nonce(self, address: str) -> None:
        """Increment nonce for address (for contract creation)."""
        if not hasattr(self, '_nonces'):
            self._nonces = {}
        self._nonces[address] = self._nonces.get(address, -1) + 1
    
    def deploy_contract(
        self,
        bytecode: bytes,
        caller: str = '0x0',
        value: int = 0
    ) -> Tuple[bool, str, int, List[Dict]]:
        """
        Deploy a new smart contract.
        """
        # Validate bytecode
        if not bytecode or len(bytecode) == 0:
            self.logger.error("Empty bytecode provided")
            return False, "", 0, []
        
        # Generate contract address
        nonce = len(self.contracts)
        contract_address = self._generate_contract_address(caller, nonce)
        
        self.logger.info(f"Deploying contract at {contract_address}")
        self.logger.info(f"  Bytecode size: {len(bytecode)} bytes")
        self.logger.info(f"  Caller: {caller}")
        
        # IMPORTANT: Initialize storage for this contract BEFORE execution
        if contract_address not in self.storage.storage:
            self.storage.storage[contract_address] = {}
        
        context = {
            'address': contract_address,
            'caller': caller,
            'value': value,
            'data': b'',
            'is_creating': True,
            'created_address': contract_address,
            'nonce': nonce
        }
        
        # Execute deployment
        try:
            success, return_data, gas_used, logs = self.execute(
                bytecode,
                context,
                gas_limit=1000000,
                storage=self.storage
            )
            
            if success:
                self.contracts[contract_address] = bytecode
                self.stats["contracts_deployed"] += 1
                
                # Get storage and log it
                storage = self.storage.get_all(contract_address)
                self.logger.info(f"✅ Contract deployed successfully at {contract_address}")
                self.logger.info(f"   Storage entries: {len(storage)}")
                for key, val in storage.items():
                    self.logger.info(f"   {key} = {val}")
                
                return True, contract_address, gas_used, logs
            
            self.logger.error(f"Contract deployment failed: {self.state.error if self.state else 'Unknown error'}")
            return False, "", gas_used, logs
            
        except Exception as e:
            self.logger.error(f"Contract deployment exception: {e}")
            return False, "", 0, []
        
    def call_contract(
        self,
        address: str,
        function_data: bytes,
        caller: str = '0x0',
        value: int = 0,
        gas_limit: int = 100000
    ) -> Tuple[bool, bytes, int, List[Dict]]:
        """
        Call a deployed smart contract.
        
        Args:
            address: Contract address
            function_data: Encoded function call data
            caller: Address calling the contract
            value: Value sent with call
            gas_limit: Gas limit for execution
        
        Returns:
            (success, return_data, gas_used, logs)
        """
        if address not in self.contracts:
            return False, b"Contract not found", 0, []
        
        context = {
            'address': address,
            'caller': caller,
            'value': value,
            'data': function_data
        }
        
        return self.execute(
            self.contracts[address],
            context,
            gas_limit,
            self.storage
        )
    
    def get_contract_code(self, address: str) -> Optional[bytes]:
        """Get contract bytecode by address."""
        return self.contracts.get(address)
    
    def get_contract_storage(self, address: str) -> Dict[str, Any]:
        """Get storage for a contract."""
        return self.storage.get_all(address)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get VM statistics."""
        return {
            **self.stats,
            "contracts_stored": len(self.contracts),
            "storage_entries": sum(len(s) for s in self.storage.storage.values())
        }
    
    def __repr__(self) -> str:
        return f"VirtualMachine(contracts={len(self.contracts)}, ops={self.stats['total_operations']})"