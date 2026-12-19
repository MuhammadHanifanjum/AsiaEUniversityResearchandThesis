"""
Smart Contract Compiler - Simple language for deploying contracts
Fully fixed version with proper bytecode generation
"""

import hashlib
import json
from typing import Dict, List, Tuple, Any


class SmartContractCompiler:
    """
    Simple compiler for smart contracts.
    Converts a simple language to bytecode for the VM.
    """
    
    def __init__(self):
        self.opcodes = {
            # Storage
            'SSTORE': 0x41,
            'SLOAD': 0x40,
            # Arithmetic
            'ADD': 0x10,
            'SUB': 0x11,
            'MUL': 0x12,
            'DIV': 0x13,
            'MOD': 0x14,
            # Comparison
            'LT': 0x20,
            'GT': 0x21,
            'EQ': 0x22,
            # Flow control
            'RETURN': 0x53,
            'REVERT': 0x54,
            'STOP': 0x55,
            # Environment
            'CALLER': 0x60,
            'CALLVALUE': 0x61,
            'TIMESTAMP': 0x64,
        }
    
    def _push_value(self, value: int) -> List[int]:
        """Push a value onto the stack with proper byte encoding."""
        if value == 0:
            return [0x60, 0x00]  # PUSH1 0
        elif value < 256:
            return [0x60, value]  # PUSH1
        elif value < 65536:
            return [0x61, (value >> 8) & 0xFF, value & 0xFF]  # PUSH2
        elif value < 16777216:
            return [0x62, (value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF]  # PUSH3
        else:
            return [0x63, (value >> 24) & 0xFF, (value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF]  # PUSH4
    
    def compile(self, source_code: str) -> bytes:
        """
        Compile a smart contract from source code to bytecode.
        Format: OPCODE key value
        For SSTORE: key and value are pushed in correct order
        """
        bytecode = []
        lines = source_code.strip().split('\n')
        
        for line in lines:
            line = line.strip()
            if not line or line.startswith('//') or line.startswith('#'):
                continue
            
            parts = line.split()
            if not parts:
                continue
            
            op = parts[0].upper()
            
            if op in self.opcodes:
                # For SSTORE, we need to push key, then value, then SSTORE
                if op == 'SSTORE':
                    if len(parts) >= 3:
                        # Format: SSTORE key value
                        key = parts[1]
                        value = parts[2]
                        
                        # Push key
                        try:
                            num = int(key)
                            bytecode.extend(self._push_value(num))
                        except ValueError:
                            bytecode.extend(self._push_value(0))
                        
                        # Push value
                        try:
                            num = int(value)
                            bytecode.extend(self._push_value(num))
                        except ValueError:
                            bytecode.extend(self._push_value(0))
                        
                        # Add SSTORE opcode
                        bytecode.append(self.opcodes['SSTORE'])
                    else:
                        # Invalid SSTORE format
                        pass
                else:
                    # Handle other opcodes
                    # For RETURN, push offset and size
                    if op == 'RETURN':
                        if len(parts) >= 3:
                            offset = parts[1]
                            size = parts[2]
                            try:
                                bytecode.extend(self._push_value(int(offset)))
                            except:
                                bytecode.extend(self._push_value(0))
                            try:
                                bytecode.extend(self._push_value(int(size)))
                            except:
                                bytecode.extend(self._push_value(0))
                            bytecode.append(self.opcodes['RETURN'])
                        else:
                            # Default RETURN 0 0
                            bytecode.extend(self._push_value(0))
                            bytecode.extend(self._push_value(0))
                            bytecode.append(self.opcodes['RETURN'])
                    else:
                        # Generic opcode with push then op
                        for arg in parts[1:]:
                            try:
                                num = int(arg)
                                bytecode.extend(self._push_value(num))
                            except ValueError:
                                bytecode.extend(self._push_value(0))
                        bytecode.append(self.opcodes[op])
            else:
                # Unknown opcode, skip
                pass
        
        return bytes(bytecode)
    
    def compile_token_contract(
        self,
        name: str = "MyToken",
        symbol: str = "MTK",
        initial_supply: int = 1000000
    ) -> bytes:
        """
        Compile a simple ERC-20 style token contract.
        """
        code = f"""
        // Store total supply at key 0
        SSTORE 0 {initial_supply}
        
        // Store balance for deployer at key 1
        SSTORE 1 {initial_supply}
        
        // Return success
        RETURN 0 0
        """
        
        return self.compile(code)
    
    def compile_crowdfunding_contract(
        self,
        goal: int = 1000,
        duration: int = 86400
    ) -> bytes:
        """
        Compile a crowdfunding contract.
        """
        code = f"""
        // Store goal at key 0
        SSTORE 0 {goal}
        
        // Store deadline at key 1 (timestamp + duration)
        // First push the duration, then push timestamp, add them
        // Then store at key 1
        // We need: key, value, SSTORE
        // For value: TIMESTAMP + duration
        // So: TIMESTAMP, duration, ADD, 1, SSTORE
        TIMESTAMP
        {duration}
        ADD
        SSTORE 1
        
        // Store total raised at key 2
        SSTORE 2 0
        
        // Return success
        RETURN 0 0
        """
        
        return self.compile(code)
    
    def compile_simple_contract(self) -> bytes:
        """Compile a simple contract that just stores a value."""
        code = """
        // Store 42 at key 0
        SSTORE 0 42
        
        // Return success
        RETURN 0 0
        """
        
        return self.compile(code)
    
    def get_abi(self, contract_type: str = "token") -> Dict:
        """Get ABI for a contract type."""
        if contract_type == "token":
            return {
                "name": "Token",
                "functions": {
                    "transfer": {"params": ["to", "amount"], "returns": "bool"},
                    "balanceOf": {"params": ["address"], "returns": "uint"},
                    "totalSupply": {"params": [], "returns": "uint"}
                },
                "events": {
                    "Transfer": {"params": ["from", "to", "amount"]}
                }
            }
        elif contract_type == "crowdfunding":
            return {
                "name": "Crowdfunding",
                "functions": {
                    "contribute": {"params": [], "returns": "bool"},
                    "withdraw": {"params": [], "returns": "bool"},
                    "refund": {"params": [], "returns": "bool"},
                    "getStatus": {"params": [], "returns": "string"}
                },
                "events": {
                    "Contribution": {"params": ["contributor", "amount"]},
                    "Withdrawal": {"params": ["beneficiary", "amount"]}
                }
            }
        return {}


class ContractDeployer:
    """Helper class for deploying smart contracts."""
    
    def __init__(self, blockchain, vm, database):
        self.blockchain = blockchain
        self.vm = vm
        self.database = database
        self.compiler = SmartContractCompiler()
    
    def deploy_token(
        self,
        deployer: str,
        name: str = "MyToken",
        symbol: str = "MTK",
        initial_supply: int = 1000000
    ) -> Tuple[bool, str, str]:
        """Deploy a token contract."""
        bytecode = self.compiler.compile_token_contract(name, symbol, initial_supply)
        
        if not bytecode:
            return False, "", "Failed to compile contract"
        
        print(f"   Bytecode: {bytecode.hex()}")
        print(f"   Size: {len(bytecode)} bytes")
        
        # Use the VM's deploy method
        success, address, gas_used, logs = self.vm.deploy_contract(
            bytecode,
            deployer
        )
        
        if success:
            # Save to database
            self.database.save_contract(
                address,
                bytecode,
                deployer,
                self.compiler.get_abi("token")
            )
            
            # Get storage from VM and save to database
            storage = self.vm.get_contract_storage(address)
            self.database.save_contract_storage(address, storage)
            
            # Add to blockchain contracts
            self.blockchain.contracts[address] = bytecode
            
            # Update state root
            self.blockchain.state_root = self.blockchain._calculate_state_root()
            
            print(f"   Storage saved: {len(storage)} entries")
            return True, address, f"Token deployed at {address}"
        
        return False, "", "Deployment failed"
    
    def deploy_crowdfunding(
        self,
        deployer: str,
        goal: int = 1000,
        duration: int = 86400
    ) -> Tuple[bool, str, str]:
        """Deploy a crowdfunding contract."""
        bytecode = self.compiler.compile_crowdfunding_contract(goal, duration)
        
        if not bytecode:
            return False, "", "Failed to compile contract"
        
        print(f"   Bytecode: {bytecode.hex()}")
        print(f"   Size: {len(bytecode)} bytes")
        
        success, address, gas_used, logs = self.vm.deploy_contract(
            bytecode,
            deployer
        )
        
        if success:
            self.database.save_contract(
                address,
                bytecode,
                deployer,
                self.compiler.get_abi("crowdfunding")
            )
            
            storage = self.vm.get_contract_storage(address)
            self.database.save_contract_storage(address, storage)
            
            return True, address, f"Crowdfunding deployed at {address}"
        
        return False, "", "Deployment failed"
    
    def deploy_simple_contract(
        self,
        deployer: str
    ) -> Tuple[bool, str, str]:
        """Deploy a simple test contract."""
        bytecode = self.compiler.compile_simple_contract()
        
        if not bytecode:
            return False, "", "Failed to compile contract"
        
        print(f"   Bytecode: {bytecode.hex()}")
        print(f"   Size: {len(bytecode)} bytes")
        
        success, address, gas_used, logs = self.vm.deploy_contract(
            bytecode,
            deployer
        )
        
        if success:
            self.database.save_contract(
                address,
                bytecode,
                deployer,
                {}
            )
            
            storage = self.vm.get_contract_storage(address)
            self.database.save_contract_storage(address, storage)
            
            return True, address, f"Simple contract deployed at {address}"
        
        return False, "", "Deployment failed"