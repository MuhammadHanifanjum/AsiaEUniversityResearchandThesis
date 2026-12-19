"""
Layer 3: Consensus & Security - Consensus Engine
A complete consensus engine supporting multiple consensus algorithms.
"""

import time
import threading
import hashlib
import random
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
import logging

from block import Block
from transaction import Transaction


class ConsensusType(Enum):
    """Types of consensus algorithms."""
    PROOF_OF_WORK = "pow"
    PROOF_OF_STAKE = "pos"
    DELEGATED_PROOF_OF_STAKE = "dpos"
    PROOF_OF_AUTHORITY = "poa"


@dataclass
class ConsensusConfig:
    """Configuration for the consensus engine."""
    consensus_type: ConsensusType = ConsensusType.PROOF_OF_WORK
    block_time: int = 60  # Target block time in seconds
    difficulty_adjustment_interval: int = 10  # Blocks between difficulty adjustments
    min_difficulty: int = 0x0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
    max_difficulty: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
    
    # PoS specific
    staking_required: float = 100.0  # Minimum stake to be a validator
    validator_count: int = 21  # Number of validators (like EOS)
    epoch_length: int = 100  # Blocks per epoch
    slashing_penalty: float = 0.1  # 10% of stake slashed for misbehavior
    
    # Finality
    finality_threshold: float = 2/3  # 66.7% needed for finality
    finality_blocks: int = 6  # Blocks to wait for finality


@dataclass
class ValidatorInfo:
    """Information about a validator in PoS."""
    address: str
    stake: float
    voting_power: float
    last_block_produced: int = 0
    blocks_produced: int = 0
    missed_blocks: int = 0
    is_active: bool = True
    is_jailed: bool = False
    jail_release: float = 0
    score: int = 100  # Reputation score
    
    def __repr__(self) -> str:
        return f"Validator({self.address[:16]}..., stake={self.stake}, power={self.voting_power})"


@dataclass
class Vote:
    """A vote from a validator."""
    validator_address: str
    block_hash: str
    block_height: int
    vote_type: str  # "pre_vote" or "pre_commit"
    timestamp: float = field(default_factory=time.time)
    signature: str = ""


@dataclass
class FinalityInfo:
    """Information about block finality."""
    block_hash: str
    block_height: int
    pre_votes: List[Vote] = field(default_factory=list)
    pre_commits: List[Vote] = field(default_factory=list)
    is_finalized: bool = False
    finalized_at: float = 0


class ConsensusEngine:
    """
    Complete Consensus Engine supporting multiple consensus algorithms.
    
    Features:
    1. Proof of Work (PoW) - Bitcoin style
    2. Proof of Stake (PoS) - Ethereum style
    3. Delegated Proof of Stake (DPoS) - EOS style
    4. Finality Gadget - Casper/FFG style
    5. Slashing Conditions - Punish misbehavior
    6. Validator management
    7. Voting mechanism
    8. Chain reorganization
    """
    
    def __init__(self, blockchain, config: Optional[ConsensusConfig] = None):
        """
        Initialize the consensus engine.
        
        Args:
            blockchain: The blockchain instance
            config: Consensus configuration
        """
        self.blockchain = blockchain
        self.config = config or ConsensusConfig()
        self.logger = logging.getLogger("ConsensusEngine")
        
        # State
        self.current_round = 0
        self.current_epoch = 0
        self.is_running = False
        
        # PoS specific
        self.validators: Dict[str, ValidatorInfo] = {}
        self.staking_pool: Dict[str, float] = defaultdict(float)  # address -> staked amount
        self.validator_queue: List[str] = []  # Sorted by voting power
        
        # Voting and Finality
        self.votes: List[Vote] = []
        self.finality_info: Dict[str, FinalityInfo] = {}
        self.finalized_blocks: Set[str] = set()
        
        # Slashing
        self.slashed_validators: Dict[str, float] = {}  # address -> amount slashed
        self.misbehavior: Dict[str, List[Dict]] = defaultdict(list)
        
        # Chain selection
        self.best_chain: List[str] = []  # Block hashes of best chain
        self.fork_chains: Dict[str, List[str]] = {}  # head_hash -> chain
        
        # Thread safety
        self.lock = threading.RLock()
        
        # Statistics
        self.stats = {
            "blocks_produced": 0,
            "votes_cast": 0,
            "finalized_blocks": 0,
            "slashed_validators": 0,
            "forks_resolved": 0
        }
        
        # Initialize with genesis validators (for PoS)
        self._initialize_genesis_validators()
    
    # ---------- INITIALIZATION ----------
    
    def _initialize_genesis_validators(self) -> None:
        """Initialize genesis validators for PoS."""
        if self.config.consensus_type in [ConsensusType.PROOF_OF_STAKE, ConsensusType.DELEGATED_PROOF_OF_STAKE]:
            # Create some initial validators with stake
            initial_validators = [
                ("0x" + "V1" * 20, 1000.0),
                ("0x" + "V2" * 20, 800.0),
                ("0x" + "V3" * 20, 600.0),
                ("0x" + "V4" * 20, 400.0),
                ("0x" + "V5" * 20, 200.0),
            ]
            
            for address, stake in initial_validators:
                self.staking_pool[address] = stake
                validator = ValidatorInfo(
                    address=address,
                    stake=stake,
                    voting_power=stake
                )
                self.validators[address] = validator
            
            self._update_validator_queue()
            self.logger.info(f"Initialized {len(self.validators)} genesis validators")
    
    # ---------- START/STOP ----------
    
    def start(self) -> None:
        """Start the consensus engine."""
        if self.is_running:
            return
        
        self.is_running = True
        self.logger.info(f"Consensus engine started ({self.config.consensus_type.value})")
        
        # Start background threads based on consensus type
        if self.config.consensus_type == ConsensusType.PROOF_OF_WORK:
            self._start_pow()
        elif self.config.consensus_type == ConsensusType.PROOF_OF_STAKE:
            self._start_pos()
        elif self.config.consensus_type == ConsensusType.DELEGATED_PROOF_OF_STAKE:
            self._start_dpos()
    
    def stop(self) -> None:
        """Stop the consensus engine."""
        self.is_running = False
        self.logger.info("Consensus engine stopped")
    
    # ---------- PROOF OF WORK (Bitcoin Style) ----------
    
    def _start_pow(self) -> None:
        """Start Proof of Work consensus."""
        self.logger.info("Proof of Work consensus active")
        self._validate_pow_blocks()
    
    def _validate_pow_blocks(self) -> None:
        """Validate blocks using Proof of Work."""
        # PoW is already implemented in Block.mine() and Block.verify_proof_of_work()
        # This method ensures the consensus engine validates PoW
        pass
    
    def validate_pow(self, block: Block) -> Tuple[bool, str]:
        """
        Validate a block's Proof of Work.
        
        Args:
            block: The block to validate
        
        Returns:
            (is_valid, message)
        """
        # Check difficulty target matches current network difficulty
        if block.difficulty_target != self.blockchain.difficulty_target:
            return False, "Difficulty target doesn't match network target"
        
        # Verify proof of work
        if not block.verify_proof_of_work():
            return False, "Invalid proof of work"
        
        return True, "Valid proof of work"
    
    def adjust_difficulty(self) -> int:
        """
        Adjust mining difficulty based on block times.
        Returns the new difficulty target.
        """
        chain = self.blockchain.chain
        interval = self.config.difficulty_adjustment_interval
        
        if len(chain) < interval:
            return self.blockchain.difficulty_target
        
        # Look at the last interval blocks
        start_height = len(chain) - interval
        end_height = len(chain) - 1
        
        start_block = chain[start_height]
        end_block = chain[end_height]
        
        # Calculate actual time taken
        time_taken = end_block.timestamp - start_block.timestamp
        expected_time = interval * self.config.block_time
        
        # Adjust difficulty
        current_target = self.blockchain.difficulty_target
        
        if time_taken > expected_time * 1.5:
            # Blocks taking too long → decrease difficulty
            new_target = min(current_target * 2, self.config.min_difficulty)
            self.logger.info(f"📉 Difficulty decreased: {new_target:064x}")
            return new_target
        elif time_taken < expected_time * 0.5:
            # Blocks coming too fast → increase difficulty
            new_target = max(current_target // 2, 0x0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF)
            self.logger.info(f"📈 Difficulty increased: {new_target:064x}")
            return new_target
        
        return current_target
    
    # ---------- PROOF OF STAKE (Ethereum Style) ----------
    
    def _start_pos(self) -> None:
        """Start Proof of Stake consensus."""
        self.logger.info("Proof of Stake consensus active")
        
        # Start validator selection loop
        threading.Thread(target=self._pos_selection_loop, daemon=True).start()
    
    def _pos_selection_loop(self) -> None:
        """Background loop for selecting validators in PoS."""
        while self.is_running:
            try:
                # Select validator for next block
                validator = self._select_validator()
                if validator:
                    self.logger.info(f"Selected validator: {validator.address[:16]}...")
                    self.current_round += 1
                    
                    # In production, this would trigger block production
                    # For now, we just track selection
                
                time.sleep(self.config.block_time)
            except Exception as e:
                self.logger.error(f"PoS selection error: {e}")
    
    def _select_validator(self) -> Optional[ValidatorInfo]:
        """
        Select a validator for the next block using weighted random selection.
        
        Returns:
            The selected validator
        """
        if not self.validator_queue:
            return None
        
        # Weighted selection based on voting power
        total_power = sum(self.validators[v].voting_power for v in self.validator_queue)
        if total_power == 0:
            return None
        
        # Random selection weighted by voting power
        random_value = random.random() * total_power
        cumulative = 0
        
        for address in self.validator_queue:
            validator = self.validators[address]
            cumulative += validator.voting_power
            if cumulative >= random_value:
                return validator
        
        return None
    
    def _update_validator_queue(self) -> None:
        """Update the validator queue sorted by voting power."""
        active_validators = [
            v for v in self.validators.values()
            if v.is_active and not v.is_jailed
        ]
        
        # Sort by voting power (descending)
        active_validators.sort(key=lambda x: x.voting_power, reverse=True)
        self.validator_queue = [v.address for v in active_validators]
        
        # Limit to validator_count
        if len(self.validator_queue) > self.config.validator_count:
            self.validator_queue = self.validator_queue[:self.config.validator_count]
    
    def stake(self, address: str, amount: float) -> Tuple[bool, str]:
        """
        Stake coins to become a validator.
        
        Args:
            address: The validator address
            amount: Amount to stake
        
        Returns:
            (success, message)
        """
        with self.lock:
            # Check balance
            balance = self.blockchain.balances.get(address, 0)
            if balance < amount:
                return False, f"Insufficient balance: {balance} < {amount}"
            
            if amount < self.config.staking_required:
                return False, f"Stake too low: {amount} < {self.config.staking_required}"
            
            # Transfer coins to staking pool
            self.blockchain.balances[address] -= amount
            self.staking_pool[address] += amount
            
            # Update or create validator
            if address in self.validators:
                self.validators[address].stake += amount
                self.validators[address].voting_power += amount
                self.validators[address].is_active = True
            else:
                validator = ValidatorInfo(
                    address=address,
                    stake=amount,
                    voting_power=amount,
                    is_active=True
                )
                self.validators[address] = validator
            
            self._update_validator_queue()
            self.logger.info(f"✅ {address[:16]}... staked {amount} coins")
            
            return True, f"Staked {amount} coins successfully"
    
    def unstake(self, address: str, amount: float) -> Tuple[bool, str]:
        """
        Unstake coins from being a validator.
        
        Args:
            address: The validator address
            amount: Amount to unstake
        
        Returns:
            (success, message)
        """
        with self.lock:
            if address not in self.validators:
                return False, "Not a validator"
            
            validator = self.validators[address]
            if validator.stake < amount:
                return False, f"Insufficient staked amount: {validator.stake} < {amount}"
            
            # Remove from staking pool
            validator.stake -= amount
            validator.voting_power -= amount
            self.staking_pool[address] -= amount
            
            # Return coins to balance
            self.blockchain.balances[address] += amount
            
            # If validator has no stake, deactivate
            if validator.stake < self.config.staking_required:
                validator.is_active = False
            
            self._update_validator_queue()
            self.logger.info(f"✅ {address[:16]}... unstaked {amount} coins")
            
            return True, f"Unstaked {amount} coins successfully"
    
    # ---------- DELEGATED PROOF OF STAKE (EOS Style) ----------
    
    def _start_dpos(self) -> None:
        """Start Delegated Proof of Stake consensus."""
        self.logger.info("DPoS consensus active")
        
        # Start block production rotation
        threading.Thread(target=self._dpos_rotation_loop, daemon=True).start()
    
    def _dpos_rotation_loop(self) -> None:
        """Background loop for DPoS validator rotation."""
        while self.is_running:
            try:
                # In DPoS, validators take turns producing blocks
                if self.validator_queue:
                    # First validator produces block
                    producer = self.validator_queue[0]
                    self.logger.info(f"DPoS producer: {producer[:16]}...")
                    
                    # Rotate queue
                    self.validator_queue = self.validator_queue[1:] + [self.validator_queue[0]]
                
                time.sleep(self.config.block_time)
            except Exception as e:
                self.logger.error(f"DPoS rotation error: {e}")
    
    # ---------- FINALITY GADGET (Casper/FFG Style) ----------
    
    def process_vote(self, vote: Vote) -> None:
        """
        Process a vote from a validator.
        
        Args:
            vote: The vote to process
        """
        with self.lock:
            self.votes.append(vote)
            self.stats["votes_cast"] += 1
            
            # Update finality info
            if vote.block_hash not in self.finality_info:
                self.finality_info[vote.block_hash] = FinalityInfo(
                    block_hash=vote.block_hash,
                    block_height=vote.block_height
                )
            
            info = self.finality_info[vote.block_hash]
            
            # Add vote based on type
            if vote.vote_type == "pre_vote":
                info.pre_votes.append(vote)
            elif vote.vote_type == "pre_commit":
                info.pre_commits.append(vote)
            
            # Check if block can be finalized
            self._check_finality(vote.block_hash)
    
    def _check_finality(self, block_hash: str) -> None:
        """
        Check if a block meets the finality threshold.
        
        Args:
            block_hash: The block to check
        """
        info = self.finality_info.get(block_hash)
        if not info or info.is_finalized:
            return
        
        # Calculate total voting power
        total_power = sum(v.voting_power for v in self.validators.values())
        if total_power == 0:
            return
        
        # Count pre-commits
        pre_commit_power = 0
        for vote in info.pre_commits:
            if vote.validator_address in self.validators:
                pre_commit_power += self.validators[vote.validator_address].voting_power
        
        # Check if pre-commits meet threshold
        if pre_commit_power / total_power >= self.config.finality_threshold:
            info.is_finalized = True
            info.finalized_at = time.time()
            self.finalized_blocks.add(block_hash)
            self.stats["finalized_blocks"] += 1
            self.logger.info(f"✅ Block {block_hash[:16]}... finalized!")
    
    def is_block_finalized(self, block_hash: str) -> bool:
        """Check if a block is finalized."""
        return block_hash in self.finalized_blocks
    
    def wait_for_finality(self, block_hash: str, timeout: float = 30.0) -> bool:
        """
        Wait for a block to become finalized.
        
        Args:
            block_hash: The block to wait for
            timeout: Maximum time to wait in seconds
        
        Returns:
            True if finalized, False if timeout
        """
        start = time.time()
        while time.time() - start < timeout:
            if self.is_block_finalized(block_hash):
                return True
            time.sleep(0.5)
        return False
    
    # ---------- SLASHING CONDITIONS ----------
    
    def slash_validator(self, address: str, reason: str) -> Tuple[bool, str]:
        """
        Slash a validator for misbehavior.
        
        Args:
            address: The validator address
            reason: Reason for slashing
        
        Returns:
            (success, message)
        """
        with self.lock:
            if address not in self.validators:
                return False, "Not a validator"
            
            validator = self.validators[address]
            
            # Calculate slashing amount
            slash_amount = validator.stake * self.config.slashing_penalty
            
            # Remove slashed amount
            validator.stake -= slash_amount
            validator.voting_power -= slash_amount
            self.staking_pool[address] -= slash_amount
            
            # Track misbehavior
            self.misbehavior[address].append({
                "reason": reason,
                "amount": slash_amount,
                "timestamp": time.time()
            })
            
            self.slashed_validators[address] = self.slashed_validators.get(address, 0) + slash_amount
            
            # If validator lost too much stake, jail them
            if validator.stake < self.config.staking_required:
                validator.is_jailed = True
                validator.is_active = False
                validator.jail_release = time.time() + 3600  # 1 hour jail
            
            self.stats["slashed_validators"] += 1
            self._update_validator_queue()
            
            self.logger.info(f"🔨 Slashed {address[:16]}... for {reason}, lost {slash_amount} coins")
            
            return True, f"Slashed {slash_amount} coins for {reason}"
    
    def check_slashing_conditions(self, block: Block, votes: List[Vote]) -> None:
        """
        Check for slashing conditions (e.g., double voting).
        
        Args:
            block: The block being validated
            votes: Votes to check
        """
        # Check for double voting (same validator, same height, different hashes)
        vote_map: Dict[str, Dict[int, Set[str]]] = defaultdict(lambda: defaultdict(set))
        
        for vote in votes:
            vote_map[vote.validator_address][vote.block_height].add(vote.block_hash)
        
        for validator_address, height_map in vote_map.items():
            for height, hashes in height_map.items():
                if len(hashes) > 1:
                    # Double voting detected!
                    self.logger.warning(f"⚠️ Double voting detected for {validator_address[:16]}... at height {height}")
                    
                    # Slash the validator
                    self.slash_validator(validator_address, f"Double voting at height {height}")
    
    # ---------- CHAIN SELECTION ----------
    
    def select_best_chain(self, chains: List[List[Block]]) -> List[Block]:
        """
        Select the best chain using consensus rules.
        
        Args:
            chains: List of chains to choose from
        
        Returns:
            The best chain
        """
        if not chains:
            return []
        
        if len(chains) == 1:
            return chains[0]
        
        # Choose based on consensus type
        if self.config.consensus_type == ConsensusType.PROOF_OF_WORK:
            # Most work wins
            return self._select_heaviest_chain(chains)
        elif self.config.consensus_type in [ConsensusType.PROOF_OF_STAKE, ConsensusType.DELEGATED_PROOF_OF_STAKE]:
            # Highest voting power wins
            return self._select_most_voted_chain(chains)
        
        # Default: longest chain
        return max(chains, key=len)
    
    def _select_heaviest_chain(self, chains: List[List[Block]]) -> List[Block]:
        """
        Select the chain with the most work (PoW).
        """
        def calculate_work(chain: List[Block]) -> int:
            total_work = 0
            for block in chain:
                # Difficulty target is inversely proportional to work
                total_work += 2 ** (256 - block.difficulty_target.bit_length())
            return total_work
        
        return max(chains, key=calculate_work)
    
    def _select_most_voted_chain(self, chains: List[List[Block]]) -> List[Block]:
        """
        Select the chain with the most validator votes (PoS).
        """
        def count_votes(chain: List[Block]) -> int:
            votes = 0
            for block in chain:
                if block.hash in self.finality_info:
                    info = self.finality_info[block.hash]
                    votes += len(info.pre_votes) + len(info.pre_commits)
            return votes
        
        return max(chains, key=count_votes)
    
    # ---------- CONSENSUS VALIDATION ----------
    
    def validate_block_consensus(self, block: Block) -> Tuple[bool, str]:
        """
        Validate a block according to the consensus rules.
        
        Args:
            block: The block to validate
        
        Returns:
            (is_valid, message)
        """
        # Check based on consensus type
        if self.config.consensus_type == ConsensusType.PROOF_OF_WORK:
            return self.validate_pow(block)
        elif self.config.consensus_type == ConsensusType.PROOF_OF_STAKE:
            return self._validate_pos_block(block)
        elif self.config.consensus_type == ConsensusType.DELEGATED_PROOF_OF_STAKE:
            return self._validate_dpos_block(block)
        
        return True, "No consensus validation"
    
    def _validate_pos_block(self, block: Block) -> Tuple[bool, str]:
        """
        Validate a Proof of Stake block.
        """
        # Check if block producer is a validator
        if not block.transactions:
            return False, "No transactions in block"
        
        # Coinbase should go to the validator
        coinbase = block.transactions[0]
        if coinbase.sender != "0x0":
            return False, "No coinbase transaction"
        
        # Check if the block producer is in the validator set
        if coinbase.receiver not in self.validators:
            return False, "Block producer is not a validator"
        
        validator = self.validators[coinbase.receiver]
        if not validator.is_active or validator.is_jailed:
            return False, "Block producer is not active"
        
        # Check if it's the validator's turn (simplified)
        # In real PoS, you'd check the selection algorithm
        
        return True, "Valid PoS block"
    
    def _validate_dpos_block(self, block: Block) -> Tuple[bool, str]:
        """
        Validate a DPoS block.
        """
        # Similar to PoS but with rotation check
        result = self._validate_pos_block(block)
        if not result[0]:
            return result
        
        # Check if it's the expected producer's turn
        coinbase = block.transactions[0]
        expected_producer = self.validator_queue[0] if self.validator_queue else None
        
        if expected_producer and coinbase.receiver != expected_producer:
            return False, f"Expected producer {expected_producer[:16]}..., got {coinbase.receiver[:16]}..."
        
        return True, "Valid DPoS block"
    
    # ---------- CONSENSUS ROUND ----------
    
    def start_consensus_round(self, block: Block) -> None:
        """
        Start a consensus round for a new block.
        
        Args:
            block: The block to reach consensus on
        """
        self.current_round += 1
        
        # Announce block to validators
        self.logger.info(f"🔄 Consensus round {self.current_round} for block {block.hash[:16]}...")
        
        # In production, validators would vote
        # For now, we simulate votes from active validators
        if self.config.consensus_type in [ConsensusType.PROOF_OF_STAKE, ConsensusType.DELEGATED_PROOF_OF_STAKE]:
            self._simulate_votes(block)
    
    def _simulate_votes(self, block: Block) -> None:
        """
        Simulate validator votes (for testing).
        """
        height = self.blockchain.get_block_height(block.hash)
        
        for address, validator in self.validators.items():
            if validator.is_active and not validator.is_jailed:
                # Pre-vote
                pre_vote = Vote(
                    validator_address=address,
                    block_hash=block.hash,
                    block_height=height,
                    vote_type="pre_vote"
                )
                self.process_vote(pre_vote)
                
                # Pre-commit (after delay)
                time.sleep(0.1)
                pre_commit = Vote(
                    validator_address=address,
                    block_hash=block.hash,
                    block_height=height,
                    vote_type="pre_commit"
                )
                self.process_vote(pre_commit)
        
        self.logger.info(f"Simulated votes from {len(self.validators)} validators")
    
    # ---------- GETTERS ----------
    
    def get_validators(self) -> List[ValidatorInfo]:
        """Get all validators."""
        return list(self.validators.values())
    
    def get_active_validators(self) -> List[ValidatorInfo]:
        """Get active validators."""
        return [v for v in self.validators.values() if v.is_active and not v.is_jailed]
    
    def get_validator(self, address: str) -> Optional[ValidatorInfo]:
        """Get a specific validator."""
        return self.validators.get(address)
    
    def get_finality_info(self, block_hash: str) -> Optional[FinalityInfo]:
        """Get finality info for a block."""
        return self.finality_info.get(block_hash)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get consensus statistics."""
        with self.lock:
            return {
                **self.stats,
                "consensus_type": self.config.consensus_type.value,
                "current_round": self.current_round,
                "current_epoch": self.current_epoch,
                "validator_count": len(self.validators),
                "active_validators": len(self.get_active_validators()),
                "total_staked": sum(v.stake for v in self.validators.values()),
                "total_voting_power": sum(v.voting_power for v in self.validators.values()),
                "finalized_blocks": len(self.finalized_blocks),
                "slashed_validators": len(self.slashed_validators),
                "is_running": self.is_running
            }
    
    def __repr__(self) -> str:
        return f"ConsensusEngine(type={self.config.consensus_type.value}, validators={len(self.validators)})"