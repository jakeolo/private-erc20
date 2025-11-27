"""
ERC20 Token Balance Proof Generator.

This module fetches ERC20 token balance proofs from an Ethereum node
using the eth_getProof RPC method.
"""

from web3 import Web3
from dataclasses import dataclass
from typing import List, Optional
from eth_hash.auto import keccak
import json


def calculate_erc20_balance_slot(holder_address: bytes, mapping_slot: int = 0) -> bytes:
    """
    Calculate the storage slot for an ERC20 balance.
    
    For a mapping `mapping(address => uint256) balances` at slot N,
    the storage slot for address A is: keccak256(abi.encode(A, N))
    
    Args:
        holder_address: The token holder's address (20 bytes)
        mapping_slot: The storage slot of the balances mapping (usually 0)
        
    Returns:
        The storage slot as 32 bytes
    """
    # Pad address to 32 bytes (left-padded with zeros)
    address_padded = holder_address.rjust(32, b'\x00')
    # Encode slot as 32 bytes (big-endian)
    slot_padded = mapping_slot.to_bytes(32, 'big')
    # Concatenate and hash
    return keccak(address_padded + slot_padded)


@dataclass
class ERC20BalanceProof:
    """Contains all data needed to verify an ERC20 token balance."""
    token_address: str
    holder_address: str
    block_number: int
    state_root: str
    balance: int
    storage_slot: str
    storage_hash: str
    account_proof: List[str]
    storage_proof: List[str]
    mapping_slot: int
    
    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            'token_address': self.token_address,
            'holder_address': self.holder_address,
            'block_number': self.block_number,
            'state_root': self.state_root,
            'balance': str(self.balance),
            'storage_slot': self.storage_slot,
            'storage_hash': self.storage_hash,
            'account_proof': self.account_proof,
            'storage_proof': self.storage_proof,
            'mapping_slot': self.mapping_slot
        }
    
    def to_json(self, indent: int = 2) -> str:
        """Convert to JSON string."""
        return json.dumps(self.to_dict(), indent=indent)
    
    @classmethod
    def from_dict(cls, data: dict) -> 'ERC20BalanceProof':
        """Create from dictionary."""
        return cls(
            token_address=data['token_address'],
            holder_address=data['holder_address'],
            block_number=data['block_number'],
            state_root=data['state_root'],
            balance=int(data['balance']),
            storage_slot=data['storage_slot'],
            storage_hash=data['storage_hash'],
            account_proof=data['account_proof'],
            storage_proof=data['storage_proof'],
            mapping_slot=data.get('mapping_slot', 0)
        )
    
    @classmethod
    def from_json(cls, json_str: str) -> 'ERC20BalanceProof':
        """Create from JSON string."""
        return cls.from_dict(json.loads(json_str))


class ProofGenerator:
    """
    Generates ERC20 token balance proofs from an Ethereum node.
    
    Usage:
        generator = ProofGenerator("https://eth-mainnet.g.alchemy.com/v2/YOUR_KEY")
        proof = generator.get_erc20_balance_proof(
            token_address="0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",  # USDC
            holder_address="0x...",
            block_number=12345678
        )
    """
    
    def __init__(self, rpc_url: str):
        """
        Initialize the proof generator.
        
        Args:
            rpc_url: Ethereum JSON-RPC endpoint URL
        """
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        
        if not self.w3.is_connected():
            raise ConnectionError(f"Failed to connect to {rpc_url}")
    
    def get_block_state_root(self, block_number: int | str = 'latest') -> tuple[str, int]:
        """
        Get the state root for a specific block.
        
        Args:
            block_number: Block number or 'latest'
            
        Returns:
            Tuple of (state_root, actual_block_number)
        """
        block = self.w3.eth.get_block(block_number)
        return block['stateRoot'].hex(), block['number']
    
    def get_erc20_balance_proof(
        self,
        token_address: str,
        holder_address: str,
        block_number: int | str = 'latest',
        mapping_slot: int = 0
    ) -> ERC20BalanceProof:
        """
        Get an ERC20 token balance proof.
        
        Args:
            token_address: ERC20 token contract address
            holder_address: Token holder address
            block_number: Block number or 'latest'
            mapping_slot: Storage slot of the balances mapping (default: 0)
            
        Returns:
            ERC20BalanceProof containing all verification data
        """
        # Normalize addresses
        token_address = Web3.to_checksum_address(token_address)
        holder_address = Web3.to_checksum_address(holder_address)
        
        # Get block info for state root
        state_root, actual_block_number = self.get_block_state_root(block_number)
        
        # Calculate the storage slot for the holder's balance
        holder_bytes = bytes.fromhex(holder_address[2:])
        storage_slot = calculate_erc20_balance_slot(holder_bytes, mapping_slot)
        storage_slot_hex = '0x' + storage_slot.hex()
        
        # Get the proof using eth_getProof
        proof_response = self.w3.eth.get_proof(
            token_address,
            [storage_slot_hex],
            actual_block_number
        )
        
        # Extract the storage proof for our slot
        storage_proofs = proof_response['storageProof']
        if not storage_proofs:
            raise ValueError("No storage proof returned")
        
        storage_proof_data = storage_proofs[0]
        # Convert balance to int (web3 returns HexBytes or int depending on version)
        balance_raw = storage_proof_data['value']
        if isinstance(balance_raw, int):
            balance = balance_raw
        else:
            balance = int(balance_raw.hex(), 16) if balance_raw else 0
        
        return ERC20BalanceProof(
            token_address=token_address,
            holder_address=holder_address,
            block_number=actual_block_number,
            state_root=state_root,
            balance=balance,
            storage_slot=storage_slot_hex,
            storage_hash=proof_response['storageHash'].hex(),
            account_proof=[p.hex() for p in proof_response['accountProof']],
            storage_proof=[p.hex() for p in storage_proof_data['proof']],
            mapping_slot=mapping_slot
        )
    
    def get_erc20_balance(
        self,
        token_address: str,
        holder_address: str,
        block_number: int | str = 'latest'
    ) -> int:
        """
        Get ERC20 balance by calling the contract (no proof).
        
        Args:
            token_address: ERC20 token contract address
            holder_address: Token holder address
            block_number: Block number or 'latest'
            
        Returns:
            Token balance
        """
        # ERC20 balanceOf(address) function selector
        balance_of_selector = '0x70a08231'
        # Encode the holder address (32 bytes, left-padded)
        holder_padded = holder_address[2:].lower().zfill(64)
        data = balance_of_selector + holder_padded
        
        result = self.w3.eth.call(
            {
                'to': Web3.to_checksum_address(token_address),
                'data': data
            },
            block_number
        )
        
        return int.from_bytes(result, 'big')
    
    def get_latest_block_number(self) -> int:
        """Get the latest block number."""
        return self.w3.eth.block_number
    
    def find_mapping_slot(
        self,
        token_address: str,
        holder_address: str,
        expected_balance: int,
        block_number: int | str = 'latest',
        max_slot: int = 20
    ) -> Optional[int]:
        """
        Try to find the correct mapping slot for a token's balances.
        
        Different tokens may store balances in different slots.
        Common slots:
        - 0: OpenZeppelin ERC20
        - 2: Some older tokens
        - 9: USDT
        
        Args:
            token_address: ERC20 token contract address
            holder_address: Token holder with known balance
            expected_balance: The known balance of the holder
            block_number: Block number to check
            max_slot: Maximum slot to try
            
        Returns:
            The mapping slot number, or None if not found
        """
        token_address = Web3.to_checksum_address(token_address)
        holder_address = Web3.to_checksum_address(holder_address)
        _, actual_block = self.get_block_state_root(block_number)
        
        holder_bytes = bytes.fromhex(holder_address[2:])
        
        for slot in range(max_slot):
            storage_slot = calculate_erc20_balance_slot(holder_bytes, slot)
            storage_slot_hex = '0x' + storage_slot.hex()
            
            try:
                proof_response = self.w3.eth.get_proof(
                    token_address,
                    [storage_slot_hex],
                    actual_block
                )
                
                if proof_response['storageProof']:
                    value_raw = proof_response['storageProof'][0]['value']
                    # Convert to int (web3 returns HexBytes or int)
                    if isinstance(value_raw, int):
                        value = value_raw
                    else:
                        value = int(value_raw.hex(), 16) if value_raw else 0
                    
                    if value == expected_balance:
                        return slot
                    elif value > 0:
                        # Debug: show non-zero values found
                        print(f"    Slot {slot}: found value {value} (expected {expected_balance})")
            except Exception as e:
                continue
        
        return None


def generate_erc20_proof(
    rpc_url: str,
    token_address: str,
    holder_address: str,
    block_number: int | str = 'latest',
    mapping_slot: int = 0
) -> ERC20BalanceProof:
    """
    Convenience function to generate an ERC20 balance proof.
    
    Args:
        rpc_url: Ethereum JSON-RPC endpoint
        token_address: ERC20 token contract address
        holder_address: Token holder address
        block_number: Block number or 'latest'
        mapping_slot: Storage slot of balances mapping
        
    Returns:
        ERC20BalanceProof
    """
    generator = ProofGenerator(rpc_url)
    return generator.get_erc20_balance_proof(
        token_address, holder_address, block_number, mapping_slot
    )


def generate_and_save_proof(
    rpc_url: str,
    token_address: str,
    holder_address: str,
    output_file: str,
    block_number: int | str = 'latest',
    mapping_slot: int = 0
) -> ERC20BalanceProof:
    """
    Generate a proof and save it to a file.
    
    Args:
        rpc_url: Ethereum JSON-RPC endpoint
        token_address: ERC20 token contract address
        holder_address: Token holder address
        output_file: Path to save the proof JSON
        block_number: Block number or 'latest'
        mapping_slot: Storage slot of balances mapping
        
    Returns:
        ERC20BalanceProof
    """
    proof = generate_erc20_proof(
        rpc_url, token_address, holder_address, block_number, mapping_slot
    )
    
    with open(output_file, 'w') as f:
        f.write(proof.to_json())
    
    return proof
