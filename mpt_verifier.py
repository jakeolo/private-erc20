"""
Merkle Patricia Trie (MPT) Proof Verifier for ERC20 Token Balances.

This module verifies that an ERC20 token balance is correctly included in 
Ethereum's storage trie given the storage root and a proof.
"""

import rlp
from eth_hash.auto import keccak
from typing import List, Tuple, Optional
from dataclasses import dataclass


@dataclass
class AccountState:
    """Represents an Ethereum account state."""
    nonce: int
    balance: int
    storage_root: bytes
    code_hash: bytes


def bytes_to_nibbles(data: bytes) -> List[int]:
    """Convert bytes to nibbles (half-bytes)."""
    nibbles = []
    for byte in data:
        nibbles.append(byte >> 4)
        nibbles.append(byte & 0x0F)
    return nibbles


def nibbles_to_bytes(nibbles: List[int]) -> bytes:
    """Convert nibbles back to bytes."""
    if len(nibbles) % 2 != 0:
        nibbles = [0] + nibbles
    result = []
    for i in range(0, len(nibbles), 2):
        result.append((nibbles[i] << 4) | nibbles[i + 1])
    return bytes(result)


def decode_compact_path(encoded: bytes) -> Tuple[List[int], bool]:
    """
    Decode HP (Hex Prefix) encoded path.
    
    Returns:
        Tuple of (nibbles, is_leaf)
    """
    if len(encoded) == 0:
        return [], False
    
    first_nibble = encoded[0] >> 4
    is_leaf = first_nibble >= 2
    has_odd_length = first_nibble % 2 == 1
    
    nibbles = bytes_to_nibbles(encoded)
    
    # Remove the prefix
    if has_odd_length:
        nibbles = nibbles[1:]  # Skip only the flag nibble
    else:
        nibbles = nibbles[2:]  # Skip flag nibble and padding nibble
    
    return nibbles, is_leaf


def verify_mpt_proof(
    root_hash: bytes,
    key: bytes,
    proof: List[bytes],
    expected_value: Optional[bytes] = None
) -> Tuple[bool, Optional[bytes]]:
    """
    Verify a Merkle Patricia Trie proof.
    
    Args:
        root_hash: The root hash (32 bytes)
        key: The key to verify (already hashed with keccak256)
        proof: List of RLP-encoded proof nodes
        expected_value: Optional expected value to check against
        
    Returns:
        Tuple of (is_valid, retrieved_value)
    """
    if not proof:
        return False, None
    
    # Convert key to nibbles
    key_nibbles = bytes_to_nibbles(key)
    key_index = 0
    
    current_hash = root_hash
    value = None
    
    for i, node_rlp in enumerate(proof):
        # Verify node hash matches expected
        if len(node_rlp) >= 32:
            node_hash = keccak(node_rlp)
            if node_hash != current_hash:
                return False, None
        else:
            # For inline nodes (< 32 bytes), the node itself is embedded
            if node_rlp != current_hash:
                return False, None
        
        # Decode the node
        try:
            node = rlp.decode(node_rlp)
        except Exception:
            return False, None
        
        if len(node) == 17:
            # Branch node: 16 children + value
            if key_index >= len(key_nibbles):
                # We've consumed all key nibbles, value should be in slot 16
                value = node[16]
                break
            
            # Get next child
            nibble = key_nibbles[key_index]
            key_index += 1
            
            child = node[nibble]
            if not child:
                return False, None
            
            if len(child) == 32:
                current_hash = bytes(child)
            else:
                # Inline node
                current_hash = bytes(child)
                
        elif len(node) == 2:
            # Extension or Leaf node
            path, is_leaf = decode_compact_path(bytes(node[0]))
            
            # Check if path matches remaining key
            remaining_key = key_nibbles[key_index:]
            
            if is_leaf:
                # Leaf node - path should match exactly
                if path == remaining_key:
                    value = bytes(node[1])
                    break
                else:
                    return False, None
            else:
                # Extension node - path should be prefix of remaining key
                if len(path) > len(remaining_key):
                    return False, None
                    
                if remaining_key[:len(path)] != path:
                    return False, None
                
                key_index += len(path)
                
                child = node[1]
                if len(child) == 32:
                    current_hash = bytes(child)
                else:
                    current_hash = bytes(child)
        else:
            return False, None
    
    if value is None:
        return False, None
    
    if expected_value is not None and value != expected_value:
        return False, None
    
    return True, value


def decode_account_state(rlp_data: bytes) -> AccountState:
    """
    Decode RLP-encoded account state.
    
    Account state is: [nonce, balance, storageRoot, codeHash]
    """
    decoded = rlp.decode(rlp_data)
    
    if len(decoded) != 4:
        raise ValueError(f"Invalid account state: expected 4 fields, got {len(decoded)}")
    
    nonce = int.from_bytes(decoded[0], 'big') if decoded[0] else 0
    balance = int.from_bytes(decoded[1], 'big') if decoded[1] else 0
    storage_root = bytes(decoded[2])
    code_hash = bytes(decoded[3])
    
    return AccountState(
        nonce=nonce,
        balance=balance,
        storage_root=storage_root,
        code_hash=code_hash
    )


def encode_account_state(account: AccountState) -> bytes:
    """Encode account state to RLP."""
    def int_to_bytes(n: int) -> bytes:
        if n == 0:
            return b''
        return n.to_bytes((n.bit_length() + 7) // 8, 'big')
    
    return rlp.encode([
        int_to_bytes(account.nonce),
        int_to_bytes(account.balance),
        account.storage_root,
        account.code_hash
    ])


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


def decode_storage_value(rlp_data: bytes) -> int:
    """
    Decode an RLP-encoded storage value to an integer.
    
    Storage values are RLP-encoded, so we need to decode first.
    """
    if not rlp_data:
        return 0
    
    try:
        decoded = rlp.decode(rlp_data)
        if isinstance(decoded, bytes):
            return int.from_bytes(decoded, 'big') if decoded else 0
        return 0
    except Exception:
        # If RLP decode fails, try direct interpretation
        return int.from_bytes(rlp_data, 'big') if rlp_data else 0


def verify_account_proof(
    state_root: bytes,
    address: bytes,
    account_proof: List[bytes]
) -> Tuple[bool, Optional[AccountState]]:
    """
    Verify an account proof and return the account state.
    
    Args:
        state_root: The state root from the block header (32 bytes)
        address: The Ethereum address (20 bytes)
        account_proof: List of RLP-encoded proof nodes
        
    Returns:
        Tuple of (is_valid, account_state if valid)
    """
    # Key in state trie is keccak256(address)
    key = keccak(address)
    
    # Verify the proof
    is_valid, account_rlp = verify_mpt_proof(
        root_hash=state_root,
        key=key,
        proof=account_proof
    )
    
    if not is_valid or account_rlp is None:
        return False, None
    
    # Decode account state
    try:
        account = decode_account_state(account_rlp)
    except Exception as e:
        print(f"Failed to decode account state: {e}")
        return False, None
    
    return True, account


def verify_storage_proof(
    storage_root: bytes,
    storage_slot: bytes,
    storage_proof: List[bytes],
    expected_value: int = None
) -> Tuple[bool, Optional[int]]:
    """
    Verify a storage proof and return the storage value.
    
    Args:
        storage_root: The storage root from the account state (32 bytes)
        storage_slot: The storage slot key (32 bytes)
        storage_proof: List of RLP-encoded proof nodes
        expected_value: Optional expected value (used to validate 0 proofs)
        
    Returns:
        Tuple of (is_valid, storage_value if valid)
    """
    # Empty trie root (keccak256(RLP([])))
    EMPTY_TRIE_ROOT = bytes.fromhex('56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421')
    
    # Handle empty storage trie
    if storage_root == EMPTY_TRIE_ROOT:
        # Empty trie means all values are 0
        if not storage_proof or len(storage_proof) == 0:
            return True, 0
        return False, None
    
    # Handle empty proof for non-empty trie
    if not storage_proof or len(storage_proof) == 0:
        # If we expect 0 and there's no proof, that's valid for exclusion
        if expected_value == 0:
            return True, 0
        return False, None
    
    # Key in storage trie is keccak256(slot)
    key = keccak(storage_slot)
    
    # Verify the proof
    is_valid, value_rlp = verify_mpt_proof(
        root_hash=storage_root,
        key=key,
        proof=storage_proof
    )
    
    if not is_valid or value_rlp is None:
        # If proof verification failed but we expect 0, 
        # it might be an exclusion proof
        if expected_value == 0:
            # Try to verify as exclusion proof
            is_exclusion = verify_exclusion_proof(
                root_hash=storage_root,
                key=key,
                proof=storage_proof
            )
            if is_exclusion:
                return True, 0
        return False, None
    
    # Decode storage value
    value = decode_storage_value(value_rlp)
    
    return True, value


def verify_exclusion_proof(
    root_hash: bytes,
    key: bytes,
    proof: List[bytes]
) -> bool:
    """
    Verify that a key does NOT exist in the trie (exclusion proof).
    
    This handles the case where a storage slot has never been set
    and thus has value 0.
    """
    if not proof:
        return False
    
    key_nibbles = bytes_to_nibbles(key)
    key_index = 0
    current_hash = root_hash
    
    for node_rlp in proof:
        # Verify node hash
        if len(node_rlp) >= 32:
            node_hash = keccak(node_rlp)
            if node_hash != current_hash:
                return False
        
        try:
            node = rlp.decode(node_rlp)
        except Exception:
            return False
        
        if len(node) == 17:
            # Branch node
            if key_index >= len(key_nibbles):
                return False
            
            nibble = key_nibbles[key_index]
            key_index += 1
            child = node[nibble]
            
            if not child or child == b'':
                # Empty child means key doesn't exist - valid exclusion
                return True
            
            if len(child) == 32:
                current_hash = bytes(child)
            else:
                current_hash = bytes(child)
                
        elif len(node) == 2:
            # Extension or Leaf node
            path, is_leaf = decode_compact_path(bytes(node[0]))
            remaining_key = key_nibbles[key_index:]
            
            if is_leaf:
                # If it's a leaf and path doesn't match, key doesn't exist
                if path != remaining_key:
                    return True
                return False
            else:
                # Extension node
                if len(path) > len(remaining_key):
                    return True  # Key is shorter than path - doesn't exist
                if remaining_key[:len(path)] != path:
                    return True  # Path diverges - key doesn't exist
                
                key_index += len(path)
                child = node[1]
                if len(child) == 32:
                    current_hash = bytes(child)
                else:
                    current_hash = bytes(child)
        else:
            return False
    
    return False


def verify_erc20_balance(
    state_root: bytes,
    token_address: bytes,
    holder_address: bytes,
    expected_balance: int,
    account_proof: List[bytes],
    storage_proof: List[bytes],
    mapping_slot: int = 0
) -> Tuple[bool, Optional[dict]]:
    """
    Verify an ERC20 token balance using MPT proofs.
    
    Args:
        state_root: The state root from the block header (32 bytes)
        token_address: The ERC20 token contract address (20 bytes)
        holder_address: The token holder's address (20 bytes)
        expected_balance: The expected token balance
        account_proof: Proof nodes for the token contract account
        storage_proof: Proof nodes for the balance storage slot
        mapping_slot: The storage slot of the balances mapping (default: 0)
        
    Returns:
        Tuple of (is_valid, details dict if valid)
    """
    # Step 1: Verify account proof to get storage root
    account_valid, account = verify_account_proof(
        state_root=state_root,
        address=token_address,
        account_proof=account_proof
    )
    
    if not account_valid or account is None:
        return False, {'error': 'Account proof verification failed'}
    
    # Step 2: Calculate the storage slot for the balance
    storage_slot = calculate_erc20_balance_slot(holder_address, mapping_slot)
    
    # Step 3: Verify storage proof against the account's storage root
    storage_valid, balance = verify_storage_proof(
        storage_root=account.storage_root,
        storage_slot=storage_slot,
        storage_proof=storage_proof,
        expected_value=expected_balance
    )
    
    if not storage_valid or balance is None:
        return False, {'error': 'Storage proof verification failed'}
    
    # Step 4: Check balance matches expected
    if balance != expected_balance:
        return False, {
            'error': f'Balance mismatch: expected {expected_balance}, got {balance}',
            'actual_balance': balance
        }
    
    return True, {
        'balance': balance,
        'storage_slot': '0x' + storage_slot.hex(),
        'storage_root': '0x' + account.storage_root.hex()
    }


class ERC20BalanceVerifier:
    """
    High-level verifier for ERC20 token balance proofs.
    
    Usage:
        verifier = ERC20BalanceVerifier()
        result = verifier.verify(
            state_root="0x...",
            token_address="0x...",
            holder_address="0x...",
            balance=1000000000000000000,
            account_proof=["0x...", ...],
            storage_proof=["0x...", ...]
        )
    """
    
    def __init__(self):
        pass
    
    def _normalize_hex(self, value: str | bytes) -> bytes:
        """Convert hex string to bytes."""
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            if value.startswith('0x'):
                value = value[2:]
            return bytes.fromhex(value)
        raise ValueError(f"Cannot convert {type(value)} to bytes")
    
    def verify(
        self,
        state_root: str | bytes,
        token_address: str | bytes,
        holder_address: str | bytes,
        balance: int,
        account_proof: List[str | bytes],
        storage_proof: List[str | bytes],
        mapping_slot: int = 0
    ) -> dict:
        """
        Verify an ERC20 token balance proof.
        
        Args:
            state_root: State root from block header
            token_address: ERC20 token contract address
            holder_address: Token holder address
            balance: Expected token balance (in token's smallest unit)
            account_proof: Account proof nodes for the token contract
            storage_proof: Storage proof nodes for the balance slot
            mapping_slot: Storage slot of balances mapping (default: 0)
            
        Returns:
            dict with 'valid' and optionally 'error' or 'details' keys
        """
        try:
            state_root_bytes = self._normalize_hex(state_root)
            token_address_bytes = self._normalize_hex(token_address)
            holder_address_bytes = self._normalize_hex(holder_address)
            account_proof_bytes = [self._normalize_hex(p) for p in account_proof]
            storage_proof_bytes = [self._normalize_hex(p) for p in storage_proof]
            
            is_valid, details = verify_erc20_balance(
                state_root=state_root_bytes,
                token_address=token_address_bytes,
                holder_address=holder_address_bytes,
                expected_balance=balance,
                account_proof=account_proof_bytes,
                storage_proof=storage_proof_bytes,
                mapping_slot=mapping_slot
            )
            
            if not is_valid:
                return {
                    'valid': False,
                    'error': details.get('error', 'Verification failed') if details else 'Verification failed'
                }
            
            return {
                'valid': True,
                'details': details
            }
            
        except Exception as e:
            return {
                'valid': False,
                'error': str(e)
            }
    
    def calculate_storage_slot(
        self,
        holder_address: str | bytes,
        mapping_slot: int = 0
    ) -> str:
        """
        Calculate the storage slot for a holder's balance.
        
        Useful for debugging or fetching proofs manually.
        """
        holder_bytes = self._normalize_hex(holder_address)
        slot = calculate_erc20_balance_slot(holder_bytes, mapping_slot)
        return '0x' + slot.hex()


# Keep the old AccountProofVerifier for backwards compatibility
class AccountProofVerifier:
    """
    Verifier for Ethereum account (ETH balance) proofs.
    For ERC20 tokens, use ERC20BalanceVerifier instead.
    """
    
    def __init__(self):
        pass
    
    def _normalize_hex(self, value: str | bytes) -> bytes:
        """Convert hex string to bytes."""
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            if value.startswith('0x'):
                value = value[2:]
            return bytes.fromhex(value)
        raise ValueError(f"Cannot convert {type(value)} to bytes")
    
    def verify(
        self,
        state_root: str | bytes,
        address: str | bytes,
        balance: int,
        proof: List[str | bytes],
        nonce: Optional[int] = None,
        storage_hash: Optional[str | bytes] = None,
        code_hash: Optional[str | bytes] = None
    ) -> dict:
        """Verify an ETH balance proof."""
        try:
            state_root_bytes = self._normalize_hex(state_root)
            address_bytes = self._normalize_hex(address)
            proof_bytes = [self._normalize_hex(p) for p in proof]
            
            is_valid, account = verify_account_proof(
                state_root=state_root_bytes,
                address=address_bytes,
                account_proof=proof_bytes
            )
            
            if not is_valid or account is None:
                return {'valid': False, 'error': 'Proof verification failed'}
            
            if account.balance != balance:
                return {'valid': False, 'error': f'Balance mismatch: expected {balance}, got {account.balance}'}
            
            if nonce is not None and account.nonce != nonce:
                return {'valid': False, 'error': f'Nonce mismatch'}
            
            if storage_hash is not None:
                expected = self._normalize_hex(storage_hash)
                if account.storage_root != expected:
                    return {'valid': False, 'error': 'Storage hash mismatch'}
            
            if code_hash is not None:
                expected = self._normalize_hex(code_hash)
                if account.code_hash != expected:
                    return {'valid': False, 'error': 'Code hash mismatch'}
            
            return {
                'valid': True,
                'account': {
                    'nonce': account.nonce,
                    'balance': account.balance,
                    'storage_root': '0x' + account.storage_root.hex(),
                    'code_hash': '0x' + account.code_hash.hex()
                }
            }
            
        except Exception as e:
            return {'valid': False, 'error': str(e)}
