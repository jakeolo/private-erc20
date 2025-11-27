# ERC20 Token Balance MPT Proof Generator & Verifier

Generate and verify Merkle Patricia Trie (MPT) proofs for ERC20 token balances. This tool allows you to cryptographically prove that an address held a specific token balance at a given block, verified against the block's state root.

## How It Works

ERC20 token balances are stored in the token contract's **storage trie**, not directly in the account state. The verification process:

1. **Account Proof**: Proves the token contract exists and gets its storage root
2. **Storage Proof**: Proves the balance value at the calculated storage slot
3. **Storage Slot Calculation**: `keccak256(abi.encode(holder_address, mapping_slot))`

## Installation

```bash
# Using uv (recommended)
uv sync

# Or using pip
pip install -e .
```

## Quick Start

```bash
# Generate and verify a USDC balance proof
python main.py generate-and-verify \
  --rpc-url https://eth.llamarpc.com \
  --token 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 \
  --holder 0xYourAddress \
  --decimals 6 \
  -o proof.json
```

## CLI Usage

### Generate a Proof

```bash
python main.py generate \
  --rpc-url https://eth.llamarpc.com \
  --token 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 \
  --holder 0xYourAddress \
  --block 18500000 \
  --decimals 6 \
  -o proof.json
```

### Verify a Proof

```bash
python main.py verify --proof-file proof.json --decimals 6
```

Override values for verification:

```bash
python main.py verify \
  --proof-file proof.json \
  --balance 1000000000
```

### Find Mapping Slot

Different tokens may store balances in different storage slots. Use this to find the correct slot:

```bash
python main.py find-slot \
  --rpc-url https://eth.llamarpc.com \
  --token 0xdAC17F958D2ee523a2206206994597C13D831ec7 \
  --holder 0xAddressWithBalance
```

Common mapping slots:
- **0**: OpenZeppelin ERC20 (most common)
- **2**: Some older tokens
- **9**: USDT (Tether)

### Calculate Storage Slot

```bash
python main.py slot --holder 0xYourAddress --slot 0
```

### Show Proof Info

```bash
python main.py info proof.json --decimals 6
```

## Programmatic Usage

### Generating Proofs

```python
from proof_generator import ProofGenerator

generator = ProofGenerator("https://eth.llamarpc.com")

# Generate ERC20 balance proof
proof = generator.get_erc20_balance_proof(
    token_address="0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",  # USDC
    holder_address="0xYourAddress",
    block_number=18500000,
    mapping_slot=0  # Usually 0 for standard ERC20
)

print(f"Balance: {proof.balance / 1e6} USDC")  # USDC has 6 decimals
print(f"State Root: 0x{proof.state_root}")
print(f"Storage Slot: {proof.storage_slot}")

# Save to file
with open("proof.json", "w") as f:
    f.write(proof.to_json())
```

### Verifying Proofs

```python
from mpt_verifier import ERC20BalanceVerifier

verifier = ERC20BalanceVerifier()

result = verifier.verify(
    state_root="0x...",
    token_address="0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    holder_address="0xYourAddress",
    balance=1000000000,  # 1000 USDC (6 decimals)
    account_proof=["0x...", ...],
    storage_proof=["0x...", ...],
    mapping_slot=0
)

if result['valid']:
    print("Proof is valid!")
    print(f"Verified balance: {result['details']['balance']}")
else:
    print(f"Invalid: {result['error']}")
```

### Finding the Mapping Slot

```python
from proof_generator import ProofGenerator

generator = ProofGenerator("https://eth.llamarpc.com")

# Get the actual balance first
actual_balance = generator.get_erc20_balance(
    token_address="0xdAC17F958D2ee523a2206206994597C13D831ec7",  # USDT
    holder_address="0xAddressWithBalance"
)

# Find which slot stores this balance
slot = generator.find_mapping_slot(
    token_address="0xdAC17F958D2ee523a2206206994597C13D831ec7",
    holder_address="0xAddressWithBalance",
    expected_balance=actual_balance
)

print(f"Mapping slot: {slot}")  # Should be 2 for USDT
```

## Proof JSON Format

```json
{
  "token_address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  "holder_address": "0xYourAddress",
  "block_number": 18500000,
  "state_root": "0x...",
  "balance": "1000000000",
  "storage_slot": "0x...",
  "storage_hash": "0x...",
  "mapping_slot": 0,
  "account_proof": ["0x...", ...],
  "storage_proof": ["0x...", ...]
}
```

## Verification Flow

```
                    Block Header
                         │
                    State Root
                         │
            ┌────────────┴────────────┐
            │    Account Proof        │
            │  (Token Contract)       │
            └────────────┬────────────┘
                         │
                  Storage Root
                         │
            ┌────────────┴────────────┐
            │    Storage Proof        │
            │  (Balance Slot)         │
            └────────────┬────────────┘
                         │
                   Token Balance
```
