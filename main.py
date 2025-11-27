"""
ERC20 Token Balance MPT Proof Generator and Verifier.

CLI tool for generating and verifying Merkle Patricia Trie proofs
for ERC20 token balances.
"""

import argparse
import json
import sys

from proof_generator import ProofGenerator, ERC20BalanceProof
from mpt_verifier import ERC20BalanceVerifier


def cmd_generate(args):
    """Generate a proof for an ERC20 token balance."""
    try:
        print(f"Connecting to {args.rpc_url}...")
        generator = ProofGenerator(args.rpc_url)
        
        block = args.block if args.block else 'latest'
        print(f"Generating proof for {args.holder} balance in token {args.token} at block {block}...")
        print(f"Using mapping slot: {args.slot}")
        
        proof = generator.get_erc20_balance_proof(
            token_address=args.token,
            holder_address=args.holder,
            block_number=block,
            mapping_slot=args.slot
        )
        
        # Format balance with decimals if provided
        balance_display = str(proof.balance)
        if args.decimals:
            balance_display = f"{proof.balance / (10 ** args.decimals):.{args.decimals}f}"
        
        print(f"\nProof generated successfully!")
        print(f"  Token Contract: {proof.token_address}")
        print(f"  Holder Address: {proof.holder_address}")
        print(f"  Block Number: {proof.block_number}")
        print(f"  State Root: 0x{proof.state_root}")
        print(f"  Balance: {proof.balance} ({balance_display})")
        print(f"  Storage Slot: {proof.storage_slot}")
        print(f"  Storage Hash: 0x{proof.storage_hash}")
        print(f"  Account Proof Nodes: {len(proof.account_proof)}")
        print(f"  Storage Proof Nodes: {len(proof.storage_proof)}")
        
        if args.output:
            with open(args.output, 'w') as f:
                f.write(proof.to_json())
            print(f"\nProof saved to {args.output}")
        else:
            print(f"\n--- Proof JSON ---")
            print(proof.to_json())
            
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_verify(args):
    """Verify a proof from file or stdin."""
    try:
        # Load proof data
        if args.proof_file:
            with open(args.proof_file, 'r') as f:
                proof_data = json.load(f)
        else:
            proof_data = json.load(sys.stdin)
        
        # Override values if provided
        state_root = args.state_root or proof_data['state_root']
        token_address = args.token or proof_data['token_address']
        holder_address = args.holder or proof_data['holder_address']
        balance = args.balance if args.balance is not None else int(proof_data['balance'])
        mapping_slot = args.slot if args.slot is not None else proof_data.get('mapping_slot', 0)
        account_proof = proof_data['account_proof']
        storage_proof = proof_data['storage_proof']
        
        # Format balance with decimals if provided
        balance_display = str(balance)
        if args.decimals:
            balance_display = f"{balance / (10 ** args.decimals):.{args.decimals}f}"
        
        print(f"Verifying ERC20 balance proof...")
        print(f"  Token: {token_address}")
        print(f"  Holder: {holder_address}")
        print(f"  State Root: {state_root if state_root.startswith('0x') else '0x' + state_root}")
        print(f"  Expected Balance: {balance} ({balance_display})")
        print(f"  Mapping Slot: {mapping_slot}")
        
        verifier = ERC20BalanceVerifier()
        result = verifier.verify(
            state_root=state_root,
            token_address=token_address,
            holder_address=holder_address,
            balance=balance,
            account_proof=account_proof,
            storage_proof=storage_proof,
            mapping_slot=mapping_slot
        )
        
        if result['valid']:
            print(f"\nProof is VALID!")
            details = result.get('details', {})
            print(f"  Verified Balance: {details.get('balance')}")
            print(f"  Storage Slot: {details.get('storage_slot')}")
            print(f"  Storage Root: {details.get('storage_root')}")
        else:
            print(f"\nProof is INVALID!")
            print(f"  Error: {result.get('error', 'Unknown error')}")
            sys.exit(1)
            
    except FileNotFoundError:
        print(f"Error: File not found: {args.proof_file}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_generate_and_verify(args):
    """Generate a proof and immediately verify it."""
    try:
        print(f"Connecting to {args.rpc_url}...")
        generator = ProofGenerator(args.rpc_url)
        
        block = args.block if args.block else 'latest'
        print(f"Generating proof for {args.holder} balance in token {args.token} at block {block}...")
        print(f"Using mapping slot: {args.slot}")
        
        proof = generator.get_erc20_balance_proof(
            token_address=args.token,
            holder_address=args.holder,
            block_number=block,
            mapping_slot=args.slot
        )
        
        # Format balance with decimals if provided
        balance_display = str(proof.balance)
        if args.decimals:
            balance_display = f"{proof.balance / (10 ** args.decimals):.{args.decimals}f}"
        
        print(f"\n--- Generated Proof ---")
        print(f"  Token: {proof.token_address}")
        print(f"  Holder: {proof.holder_address}")
        print(f"  Block Number: {proof.block_number}")
        print(f"  State Root: 0x{proof.state_root}")
        print(f"  Balance: {proof.balance} ({balance_display})")
        print(f"  Account Proof Nodes: {len(proof.account_proof)}")
        print(f"  Storage Proof Nodes: {len(proof.storage_proof)}")
        
        print(f"\n--- Verifying Proof ---")
        verifier = ERC20BalanceVerifier()
        result = verifier.verify(
            state_root=proof.state_root,
            token_address=proof.token_address,
            holder_address=proof.holder_address,
            balance=proof.balance,
            account_proof=proof.account_proof,
            storage_proof=proof.storage_proof,
            mapping_slot=proof.mapping_slot
        )
        
        if result['valid']:
            print(f"Proof verified successfully!")
            
            if args.output:
                with open(args.output, 'w') as f:
                    f.write(proof.to_json())
                print(f"Proof saved to {args.output}")
        else:
            print(f"Proof verification failed: {result.get('error')}")
            sys.exit(1)
            
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_find_slot(args):
    """Find the correct mapping slot for a token."""
    try:
        print(f"Connecting to {args.rpc_url}...")
        generator = ProofGenerator(args.rpc_url)
        
        # First get the actual balance via contract call
        print(f"Getting balance of {args.holder} in token {args.token}...")
        actual_balance = generator.get_erc20_balance(
            token_address=args.token,
            holder_address=args.holder,
            block_number=args.block if args.block else 'latest'
        )
        
        if actual_balance == 0:
            print(f"Holder has 0 balance. Need a holder with non-zero balance to find the slot.")
            sys.exit(1)
        
        print(f"  Actual balance: {actual_balance}")
        print(f"\nSearching for mapping slot (0-{args.max_slot})...")
        
        slot = generator.find_mapping_slot(
            token_address=args.token,
            holder_address=args.holder,
            expected_balance=actual_balance,
            block_number=args.block if args.block else 'latest',
            max_slot=args.max_slot
        )
        
        if slot is not None:
            print(f"\nFound mapping slot: {slot}")
        else:
            print(f"\nCould not find mapping slot in range 0-{args.max_slot}")
            print("  The token might use a non-standard storage layout.")
            sys.exit(1)
            
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_info(args):
    """Show information about a proof file."""
    try:
        with open(args.proof_file, 'r') as f:
            proof_data = json.load(f)
        
        proof = ERC20BalanceProof.from_dict(proof_data)
        
        # Format balance with decimals if provided
        balance_display = str(proof.balance)
        if args.decimals:
            balance_display = f"{proof.balance / (10 ** args.decimals):.{args.decimals}f}"
        
        print(f"ERC20 Balance Proof Information:")
        print(f"  Token Address: {proof.token_address}")
        print(f"  Holder Address: {proof.holder_address}")
        print(f"  Block Number: {proof.block_number}")
        print(f"  State Root: 0x{proof.state_root}")
        print(f"  Balance: {proof.balance} ({balance_display})")
        print(f"  Storage Slot: {proof.storage_slot}")
        print(f"  Storage Hash: 0x{proof.storage_hash}")
        print(f"  Mapping Slot: {proof.mapping_slot}")
        print(f"  Account Proof Nodes: {len(proof.account_proof)}")
        print(f"  Storage Proof Nodes: {len(proof.storage_proof)}")
        
        # Calculate total proof size
        account_size = sum(len(bytes.fromhex(p[2:] if p.startswith('0x') else p)) 
                          for p in proof.account_proof)
        storage_size = sum(len(bytes.fromhex(p[2:] if p.startswith('0x') else p)) 
                          for p in proof.storage_proof)
        print(f"  Account Proof Size: {account_size} bytes")
        print(f"  Storage Proof Size: {storage_size} bytes")
        print(f"  Total Proof Size: {account_size + storage_size} bytes")
        
    except FileNotFoundError:
        print(f"Error: File not found: {args.proof_file}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_slot(args):
    """Calculate and display the storage slot for a holder's balance."""
    from mpt_verifier import ERC20BalanceVerifier
    
    verifier = ERC20BalanceVerifier()
    storage_slot = verifier.calculate_storage_slot(
        holder_address=args.holder,
        mapping_slot=args.slot
    )
    
    print(f"Holder Address: {args.holder}")
    print(f"Mapping Slot: {args.slot}")
    print(f"Storage Slot: {storage_slot}")


def cli():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description='ERC20 Token Balance MPT Proof Generator and Verifier',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Generate a proof for USDC balance
  python main.py generate \\
    --rpc-url https://eth.llamarpc.com \\
    --token 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 \\
    --holder 0x... \\
    --decimals 6 \\
    -o proof.json
  
  # Find the mapping slot for a token
  python main.py find-slot \\
    --rpc-url https://eth.llamarpc.com \\
    --token 0xdAC17F958D2ee523a2206206994597C13D831ec7 \\
    --holder 0x...
  
  # Verify a proof
  python main.py verify --proof-file proof.json --decimals 6
  
  # Generate and verify in one step
  python main.py generate-and-verify \\
    --rpc-url https://eth.llamarpc.com \\
    --token 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 \\
    --holder 0x...
  
  # Calculate storage slot
  python main.py slot --holder 0x... --slot 0

Common Token Mapping Slots:
  - 0: OpenZeppelin ERC20 (most common)
  - 2: Some older tokens
  - 9: USDT (Tether)
'''
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Commands')
    
    # Generate command
    gen_parser = subparsers.add_parser('generate', help='Generate an ERC20 balance proof')
    gen_parser.add_argument('--rpc-url', '-r', required=True,
                           help='Ethereum JSON-RPC URL')
    gen_parser.add_argument('--token', '-t', required=True,
                           help='ERC20 token contract address')
    gen_parser.add_argument('--holder', '-H', required=True,
                           help='Token holder address')
    gen_parser.add_argument('--block', '-b', type=int,
                           help='Block number (default: latest)')
    gen_parser.add_argument('--slot', '-s', type=int, default=0,
                           help='Balances mapping slot (default: 0)')
    gen_parser.add_argument('--decimals', '-d', type=int,
                           help='Token decimals for display')
    gen_parser.add_argument('--output', '-o',
                           help='Output file path (default: stdout)')
    gen_parser.set_defaults(func=cmd_generate)
    
    # Verify command
    verify_parser = subparsers.add_parser('verify', help='Verify an ERC20 balance proof')
    verify_parser.add_argument('--proof-file', '-p',
                              help='Proof JSON file (default: stdin)')
    verify_parser.add_argument('--state-root',
                              help='Override state root from proof')
    verify_parser.add_argument('--token', '-t',
                              help='Override token address from proof')
    verify_parser.add_argument('--holder', '-H',
                              help='Override holder address from proof')
    verify_parser.add_argument('--balance', '-B', type=int,
                              help='Override expected balance from proof')
    verify_parser.add_argument('--slot', '-s', type=int,
                              help='Override mapping slot from proof')
    verify_parser.add_argument('--decimals', '-d', type=int,
                              help='Token decimals for display')
    verify_parser.set_defaults(func=cmd_verify)
    
    # Generate and verify command
    gv_parser = subparsers.add_parser('generate-and-verify', 
                                      help='Generate and verify a proof')
    gv_parser.add_argument('--rpc-url', '-r', required=True,
                          help='Ethereum JSON-RPC URL')
    gv_parser.add_argument('--token', '-t', required=True,
                          help='ERC20 token contract address')
    gv_parser.add_argument('--holder', '-H', required=True,
                          help='Token holder address')
    gv_parser.add_argument('--block', '-b', type=int,
                          help='Block number (default: latest)')
    gv_parser.add_argument('--slot', '-s', type=int, default=0,
                          help='Balances mapping slot (default: 0)')
    gv_parser.add_argument('--decimals', '-d', type=int,
                          help='Token decimals for display')
    gv_parser.add_argument('--output', '-o',
                          help='Output file path for proof')
    gv_parser.set_defaults(func=cmd_generate_and_verify)
    
    # Find slot command
    find_parser = subparsers.add_parser('find-slot', 
                                        help='Find the mapping slot for a token')
    find_parser.add_argument('--rpc-url', '-r', required=True,
                            help='Ethereum JSON-RPC URL')
    find_parser.add_argument('--token', '-t', required=True,
                            help='ERC20 token contract address')
    find_parser.add_argument('--holder', '-H', required=True,
                            help='Token holder with non-zero balance')
    find_parser.add_argument('--block', '-b', type=int,
                            help='Block number (default: latest)')
    find_parser.add_argument('--max-slot', type=int, default=20,
                            help='Maximum slot to try (default: 20)')
    find_parser.set_defaults(func=cmd_find_slot)
    
    # Info command
    info_parser = subparsers.add_parser('info', help='Show proof information')
    info_parser.add_argument('proof_file', help='Proof JSON file')
    info_parser.add_argument('--decimals', '-d', type=int,
                            help='Token decimals for display')
    info_parser.set_defaults(func=cmd_info)
    
    # Slot command
    slot_parser = subparsers.add_parser('slot', help='Calculate storage slot')
    slot_parser.add_argument('--holder', '-H', required=True,
                            help='Token holder address')
    slot_parser.add_argument('--slot', '-s', type=int, default=0,
                            help='Balances mapping slot (default: 0)')
    slot_parser.set_defaults(func=cmd_slot)
    
    args = parser.parse_args()
    
    if args.command is None:
        parser.print_help()
        sys.exit(1)
    
    args.func(args)


def main():
    """Entry point."""
    cli()


if __name__ == "__main__":
    main()
