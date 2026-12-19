//! ZIP 317 fees of the transactions the rail builds.
//!
//! fee = marginal_fee × max(2, logical_actions), and for a transparent-only transaction
//! logical_actions = max(⌈inputs_size / 150⌉, ⌈outputs_size / 34⌉), where the sizes are those of
//! the serialized inputs and outputs. The rail computes the fee before signing from the largest
//! scriptSig each branch can produce, so the fee is known and fixed when the parties sign.

use crate::encoding::write_compact_size;

pub const GRACE_ACTIONS: u64 = 2;
pub const P2PKH_STANDARD_INPUT_SIZE: u64 = 150;
pub const P2PKH_STANDARD_OUTPUT_SIZE: u64 = 34;

/// Largest DER signature with its hash type byte, pushed: 1 + 72 + 1.
const MAX_SIG_PUSH: u64 = 74;
/// The redeem script pushed with OP_PUSHDATA1: 2 + 109.
const REDEEM_PUSH: u64 = 111;

/// Largest scriptSig of the agent-and-server branch: OP_0, two signatures, OP_1, the script.
pub const MULTISIG_SCRIPT_SIG_MAX: u64 = 1 + 2 * MAX_SIG_PUSH + 1 + REDEEM_PUSH;
/// Largest scriptSig of the owner branch: a signature, OP_0, the script.
pub const OWNER_SCRIPT_SIG_MAX: u64 = MAX_SIG_PUSH + 1 + REDEEM_PUSH;
/// Largest scriptSig of a P2PKH input: a signature and a compressed key.
pub const P2PKH_SCRIPT_SIG_MAX: u64 = MAX_SIG_PUSH + 34;

fn compact_size_len(n: u64) -> u64 {
    let mut v = Vec::new();
    write_compact_size(&mut v, n);
    v.len() as u64
}

/// Serialized size of one input with a scriptSig of `script_sig_len` bytes.
pub fn input_size(script_sig_len: u64) -> u64 {
    36 + compact_size_len(script_sig_len) + script_sig_len + 4
}

/// Serialized size of one output with a scriptPubKey of `script_len` bytes.
pub fn output_size(script_len: u64) -> u64 {
    8 + compact_size_len(script_len) + script_len
}

/// The ZIP 317 fee for inputs of the given scriptSig sizes and outputs of the given script sizes.
pub fn zip317_fee(marginal_fee: u64, script_sig_lens: &[u64], output_script_lens: &[u64]) -> u64 {
    let ins: u64 = script_sig_lens.iter().map(|l| input_size(*l)).sum();
    let outs: u64 = output_script_lens.iter().map(|l| output_size(*l)).sum();
    let actions = ins
        .div_ceil(P2PKH_STANDARD_INPUT_SIZE)
        .max(outs.div_ceil(P2PKH_STANDARD_OUTPUT_SIZE));
    marginal_fee * actions.max(GRACE_ACTIONS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grace_actions_floor() {
        assert_eq!(zip317_fee(5_000, &[], &[]), 10_000);
        assert_eq!(zip317_fee(5_000, &[P2PKH_SCRIPT_SIG_MAX], &[25]), 10_000);
    }

    #[test]
    fn multisig_inputs_cost_more() {
        assert_eq!(MULTISIG_SCRIPT_SIG_MAX, 261);
        assert_eq!(input_size(MULTISIG_SCRIPT_SIG_MAX), 304);
        // Two multisig inputs: 608 bytes, 5 actions.
        assert_eq!(
            zip317_fee(5_000, &[MULTISIG_SCRIPT_SIG_MAX; 2], &[23, 25]),
            25_000
        );
    }
}
