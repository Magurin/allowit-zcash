//! The wallet's redeem script and the scripts that spend it.
//!
//! ```text
//! OP_IF
//!     2 <agent> <server> 2 OP_CHECKMULTISIG
//! OP_ELSE
//!     <owner_wallet_key> OP_CHECKSIG
//! OP_ENDIF
//! ```
//!
//! The agent and the server spend only together, through the first branch. The owner spends alone
//! through the second branch. The script has three signature operations, under Zebra's limit of 15
//! for a non-standard P2SH redeem script, and every scriptSig below is push-only with minimal pushes.

use crate::{Error, Result, keys::PubKey};

pub const OP_0: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_1: u8 = 0x51;
pub const OP_2: u8 = 0x52;
pub const OP_IF: u8 = 0x63;
pub const OP_ELSE: u8 = 0x67;
pub const OP_ENDIF: u8 = 0x68;
pub const OP_DUP: u8 = 0x76;
pub const OP_EQUAL: u8 = 0x87;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKMULTISIG: u8 = 0xae;

/// SIGHASH_ALL, the only hash type the rail signs or accepts.
pub const SIGHASH_ALL: u8 = 0x01;

/// The redeem script of a wallet.
pub fn wallet_redeem_script(agent: &PubKey, server: &PubKey, owner_wallet: &PubKey) -> Vec<u8> {
    let mut s = Vec::with_capacity(109);
    s.push(OP_IF);
    s.push(OP_2);
    s.push(33);
    s.extend_from_slice(&agent.0);
    s.push(33);
    s.extend_from_slice(&server.0);
    s.push(OP_2);
    s.push(OP_CHECKMULTISIG);
    s.push(OP_ELSE);
    s.push(33);
    s.extend_from_slice(&owner_wallet.0);
    s.push(OP_CHECKSIG);
    s.push(OP_ENDIF);
    s
}

/// The three keys of a redeem script, if it has exactly the wallet's form.
pub fn parse_wallet_redeem_script(s: &[u8]) -> Option<(PubKey, PubKey, PubKey)> {
    if s.len() != 109
        || s[0] != OP_IF
        || s[1] != OP_2
        || s[2] != 33
        || s[36] != 33
        || s[70] != OP_2
        || s[71] != OP_CHECKMULTISIG
        || s[72] != OP_ELSE
        || s[73] != 33
        || s[107] != OP_CHECKSIG
        || s[108] != OP_ENDIF
    {
        return None;
    }
    let agent = PubKey::from_slice(&s[3..36]).ok()?;
    let server = PubKey::from_slice(&s[37..70]).ok()?;
    let owner = PubKey::from_slice(&s[74..107]).ok()?;
    Some((agent, server, owner))
}

pub fn p2pkh_script_pubkey(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![OP_DUP, OP_HASH160, 20];
    s.extend_from_slice(hash);
    s.push(OP_EQUALVERIFY);
    s.push(OP_CHECKSIG);
    s
}

pub fn p2sh_script_pubkey(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![OP_HASH160, 20];
    s.extend_from_slice(hash);
    s.push(OP_EQUAL);
    s
}

/// Appends a minimal push of `data` (at most 255 bytes).
pub fn push_data(out: &mut Vec<u8>, data: &[u8]) {
    match data.len() {
        0 => out.push(OP_0),
        1..=75 => {
            out.push(data.len() as u8);
            out.extend_from_slice(data);
        }
        76..=255 => {
            out.push(OP_PUSHDATA1);
            out.push(data.len() as u8);
            out.extend_from_slice(data);
        }
        _ => panic!("push_data supports at most 255 bytes"),
    }
}

fn sig_with_hashtype(der: &[u8]) -> Vec<u8> {
    let mut v = der.to_vec();
    v.push(SIGHASH_ALL);
    v
}

/// scriptSig of the agent-and-server branch. Signatures follow the key order of the script.
pub fn multisig_script_sig(agent_der: &[u8], server_der: &[u8], redeem: &[u8]) -> Vec<u8> {
    let mut s = vec![OP_0];
    push_data(&mut s, &sig_with_hashtype(agent_der));
    push_data(&mut s, &sig_with_hashtype(server_der));
    s.push(OP_1);
    push_data(&mut s, redeem);
    s
}

/// scriptSig of the owner's branch.
pub fn owner_script_sig(owner_der: &[u8], redeem: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    push_data(&mut s, &sig_with_hashtype(owner_der));
    s.push(OP_0);
    push_data(&mut s, redeem);
    s
}

/// scriptSig of a P2PKH input.
pub fn p2pkh_script_sig(der: &[u8], pubkey: &PubKey) -> Vec<u8> {
    let mut s = Vec::new();
    push_data(&mut s, &sig_with_hashtype(der));
    push_data(&mut s, &pubkey.0);
    s
}

/// Splits a push-only script into its pushed items. `OP_0` gives an empty item and `OP_1` the item
/// `[1]`. Any other opcode is refused.
pub fn parse_pushes(script: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut items = Vec::new();
    let mut i = 0;
    let bad = |m: &str| Error::Encoding(format!("scriptSig: {m}"));
    while i < script.len() {
        let op = script[i];
        i += 1;
        match op {
            OP_0 => items.push(Vec::new()),
            1..=75 => {
                let n = op as usize;
                let d = script.get(i..i + n).ok_or_else(|| bad("truncated push"))?;
                items.push(d.to_vec());
                i += n;
            }
            OP_PUSHDATA1 => {
                let n = *script.get(i).ok_or_else(|| bad("truncated push"))? as usize;
                i += 1;
                let d = script.get(i..i + n).ok_or_else(|| bad("truncated push"))?;
                items.push(d.to_vec());
                i += n;
            }
            OP_1 => items.push(vec![1]),
            _ => return Err(bad("not push-only")),
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    #[test]
    fn redeem_script_round_trip() {
        let (a, s, o) = (
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            KeyPair::generate().public(),
        );
        let r = wallet_redeem_script(&a, &s, &o);
        assert_eq!(r.len(), 109);
        assert_eq!(parse_wallet_redeem_script(&r), Some((a, s, o)));
        let mut bad = r.clone();
        bad[71] = OP_CHECKSIG;
        assert_eq!(parse_wallet_redeem_script(&bad), None);
    }

    #[test]
    fn multisig_script_sig_parses() {
        let r = vec![7u8; 109];
        let sig = multisig_script_sig(&[1; 70], &[2; 71], &r);
        let items = parse_pushes(&sig).unwrap();
        assert_eq!(items.len(), 5);
        assert!(items[0].is_empty());
        assert_eq!(items[1].len(), 71);
        assert_eq!(items[2].len(), 72);
        assert_eq!(items[3], vec![1]);
        assert_eq!(items[4], r);
    }

    #[test]
    fn non_push_script_is_refused() {
        assert!(parse_pushes(&[OP_CHECKSIG]).is_err());
    }
}
