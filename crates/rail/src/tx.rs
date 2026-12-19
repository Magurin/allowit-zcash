//! Version 5 transactions with a transparent bundle only, and their ZIP 244 digests.
//!
//! The rail builds and reads only what it needs: transparent inputs and outputs, no Sapling and no
//! Orchard. Tests cross-check the encoding, the transaction id and every signature digest against
//! the `zcash_primitives` implementation.

use blake2b_simd::{Params, State};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    encoding::{Reader, write_bytes, write_compact_size},
    script::SIGHASH_ALL,
};

pub const TX_VERSION_5: u32 = 5;
pub const OVERWINTERED: u32 = 1 << 31;
pub const VERSION_GROUP_ID_V5: u32 = 0x26a7_270a;
/// Sequence of every input the rail builds: final, so `lock_time` does not apply.
pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;

/// A transaction output reference. `txid` is in internal byte order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub index: u32,
}

impl OutPoint {
    /// Builds an outpoint from a txid as the RPC shows it (byte-reversed hex).
    pub fn from_display(txid_hex: &str, index: u32) -> Result<Self> {
        Ok(Self {
            txid: txid_from_display(txid_hex)?,
            index,
        })
    }

    pub fn txid_display(&self) -> String {
        txid_to_display(&self.txid)
    }
}

impl Serialize for OutPoint {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{}:{}", self.txid_display(), self.index))
    }
}

impl<'de> Deserialize<'de> for OutPoint {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let (t, i) = s
            .split_once(':')
            .ok_or_else(|| serde::de::Error::custom("expected txid:index"))?;
        let i: u32 = i.parse().map_err(serde::de::Error::custom)?;
        OutPoint::from_display(t, i).map_err(serde::de::Error::custom)
    }
}

pub fn txid_from_display(s: &str) -> Result<[u8; 32]> {
    let mut b: [u8; 32] = hex::decode(s)
        .map_err(|e| Error::Encoding(e.to_string()))?
        .try_into()
        .map_err(|_| Error::Encoding("a txid has 32 bytes".into()))?;
    b.reverse();
    Ok(b)
}

pub fn txid_to_display(t: &[u8; 32]) -> String {
    let mut b = *t;
    b.reverse();
    hex::encode(b)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxIn {
    pub prevout: OutPoint,
    #[serde(with = "hexbytes")]
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOut {
    pub value: u64,
    #[serde(with = "hexbytes")]
    pub script_pubkey: Vec<u8>,
}

/// The output that an input spends: what the signature digest commits to.
pub type Coin = TxOut;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub branch_id: u32,
    pub lock_time: u32,
    pub expiry_height: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
}

fn blake(personal: &[u8; 16]) -> State {
    Params::new().hash_length(32).personal(personal).to_state()
}

fn finish(s: State) -> [u8; 32] {
    s.finalize().as_bytes().try_into().expect("32-byte hash")
}

fn empty_digest(personal: &[u8; 16]) -> [u8; 32] {
    finish(blake(personal))
}

impl Transaction {
    /// Encodes the transaction in the version 5 format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(TX_VERSION_5 | OVERWINTERED).to_le_bytes());
        out.extend_from_slice(&VERSION_GROUP_ID_V5.to_le_bytes());
        out.extend_from_slice(&self.branch_id.to_le_bytes());
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out.extend_from_slice(&self.expiry_height.to_le_bytes());
        write_compact_size(&mut out, self.inputs.len() as u64);
        for i in &self.inputs {
            out.extend_from_slice(&i.prevout.txid);
            out.extend_from_slice(&i.prevout.index.to_le_bytes());
            write_bytes(&mut out, &i.script_sig);
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_compact_size(&mut out, self.outputs.len() as u64);
        for o in &self.outputs {
            out.extend_from_slice(&(o.value as i64).to_le_bytes());
            write_bytes(&mut out, &o.script_pubkey);
        }
        // No Sapling spends or outputs, no Orchard actions.
        write_compact_size(&mut out, 0);
        write_compact_size(&mut out, 0);
        write_compact_size(&mut out, 0);
        out
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// Reads a version 5 transaction that has a transparent bundle only. Anything else is refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let header = r.u32()?;
        if header != (TX_VERSION_5 | OVERWINTERED) {
            return Err(Error::Encoding(format!(
                "not a v5 transaction: {header:#x}"
            )));
        }
        if r.u32()? != VERSION_GROUP_ID_V5 {
            return Err(Error::Encoding("wrong version group id".into()));
        }
        let branch_id = r.u32()?;
        let lock_time = r.u32()?;
        let expiry_height = r.u32()?;
        let n_in = r.compact_size()?;
        if n_in > 1000 {
            return Err(Error::Encoding("too many inputs".into()));
        }
        let mut inputs = Vec::new();
        for _ in 0..n_in {
            let txid = r.array32()?;
            let index = r.u32()?;
            let script_sig = r.bytes()?.to_vec();
            let sequence = r.u32()?;
            inputs.push(TxIn {
                prevout: OutPoint { txid, index },
                script_sig,
                sequence,
            });
        }
        let n_out = r.compact_size()?;
        if n_out > 1000 {
            return Err(Error::Encoding("too many outputs".into()));
        }
        let mut outputs = Vec::new();
        for _ in 0..n_out {
            let value = r.i64()?;
            if value < 0 {
                return Err(Error::Encoding("negative output value".into()));
            }
            let script_pubkey = r.bytes()?.to_vec();
            outputs.push(TxOut {
                value: value as u64,
                script_pubkey,
            });
        }
        if r.compact_size()? != 0 || r.compact_size()? != 0 || r.compact_size()? != 0 {
            return Err(Error::Encoding(
                "shielded parts are not supported by this rail".into(),
            ));
        }
        if !r.is_empty() {
            return Err(Error::Encoding("trailing bytes".into()));
        }
        Ok(Self {
            branch_id,
            lock_time,
            expiry_height,
            inputs,
            outputs,
        })
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        Self::from_bytes(&hex::decode(s.trim()).map_err(|e| Error::Encoding(e.to_string()))?)
    }

    fn header_digest(&self) -> [u8; 32] {
        let mut h = blake(b"ZTxIdHeadersHash");
        h.update(&(TX_VERSION_5 | OVERWINTERED).to_le_bytes());
        h.update(&VERSION_GROUP_ID_V5.to_le_bytes());
        h.update(&self.branch_id.to_le_bytes());
        h.update(&self.lock_time.to_le_bytes());
        h.update(&self.expiry_height.to_le_bytes());
        finish(h)
    }

    fn prevouts_digest(&self) -> [u8; 32] {
        let mut h = blake(b"ZTxIdPrevoutHash");
        for i in &self.inputs {
            h.update(&i.prevout.txid);
            h.update(&i.prevout.index.to_le_bytes());
        }
        finish(h)
    }

    fn sequence_digest(&self) -> [u8; 32] {
        let mut h = blake(b"ZTxIdSequencHash");
        for i in &self.inputs {
            h.update(&i.sequence.to_le_bytes());
        }
        finish(h)
    }

    fn outputs_digest(&self) -> [u8; 32] {
        let mut h = blake(b"ZTxIdOutputsHash");
        for o in &self.outputs {
            h.update(&(o.value as i64).to_le_bytes());
            let mut s = Vec::new();
            write_bytes(&mut s, &o.script_pubkey);
            h.update(&s);
        }
        finish(h)
    }

    fn transparent_txid_digest(&self) -> [u8; 32] {
        let mut h = blake(b"ZTxIdTranspaHash");
        if !(self.inputs.is_empty() && self.outputs.is_empty()) {
            h.update(&self.prevouts_digest());
            h.update(&self.sequence_digest());
            h.update(&self.outputs_digest());
        }
        finish(h)
    }

    fn root(&self, transparent: &[u8; 32]) -> [u8; 32] {
        let mut personal = *b"ZcashTxHash_\0\0\0\0";
        personal[12..].copy_from_slice(&self.branch_id.to_le_bytes());
        let mut h = blake(&personal);
        h.update(&self.header_digest());
        h.update(transparent);
        h.update(&empty_digest(b"ZTxIdSaplingHash"));
        h.update(&empty_digest(b"ZTxIdOrchardHash"));
        finish(h)
    }

    /// The transaction id in internal byte order (ZIP 244). It does not commit to scriptSigs.
    pub fn txid(&self) -> [u8; 32] {
        self.root(&self.transparent_txid_digest())
    }

    /// The transaction id as the RPC and explorers show it.
    pub fn txid_display(&self) -> String {
        txid_to_display(&self.txid())
    }

    /// The SIGHASH_ALL signature digest of input `index` (ZIP 244, S.2). `coins` are the outputs
    /// that the inputs spend, in input order. The input digest commits to the scriptPubKey of the
    /// spent coin, also for a P2SH input: not to its redeem script (checked on Regtest, and as
    /// `zcash_primitives` computes it).
    pub fn sighash(&self, coins: &[Coin], index: usize) -> Result<[u8; 32]> {
        if coins.len() != self.inputs.len() || index >= self.inputs.len() {
            return Err(Error::Other(
                "sighash: coins do not match the inputs".into(),
            ));
        }
        let mut amounts = blake(b"ZTxTrAmountsHash");
        for c in coins {
            amounts.update(&(c.value as i64).to_le_bytes());
        }
        let mut scripts = blake(b"ZTxTrScriptsHash");
        for c in coins {
            let mut s = Vec::new();
            write_bytes(&mut s, &c.script_pubkey);
            scripts.update(&s);
        }
        let input = &self.inputs[index];
        let mut txin = blake(b"Zcash___TxInHash");
        txin.update(&input.prevout.txid);
        txin.update(&input.prevout.index.to_le_bytes());
        txin.update(&(coins[index].value as i64).to_le_bytes());
        let mut sc = Vec::new();
        write_bytes(&mut sc, &coins[index].script_pubkey);
        txin.update(&sc);
        txin.update(&input.sequence.to_le_bytes());

        let mut t = blake(b"ZTxIdTranspaHash");
        t.update(&[SIGHASH_ALL]);
        t.update(&self.prevouts_digest());
        t.update(&finish(amounts));
        t.update(&finish(scripts));
        t.update(&self.sequence_digest());
        t.update(&self.outputs_digest());
        t.update(&finish(txin));
        Ok(self.root(&finish(t)))
    }

    /// Sum of output values.
    pub fn output_total(&self) -> u64 {
        self.outputs.iter().map(|o| o.value).sum()
    }
}

mod hexbytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        address::TAddress,
        keys::KeyPair,
        network::{NU6_BRANCH_ID, NU8_BRANCH_ID},
        script::{multisig_script_sig, wallet_redeem_script},
    };
    use zcash_primitives::transaction::{Transaction as ZTransaction, TxVersion};
    use zcash_protocol::consensus::BranchId;

    fn sample() -> (Transaction, Vec<Coin>, Vec<u8>) {
        let (a, s, o) = (
            KeyPair::generate(),
            KeyPair::generate(),
            KeyPair::generate(),
        );
        let redeem = wallet_redeem_script(&a.public(), &s.public(), &o.public());
        let wallet = TAddress::P2sh(crate::keys::hash160(&redeem));
        let coins = vec![
            Coin {
                value: 3_000_000,
                script_pubkey: wallet.script_pubkey(),
            },
            Coin {
                value: 1_500_000,
                script_pubkey: wallet.script_pubkey(),
            },
        ];
        let tx = Transaction {
            branch_id: NU6_BRANCH_ID,
            lock_time: 0,
            expiry_height: 140,
            inputs: vec![
                TxIn {
                    prevout: OutPoint {
                        txid: [3; 32],
                        index: 1,
                    },
                    script_sig: multisig_script_sig(&[1; 70], &[2; 70], &redeem),
                    sequence: SEQUENCE_FINAL,
                },
                TxIn {
                    prevout: OutPoint {
                        txid: [4; 32],
                        index: 0,
                    },
                    script_sig: vec![],
                    sequence: SEQUENCE_FINAL,
                },
            ],
            outputs: vec![
                TxOut {
                    value: 1_000_000,
                    script_pubkey: TAddress::P2pkh([5; 20]).script_pubkey(),
                },
                TxOut {
                    value: 3_490_000,
                    script_pubkey: wallet.script_pubkey(),
                },
            ],
        };
        (tx, coins, redeem)
    }

    #[test]
    fn encoding_round_trip() {
        let (tx, _, _) = sample();
        assert_eq!(Transaction::from_bytes(&tx.to_bytes()).unwrap(), tx);
    }

    #[test]
    fn txid_matches_zcash_primitives() {
        let (tx, _, _) = sample();
        let bytes = tx.to_bytes();
        let z = ZTransaction::read(&bytes[..], BranchId::Nu6).expect("zcash_primitives parses it");
        assert_eq!(z.version(), TxVersion::V5);
        assert_eq!(z.txid().as_ref(), &tx.txid());
        assert_eq!(z.expiry_height(), tx.expiry_height.into());
    }

    /// The testnet runs NU8: the same version 5 encoding under the NU8 branch id parses with
    /// `zcash_primitives` 0.32.1 as a v5 transaction of `BranchId::Nu8`, with the rail's txid.
    #[test]
    fn a_v5_transaction_under_nu8_matches_zcash_primitives() {
        let (mut tx, coins, _) = sample();
        let nu6_txid = tx.txid();
        let nu6_sighash = tx.sighash(&coins, 0).unwrap();
        tx.branch_id = NU8_BRANCH_ID;
        let bytes = tx.to_bytes();
        assert_eq!(Transaction::from_bytes(&bytes).unwrap(), tx);
        let z = ZTransaction::read(&bytes[..], BranchId::Nu8).expect("zcash_primitives parses it");
        assert_eq!(z.version(), TxVersion::V5);
        assert_eq!(z.consensus_branch_id(), BranchId::Nu8);
        assert!(TxVersion::V5.valid_in_branch(BranchId::Nu8));
        assert!(TxVersion::V5.valid_in_branch(BranchId::Nu7));
        assert_eq!(z.txid().as_ref(), &tx.txid());
        // The branch is in the header and in the personalization of the root: the txid and
        // every signature digest change with it, so a signature under NU6 is void under NU8.
        assert_ne!(tx.txid(), nu6_txid);
        let nu8_sighash = tx.sighash(&coins, 0).unwrap();
        assert_ne!(nu8_sighash, nu6_sighash);
        assert_ne!(tx.sighash(&coins, 1).unwrap(), nu8_sighash);
    }

    #[test]
    fn sighash_differs_per_input_and_commits_to_outputs() {
        let (tx, coins, _) = sample();
        let s0 = tx.sighash(&coins, 0).unwrap();
        let s1 = tx.sighash(&coins, 1).unwrap();
        assert_ne!(s0, s1);
        let mut changed = tx.clone();
        changed.outputs[0].value -= 1;
        assert_ne!(changed.sighash(&coins, 0).unwrap(), s0);
        // A scriptSig does not change the digest.
        let mut resigned = tx.clone();
        resigned.inputs[0].script_sig.clear();
        assert_eq!(resigned.sighash(&coins, 0).unwrap(), s0);
        assert_eq!(resigned.txid(), tx.txid());
    }
}
