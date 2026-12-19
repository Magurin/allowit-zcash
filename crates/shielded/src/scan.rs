//! Note scanning and Merkle witnesses from a Zebra node, without a wallet database.
//!
//! On a small chain every Orchard note commitment from activation to the tip fits in memory:
//! the scan reads each block (`getblock <h> 1`), fetches the transactions of the blocks whose
//! `finalorchardroot` changed (`getrawtransaction <txid> 0`), parses them with
//! `zcash_primitives`, appends each action's `cmx` in order, and trial-decrypts each action with
//! the wallet's incoming viewing keys. The tree root it computes is checked against the
//! block's `finalorchardroot` at every changed block, and the auth path of a note is computed
//! from the leaves with `MerkleHashOrchard`'s empty roots and `combine`.

use std::collections::HashSet;

use allowit_zcash::chain::ZebraRpc;
use anyhow::{Context, Result, anyhow, bail, ensure};
use incrementalmerkletree::{Hashable, Level};
use orchard::{
    Address, Anchor, Note,
    keys::IncomingViewingKey,
    note::ExtractedNoteCommitment,
    tree::{MerkleHashOrchard, MerklePath},
};

/// Depth of the Orchard note commitment tree.
pub const MERKLE_DEPTH_ORCHARD: usize = 32;
use serde_json::{Value, json};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

/// A note found by trial decryption.
#[derive(Clone, Debug)]
pub struct FoundNote {
    pub note: Note,
    pub address: Address,
    pub memo: [u8; 512],
    pub ivk_index: usize,
    pub height: u32,
    pub txid: String,
    pub action_index: usize,
    /// Position of the note commitment in the Orchard tree.
    pub position: u32,
    /// Spent by a mined transaction (its nullifier appeared on the chain).
    pub spent: bool,
}

/// The result of a scan: every Orchard leaf in order and the notes of the given keys.
#[derive(Default)]
pub struct Scan {
    pub leaves: Vec<MerkleHashOrchard>,
    pub notes: Vec<FoundNote>,
    pub tip: u32,
    /// Blocks whose transactions were fetched (their Orchard root changed).
    pub blocks_read: Vec<u32>,
    /// Every Orchard nullifier revealed on the chain.
    pub nullifiers: HashSet<[u8; 32]>,
}

impl Scan {
    /// The anchor of the tree at the scanned tip.
    pub fn anchor(&self) -> Anchor {
        root(&self.leaves).into()
    }

    /// The witness of the leaf at `position` against the scanned tip.
    pub fn witness(&self, position: u32) -> Result<MerklePath> {
        auth_path(&self.leaves, position)
    }

    pub fn unspent(&self) -> impl Iterator<Item = &FoundNote> {
        self.notes.iter().filter(|n| !n.spent)
    }
}

/// Raw transaction bytes by txid.
pub fn raw_tx(rpc: &ZebraRpc, txid: &str) -> Result<Vec<u8>> {
    let v = rpc
        .call("getrawtransaction", json!([txid, 0]))
        .map_err(|e| anyhow!("{e}"))?;
    let hex = v.as_str().context("getrawtransaction hex")?;
    Ok(hex::decode(hex)?)
}

/// Parses a v5 transaction of the NU6 epoch.
pub fn parse_tx(bytes: &[u8]) -> Result<Transaction> {
    Ok(Transaction::read(bytes, BranchId::Nu6)?)
}

/// An Orchard output of one transaction that an incoming viewing key decrypts.
#[derive(Clone, Debug)]
pub struct Received {
    pub action_index: usize,
    pub address: Address,
    pub value: u64,
    pub memo: [u8; 512],
}

/// A transaction as its recipient reads it: its txid, as displayed, whether it has transparent
/// outputs, and the Orchard outputs `ivk` decrypts, in action order.
#[derive(Clone, Debug)]
pub struct ReceivedTx {
    pub txid: String,
    pub transparent_outputs: usize,
    pub received: Vec<Received>,
}

/// Trial-decrypts every Orchard output of the raw transaction `bytes` with `ivk`, as the scan
/// does for the transactions of a block. A payee that is told a txid reads its payment this way:
/// recipient, value and memo, without scanning the chain.
pub fn decrypt_tx(bytes: &[u8], ivk: &IncomingViewingKey) -> Result<ReceivedTx> {
    let tx = parse_tx(bytes)?;
    let received = tx
        .orchard_bundle()
        .map(|bundle| {
            bundle
                .decrypt_outputs_with_keys(std::slice::from_ref(ivk))
                .into_iter()
                .map(|(action_index, _, note, address, memo)| Received {
                    action_index,
                    address,
                    value: note.value().inner(),
                    memo,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(ReceivedTx {
        txid: tx.txid().to_string(),
        transparent_outputs: tx.transparent_bundle().map_or(0, |b| b.vout().len()),
        received,
    })
}

fn block(rpc: &ZebraRpc, height: u32) -> Result<Value> {
    rpc.call("getblock", json!([height.to_string(), 1]))
        .map_err(|e| anyhow!("{e}"))
}

/// The `finalorchardroot` the node reports for a block (hex of the root's byte encoding).
pub fn block_orchard_root(rpc: &ZebraRpc, height: u32) -> Result<String> {
    let b = block(rpc, height)?;
    Ok(b["finalorchardroot"]
        .as_str()
        .context("finalorchardroot")?
        .to_string())
}

/// `z_gettreestate`'s Orchard `finalRoot` at a height.
pub fn treestate_orchard_root(rpc: &ZebraRpc, height: u32) -> Result<String> {
    let v = rpc
        .call("z_gettreestate", json!([height.to_string()]))
        .map_err(|e| anyhow!("{e}"))?;
    Ok(v["orchard"]["commitments"]["finalRoot"]
        .as_str()
        .context("orchard finalRoot")?
        .to_string())
}

/// Scans blocks 1..=tip with the given incoming viewing keys.
pub fn scan(rpc: &ZebraRpc, ivks: &[IncomingViewingKey]) -> Result<Scan> {
    let tip = rpc
        .call("getblockcount", json!([]))
        .map_err(|e| anyhow!("{e}"))?
        .as_u64()
        .context("getblockcount")? as u32;
    let empty = hex::encode(Anchor::empty_tree().to_bytes());
    let mut out = Scan {
        tip,
        ..Default::default()
    };
    let mut prev_root = empty;
    for height in 1..=tip {
        let b = block(rpc, height)?;
        let root_hex = b["finalorchardroot"]
            .as_str()
            .context("finalorchardroot")?
            .to_string();
        if root_hex == prev_root {
            continue;
        }
        out.blocks_read.push(height);
        let txids = b["tx"].as_array().context("block tx list")?;
        for txid in txids {
            let txid = txid.as_str().context("txid")?;
            let tx = parse_tx(&raw_tx(rpc, txid)?)?;
            let Some(bundle) = tx.orchard_bundle() else {
                continue;
            };
            let first = out.leaves.len() as u32;
            for action in bundle.actions() {
                out.nullifiers.insert(action.nullifier().to_bytes());
                out.leaves.push(MerkleHashOrchard::from_cmx(action.cmx()));
            }
            for (idx, ivk, note, address, memo) in bundle.decrypt_outputs_with_keys(ivks) {
                let ivk_index = ivks.iter().position(|k| k == &ivk).unwrap_or(0);
                out.notes.push(FoundNote {
                    note,
                    address,
                    memo,
                    ivk_index,
                    height,
                    txid: txid.to_string(),
                    action_index: idx,
                    position: first + idx as u32,
                    spent: false,
                });
            }
        }
        let computed = hex::encode(root(&out.leaves).to_bytes());
        ensure!(
            computed == root_hex,
            "computed Orchard root {computed} differs from the node's {root_hex} at height {height}"
        );
        prev_root = root_hex;
    }
    out.notes.sort_by_key(|n| n.position);
    Ok(out)
}

impl Scan {
    /// Marks the notes whose nullifiers (under `fvk`) were revealed on the chain as spent.
    pub fn mark_spent(&mut self, fvk: &orchard::keys::FullViewingKey) {
        for n in &mut self.notes {
            n.spent = self.nullifiers.contains(&n.note.nullifier(fvk).to_bytes());
        }
    }
}

/// The root of a depth-32 tree holding `leaves` left to right.
pub fn root(leaves: &[MerkleHashOrchard]) -> MerkleHashOrchard {
    let mut level: Vec<MerkleHashOrchard> = leaves.to_vec();
    for l in 0..MERKLE_DEPTH_ORCHARD as u8 {
        let lvl = Level::from(l);
        if level.is_empty() {
            return MerkleHashOrchard::empty_root(Level::from(MERKLE_DEPTH_ORCHARD as u8));
        }
        let empty = MerkleHashOrchard::empty_root(lvl);
        level = level
            .chunks(2)
            .map(|pair| {
                let right = pair.get(1).copied().unwrap_or(empty);
                MerkleHashOrchard::combine(lvl, &pair[0], &right)
            })
            .collect();
    }
    level[0]
}

/// The authentication path of the leaf at `position`.
pub fn auth_path(leaves: &[MerkleHashOrchard], position: u32) -> Result<MerklePath> {
    if position as usize >= leaves.len() {
        bail!("position {position} is beyond the {} leaves", leaves.len());
    }
    let mut path = [MerkleHashOrchard::empty_leaf(); MERKLE_DEPTH_ORCHARD];
    let mut level: Vec<MerkleHashOrchard> = leaves.to_vec();
    let mut index = position as usize;
    for (l, slot) in path.iter_mut().enumerate() {
        let lvl = Level::from(l as u8);
        let empty = MerkleHashOrchard::empty_root(lvl);
        *slot = level.get(index ^ 1).copied().unwrap_or(empty);
        level = level
            .chunks(2)
            .map(|pair| {
                let right = pair.get(1).copied().unwrap_or(empty);
                MerkleHashOrchard::combine(lvl, &pair[0], &right)
            })
            .collect();
        index >>= 1;
    }
    Ok(MerklePath::from_parts(position, path))
}

/// The root a witness gives for a note commitment.
pub fn path_root(path: &MerklePath, cmx: ExtractedNoteCommitment) -> Anchor {
    path.root(cmx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payee_decrypts_its_outputs_of_one_transaction() {
        crate::on_big_stack(|| {
            let payee = crate::keys::PlainAccount::generate();
            let other = crate::keys::PlainAccount::generate();
            let mut memo = [0u8; 512];
            let binding = crate::binding_memo("challenge-1");
            memo[..binding.len()].copy_from_slice(&binding);
            let bytes = crate::memchain::fake_orchard_tx_with_memos(
                Anchor::empty_tree(),
                vec![],
                &[
                    (other.address(), 70_000, [0xF6; 512]),
                    (payee.address(), 30_000, memo),
                ],
                0,
            )
            .unwrap();
            let ivk = payee.fvk.to_ivk(orchard::keys::Scope::External);
            let got = decrypt_tx(&bytes, &ivk).unwrap();
            assert_eq!(got.txid, parse_tx(&bytes).unwrap().txid().to_string());
            assert_eq!(got.transparent_outputs, 0);
            assert_eq!(got.received.len(), 1);
            assert_eq!(got.received[0].value, 30_000);
            assert_eq!(got.received[0].address, payee.address());
            assert!(crate::memo_binds(&got.received[0].memo, "challenge-1"));
            // Another key reads nothing of it.
            let stranger = crate::keys::PlainAccount::generate();
            let none = decrypt_tx(&bytes, &stranger.fvk.to_ivk(orchard::keys::Scope::External));
            assert!(none.unwrap().received.is_empty());
            assert!(decrypt_tx(&bytes[..40], &ivk).is_err());
        });
    }

    #[test]
    fn empty_tree_root_matches_orchard() {
        assert_eq!(
            Anchor::from(root(&[])).to_bytes(),
            Anchor::empty_tree().to_bytes()
        );
    }

    #[test]
    fn auth_paths_reach_the_root() {
        let leaves: Vec<MerkleHashOrchard> = (0u8..5)
            .map(|i| {
                let mut b = [0u8; 32];
                b[0] = i + 1;
                Option::from(MerkleHashOrchard::from_bytes(&b)).unwrap()
            })
            .collect();
        let r = root(&leaves);
        for (i, leaf) in leaves.iter().enumerate() {
            let p = auth_path(&leaves, i as u32).unwrap();
            let mut node = *leaf;
            let mut pos = i;
            for (l, sib) in p.auth_path().iter().enumerate() {
                let lvl = Level::from(l as u8);
                node = if pos & 1 == 0 {
                    MerkleHashOrchard::combine(lvl, &node, sib)
                } else {
                    MerkleHashOrchard::combine(lvl, sib, &node)
                };
                pos >>= 1;
            }
            assert_eq!(node, r);
        }
    }
}
