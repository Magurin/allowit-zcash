//! An in-memory chain for tests: blocks with an Orchard root, a mempool and a nullifier set.
//!
//! [`MemoryBlocks`] keeps what the scanner reads. It admits one transaction per nullifier, as
//! consensus does, drops expired transactions from its mempool, and can be rolled back to
//! stand for a reorganization. It verifies no proof and no signature: tests that prove check the
//! transaction with the extractor before they send it.
//!
//! [`fake_orchard_tx`] builds a version 5 transaction with real note commitments, nullifiers
//! and note ciphertexts, an empty proof and zero signatures: enough for the scanner, and built
//! in milliseconds.

use std::{collections::HashMap, io::Write as _, sync::Mutex};

use allowit_zcash::{chain::TxStatus, keys::sha256, network::NU6_BRANCH_ID};
use anyhow::{Context, Result, anyhow, bail};
use orchard::{
    Address, Anchor, Note,
    builder::{Builder, BundleType},
    bundle::Authorized,
    circuit::Proof,
    keys::FullViewingKey,
    primitives::redpallas::{Binding, Signature, SpendAuth},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use zcash_primitives::transaction::components::orchard::write_v5_bundle;
use zcash_protocol::value::ZatBalance;

use crate::{
    build,
    scan::{parse_tx, root},
    source::{BlockInfo, BlockSource},
};

struct Block {
    hash: String,
    prev_hash: String,
    root: String,
    txids: Vec<String>,
    /// Orchard leaves on the chain after this block.
    leaves: usize,
}

struct Tx {
    bytes: Vec<u8>,
    nullifiers: Vec<[u8; 32]>,
    leaves: Vec<MerkleHashOrchard>,
    expiry: u32,
    /// The block that mined it; `None` in the mempool.
    height: Option<u32>,
}

#[derive(Default)]
struct Inner {
    /// `blocks[h]` is the block at height `h`.
    blocks: Vec<Block>,
    txs: HashMap<String, Tx>,
    mempool: Vec<String>,
    leaves: Vec<MerkleHashOrchard>,
    /// Bumped by a rollback: blocks mined after it differ from the ones they replace.
    epoch: u64,
    drop_sends: bool,
}

impl Inner {
    fn push_block(&mut self, txids: Vec<String>) {
        let height = self.blocks.len() as u32;
        for txid in &txids {
            let tx = self
                .txs
                .get_mut(txid)
                .expect("a mempool id has a transaction");
            tx.height = Some(height);
            self.leaves.extend(tx.leaves.iter().copied());
        }
        let prev = self
            .blocks
            .last()
            .map(|b| b.hash.clone())
            .unwrap_or_default();
        let hash = hex::encode(sha256(
            format!("{}:{height}:{prev}:{}", self.epoch, txids.join(",")).as_bytes(),
        ));
        self.blocks.push(Block {
            hash,
            prev_hash: prev,
            root: hex::encode(root(&self.leaves).to_bytes()),
            txids,
            leaves: self.leaves.len(),
        });
    }

    fn tip(&self) -> u32 {
        self.blocks.len() as u32 - 1
    }
}

/// The in-memory chain.
pub struct MemoryBlocks {
    inner: Mutex<Inner>,
}

impl MemoryBlocks {
    /// A chain of empty blocks up to `height`.
    pub fn new(height: u32) -> Self {
        let mut inner = Inner::default();
        for _ in 0..=height {
            inner.push_block(vec![]);
        }
        Self {
            inner: Mutex::new(inner),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mines `n` blocks; the first takes the mempool. Transactions that expired before their
    /// block are dropped. Returns the new tip height.
    pub fn mine(&self, n: u32) -> u32 {
        let mut inner = self.lock();
        for _ in 0..n {
            let height = inner.blocks.len() as u32;
            let pending = std::mem::take(&mut inner.mempool);
            let (live, expired): (Vec<_>, Vec<_>) = pending.into_iter().partition(|txid| {
                let expiry = inner.txs[txid].expiry;
                expiry == 0 || expiry >= height
            });
            for txid in expired {
                inner.txs.remove(&txid);
            }
            inner.push_block(live);
        }
        inner.tip()
    }

    /// Drops every block above `height` with its transactions, and the mempool: the blocks
    /// mined afterwards form another branch.
    pub fn rollback(&self, height: u32) {
        let mut inner = self.lock();
        inner.blocks.truncate(height as usize + 1);
        inner
            .txs
            .retain(|_, tx| tx.height.is_some_and(|h| h <= height));
        inner.mempool.clear();
        let keep = inner.blocks.last().map(|b| b.leaves).unwrap_or(0);
        inner.leaves.truncate(keep);
        inner.epoch += 1;
    }

    /// While set, `send` accepts a transaction and loses it (a send whose answer arrived but
    /// whose transaction did not propagate).
    pub fn set_drop_sends(&self, drop: bool) {
        self.lock().drop_sends = drop;
    }

    pub fn mempool_len(&self) -> usize {
        self.lock().mempool.len()
    }

    /// Where a transaction stands, as the rail's `Chain::tx_status` reports it.
    pub fn tx_status(&self, txid: &str) -> TxStatus {
        let inner = self.lock();
        match inner.txs.get(txid) {
            None => TxStatus::NotFound,
            Some(Tx { height: None, .. }) => TxStatus::Mempool,
            Some(Tx {
                height: Some(h), ..
            }) => TxStatus::Mined {
                height: *h,
                confirmations: inner.tip() - h + 1,
            },
        }
    }
}

impl BlockSource for MemoryBlocks {
    fn tip(&self) -> Result<u32> {
        Ok(self.lock().tip())
    }

    fn block(&self, height: u32) -> Result<BlockInfo> {
        let inner = self.lock();
        let b = inner
            .blocks
            .get(height as usize)
            .with_context(|| format!("no block at height {height}"))?;
        Ok(BlockInfo {
            height,
            hash: b.hash.clone(),
            prev_hash: b.prev_hash.clone(),
            orchard_root: b.root.clone(),
            txids: b.txids.clone(),
        })
    }

    fn raw_tx(&self, txid: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.lock().txs.get(txid).map(|t| t.bytes.clone()))
    }

    fn mempool(&self) -> Result<Vec<String>> {
        Ok(self.lock().mempool.clone())
    }

    fn send(&self, bytes: &[u8]) -> Result<String> {
        let tx = parse_tx(bytes)?;
        let txid = tx.txid().to_string();
        let expiry = u32::from(tx.expiry_height());
        let (nullifiers, leaves) = match tx.orchard_bundle() {
            Some(bundle) => (
                bundle
                    .actions()
                    .iter()
                    .map(|a| a.nullifier().to_bytes())
                    .collect(),
                bundle
                    .actions()
                    .iter()
                    .map(|a| MerkleHashOrchard::from_cmx(a.cmx()))
                    .collect(),
            ),
            None => (vec![], vec![]),
        };
        let mut inner = self.lock();
        if inner.txs.contains_key(&txid) {
            return Ok(txid);
        }
        let next = inner.tip() + 1;
        if expiry != 0 && expiry < next {
            bail!("transaction {txid} expired at height {expiry}, next block {next}");
        }
        if let Some((other, _)) = inner
            .txs
            .iter()
            .find(|(_, t)| t.nullifiers.iter().any(|nf| nullifiers.contains(nf)))
        {
            bail!("a nullifier of {txid} is already revealed by {other}");
        }
        if inner.drop_sends {
            return Ok(txid);
        }
        inner.txs.insert(
            txid.clone(),
            Tx {
                bytes: bytes.to_vec(),
                nullifiers,
                leaves,
                expiry,
                height: None,
            },
        );
        inner.mempool.push(txid.clone());
        Ok(txid)
    }
}

/// A wallet note to spend in a [`fake_orchard_tx`].
pub struct FakeSpend {
    pub fvk: FullViewingKey,
    pub note: Note,
    pub path: MerklePath,
}

/// A version 5 transaction of the NU6 branch with one Orchard bundle: the given spends (their
/// real nullifiers) and outputs (real commitments and ciphertexts), an empty proof and zero
/// signatures. No node accepts it; [`MemoryBlocks`] and the scanner do.
pub fn fake_orchard_tx(
    anchor: Anchor,
    spends: Vec<FakeSpend>,
    outputs: &[(Address, u64)],
    expiry: u32,
) -> Result<Vec<u8>> {
    let mut memo = [0u8; 512];
    memo[0] = 0xF6;
    let outputs: Vec<_> = outputs.iter().map(|(a, v)| (*a, *v, memo)).collect();
    fake_orchard_tx_with_memos(anchor, spends, &outputs, expiry)
}

/// [`fake_orchard_tx`] with a memo for each output.
pub fn fake_orchard_tx_with_memos(
    anchor: Anchor,
    spends: Vec<FakeSpend>,
    outputs: &[(Address, u64, [u8; 512])],
    expiry: u32,
) -> Result<Vec<u8>> {
    let version = build::orchard_bundle_version(&build::regtest(), 1)?;
    let mut builder = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        anchor,
    )
    .map_err(|e| anyhow!("orchard builder: {e:?}"))?;
    for s in spends {
        builder
            .add_spend(s.fvk, s.note, s.path)
            .map_err(|e| anyhow!("spend: {e:?}"))?;
    }
    for (to, value, memo) in outputs {
        builder
            .add_output(None, *to, NoteValue::from_raw(*value), *memo)
            .map_err(|e| anyhow!("output: {e:?}"))?;
    }
    let (bundle, _) = builder
        .build::<ZatBalance>(build::rng())
        .map_err(|e| anyhow!("orchard bundle: {e:?}"))?
        .context("an empty bundle")?;
    let bundle = bundle.map_authorization(
        &mut (),
        |_, _, _| Signature::<SpendAuth>::from([0u8; 64]),
        |_, _| Authorized::from_parts(Proof::new(vec![]), Signature::<Binding>::from([0u8; 64])),
    );

    let mut out = Vec::new();
    out.write_all(&(5u32 | 1 << 31).to_le_bytes())?;
    out.write_all(&0x26A7_270Au32.to_le_bytes())?;
    out.write_all(&NU6_BRANCH_ID.to_le_bytes())?;
    out.write_all(&0u32.to_le_bytes())?; // lock time
    out.write_all(&expiry.to_le_bytes())?;
    out.write_all(&[0, 0])?; // no transparent input or output
    out.write_all(&[0, 0])?; // no Sapling spend or output
    write_v5_bundle(Some(&bundle), &mut out)?;
    parse_tx(&out).context("the fake transaction does not parse")?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keys::PlainAccount, on_big_stack};

    #[test]
    fn one_transaction_per_nullifier_and_expiry() {
        on_big_stack(|| {
            let chain = MemoryBlocks::new(5);
            let a = PlainAccount::generate();
            let tx = fake_orchard_tx(Anchor::empty_tree(), vec![], &[(a.address(), 9)], 0).unwrap();
            let txid = chain.send(&tx).unwrap();
            assert_eq!(chain.send(&tx).unwrap(), txid, "sending twice is one send");
            assert_eq!(chain.mempool().unwrap(), vec![txid.clone()]);
            assert_eq!(chain.tx_status(&txid), TxStatus::Mempool);
            assert_eq!(chain.raw_tx(&txid).unwrap().unwrap(), tx);
            assert_eq!(chain.mine(2), 7);
            assert_eq!(
                chain.tx_status(&txid),
                TxStatus::Mined {
                    height: 6,
                    confirmations: 2
                }
            );
            assert_eq!(chain.block(6).unwrap().txids, vec![txid.clone()]);
            assert_ne!(
                chain.block(6).unwrap().orchard_root,
                chain.block(5).unwrap().orchard_root
            );
            assert_eq!(
                chain.block(7).unwrap().orchard_root,
                chain.block(6).unwrap().orchard_root
            );

            // An expired transaction is refused; one that expires in the mempool is dropped.
            let late = fake_orchard_tx(Anchor::empty_tree(), vec![], &[(a.address(), 1)], 7);
            assert!(chain.send(&late.unwrap()).is_err());
            let soon = fake_orchard_tx(Anchor::empty_tree(), vec![], &[(a.address(), 1)], 8);
            let soon = chain.send(&soon.unwrap()).unwrap();
            chain.set_drop_sends(true);
            let lost = fake_orchard_tx(Anchor::empty_tree(), vec![], &[(a.address(), 2)], 0);
            let lost = chain.send(&lost.unwrap()).unwrap();
            assert_eq!(chain.tx_status(&lost), TxStatus::NotFound);
            chain.set_drop_sends(false);
            chain.mine(1);
            assert!(matches!(chain.tx_status(&soon), TxStatus::Mined { .. }));

            chain.rollback(5);
            assert_eq!(chain.tx_status(&txid), TxStatus::NotFound);
            assert_eq!(chain.tip().unwrap(), 5);
            assert!(chain.block(6).is_err());
        });
    }
}
