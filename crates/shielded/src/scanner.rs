//! The host's note tracking: an incremental, persisted scanner over a [`BlockSource`].
//!
//! The scanner keeps every Orchard note commitment from height 1 (NU5 is active from height 1
//! on the model's node), the notes of the registered wallets, and every Orchard nullifier mined,
//! with the transaction and height that revealed it. That index is the conflict proof of Custody
//! Z: a prepared payment whose nullifier was mined by another transaction can never settle.
//!
//! A real network needs a start from `z_gettreestate` at the wallet's birthday instead of height
//! 1, and compact blocks instead of full transactions; neither is built here.
//!
//! - `sync` reads one block header per height and the block's transactions only when the Orchard
//!   root changed. Every block must name the block scanned before it as its parent. The root
//!   computed from the leaves is compared with the node's at the end of every batch that read a
//!   block.
//! - A reorganization is found by the hash stored for the scanned tip, or inside a batch by a
//!   block whose parent is not the block scanned before it: the scanner walks back to the last
//!   matching hash among the last 100 and drops what is above it; with no match (a wiped
//!   localnet) it rescans from height 1.
//! - Known limits of the model: every change rewrites the whole state file as JSON (every leaf
//!   of the tree), and a witness is computed from all leaves (O(n) per note). A real wallet keeps
//!   a sharded tree (`shardtree`) in a database.
//! - The state file is a cache of public chain data and viewing keys: no spending secret. It is
//!   written atomically (temporary file, then rename). An unreadable file is rebuilt from the
//!   chain; the caller registers its wallets again (`add_wallet` is idempotent).

use std::{
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use orchard::{
    Address, Anchor, Note,
    keys::{FullViewingKey, Scope},
    note::{NoteVersion, RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use serde::{Deserialize, Serialize};

use crate::{
    scan::{auth_path, parse_tx, root},
    source::{BlockSource, empty_orchard_root},
};

/// How many recent block hashes the scanner keeps to find the fork point of a reorganization.
pub const RECENT_HASHES: usize = 100;
const STATE_VERSION: u32 = 1;

/// A note of a registered wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletNote {
    /// The note's recipient: the raw Orchard address, hex of 43 bytes.
    pub recipient: String,
    pub value: u64,
    pub rho: String,
    pub rseed: String,
    /// Note plaintext version: 2 (Orchard) or 3.
    pub version: u8,
    /// Received on the internal (change) key.
    pub internal: bool,
    pub height: u32,
    pub txid: String,
    pub action: usize,
    /// Position of the note commitment in the Orchard tree.
    pub position: u32,
    /// The nullifier the wallet reveals when it spends the note, hex.
    pub nullifier: String,
}

fn bytes<const N: usize>(what: &str, s: &str) -> Result<[u8; N]> {
    hex::decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .with_context(|| format!("{what}: not {N} bytes of hex"))
}

impl WalletNote {
    fn of(
        note: &Note,
        fvk: &FullViewingKey,
        internal: bool,
        height: u32,
        txid: &str,
        action: usize,
        position: u32,
    ) -> Self {
        Self {
            recipient: hex::encode(note.recipient().to_raw_address_bytes()),
            value: note.value().inner(),
            rho: hex::encode(note.rho().to_bytes()),
            rseed: hex::encode(note.rseed().as_bytes()),
            version: match note.version() {
                NoteVersion::V2 => 2,
                NoteVersion::V3 => 3,
            },
            internal,
            height,
            txid: txid.to_string(),
            action,
            position,
            nullifier: hex::encode(note.nullifier(fvk).to_bytes()),
        }
    }

    /// The Orchard note.
    pub fn note(&self) -> Result<Note> {
        let recipient: Option<Address> =
            Address::from_raw_address_bytes(&bytes("recipient", &self.recipient)?).into();
        let rho: Option<Rho> = Rho::from_bytes(&bytes("rho", &self.rho)?).into();
        let rho = rho.context("rho")?;
        let rseed: Option<RandomSeed> =
            RandomSeed::from_bytes(bytes("rseed", &self.rseed)?, &rho).into();
        let version = match self.version {
            2 => NoteVersion::V2,
            3 => NoteVersion::V3,
            v => bail!("unknown note version {v}"),
        };
        let note: Option<Note> = Note::from_parts(
            recipient.context("recipient")?,
            NoteValue::from_raw(self.value),
            rho,
            rseed.context("rseed")?,
            version,
        )
        .into();
        note.context("the stored note is not valid")
    }

    pub fn nullifier_bytes(&self) -> Result<[u8; 32]> {
        bytes("nullifier", &self.nullifier)
    }
}

/// The transaction and height that revealed a nullifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpentBy {
    pub txid: String,
    pub height: u32,
}

/// A block that changed the Orchard tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    height: u32,
    /// Leaves in the tree before this block.
    first_leaf: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WalletState {
    fvk: String,
    birthday: u32,
    notes: Vec<WalletNote>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct State {
    version: u32,
    /// Every block up to this height is scanned.
    scanned: u32,
    /// The Orchard root at `scanned`, as the node prints it.
    root: String,
    /// `(height, hash)` of the last scanned blocks, oldest first.
    recent: VecDeque<(u32, String)>,
    marks: Vec<Mark>,
    leaves: Vec<String>,
    nullifiers: BTreeMap<String, SpentBy>,
    wallets: BTreeMap<String, WalletState>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            scanned: 0,
            root: empty_orchard_root(),
            recent: VecDeque::new(),
            marks: vec![],
            leaves: vec![],
            nullifiers: BTreeMap::new(),
            wallets: BTreeMap::new(),
        }
    }
}

/// What one `sync` did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub tip: u32,
    /// Blocks whose transactions were read (their Orchard root changed).
    pub blocks_read: usize,
    /// A reorganization dropped everything above this height.
    pub rolled_back_to: Option<u32>,
    /// No stored hash matched the chain: the scan started again from height 1.
    pub reset: bool,
    /// Times a block did not follow the block scanned before it (the node switched branches
    /// during the scan) and the scan went back to the fork point.
    pub relinked: u32,
}

/// Whether a batch of blocks followed each other to the tip.
enum Linked {
    Yes,
    No,
}

/// Rounds of one `sync` that may find a block not linked to the one before.
const RELINK_ATTEMPTS: u32 = 3;

/// The incremental scanner.
pub struct Scanner {
    path: Option<PathBuf>,
    state: State,
    /// The leaves of `state.leaves`, parsed.
    tree: Vec<MerkleHashOrchard>,
    keys: BTreeMap<String, FullViewingKey>,
}

fn parse_fvk(hex_fvk: &str) -> Result<FullViewingKey> {
    FullViewingKey::from_bytes(&bytes::<96>("viewing key", hex_fvk)?).context("viewing key")
}

fn parse_leaf(s: &str) -> Result<MerkleHashOrchard> {
    let leaf: Option<MerkleHashOrchard> = MerkleHashOrchard::from_bytes(&bytes("leaf", s)?).into();
    leaf.context("leaf")
}

impl Scanner {
    /// A scanner that is not persisted (tests, the owner's one-off scan).
    pub fn in_memory() -> Self {
        Self {
            path: None,
            state: State::default(),
            tree: vec![],
            keys: BTreeMap::new(),
        }
    }

    /// Opens the scanner persisted at `path` (`<data_dir>/shielded-scan.json`). A missing or
    /// unreadable file gives an empty scanner: the state is rebuilt from the chain.
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut scanner = Self::load(&path).unwrap_or_else(|_| Self::in_memory());
        scanner.path = Some(path);
        scanner
    }

    fn load(path: &Path) -> Result<Self> {
        let state: State = serde_json::from_slice(&std::fs::read(path)?)?;
        ensure!(state.version == STATE_VERSION, "state version");
        let tree = state
            .leaves
            .iter()
            .map(|l| parse_leaf(l))
            .collect::<Result<Vec<_>>>()?;
        let keys = state
            .wallets
            .iter()
            .map(|(a, w)| Ok((a.clone(), parse_fvk(&w.fvk)?)))
            .collect::<Result<_>>()?;
        Ok(Self {
            path: None,
            state,
            tree,
            keys,
        })
    }

    /// Writes the state file atomically. Without a path it does nothing.
    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&self.state)?)
            .with_context(|| tmp.display().to_string())?;
        std::fs::rename(&tmp, path).with_context(|| path.display().to_string())?;
        Ok(())
    }

    /// Every block up to this height is scanned.
    pub fn scanned(&self) -> u32 {
        self.state.scanned
    }

    /// Number of Orchard note commitments on the scanned chain.
    pub fn leaf_count(&self) -> usize {
        self.tree.len()
    }

    /// Number of Orchard nullifiers mined on the scanned chain.
    pub fn nullifier_count(&self) -> usize {
        self.state.nullifiers.len()
    }

    pub fn has_wallet(&self, address: &str) -> bool {
        self.state.wallets.contains_key(address)
    }

    /// The Orchard anchor at the scanned tip.
    pub fn anchor(&self) -> Anchor {
        root(&self.tree).into()
    }

    /// The witness of the leaf at `position` against [`Scanner::anchor`].
    pub fn witness(&self, position: u32) -> Result<MerklePath> {
        auth_path(&self.tree, position)
    }

    /// Registers a wallet. Its notes in blocks already scanned are found by a decrypt-only pass
    /// over the blocks that changed the tree, from the wallet's birthday. Registering the same
    /// wallet again does nothing.
    pub fn add_wallet(
        &mut self,
        src: &dyn BlockSource,
        address: &str,
        fvk: &FullViewingKey,
        birthday: u32,
    ) -> Result<()> {
        let fvk_hex = hex::encode(fvk.to_bytes());
        if let Some(w) = self.state.wallets.get(address) {
            ensure!(
                w.fvk == fvk_hex,
                "wallet {address} is registered with another viewing key"
            );
            return Ok(());
        }
        let mut notes = vec![];
        for mark in self.state.marks.iter().filter(|m| m.height >= birthday) {
            let block = src.block(mark.height)?;
            let mut position = mark.first_leaf;
            for txid in &block.txids {
                let raw = src
                    .raw_tx(txid)?
                    .with_context(|| format!("the node lost transaction {txid}"))?;
                let tx = parse_tx(&raw)?;
                let Some(bundle) = tx.orchard_bundle() else {
                    continue;
                };
                decrypt(bundle, fvk, mark.height, txid, position, &mut notes);
                position += bundle.actions().len() as u32;
            }
        }
        notes.sort_by_key(|n| n.position);
        self.state.wallets.insert(
            address.to_string(),
            WalletState {
                fvk: fvk_hex,
                birthday,
                notes,
            },
        );
        self.keys.insert(address.to_string(), fvk.clone());
        self.save()
    }

    /// Drops everything above `height`.
    fn rollback(&mut self, height: u32) {
        let s = &mut self.state;
        if let Some(first) = s.marks.iter().find(|m| m.height > height) {
            let keep = first.first_leaf as usize;
            s.leaves.truncate(keep);
            self.tree.truncate(keep);
        }
        s.marks.retain(|m| m.height <= height);
        s.nullifiers.retain(|_, by| by.height <= height);
        for w in s.wallets.values_mut() {
            w.notes.retain(|n| n.height <= height);
        }
        s.recent.retain(|(h, _)| *h <= height);
        s.scanned = height;
        s.root = hex::encode(root(&self.tree).to_bytes());
    }

    /// Finds where the stored chain and the node's chain part, and drops what is above.
    fn reconcile(
        &mut self,
        src: &dyn BlockSource,
        tip: u32,
        report: &mut SyncReport,
    ) -> Result<()> {
        if self.state.scanned == 0 {
            return Ok(());
        }
        let recent: Vec<(u32, String)> = self.state.recent.iter().rev().cloned().collect();
        for (i, (height, hash)) in recent.iter().enumerate() {
            if *height <= tip && src.block(*height)?.hash == *hash {
                if i > 0 || self.state.scanned > *height {
                    self.rollback(*height);
                    report.rolled_back_to = Some(*height);
                }
                return Ok(());
            }
        }
        self.rollback(0);
        report.reset = true;
        Ok(())
    }

    /// Scans the blocks above the scanned height up to the node's tip, after undoing a
    /// reorganization if there was one. Saves the state when something changed.
    pub fn sync(&mut self, src: &dyn BlockSource) -> Result<SyncReport> {
        let start = self.state.scanned;
        let mut report = SyncReport::default();
        let mut result = Err(anyhow!(
            "the chain reorganized {RELINK_ATTEMPTS} times during one scan"
        ));
        for _ in 0..RELINK_ATTEMPTS {
            let tip = src.tip()?;
            report.tip = tip;
            self.reconcile(src, tip, &mut report)?;
            let from = self.state.scanned;
            match self.scan_blocks(src, tip, &mut report) {
                Ok(Linked::Yes) => {
                    result = Ok(());
                    break;
                }
                // A block that does not follow the last one scanned: the node switched branches
                // between two reads. The next round finds the fork point as for any
                // reorganization and scans the new branch.
                Ok(Linked::No) => report.relinked += 1,
                Err(e) => {
                    // A failed batch leaves no half-scanned block behind.
                    self.rollback(from);
                    result = Err(e);
                    break;
                }
            }
        }
        let moved = self.state.scanned != start || report.rolled_back_to.is_some();
        if (result.is_ok() && moved) || report.reset {
            self.save()?;
        }
        result.map(|()| report)
    }

    fn scan_blocks(
        &mut self,
        src: &dyn BlockSource,
        tip: u32,
        report: &mut SyncReport,
    ) -> Result<Linked> {
        let from = self.state.scanned;
        for height in self.state.scanned + 1..=tip {
            let block = src.block(height)?;
            // Each block must follow the block scanned before it.
            if let Some((h, hash)) = self.state.recent.back()
                && *h + 1 == height
                && block.prev_hash != *hash
            {
                return Ok(Linked::No);
            }
            if block.orchard_root != self.state.root {
                report.blocks_read += 1;
                self.state.marks.push(Mark {
                    height,
                    first_leaf: self.tree.len() as u32,
                });
                for txid in &block.txids {
                    let raw = src
                        .raw_tx(txid)?
                        .with_context(|| format!("the node lost transaction {txid}"))?;
                    let tx = parse_tx(&raw)?;
                    let Some(bundle) = tx.orchard_bundle() else {
                        continue;
                    };
                    let first = self.tree.len() as u32;
                    for action in bundle.actions() {
                        self.state.nullifiers.insert(
                            hex::encode(action.nullifier().to_bytes()),
                            SpentBy {
                                txid: txid.clone(),
                                height,
                            },
                        );
                        let leaf = MerkleHashOrchard::from_cmx(action.cmx());
                        self.state.leaves.push(hex::encode(leaf.to_bytes()));
                        self.tree.push(leaf);
                    }
                    for (address, fvk) in &self.keys {
                        let w = self
                            .state
                            .wallets
                            .get_mut(address)
                            .expect("a key has a wallet");
                        decrypt(bundle, fvk, height, txid, first, &mut w.notes);
                    }
                }
                self.state.root = block.orchard_root.clone();
            }
            self.state.recent.push_back((height, block.hash));
            while self.state.recent.len() > RECENT_HASHES {
                self.state.recent.pop_front();
            }
            self.state.scanned = height;
        }
        // Whenever any block was read, the tree must give the node's root at the new tip: a
        // block that left the root unchanged is compared too, so a stored state that drifted
        // from the chain is found at the next block, not at the next Orchard transaction.
        if self.state.scanned > from {
            let computed = hex::encode(root(&self.tree).to_bytes());
            ensure!(
                computed == self.state.root,
                "computed Orchard root {computed} differs from the node's {} at height {}",
                self.state.root,
                self.state.scanned
            );
        }
        Ok(Linked::Yes)
    }

    fn wallet(&self, address: &str) -> Result<&WalletState> {
        self.state
            .wallets
            .get(address)
            .ok_or_else(|| anyhow!("wallet {address} is not registered with the scanner"))
    }

    /// Every note the wallet ever received on the scanned chain, by tree position.
    pub fn notes(&self, address: &str) -> Result<Vec<WalletNote>> {
        Ok(self.wallet(address)?.notes.clone())
    }

    /// The mined transaction that revealed a nullifier (hex), if any.
    pub fn spent_by(&self, nullifier: &str) -> Option<&SpentBy> {
        self.state.nullifiers.get(nullifier)
    }

    /// The wallet's unspent notes with at least `confirmations` confirmations, largest first,
    /// without the notes whose nullifiers are in `exclude` (inputs of payments in flight).
    pub fn spendable(
        &self,
        address: &str,
        confirmations: u32,
        exclude: &[String],
    ) -> Result<Vec<WalletNote>> {
        let scanned = self.state.scanned;
        let mut notes: Vec<WalletNote> = self
            .wallet(address)?
            .notes
            .iter()
            .filter(|n| self.spent_by(&n.nullifier).is_none())
            .filter(|n| scanned + 1 >= n.height + confirmations)
            .filter(|n| !exclude.contains(&n.nullifier))
            .cloned()
            .collect();
        notes.sort_by(|a, b| b.value.cmp(&a.value).then(a.position.cmp(&b.position)));
        Ok(notes)
    }

    /// The wallet's unspent value on the scanned chain, zatoshi.
    pub fn balance(&self, address: &str) -> Result<u64> {
        Ok(self
            .spendable(address, 0, &[])?
            .iter()
            .map(|n| n.value)
            .sum())
    }

    /// The Orchard nullifiers of the transactions in the mempool, with the txid of each. A
    /// spend seen only here proves no conflict: it can still vanish.
    pub fn mempool_nullifiers(&self, src: &dyn BlockSource) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for txid in src.mempool()? {
            // A transaction can leave the mempool between the two calls.
            let Some(raw) = src.raw_tx(&txid)? else {
                continue;
            };
            let tx = parse_tx(&raw)?;
            if let Some(bundle) = tx.orchard_bundle() {
                for action in bundle.actions() {
                    out.insert(hex::encode(action.nullifier().to_bytes()), txid.clone());
                }
            }
        }
        Ok(out)
    }
}

/// Trial-decrypts a bundle with the wallet's external and internal keys.
fn decrypt<A: orchard::bundle::Authorization, V>(
    bundle: &orchard::Bundle<A, V>,
    fvk: &FullViewingKey,
    height: u32,
    txid: &str,
    first_position: u32,
    notes: &mut Vec<WalletNote>,
) {
    let ivks = [fvk.to_ivk(Scope::External), fvk.to_ivk(Scope::Internal)];
    for (action, ivk, note, _, _) in bundle.decrypt_outputs_with_keys(&ivks) {
        notes.push(WalletNote::of(
            &note,
            fvk,
            ivk == ivks[1],
            height,
            txid,
            action,
            first_position + action as u32,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        keys::PlainAccount,
        memchain::{FakeSpend, MemoryBlocks, fake_orchard_tx},
        on_big_stack,
    };

    fn pay(chain: &MemoryBlocks, to: &[(Address, u64)]) -> String {
        let tx = fake_orchard_tx(Anchor::empty_tree(), vec![], to, 0).unwrap();
        chain.send(&tx).unwrap()
    }

    #[test]
    fn sync_finds_notes_spends_and_witnesses() {
        on_big_stack(|| {
            let chain = MemoryBlocks::new(3);
            let alice = PlainAccount::generate();
            let bob = PlainAccount::generate();
            let mut s = Scanner::in_memory();
            s.add_wallet(&chain, "alice", &alice.fvk, 0).unwrap();

            let report = s.sync(&chain).unwrap();
            assert_eq!((report.tip, report.blocks_read), (3, 0));
            assert_eq!(s.balance("alice").unwrap(), 0);

            let funding = pay(&chain, &[(alice.address(), 70_000), (bob.address(), 5)]);
            pay(&chain, &[(alice.address(), 30_000)]);
            // In the mempool only: not a note yet.
            assert_eq!(s.sync(&chain).unwrap().blocks_read, 0);
            assert_eq!(s.balance("alice").unwrap(), 0);
            chain.mine(1);
            chain.mine(2);
            let report = s.sync(&chain).unwrap();
            assert_eq!((report.tip, report.blocks_read), (6, 1));
            assert_eq!(s.scanned(), 6);
            assert_eq!(s.leaf_count(), 4);
            assert_eq!(s.balance("alice").unwrap(), 100_000);

            let notes = s.spendable("alice", 1, &[]).unwrap();
            assert_eq!(
                notes.iter().map(|n| n.value).collect::<Vec<_>>(),
                vec![70_000, 30_000]
            );
            assert_eq!(notes[0].txid, funding);
            assert_eq!(notes[0].height, 4);
            assert!(!notes[0].internal);
            // Three confirmations at tip 6 for a note mined at 4; not four.
            assert_eq!(s.spendable("alice", 3, &[]).unwrap().len(), 2);
            assert!(s.spendable("alice", 4, &[]).unwrap().is_empty());
            let excluded = s
                .spendable("alice", 1, &[notes[0].nullifier.clone()])
                .unwrap();
            assert_eq!(excluded.len(), 1);

            // Each note's witness reaches the anchor, which is the chain's root.
            assert_eq!(
                hex::encode(s.anchor().to_bytes()),
                chain.block(6).unwrap().orchard_root
            );
            for n in &notes {
                let note = n.note().unwrap();
                assert_eq!(
                    hex::encode(note.nullifier(&alice.fvk).to_bytes()),
                    n.nullifier
                );
                let cmx: orchard::note::ExtractedNoteCommitment = note.commitment().into();
                assert_eq!(s.witness(n.position).unwrap().root(cmx), s.anchor());
            }

            // Alice spends the larger note: seen in the mempool first, then mined.
            let spend = fake_orchard_tx(
                s.anchor(),
                vec![FakeSpend {
                    fvk: alice.fvk.clone(),
                    note: notes[0].note().unwrap(),
                    path: s.witness(notes[0].position).unwrap(),
                }],
                &[(bob.address(), 60_000)],
                0,
            )
            .unwrap();
            let spend_txid = chain.send(&spend).unwrap();
            let pending = s.mempool_nullifiers(&chain).unwrap();
            assert_eq!(pending.get(&notes[0].nullifier), Some(&spend_txid));
            assert!(s.spent_by(&notes[0].nullifier).is_none());
            assert_eq!(s.balance("alice").unwrap(), 100_000);
            chain.mine(1);
            s.sync(&chain).unwrap();
            assert_eq!(
                s.spent_by(&notes[0].nullifier),
                Some(&SpentBy {
                    txid: spend_txid,
                    height: 7
                })
            );
            assert_eq!(s.balance("alice").unwrap(), 30_000);
            assert!(s.mempool_nullifiers(&chain).unwrap().is_empty());

            // The chain admits one transaction per nullifier.
            let again = fake_orchard_tx(
                s.anchor(),
                vec![FakeSpend {
                    fvk: alice.fvk.clone(),
                    note: notes[0].note().unwrap(),
                    path: s.witness(notes[0].position).unwrap(),
                }],
                &[(bob.address(), 1)],
                0,
            )
            .unwrap();
            assert!(chain.send(&again).is_err());

            // A wallet registered late finds its old notes by the decrypt-only pass.
            s.add_wallet(&chain, "bob", &bob.fvk, 0).unwrap();
            assert_eq!(s.balance("bob").unwrap(), 60_005);
            // A birthday above the funding block hides the older note.
            let mut late = Scanner::in_memory();
            late.sync(&chain).unwrap();
            late.add_wallet(&chain, "bob", &bob.fvk, 5).unwrap();
            assert_eq!(late.balance("bob").unwrap(), 60_000);
            assert!(s.balance("carol").is_err());
            assert!(
                s.add_wallet(&chain, "bob", &alice.fvk, 0).is_err(),
                "another key under a registered address"
            );
        });
    }

    #[test]
    fn a_reorganization_rolls_back_and_a_new_chain_resets() {
        on_big_stack(|| {
            let chain = MemoryBlocks::new(2);
            let alice = PlainAccount::generate();
            let mut s = Scanner::in_memory();
            s.add_wallet(&chain, "alice", &alice.fvk, 0).unwrap();
            pay(&chain, &[(alice.address(), 10)]);
            chain.mine(1); // height 3
            chain.mine(1); // height 4
            pay(&chain, &[(alice.address(), 20)]);
            chain.mine(1); // height 5
            s.sync(&chain).unwrap();
            assert_eq!(s.balance("alice").unwrap(), 30);
            assert_eq!((s.leaf_count(), s.nullifier_count()), (4, 4));

            // Blocks 5 and above are replaced: the second note is gone, the first stays.
            chain.rollback(4);
            chain.mine(3); // heights 5, 6, 7 of the new branch
            let report = s.sync(&chain).unwrap();
            assert_eq!(report.rolled_back_to, Some(4));
            assert!(!report.reset);
            assert_eq!(s.scanned(), 7);
            assert_eq!(s.balance("alice").unwrap(), 10);
            assert_eq!((s.leaf_count(), s.nullifier_count()), (2, 2));
            assert_eq!(
                hex::encode(s.anchor().to_bytes()),
                chain.block(7).unwrap().orchard_root
            );

            // A shorter chain is a reorganization too.
            chain.rollback(3);
            let report = s.sync(&chain).unwrap();
            assert_eq!(report.rolled_back_to, Some(3));
            assert_eq!((s.scanned(), s.balance("alice").unwrap()), (3, 10));

            // A wiped localnet: no stored hash matches, the scan starts again.
            chain.rollback(0);
            chain.mine(2);
            pay(&chain, &[(alice.address(), 7)]);
            chain.mine(1);
            let report = s.sync(&chain).unwrap();
            assert!(report.reset);
            assert_eq!((s.scanned(), s.balance("alice").unwrap()), (3, 7));
            assert_eq!(s.leaf_count(), 2);
        });
    }

    #[test]
    fn the_state_is_persisted_and_an_unreadable_file_is_rebuilt() {
        on_big_stack(|| {
            let dir = std::env::temp_dir().join(format!(
                "azc-scan-test-{}",
                hex::encode(&PlainAccount::generate().fvk.to_bytes()[..8])
            ));
            let path = dir.join("shielded-scan.json");
            let chain = MemoryBlocks::new(1);
            let alice = PlainAccount::generate();
            let mut s = Scanner::open(&path);
            s.add_wallet(&chain, "alice", &alice.fvk, 0).unwrap();
            pay(&chain, &[(alice.address(), 11)]);
            chain.mine(1);
            s.sync(&chain).unwrap();
            assert!(path.exists());
            assert!(!dir.join("shielded-scan.json.tmp").exists());

            // A second process continues where the first stopped and reads no old block.
            let mut again = Scanner::open(&path);
            assert_eq!(again.scanned(), 2);
            assert!(again.has_wallet("alice"));
            assert_eq!(again.balance("alice").unwrap(), 11);
            pay(&chain, &[(alice.address(), 4)]);
            chain.mine(1);
            let report = again.sync(&chain).unwrap();
            assert_eq!(report.blocks_read, 1);
            assert_eq!(again.balance("alice").unwrap(), 15);
            assert_eq!(again.anchor(), Scanner::open(&path).anchor());

            // A stored tree that lost a leaf is found at the next block, even one that leaves
            // the Orchard root unchanged.
            let mut state: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            state["leaves"].as_array_mut().unwrap().pop();
            std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
            let mut drifted = Scanner::open(&path);
            chain.mine(1);
            let e = drifted.sync(&chain).unwrap_err();
            assert!(e.to_string().contains("computed Orchard root"), "{e}");
            assert_eq!(drifted.scanned(), 3, "the failed batch is rolled back");

            std::fs::write(&path, b"not json").unwrap();
            let mut rebuilt = Scanner::open(&path);
            assert_eq!(rebuilt.scanned(), 0);
            assert!(!rebuilt.has_wallet("alice"));
            rebuilt.add_wallet(&chain, "alice", &alice.fvk, 0).unwrap();
            rebuilt.sync(&chain).unwrap();
            assert_eq!(rebuilt.balance("alice").unwrap(), 15);
            std::fs::remove_dir_all(&dir).unwrap();
        });
    }

    /// A source that switches the chain to another branch the first time block `at` is read:
    /// a reorganization in the middle of one `sync`.
    struct Switching<'a> {
        chain: &'a MemoryBlocks,
        at: u32,
        switch: Box<dyn Fn(&MemoryBlocks) + Send + Sync + 'a>,
        done: std::sync::atomic::AtomicBool,
    }

    impl BlockSource for Switching<'_> {
        fn tip(&self) -> Result<u32> {
            self.chain.tip()
        }
        fn block(&self, height: u32) -> Result<crate::source::BlockInfo> {
            if height == self.at && !self.done.swap(true, std::sync::atomic::Ordering::SeqCst) {
                (self.switch)(self.chain);
            }
            self.chain.block(height)
        }
        fn raw_tx(&self, txid: &str) -> Result<Option<Vec<u8>>> {
            self.chain.raw_tx(txid)
        }
        fn mempool(&self) -> Result<Vec<String>> {
            self.chain.mempool()
        }
        fn send(&self, bytes: &[u8]) -> Result<String> {
            self.chain.send(bytes)
        }
    }

    #[test]
    fn a_block_that_does_not_follow_the_last_one_rolls_the_batch_back() {
        on_big_stack(|| {
            let chain = MemoryBlocks::new(2);
            let alice = PlainAccount::generate();
            let mut s = Scanner::in_memory();
            s.add_wallet(&chain, "alice", &alice.fvk, 0).unwrap();
            s.sync(&chain).unwrap();
            pay(&chain, &[(alice.address(), 10)]);
            chain.mine(3); // the note at height 3; tip 5

            // The scan reads block 3 of this branch; when it asks for block 4 the node has moved
            // to another branch from height 3 on, where the note is 20 and mined at height 4.
            let source = Switching {
                chain: &chain,
                at: 4,
                switch: Box::new(move |c: &MemoryBlocks| {
                    c.rollback(2);
                    c.mine(1);
                    pay(c, &[(alice.address(), 20)]);
                    c.mine(3);
                }),
                done: Default::default(),
            };
            let report = s.sync(&source).unwrap();
            assert_eq!(report.relinked, 1);
            assert_eq!(report.rolled_back_to, Some(2));
            assert_eq!((report.tip, s.scanned()), (6, 6));
            // Only the new branch is in the state: one note of 20, mined at height 4, and the
            // tree of that branch.
            let notes = s.notes("alice").unwrap();
            assert_eq!(
                notes
                    .iter()
                    .map(|n| (n.value, n.height))
                    .collect::<Vec<_>>(),
                vec![(20, 4)]
            );
            assert_eq!(s.leaf_count(), 2);
            assert_eq!(
                hex::encode(s.anchor().to_bytes()),
                chain.block(6).unwrap().orchard_root
            );
        });
    }

    /// Against the live node: the incremental scanner agrees with the spike's one-shot scan.
    /// Skipped unless `ALLOWIT_ZCASH_RPC` names the node.
    #[test]
    fn live_scanner_matches_the_one_shot_scan() {
        let Ok(url) = std::env::var("ALLOWIT_ZCASH_RPC") else {
            eprintln!("skipped: ALLOWIT_ZCASH_RPC is not set");
            return;
        };
        on_big_stack(|| {
            let rpc = allowit_zcash::chain::ZebraRpc::new(url);
            let account = PlainAccount::generate();
            let ivks = [
                account.fvk.to_ivk(Scope::External),
                account.fvk.to_ivk(Scope::Internal),
            ];
            let mut s = Scanner::in_memory();
            s.add_wallet(&rpc, "w", &account.fvk, 0).unwrap();
            let report = s.sync(&rpc).unwrap();
            let one_shot = crate::scan::scan(&rpc, &ivks).unwrap();
            if one_shot.tip != report.tip {
                eprintln!("the tip moved during the test; not compared");
                return;
            }
            assert_eq!(s.leaf_count(), one_shot.leaves.len());
            assert_eq!(s.anchor(), one_shot.anchor());
            assert_eq!(report.blocks_read, one_shot.blocks_read.len());
            assert_eq!(s.nullifier_count(), one_shot.nullifiers.len());
            for nf in &one_shot.nullifiers {
                assert!(s.spent_by(&hex::encode(nf)).is_some());
            }
            assert_eq!(s.notes("w").unwrap().len(), one_shot.notes.len());
            assert_eq!(
                hex::encode(s.anchor().to_bytes()),
                crate::scan::treestate_orchard_root(&rpc, report.tip).unwrap()
            );
            // `getrawmempool` answers, and whatever it lists parses.
            s.mempool_nullifiers(&rpc).unwrap();
        });
    }
}
