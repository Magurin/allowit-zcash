//! Custody Z on the host: the server's FROST shares, the note scanner, the proved preparations
//! and the signing sessions of shielded wallets.
//!
//! The engine keeps the journal and decides; this module does what needs the shielded crate.
//! Every call that touches PCZT or Orchard code runs on a 256 MB stack.
//!
//! Secrets: the server's share of a wallet lies in `<data_dir>/shares/<address>.share` and is
//! read for each signing session. It is never written to `host-state.json`, a view or a log. The
//! nonces of a session stay in memory in a [`HostRound1`], which cannot be serialized or printed;
//! a restart loses them, and the agent's repeat of its request opens a new session.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use allowit_zcash::{chain::TxStatus, keys::KeyPair, network::Network, payment::PaymentIntent};
use allowit_zcash_shielded::{
    build::{self, Keys},
    payment::{self, ZPlan, ZPrepared},
    profile::{Signer, ZProfile, load_share, save_share, share_path},
    scan,
    scanner::{Scanner, SpentBy},
    seal::{self, SealedShare},
    session::{self, AgentShares, HostRound1, ZSession},
    source::BlockSource,
};

use crate::engine::{HostError, HostResult};

/// The file of the scanner's state in the host's data directory.
pub const SCAN_FILE: &str = "shielded-scan.json";

/// A failure of the node or of the scan: the request can be tried again.
fn unavailable(e: anyhow::Error) -> HostError {
    HostError::new(503, "chain_unavailable", format!("{e:#}"))
}

/// Runs `f` on a 256 MB stack (unoptimized PCZT and Orchard code needs it). A panic inside `f`
/// becomes a 500 `internal_panic` error: it does not unwind through the engine's lock, which would
/// poison the lock and refuse every later request of the host.
fn big<T: Send>(f: impl FnOnce() -> HostResult<T> + Send) -> HostResult<T> {
    allowit_zcash_shielded::try_on_big_stack(f).unwrap_or_else(|panic| {
        tracing::error!("panic in Custody Z code: {panic}");
        Err(HostError::new(500, "internal_panic", panic))
    })
}

pub struct ZCustody {
    source: Arc<dyn BlockSource>,
    data_dir: PathBuf,
    scanner: Scanner,
    /// The proving and verifying keys, built at the first preparation.
    keys: Option<Arc<Keys>>,
    /// Round 1 of the host by request id. In memory only.
    sessions: BTreeMap<String, HostRound1>,
}

impl ZCustody {
    /// Custody Z over `source`, with its shares and scan state under `data_dir`.
    pub fn new(source: Arc<dyn BlockSource>, data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        Self {
            source,
            scanner: Scanner::open(data_dir.join(SCAN_FILE)),
            data_dir,
            keys: None,
            sessions: BTreeMap::new(),
        }
    }

    /// Uses proving keys built elsewhere (tests build them once).
    pub fn with_keys(mut self, keys: Arc<Keys>) -> Self {
        self.keys = Some(keys);
        self
    }

    fn keys(&mut self) -> HostResult<Arc<Keys>> {
        if let Some(k) = &self.keys {
            return Ok(k.clone());
        }
        tracing::info!("building the Orchard proving key");
        let version = build::orchard_bundle_version(&build::regtest(), 1).map_err(unavailable)?;
        let keys = Arc::new(big(|| Ok(Keys::build(version)))?);
        self.keys = Some(keys.clone());
        Ok(keys)
    }

    /// Opens the sealed share of an activation with the server key and checks it against the
    /// profile: identifier 2, the group key, its verifying share, 2-of-2. Stores nothing.
    pub fn check_share(
        &self,
        server_key: &KeyPair,
        profile: &ZProfile,
        sealed: &SealedShare,
    ) -> HostResult<()> {
        let share = seal::open(server_key, &profile.address, sealed)?;
        profile.check_share(Signer::Server, &share)?;
        Ok(())
    }

    /// Opens and checks the sealed share as [`ZCustody::check_share`] does, and stores it in
    /// `<data_dir>/shares/<address>.share`.
    pub fn accept_share(
        &self,
        server_key: &KeyPair,
        profile: &ZProfile,
        sealed: &SealedShare,
    ) -> HostResult<()> {
        let share = seal::open(server_key, &profile.address, sealed)?;
        profile.check_share(Signer::Server, &share)?;
        save_share(&self.data_dir, &profile.address, &share)?;
        Ok(())
    }

    /// Removes the share of a wallet whose activation did not reach the journal.
    pub fn forget_share(&self, address: &str) {
        let _ = std::fs::remove_file(share_path(&self.data_dir, address));
    }

    /// Registers the wallets the scanner does not know yet and scans up to the node's tip.
    /// Returns the tip height.
    pub fn sync(&mut self, wallets: &[ZProfile]) -> HostResult<u32> {
        let (scanner, source) = (&mut self.scanner, self.source.as_ref());
        let result = big(|| {
            for w in wallets {
                if !scanner.has_wallet(&w.address) {
                    scanner
                        .add_wallet(source, &w.address, &w.fvk()?, w.birthday)
                        .map_err(unavailable)?;
                }
            }
            Ok(scanner.sync(source).map_err(unavailable)?.tip)
        });
        if result.as_ref().is_err_and(|e| e.code == "internal_panic") {
            // The scan stopped half way: start again from the last saved state.
            self.scanner = Scanner::open(self.data_dir.join(SCAN_FILE));
        }
        result
    }

    /// The height the scanner stands at.
    pub fn scanned(&self) -> u32 {
        self.scanner.scanned()
    }

    /// The wallet's unspent value and the number of its unspent notes on the scanned chain.
    pub fn balance(&self, address: &str) -> HostResult<(u64, usize)> {
        let notes = self
            .scanner
            .spendable(address, 0, &[])
            .map_err(unavailable)?;
        Ok((notes.iter().map(|n| n.value).sum(), notes.len()))
    }

    /// Plans a payment at the node's tip: notes, fee and expiry, without a proof.
    pub fn plan(
        &mut self,
        net: &Network,
        profile: &ZProfile,
        intent: &PaymentIntent,
    ) -> HostResult<ZPlan> {
        let tip = self.sync(std::slice::from_ref(profile))?;
        let scanner = &self.scanner;
        big(|| Ok(payment::plan(net, profile, scanner, intent, &[], tip)?))
    }

    /// Builds and proves the PCZT of a plan (seconds).
    pub fn prepare(
        &mut self,
        net: &Network,
        profile: &ZProfile,
        plan: &ZPlan,
    ) -> HostResult<ZPrepared> {
        let keys = self.keys()?;
        let scanner = &self.scanner;
        big(|| Ok(payment::prepare(net, profile, scanner, plan, Some(&keys))?))
    }

    /// Round 1 of the host over a prepared payment. The nonces stay here under the request id;
    /// an earlier session of the request is dropped with its nonces.
    pub fn open_session(
        &mut self,
        profile: &ZProfile,
        request_id: &str,
        p: &ZPrepared,
    ) -> HostResult<ZSession> {
        self.sessions.remove(request_id);
        let dir = &self.data_dir;
        let (round1, session) = big(|| {
            let share = load_share(dir, &profile.address)?;
            profile.check_share(Signer::Server, &share)?;
            Ok(session::host_round1(&share, p)?)
        })?;
        self.sessions.insert(request_id.to_string(), round1);
        Ok(session)
    }

    /// The id of the open signing session of a request and the txid it signs, if one is open.
    /// Reading it leaves the session in place.
    pub fn session_of(&self, request_id: &str) -> Option<(&str, &str)> {
        self.sessions.get(request_id).map(|r| (r.id(), r.txid()))
    }

    /// Takes the session of a request out of memory: it signs at most once.
    pub fn take_session(&mut self, request_id: &str) -> Option<HostRound1> {
        self.sessions.remove(request_id)
    }

    /// Drops the session of a request with its nonces.
    pub fn drop_session(&mut self, request_id: &str) {
        self.sessions.remove(request_id);
    }

    /// The signer's check of the PCZT against the host's own profile, intent and tip.
    pub fn check(
        &self,
        net: &Network,
        profile: &ZProfile,
        p: &ZPrepared,
        tip: u32,
    ) -> HostResult<()> {
        big(|| Ok(payment::check_prepared(net, profile, &p.intent, p, tip)?))?;
        Ok(())
    }

    /// A transaction other than the prepared one that reveals one of its nullifiers, mined or
    /// in the mempool: these inputs are taken, and an unsigned preparation is not worth signing.
    pub fn spent_elsewhere(&self, p: &ZPrepared) -> HostResult<Option<String>> {
        if let Some(by) = self.conflict(p) {
            return Ok(Some(by.txid));
        }
        let (scanner, source) = (&self.scanner, self.source.as_ref());
        let pending = big(|| scanner.mempool_nullifiers(source).map_err(unavailable))?;
        Ok(p.nullifiers
            .iter()
            .filter_map(|nf| pending.get(nf))
            .find(|txid| **txid != p.txid)
            .cloned())
    }

    /// The conflict proof: a nullifier of the preparation mined by another transaction, from
    /// the scanner's index. A spend seen only in the mempool is not in the index.
    pub fn conflict(&self, p: &ZPrepared) -> Option<SpentBy> {
        p.nullifiers
            .iter()
            .filter_map(|nf| self.scanner.spent_by(nf))
            .find(|by| by.txid != p.txid)
            .cloned()
    }

    /// The host's round 2, the aggregation and the extraction of the transaction, which
    /// verifies the proof and every signature. Consumes the session. A share of the agent that
    /// does not verify is `bad_agent_signature`.
    pub fn finish(
        &mut self,
        profile: &ZProfile,
        p: &ZPrepared,
        round1: HostRound1,
        shares: &AgentShares,
    ) -> HostResult<Vec<u8>> {
        let keys = self.keys()?;
        let dir = &self.data_dir;
        big(|| {
            let share = load_share(dir, &profile.address)?;
            let signatures =
                session::host_finish(profile, &share, p, round1, shares).map_err(|e| match e {
                    allowit_zcash::Error::BadSignature(m) => {
                        HostError::new(403, "bad_agent_signature", m)
                    }
                    e => e.into(),
                })?;
            let bytes = session::finalize(p, &signatures, &keys)?;
            let txid = scan::parse_tx(&bytes)
                .map_err(|e| HostError::new(500, "rail_error", format!("{e:#}")))?
                .txid()
                .to_string();
            if txid != p.txid {
                return Err(HostError::new(
                    500,
                    "preparation_mismatch",
                    format!("the signed transaction is {txid}, prepared {}", p.txid),
                ));
            }
            Ok(bytes)
        })
    }

    /// Where the prepared transaction stands: mined when the scanner's index maps its nullifier
    /// to its txid, in the mempool when only the node knows it.
    pub fn tx_status(&self, p: &ZPrepared) -> HostResult<TxStatus> {
        let mined = p
            .nullifiers
            .iter()
            .filter_map(|nf| self.scanner.spent_by(nf))
            .find(|by| by.txid == p.txid);
        if let Some(by) = mined {
            return Ok(TxStatus::Mined {
                height: by.height,
                confirmations: self.scanner.scanned().saturating_sub(by.height) + 1,
            });
        }
        Ok(match self.raw_tx(&p.txid)? {
            Some(_) => TxStatus::Mempool,
            None => TxStatus::NotFound,
        })
    }

    /// The bytes of a transaction the node knows, mined or in the mempool.
    pub fn raw_tx(&self, txid: &str) -> HostResult<Option<Vec<u8>>> {
        self.source.raw_tx(txid).map_err(unavailable)
    }

    /// Sends transaction bytes to the node.
    pub fn send(&self, bytes: &[u8]) -> Result<String, String> {
        self.source.send(bytes).map_err(|e| format!("{e:#}"))
    }
}
