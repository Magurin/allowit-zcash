//! The host's store: wallets, the operation journal, held questions, owner corrections and
//! credits, kept in one JSON file. Every change is written to a temporary file and renamed over the
//! old one, so a crash leaves either the old or the new state.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use allowit_zcash::{
    payment::{Prepared, Receipt},
    proof::Signed,
};
use allowit_zcash_policy::{Request, State, TraceEntry};
use allowit_zcash_shielded::{payment::ZPrepared, profile::Profile};
use anyhow::Context;
use serde::{Deserialize, Serialize};

use crate::{
    messages::{Answer, Approval, PayRequest},
    swap::SwapRecord,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletRecord {
    /// The profile of either custody. A Custody T record keeps the bytes it always had.
    pub profile: Profile,
    /// The current approval, verified.
    pub approval: Signed<Approval>,
    /// Earlier approvals, oldest first.
    pub history: Vec<Signed<Approval>>,
    /// Figures of settled operations.
    pub state: State,
    pub activated_at: u64,
    /// Set by the host when a swap breached its quote: the host takes no request of the wallet
    /// until the owner signs the next approval (any version, a resume included), which clears it.
    #[serde(default)]
    pub suspended: Option<String>,
}

impl WalletRecord {
    pub fn config(&self) -> &Approval {
        &self.approval.payload
    }
}

/// Where an operation stands in the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpStatus {
    /// Waiting for the owner's answer.
    Held,
    /// Refused by the policy or by a check.
    Denied,
    /// Allowed and prepared: waiting for the agent's signatures. Its expense is reserved.
    Prepared,
    /// Signed by both parties and retained; not yet known to the node.
    Signed,
    /// Sent to the node.
    Submitted,
    /// Mined with the final number of confirmations.
    Settled,
    /// Provably cannot settle: its expiry height has passed and it is not on the chain.
    Lapsed,
    /// A swap whose deposit settled on Zcash; the venue has not finished. The expense is counted.
    Deposited,
    /// A swap the venue delivered with at least the quoted minimum.
    SwapSettled,
    /// A swap the venue refunded, with the refund seen on the ledger.
    Refunded,
    /// A swap the venue reports as failed, incomplete or overdue: held for the owner, never
    /// retried by the host.
    Stuck,
    /// A swap delivered below the quoted minimum (or refunded short): the wallet is suspended
    /// for the owner.
    Breached,
}

impl OpStatus {
    /// Statuses whose expense is reserved against the limits.
    pub fn in_flight(self) -> bool {
        matches!(
            self,
            OpStatus::Prepared | OpStatus::Signed | OpStatus::Submitted
        )
    }

    /// Statuses that keep the wallet's one slot: in flight, or a swap the venue has not finished.
    pub fn busy(self) -> bool {
        self.in_flight() || self == OpStatus::Deposited
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Operation {
    pub request_id: String,
    /// 1 for the first preparation; a new attempt follows only a proven lapse.
    pub attempt: u32,
    pub wallet: String,
    pub request: Signed<PayRequest>,
    pub status: OpStatus,
    /// The facts the policy evaluated.
    pub facts: Option<Request>,
    pub trace: Vec<TraceEntry>,
    pub prepared: Option<Prepared>,
    /// The signed transaction, retained before the first send.
    pub signed_tx: Option<String>,
    pub txid: Option<String>,
    pub sends: u32,
    pub receipt: Option<Receipt>,
    pub code: Option<String>,
    pub message: Option<String>,
    /// Attempts that lapsed before this one: their txids.
    pub lapsed_txids: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
    /// A swap: the quote, as fetched by the host, and the venue's progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap: Option<SwapRecord>,
    /// Custody Z: the prepared PCZT, in place of `prepared`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub z: Option<ZPrepared>,
}

impl Operation {
    /// The txid of the preparation of either custody: final from the preparation on.
    pub fn prepared_txid(&self) -> Option<String> {
        match (&self.prepared, &self.z) {
            (Some(p), _) => Some(p.txid()),
            (None, Some(z)) => Some(z.txid.clone()),
            (None, None) => None,
        }
    }

    /// The expiry height of the prepared transaction.
    pub fn expiry_height(&self) -> Option<u32> {
        match (&self.prepared, &self.z) {
            (Some(p), _) => Some(p.tx.expiry_height),
            (None, Some(z)) => Some(z.expiry_height),
            (None, None) => None,
        }
    }

    /// The fee of the prepared transaction, zatoshi.
    pub fn fee(&self) -> Option<u64> {
        match (&self.prepared, &self.z) {
            (Some(p), _) => Some(p.fee),
            (None, Some(z)) => Some(z.fee),
            (None, None) => None,
        }
    }

    /// What the prepared payment did once it is mined.
    pub fn receipt_at(&self, height: u32, confirmations: u32) -> Option<Receipt> {
        match (&self.prepared, &self.z) {
            (Some(p), _) => Some(Receipt::of(p, height, confirmations)),
            (None, Some(z)) => Some(Receipt {
                txid: z.txid.clone(),
                request_id: z.intent.request_id.clone(),
                to: z.intent.to.clone(),
                amount: z.intent.amount,
                fee: z.fee,
                change: z.change,
                height,
                confirmations,
            }),
            (None, None) => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeldQuestion {
    pub wallet: String,
    pub request_id: String,
    pub question: String,
    pub subject: String,
    pub score: u32,
    pub created_at: u64,
    pub answered: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Correction {
    pub answer: Signed<Answer>,
    pub at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Data {
    pub wallets: BTreeMap<String, WalletRecord>,
    pub operations: BTreeMap<String, Operation>,
    pub held: Vec<HeldQuestion>,
    /// Owner corrections keyed by `wallet|question|subject`.
    pub corrections: BTreeMap<String, Correction>,
    /// Credits by owner root key (hex).
    pub credits: BTreeMap<String, u64>,
    /// Credits spent by owner root key (hex).
    pub credits_spent: BTreeMap<String, u64>,
    /// Every deposit address of a quote the host accepted: a deposit address is single-use.
    #[serde(default)]
    pub deposit_addresses: BTreeSet<String>,
    /// Every transaction the host counted as a swap refund: a refund transaction is single-use.
    #[serde(default)]
    pub refund_txids: BTreeSet<String>,
}

pub fn correction_key(wallet: &str, question: &str, subject: &str) -> String {
    format!("{wallet}|{question}|{subject}")
}

pub struct Store {
    path: PathBuf,
    pub data: Data,
}

impl Store {
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("host-state.json");
        let data = if path.exists() {
            let bytes = std::fs::read(&path)?;
            serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))?
        } else {
            Data::default()
        };
        Ok(Self { path, data })
    }

    /// An in-memory store for tests: `save` writes nowhere.
    pub fn memory() -> Self {
        Self {
            path: PathBuf::new(),
            data: Data::default(),
        }
    }

    pub fn save(&self) -> anyhow::Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        use std::io::Write;
        let tmp = self.path.with_extension("json.tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(&self.data)?)?;
        // On the disk before the rename, so a crash cannot leave a renamed but empty file.
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}
