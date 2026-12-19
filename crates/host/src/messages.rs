//! Messages between the owner, the agent and the host. Signed payloads use the domains of
//! `allowit_zcash::proof`.

use allowit_zcash::payment::Prepared;
use allowit_zcash_policy::Params;
use allowit_zcash_shielded::{
    payment::ZPrepared, profile::Profile, seal::SealedShare, session::ZSession,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::swap::SwapRecord;

/// The owner's approval of a wallet configuration. Signed with the owner's root key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub network: String,
    pub wallet: String,
    /// The host's server key that the wallet's script names.
    pub server: String,
    pub policy_id: String,
    /// SHA-256 of the whole policy source.
    pub source_hash: String,
    pub params: Params,
    /// Consecutive: 1 at activation, then +1 for every change.
    pub version: u64,
    /// The host co-signs nothing while paused.
    pub paused: bool,
    /// Closed for good: the host co-signs nothing and keeps the record.
    pub closed: bool,
}

/// An agent's request for an operation. Signed with the agent's key.
///
/// `transfer`: `to` is the recipient. `swap`: `to` is empty (the host fetches the quote and its
/// deposit address itself), `amount` is the ZEC input, and `args` holds exactly `asset_out`,
/// `min_out` (base units of `asset_out`) and `recipient` (an address on the output chain).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayRequest {
    pub request_id: String,
    pub wallet: String,
    pub op: String,
    pub to: String,
    pub amount: u64,
    /// Unix seconds after which the request is void.
    pub expires_at: u64,
    pub args: Map<String, Value>,
}

/// The owner's answer to a held question. Signed with the owner's root key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub wallet: String,
    pub request_id: String,
    pub question: String,
    pub subject: String,
    pub allow: bool,
}

/// A sign-in challenge. The host issues it; the owner signs it with the root key under
/// `allowit-zcash-sign-in-v1` and gets a session for the owner-only reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignIn {
    /// The host's server key, hex: a challenge of one host is not accepted by another.
    pub host: String,
    /// The owner's root key.
    pub owner: allowit_zcash::keys::PubKey,
    /// 32 random bytes, hex. One use.
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// A request for a sign-in challenge.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub owner: allowit_zcash::keys::PubKey,
}

/// A session of a signed-in owner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub owner: allowit_zcash::keys::PubKey,
    pub expires_at: u64,
}

/// The HTTP header that carries an agent's proof: the JSON of a [`Signed`] [`AgentRead`] (for a
/// request) or [`AgentWalletRead`] (for a wallet) under `allowit-zcash-read-v1`, signed with the
/// wallet's agent key.
///
/// [`Signed`]: allowit_zcash::proof::Signed
pub const AGENT_PROOF_HEADER: &str = "X-Agent-Proof";

/// How far an agent proof's `at` may lie from the host's clock, in seconds, either way.
pub const AGENT_PROOF_SECONDS: u64 = 300;

/// The agent's proof for its own request: the whole view of `GET /requests/{id}`, and the
/// signature posts `/requests/{id}/sign` and `/requests/{id}/frost`. A request id is no secret:
/// for a paid call it is the seller's challenge id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRead {
    pub request_id: String,
    /// Unix seconds when signed.
    pub at: u64,
}

/// The agent's proof for a read of its wallet: the balance of a Custody Z wallet, which the
/// public view leaves out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentWalletRead {
    pub wallet: String,
    /// Unix seconds when signed.
    pub at: u64,
}

/// Registration of a wallet: its profile and the first approval. A Custody Z wallet also brings
/// the server's FROST share, sealed to the server key; a Custody T message has no such field.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Activate {
    pub profile: Profile,
    pub approval: allowit_zcash::proof::Signed<Approval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_share: Option<SealedShare>,
}

/// The agent's signatures over a prepared payment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentSignatures {
    pub signatures: Vec<String>,
}

/// The host's answer to an agent request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PayResponse {
    /// Allowed: the agent checks and signs this preparation. A swap carries the quote the host
    /// fetched, so the agent checks the deposit output against it.
    Prepared {
        request_id: String,
        prepared: Prepared,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        swap: Option<Box<SwapRecord>>,
    },
    /// Allowed, Custody Z: the proved PCZT and the host's round-1 commitments. The agent checks
    /// the PCZT, signs its half and posts its shares to `/requests/{id}/frost`.
    PreparedZ {
        request_id: String,
        prepared: Box<ZPrepared>,
        session: ZSession,
    },
    /// Sent to the owner.
    Held {
        request_id: String,
        question: String,
        subject: String,
        score: u32,
    },
    Denied {
        request_id: String,
        code: String,
        message: String,
    },
}
