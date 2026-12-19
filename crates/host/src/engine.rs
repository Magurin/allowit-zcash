//! The host's logic, independent of HTTP. Every method is synchronous; the API runs it on a
//! blocking thread.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, TxStatus},
    keys::{KeyPair, PubKey},
    network::Network,
    payment::{self, PaymentIntent},
    proof::{ANSWER_DOMAIN, APPROVAL_DOMAIN, READ_DOMAIN, REQUEST_DOMAIN, SIGN_IN_DOMAIN, Signed},
    tx::OutPoint,
    units,
};
use allowit_zcash_policy::{
    AllowitContext, Env, PolicyError, Request, State, policies, post_flight,
};
use allowit_zcash_shielded::{
    payment::ZPlan,
    profile::{Custody, Profile, ZProfile, canonical_destination},
    session::AgentShares,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    chainview,
    evidence::{DecisionModel, Marketplace, RunHost},
    messages::{
        AGENT_PROOF_HEADER, AGENT_PROOF_SECONDS, Activate, AgentRead, AgentSignatures,
        AgentWalletRead, Answer, Approval, PayRequest, PayResponse, Session, SignIn,
    },
    store::{Correction, HeldQuestion, OpStatus, Operation, Store, WalletRecord, correction_key},
    swap::{
        self, FixedPrices, NoVenue, PriceOracle, RUNNING, SwapAsk, SwapRecord, Venue, quote_request,
    },
    zcustody::ZCustody,
};

/// A refusal of the host, with its HTTP status.
#[derive(Clone, Debug, Serialize)]
pub struct HostError {
    #[serde(skip)]
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl HostError {
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl From<allowit_zcash::Error> for HostError {
    fn from(e: allowit_zcash::Error) -> Self {
        // The node's state (unreachable, or a branch the rail does not know) is not the caller's.
        let status = match e {
            allowit_zcash::Error::Rpc(_)
            | allowit_zcash::Error::UnknownBranch(_)
            | allowit_zcash::Error::NodeNotSynced(_) => 503,
            _ => 400,
        };
        HostError::new(status, e.code(), e.to_string())
    }
}

impl From<anyhow::Error> for HostError {
    fn from(e: anyhow::Error) -> Self {
        HostError::new(500, "store_error", e.to_string())
    }
}

pub type HostResult<T> = std::result::Result<T, HostError>;

pub struct EngineConfig {
    pub network: &'static Network,
    /// Credits granted to a new owner.
    pub initial_credits: u64,
    /// Credits charged for each evaluation, allowed or not.
    pub credits_per_evaluation: u64,
    /// Longest time between now and a request's `expires_at`.
    pub max_request_seconds: u64,
    /// Confirmations a swap venue may wait for before it acts on a deposit (1Click does not say;
    /// spike S5). Counted when the host checks a quote's deadline against the expiry.
    pub swap_confirmations: u32,
    /// Seconds kept free before a quote's deadline, and allowed after it before a running swap is
    /// held for the owner.
    pub swap_deadline_margin: u64,
    /// Fewest seconds between two calls to the venue about the same operation (status or
    /// deposit submit). Every venue call runs under the engine's lock.
    pub venue_poll_seconds: u64,
}

impl EngineConfig {
    pub fn regtest() -> Self {
        Self::for_network(&allowit_zcash::network::REGTEST)
    }

    /// The configuration on `network`. The request window is the network's request window in
    /// blocks of its block time: one hour on Regtest (48 blocks of 75 s) and on the testnet
    /// (144 blocks of 25 s after NU7). The expiry deltas and the lapse margin are the network's
    /// own, derived on the testnet from seconds at the node's branch ([`Network::resolve`]).
    pub fn for_network(network: &'static Network) -> Self {
        Self {
            network,
            initial_credits: 1_000,
            credits_per_evaluation: 1,
            max_request_seconds: network.request_window_seconds(),
            swap_confirmations: 3,
            swap_deadline_margin: 600,
            venue_poll_seconds: 2,
        }
    }

    /// Seconds a deposit needs before the quote's deadline when it can still be mined `blocks`
    /// blocks from now: those blocks, the venue's confirmations and the margin (S5 step 5). The
    /// blocks are counted on `net`, the network resolved at the node's branch, and are turned
    /// into seconds at its spacing, not at the static entry's.
    pub fn swap_lead_seconds(&self, net: &Network, blocks: u32) -> u64 {
        crate::swap::lead_seconds(
            net,
            blocks,
            self.swap_confirmations,
            self.swap_deadline_margin,
        )
    }
}

/// Fault injection for scenarios. Off unless the host starts with `--allow-faults`.
#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
pub struct Faults {
    /// Sends to drop silently: the node never sees them, as after a lost connection.
    pub drop_sends: u32,
    /// Exit the process right after the signed bytes are retained, before the first send.
    pub exit_after_retain: bool,
}

/// What [`Engine::chain_view_plan`] took from the host's records, so the node can be read
/// without the engine's lock.
pub struct ChainViewPlan {
    chain: Arc<dyn Chain>,
    network: &'static Network,
    request_id: String,
    txid: Option<String>,
    custody: &'static str,
    wallet: String,
    to: String,
}

impl ChainViewPlan {
    /// Reads the transaction (and the coins it spends) from the node and builds the view.
    pub fn read(self) -> HostResult<Value> {
        let tx = match self.txid.as_deref() {
            Some(txid) => self.chain.tx_verbose(txid)?,
            None => None,
        };
        let chain = self.chain.clone();
        let mut prev = |txid: &str| chain.tx_verbose(txid).ok().flatten();
        Ok(chainview::view(
            self.network,
            &chainview::Expect {
                request_id: &self.request_id,
                txid: self.txid.as_deref(),
                custody: self.custody,
                wallet: &self.wallet,
                to: &self.to,
            },
            tx.as_ref(),
            &mut prev,
        ))
    }
}

pub struct Engine {
    pub cfg: EngineConfig,
    server_key: KeyPair,
    pub chain: Arc<dyn Chain>,
    pub store: Store,
    marketplace: Box<dyn Marketplace>,
    model: Box<dyn DecisionModel>,
    /// The swap venue at the URL of the host's configuration.
    venue: Arc<dyn Venue>,
    /// The independent price source of the `price` server function.
    prices: Box<dyn PriceOracle>,
    pub faults: Faults,
    pub allow_faults: bool,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    /// Open sign-in challenges by nonce, and sessions by token. Kept in memory: a restart signs
    /// every owner out.
    challenges: BTreeMap<String, SignIn>,
    sessions: BTreeMap<String, Session>,
    /// The last venue call about each busy operation, Unix seconds (`venue_poll_seconds`).
    venue_calls: BTreeMap<String, u64>,
    /// Custody Z: shares, scanner and signing sessions. Without it the host serves Custody T
    /// only.
    z: Option<ZCustody>,
}

/// A payment between the plan and the policy's verdict: a Custody T preparation is cheap and
/// complete; a Custody Z payment is only planned, and proved once the policy allows it.
enum Draft {
    T(Box<payment::Prepared>),
    Z(Box<ZPlan>),
}

/// A swap quote fetched outside the engine's lock: the request as sent and the venue's answer
/// (see [`Engine::quote_plan`]).
pub struct Prefetched {
    pub sent: Value,
    pub answer: std::result::Result<Value, String>,
}

/// Oldest a prefetched quote request may be when the engine takes it, in seconds.
const PREFETCH_MAX_AGE: u64 = 30;

/// The refusal of a Custody Z wallet on `net` by a host that does not serve them.
fn not_served_on(net: &Network) -> HostError {
    let message = match allowit_zcash_shielded::profile::network_type(net) {
        Err(e) if e.code() == "custody_not_served" => e.to_string(),
        _ => "this host does not serve Custody Z wallets".to_string(),
    };
    HostError::new(400, "custody_not_served", message)
}

/// A refusal before the policy runs: `(code, message)`.
type Refusal = (&'static str, String);

/// How long a sign-in challenge may be answered.
pub const CHALLENGE_SECONDS: u64 = 300;
/// How long a session lasts.
pub const SESSION_SECONDS: u64 = 3_600;
/// Most open challenges at once; the oldest go first.
const MAX_CHALLENGES: usize = 1_000;

pub fn system_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

impl Engine {
    pub fn new(
        cfg: EngineConfig,
        server_key: KeyPair,
        chain: Arc<dyn Chain>,
        store: Store,
        marketplace: Box<dyn Marketplace>,
        model: Box<dyn DecisionModel>,
    ) -> Self {
        Self {
            cfg,
            server_key,
            chain,
            store,
            marketplace,
            model,
            venue: Arc::new(NoVenue),
            prices: Box::new(FixedPrices::scenario()),
            faults: Faults::default(),
            allow_faults: false,
            clock: Box::new(system_now),
            challenges: BTreeMap::new(),
            sessions: BTreeMap::new(),
            venue_calls: BTreeMap::new(),
            z: None,
        }
    }

    /// Serves Custody Z wallets with `z`. A host without it refuses them (`custody_not_served`).
    pub fn set_z(&mut self, z: ZCustody) {
        self.z = Some(z);
    }

    /// The refusal of a Custody Z wallet by a host that does not serve them. On a network where
    /// Custody Z cannot exist (the testnet: Orchard is exit-only there), it says why.
    fn not_served(&self) -> HostError {
        not_served_on(self.cfg.network)
    }

    /// The network with its consensus branch: Regtest as configured; a public network with the
    /// branch of the node's next block and the block counts at its spacing.
    fn net(&self) -> HostResult<Network> {
        Ok(self.cfg.network.resolve(&*self.chain)?)
    }

    fn z_ref(&self) -> HostResult<&ZCustody> {
        self.z.as_ref().ok_or_else(|| self.not_served())
    }

    fn z_mut(&mut self) -> HostResult<&mut ZCustody> {
        let refusal = self.not_served();
        self.z.as_mut().ok_or(refusal)
    }

    /// Brings the note scanner to the node's tip, with every stored Custody Z wallet
    /// registered. Returns the tip height.
    fn z_sync(&mut self) -> HostResult<u32> {
        let wallets: Vec<ZProfile> = self
            .store
            .data
            .wallets
            .values()
            .filter_map(|w| w.profile.as_z().cloned())
            .collect();
        self.z_mut()?.sync(&wallets)
    }

    pub fn set_venue(&mut self, venue: Box<dyn Venue>) {
        self.venue = Arc::from(venue);
    }

    pub fn set_prices(&mut self, prices: Box<dyn PriceOracle>) {
        self.prices = prices;
    }

    // ----- owner sign-in -----

    /// Issues a one-use challenge for `owner`.
    pub fn challenge(&mut self, owner: PubKey) -> SignIn {
        let now = self.now();
        self.challenges.retain(|_, c| c.expires_at > now);
        while self.challenges.len() >= MAX_CHALLENGES {
            let oldest = self
                .challenges
                .iter()
                .min_by_key(|(_, c)| c.issued_at)
                .map(|(n, _)| n.clone())
                .expect("not empty");
            self.challenges.remove(&oldest);
        }
        let c = SignIn {
            host: self.server_public(),
            owner,
            nonce: hex::encode(rand::random::<[u8; 32]>()),
            issued_at: now,
            expires_at: now + CHALLENGE_SECONDS,
        };
        self.challenges.insert(c.nonce.clone(), c.clone());
        c
    }

    /// Checks a signed challenge and opens a session. The challenge is used up either way once
    /// it is found, so a wrong signature cannot be retried against it.
    pub fn sign_in(&mut self, s: Signed<SignIn>) -> HostResult<Session> {
        let now = self.now();
        let issued = self.challenges.remove(&s.payload.nonce).ok_or_else(|| {
            HostError::new(
                401,
                "unknown_challenge",
                "no open challenge with this nonce",
            )
        })?;
        if issued != s.payload {
            return Err(HostError::new(
                401,
                "challenge_mismatch",
                "the signed challenge is not the one issued",
            ));
        }
        if issued.expires_at <= now {
            return Err(HostError::new(
                401,
                "challenge_expired",
                "the challenge has expired",
            ));
        }
        s.verify(SIGN_IN_DOMAIN, &issued.owner)
            .map_err(|e| HostError::new(401, "bad_owner_signature", e.to_string()))?;
        self.sessions.retain(|_, x| x.expires_at > now);
        let session = Session {
            token: hex::encode(rand::random::<[u8; 32]>()),
            owner: issued.owner,
            expires_at: now + SESSION_SECONDS,
        };
        self.sessions.insert(session.token.clone(), session.clone());
        Ok(session)
    }

    /// The owner of a live session.
    pub fn session_owner(&self, token: Option<&str>) -> HostResult<PubKey> {
        let token = token.ok_or_else(|| {
            HostError::new(
                401,
                "sign_in_required",
                "this read needs an owner session: sign in first",
            )
        })?;
        match self.sessions.get(token) {
            Some(s) if s.expires_at > self.now() => Ok(s.owner),
            Some(_) => Err(HostError::new(
                401,
                "session_expired",
                "the session has expired: sign in again",
            )),
            None => Err(HostError::new(
                401,
                "unknown_session",
                "no such session: sign in again",
            )),
        }
    }

    fn owns(&self, owner: &PubKey, wallet: &str) -> bool {
        self.store
            .data
            .wallets
            .get(wallet)
            .is_some_and(|w| &w.profile.owner() == owner)
    }

    pub fn set_clock(&mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) {
        self.clock = Box::new(clock);
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn server_public(&self) -> String {
        self.server_key.public().to_hex()
    }

    pub fn server_info(&self) -> Value {
        let net = self.cfg.network;
        json!({
            "server_key": self.server_public(),
            "network": { "id": net.id, "alias": net.alias, "label": net.label,
                "payment_expiry_delta": net.payment_expiry_delta, "marginal_fee": net.marginal_fee },
            "asset": { "symbol": units::SYMBOL, "decimals": units::DECIMALS },
            "wallet_kinds": [{ "id": "native", "label": "Native",
                "text": "The server evaluates the whole policy before it co-signs. The ledger checks the agent's and the server's signatures only. You bound the exposure through funding." }],
            "custodies": if self.z.is_some() { json!(["t", "z"]) } else { json!(["t"]) },
            "operations": ["transfer", "swap"],
            "swap": { "venue": self.venue.id(), "price_source": self.prices.id(),
                "origin_asset": swap::ZEC_ASSET_ID, "deposit_binding": false,
                "confirmations_assumed": self.cfg.swap_confirmations,
                "deadline_margin_seconds": self.cfg.swap_deadline_margin },
            "policies": policies::SOURCES.iter().map(|s| json!({
                "id": s.id, "title": s.title, "hash": s.hash(), "source": s.source,
                "example_params": (s.example_params)(),
            })).collect::<Vec<_>>(),
            "credits": { "initial": self.cfg.initial_credits, "per_evaluation": self.cfg.credits_per_evaluation },
            "decision_model": self.model.id(),
        })
    }

    fn save(&self) -> HostResult<()> {
        self.store.save().map_err(HostError::from)
    }

    fn wallet(&self, address: &str) -> HostResult<&WalletRecord> {
        self.store
            .data
            .wallets
            .get(address)
            .ok_or_else(|| HostError::new(404, "unknown_wallet", address.to_string()))
    }

    fn check_approval(
        &self,
        profile_owner: &allowit_zcash::keys::PubKey,
        a: &Signed<Approval>,
        wallet: &str,
    ) -> HostResult<()> {
        let p = a
            .verify(APPROVAL_DOMAIN, profile_owner)
            .map_err(|e| HostError::new(403, "bad_owner_signature", e.to_string()))?;
        if p.wallet != wallet || p.network != self.cfg.network.id {
            return Err(HostError::new(
                400,
                "approval_mismatch",
                "the approval names another wallet or network",
            ));
        }
        if p.server != self.server_public() {
            return Err(HostError::new(
                400,
                "approval_mismatch",
                "the approval names another server key",
            ));
        }
        let source = policies::by_hash(&p.source_hash).ok_or_else(|| {
            HostError::new(
                400,
                "unknown_policy_source",
                "no policy source has this hash",
            )
        })?;
        if source.id != p.policy_id {
            return Err(HostError::new(
                400,
                "approval_mismatch",
                "policy id and source hash differ",
            ));
        }
        Ok(())
    }

    /// Registers a wallet with the owner's first approval.
    pub fn activate(&mut self, a: Activate) -> HostResult<Value> {
        if a.profile.custody() == Custody::Z {
            self.z_ref()?;
        }
        let net = a.profile.verify()?;
        if net.id != self.cfg.network.id {
            return Err(HostError::new(400, "wrong_network", net.id));
        }
        if a.profile.server().to_hex() != self.server_public() {
            return Err(HostError::new(
                400,
                "wrong_server_key",
                "the wallet's script names another server key",
            ));
        }
        let address = a.profile.address().to_string();
        if self.store.data.wallets.contains_key(&address) {
            return Err(HostError::new(409, "wallet_exists", address));
        }
        // Custody Z: the server's share arrives sealed to the server key. It is opened and
        // checked against the profile before the approval; it is stored once the approval holds.
        match (&a.profile, &a.server_share) {
            (Profile::T(_), None) => {}
            (Profile::T(_), Some(_)) => {
                return Err(HostError::new(
                    400,
                    "share_not_expected",
                    "a Custody T wallet has no server share",
                ));
            }
            (Profile::Z(_), None) => {
                return Err(HostError::new(
                    400,
                    "share_missing",
                    "a Custody Z activation carries the server's sealed share",
                ));
            }
            (Profile::Z(p), Some(sealed)) => {
                self.z_ref()?.check_share(&self.server_key, p, sealed)?;
            }
        }
        self.check_approval(&a.profile.owner(), &a.approval, &address)?;
        if a.approval.payload.version != 1 || a.approval.payload.closed {
            return Err(HostError::new(
                400,
                "bad_version",
                "activation is version 1 and open",
            ));
        }
        // The parameters have the keys and JSON types the source declares.
        let source = policies::by_hash(&a.approval.payload.source_hash).expect("checked");
        let declared = (source.example_params)();
        let given = &a.approval.payload.params;
        let mismatch = declared
            .iter()
            .find(|(k, v)| {
                given
                    .get(*k)
                    .is_none_or(|g| std::mem::discriminant(g) != std::mem::discriminant(*v))
            })
            .map(|(k, _)| k.clone())
            .or_else(|| given.keys().find(|k| !declared.contains_key(*k)).cloned());
        if let Some(k) = mismatch {
            return Err(HostError::new(
                400,
                "params_shape",
                format!(
                    "parameter {k} is missing, unknown or of another type than the source declares"
                ),
            ));
        }
        // The share is on the disk before the record names the wallet.
        if let (Profile::Z(p), Some(sealed)) = (&a.profile, &a.server_share) {
            self.z_ref()?.accept_share(&self.server_key, p, sealed)?;
        }
        let owner = a.profile.owner().to_hex();
        let initial = self.cfg.initial_credits;
        self.store.data.credits.entry(owner).or_insert(initial);
        let is_z = a.profile.custody() == Custody::Z;
        self.store.data.wallets.insert(
            address.clone(),
            WalletRecord {
                profile: a.profile,
                approval: a.approval,
                history: Vec::new(),
                state: State::default(),
                activated_at: self.now(),
                suspended: None,
            },
        );
        if let Err(e) = self.save() {
            self.store.data.wallets.remove(&address);
            if let Some(z) = &self.z
                && is_z
            {
                z.forget_share(&address);
            }
            return Err(e);
        }
        // The scanner learns the wallet now; a node that does not answer is asked again at the
        // next reconciliation.
        if is_z && let Err(e) = self.z_sync() {
            tracing::warn!("scan for {address}: {} {}", e.code, e.message);
        }
        self.wallet_view(&address)
    }

    /// Applies the owner's next approval: parameters, pause, resume or close.
    pub fn update(&mut self, address: &str, a: Signed<Approval>) -> HostResult<Value> {
        let w = self.wallet(address)?;
        let owner = w.profile.owner();
        let current = w.config().clone();
        self.check_approval(&owner, &a, address)?;
        if current.closed {
            return Err(HostError::new(
                409,
                "wallet_closed",
                "a closed wallet takes no change",
            ));
        }
        if a.payload.version != current.version + 1 {
            return Err(HostError::new(
                409,
                "bad_version",
                format!("the next version is {}", current.version + 1),
            ));
        }
        if a.payload.policy_id != current.policy_id || a.payload.source_hash != current.source_hash
        {
            return Err(HostError::new(
                400,
                "source_change",
                "a parameter update keeps the source; a new source needs a new wallet",
            ));
        }
        // A parameter update adds no parameter, removes none and keeps each type.
        let same_keys = current.params.len() == a.payload.params.len()
            && current.params.iter().all(|(k, v)| {
                a.payload
                    .params
                    .get(k)
                    .is_some_and(|n| std::mem::discriminant(n) == std::mem::discriminant(v))
            });
        if !same_keys {
            return Err(HostError::new(
                400,
                "params_shape",
                "an update keeps the same parameter keys and types",
            ));
        }
        let stop = a.payload.paused || a.payload.closed;
        let now = self.now();
        let w = self.store.data.wallets.get_mut(address).expect("checked");
        let old = std::mem::replace(&mut w.approval, a);
        w.history.push(old);
        // The owner has seen the wallet and signed its next state: a suspension by the host ends.
        w.suspended = None;
        if stop {
            // A preparation that the agent has not signed is cancelled. Signed bytes cannot be
            // recalled: the owner stops those on the ledger by spending the wallet's outputs.
            for op in self.store.data.operations.values_mut() {
                if op.wallet == address && op.status == OpStatus::Prepared {
                    op.status = OpStatus::Denied;
                    op.code = Some("wallet_paused".into());
                    op.message = Some("the owner paused or closed the wallet".into());
                    op.updated_at = now;
                    // A cancelled Custody Z preparation loses its signing session and nonces.
                    if let Some(z) = &mut self.z {
                        z.drop_session(&op.request_id);
                    }
                }
            }
        }
        self.save()?;
        self.wallet_view(address)
    }

    /// The figures with every operation in flight counted, as the rules see them.
    fn effective_state(&self, address: &str) -> State {
        let w = &self.store.data.wallets[address];
        let mut s = w.state.clone();
        for op in self.store.data.operations.values() {
            if op.wallet == address
                && op.status.in_flight()
                && let Some(f) = &op.facts
            {
                s = post_flight(&s, f);
            }
        }
        s
    }

    /// `GET /wallets/{address}`: the owner's whole view with a session of the wallet's owner,
    /// else the public view. A token that names no live session is refused, so that an owner
    /// whose session ended learns it instead of reading less.
    ///
    /// With a valid proof of the wallet's agent (`proof`, the JSON of a signed
    /// [`AgentWalletRead`]) the public view also shows a Custody Z wallet's balance and note
    /// count; a proof that does not verify is refused (401 or 403).
    pub fn wallet_read(
        &self,
        address: &str,
        token: Option<&str>,
        proof: Option<&str>,
    ) -> HostResult<Value> {
        let w = self.wallet(address)?;
        if token.is_some() && self.session_owner(token)? == w.profile.owner() {
            return self.wallet_view(address);
        }
        if let Some(proof) = proof {
            let p: AgentWalletRead = self.agent_proof(proof, &w.profile.agent())?;
            if p.wallet != address {
                return Err(HostError::new(
                    403,
                    "bad_agent_proof",
                    "the proof names another wallet",
                ));
            }
            self.check_proof_time(p.at)?;
            return self.public_view(address, true);
        }
        self.public_wallet_view(address)
    }

    /// Parses and verifies an agent proof (`X-Agent-Proof`) against the wallet's agent key.
    fn agent_proof<T>(&self, proof: &str, agent: &PubKey) -> HostResult<T>
    where
        T: Serialize + serde::de::DeserializeOwned + Clone,
    {
        let signed: Signed<T> = serde_json::from_str(proof).map_err(|e| {
            HostError::new(401, "bad_agent_proof", format!("{AGENT_PROOF_HEADER}: {e}"))
        })?;
        signed
            .verify(READ_DOMAIN, agent)
            .cloned()
            .map_err(|e| HostError::new(403, "bad_agent_proof", e.to_string()))
    }

    /// An agent proof is fresh: signed within [`AGENT_PROOF_SECONDS`] of the host's clock.
    fn check_proof_time(&self, at: u64) -> HostResult<()> {
        if self.now().abs_diff(at) > AGENT_PROOF_SECONDS {
            return Err(HostError::new(
                403,
                "agent_proof_expired",
                format!("the proof was signed at {at}, more than {AGENT_PROOF_SECONDS} s from now"),
            ));
        }
        Ok(())
    }

    /// Checks the agent's proof for its request `request_id`: the request exists (404), a proof is
    /// there (401 `agent_proof_required`), it is signed by the agent key of the request's wallet
    /// under `allowit-zcash-read-v1`, names this request and is fresh (403). The signature posts
    /// (`/sign`, `/frost`) and the whole view of `GET /requests/{id}` need it: the request id
    /// alone is no secret (a seller's challenge id).
    pub fn authorize_agent(&self, request_id: &str, proof: Option<&str>) -> HostResult<()> {
        let op = self
            .store
            .data
            .operations
            .get(request_id)
            .ok_or_else(|| HostError::new(404, "unknown_request", request_id.to_string()))?;
        let w = self.wallet(&op.wallet)?;
        let proof = proof.ok_or_else(|| {
            HostError::new(
                401,
                "agent_proof_required",
                format!("this call needs the agent's proof in {AGENT_PROOF_HEADER}"),
            )
        })?;
        let p: AgentRead = self.agent_proof(proof, &w.profile.agent())?;
        if p.request_id != request_id {
            return Err(HostError::new(
                403,
                "bad_agent_proof",
                "the proof names another request",
            ));
        }
        self.check_proof_time(p.at)
    }

    /// `GET /requests/{id}`: the whole operation (request, quote, trace, limits, status) for the
    /// wallet's agent (a valid proof) or owner (a session of the wallet's owner). Anyone else,
    /// such as the seller whose challenge id is the request id, reads the status and the txid
    /// only. A proof or a session token that does not verify is refused.
    pub fn op_read(
        &self,
        request_id: &str,
        token: Option<&str>,
        proof: Option<&str>,
    ) -> HostResult<Value> {
        let op = self
            .store
            .data
            .operations
            .get(request_id)
            .ok_or_else(|| HostError::new(404, "unknown_request", request_id.to_string()))?;
        let owner = self.wallet(&op.wallet)?.profile.owner();
        if token.is_some() && self.session_owner(token)? == owner {
            return self.op_view(request_id);
        }
        if proof.is_some() {
            self.authorize_agent(request_id, proof)?;
            return self.op_view(request_id);
        }
        Ok(json!({ "request_id": op.request_id, "status": op.status, "txid": op.txid }))
    }

    /// `GET /requests/{id}/chain-view`: what the chain shows of the operation's transaction, read
    /// from the node (`getrawtransaction` verbose) and never from the host's records: the
    /// transparent inputs and outputs, the Orchard actions, the fee and whether the binding data
    /// output is there, each line marked public or hidden ([`chainview::view`]). Only for a
    /// session of the wallet's owner: no session is 401, another owner's session 403; the agent's
    /// proof does not open it.
    pub fn chain_view(&self, request_id: &str, token: Option<&str>) -> HostResult<Value> {
        self.chain_view_plan(request_id, token)?.read()
    }

    /// The checks and the host's side of [`Engine::chain_view`], under the engine's lock; the
    /// node is read afterwards by [`ChainViewPlan::read`], without the lock, so that a slow node
    /// does not hold up signing.
    pub fn chain_view_plan(
        &self,
        request_id: &str,
        token: Option<&str>,
    ) -> HostResult<ChainViewPlan> {
        let owner = self.session_owner(token)?;
        let op = self
            .store
            .data
            .operations
            .get(request_id)
            .ok_or_else(|| HostError::new(404, "unknown_request", request_id.to_string()))?;
        let w = self.wallet(&op.wallet)?;
        if w.profile.owner() != owner {
            return Err(HostError::new(
                403,
                "not_your_wallet",
                "the chain view of a request is for its wallet's owner",
            ));
        }
        let to = op
            .swap
            .as_ref()
            .map_or(op.request.payload.to.clone(), |s| s.deposit_address.clone());
        let custody = match w.profile.custody() {
            Custody::T => "t",
            Custody::Z => "z",
        };
        Ok(ChainViewPlan {
            chain: self.chain.clone(),
            network: self.cfg.network,
            request_id: request_id.to_string(),
            txid: op.txid.clone(),
            custody,
            wallet: op.wallet.clone(),
            to,
        })
    }

    /// The balance, the number of coins and a chain error, as the node shows them.
    fn coins_of(&self, address: &str) -> (Option<u64>, usize, Option<String>) {
        let is_z = self
            .store
            .data
            .wallets
            .get(address)
            .is_some_and(|w| w.profile.custody() == Custody::Z);
        if is_z {
            // A shielded wallet: its notes as the host's scanner knows them.
            return match self.z_ref().and_then(|z| z.balance(address)) {
                Ok((balance, notes)) => (Some(balance), notes, None),
                Err(e) => (None, 0, Some(e.message)),
            };
        }
        match self.chain.utxos(address) {
            Ok(u) => (
                Some(u.iter().map(|u| u.coin.value).sum::<u64>()),
                u.len(),
                None,
            ),
            Err(e) => (None, 0, Some(e.to_string())),
        }
    }

    /// What anyone may read about a wallet: the profile (without a viewing key) and the state of
    /// its configuration. No parameters, usage, operations, questions or credits. The balance
    /// and the number of coins of a Custody T wallet are on the chain for everyone and shown;
    /// those of a Custody Z wallet are not (the chain hides them), so this view leaves them out.
    pub fn public_wallet_view(&self, address: &str) -> HostResult<Value> {
        let shielded = self.wallet(address)?.profile.custody() == Custody::Z;
        self.public_view(address, !shielded)
    }

    /// The public view, with the balance and the number of coins when `balance` is set (always
    /// for Custody T; for Custody Z only for the wallet's agent).
    fn public_view(&self, address: &str, balance: bool) -> HostResult<Value> {
        let w = self.wallet(address)?;
        let c = w.config();
        let mut v = json!({
            "view": "public",
            "profile": profile_view(&w.profile),
            "config": { "paused": c.paused, "closed": c.closed, "version": c.version,
                "policy_id": c.policy_id, "source_hash": c.source_hash },
        });
        if balance {
            let (balance, coins, chain_error) = self.coins_of(address);
            v["balance_zat"] = json!(balance);
            v["balance"] = json!(balance.map(units::format_zec));
            v["coins"] = json!(coins);
            v["chain_error"] = json!(chain_error);
        }
        Ok(v)
    }

    /// The owner's whole view of a wallet.
    pub fn wallet_view(&self, address: &str) -> HostResult<Value> {
        let w = self.wallet(address)?;
        let (balance, coins, chain_error) = self.coins_of(address);
        let owner = w.profile.owner().to_hex();
        let ops: Vec<Value> = self
            .store
            .data
            .operations
            .values()
            .filter(|o| o.wallet == address)
            .map(op_summary)
            .collect();
        Ok(json!({
            "view": "owner",
            "profile": profile_view(&w.profile),
            "config": w.config(),
            "approval": w.approval,
            "suspended": w.suspended,
            "state": w.state,
            "effective_state": self.effective_state(address),
            "balance_zat": balance,
            "balance": balance.map(units::format_zec),
            "coins": coins,
            "chain_error": chain_error,
            "credits": self.store.data.credits.get(&owner),
            "credits_spent": self.store.data.credits_spent.get(&owner).copied().unwrap_or(0),
            "operations": ops,
            "held": self.store.data.held.iter().filter(|h| h.wallet == address).collect::<Vec<_>>(),
        }))
    }

    /// The wallets of one owner.
    pub fn wallets(&self, owner: &PubKey) -> Vec<Value> {
        self.store
            .data
            .wallets
            .values()
            .filter(|w| &w.profile.owner() == owner)
            .map(|w| {
                json!({ "address": w.profile.address(), "owner": w.profile.owner(), "agent": w.profile.agent(),
                    "policy_id": w.config().policy_id, "version": w.config().version,
                    "paused": w.config().paused, "closed": w.config().closed,
                    "suspended": w.suspended })
            })
            .collect()
    }

    fn deny(&mut self, op: &mut Operation, code: &str, message: String) -> PayResponse {
        op.status = OpStatus::Denied;
        op.code = Some(code.to_string());
        op.message = Some(message.clone());
        PayResponse::Denied {
            request_id: op.request_id.clone(),
            code: code.to_string(),
            message,
        }
    }

    /// Evaluates an agent's request and, if the policy allows it, prepares the payment. A swap's
    /// quote is fetched here, under the caller's lock.
    pub fn pay(&mut self, req: Signed<PayRequest>) -> HostResult<PayResponse> {
        self.pay_prefetched(req, None)
    }

    /// Read-only: the venue and the quote request that `pay` would send for `req` now, so that
    /// the API can fetch the quote without holding the engine's lock. `None` when the request
    /// would not reach the venue (a bad signature or field, not a swap, the wallet stopped or
    /// busy, swaps not allowed) or is answered from its record. Nothing is charged or stored;
    /// `pay_prefetched` checks everything again under the lock.
    pub fn quote_plan(&self, req: &Signed<PayRequest>) -> Option<(Arc<dyn Venue>, Value)> {
        let r = &req.payload;
        if r.op != "swap" {
            return None;
        }
        let now = self.now();
        let w = self.admit(req, now).ok()?;
        // A shielded wallet does not swap: the venue is never asked about it.
        if w.profile.custody() == Custody::Z {
            return None;
        }
        if let Some(prev) = self.store.data.operations.get(&r.request_id)
            && !matches!(
                prev.status,
                OpStatus::Lapsed | OpStatus::Held | OpStatus::Denied
            )
        {
            return None;
        }
        if self
            .store
            .data
            .operations
            .values()
            .any(|o| o.wallet == r.wallet && o.status.busy() && o.request_id != r.request_id)
        {
            return None;
        }
        let (slippage, window) = self.swap_terms(&w).ok()?;
        Some((
            self.venue.clone(),
            swap_ask(&w, r, slippage, now.saturating_add(window)),
        ))
    }

    /// The agent's signature, the wallet's state and the request's own fields, before anything
    /// is charged.
    fn admit(&self, req: &Signed<PayRequest>, now: u64) -> HostResult<WalletRecord> {
        let r = &req.payload;
        let w = self.wallet(&r.wallet)?.clone();
        req.verify(REQUEST_DOMAIN, &w.profile.agent())
            .map_err(|e| HostError::new(403, "bad_request_proof", e.to_string()))?;
        if w.profile.custody() == Custody::Z {
            self.z_ref()?;
        }
        let cfg = w.config();
        if cfg.closed {
            return Err(HostError::new(
                409,
                "wallet_closed",
                "the owner closed this wallet",
            ));
        }
        if cfg.paused {
            return Err(HostError::new(
                409,
                "wallet_paused",
                "the owner paused this wallet",
            ));
        }
        if let Some(why) = &w.suspended {
            return Err(HostError::new(
                409,
                "wallet_paused",
                format!(
                    "the host paused this wallet for the owner ({why}); the owner's next signed approval resumes it"
                ),
            ));
        }
        if r.request_id.is_empty() || r.request_id.len() > 128 {
            return Err(HostError::new(400, "bad_request_id", "1 to 128 characters"));
        }
        if r.amount == 0 || r.amount > units::MAX_MONEY {
            return Err(HostError::new(
                400,
                "invalid_amount",
                "the amount is above zero and within the money supply",
            ));
        }
        if r.expires_at <= now || r.expires_at > now + self.cfg.max_request_seconds {
            return Err(HostError::new(
                400,
                "bad_expiry",
                if self.cfg.max_request_seconds == 3_600 {
                    "the request must expire within the hour".to_string()
                } else {
                    format!(
                        "the request must expire within {} s",
                        self.cfg.max_request_seconds
                    )
                },
            ));
        }
        if r.op == "swap" {
            check_swap_request(r)?;
        }
        Ok(w)
    }

    /// `pay` with a quote fetched outside the lock. The quote is taken only if its request is
    /// the one the host would send now (the same fixed fields, a deadline at most
    /// `PREFETCH_MAX_AGE` seconds old); otherwise the host asks the venue again.
    pub fn pay_prefetched(
        &mut self,
        req: Signed<PayRequest>,
        prefetched: Option<Prefetched>,
    ) -> HostResult<PayResponse> {
        let r = req.payload.clone();
        let now = self.now();
        let w = self.admit(&req, now)?;

        // The same request id continues its own record.
        let mut attempt = 1;
        let mut lapsed = Vec::new();
        if let Some(prev) = self.store.data.operations.get(&r.request_id) {
            // A repeat names the same operation; only its deadline is new (the agent signs a fresh
            // one each time it asks).
            let same = PayRequest {
                expires_at: r.expires_at,
                ..prev.request.payload.clone()
            } == r;
            if !same {
                return Err(HostError::new(
                    409,
                    "request_id_reused",
                    "this request id names another request",
                ));
            }
            match prev.status {
                OpStatus::Prepared => {
                    // Custody Z: the same PCZT with a new signing session. The session of an
                    // earlier answer is dropped with its nonces.
                    if let (Some(p), Some(profile)) = (prev.z.clone(), w.profile.as_z()) {
                        let session = self.z_mut()?.open_session(profile, &r.request_id, &p)?;
                        return Ok(PayResponse::PreparedZ {
                            request_id: r.request_id.clone(),
                            prepared: Box::new(p),
                            session,
                        });
                    }
                    let prepared = prev.prepared.clone().ok_or_else(|| {
                        HostError::new(500, "store_error", "a prepared operation has no bytes")
                    })?;
                    return Ok(PayResponse::Prepared {
                        request_id: r.request_id.clone(),
                        prepared,
                        swap: prev.swap.clone().map(Box::new),
                    });
                }
                OpStatus::Signed
                | OpStatus::Submitted
                | OpStatus::Settled
                | OpStatus::Deposited
                | OpStatus::SwapSettled
                | OpStatus::Refunded
                | OpStatus::Stuck
                | OpStatus::Breached => {
                    return Err(HostError::new(
                        409,
                        "already_signed",
                        format!("this request is {:?}; read its status", prev.status),
                    ));
                }
                OpStatus::Lapsed => {
                    attempt = prev.attempt + 1;
                    lapsed = prev.lapsed_txids.clone();
                    if let Some(t) = &prev.txid {
                        lapsed.push(t.clone());
                    }
                }
                // Evaluated again: the attempt and its history stay.
                OpStatus::Held | OpStatus::Denied => {
                    attempt = prev.attempt;
                    lapsed = prev.lapsed_txids.clone();
                }
            }
        }
        if let Some(other) = self
            .store
            .data
            .operations
            .values()
            .find(|o| o.wallet == r.wallet && o.status.busy() && o.request_id != r.request_id)
        {
            return Err(HostError::new(
                409,
                "payment_in_flight",
                format!("request {} is still in flight", other.request_id),
            ));
        }

        // Evaluation is metered whether or not it allows the request.
        let owner = w.profile.owner().to_hex();
        let cost = self.cfg.credits_per_evaluation;
        let balance = self.store.data.credits.get(&owner).copied().unwrap_or(0);
        if balance < cost {
            return Err(HostError::new(
                402,
                "no_credits",
                "the owner has no credits for an evaluation",
            ));
        }
        *self.store.data.credits.get_mut(&owner).expect("exists") -= cost;
        *self.store.data.credits_spent.entry(owner).or_default() += cost;

        let mut op = Operation {
            request_id: r.request_id.clone(),
            attempt,
            wallet: r.wallet.clone(),
            request: req.clone(),
            status: OpStatus::Denied,
            facts: None,
            trace: Vec::new(),
            prepared: None,
            signed_tx: None,
            txid: None,
            sends: 0,
            receipt: None,
            code: None,
            message: None,
            lapsed_txids: lapsed,
            created_at: now,
            updated_at: now,
            swap: None,
            z: None,
        };

        let response = self.evaluate(&w, &r, &mut op, now, prefetched);
        let response = match response {
            Ok(resp) => resp,
            Err(e) => self.deny(&mut op, &e.code, e.message),
        };
        op.updated_at = now;
        self.store.data.operations.insert(op.request_id.clone(), op);
        self.save()?;
        Ok(response)
    }

    fn evaluate(
        &mut self,
        w: &WalletRecord,
        r: &PayRequest,
        op: &mut Operation,
        now: u64,
        prefetched: Option<Prefetched>,
    ) -> HostResult<PayResponse> {
        let net = &self.net()?;
        let mut args = r.args.clone();
        let intent = match r.op.as_str() {
            "transfer" => PaymentIntent::transfer(r.request_id.clone(), r.to.clone(), r.amount),
            "swap" if w.profile.custody() == Custody::Z => {
                return Ok(self.deny(
                    op,
                    "operation_not_supported",
                    "a Custody Z wallet does not swap".into(),
                ));
            }
            "swap" => {
                let rec = match self.quote_swap(w, r, now, prefetched) {
                    Ok(rec) => rec,
                    Err((code, message)) => return Ok(self.deny(op, code, message)),
                };
                // The quote is journaled under the request id before anything is prepared, and
                // its deposit address is used up whatever the policy says.
                self.store
                    .data
                    .deposit_addresses
                    .insert(rec.deposit_address.clone());
                op.swap = Some(rec.clone());
                op.code = Some("evaluation_incomplete".into());
                op.message = Some("the quote is journaled; the policy has not run".into());
                self.store
                    .data
                    .operations
                    .insert(op.request_id.clone(), op.clone());
                self.save()?;
                // The policy sees the quote as facts the agent cannot write: the agent's args
                // hold exactly three other keys.
                args.insert("quote_min_amount_out".into(), json!(rec.min_amount_out));
                args.insert("quote_amount_out".into(), json!(rec.amount_out));
                args.insert("quote_refund_fee".into(), json!(rec.refund_fee));
                args.insert("quote_deadline".into(), json!(rec.deadline));
                // The deposit carries no AZC1 output: the venue's acceptance of an extra output
                // is unverified (S5), and the deposit address already binds it to the quote.
                PaymentIntent {
                    request_id: r.request_id.clone(),
                    to: rec.deposit_address.clone(),
                    amount: r.amount,
                    bind: false,
                }
            }
            _ => {
                return Ok(self.deny(
                    op,
                    "operation_not_supported",
                    format!("{} is not served on Zcash", r.op),
                ));
            }
        };
        let address = w.profile.address().to_string();
        let draft = match &w.profile {
            Profile::T(profile) => {
                let tip = self.chain.tip_height()?;
                let utxos = self.chain.utxos(&address)?;
                match payment::prepare(net, profile, &intent, &utxos, &[], tip) {
                    Ok(p) => Draft::T(Box::new(p)),
                    Err(e) => return Ok(self.deny(op, e.code(), e.to_string())),
                }
            }
            // Custody Z: the plan gives the fee the policy sees. Nothing is proved before the
            // policy allows the request.
            Profile::Z(profile) => match self.z_mut()?.plan(net, profile, &intent) {
                Ok(p) => Draft::Z(Box::new(p)),
                Err(e) => return Ok(self.deny(op, &e.code, e.message)),
            },
        };
        let fee = match &draft {
            Draft::T(p) => p.fee,
            Draft::Z(p) => p.fee,
        };
        // The policy compares destinations as strings: it sees the canonical form of the
        // destination, so that an equivalent encoding of a unified address (another case,
        // surrounding space) names the address the owner listed and cannot dodge the list. The
        // payment itself goes to the address the agent signed; both decode to the same one.
        let facts = Request {
            request_id: r.request_id.clone(),
            op: r.op.clone(),
            asset: units::SYMBOL.to_string(),
            to: canonical_destination(&intent.to),
            amount: r.amount as i128,
            fee: fee as i128,
            expires_at: r.expires_at,
            now,
            args,
        };
        let cfg = w.config();
        // The owner's destination lists as the policy compares them; the signed approval stays as
        // the owner signed it.
        let params = evaluated_params(&cfg.params);
        // The host runs only the exact source the owner approved. A host that no longer ships it
        // refuses; it never runs another source in its place.
        let Some(source) = policies::by_hash(&cfg.source_hash) else {
            return Ok(self.deny(
                op,
                "source_unavailable",
                format!(
                    "this host does not serve the approved source {}",
                    cfg.source_hash
                ),
            ));
        };
        let answers: BTreeMap<String, bool> = self
            .store
            .data
            .corrections
            .iter()
            .filter(|(k, _)| k.starts_with(&format!("{address}|")))
            .map(|(_, c)| {
                (
                    format!("{}|{}", c.answer.payload.question, c.answer.payload.subject),
                    c.answer.payload.allow,
                )
            })
            .collect();
        let state = self.effective_state(&address);
        let run_host = RunHost::new(
            &address,
            self.marketplace.as_ref(),
            self.model.as_ref(),
            answers,
        )
        .with_prices(self.prices.as_ref())
        .paying(&facts.to);
        let ctx = AllowitContext {
            env: Env {
                rail: "zcash".into(),
                network: net.id.into(),
                wallet_kind: "native".into(),
                wallet: address.clone(),
            },
            params: &params,
            state: &state,
            request: &facts,
            host: &run_host,
        };
        let outcome = (source.execute)(&ctx);
        op.trace = run_host.into_trace();
        op.facts = Some(facts);
        match outcome {
            Ok(()) => match (draft, &w.profile) {
                (Draft::T(prepared), _) => {
                    op.status = OpStatus::Prepared;
                    op.prepared = Some((*prepared).clone());
                    op.txid = Some(prepared.txid());
                    op.code = None;
                    op.message = None;
                    Ok(PayResponse::Prepared {
                        request_id: r.request_id.clone(),
                        prepared: *prepared,
                        swap: op.swap.clone().map(Box::new),
                    })
                }
                (Draft::Z(plan), Profile::Z(profile)) => {
                    // Allowed: build and prove the PCZT, journal it with its txid, and only
                    // then open the signing session, whose nonces stay in memory.
                    let prepared = match self.z_mut()?.prepare(net, profile, &plan) {
                        Ok(p) => p,
                        Err(e) => return Ok(self.deny(op, &e.code, e.message)),
                    };
                    op.status = OpStatus::Prepared;
                    op.txid = Some(prepared.txid.clone());
                    op.z = Some(prepared.clone());
                    op.code = None;
                    op.message = None;
                    self.store
                        .data
                        .operations
                        .insert(op.request_id.clone(), op.clone());
                    self.save()?;
                    let session = self
                        .z_mut()?
                        .open_session(profile, &r.request_id, &prepared)?;
                    Ok(PayResponse::PreparedZ {
                        request_id: r.request_id.clone(),
                        prepared: Box::new(prepared),
                        session,
                    })
                }
                (Draft::Z(_), Profile::T(_)) => unreachable!("a plan comes from a Z profile"),
            },
            Err(PolicyError::Held { question, score }) => {
                let subject = op
                    .trace
                    .iter()
                    .rev()
                    .find_map(|t| match t {
                        allowit_zcash_policy::TraceEntry::Decision {
                            question: q,
                            subject,
                            ..
                        } if *q == question => Some(subject.clone()),
                        _ => None,
                    })
                    .unwrap_or_default();
                op.status = OpStatus::Held;
                op.code = Some("held_for_owner".into());
                op.message = Some(format!("{question} about {subject}: score {score}"));
                let exists = self.store.data.held.iter().any(|h| {
                    h.request_id == r.request_id && h.question == question && h.answered.is_none()
                });
                if !exists {
                    self.store.data.held.push(HeldQuestion {
                        wallet: r.wallet.clone(),
                        request_id: r.request_id.clone(),
                        question: question.clone(),
                        subject: subject.clone(),
                        score,
                        created_at: now,
                        answered: None,
                    });
                }
                Ok(PayResponse::Held {
                    request_id: r.request_id.clone(),
                    question,
                    subject,
                    score,
                })
            }
            Err(e) => Ok(self.deny(op, e.code(), e.to_string())),
        }
    }

    /// The owner's swap terms: swaps allowed, the slippage in basis points and the swap window in
    /// seconds.
    fn swap_terms(&self, w: &WalletRecord) -> std::result::Result<(u32, u64), Refusal> {
        let params = &w.config().params;
        // The host asks a venue only for a wallet whose owner allows swaps: a quote discloses the
        // wallet's address and the recipient to the venue.
        let allowed = params
            .get(allowit_zcash_policy::OPERATIONS)
            .and_then(Value::as_array)
            .is_some_and(|l| l.iter().any(|o| o == "swap"));
        if !allowed {
            return Err((
                "operation_not_allowed",
                "the owner's policy does not allow swap".into(),
            ));
        }
        let int_param = |k: &str| {
            params
                .get(k)
                .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
                .ok_or(("missing_param", format!("the wallet has no integer {k}")))
        };
        let slippage = int_param("max_slippage_bps")?;
        let slippage = u32::try_from(slippage)
            .ok()
            .filter(|s| *s <= 10_000)
            .ok_or((
                "invalid_param",
                "max_slippage_bps exceeds 10000".to_string(),
            ))?;
        let window = int_param("swap_window_seconds")?;
        Ok((slippage, window))
    }

    /// Fetches the quote of a swap from the configured venue, with every field fixed by the host,
    /// or takes the one fetched outside the lock when its request is the one the host would send
    /// now, and checks it before the policy runs (S5 steps 1 and 2).
    fn quote_swap(
        &self,
        w: &WalletRecord,
        r: &PayRequest,
        now: u64,
        prefetched: Option<Prefetched>,
    ) -> std::result::Result<SwapRecord, Refusal> {
        let net = &self.net().map_err(|e| {
            let code = match e.code.as_str() {
                "unknown_branch" => "unknown_branch",
                "node_not_synced" => "node_not_synced",
                _ => "chain_unavailable",
            };
            (code, e.message)
        })?;
        let (slippage, window) = self.swap_terms(w)?;
        let fresh = now.saturating_add(window);
        let fits = |p: &Prefetched| {
            p.sent["deadline"]
                .as_str()
                .and_then(swap::unix_from_iso)
                .is_some_and(|d| {
                    d <= fresh
                        && d.saturating_add(PREFETCH_MAX_AGE) >= fresh
                        && p.sent == swap_ask(w, r, slippage, d)
                })
        };
        let (sent, answer) = match prefetched {
            Some(p) if fits(&p) => (p.sent, p.answer),
            _ => {
                let sent = swap_ask(w, r, slippage, fresh);
                let answer = self.venue.quote(&sent);
                (sent, answer)
            }
        };
        let asset_out = r.args["asset_out"].as_str().unwrap_or_default();
        let recipient = r.args["recipient"].as_str().unwrap_or_default();
        let resp = answer.map_err(|e| ("quote_unavailable", e))?;
        let f = swap::check_quote(net, &sent, &resp).map_err(|e| ("quote_mismatch", e))?;
        if self
            .store
            .data
            .deposit_addresses
            .contains(&f.deposit_address)
        {
            return Err((
                "deposit_address_reused",
                format!(
                    "the venue named {} again; a deposit address is single-use",
                    f.deposit_address
                ),
            ));
        }
        let lead = self
            .cfg
            .swap_lead_seconds(net, net.payment_expiry_delta + net.lapse_margin);
        if f.deadline < now + lead {
            return Err((
                "deadline_too_close",
                format!(
                    "the quote's deadline leaves {} s; a deposit that may be mined {} blocks from now needs {lead} s",
                    f.deadline.saturating_sub(now),
                    net.payment_expiry_delta + net.lapse_margin
                ),
            ));
        }
        Ok(SwapRecord {
            venue: self.venue.id(),
            asset_out: asset_out.to_string(),
            recipient: recipient.to_string(),
            min_out: swap::int(&r.args["min_out"])
                .unwrap_or_default()
                .to_string(),
            refund_to: w.profile.address().to_string(),
            request: sent,
            response: resp,
            deposit_address: f.deposit_address,
            amount_in: r.amount,
            amount_out: f.amount_out.to_string(),
            min_amount_out: f.min_amount_out.to_string(),
            refund_fee: f.refund_fee.to_string(),
            deadline: f.deadline,
            correlation_id: f.correlation_id,
            submitted: false,
            venue_status: None,
            status_body: None,
            amount_out_delivered: None,
            destination_tx_hashes: Vec::new(),
            refund_txid: None,
            refunded_amount: None,
        })
    }

    /// Takes the agent's signatures, checks everything again, co-signs, retains the signed bytes
    /// and sends them.
    pub fn sign(&mut self, request_id: &str, sigs: AgentSignatures) -> HostResult<Value> {
        let net = &self.net()?;
        let op = self
            .store
            .data
            .operations
            .get(request_id)
            .cloned()
            .ok_or_else(|| HostError::new(404, "unknown_request", request_id.to_string()))?;
        match op.status {
            OpStatus::Prepared => {}
            OpStatus::Signed | OpStatus::Submitted | OpStatus::Settled => {
                return self.op_view(request_id);
            }
            s => {
                return Err(HostError::new(
                    409,
                    "not_prepared",
                    format!("the request is {s:?}"),
                ));
            }
        }
        let wrong_custody = || {
            HostError::new(
                400,
                "wrong_custody",
                "a Custody Z request is signed through /requests/{id}/frost",
            )
        };
        if op.z.is_some() {
            return Err(wrong_custody());
        }
        // The txid of a v5 transaction does not cover the signatures, so it is known from the
        // preparation. If the node knows it, these bytes were signed and sent already (by a run
        // whose record did not reach the disk): adopt them, never sign again.
        if self.adopt_if_known(request_id)? {
            return self.op_view(request_id);
        }
        let w = self.wallet(&op.wallet)?.clone();
        if w.config().paused || w.config().closed || w.suspended.is_some() {
            return Err(HostError::new(
                409,
                "wallet_paused",
                "the owner paused or closed this wallet",
            ));
        }
        let profile = w.profile.as_t().ok_or_else(wrong_custody)?;
        let p = op.prepared.clone().expect("prepared");
        let intent = p.intent.clone();
        payment::check_prepared(net, profile, &intent, &p, p.prepared_at)?;
        let tip = self.chain.tip_height()?;
        if tip + 1 > p.tx.expiry_height {
            self.lapse(
                request_id,
                "preparation_expired",
                "the preparation expired before both signed",
            )?;
            return Err(HostError::new(
                409,
                "preparation_expired",
                "prepare the request again",
            ));
        }
        if let Some(f) = &op.facts
            && f.expires_at <= self.now()
        {
            self.lapse(request_id, "request_expired", "the agent's request expired")?;
            return Err(HostError::new(
                409,
                "request_expired",
                "the agent's request expired",
            ));
        }
        // A deposit mined after the quote's deadline may be lost: the last block that can mine
        // these bytes, the venue's confirmations and the margin must still fit before it.
        if let Some(s) = &op.swap {
            let lead = self.cfg.swap_lead_seconds(
                net,
                p.tx.expiry_height.saturating_sub(tip) + net.lapse_margin,
            );
            if s.deadline < self.now() + lead {
                self.lapse(
                    request_id,
                    "deadline_too_close",
                    "the quote's deadline no longer covers the deposit's expiry; a new quote is needed",
                )?;
                return Err(HostError::new(
                    409,
                    "deadline_too_close",
                    "the quote's deadline is too close: ask again for a new quote",
                ));
            }
        }
        for o in p.outpoints() {
            if !self.chain.is_unspent(&o)? {
                self.lapse(
                    request_id,
                    "input_spent",
                    "an input was spent elsewhere (owner withdrawal?)",
                )?;
                return Err(HostError::new(
                    409,
                    "input_spent",
                    "an input of the preparation is spent",
                ));
            }
        }
        payment::verify_signatures(profile, &p, &profile.agent, &sigs.signatures)
            .map_err(|e| HostError::new(403, "bad_agent_signature", e.to_string()))?;
        let server_sigs = payment::sign(profile, &p, &self.server_key)?;
        let tx = payment::finalize(profile, &p, &sigs.signatures, &server_sigs)?;

        self.retain_and_send(request_id, tx.to_hex(), tx.txid_display())?;
        self.submit_deposit(request_id);
        self.op_view(request_id)
    }

    /// Retains signed bytes before their first send, then sends them.
    fn retain_and_send(
        &mut self,
        request_id: &str,
        tx_hex: String,
        txid: String,
    ) -> HostResult<()> {
        let now = self.now();
        {
            let op = self
                .store
                .data
                .operations
                .get_mut(request_id)
                .expect("exists");
            op.signed_tx = Some(tx_hex);
            op.txid = Some(txid);
            op.status = OpStatus::Signed;
            op.updated_at = now;
        }
        if let Err(e) = self.save() {
            // Not retained, so not sent: undo the record in memory as well, or the next
            // reconciliation would send bytes that the disk does not know.
            let op = self
                .store
                .data
                .operations
                .get_mut(request_id)
                .expect("exists");
            op.signed_tx = None;
            op.status = OpStatus::Prepared;
            return Err(e);
        }
        if self.allow_faults && self.faults.exit_after_retain {
            tracing::warn!("fault: exiting after retaining {request_id}");
            std::process::exit(75);
        }
        self.broadcast(request_id)
    }

    /// Custody Z: takes the agent's commitments and signature shares, checks everything again,
    /// signs the host's half with the nonces of the open session, retains the transaction and
    /// sends it.
    pub fn sign_z(&mut self, request_id: &str, shares: AgentShares) -> HostResult<Value> {
        let net = self.cfg.network;
        let op = self
            .store
            .data
            .operations
            .get(request_id)
            .cloned()
            .ok_or_else(|| HostError::new(404, "unknown_request", request_id.to_string()))?;
        let wrong_custody = || {
            HostError::new(
                400,
                "wrong_custody",
                "a Custody T request is signed through /requests/{id}/sign",
            )
        };
        let Some(p) = op.z.clone() else {
            return Err(wrong_custody());
        };
        match op.status {
            OpStatus::Prepared => {}
            OpStatus::Signed | OpStatus::Submitted | OpStatus::Settled => {
                return self.op_view(request_id);
            }
            s => {
                return Err(HostError::new(
                    409,
                    "not_prepared",
                    format!("the request is {s:?}"),
                ));
            }
        }
        // The txid is final from the preparation on: if the node knows it, these bytes were
        // signed and sent already. Adopt them, never sign again.
        if self.adopt_if_known(request_id)? {
            return self.op_view(request_id);
        }
        let w = self.wallet(&op.wallet)?.clone();
        if w.config().paused || w.config().closed || w.suspended.is_some() {
            return Err(HostError::new(
                409,
                "wallet_paused",
                "the owner paused or closed this wallet",
            ));
        }
        let profile = w.profile.as_z().ok_or_else(wrong_custody)?;
        // The answer must name the live session and the prepared txid before anything touches
        // the nonces: an answer to another session, or a body that is not an answer at all,
        // leaves the session as it is. A host that restarted holds none.
        let lost = || {
            HostError::new(
                409,
                "signing_session_lost",
                "the host holds no signing session for this request: repeat the request for a new one",
            )
        };
        match self.z_ref()?.session_of(request_id) {
            None => return Err(lost()),
            Some((id, txid)) if id != shares.session || txid != p.txid || shares.txid != p.txid => {
                return Err(HostError::new(
                    400,
                    "preparation_mismatch",
                    "the shares answer another signing session or transaction; the session stays open",
                ));
            }
            Some(_) => {}
        }
        // The node is read before the session is consumed: a node that does not answer costs no
        // session.
        let tip = self.z_sync()?;
        if tip + 1 > p.expiry_height {
            self.lapse(
                request_id,
                "preparation_expired",
                "the preparation expired before both signed",
            )?;
            return Err(HostError::new(
                409,
                "preparation_expired",
                "prepare the request again",
            ));
        }
        if let Some(f) = &op.facts
            && f.expires_at <= self.now()
        {
            self.lapse(request_id, "request_expired", "the agent's request expired")?;
            return Err(HostError::new(
                409,
                "request_expired",
                "the agent's request expired",
            ));
        }
        self.z_ref()?.check(net, profile, &p, tip)?;
        // The scan may have found these very bytes mined in the meantime.
        if self.adopt_if_known(request_id)? {
            return self.op_view(request_id);
        }
        if let Some(by) = self.z_ref()?.spent_elsewhere(&p)? {
            self.lapse(
                request_id,
                "input_spent",
                &format!("a note was spent by transaction {by} (owner withdrawal?)"),
            )?;
            return Err(HostError::new(
                409,
                "input_spent",
                "a note of the preparation is spent",
            ));
        }
        // The nonces leave the host's memory before anything is computed with them: whatever
        // follows, this session signs at most once.
        let round1 = self.z_mut()?.take_session(request_id).ok_or_else(lost)?;
        let bytes = self.z_mut()?.finish(profile, &p, round1, &shares)?;
        self.retain_and_send(request_id, hex::encode(bytes), p.txid.clone())?;
        self.op_view(request_id)
    }

    /// Tells the venue the deposit's txid (`POST /v0/deposit/submit`). Best effort: the venue
    /// finds the deposit without it, only later.
    fn submit_deposit(&mut self, request_id: &str) {
        let Some(op) = self.store.data.operations.get(request_id) else {
            return;
        };
        let (Some(s), Some(txid)) = (&op.swap, &op.txid) else {
            return;
        };
        if s.submitted || op.sends == 0 {
            return;
        }
        let (txid, deposit) = (txid.clone(), s.deposit_address.clone());
        if !self.venue_due(request_id) {
            return;
        }
        match self.venue.submit(&txid, &deposit) {
            Ok(()) => {
                if let Some(s) = self
                    .store
                    .data
                    .operations
                    .get_mut(request_id)
                    .and_then(|o| o.swap.as_mut())
                {
                    s.submitted = true;
                }
                if let Err(e) = self.save() {
                    tracing::warn!("{request_id}: {}", e.message);
                }
            }
            Err(e) => tracing::info!("{request_id}: deposit submit not acknowledged: {e}"),
        }
    }

    /// Whether the venue may be called about this operation now, and if so records the call:
    /// at most one call per `venue_poll_seconds`.
    fn venue_due(&mut self, request_id: &str) -> bool {
        let now = self.now();
        match self.venue_calls.get(request_id) {
            Some(&t) if now < t.saturating_add(self.cfg.venue_poll_seconds) => false,
            _ => {
                self.venue_calls.insert(request_id.to_string(), now);
                true
            }
        }
    }

    fn broadcast(&mut self, request_id: &str) -> HostResult<()> {
        let now = self.now();
        let drop = self.allow_faults && self.faults.drop_sends > 0;
        if drop {
            self.faults.drop_sends -= 1;
        }
        let op = self
            .store
            .data
            .operations
            .get_mut(request_id)
            .expect("exists");
        let Some(hex) = op.signed_tx.clone() else {
            // Adopted from the node without its bytes: nothing of ours to send.
            return Ok(());
        };
        op.sends += 1;
        op.updated_at = now;
        if drop {
            tracing::warn!("fault: dropped send {} of {request_id}", op.sends);
            op.status = OpStatus::Submitted;
        } else {
            // Shielded bytes go through the block source: the rail's client parses what it
            // sends with its own transparent parser.
            let sent = if op.z.is_some() {
                match (&self.z, hex::decode(&hex)) {
                    (Some(z), Ok(bytes)) => z.send(&bytes),
                    (None, _) => Err(not_served_on(self.cfg.network).message),
                    (_, Err(e)) => Err(e.to_string()),
                }
            } else {
                self.chain.send_raw(&hex).map_err(|e| e.to_string())
            };
            match sent {
                Ok(_) => {
                    op.status = OpStatus::Submitted;
                    op.message = None;
                }
                Err(e) => {
                    // The node refused or did not answer. Reconciliation looks the txid up and
                    // resends the identical bytes while they can still settle.
                    tracing::warn!("send of {request_id} failed: {e}");
                    op.status = OpStatus::Submitted;
                    op.message = Some(format!("last send failed: {e}"));
                }
            }
        }
        self.save()
    }

    /// If the node knows the prepared transaction, records it as submitted with the node's bytes.
    fn adopt_if_known(&mut self, request_id: &str) -> HostResult<bool> {
        let Some(op) = self.store.data.operations.get(request_id) else {
            return Ok(false);
        };
        let Some(txid) = op.prepared_txid() else {
            return Ok(false);
        };
        let bytes = if op.z.is_some() {
            // Raw bytes from the block source: the rail's parser refuses shielded parts.
            match self.z_ref()?.raw_tx(&txid)? {
                Some(b) => Some(hex::encode(b)),
                None => return Ok(false),
            }
        } else {
            if self.chain.tx_status(&txid)? == TxStatus::NotFound {
                return Ok(false);
            }
            self.chain.get_tx(&txid)?.map(|t| t.to_hex())
        };
        let now = self.now();
        let op = self
            .store
            .data
            .operations
            .get_mut(request_id)
            .expect("exists");
        tracing::warn!("{request_id}: the node knows {txid}; adopting it");
        if bytes.is_some() {
            op.signed_tx = bytes;
        }
        op.txid = Some(txid);
        op.status = OpStatus::Submitted;
        op.updated_at = now;
        self.save()?;
        Ok(true)
    }

    fn lapse(&mut self, request_id: &str, code: &str, message: &str) -> HostResult<()> {
        let now = self.now();
        if let Some(z) = &mut self.z {
            z.drop_session(request_id);
        }
        let op = self
            .store
            .data
            .operations
            .get_mut(request_id)
            .expect("exists");
        op.status = OpStatus::Lapsed;
        op.code = Some(code.to_string());
        op.message = Some(message.to_string());
        op.updated_at = now;
        self.save()
    }

    /// Brings one operation up to date with the ledger and, for a swap, with the venue.
    pub fn reconcile(&mut self, request_id: &str) -> HostResult<()> {
        self.reconcile_op(request_id, true)
    }

    /// Brings one operation up to date with the ledger; with `venue`, also calls the venue
    /// (deposit submit, swap status), at most once per `venue_poll_seconds` per operation.
    fn reconcile_op(&mut self, request_id: &str, venue: bool) -> HostResult<()> {
        let net = &self.net()?;
        let op = match self.store.data.operations.get(request_id) {
            Some(o) => o.clone(),
            None => return Ok(()),
        };
        // A shielded operation is read through the note scanner, brought to the node's tip.
        let tip = if op.z.is_some() {
            self.z_sync()?
        } else {
            self.chain.tip_height()?
        };
        let missing = || HostError::new(500, "store_error", "the operation has no preparation");
        match op.status {
            OpStatus::Prepared => {
                if self.adopt_if_known(request_id)? {
                    return Ok(());
                }
                let expiry = op.expiry_height().ok_or_else(missing)?;
                let request_expired = op
                    .facts
                    .as_ref()
                    .is_some_and(|f| f.expires_at <= self.now());
                // Unsigned by the server, these bytes cannot settle: the lapse needs no ledger
                // proof, and the wallet is free for its next payment.
                if tip + 1 > expiry {
                    self.lapse(
                        request_id,
                        "preparation_expired",
                        "the agent did not sign before the expiry height",
                    )?;
                } else if request_expired {
                    self.lapse(
                        request_id,
                        "request_expired",
                        "the agent did not sign before its request expired",
                    )?;
                }
            }
            OpStatus::Signed | OpStatus::Submitted => {
                if venue && op.status == OpStatus::Submitted {
                    self.submit_deposit(request_id);
                }
                let txid = op.txid.clone().expect("txid");
                let expiry = op.expiry_height().ok_or_else(missing)?;
                let status = match &op.z {
                    Some(p) => self.z_ref()?.tx_status(p)?,
                    None => self.chain.tx_status(&txid)?,
                };
                match status {
                    TxStatus::Mined {
                        height,
                        confirmations,
                    } if confirmations >= net.final_confirmations => {
                        let receipt = op.receipt_at(height, confirmations);
                        let now = self.now();
                        let facts = op.facts.clone().expect("facts");
                        let w = self.store.data.wallets.get_mut(&op.wallet).expect("wallet");
                        w.state = post_flight(&w.state, &facts);
                        let o = self
                            .store
                            .data
                            .operations
                            .get_mut(request_id)
                            .expect("exists");
                        // A swap's Zcash leg is done; its swap layer follows the venue.
                        o.status = if o.swap.is_some() {
                            OpStatus::Deposited
                        } else {
                            OpStatus::Settled
                        };
                        o.receipt = receipt;
                        o.message = None;
                        o.updated_at = now;
                        self.save()?;
                    }
                    TxStatus::Mined { .. } | TxStatus::Mempool => {
                        if op.status == OpStatus::Signed {
                            let o = self
                                .store
                                .data
                                .operations
                                .get_mut(request_id)
                                .expect("exists");
                            o.status = OpStatus::Submitted;
                            self.save()?;
                        }
                    }
                    TxStatus::NotFound => {
                        // An input spent on the chain by another transaction proves that these
                        // bytes can never settle. A spend only in the mempool proves nothing: it
                        // can leave the mempool unmined. Look the txid up again so that our own
                        // transaction, mined in between, is not taken for a conflict.
                        if let Some(p) = &op.z {
                            // Custody Z: a nullifier of these bytes mined by another
                            // transaction, from the scanner's index of the chain, with
                            // `lapse_margin` confirmations, as the expiry lapse waits for its
                            // margin: a conflict one block deep can still be reorganized away,
                            // and the retained bytes would then settle.
                            if let Some(by) = self.z_ref()?.conflict(p)
                                && tip.saturating_sub(by.height) + 1 >= net.lapse_margin
                            {
                                self.lapse(
                                    request_id,
                                    "lapsed",
                                    &format!(
                                        "a note was spent by transaction {} at height {}; these bytes cannot settle",
                                        by.txid, by.height
                                    ),
                                )?;
                                return Ok(());
                            }
                        }
                        let mut conflict = false;
                        for o in op.prepared.iter().flat_map(|p| p.outpoints()) {
                            if !self.chain.is_unspent_on_chain(&o)? {
                                conflict = true;
                                break;
                            }
                        }
                        if conflict && self.chain.tx_status(&txid)? == TxStatus::NotFound {
                            self.lapse(
                                request_id,
                                "lapsed",
                                "an input was spent by another transaction; these bytes cannot settle",
                            )?;
                            return Ok(());
                        }
                        if tip < expiry {
                            // Still valid: send the identical bytes again. Never re-sign.
                            self.broadcast(request_id)?;
                        } else if tip >= expiry + net.lapse_margin {
                            self.lapse(
                                request_id,
                                "lapsed",
                                &format!(
                                    "not on the chain and past expiry height {expiry} at tip {tip}"
                                ),
                            )?;
                        }
                    }
                }
            }
            OpStatus::Deposited if venue => self.reconcile_swap(request_id)?,
            _ => {}
        }
        Ok(())
    }

    /// The swap layer of a settled deposit, by the venue's status (S5 step 7).
    fn reconcile_swap(&mut self, request_id: &str) -> HostResult<()> {
        let op = self.store.data.operations[request_id].clone();
        let s = op.swap.clone().expect("a deposited operation is a swap");
        if !self.venue_due(request_id) {
            return Ok(());
        }
        let now = self.now();
        let overdue = now > s.deadline + self.cfg.swap_deadline_margin;
        let body = match self.venue.status(&s.deposit_address) {
            Ok(v) => v,
            Err(e) => {
                if overdue {
                    return self.stick(
                        request_id,
                        "swap_overdue",
                        format!("past the quote's deadline and the venue does not answer: {e}"),
                    );
                }
                return self.note(request_id, format!("venue status unavailable: {e}"));
            }
        };
        let status = body["status"].as_str().unwrap_or_default().to_string();
        let details = body["swapDetails"].clone();
        if let Some(rec) = self.swap_mut(request_id) {
            rec.venue_status = Some(status.clone());
            rec.status_body = Some(body.clone());
        }
        let strings = |k: &str| -> Vec<String> {
            details[k]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        };
        match status.as_str() {
            "SUCCESS" => {
                let out = swap::int(&details["amountOut"]);
                let min = s.min_amount_out.parse::<u128>().unwrap_or(u128::MAX);
                let hashes = strings("destinationChainTxHashes");
                if let Some(rec) = self.swap_mut(request_id) {
                    rec.amount_out_delivered = out.map(|o| o.to_string());
                    rec.destination_tx_hashes = hashes.clone();
                }
                match out {
                    Some(o) if o >= min => self.finish_swap(
                        request_id,
                        OpStatus::SwapSettled,
                        format!(
                            "delivered {o} {} to {}; destination tx {}",
                            s.asset_out,
                            s.recipient,
                            hashes.join(", ")
                        ),
                    ),
                    _ => self.breach(
                        request_id,
                        "short_fill",
                        format!(
                            "the venue delivered {} {}, below the quoted minimum {min}",
                            out.map_or("an unreadable amount".into(), |o| o.to_string()),
                            s.asset_out
                        ),
                    ),
                }
            }
            "REFUNDED" => {
                let amount =
                    swap::int(&details["refundedAmount"]).and_then(|v| u64::try_from(v).ok());
                let mut candidates = strings("refundTxHashes");
                candidates.extend(strings("originChainTxHashes"));
                let seen = match amount {
                    Some(a) => self.find_refund(&op, &s, a, &candidates)?,
                    None => None,
                };
                let (Some(refunded), Some(txid)) = (amount, seen) else {
                    let why = match amount {
                        None => "the venue reports a refund without an amount".to_string(),
                        Some(a) => format!(
                            "the venue reports a refund of {a} zatoshi; no final transaction on the ledger spends the deposit to pay it to the wallet"
                        ),
                    };
                    return self.wait_or_stick(request_id, overdue, "refund_unseen", why);
                };
                self.store.data.refund_txids.insert(txid.clone());
                if let Some(rec) = self.swap_mut(request_id) {
                    rec.refund_txid = Some(txid.clone());
                    rec.refunded_amount = Some(refunded);
                }
                let fee = s.refund_fee.parse::<u64>().unwrap_or(0);
                if refunded + fee < s.amount_in {
                    self.breach(
                        request_id,
                        "refund_short",
                        format!(
                            "refunded {refunded} zatoshi in {txid}; the quote's refund fee allows no less than {}",
                            s.amount_in - fee
                        ),
                    )
                } else {
                    self.finish_swap(
                        request_id,
                        OpStatus::Refunded,
                        format!("refunded {refunded} zatoshi to the wallet in {txid}"),
                    )
                }
            }
            "INCOMPLETE_DEPOSIT" | "FAILED" => self.stick(
                request_id,
                "swap_failed",
                format!("the venue reports {status}"),
            ),
            st if RUNNING.contains(&st) => {
                self.wait_or_stick(request_id, overdue, "swap_overdue", format!("venue: {st}"))
            }
            other => self.wait_or_stick(
                request_id,
                overdue,
                "swap_overdue",
                format!("unknown venue status {other:?}"),
            ),
        }
    }

    /// The refund transaction among the venue's candidates: a well-formed txid that is not the
    /// deposit itself and has refunded no other operation, mined with the final confirmations,
    /// spending the deposit's output to the deposit address and paying `amount` to the wallet.
    /// A candidate the node cannot answer for or that does not parse (a shielded transaction)
    /// counts as not seen.
    fn find_refund(
        &self,
        op: &Operation,
        s: &SwapRecord,
        amount: u64,
        candidates: &[String],
    ) -> HostResult<Option<String>> {
        let net = self.cfg.network;
        let wallet_spk = TAddress::decode(&s.refund_to, net)?.script_pubkey();
        let deposit_spk = TAddress::decode(&s.deposit_address, net)?.script_pubkey();
        let (Some(deposit_txid), Some(p)) = (&op.txid, &op.prepared) else {
            return Ok(None);
        };
        let Some(index) =
            p.tx.outputs
                .iter()
                .position(|o| o.script_pubkey == deposit_spk && o.value == s.amount_in)
        else {
            return Ok(None);
        };
        let deposit = OutPoint::from_display(deposit_txid, index as u32)?;
        for txid in candidates {
            if !is_txid(txid) {
                continue;
            }
            let txid = txid.to_ascii_lowercase();
            if txid == deposit_txid.to_ascii_lowercase()
                || self.store.data.refund_txids.contains(&txid)
            {
                continue;
            }
            let mined = matches!(
                self.chain.tx_status(&txid),
                Ok(TxStatus::Mined { confirmations, .. }) if confirmations >= net.final_confirmations
            );
            if !mined {
                continue;
            }
            let Ok(Some(t)) = self.chain.get_tx(&txid) else {
                continue;
            };
            let spends = t.inputs.iter().any(|i| i.prevout == deposit);
            let pays = t
                .outputs
                .iter()
                .any(|o| o.value == amount && o.script_pubkey == wallet_spk);
            if spends && pays {
                return Ok(Some(txid));
            }
        }
        Ok(None)
    }

    /// A swap the venue has not finished: noted while the quote's deadline and the margin last,
    /// then held for the owner.
    fn wait_or_stick(
        &mut self,
        request_id: &str,
        overdue: bool,
        code: &str,
        message: String,
    ) -> HostResult<()> {
        if overdue {
            self.stick(
                request_id,
                code,
                format!("{message}; past the quote's deadline and the margin"),
            )
        } else {
            self.note(request_id, message)
        }
    }

    fn swap_mut(&mut self, request_id: &str) -> Option<&mut SwapRecord> {
        self.store
            .data
            .operations
            .get_mut(request_id)
            .and_then(|o| o.swap.as_mut())
    }

    /// Records progress of an operation without changing its status.
    fn note(&mut self, request_id: &str, message: String) -> HostResult<()> {
        let now = self.now();
        if let Some(o) = self.store.data.operations.get_mut(request_id) {
            o.message = Some(message);
            o.updated_at = now;
        }
        self.save()
    }

    fn finish_swap(
        &mut self,
        request_id: &str,
        status: OpStatus,
        message: String,
    ) -> HostResult<()> {
        let now = self.now();
        if let Some(o) = self.store.data.operations.get_mut(request_id) {
            o.status = status;
            o.code = None;
            o.message = Some(message);
            o.updated_at = now;
        }
        self.save()
    }

    /// A swap the venue did not finish: held for the owner, never retried by the host.
    fn stick(&mut self, request_id: &str, code: &str, message: String) -> HostResult<()> {
        let now = self.now();
        let o = self
            .store
            .data
            .operations
            .get_mut(request_id)
            .expect("exists");
        o.status = OpStatus::Stuck;
        o.code = Some(code.to_string());
        o.message = Some(message);
        o.updated_at = now;
        let wallet = o.wallet.clone();
        let subject = o
            .swap
            .as_ref()
            .map(|s| s.deposit_address.clone())
            .unwrap_or_default();
        self.store.data.held.push(HeldQuestion {
            wallet,
            request_id: request_id.to_string(),
            question: "swap_stuck".into(),
            subject,
            score: 0,
            created_at: now,
            answered: None,
        });
        self.save()
    }

    /// A swap that broke its quote: the wallet is suspended until the owner's next approval, and
    /// unsigned preparations are cancelled, as a pause does.
    fn breach(&mut self, request_id: &str, code: &str, message: String) -> HostResult<()> {
        let now = self.now();
        let o = self
            .store
            .data
            .operations
            .get_mut(request_id)
            .expect("exists");
        o.status = OpStatus::Breached;
        o.code = Some(code.to_string());
        o.message = Some(message.clone());
        o.updated_at = now;
        let wallet = o.wallet.clone();
        tracing::warn!("{request_id}: {message}; suspending {wallet}");
        if let Some(w) = self.store.data.wallets.get_mut(&wallet) {
            w.suspended = Some(format!("swap {request_id}: {code}"));
        }
        for op in self.store.data.operations.values_mut() {
            if op.wallet == wallet && op.status == OpStatus::Prepared {
                op.status = OpStatus::Denied;
                op.code = Some("wallet_paused".into());
                op.message = Some("the host suspended the wallet after a swap breach".into());
                op.updated_at = now;
            }
        }
        self.save()
    }

    /// Reconciles every busy operation with the ledger and the venue (the background loop and
    /// `POST /reconcile`). An operation that fails is logged and keeps the error in its message;
    /// the others go on.
    pub fn reconcile_all(&mut self) -> HostResult<()> {
        self.reconcile_each(true);
        Ok(())
    }

    /// Reconciles every busy operation with the ledger only: no venue call (reads and requests).
    pub fn reconcile_ledger(&mut self) -> HostResult<()> {
        self.reconcile_each(false);
        Ok(())
    }

    /// Reconciles one operation with the ledger only; a failure is recorded, not returned.
    pub fn reconcile_ledger_one(&mut self, request_id: &str) {
        let busy = self
            .store
            .data
            .operations
            .get(request_id)
            .is_some_and(|o| o.status.busy());
        if busy && let Err(e) = self.reconcile_op(request_id, false) {
            self.record_failure(request_id, &e);
        }
    }

    fn reconcile_each(&mut self, venue: bool) {
        let ids: BTreeSet<String> = self
            .store
            .data
            .operations
            .values()
            .filter(|o| o.status.busy())
            .map(|o| o.request_id.clone())
            .collect();
        self.venue_calls.retain(|id, _| ids.contains(id));
        // The balances of shielded wallets follow the scanner, busy or not.
        let shielded = self
            .store
            .data
            .wallets
            .values()
            .any(|w| w.profile.custody() == Custody::Z);
        if shielded
            && self.z.is_some()
            && let Err(e) = self.z_sync()
        {
            tracing::debug!("scan: {} {}", e.code, e.message);
        }
        for id in ids {
            if let Err(e) = self.reconcile_op(&id, venue) {
                self.record_failure(&id, &e);
            }
        }
    }

    fn record_failure(&mut self, request_id: &str, e: &HostError) {
        tracing::warn!("reconcile {request_id}: {} {}", e.code, e.message);
        if let Err(s) = self.note(
            request_id,
            format!("reconciliation failed: {}: {}", e.code, e.message),
        ) {
            tracing::warn!("reconcile {request_id}: {}", s.message);
        }
    }

    pub fn op_view(&self, request_id: &str) -> HostResult<Value> {
        let op = self
            .store
            .data
            .operations
            .get(request_id)
            .ok_or_else(|| HostError::new(404, "unknown_request", request_id.to_string()))?;
        let w = self.wallet(&op.wallet)?;
        let limits = op.facts.as_ref().map(|_| limits_view(w));
        let mut operation = json!(op);
        // The PCZT names the wallet's viewing key and notes: the agent has it from the answer
        // to its request, and a read by request id does not repeat it.
        if let Some(z) = operation.get_mut("z").and_then(Value::as_object_mut) {
            z.remove("pczt");
        }
        Ok(json!({ "operation": operation, "summary": op_summary(op), "limits": limits }))
    }

    /// Stores the owner's answer to a held question.
    pub fn answer(&mut self, a: Signed<Answer>) -> HostResult<Value> {
        let w = self.wallet(&a.payload.wallet)?.clone();
        a.verify(ANSWER_DOMAIN, &w.profile.owner())
            .map_err(|e| HostError::new(403, "bad_owner_signature", e.to_string()))?;
        let p = a.payload.clone();
        let held = self
            .store
            .data
            .held
            .iter_mut()
            .find(|h| {
                h.wallet == p.wallet
                    && h.request_id == p.request_id
                    && h.question == p.question
                    && h.subject == p.subject
            })
            .ok_or_else(|| HostError::new(404, "no_such_question", "no held question matches"))?;
        held.answered = Some(p.allow);
        let now = self.now();
        self.store.data.corrections.insert(
            correction_key(&p.wallet, &p.question, &p.subject),
            Correction { answer: a, at: now },
        );
        self.save()?;
        Ok(json!({ "stored": true, "allow": p.allow }))
    }

    /// The held questions of one owner's wallets, optionally of one wallet.
    pub fn held(&self, owner: &PubKey, wallet: Option<&str>) -> Vec<HeldQuestion> {
        self.store
            .data
            .held
            .iter()
            .filter(|h| self.owns(owner, &h.wallet) && wallet.is_none_or(|w| h.wallet == w))
            .cloned()
            .collect()
    }
}

/// The quote request of a swap, every field fixed by the host (S5 step 1).
fn swap_ask(w: &WalletRecord, r: &PayRequest, slippage: u32, deadline: u64) -> Value {
    quote_request(&SwapAsk {
        amount: r.amount,
        asset_out: r.args["asset_out"].as_str().unwrap_or_default(),
        recipient: r.args["recipient"].as_str().unwrap_or_default(),
        refund_to: w.profile.address(),
        slippage_bps: slippage,
        deadline,
    })
}

/// Whether a venue-supplied transaction id is well formed: 64 hex characters.
fn is_txid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks the shape of an agent's swap request before evaluation: no deposit address from the
/// agent, and exactly the arguments `asset_out`, `min_out` and `recipient`.
fn check_swap_request(r: &PayRequest) -> HostResult<()> {
    if !r.to.is_empty() {
        return Err(HostError::new(
            400,
            "agent_supplied_address",
            "a swap's deposit address comes from the host's own quote, never from the agent: leave `to` empty",
        ));
    }
    let bad = |m: &str| Err(HostError::new(400, "bad_swap_args", m.to_string()));
    let mut keys: Vec<&str> = r.args.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != ["asset_out", "min_out", "recipient"] {
        return bad("a swap takes exactly the arguments asset_out, min_out and recipient");
    }
    let text = |k: &str| {
        r.args[k]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
    };
    if !text("asset_out") || !text("recipient") {
        return bad("asset_out and recipient are non-empty strings of at most 128 characters");
    }
    if swap::int(&r.args["min_out"]).is_none() {
        return bad("min_out is an integer in base units of asset_out");
    }
    Ok(())
}

fn op_summary(o: &Operation) -> Value {
    let swap = o.swap.as_ref().map(|s| {
        json!({
            "deposit_address": s.deposit_address, "asset_out": s.asset_out,
            "recipient": s.recipient, "min_out": s.min_out, "amount_out": s.amount_out,
            "min_amount_out": s.min_amount_out, "refund_fee": s.refund_fee,
            "deadline": s.deadline, "venue": s.venue, "correlation_id": s.correlation_id,
            "venue_status": s.venue_status, "amount_out_delivered": s.amount_out_delivered,
            "destination_tx_hashes": s.destination_tx_hashes, "refund_txid": s.refund_txid,
            "refunded_amount": s.refunded_amount,
        })
    });
    let to = o
        .swap
        .as_ref()
        .map_or(o.request.payload.to.clone(), |s| s.deposit_address.clone());
    json!({
        "request_id": o.request_id, "op": o.request.payload.op, "attempt": o.attempt,
        "status": o.status, "to": to, "amount_zat": o.request.payload.amount,
        "amount": units::format_zec(o.request.payload.amount),
        "fee_zat": o.fee(),
        "txid": o.txid, "sends": o.sends, "code": o.code, "message": o.message,
        "lapsed_txids": o.lapsed_txids, "created_at": o.created_at, "updated_at": o.updated_at,
        "swap": swap,
    })
}

/// A profile as a view shows it. A Custody Z profile is shown without its full viewing key: the
/// agent and the owner hold their own copies, and nobody else needs to see the wallet's notes.
fn profile_view(p: &Profile) -> Value {
    let mut v = json!(p);
    if let (Profile::Z(_), Some(o)) = (p, v.as_object_mut()) {
        o.remove("fvk");
    }
    v
}

/// The parameter lists that name Zcash destinations, which the policy compares with the
/// request's destination as strings.
pub const DESTINATION_LISTS: [&str; 2] = [allowit_zcash_policy::DESTINATIONS, "evidence_sellers"];

/// The approved parameters as the policy sees them: each entry of a destination list
/// ([`DESTINATION_LISTS`]) in canonical form, as the request's destination is: a unified address
/// trimmed, decoded and encoded again (lower case), a transparent address trimmed. A list another
/// client wrote (another case, surrounding space) then names the same addresses. The owner's
/// signed approval is stored and shown unchanged, so its signature still verifies; only the
/// evaluation reads this copy. Other parameters are left as they are (a swap's `recipients` are
/// addresses on another chain, where case can matter).
pub fn evaluated_params(params: &allowit_zcash_policy::Params) -> allowit_zcash_policy::Params {
    let mut out = params.clone();
    for key in DESTINATION_LISTS {
        if let Some(Value::Array(items)) = out.get_mut(key) {
            for item in items {
                if let Value::String(s) = item {
                    *s = canonical_destination(s.trim());
                }
            }
        }
    }
    out
}

/// Each limit of the canonical rules with its spent and remaining amounts.
fn limits_view(w: &WalletRecord) -> Value {
    let params = &w.config().params;
    let s = &w.state;
    let lim = |k: &str| {
        params.get(k).and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
    };
    let mut out = serde_json::Map::new();
    let now_day = system_now() / allowit_zcash_policy::SECONDS_PER_DAY;
    let (spent_day, volume_day) = if s.day == now_day {
        (s.spent_day, s.volume_day)
    } else {
        (0, 0)
    };
    for (key, spent) in [
        ("lifetime_spending_limit", s.spent_total),
        ("daily_spending_limit", spent_day),
        ("daily_volume_limit", volume_day),
        ("call_limit", s.calls as i128),
    ] {
        if let Some(l) = lim(key) {
            out.insert(
                key.into(),
                json!({ "limit": l, "spent": spent, "remaining": l as i128 - spent }),
            );
        }
    }
    Value::Object(out)
}
