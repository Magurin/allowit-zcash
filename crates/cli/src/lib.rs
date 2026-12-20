//! The owner's and the agent's side of the model. The owner's key and the agent's key stay in the
//! local key store; the host receives signatures and public keys only.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, TxStatus, ZebraRpc, mature},
    keys::{KeyPair, PubKey},
    network::{self, Network},
    owner::{self, Take},
    payment::{self, PaymentIntent, Prepared},
    proof::{ANSWER_DOMAIN, APPROVAL_DOMAIN, READ_DOMAIN, REQUEST_DOMAIN, SIGN_IN_DOMAIN, Signed},
    units,
    wallet::WalletProfile,
};
use allowit_zcash_host::messages::{
    AGENT_PROOF_HEADER, Activate, AgentRead, AgentSignatures, AgentWalletRead, Answer, Approval,
    ChallengeRequest, PayRequest, PayResponse, Session, SignIn,
};
use allowit_zcash_shielded::{
    build::{self, Keys},
    fund::{self, Funding},
    keys::{Frost, key_package_from_hex, key_package_to_hex},
    on_big_stack,
    payment::{ZPrepared, check_prepared as check_prepared_z},
    profile::{self, Custody, Profile, Signer, ZProfile},
    seal,
    session::{AgentShares, ZSession, agent_sign},
};
use anyhow::{Context, Result, anyhow, bail};
use frost_core::keys::KeyPackage;
use serde_json::{Map, Value, json};

pub mod console;
pub mod drafts;
pub mod gemini;
pub mod signin;
pub mod zip321;

/// Where the local keys and wallet profiles live.
#[derive(Clone)]
pub struct Keystore {
    pub dir: PathBuf,
}

impl Keystore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("a key name uses letters, digits, '-' and '_'");
        }
        Ok(self.dir.join(format!("{name}.key")))
    }

    /// Loads a key by name, or from a file path when `name` names an existing file.
    pub fn load(&self, name: &str) -> Result<KeyPair> {
        let p = if Path::new(name).is_file() {
            PathBuf::from(name)
        } else {
            self.path(name)?
        };
        let hex = std::fs::read_to_string(&p).with_context(|| format!("no key {}", p.display()))?;
        Ok(KeyPair::from_secret_hex(hex.trim())?)
    }

    pub fn create(&self, name: &str) -> Result<KeyPair> {
        let p = self.path(name)?;
        if p.exists() {
            bail!("key {name} exists");
        }
        std::fs::create_dir_all(&self.dir)?;
        let k = KeyPair::generate();
        std::fs::write(&p, k.secret_hex())?;
        Ok(k)
    }

    pub fn load_or_create(&self, name: &str) -> Result<KeyPair> {
        if self.path(name)?.exists() || Path::new(name).is_file() {
            self.load(name)
        } else {
            self.create(name)
        }
    }

    /// Stores a wallet profile of either custody under `wallets/<address>.json`. A Custody Z
    /// profile carries the full viewing key: the agent and the owner read it from here, because
    /// the host's views leave it out.
    pub fn save_profile<P: Clone + Into<Profile>>(&self, p: &P) -> Result<()> {
        let p: Profile = p.clone().into();
        let dir = self.dir.join("wallets");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            dir.join(format!("{}.json", p.address())),
            serde_json::to_vec_pretty(&p)?,
        )?;
        Ok(())
    }

    pub fn profile(&self, address: &str) -> Option<Profile> {
        let p = self.dir.join("wallets").join(format!("{address}.json"));
        serde_json::from_slice(&std::fs::read(p).ok()?).ok()
    }

    /// Every wallet profile in the store.
    pub fn profiles(&self) -> Vec<Profile> {
        let Ok(dir) = std::fs::read_dir(self.dir.join("wallets")) else {
            return Vec::new();
        };
        dir.flatten()
            .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
            .collect()
    }

    pub fn profile_path(&self, address: &str) -> PathBuf {
        self.dir.join("wallets").join(format!("{address}.json"))
    }

    /// Stores the agent's FROST share of a Custody Z wallet in `shares/<address>.share`. A share
    /// already there is never replaced: a second split of the same wallet would not match the
    /// host's share.
    pub fn save_share(&self, address: &str, share: &KeyPackage<Frost>) -> Result<PathBuf> {
        Ok(profile::save_new_share(&self.dir, address, share)?)
    }

    /// Where the agent records the transaction it signed for a request:
    /// `signed/<SHA-256 of the request id>.json` (a request id may be a seller's challenge id,
    /// so it does not name the file itself).
    fn signed_path(&self, request_id: &str) -> PathBuf {
        self.dir.join("signed").join(format!(
            "{}.json",
            hex::encode(allowit_zcash::keys::sha256(request_id.as_bytes()))
        ))
    }

    /// The txid the agent signed for a Custody Z request on any earlier run, if any.
    pub fn signed_txid(&self, request_id: &str) -> Result<Option<String>> {
        let path = self.signed_path(request_id);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("{}: {e}", path.display())),
        };
        let v: Value =
            serde_json::from_slice(&bytes).with_context(|| path.display().to_string())?;
        if v["request_id"] != request_id {
            bail!("{} records another request", path.display());
        }
        Ok(Some(
            v["txid"]
                .as_str()
                .with_context(|| format!("{}: no txid", path.display()))?
                .to_string(),
        ))
    }

    /// Refuses to sign `txid` for `request_id` when the agent signed another transaction for
    /// that request before: a dishonest host could otherwise have both signed and broadcast
    /// one after the other.
    pub fn check_signing(&self, request_id: &str, txid: &str) -> Result<()> {
        match self.signed_txid(request_id)? {
            Some(signed) if signed != txid => bail!(
                "the agent already signed transaction {signed} for request {request_id}; it signs no other transaction ({txid}) for it: use a new request id"
            ),
            _ => Ok(()),
        }
    }

    /// Records that the agent produced its shares over `txid` for `request_id`, before they leave
    /// the agent. Refuses another txid for the same request (see [`Keystore::check_signing`]).
    pub fn record_signing(&self, request_id: &str, txid: &str) -> Result<()> {
        self.check_signing(request_id, txid)?;
        let path = self.signed_path(request_id);
        if path.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(path.parent().expect("a parent"))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec(&json!({ "request_id": request_id, "txid": txid }))?,
        )?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// The agent's FROST share of a Custody Z wallet.
    pub fn share(&self, address: &str) -> Result<KeyPackage<Frost>> {
        profile::load_share(&self.dir, address).with_context(|| {
            format!(
                "no agent share of {address} in {}; the owner writes it at creation, or import it with `azc keys import-share`",
                self.dir.display()
            )
        })
    }
}

/// The proving and verifying keys of the node's Orchard circuit, built once per process (about
/// two seconds).
pub fn proving_keys() -> Result<Arc<Keys>> {
    static KEYS: OnceLock<Arc<Keys>> = OnceLock::new();
    if let Some(k) = KEYS.get() {
        return Ok(k.clone());
    }
    let version = build::orchard_bundle_version(&build::regtest(), 1)?;
    Ok(KEYS
        .get_or_init(|| Arc::new(on_big_stack(|| Keys::build(version))))
        .clone())
}

/// Whether `s` is an Orchard-only unified address of `net`: the id of a Custody Z wallet.
pub fn is_shielded_address(net: &Network, s: &str) -> bool {
    profile::decode_orchard_ua(net, s).is_ok()
}

/// The server keys an owner's sign-in may name, from the local key store: the pinned key of
/// `wallet` when its profile is stored, else the keys of every stored profile of this owner on
/// `network`. Empty when the store knows none; the caller then takes the host's `/info`.
pub fn pinned_servers(
    keys: &Keystore,
    owner: &PubKey,
    network: &str,
    wallet: Option<&str>,
) -> Vec<String> {
    if let Some(p) = wallet.and_then(|w| keys.profile(w)) {
        return vec![p.server().to_hex()];
    }
    let mut out: Vec<String> = keys
        .profiles()
        .into_iter()
        .filter(|p| &p.owner() == owner && p.network_id() == network)
        .map(|p| p.server().to_hex())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The owner's check of a sign-in challenge: it names one of the server keys the owner expects
/// and this owner, and runs no longer than the host promises.
pub fn check_challenge(c: &SignIn, owner: &PubKey, expected_servers: &[String]) -> Result<()> {
    if !expected_servers.iter().any(|k| k == &c.host) {
        bail!(
            "the host's challenge names server key {}, not the pinned {}",
            c.host,
            expected_servers.join(" or ")
        );
    }
    if &c.owner != owner {
        bail!("the host sent a challenge for another owner");
    }
    if c.expires_at < c.issued_at || c.expires_at - c.issued_at > 3_600 || c.nonce.len() != 64 {
        bail!("the host sent a malformed challenge");
    }
    Ok(())
}

pub fn p2pkh(net: &Network, k: &PubKey) -> String {
    TAddress::P2pkh(k.hash160()).encode(net)
}

/// An error answer of the host.
#[derive(Debug)]
pub struct HostRefusal {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for HostRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "host refused ({} {}): {}",
            self.status, self.code, self.message
        )
    }
}

impl std::error::Error for HostRefusal {}

/// A client of the host's API.
#[derive(Clone)]
pub struct HostClient {
    pub base: String,
    agent: ureq::Agent,
    /// An owner session, sent as a bearer token.
    token: Option<String>,
    /// The agent's key: reads of the agent's requests and wallets, and its signature posts,
    /// carry its proof (`X-Agent-Proof`).
    signer: Option<KeyPair>,
}

fn http() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        .build()
        .into()
}

impl HostClient {
    pub fn new(base: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
            agent: http(),
            token: None,
            signer: None,
        }
    }

    /// A client that proves the agent's key on the agent's reads (`GET /requests/{id}`, a Custody
    /// Z wallet's balance) and on its signature posts.
    pub fn as_agent(&self, key: &KeyPair) -> HostClient {
        let mut c = self.clone();
        c.signer = Some(key.clone());
        c
    }

    /// The agent's proof of `payload` under `allowit-zcash-read-v1`, signed now.
    fn proof<T: serde::Serialize + serde::de::DeserializeOwned + Clone>(
        &self,
        payload: T,
    ) -> Result<Option<String>> {
        let Some(key) = &self.signer else {
            return Ok(None);
        };
        Ok(Some(serde_json::to_string(&Signed::sign(
            READ_DOMAIN,
            payload,
            key,
        )?)?))
    }

    fn get_with(&self, path: &str, proof: Option<String>) -> Result<Value> {
        let url = format!("{}{path}", self.base);
        let mut req = self.agent.get(&url);
        if let Some(t) = &self.token {
            req = req.header("Authorization", &format!("Bearer {t}"));
        }
        if let Some(p) = &proof {
            req = req.header(AGENT_PROOF_HEADER, p);
        }
        Self::read(req.call().with_context(|| url.clone())?)
    }

    /// Posts the agent's signatures or shares of `request_id` with the agent's proof.
    pub fn post_as_agent(
        &self,
        path: &str,
        request_id: &str,
        body: &impl serde::Serialize,
    ) -> Result<Value> {
        let proof = self
            .proof(AgentRead {
                request_id: request_id.to_string(),
                at: now(),
            })?
            .context("a signature post needs the agent's key (HostClient::as_agent)")?;
        let url = format!("{}{path}", self.base);
        Self::read(
            self.agent
                .post(&url)
                .header(AGENT_PROOF_HEADER, &proof)
                .send_json(body)
                .with_context(|| url.clone())?,
        )
    }

    fn read(mut resp: ureq::http::Response<ureq::Body>) -> Result<Value> {
        let status = resp.status().as_u16();
        let v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
        if (200..300).contains(&status) {
            Ok(v)
        } else {
            Err(HostRefusal {
                status,
                code: v["error"].as_str().unwrap_or("http_error").to_string(),
                message: v["message"].as_str().unwrap_or_default().to_string(),
            }
            .into())
        }
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.get_with(path, None)
    }

    pub fn post(&self, path: &str, body: &impl serde::Serialize) -> Result<Value> {
        let url = format!("{}{path}", self.base);
        Self::read(
            self.agent
                .post(&url)
                .send_json(body)
                .with_context(|| url.clone())?,
        )
    }

    pub fn info(&self) -> Result<Value> {
        self.get("/info")
    }

    pub fn network(&self) -> Result<&'static Network> {
        let info = self.info()?;
        let id = info["network"]["id"]
            .as_str()
            .context("no network in /info")?;
        network::by_id(id).ok_or_else(|| anyhow!("unknown network {id}"))
    }

    /// A wallet: the owner's whole view with an owner session, else the public view, which
    /// shows a Custody Z wallet's balance only to its agent (a client made with
    /// [`HostClient::as_agent`]).
    pub fn wallet(&self, address: &str) -> Result<Value> {
        let proof = self.proof(AgentWalletRead {
            wallet: address.to_string(),
            at: now(),
        })?;
        self.get_with(&format!("/wallets/{address}"), proof)
    }

    /// A request: the whole operation for its agent (a client made with
    /// [`HostClient::as_agent`]) or its wallet's owner (a session), else its status and txid.
    pub fn operation(&self, request_id: &str) -> Result<Value> {
        let proof = self.proof(AgentRead {
            request_id: request_id.to_string(),
            at: now(),
        })?;
        self.get_with(&format!("/requests/{request_id}"), proof)
    }

    /// The server key the host announces in `/info`. Only for a sign-in without any key pinned
    /// locally: the host itself vouches for it.
    pub fn announced_server(&self) -> Result<String> {
        Ok(self.info()?["server_key"]
            .as_str()
            .context("no server key in /info")?
            .to_string())
    }

    /// Signs the owner in and returns a client that sends the session. The challenge must name
    /// one of `expected_servers` (pinned by the caller, see [`owner_session`]) and this owner,
    /// and must not run longer than the host promises.
    pub fn sign_in(&self, owner: &KeyPair, expected_servers: &[String]) -> Result<HostClient> {
        let c: SignIn = serde_json::from_value(self.post(
            "/sessions/challenge",
            &ChallengeRequest {
                owner: owner.public(),
            },
        )?)?;
        check_challenge(&c, &owner.public(), expected_servers)?;
        let s: Session = serde_json::from_value(
            self.post("/sessions", &Signed::sign(SIGN_IN_DOMAIN, c, owner)?)?,
        )?;
        if s.owner != owner.public() {
            bail!("the host opened a session for another owner");
        }
        let mut signed_in = self.clone();
        signed_in.token = Some(s.token);
        Ok(signed_in)
    }
}

/// Signs the owner in against the server key pinned in the local key store: the key of
/// `wallet`'s stored profile; for a read across wallets (or a wallet without a stored profile),
/// any stored profile of this owner on the host's network; only when the store has none, the key
/// the host announces in `/info`.
pub fn owner_session(
    host: &HostClient,
    keys: &Keystore,
    owner: &KeyPair,
    wallet: Option<&str>,
) -> Result<HostClient> {
    let net = host.network()?;
    let mut expected = pinned_servers(keys, &owner.public(), net.id, wallet);
    if expected.is_empty() {
        expected.push(host.announced_server()?);
    }
    host.sign_in(owner, &expected)
}

/// Writes every address in the parameters in its canonical form: a unified address (a string, or
/// a string in a list) is decoded and encoded again, so that the `destinations` the owner approves
/// hold the form the host compares (it normalizes the destination of each request the same way).
/// Other values are left as they are.
pub fn normalize_destinations(params: &mut Map<String, Value>) {
    fn one(v: &mut Value) {
        match v {
            Value::String(s) => *s = profile::canonical_destination(s),
            Value::Array(items) => items.iter_mut().for_each(one),
            _ => {}
        }
    }
    params.values_mut().for_each(one);
}

/// Sets `key=value` overrides on parameters. A value is read as JSON, or as a string when it is
/// not JSON. Addresses are written in canonical form ([`normalize_destinations`]).
pub fn apply_sets(params: &mut Map<String, Value>, sets: &[String]) -> Result<()> {
    for s in sets {
        let (k, v) = s
            .split_once('=')
            .ok_or_else(|| anyhow!("--set takes key=value: {s}"))?;
        // Shells may strip inner quotes: `[a,b]` that is not JSON is read as a list of strings.
        let v = serde_json::from_str(v).unwrap_or_else(|_| {
            match v.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
                Some(inner) => Value::Array(
                    inner
                        .split(',')
                        .map(|s| s.trim().trim_matches('"'))
                        .filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_string()))
                        .collect(),
                ),
                None => Value::String(v.to_string()),
            }
        });
        params.insert(k.to_string(), v);
    }
    normalize_destinations(params);
    Ok(())
}

// ----- owner -----

/// Creates a wallet for `agent` under `policy_id` and registers it with the owner's approval.
pub fn create_wallet(
    host: &HostClient,
    keys: &Keystore,
    owner: &KeyPair,
    agent: PubKey,
    policy_id: &str,
    sets: &[String],
    index: u32,
) -> Result<(WalletProfile, Value)> {
    let terms = HostTerms::read(host, policy_id, sets)?;
    create_wallet_on(host, keys, owner, agent, &terms, index)
}

/// [`create_wallet`] with the whole parameter object instead of `--set` overrides on the
/// policy's example parameters (the owner console's form). Addresses are written in canonical
/// form ([`normalize_destinations`]). Refused with [`PolicyChanged`] when the host's source of the
/// policy no longer has the hash the owner reviewed.
pub fn create_wallet_with_params(
    host: &HostClient,
    keys: &Keystore,
    owner: &KeyPair,
    agent: PubKey,
    chosen: ChosenPolicy,
    index: u32,
) -> Result<(WalletProfile, Value)> {
    let terms = HostTerms::read_with(host, chosen)?;
    create_wallet_on(host, keys, owner, agent, &terms, index)
}

fn create_wallet_on(
    host: &HostClient,
    keys: &Keystore,
    owner: &KeyPair,
    agent: PubKey,
    terms: &HostTerms,
    index: u32,
) -> Result<(WalletProfile, Value)> {
    let (profile, _) = WalletProfile::for_owner(terms.net, owner, agent, terms.server, index)?;
    let approval = terms.first_approval(&profile.address, owner)?;
    keys.save_profile(&profile)?;
    let v = host.post(
        "/wallets",
        &Activate {
            profile: profile.clone().into(),
            approval,
            server_share: None,
        },
    )?;
    Ok((profile, v))
}

/// The policy the owner chose for a new wallet in the console: its id, the SHA-256 of the source
/// the owner reviewed and the whole parameter object.
#[derive(Clone, Debug)]
pub struct ChosenPolicy {
    pub id: String,
    pub source_hash: String,
    pub params: Map<String, Value>,
}

/// The host's source of a policy changed between the owner's review and the signature: nothing
/// is signed.
#[derive(Debug)]
pub struct PolicyChanged {
    pub policy_id: String,
    pub reviewed: String,
    pub current: String,
}

impl std::fmt::Display for PolicyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the host's source of policy {} has SHA-256 {} now, not the {} you reviewed; review it again",
            self.policy_id, self.current, self.reviewed
        )
    }
}

impl std::error::Error for PolicyChanged {}

/// What a new wallet's first approval takes from the host: the network, the server key and the
/// policy with its example parameters, overridden by the owner's `--set`s.
struct HostTerms {
    net: &'static Network,
    server: PubKey,
    policy_id: String,
    source_hash: String,
    params: Map<String, Value>,
    custodies: Vec<String>,
}

impl HostTerms {
    fn read(host: &HostClient, policy_id: &str, sets: &[String]) -> Result<Self> {
        let mut terms = Self::read_base(host, policy_id)?;
        apply_sets(&mut terms.params, sets)?;
        Ok(terms)
    }

    /// The terms with the owner's whole parameter object in place of the example parameters,
    /// only while the host's source of the policy has the hash the owner reviewed.
    fn read_with(host: &HostClient, chosen: ChosenPolicy) -> Result<Self> {
        let mut terms = Self::read_base(host, &chosen.id)?;
        if !terms
            .source_hash
            .eq_ignore_ascii_case(chosen.source_hash.trim())
        {
            return Err(PolicyChanged {
                policy_id: chosen.id,
                reviewed: chosen.source_hash,
                current: terms.source_hash,
            }
            .into());
        }
        terms.params = chosen.params;
        normalize_destinations(&mut terms.params);
        Ok(terms)
    }

    fn read_base(host: &HostClient, policy_id: &str) -> Result<Self> {
        let info = host.info()?;
        let net = host.network()?;
        let server = PubKey::from_hex(info["server_key"].as_str().context("no server key")?)?;
        let policy = info["policies"]
            .as_array()
            .and_then(|l| l.iter().find(|p| p["id"] == policy_id))
            .ok_or_else(|| anyhow!("the host has no policy {policy_id}"))?;
        let params = policy["example_params"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        Ok(Self {
            net,
            server,
            policy_id: policy_id.to_string(),
            source_hash: policy["hash"].as_str().unwrap_or_default().to_string(),
            params,
            custodies: info["custodies"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c.as_str().map(str::to_string))
                .collect(),
        })
    }

    /// Version 1 of the wallet's configuration, signed with the owner's root key.
    fn first_approval(&self, wallet: &str, owner: &KeyPair) -> Result<Signed<Approval>> {
        Ok(Signed::sign(
            APPROVAL_DOMAIN,
            Approval {
                network: self.net.id.to_string(),
                wallet: wallet.to_string(),
                server: self.server.to_hex(),
                policy_id: self.policy_id.clone(),
                source_hash: self.source_hash.clone(),
                params: self.params.clone(),
                version: 1,
                paused: false,
                closed: false,
            },
            owner,
        )?)
    }
}

/// Where the owner puts the agent's share of a new Custody Z wallet.
#[derive(Clone, Debug)]
pub enum AgentShareTo {
    /// This key store (`shares/<address>.share`): the agent's key is local.
    Keystore,
    /// A new file, for an agent on another machine. The agent imports it together with the
    /// wallet's profile (`azc keys import-share`).
    File(PathBuf),
}

/// Creates `path`, which must not exist, readable and writable by its owner only where the
/// operating system allows it (mode 0600 on Unix; on Windows the directory's inherited ACL), and
/// writes `bytes`: the same permissions as the shares of the key store.
fn write_private_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Creates a Custody Z wallet for `agent` under `policy_id` and registers it with the owner's
/// approval. The owner derives the wallet's whole Orchard key from the root key, deals the
/// FROST 2-of-2 split, hands the agent its share (`share_to`), seals the server's share to the
/// host's server key and sends it with the activation. The owner keeps no share; the whole key
/// is derived again from the root key when the owner needs it. The birthday is the node's tip.
///
/// Returns the profile, the host's answer and where the agent's share was written.
#[allow(clippy::too_many_arguments)]
pub fn create_z_wallet(
    host: &HostClient,
    keys: &Keystore,
    chain: &dyn Chain,
    owner: &KeyPair,
    agent: PubKey,
    policy_id: &str,
    sets: &[String],
    index: u32,
    share_to: &AgentShareTo,
) -> Result<(ZProfile, Value, PathBuf)> {
    let terms = HostTerms::read(host, policy_id, sets)?;
    create_z_wallet_on(host, keys, chain, owner, agent, &terms, index, share_to)
}

/// [`create_z_wallet`] with the whole parameter object instead of `--set` overrides on the
/// policy's example parameters (the owner console's form), refused with [`PolicyChanged`] as
/// [`create_wallet_with_params`] is.
#[allow(clippy::too_many_arguments)]
pub fn create_z_wallet_with_params(
    host: &HostClient,
    keys: &Keystore,
    chain: &dyn Chain,
    owner: &KeyPair,
    agent: PubKey,
    chosen: ChosenPolicy,
    index: u32,
    share_to: &AgentShareTo,
) -> Result<(ZProfile, Value, PathBuf)> {
    let terms = HostTerms::read_with(host, chosen)?;
    create_z_wallet_on(host, keys, chain, owner, agent, &terms, index, share_to)
}

#[allow(clippy::too_many_arguments)]
fn create_z_wallet_on(
    host: &HostClient,
    keys: &Keystore,
    chain: &dyn Chain,
    owner: &KeyPair,
    agent: PubKey,
    terms: &HostTerms,
    index: u32,
    share_to: &AgentShareTo,
) -> Result<(ZProfile, Value, PathBuf)> {
    // On the testnet Orchard is exit-only: say so before anything else.
    profile::network_type(terms.net)?;
    if !terms.custodies.iter().any(|c| c == "z") {
        bail!(
            "the host serves only custodies {:?}: it takes no Custody Z wallet",
            terms.custodies
        );
    }
    let birthday = chain.tip_height()?;
    let (profile, _whole_key, split) =
        ZProfile::for_owner(terms.net, owner, agent, terms.server, index, birthday)?;
    // The address follows from the root key, the agent, the server and the index. A wallet the
    // host already serves keeps its shares: a second split would not match them.
    check_new_z_wallet(host.wallet(&profile.address), keys, &profile.address, index)?;
    let sealed = seal::seal(&terms.server, &profile.address, &split.server)?;
    let share_path = match share_to {
        AgentShareTo::Keystore => keys.save_share(&profile.address, &split.agent)?,
        AgentShareTo::File(path) => {
            write_private_new(path, key_package_to_hex(&split.agent)?.as_bytes())
                .with_context(|| format!("{} (a new file)", path.display()))?;
            path.clone()
        }
    };
    drop(split);
    let activated = (|| {
        let approval = terms.first_approval(&profile.address, owner)?;
        keys.save_profile(&profile)?;
        host.post(
            "/wallets",
            &Activate {
                profile: profile.clone().into(),
                approval,
                server_share: Some(sealed),
            },
        )
    })();
    match activated {
        Ok(v) => Ok((profile, v, share_path)),
        Err(e) => {
            // Nothing is served: the share and the profile written above are this call's own,
            // and a later attempt must not find them.
            let _ = std::fs::remove_file(&share_path);
            let _ = std::fs::remove_file(keys.profile_path(&profile.address));
            Err(e)
        }
    }
}

/// Whether a new Custody Z wallet may be created at `address`: only when the host answers that
/// it does not know the wallet (404 `unknown_wallet`) and the key store holds neither a share
/// nor a profile of it. Any other answer, an error of the host or of the connection included,
/// refuses: the existing shares of a wallet the host serves would no longer match.
pub fn check_new_z_wallet(
    lookup: Result<Value>,
    keys: &Keystore,
    address: &str,
    index: u32,
) -> Result<()> {
    match lookup {
        Ok(_) => {
            bail!("the host already serves wallet {address} (index {index}); pick another --index")
        }
        Err(e) if is_refusal(&e, 404, "unknown_wallet") => {}
        Err(e) => {
            return Err(e.context(format!(
                "cannot tell whether the host serves wallet {address}; nothing was created"
            )));
        }
    }
    if profile::share_path(&keys.dir, address).exists() {
        bail!(
            "the key store already holds a share of {address} ({}); it is never replaced: pick another --index",
            profile::share_path(&keys.dir, address).display()
        );
    }
    if keys.profile_path(address).exists() {
        bail!("the key store already holds the profile of {address}; pick another --index");
    }
    Ok(())
}

/// The address of the owner's wallet at `index` for `agent` and `server`, derived without
/// creating anything: a P2SH address (Custody T) or an Orchard-only unified address (Custody Z,
/// the address of [`ZProfile::for_owner`], which does not depend on the split or the birthday).
pub fn wallet_address(
    net: &Network,
    owner: &KeyPair,
    agent: PubKey,
    server: PubKey,
    index: u32,
    custody: Custody,
) -> Result<String> {
    match custody {
        Custody::T => Ok(WalletProfile::for_owner(net, owner, agent, server, index)?
            .0
            .address),
        Custody::Z => {
            profile::network_type(net)?;
            let key = allowit_zcash_shielded::keys::OwnerKey::derive(
                owner, net.id, &agent, &server, index,
            );
            let view = allowit_zcash_shielded::keys::WalletView::new(key.fvk().clone());
            Ok(profile::encode_orchard_ua(net, &view.address())?)
        }
    }
}

/// The agent takes its share of a Custody Z wallet into its key store, with the wallet's profile
/// (the owner's `wallets/<address>.json`): the profile must verify and the share must be the
/// agent's share of it (identifier 1, the group key, its verifying share).
pub fn import_share(keys: &Keystore, share_file: &Path, profile_file: &Path) -> Result<ZProfile> {
    let p: ZProfile = serde_json::from_slice(
        &std::fs::read(profile_file).with_context(|| profile_file.display().to_string())?,
    )
    .context("not a Custody Z profile")?;
    p.verify()?;
    let text =
        std::fs::read_to_string(share_file).with_context(|| share_file.display().to_string())?;
    let share = key_package_from_hex(text.trim())?;
    p.check_share(Signer::Agent, &share)?;
    // An import of the same share again changes nothing; another share is never taken.
    if profile::share_path(&keys.dir, &p.address).exists() {
        if keys.share(&p.address)? != share {
            bail!(
                "the key store holds another share of {}; it is never replaced",
                p.address
            );
        }
    } else {
        keys.save_share(&p.address, &share)?;
    }
    keys.save_profile(&p)?;
    Ok(p)
}

/// Signs and sends the next configuration version, changed by `change`. The current
/// configuration is the owner's to read: the owner signs in first.
pub fn change_config(
    host: &HostClient,
    keys: &Keystore,
    owner: &KeyPair,
    wallet: &str,
    change: impl FnOnce(&mut Approval) -> Result<()>,
) -> Result<Value> {
    let w = owner_session(host, keys, owner, Some(wallet))?.wallet(wallet)?;
    if w["view"] != "owner" {
        bail!("the host shows this owner only the public view of {wallet}");
    }
    let mut next: Approval = serde_json::from_value(w["config"].clone())?;
    next.version += 1;
    change(&mut next)?;
    normalize_destinations(&mut next.params);
    let signed = Signed::sign(APPROVAL_DOMAIN, next, owner)?;
    host.post(&format!("/wallets/{wallet}/config"), &signed)
}

/// The wallet's profile, verified: the local key store's copy, else (Custody T only) the host's.
/// The host's view of a Custody Z wallet leaves out the full viewing key, so the agent and the
/// owner use their own copies.
pub fn profile_of(host: &HostClient, keys: &Keystore, wallet: &str) -> Result<Profile> {
    let p = match keys.profile(wallet) {
        Some(p) => p,
        None => {
            let v = host.wallet(wallet)?["profile"].clone();
            if v["custody"] == "z" {
                bail!(
                    "the key store holds no profile of the Custody Z wallet {wallet}, and the host shows no viewing key; take the owner's profile with `azc keys import-share`"
                );
            }
            Profile::T(serde_json::from_value(v)?)
        }
    };
    p.verify()?;
    if p.address() != wallet {
        bail!("the profile names another wallet");
    }
    Ok(p)
}

/// The network a profile names.
pub fn network_of(p: &Profile) -> Result<&'static Network> {
    network::by_id(p.network_id()).ok_or_else(|| anyhow!("unknown network {}", p.network_id()))
}

/// An owner's withdrawal or sweep, sent to the node.
#[derive(Clone, Debug)]
pub struct Withdrawal {
    pub txid: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
}

/// Withdraws with the owner's key alone. Needs the node, not the host (the host only when the
/// key store holds no profile of a Custody T wallet).
///
/// - Custody T: through the owner branch of the script.
/// - Custody Z: the owner derives the wallet's whole Orchard key from the root key, scans the
///   chain with the viewing key and signs every spend alone; no share takes part.
pub fn withdraw(
    host: &HostClient,
    keys: &Keystore,
    chain: &ZebraRpc,
    owner: &KeyPair,
    wallet: &str,
    to: &str,
    take: Take,
) -> Result<Withdrawal> {
    let profile = profile_of(host, keys, wallet)?;
    if profile.owner() != owner.public() {
        bail!("this owner key does not own {wallet}");
    }
    let tip = chain.tip_height()?;
    match &profile {
        Profile::T(profile) => {
            let net = &profile.network()?.resolve(chain)?;
            let owner_wallet =
                owner.derive_wallet_key(net.id, &profile.agent, &profile.server, profile.index);
            let utxos = chain.utxos(wallet)?;
            let tx = owner::withdraw(net, profile, &owner_wallet, &utxos, to, take, tip)?;
            let txid = chain.send_raw(&tx.tx.to_hex())?;
            Ok(Withdrawal {
                txid,
                to: tx.to,
                amount: tx.amount,
                fee: tx.fee,
                change: tx.change,
            })
        }
        Profile::Z(profile) => {
            let net = profile.network()?;
            let whole = profile.owner_key(owner)?;
            let proving = proving_keys()?;
            let tx = on_big_stack(|| {
                allowit_zcash_shielded::owner::withdraw(
                    chain, net, profile, &whole, &proving, to, take, tip,
                )
            })?;
            Ok(Withdrawal {
                txid: tx.txid,
                to: tx.to,
                amount: tx.amount,
                fee: tx.fee,
                change: tx.change,
            })
        }
    }
}

/// Sweeps everything the wallet holds to `to`, as the stop of a wallet: `None` when it holds
/// nothing to sweep (no coin of a Custody T wallet, no confirmed note of a Custody Z wallet).
pub fn sweep(
    host: &HostClient,
    keys: &Keystore,
    chain: &ZebraRpc,
    owner: &KeyPair,
    wallet: &str,
    to: &str,
) -> Result<Option<Withdrawal>> {
    let profile = profile_of(host, keys, wallet)?;
    if profile.as_t().is_some() && chain.utxos(wallet)?.is_empty() {
        return Ok(None);
    }
    match withdraw(host, keys, chain, owner, wallet, to, Take::All) {
        Ok(w) => Ok(Some(w)),
        Err(e)
            if profile.as_z().is_some()
                && matches!(
                    e.downcast_ref::<allowit_zcash::Error>(),
                    Some(allowit_zcash::Error::InsufficientFunds { available: 0, .. })
                ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Answers a held question of a request.
pub fn answer(
    host: &HostClient,
    keys: &Keystore,
    owner: &KeyPair,
    request_id: &str,
    allow: bool,
) -> Result<Value> {
    let held = owner_session(host, keys, owner, None)?.get("/held")?;
    let h = held
        .as_array()
        .and_then(|l| {
            l.iter()
                .find(|h| h["request_id"] == request_id && h["answered"].is_null())
        })
        .ok_or_else(|| anyhow!("no open question for request {request_id}"))?;
    let a = Signed::sign(
        ANSWER_DOMAIN,
        Answer {
            wallet: h["wallet"].as_str().unwrap_or_default().to_string(),
            request_id: request_id.to_string(),
            question: h["question"].as_str().unwrap_or_default().to_string(),
            subject: h["subject"].as_str().unwrap_or_default().to_string(),
            allow,
        },
        owner,
    )?;
    host.post("/answers", &a)
}

/// Funds an address from a P2PKH key: on Regtest the local faucet, whose coinbase outputs are
/// used once mature; on the testnet the faucet key the owner funded, whose confirmed outputs
/// are used. The transaction commits to the node's branch there.
pub fn fund(
    chain: &ZebraRpc,
    net: &Network,
    from: &KeyPair,
    to: &str,
    amount: u64,
) -> Result<String> {
    let net = &net.resolve(chain)?;
    let tip = chain.tip_height()?;
    let utxos = chain.utxos(&p2pkh(net, &from.public()))?;
    let utxos = if net.mines { mature(utxos, tip) } else { utxos };
    let tx = owner::pay_from_p2pkh(net, from, &utxos, to, amount, tip)?;
    Ok(chain.send_raw(&tx.tx.to_hex())?)
}

/// Funds a Custody Z wallet (an Orchard-only unified address) with one note of `amount` from a
/// P2PKH key, in the two steps of spike S2: the key pays a fresh transparent key (this mines that
/// block), then that coin is shielded to the wallet. The shielding transaction is sent, not
/// mined.
pub fn fund_shielded(
    chain: &ZebraRpc,
    net: &Network,
    from: &KeyPair,
    to: &str,
    amount: u64,
) -> Result<Funding> {
    let proving = proving_keys()?;
    Ok(on_big_stack(|| {
        fund::fund_from_p2pkh(chain, net, from, &proving, to, amount)
    })?)
}

// ----- agent -----

/// The agent's request with its own copy of the intent.
pub struct AgentRequest {
    pub request_id: String,
    pub wallet: String,
    pub to: String,
    pub amount: u64,
    pub args: Map<String, Value>,
    pub ttl_seconds: u64,
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

pub fn new_request_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// What happened to an agent's request.
#[derive(Debug)]
pub enum PayOutcome {
    /// Both signed; the host sent it. Holds the host's operation view.
    Sent {
        txid: String,
        op: Value,
    },
    Held {
        question: String,
        subject: String,
        score: u32,
    },
    Denied {
        code: String,
        message: String,
    },
}

/// Asks the host, checks the preparation against the agent's own intent and wallet, signs it and
/// returns it to the host for co-signing. The agent reads the tip from the node itself, so the
/// host cannot make it sign bytes that stay valid longer than one payment window.
pub fn pay(
    host: &HostClient,
    keys: &Keystore,
    chain: &dyn Chain,
    agent: &KeyPair,
    r: &AgentRequest,
) -> Result<PayOutcome> {
    // The agent's calls about its request carry its proof.
    let host = &host.as_agent(agent);
    let profile = profile_of(host, keys, &r.wallet)?;
    if profile.agent() != agent.public() {
        bail!("this agent key is not the agent of {}", r.wallet);
    }
    let net = network_of(&profile)?;
    let req = PayRequest {
        request_id: r.request_id.clone(),
        wallet: r.wallet.clone(),
        op: "transfer".into(),
        to: r.to.clone(),
        amount: r.amount,
        expires_at: now() + r.ttl_seconds,
        args: r.args.clone(),
    };
    // The agent's own intent, not the host's copy of it.
    let intent = PaymentIntent::transfer(r.request_id.clone(), r.to.clone(), r.amount);
    let prepared: Prepared = match ask(host, agent, &req)? {
        PayResponse::Prepared { prepared, .. } => prepared,
        PayResponse::PreparedZ {
            prepared, session, ..
        } => {
            let z = profile.as_z().ok_or_else(|| {
                anyhow!("the host prepared a Custody Z payment for a Custody T wallet")
            })?;
            return pay_z(
                host, keys, chain, agent, z, &req, &intent, *prepared, session,
            );
        }
        PayResponse::Held {
            question,
            subject,
            score,
            ..
        } => {
            return Ok(PayOutcome::Held {
                question,
                subject,
                score,
            });
        }
        PayResponse::Denied { code, message, .. } => {
            return Ok(PayOutcome::Denied { code, message });
        }
    };
    let profile = profile
        .as_t()
        .ok_or_else(|| anyhow!("the host prepared a Custody T payment for a Custody Z wallet"))?;
    // The agent reads the branch from its own node, as it reads the tip.
    let net = &net.resolve(chain)?;
    let tip = chain.tip_height()?;
    payment::check_prepared(net, profile, &intent, &prepared, tip)
        .context("the host's preparation does not match the request")?;
    let signatures = payment::sign(profile, &prepared, agent)?;
    let op = host.post_as_agent(
        &format!("/requests/{}/sign", r.request_id),
        &r.request_id,
        &AgentSignatures { signatures },
    )?;
    Ok(PayOutcome::Sent {
        txid: prepared.txid(),
        op,
    })
}

/// Signs a request with the agent's key and sends it to the host.
fn ask(host: &HostClient, agent: &KeyPair, req: &PayRequest) -> Result<PayResponse> {
    let signed = Signed::sign(REQUEST_DOMAIN, req.clone(), agent)?;
    Ok(serde_json::from_value(host.post("/requests", &signed)?)?)
}

/// Whether an error is the host's refusal with this status and code.
pub fn is_refusal(e: &anyhow::Error, status: u16, code: &str) -> bool {
    e.downcast_ref::<HostRefusal>()
        .is_some_and(|r| r.status == status && r.code == code)
}

/// The agent's half of a Custody Z payment: it checks the proved PCZT against its own profile,
/// its own intent and the tip it reads from the node itself, runs both FROST rounds with fresh
/// nonces (drawn and dropped inside `agent_sign`, never stored) and returns its commitments and
/// signature shares.
fn agent_shares(
    keys: &Keystore,
    chain: &dyn Chain,
    profile: &ZProfile,
    intent: &PaymentIntent,
    prepared: &ZPrepared,
    session: &ZSession,
) -> Result<AgentShares> {
    let net = profile.network()?;
    let share = keys.share(&profile.address)?;
    let tip = chain.tip_height()?;
    on_big_stack(|| -> Result<AgentShares> {
        check_prepared_z(net, profile, intent, prepared, tip)
            .context("the host's preparation does not match the request")?;
        Ok(agent_sign(profile, &share, prepared, session)?)
    })
}

/// Signs a prepared Custody Z payment and posts the shares to `/requests/{id}/frost`. A host
/// that lost its round-1 nonces (a restart) answers `409 signing_session_lost`: the agent then
/// repeats its request once, which opens a new session over the same PCZT, and signs again. Any
/// other refusal of `/frost` ends the attempt: the host consumed its session.
///
/// One request, one transaction: before its shares leave, the agent records the txid in its key
/// store (`signed/`), and it signs no other txid for that request id, in this run or any later
/// one. A host that answers a repeat with another PCZT is refused.
#[allow(clippy::too_many_arguments)]
fn pay_z(
    host: &HostClient,
    keys: &Keystore,
    chain: &dyn Chain,
    agent: &KeyPair,
    profile: &ZProfile,
    req: &PayRequest,
    intent: &PaymentIntent,
    mut prepared: ZPrepared,
    mut session: ZSession,
) -> Result<PayOutcome> {
    let path = format!("/requests/{}/frost", req.request_id);
    let mut repeated = false;
    loop {
        keys.check_signing(&req.request_id, &prepared.txid)?;
        let shares = agent_shares(keys, chain, profile, intent, &prepared, &session)?;
        keys.record_signing(&req.request_id, &prepared.txid)?;
        match host.post_as_agent(&path, &req.request_id, &shares) {
            Ok(op) => {
                return Ok(PayOutcome::Sent {
                    txid: prepared.txid,
                    op,
                });
            }
            Err(e) if !repeated && is_refusal(&e, 409, "signing_session_lost") => {
                repeated = true;
                match ask(host, agent, req)? {
                    PayResponse::PreparedZ {
                        prepared: p,
                        session: s,
                        ..
                    } => {
                        prepared = *p;
                        session = s;
                    }
                    PayResponse::Prepared { .. } => {
                        bail!("the host prepared a Custody T payment for a Custody Z wallet")
                    }
                    PayResponse::Held {
                        question,
                        subject,
                        score,
                        ..
                    } => {
                        return Ok(PayOutcome::Held {
                            question,
                            subject,
                            score,
                        });
                    }
                    PayResponse::Denied { code, message, .. } => {
                        return Ok(PayOutcome::Denied { code, message });
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// What the agent asks of a swap.
pub struct SwapRequest {
    pub request_id: String,
    pub wallet: String,
    /// ZEC in, zatoshi.
    pub amount: u64,
    /// A 1Click asset id, such as `nep141:usdc-sol`.
    pub asset_out: String,
    /// The least output the agent accepts, base units of `asset_out`.
    pub min_out: u128,
    /// The recipient on the output chain.
    pub recipient: String,
    pub ttl_seconds: u64,
}

/// Confirmations the agent assumes a venue waits for, when it checks the quote's deadline against
/// the deposit's expiry (1Click does not document it; the host assumes the same).
pub const SWAP_CONFIRMATIONS: u32 = 3;
/// Seconds the agent keeps free before a quote's deadline.
pub const SWAP_DEADLINE_MARGIN: u64 = 600;

/// The agent's swap: asks the host (which fetches the quote itself), checks the quote against its
/// own request and the deposit against the quote — exactly `amount` to the quote's deposit
/// address, change to the wallet, the ZIP 317 fee, an expiry within the payment window that the
/// quote's deadline still covers — then signs.
pub fn swap(
    host: &HostClient,
    keys: &Keystore,
    chain: &dyn Chain,
    agent: &KeyPair,
    r: &SwapRequest,
) -> Result<PayOutcome> {
    let host = &host.as_agent(agent);
    let profile = profile_of(host, keys, &r.wallet)?;
    if profile.agent() != agent.public() {
        bail!("this agent key is not the agent of {}", r.wallet);
    }
    let net = network_of(&profile)?;
    let mut args = Map::new();
    args.insert("asset_out".into(), json!(r.asset_out));
    args.insert("min_out".into(), json!(r.min_out.to_string()));
    args.insert("recipient".into(), json!(r.recipient));
    let req = PayRequest {
        request_id: r.request_id.clone(),
        wallet: r.wallet.clone(),
        op: "swap".into(),
        to: String::new(),
        amount: r.amount,
        expires_at: now() + r.ttl_seconds,
        args,
    };
    // A Custody Z wallet does not swap: the request still goes to the host, whose policy server
    // answers it (`operation_not_supported`).
    let (prepared, quote) = match ask(host, agent, &req)? {
        PayResponse::Prepared {
            prepared,
            swap: Some(q),
            ..
        } => (prepared, q),
        PayResponse::Prepared { swap: None, .. } => {
            bail!("the host prepared a swap without its quote")
        }
        PayResponse::PreparedZ { .. } => {
            bail!("the host prepared a Custody Z payment; a Custody Z wallet does not swap")
        }
        PayResponse::Held {
            question,
            subject,
            score,
            ..
        } => {
            return Ok(PayOutcome::Held {
                question,
                subject,
                score,
            });
        }
        PayResponse::Denied { code, message, .. } => {
            return Ok(PayOutcome::Denied { code, message });
        }
    };
    let f = allowit_zcash_host::swap::agent_check(
        net,
        &quote,
        &r.wallet,
        r.amount,
        &r.asset_out,
        &r.recipient,
        r.min_out,
    )
    .map_err(|e| anyhow!("the host's quote does not match the request: {e}"))?;
    let intent = PaymentIntent {
        request_id: r.request_id.clone(),
        to: f.deposit_address.clone(),
        amount: r.amount,
        bind: false,
    };
    let profile = profile
        .as_t()
        .ok_or_else(|| anyhow!("the host prepared a swap deposit for a Custody Z wallet"))?;
    let net = &net.resolve(chain)?;
    let tip = chain.tip_height()?;
    payment::check_prepared(net, profile, &intent, &prepared, tip)
        .context("the host's deposit does not match the quote")?;
    let blocks = prepared.tx.expiry_height.saturating_sub(tip) + net.lapse_margin;
    let lead = allowit_zcash_host::swap::lead_seconds(
        net,
        blocks,
        SWAP_CONFIRMATIONS,
        SWAP_DEADLINE_MARGIN,
    );
    if f.deadline < now() + lead {
        bail!(
            "the quote's deadline {} leaves less than {lead} s for a deposit that may be mined {blocks} blocks from now",
            f.deadline
        );
    }
    let signatures = payment::sign(profile, &prepared, agent)?;
    let op = host.post_as_agent(
        &format!("/requests/{}/sign", r.request_id),
        &r.request_id,
        &AgentSignatures { signatures },
    )?;
    Ok(PayOutcome::Sent {
        txid: prepared.txid(),
        op,
    })
}

/// Statuses after which a request changes no more by itself.
pub const FINAL_STATUSES: [&str; 7] = [
    "settled",
    "lapsed",
    "denied",
    "swap_settled",
    "refunded",
    "stuck",
    "breached",
];

/// Waits until the host reports the request in a final status: settled or lapsed, and for a swap
/// swap_settled, refunded, stuck or breached. On Regtest, `mine` mines a block per round and asks
/// the host to reconcile (a read reconciles with the ledger only, never with the venue).
///
/// `host` must read the whole operation: a client of the agent ([`HostClient::as_agent`]) or of
/// the wallet's owner (a session). Anyone else sees the status and the txid only.
pub fn wait_final(
    host: &HostClient,
    request_id: &str,
    mine: Option<&ZebraRpc>,
    rounds: u32,
) -> Result<Value> {
    for _ in 0..rounds {
        if let Some(c) = mine {
            c.generate(1)?;
            host.post("/reconcile", &json!({}))?;
        }
        let v = host.operation(request_id)?;
        if v.get("summary").is_none() {
            bail!(
                "the host shows only the status of request {request_id}: read it as its agent or owner"
            );
        }
        let s = v["summary"]["status"].as_str().unwrap_or_default();
        if FINAL_STATUSES.contains(&s) {
            return Ok(v);
        }
        std::thread::sleep(Duration::from_millis(if mine.is_some() {
            300
        } else {
            2_000
        }));
    }
    bail!("request {request_id} is not final yet")
}

/// Which of the seller's addresses a paid call pays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayTo {
    /// The shielded pay-to when the seller offers one and the wallet is Custody Z; otherwise the
    /// transparent one.
    Auto,
    /// The seller's shielded pay-to; refused when the seller offers none or the wallet is
    /// Custody T.
    Shielded,
    /// The seller's transparent pay-to, with the `OP_RETURN` binding.
    Transparent,
}

/// The result of a paid HTTP call.
pub struct CallResult {
    pub challenge: allowit_zcash_seller::PaymentRequired,
    /// The seller's address the call paid (or would have paid).
    pub pay_to: String,
    /// Whether that is the seller's shielded address.
    pub shielded: bool,
    pub outcome: PayOutcome,
    pub delivery: Option<allowit_zcash_seller::Delivery>,
    pub signature_ok: Option<bool>,
}

/// Calls a 402 resource: reads the challenge, pays it through the wallet if the price is within
/// `max_price`, presents the payment and checks the seller's signature on the delivery. A Custody Z
/// wallet pays the seller's shielded address when the seller offers one ([`PayTo::Auto`]).
#[allow(clippy::too_many_arguments)]
pub fn call(
    host: &HostClient,
    keys: &Keystore,
    chain: &ZebraRpc,
    agent: &KeyPair,
    wallet: &str,
    url: &str,
    max_price: u64,
    mine: bool,
) -> Result<CallResult> {
    call_with(
        host,
        keys,
        chain,
        agent,
        wallet,
        url,
        max_price,
        mine,
        PayTo::Auto,
    )
}

/// The address a call pays and whether it is the shielded one: the seller's shielded pay-to,
/// when `pay_to` and the wallet's custody choose it and the seller offers it with the memo
/// binding; else its transparent pay-to with the `OP_RETURN` binding.
pub fn choose_pay_to(
    challenge: &allowit_zcash_seller::PaymentRequired,
    custody_z: bool,
    pay_to: PayTo,
) -> Result<(String, bool)> {
    let shielded = match (pay_to, challenge.pay_to_shielded.as_deref()) {
        (PayTo::Transparent, _) => None,
        (PayTo::Shielded, None) => bail!("the seller offers no shielded address"),
        (PayTo::Shielded, Some(_)) if !custody_z => {
            bail!("a Custody T wallet pays transparent addresses only")
        }
        (PayTo::Shielded, Some(z)) => Some(z),
        (PayTo::Auto, Some(z)) if custody_z => Some(z),
        (PayTo::Auto, _) => None,
    };
    match shielded {
        Some(z) => {
            if challenge.binding_shielded.as_deref() != Some(allowit_zcash_seller::SHIELDED_BINDING)
            {
                bail!(
                    "unsupported shielded binding {:?}",
                    challenge.binding_shielded
                );
            }
            Ok((z.to_string(), true))
        }
        None => {
            if challenge.binding != allowit_zcash_seller::BINDING {
                bail!("unsupported binding {}", challenge.binding);
            }
            Ok((challenge.pay_to.clone(), false))
        }
    }
}

/// [`call`] with the choice of the seller's address.
#[allow(clippy::too_many_arguments)]
pub fn call_with(
    host: &HostClient,
    keys: &Keystore,
    chain: &ZebraRpc,
    agent: &KeyPair,
    wallet: &str,
    url: &str,
    max_price: u64,
    mine: bool,
    pay_to: PayTo,
) -> Result<CallResult> {
    let mine = mine.then_some(chain);
    let http = http();
    let custody_z = profile_of(&host.as_agent(agent), keys, wallet)?.custody() == Custody::Z;
    let mut resp = http.get(url).call().with_context(|| url.to_string())?;
    if resp.status() != 402 {
        bail!("{url} answered {} instead of 402", resp.status());
    }
    let challenge: allowit_zcash_seller::PaymentRequired = resp.body_mut().read_json()?;
    let (to, shielded) = choose_pay_to(&challenge, custody_z, pay_to)?;
    if challenge.amount_zat > max_price {
        bail!(
            "price {} exceeds --max-price {}",
            units::format_zec(challenge.amount_zat),
            units::format_zec(max_price)
        );
    }
    let mut args = Map::new();
    args.insert("offer".into(), json!(url));
    let outcome = pay(
        host,
        keys,
        chain,
        agent,
        &AgentRequest {
            request_id: challenge.request_id.clone(),
            wallet: wallet.to_string(),
            to: to.clone(),
            amount: challenge.amount_zat,
            args,
            ttl_seconds: 600,
        },
    )?;
    let PayOutcome::Sent { txid, .. } = &outcome else {
        return Ok(CallResult {
            challenge,
            pay_to: to,
            shielded,
            outcome,
            delivery: None,
            signature_ok: None,
        });
    };
    let proof = serde_json::to_string(&allowit_zcash_seller::PaymentProof {
        challenge_id: challenge.challenge_id.clone(),
        txid: txid.clone(),
    })?;
    let seller_base = url.split("/reports/").next().unwrap_or(url);
    let mut last = String::new();
    for round in 0..30 {
        let mut r = http.get(url).header("X-Payment", &proof).call()?;
        let status = r.status().as_u16();
        if status == 200 {
            let d: allowit_zcash_seller::Delivery = r.body_mut().read_json()?;
            let key: Value = http
                .get(format!("{seller_base}/seller-key"))
                .call()?
                .body_mut()
                .read_json()?;
            let ok = allowit_zcash_seller::verify_delivery(
                key["public_key"].as_str().unwrap_or_default(),
                &d,
                &challenge.nonce,
            );
            return Ok(CallResult {
                challenge,
                pay_to: to,
                shielded,
                outcome,
                delivery: Some(d),
                signature_ok: Some(ok),
            });
        }
        last = format!(
            "{status} {}",
            r.body_mut().read_to_string().unwrap_or_default()
        );
        if status != 402 {
            break;
        }
        // Not visible to the seller yet: let the host resend, and on Regtest mine.
        if let Some(c) = mine
            && round % 2 == 1
        {
            c.generate(1)?;
        }
        std::thread::sleep(Duration::from_millis(700));
    }
    bail!("the seller did not deliver: {last}")
}

/// Whether a txid is known to the node.
pub fn tx_status(chain: &ZebraRpc, txid: &str) -> Result<TxStatus> {
    Ok(chain.tx_status(txid)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The agent and the host count a swap deposit's lead alike, at the spacing of the network
    /// resolved at the node's branch: on the testnet under NU6 (75 s) the static entry's 25 s
    /// would give a third of it.
    #[test]
    fn the_agent_and_the_host_count_the_swap_lead_alike() {
        use allowit_zcash::network::{NU6_BRANCH_ID, NU8_BRANCH_ID, TESTNET, known_branch};
        let cfg = allowit_zcash_host::EngineConfig::for_network(&TESTNET);
        assert_eq!(cfg.swap_confirmations, SWAP_CONFIRMATIONS);
        assert_eq!(cfg.swap_deadline_margin, SWAP_DEADLINE_MARGIN);
        for id in [NU6_BRANCH_ID, NU8_BRANCH_ID] {
            let net = TESTNET.at_branch(known_branch(id).unwrap());
            let blocks = net.payment_expiry_delta + net.lapse_margin;
            let agent = allowit_zcash_host::swap::lead_seconds(
                &net,
                blocks,
                SWAP_CONFIRMATIONS,
                SWAP_DEADLINE_MARGIN,
            );
            assert_eq!(cfg.swap_lead_seconds(&net, blocks), agent);
            assert_eq!(
                agent,
                u64::from(blocks + 3) * u64::from(net.block_seconds) + 600
            );
        }
        let nu6 = TESTNET.at_branch(known_branch(NU6_BRANCH_ID).unwrap());
        // 20 + 2 blocks and 3 confirmations at 75 s, not at the static 25 s.
        assert_eq!(cfg.swap_lead_seconds(&nu6, 22), 25 * 75 + 600);
    }

    fn payment_required(shielded: Option<&str>) -> allowit_zcash_seller::PaymentRequired {
        allowit_zcash_seller::PaymentRequired {
            x402_version: 1,
            scheme: allowit_zcash_seller::SCHEME.into(),
            network: "zcash:regtest".into(),
            challenge_id: "c".into(),
            pay_to: "tmSeller".into(),
            amount_zat: 1,
            expires_at: 1,
            zip321: String::new(),
            nonce: String::new(),
            request_id: "c".into(),
            binding: allowit_zcash_seller::BINDING.into(),
            pay_to_shielded: shielded.map(str::to_string),
            binding_shielded: shielded.map(|_| allowit_zcash_seller::SHIELDED_BINDING.into()),
        }
    }

    #[test]
    fn a_custody_z_call_prefers_the_sellers_shielded_address() {
        let both = payment_required(Some("uregtest1seller"));
        let t_only = payment_required(None);
        fn pick(
            c: &allowit_zcash_seller::PaymentRequired,
            z: bool,
            p: PayTo,
        ) -> std::result::Result<(String, bool), String> {
            choose_pay_to(c, z, p).map_err(|e| e.to_string())
        }
        assert_eq!(
            pick(&both, true, PayTo::Auto),
            Ok(("uregtest1seller".into(), true))
        );
        assert_eq!(
            pick(&both, false, PayTo::Auto),
            Ok(("tmSeller".into(), false))
        );
        assert_eq!(
            pick(&t_only, true, PayTo::Auto),
            Ok(("tmSeller".into(), false))
        );
        assert_eq!(
            pick(&both, true, PayTo::Transparent),
            Ok(("tmSeller".into(), false))
        );
        assert_eq!(
            pick(&both, true, PayTo::Shielded),
            Ok(("uregtest1seller".into(), true))
        );
        assert!(pick(&t_only, true, PayTo::Shielded).is_err());
        assert!(pick(&both, false, PayTo::Shielded).is_err());
        // A binding the agent does not know is refused, on either address.
        let mut odd = payment_required(Some("uregtest1seller"));
        odd.binding_shielded = Some("memo:something-else".into());
        assert!(pick(&odd, true, PayTo::Auto).is_err());
        assert_eq!(
            pick(&odd, true, PayTo::Transparent),
            Ok(("tmSeller".into(), false))
        );
        odd.binding = "op_return:other".into();
        assert!(pick(&odd, true, PayTo::Transparent).is_err());
    }

    #[test]
    fn the_owner_lists_unified_addresses_in_canonical_form() {
        let (z, _, _) = ZProfile::for_owner(
            &allowit_zcash::network::REGTEST,
            &KeyPair::generate(),
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
            1,
        )
        .unwrap();
        let upper = z.address.to_uppercase();
        let mut params = Map::new();
        apply_sets(
            &mut params,
            &[
                format!("destinations=[\"{upper}\",\"tmVendor\"]"),
                format!("evidence_sellers={upper}"),
                "topic=vault".into(),
            ],
        )
        .unwrap();
        assert_eq!(params["destinations"], json!([z.address, "tmVendor"]));
        assert_eq!(params["evidence_sellers"], json!(z.address));
        assert_eq!(params["topic"], json!("vault"));
        // A list written without inner quotes is read and normalized the same way.
        apply_sets(&mut params, &[format!("destinations=[{upper}, tmVendor]")]).unwrap();
        assert_eq!(params["destinations"], json!([z.address, "tmVendor"]));
    }

    fn challenge(host: &str, owner: PubKey) -> SignIn {
        SignIn {
            host: host.into(),
            owner,
            nonce: "ab".repeat(32),
            issued_at: 100,
            expires_at: 400,
        }
    }

    #[test]
    fn a_challenge_for_another_server_key_is_refused() {
        let owner = KeyPair::generate().public();
        let pinned = KeyPair::generate().public().to_hex();
        let other = KeyPair::generate().public().to_hex();
        assert!(
            check_challenge(
                &challenge(&pinned, owner),
                &owner,
                std::slice::from_ref(&pinned)
            )
            .is_ok()
        );
        let e = check_challenge(
            &challenge(&other, owner),
            &owner,
            std::slice::from_ref(&pinned),
        )
        .unwrap_err();
        assert!(e.to_string().contains("not the pinned"), "{e}");
        assert!(check_challenge(&challenge(&pinned, owner), &owner, &[]).is_err());
        let stranger = KeyPair::generate().public();
        assert!(
            check_challenge(
                &challenge(&pinned, stranger),
                &owner,
                std::slice::from_ref(&pinned)
            )
            .is_err()
        );
        let mut long = challenge(&pinned, owner);
        long.expires_at = long.issued_at + 3_601;
        assert!(check_challenge(&long, &owner, &[pinned]).is_err());
    }

    #[test]
    fn the_pinned_server_key_comes_from_the_wallet_then_the_owner() {
        let dir = std::env::temp_dir().join(format!("azc-pin-{}", new_request_id()));
        let keys = Keystore::new(&dir);
        let net = &network::REGTEST;
        let owner = KeyPair::generate();
        let agent = KeyPair::generate().public();
        let (s1, s2) = (KeyPair::generate().public(), KeyPair::generate().public());
        assert!(pinned_servers(&keys, &owner.public(), net.id, None).is_empty());
        let (p1, _) = WalletProfile::for_owner(net, &owner, agent, s1, 0).unwrap();
        let (p2, _) = WalletProfile::for_owner(net, &owner, agent, s2, 1).unwrap();
        let (theirs, _) = WalletProfile::for_owner(
            net,
            &KeyPair::generate(),
            agent,
            KeyPair::generate().public(),
            0,
        )
        .unwrap();
        for p in [&p1, &p2, &theirs] {
            keys.save_profile(p).unwrap();
        }
        assert_eq!(
            pinned_servers(&keys, &owner.public(), net.id, Some(&p1.address)),
            vec![s1.to_hex()]
        );
        let mut all = vec![s1.to_hex(), s2.to_hex()];
        all.sort();
        assert_eq!(pinned_servers(&keys, &owner.public(), net.id, None), all);
        assert_eq!(
            pinned_servers(&keys, &owner.public(), net.id, Some("t2unknown")),
            all
        );
        assert!(pinned_servers(&keys, &owner.public(), "zcash:other", None).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_key_store_keeps_custody_z_profiles_and_the_agents_share() {
        let dir = std::env::temp_dir().join(format!("azc-zstore-{}", new_request_id()));
        let owner_store = Keystore::new(dir.join("owner"));
        let agent_store = Keystore::new(dir.join("agent"));
        let net = &network::REGTEST;
        let owner = KeyPair::generate();
        let agent = KeyPair::generate().public();
        let (s1, s2) = (KeyPair::generate().public(), KeyPair::generate().public());
        let (t, _) = WalletProfile::for_owner(net, &owner, agent, s1, 0).unwrap();
        let (z, _, split) = ZProfile::for_owner(net, &owner, agent, s2, 1, 120).unwrap();
        owner_store.save_profile(&t).unwrap();
        owner_store.save_profile(&z).unwrap();
        assert_eq!(owner_store.profile(&t.address), Some(Profile::T(t.clone())));
        assert_eq!(owner_store.profile(&z.address), Some(Profile::Z(z.clone())));
        assert_eq!(owner_store.profiles().len(), 2);
        let mut both = vec![s1.to_hex(), s2.to_hex()];
        both.sort();
        assert_eq!(
            pinned_servers(&owner_store, &owner.public(), net.id, None),
            both
        );
        assert_eq!(
            pinned_servers(&owner_store, &owner.public(), net.id, Some(&z.address)),
            vec![s2.to_hex()]
        );

        // The owner hands the agent its share and the profile; the agent imports them.
        let share_file = dir.join("agent.share");
        std::fs::write(&share_file, key_package_to_hex(&split.agent).unwrap()).unwrap();
        let profile_file = dir
            .join("owner/wallets")
            .join(format!("{}.json", z.address));
        assert_eq!(
            import_share(&agent_store, &share_file, &profile_file).unwrap(),
            z
        );
        assert_eq!(agent_store.share(&z.address).unwrap(), split.agent);
        assert!(
            agent_store
                .dir
                .join("shares")
                .join(format!("{}.share", z.address))
                .is_file()
        );
        // The server's share is not the agent's.
        std::fs::write(&share_file, key_package_to_hex(&split.server).unwrap()).unwrap();
        assert!(import_share(&agent_store, &share_file, &profile_file).is_err());
        assert!(agent_store.share("uregtest1unknown").is_err());
        // The same share imported again changes nothing; another one is never taken.
        std::fs::write(&share_file, key_package_to_hex(&split.agent).unwrap()).unwrap();
        import_share(&agent_store, &share_file, &profile_file).unwrap();
        let (_, _, other) = ZProfile::for_owner(net, &owner, agent, s2, 1, 120).unwrap();
        assert!(agent_store.save_share(&z.address, &other.agent).is_err());
        assert_eq!(agent_store.share(&z.address).unwrap(), split.agent);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_handover_share_is_a_new_private_file() {
        let dir = std::env::temp_dir().join(format!("azc-handover-{}", new_request_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.share");
        write_private_new(&path, b"one").unwrap();
        let e = write_private_new(&path, b"two").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_wallet_address_is_derived_as_the_profile_derives_it() {
        let net = &network::REGTEST;
        let owner = KeyPair::generate();
        let (agent, server) = (KeyPair::generate().public(), KeyPair::generate().public());
        for index in [0, 3] {
            let (t, _) = WalletProfile::for_owner(net, &owner, agent, server, index).unwrap();
            assert_eq!(
                wallet_address(net, &owner, agent, server, index, Custody::T).unwrap(),
                t.address
            );
            let (z, _, _) = ZProfile::for_owner(net, &owner, agent, server, index, 7).unwrap();
            assert_eq!(
                wallet_address(net, &owner, agent, server, index, Custody::Z).unwrap(),
                z.address
            );
        }
        assert!(wallet_address(&network::TESTNET, &owner, agent, server, 0, Custody::Z).is_err());
    }

    #[test]
    fn the_agent_signs_one_transaction_per_request_across_runs() {
        let dir = std::env::temp_dir().join(format!("azc-signed-{}", new_request_id()));
        let keys = Keystore::new(&dir);
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        // A seller's challenge id may hold any character: it does not name the file.
        let id = "challenge/../x y";
        assert_eq!(keys.signed_txid(id).unwrap(), None);
        keys.check_signing(id, &a).unwrap();
        keys.record_signing(id, &a).unwrap();
        // The same transaction again (a repeat after a lost session) is fine.
        keys.check_signing(id, &a).unwrap();
        keys.record_signing(id, &a).unwrap();
        // Another transaction for the same request is refused, by this key store and by a later
        // run that opens it again.
        let e = keys.check_signing(id, &b).unwrap_err();
        assert!(e.to_string().contains("signs no other transaction"), "{e}");
        assert!(keys.record_signing(id, &b).is_err());
        let later = Keystore::new(&dir);
        assert_eq!(later.signed_txid(id).unwrap(), Some(a.clone()));
        assert!(later.check_signing(id, &b).is_err());
        // Another request is free.
        later.record_signing("another", &b).unwrap();
        assert_eq!(
            std::fs::read_dir(dir.join("signed")).unwrap().count(),
            2,
            "one record per request, none named after the request id"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_new_custody_z_wallet_needs_the_hosts_404_and_an_empty_slot() {
        let dir = std::env::temp_dir().join(format!("azc-newz-{}", new_request_id()));
        let keys = Keystore::new(&dir);
        let net = &network::REGTEST;
        let owner = KeyPair::generate();
        let (z, _, split) = ZProfile::for_owner(
            net,
            &owner,
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
            120,
        )
        .unwrap();
        let refusal = |status: u16, code: &str| -> Result<Value> {
            Err(HostRefusal {
                status,
                code: code.into(),
                message: String::new(),
            }
            .into())
        };
        check_new_z_wallet(refusal(404, "unknown_wallet"), &keys, &z.address, 0).unwrap();
        // The host serves it, cannot say, or is not reached: refused.
        let e = check_new_z_wallet(Ok(json!({})), &keys, &z.address, 0).unwrap_err();
        assert!(e.to_string().contains("already serves"), "{e}");
        for lookup in [
            refusal(503, "chain_unavailable"),
            refusal(500, "store_error"),
            refusal(404, "not_found"),
            Err(anyhow!("connection refused")),
        ] {
            let e = check_new_z_wallet(lookup, &keys, &z.address, 0).unwrap_err();
            assert!(e.to_string().contains("cannot tell"), "{e}");
        }
        // A live share or profile of the address in the key store is never replaced.
        keys.save_share(&z.address, &split.agent).unwrap();
        let e =
            check_new_z_wallet(refusal(404, "unknown_wallet"), &keys, &z.address, 0).unwrap_err();
        assert!(e.to_string().contains("never replaced"), "{e}");
        std::fs::remove_dir_all(dir.join("shares")).unwrap();
        keys.save_profile(&z).unwrap();
        let e =
            check_new_z_wallet(refusal(404, "unknown_wallet"), &keys, &z.address, 0).unwrap_err();
        assert!(e.to_string().contains("profile"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
