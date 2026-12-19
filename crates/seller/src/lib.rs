//! Test seller for the Allowit Zcash model: sells reports for ZEC on a local regtest network through an
//! HTTP 402 flow ("zcash-transparent-settled": the buyer settles first, the seller verifies the settled
//! transaction by id and delivers once per challenge). Every challenge is paid to the seller's one stable
//! address; the payment is bound to its challenge by an `OP_RETURN "AZC1" || SHA256(request_id)` output.
//!
//! With `--shielded` (task Z11.9) the seller also has an Orchard key and offers its Orchard-only unified
//! address as `pay_to_shielded`. A shielded payment is one Orchard output to that address whose encrypted
//! memo carries the binding (`0xFF || "AZC1" || SHA256(request_id)`, ZIP 302 arbitrary data); the seller
//! fetches the raw transaction by id and reads its outputs with its incoming viewing key. Nothing about the
//! payment is public: not the seller, not the amount, not the binding.

pub mod address;
pub mod catalog;
pub mod rpc;
pub mod state;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use secp256k1::{Message, PublicKey, SecretKey, ecdsa};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use allowit_zcash_shielded::{memo_binds, scan};
use orchard::keys::{FullViewingKey, IncomingViewingKey, Scope, SpendingKey};

use crate::address::Network;
use crate::catalog::{Report, SELLER_NAME};
use crate::rpc::{NodeRpc, format_zat_as_zec, parse_verbose_tx};
use crate::state::{Challenge, Redemption, Store};

/// Header that carries the payment proof.
pub const PAYMENT_HEADER: &str = "x-payment";
/// Scheme name in the 402 body.
pub const SCHEME: &str = "zcash-transparent-settled";
/// Signature algorithm of deliveries, as reported by `/seller-key`.
pub const SIGNATURE_ALGORITHM: &str = "secp256k1-ecdsa-sha256-compact";
/// How a payment is bound to its challenge, as stated in the 402 body.
pub const BINDING: &str = "op_return:AZC1||sha256(request_id)";
/// Tag at the start of the binding data.
pub const BINDING_TAG: &[u8; 4] = b"AZC1";
/// How a shielded payment is bound to its challenge, as stated in the 402 body: the memo of the Orchard
/// output to `pay_to_shielded` is ZIP 302 arbitrary data (`0xFF`) followed by `"AZC1" || SHA256(request_id)`
/// (the bytes of the transparent binding's data), zero-padded to 512 bytes.
pub const SHIELDED_BINDING: &str = "memo:0xFF||AZC1||sha256(request_id)";

/// The binding output script for a request id: `OP_RETURN <push 36> "AZC1" || SHA256(request_id)`,
/// i.e. hex `6a24415a4331` followed by the SHA-256 of the request id's UTF-8 bytes.
pub fn binding_script(request_id: &str) -> Vec<u8> {
    binding_script_from_digest(&Sha256::digest(request_id.as_bytes()).into())
}

/// [`binding_script`] from an already computed SHA-256 digest.
pub fn binding_script_from_digest(digest: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(38);
    s.extend_from_slice(&[0x6a, 0x24]);
    s.extend_from_slice(BINDING_TAG);
    s.extend_from_slice(digest);
    s
}

/// Seller settings.
#[derive(Debug, Clone)]
pub struct Config {
    pub network: Network,
    /// 0 accepts a transaction that is still in the mempool.
    pub min_confirmations: u64,
    /// Base URL used to build absolute report URLs, without a trailing slash.
    pub public_url: String,
    /// Lifetime of a challenge in seconds.
    pub challenge_ttl_secs: u64,
    /// Grace after `expires_at` during which a payment is still accepted.
    pub expiry_grace_secs: u64,
    /// Also take shielded payments to an Orchard address (regtest only).
    pub shielded: bool,
}

impl Config {
    pub fn new(network: Network, min_confirmations: u64, public_url: &str) -> Self {
        Self {
            network,
            min_confirmations,
            public_url: public_url.trim_end_matches('/').to_string(),
            challenge_ttl_secs: 600,
            expiry_grace_secs: 3600,
            shielded: false,
        }
    }

    /// The same settings, also taking shielded payments.
    pub fn with_shielded(mut self) -> Self {
        self.shielded = true;
        self
    }
}

/// Source of the current unix time. `Manual` is for tests.
#[derive(Debug, Clone)]
pub enum Clock {
    System,
    Manual(Arc<AtomicU64>),
}

impl Clock {
    pub fn now(&self) -> u64 {
        match self {
            Clock::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            Clock::Manual(t) => t.load(Ordering::SeqCst),
        }
    }
}

/// Shared state of the service.
pub struct AppState<R> {
    pub config: Config,
    pub rpc: R,
    pub store: Mutex<Store>,
    /// Signs deliveries.
    seller_key: SecretKey,
    /// The one stable payment address (P2PKH of the payment key) and its script.
    pay_to: String,
    pay_to_script: Vec<u8>,
    /// The shielded pay-to and the key that reads payments to it, with `--shielded`.
    shielded: Option<ShieldedPayTo>,
    pub clock: Clock,
}

/// The seller's Orchard address and its incoming viewing key.
struct ShieldedPayTo {
    /// Orchard-only unified address (`uregtest1…`) of the key's external address at index 0.
    address: String,
    ivk: IncomingViewingKey,
}

/// Loads the Orchard spending key in `slot`, or creates one when the slot is empty. Returns whether it was
/// created.
fn load_or_create_orchard_key(slot: &mut String) -> anyhow::Result<(SpendingKey, bool)> {
    if slot.is_empty() {
        loop {
            let bytes: [u8; 32] = rand::random();
            if let Some(sk) = Option::<SpendingKey>::from(SpendingKey::from_bytes(bytes)) {
                *slot = hex::encode(bytes);
                return Ok((sk, true));
            }
        }
    }
    let bytes: [u8; 32] = hex::decode(&*slot)
        .context("orchard key hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("orchard key is not 32 bytes"))?;
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(bytes))
        .ok_or_else(|| anyhow::anyhow!("orchard key is not a spending key"))?;
    Ok((sk, false))
}

/// Loads the key in `slot`, or creates it when the slot is empty. Returns whether it was created.
fn load_or_create_key(slot: &mut String, what: &str) -> anyhow::Result<(SecretKey, bool)> {
    if slot.is_empty() {
        let sk = address::random_secret_key();
        *slot = hex::encode(sk.to_secret_bytes());
        return Ok((sk, true));
    }
    let bytes: [u8; 32] = hex::decode(&*slot)
        .with_context(|| format!("{what} hex"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{what} is not 32 bytes"))?;
    Ok((
        SecretKey::from_secret_bytes(bytes).with_context(|| what.to_string())?,
        false,
    ))
}

impl<R: NodeRpc> AppState<R> {
    /// Builds the state. On first start it creates and persists two long-lived keys: the signing key and
    /// the payment key (separate keys, so the signing key never controls funds).
    pub fn new(config: Config, rpc: R, mut store: Store, clock: Clock) -> anyhow::Result<Self> {
        let (seller_key, new_sig) =
            load_or_create_key(&mut store.state.seller_secret_hex, "seller key")?;
        let (payment_key, new_pay) =
            load_or_create_key(&mut store.state.payment_secret_hex, "payment key")?;
        let mut new_orchard = false;
        let shielded = if config.shielded {
            if config.network != Network::Regtest {
                anyhow::bail!("a shielded pay-to is served on regtest only");
            }
            let (sk, created) = load_or_create_orchard_key(&mut store.state.orchard_secret_hex)?;
            new_orchard = created;
            let fvk = FullViewingKey::from(&sk);
            Some(ShieldedPayTo {
                address: allowit_zcash_shielded::profile::encode_orchard_ua(
                    &allowit_zcash::network::REGTEST,
                    &fvk.address_at(0u32, Scope::External),
                )?,
                ivk: fvk.to_ivk(Scope::External),
            })
        } else {
            None
        };
        if new_sig || new_pay || new_orchard {
            store.save().context("saving new seller keys")?;
        }
        let payment_pub = PublicKey::from_secret_key(&payment_key);
        let pay_to = address::p2pkh_address(config.network, &payment_pub);
        let pay_to_script = address::p2pkh_script(&address::hash160(&payment_pub.serialize()));
        Ok(Self {
            config,
            rpc,
            store: Mutex::new(store),
            seller_key,
            pay_to,
            pay_to_script,
            shielded,
            clock,
        })
    }

    /// Compressed public key of the seller's signing key, hex.
    pub fn seller_pubkey_hex(&self) -> String {
        hex::encode(PublicKey::from_secret_key(&self.seller_key).serialize())
    }

    /// The seller's stable payment address.
    pub fn pay_to(&self) -> &str {
        &self.pay_to
    }

    /// The seller's stable shielded payment address (an Orchard-only unified address), with `--shielded`.
    pub fn pay_to_shielded(&self) -> Option<&str> {
        self.shielded.as_ref().map(|s| s.address.as_str())
    }
}

/// The HTTP routes.
pub fn router<R: NodeRpc>(state: Arc<AppState<R>>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/catalog", get(catalog_handler::<R>))
        .route("/seller-key", get(seller_key::<R>))
        .route("/reports/{id}", get(report::<R>))
        .with_state(state)
}

/// Error answer: `{"error": code, "message": text}`.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({"error": self.code, "message": self.message})),
        )
            .into_response()
    }
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({"ok": true}))
}

/// One entry of `GET /catalog`.
#[derive(Debug, Serialize, Deserialize)]
pub struct Offer {
    pub id: String,
    pub title: String,
    pub description: String,
    pub price_zat: u64,
    pub seller: String,
    /// The seller's stable payment address, for allow-lists.
    pub pay_to: String,
    /// The seller's stable shielded payment address, for allow-lists, when it takes shielded payments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_to_shielded: Option<String>,
    pub url: String,
}

async fn catalog_handler<R: NodeRpc>(State(st): State<Arc<AppState<R>>>) -> Json<Vec<Offer>> {
    Json(
        catalog::CATALOG
            .iter()
            .map(|r| Offer {
                id: r.id.to_string(),
                title: r.title.to_string(),
                description: r.description.to_string(),
                price_zat: r.price_zat,
                seller: SELLER_NAME.to_string(),
                pay_to: st.pay_to.clone(),
                pay_to_shielded: st.pay_to_shielded().map(str::to_string),
                url: format!("{}/reports/{}", st.config.public_url, r.id),
            })
            .collect(),
    )
}

async fn seller_key<R: NodeRpc>(State(st): State<Arc<AppState<R>>>) -> Json<serde_json::Value> {
    let mut v = json!({
        "seller": SELLER_NAME,
        "public_key": st.seller_pubkey_hex(),
        "algorithm": SIGNATURE_ALGORITHM,
        "pay_to": st.pay_to,
    });
    if let Some(z) = st.pay_to_shielded() {
        v["pay_to_shielded"] = json!(z);
    }
    Json(v)
}

/// Body of the 402 answer to an unpaid request.
#[derive(Debug, Serialize, Deserialize)]
pub struct PaymentRequired {
    #[serde(rename = "x402Version")]
    pub x402_version: u32,
    pub scheme: String,
    pub network: String,
    pub challenge_id: String,
    pub pay_to: String,
    pub amount_zat: u64,
    pub expires_at: u64,
    pub zip321: String,
    pub nonce: String,
    /// Equal to `challenge_id`; the payment carries `OP_RETURN "AZC1" || SHA256(request_id)`.
    pub request_id: String,
    /// Always [`BINDING`].
    pub binding: String,
    /// The seller's shielded payment address, when it takes shielded payments: the challenge may be paid
    /// there instead of `pay_to`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_to_shielded: Option<String>,
    /// [`SHIELDED_BINDING`] when `pay_to_shielded` is offered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_shielded: Option<String>,
}

/// Value of the `X-Payment` header.
#[derive(Debug, Serialize, Deserialize)]
pub struct PaymentProof {
    pub challenge_id: String,
    pub txid: String,
}

/// Body of the 200 answer: the delivered report.
#[derive(Debug, Serialize, Deserialize)]
pub struct Delivery {
    pub report_id: String,
    pub title: String,
    pub body: String,
    pub challenge_id: String,
    pub txid: String,
    pub delivered_at: u64,
    pub signature: String,
}

async fn report<R: NodeRpc>(
    State(st): State<Arc<AppState<R>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let report = catalog::find(&id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "unknown_report",
            format!("no report {id:?}"),
        )
    })?;
    match headers.get(PAYMENT_HEADER) {
        None => issue_challenge(&st, report).await,
        Some(v) => {
            let proof = parse_proof(v.as_bytes())?;
            redeem(&st, report, proof).await
        }
    }
}

fn parse_proof(raw: &[u8]) -> Result<PaymentProof, ApiError> {
    let bad = |m: String| ApiError::new(StatusCode::BAD_REQUEST, "malformed_payment", m);
    let mut p: PaymentProof = serde_json::from_slice(raw)
        .map_err(|e| bad(format!("X-Payment is not the expected JSON: {e}")))?;
    p.challenge_id = p.challenge_id.to_ascii_lowercase();
    p.txid = p.txid.to_ascii_lowercase();
    if !is_hex_of_len(&p.challenge_id, 32) {
        return Err(bad("challenge_id must be 32 hex digits".into()));
    }
    if !is_hex_of_len(&p.txid, 64) {
        return Err(bad("txid must be 64 hex digits".into()));
    }
    Ok(p)
}

fn is_hex_of_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn issue_challenge<R: NodeRpc>(
    st: &AppState<R>,
    report: &Report,
) -> Result<Response, ApiError> {
    let now = st.clock.now();
    let pay_to = st.pay_to.clone();
    let challenge = Challenge {
        challenge_id: hex::encode(rand::random::<[u8; 16]>()),
        report_id: report.id.to_string(),
        pay_to: pay_to.clone(),
        amount_zat: report.price_zat,
        nonce: hex::encode(rand::random::<[u8; 32]>()),
        created_at: now,
        expires_at: now + st.config.challenge_ttl_secs,
        redeemed: None,
    };
    let body = PaymentRequired {
        x402_version: 1,
        scheme: SCHEME.to_string(),
        network: st.config.network.caip_like().to_string(),
        challenge_id: challenge.challenge_id.clone(),
        pay_to: pay_to.clone(),
        amount_zat: report.price_zat,
        expires_at: challenge.expires_at,
        zip321: zip321_uri(&pay_to, report.price_zat, report.title),
        nonce: challenge.nonce.clone(),
        request_id: challenge.challenge_id.clone(),
        binding: BINDING.to_string(),
        pay_to_shielded: st.pay_to_shielded().map(str::to_string),
        binding_shielded: st.shielded.as_ref().map(|_| SHIELDED_BINDING.to_string()),
    };
    {
        let mut store = st.store.lock().await;
        store
            .state
            .challenges
            .insert(challenge.challenge_id.clone(), challenge);
        store.save().map_err(internal)?;
    }
    tracing::info!(report = report.id, challenge = %body.challenge_id, pay_to = %pay_to, amount_zat = report.price_zat, "challenge issued");
    Ok((StatusCode::PAYMENT_REQUIRED, Json(body)).into_response())
}

async fn redeem<R: NodeRpc>(
    st: &AppState<R>,
    report: &Report,
    proof: PaymentProof,
) -> Result<Response, ApiError> {
    // The lock is held across the node calls so that one challenge cannot be redeemed twice concurrently.
    let mut store = st.store.lock().await;
    let challenge = store
        .state
        .challenges
        .get(&proof.challenge_id)
        .cloned()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_challenge",
                format!("no challenge {}", proof.challenge_id),
            )
        })?;
    if challenge.report_id != report.id {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "wrong_report",
            format!("challenge is for report {:?}", challenge.report_id),
        ));
    }
    if challenge.redeemed.is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "already_redeemed",
            "this challenge has already paid for a delivery",
        ));
    }
    if let Some(other) = store.state.challenges.values().find(|c| {
        c.redeemed
            .as_ref()
            .is_some_and(|r| r.txid.eq_ignore_ascii_case(&proof.txid))
    }) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "already_redeemed",
            format!(
                "transaction already paid for challenge {}",
                other.challenge_id
            ),
        ));
    }
    let now = st.clock.now();
    if now > challenge.expires_at + st.config.expiry_grace_secs {
        return Err(ApiError::new(
            StatusCode::GONE,
            "expired",
            format!("challenge expired at {}", challenge.expires_at),
        ));
    }

    let raw = st
        .rpc
        .get_raw_transaction_verbose(&proof.txid)
        .await
        .map_err(node_error)?
        .ok_or_else(|| {
            payment_error(
                "payment_not_found",
                "the node does not know this transaction",
            )
        })?;
    let tx = parse_verbose_tx(&raw).map_err(node_error)?;
    if let Some(t) = &tx.txid
        && !t.eq_ignore_ascii_case(&proof.txid)
    {
        return Err(node_error(anyhow::anyhow!(
            "node returned transaction {t} for {}",
            proof.txid
        )));
    }
    let paid_t = tx.paid_to(&st.pay_to, &st.pay_to_script);
    let paid = match &st.shielded {
        // No transparent output to the seller: a shielded payment, if the seller takes them.
        Some(z) if paid_t == 0 => shielded_payment(z, &raw, &proof.txid, &challenge).await?,
        _ => {
            if paid_t == 0 {
                return Err(payment_error(
                    "payment_not_found",
                    format!("transaction has no output to {}", st.pay_to),
                ));
            }
            if !tx.has_script(&binding_script(&challenge.challenge_id)) {
                return Err(payment_error(
                    "payment_not_bound",
                    format!(
                        "transaction has no output OP_RETURN \"AZC1\" || SHA256({:?})",
                        challenge.challenge_id
                    ),
                ));
            }
            paid_t
        }
    };
    if paid < challenge.amount_zat as i64 {
        return Err(payment_error(
            "underpaid",
            format!("paid {paid} zatoshi, required {}", challenge.amount_zat),
        ));
    }
    if st.config.min_confirmations > 0 {
        let tip = if tx.confirmations.is_none() && tx.height.is_some() {
            Some(st.rpc.get_block_count().await.map_err(node_error)?)
        } else {
            None
        };
        let conf = tx.confirmations_at(tip);
        if conf < st.config.min_confirmations {
            return Err(payment_error(
                "unconfirmed",
                format!(
                    "{conf} confirmations, required {}",
                    st.config.min_confirmations
                ),
            ));
        }
    }

    let delivered_at = st.clock.now();
    if let Some(c) = store.state.challenges.get_mut(&proof.challenge_id) {
        c.redeemed = Some(Redemption {
            txid: proof.txid.clone(),
            paid_zat: paid,
            delivered_at,
        });
    }
    if let Err(e) = store.save() {
        if let Some(c) = store.state.challenges.get_mut(&proof.challenge_id) {
            c.redeemed = None;
        }
        return Err(internal(e));
    }
    drop(store);

    let signature = sign_delivery(
        &st.seller_key,
        report.id,
        report.body,
        &challenge.challenge_id,
        &challenge.nonce,
        &proof.txid,
    );
    tracing::info!(report = report.id, challenge = %challenge.challenge_id, txid = %proof.txid, paid_zat = paid, "report delivered");
    Ok((
        StatusCode::OK,
        Json(Delivery {
            report_id: report.id.to_string(),
            title: report.title.to_string(),
            body: report.body.to_string(),
            challenge_id: challenge.challenge_id,
            txid: proof.txid,
            delivered_at,
            signature,
        }),
    )
        .into_response())
}

/// What a shielded payment pays the seller for `challenge`: the raw bytes of the transaction (the node's
/// verbose answer carries them as `hex`) are parsed and every Orchard output is trial-decrypted with the
/// seller's incoming viewing key. The outputs to the seller whose memo carries the challenge's binding count;
/// none to the seller is `payment_not_found`, none bound is `payment_not_bound`.
async fn shielded_payment(
    z: &ShieldedPayTo,
    raw: &serde_json::Value,
    txid: &str,
    challenge: &Challenge,
) -> Result<i64, ApiError> {
    let hex = raw
        .get("hex")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            node_error(anyhow::anyhow!(
                "the node gave no raw bytes of transaction {txid}"
            ))
        })?;
    let bytes =
        hex::decode(hex).map_err(|e| node_error(anyhow::anyhow!("raw transaction: {e}")))?;
    let ivk = z.ivk.clone();
    // Parsing and trial decryption: off the async workers, on a large stack (unoptimized Orchard code).
    let read = tokio::task::spawn_blocking(move || {
        allowit_zcash_shielded::try_on_big_stack(|| scan::decrypt_tx(&bytes, &ivk))
    })
    .await
    .map_err(|e| internal(anyhow::anyhow!("decryption task: {e}")))?
    .map_err(|panic| internal(anyhow::anyhow!("decryption: {panic}")))?
    .map_err(|e| {
        payment_error(
            "payment_not_found",
            format!("not a transaction the seller can read: {e:#}"),
        )
    })?;
    if !read.txid.eq_ignore_ascii_case(txid) {
        return Err(node_error(anyhow::anyhow!(
            "node returned the bytes of transaction {} for {txid}",
            read.txid
        )));
    }
    if read.received.is_empty() {
        return Err(payment_error(
            "payment_not_found",
            format!(
                "transaction has no output to {} or {}",
                challenge.pay_to, z.address
            ),
        ));
    }
    let bound: Vec<_> = read
        .received
        .iter()
        .filter(|r| memo_binds(&r.memo, &challenge.challenge_id))
        .collect();
    if bound.is_empty() {
        return Err(payment_error(
            "payment_not_bound",
            format!(
                "no Orchard output to {} carries the memo 0xFF || \"AZC1\" || SHA256({:?})",
                z.address, challenge.challenge_id
            ),
        ));
    }
    Ok(bound.iter().map(|r| r.value as i64).sum())
}

fn payment_error(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::PAYMENT_REQUIRED, code, message)
}

fn node_error(e: anyhow::Error) -> ApiError {
    tracing::warn!("node error: {e:#}");
    ApiError::new(StatusCode::BAD_GATEWAY, "node_error", format!("{e:#}"))
}

fn internal(e: anyhow::Error) -> ApiError {
    tracing::error!("internal error: {e:#}");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        format!("{e:#}"),
    )
}

/// ZIP 321 URI: `zcash:<addr>?amount=<ZEC>&label=<percent-encoded label>`.
pub fn zip321_uri(addr: &str, amount_zat: u64, label: &str) -> String {
    format!(
        "zcash:{addr}?amount={}&label={}",
        format_zat_as_zec(amount_zat),
        percent_encode(label)
    )
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Canonical JSON signed by the seller: keys sorted, no whitespace.
pub fn delivery_message(
    report_id: &str,
    body: &str,
    challenge_id: &str,
    nonce: &str,
    txid: &str,
) -> String {
    let m: BTreeMap<&str, &str> = BTreeMap::from([
        ("body", body),
        ("challenge_id", challenge_id),
        ("nonce", nonce),
        ("report_id", report_id),
        ("txid", txid),
    ]);
    serde_json::to_string(&m).expect("map of strings serializes")
}

/// Hex compact (r || s) ECDSA signature over SHA256 of [`delivery_message`].
pub fn sign_delivery(
    sk: &SecretKey,
    report_id: &str,
    body: &str,
    challenge_id: &str,
    nonce: &str,
    txid: &str,
) -> String {
    let digest: [u8; 32] =
        Sha256::digest(delivery_message(report_id, body, challenge_id, nonce, txid)).into();
    hex::encode(ecdsa::sign(Message::from_digest(digest), sk).serialize_compact())
}

/// Checks a delivery signature against the seller's public key (hex, compressed).
pub fn verify_delivery(pubkey_hex: &str, d: &Delivery, nonce: &str) -> bool {
    let Ok(pk_bytes) = hex::decode(pubkey_hex) else {
        return false;
    };
    let Ok(pk) = PublicKey::from_slice(&pk_bytes) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(&d.signature) else {
        return false;
    };
    let Ok(sig) = ecdsa::Signature::from_compact(&sig_bytes) else {
        return false;
    };
    let digest: [u8; 32] = Sha256::digest(delivery_message(
        &d.report_id,
        &d.body,
        &d.challenge_id,
        nonce,
        &d.txid,
    ))
    .into();
    ecdsa::verify(&sig, Message::from_digest(digest), &pk).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip321_shape() {
        assert_eq!(
            zip321_uri("tmABC", 250_000, "Risk report on vault X, Q4"),
            "zcash:tmABC?amount=0.0025&label=Risk%20report%20on%20vault%20X%2C%20Q4"
        );
    }

    #[test]
    fn binding_script_shape() {
        let s = binding_script("00112233445566778899aabbccddeeff");
        assert_eq!(s.len(), 38);
        let h = hex::encode(&s);
        assert!(h.starts_with("6a24415a4331"), "{h}");
        assert_eq!(
            &h[12..],
            hex::encode(Sha256::digest(b"00112233445566778899aabbccddeeff"))
        );
    }

    #[test]
    fn canonical_message_is_sorted_and_compact() {
        assert_eq!(
            delivery_message("r", "b\n\"q\"", "c", "n", "t"),
            r#"{"body":"b\n\"q\"","challenge_id":"c","nonce":"n","report_id":"r","txid":"t"}"#
        );
    }

    #[test]
    fn proof_parsing() {
        let ok = format!(
            r#"{{"challenge_id":"{}","txid":"{}"}}"#,
            "AB".repeat(16),
            "cd".repeat(32)
        );
        let p = parse_proof(ok.as_bytes()).unwrap();
        assert_eq!(p.challenge_id, "ab".repeat(16));
        assert!(parse_proof(b"not json").is_err());
        assert!(parse_proof(br#"{"challenge_id":"ab","txid":"cd"}"#).is_err());
    }
}
