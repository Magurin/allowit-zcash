//! The owner console: a local page that reads the host and signs with the owner's local key.
//!
//! The page talks to this process only. Reads pass through to the host's read-only endpoints;
//! owner actions are signed here, with the key the console was started with. The key never
//! leaves this process: the host receives signed approvals and answers, the node receives signed
//! withdrawals.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, ZebraRpc},
    keys::{KeyPair, PubKey},
    network::{self, Network},
    owner::Take,
    units,
};
use allowit_zcash_shielded::profile::{self as zprofile, Custody, Profile};
use anyhow::{Context, Result, anyhow};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use crate::drafts::{self, Draft, DraftStore, draft_from_text};
use crate::gemini;
use crate::signin::{self, SignIn, SignInError};
use crate::{
    AgentShareTo, ChosenPolicy, HostClient, HostRefusal, Keystore, PolicyChanged, answer,
    change_config, create_wallet_with_params, create_z_wallet_with_params, fund, fund_shielded,
    is_refusal, network_of, owner_session, p2pkh, profile_of, sweep, wallet_address, withdraw,
    zip321,
};

const PAGE: &str = include_str!("../console/index.html");

/// The landing page, after the Allowit website: its calls to action open the console at `/app`.
const LANDING: &str = include_str!("../console/landing.html");

/// The page carries its script and style inline; it loads only its fonts from the console.
const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; \
frame-ancestors 'none'";

/// The fonts of the Allowit app, under the SIL Open Font License 1.1 (the licence files are beside
/// them in `console/fonts/`): Manrope for text, IBM Plex Mono for values, Instrument Serif italic.
const FONTS: [(&str, &[u8]); 3] = [
    (
        "manrope.woff2",
        include_bytes!("../console/fonts/manrope-latin-wght-normal.woff2"),
    ),
    (
        "ibm-plex-mono.woff2",
        include_bytes!("../console/fonts/ibm-plex-mono-latin-400-normal.woff2"),
    ),
    (
        "instrument-serif-italic.woff2",
        include_bytes!("../console/fonts/instrument-serif-latin-400-italic.woff2"),
    ),
];

/// A font does not change while the console runs; a browser keeps it for a day.
const FONT_CACHE: &str = "public, max-age=86400";

/// An error answer of the console: `{ "error": code, "message": msg }` with an HTTP status.
#[derive(Clone, Debug)]
pub struct ConsoleError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl ConsoleError {
    fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ConsoleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status, self.message)
    }
}

impl std::error::Error for ConsoleError {}

impl IntoResponse for ConsoleError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            status,
            Json(json!({ "error": self.code, "message": self.message })),
        )
            .into_response()
    }
}

/// Maps an error of the library to the console's answer: the host's own status and code for a
/// refusal of the host, 400 for an invalid input, 503 when the node does not answer.
fn classify(e: anyhow::Error) -> ConsoleError {
    if let Some(c) = e.downcast_ref::<ConsoleError>() {
        return c.clone();
    }
    if let Some(r) = e.downcast_ref::<HostRefusal>() {
        return ConsoleError::new(r.status, &r.code, r.message.clone());
    }
    if e.downcast_ref::<drafts::Unavailable>().is_some() {
        return ConsoleError::new(503, "drafts_unavailable", format!("{e:#}"));
    }
    if let Some(p) = e.downcast_ref::<PolicyChanged>() {
        return ConsoleError::new(409, "policy_changed", p.to_string());
    }
    if let Some(z) = e.downcast_ref::<allowit_zcash::Error>() {
        let status = if matches!(z, allowit_zcash::Error::Rpc(_)) {
            503
        } else {
            400
        };
        return ConsoleError::new(status, z.code(), format!("{e:#}"));
    }
    if e.downcast_ref::<ureq::Error>().is_some() {
        return ConsoleError::new(502, "host_unreachable", format!("{e:#}"));
    }
    ConsoleError::new(500, "console_error", format!("{e:#}"))
}

fn refuse(status: u16, code: &str, message: impl Into<String>) -> anyhow::Error {
    ConsoleError::new(status, code, message).into()
}

/// Which `Host` and `Origin` values the console accepts: its own loopback address only.
#[derive(Clone, Debug)]
struct Guard {
    hosts: Vec<String>,
    origins: Vec<String>,
}

impl Guard {
    fn for_addr(addr: SocketAddr) -> Self {
        // `SocketAddr` prints `127.0.0.1:8403` or `[::1]:8403`, as a browser sends it.
        let hosts = vec![addr.to_string(), format!("localhost:{}", addr.port())];
        let origins = hosts.iter().map(|h| format!("http://{h}")).collect();
        Self { hosts, origins }
    }

    /// Refuses a request whose `Host` is not the console's own address (a page on another name
    /// that resolves to this machine), and an owner request that is not JSON or that comes from
    /// another page. A cross-site page cannot send `Content-Type: application/json` without a
    /// preflight, which the console never grants.
    fn check(&self, method: &Method, headers: &HeaderMap) -> Result<(), ConsoleError> {
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_ascii_lowercase);
        if !host.is_some_and(|h| self.hosts.contains(&h)) {
            return Err(ConsoleError::new(
                403,
                "bad_host",
                format!("the console answers on {} only", self.hosts.join(" or ")),
            ));
        }
        if method == Method::GET || method == Method::HEAD {
            return Ok(());
        }
        let json = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Err(ConsoleError::new(
                415,
                "json_only",
                "an owner request carries Content-Type: application/json",
            ));
        }
        if let Some(o) = headers.get(header::ORIGIN) {
            let o = o.to_str().ok().map(str::to_ascii_lowercase);
            if !o.is_some_and(|o| self.origins.contains(&o)) {
                return Err(ConsoleError::new(
                    403,
                    "cross_origin",
                    "owner requests come from the console's own page only",
                ));
            }
        }
        Ok(())
    }
}

/// Whether the console passes a read through to the host. `pq` is the host path with its query:
/// `/info`, `/health`, `/held` (optionally `?wallet=`), `/wallets`, `/wallets/{address}`,
/// `/requests/{id}` and `/requests/{id}/chain-view`. Nothing else, so that no write endpoint of
/// the host is reachable.
fn proxy_allowed(pq: &str) -> bool {
    let (path, query) = match pq.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (pq, None),
    };
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let segs: Vec<&str> = rest.split('/').collect();
    let path_ok = match segs.as_slice() {
        ["info"] | ["health"] | ["held"] | ["wallets"] => true,
        ["wallets", id] | ["requests", id] | ["requests", id, "chain-view"] => segment_ok(id),
        _ => false,
    };
    let query_ok = match query {
        None => true,
        Some(q) => {
            segs.as_slice() == ["held"]
                && q.split('&')
                    .all(|kv| matches!(kv.split_once('='), Some(("wallet", v)) if segment_ok(v)))
        }
    };
    path_ok && query_ok
}

/// One path segment as `encodeURIComponent` writes it: unreserved characters and `%XX` escapes,
/// never `.` or `..`.
fn segment_ok(s: &str) -> bool {
    if s.is_empty() || s.len() > 400 || s == "." || s == ".." {
        return false;
    }
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len()
                    || !(b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit())
                {
                    return false;
                }
                i += 3;
            }
            c if c.is_ascii_alphanumeric() || b"-._~!'()*".contains(&c) => i += 1,
            _ => return false,
        }
    }
    true
}

/// A wallet address as the host names it: a base58 string.
fn check_wallet(addr: &str) -> Result<(), ConsoleError> {
    if addr.is_empty() || addr.len() > 128 || !addr.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(ConsoleError::new(400, "bad_wallet", "not a wallet address"));
    }
    Ok(())
}

/// The first loopback address of `addrs`; the console never listens beyond this machine.
fn pick_loopback(addrs: impl IntoIterator<Item = SocketAddr>) -> Result<SocketAddr> {
    addrs
        .into_iter()
        .find(|a| a.ip().is_loopback())
        .ok_or_else(|| {
            anyhow!("the console listens on a loopback address only, such as 127.0.0.1:8403")
        })
}

struct App {
    host: HostClient,
    keys: Keystore,
    rpc: String,
    owner: KeyPair,
    guard: Guard,
    /// Owner actions run one at a time, so two clicks do not race for the same version.
    owner_lock: Mutex<()>,
    /// The host client with the owner's session, made at the first owner-only read.
    session: Mutex<Option<HostClient>>,
    /// The owner's policy drafts, kept in `drafts.json` in the key store.
    drafts: Mutex<DraftStore>,
    /// The service sign-in: challenges and the sessions of owners who signed one with their
    /// own wallet.
    signin: Mutex<SignIn>,
    /// The model that drafts the policy from the owner's words (Gemini), when the environment
    /// names a key.
    model: Option<Arc<dyn gemini::Model>>,
}

/// An owner-only read of the host (`/held`, `/wallets`, `/wallets/{address}`, `/requests/{id}`,
/// `/requests/{id}/chain-view`):
/// signs the owner in once, against the server key pinned in the local key store
/// (`owner_session`), and again when the host has ended the session (it keeps sessions in
/// memory, so a restart ends them).
fn owner_get(app: &App, path: &str) -> Result<Value> {
    let mut session = app.session.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(client) = session.as_ref() {
        match client.get(path) {
            Err(e)
                if e.downcast_ref::<HostRefusal>()
                    .is_some_and(|r| r.status == 401) => {}
            other => return other,
        }
    }
    let client = owner_session(&app.host, &app.keys, &app.owner, None)?;
    let v = client.get(path);
    *session = Some(client);
    v
}

/// Whether a proxied read needs the owner's session on the host: the questions, the list of
/// wallets, a wallet's whole view (without a session the host shows its public view) and a
/// request's whole operation (without a session or the agent's proof the host shows its status
/// and txid only).
fn owner_only(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or_default();
    p == "/held" || p == "/wallets" || p.starts_with("/wallets/") || p.starts_with("/requests/")
}

type Shared = Arc<App>;

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T, ConsoleError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ConsoleError::new(500, "join_error", e.to_string()))?
        .map_err(classify)
}

async fn owner_action<T: Send + 'static>(
    app: &Shared,
    f: impl FnOnce(&App) -> Result<T> + Send + 'static,
) -> Result<T, ConsoleError> {
    let app = app.clone();
    blocking(move || {
        let _one = app
            .owner_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        f(&app)
    })
    .await
}

fn body<T: DeserializeOwned>(b: &Bytes) -> Result<T, ConsoleError> {
    let b: &[u8] = if b.is_empty() { b"{}" } else { b };
    serde_json::from_slice(b).map_err(|e| ConsoleError::new(400, "bad_body", e.to_string()))
}

/// The host's whole view of a wallet this owner owns, read with the owner's session.
fn owned_view(app: &App, wallet: &str) -> Result<Value> {
    let w = owner_get(app, &format!("/wallets/{wallet}"))?;
    if w["profile"]["owner"].as_str() != Some(app.owner.public().to_hex().as_str())
        || w["view"] != "owner"
    {
        return Err(refuse(
            403,
            "not_owner",
            "this console's owner key does not own this wallet",
        ));
    }
    Ok(w)
}

/// The wallet's profile from the local key store, or from the host when the store has none (a
/// Custody T wallet only: the host shows no viewing key of a Custody Z wallet). A withdrawal
/// needs the host only for a profile that is not stored locally.
fn owned_profile(app: &App, wallet: &str) -> Result<Profile> {
    let p = profile_of(&app.host, &app.keys, wallet)?;
    if p.owner() != app.owner.public() {
        return Err(refuse(
            403,
            "not_owner",
            "this console's owner key does not own this wallet",
        ));
    }
    Ok(p)
}

fn router(app: Shared) -> Router {
    Router::new()
        .route("/", get(landing))
        .route("/app", get(page))
        .route("/fonts/{name}", get(font))
        .route("/api/{*path}", get(proxy))
        .route("/owner", get(owner_info))
        .route(
            "/owner/signin/challenge",
            post(signin_challenge).layer(DefaultBodyLimit::max(SIGNIN_BODY_LIMIT)),
        )
        .route(
            "/owner/signin/verify",
            post(signin_verify).layer(DefaultBodyLimit::max(SIGNIN_BODY_LIMIT)),
        )
        .route("/owner/signout", post(signout))
        .route("/owner/session", get(owner_session_info))
        .route("/owner/setup", get(setup))
        .route("/owner/agents", post(new_agent))
        .route("/owner/wallets", post(new_wallet))
        .route("/owner/wallets/{addr}/funding", get(funding))
        .route("/owner/wallets/{addr}/faucet", post(faucet))
        .route("/owner/wallets/{addr}/agent", get(agent_access))
        .route("/owner/wallets/{addr}/profile", get(download_profile))
        .route("/owner/wallets/{addr}/params", post(set_params))
        .route("/owner/wallets/{addr}/pause", post(pause))
        .route("/owner/wallets/{addr}/resume", post(resume))
        .route("/owner/wallets/{addr}/withdraw", post(withdraw_funds))
        .route("/owner/wallets/{addr}/close", post(close))
        .route("/owner/answers", post(answer_question))
        .route("/owner/drafts", get(list_drafts).post(new_draft))
        .route("/owner/drafts/{id}", get(get_draft))
        .route("/owner/drafts/{id}/messages", post(draft_message))
        .route("/owner/drafts/{id}/wallet", post(link_draft))
        .route("/owner/drafts/{id}/delete", post(delete_draft))
        .route("/pair/{code}", post(pair_agent))
        .fallback(|| async { ConsoleError::new(404, "not_found", "no such page") })
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

async fn guard(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let checked = app
        .guard
        .check(req.method(), req.headers())
        .and_then(|()| require_session(&app, req.uri().path(), req.headers()));
    let mut resp = match checked {
        Ok(()) => next.run(req).await,
        Err(e) => e.into_response(),
    };
    let h = resp.headers_mut();
    // Nothing is cached but the fonts, which set their own header.
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// The header that carries the sign-in session token.
pub const SESSION_HEADER: &str = "x-allowit-session";
const SIGNIN_BODY_LIMIT: usize = 2_048;

/// Whether `path` needs a signed-in owner: every `/owner/…` route but the sign-in itself, and
/// the owner-only reads of `/api/…`. The page, the landing, the fonts and `/pair/{code}` stay
/// open.
fn needs_session(path: &str) -> bool {
    if path == "/owner/signin/challenge" || path == "/owner/signin/verify" {
        return false;
    }
    if path == "/owner" || path.starts_with("/owner/") {
        return true;
    }
    path.strip_prefix("/api").is_some_and(owner_only)
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers.get(SESSION_HEADER).and_then(|v| v.to_str().ok())
}

/// The address signed in with the request's token, if any.
fn signed_in(app: &App, headers: &HeaderMap) -> Option<String> {
    let token = session_token(headers)?;
    app.signin
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .session(token, signin::now_secs())
}

fn require_session(app: &App, path: &str, headers: &HeaderMap) -> Result<(), ConsoleError> {
    if !needs_session(path) || signed_in(app, headers).is_some() {
        return Ok(());
    }
    Err(ConsoleError::new(
        401,
        "signin_required",
        "sign in with your wallet first: sign the console's message with your Zcash address",
    ))
}

/// A sign-in challenge: the message the owner signs in their wallet.
async fn signin_challenge(State(app): State<Shared>) -> Result<Json<Value>, ConsoleError> {
    let host = app.host.clone();
    let net = blocking(move || host.network()).await?;
    let console = app.guard.hosts.first().cloned().unwrap_or_default();
    let c = app
        .signin
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .challenge(net.alias, &console, signin::now_secs());
    // The message as a QR code, for a wallet on a phone; the same encoder as the ZIP-321 code.
    let qr = zip321::qr(&c.message).ok();
    Ok(Json(json!({
        "id": c.id,
        "message": c.message,
        "expires_at": signin::rfc3339(c.expires_at),
        "qr": qr,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBody {
    id: String,
    address: String,
    signature: String,
}

/// Checks the owner's signature of a challenge and opens a session for the address.
async fn signin_verify(State(app): State<Shared>, b: Bytes) -> Result<Json<Value>, ConsoleError> {
    let v: VerifyBody = body(&b)?;
    let host = app.host.clone();
    let net = blocking(move || host.network()).await?;
    let address = v.address.trim().to_string();
    let r = app
        .signin
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .verify(net, &v.id, &address, &v.signature, signin::now_secs());
    match r {
        Ok(token) => Ok(Json(json!({ "token": token, "address": address }))),
        Err(SignInError::NoChallenge) => Err(ConsoleError::new(
            404,
            "no_challenge",
            "this sign-in message is unknown, expired or already used; ask for a new one",
        )),
        Err(SignInError::Verify(e)) => Err(ConsoleError::new(400, e.code(), e.message())),
    }
}

/// The signed-in address.
async fn owner_session_info(
    State(app): State<Shared>,
    headers: HeaderMap,
) -> Result<Json<Value>, ConsoleError> {
    let address = signed_in(&app, &headers)
        .ok_or_else(|| ConsoleError::new(401, "signin_required", "sign in with your wallet"))?;
    Ok(Json(json!({ "address": address })))
}

/// Ends the session of the request's token.
async fn signout(State(app): State<Shared>, headers: HeaderMap) -> Json<Value> {
    if let Some(t) = session_token(&headers) {
        app.signin
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sign_out(t);
    }
    Json(json!({ "signed_out": true }))
}

async fn page() -> Response {
    html(PAGE)
}

async fn landing() -> Response {
    html(LANDING)
}

fn html(body: &'static str) -> Response {
    (
        [
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Html(body),
    )
        .into_response()
}

async fn font(Path(name): Path<String>) -> Response {
    match FONTS.iter().find(|(n, _)| *n == name) {
        Some((_, bytes)) => (
            [
                (header::CONTENT_TYPE, "font/woff2"),
                (header::CACHE_CONTROL, FONT_CACHE),
            ],
            *bytes,
        )
            .into_response(),
        None => ConsoleError::new(404, "not_found", "no such font").into_response(),
    }
}

async fn proxy(State(app): State<Shared>, uri: Uri) -> Result<Json<Value>, ConsoleError> {
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or_default();
    let path = pq.strip_prefix("/api").unwrap_or_default().to_string();
    if !proxy_allowed(&path) {
        return Err(ConsoleError::new(
            403,
            "not_proxied",
            "the console reads /info, /health, /held, /wallets, /wallets/{address}, /requests/{id} and /requests/{id}/chain-view only",
        ));
    }
    if owner_only(&path) {
        return Ok(Json(blocking(move || owner_get(&app, &path)).await?));
    }
    let host = app.host.clone();
    Ok(Json(blocking(move || host.get(&path)).await?))
}

async fn owner_info(State(app): State<Shared>) -> Json<Value> {
    let pk = app.owner.public();
    let host = app.host.clone();
    match blocking(move || host.network()).await {
        Ok(net) => Json(
            json!({ "public_key": pk.to_hex(), "address": p2pkh(net, &pk), "network": net.id }),
        ),
        Err(e) => Json(
            json!({ "public_key": pk.to_hex(), "address": null, "network": null, "error": e.message }),
        ),
    }
}

#[derive(Deserialize)]
struct ParamsBody {
    params: Map<String, Value>,
    /// The version the page edited; the change is refused if another version came in between.
    #[serde(default)]
    base_version: Option<u64>,
}

async fn set_params(
    State(app): State<Shared>,
    Path(addr): Path<String>,
    b: Bytes,
) -> Result<Json<Value>, ConsoleError> {
    check_wallet(&addr)?;
    let ParamsBody {
        params,
        base_version,
    } = body(&b)?;
    let v = owner_action(&app, move |app| {
        owned_view(app, &addr)?;
        change_config(&app.host, &app.keys, &app.owner, &addr, |a| {
            if let Some(base) = base_version
                && a.version != base + 1
            {
                return Err(refuse(
                    409,
                    "stale_form",
                    format!(
                        "the configuration is at version {} now; review the parameters and approve again",
                        a.version - 1
                    ),
                ));
            }
            a.params = params;
            Ok(())
        })
    })
    .await?;
    Ok(Json(v))
}

async fn set_paused(app: Shared, addr: String, paused: bool) -> Result<Json<Value>, ConsoleError> {
    check_wallet(&addr)?;
    let v = owner_action(&app, move |app| {
        owned_view(app, &addr)?;
        change_config(&app.host, &app.keys, &app.owner, &addr, |a| {
            a.paused = paused;
            Ok(())
        })
    })
    .await?;
    Ok(Json(v))
}

async fn pause(
    State(app): State<Shared>,
    Path(addr): Path<String>,
) -> Result<Json<Value>, ConsoleError> {
    set_paused(app, addr, true).await
}

async fn resume(
    State(app): State<Shared>,
    Path(addr): Path<String>,
) -> Result<Json<Value>, ConsoleError> {
    set_paused(app, addr, false).await
}

#[derive(Deserialize)]
struct WithdrawBody {
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    amount_zec: Option<String>,
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

async fn withdraw_funds(
    State(app): State<Shared>,
    Path(addr): Path<String>,
    b: Bytes,
) -> Result<Json<Value>, ConsoleError> {
    check_wallet(&addr)?;
    let WithdrawBody { to, amount_zec } = body(&b)?;
    let v = owner_action(&app, move |app| {
        // Custody T: the owner branch of the script. Custody Z: the whole Orchard key derived
        // from the root key, a scan with the viewing key and a spend signed by the owner alone.
        let p = owned_profile(app, &addr)?;
        let net = network_of(&p)?;
        let to = match non_empty(to) {
            Some(to) => {
                check_destination(net, p.custody(), &to)?;
                to
            }
            None => p2pkh(net, &app.owner.public()),
        };
        let take = match non_empty(amount_zec) {
            Some(a) => Take::Amount(units::parse_zec(&a)?),
            None => Take::All,
        };
        let chain = ZebraRpc::new(app.rpc.clone());
        let tx = withdraw(&app.host, &app.keys, &chain, &app.owner, &addr, &to, take)?;
        Ok(json!({
            "txid": tx.txid, "to": to, "amount_zat": tx.amount, "amount": units::format_zec(tx.amount),
            "fee_zat": tx.fee, "change_zat": tx.change,
        }))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct CloseBody {
    #[serde(default)]
    to: Option<String>,
}

/// Pauses, sweeps everything to `to` (default: the owner's address) and closes, as
/// `azc wallet close` does. `to` is checked against the wallet's network before anything changes.
async fn close(
    State(app): State<Shared>,
    Path(addr): Path<String>,
    b: Bytes,
) -> Result<Json<Value>, ConsoleError> {
    check_wallet(&addr)?;
    let CloseBody { to } = body(&b)?;
    let v = owner_action(&app, move |app| {
        let p = owned_profile(app, &addr)?;
        let net = network_of(&p)?;
        let to = match non_empty(to) {
            Some(to) => {
                // Before the pause: an address the sweep cannot pay changes nothing.
                check_destination(net, p.custody(), &to)?;
                to
            }
            None => p2pkh(net, &app.owner.public()),
        };
        let w = owned_view(app, &addr)?;
        if w["config"]["closed"] == json!(true) {
            return Err(refuse(409, "wallet_closed", "the wallet is closed already"));
        }
        if w["config"]["paused"] != json!(true) {
            change_config(&app.host, &app.keys, &app.owner, &addr, |a| {
                a.paused = true;
                Ok(())
            })?;
        }
        let chain = ZebraRpc::new(app.rpc.clone());
        let swept = match sweep(&app.host, &app.keys, &chain, &app.owner, &addr, &to)? {
            Some(tx) => json!({ "txid": tx.txid, "to": to, "amount_zat": tx.amount, "fee_zat": tx.fee }),
            None => Value::Null,
        };
        let v = change_config(&app.host, &app.keys, &app.owner, &addr, |a| {
            a.paused = true;
            a.closed = true;
            Ok(())
        })?;
        Ok(json!({ "sweep": swept, "version": v["config"]["version"], "closed": v["config"]["closed"] }))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct AnswerBody {
    request_id: String,
    allow: bool,
}

async fn answer_question(State(app): State<Shared>, b: Bytes) -> Result<Json<Value>, ConsoleError> {
    let AnswerBody { request_id, allow } = body(&b)?;
    let v = owner_action(&app, move |app| {
        answer(&app.host, &app.keys, &app.owner, &request_id, allow)
    })
    .await?;
    Ok(Json(v))
}

// ----- setup: a new wallet, its funding and its agent -----

/// How many indices the console tries when it picks the first free one.
const INDEX_SEARCH: u32 = 64;

/// The key the console never lists as an agent and never creates for one.
const FAUCET_NAME: &str = "faucet";

/// A name for a new agent key: `[a-z0-9-]{1,32}`, not the faucet's.
fn check_new_name(name: &str) -> Result<(), ConsoleError> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ConsoleError::new(
            400,
            "bad_name",
            "a key name is 1 to 32 characters of a-z, 0-9 and '-'",
        ));
    }
    if name == FAUCET_NAME {
        return Err(ConsoleError::new(
            400,
            "bad_name",
            "the name faucet is kept for the faucet's key",
        ));
    }
    Ok(())
}

/// The name of a key already in the store, as the key store writes them: letters, digits, '-'
/// and '_', at most 64.
fn key_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A key of the store by name, read from `<keys>/<name>.key` only (never a path).
fn load_named(keys: &Keystore, name: &str) -> Result<Option<KeyPair>> {
    if !key_name_ok(name) {
        return Ok(None);
    }
    let path = keys.dir.join(format!("{name}.key"));
    match std::fs::read_to_string(&path) {
        Ok(hex) => Ok(Some(KeyPair::from_secret_hex(hex.trim())?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("{}: {e}", path.display())),
    }
}

/// Every key of the store, by name, with its public key; unreadable files are left out.
fn local_keys(keys: &Keystore) -> Vec<(String, PubKey)> {
    let Ok(dir) = std::fs::read_dir(&keys.dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, PubKey)> = dir
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.strip_suffix(".key")?.to_string();
            let key = load_named(keys, &name).ok()??;
            Some((name, key.public()))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The faucet key for `net`: the store's `faucet` key, else on Regtest the local faucet beside
/// the store (`localnet/data/faucet.key` for the store `localnet/data/keys`).
fn faucet_key(keys: &Keystore, net: &Network) -> Option<KeyPair> {
    if let Ok(Some(k)) = load_named(keys, FAUCET_NAME) {
        return Some(k);
    }
    if !net.mines {
        return None;
    }
    let path = keys.dir.parent()?.join("faucet.key");
    let hex = std::fs::read_to_string(path).ok()?;
    KeyPair::from_secret_hex(hex.trim()).ok()
}

/// The keys of the store that may be agents: all but the owner's and the faucet's.
fn local_agents(keys: &Keystore, owner: &PubKey, faucet: Option<&PubKey>) -> Vec<(String, PubKey)> {
    local_keys(keys)
        .into_iter()
        .filter(|(n, k)| n != FAUCET_NAME && k != owner && Some(k) != faucet)
        .collect()
}

/// Which custodies a new wallet may take: the ones the host lists, and Custody Z only where the
/// network takes it.
fn custody_choices(net: &Network, listed: &[String]) -> Value {
    let has = |c: &str| listed.iter().any(|l| l == c);
    let t = if has("t") {
        json!({ "id": "t", "available": true, "reason": null })
    } else {
        json!({ "id": "t", "available": false, "reason": "the host does not serve Custody T wallets" })
    };
    let z = if !has("z") {
        json!({ "id": "z", "available": false, "reason": "the host does not serve Custody Z wallets" })
    } else if let Err(e) = zprofile::network_type(net) {
        json!({ "id": "z", "available": false, "reason": e.to_string() })
    } else {
        json!({ "id": "z", "available": true, "reason": null })
    };
    json!([t, z])
}

fn listed_custodies(info: &Value) -> Vec<String> {
    info["custodies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str().map(str::to_string))
        .collect()
}

fn info_network(info: &Value) -> Result<&'static Network> {
    let id = info["network"]["id"]
        .as_str()
        .context("no network in /info")?;
    network::by_id(id).ok_or_else(|| anyhow!("unknown network {id}"))
}

/// The line the owner gives an agent before a wallet exists.
pub fn agent_setup_line(host_url: &str) -> String {
    format!(
        "Make your key for my Allowit wallet on Zcash and tell me its public key. Run: azc agent setup --host {host_url}"
    )
}

/// The line the owner gives the agent of a wallet.
pub fn agent_prompt_line(wallet: &str, host_url: &str) -> String {
    format!("Pay within my Allowit wallet on Zcash. Run: azc agent help {wallet} --host {host_url}")
}

async fn setup(State(app): State<Shared>) -> Result<Json<Value>, ConsoleError> {
    let v = blocking(move || {
        let info = app.host.info()?;
        let net = info_network(&info)?;
        let faucet = faucet_key(&app.keys, net);
        let agents: Vec<Value> = local_agents(
            &app.keys,
            &app.owner.public(),
            faucet.as_ref().map(|f| f.public()).as_ref(),
        )
        .into_iter()
        .map(|(name, k)| json!({ "name": name, "public_key": k.to_hex() }))
        .collect();
        Ok(json!({
            "network": { "id": net.id, "alias": net.alias, "label": net.label },
            "host_url": app.host.base,
            "custodies": custody_choices(net, &listed_custodies(&info)),
            "agents": agents,
            "faucet": { "available": faucet.is_some() },
            "agent_setup_line": agent_setup_line(&app.host.base),
        }))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct NewAgentBody {
    name: String,
}

async fn new_agent(State(app): State<Shared>, b: Bytes) -> Result<Json<Value>, ConsoleError> {
    let NewAgentBody { name } = body(&b)?;
    check_new_name(&name)?;
    let v = owner_action(&app, move |app| {
        if app.keys.dir.join(format!("{name}.key")).exists() {
            return Err(refuse(
                409,
                "key_exists",
                format!("the key store has a key {name} already"),
            ));
        }
        let k = app.keys.create(&name)?;
        Ok(json!({ "name": name, "public_key": k.public().to_hex() }))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum CustodyBody {
    T,
    Z,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewWalletBody {
    policy_id: String,
    /// The SHA-256 of the policy source the owner reviewed; the console signs only that source.
    source_hash: String,
    params: Map<String, Value>,
    custody: CustodyBody,
    agent: AgentBody,
    #[serde(default)]
    index: Option<u32>,
}

/// The agent of a new wallet: its public key and its name when its key is in the local store.
/// A pasted key is a compressed secp256k1 public key in hex; the owner's own key is refused.
fn resolve_agent(
    keys: &Keystore,
    owner: &PubKey,
    a: &AgentBody,
) -> Result<(PubKey, Option<String>), ConsoleError> {
    let bad = |m: &str| ConsoleError::new(400, "bad_agent", m);
    let (key, name) = match (a.name.as_deref(), a.public_key.as_deref()) {
        (Some(name), None) => {
            if name == FAUCET_NAME || !key_name_ok(name) {
                return Err(bad("not the name of an agent key in the key store"));
            }
            let k = load_named(keys, name)
                .map_err(|e| ConsoleError::new(500, "console_error", format!("{e:#}")))?
                .ok_or_else(|| bad("the key store has no key of that name"))?;
            (k.public(), Some(name.to_string()))
        }
        (None, Some(pk)) => {
            let pk = pk.trim();
            if pk.len() != 66 || !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(bad(
                    "an agent public key is 66 hex digits (a compressed secp256k1 key)",
                ));
            }
            let k = PubKey::from_hex(pk).map_err(|_| bad("not a secp256k1 public key"))?;
            // The same key in the local store is the local agent.
            let name = local_keys(keys)
                .into_iter()
                .find(|(n, l)| l == &k && n != FAUCET_NAME)
                .map(|(n, _)| n);
            (k, name)
        }
        _ => return Err(bad("give the agent as {\"name\"} or {\"public_key\"}")),
    };
    if &key == owner {
        return Err(ConsoleError::new(
            400,
            "agent_is_owner",
            "the agent's key must not be the owner's key",
        ));
    }
    Ok((key, name))
}

/// Whether the host's answer about a wallet leaves its address free: only its 404
/// `unknown_wallet`. Any other answer, an error of the connection included, stops the search.
fn slot_free(lookup: Result<Value>) -> Result<bool> {
    match lookup {
        Ok(_) => Ok(false),
        Err(e) if is_refusal(&e, 404, "unknown_wallet") => Ok(true),
        Err(e) => {
            Err(e.context("cannot tell whether the host serves the wallet; nothing was created"))
        }
    }
}

/// The first index below `cap` that `free` accepts.
fn first_free_index(cap: u32, mut free: impl FnMut(u32) -> Result<bool>) -> Result<u32> {
    for i in 0..cap {
        if free(i)? {
            return Ok(i);
        }
    }
    Err(refuse(
        409,
        "no_free_index",
        format!("the first {cap} indices for this agent are taken; give an index"),
    ))
}

async fn new_wallet(State(app): State<Shared>, b: Bytes) -> Result<Json<Value>, ConsoleError> {
    let NewWalletBody {
        policy_id,
        source_hash,
        params,
        custody,
        agent,
        index,
    } = body(&b)?;
    let v = owner_action(&app, move |app| {
        let owner = app.owner.public();
        let (agent_key, agent_name) = resolve_agent(&app.keys, &owner, &agent)?;
        let info = app.host.info()?;
        let net = info_network(&info)?;
        let server = PubKey::from_hex(info["server_key"].as_str().context("no server key")?)?;
        if agent_key == server {
            return Err(refuse(
                400,
                "bad_agent",
                "the agent's key is the host's server key",
            ));
        }
        let Some(policy) = info["policies"]
            .as_array()
            .and_then(|l| l.iter().find(|p| p["id"] == policy_id.as_str()))
        else {
            return Err(refuse(
                400,
                "unknown_policy",
                format!("the host has no policy {policy_id}"),
            ));
        };
        // Checked here before the index search, and again where the approval is signed.
        let current = policy["hash"].as_str().unwrap_or_default();
        if !current.eq_ignore_ascii_case(source_hash.trim()) {
            return Err(PolicyChanged {
                policy_id: policy_id.clone(),
                reviewed: source_hash.clone(),
                current: current.to_string(),
            }
            .into());
        }
        let chosen = ChosenPolicy {
            id: policy_id,
            source_hash,
            params,
        };
        let kind = match custody {
            CustodyBody::T => Custody::T,
            CustodyBody::Z => Custody::Z,
        };
        let choice = custody_choices(net, &listed_custodies(&info));
        let choice = &choice[if kind == Custody::T { 0 } else { 1 }];
        if choice["available"] != json!(true) {
            return Err(refuse(
                409,
                "custody_unavailable",
                choice["reason"].as_str().unwrap_or_default().to_string(),
            ));
        }
        let address_at = |i: u32| wallet_address(net, &app.owner, agent_key, server, i, kind);
        let index = match index {
            Some(i) => i,
            None => first_free_index(INDEX_SEARCH, |i| {
                let addr = address_at(i)?;
                if !slot_free(app.host.wallet(&addr))? {
                    return Ok(false);
                }
                // A Custody Z slot with a share or profile in the store is never reused.
                Ok(kind == Custody::T
                    || !(zprofile::share_path(&app.keys.dir, &addr).exists()
                        || app.keys.profile_path(&addr).exists()))
            })?,
        };
        let (address, version, share_file) = match kind {
            Custody::T => {
                let (p, v) = create_wallet_with_params(
                    &app.host, &app.keys, &app.owner, agent_key, chosen, index,
                )?;
                (p.address, v["config"]["version"].clone(), None)
            }
            Custody::Z => {
                let share_to = if agent_name.is_some() {
                    AgentShareTo::Keystore
                } else {
                    let dir = app.keys.dir.join("handover");
                    std::fs::create_dir_all(&dir)?;
                    AgentShareTo::File(dir.join(format!("{}.share", address_at(index)?)))
                };
                let chain = ZebraRpc::new(app.rpc.clone());
                let (p, v, path) = create_z_wallet_with_params(
                    &app.host, &app.keys, &chain, &app.owner, agent_key, chosen, index, &share_to,
                )?;
                let file =
                    matches!(share_to, AgentShareTo::File(_)).then(|| path.display().to_string());
                (p.address, v["config"]["version"].clone(), file)
            }
        };
        Ok(json!({
            "address": address,
            "custody": if kind == Custody::T { "t" } else { "z" },
            "version": version,
            "agent_public_key": agent_key.to_hex(),
            "share_file": share_file,
        }))
    })
    .await?;
    Ok(Json(v))
}

// ----- policy drafts -----

/// The largest body of a draft request: a message of 2,000 characters with room for escapes.
const DRAFT_BODY_MAX: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftTextBody {
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftWalletBody {
    wallet: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyBody {}

fn draft_body<T: DeserializeOwned>(b: &Bytes) -> Result<T, ConsoleError> {
    if b.len() > DRAFT_BODY_MAX {
        return Err(ConsoleError::new(
            413,
            "too_large",
            format!("a draft request carries at most {DRAFT_BODY_MAX} bytes"),
        ));
    }
    body(b)
}

/// The owner's words: 1 to 2,000 characters, not only spaces.
fn draft_text(b: &Bytes) -> Result<String, ConsoleError> {
    let DraftTextBody { text } = draft_body(b)?;
    if text.trim().is_empty() || text.chars().count() > drafts::MAX_TEXT {
        return Err(ConsoleError::new(
            400,
            "bad_text",
            format!(
                "say what the agent may do in 1 to {} characters",
                drafts::MAX_TEXT
            ),
        ));
    }
    Ok(text)
}

fn no_draft() -> anyhow::Error {
    refuse(404, "no_draft", "no draft of that id")
}

fn draft_signed() -> anyhow::Error {
    refuse(
        409,
        "draft_signed",
        "this policy is signed and stays with its wallet",
    )
}

fn not_understood() -> anyhow::Error {
    refuse(
        422,
        "not_understood",
        "Say what your agent may pay for and how much, for example: pay research reports up to 0.002 ZEC each.",
    )
}

/// An address a wallet of this console can have: transparent, or Orchard-only unified (Custody
/// Z), on one of the console's networks.
fn wallet_address_form(s: &str) -> bool {
    check_wallet(s).is_ok()
        && network::NETWORKS
            .iter()
            .any(|n| TAddress::decode(s, n).is_ok() || zprofile::decode_orchard_ua(n, s).is_ok())
}

/// Runs `f` on the draft store, off the async threads (it writes `drafts.json`).
async fn with_drafts<T: Send + 'static>(
    app: &Shared,
    f: impl FnOnce(&mut DraftStore) -> Result<T> + Send + 'static,
) -> Result<T, ConsoleError> {
    let app = app.clone();
    blocking(move || {
        let mut store = app.drafts.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut store)
    })
    .await
}

/// The draft the console's model makes of the owner's `text`, off the async threads; none
/// without a model or when its answer is refused (`gemini::draft` logs why).
async fn drafted(app: &Shared, text: &str, current: Option<Draft>) -> Option<Draft> {
    let model = app.model.clone()?;
    let text = text.to_string();
    tokio::task::spawn_blocking(move || {
        gemini::draft(&*model, &text, current.as_ref(), crate::now())
    })
    .await
    .ok()
    .flatten()
}

fn draft_json(d: Draft) -> Json<Value> {
    Json(json!({ "draft": d }))
}

async fn list_drafts(State(app): State<Shared>) -> Result<Json<Value>, ConsoleError> {
    let l = with_drafts(&app, |s| Ok(s.list())).await?;
    Ok(Json(json!({ "drafts": l })))
}

async fn new_draft(State(app): State<Shared>, b: Bytes) -> Result<Json<Value>, ConsoleError> {
    let text = draft_text(&b)?;
    let own = app.owner.public().to_hex();
    let drafted = drafted(&app, &text, None).await;
    let d = with_drafts(&app, move |s| {
        if s.unsigned_len() >= drafts::MAX_DRAFTS {
            return Err(refuse(
                409,
                "too_many_drafts",
                format!(
                    "You have {} unsigned drafts. Delete one to start another.",
                    drafts::MAX_DRAFTS
                ),
            ));
        }
        let mut d = match drafted {
            Some(d) => d,
            None => draft_from_text(&text, None).ok_or_else(not_understood)?,
        };
        drafts::refuse_agent(&mut d, &own, None, &text);
        s.put(d.clone())?;
        Ok(d)
    })
    .await?;
    Ok(draft_json(d))
}

async fn get_draft(
    State(app): State<Shared>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ConsoleError> {
    let d = with_drafts(&app, move |s| {
        let mut d = s.get(&id).cloned().ok_or_else(no_draft)?;
        // A draft from before pairing gets its code at its first read.
        if d.pairing.is_none() {
            d.pairing = Some(drafts::new_pairing());
            s.put(d.clone())?;
        }
        Ok(d)
    })
    .await?;
    Ok(draft_json(d))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairBody {
    public_key: String,
}

/// The agent's CLI pairs with a draft (`azc agent setup --pair <url>`): the draft takes the
/// agent's public key. The code in the path is the secret; the request needs no browser
/// `Origin`, only the console's own `Host` and a small JSON body.
async fn pair_agent(
    State(app): State<Shared>,
    Path(code): Path<String>,
    b: Bytes,
) -> Result<Json<Value>, ConsoleError> {
    let PairBody { public_key } = draft_body(&b)?;
    let key = public_key.trim().to_ascii_lowercase();
    let valid = key.len() == 66
        && (key.starts_with("02") || key.starts_with("03"))
        && PubKey::from_hex(&key).is_ok();
    if !valid {
        return Err(ConsoleError::new(
            400,
            "bad_key",
            "public_key is a compressed public key in hex (66 characters, 02 or 03 first)",
        ));
    }
    if key == app.owner.public().to_hex().to_ascii_lowercase() {
        return Err(ConsoleError::new(
            400,
            "own_key",
            "that is the owner's key, not the agent's",
        ));
    }
    let title = with_drafts(&app, move |s| {
        let mut d = s
            .by_pairing(&code)
            .cloned()
            .ok_or_else(|| refuse(404, "no_pairing", "no policy draft has that pairing code"))?;
        if d.wallet.is_some() {
            return Err(draft_signed());
        }
        match d.agent.as_deref() {
            Some(a) if a == key => {}
            Some(_) => {
                return Err(refuse(
                    409,
                    "agent_set",
                    "another agent is already connected to this policy",
                ));
            }
            None => {
                d.agent = Some(key);
                d.updated_at = drafts::rfc3339(crate::now());
                s.put(d.clone())?;
            }
        }
        Ok(d.title)
    })
    .await?;
    Ok(Json(json!({ "ok": true, "policy": title })))
}

async fn draft_message(
    State(app): State<Shared>,
    Path(id): Path<String>,
    b: Bytes,
) -> Result<Json<Value>, ConsoleError> {
    let text = draft_text(&b)?;
    let lookup = id.clone();
    let prev = with_drafts(&app, move |s| s.get(&lookup).cloned().ok_or_else(no_draft)).await?;
    // A signed policy's change starts from the rules its wallet holds now (they may have changed
    // outside the console); the result is a proposal the owner signs on the policy's page.
    let current = match prev.wallet.clone() {
        Some(addr) => {
            let w = owner_action(&app, move |app| owned_view(app, &addr)).await?;
            match w["config"]["params"].as_object() {
                Some(p) => Some(p.clone()),
                None => {
                    return Err(ConsoleError::new(
                        502,
                        "host_error",
                        "the host showed no rules for this wallet",
                    ));
                }
            }
        }
        None => None,
    };
    let own = app.owner.public().to_hex();
    // The model sees the draft the reader starts from.
    let mut basis = prev.clone();
    if let Some(p) = current.clone()
        && !change_pending(&prev)
    {
        basis.params = p;
    }
    let drafted = drafted(&app, &text, Some(basis.clone())).await;
    let d = with_drafts(&app, move |s| {
        let mut prev = s.get(&id).cloned().ok_or_else(no_draft)?;
        // An unsigned proposal is still pending: the next message changes the proposal, so its
        // earlier changes hold. Only with nothing pending does the wallet's rules come first.
        if let Some(p) = current
            && !change_pending(&prev)
        {
            prev.params = p;
        }
        // The model's draft stands only if the draft did not change while it was asked.
        let mut d = match drafted.filter(|_| prev.revision == basis.revision) {
            Some(d) => d,
            None => draft_from_text(&text, Some(&prev)).ok_or_else(not_understood)?,
        };
        // The owner's own key is never the agent's.
        drafts::refuse_agent(&mut d, &own, prev.agent.as_deref(), &text);
        s.put(d.clone())?;
        Ok(d)
    })
    .await?;
    Ok(draft_json(d))
}

/// A signed draft whose latest revision the owner has not signed yet.
fn change_pending(d: &Draft) -> bool {
    d.wallet.is_some() && d.signed_revision != Some(d.revision)
}

async fn link_draft(
    State(app): State<Shared>,
    Path(id): Path<String>,
    b: Bytes,
) -> Result<Json<Value>, ConsoleError> {
    let DraftWalletBody { wallet } = draft_body(&b)?;
    let wallet = wallet.trim().to_string();
    if !wallet_address_form(&wallet) {
        return Err(ConsoleError::new(
            400,
            "bad_wallet",
            "not a wallet address of this console's networks",
        ));
    }
    let lookup = id.clone();
    let draft = with_drafts(&app, move |s| s.get(&lookup).cloned().ok_or_else(no_draft)).await?;
    // The same wallet again marks the draft's revision as signed: the owner signed its change.
    let relink = draft.wallet.as_deref() == Some(wallet.as_str());
    if draft.wallet.is_some() && !relink {
        return Err(classify(draft_signed()));
    }
    // The wallet must be this owner's, on the host, under the draft's policy.
    let (addr, policy) = (wallet.clone(), draft.policy_id.clone());
    let held = owner_action(&app, move |app| {
        let w = owned_view(app, &addr)?;
        if w["config"]["policy_id"].as_str() != Some(policy.as_str()) {
            return Err(refuse(
                409,
                "policy_mismatch",
                format!("this wallet runs another policy than {policy}"),
            ));
        }
        Ok(w["config"]["params"].clone())
    })
    .await?;
    let d = with_drafts(&app, move |s| {
        let mut d = s.get(&id).cloned().ok_or_else(no_draft)?;
        // A revision counts as signed only when the wallet holds its parameters: the revision read
        // here, under the lock, is the one compared.
        let holds = held.as_object() == Some(&d.params);
        match &d.wallet {
            Some(w) if *w == wallet => {
                if holds && d.signed_revision != Some(d.revision) {
                    d.signed_revision = Some(d.revision);
                    s.put(d.clone())?;
                }
                return Ok(d);
            }
            Some(_) => return Err(draft_signed()),
            None => {}
        }
        if s.linked_to(&wallet).is_some() {
            return Err(refuse(
                409,
                "wallet_linked",
                "another policy is already linked to this wallet",
            ));
        }
        d.wallet = Some(wallet);
        if holds {
            d.signed_revision = Some(d.revision);
        }
        d.updated_at = drafts::rfc3339(crate::now());
        s.put(d.clone())?;
        Ok(d)
    })
    .await?;
    Ok(draft_json(d))
}

async fn delete_draft(
    State(app): State<Shared>,
    Path(id): Path<String>,
    b: Bytes,
) -> Result<Json<Value>, ConsoleError> {
    let EmptyBody {} = draft_body(&b)?;
    with_drafts(&app, move |s| {
        let d = s.get(&id).ok_or_else(no_draft)?;
        if d.wallet.is_some() {
            return Err(draft_signed());
        }
        s.remove(&id)?;
        Ok(())
    })
    .await?;
    Ok(Json(json!({ "deleted": true })))
}

/// `amount_zec=<decimal>` or nothing; an empty or zero amount is none.
fn funding_amount(query: Option<&str>) -> Result<Option<u64>, ConsoleError> {
    let mut amount = None;
    for kv in query
        .unwrap_or_default()
        .split('&')
        .filter(|kv| !kv.is_empty())
    {
        match kv.split_once('=') {
            Some(("amount_zec", "")) => {}
            Some(("amount_zec", v)) => {
                let zat = units::parse_zec(v).map_err(|e| {
                    ConsoleError::new(400, "invalid_amount", format!("amount_zec: {e}"))
                })?;
                amount = (zat > 0).then_some(zat);
            }
            _ => {
                return Err(ConsoleError::new(
                    400,
                    "bad_query",
                    "the funding view takes amount_zec only",
                ));
            }
        }
    }
    Ok(amount)
}

/// The funding view of a wallet: its address, a ZIP 321 request and its QR matrix.
fn funding_view(address: &str, net: &Network, amount: Option<u64>) -> Result<Value> {
    let uri = zip321::payment_uri(address, amount, None)?;
    let qr = zip321::qr(&uri)?;
    let note = if net.mines {
        Some(format!(
            "{} is a local chain: no outside wallet pays it. Pay from the local faucet.",
            net.label
        ))
    } else {
        None
    };
    Ok(json!({
        "address": address,
        "amount_zec": amount.map(units::format_zec),
        "uri": uri,
        "qr": qr,
        "outside_wallet": !net.mines,
        "note": note,
    }))
}

async fn funding(
    State(app): State<Shared>,
    Path(addr): Path<String>,
    uri: Uri,
) -> Result<Json<Value>, ConsoleError> {
    check_wallet(&addr)?;
    let amount = funding_amount(uri.query())?;
    let v = blocking(move || {
        let p = owned_profile(&app, &addr)?;
        funding_view(p.address(), network_of(&p)?, amount)
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct FaucetBody {
    amount_zec: String,
}

/// Pays the wallet from the faucet key: on Regtest from the local faucet, mined at once (the
/// shielding step for a Custody Z wallet, as `azc keys fund` runs it); on the testnet from the
/// store's faucet key, mined by the network.
async fn faucet(
    State(app): State<Shared>,
    Path(addr): Path<String>,
    b: Bytes,
) -> Result<Json<Value>, ConsoleError> {
    check_wallet(&addr)?;
    let FaucetBody { amount_zec } = body(&b)?;
    let zat = units::parse_zec(&amount_zec)
        .map_err(|e| ConsoleError::new(400, "invalid_amount", e.to_string()))?;
    if zat == 0 {
        return Err(ConsoleError::new(
            400,
            "invalid_amount",
            "an amount above zero",
        ));
    }
    let v = owner_action(&app, move |app| {
        let p = owned_profile(app, &addr)?;
        let net = network_of(&p)?;
        let Some(f) = faucet_key(&app.keys, net) else {
            return Err(refuse(
                409,
                "no_faucet",
                format!("the key store has no faucet key for {}", net.label),
            ));
        };
        let chain = ZebraRpc::new(app.rpc.clone());
        let txid = if !net.mines {
            chain.check_network(net)?;
            fund(&chain, net, &f, &addr, zat)?
        } else if p.custody() == Custody::Z {
            let funding = fund_shielded(&chain, net, &f, &addr, zat)?;
            chain.generate(1)?;
            funding.txid
        } else {
            let txid = fund(&chain, net, &f, &addr, zat)?;
            chain.generate(1)?;
            txid
        };
        Ok(json!({ "txid": txid, "amount_zec": units::format_zec(zat) }))
    })
    .await?;
    Ok(Json(v))
}

/// Where the console writes the share of a Custody Z agent whose key is not local.
fn handover_path(keys: &Keystore, wallet: &str) -> std::path::PathBuf {
    keys.dir.join("handover").join(format!("{wallet}.share"))
}

/// The agent access of a wallet: the agent's public key, the line to give it, the server key
/// the owner pinned and, for Custody Z, where the share to hand over is.
fn agent_view(keys: &Keystore, owner: &PubKey, p: &Profile, host_url: &str) -> Value {
    let agent = p.agent();
    let local_name = local_keys(keys)
        .into_iter()
        .find(|(n, k)| k == &agent && k != owner && n != FAUCET_NAME)
        .map(|(n, _)| n);
    let share = if p.custody() == Custody::Z {
        let file = handover_path(keys, p.address());
        json!({
            "needed": local_name.is_none(),
            "file": file.is_file().then(|| file.display().to_string()),
        })
    } else {
        json!({ "needed": false, "file": null })
    };
    json!({
        "public_key": agent.to_hex(),
        "local_name": local_name,
        "server_key": p.server().to_hex(),
        "host_url": host_url,
        "prompt_line": agent_prompt_line(p.address(), host_url),
        "share": share,
    })
}

async fn agent_access(
    State(app): State<Shared>,
    Path(addr): Path<String>,
) -> Result<Json<Value>, ConsoleError> {
    check_wallet(&addr)?;
    let v = blocking(move || {
        let p = owned_profile(&app, &addr)?;
        Ok(agent_view(
            &app.keys,
            &app.owner.public(),
            &p,
            &app.host.base,
        ))
    })
    .await?;
    Ok(Json(v))
}

/// The wallet's profile as a file for the agent: its public keys, the address and, for Custody Z,
/// the wallet's full viewing key, which the agent needs at `azc keys import-share`. That key shows
/// every payment of the wallet, so a Custody Z profile is not public: it goes to the agent with
/// the share over a private channel. No spending key and no share.
async fn download_profile(
    State(app): State<Shared>,
    Path(addr): Path<String>,
) -> Result<Response, ConsoleError> {
    check_wallet(&addr)?;
    let p = blocking(move || owned_profile(&app, &addr)).await?;
    let bytes = serde_json::to_vec_pretty(&p)
        .map_err(|e| ConsoleError::new(500, "console_error", e.to_string()))?;
    let disposition = format!("attachment; filename=\"{}.json\"", p.address());
    Ok((
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    )
        .into_response())
}

/// An address a withdrawal or the sweep of a wallet of `custody` can pay on `net`: a transparent
/// address of the network for both custodies; an Orchard-only unified address for Custody Z only
/// (the owner branch of a Custody T wallet pays transparent addresses only).
fn check_destination(net: &Network, custody: Custody, to: &str) -> Result<()> {
    let plain = !to.is_empty() && to.len() <= 256 && to.chars().all(|c| c.is_ascii_alphanumeric());
    if plain && TAddress::decode(to, net).is_ok() {
        return Ok(());
    }
    if plain && zprofile::decode_orchard_ua(net, to).is_ok() {
        if custody == Custody::Z {
            return Ok(());
        }
        return Err(refuse(
            400,
            "bad_address",
            format!(
                "{to} is a unified address: a Custody T wallet pays transparent addresses of {} only",
                net.label
            ),
        ));
    }
    Err(refuse(
        400,
        "bad_address",
        format!("{to} is not an address of {}", net.label),
    ))
}

/// Serves the console on `listen`, a loopback address, until Ctrl+C.
pub async fn serve(
    listen: String,
    host: HostClient,
    keys: Keystore,
    rpc: String,
    owner: KeyPair,
) -> Result<()> {
    let addrs = tokio::net::lookup_host(&listen)
        .await
        .with_context(|| format!("listen address {listen}"))?;
    let addr = pick_loopback(addrs)?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    let bound = listener.local_addr()?;
    let pk = owner.public().to_hex();
    // Drafts are never worth a console that does not start; an unreadable store starts without
    // drafts and refuses writes, so the file it could not read is never overwritten.
    let drafts = DraftStore::load(&keys.dir).unwrap_or_else(|e| {
        eprintln!("drafts: {e:#}; starting with no drafts, and drafts cannot be saved");
        DraftStore::unavailable(&keys.dir)
    });
    let app = Arc::new(App {
        host,
        keys,
        rpc,
        owner,
        guard: Guard::for_addr(bound),
        owner_lock: Mutex::new(()),
        session: Mutex::new(None),
        drafts: Mutex::new(drafts),
        signin: Mutex::new(SignIn::default()),
        model: gemini::from_env(),
    });
    if let Some(m) = &app.model {
        println!(
            "policies are drafted by {} from the owner's words (the owner's text goes to Google)",
            m.name()
        );
    }
    println!("owner console on http://{bound}/ for owner key {pk}; Ctrl+C stops it");
    axum::serve(listener, router(app))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    fn headers(pairs: &[(header::HeaderName, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(k.clone(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    const TEST_TOKEN: &str = "00112233445566778899aabbccddeeff";
    const TEST_ADDRESS: &str = "tmTestOwnerAddress";

    fn guard_v4() -> Guard {
        Guard::for_addr("127.0.0.1:8403".parse().unwrap())
    }

    #[test]
    fn proxy_allows_the_read_endpoints_only() {
        for ok in [
            "/info",
            "/health",
            "/held",
            "/held?wallet=t2FQsMn622TcHHLcnLQYXt8bM5LjmeDaso6",
            "/wallets",
            "/wallets/t2FQsMn622TcHHLcnLQYXt8bM5LjmeDaso6",
            "/requests/e8c8b411cad2ca51fc8badaec8e0732a",
            "/requests/forge-1a2b",
            "/requests/a%3Ab%20c",
            "/requests/e8c8b411cad2ca51fc8badaec8e0732a/chain-view",
        ] {
            assert!(proxy_allowed(ok), "{ok} should pass");
        }
        for bad in [
            "",
            "info",
            "/",
            "/faults",
            "/reconcile",
            "/answers",
            "/infox",
            "/info/",
            "/healthz",
            "/wallets/",
            "/wallets/abc/config",
            "/requests",
            "/requests/",
            "/requests/abc/sign",
            "/requests/abc/chain-view/x",
            "/requests/abc/chain-view?x=1",
            "/requests//chain-view",
            "/requests/../chain-view",
            "/wallets/abc/chain-view",
            "/requests/..",
            "/requests/.",
            "/wallets/../faults",
            "/requests/a%2",
            "/requests/a%zz",
            "/requests/a b",
            "/requests/a?x=1",
            "/held?wallet=a&other=1",
            "/held?wallet=",
            "/info?x=1",
            "//info",
            "/Info",
        ] {
            assert!(!proxy_allowed(bad), "{bad} should be refused");
        }
    }

    #[test]
    fn segments_take_percent_escapes_only_when_complete() {
        assert!(segment_ok("abc%41"));
        assert!(!segment_ok("abc%4"));
        assert!(!segment_ok("abc%"));
        assert!(!segment_ok("a/b"));
        assert!(segment_ok("a.b"));
    }

    #[test]
    fn host_header_must_name_the_console() {
        let g = guard_v4();
        assert!(
            g.check(&Method::GET, &headers(&[(header::HOST, "127.0.0.1:8403")]))
                .is_ok()
        );
        assert!(
            g.check(&Method::GET, &headers(&[(header::HOST, "LOCALHOST:8403")]))
                .is_ok()
        );
        // A page on another name that resolves to 127.0.0.1 (DNS rebinding).
        let e = g
            .check(
                &Method::GET,
                &headers(&[(header::HOST, "evil.example:8403")]),
            )
            .unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (403, "bad_host"));
        assert!(
            g.check(&Method::GET, &headers(&[(header::HOST, "127.0.0.1:8404")]))
                .is_err()
        );
        assert!(g.check(&Method::GET, &HeaderMap::new()).is_err());
        let g6 = Guard::for_addr("[::1]:9000".parse().unwrap());
        assert!(
            g6.check(&Method::GET, &headers(&[(header::HOST, "[::1]:9000")]))
                .is_ok()
        );
        assert!(
            g6.check(&Method::GET, &headers(&[(header::HOST, "localhost:9000")]))
                .is_ok()
        );
    }

    #[test]
    fn owner_posts_need_json_and_the_console_origin() {
        let g = guard_v4();
        let host = (header::HOST, "127.0.0.1:8403");
        let json = (header::CONTENT_TYPE, "application/json");
        // No origin (curl) and the console's own origin pass.
        assert!(
            g.check(&Method::POST, &headers(&[host.clone(), json.clone()]))
                .is_ok()
        );
        for origin in ["http://127.0.0.1:8403", "http://localhost:8403"] {
            let h = headers(&[host.clone(), json.clone(), (header::ORIGIN, origin)]);
            assert!(g.check(&Method::POST, &h).is_ok(), "{origin}");
        }
        let h = headers(&[
            host.clone(),
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
        ]);
        assert!(g.check(&Method::POST, &h).is_ok());
        // Another origin, including `null` and another port or scheme, is refused.
        for origin in [
            "http://evil.example",
            "null",
            "http://127.0.0.1:8401",
            "https://127.0.0.1:8403",
            "http://127.0.0.1:8403.evil.example",
        ] {
            let h = headers(&[host.clone(), json.clone(), (header::ORIGIN, origin)]);
            let e = g.check(&Method::POST, &h).unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str()),
                (403, "cross_origin"),
                "{origin}"
            );
        }
        // A form post (no preflight) is refused for its content type.
        for ct in [
            "text/plain",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
        ] {
            let h = headers(&[host.clone(), (header::CONTENT_TYPE, ct)]);
            let e = g.check(&Method::POST, &h).unwrap_err();
            assert_eq!((e.status, e.code.as_str()), (415, "json_only"), "{ct}");
        }
        assert_eq!(
            g.check(&Method::POST, &headers(std::slice::from_ref(&host)))
                .unwrap_err()
                .status,
            415
        );
        // A cross-origin read is harmless: the browser keeps the answer from the other page.
        let h = headers(&[host, (header::ORIGIN, "http://evil.example")]);
        assert!(g.check(&Method::GET, &h).is_ok());
    }

    #[test]
    fn listens_on_loopback_only() {
        let a: SocketAddr = "127.0.0.1:8403".parse().unwrap();
        assert_eq!(pick_loopback([a]).unwrap(), a);
        let six: SocketAddr = "[::1]:8403".parse().unwrap();
        assert_eq!(pick_loopback([six]).unwrap(), six);
        assert!(pick_loopback(["0.0.0.0:8403".parse().unwrap()]).is_err());
        assert!(pick_loopback(["192.168.1.5:8403".parse().unwrap()]).is_err());
        assert!(pick_loopback(Vec::new()).is_err());
    }

    #[test]
    fn refusals_of_the_host_keep_their_status() {
        let e = classify(
            anyhow::Error::from(HostRefusal {
                status: 400,
                code: "params_shape".into(),
                message: "an update keeps the same parameter keys and types".into(),
            })
            .context("while approving"),
        );
        assert_eq!((e.status, e.code.as_str()), (400, "params_shape"));
        let e = classify(allowit_zcash::Error::InvalidAmount("x".into()).into());
        assert_eq!((e.status, e.code.as_str()), (400, "invalid_amount"));
        let e = classify(refuse(409, "stale_form", "m"));
        assert_eq!((e.status, e.code.as_str()), (409, "stale_form"));
        assert_eq!(classify(anyhow!("other")).status, 500);
    }

    #[test]
    fn wallet_addresses_are_plain() {
        assert!(check_wallet("t2FQsMn622TcHHLcnLQYXt8bM5LjmeDaso6").is_ok());
        for bad in ["", "a/b", "a..b", "a%2Fb", "a b"] {
            assert!(check_wallet(bad).is_err(), "{bad}");
        }
    }

    /// The router with a host that does not answer: no request below reaches a host.
    fn test_app() -> (Shared, KeyPair) {
        let owner = KeyPair::generate();
        let app = Arc::new(App {
            host: HostClient::new("http://127.0.0.1:9"),
            keys: Keystore::new(std::env::temp_dir().join("azc-console-test-unused")),
            rpc: "http://127.0.0.1:9".into(),
            owner: owner.clone(),
            guard: guard_v4(),
            owner_lock: Mutex::new(()),
            session: Mutex::new(None),
            signin: Mutex::new(SignIn::with_session(TEST_TOKEN, TEST_ADDRESS)),
            drafts: Mutex::new(
                DraftStore::load(
                    &std::env::temp_dir()
                        .join(format!("azc-console-drafts-{}", crate::new_request_id())),
                )
                .unwrap(),
            ),
            model: None,
        });
        (app, owner)
    }

    async fn send(app: &Shared, req: axum::http::Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let resp = router(app.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
            .await
            .unwrap();
        let v = serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into()));
        (status, headers, v)
    }

    /// A request of the signed-in owner (the test apps hold a session for `TEST_TOKEN`).
    fn req(method: &str, uri: &str) -> axum::http::request::Builder {
        bare(method, uri).header(SESSION_HEADER, TEST_TOKEN)
    }

    /// A request without a sign-in session.
    fn bare(method: &str, uri: &str) -> axum::http::request::Builder {
        axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8403")
    }

    fn bare_json(uri: &str, body: &str) -> axum::http::Request<Body> {
        bare("POST", uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// A host that answers `/info` with the testnet only.
    async fn testnet_host() -> String {
        let host = Router::new().route(
            "/info",
            axum::routing::get(|| async {
                Json(json!({ "network": { "id": network::TESTNET.id } }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, host).await.unwrap() });
        url
    }

    #[tokio::test]
    async fn the_owner_signs_in_with_their_wallet() {
        let url = testnet_host().await;
        let (app, _) = test_app();
        let app = Arc::new(App {
            host: HostClient::new(&url),
            keys: app.keys.clone(),
            rpc: app.rpc.clone(),
            owner: app.owner.clone(),
            guard: guard_v4(),
            owner_lock: Mutex::new(()),
            session: Mutex::new(None),
            signin: Mutex::new(SignIn::default()),
            drafts: Mutex::new(
                DraftStore::load(
                    &std::env::temp_dir()
                        .join(format!("azc-console-signin-{}", crate::new_request_id())),
                )
                .unwrap(),
            ),
            model: None,
        });
        let wallet = KeyPair::generate();
        let address = p2pkh(&network::TESTNET, &wallet.public());

        // Owner routes and owner-only reads need a session; the pairing route does not.
        for path in [
            "/owner/drafts",
            "/owner/setup",
            "/owner/session",
            "/api/held",
        ] {
            let (s, _, v) = send(&app, bare("GET", path).body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(v["error"], "signin_required", "{path}");
        }
        let (s, _, v) = send(&app, bare_json("/owner/drafts", r#"{"text":"x"}"#)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("signin_required"))
        );
        let (s, _, v) = send(&app, bare_json("/pair/00ff", "{}")).await;
        assert_ne!(v["error"], "signin_required", "{s} {v}");
        let (s, _, _) = send(&app, bare("GET", "/app").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);

        let (s, _, c) = send(&app, bare_json("/owner/signin/challenge", "{}")).await;
        assert_eq!(s, StatusCode::OK, "{c}");
        let message = c["message"].as_str().unwrap().to_string();
        assert!(
            message.starts_with(
                "Sign in to Allowit on Zcash testnet\nConsole: 127.0.0.1:8403\nNonce: "
            )
        );
        let id = c["id"].as_str().unwrap().to_string();
        let verify = |address: &str, sig: &str| {
            bare_json(
                "/owner/signin/verify",
                &json!({ "id": id, "address": address, "signature": sig }).to_string(),
            )
        };

        // Another key's signature, a wrong network, a malformed address.
        let theirs = signin::sign_message(&KeyPair::generate(), &message).unwrap();
        let (s, _, v) = send(&app, verify(&address, &theirs)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_signature"))
        );
        let mine = signin::sign_message(&wallet, &message).unwrap();
        let mut mainnet = network::TESTNET.clone();
        mainnet.p2pkh_prefix = [0x1c, 0xb8];
        let (s, _, v) = send(&app, verify(&p2pkh(&mainnet, &wallet.public()), &mine)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("wrong_network"))
        );
        let (s, _, v) = send(&app, verify("tmNope", &mine)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_address"))
        );
        let (s, _, v) = send(
            &app,
            bare_json(
                "/owner/signin/verify",
                &json!({ "id": id, "address": address, "signature": mine, "extra": 1 }).to_string(),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

        let (s, _, v) = send(&app, verify(&address, &mine)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["address"], address.as_str());
        let token = v["token"].as_str().unwrap().to_string();
        assert_eq!(token.len(), 32);

        // The challenge is spent.
        let (s, _, v) = send(&app, verify(&address, &mine)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("no_challenge"))
        );

        let with = |path: &str| {
            bare("GET", path)
                .header(SESSION_HEADER, token.as_str())
                .body(Body::empty())
                .unwrap()
        };
        let (s, _, v) = send(&app, with("/owner/session")).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["address"], address.as_str());
        let (s, _, v) = send(&app, with("/owner/drafts")).await;
        assert_eq!(s, StatusCode::OK, "{v}");

        let (s, _, _) = send(
            &app,
            bare("POST", "/owner/signout")
                .header(header::CONTENT_TYPE, "application/json")
                .header(SESSION_HEADER, token.as_str())
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _, _) = send(&app, with("/owner/drafts")).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn router_serves_the_page_and_guards_the_rest() {
        let (app, _) = test_app();
        let (s, _, v) = send(&app, req("GET", "/").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert!(v.as_str().unwrap().contains("href=\"/app\""));
        let (s, h, v) = send(&app, req("GET", "/app").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            h[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        assert!(v.as_str().unwrap().contains("<title>Allowit</title>"));

        let r = axum::http::Request::builder()
            .uri("/")
            .header(header::HOST, "rebound.example:8403")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&app, r).await.0, StatusCode::FORBIDDEN);

        for path in [
            "/api/faults",
            "/api/reconcile",
            "/api/wallets/x/config",
            "/api/requests/x/sign",
        ] {
            let (s, _, v) = send(&app, req("GET", path).body(Body::empty()).unwrap()).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::FORBIDDEN, Some("not_proxied")),
                "{path}"
            );
        }

        let r = req("POST", "/owner/wallets/t2abc/pause")
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(send(&app, r).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let r = req("POST", "/owner/answers")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, "http://evil.example")
            .body(Body::from(r#"{"request_id":"x","allow":true}"#))
            .unwrap();
        let (s, _, v) = send(&app, r).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("cross_origin"))
        );

        let r = req("POST", "/owner/wallets/t2a%2Fb/pause")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (s, _, v) = send(&app, r).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_wallet"))
        );

        let r = req("POST", "/owner/wallets/t2abc/params")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"params":[1]}"#))
            .unwrap();
        let (s, _, v) = send(&app, r).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_body"))
        );
    }

    #[tokio::test]
    async fn fonts_are_served_under_the_guard() {
        let (app, _) = test_app();
        for (name, bytes) in FONTS {
            let resp = router(app.clone())
                .oneshot(
                    req("GET", &format!("/fonts/{name}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{name}");
            let h = resp.headers().clone();
            assert_eq!(h[header::CONTENT_TYPE], "font/woff2");
            assert_eq!(h[header::CACHE_CONTROL], FONT_CACHE);
            assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            let body = axum::body::to_bytes(resp.into_body(), 1 << 22)
                .await
                .unwrap();
            assert_eq!(&body[..], bytes, "{name}");
            assert_eq!(&body[..4], b"wOF2", "{name}");
        }
        // The page names the fonts it loads, and the CSP lets it load them from the console only.
        for name in ["/fonts/manrope.woff2", "/fonts/ibm-plex-mono.woff2"] {
            assert!(PAGE.contains(name), "{name}");
        }
        let (_, h, _) = send(&app, req("GET", "/").body(Body::empty()).unwrap()).await;
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("font-src 'self';"), "{csp}");
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        // Another name, a path around the table and another host are refused.
        for path in ["/fonts/other.woff2", "/fonts/..%2Fconsole.rs", "/fonts/"] {
            let (s, h, _) = send(&app, req("GET", path).body(Body::empty()).unwrap()).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(h[header::CACHE_CONTROL], "no-store", "{path}");
        }
        let r = axum::http::Request::builder()
            .uri("/fonts/manrope.woff2")
            .header(header::HOST, "rebound.example:8403")
            .body(Body::empty())
            .unwrap();
        let (s, h, v) = send(&app, r).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("bad_host"))
        );
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn owner_endpoint_shows_the_public_key_only() {
        let (app, owner) = test_app();
        let (s, _, v) = send(&app, req("GET", "/owner").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            v["public_key"].as_str(),
            Some(owner.public().to_hex().as_str())
        );
        let text = v.to_string();
        assert!(!text.contains(&owner.secret_hex()));
    }

    fn temp_store(tag: &str) -> Keystore {
        // A store one level down, so that no `faucet.key` sits beside it.
        Keystore::new(
            std::env::temp_dir()
                .join(format!("azc-console-{tag}-{}", crate::new_request_id()))
                .join("keys"),
        )
    }

    fn test_app_in(keys: Keystore) -> (Shared, KeyPair) {
        let owner = KeyPair::generate();
        let drafts = DraftStore::load(&keys.dir).unwrap();
        let app = Arc::new(App {
            host: HostClient::new("http://127.0.0.1:9"),
            keys,
            rpc: "http://127.0.0.1:9".into(),
            owner: owner.clone(),
            guard: guard_v4(),
            owner_lock: Mutex::new(()),
            session: Mutex::new(None),
            signin: Mutex::new(SignIn::with_session(TEST_TOKEN, TEST_ADDRESS)),
            drafts: Mutex::new(drafts),
            model: None,
        });
        (app, owner)
    }

    fn post_json(uri: &str, body: &str) -> axum::http::Request<Body> {
        req("POST", uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn get(uri: &str) -> axum::http::Request<Body> {
        req("GET", uri).body(Body::empty()).unwrap()
    }

    #[test]
    fn new_key_names_are_short_and_plain() {
        for ok in ["agent", "agent-2", "a", &"a".repeat(32), "0-9"] {
            assert!(check_new_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "Agent",
            "agent_2",
            "a b",
            "../x",
            "a/b",
            "a.key",
            "faucet",
            &"a".repeat(33),
            "é",
        ] {
            let e = check_new_name(bad).unwrap_err();
            assert_eq!((e.status, e.code.as_str()), (400, "bad_name"), "{bad}");
        }
        assert!(key_name_ok("agent_2") && key_name_ok("Owner"));
        assert!(!key_name_ok("../owner") && !key_name_ok("a.b") && !key_name_ok(""));
    }

    #[test]
    fn the_first_free_index_follows_the_hosts_404_only() {
        let refusal = |status: u16, code: &str| -> Result<Value> {
            Err(HostRefusal {
                status,
                code: code.into(),
                message: String::new(),
            }
            .into())
        };
        assert!(!slot_free(Ok(json!({}))).unwrap());
        assert!(slot_free(refusal(404, "unknown_wallet")).unwrap());
        for other in [
            refusal(404, "not_found"),
            refusal(503, "chain_unavailable"),
            Err(anyhow!("connection refused")),
        ] {
            assert!(slot_free(other).is_err());
        }
        // The host serves 0 and 1: 2 is the first free index.
        let mut asked = Vec::new();
        let i = first_free_index(64, |i| {
            asked.push(i);
            slot_free(if i < 2 {
                Ok(json!({}))
            } else {
                refusal(404, "unknown_wallet")
            })
        })
        .unwrap();
        assert_eq!((i, asked), (2, vec![0, 1, 2]));
        // An answer that is not a 404 stops the search, keeping the host's refusal.
        let e = first_free_index(64, |i| {
            slot_free(if i == 0 {
                Ok(json!({}))
            } else {
                refusal(503, "chain_unavailable")
            })
        })
        .unwrap_err();
        assert_eq!(classify(e).code, "chain_unavailable");
        // The search is capped.
        let mut n = 0;
        let e = first_free_index(5, |_| {
            n += 1;
            Ok(false)
        })
        .unwrap_err();
        assert_eq!((n, classify(e).code.as_str()), (5, "no_free_index"));
    }

    #[test]
    fn custody_z_needs_the_host_and_a_network_that_takes_it() {
        let both = vec!["t".to_string(), "z".to_string()];
        let c = custody_choices(&network::REGTEST, &both);
        assert_eq!(
            c[0],
            json!({ "id": "t", "available": true, "reason": null })
        );
        assert_eq!(
            c[1],
            json!({ "id": "z", "available": true, "reason": null })
        );
        let c = custody_choices(&network::TESTNET, &both);
        assert_eq!(c[0]["available"], true);
        assert_eq!(c[1]["available"], false);
        assert!(c[1]["reason"].as_str().unwrap().contains("NU6.3"));
        let c = custody_choices(&network::REGTEST, &["t".to_string()]);
        assert_eq!(c[1]["available"], false);
        assert!(c[1]["reason"].as_str().unwrap().contains("does not serve"));
    }

    #[test]
    fn the_agent_is_a_local_key_or_a_pasted_public_key_never_the_owners() {
        let keys = temp_store("agent");
        let owner = keys.create("owner").unwrap();
        let agent = keys.create("agent").unwrap();
        let o = owner.public();
        let by_name = |n: &str| AgentBody {
            name: Some(n.into()),
            public_key: None,
        };
        let by_key = |k: &str| AgentBody {
            name: None,
            public_key: Some(k.into()),
        };
        assert_eq!(
            resolve_agent(&keys, &o, &by_name("agent")).unwrap(),
            (agent.public(), Some("agent".into()))
        );
        // A pasted key that is in the store is the local agent; another one is not local.
        assert_eq!(
            resolve_agent(&keys, &o, &by_key(&agent.public().to_hex())).unwrap(),
            (agent.public(), Some("agent".into()))
        );
        let far = KeyPair::generate().public();
        assert_eq!(
            resolve_agent(&keys, &o, &by_key(&format!(" {} ", far.to_hex()))).unwrap(),
            (far, None)
        );
        for (body, code) in [
            (by_name("owner"), "agent_is_owner"),
            (by_key(&o.to_hex()), "agent_is_owner"),
            (by_name("nobody"), "bad_agent"),
            (by_name("../keys/agent"), "bad_agent"),
            (by_name("faucet"), "bad_agent"),
            (by_key("02abc"), "bad_agent"),
            (by_key(&"zz".repeat(33)), "bad_agent"),
            (by_key(&format!("04{}", "11".repeat(32))), "bad_agent"),
            (AgentBody::default(), "bad_agent"),
            (
                AgentBody {
                    name: Some("agent".into()),
                    public_key: Some(far.to_hex()),
                },
                "bad_agent",
            ),
        ] {
            let e = resolve_agent(&keys, &o, &body).unwrap_err();
            assert_eq!(e.code, code, "{body:?}");
        }
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    #[test]
    fn funding_amounts_and_destinations_are_checked() {
        assert_eq!(funding_amount(None).unwrap(), None);
        assert_eq!(funding_amount(Some("")).unwrap(), None);
        assert_eq!(funding_amount(Some("amount_zec=")).unwrap(), None);
        assert_eq!(funding_amount(Some("amount_zec=0")).unwrap(), None);
        assert_eq!(
            funding_amount(Some("amount_zec=0.05")).unwrap(),
            Some(5_000_000)
        );
        for (q, code) in [
            ("amount_zec=0.123456789", "invalid_amount"),
            ("amount_zec=1e3", "invalid_amount"),
            ("amount_zec=21000001", "invalid_amount"),
            ("amount=1", "bad_query"),
            ("amount_zec=1&x=2", "bad_query"),
        ] {
            assert_eq!(funding_amount(Some(q)).unwrap_err().code, code, "{q}");
        }

        let net = &network::REGTEST;
        let t = p2pkh(net, &KeyPair::generate().public());
        assert!(check_destination(net, Custody::T, &t).is_ok());
        assert!(check_destination(net, Custody::Z, &t).is_ok());
        let (z, _, _) = allowit_zcash_shielded::profile::ZProfile::for_owner(
            net,
            &KeyPair::generate(),
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
            1,
        )
        .unwrap();
        // A unified address: the sweep of Custody Z pays it, the owner branch of Custody T does not.
        assert!(check_destination(net, Custody::Z, &z.address).is_ok());
        let e = classify(check_destination(net, Custody::T, &z.address).unwrap_err());
        assert_eq!((e.status, e.code.as_str()), (400, "bad_address"));
        // A broken checksum (Regtest and the testnet share their transparent prefixes).
        let mut broken = t.clone();
        let last = broken.pop().unwrap();
        broken.push(if last == 'a' { 'b' } else { 'a' });
        for bad in ["", "x", "t1 x", broken.as_str(), "tm../x", &z.address[..20]] {
            for custody in [Custody::T, Custody::Z] {
                let e = classify(check_destination(net, custody, bad).unwrap_err());
                assert_eq!((e.status, e.code.as_str()), (400, "bad_address"), "{bad}");
            }
        }
    }

    #[test]
    fn the_funding_view_carries_a_zip321_request_and_its_qr() {
        let net = &network::REGTEST;
        let addr = p2pkh(net, &KeyPair::generate().public());
        let v = funding_view(&addr, net, Some(5_000_000)).unwrap();
        assert_eq!(v["uri"], format!("zcash:{addr}?amount=0.05"));
        assert_eq!(v["amount_zec"], "0.05");
        assert_eq!(v["outside_wallet"], false);
        assert!(v["note"].as_str().unwrap().contains("faucet"));
        let size = v["qr"]["size"].as_u64().unwrap() as usize;
        assert_eq!((size - 17) % 4, 0);
        assert_eq!(v["qr"]["rows"].as_array().unwrap().len(), size);
        let v = funding_view(&addr, &network::TESTNET, None).unwrap();
        assert_eq!(v["uri"], format!("zcash:{addr}"));
        assert_eq!(
            (
                v["amount_zec"].clone(),
                v["outside_wallet"].clone(),
                v["note"].clone()
            ),
            (Value::Null, json!(true), Value::Null)
        );
    }

    #[tokio::test]
    async fn the_new_routes_are_guarded() {
        let (app, _) = test_app();
        for path in [
            "/owner/agents",
            "/owner/wallets",
            "/owner/wallets/t2abc/faucet",
            "/owner/wallets/t2abc/close",
        ] {
            let r = req("POST", path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "http://evil.example")
                .body(Body::from("{}"))
                .unwrap();
            let (s, _, v) = send(&app, r).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::FORBIDDEN, Some("cross_origin")),
                "{path}"
            );
            let r = req("POST", path)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from("{}"))
                .unwrap();
            assert_eq!(
                send(&app, r).await.0,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{path}"
            );
        }
        for path in [
            "/owner/wallets/t2a%2Fb/funding",
            "/owner/wallets/t2a%2Fb/agent",
            "/owner/wallets/t2a%2Fb/profile",
        ] {
            let (s, _, v) = send(&app, get(path)).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("bad_wallet")),
                "{path}"
            );
        }
        for (path, body) in [
            ("/owner/wallets/t2a%2Fb/faucet", r#"{"amount_zec":"1"}"#),
            ("/owner/wallets/t2a%2Fb/close", "{}"),
        ] {
            let (s, _, v) = send(&app, post_json(path, body)).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("bad_wallet")),
                "{path}"
            );
        }
        // A rebound host name is refused on the new reads as well.
        let r = axum::http::Request::builder()
            .uri("/owner/setup")
            .header(header::HOST, "rebound.example:8403")
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&app, r).await.0, StatusCode::FORBIDDEN);
        // The host does not answer: the setup says so in the console's shape.
        let (s, _, v) = send(&app, get("/owner/setup")).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_GATEWAY, Some("host_unreachable"))
        );
        // Bodies are checked before anything else.
        for (path, body, code) in [
            ("/owner/agents", r#"{"name":"Bad Name"}"#, "bad_name"),
            ("/owner/agents", r#"{}"#, "bad_body"),
            ("/owner/wallets", r#"{"policy_id":"reports"}"#, "bad_body"),
            (
                "/owner/wallets",
                r#"{"policy_id":"reports","source_hash":"00","params":{},"custody":"x","agent":{"name":"a"}}"#,
                "bad_body",
            ),
            // The hash the owner reviewed is required, and no field outside the contract is taken.
            (
                "/owner/wallets",
                r#"{"policy_id":"reports","params":{},"custody":"t","agent":{"name":"a"}}"#,
                "bad_body",
            ),
            (
                "/owner/wallets",
                r#"{"policy_id":"reports","source_hash":"00","params":{},"custody":"t","agent":{"name":"a"},"hash":"00"}"#,
                "bad_body",
            ),
            (
                "/owner/wallets/t2abc/faucet",
                r#"{"amount_zec":"0"}"#,
                "invalid_amount",
            ),
            (
                "/owner/wallets/t2abc/faucet",
                r#"{"amount_zec":"x"}"#,
                "invalid_amount",
            ),
        ] {
            let (s, _, v) = send(&app, post_json(path, body)).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some(code)),
                "{path} {body}"
            );
        }
    }

    #[tokio::test]
    async fn agent_keys_are_made_once_and_shown_by_their_public_key() {
        let keys = temp_store("agents");
        let (app, owner) = test_app_in(keys.clone());
        let (s, _, v) = send(&app, post_json("/owner/agents", r#"{"name":"agent-2"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let k = keys.load("agent-2").unwrap();
        assert_eq!(
            v,
            json!({ "name": "agent-2", "public_key": k.public().to_hex() })
        );
        assert!(!v.to_string().contains(&k.secret_hex()));
        let (s, _, v) = send(&app, post_json("/owner/agents", r#"{"name":"agent-2"}"#)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::CONFLICT, Some("key_exists"))
        );
        // The list of agents leaves out the owner's key and the faucet's.
        std::fs::write(keys.dir.join("owner.key"), owner.secret_hex()).unwrap();
        keys.create("faucet").unwrap();
        let faucet = faucet_key(&keys, &network::REGTEST).map(|f| f.public());
        let agents = local_agents(&keys, &owner.public(), faucet.as_ref());
        assert_eq!(agents, vec![("agent-2".to_string(), k.public())]);
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    #[tokio::test]
    async fn a_new_wallet_refuses_the_owners_key_as_agent_before_the_host() {
        let (app, owner) = test_app_in(temp_store("neww"));
        let body = json!({
            "policy_id": "reports", "source_hash": "00", "params": {}, "custody": "t",
            "agent": { "public_key": owner.public().to_hex() },
        });
        let (s, _, v) = send(&app, post_json("/owner/wallets", &body.to_string())).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("agent_is_owner"))
        );
        let body = json!({
            "policy_id": "reports", "source_hash": "00", "params": {}, "custody": "z", "agent": { "public_key": "02" },
        });
        let (s, _, v) = send(&app, post_json("/owner/wallets", &body.to_string())).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_agent"))
        );
        // A valid agent reaches the host, which does not answer here.
        let body = json!({
            "policy_id": "reports", "source_hash": "00", "params": {}, "custody": "t",
            "agent": { "public_key": KeyPair::generate().public().to_hex() },
        });
        let (s, _, v) = send(&app, post_json("/owner/wallets", &body.to_string())).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_GATEWAY, Some("host_unreachable"))
        );
    }

    /// A wallet whose profile is in the console's store: the funding, agent and profile views
    /// need neither the host nor the node, and a wallet of another owner is refused.
    #[tokio::test]
    async fn wallet_views_are_the_owners_only_and_show_no_secret() {
        let keys = temp_store("views");
        let (app, owner) = test_app_in(keys.clone());
        let net = &network::REGTEST;
        let agent = keys.create("agent").unwrap();
        let server = KeyPair::generate().public();
        let (mine, _) =
            allowit_zcash::wallet::WalletProfile::for_owner(net, &owner, agent.public(), server, 0)
                .unwrap();
        let (theirs, _) = allowit_zcash::wallet::WalletProfile::for_owner(
            net,
            &KeyPair::generate(),
            agent.public(),
            server,
            0,
        )
        .unwrap();
        keys.save_profile(&mine).unwrap();
        keys.save_profile(&theirs).unwrap();

        let a = &mine.address;
        let (s, _, v) = send(
            &app,
            get(&format!("/owner/wallets/{a}/funding?amount_zec=0.05")),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["address"], a.as_str());
        assert_eq!(v["uri"], format!("zcash:{a}?amount=0.05"));
        assert_eq!(v["outside_wallet"], false);
        let (s, _, v) = send(&app, get(&format!("/owner/wallets/{a}/funding?x=1"))).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_query"))
        );

        let (s, _, v) = send(&app, get(&format!("/owner/wallets/{a}/agent"))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["public_key"], agent.public().to_hex());
        assert_eq!(v["local_name"], "agent");
        assert_eq!(v["server_key"], server.to_hex());
        assert_eq!(v["host_url"], "http://127.0.0.1:9");
        assert_eq!(
            v["prompt_line"],
            format!(
                "Pay within my Allowit wallet on Zcash. Run: azc agent help {a} --host http://127.0.0.1:9"
            )
        );
        assert_eq!(v["share"], json!({ "needed": false, "file": null }));
        assert!(!v.to_string().contains(&agent.secret_hex()));

        let (s, h, v) = send(&app, get(&format!("/owner/wallets/{a}/profile"))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(
            h[header::CONTENT_DISPOSITION],
            format!("attachment; filename=\"{a}.json\"").as_str()
        );
        assert_eq!(v["address"], a.as_str());
        let text = v.to_string();
        assert!(!text.contains(&owner.secret_hex()) && !text.contains(&agent.secret_hex()));

        // No faucet key beside this store: refused before the node is asked.
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/wallets/{a}/faucet"),
                r#"{"amount_zec":"0.05"}"#,
            ),
        )
        .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::CONFLICT, Some("no_faucet"))
        );
        // A destination of another network is refused before anything is paused.
        let mut other = p2pkh(net, &owner.public());
        let last = other.pop().unwrap();
        other.push(if last == 'a' { 'b' } else { 'a' });
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/wallets/{a}/close"),
                &json!({ "to": other }).to_string(),
            ),
        )
        .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_address"))
        );

        let t = &theirs.address;
        for r in [
            get(&format!("/owner/wallets/{t}/funding")),
            get(&format!("/owner/wallets/{t}/agent")),
            get(&format!("/owner/wallets/{t}/profile")),
            post_json(
                &format!("/owner/wallets/{t}/faucet"),
                r#"{"amount_zec":"1"}"#,
            ),
            post_json(&format!("/owner/wallets/{t}/close"), "{}"),
        ] {
            let uri = r.uri().to_string();
            let (s, _, v) = send(&app, r).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::FORBIDDEN, Some("not_owner")),
                "{uri}"
            );
        }
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    #[test]
    fn a_custody_z_agent_on_another_machine_needs_the_handover_file() {
        let keys = temp_store("handover");
        let net = &network::REGTEST;
        let owner = KeyPair::generate();
        let far = KeyPair::generate().public();
        let (z, _, _) = allowit_zcash_shielded::profile::ZProfile::for_owner(
            net,
            &owner,
            far,
            KeyPair::generate().public(),
            0,
            1,
        )
        .unwrap();
        let p = Profile::Z(z.clone());
        let v = agent_view(&keys, &owner.public(), &p, "http://h");
        assert_eq!(v["share"], json!({ "needed": true, "file": null }));
        assert_eq!(v["local_name"], Value::Null);
        let file = handover_path(&keys, &z.address);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "share").unwrap();
        let v = agent_view(&keys, &owner.public(), &p, "http://h");
        assert_eq!(v["share"]["file"], file.display().to_string());
        assert!(!v.to_string().contains("\"share\":\"share\""));
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    /// The whole Custody T setup against a host served in this process (its chain in memory):
    /// the setup view, a new agent key, a new wallet at the first free index and its views.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_custody_t_wallet_is_created_from_the_console_against_a_real_host() {
        use allowit_zcash_host::{
            Engine, EngineConfig,
            evidence::{FixedMarketplace, StubModel, StubScores},
            store::Store,
        };
        let keys = temp_store("host");
        let root = keys.dir.parent().unwrap().to_path_buf();
        let server_pair = KeyPair::generate();
        let server_key = server_pair.public().to_hex();
        let engine = Engine::new(
            EngineConfig::regtest(),
            server_pair,
            Arc::new(allowit_zcash::chain::MemoryChain::new(1)),
            Store::open(&root.join("host")).unwrap(),
            Box::new(FixedMarketplace(vec![])),
            Box::new(StubModel(StubScores::scenario())),
        );
        let host_app = allowit_zcash_host::api::router(Arc::new(Mutex::new(engine)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, host_app).await.unwrap() });

        let owner = KeyPair::generate();
        let app = Arc::new(App {
            host: HostClient::new(&url),
            keys: keys.clone(),
            rpc: "http://127.0.0.1:9".into(),
            owner: owner.clone(),
            guard: guard_v4(),
            owner_lock: Mutex::new(()),
            session: Mutex::new(None),
            signin: Mutex::new(SignIn::with_session(TEST_TOKEN, TEST_ADDRESS)),
            drafts: Mutex::new(DraftStore::load(&keys.dir).unwrap()),
            model: None,
        });

        let (s, _, setup) = send(&app, get("/owner/setup")).await;
        assert_eq!(s, StatusCode::OK, "{setup}");
        assert_eq!(setup["network"]["id"], network::REGTEST.id);
        assert_eq!(setup["host_url"], url.as_str());
        assert_eq!(setup["custodies"][0]["available"], true);
        assert_eq!(
            setup["custodies"][1]["available"], false,
            "this host serves no Custody Z"
        );
        assert_eq!(setup["agents"], json!([]));
        assert_eq!(setup["faucet"]["available"], false);
        assert_eq!(setup["agent_setup_line"], agent_setup_line(&url));

        let (s, _, a) = send(&app, post_json("/owner/agents", r#"{"name":"agent"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{a}");
        let (_, _, setup) = send(&app, get("/owner/setup")).await;
        assert_eq!(setup["agents"], json!([a.clone()]));

        let info = app.host.info().unwrap();
        let reports = info["policies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "reports")
            .unwrap()
            .clone();
        let mut params = reports["example_params"].as_object().unwrap().clone();
        params.insert("topic".into(), json!("vault"));
        let hash = reports["hash"].as_str().unwrap().to_string();
        // A source the owner did not review is never signed: nothing is created.
        let stale = json!({ "policy_id": "reports", "source_hash": "00".repeat(32),
            "params": params, "custody": "t", "agent": { "name": "agent" } });
        let (s, _, v) = send(&app, post_json("/owner/wallets", &stale.to_string())).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::CONFLICT, Some("policy_changed")),
            "{v}"
        );
        let body = json!({ "policy_id": "reports", "source_hash": hash, "params": params,
            "custody": "t", "agent": { "name": "agent" } });
        let (s, _, w0) = send(&app, post_json("/owner/wallets", &body.to_string())).await;
        assert_eq!(s, StatusCode::OK, "{w0}");
        assert_eq!(w0["custody"], "t");
        assert_eq!(w0["version"], 1);
        assert_eq!(w0["agent_public_key"], a["public_key"]);
        assert_eq!(w0["share_file"], Value::Null);
        let agent_pk = PubKey::from_hex(a["public_key"].as_str().unwrap()).unwrap();
        let server = PubKey::from_hex(&server_key).unwrap();
        let at =
            |i| wallet_address(&network::REGTEST, &owner, agent_pk, server, i, Custody::T).unwrap();
        assert_eq!(w0["address"], at(0));

        // The same agent again: the host serves index 0, so the console takes index 1.
        let (s, _, w1) = send(&app, post_json("/owner/wallets", &body.to_string())).await;
        assert_eq!(s, StatusCode::OK, "{w1}");
        assert_eq!(w1["address"], at(1));
        // An index the host serves is refused by the host, with its status and code.
        let mut again = body.clone();
        again["index"] = json!(0);
        let (s, _, v) = send(&app, post_json("/owner/wallets", &again.to_string())).await;
        assert!(s.is_client_error(), "{s} {v}");
        // A policy the host does not have, and Custody Z on this host.
        let mut odd = body.clone();
        odd["policy_id"] = json!("nope");
        let (s, _, v) = send(&app, post_json("/owner/wallets", &odd.to_string())).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("unknown_policy"))
        );
        let mut z = body.clone();
        z["custody"] = json!("z");
        let (s, _, v) = send(&app, post_json("/owner/wallets", &z.to_string())).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::CONFLICT, Some("custody_unavailable"))
        );

        // The owner's parameters are the approved ones; the views follow.
        let addr = w0["address"].as_str().unwrap().to_string();
        let (s, _, v) = send(&app, get(&format!("/api/wallets/{addr}"))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["config"]["params"]["topic"], "vault");
        assert_eq!(v["config"]["source_hash"], hash.as_str());

        // Close of a Custody T wallet to a unified address: refused before the pause, so the
        // wallet stays at version 1, not paused.
        let (zp, _, _) = allowit_zcash_shielded::profile::ZProfile::for_owner(
            &network::REGTEST,
            &KeyPair::generate(),
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
            1,
        )
        .unwrap();
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/wallets/{addr}/close"),
                &json!({ "to": zp.address }).to_string(),
            ),
        )
        .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_address")),
            "{v}"
        );
        let (_, _, v) = send(&app, get(&format!("/api/wallets/{addr}"))).await;
        assert_eq!(
            (
                v["config"]["version"].clone(),
                v["config"]["paused"].clone(),
                v["config"]["closed"].clone()
            ),
            (json!(1), json!(false), json!(false)),
            "{v}"
        );
        let (s, _, v) = send(&app, get(&format!("/owner/wallets/{addr}/agent"))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["server_key"], server_key.as_str());
        assert_eq!(v["local_name"], "agent");
        let (s, _, v) = send(&app, get(&format!("/owner/wallets/{addr}/funding"))).await;
        assert_eq!(
            (s, v["uri"].clone()),
            (StatusCode::OK, json!(format!("zcash:{addr}")))
        );
        let _ = std::fs::remove_dir_all(root);
    }

    const SELLER: &str = "tmYqqGpKMJFwTj7SqfDHkPyuJry9jCcH6p4";
    const EXAMPLES: [&str; 3] = [
        "Pay the research supplier at most 0.002 per payment and 0.01 per day, only to tmYqqGpKMJFwTj7SqfDHkPyuJry9jCcH6p4",
        "Pay our approved vendors up to 0.005 ZEC per invoice and 0.02 a day",
        "Swap up to 0.01 ZEC a day",
    ];

    fn text_body(text: &str) -> String {
        json!({ "text": text }).to_string()
    }

    /// A console whose `drafts.json` could not be read answers 503 to a new draft and leaves the
    /// file as it was.
    #[tokio::test]
    async fn an_unreadable_draft_store_refuses_writes() {
        let keys = temp_store("drafts-na");
        let (app, _) = test_app_in(keys.clone());
        std::fs::create_dir_all(&keys.dir).unwrap();
        std::fs::write(keys.dir.join("drafts.json"), b"kept").unwrap();
        *app.drafts.lock().unwrap() = DraftStore::unavailable(&keys.dir);
        let (s, _, v) = send(&app, post_json("/owner/drafts", &text_body(EXAMPLES[2]))).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("drafts_unavailable")),
            "{v}"
        );
        assert_eq!(
            std::fs::read(keys.dir.join("drafts.json")).unwrap(),
            b"kept"
        );
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    /// A model whose answer is a function of its input; no network.
    struct Says(fn(&str) -> Result<String>);

    impl gemini::Model for Says {
        fn name(&self) -> String {
            "test model".into()
        }
        fn ask(&self, _: &str, input: &str) -> Result<String> {
            (self.0)(input)
        }
    }

    fn with_model(app: Shared, m: Says) -> Shared {
        let mut a = Arc::try_unwrap(app)
            .ok()
            .expect("one owner of the test app");
        a.model = Some(Arc::new(m));
        Arc::new(a)
    }

    /// With a model, its draft and its reply stand; a follow-up shows it the current draft.
    #[tokio::test]
    async fn the_model_drafts_the_policy() {
        let (app, _) = test_app_in(temp_store("model-ok"));
        let app = with_model(
            app,
            Says(|input| {
                let per = if input.contains("Current draft: policy invoices") {
                    0.001
                } else {
                    0.005
                };
                Ok(
                    json!({ "policy": "invoices", "per_payment_zec": per, "total_zec": 0.05,
                    "addresses": [], "reply": "The agent may pay invoices. Which vendor?" })
                    .to_string(),
                )
            }),
        );
        let (s, _, v) = send(
            &app,
            post_json("/owner/drafts", &text_body("bills, 0.005 each")),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let d = v["draft"].clone();
        assert_eq!(d["params"]["payment_limit"], 500_000);
        assert_eq!(
            d["conversation"][1]["text"],
            "The agent may pay invoices. Which vendor?"
        );
        let id = d["id"].as_str().unwrap();
        let (s, _, v) = send(
            &app,
            post_json(&format!("/owner/drafts/{id}/messages"), &text_body("less")),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["draft"]["params"]["payment_limit"], 100_000);
        assert_eq!(v["draft"]["revision"], 2);
    }

    /// A failing model, or one that invents a value, leaves the owner's words to the reader;
    /// words the reader cannot read are still refused.
    #[tokio::test]
    async fn a_failing_or_inventing_model_falls_back_to_the_owners_words() {
        let (app, _) = test_app_in(temp_store("model-err"));
        let app = with_model(app, Says(|_| Err(anyhow!("timeout: global"))));
        let (s, _, v) = send(&app, post_json("/owner/drafts", &text_body(EXAMPLES[2]))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["draft"]["policy_id"], "swaps");
        let (s, _, v) = send(&app, post_json("/owner/drafts", &text_body("hi"))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");

        let (app, _) = test_app_in(temp_store("model-forge"));
        let app = with_model(
            app,
            Says(|_| {
                Ok(
                    json!({ "policy": "swaps", "daily_zec": 5, "addresses": ["0xdeadbeef"],
                    "reply": "ok" })
                    .to_string(),
                )
            }),
        );
        let (s, _, v) = send(&app, post_json("/owner/drafts", &text_body(EXAMPLES[2]))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["draft"]["params"]["daily_spending_limit"], 1_000_000);
        assert_ne!(v["draft"]["conversation"][1]["text"], "ok");
    }

    /// The agent's CLI pairs with a draft by its code, without a browser Origin.
    #[tokio::test]
    async fn the_agent_pairs_with_a_draft() {
        let keys = temp_store("pair");
        let (app, owner) = test_app_in(keys.clone());
        let (_, _, v) = send(&app, post_json("/owner/drafts", &text_body(EXAMPLES[0]))).await;
        let d = v["draft"].clone();
        let id = d["id"].as_str().unwrap().to_string();
        let code = d["pairing"].as_str().unwrap().to_string();
        assert_eq!(code.len(), 32);
        let pair = |code: &str, key: &str| {
            post_json(
                &format!("/pair/{code}"),
                &json!({ "public_key": key }).to_string(),
            )
        };
        let agent = KeyPair::generate().public().to_hex();

        let (s, _, v) = send(&app, pair("00", &agent)).await;
        assert_eq!(
            (s, v["error"].clone()),
            (StatusCode::NOT_FOUND, json!("no_pairing"))
        );
        let own = owner.public().to_hex();
        let (s, _, v) = send(&app, pair(&code, &own)).await;
        assert_eq!(
            (s, v["error"].clone()),
            (StatusCode::BAD_REQUEST, json!("own_key"))
        );
        let (s, _, v) = send(&app, pair(&code, "02zz")).await;
        assert_eq!(
            (s, v["error"].clone()),
            (StatusCode::BAD_REQUEST, json!("bad_key"))
        );
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/pair/{code}"),
                &json!({ "public_key": agent, "x": 1 }).to_string(),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

        // No Origin header: the request is the CLI's.
        let (s, _, v) = send(&app, pair(&code, &agent)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], true);
        assert_eq!(v["policy"], d["title"]);
        let (_, _, v) = send(&app, get(&format!("/owner/drafts/{id}"))).await;
        assert_eq!(v["draft"]["agent"], json!(agent));
        // The same agent again is fine; another one is refused.
        let (s, _, _) = send(&app, pair(&code, &agent)).await;
        assert_eq!(s, StatusCode::OK);
        let other = KeyPair::generate().public().to_hex();
        let (s, _, v) = send(&app, pair(&code, &other)).await;
        assert_eq!(
            (s, v["error"].clone()),
            (StatusCode::CONFLICT, json!("agent_set"))
        );

        // A signed draft takes no agent.
        let (_, _, v) = send(&app, post_json("/owner/drafts", &text_body(EXAMPLES[1]))).await;
        let mut d2: Draft = serde_json::from_value(v["draft"].clone()).unwrap();
        d2.wallet = Some("t2Wallet".into());
        let code2 = d2.pairing.clone().unwrap();
        app.drafts.lock().unwrap().put(d2).unwrap();
        let (s, _, v) = send(&app, pair(&code2, &other)).await;
        assert_eq!(
            (s, v["error"].clone()),
            (StatusCode::CONFLICT, json!("draft_signed"))
        );
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    /// A draft saved before pairing gets its code at its first read.
    #[tokio::test]
    async fn an_older_draft_gets_a_pairing_code() {
        let keys = temp_store("pair-old");
        let (app, _) = test_app_in(keys.clone());
        let (_, _, v) = send(&app, post_json("/owner/drafts", &text_body(EXAMPLES[0]))).await;
        let mut d: Draft = serde_json::from_value(v["draft"].clone()).unwrap();
        d.pairing = None;
        let id = d.id.clone();
        app.drafts.lock().unwrap().put(d).unwrap();
        let (_, _, v) = send(&app, get(&format!("/owner/drafts/{id}"))).await;
        let code = v["draft"]["pairing"].as_str().unwrap().to_string();
        assert_eq!(code.len(), 32);
        let (_, _, v) = send(&app, get(&format!("/owner/drafts/{id}"))).await;
        assert_eq!(v["draft"]["pairing"], json!(code));
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    #[tokio::test]
    async fn drafts_are_created_refined_linked_and_deleted() {
        let keys = temp_store("drafts");
        let (app, _) = test_app_in(keys.clone());
        let (s, _, v) = send(&app, get("/owner/drafts")).await;
        assert_eq!((s, v), (StatusCode::OK, json!({ "drafts": [] })));

        let (s, _, v) = send(&app, post_json("/owner/drafts", &text_body(EXAMPLES[0]))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let d = v["draft"].clone();
        let id = d["id"].as_str().unwrap().to_string();
        assert_eq!(d["policy_id"], "reports");
        assert_eq!(d["revision"], 1);
        assert_eq!(d["params"]["report_limit"], 200_000);
        assert_eq!(d["params"]["evidence_sellers"], json!([SELLER]));
        assert_eq!(d["wallet"], Value::Null);
        assert_eq!(d["conversation"][0]["role"], "owner");
        assert_eq!(d["conversation"][1]["role"], "allowit");
        assert!(d["workflow"].as_array().unwrap().len() >= 6);

        let (_, _, v2) = send(&app, post_json("/owner/drafts", &text_body(EXAMPLES[2]))).await;
        let id2 = v2["draft"]["id"].as_str().unwrap().to_string();

        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/drafts/{id}/messages"),
                &text_body("Make it 0.1 in total"),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["draft"]["revision"], 2);
        assert_eq!(v["draft"]["params"]["lifetime_spending_limit"], 10_000_000);
        assert_eq!(v["draft"]["params"]["report_limit"], 200_000);
        assert_eq!(v["draft"]["conversation"].as_array().unwrap().len(), 4);

        // Newest first: the refined draft was changed last.
        let (_, _, l) = send(&app, get("/owner/drafts")).await;
        let ids: Vec<&str> = l["drafts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&id.as_str()) && ids.contains(&id2.as_str()));

        let (s, _, g) = send(&app, get(&format!("/owner/drafts/{id}"))).await;
        assert_eq!(
            (s, g["draft"]["revision"].clone()),
            (StatusCode::OK, json!(2))
        );

        // The store survives a restart of the console.
        let (again, _) = test_app_in(keys.clone());
        let (_, _, g2) = send(&again, get(&format!("/owner/drafts/{id}"))).await;
        assert_eq!(g2, g);

        let link = |w: &str| json!({ "wallet": w }).to_string();
        let (s, _, v) = send(
            &app,
            post_json(&format!("/owner/drafts/{id}/wallet"), &link("t1abc")),
        )
        .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_wallet"))
        );
        // A link is checked with the host (see the real-host test); here the draft is linked in
        // the store, as a link leaves it.
        {
            let mut store = app.drafts.lock().unwrap();
            let mut d = store.get(&id).unwrap().clone();
            d.wallet = Some(SELLER.into());
            store.put(d).unwrap();
        }
        let other = TAddress::P2pkh([7u8; 20]).encode(&network::REGTEST);
        let (s, _, v) = send(
            &app,
            post_json(&format!("/owner/drafts/{id}/wallet"), &link(&other)),
        )
        .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::CONFLICT, Some("draft_signed"))
        );
        // Linking the same wallet again checks it with the host, which this test does not run.
        let (s, _, _) = send(
            &app,
            post_json(&format!("/owner/drafts/{id}/wallet"), &link(SELLER)),
        )
        .await;
        assert!(s.is_server_error(), "{s}");
        let (s, _, v) = send(&app, post_json(&format!("/owner/drafts/{id}/delete"), "{}")).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::CONFLICT, Some("draft_signed"))
        );

        let (s, _, v) = send(&app, post_json(&format!("/owner/drafts/{id2}/delete"), "")).await;
        assert_eq!((s, v), (StatusCode::OK, json!({ "deleted": true })));
        let (s, _, v) = send(&app, get(&format!("/owner/drafts/{id2}"))).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("no_draft"))
        );
        let (_, _, l) = send(&test_app_in(keys.clone()).0, get("/owner/drafts")).await;
        assert_eq!(l["drafts"].as_array().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    #[tokio::test]
    async fn draft_requests_are_checked() {
        let keys = temp_store("drafts-bad");
        let (app, _) = test_app_in(keys.clone());
        for bad in [
            text_body(""),
            text_body("   "),
            text_body(&"a".repeat(2001)),
        ] {
            let (s, _, v) = send(&app, post_json("/owner/drafts", &bad)).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("bad_text"))
            );
        }
        let long = format!("Swap {}", "a".repeat(1995));
        let (s, _, _) = send(&app, post_json("/owner/drafts", &text_body(&long))).await;
        assert_eq!(s, StatusCode::OK);
        // Text that says nothing the console reads makes no draft.
        for unclear in ["hi", &"a".repeat(2000), "What can my agent spend today?"] {
            let (s, _, v) = send(&app, post_json("/owner/drafts", &text_body(unclear))).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::UNPROCESSABLE_ENTITY, Some("not_understood"))
            );
        }
        let (_, _, l) = send(&app, get("/owner/drafts")).await;
        assert_eq!(l["drafts"].as_array().unwrap().len(), 1);
        for bad in [r#"{"text":"x","policy":"swaps"}"#, "{}", "not json"] {
            let (s, _, v) = send(&app, post_json("/owner/drafts", bad)).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("bad_body")),
                "{bad}"
            );
        }
        let big = text_body(&"\\u0000".repeat(3000));
        let (s, _, _) = send(&app, post_json("/owner/drafts", &big)).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
        for path in [
            "/owner/drafts/d_00000000/messages",
            "/owner/drafts/nope/messages",
        ] {
            let (s, _, v) = send(&app, post_json(path, &text_body("hello"))).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::NOT_FOUND, Some("no_draft"))
            );
        }
        let (s, _, v) = send(&app, post_json("/owner/drafts/d_00000000/delete", "{}")).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("no_draft"))
        );
        let (s, _, v) = send(
            &app,
            post_json(
                "/owner/drafts/d_00000000/wallet",
                r#"{"wallet":"x","extra":1}"#,
            ),
        )
        .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_body"))
        );
        // The console's guards hold for drafts: JSON from its own page only.
        let r = req("POST", "/owner/drafts")
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from(text_body("hi")))
            .unwrap();
        assert_eq!(send(&app, r).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let r = req("POST", "/owner/drafts")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, "http://evil.example")
            .body(Body::from(text_body("hi")))
            .unwrap();
        assert_eq!(send(&app, r).await.0, StatusCode::FORBIDDEN);
        let _ = std::fs::remove_dir_all(keys.dir.parent().unwrap());
    }

    /// Each example draft's parameters create a wallet unchanged, through `POST /owner/wallets`
    /// against a host served in this process: the host checks the parameters' keys and types
    /// against the policy source. The signed wallet is then linked to its draft.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn draft_params_create_wallets_against_a_real_host() {
        use allowit_zcash_host::{
            Engine, EngineConfig,
            evidence::{FixedMarketplace, StubModel, StubScores},
            store::Store,
        };
        let keys = temp_store("drafts-host");
        let root = keys.dir.parent().unwrap().to_path_buf();
        let engine = Engine::new(
            EngineConfig::regtest(),
            KeyPair::generate(),
            Arc::new(allowit_zcash::chain::MemoryChain::new(1)),
            Store::open(&root.join("host")).unwrap(),
            Box::new(FixedMarketplace(vec![])),
            Box::new(StubModel(StubScores::scenario())),
        );
        let host_app = allowit_zcash_host::api::router(Arc::new(Mutex::new(engine)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, host_app).await.unwrap() });
        let app = Arc::new(App {
            host: HostClient::new(&url),
            keys: keys.clone(),
            rpc: "http://127.0.0.1:9".into(),
            owner: KeyPair::generate(),
            guard: guard_v4(),
            owner_lock: Mutex::new(()),
            session: Mutex::new(None),
            signin: Mutex::new(SignIn::with_session(TEST_TOKEN, TEST_ADDRESS)),
            drafts: Mutex::new(DraftStore::load(&keys.dir).unwrap()),
            model: None,
        });
        let (s, _, a) = send(&app, post_json("/owner/agents", r#"{"name":"agent"}"#)).await;
        assert_eq!(s, StatusCode::OK, "{a}");
        let info = app.host.info().unwrap();
        let mut linked: Option<Value> = None;
        for (text, policy) in EXAMPLES.iter().zip(["reports", "invoices", "swaps"]) {
            let (_, _, v) = send(&app, post_json("/owner/drafts", &text_body(text))).await;
            let d = v["draft"].clone();
            assert_eq!(d["policy_id"], policy);
            let hash = info["policies"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["id"] == policy)
                .unwrap()["hash"]
                .clone();
            let body = json!({ "policy_id": d["policy_id"], "source_hash": hash,
                "params": d["params"], "custody": "t", "agent": { "name": "agent" } });
            let (s, _, w) = send(&app, post_json("/owner/wallets", &body.to_string())).await;
            assert_eq!(s, StatusCode::OK, "{policy}: {w}");
            let id = d["id"].as_str().unwrap();
            let link = |id: &str, w: &Value| {
                post_json(
                    &format!("/owner/drafts/{id}/wallet"),
                    &json!({ "wallet": w }).to_string(),
                )
            };
            // A wallet the owner does not have is refused, and so is one of another policy.
            let (s, _, v) = send(&app, link(id, &json!(SELLER))).await;
            assert!(s.is_client_error() || s.is_server_error(), "{s} {v}");
            if let Some(prev) = &linked {
                let (s, _, v) = send(&app, link(id, &prev["address"])).await;
                assert_eq!(
                    (s, v["error"].as_str()),
                    (StatusCode::CONFLICT, Some("policy_mismatch")),
                    "{v}"
                );
            }
            let (s, _, l) = send(&app, link(id, &w["address"])).await;
            assert_eq!(s, StatusCode::OK, "{l}");
            assert_eq!(l["draft"]["wallet"], w["address"]);
            assert_eq!(l["draft"]["signed_revision"], 1, "{l}");
            // A second draft of the same policy cannot take the same wallet.
            let (_, _, v2) = send(&app, post_json("/owner/drafts", &text_body(text))).await;
            let id2 = v2["draft"]["id"].as_str().unwrap();
            let (s, _, v) = send(&app, link(id2, &w["address"])).await;
            assert_eq!(
                (s, v["error"].as_str()),
                (StatusCode::CONFLICT, Some("wallet_linked")),
                "{v}"
            );
            linked = Some(w);
        }

        // A message to a signed policy proposes a change, from the rules its wallet holds; the
        // owner signs it with the wallet's parameters endpoint.
        let w = linked.unwrap();
        let addr = w["address"].as_str().unwrap().to_string();
        let (_, _, l) = send(&app, get("/owner/drafts")).await;
        let signed = l["drafts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["wallet"] == w["address"])
            .unwrap()
            .clone();
        let id = signed["id"].as_str().unwrap();
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/drafts/{id}/messages"),
                &text_body("Make it 0.03 a day"),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["draft"]["params"]["daily_spending_limit"], 3_000_000);
        // A second message before signing changes the pending proposal: both changes hold.
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/drafts/{id}/messages"),
                &text_body("slippage 0.5%"),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let proposal = v["draft"].clone();
        assert_eq!(proposal["wallet"], w["address"]);
        assert_eq!(proposal["policy_id"], "swaps");
        assert_eq!(proposal["params"]["daily_spending_limit"], 3_000_000);
        assert_eq!(proposal["params"]["max_slippage_bps"], 50);
        assert_eq!(proposal["revision"], 3);
        // Linking the same wallet before the change is signed leaves the change pending: the
        // wallet does not hold its parameters yet.
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/drafts/{id}/wallet"),
                &json!({ "wallet": addr }).to_string(),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["draft"]["signed_revision"], 1);
        assert_eq!(v["draft"]["revision"], 3);
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/wallets/{addr}/params"),
                &json!({ "params": proposal["params"], "base_version": w["version"] }).to_string(),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (_, _, v) = send(&app, get(&format!("/api/wallets/{addr}"))).await;
        assert_eq!(v["config"]["params"]["daily_spending_limit"], 3_000_000);
        assert_eq!(v["config"]["params"]["max_slippage_bps"], 50);
        assert_eq!(proposal["signed_revision"], 1);
        // The signed change is marked on the draft by linking the same wallet again.
        let (s, _, v) = send(
            &app,
            post_json(
                &format!("/owner/drafts/{id}/wallet"),
                &json!({ "wallet": addr }).to_string(),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["draft"]["signed_revision"], 3);
        let _ = std::fs::remove_dir_all(root);
    }

    /// A Custody Z wallet's address, an Orchard-only unified address, can be linked to its draft.
    #[test]
    fn a_draft_links_transparent_and_shielded_wallets() {
        let (zp, _, _) = allowit_zcash_shielded::profile::ZProfile::for_owner(
            &network::REGTEST,
            &KeyPair::generate(),
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
            1,
        )
        .unwrap();
        assert!(wallet_address_form(&zp.address), "{}", zp.address);
        assert!(wallet_address_form(SELLER));
        assert!(!wallet_address_form("t1abc"));
        assert!(!wallet_address_form(&format!("{}x", zp.address)));
        assert!(!wallet_address_form(""));
    }
}
