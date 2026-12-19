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

use allowit_zcash::{chain::ZebraRpc, keys::KeyPair, owner::Take, units};
use allowit_zcash_shielded::profile::Profile;
use anyhow::{Context, Result, anyhow};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use crate::{
    HostClient, HostRefusal, Keystore, answer, change_config, network_of, owner_session, p2pkh,
    profile_of, sweep, withdraw,
};

const PAGE: &str = include_str!("../console/index.html");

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
        .route("/", get(page))
        .route("/fonts/{name}", get(font))
        .route("/api/{*path}", get(proxy))
        .route("/owner", get(owner_info))
        .route("/owner/wallets/{addr}/params", post(set_params))
        .route("/owner/wallets/{addr}/pause", post(pause))
        .route("/owner/wallets/{addr}/resume", post(resume))
        .route("/owner/wallets/{addr}/withdraw", post(withdraw_funds))
        .route("/owner/wallets/{addr}/close", post(close))
        .route("/owner/answers", post(answer_question))
        .fallback(|| async { ConsoleError::new(404, "not_found", "no such page") })
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

async fn guard(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let mut resp = match app.guard.check(req.method(), req.headers()) {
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

async fn page() -> Response {
    (
        [
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Html(PAGE),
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
        let net = network_of(&owned_profile(app, &addr)?)?;
        let to = non_empty(to).unwrap_or_else(|| p2pkh(net, &app.owner.public()));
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

/// Pauses, sweeps everything to the owner's address and closes, as `azc wallet close` does.
async fn close(
    State(app): State<Shared>,
    Path(addr): Path<String>,
) -> Result<Json<Value>, ConsoleError> {
    check_wallet(&addr)?;
    let v = owner_action(&app, move |app| {
        let w = owned_view(app, &addr)?;
        if w["config"]["closed"] == json!(true) {
            return Err(refuse(409, "wallet_closed", "the wallet is closed already"));
        }
        let net = app.host.network()?;
        if w["config"]["paused"] != json!(true) {
            change_config(&app.host, &app.keys, &app.owner, &addr, |a| {
                a.paused = true;
                Ok(())
            })?;
        }
        let to = p2pkh(net, &app.owner.public());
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
    let app = Arc::new(App {
        host,
        keys,
        rpc,
        owner,
        guard: Guard::for_addr(bound),
        owner_lock: Mutex::new(()),
        session: Mutex::new(None),
    });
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

    fn req(method: &str, uri: &str) -> axum::http::request::Builder {
        axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8403")
    }

    #[tokio::test]
    async fn router_serves_the_page_and_guards_the_rest() {
        let (app, _) = test_app();
        let (s, h, v) = send(&app, req("GET", "/").body(Body::empty()).unwrap()).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            h[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
        assert!(v.as_str().unwrap().contains("Allowit owner console"));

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
}
