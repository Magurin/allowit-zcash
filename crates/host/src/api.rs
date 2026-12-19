//! HTTP API of the host. Every handler runs the engine on a blocking thread, because the chain
//! client and the store are synchronous.
//!
//! One mutex guards the engine. Reads reconcile with the ledger only; the venue is called by the
//! background loop and `POST /reconcile` (status, deposit submit, each operation at most once per
//! `venue_poll_seconds`), by `POST /requests/{id}/sign` (the first deposit submit), and for a
//! swap's quote by `POST /requests` outside the lock.

use std::sync::{Arc, Mutex};

use allowit_zcash::proof::Signed;
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    engine::{Engine, Faults, HostError, HostResult, Prefetched},
    messages::{
        AGENT_PROOF_HEADER, Activate, AgentSignatures, Answer, Approval, ChallengeRequest,
        PayRequest, SignIn,
    },
};
use allowit_zcash_shielded::session::AgentShares;

pub type Shared = Arc<Mutex<Engine>>;

impl IntoResponse for HostError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            status,
            Json(json!({ "error": self.code, "message": self.message })),
        )
            .into_response()
    }
}

async fn run<T: Send + 'static>(
    engine: Shared,
    f: impl FnOnce(&mut Engine) -> HostResult<T> + Send + 'static,
) -> HostResult<T> {
    tokio::task::spawn_blocking(move || {
        let mut e = engine
            .lock()
            .map_err(|_| HostError::new(500, "poisoned", "engine lock"))?;
        f(&mut e)
    })
    .await
    .map_err(|e| HostError::new(500, "join_error", e.to_string()))?
}

/// The host's own page: a pointer to the API. The owner console runs on the owner's machine
/// (`azc console`), because only it holds the owner's key.
const INDEX: &str = "<!DOCTYPE html><meta charset=utf-8><title>Allowit Zcash host</title>\
<p>Allowit Zcash policy server (model). API: <a href=/info>/info</a>; the owner's reads (/wallets, /held, /requests/{id}/chain-view) need a sign-in. The owner console runs locally with <code>azc console</code>.</p>";

pub fn router(engine: Shared) -> Router {
    Router::new()
        .route("/", get(|| async { Html(INDEX) }))
        .route("/health", get(health))
        .route("/info", get(info))
        .route("/wallets", get(wallets).post(activate))
        .route("/wallets/{address}", get(wallet))
        .route("/wallets/{address}/config", post(update))
        .route("/requests", post(pay))
        .route("/requests/{id}", get(request))
        .route("/requests/{id}/chain-view", get(chain_view))
        .route("/requests/{id}/sign", post(sign))
        .route("/requests/{id}/frost", post(frost))
        .route("/held", get(held))
        .route("/sessions/challenge", post(challenge))
        .route("/sessions", post(sign_in))
        .route("/answers", post(answer))
        .route("/reconcile", post(reconcile))
        .route("/faults", post(faults))
        .with_state(engine)
}

async fn health(State(e): State<Shared>) -> HostResult<Json<Value>> {
    let tip = run(e, |e| Ok(e.chain.tip_height().ok())).await?;
    Ok(Json(json!({ "ok": true, "tip": tip })))
}

async fn info(State(e): State<Shared>) -> HostResult<Json<Value>> {
    Ok(Json(run(e, |e| Ok(e.server_info())).await?))
}

/// The bearer token of the request, if any.
fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|t| t.trim().to_string())
}

/// The agent's proof of the request, if any (`X-Agent-Proof`).
fn agent_proof(headers: &HeaderMap) -> Option<String> {
    headers
        .get(AGENT_PROOF_HEADER)?
        .to_str()
        .ok()
        .map(str::to_string)
}

async fn challenge(
    State(e): State<Shared>,
    Json(c): Json<ChallengeRequest>,
) -> HostResult<Json<Value>> {
    Ok(Json(json!(
        run(e, move |e| Ok(e.challenge(c.owner))).await?
    )))
}

async fn sign_in(
    State(e): State<Shared>,
    Json(s): Json<Signed<SignIn>>,
) -> HostResult<Json<Value>> {
    Ok(Json(json!(run(e, move |e| e.sign_in(s)).await?)))
}

/// The signed-in owner's wallets.
async fn wallets(State(e): State<Shared>, headers: HeaderMap) -> HostResult<Json<Value>> {
    let token = bearer(&headers);
    Ok(Json(json!(
        run(e, move |e| {
            let owner = e.session_owner(token.as_deref())?;
            Ok(e.wallets(&owner))
        })
        .await?
    )))
}

async fn activate(State(e): State<Shared>, Json(a): Json<Activate>) -> HostResult<Json<Value>> {
    Ok(Json(run(e, move |e| e.activate(a)).await?))
}

/// A wallet: the owner's whole view with the owner's session, else the public view (with a
/// Custody Z wallet's balance only for its agent's proof).
async fn wallet(
    State(e): State<Shared>,
    headers: HeaderMap,
    Path(address): Path<String>,
) -> HostResult<Json<Value>> {
    let token = bearer(&headers);
    let proof = agent_proof(&headers);
    Ok(Json(
        run(e, move |e| {
            e.reconcile_ledger()?;
            e.wallet_read(&address, token.as_deref(), proof.as_deref())
        })
        .await?,
    ))
}

async fn update(
    State(e): State<Shared>,
    Path(address): Path<String>,
    Json(a): Json<Signed<Approval>>,
) -> HostResult<Json<Value>> {
    Ok(Json(run(e, move |e| e.update(&address, a)).await?))
}

async fn pay(
    State(e): State<Shared>,
    Json(r): Json<Signed<PayRequest>>,
) -> HostResult<Json<Value>> {
    // A swap's quote is fetched without the engine's lock; the engine checks it, and everything
    // else, again under the lock.
    let plan = {
        let r = r.clone();
        run(e.clone(), move |e| {
            e.reconcile_ledger()?;
            Ok(e.quote_plan(&r))
        })
        .await?
    };
    let prefetched = match plan {
        Some((venue, sent)) => Some(
            tokio::task::spawn_blocking(move || Prefetched {
                answer: venue.quote(&sent),
                sent,
            })
            .await
            .map_err(|e| HostError::new(500, "join_error", e.to_string()))?,
        ),
        None => None,
    };
    let resp = run(e, move |e| {
        e.reconcile_ledger()?;
        e.pay_prefetched(r, prefetched)
    })
    .await?;
    Ok(Json(json!(resp)))
}

/// An operation by its request id: the whole view for the wallet's agent (`X-Agent-Proof`) or
/// owner (a session), else only the status and the txid. A request id is no secret: for a paid
/// call it is the seller's challenge id. The read reconciles with the ledger only, never with
/// the venue.
async fn request(
    State(e): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> HostResult<Json<Value>> {
    let token = bearer(&headers);
    let proof = agent_proof(&headers);
    Ok(Json(
        run(e, move |e| {
            e.reconcile_ledger_one(&id);
            e.op_read(&id, token.as_deref(), proof.as_deref())
        })
        .await?,
    ))
}

/// What the chain shows of a request's transaction, read from the node. Only with a session of
/// the wallet's owner.
async fn chain_view(
    State(e): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> HostResult<Json<Value>> {
    let token = bearer(&headers);
    // The checks run under the engine's lock; the node is read after it is released.
    let plan = run(e, move |e| e.chain_view_plan(&id, token.as_deref())).await?;
    let view = tokio::task::spawn_blocking(move || plan.read())
        .await
        .map_err(|e| HostError::new(500, "join_error", e.to_string()))??;
    Ok(Json(view))
}

/// Custody T: the agent's signatures. Only with the agent's proof of the request.
async fn sign(
    State(e): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(s): Json<AgentSignatures>,
) -> HostResult<Json<Value>> {
    let proof = agent_proof(&headers);
    Ok(Json(
        run(e, move |e| {
            e.authorize_agent(&id, proof.as_deref())?;
            e.sign(&id, s)
        })
        .await?,
    ))
}

/// Custody Z: the agent's commitments and signature shares over a prepared PCZT. Only with the
/// agent's proof of the request, so that nobody else can spend the host's signing session.
async fn frost(
    State(e): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(s): Json<AgentShares>,
) -> HostResult<Json<Value>> {
    let proof = agent_proof(&headers);
    Ok(Json(
        run(e, move |e| {
            e.authorize_agent(&id, proof.as_deref())?;
            e.sign_z(&id, s)
        })
        .await?,
    ))
}

#[derive(Deserialize)]
struct HeldQuery {
    wallet: Option<String>,
}

/// The held questions of the signed-in owner's wallets.
async fn held(
    State(e): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<HeldQuery>,
) -> HostResult<Json<Value>> {
    let token = bearer(&headers);
    Ok(Json(json!(
        run(e, move |e| {
            let owner = e.session_owner(token.as_deref())?;
            Ok(e.held(&owner, q.wallet.as_deref()))
        })
        .await?
    )))
}

async fn answer(State(e): State<Shared>, Json(a): Json<Signed<Answer>>) -> HostResult<Json<Value>> {
    Ok(Json(run(e, move |e| e.answer(a)).await?))
}

async fn reconcile(State(e): State<Shared>) -> HostResult<Json<Value>> {
    run(e, |e| e.reconcile_all()).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn faults(State(e): State<Shared>, Json(f): Json<Faults>) -> HostResult<Json<Value>> {
    Ok(Json(
        run(e, move |e| {
            if !e.allow_faults {
                return Err(HostError::new(
                    403,
                    "faults_disabled",
                    "start the host with --allow-faults",
                ));
            }
            e.faults = f;
            Ok(json!(e.faults))
        })
        .await?,
    ))
}
