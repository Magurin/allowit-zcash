//! `azc-venue`: a mock of the 1Click swap API on Zcash Regtest (see the crate's documentation).

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use allowit_zcash::{chain::ZebraRpc, network};
use allowit_zcash_venue::{Config, Venue, VenueError};
use anyhow::Context;
use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use clap::Parser;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Parser)]
#[command(
    name = "azc-venue",
    about = "A mock of the NEAR Intents 1Click API on Zcash Regtest"
)]
struct Args {
    #[arg(long, env = "AZC_VENUE_LISTEN", default_value = "127.0.0.1:8404")]
    listen: String,
    #[arg(long, env = "AZC_RPC", default_value = "http://127.0.0.1:18232")]
    rpc: String,
    /// Directory of `venue-state.json` (holds test keys; keep it out of git).
    #[arg(long, env = "AZC_VENUE_DATA", default_value = "localnet/data/venue")]
    data_dir: PathBuf,
    #[arg(long, env = "AZC_NETWORK", default_value = "regtest")]
    network: String,
    /// Confirmations of a deposit before the mock settles its swap.
    #[arg(long, default_value_t = 2)]
    confirmations: u32,
    /// Zatoshi the mock keeps from a refund.
    #[arg(long, default_value_t = 20_000)]
    refund_fee: u64,
    /// Accept `POST /v0/test/next` (scenarios only).
    #[arg(long)]
    allow_faults: bool,
}

type Shared = Arc<Mutex<Venue<ZebraRpc>>>;

struct Failure(VenueError);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self.0.body())).into_response()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_millis() as u64
}

async fn run(
    v: Shared,
    f: impl FnOnce(&mut Venue<ZebraRpc>) -> Result<Value, VenueError> + Send + 'static,
) -> Result<Value, Failure> {
    tokio::task::spawn_blocking(move || {
        let mut v = v.lock().map_err(|_| VenueError::new(500, "venue lock"))?;
        f(&mut v)
    })
    .await
    .map_err(|e| Failure(VenueError::new(500, e.to_string())))?
    .map_err(Failure)
}

#[derive(Deserialize)]
struct StatusQuery {
    #[serde(rename = "depositAddress")]
    deposit_address: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    let net = network::by_id(&args.network).context("unknown network")?;
    let venue = Venue::open(
        Config {
            network: net,
            confirmations: args.confirmations.max(1),
            refund_fee: args.refund_fee,
            allow_faults: args.allow_faults,
        },
        ZebraRpc::new(args.rpc.clone()),
        Some(&args.data_dir),
    )?;
    tracing::info!(
        "mock 1Click venue: key {}, network {}, node {}, {} confirmations, faults {}",
        venue.public_key(),
        net.id,
        args.rpc,
        args.confirmations,
        args.allow_faults
    );
    let shared: Shared = Arc::new(Mutex::new(venue));
    let app = Router::new()
        .route(
            "/health",
            get(|State(v): State<Shared>| async move {
                Json(run(v, |v| Ok(json!({ "ok": true, "venue_key": v.public_key() }))).await.ok())
            }),
        )
        .route(
            "/v0/venue-key",
            get(|State(v): State<Shared>| async move {
                run(v, |v| {
                    Ok(json!({ "public_key": v.public_key(), "algorithm": "secp256k1-ecdsa-der-sha256",
                        "domain": String::from_utf8_lossy(allowit_zcash_venue::QUOTE_DOMAIN),
                        "signed": "domain || 0x00 || JSON {correlationId, quote, quoteRequest, timestamp} with sorted keys" }))
                })
                .await
                .map(Json)
            }),
        )
        .route(
            "/v0/tokens",
            get(|State(v): State<Shared>| async move { run(v, |v| Ok(v.tokens())).await.map(Json) }),
        )
        .route(
            "/v0/quote",
            post(|State(v): State<Shared>, Json(body): Json<Value>| async move {
                run(v, move |v| v.quote(&body, now_ms()))
                    .await
                    .map(|q| (StatusCode::CREATED, Json(q)))
            }),
        )
        .route(
            "/v0/status",
            get(|State(v): State<Shared>, Query(q): Query<StatusQuery>| async move {
                run(v, move |v| v.status(&q.deposit_address, now_ms()))
                    .await
                    .map(Json)
            }),
        )
        .route(
            "/v0/deposit/submit",
            post(|State(v): State<Shared>, Json(body): Json<Value>| async move {
                run(v, move |v| v.submit(&body)).await.map(Json)
            }),
        )
        .route(
            "/v0/test/next",
            post(|State(v): State<Shared>, Json(body): Json<Value>| async move {
                run(v, move |v| v.force_next(&body)).await.map(Json)
            }),
        )
        .with_state(shared);
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!("listening on http://{}", args.listen);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
