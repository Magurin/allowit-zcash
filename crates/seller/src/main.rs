//! `azc-seller`: the test seller of reports for ZEC on a local Zcash regtest network.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use allowit_zcash_seller::address::Network;
use allowit_zcash_seller::rpc::{HttpRpc, NodeRpc};
use allowit_zcash_seller::state::Store;
use allowit_zcash_seller::{AppState, Clock, Config, router};
use anyhow::Context;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "azc-seller",
    about = "Sells reports for ZEC through an HTTP 402 flow (test seller)"
)]
struct Args {
    /// Address to listen on.
    #[arg(long, env = "AZC_SELLER_LISTEN", default_value = "127.0.0.1:8402")]
    listen: SocketAddr,
    /// Zebra JSON-RPC URL.
    #[arg(long, env = "AZC_SELLER_RPC", default_value = "http://127.0.0.1:18232")]
    rpc: String,
    /// Directory of the state file `seller-state.json` (holds test keys; keep it out of git).
    #[arg(
        long,
        env = "AZC_SELLER_DATA_DIR",
        default_value = "localnet/data/seller"
    )]
    data_dir: PathBuf,
    /// Confirmations required before delivery; 0 accepts a mempool transaction.
    #[arg(long, env = "AZC_SELLER_MIN_CONFIRMATIONS", default_value_t = 0)]
    min_confirmations: u64,
    /// Network: regtest or testnet (both use Testnet address encodings).
    #[arg(long, env = "AZC_SELLER_NETWORK", default_value = "regtest")]
    network: String,
    /// Base URL in catalog links. Defaults to http://<listen>.
    #[arg(long, env = "AZC_SELLER_PUBLIC_URL")]
    public_url: Option<String>,
    /// Also take shielded payments: an Orchard key in the state file (created on first use) and its
    /// unified address offered as `pay_to_shielded` (regtest only).
    #[arg(long, env = "AZC_SELLER_SHIELDED")]
    shielded: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let network = Network::parse(&args.network)?;
    let public_url = args
        .public_url
        .clone()
        .unwrap_or_else(|| format!("http://{}", args.listen));
    let rpc = HttpRpc::new(&args.rpc)?;
    match rpc.get_block_count().await {
        Ok(h) => tracing::info!(rpc = %args.rpc, tip = h, "node reachable"),
        Err(e) => tracing::warn!(rpc = %args.rpc, "node not reachable yet: {e:#}"),
    }
    let store = Store::open(&args.data_dir)?;
    tracing::info!(state = %args.data_dir.display(), "state loaded");
    let mut config = Config::new(network, args.min_confirmations, &public_url);
    if args.shielded {
        config = config.with_shielded();
    }
    let state = Arc::new(AppState::new(config, rpc, store, Clock::System)?);
    tracing::info!(seller_key = %state.seller_pubkey_hex(), "seller key");
    if let Some(z) = state.pay_to_shielded() {
        tracing::info!(pay_to = %state.pay_to(), pay_to_shielded = %z, "payment addresses");
    }
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(listen = %args.listen, public_url = %public_url, "azc-seller listening");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
