use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use allowit_zcash::{chain::ZebraRpc, keys::KeyPair, network};
use allowit_zcash_host::{
    EngineConfig,
    api::{self, Shared},
    engine::Engine,
    evidence::{HttpMarketplace, StubModel, StubScores},
    store::Store,
    swap::HttpVenue,
    zcustody::ZCustody,
};
use anyhow::Context;
use clap::Parser;

/// The Allowit Zcash policy server (model).
#[derive(Parser)]
struct Args {
    #[arg(long, env = "AZC_HOST_LISTEN", default_value = "127.0.0.1:8401")]
    listen: String,
    #[arg(long, env = "AZC_RPC", default_value = "http://127.0.0.1:18232")]
    rpc: String,
    #[arg(long, env = "AZC_HOST_DATA", default_value = "localnet/data/host")]
    data_dir: PathBuf,
    /// `regtest`, or `testnet` (the public test network: the node must be a synced testnet node;
    /// Custody T only).
    #[arg(long, env = "AZC_NETWORK", default_value = "regtest")]
    network: String,
    /// Seller base URLs the marketplace reads (`GET /catalog`).
    #[arg(
        long = "seller",
        env = "AZC_SELLERS",
        value_delimiter = ',',
        default_value = "http://127.0.0.1:8402"
    )]
    sellers: Vec<String>,
    /// Base URL of the swap venue (the 1Click API; on Regtest the mock `azc-venue`). The host
    /// fetches every quote itself from here.
    #[arg(long, env = "AZC_VENUE", default_value = "http://127.0.0.1:8404")]
    venue: String,
    /// Accept fault injection on `POST /faults` (scenarios only).
    #[arg(long)]
    allow_faults: bool,
    /// Seconds between reconciliation passes.
    #[arg(long, default_value_t = 2)]
    reconcile_every: u64,
}

fn server_key(dir: &std::path::Path) -> anyhow::Result<KeyPair> {
    let path = dir.join("server.key");
    if path.exists() {
        let hex = std::fs::read_to_string(&path)?;
        Ok(KeyPair::from_secret_hex(hex.trim())?)
    } else {
        let k = KeyPair::generate();
        std::fs::write(&path, k.secret_hex())?;
        Ok(k)
    }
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
    std::fs::create_dir_all(&args.data_dir)?;
    let key = server_key(&args.data_dir)?;
    let store = Store::open(&args.data_dir)?;
    let cfg = EngineConfig::for_network(net);
    let node = Arc::new(ZebraRpc::new(args.rpc.clone()));
    // The node must serve the configured network (its genesis block), on Regtest too: a Regtest
    // host refuses a testnet node, whose branch it would otherwise never ask.
    node.check_network(net)
        .with_context(|| format!("the node at {} for {}", args.rpc, net.label))?;
    if !net.mines {
        // A public network: the node must be synced (its best block at most ten minutes old) and
        // its branch one the rail knows.
        let resolved = net
            .resolve(node.as_ref())
            .context("the node's sync state and consensus branch")?;
        tracing::info!(
            "{}: branch {:#010x}, {} s blocks, payment expiry {} blocks, lapse margin {} blocks",
            net.label,
            resolved.branch()?,
            resolved.block_seconds,
            resolved.payment_expiry_delta,
            resolved.lapse_margin
        );
    }
    let mut engine = Engine::new(
        cfg,
        key,
        node.clone(),
        store,
        Box::new(HttpMarketplace {
            sellers: args.sellers.clone(),
        }),
        Box::new(StubModel(StubScores::scenario())),
    );
    engine.allow_faults = args.allow_faults;
    engine.set_venue(Box::new(HttpVenue::new(&args.venue)));
    // Custody Z: the server's shares and the note scanner live in the data directory. Not on
    // the testnet, where Orchard is exit-only: the host refuses Custody Z there and says why.
    match allowit_zcash_shielded::profile::network_type(net) {
        Ok(_) => engine.set_z(ZCustody::new(node, args.data_dir.clone())),
        Err(e) => tracing::info!("Custody Z is not served: {e}"),
    }
    tracing::info!(
        "server key {}, network {}, node {}, sellers {:?}, venue {}",
        engine.server_public(),
        net.id,
        args.rpc,
        args.sellers,
        args.venue
    );
    let shared: Shared = Arc::new(Mutex::new(engine));

    // Reconciliation: resend retained bytes, settle, prove lapses.
    let bg = shared.clone();
    let every = args.reconcile_every.max(1);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(every)).await;
            let e = bg.clone();
            let r = tokio::task::spawn_blocking(move || match e.lock() {
                Ok(mut e) => e.reconcile_all().err(),
                Err(_) => None,
            })
            .await;
            if let Ok(Some(err)) = r {
                tracing::debug!("reconcile: {} {}", err.code, err.message);
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    tracing::info!("listening on http://{}", args.listen);
    axum::serve(listener, api::router(shared))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
