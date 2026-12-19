//! The agent's Custody Z payment through `azc`'s library against the real host over HTTP, on the
//! in-memory chain of the shielded crate: the owner creates the wallet (`create_z_wallet`), the
//! agent pays (`pay`), and the host restarts between the agent's request and its signature
//! shares. The host answers `409 signing_session_lost`; the agent repeats its request once, gets a
//! new session over the same PCZT and pays.
//!
//! One real proof. Keys, shares and the host's data are test keys in a temporary directory.

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, MemoryChain},
    keys::KeyPair,
    network::REGTEST,
};
use allowit_zcash_cli::{
    AgentRequest, AgentShareTo, HostClient, Keystore, PayOutcome, create_z_wallet, pay,
    proving_keys,
};
use allowit_zcash_host::{
    Engine, EngineConfig,
    api::{self, Shared},
    evidence::{FixedMarketplace, StubModel, StubScores},
    store::{OpStatus, Store},
    zcustody::ZCustody,
};
use allowit_zcash_shielded::{
    memchain::{MemoryBlocks, fake_orchard_tx},
    profile::share_path,
    source::BlockSource,
};
use axum::{extract::Request, middleware::Next};
use serde_json::Map;

struct Host {
    dir: PathBuf,
    server: KeyPair,
    blocks: Arc<MemoryBlocks>,
}

impl Host {
    /// A start or a restart of the host over the same data directory and chain.
    fn engine(&self) -> Engine {
        let mut e = Engine::new(
            EngineConfig::regtest(),
            KeyPair::from_secret_hex(&self.server.secret_hex()).unwrap(),
            Arc::new(MemoryChain::new(1)),
            Store::open(&self.dir).unwrap(),
            Box::new(FixedMarketplace(vec![])),
            Box::new(StubModel(StubScores::scenario())),
        );
        let source: Arc<dyn BlockSource> = self.blocks.clone();
        e.set_z(ZCustody::new(source, &self.dir).with_keys(proving_keys().unwrap()));
        e
    }
}

#[test]
fn the_agent_repeats_once_after_the_host_lost_its_signing_session() {
    let dir =
        std::env::temp_dir().join(format!("azc-cli-z-{}", allowit_zcash_cli::new_request_id()));
    let blocks = Arc::new(MemoryBlocks::new(10));
    let host = Arc::new(Host {
        dir: dir.join("host"),
        server: KeyPair::generate(),
        blocks: blocks.clone(),
    });
    let shared: Shared = Arc::new(Mutex::new(host.engine()));

    // The first `/frost` finds a restarted host: a new engine over the same state, which holds
    // no round-1 nonces.
    let restarted = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicU32::new(0));
    let app = {
        let (shared, host, restarted, requests) = (
            shared.clone(),
            host.clone(),
            restarted.clone(),
            requests.clone(),
        );
        api::router(shared.clone()).layer(axum::middleware::from_fn(
            move |req: Request, next: Next| {
                let (shared, host, restarted, requests) = (
                    shared.clone(),
                    host.clone(),
                    restarted.clone(),
                    requests.clone(),
                );
                async move {
                    if req.uri().path() == "/requests" {
                        requests.fetch_add(1, Ordering::SeqCst);
                    }
                    if req.uri().path().ends_with("/frost")
                        && !restarted.swap(true, Ordering::SeqCst)
                    {
                        let fresh = tokio::task::spawn_blocking(move || host.engine())
                            .await
                            .unwrap();
                        *shared.lock().unwrap() = fresh;
                    }
                    next.run(req).await
                }
            },
        ))
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    rt.spawn(async move { axum::serve(listener, app).await.unwrap() });

    let client = HostClient::new(&url);
    let keys = Keystore::new(dir.join("keys"));
    let owner = keys.create("owner").unwrap();
    let agent = keys.create("agent").unwrap();
    // The agent's view of the tip; it follows the in-memory blocks.
    let tip = MemoryChain::new(blocks.tip().unwrap());
    let vendor = TAddress::P2pkh([0x42; 20]).encode(&REGTEST);
    let (profile, v, share) = create_z_wallet(
        &client,
        &keys,
        &tip,
        &owner,
        agent.public(),
        "invoices",
        &[
            format!("destinations=[\"{vendor}\"]"),
            "payment_limit=2000000".into(),
        ],
        0,
        &AgentShareTo::Keystore,
    )
    .unwrap();
    assert_eq!(v["config"]["version"], 1);
    assert_eq!(share, share_path(&keys.dir, &profile.address));
    assert!(share_path(&host.dir, &profile.address).is_file());
    // A second wallet at the same index would be a second split of the same key: refused, and
    // the agent's live share stays as it was.
    let share_before = std::fs::read(&share).unwrap();
    assert!(
        create_z_wallet(
            &client,
            &keys,
            &tip,
            &owner,
            agent.public(),
            "invoices",
            &[],
            0,
            &AgentShareTo::Keystore,
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&share).unwrap(), share_before);
    // A host that cannot be reached is no answer: nothing is created.
    assert!(
        create_z_wallet(
            &HostClient::new("http://127.0.0.1:9"),
            &keys,
            &tip,
            &owner,
            agent.public(),
            "invoices",
            &[],
            1,
            &AgentShareTo::Keystore,
        )
        .is_err()
    );

    let note = fake_orchard_tx(
        orchard::Anchor::empty_tree(),
        vec![],
        &[(profile.orchard_address().unwrap(), 5_000_000)],
        0,
    )
    .unwrap();
    blocks.send(&note).unwrap();
    blocks.mine(1);
    tip.generate(1).unwrap();

    let id = allowit_zcash_cli::new_request_id();
    let outcome = pay(
        &client,
        &keys,
        &tip,
        &agent,
        &AgentRequest {
            request_id: id.clone(),
            wallet: profile.address.clone(),
            to: vendor.clone(),
            amount: 1_000_000,
            args: Map::new(),
            ttl_seconds: 600,
        },
    )
    .unwrap();
    assert!(restarted.load(Ordering::SeqCst), "the host restarted");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        2,
        "the agent repeated its request once after signing_session_lost"
    );
    let PayOutcome::Sent { txid, op } = outcome else {
        panic!("not sent: {outcome:?}");
    };
    assert_eq!(op["summary"]["txid"], txid.as_str());
    assert_eq!(op["summary"]["attempt"], 1);
    // The agent recorded the one transaction it signed for the request.
    assert_eq!(keys.signed_txid(&id).unwrap(), Some(txid.clone()));
    assert!(keys.check_signing(&id, &"00".repeat(32)).is_err());
    // A stranger with the request id reads its status only; the agent reads it all.
    let anonymous = client.operation(&id).unwrap();
    assert!(anonymous.get("summary").is_none(), "{anonymous}");
    assert_eq!(anonymous["txid"], txid.as_str());
    assert!(client.as_agent(&agent).operation(&id).unwrap()["summary"].is_object());
    assert!(blocks.raw_tx(&txid).unwrap().is_some(), "the node has it");
    blocks.mine(1);
    let mut e = shared.lock().unwrap();
    e.reconcile_all().unwrap();
    assert_eq!(e.store.data.operations[&id].status, OpStatus::Settled);
    drop(e);
    rt.shutdown_background();
    let _ = std::fs::remove_dir_all(dir);
}
