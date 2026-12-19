//! The host serving a Custody Z wallet, on the in-memory chain of the shielded crate.
//!
//! `a_shielded_wallet_pays_restarts_and_is_swept` proves real PCZTs: activation with the sealed
//! share, a payment that settles, a forged agent share, a restart that loses the signing session,
//! dropped sends and the owner's sweep, which lapses the retained payment by its nullifier. The
//! other tests prove nothing: activation and its refusals, and requests the host does not
//! prepare.
//!
//! Every body runs on a 256 MB stack; the proving and verifying keys are built once. Keys and
//! shares are test keys in a temporary directory outside the repository.

use std::{
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, MemoryChain, TxStatus, Utxo},
    keys::KeyPair,
    network::{Network, REGTEST},
    owner::Take,
    payment::PaymentIntent,
    proof::{APPROVAL_DOMAIN, READ_DOMAIN, REQUEST_DOMAIN, SIGN_IN_DOMAIN, Signed},
    tx::{OutPoint, Transaction},
    wallet::WalletProfile,
};
use allowit_zcash_host::{
    Engine, EngineConfig,
    engine::{HostError, evaluated_params},
    evidence::{FixedMarketplace, StubModel, StubScores},
    messages::{
        AGENT_PROOF_HEADER, Activate, AgentRead, AgentSignatures, AgentWalletRead, Approval,
        PayRequest, PayResponse,
    },
    store::{OpStatus, Store},
    zcustody::{SCAN_FILE, ZCustody},
};
use allowit_zcash_policy::policies;
use allowit_zcash_shielded::{
    build::{self, Keys},
    keys::Split,
    memchain::{MemoryBlocks, fake_orchard_tx},
    on_big_stack, owner,
    payment::{ZPrepared, check_prepared},
    profile::{Profile, ZProfile, encode_orchard_ua, share_path},
    scan::parse_tx,
    seal::{self, SealedShare},
    session::{AgentShares, ZSession, agent_sign},
    source::{BlockInfo, BlockSource},
};
use orchard::Anchor;
use serde_json::{Value, json};

const NET: &Network = &REGTEST;
const NOW: u64 = 1_800_000_000;

fn keys() -> Arc<Keys> {
    static KEYS: OnceLock<Arc<Keys>> = OnceLock::new();
    KEYS.get_or_init(|| {
        Arc::new(Keys::build(
            build::orchard_bundle_version(&build::regtest(), 1).expect("bundle version"),
        ))
    })
    .clone()
}

/// Faults of the host's view of the node: `fail` makes every read an error (a node that does not
/// answer), `panic` makes the tip read panic (a bug in Custody Z code).
#[derive(Default)]
struct NodeFaults {
    fail: AtomicBool,
    panic: AtomicBool,
}

/// The in-memory chain as the host reads it, with [`NodeFaults`].
struct Flaky {
    chain: Arc<MemoryBlocks>,
    faults: Arc<NodeFaults>,
}

impl Flaky {
    fn check(&self) -> anyhow::Result<()> {
        if self.faults.panic.load(Ordering::SeqCst) {
            panic!("a bug in the node client");
        }
        if self.faults.fail.load(Ordering::SeqCst) {
            anyhow::bail!("the node does not answer");
        }
        Ok(())
    }
}

impl BlockSource for Flaky {
    fn tip(&self) -> anyhow::Result<u32> {
        self.check()?;
        self.chain.tip()
    }
    fn block(&self, height: u32) -> anyhow::Result<BlockInfo> {
        self.check()?;
        self.chain.block(height)
    }
    fn raw_tx(&self, txid: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.check()?;
        self.chain.raw_tx(txid)
    }
    fn mempool(&self) -> anyhow::Result<Vec<String>> {
        self.check()?;
        self.chain.mempool()
    }
    fn send(&self, bytes: &[u8]) -> anyhow::Result<String> {
        self.check()?;
        self.chain.send(bytes)
    }
}

/// The host's transparent ledger, which a shielded wallet never reads, with the node's verbose
/// description of the in-memory chain's transactions (`getrawtransaction` verbose), as Zebra
/// answers it: `vin`, `vout` with `valueZat` and `scriptPubKey.hex`, `orchard.actions` and
/// `orchard.valueBalanceZat`, `height` and `confirmations` once mined.
struct Node {
    ledger: MemoryChain,
    chain: Arc<MemoryBlocks>,
}

impl Chain for Node {
    fn tip_height(&self) -> allowit_zcash::Result<u32> {
        self.ledger.tip_height()
    }
    fn utxos(&self, address: &str) -> allowit_zcash::Result<Vec<Utxo>> {
        self.ledger.utxos(address)
    }
    fn send_raw(&self, tx_hex: &str) -> allowit_zcash::Result<String> {
        self.ledger.send_raw(tx_hex)
    }
    fn tx_status(&self, txid: &str) -> allowit_zcash::Result<TxStatus> {
        self.ledger.tx_status(txid)
    }
    fn get_tx(&self, txid: &str) -> allowit_zcash::Result<Option<Transaction>> {
        self.ledger.get_tx(txid)
    }
    fn is_unspent(&self, outpoint: &OutPoint) -> allowit_zcash::Result<bool> {
        self.ledger.is_unspent(outpoint)
    }
    fn is_unspent_on_chain(&self, outpoint: &OutPoint) -> allowit_zcash::Result<bool> {
        self.ledger.is_unspent_on_chain(outpoint)
    }
    fn generate(&self, n: u32) -> allowit_zcash::Result<u32> {
        self.ledger.generate(n)
    }
    fn tx_verbose(&self, txid: &str) -> allowit_zcash::Result<Option<Value>> {
        let Some(bytes) = self.chain.raw_tx(txid).unwrap() else {
            return Ok(None);
        };
        let tx = parse_tx(&bytes).unwrap();
        let (vin, vout) = tx.transparent_bundle().map_or((vec![], vec![]), |b| {
            let vin = b
                .vin()
                .iter()
                .map(|i| json!({ "txid": hex::encode(i.prevout().hash().iter().rev().copied().collect::<Vec<u8>>()), "vout": i.prevout().n() }))
                .collect();
            let vout = b
                .vout()
                .iter()
                .enumerate()
                .map(|(n, o)| {
                    json!({ "n": n, "valueZat": u64::from(o.value()),
                        "scriptPubKey": { "hex": hex::encode(&o.script_pubkey().0.0) } })
                })
                .collect();
            (vin, vout)
        });
        let (actions, balance) = tx.orchard_bundle().map_or((0, 0), |b| {
            (b.actions().len(), i64::from(*b.value_balance()))
        });
        let mut v = json!({
            "txid": txid, "vin": vin, "vout": vout, "valueBalanceZat": 0,
            "orchard": { "actions": vec![json!({}); actions], "valueBalanceZat": balance },
        });
        if let TxStatus::Mined {
            height,
            confirmations,
        } = self.chain.tx_status(txid)
        {
            v["height"] = json!(height);
            v["confirmations"] = json!(confirmations);
        }
        Ok(Some(v))
    }
}

/// A shielded wallet as its owner created it, the chain, and the host's data directory.
struct World {
    dir: PathBuf,
    chain: Arc<MemoryBlocks>,
    /// Faults of the host's reads of the chain.
    node: Arc<NodeFaults>,
    server: KeyPair,
    owner: KeyPair,
    agent: KeyPair,
    profile: ZProfile,
    /// Both shares, as the owner dealt them. The host receives the server's one sealed.
    split: Split,
    vendor: String,
}

fn world(tag: &str) -> World {
    let dir = std::env::temp_dir().join(format!(
        "azc-host-z-{tag}-{}",
        &KeyPair::generate().public().to_hex()[2..14]
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let chain = Arc::new(MemoryBlocks::new(10));
    let (server, owner, agent) = (
        KeyPair::generate(),
        KeyPair::generate(),
        KeyPair::generate(),
    );
    let (profile, _, split) = ZProfile::for_owner(
        NET,
        &owner,
        agent.public(),
        server.public(),
        0,
        chain.tip().unwrap(),
    )
    .unwrap();
    World {
        dir,
        chain,
        node: Arc::default(),
        server,
        owner,
        agent,
        profile,
        split,
        vendor: TAddress::P2pkh([0x42; 20]).encode(NET),
    }
}

/// A host over the world's data directory: a first start or a restart. With `z`, it serves
/// Custody Z; `proving` gives it the shared proving keys.
fn host(w: &World, z: bool, proving: bool) -> Engine {
    let mut engine = Engine::new(
        EngineConfig::regtest(),
        KeyPair::from_secret_hex(&w.server.secret_hex()).unwrap(),
        // The transparent ledger of the host: a shielded wallet never reads it. The chain view
        // reads the node's description of a transaction.
        Arc::new(Node {
            ledger: MemoryChain::new(1),
            chain: w.chain.clone(),
        }),
        Store::open(&w.dir).unwrap(),
        Box::new(FixedMarketplace(vec![])),
        Box::new(StubModel(StubScores::scenario())),
    );
    engine.set_clock(|| NOW);
    if z {
        let source: Arc<dyn BlockSource> = Arc::new(Flaky {
            chain: w.chain.clone(),
            faults: w.node.clone(),
        });
        let custody = ZCustody::new(source, &w.dir);
        engine.set_z(if proving {
            custody.with_keys(keys())
        } else {
            custody
        });
    }
    engine
}

fn approval_of(
    w: &World,
    wallet: &str,
    version: u64,
    paused: bool,
    closed: bool,
) -> Signed<Approval> {
    approval_listing(w, wallet, version, paused, closed, json!([w.vendor]))
}

/// The invoices policy's approval with the given `destinations`.
fn approval_listing(
    w: &World,
    wallet: &str,
    version: u64,
    paused: bool,
    closed: bool,
    destinations: Value,
) -> Signed<Approval> {
    let src = policies::by_id("invoices").unwrap();
    let params = json!({
        "payment_limit": 200_000,
        "lifetime_spending_limit": 10_000_000,
        "destinations": destinations,
    });
    Signed::sign(
        APPROVAL_DOMAIN,
        Approval {
            network: NET.id.into(),
            wallet: wallet.into(),
            server: w.server.public().to_hex(),
            policy_id: src.id.into(),
            source_hash: src.hash(),
            params: params.as_object().unwrap().clone(),
            version,
            paused,
            closed,
        },
        &w.owner,
    )
    .unwrap()
}

fn approval(w: &World, version: u64, paused: bool, closed: bool) -> Signed<Approval> {
    approval_of(w, &w.profile.address, version, paused, closed)
}

fn sealed(w: &World) -> SealedShare {
    seal::seal(&w.server.public(), &w.profile.address, &w.split.server).unwrap()
}

fn activation(w: &World, server_share: Option<SealedShare>) -> Activate {
    Activate {
        profile: w.profile.clone().into(),
        approval: approval(w, 1, false, false),
        server_share,
    }
}

/// Mines notes of the given values to the wallet.
fn fund(w: &World, values: &[u64]) {
    let address = w.profile.orchard_address().unwrap();
    for value in values {
        let tx = fake_orchard_tx(Anchor::empty_tree(), vec![], &[(address, *value)], 0).unwrap();
        w.chain.send(&tx).unwrap();
    }
    w.chain.mine(1);
}

fn request(
    w: &World,
    id: &str,
    op: &str,
    to: &str,
    amount: u64,
    args: Value,
) -> Signed<PayRequest> {
    Signed::sign(
        REQUEST_DOMAIN,
        PayRequest {
            request_id: id.into(),
            wallet: w.profile.address.clone(),
            op: op.into(),
            to: to.into(),
            amount,
            expires_at: NOW + 600,
            args: args.as_object().unwrap().clone(),
        },
        &w.agent,
    )
    .unwrap()
}

fn transfer(w: &World, id: &str, to: &str, amount: u64) -> Signed<PayRequest> {
    request(w, id, "transfer", to, amount, json!({}))
}

fn prepared_z(resp: PayResponse) -> (ZPrepared, ZSession) {
    match resp {
        PayResponse::PreparedZ {
            prepared, session, ..
        } => (*prepared, session),
        other => panic!("not prepared: {other:?}"),
    }
}

fn denied(resp: PayResponse) -> String {
    match resp {
        PayResponse::Denied { code, .. } => code,
        other => panic!("not denied: {other:?}"),
    }
}

/// The agent's side: the answer arrives as JSON; the agent checks the PCZT against its own
/// profile, intent and tip, then signs with its share.
fn agent_shares(w: &World, id: &str, to: &str, amount: u64, resp: &PayResponse) -> AgentShares {
    let wire = serde_json::to_value(resp).unwrap();
    assert_eq!(wire["status"], "prepared_z");
    let (prepared, session) = prepared_z(serde_json::from_value(wire).unwrap());
    let intent = PaymentIntent::transfer(id, to, amount);
    check_prepared(NET, &w.profile, &intent, &prepared, w.chain.tip().unwrap()).unwrap();
    let shares = agent_sign(&w.profile, &w.split.agent, &prepared, &session).unwrap();
    serde_json::from_str(&serde_json::to_string(&shares).unwrap()).unwrap()
}

/// The agent's proof of a request (`X-Agent-Proof`).
fn read_proof(w: &World, request_id: &str) -> String {
    serde_json::to_string(
        &Signed::sign(
            READ_DOMAIN,
            AgentRead {
                request_id: request_id.into(),
                at: NOW,
            },
            &w.agent,
        )
        .unwrap(),
    )
    .unwrap()
}

fn status(e: &Engine, id: &str) -> OpStatus {
    e.store.data.operations[id].status
}

fn code<T: std::fmt::Debug>(r: Result<T, HostError>) -> (u16, String) {
    let e = r.expect_err("a refusal");
    (e.status, e.code)
}

fn balance(e: &Engine, w: &World) -> (u64, u64) {
    let view = e.wallet_view(&w.profile.address).unwrap();
    assert_eq!(view["chain_error"], Value::Null, "{view}");
    (
        view["balance_zat"].as_u64().unwrap(),
        view["coins"].as_u64().unwrap(),
    )
}

/// The secret of a share, hex, as it must appear nowhere but in the share file.
fn secret_of(w: &World) -> String {
    hex::encode(w.split.server.signing_share().serialize())
}

#[test]
fn a_shielded_wallet_activates_with_its_sealed_share() {
    on_big_stack(|| {
        let w = world("activate");
        let address = w.profile.address.clone();
        let share_file = share_path(&w.dir, &address);

        // A host without Custody Z refuses the profile.
        let mut plain = host(&w, false, false);
        assert_eq!(plain.server_info()["custodies"], json!(["t"]));
        assert_eq!(
            code(plain.activate(activation(&w, Some(sealed(&w))))),
            (400, "custody_not_served".into())
        );
        drop(plain);

        let mut e = host(&w, true, false);
        assert_eq!(e.server_info()["custodies"], json!(["t", "z"]));

        // No share, the agent's share, a share sealed for another wallet or to another key, a
        // tampered profile: all refused, and nothing is stored.
        assert_eq!(
            code(e.activate(activation(&w, None))),
            (400, "share_missing".into())
        );
        let agents = seal::seal(&w.server.public(), &address, &w.split.agent).unwrap();
        let elsewhere = seal::seal(&w.server.public(), "uregtest1other", &w.split.server).unwrap();
        let other_key =
            seal::seal(&KeyPair::generate().public(), &address, &w.split.server).unwrap();
        let foreign = ZProfile::for_owner(
            NET,
            &w.owner,
            w.agent.public(),
            w.server.public(),
            1,
            w.profile.birthday,
        )
        .unwrap();
        let foreign_share = seal::seal(&w.server.public(), &address, &foreign.2.server).unwrap();
        for wrong in [agents, elsewhere, other_key, foreign_share] {
            assert_eq!(
                code(e.activate(activation(&w, Some(wrong)))),
                (400, "invalid_key".into())
            );
        }
        let mut tampered = activation(&w, Some(sealed(&w)));
        let Profile::Z(p) = &mut tampered.profile else {
            unreachable!()
        };
        p.fvk = foreign.0.fvk.clone();
        assert!(e.activate(tampered).is_err());
        // A good share under an approval of another owner key is not stored either.
        let mut unapproved = activation(&w, Some(sealed(&w)));
        unapproved.approval = Signed::sign(
            APPROVAL_DOMAIN,
            unapproved.approval.payload.clone(),
            &KeyPair::generate(),
        )
        .unwrap();
        assert_eq!(
            code(e.activate(unapproved)),
            (403, "bad_owner_signature".into())
        );
        // A transparent wallet brings no share.
        let (t_profile, _) =
            WalletProfile::for_owner(NET, &w.owner, w.agent.public(), w.server.public(), 0)
                .unwrap();
        let with_share = Activate {
            approval: approval_of(&w, &t_profile.address, 1, false, false),
            profile: t_profile.into(),
            server_share: Some(sealed(&w)),
        };
        assert_eq!(
            code(e.activate(with_share)),
            (400, "share_not_expected".into())
        );
        assert!(!share_file.exists());
        assert!(e.store.data.wallets.is_empty());

        // The activation, as it arrives over HTTP.
        let wire = serde_json::to_string(&activation(&w, Some(sealed(&w)))).unwrap();
        let view = e.activate(serde_json::from_str(&wire).unwrap()).unwrap();
        assert_eq!(view["view"], "owner");
        assert_eq!(view["profile"]["custody"], "z");
        assert_eq!(view["profile"]["address"], json!(address));
        assert_eq!(
            (view["balance_zat"].as_u64(), view["coins"].as_u64()),
            (Some(0), Some(0))
        );
        assert_eq!(
            code(e.activate(activation(&w, Some(sealed(&w))))),
            (409, "wallet_exists".into())
        );

        // The share is in its file and nowhere else; no view shows the viewing key.
        let secret = secret_of(&w);
        assert!(
            std::fs::read_to_string(&share_file)
                .unwrap()
                .contains(&secret)
        );
        let state = std::fs::read_to_string(w.dir.join("host-state.json")).unwrap();
        let public = e.public_wallet_view(&address).unwrap();
        let listed = json!(e.wallets(&w.owner.public()));
        for text in [
            &state,
            &view.to_string(),
            &public.to_string(),
            &listed.to_string(),
        ] {
            assert!(!text.contains(&secret));
            assert!(!text.contains(&wire[wire.find("ciphertext").unwrap()..][..80]));
        }
        for v in [&view, &public] {
            assert!(v["profile"].get("fvk").is_none(), "{v}");
            assert!(!v.to_string().contains(&w.profile.fvk));
        }
        // The chain hides a shielded wallet's balance: the public view does too.
        for k in ["balance_zat", "balance", "coins"] {
            assert!(public.get(k).is_none(), "{k} in the public view: {public}");
        }
        assert_eq!(listed[0]["address"], json!(address));

        // Funds arrive; the balance follows the scanner at the next reconciliation.
        fund(&w, &[300_000, 200_000]);
        e.reconcile_all().unwrap();
        assert_eq!(balance(&e, &w), (500_000, 2));
        // Anyone reads the public view without the balance; the agent's proof shows it.
        let anonymous = e.wallet_read(&address, None, None).unwrap();
        assert!(anonymous.get("balance_zat").is_none(), "{anonymous}");
        let agent_proof = serde_json::to_string(
            &Signed::sign(
                READ_DOMAIN,
                AgentWalletRead {
                    wallet: address.clone(),
                    at: NOW,
                },
                &w.agent,
            )
            .unwrap(),
        )
        .unwrap();
        let agent_view = e.wallet_read(&address, None, Some(&agent_proof)).unwrap();
        assert_eq!(agent_view["view"], "public");
        assert_eq!(
            (
                agent_view["balance_zat"].as_u64(),
                agent_view["coins"].as_u64()
            ),
            (Some(500_000), Some(2))
        );
        let owners = serde_json::to_string(
            &Signed::sign(
                READ_DOMAIN,
                AgentWalletRead {
                    wallet: address.clone(),
                    at: NOW,
                },
                &w.owner,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            e.wallet_read(&address, None, Some(&owners))
                .unwrap_err()
                .code,
            "bad_agent_proof"
        );
        assert!(w.dir.join(SCAN_FILE).exists());
        drop(e);

        // The record loads as it was written, beside a Custody T record with its old bytes.
        let mut e = host(&w, true, false);
        assert_eq!(
            e.store.data.wallets[&address].profile,
            Profile::Z(w.profile.clone())
        );
        assert_eq!(balance(&e, &w), (500_000, 2));
        let (t_profile, _) =
            WalletProfile::for_owner(NET, &w.owner, w.agent.public(), w.server.public(), 0)
                .unwrap();
        e.activate(Activate {
            approval: approval_of(&w, &t_profile.address, 1, false, false),
            profile: t_profile.clone().into(),
            server_share: None,
        })
        .unwrap();
        let state: Value =
            serde_json::from_slice(&std::fs::read(w.dir.join("host-state.json")).unwrap()).unwrap();
        assert_eq!(
            state["wallets"][&t_profile.address]["profile"],
            json!(t_profile)
        );
        assert_eq!(state["wallets"][&address]["profile"], json!(w.profile));
        // A restart without Custody Z keeps the record and refuses the wallet's requests.
        drop(e);
        let mut plain = host(&w, false, false);
        assert_eq!(
            code(plain.pay(transfer(&w, "r0", &w.vendor, 100_000))),
            (400, "custody_not_served".into())
        );

        std::fs::remove_dir_all(&w.dir).unwrap();
    });
}

#[test]
fn a_refused_request_builds_no_pczt() {
    on_big_stack(|| {
        let w = world("denied");
        // This host has no proving key at hand: a proof would take seconds to set up.
        let mut e = host(&w, true, false);
        e.activate(activation(&w, Some(sealed(&w)))).unwrap();

        // Nothing to spend yet.
        let resp = e.pay(transfer(&w, "empty", &w.vendor, 100_000)).unwrap();
        assert_eq!(denied(resp), "insufficient_funds");
        fund(&w, &[300_000, 200_000]);

        // Above the owner's payment limit, and to a vendor the owner did not approve.
        let stranger = TAddress::P2pkh([0x66; 20]).encode(NET);
        for (id, to, amount, expected) in [
            ("big", w.vendor.as_str(), 250_000, "payment_limit_exceeded"),
            (
                "stranger",
                stranger.as_str(),
                100_000,
                "destination_not_allowed",
            ),
        ] {
            let resp = e.pay(transfer(&w, id, to, amount)).unwrap();
            assert_eq!(denied(resp), expected);
            let op = &e.store.data.operations[id];
            assert_eq!(op.status, OpStatus::Denied);
            assert!(op.z.is_none() && op.prepared.is_none() && op.txid.is_none());
            // The policy saw the planned fee of a shielded payment with the binding output.
            assert_eq!(op.facts.as_ref().unwrap().fee, 25_000);
        }

        // A shielded wallet does not swap, and the venue is never asked.
        let swap = request(
            &w,
            "swap",
            "swap",
            "",
            100_000,
            json!({ "asset_out": "nep141:usdc", "min_out": "1", "recipient": "0xabc" }),
        );
        assert!(e.quote_plan(&swap).is_none());
        assert_eq!(denied(e.pay(swap).unwrap()), "operation_not_supported");
        assert!(e.store.data.operations["swap"].z.is_none());

        // Nothing was reserved and no state file holds a PCZT.
        let state = std::fs::read_to_string(w.dir.join("host-state.json")).unwrap();
        assert!(!state.contains("pczt"));
        assert_eq!(balance(&e, &w), (500_000, 2));
        // There is nothing to sign.
        let empty = AgentShares {
            session: String::new(),
            txid: String::new(),
            commitments: vec![],
            shares: vec![],
        };
        assert_eq!(
            code(e.sign_z("big", empty.clone())),
            (400, "wrong_custody".into())
        );
        assert_eq!(
            code(e.sign_z("nothing", empty)),
            (404, "unknown_request".into())
        );
        std::fs::remove_dir_all(&w.dir).unwrap();
    });
}

/// Z11.9: the policy compares the canonical form of a shielded destination. The owner lists a
/// vendor's Orchard-only unified address; the agent names it in another case, and the facts the
/// policy evaluates carry the canonical form. That request is denied by the payment limit, which
/// the invoices policy checks before the list, so nothing is proved; the list itself is shown by
/// the two refusals below (another unified address, a transparent address) and by
/// `the_owners_destination_lists_are_read_in_canonical_form`.
#[test]
fn a_shielded_destination_is_compared_in_its_canonical_form() {
    on_big_stack(|| {
        let w = world("canonical");
        let vendor = allowit_zcash_shielded::keys::PlainAccount::generate();
        let listed = encode_orchard_ua(NET, &vendor.address()).unwrap();
        let mut e = host(&w, true, false);
        e.activate(Activate {
            profile: w.profile.clone().into(),
            approval: approval_listing(&w, &w.profile.address, 1, false, false, json!([listed])),
            server_share: Some(sealed(&w)),
        })
        .unwrap();
        fund(&w, &[400_000]);

        let upper = listed.to_uppercase();
        assert_ne!(upper, listed);
        let resp = e.pay(transfer(&w, "upper", &upper, 250_000)).unwrap();
        assert_eq!(denied(resp), "payment_limit_exceeded");
        let op = &e.store.data.operations["upper"];
        let facts = op.facts.as_ref().unwrap();
        assert_eq!(facts.to, listed, "the policy saw the canonical form");
        // The fee the policy saw is the Z→Z fee: an Orchard payment output and the change.
        assert_eq!(facts.fee, 10_000);
        // The request keeps what the agent signed.
        assert_eq!(op.request.payload.to, upper);

        let stranger = allowit_zcash_shielded::keys::PlainAccount::generate();
        let other = encode_orchard_ua(NET, &stranger.address()).unwrap();
        let resp = e.pay(transfer(&w, "other", &other, 100_000)).unwrap();
        assert_eq!(denied(resp), "destination_not_allowed");
        let resp = e.pay(transfer(&w, "vendor-t", &w.vendor, 100_000)).unwrap();
        assert_eq!(denied(resp), "destination_not_allowed");
        std::fs::remove_dir_all(&w.dir).unwrap();
    });
}

/// The owner's lists written by another client: a unified address in upper case with space
/// around it, a transparent address with space around it. The policy reads them in canonical
/// form (`engine::evaluated_params`) after the activation and after an update, while the host
/// stores the approvals as signed: their signatures still verify. (A request that passes the list
/// would be proved here; `tests/engine.rs` prepares one on a Custody T wallet.)
#[test]
fn the_owners_destination_lists_are_read_in_canonical_form() {
    on_big_stack(|| {
        let w = world("lists");
        let vendor = allowit_zcash_shielded::keys::PlainAccount::generate();
        let listed = encode_orchard_ua(NET, &vendor.address()).unwrap();
        let written = json!([
            format!(" {} ", listed.to_uppercase()),
            format!("\t{} ", w.vendor)
        ]);
        let mut e = host(&w, true, false);
        e.activate(Activate {
            profile: w.profile.clone().into(),
            approval: approval_listing(&w, &w.profile.address, 1, false, false, written.clone()),
            server_share: Some(sealed(&w)),
        })
        .unwrap();
        let evaluated = |e: &Engine| {
            evaluated_params(&e.store.data.wallets[&w.profile.address].config().params)
                ["destinations"]
                .clone()
        };
        assert_eq!(evaluated(&e), json!([listed, w.vendor]));
        // A destination off the list is still refused (under the limits: the list decides).
        fund(&w, &[400_000]);
        let other = encode_orchard_ua(
            NET,
            &allowit_zcash_shielded::keys::PlainAccount::generate().address(),
        )
        .unwrap();
        let resp = e.pay(transfer(&w, "other", &other, 100_000)).unwrap();
        assert_eq!(denied(resp), "destination_not_allowed");

        // An update lists the unified address only, again as written by another client.
        let second = json!([format!("{}\n", listed.to_uppercase())]);
        e.update(
            &w.profile.address,
            approval_listing(&w, &w.profile.address, 2, false, false, second.clone()),
        )
        .unwrap();
        assert_eq!(evaluated(&e), json!([listed]));

        // The approvals are kept as the owner signed them, and verify.
        let record = &e.store.data.wallets[&w.profile.address];
        assert_eq!(record.approval.payload.params["destinations"], second);
        assert_eq!(record.history[0].payload.params["destinations"], written);
        for a in [&record.approval, &record.history[0]] {
            a.verify(APPROVAL_DOMAIN, &w.owner.public()).unwrap();
        }
        std::fs::remove_dir_all(&w.dir).unwrap();
    });
}

#[test]
fn a_shielded_wallet_pays_restarts_and_is_swept() {
    on_big_stack(|| {
        let w = world("flow");
        let address = w.profile.address.clone();
        let mut e = host(&w, true, true);
        e.activate(activation(&w, Some(sealed(&w)))).unwrap();
        fund(&w, &[300_000, 200_000]);
        e.reconcile_all().unwrap();
        assert_eq!(balance(&e, &w), (500_000, 2));

        // ----- a payment: forged shares, a spent session, then the honest signature -----
        let resp = e.pay(transfer(&w, "r1", &w.vendor, 100_000)).unwrap();
        let (prepared, session) = prepared_z(resp.clone());
        assert_eq!((prepared.fee, prepared.change), (25_000, 175_000));
        assert_eq!(status(&e, "r1"), OpStatus::Prepared);
        assert_eq!(
            e.store.data.operations["r1"].txid.as_deref(),
            Some(&*prepared.txid)
        );
        // The journal holds the PCZT; neither it nor the answer holds a secret of the server.
        let state = std::fs::read_to_string(w.dir.join("host-state.json")).unwrap();
        assert!(state.contains(&prepared.pczt));
        let secret = secret_of(&w);
        assert!(!state.contains(&secret));
        assert!(!serde_json::to_string(&resp).unwrap().contains(&secret));
        // A read by request id shows the operation without the PCZT.
        let read = e.op_view("r1").unwrap();
        assert_eq!(read["operation"]["z"]["txid"], json!(prepared.txid));
        assert!(read["operation"]["z"].get("pczt").is_none());
        assert_eq!(read["summary"]["fee_zat"], 25_000);

        // The transparent signing route does not take a shielded request.
        let none = AgentSignatures { signatures: vec![] };
        assert_eq!(code(e.sign("r1", none)), (400, "wrong_custody".into()));

        // Shares of one signing over the commitments of another: refused, and the session is
        // used up, so the honest shares for it come too late.
        let honest = agent_shares(&w, "r1", &w.vendor, 100_000, &resp);
        let mut forged = agent_shares(&w, "r1", &w.vendor, 100_000, &resp);
        forged.commitments = honest.commitments.clone();
        assert_eq!(
            code(e.sign_z("r1", forged)),
            (403, "bad_agent_signature".into())
        );
        assert_eq!(status(&e, "r1"), OpStatus::Prepared);
        assert!(e.store.data.operations["r1"].signed_tx.is_none());
        assert_eq!(
            code(e.sign_z("r1", honest)),
            (409, "signing_session_lost".into())
        );

        // The repeat of the request: the same PCZT, a new session.
        let resp = e.pay(transfer(&w, "r1", &w.vendor, 100_000)).unwrap();
        let (again, second) = prepared_z(resp.clone());
        assert_eq!(again, prepared);
        assert_ne!(second.id, session.id);
        assert_ne!(second.commitments, session.commitments);
        // An answer to the first session does not fit the second, and a body that names another
        // transaction or no session at all is refused too: none of them touches the second
        // session's nonces.
        let shares = agent_shares(&w, "r1", &w.vendor, 100_000, &resp);
        let mut stale = shares.clone();
        stale.session = session.id.clone();
        let mut other_tx = shares.clone();
        other_tx.txid = "00".repeat(32);
        let garbage = AgentShares {
            session: "garbage".into(),
            txid: "garbage".into(),
            commitments: vec!["00".into()],
            shares: vec!["00".into()],
        };
        for wrong in [stale, other_tx, garbage] {
            assert_eq!(
                code(e.sign_z("r1", wrong)),
                (400, "preparation_mismatch".into())
            );
        }
        // A node that does not answer costs no session either: the host reads the chain
        // before it takes the nonces out.
        w.node.fail.store(true, Ordering::SeqCst);
        assert_eq!(
            code(e.sign_z("r1", shares.clone())),
            (503, "chain_unavailable".into())
        );
        w.node.fail.store(false, Ordering::SeqCst);
        assert_eq!(status(&e, "r1"), OpStatus::Prepared);
        let view = e.sign_z("r1", shares.clone()).unwrap();
        assert_eq!(view["summary"]["status"], "submitted");
        assert_eq!(w.chain.mempool().unwrap(), vec![prepared.txid.clone()]);
        // Signed once: the same shares again change nothing.
        let signed = e.store.data.operations["r1"].signed_tx.clone().unwrap();
        e.sign_z("r1", shares).unwrap();
        let op = &e.store.data.operations["r1"];
        assert_eq!((op.sends, op.signed_tx.as_deref()), (1, Some(&*signed)));
        assert_eq!(
            code(e.pay(transfer(&w, "r1", &w.vendor, 100_000))),
            (409, "already_signed".into())
        );
        // One payment of a wallet at a time.
        assert_eq!(
            code(e.pay(transfer(&w, "r1b", &w.vendor, 50_000))),
            (409, "payment_in_flight".into())
        );

        // In the mempool it is submitted; mined, it settles and counts.
        e.reconcile_all().unwrap();
        assert_eq!(status(&e, "r1"), OpStatus::Submitted);
        let c = e.challenge(w.owner.public());
        let token = e
            .sign_in(Signed::sign(SIGN_IN_DOMAIN, c, &w.owner).unwrap())
            .unwrap()
            .token;
        let view = e.chain_view("r1", Some(&token)).unwrap();
        assert_eq!(view["state"], "mempool", "{view}");
        let height = w.chain.mine(1);
        e.reconcile_all().unwrap();
        assert_eq!(status(&e, "r1"), OpStatus::Settled);
        // What the chain shows of a shielded wallet's payment to a transparent address, read
        // from the node: no transparent input, so the paying wallet and its change stay hidden;
        // the vendor, the amount and the binding are public in the transparent outputs; the fee
        // is the value leaving the Orchard pool less those outputs.
        let view = e.chain_view("r1", Some(&token)).unwrap();
        assert_eq!(view["state"], "mined", "{view}");
        assert_eq!(view["custody"], "z");
        assert_eq!(view["height"], height);
        assert_eq!(view["transparent_inputs"], 0);
        assert_eq!(view["transparent_outputs"], 2, "the vendor and the binding");
        assert_eq!(view["orchard_actions"], 2, "{view}");
        assert_eq!(view["orchard_value_balance_zat"], 125_000);
        assert_eq!(view["fee_zat"], 25_000);
        assert_eq!(view["binding"], true);
        let public: Vec<(&str, bool)> = view["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["key"].as_str().unwrap(), r["public"].as_bool().unwrap()))
            .collect();
        assert_eq!(
            public,
            [
                ("payer", false),
                ("recipient", true),
                ("amount", true),
                ("change", false),
                ("fee", true),
                ("binding", true),
                ("shielded", true)
            ]
        );
        assert_eq!(view["rows"][1]["value"], json!(w.vendor));
        assert_eq!(view["rows"][2]["value"], "0.001 ZEC");
        // The agent's proof is no owner session.
        assert_eq!(
            e.chain_view("r1", None).unwrap_err().code,
            "sign_in_required"
        );
        let op = &e.store.data.operations["r1"];
        let receipt = op.receipt.as_ref().unwrap();
        assert_eq!(
            (
                receipt.txid.as_str(),
                receipt.height,
                receipt.amount,
                receipt.fee
            ),
            (prepared.txid.as_str(), height, 100_000, 25_000)
        );
        assert_eq!(op.sends, 1);
        let st = &e.store.data.wallets[&address].state;
        assert_eq!((st.calls, st.spent_total), (1, 125_000));
        assert_eq!(balance(&e, &w), (375_000, 2));

        // ----- a restart loses the signing session -----
        let resp = e.pay(transfer(&w, "r2", &w.vendor, 50_000)).unwrap();
        let (waiting, first) = prepared_z(resp.clone());
        let late = agent_shares(&w, "r2", &w.vendor, 50_000, &resp);
        drop(e);
        let mut e = host(&w, true, true);
        e.allow_faults = true;
        e.faults.drop_sends = 100;
        assert_eq!(status(&e, "r2"), OpStatus::Prepared);
        assert_eq!(
            code(e.sign_z("r2", late)),
            (409, "signing_session_lost".into())
        );
        assert_eq!(status(&e, "r2"), OpStatus::Prepared);
        // The agent repeats the request once: the journaled PCZT, a session of this run.
        let resp = e.pay(transfer(&w, "r2", &w.vendor, 50_000)).unwrap();
        let (again, second) = prepared_z(resp.clone());
        assert_eq!(again, waiting);
        assert_ne!(second.id, first.id);
        let shares = agent_shares(&w, "r2", &w.vendor, 50_000, &resp);
        let view = e.sign_z("r2", shares.clone()).unwrap();
        assert_eq!(view["summary"]["status"], "submitted");
        let retained = e.store.data.operations["r2"].signed_tx.clone().unwrap();
        e.sign_z("r2", shares).unwrap();
        let op = &e.store.data.operations["r2"];
        assert_eq!((op.sends, op.signed_tx.as_deref()), (1, Some(&*retained)));

        // ----- the sends were dropped: the node never saw the retained bytes -----
        assert_eq!(w.chain.mempool_len(), 0);
        e.reconcile_all().unwrap();
        assert_eq!(status(&e, "r2"), OpStatus::Submitted);
        assert_eq!(e.store.data.operations["r2"].sends, 2);
        assert_eq!(w.chain.mempool_len(), 0);

        // The owner pauses, then sweeps the wallet alone with the whole key.
        e.update(&address, approval(&w, 2, true, false)).unwrap();
        assert_eq!(
            status(&e, "r2"),
            OpStatus::Submitted,
            "signed bytes are not recalled"
        );
        let tip = w.chain.tip().unwrap();
        let owner_key = w.profile.owner_key(&w.owner).unwrap();
        let treasury = TAddress::P2pkh([0x77; 20]).encode(NET);
        let sweep = owner::withdraw(
            w.chain.as_ref(),
            NET,
            &w.profile,
            &owner_key,
            &keys(),
            &treasury,
            Take::All,
            tip,
        )
        .unwrap();
        assert_eq!(sweep.amount, 375_000 - sweep.fee);
        assert!(sweep.nullifiers.contains(&waiting.nullifiers[0]));
        // In the mempool the sweep proves nothing.
        e.reconcile_all().unwrap();
        assert_eq!(status(&e, "r2"), OpStatus::Submitted);
        // Mined, it reveals the nullifier of the retained payment. One confirmation is not
        // proof enough: a block can be reorganized away, and the retained bytes would settle.
        let height = w.chain.mine(1);
        e.reconcile_all().unwrap();
        assert_eq!(status(&e, "r2"), OpStatus::Submitted);
        // With `lapse_margin` (2) confirmations it is lapsed, long before the expiry height.
        assert_eq!(NET.lapse_margin, 2);
        assert_eq!(w.chain.mine(1), height + 1);
        assert!(height + 1 < waiting.expiry_height);
        e.reconcile_all().unwrap();
        let op = &e.store.data.operations["r2"];
        assert_eq!(op.status, OpStatus::Lapsed);
        assert_eq!(op.code.as_deref(), Some("lapsed"));
        let message = op.message.clone().unwrap();
        assert!(message.contains(&sweep.txid), "{message}");
        assert!(message.contains(&format!("height {height}")), "{message}");
        assert!(w.chain.raw_tx(&waiting.txid).unwrap().is_none());
        assert_eq!(balance(&e, &w), (0, 0));
        // Only the settled payment counts.
        assert_eq!(e.store.data.wallets[&address].state.calls, 1);

        // Closed for good.
        e.update(&address, approval(&w, 3, true, true)).unwrap();
        assert_eq!(
            code(e.pay(transfer(&w, "r3", &w.vendor, 50_000))),
            (409, "wallet_closed".into())
        );

        std::fs::remove_dir_all(&w.dir).unwrap();
    });
}

#[test]
fn a_pause_drops_the_signing_session_and_a_spent_note_lapses_the_preparation() {
    on_big_stack(|| {
        let w = world("pause");
        let address = w.profile.address.clone();
        let mut e = host(&w, true, true);
        e.activate(activation(&w, Some(sealed(&w)))).unwrap();
        fund(&w, &[300_000]);

        // A pause cancels the unsigned preparation and its session; a resume does not bring
        // the session back.
        let resp = e.pay(transfer(&w, "p1", &w.vendor, 100_000)).unwrap();
        let shares = agent_shares(&w, "p1", &w.vendor, 100_000, &resp);
        e.update(&address, approval(&w, 2, true, false)).unwrap();
        assert_eq!(status(&e, "p1"), OpStatus::Denied);
        assert_eq!(
            code(e.sign_z("p1", shares.clone())),
            (409, "not_prepared".into())
        );
        e.update(&address, approval(&w, 3, false, false)).unwrap();
        assert_eq!(code(e.sign_z("p1", shares)), (409, "not_prepared".into()));

        // Evaluated again, it is a new preparation. The owner withdraws the note before the
        // agent signs: seen in the mempool, the preparation lapses unsigned.
        let resp = e.pay(transfer(&w, "p1", &w.vendor, 100_000)).unwrap();
        let (prepared, _) = prepared_z(resp.clone());
        let shares = agent_shares(&w, "p1", &w.vendor, 100_000, &resp);
        let owner_key = w.profile.owner_key(&w.owner).unwrap();
        let sweep = owner::withdraw(
            w.chain.as_ref(),
            NET,
            &w.profile,
            &owner_key,
            &keys(),
            &TAddress::P2pkh([0x77; 20]).encode(NET),
            Take::All,
            w.chain.tip().unwrap(),
        )
        .unwrap();
        assert_eq!(sweep.nullifiers, prepared.nullifiers);
        assert_eq!(code(e.sign_z("p1", shares)), (409, "input_spent".into()));
        let op = &e.store.data.operations["p1"];
        assert_eq!(
            (op.status, op.code.as_deref()),
            (OpStatus::Lapsed, Some("input_spent"))
        );
        assert!(op.signed_tx.is_none());
        assert!(op.message.as_ref().unwrap().contains(&sweep.txid));

        std::fs::remove_dir_all(&w.dir).unwrap();
    });
}

/// The HTTP shapes of Custody Z: `/info` lists the custodies, `POST /requests/{id}/frost` takes
/// the agent's shares as JSON with the agent's proof, `GET /requests/{id}` shows a stranger the
/// status only, and a panic in Custody Z code does not poison the engine's lock.
#[test]
fn the_api_serves_the_frost_route() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let w = world("api");
    let engine = on_big_stack(|| {
        let mut e = host(&w, true, false);
        e.activate(activation(&w, Some(sealed(&w)))).unwrap();
        fund(&w, &[300_000]);
        // A denied request: an operation without a preparation.
        let resp = e.pay(transfer(&w, "big", &w.vendor, 250_000)).unwrap();
        assert_eq!(denied(resp), "payment_limit_exceeded");
        e
    });
    let router = allowit_zcash_host::api::router(Arc::new(std::sync::Mutex::new(engine)));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let call = |request: Request<Body>| {
        let router = router.clone();
        runtime.block_on(async move {
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice::<Value>(&body).unwrap())
        })
    };
    let (status, info) = call(Request::get("/info").body(Body::empty()).unwrap());
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["custodies"], json!(["t", "z"]));

    let shares = json!({ "session": "00", "txid": "00", "commitments": [], "shares": [] });
    let (status, body) = call(
        Request::post("/requests/nothing/frost")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(shares.to_string()))
            .unwrap(),
    );
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "unknown_request");

    // `/frost` of a request needs the agent's proof; with it the host goes on to the request.
    let frost = |proof: Option<String>| {
        let mut r =
            Request::post("/requests/big/frost").header(header::CONTENT_TYPE, "application/json");
        if let Some(p) = proof {
            r = r.header(AGENT_PROOF_HEADER, p);
        }
        call(r.body(Body::from(shares.to_string())).unwrap())
    };
    let (status, body) = frost(None);
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("agent_proof_required"))
    );
    let (status, body) = frost(Some(read_proof(&w, "other")));
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("bad_agent_proof"))
    );
    let (status, body) = frost(Some(read_proof(&w, "big")));
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("wrong_custody"))
    );

    // A stranger with the request id reads its status; the agent reads the whole operation.
    let read = |proof: Option<String>| {
        let mut r = Request::get("/requests/big");
        if let Some(p) = proof {
            r = r.header(AGENT_PROOF_HEADER, p);
        }
        call(r.body(Body::empty()).unwrap())
    };
    let (status, body) = read(None);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "request_id": "big", "status": "denied", "txid": null })
    );
    let (status, body) = read(Some(read_proof(&w, "big")));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["summary"]["code"], "payment_limit_exceeded");
    assert!(body["operation"]["trace"].is_array());

    // A panic inside Custody Z code (here the node client) is an error of that call; the
    // engine's lock is not poisoned and the next calls are served.
    w.node.panic.store(true, Ordering::SeqCst);
    let address = w.profile.address.clone();
    let (status, _) = call(
        Request::post("/reconcile")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    );
    assert_eq!(
        status,
        StatusCode::OK,
        "the reconciliation logs the failure"
    );
    let (status, body) = call(
        Request::post("/requests")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&transfer(&w, "p1", &w.vendor, 100_000)).unwrap(),
            ))
            .unwrap(),
    );
    // The plan fails with the panic's error: the request is denied with it, not lost.
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["status"].as_str(), body["code"].as_str()),
        (Some("denied"), Some("internal_panic")),
        "{body}"
    );
    w.node.panic.store(false, Ordering::SeqCst);
    let (status, _) = call(Request::get("/info").body(Body::empty()).unwrap());
    assert_eq!(status, StatusCode::OK, "the engine's lock is not poisoned");
    let (status, body) = call(
        Request::get(format!("/wallets/{address}"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["view"], "public");
    std::fs::remove_dir_all(&w.dir).unwrap();
}
