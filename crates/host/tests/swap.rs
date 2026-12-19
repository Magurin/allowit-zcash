//! The `swap` operation on the in-memory ledger with a fake venue: a settled swap, the refusals of
//! the quote and the policy, the refund, a short fill that suspends the wallet, a stuck swap, and
//! a lapse that needs a new quote; the refund's proof on the ledger, a node or a venue that
//! misbehaves for one operation, venue calls spaced and kept out of reads, and a quote fetched
//! outside the lock.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, MemoryChain, TxStatus, Utxo},
    keys::{KeyPair, PubKey},
    network::REGTEST,
    owner,
    payment::{self, PaymentIntent},
    proof::{APPROVAL_DOMAIN, REQUEST_DOMAIN, Signed},
    tx::{OutPoint, Transaction},
    wallet::WalletProfile,
};
use allowit_zcash_host::{
    Engine, EngineConfig,
    engine::Prefetched,
    evidence::{FixedMarketplace, StubModel, StubScores},
    messages::{Activate, AgentSignatures, Approval, PayRequest, PayResponse},
    store::{OpStatus, Store},
    swap::{self, Venue},
};
use allowit_zcash_policy::policies;
use serde_json::{Value, json};

const NOW: u64 = 1_800_000_000;
const USDC: &str = "nep141:usdc-sol";
const MINE: &str = "SoLMineRecipient111111111111111111111111111";

type Tamper = Box<dyn Fn(&mut Value) + Send>;

/// A venue in memory with the 1Click shapes. Quotes at `per_zec` base units per ZEC less 25 bps
/// and a withdraw fee of 2,000; answers `statuses` by deposit address.
#[derive(Default)]
struct VenueState {
    per_zec: u128,
    requests: Vec<Value>,
    deposit_keys: BTreeMap<String, KeyPair>,
    statuses: BTreeMap<String, Value>,
    submitted: Vec<(String, String)>,
    /// Changes the next answer.
    tamper: Option<Tamper>,
    /// Names this deposit address in the next quote instead of a fresh one.
    reuse: Option<String>,
    /// Calls of `GET /v0/status`.
    status_calls: usize,
}

#[derive(Clone)]
struct FakeVenue(Arc<Mutex<VenueState>>);

impl FakeVenue {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(VenueState {
            per_zec: 41_000_000,
            ..Default::default()
        })))
    }

    fn set_status(&self, deposit: &str, v: Value) {
        self.0.lock().unwrap().statuses.insert(deposit.into(), v);
    }

    fn key(&self, deposit: &str) -> KeyPair {
        self.0.lock().unwrap().deposit_keys[deposit].clone()
    }
}

impl Venue for FakeVenue {
    fn id(&self) -> String {
        "fake://venue".into()
    }

    fn quote(&self, req: &Value) -> Result<Value, String> {
        let mut s = self.0.lock().unwrap();
        s.requests.push(req.clone());
        let amount: u128 = req["amount"].as_str().unwrap().parse().unwrap();
        let slippage = req["slippageTolerance"].as_u64().unwrap() as u128;
        let out = amount * s.per_zec / 100_000_000 * 9_975 / 10_000 - 2_000;
        let min = out * (10_000 - slippage) / 10_000;
        let deposit = match s.reuse.take() {
            Some(a) => a,
            None => {
                let k = KeyPair::generate();
                let a = TAddress::P2pkh(k.public().hash160()).encode(&REGTEST);
                s.deposit_keys.insert(a.clone(), k);
                a
            }
        };
        let mut v = json!({
            "quote": { "depositAddress": deposit, "amountIn": amount.to_string(),
                "amountOut": out.to_string(), "minAmountOut": min.to_string(),
                "deadline": req["deadline"], "timeWhenInactive": req["deadline"],
                "refundFee": "20000", "withdrawFee": "2000", "timeEstimate": 60 },
            "quoteRequest": req, "signature": "secp256k1:00", "timestamp": "2027-01-15T08:00:00.000Z",
            "correlationId": "c-1",
        });
        if let Some(t) = s.tamper.take() {
            t(&mut v);
        }
        Ok(v)
    }

    fn status(&self, deposit: &str) -> Result<Value, String> {
        let mut s = self.0.lock().unwrap();
        s.status_calls += 1;
        Ok(s.statuses
            .get(deposit)
            .cloned()
            .unwrap_or(json!({ "status": "PENDING_DEPOSIT" })))
    }

    fn submit(&self, tx: &str, deposit: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .submitted
            .push((tx.into(), deposit.into()));
        Ok(())
    }
}

/// The in-memory ledger, with a node that answers errors for some txids.
struct FlakyChain {
    inner: Arc<MemoryChain>,
    fail: Arc<Mutex<BTreeSet<String>>>,
}

impl FlakyChain {
    fn check(&self, txid: &str) -> allowit_zcash::Result<()> {
        if self.fail.lock().unwrap().contains(txid) {
            return Err(allowit_zcash::Error::Rpc(format!(
                "getrawtransaction: {{\"code\":-8,\"message\":\"failing {txid}\"}}"
            )));
        }
        Ok(())
    }
}

impl Chain for FlakyChain {
    fn tip_height(&self) -> allowit_zcash::Result<u32> {
        self.inner.tip_height()
    }
    fn utxos(&self, address: &str) -> allowit_zcash::Result<Vec<Utxo>> {
        self.inner.utxos(address)
    }
    fn send_raw(&self, tx_hex: &str) -> allowit_zcash::Result<String> {
        self.inner.send_raw(tx_hex)
    }
    fn tx_status(&self, txid: &str) -> allowit_zcash::Result<TxStatus> {
        self.check(txid)?;
        self.inner.tx_status(txid)
    }
    fn get_tx(&self, txid: &str) -> allowit_zcash::Result<Option<Transaction>> {
        self.check(txid)?;
        self.inner.get_tx(txid)
    }
    fn is_unspent(&self, o: &OutPoint) -> allowit_zcash::Result<bool> {
        self.inner.is_unspent(o)
    }
    fn is_unspent_on_chain(&self, o: &OutPoint) -> allowit_zcash::Result<bool> {
        self.inner.is_unspent_on_chain(o)
    }
    fn generate(&self, n: u32) -> allowit_zcash::Result<u32> {
        self.inner.generate(n)
    }
}

struct World {
    engine: Engine,
    chain: Arc<MemoryChain>,
    /// Txids the node answers with an error.
    fail: Arc<Mutex<BTreeSet<String>>>,
    venue: FakeVenue,
    owner: KeyPair,
    agent: KeyPair,
    profile: WalletProfile,
}

fn params() -> Value {
    let mut p = json!((policies::by_id("swaps").unwrap().example_params)());
    p["assets_out"] = json!([USDC, "nep141:sol"]);
    p["recipients"] = json!([MINE]);
    p
}

fn approval(
    w: &World,
    version: u64,
    policy: &str,
    params: Value,
    paused: bool,
) -> Signed<Approval> {
    approval_for(w, &w.profile.address, version, policy, params, paused)
}

fn approval_for(
    w: &World,
    wallet: &str,
    version: u64,
    policy: &str,
    params: Value,
    paused: bool,
) -> Signed<Approval> {
    let src = policies::by_id(policy).unwrap();
    Signed::sign(
        APPROVAL_DOMAIN,
        Approval {
            network: REGTEST.id.into(),
            wallet: wallet.to_string(),
            server: w.engine.server_public(),
            policy_id: src.id.into(),
            source_hash: src.hash(),
            params: params.as_object().unwrap().clone(),
            version,
            paused,
            closed: false,
        },
        &w.owner,
    )
    .unwrap()
}

fn world_with(policy: &str, params: Value) -> World {
    let chain = Arc::new(MemoryChain::new(200));
    let server = KeyPair::generate();
    let owner = KeyPair::generate();
    let agent = KeyPair::generate();
    let (profile, _) =
        WalletProfile::for_owner(&REGTEST, &owner, agent.public(), server.public(), 2).unwrap();
    let fail = Arc::new(Mutex::new(BTreeSet::new()));
    let node = Arc::new(FlakyChain {
        inner: chain.clone(),
        fail: fail.clone(),
    });
    // Venue calls unspaced, so that each reconciliation reads the venue (one test spaces them).
    let cfg = EngineConfig {
        venue_poll_seconds: 0,
        ..EngineConfig::regtest()
    };
    let mut engine = Engine::new(
        cfg,
        server,
        node,
        Store::memory(),
        Box::new(FixedMarketplace(vec![])),
        Box::new(StubModel(StubScores::scenario())),
    );
    let venue = FakeVenue::new();
    engine.set_venue(Box::new(venue.clone()));
    engine.set_clock(|| NOW);
    chain.credit(&profile.taddress(), 3_000_000);
    chain.credit(&profile.taddress(), 2_000_000);
    let mut w = World {
        engine,
        chain,
        fail,
        venue,
        owner,
        agent,
        profile,
    };
    let a = approval(&w, 1, policy, params, false);
    let profile = w.profile.clone();
    w.engine
        .activate(Activate {
            profile: profile.into(),
            approval: a,
            server_share: None,
        })
        .unwrap();
    w
}

fn world() -> World {
    world_with("swaps", params())
}

/// A second swaps wallet of the same owner and agent, funded with 0.03 ZEC.
fn add_wallet(w: &mut World, index: u32) -> WalletProfile {
    let server = PubKey::from_hex(&w.engine.server_public()).unwrap();
    let (p, _) =
        WalletProfile::for_owner(&REGTEST, &w.owner, w.agent.public(), server, index).unwrap();
    w.chain.credit(&p.taddress(), 3_000_000);
    let a = approval_for(w, &p.address, 1, "swaps", params(), false);
    w.engine
        .activate(Activate {
            profile: p.clone().into(),
            approval: a,
            server_share: None,
        })
        .unwrap();
    p
}

fn request(w: &World, id: &str, asset: &str, recipient: &str, min_out: &str) -> Signed<PayRequest> {
    request_in(w, &w.profile.address, id, asset, recipient, min_out)
}

fn request_in(
    w: &World,
    wallet: &str,
    id: &str,
    asset: &str,
    recipient: &str,
    min_out: &str,
) -> Signed<PayRequest> {
    Signed::sign(
        REQUEST_DOMAIN,
        PayRequest {
            request_id: id.into(),
            wallet: wallet.to_string(),
            op: "swap".into(),
            to: String::new(),
            amount: 1_000_000,
            expires_at: NOW + 600,
            args: json!({ "asset_out": asset, "min_out": min_out, "recipient": recipient })
                .as_object()
                .unwrap()
                .clone(),
        },
        &w.agent,
    )
    .unwrap()
}

fn swap_ok(w: &mut World, id: &str) -> PayResponse {
    let r = request(w, id, USDC, MINE, "390000");
    w.engine.pay(r).unwrap()
}

/// The agent's side: check the quote and the deposit against its own request, then sign.
fn agent_sign(w: &mut World, resp: PayResponse) -> (String, String) {
    let profile = w.profile.clone();
    agent_sign_in(w, &profile, resp)
}

fn agent_sign_in(w: &mut World, profile: &WalletProfile, resp: PayResponse) -> (String, String) {
    let PayResponse::Prepared {
        request_id,
        prepared,
        swap: Some(s),
    } = resp
    else {
        panic!("not a prepared swap: {resp:?}");
    };
    let f = swap::agent_check(
        &REGTEST,
        &s,
        &profile.address,
        1_000_000,
        USDC,
        MINE,
        390_000,
    )
    .unwrap();
    let intent = PaymentIntent {
        request_id: request_id.clone(),
        to: f.deposit_address.clone(),
        amount: 1_000_000,
        bind: false,
    };
    let tip = w.chain.tip_height().unwrap();
    payment::check_prepared(&REGTEST, profile, &intent, &prepared, tip).unwrap();
    let sigs = payment::sign(profile, &prepared, &w.agent).unwrap();
    w.engine
        .sign(&request_id, AgentSignatures { signatures: sigs })
        .unwrap();
    (request_id, f.deposit_address)
}

fn status(w: &World, id: &str) -> OpStatus {
    w.engine.store.data.operations[id].status
}

fn denied(resp: PayResponse) -> String {
    match resp {
        PayResponse::Denied { code, .. } => code,
        r => panic!("not denied: {r:?}"),
    }
}

/// Signs, mines the deposit and reconciles until the Zcash leg is final.
fn deposit(w: &mut World, id: &str) -> String {
    let resp = swap_ok(w, id);
    let (id, deposit) = agent_sign(w, resp);
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(w, &id), OpStatus::Deposited);
    deposit
}

#[test]
fn an_allowed_swap_deposits_exactly_the_quote_and_settles() {
    let mut w = world();
    let resp = swap_ok(&mut w, "s1");
    let PayResponse::Prepared {
        prepared,
        swap: Some(s),
        ..
    } = &resp
    else {
        panic!("{resp:?}")
    };
    // The host asked with its own fixed fields: refunds to the wallet, no agent value.
    let sent = w.venue.0.lock().unwrap().requests[0].clone();
    assert_eq!(sent["refundTo"], json!(w.profile.address));
    assert_eq!(sent["swapType"], "EXACT_INPUT");
    assert_eq!(sent["slippageTolerance"], 100);
    assert_eq!(s.response["quoteRequest"], sent);
    // The deposit pays exactly amountIn to the deposit address, change to the wallet, no data.
    let deposit_spk = TAddress::decode(&s.deposit_address, &REGTEST)
        .unwrap()
        .script_pubkey();
    assert_eq!(prepared.tx.outputs.len(), 2);
    assert_eq!(prepared.tx.outputs[0].script_pubkey, deposit_spk);
    assert_eq!(prepared.tx.outputs[0].value, 1_000_000);
    assert_eq!(
        prepared.tx.outputs[1].script_pubkey,
        w.profile.script_pubkey()
    );
    // The policy priced the output independently.
    let op = &w.engine.store.data.operations["s1"];
    assert!(
        op.trace
            .iter()
            .any(|t| matches!(t, allowit_zcash_policy::TraceEntry::Price { asset, value, .. } if asset == USDC && *value == 400_000))
    );
    let (id, deposit) = agent_sign(&mut w, resp);
    assert_eq!(status(&w, &id), OpStatus::Submitted);
    assert_eq!(
        w.venue.0.lock().unwrap().submitted.len(),
        1,
        "deposit submitted"
    );
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Deposited);
    let st = &w.engine.store.data.wallets[&w.profile.address].state;
    assert_eq!(st.calls, 1);
    assert!(st.spent_total > 1_000_000, "amount plus fee counted");
    // The venue is still processing: the wallet's slot stays taken.
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Deposited);
    assert_eq!(
        w.engine
            .pay(request(&w, "s2", USDC, MINE, "1"))
            .unwrap_err()
            .code,
        "payment_in_flight"
    );
    w.venue.set_status(
        &deposit,
        json!({ "status": "SUCCESS", "swapDetails": { "amountIn": "1000000", "amountOut": "406975",
            "destinationChainTxHashes": ["mock:dest1"] } }),
    );
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::SwapSettled);
    let s = w.engine.store.data.operations[&id].swap.clone().unwrap();
    assert_eq!(s.destination_tx_hashes, vec!["mock:dest1".to_string()]);
    assert_eq!(s.amount_out_delivered.as_deref(), Some("406975"));
    let view = w.engine.op_view(&id).unwrap();
    assert_eq!(view["summary"]["status"], "swap_settled");
    assert_eq!(view["summary"]["to"], json!(deposit));
    // The wallet is free again; the next quote names a new address.
    let next = swap_ok(&mut w, "s2");
    let PayResponse::Prepared { swap: Some(n), .. } = next else {
        panic!()
    };
    assert_ne!(n.deposit_address, deposit);
}

#[test]
fn an_agent_supplied_deposit_address_and_extra_args_are_refused() {
    let mut w = world();
    let mut p = request(&w, "a1", USDC, MINE, "390000").payload;
    p.to = TAddress::P2pkh([7; 20]).encode(&REGTEST);
    let r = Signed::sign(REQUEST_DOMAIN, p, &w.agent).unwrap();
    assert_eq!(w.engine.pay(r).unwrap_err().code, "agent_supplied_address");
    let mut p = request(&w, "a2", USDC, MINE, "390000").payload;
    p.args
        .insert("quote_min_amount_out".into(), json!("999999999"));
    let r = Signed::sign(REQUEST_DOMAIN, p, &w.agent).unwrap();
    assert_eq!(w.engine.pay(r).unwrap_err().code, "bad_swap_args");
    let r = request(&w, "a3", USDC, MINE, "lots");
    assert_eq!(w.engine.pay(r).unwrap_err().code, "bad_swap_args");
    assert!(
        w.venue.0.lock().unwrap().requests.is_empty(),
        "no quote asked"
    );
}

#[test]
fn a_minimum_above_the_quote_is_refused() {
    let mut w = world();
    let r = request(&w, "m1", USDC, MINE, "410000");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "min_out_not_met");
    // The quote is journaled with the denial and its address is used up.
    let op = &w.engine.store.data.operations["m1"];
    let s = op.swap.as_ref().unwrap();
    assert_eq!(s.min_amount_out, "402905");
    assert!(
        w.engine
            .store
            .data
            .deposit_addresses
            .contains(&s.deposit_address)
    );
    assert_eq!(w.chain.mempool_len(), 0);
}

#[test]
fn a_quote_below_the_owners_floor_is_refused() {
    let mut w = world();
    // The venue quotes 38 USDC per ZEC; the independent price is 40, the floor 39.6.
    w.venue.0.lock().unwrap().per_zec = 38_000_000;
    let r = request(&w, "f1", USDC, MINE, "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "below_floor");
}

#[test]
fn a_recipient_or_an_asset_off_the_lists_is_refused() {
    let mut w = world();
    let r = request(&w, "r1", USDC, "SoLSomeoneElse", "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "destination_not_allowed");
    let r = request(&w, "r2", "nep141:eth", MINE, "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "token_not_allowed");
}

#[test]
fn a_quote_that_does_not_echo_the_request_or_reuses_an_address_is_refused() {
    let mut w = world();
    w.venue.0.lock().unwrap().tamper = Some(Box::new(|v: &mut Value| {
        v["quoteRequest"]["recipient"] = json!("SoLVenueChoice");
    }));
    let r = request(&w, "e1", USDC, MINE, "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "quote_mismatch");
    w.venue.0.lock().unwrap().tamper = Some(Box::new(|v: &mut Value| {
        v["quote"]["amountIn"] = json!("999000");
    }));
    let r = request(&w, "e2", USDC, MINE, "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "quote_mismatch");
    w.venue.0.lock().unwrap().tamper = Some(Box::new(|v: &mut Value| {
        v["quote"]["depositMemo"] = json!("42");
    }));
    let r = request(&w, "e3", USDC, MINE, "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "quote_mismatch");
    w.venue.0.lock().unwrap().tamper = Some(Box::new(|v: &mut Value| {
        v["quote"]["deadline"] = json!(swap::iso_from_unix(NOW + 900));
    }));
    let r = request(&w, "e4", USDC, MINE, "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "deadline_too_close");
    // An address of a quote the host accepted before (here denied by the policy) is never
    // paid again.
    let r = request(&w, "e0", USDC, MINE, "410000");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "min_out_not_met");
    let seen = w.engine.store.data.operations["e0"]
        .swap
        .as_ref()
        .unwrap()
        .deposit_address
        .clone();
    w.venue.0.lock().unwrap().reuse = Some(seen);
    let r = request(&w, "e5", USDC, MINE, "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "deposit_address_reused");
    assert_eq!(w.chain.mempool_len(), 0);
}

#[test]
fn a_refund_counts_once_seen_on_the_ledger() {
    let mut w = world();
    let deposit = deposit(&mut w, "rf");
    // The venue pays the deposit less its refund fee back to the wallet.
    let key = w.venue.key(&deposit);
    let utxos = w.chain.utxos(&deposit).unwrap();
    assert_eq!(utxos.iter().map(|u| u.coin.value).sum::<u64>(), 1_000_000);
    let tip = w.chain.tip_height().unwrap();
    let refund =
        owner::pay_from_p2pkh(&REGTEST, &key, &utxos, &w.profile.address, 980_000, tip).unwrap();
    let txid = w.chain.send_raw(&refund.tx.to_hex()).unwrap();
    w.venue.set_status(
        &deposit,
        json!({ "status": "REFUNDED", "swapDetails": { "refundedAmount": "980000",
            "refundReason": "TEST", "refundTxHashes": [txid] } }),
    );
    w.engine.reconcile_all().unwrap();
    assert_eq!(
        status(&w, "rf"),
        OpStatus::Deposited,
        "not counted while only in the mempool"
    );
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "rf"), OpStatus::Refunded);
    let s = w.engine.store.data.operations["rf"].swap.clone().unwrap();
    assert_eq!(s.refund_txid.as_deref(), Some(txid.as_str()));
    assert_eq!(s.refunded_amount, Some(980_000));
    assert!(w.engine.store.data.refund_txids.contains(&txid), "recorded");
    // Not credited back to the limits (conservative); the wallet holds the refund.
    assert_eq!(
        w.engine.store.data.wallets[&w.profile.address].state.calls,
        1
    );
    assert!(
        w.chain
            .utxos(&w.profile.address)
            .unwrap()
            .iter()
            .any(|u| u.coin.value == 980_000)
    );
}

#[test]
fn a_short_fill_suspends_the_wallet_until_the_owner_signs() {
    let mut w = world();
    let deposit = deposit(&mut w, "sh");
    w.venue.set_status(
        &deposit,
        json!({ "status": "SUCCESS", "swapDetails": { "amountOut": "382000",
            "destinationChainTxHashes": ["mock:short"] } }),
    );
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "sh"), OpStatus::Breached);
    let view = w.engine.wallet_view(&w.profile.address.clone()).unwrap();
    assert!(view["suspended"].is_string());
    let r = request(&w, "sh2", USDC, MINE, "390000");
    assert_eq!(w.engine.pay(r).unwrap_err().code, "wallet_paused");
    // The owner's next signed approval (a resume with the same parameters) lifts it.
    let a = approval(&w, 2, "swaps", params(), false);
    w.engine.update(&w.profile.address.clone(), a).unwrap();
    let r = request(&w, "sh2", USDC, MINE, "390000");
    assert!(matches!(
        w.engine.pay(r).unwrap(),
        PayResponse::Prepared { .. }
    ));
}

#[test]
fn a_failed_swap_is_held_for_the_owner_and_not_retried() {
    let mut w = world();
    let deposit = deposit(&mut w, "st");
    w.venue
        .set_status(&deposit, json!({ "status": "FAILED", "swapDetails": {} }));
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "st"), OpStatus::Stuck);
    assert!(
        w.engine
            .store
            .data
            .held
            .iter()
            .any(|h| h.request_id == "st" && h.question == "swap_stuck" && h.subject == deposit)
    );
    let r = request(&w, "st", USDC, MINE, "390000");
    assert_eq!(w.engine.pay(r).unwrap_err().code, "already_signed");
}

#[test]
fn a_lapsed_deposit_needs_a_new_quote() {
    let mut w = world();
    w.chain.set_drop_sends(true);
    let resp = swap_ok(&mut w, "l1");
    let PayResponse::Prepared { prepared, .. } = &resp else {
        panic!()
    };
    let expiry = prepared.tx.expiry_height;
    let (id, first) = agent_sign(&mut w, resp);
    let tip = w.chain.tip_height().unwrap();
    w.chain
        .generate(expiry + REGTEST.lapse_margin - tip)
        .unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Lapsed);
    w.chain.set_drop_sends(false);
    // The venue would name the old address again: refused.
    w.venue.0.lock().unwrap().reuse = Some(first.clone());
    assert_eq!(denied(swap_ok(&mut w, "l1")), "deposit_address_reused");
    // A fresh quote: a new address, a new attempt with new bytes.
    let resp = swap_ok(&mut w, "l1");
    let PayResponse::Prepared { swap: Some(s), .. } = &resp else {
        panic!("{resp:?}")
    };
    assert_ne!(s.deposit_address, first);
    let (id, _) = agent_sign(&mut w, resp);
    let op = &w.engine.store.data.operations[&id];
    assert_eq!(op.attempt, 2);
    assert_eq!(op.lapsed_txids.len(), 1);
    assert_eq!(w.venue.0.lock().unwrap().requests.len(), 3);
}

#[test]
fn a_wallet_whose_policy_does_not_swap_asks_no_venue() {
    let mut p = json!((policies::by_id("invoices").unwrap().example_params)());
    p["destinations"] = json!([TAddress::P2pkh([3; 20]).encode(&REGTEST)]);
    let mut w = world_with("invoices", p);
    let r = request(&w, "n1", USDC, MINE, "1");
    assert_eq!(denied(w.engine.pay(r).unwrap()), "operation_not_allowed");
    assert!(w.venue.0.lock().unwrap().requests.is_empty());
}

/// The venue refunds the deposit less its fee, as the mock does: a transaction from the deposit
/// key, spending the deposit, to the wallet. Mined.
fn refund_from_deposit(w: &World, deposit: &str, amount: u64) -> String {
    let key = w.venue.key(deposit);
    let utxos = w.chain.utxos(deposit).unwrap();
    let tip = w.chain.tip_height().unwrap();
    let tx =
        owner::pay_from_p2pkh(&REGTEST, &key, &utxos, &w.profile.address, amount, tip).unwrap();
    let txid = w.chain.send_raw(&tx.tx.to_hex()).unwrap();
    w.chain.generate(1).unwrap();
    txid
}

fn refunded(amount: u64, txids: &[&str]) -> Value {
    json!({ "status": "REFUNDED", "swapDetails": { "refundedAmount": amount.to_string(),
        "refundReason": "TEST", "refundTxHashes": txids, "originChainTxHashes": txids } })
}

fn message(w: &World, id: &str) -> String {
    w.engine.store.data.operations[id]
        .message
        .clone()
        .unwrap_or_default()
}

/// Past the quote's deadline and the margin.
fn overdue(w: &mut World) {
    w.engine.set_clock(|| NOW + 100_000);
}

#[test]
fn a_refund_naming_the_deposit_itself_is_not_a_refund() {
    let mut w = world();
    let deposit = deposit(&mut w, "dr");
    // The deposit pays change to the wallet; the venue names the deposit as the "refund" of
    // exactly that change.
    let op = w.engine.store.data.operations["dr"].clone();
    let txid = op.txid.clone().unwrap();
    let change = op
        .prepared
        .unwrap()
        .tx
        .outputs
        .iter()
        .find(|o| o.script_pubkey == w.profile.script_pubkey())
        .unwrap()
        .value;
    w.venue.set_status(&deposit, refunded(change, &[&txid]));
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "dr"), OpStatus::Deposited);
    assert!(message(&w, "dr").contains("no final transaction"));
    assert!(w.engine.store.data.refund_txids.is_empty());
    // It never turns into a refund; past the deadline the swap is held for the owner.
    overdue(&mut w);
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "dr"), OpStatus::Stuck);
    let op = &w.engine.store.data.operations["dr"];
    assert_eq!(op.code.as_deref(), Some("refund_unseen"));
    assert!(
        w.engine
            .store
            .data
            .held
            .iter()
            .any(|h| h.request_id == "dr" && h.question == "swap_stuck")
    );
}

#[test]
fn a_refund_that_does_not_spend_the_deposit_is_refused() {
    let mut w = world();
    let deposit = deposit(&mut w, "ds");
    // A payment of exactly the refund to the wallet, from some other coin.
    let k = KeyPair::generate();
    let other = TAddress::P2pkh(k.public().hash160());
    w.chain.credit(&other, 1_000_000);
    let utxos = w.chain.utxos(&other.encode(&REGTEST)).unwrap();
    let tip = w.chain.tip_height().unwrap();
    let tx = owner::pay_from_p2pkh(&REGTEST, &k, &utxos, &w.profile.address, 980_000, tip).unwrap();
    let txid = w.chain.send_raw(&tx.tx.to_hex()).unwrap();
    w.chain.generate(1).unwrap();
    w.venue.set_status(&deposit, refunded(980_000, &[&txid]));
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "ds"), OpStatus::Deposited);
    // The real refund, from the deposit, counts.
    let real = refund_from_deposit(&w, &deposit, 980_000);
    w.venue
        .set_status(&deposit, refunded(980_000, &[&txid, &real]));
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "ds"), OpStatus::Refunded);
}

#[test]
fn a_refund_transaction_counts_for_one_operation_only() {
    let mut w = world();
    let deposit = deposit(&mut w, "u1");
    let txid = refund_from_deposit(&w, &deposit, 980_000);
    // As if another operation had counted it already.
    w.engine.store.data.refund_txids.insert(txid.clone());
    w.venue.set_status(&deposit, refunded(980_000, &[&txid]));
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "u1"), OpStatus::Deposited);
    w.engine.store.data.refund_txids.clear();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "u1"), OpStatus::Refunded);
    assert!(w.engine.store.data.refund_txids.contains(&txid));
}

#[test]
fn a_failing_operation_or_a_bad_venue_txid_stops_no_other_operation() {
    let mut w = world();
    let second = add_wallet(&mut w, 3);
    // a1 is sent; then the node answers errors for its txid.
    let resp = swap_ok(&mut w, "a1");
    let (a1, _) = agent_sign(&mut w, resp);
    let a1_txid = w.engine.store.data.operations[&a1].txid.clone().unwrap();
    w.fail.lock().unwrap().insert(a1_txid);
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "a1"), OpStatus::Submitted);
    assert!(message(&w, "a1").starts_with("reconciliation failed"));
    // Another wallet still pays, and its operation reconciles past a1.
    let r = request_in(&w, &second.address, "b1", USDC, MINE, "390000");
    let resp = w.engine.pay(r).unwrap();
    let (b1, deposit_b) = agent_sign_in(&mut w, &second, resp);
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &b1), OpStatus::Deposited);
    assert_eq!(status(&w, "a1"), OpStatus::Submitted);
    // The venue names a malformed txid and one the node fails on: neither is seen, nothing fails.
    let failing = "ab".repeat(32);
    w.fail.lock().unwrap().insert(failing.clone());
    w.venue
        .set_status(&deposit_b, refunded(980_000, &["zz", failing.as_str()]));
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &b1), OpStatus::Deposited);
    assert!(message(&w, &b1).contains("no final transaction"));
}

#[test]
fn an_unknown_status_or_an_unproven_refund_is_held_once_overdue() {
    let mut w = world();
    let d = deposit(&mut w, "uk");
    w.venue.set_status(&d, json!({ "status": "SOMETHING_NEW" }));
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "uk"), OpStatus::Deposited);
    overdue(&mut w);
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "uk"), OpStatus::Stuck);
    assert_eq!(
        w.engine.store.data.operations["uk"].code.as_deref(),
        Some("swap_overdue")
    );

    let mut w = world();
    let d = deposit(&mut w, "na");
    w.venue.set_status(
        &d,
        json!({ "status": "REFUNDED", "swapDetails": { "refundReason": "TEST" } }),
    );
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "na"), OpStatus::Deposited);
    overdue(&mut w);
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "na"), OpStatus::Stuck);
    assert_eq!(
        w.engine.store.data.operations["na"].code.as_deref(),
        Some("refund_unseen")
    );
}

#[test]
fn venue_calls_are_spaced_and_ledger_reads_make_none() {
    let mut w = world();
    w.engine.cfg.venue_poll_seconds = 30;
    let clock = Arc::new(AtomicU64::new(NOW));
    let c = clock.clone();
    w.engine.set_clock(move || c.load(Ordering::SeqCst));
    // The deposit submit at signing is the first venue call about the operation.
    deposit(&mut w, "bp");
    let calls = |w: &World| w.venue.0.lock().unwrap().status_calls;
    assert_eq!(calls(&w), 0);
    w.engine.reconcile_ledger().unwrap();
    w.engine.reconcile_ledger_one("bp");
    assert_eq!(calls(&w), 0, "a read never calls the venue");
    w.engine.reconcile_all().unwrap();
    assert_eq!(calls(&w), 0, "within 30 s of the submit");
    clock.store(NOW + 30, Ordering::SeqCst);
    w.engine.reconcile_all().unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(calls(&w), 1);
    clock.store(NOW + 60, Ordering::SeqCst);
    w.engine.reconcile_all().unwrap();
    assert_eq!(calls(&w), 2);
}

#[test]
fn a_quote_fetched_outside_the_lock_is_used_only_while_current() {
    let mut w = world();
    let r = request(&w, "q1", USDC, MINE, "390000");
    // Not for a request the agent did not sign.
    let forged = Signed::sign(REQUEST_DOMAIN, r.payload.clone(), &w.owner).unwrap();
    assert!(w.engine.quote_plan(&forged).is_none());
    let (venue, sent) = w.engine.quote_plan(&r).unwrap();
    let answer = venue.quote(&sent);
    let resp = w
        .engine
        .pay_prefetched(r, Some(Prefetched { sent, answer }))
        .unwrap();
    assert!(matches!(resp, PayResponse::Prepared { .. }), "{resp:?}");
    assert_eq!(
        w.venue.0.lock().unwrap().requests.len(),
        1,
        "no second quote"
    );
    // While q1 is in flight, the wallet's next request reaches no venue outside the lock.
    assert!(
        w.engine
            .quote_plan(&request(&w, "q2", USDC, MINE, "390000"))
            .is_none()
    );

    // A prefetched quote that has aged past its limit is not taken: the host asks again.
    let mut w = world();
    let r = request(&w, "q3", USDC, MINE, "390000");
    let (venue, sent) = w.engine.quote_plan(&r).unwrap();
    let answer = venue.quote(&sent);
    w.engine.set_clock(|| NOW + 60);
    let resp = w
        .engine
        .pay_prefetched(r, Some(Prefetched { sent, answer }))
        .unwrap();
    let PayResponse::Prepared { swap: Some(s), .. } = resp else {
        panic!("{resp:?}")
    };
    let requests = w.venue.0.lock().unwrap().requests.clone();
    assert_eq!(requests.len(), 2);
    assert_eq!(s.request, requests[1]);
}
