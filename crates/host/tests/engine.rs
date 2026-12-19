//! The host's flow on the in-memory ledger: allow, hold and answer, deny, pause, update, lapse and
//! replacement, and a stop while a payment is in flight.

use std::sync::Arc;

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, MemoryChain},
    keys::KeyPair,
    network::REGTEST,
    owner::{self, Take},
    payment,
    proof::{ANSWER_DOMAIN, APPROVAL_DOMAIN, READ_DOMAIN, REQUEST_DOMAIN, SIGN_IN_DOMAIN, Signed},
    wallet::WalletProfile,
};
use allowit_zcash_host::{
    Engine, EngineConfig,
    evidence::{FixedMarketplace, StubModel, StubScores},
    messages::{
        Activate, AgentRead, AgentSignatures, AgentWalletRead, Answer, Approval, PayRequest,
        PayResponse, SignIn,
    },
    store::{OpStatus, Store},
};
use allowit_zcash_policy::{Offer, policies};
use serde_json::json;

const NOW: u64 = 1_800_000_000;

struct World {
    engine: Engine,
    chain: Arc<MemoryChain>,
    owner: KeyPair,
    owner_wallet: KeyPair,
    agent: KeyPair,
    profile: WalletProfile,
    seller: String,
    other: String,
}

fn addr(k: &KeyPair) -> String {
    TAddress::P2pkh(k.public().hash160()).encode(&REGTEST)
}

fn offer(id: &str, price: i64, pay_to: &str) -> Offer {
    Offer {
        id: id.into(),
        seller: "seller".into(),
        title: id.into(),
        description: "vault risk".into(),
        price_zat: price,
        url: format!("http://seller/reports/{id}"),
        pay_to: pay_to.into(),
    }
}

fn world() -> World {
    let chain = Arc::new(MemoryChain::new(200));
    let server = KeyPair::generate();
    let owner = KeyPair::generate();
    let agent = KeyPair::generate();
    let seller = addr(&KeyPair::generate());
    let other = addr(&KeyPair::generate());
    let (profile, owner_wallet) =
        WalletProfile::for_owner(&REGTEST, &owner, agent.public(), server.public(), 0).unwrap();
    let offers = vec![
        offer("vault-risk-q4", 100_000, &seller),
        offer("issuer-audit", 150_000, &seller),
        offer("market-brief", 50_000, &seller),
    ];
    let mut engine = Engine::new(
        EngineConfig::regtest(),
        server,
        chain.clone(),
        Store::memory(),
        Box::new(FixedMarketplace(offers)),
        Box::new(StubModel(StubScores::scenario())),
    );
    engine.set_clock(|| NOW);
    chain.credit(&profile.taddress(), 1_000_000);
    chain.credit(&profile.taddress(), 2_000_000);
    World {
        engine,
        chain,
        owner,
        owner_wallet,
        agent,
        profile,
        seller,
        other,
    }
}

fn approval(
    w: &World,
    version: u64,
    params: serde_json::Value,
    paused: bool,
    closed: bool,
) -> Signed<Approval> {
    let src = policies::by_id("reports").unwrap();
    Signed::sign(
        APPROVAL_DOMAIN,
        Approval {
            network: REGTEST.id.into(),
            wallet: w.profile.address.clone(),
            server: w.engine.server_public(),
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

fn params(w: &World) -> serde_json::Value {
    let mut p = json!((policies::by_id("reports").unwrap().example_params)());
    p["evidence_sellers"] = json!([w.seller]);
    p
}

fn activate(w: &mut World) {
    let a = approval(w, 1, params(w), false, false);
    let profile = w.profile.clone();
    w.engine
        .activate(Activate {
            profile: profile.into(),
            approval: a,
            server_share: None,
        })
        .unwrap();
}

fn request(w: &World, id: &str, offer: &str, to: &str, amount: u64) -> Signed<PayRequest> {
    Signed::sign(
        REQUEST_DOMAIN,
        PayRequest {
            request_id: id.into(),
            wallet: w.profile.address.clone(),
            op: "transfer".into(),
            to: to.into(),
            amount,
            expires_at: NOW + 600,
            args: json!({ "offer": format!("http://seller/reports/{offer}") })
                .as_object()
                .unwrap()
                .clone(),
        },
        &w.agent,
    )
    .unwrap()
}

/// The agent's side: check the preparation against its own intent, then sign it.
fn agent_sign(w: &mut World, resp: PayResponse) -> String {
    let PayResponse::Prepared {
        request_id,
        prepared,
        ..
    } = resp
    else {
        panic!("not prepared: {resp:?}");
    };
    payment::check_prepared(
        &REGTEST,
        &w.profile,
        &prepared.intent,
        &prepared,
        prepared.prepared_at,
    )
    .unwrap();
    let sigs = payment::sign(&w.profile, &prepared, &w.agent).unwrap();
    w.engine
        .sign(&request_id, AgentSignatures { signatures: sigs })
        .unwrap();
    request_id
}

fn status(w: &World, id: &str) -> OpStatus {
    w.engine.store.data.operations[id].status
}

#[test]
fn paid_report_settles_and_counts() {
    let mut w = world();
    activate(&mut w);
    let r = request(&w, "r1", "vault-risk-q4", &w.seller.clone(), 100_000);
    let resp = w.engine.pay(r).unwrap();
    let id = agent_sign(&mut w, resp);
    assert_eq!(status(&w, &id), OpStatus::Submitted);
    assert_eq!(w.chain.mempool_len(), 1);
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Settled);
    let st = &w.engine.store.data.wallets[&w.profile.address].state;
    assert_eq!(st.calls, 1);
    assert!(st.spent_total > 100_000, "amount plus fee");
    let seller_coins = w.chain.utxos(&w.seller).unwrap();
    assert_eq!(
        seller_coins.iter().map(|u| u.coin.value).sum::<u64>(),
        100_000
    );
}

/// The owner's `evidence_sellers` written by another client, with space around the address: the
/// host compares the list in canonical form, at activation and after an update, so the seller's
/// address passes and a payment is prepared; another address is still refused. The approvals are
/// stored as signed and verify.
#[test]
fn a_list_written_with_space_still_names_its_addresses() {
    let mut w = world();
    let mut p = params(&w);
    p["evidence_sellers"] = json!([format!(" {}\t", w.seller)]);
    let profile = w.profile.clone();
    w.engine
        .activate(Activate {
            profile: profile.into(),
            approval: approval(&w, 1, p.clone(), false, false),
            server_share: None,
        })
        .unwrap();
    let (seller, other) = (w.seller.clone(), w.other.clone());
    match w
        .engine
        .pay(request(&w, "s2", "vault-risk-q4", &other, 100_000))
        .unwrap()
    {
        PayResponse::Denied { code, .. } => assert_eq!(code, "destination_not_allowed"),
        r => panic!("{r:?}"),
    }
    let resp = w
        .engine
        .pay(request(&w, "s1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    assert!(matches!(resp, PayResponse::Prepared { .. }), "{resp:?}");
    let id = agent_sign(&mut w, resp);
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Settled);
    // The update writes the list with space again and lowers the report limit, the rule after
    // the list: a denial by the limit shows that the list passed.
    let mut q = p.clone();
    q["evidence_sellers"] = json!([format!("\n{} ", w.seller)]);
    q["report_limit"] = json!(90_000);
    w.engine
        .update(
            &w.profile.address.clone(),
            approval(&w, 2, q.clone(), false, false),
        )
        .unwrap();
    match w
        .engine
        .pay(request(&w, "s3", "vault-risk-q4", &seller, 100_000))
        .unwrap()
    {
        PayResponse::Denied { code, .. } => assert_eq!(code, "payment_limit_exceeded"),
        r => panic!("{r:?}"),
    }
    match w
        .engine
        .pay(request(&w, "s4", "vault-risk-q4", &other, 100_000))
        .unwrap()
    {
        PayResponse::Denied { code, .. } => assert_eq!(code, "destination_not_allowed"),
        r => panic!("{r:?}"),
    }
    let record = &w.engine.store.data.wallets[&w.profile.address];
    assert_eq!(record.approval.payload.params, *q.as_object().unwrap());
    assert_eq!(record.history[0].payload.params, *p.as_object().unwrap());
    for a in [&record.approval, &record.history[0]] {
        a.verify(APPROVAL_DOMAIN, &w.owner.public()).unwrap();
    }
}

#[test]
fn denied_requests_and_metering() {
    let mut w = world();
    activate(&mut w);
    let before = w.engine.store.data.credits[&w.owner.public().to_hex()];
    let other = w.other.clone();
    match w
        .engine
        .pay(request(&w, "d1", "vault-risk-q4", &other, 100_000))
        .unwrap()
    {
        PayResponse::Denied { code, .. } => assert_eq!(code, "destination_not_allowed"),
        r => panic!("{r:?}"),
    }
    // Low score: the market brief does not answer the question.
    let seller = w.seller.clone();
    match w
        .engine
        .pay(request(&w, "d2", "market-brief", &seller, 50_000))
        .unwrap()
    {
        PayResponse::Denied { code, .. } => assert_eq!(code, "decision_denied"),
        r => panic!("{r:?}"),
    }
    let after = w.engine.store.data.credits[&w.owner.public().to_hex()];
    assert_eq!(before - after, 2, "each evaluation costs a credit");
    assert!(w.chain.mempool_len() == 0);
}

#[test]
fn held_then_answered_then_reused() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let resp = w
        .engine
        .pay(request(&w, "h1", "issuer-audit", &seller, 150_000))
        .unwrap();
    let PayResponse::Held {
        question, subject, ..
    } = resp
    else {
        panic!("{resp:?}")
    };
    assert_eq!(subject, "issuer-audit");
    let answer = Signed::sign(
        ANSWER_DOMAIN,
        Answer {
            wallet: w.profile.address.clone(),
            request_id: "h1".into(),
            question,
            subject,
            allow: true,
        },
        &w.owner,
    )
    .unwrap();
    // Only the owner answers.
    let forged = Signed::sign(ANSWER_DOMAIN, answer.payload.clone(), &w.agent).unwrap();
    assert_eq!(
        w.engine.answer(forged).unwrap_err().code,
        "bad_owner_signature"
    );
    w.engine.answer(answer).unwrap();
    // The same request again is allowed by the answer.
    let resp = w
        .engine
        .pay(request(&w, "h1", "issuer-audit", &seller, 150_000))
        .unwrap();
    let id = agent_sign(&mut w, resp);
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Settled);
    // A later request about the same subject does not ask again.
    let resp = w
        .engine
        .pay(request(&w, "h2", "issuer-audit", &seller, 150_000))
        .unwrap();
    assert!(matches!(resp, PayResponse::Prepared { .. }), "{resp:?}");
}

#[test]
fn pause_update_and_versions() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let p = params(&w);
    w.engine
        .update(
            &w.profile.address.clone(),
            approval(&w, 2, p.clone(), true, false),
        )
        .unwrap();
    assert_eq!(
        w.engine
            .pay(request(&w, "p1", "vault-risk-q4", &seller, 100_000))
            .unwrap_err()
            .code,
        "wallet_paused"
    );
    // A stale version is refused.
    assert_eq!(
        w.engine
            .update(
                &w.profile.address.clone(),
                approval(&w, 2, p.clone(), false, false)
            )
            .unwrap_err()
            .code,
        "bad_version"
    );
    // Resume with a lower report limit: usage is kept, the new limit applies.
    let mut lower = p.clone();
    lower["report_limit"] = json!(90_000);
    w.engine
        .update(
            &w.profile.address.clone(),
            approval(&w, 3, lower, false, false),
        )
        .unwrap();
    match w
        .engine
        .pay(request(&w, "p2", "vault-risk-q4", &seller, 100_000))
        .unwrap()
    {
        PayResponse::Denied { code, .. } => assert_eq!(code, "payment_limit_exceeded"),
        r => panic!("{r:?}"),
    }
    // A new parameter key is refused: an update keeps the shape.
    let mut extra = p.clone();
    extra["new_key"] = json!(1);
    assert_eq!(
        w.engine
            .update(
                &w.profile.address.clone(),
                approval(&w, 4, extra, false, false)
            )
            .unwrap_err()
            .code,
        "params_shape"
    );
    // A signature by anyone but the owner is refused.
    let mut forged = approval(&w, 4, p, false, false);
    forged = Signed::sign(APPROVAL_DOMAIN, forged.payload, &w.agent).unwrap();
    assert_eq!(
        w.engine
            .update(&w.profile.address.clone(), forged)
            .unwrap_err()
            .code,
        "bad_owner_signature"
    );
}

#[test]
fn one_payment_in_flight_and_reservation() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let r1 = w
        .engine
        .pay(request(&w, "f1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    assert!(matches!(r1, PayResponse::Prepared { .. }));
    assert_eq!(
        w.engine
            .pay(request(&w, "f2", "vault-risk-q4", &seller, 100_000))
            .unwrap_err()
            .code,
        "payment_in_flight"
    );
    let eff = w.engine.wallet_view(&w.profile.address.clone()).unwrap();
    assert_eq!(
        eff["effective_state"]["calls"], 1,
        "the payment in flight is reserved"
    );
}

#[test]
fn lost_send_lapses_and_is_replaced() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    w.chain.set_drop_sends(true);
    let resp = w
        .engine
        .pay(request(&w, "l1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    let PayResponse::Prepared { prepared, .. } = &resp else {
        panic!()
    };
    let first_txid = prepared.txid();
    let expiry = prepared.tx.expiry_height;
    let id = agent_sign(&mut w, resp);
    assert_eq!(w.chain.mempool_len(), 0, "the node lost the payment");
    // Before the expiry height the host resends the identical bytes.
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Submitted);
    assert!(w.engine.store.data.operations[&id].sends >= 2);
    // A replacement is refused while the first can still settle.
    assert_eq!(
        w.engine
            .pay(request(&w, "l1", "vault-risk-q4", &seller, 100_000))
            .unwrap_err()
            .code,
        "already_signed"
    );
    // Past the expiry height and the margin, the lapse is proven.
    let tip = w.chain.tip_height().unwrap();
    w.chain
        .generate(expiry + REGTEST.lapse_margin - tip)
        .unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Lapsed);
    assert_eq!(
        w.engine.wallet_view(&w.profile.address.clone()).unwrap()["effective_state"]["calls"],
        0
    );
    // The replacement runs the policy again and gets a new transaction.
    w.chain.set_drop_sends(false);
    let resp = w
        .engine
        .pay(request(&w, "l1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    let id = agent_sign(&mut w, resp);
    let op = &w.engine.store.data.operations[&id];
    assert_eq!(op.attempt, 2);
    assert_eq!(op.lapsed_txids, vec![first_txid.clone()]);
    assert_ne!(op.txid.as_deref(), Some(first_txid.as_str()));
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, &id), OpStatus::Settled);
}

#[test]
fn stop_in_flight_then_close() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    // A payment is signed but the node lost it; the owner stops the wallet.
    w.chain.set_drop_sends(true);
    let resp = w
        .engine
        .pay(request(&w, "s1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    let id = agent_sign(&mut w, resp);
    w.chain.set_drop_sends(false);
    let p = params(&w);
    w.engine
        .update(
            &w.profile.address.clone(),
            approval(&w, 2, p.clone(), true, false),
        )
        .unwrap();
    // Pausing cannot recall signed bytes; the owner spends every output on the ledger.
    let tip = w.chain.tip_height().unwrap();
    let utxos = w.chain.utxos(&w.profile.address).unwrap();
    let owner_dest = addr(&KeyPair::generate());
    let sweep = owner::withdraw(
        &REGTEST,
        &w.profile,
        &w.owner_wallet,
        &utxos,
        &owner_dest,
        Take::All,
        tip,
    )
    .unwrap();
    w.chain.send_raw(&sweep.tx.to_hex()).unwrap();
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(
        status(&w, &id),
        OpStatus::Lapsed,
        "the conflict proves the lapse"
    );
    assert!(w.chain.utxos(&w.profile.address).unwrap().is_empty());
    // Close: version 3, closed. Nothing more is accepted.
    w.engine
        .update(
            &w.profile.address.clone(),
            approval(&w, 3, p.clone(), true, true),
        )
        .unwrap();
    assert_eq!(
        w.engine
            .update(&w.profile.address.clone(), approval(&w, 4, p, false, false))
            .unwrap_err()
            .code,
        "wallet_closed"
    );
    assert_eq!(
        w.engine
            .pay(request(&w, "s2", "vault-risk-q4", &seller, 100_000))
            .unwrap_err()
            .code,
        "wallet_closed"
    );
}

fn request_at(
    w: &World,
    id: &str,
    offer: &str,
    to: &str,
    amount: u64,
    expires_at: u64,
) -> Signed<PayRequest> {
    let mut p = request(w, id, offer, to, amount).payload;
    p.expires_at = expires_at;
    Signed::sign(REQUEST_DOMAIN, p, &w.agent).unwrap()
}

#[test]
fn an_amount_beyond_the_money_supply_is_refused_without_a_panic() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let r = request(&w, "big", "vault-risk-q4", &seller, u64::MAX);
    assert_eq!(w.engine.pay(r).unwrap_err().code, "invalid_amount");
    // The engine still answers.
    let r = request(&w, "ok", "vault-risk-q4", &seller, 100_000);
    assert!(matches!(
        w.engine.pay(r).unwrap(),
        PayResponse::Prepared { .. }
    ));
}

#[test]
fn a_repeat_with_a_new_deadline_continues_the_same_request() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let first = request_at(&w, "h1", "issuer-audit", &seller, 150_000, NOW + 100);
    assert!(matches!(
        w.engine.pay(first).unwrap(),
        PayResponse::Held { .. }
    ));
    let PayResponse::Held {
        question, subject, ..
    } = w
        .engine
        .pay(request_at(
            &w,
            "h1",
            "issuer-audit",
            &seller,
            150_000,
            NOW + 200,
        ))
        .unwrap()
    else {
        panic!("still held before the answer")
    };
    let a = Signed::sign(
        ANSWER_DOMAIN,
        Answer {
            wallet: w.profile.address.clone(),
            request_id: "h1".into(),
            question,
            subject,
            allow: true,
        },
        &w.owner,
    )
    .unwrap();
    w.engine.answer(a).unwrap();
    let again = request_at(&w, "h1", "issuer-audit", &seller, 150_000, NOW + 300);
    assert!(matches!(
        w.engine.pay(again).unwrap(),
        PayResponse::Prepared { .. }
    ));
    // Another amount under the same id is another request.
    let other = request_at(&w, "h1", "issuer-audit", &seller, 150_001, NOW + 300);
    assert_eq!(w.engine.pay(other).unwrap_err().code, "request_id_reused");
}

#[test]
fn an_unsigned_preparation_lapses_when_the_request_expires() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let r = request_at(&w, "p1", "vault-risk-q4", &seller, 100_000, NOW + 60);
    assert!(matches!(
        w.engine.pay(r).unwrap(),
        PayResponse::Prepared { .. }
    ));
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "p1"), OpStatus::Prepared);
    w.engine.set_clock(|| NOW + 61);
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "p1"), OpStatus::Lapsed);
    // The wallet is free again.
    let r = request_at(&w, "p2", "vault-risk-q4", &seller, 100_000, NOW + 600);
    assert!(matches!(
        w.engine.pay(r).unwrap(),
        PayResponse::Prepared { .. }
    ));
}

#[test]
fn a_conflict_only_in_the_mempool_proves_no_lapse() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    w.chain.set_drop_sends(true);
    let resp = w
        .engine
        .pay(request(&w, "c1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    let id = agent_sign(&mut w, resp);
    w.chain.set_drop_sends(false);
    let tip = w.chain.tip_height().unwrap();
    let utxos = w.chain.utxos(&w.profile.address).unwrap();
    let sweep = owner::withdraw(
        &REGTEST,
        &w.profile,
        &w.owner_wallet,
        &utxos,
        &addr(&KeyPair::generate()),
        Take::All,
        tip,
    )
    .unwrap();
    w.chain.send_raw(&sweep.tx.to_hex()).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_ne!(
        status(&w, &id),
        OpStatus::Lapsed,
        "the sweep is only in the mempool"
    );
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(
        status(&w, &id),
        OpStatus::Lapsed,
        "the mined sweep proves it"
    );
}

#[test]
fn a_transaction_the_node_knows_is_adopted_not_signed_again() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let resp = w
        .engine
        .pay(request(&w, "k1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    let PayResponse::Prepared { prepared, .. } = resp else {
        panic!()
    };
    // A run that signed and sent these bytes but whose record never reached the disk: the node
    // has the transaction, the journal says prepared.
    let server = w.engine.store.data.wallets[&w.profile.address]
        .profile
        .server();
    assert_eq!(server.to_hex(), w.engine.server_public());
    let agent_sigs = payment::sign(&w.profile, &prepared, &w.agent).unwrap();
    let sigs = AgentSignatures {
        signatures: agent_sigs.clone(),
    };
    // Sign through the engine once to get the server's signatures, then forget the record.
    let saved = w.engine.store.data.operations["k1"].clone();
    w.engine.sign("k1", sigs).unwrap();
    assert_eq!(w.chain.mempool_len(), 1);
    w.engine.store.data.operations.insert("k1".into(), saved);
    assert_eq!(status(&w, "k1"), OpStatus::Prepared);
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "k1"), OpStatus::Submitted);
    assert_eq!(
        w.engine.store.data.operations["k1"].txid.as_deref(),
        Some(prepared.txid().as_str())
    );
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "k1"), OpStatus::Settled);
    assert_eq!(
        w.engine.store.data.wallets[&w.profile.address].state.calls,
        1
    );
}

#[test]
fn a_source_the_host_no_longer_ships_is_refused_without_a_panic() {
    let mut w = world();
    activate(&mut w);
    let addr = w.profile.address.clone();
    w.engine
        .store
        .data
        .wallets
        .get_mut(&addr)
        .unwrap()
        .approval
        .payload
        .source_hash = "00".repeat(32);
    let seller = w.seller.clone();
    match w
        .engine
        .pay(request(&w, "x1", "vault-risk-q4", &seller, 100_000))
        .unwrap()
    {
        PayResponse::Denied { code, .. } => assert_eq!(code, "source_unavailable"),
        r => panic!("{r:?}"),
    }
}

#[test]
fn agent_signature_is_required_and_checked() {
    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let resp = w
        .engine
        .pay(request(&w, "a1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    let PayResponse::Prepared { prepared, .. } = resp else {
        panic!()
    };
    // Signatures by another key are refused and nothing is sent.
    let stranger = KeyPair::generate();
    let sigs = payment::sign(&w.profile, &prepared, &stranger).unwrap();
    assert_eq!(
        w.engine
            .sign("a1", AgentSignatures { signatures: sigs })
            .unwrap_err()
            .code,
        "bad_agent_signature"
    );
    assert_eq!(w.chain.mempool_len(), 0);
    // A request signed by someone other than the agent is refused before evaluation.
    let forged = Signed::sign(
        REQUEST_DOMAIN,
        request(&w, "a2", "vault-risk-q4", &seller, 1).payload,
        &stranger,
    )
    .unwrap();
    assert_eq!(w.engine.pay(forged).unwrap_err().code, "bad_request_proof");
}

#[test]
fn the_owner_signs_in_to_read_only_their_own_wallets_and_questions() {
    let mut w = world();
    activate(&mut w);
    // Another owner's wallet on the same host.
    let stranger = KeyPair::generate();
    let (p2, _) = WalletProfile::for_owner(
        &REGTEST,
        &stranger,
        w.agent.public(),
        KeyPair::from_secret_hex(&"11".repeat(32)).unwrap().public(),
        0,
    )
    .unwrap();
    assert_ne!(p2.address, w.profile.address);

    // No session, no reads.
    assert_eq!(
        w.engine.session_owner(None).unwrap_err().code,
        "sign_in_required"
    );
    assert_eq!(
        w.engine.session_owner(Some("nope")).unwrap_err().code,
        "unknown_session"
    );

    // A challenge signed by another key is refused and used up.
    let c = w.engine.challenge(w.owner.public());
    assert_eq!(c.host, w.engine.server_public());
    let forged = Signed::sign(SIGN_IN_DOMAIN, c.clone(), &stranger).unwrap();
    assert_eq!(
        w.engine.sign_in(forged).unwrap_err().code,
        "bad_owner_signature"
    );
    let again = Signed::sign(SIGN_IN_DOMAIN, c, &w.owner).unwrap();
    assert_eq!(
        w.engine.sign_in(again).unwrap_err().code,
        "unknown_challenge"
    );

    // A changed challenge is refused.
    let c = w.engine.challenge(w.owner.public());
    let mut longer = c.clone();
    longer.expires_at += 10_000;
    let s = Signed::sign(SIGN_IN_DOMAIN, longer, &w.owner).unwrap();
    assert_eq!(w.engine.sign_in(s).unwrap_err().code, "challenge_mismatch");

    // The wrong domain is refused.
    let c = w.engine.challenge(w.owner.public());
    let s = Signed::sign(ANSWER_DOMAIN, c, &w.owner).unwrap();
    assert_eq!(w.engine.sign_in(s).unwrap_err().code, "bad_owner_signature");

    // The right signature opens a session that sees only the owner's wallets.
    let c = w.engine.challenge(w.owner.public());
    let session = w
        .engine
        .sign_in(Signed::sign(SIGN_IN_DOMAIN, c, &w.owner).unwrap())
        .unwrap();
    let owner = w.engine.session_owner(Some(&session.token)).unwrap();
    assert_eq!(owner, w.owner.public());
    let list = w.engine.wallets(&owner);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["address"], json!(w.profile.address));
    assert!(w.engine.wallets(&stranger.public()).is_empty());

    // A stale challenge and an ended session are refused.
    let stale: SignIn = w.engine.challenge(w.owner.public());
    w.engine.set_clock(|| NOW + 4_000);
    assert_eq!(
        w.engine
            .session_owner(Some(&session.token))
            .unwrap_err()
            .code,
        "session_expired"
    );
    let s = Signed::sign(SIGN_IN_DOMAIN, stale, &w.owner).unwrap();
    assert_eq!(w.engine.sign_in(s).unwrap_err().code, "challenge_expired");
}

#[test]
fn a_wallet_read_without_the_owners_session_is_the_public_view() {
    let mut w = world();
    activate(&mut w);
    let a = w.profile.address.clone();
    let public = w.engine.wallet_read(&a, None, None).unwrap();
    assert_eq!(public["view"], "public");
    assert_eq!(public["profile"]["address"], json!(a));
    assert_eq!(public["config"]["version"], 1);
    assert_eq!(public["config"]["paused"], false);
    assert_eq!(public["balance_zat"], 3_000_000);
    assert!(public["config"].get("params").is_none());
    for k in [
        "approval",
        "held",
        "operations",
        "credits",
        "credits_spent",
        "state",
        "effective_state",
        "suspended",
    ] {
        assert!(public.get(k).is_none(), "{k} is the owner's");
    }
    // A token that names no session is refused, not read as anonymous.
    assert_eq!(
        w.engine
            .wallet_read(&a, Some("nope"), None)
            .unwrap_err()
            .code,
        "unknown_session"
    );
    // Another owner's session reads the public view.
    let stranger = KeyPair::generate();
    let c = w.engine.challenge(stranger.public());
    let s = w
        .engine
        .sign_in(Signed::sign(SIGN_IN_DOMAIN, c, &stranger).unwrap())
        .unwrap();
    assert_eq!(
        w.engine.wallet_read(&a, Some(&s.token), None).unwrap()["view"],
        "public"
    );
    // The owner's session reads everything.
    let c = w.engine.challenge(w.owner.public());
    let s = w
        .engine
        .sign_in(Signed::sign(SIGN_IN_DOMAIN, c, &w.owner).unwrap())
        .unwrap();
    let full = w.engine.wallet_read(&a, Some(&s.token), None).unwrap();
    assert_eq!(full["view"], "owner");
    assert!(full["config"]["params"].is_object());
    assert!(full["held"].is_array() && full["operations"].is_array());
}

/// The agent's proof of a request, as `azc` sends it in `X-Agent-Proof`.
fn read_proof(key: &KeyPair, request_id: &str, at: u64) -> String {
    serde_json::to_string(
        &Signed::sign(
            READ_DOMAIN,
            AgentRead {
                request_id: request_id.into(),
                at,
            },
            key,
        )
        .unwrap(),
    )
    .unwrap()
}

#[test]
fn a_request_read_without_the_agents_proof_shows_the_status_only() {
    let mut w = world();
    activate(&mut w);
    // A paid call: the request id is the seller's challenge id, so the seller knows it.
    let resp = w
        .engine
        .pay(request(
            &w,
            "challenge-1",
            "vault-risk-q4",
            &w.seller.clone(),
            100_000,
        ))
        .unwrap();
    agent_sign(&mut w, resp);
    let txid = w.engine.store.data.operations["challenge-1"].txid.clone();

    // Anyone with the id: the status and the txid, nothing of the wallet, the trace or the limits.
    let anonymous = w.engine.op_read("challenge-1", None, None).unwrap();
    assert_eq!(
        anonymous,
        json!({ "request_id": "challenge-1", "status": "submitted", "txid": txid })
    );
    // The agent's proof: the whole operation.
    let proof = read_proof(&w.agent, "challenge-1", NOW);
    let full = w.engine.op_read("challenge-1", None, Some(&proof)).unwrap();
    assert_eq!(full["summary"]["status"], "submitted");
    assert!(full["operation"]["trace"].is_array() && full["limits"].is_object());
    // Proofs that do not hold are refused, not read as anonymous.
    for (bad, code) in [
        (
            read_proof(&KeyPair::generate(), "challenge-1", NOW),
            "bad_agent_proof",
        ),
        (read_proof(&w.agent, "challenge-2", NOW), "bad_agent_proof"),
        (
            read_proof(&w.agent, "challenge-1", NOW - 301),
            "agent_proof_expired",
        ),
        (
            read_proof(&w.agent, "challenge-1", NOW + 301),
            "agent_proof_expired",
        ),
        ("{not json".to_string(), "bad_agent_proof"),
    ] {
        assert_eq!(
            w.engine
                .op_read("challenge-1", None, Some(&bad))
                .unwrap_err()
                .code,
            code
        );
        assert_eq!(
            w.engine
                .authorize_agent("challenge-1", Some(&bad))
                .unwrap_err()
                .code,
            code
        );
    }
    // The owner's request proof under another domain is no read proof.
    let other_domain = serde_json::to_string(
        &Signed::sign(
            REQUEST_DOMAIN,
            AgentRead {
                request_id: "challenge-1".into(),
                at: NOW,
            },
            &w.agent,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        w.engine
            .authorize_agent("challenge-1", Some(&other_domain))
            .unwrap_err()
            .code,
        "bad_agent_proof"
    );
    // The signature posts need the proof; an unknown request is 404 first.
    assert_eq!(
        w.engine
            .authorize_agent("challenge-1", None)
            .unwrap_err()
            .code,
        "agent_proof_required"
    );
    w.engine
        .authorize_agent("challenge-1", Some(&proof))
        .unwrap();
    assert_eq!(
        w.engine
            .authorize_agent("nothing", Some(&proof))
            .unwrap_err()
            .status,
        404
    );
    // The owner's session reads everything; another owner's session the status only.
    let c = w.engine.challenge(w.owner.public());
    let s = w
        .engine
        .sign_in(Signed::sign(SIGN_IN_DOMAIN, c, &w.owner).unwrap())
        .unwrap();
    assert!(
        w.engine
            .op_read("challenge-1", Some(&s.token), None)
            .unwrap()["operation"]
            .is_object()
    );
    let stranger = KeyPair::generate();
    let c = w.engine.challenge(stranger.public());
    let s = w
        .engine
        .sign_in(Signed::sign(SIGN_IN_DOMAIN, c, &stranger).unwrap())
        .unwrap();
    assert_eq!(
        w.engine
            .op_read("challenge-1", Some(&s.token), None)
            .unwrap(),
        anonymous
    );
    // A wallet proof of the agent opens the public view (a Custody T wallet shows its balance
    // to everyone anyway); one of another key is refused.
    let a = w.profile.address.clone();
    let wallet_proof = |key: &KeyPair, wallet: &str, at: u64| {
        serde_json::to_string(
            &Signed::sign(
                READ_DOMAIN,
                AgentWalletRead {
                    wallet: wallet.into(),
                    at,
                },
                key,
            )
            .unwrap(),
        )
        .unwrap()
    };
    let v = w
        .engine
        .wallet_read(&a, None, Some(&wallet_proof(&w.agent, &a, NOW)))
        .unwrap();
    assert_eq!(v["view"], "public");
    assert!(v["balance_zat"].is_u64());
    assert_eq!(
        w.engine
            .wallet_read(&a, None, Some(&wallet_proof(&KeyPair::generate(), &a, NOW)))
            .unwrap_err()
            .code,
        "bad_agent_proof"
    );
    assert_eq!(
        w.engine
            .wallet_read(&a, None, Some(&wallet_proof(&w.agent, "t2other", NOW)))
            .unwrap_err()
            .code,
        "bad_agent_proof"
    );
}

/// `GET /requests/{id}/chain-view` of a transparent payment: read from the node, for the wallet's
/// owner only. Unknown to the node before the signatures, in the mempool after them, then mined:
/// the paying P2SH wallet, the seller, the amount, the change, the fee and the binding
/// `OP_RETURN "AZC1" ‖ SHA-256(request id)` are all public.
#[test]
fn the_owner_reads_what_the_chain_shows_of_a_transparent_payment() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let mut w = world();
    activate(&mut w);
    let seller = w.seller.clone();
    let wallet = w.profile.address.clone();
    let resp = w
        .engine
        .pay(request(&w, "c1", "vault-risk-q4", &seller, 100_000))
        .unwrap();
    let c = w.engine.challenge(w.owner.public());
    let token = w
        .engine
        .sign_in(Signed::sign(SIGN_IN_DOMAIN, c, &w.owner).unwrap())
        .unwrap()
        .token;

    let v = w.engine.chain_view("c1", Some(&token)).unwrap();
    assert_eq!(
        (v["state"].as_str(), v["mined"].as_bool()),
        (Some("not_found"), Some(false))
    );
    agent_sign(&mut w, resp);
    let v = w.engine.chain_view("c1", Some(&token)).unwrap();
    assert_eq!(
        (v["state"].as_str(), v["mined"].as_bool()),
        (Some("mempool"), Some(false))
    );
    w.chain.generate(1).unwrap();
    w.engine.reconcile_all().unwrap();
    assert_eq!(status(&w, "c1"), OpStatus::Settled);

    let v = w.engine.chain_view("c1", Some(&token)).unwrap();
    let fee = w.engine.store.data.operations["c1"].fee().unwrap();
    assert_eq!(v["state"], "mined", "{v}");
    assert_eq!(v["custody"], "t");
    assert_eq!(v["height"], 201);
    assert_eq!(v["transparent_inputs"], 1);
    assert_eq!(v["transparent_outputs"], 3, "seller, change and binding");
    assert_eq!(v["orchard_actions"], 0);
    assert_eq!(v["fee_zat"], fee);
    assert_eq!(v["binding"], true);
    assert_eq!(v["inputs"][0]["address"], json!(wallet));
    let roles: Vec<&str> = v["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["recipient", "change", "binding"]);
    let rows: std::collections::BTreeMap<&str, &serde_json::Value> = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["key"].as_str().unwrap(), r))
        .collect();
    for key in ["payer", "recipient", "amount", "change", "fee", "binding"] {
        assert_eq!(rows[key]["public"], true, "{key}: {v}");
    }
    assert!(!rows.contains_key("shielded"));
    assert_eq!(rows["payer"]["value"], json!(wallet));
    assert_eq!(rows["recipient"]["value"], json!(seller));
    assert_eq!(rows["amount"]["value"], "0.001 ZEC");
    let binding = hex::encode(payment::request_data_script("c1"));
    assert!(
        rows["binding"]["value"]
            .as_str()
            .unwrap()
            .ends_with(&binding)
    );

    // Only the owner's session opens it.
    assert_eq!(
        w.engine.chain_view("c1", None).unwrap_err().code,
        "sign_in_required"
    );
    assert_eq!(
        w.engine.chain_view("c1", Some("nope")).unwrap_err().code,
        "unknown_session"
    );
    let stranger = KeyPair::generate();
    let c = w.engine.challenge(stranger.public());
    let other = w
        .engine
        .sign_in(Signed::sign(SIGN_IN_DOMAIN, c, &stranger).unwrap())
        .unwrap()
        .token;
    let e = w.engine.chain_view("c1", Some(&other)).unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (403, "not_your_wallet"));
    assert_eq!(
        w.engine
            .chain_view("nothing", Some(&token))
            .unwrap_err()
            .status,
        404
    );

    // Over HTTP: no session is 401, the agent's proof is no session, the owner's bearer reads.
    let proof = read_proof(&w.agent, "c1", NOW);
    let router = allowit_zcash_host::api::router(Arc::new(std::sync::Mutex::new(w.engine)));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let call = |request: Request<Body>| {
        let router = router.clone();
        runtime.block_on(async move {
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            )
        })
    };
    let get = || Request::get("/requests/c1/chain-view");
    let (status, body) = call(get().body(Body::empty()).unwrap());
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("sign_in_required"))
    );
    let (status, body) = call(
        get()
            .header(allowit_zcash_host::messages::AGENT_PROOF_HEADER, proof)
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("sign_in_required"))
    );
    let (status, body) = call(
        get()
            .header(header::AUTHORIZATION, format!("Bearer {other}"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("not_your_wallet"))
    );
    let (status, body) = call(
        get()
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["state"].as_str(), body["binding"].as_bool()),
        (Some("mined"), Some(true))
    );
}
