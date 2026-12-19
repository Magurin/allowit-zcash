use std::cell::RefCell;

use allowit_zcash_policy::{
    AllowitContext, Assessment, Env, Fetched, Host, Offer, Params, Request, State, TraceEntry,
    policies,
};
use serde_json::json;

struct FakeHost {
    score: u32,
    owner_answer: Option<bool>,
    trace: RefCell<Vec<TraceEntry>>,
}

impl Host for FakeHost {
    fn search(&self, _: &str) -> Result<Vec<Offer>, String> {
        Ok(vec![Offer {
            id: "vault-risk-q4".into(),
            seller: "s".into(),
            title: "Risk".into(),
            description: "d".into(),
            price_zat: 100_000,
            url: "http://s/reports/vault-risk-q4".into(),
            pay_to: "tmSeller".into(),
        }])
    }
    fn get(&self, url: &str) -> Result<Fetched, String> {
        Ok(Fetched {
            url: url.into(),
            status: 200,
            body: String::new(),
        })
    }
    fn assess(&self, q: &str, s: &str, _: &[TraceEntry]) -> Result<Assessment, String> {
        Ok(Assessment {
            question: q.into(),
            subject: s.into(),
            score: self.score,
            model: "fake".into(),
            owner_answer: self.owner_answer,
        })
    }
    fn quote(&self, asset: &str, a: i128) -> Result<i128, String> {
        match asset {
            "ZEC" => Ok(a),
            // 1 ZEC = 40 USDC (6 decimals).
            "nep141:usdc-sol" => Ok(a * 40_000_000 / 100_000_000),
            other => Err(format!("no price for {other}")),
        }
    }
    fn record(&self, e: TraceEntry) {
        self.trace.borrow_mut().push(e);
    }
    fn context_records(&self) -> Vec<TraceEntry> {
        self.trace.borrow().clone()
    }
    fn open_context(&self) {
        self.trace.borrow_mut().clear();
    }
}

fn params() -> Params {
    let mut p = (policies::by_id("reports").unwrap().example_params)();
    p.insert("evidence_sellers".into(), json!(["tmSeller"]));
    p
}

fn request(to: &str, amount: i128) -> Request {
    Request {
        request_id: "r1".into(),
        op: "transfer".into(),
        asset: "ZEC".into(),
        to: to.into(),
        amount,
        fee: 20_000,
        expires_at: 1_800_000_100,
        now: 1_800_000_000,
        args: json!({"offer": "http://s/reports/vault-risk-q4"})
            .as_object()
            .unwrap()
            .clone(),
    }
}

fn run(host: &FakeHost, p: &Params, r: &Request) -> Result<(), String> {
    let state = State::default();
    let ctx = AllowitContext {
        env: Env {
            rail: "zcash".into(),
            network: "n".into(),
            wallet_kind: "native".into(),
            wallet: "w".into(),
        },
        params: p,
        state: &state,
        request: r,
        host,
    };
    (policies::by_id("reports").unwrap().execute)(&ctx).map_err(|e| e.code().to_string())
}

fn host(score: u32, owner_answer: Option<bool>) -> FakeHost {
    FakeHost {
        score,
        owner_answer,
        trace: RefCell::new(vec![]),
    }
}

#[test]
fn reports_policy_outcomes() {
    let p = params();
    let ok = request("tmSeller", 100_000);
    assert_eq!(run(&host(9_000, None), &p, &ok), Ok(()));
    assert_eq!(
        run(&host(5_000, None), &p, &ok),
        Err("held_for_owner".into())
    );
    assert_eq!(
        run(&host(1_000, None), &p, &ok),
        Err("decision_denied".into())
    );
    assert_eq!(run(&host(5_000, Some(true)), &p, &ok), Ok(()));
    assert_eq!(
        run(&host(9_000, Some(false)), &p, &ok),
        Err("decision_denied".into())
    );
    // Not an approved seller.
    assert_eq!(
        run(&host(9_000, None), &p, &request("tmOther", 100_000)),
        Err("destination_not_allowed".into())
    );
    // Not the offer's price.
    assert_eq!(
        run(&host(9_000, None), &p, &request("tmSeller", 99_000)),
        Err("assertion_failed".into())
    );
    // Over the report limit.
    assert_eq!(
        run(&host(9_000, None), &p, &request("tmSeller", 400_000)),
        Err("payment_limit_exceeded".into())
    );
}

#[test]
fn decision_is_traced_in_order() {
    let h = host(9_000, None);
    run(&h, &params(), &request("tmSeller", 100_000)).unwrap();
    let t = h.trace.borrow();
    assert!(matches!(t[0], TraceEntry::MarketplaceSearch { .. }));
    assert!(matches!(&t[1], TraceEntry::Decision { outcome, .. } if outcome == "allowed"));
}

fn swap_request(asset_out: &str, recipient: &str, min_out: &str, quoted: &str) -> Request {
    Request {
        request_id: "s1".into(),
        op: "swap".into(),
        asset: "ZEC".into(),
        to: "tmDeposit".into(),
        amount: 1_000_000,
        fee: 15_000,
        expires_at: 1_800_000_100,
        now: 1_800_000_000,
        args: json!({
            "asset_out": asset_out, "recipient": recipient, "min_out": min_out,
            "quote_min_amount_out": quoted, "quote_amount_out": "406975", "quote_refund_fee": "20000",
        })
        .as_object()
        .unwrap()
        .clone(),
    }
}

fn run_swaps(p: &Params, r: &Request) -> Result<(), String> {
    let h = host(0, None);
    let state = State::default();
    let ctx = AllowitContext {
        env: Env {
            rail: "zcash".into(),
            network: "n".into(),
            wallet_kind: "native".into(),
            wallet: "w".into(),
        },
        params: p,
        state: &state,
        request: r,
        host: &h,
    };
    (policies::by_id("swaps").unwrap().execute)(&ctx).map_err(|e| e.code().to_string())
}

#[test]
fn swaps_policy_outcomes() {
    let mut p = (policies::by_id("swaps").unwrap().example_params)();
    p.insert("recipients".into(), json!(["SoLMine"]));
    let usdc = "nep141:usdc-sol";
    // 0.01 ZEC at 40 USDC is 400,000 base units; the floor at 100 bps is 396,000.
    assert_eq!(
        run_swaps(&p, &swap_request(usdc, "SoLMine", "390000", "402905")),
        Ok(())
    );
    assert_eq!(
        run_swaps(&p, &swap_request("nep141:sol", "SoLMine", "1", "402905")),
        Err("token_not_allowed".into())
    );
    assert_eq!(
        run_swaps(&p, &swap_request(usdc, "SoLOther", "390000", "402905")),
        Err("destination_not_allowed".into())
    );
    assert_eq!(
        run_swaps(&p, &swap_request(usdc, "SoLMine", "410000", "402905")),
        Err("min_out_not_met".into())
    );
    assert_eq!(
        run_swaps(&p, &swap_request(usdc, "SoLMine", "390000", "395999")),
        Err("below_floor".into())
    );
    assert_eq!(
        run_swaps(&p, &swap_request(usdc, "SoLMine", "390000", "396000")),
        Ok(())
    );
    let mut r = swap_request(usdc, "SoLMine", "390000", "402905");
    r.args.insert("quote_refund_fee".into(), json!("60000"));
    assert_eq!(run_swaps(&p, &r), Err("assertion_failed".into()));
    let mut r = swap_request(usdc, "SoLMine", "390000", "402905");
    r.args.remove("quote_min_amount_out");
    assert_eq!(run_swaps(&p, &r), Err("assertion_failed".into()));
    let mut r = swap_request(usdc, "SoLMine", "390000", "402905");
    r.op = "transfer".into();
    assert_eq!(run_swaps(&p, &r), Err("operation_not_allowed".into()));
    // Over the per-swap limit.
    let mut r = swap_request(usdc, "SoLMine", "390000", "402905");
    r.amount = 3_000_000;
    assert_eq!(run_swaps(&p, &r), Err("payment_limit_exceeded".into()));
}

/// Owners approve these exact hashes. A change of a source, even by a formatter, must be a
/// deliberate new source with a new hash, so it shows here first.
#[test]
fn source_hashes_are_pinned() {
    assert_eq!(
        policies::by_id("invoices").unwrap().hash(),
        "2aa8a0b5c5ce7266d062708faec33aec3c27e38348d8ece1d1841c28de52bebd"
    );
    assert_eq!(
        policies::by_id("reports").unwrap().hash(),
        "5e5593d74ea0d0738290b4cfbd6e67313768d7302113e6c8dd29c12ad8b9b2dc"
    );
    assert_eq!(
        policies::by_id("swaps").unwrap().hash(),
        "9fd0a18fab3d57dc965f914509b3460937444471ae6840fdd5bfa9423936efa2"
    );
}

#[test]
fn source_hashes_are_stable_and_distinct() {
    let a = policies::by_id("invoices").unwrap();
    let b = policies::by_id("reports").unwrap();
    assert_eq!(a.hash().len(), 64);
    assert_ne!(a.hash(), b.hash());
    assert_eq!(policies::by_hash(&b.hash()).unwrap().id, "reports");
    for s in policies::SOURCES {
        assert!(
            !s.source.contains('\r'),
            "sources are hashed with LF line ends"
        );
        assert_eq!(policies::by_hash(&s.hash()).unwrap().id, s.id);
    }
}
