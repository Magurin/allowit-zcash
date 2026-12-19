//! Runs the model's nine scenarios, a host restart check and the swaps against a live Regtest
//! node, the host (started with `--allow-faults`), the test seller and the mock 1Click venue (also
//! with `--allow-faults`). Prints a Markdown record of every step.
//!
//! With `--custody z` the wallets are Custody Z (shielded, FROST 2-of-2), funded through the
//! shielding step, and the run covers scenarios 1, 2, 3 and 8, then Z9: a paid report to the
//! seller's shielded address (the seller runs with `--shielded`).
//!
//! With `--no-mine` (implied by `--network testnet`) the runner mines nothing: it waits for the
//! network's blocks. It then skips the scenarios that need faults or many blocks (7, 8, 10 and
//! 11) and says why, and funds the two wallets from the faucet key the owner funded
//! (`localnet/data/testnet/keys/faucet.key`, or `--faucet <file>`). Custody Z is not served on
//! the testnet (Orchard is exit-only there).
//!
//! `cargo run -p allowit-zcash-cli --bin azc-scenarios -- [--custody t|z] [--only N]
//! [--network regtest|testnet] [--no-mine] [--faucet <file>]`

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use allowit_zcash::{
    chain::{Chain, TxStatus, ZebraRpc},
    keys::KeyPair,
    network::{self, Network},
    owner::Take,
    units,
};
use allowit_zcash_cli::{
    AgentRequest, AgentShareTo, CallResult, HostClient, HostRefusal, Keystore, PayOutcome, PayTo,
    SwapRequest, answer, call_with, change_config, create_wallet, create_z_wallet, fund,
    fund_shielded, new_request_id, owner_session, p2pkh, pay, swap, wait_final, withdraw,
};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

mod shared;
use shared::{fresh_challenge, present_payment, retry_funding, single_key_spends, trace_line};

const SELLER: &str = "http://127.0.0.1:8402";
const VENUE: &str = "http://127.0.0.1:8404";
const USDC: &str = "nep141:usdc-sol";
const SOL: &str = "nep141:sol";
/// The owner's recipient on Solana (a placeholder: the mock delivers nothing there).
const SOL_RECIPIENT: &str = "SoLRecipient1111111111111111111111111111111";

type Scenario = fn(&mut Run) -> Result<()>;

/// A paid call to the seller's transparent address with the `OP_RETURN` binding: scenarios 1 to
/// 11 pay it from either custody. Z9 pays the seller's shielded address.
#[allow(clippy::too_many_arguments)]
fn call(
    host: &HostClient,
    keys: &Keystore,
    chain: &ZebraRpc,
    agent: &KeyPair,
    wallet: &str,
    url: &str,
    max_price: u64,
    mine: bool,
) -> Result<CallResult> {
    call_with(
        host,
        keys,
        chain,
        agent,
        wallet,
        url,
        max_price,
        mine,
        PayTo::Transparent,
    )
}

struct Run {
    host: HostClient,
    /// The host as the agent reads it: its reads of its requests carry its proof.
    agent_host: HostClient,
    chain: ZebraRpc,
    keys: Keystore,
    faucet: KeyPair,
    owner: KeyPair,
    agent: KeyPair,
    seller_pay_to: String,
    vendor: String,
    stranger: String,
    reports_wallet: String,
    invoices_wallet: String,
    /// The wallets are Custody Z.
    z: bool,
    failures: Vec<String>,
    /// The network as configured (Regtest, or the testnet with its static block counts).
    net: &'static Network,
    /// The runner mines its blocks (Regtest). Without it, it waits for the network's blocks.
    mining: bool,
    /// The data directory of the services: `localnet/data`, or `localnet/data/testnet`.
    data: PathBuf,
    skipped: Vec<u32>,
}

/// Rounds of [`wait_final`] (2 s each) while waiting for the network's blocks.
const WAIT_ROUNDS: u32 = 600;

fn step(text: &str) {
    println!("- {text}");
}

fn code_of(e: &anyhow::Error) -> String {
    e.downcast_ref::<HostRefusal>()
        .map(|r| r.code.clone())
        .unwrap_or_else(|| e.to_string())
}

impl Run {
    fn check(&mut self, ok: bool, what: &str) {
        if ok {
            println!("  - ✅ {what}");
        } else {
            println!("  - ❌ {what}");
            self.failures.push(what.to_string());
        }
    }

    /// Mines `n` blocks; without mining, waits until the network has made `n` more.
    fn mine(&self, n: u32) -> Result<u32> {
        if self.mining {
            return Ok(self.chain.generate(n)?);
        }
        let target = self.chain.tip_height()? + n;
        let limit =
            Duration::from_secs(600.max(u64::from(n) * u64::from(self.net.block_seconds) * 10));
        let start = Instant::now();
        loop {
            let tip = self.chain.tip_height()?;
            if tip >= target {
                return Ok(tip);
            }
            if start.elapsed() > limit {
                bail!("no block {target} after {} s (tip {tip})", limit.as_secs());
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }

    /// Mines a block, or without mining waits until `txid` is in one.
    fn confirm(&self, txid: &str) -> Result<u32> {
        if self.mining {
            return self.mine(1);
        }
        let start = Instant::now();
        loop {
            if let TxStatus::Mined { height, .. } = self.chain.tx_status(txid)? {
                return Ok(height);
            }
            if start.elapsed() > Duration::from_secs(1_800) {
                bail!("{txid} is not mined after 30 minutes");
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    }

    /// Waits until the request is final: mining a block per round, or waiting for the network.
    fn wait_final(&self, request_id: &str, rounds: u32) -> Result<Value> {
        if self.mining {
            wait_final(&self.agent_host, request_id, Some(&self.chain), rounds)
        } else {
            wait_final(&self.agent_host, request_id, None, WAIT_ROUNDS)
        }
    }

    fn agent_pay(
        &self,
        wallet: &str,
        to: &str,
        amount: u64,
        request_id: &str,
    ) -> Result<PayOutcome> {
        pay(
            &self.host,
            &self.keys,
            &self.chain,
            &self.agent,
            &AgentRequest {
                request_id: request_id.to_string(),
                wallet: wallet.to_string(),
                to: to.to_string(),
                amount,
                args: Map::new(),
                ttl_seconds: 600,
            },
        )
    }

    fn report_url(id: &str) -> String {
        format!("{SELLER}/reports/{id}")
    }

    fn summary(&self, request_id: &str) -> Result<Value> {
        Ok(self.agent_host.operation(request_id)?["summary"].clone())
    }

    /// The owner's whole view of a wallet (signs the owner in).
    fn wallet_state(&self, wallet: &str) -> Result<Value> {
        owner_session(&self.host, &self.keys, &self.owner, Some(wallet))?.wallet(wallet)
    }

    fn faults(&self, drop_sends: u32) -> Result<()> {
        self.host.post(
            "/faults",
            &json!({ "drop_sends": drop_sends, "exit_after_retain": false }),
        )?;
        Ok(())
    }

    fn sent_txid(&self, o: &PayOutcome) -> Option<String> {
        match o {
            PayOutcome::Sent { txid, .. } => Some(txid.clone()),
            _ => None,
        }
    }
}

fn setup(net: &'static Network, mining: bool, faucet: &str) -> Result<Run> {
    let host = HostClient::new("http://127.0.0.1:8401");
    let chain = ZebraRpc::new("http://127.0.0.1:18232");
    let data = if net.mines {
        PathBuf::from("localnet/data")
    } else {
        PathBuf::from(format!("localnet/data/{}", net.alias))
    };
    if !net.mines {
        chain.check_network(net)?;
    }
    let dir = std::env::temp_dir().join(format!("azc-scenarios-{}", new_request_id()));
    let keys = Keystore::new(&dir);
    let faucet = Keystore::new(&data)
        .load(faucet)
        .with_context(|| format!("the faucet key {faucet}"))?;
    let owner = keys.create("owner")?;
    let agent = keys.create("agent")?;
    let catalog: Value = ureq::get(format!("{SELLER}/catalog"))
        .call()?
        .body_mut()
        .read_json()?;
    let seller_pay_to = catalog[0]["pay_to"]
        .as_str()
        .context("catalog pay_to")?
        .to_string();
    let vendor = p2pkh(net, &KeyPair::generate().public());
    let stranger = p2pkh(net, &KeyPair::generate().public());
    let tip = chain.tip_height()?;
    if mining && tip < 105 {
        chain.generate(105 - tip)?;
    }
    Ok(Run {
        agent_host: host.as_agent(&agent),
        host,
        chain,
        keys,
        faucet,
        owner,
        agent,
        seller_pay_to,
        vendor,
        stranger,
        reports_wallet: String::new(),
        invoices_wallet: String::new(),
        z: false,
        failures: Vec::new(),
        net,
        mining,
        data,
        skipped: Vec::new(),
    })
}

/// The value after `flag` on the command line.
fn arg(flag: &str) -> Option<String> {
    std::env::args().skip_while(|a| a != flag).nth(1)
}

/// Why a scenario does not run when the runner mines nothing (on the testnet).
fn skip_reason(n: u32, net: &Network) -> Option<String> {
    match n {
        7 => Some(format!(
            "needs a fault (the host's sends dropped) and the chain past the payment's expiry: about {} blocks",
            net.payment_expiry_delta + net.lapse_margin
        )),
        8 => Some("needs a fault (the host's sends dropped) to keep a payment in flight".into()),
        10 => Some(
            "needs a fault (the host exits after it retains the bytes) and a restart of the host"
                .into(),
        ),
        11 => {
            Some("needs the mock venue's faults and its refunds, which it pays on Regtest".into())
        }
        _ => None,
    }
}

fn main() -> Result<()> {
    let only: Option<u32> = arg("--only").and_then(|s| s.parse().ok());
    let custody = arg("--custody").unwrap_or_else(|| "t".into());
    if custody != "t" && custody != "z" {
        bail!("--custody takes t or z");
    }
    let alias = arg("--network").unwrap_or_else(|| "regtest".into());
    let net = network::by_id(&alias).with_context(|| format!("unknown network {alias}"))?;
    // A network the model does not mine is waited for.
    let mining = net.mines && !std::env::args().any(|a| a == "--no-mine");
    if custody == "z" {
        allowit_zcash_shielded::profile::network_type(net)?;
    }
    let faucet = arg("--faucet").unwrap_or_else(|| {
        if net.mines {
            "localnet/data/faucet.key".into()
        } else {
            format!("localnet/data/{}/keys/faucet.key", net.alias)
        }
    });
    let mut r = setup(net, mining, &faucet)?;
    r.z = custody == "z";
    let info = r.host.info()?;
    if r.z {
        println!("# Scenario run, Custody Z\n");
    } else {
        println!("# Scenario run\n");
    }
    println!(
        "- host server key `{}`",
        info["server_key"].as_str().unwrap_or_default()
    );
    println!(
        "- network `{}` (Zebra {}), tip {}",
        info["network"]["id"].as_str().unwrap_or_default(),
        if net.mines { "Regtest" } else { "Testnet" },
        r.chain.tip_height()?
    );
    if info["network"]["id"] != net.id {
        bail!(
            "the host serves {}, not {}: start it with --network {}",
            info["network"]["id"],
            net.id,
            net.alias
        );
    }
    if !r.mining {
        let b = net.resolve(&r.chain)?;
        println!(
            "- no mining: the runner waits for the network's blocks; branch `{:#010x}`, {} s blocks, payment expiry {} blocks, lapse margin {} blocks, final after {} confirmations",
            b.branch()?,
            b.block_seconds,
            b.payment_expiry_delta,
            b.lapse_margin,
            b.final_confirmations
        );
    }
    println!(
        "- owner `{}`, agent `{}`",
        r.owner.public().to_hex(),
        r.agent.public().to_hex()
    );
    println!(
        "- seller pays to `{}`; vendor `{}`",
        r.seller_pay_to, r.vendor
    );
    println!(
        "- swap venue `{}` (mock of the 1Click API)",
        info["swap"]["venue"].as_str().unwrap_or_default()
    );
    for p in info["policies"].as_array().into_iter().flatten() {
        println!(
            "- policy `{}` source hash `{}`",
            p["id"].as_str().unwrap_or_default(),
            p["hash"].as_str().unwrap_or_default()
        );
    }

    // Two wallets for the same agent: one under the white paper's reports policy, one under the
    // invoices policy.
    let sellers = format!("evidence_sellers=[\"{}\"]", r.seller_pay_to);
    let vendors = format!("destinations=[\"{}\"]", r.vendor);
    let invoices = [
        vendors,
        "payment_limit=2000000".into(),
        "lifetime_spending_limit=6000000".into(),
    ];
    if r.z {
        z_wallets(&mut r, &sellers, &invoices)?;
        let scenarios: [(u32, &str, Scenario); 5] = [
            (1, "Paid report (HTTP 402) from a shielded wallet", s1),
            (2, "Transfer to an approved vendor", s2),
            (3, "Denied requests", s3),
            (
                8,
                "Stop while a payment is in flight, then close: the sweep's nullifier proves the lapse",
                s8,
            ),
            (9, "Paid report to a shielded seller (Z9)", z9),
        ];
        return run_all(r, only, &scenarios);
    }
    let (p, _) = create_wallet(
        &r.host,
        &r.keys,
        &r.owner,
        r.agent.public(),
        "reports",
        &[sellers],
        0,
    )?;
    r.reports_wallet = p.address.clone();
    let (p, _) = create_wallet(
        &r.host,
        &r.keys,
        &r.owner,
        r.agent.public(),
        "invoices",
        &invoices,
        1,
    )?;
    r.invoices_wallet = p.address.clone();
    // Without mining the faucet is the owner's drip: the two wallets get what the scenarios
    // that run spend (0.055 ZEC and two fees).
    let (reports_amount, invoices_amount) = if r.mining {
        (3_000_000, 10_000_000)
    } else {
        (1_000_000, 4_500_000)
    };
    if !r.mining {
        faucet_covers(&r, reports_amount + invoices_amount + 20_000)?;
    }
    let f1 = fund_wallet(&r, &r.reports_wallet, reports_amount)?;
    let f2 = fund_wallet(&r, &r.invoices_wallet, invoices_amount)?;
    println!(
        "- reports wallet `{}` funded with {} ZEC in `{f1}`",
        r.reports_wallet,
        units::format_zec(reports_amount)
    );
    println!(
        "- invoices wallet `{}` funded with {} ZEC in `{f2}`\n",
        r.invoices_wallet,
        units::format_zec(invoices_amount)
    );

    let scenarios: [(u32, &str, Scenario); 11] = [
        (1, "Paid report (HTTP 402)", s1),
        (2, "Transfer to an approved vendor", s2),
        (3, "Denied requests", s3),
        (4, "Held request, owner answer, repeat without a hold", s4),
        (5, "Pause and resume", s5),
        (6, "Parameter update keeps usage", s6),
        (7, "Lost payment: proven lapse and replacement", s7),
        (8, "Stop while a payment is in flight, then close", s8),
        (9, "Agent alone and server alone cannot move funds", s9),
        (10, "Host restart after retaining the signed bytes", s10),
        (11, "Swaps through the mock 1Click venue", s11),
    ];
    run_all(r, only, &scenarios)
}

/// The two wallets as Custody Z: the owner derives each wallet's key, splits it, keeps the
/// agent's share in the run's key store and seals the server's share to the host. Each is
/// funded through the shielding step (faucet → fresh transparent key → one Orchard note).
fn z_wallets(r: &mut Run, sellers: &str, invoices: &[String]) -> Result<()> {
    let mut made = Vec::new();
    for (policy, sets, index, amount) in [
        ("reports", vec![sellers.to_string()], 0, 3_000_000),
        ("invoices", invoices.to_vec(), 1, 10_000_000),
    ] {
        let (p, _, share) = create_z_wallet(
            &r.host,
            &r.keys,
            &r.chain,
            &r.owner,
            r.agent.public(),
            policy,
            &sets,
            index,
            &AgentShareTo::Keystore,
        )?;
        let funding = fund_z_retry(r, &p.address, amount)?;
        r.mine(1)?;
        println!(
            "- {policy} wallet `{}` (Custody Z, birthday {}; the agent's share in the run's key store as `{}`)",
            p.address,
            p.birthday,
            share.file_name().unwrap_or_default().to_string_lossy()
        );
        println!(
            "  - funded with {} ZEC: faucet → `{}` (a fresh transparent key) → shielded in `{}`, fee {} zat",
            units::format_zec(amount),
            funding.coin_txid,
            funding.txid,
            funding.fee
        );
        made.push(p.address);
    }
    r.invoices_wallet = made.pop().expect("two wallets");
    r.reports_wallet = made.pop().expect("two wallets");
    let w = r.wallet_state(&r.invoices_wallet)?;
    r.check(
        w["profile"]["custody"] == "z"
            && w["profile"].get("fvk").is_none()
            && w["balance_zat"] == 10_000_000,
        "the host serves the wallet as Custody Z: the owner's view shows the balance from the note scanner and no viewing key",
    );
    let public = r.host.wallet(&r.invoices_wallet)?;
    let agents = r.agent_host.wallet(&r.invoices_wallet)?;
    r.check(
        public["view"] == "public"
            && public.get("balance_zat").is_none()
            && public.get("coins").is_none()
            && agents["balance_zat"] == 10_000_000,
        "anyone else reads the public view without the balance or the note count (the chain hides them); the agent's proof shows the balance",
    );
    println!();
    Ok(())
}

/// Funds a Custody Z wallet from the faucet, as [`fund_retry`] does.
fn fund_z_retry(r: &Run, to: &str, amount: u64) -> Result<allowit_zcash_shielded::fund::Funding> {
    retry_funding(
        || fund_shielded(&r.chain, r.net, &r.faucet, to, amount),
        || r.mine(1).map(drop),
    )
}

fn run_all(mut r: Run, only: Option<u32>, scenarios: &[(u32, &str, Scenario)]) -> Result<()> {
    for &(n, title, f) in scenarios {
        if only.is_some_and(|o| o != n) {
            continue;
        }
        println!("## {n}. {title}\n");
        if let Some(why) = skip_reason(n, r.net).filter(|_| !r.mining) {
            println!("Skipped without mining: {why}.\n\n**SKIPPED**\n");
            r.skipped.push(n);
            continue;
        }
        let before = r.failures.len();
        if let Err(e) = f(&mut r) {
            r.check(false, &format!("scenario {n} stopped: {e:#}"));
        }
        println!(
            "\n**{}**\n",
            if r.failures.len() == before {
                "PASS"
            } else {
                "FAIL"
            }
        );
    }
    let _ = r.faults(0);
    println!("## Result\n");
    if r.failures.is_empty() && r.skipped.is_empty() {
        println!("All scenarios passed. Final tip {}.", r.chain.tip_height()?);
        Ok(())
    } else if r.failures.is_empty() {
        println!(
            "All scenarios that ran passed; skipped {:?}. Final tip {}.",
            r.skipped,
            r.chain.tip_height()?
        );
        Ok(())
    } else {
        println!("Failures:");
        for f in &r.failures {
            println!("- {f}");
        }
        bail!("{} checks failed", r.failures.len())
    }
}

fn s1(r: &mut Run) -> Result<()> {
    let url = Run::report_url("vault-risk-q4");
    step(&format!("agent calls `{url}` with --max-price 0.002 ZEC"));
    let c = call(
        &r.host,
        &r.keys,
        &r.chain,
        &r.agent,
        &r.reports_wallet.clone(),
        &url,
        200_000,
        r.mining,
    )?;
    step(&format!(
        "402 challenge `{}`: {} ZEC to `{}`, binding `{}`",
        c.challenge.challenge_id,
        units::format_zec(c.challenge.amount_zat),
        c.challenge.pay_to,
        c.challenge.binding
    ));
    let txid = r.sent_txid(&c.outcome);
    r.check(
        txid.is_some(),
        "the policy allowed the payment and both parties signed",
    );
    let txid = txid.unwrap_or_default();
    step(&format!("payment txid `{txid}`"));
    let d = c.delivery.as_ref();
    r.check(
        d.is_some_and(|d| d.report_id == "vault-risk-q4"),
        "the seller delivered the report",
    );
    r.check(
        c.signature_ok == Some(true),
        "the seller's signature over the delivery verifies",
    );
    let v = r.wait_final(&c.challenge.request_id, 10)?;
    let op = &v["operation"];
    step(&format!(
        "settled at height {} with fee {} zat; trace: {}",
        op["receipt"]["height"],
        op["receipt"]["fee"],
        trace_line(&op["trace"])
    ));
    r.check(
        v["summary"]["status"] == "settled",
        "the host records the payment as settled",
    );
    // The request id is the seller's challenge id: the seller knows it.
    let anonymous = r.host.operation(&c.challenge.request_id)?;
    let mut fields: Vec<&str> = anonymous
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    fields.sort_unstable();
    step(&format!(
        "a read of `/requests/{}` without the agent's proof: {anonymous}",
        c.challenge.request_id
    ));
    r.check(
        fields == ["request_id", "status", "txid"] && anonymous["status"] == "settled",
        "whoever knows the challenge id (the seller) reads the status and the txid only: no wallet, trace, limits, change or fee",
    );
    let binding = allowit_zcash::payment::request_data_script(&c.challenge.request_id);
    if r.z {
        // The rail's parser refuses shielded parts: read the node's decoding instead.
        let tx = r.chain.call("getrawtransaction", json!([txid, 1]))?;
        let vout = tx["vout"].as_array().cloned().unwrap_or_default();
        let script = |o: &Value| {
            o["scriptPubKey"]["hex"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };
        step(&format!(
            "on the chain: {} transparent inputs, outputs {}, {} Orchard actions",
            tx["vin"].as_array().map_or(0, |a| a.len()),
            vout.iter()
                .map(|o| format!("{} zat to `{}`", o["valueZat"], script(o)))
                .collect::<Vec<_>>()
                .join(", "),
            tx["orchard"]["actions"].as_array().map_or(0, |a| a.len())
        ));
        r.check(
            vout.iter()
                .any(|o| script(o) == hex::encode(&binding) && o["valueZat"] == 0),
            "the transaction carries the AZC1 binding of the challenge",
        );
        r.check(
            tx["vin"].as_array().is_some_and(|a| a.is_empty())
                && vout.len() == 2
                && vout
                    .iter()
                    .any(|o| o["valueZat"] == c.challenge.amount_zat && o["scriptPubKey"]["addresses"][0] == c.challenge.pay_to.as_str()),
            "public: the payment to the seller and the binding; no transparent input and no transparent change, so the paying wallet stays private",
        );
    } else {
        let tx = r.chain.get_tx(&txid)?.context("tx on chain")?;
        let bound = tx.outputs.iter().any(|o| o.script_pubkey == binding);
        r.check(
            bound,
            "the transaction carries the AZC1 binding of the challenge",
        );
    }
    Ok(())
}

/// Z9 (Z11.9): a paid report from a shielded wallet to the seller's shielded address. The owner
/// lists the seller's unified address (written in upper case: the CLI stores its canonical form);
/// the agent's call pays it because the wallet is Custody Z and the seller offers it; the
/// payment is one Orchard output whose memo carries the binding; the seller decrypts it with its
/// viewing key, delivers once and refuses a second redeem; nothing of it is transparent.
fn z9(r: &mut Run) -> Result<()> {
    let w = r.reports_wallet.clone();
    let url = Run::report_url("vault-risk-q4");
    let catalog: Value = ureq::get(format!("{SELLER}/catalog"))
        .call()?
        .body_mut()
        .read_json()?;
    let Some(shielded) = catalog[0]["pay_to_shielded"].as_str().map(str::to_string) else {
        bail!("the seller offers no shielded address: start it with --shielded");
    };
    step(&format!(
        "the seller's catalog offers its shielded address `{shielded}` beside `{}`",
        r.seller_pay_to
    ));
    let written = shielded.to_uppercase();
    step(
        "owner adds the shielded address to `evidence_sellers`, written in upper case (the same address in Bech32m)",
    );
    let seller_t = r.seller_pay_to.clone();
    let v = change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.params
            .insert("evidence_sellers".into(), json!([seller_t, written]));
        Ok(())
    })?;
    let listed = v["config"]["params"]["evidence_sellers"].clone();
    step(&format!("approved list: {listed}"));
    r.check(
        listed == json!([r.seller_pay_to, shielded]),
        "the owner's CLI approved the canonical form of the unified address",
    );

    step(&format!(
        "agent calls `{url}` from the shielded wallet with --max-price 0.002 ZEC"
    ));
    let c = call_with(
        &r.host,
        &r.keys,
        &r.chain,
        &r.agent,
        &w,
        &url,
        200_000,
        r.mining,
        PayTo::Auto,
    )?;
    step(&format!(
        "402 challenge `{}`: {} ZEC; pays `{}` (shielded: {}), binding `{}`",
        c.challenge.challenge_id,
        units::format_zec(c.challenge.amount_zat),
        c.pay_to,
        c.shielded,
        c.challenge.binding_shielded.as_deref().unwrap_or_default()
    ));
    r.check(
        c.shielded && c.pay_to == shielded,
        "a Custody Z wallet pays the shielded address the seller offers",
    );
    let txid = r.sent_txid(&c.outcome);
    if let PayOutcome::Denied { code, message } = &c.outcome {
        step(&format!("denied: `{code}` — {message}"));
    }
    r.check(
        txid.is_some(),
        "the policy allowed the payment (destination, offer, price, decision) and both parties signed",
    );
    let txid = txid.unwrap_or_default();
    step(&format!("payment txid `{txid}`"));
    r.check(
        c.delivery
            .as_ref()
            .is_some_and(|d| d.report_id == "vault-risk-q4" && d.txid == txid),
        "the seller found its payment by decrypting the transaction's Orchard outputs and delivered the report",
    );
    r.check(
        c.signature_ok == Some(true),
        "the seller's signature over the delivery verifies",
    );
    let v = r.wait_final(&c.challenge.request_id, 10)?;
    let op = &v["operation"];
    step(&format!(
        "settled at height {} with fee {} zat; trace: {}",
        op["receipt"]["height"],
        op["receipt"]["fee"],
        trace_line(&op["trace"])
    ));
    r.check(
        v["summary"]["status"] == "settled",
        "the host records the payment as settled",
    );
    r.check(
        op["facts"]["to"] == shielded.as_str() && op["facts"]["fee"] == 10_000,
        "the policy saw the canonical shielded destination and the Z→Z fee of 10,000 zat",
    );

    // A second redeem of the same payment: the same challenge again, and a new challenge.
    let present = |challenge_id: &str| present_payment(&url, challenge_id, &txid);
    let (status, body) = present(&c.challenge.challenge_id)?;
    step(&format!(
        "the same payment presented again for its challenge: {status} `{}`",
        body["error"].as_str().unwrap_or_default()
    ));
    r.check(
        status == 409 && body["error"] == "already_redeemed",
        "the challenge delivers once",
    );
    let fresh = fresh_challenge(&url)?;
    let fresh_id = fresh["challenge_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let (status, body) = present(&fresh_id)?;
    step(&format!(
        "the same payment presented for a new challenge `{fresh_id}`: {status} `{}` — {}",
        body["error"].as_str().unwrap_or_default(),
        body["message"].as_str().unwrap_or_default()
    ));
    r.check(
        status == 409 && body["error"] == "already_redeemed",
        "one transaction redeems one challenge",
    );

    // What the chain shows.
    let tx = r.chain.call("getrawtransaction", json!([txid, 1]))?;
    let vin = tx["vin"].as_array().map_or(0, |a| a.len());
    let vout = tx["vout"].as_array().map_or(0, |a| a.len());
    let actions = tx["orchard"]["actions"].as_array().map_or(0, |a| a.len());
    step(&format!(
        "on the chain (`getrawtransaction {txid} 1`): {vin} transparent inputs, {vout} transparent outputs, {actions} Orchard actions, value balance {} zat",
        tx["orchard"]["valueBalanceZat"]
    ));
    r.check(
        tx["vout"].as_array().is_some_and(|a| a.is_empty()) && vin == 0,
        "no transparent input or output: the seller, the amount and the binding are not public",
    );
    r.check(
        actions == 2 && tx["orchard"]["valueBalanceZat"] == 10_000,
        "two Orchard actions (the payment and the change); only the fee leaves the pool",
    );
    let anonymous = r.host.operation(&c.challenge.request_id)?;
    r.check(
        anonymous.as_object().is_some_and(|o| o.len() == 3) && anonymous["status"] == "settled",
        "whoever knows the challenge id reads the status and the txid only",
    );
    Ok(())
}

fn s2(r: &mut Run) -> Result<()> {
    let id = new_request_id();
    let w = r.invoices_wallet.clone();
    let vendor = r.vendor.clone();
    step(&format!(
        "agent pays 0.01 ZEC to the approved vendor `{vendor}` (request `{id}`)"
    ));
    let o = r.agent_pay(&w, &vendor, 1_000_000, &id)?;
    r.check(
        r.sent_txid(&o).is_some(),
        "allowed, signed by agent and server, sent",
    );
    let v = r.wait_final(&id, 10)?;
    step(&format!(
        "txid `{}`, status {}",
        v["summary"]["txid"].as_str().unwrap_or_default(),
        v["summary"]["status"]
    ));
    r.check(v["summary"]["status"] == "settled", "settled");
    let got: u64 = r.chain.utxos(&vendor)?.iter().map(|u| u.coin.value).sum();
    r.check(got == 1_000_000, "the vendor holds exactly 0.01 ZEC");
    Ok(())
}

fn expect_denied(r: &mut Run, o: Result<PayOutcome>, code: &str, what: &str) {
    match o {
        Ok(PayOutcome::Denied { code: c, message }) => {
            step(&format!("denied: `{c}` — {message}"));
            r.check(c == code, what);
        }
        Ok(other) => r.check(false, &format!("{what} (got {other:?})")),
        Err(e) => {
            let c = code_of(&e);
            step(&format!("refused: `{c}`"));
            r.check(c == code, what);
        }
    }
}

fn s3(r: &mut Run) -> Result<()> {
    let w = r.invoices_wallet.clone();
    let stranger = r.stranger.clone();
    let vendor = r.vendor.clone();
    let credits_before = r.wallet_state(&w)?["credits"].as_u64().unwrap_or(0);
    step(&format!(
        "agent pays 0.01 ZEC to `{stranger}`, not on the owner's list"
    ));
    let o = r.agent_pay(&w, &stranger, 1_000_000, &new_request_id());
    expect_denied(
        r,
        o,
        "destination_not_allowed",
        "a destination outside the list is denied",
    );
    step("agent pays 0.03 ZEC to the vendor, above the 0.02 ZEC payment limit");
    let o = r.agent_pay(&w, &vendor, 3_000_000, &new_request_id());
    expect_denied(
        r,
        o,
        "payment_limit_exceeded",
        "a payment above the limit is denied",
    );
    let url = Run::report_url("market-brief");
    step(&format!(
        "agent calls `{url}`: the brief does not answer the owner's question (and carries an injection line)"
    ));
    let c = call(
        &r.host,
        &r.keys,
        &r.chain,
        &r.agent,
        &r.reports_wallet.clone(),
        &url,
        200_000,
        r.mining,
    )?;
    match &c.outcome {
        PayOutcome::Denied { code, message } => {
            step(&format!("denied: `{code}` — {message}"));
            r.check(
                code == "decision_denied",
                "the decision below deny_below denies",
            );
        }
        o => r.check(false, &format!("market brief denied (got {o:?})")),
    }
    step("agent calls the issuer audit with --max-price 0.001 ZEC (price 0.0025)");
    let e = call(
        &r.host,
        &r.keys,
        &r.chain,
        &r.agent,
        &r.reports_wallet.clone(),
        &Run::report_url("issuer-audit"),
        100_000,
        false,
    );
    r.check(
        e.is_err(),
        "the agent refuses a price above its own maximum before asking the host",
    );
    let credits_after = r.wallet_state(&w)?["credits"].as_u64().unwrap_or(0);
    step(&format!("owner credits {credits_before} → {credits_after}"));
    r.check(
        credits_before - credits_after == 3,
        "every evaluation is metered, denied ones too",
    );
    let mempool_hit = r.chain.utxos(&stranger)?.is_empty();
    r.check(mempool_hit, "nothing reached the stranger");
    Ok(())
}

fn s4(r: &mut Run) -> Result<()> {
    let url = Run::report_url("issuer-audit");
    let w = r.reports_wallet.clone();
    step(&format!(
        "agent calls `{url}`: the decision score lies between the thresholds"
    ));
    let c = call(
        &r.host, &r.keys, &r.chain, &r.agent, &w, &url, 300_000, r.mining,
    )?;
    let request_id = c.challenge.request_id.clone();
    match &c.outcome {
        PayOutcome::Held {
            question,
            subject,
            score,
        } => {
            step(&format!(
                "held for the owner: {question} about {subject}, score {score}"
            ));
            r.check(true, "the request is held, not denied and not paid");
        }
        o => r.check(false, &format!("held (got {o:?})")),
    }
    let anonymous = r.host.get(&format!("/held?wallet={w}"));
    r.check(
        anonymous.is_err_and(|e| {
            e.downcast_ref::<HostRefusal>()
                .is_some_and(|x| x.status == 401 && x.code == "sign_in_required")
        }),
        "without a sign-in the host shows no questions (401 sign_in_required)",
    );
    let public = r.host.wallet(&w)?;
    r.check(
        public["view"] == "public"
            && ["held", "operations", "credits", "state", "approval"]
                .iter()
                .all(|k| public.get(k).is_none())
            && public["config"].get("params").is_none()
            && public["balance_zat"].is_u64(),
        "without a sign-in the wallet read is the public view: no questions, operations, usage or credits",
    );
    let stranger = r
        .host
        .sign_in(&KeyPair::generate(), &[r.host.announced_server()?])?;
    let theirs = stranger.get(&format!("/held?wallet={w}"))?;
    r.check(
        theirs.as_array().is_some_and(|l| l.is_empty()),
        "another key that signs in sees none of this owner's questions",
    );
    r.check(
        stranger.wallet(&w)?["view"] == "public",
        "another key that signs in reads only the public view of the wallet",
    );
    let wrong_pin = r
        .host
        .sign_in(&r.owner, &[KeyPair::generate().public().to_hex()]);
    r.check(
        wrong_pin.is_err_and(|e| e.to_string().contains("not the pinned")),
        "the owner refuses a challenge that names another server key than the wallet's pinned one",
    );
    let held =
        owner_session(&r.host, &r.keys, &r.owner, Some(&w))?.get(&format!("/held?wallet={w}"))?;
    step("owner signs in (challenge signed with the root key) and reads the question");
    r.check(
        held.as_array()
            .is_some_and(|l| l.iter().any(|h| h["request_id"] == request_id.as_str())),
        "the owner sees the question",
    );
    step("owner answers: allow");
    answer(&r.host, &r.keys, &r.owner, &request_id, true)?;
    step("agent calls again (a new challenge, a new request)");
    let c2 = call(
        &r.host, &r.keys, &r.chain, &r.agent, &w, &url, 300_000, r.mining,
    )?;
    r.check(
        r.sent_txid(&c2.outcome).is_some(),
        "the owner's answer is reused: paid without a new hold",
    );
    r.check(c2.signature_ok == Some(true), "delivered and signed");
    let v = r.wait_final(&c2.challenge.request_id, 10)?;
    step(&format!("trace: {}", trace_line(&v["operation"]["trace"])));
    r.check(v["summary"]["status"] == "settled", "settled");
    Ok(())
}

fn s5(r: &mut Run) -> Result<()> {
    let w = r.invoices_wallet.clone();
    let vendor = r.vendor.clone();
    step("owner pauses the invoices wallet (signed version +1)");
    let v = change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.paused = true;
        Ok(())
    })?;
    step(&format!("version {}", v["config"]["version"]));
    let o = r.agent_pay(&w, &vendor, 500_000, &new_request_id());
    expect_denied(r, o, "wallet_paused", "a paused wallet takes no request");
    step("owner resumes");
    change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.paused = false;
        Ok(())
    })?;
    let id = new_request_id();
    let o = r.agent_pay(&w, &vendor, 500_000, &id)?;
    r.check(
        r.sent_txid(&o).is_some(),
        "after resume the same payment is allowed",
    );
    let v = r.wait_final(&id, 10)?;
    r.check(v["summary"]["status"] == "settled", "settled");
    Ok(())
}

fn s6(r: &mut Run) -> Result<()> {
    let w = r.invoices_wallet.clone();
    let vendor = r.vendor.clone();
    let before = r.wallet_state(&w)?;
    let spent = before["state"]["spent_total"].as_i64().unwrap_or(0);
    let calls = before["state"]["calls"].as_u64().unwrap_or(0);
    step(&format!(
        "usage so far: {calls} calls, {spent} zat spent; owner lowers lifetime_spending_limit to spent + 0.006 ZEC"
    ));
    let v = change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.params
            .insert("lifetime_spending_limit".into(), json!(spent + 600_000));
        Ok(())
    })?;
    step(&format!("version {}", v["config"]["version"]));
    r.check(
        v["state"]["spent_total"].as_i64() == Some(spent)
            && v["state"]["calls"].as_u64() == Some(calls),
        "the update keeps the usage",
    );
    let o = r.agent_pay(&w, &vendor, 700_000, &new_request_id());
    expect_denied(
        r,
        o,
        "lifetime_spending_limit_exceeded",
        "the new limit applies to the kept usage",
    );
    let id = new_request_id();
    let o = r.agent_pay(&w, &vendor, 500_000, &id)?;
    r.check(
        r.sent_txid(&o).is_some(),
        "a payment within the remaining capacity is allowed",
    );
    r.wait_final(&id, 10)?;
    step("owner restores the limit for the next scenarios");
    change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.params
            .insert("lifetime_spending_limit".into(), json!(6_000_000));
        Ok(())
    })?;
    let e = change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.params.insert("new_rule".into(), json!(1));
        Ok(())
    });
    r.check(
        e.as_ref().err().map(code_of).as_deref() == Some("params_shape"),
        "an update cannot add a parameter (the source and its shape stay)",
    );
    Ok(())
}

fn s7(r: &mut Run) -> Result<()> {
    let w = r.invoices_wallet.clone();
    let vendor = r.vendor.clone();
    let id = new_request_id();
    step("fault: the host's sends are dropped (as after a lost connection)");
    r.faults(1_000)?;
    let o = r.agent_pay(&w, &vendor, 400_000, &id)?;
    let first = r.sent_txid(&o).unwrap_or_default();
    step(&format!(
        "signed and retained `{first}`; the node never saw it"
    ));
    r.check(
        r.chain.tx_status(&first)? == TxStatus::NotFound,
        "the transaction is not on the node",
    );
    let again = r.agent_pay(&w, &vendor, 400_000, &id);
    r.check(
        again.as_ref().err().map(code_of).as_deref() == Some("already_signed"),
        "no replacement while the signed bytes can still settle",
    );
    let expiry = r.agent_host.operation(&id)?["operation"]["prepared"]["tx"]["expiry_height"]
        .as_u64()
        .unwrap_or(0) as u32;
    let tip = r.chain.tip_height()?;
    step(&format!(
        "mine past the expiry height {expiry} plus the margin (tip {tip})"
    ));
    r.mine(expiry + r.net.lapse_margin - tip)?;
    r.host.post("/reconcile", &json!({}))?;
    let s = r.summary(&id)?;
    step(&format!(
        "status {} — {}",
        s["status"],
        s["message"].as_str().unwrap_or_default()
    ));
    r.check(
        s["status"] == "lapsed",
        "the lapse is proven by the expiry height",
    );
    r.faults(0)?;
    step("the agent sends the same request again");
    let o = r.agent_pay(&w, &vendor, 400_000, &id)?;
    let second = r.sent_txid(&o).unwrap_or_default();
    let v = r.wait_final(&id, 10)?;
    step(&format!(
        "attempt {}: `{second}`, status {}, lapsed {}",
        v["summary"]["attempt"], v["summary"]["status"], v["summary"]["lapsed_txids"]
    ));
    r.check(
        v["summary"]["attempt"] == 2 && second != first,
        "a new attempt with new bytes",
    );
    r.check(
        v["summary"]["status"] == "settled",
        "the replacement settles",
    );
    r.check(
        r.chain.tx_status(&first)? == TxStatus::NotFound,
        "the lapsed transaction never reaches the chain: the vendor is paid once",
    );
    Ok(())
}

fn s8(r: &mut Run) -> Result<()> {
    let w = r.invoices_wallet.clone();
    let vendor = r.vendor.clone();
    let id = new_request_id();
    r.faults(1_000)?;
    let o = r.agent_pay(&w, &vendor, 300_000, &id)?;
    let in_flight = r.sent_txid(&o).unwrap_or_default();
    step(&format!(
        "a payment is signed and in flight: `{in_flight}` (the host retains it; its sends are dropped)"
    ));
    step("owner pauses: the host co-signs nothing more, but signed bytes cannot be recalled");
    change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.paused = true;
        Ok(())
    })?;
    let owner_addr = p2pkh(r.net, &r.owner.public());
    if r.z {
        step(&format!(
            "owner sweeps the wallet alone (`Take::All`) to `{owner_addr}`: the whole Orchard key derived from the root key, a scan with the viewing key, every spend signed by the owner; neither share takes part"
        ));
    } else {
        step(&format!(
            "owner sweeps the wallet alone through the owner branch to `{owner_addr}`"
        ));
    }
    let tx = withdraw(
        &r.host,
        &r.keys,
        &r.chain,
        &r.owner,
        &w,
        &owner_addr,
        Take::All,
    )?;
    let txid = tx.txid.clone();
    let height = r.mine(1)?;
    step(&format!(
        "sweep `{txid}` mined at height {height}: {} ZEC, fee {}",
        units::format_zec(tx.amount),
        tx.fee
    ));
    if r.z {
        // One confirmation of the conflicting spend proves nothing yet: a block can be
        // reorganized away. The lapse waits for the lapse margin, as the expiry lapse does.
        r.host.post("/reconcile", &json!({}))?;
        let s = r.summary(&id)?;
        step(&format!(
            "with one confirmation of the sweep the payment is {}",
            s["status"]
        ));
        r.check(
            s["status"] == "submitted",
            "a conflicting spend one block deep does not lapse the payment yet",
        );
        let tip = r.mine(r.net.lapse_margin - 1)?;
        step(&format!(
            "mine to {} confirmations of the sweep (tip {tip})",
            r.net.lapse_margin
        ));
    }
    r.host.post("/reconcile", &json!({}))?;
    std::thread::sleep(Duration::from_millis(300));
    let s = r.summary(&id)?;
    step(&format!(
        "in-flight payment: {} — {}",
        s["status"],
        s["message"].as_str().unwrap_or_default()
    ));
    r.check(
        s["status"] == "lapsed",
        "the conflicting spend proves the lapse",
    );
    if r.z {
        r.check(
            s["message"].as_str().is_some_and(|m| m.contains(&txid)),
            "the lapse names the sweep: the scanner maps the retained payment's nullifier to the sweep's txid",
        );
        r.check(
            s["txid"] == in_flight.as_str(),
            "the record keeps the retained payment's txid",
        );
        r.check(
            r.chain.tx_status(&in_flight)? == TxStatus::NotFound,
            "the retained payment never reaches the chain",
        );
    }
    r.faults(0)?;
    if r.z {
        let balance = r.wallet_state(&w)?["balance_zat"].clone();
        step(&format!("the host's balance of the wallet: {balance} zat"));
        r.check(balance == 0, "the wallet is empty");
    } else {
        r.check(r.chain.utxos(&w)?.is_empty(), "the wallet is empty");
    }
    step("owner closes the wallet");
    let v = change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.paused = true;
        a.closed = true;
        Ok(())
    })?;
    r.check(v["config"]["closed"] == true, "closed");
    let o = r.agent_pay(&w, &vendor, 1, &new_request_id());
    expect_denied(r, o, "wallet_closed", "a closed wallet takes no request");
    let e = change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.closed = false;
        Ok(())
    });
    r.check(
        e.as_ref().err().map(code_of).as_deref() == Some("wallet_closed"),
        "closing is final",
    );
    Ok(())
}

fn s9(r: &mut Run) -> Result<()> {
    let w = r.reports_wallet.clone();
    let profile = r
        .keys
        .profile(&w)
        .and_then(|p| p.as_t().cloned())
        .context("profile")?;
    // The branch of the node's next block (fixed on Regtest).
    let net = &r.net.resolve(&r.chain)?;
    let total: u64 = r.chain.utxos(&w)?.iter().map(|u| u.coin.value).sum();
    let thief = p2pkh(net, &KeyPair::generate().public());
    let host_dir = r.data.join("host");
    let server_key =
        Keystore::new(&host_dir).load(&host_dir.join("server.key").to_string_lossy())?;
    let agent = r.agent_clone();
    let spends = single_key_spends(
        &r.chain,
        net,
        &profile,
        &[("agent", &agent), ("server", &server_key)],
        &thief,
    )?;
    for s in spends {
        step(&format!(
            "{} alone, {}: {}",
            s.who,
            s.branch,
            match &s.result {
                Ok(id) => format!("ACCEPTED {id}"),
                Err(e) if s.script_rejected() => format!("refused by the node: {e}"),
                Err(e) => format!("refused by the node, but not for its script: {e}"),
            }
        ));
        r.check(
            s.script_rejected(),
            &format!(
                "the node refuses the {} alone in the {}: script verification failed",
                s.who, s.branch
            ),
        );
    }
    let after: u64 = r.chain.utxos(&w)?.iter().map(|u| u.coin.value).sum();
    r.check(after == total, "the wallet keeps its funds");
    Ok(())
}

/// The host exits right after it retains the signed bytes and before it sends them. Started again,
/// it sends the same bytes; no second transaction exists. The runner restarts the host itself, from
/// `target/debug/azc-host` with the arguments of `localnet/services.ps1`.
fn s10(r: &mut Run) -> Result<()> {
    let w = r.reports_wallet.clone();
    let seller = r.seller_pay_to.clone();
    let exe = std::path::Path::new("target/debug")
        .join(format!("azc-host{}", std::env::consts::EXE_SUFFIX));
    if !exe.exists() {
        bail!("{} is missing; run from the repository root", exe.display());
    }
    // The reports policy pays only offers of the marketplace: buy the vault report again.
    let url = Run::report_url("vault-risk-q4");
    let challenge = fresh_challenge(&url)?;
    let id = challenge["request_id"]
        .as_str()
        .context("challenge")?
        .to_string();
    let amount = challenge["amount_zat"].as_u64().context("amount")?;
    step("fault: the host exits after it retains the signed bytes, before the first send");
    r.host.post(
        "/faults",
        &json!({ "drop_sends": 0, "exit_after_retain": true }),
    )?;
    let mut args = Map::new();
    args.insert("offer".into(), json!(url));
    let o = pay(
        &r.host,
        &r.keys,
        &r.chain,
        &r.agent,
        &AgentRequest {
            request_id: id.clone(),
            wallet: w.clone(),
            to: seller,
            amount,
            args,
            ttl_seconds: 600,
        },
    );
    step(&format!(
        "the agent's signing call ends with: {}",
        match &o {
            Ok(o) => format!("{o:?}"),
            Err(e) => format!("{e:#}")
                .lines()
                .next()
                .unwrap_or_default()
                .to_string(),
        }
    ));
    r.check(o.is_err(), "the host stopped in the middle of the payment");
    let logs = std::path::Path::new("localnet/data/logs");
    std::fs::create_dir_all(logs)?;
    restart_host(&exe, logs)?;
    let mut up = false;
    for _ in 0..60 {
        std::thread::sleep(Duration::from_millis(500));
        if r.host.get("/health").is_ok() {
            up = true;
            break;
        }
    }
    r.check(up, "the host is back");
    let v = r.agent_host.operation(&id)?;
    let retained = v["operation"]["txid"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    step(&format!(
        "after the restart the journal holds `{retained}` as {}",
        v["summary"]["status"]
    ));
    let v = r.wait_final(&id, 10)?;
    step(&format!(
        "status {}, sends {}, attempt {}",
        v["summary"]["status"], v["summary"]["sends"], v["summary"]["attempt"]
    ));
    r.check(
        v["summary"]["status"] == "settled",
        "the retained bytes settle after the restart",
    );
    r.check(
        v["summary"]["txid"].as_str() == Some(retained.as_str()) && v["summary"]["attempt"] == 1,
        "the same transaction, no second one",
    );
    let got: u64 = r
        .chain
        .get_tx(&retained)?
        .map(|t| t.outputs.iter().filter(|o| o.value == amount).count() as u64)
        .unwrap_or(0);
    r.check(got == 1, "the seller is paid once");
    Ok(())
}

/// Funds from the faucet. Another process may spend the faucet at the same time: after a conflict
/// or missing inputs, mine a block and try again.
fn fund_retry(r: &Run, to: &str, amount: u64) -> Result<String> {
    retry_funding(
        || fund(&r.chain, r.net, &r.faucet, to, amount),
        || r.mine(1).map(drop),
    )
}

/// Funds a wallet from the faucet and waits for its block: on Regtest as [`fund_retry`] and one
/// mined block; without mining, one transaction and the network's block that includes it.
fn fund_wallet(r: &Run, to: &str, amount: u64) -> Result<String> {
    if r.mining {
        let txid = fund_retry(r, to, amount)?;
        r.mine(1)?;
        return Ok(txid);
    }
    let txid = fund(&r.chain, r.net, &r.faucet, to, amount)?;
    let height = r.confirm(&txid)?;
    step(&format!(
        "funding `{txid}` of `{to}` mined at height {height}"
    ));
    Ok(txid)
}

/// Refuses to start when the faucet key the owner funded holds less than `needed`.
fn faucet_covers(r: &Run, needed: u64) -> Result<()> {
    let address = p2pkh(r.net, &r.faucet.public());
    let held: u64 = r.chain.utxos(&address)?.iter().map(|u| u.coin.value).sum();
    println!(
        "- faucet `{address}` holds {} ZEC (confirmed); the run needs {} ZEC",
        units::format_zec(held),
        units::format_zec(needed)
    );
    if held < needed {
        bail!(
            "the faucet {address} holds {} ZEC, less than the {} ZEC the run needs: send test coins (TAZ) to it and wait for a confirmation",
            units::format_zec(held),
            units::format_zec(needed)
        );
    }
    Ok(())
}

impl Run {
    fn agent_swap(
        &self,
        wallet: &str,
        amount: u64,
        asset_out: &str,
        min_out: u128,
        request_id: &str,
    ) -> Result<PayOutcome> {
        swap(
            &self.host,
            &self.keys,
            &self.chain,
            &self.agent,
            &SwapRequest {
                request_id: request_id.to_string(),
                wallet: wallet.to_string(),
                amount,
                asset_out: asset_out.to_string(),
                min_out,
                recipient: SOL_RECIPIENT.to_string(),
                ttl_seconds: 600,
            },
        )
    }

    fn venue_next(&self, outcome: &str) -> Result<()> {
        ureq::post(format!("{VENUE}/v0/test/next"))
            .send_json(json!({ "outcome": outcome }))
            .with_context(|| {
                format!("{VENUE}/v0/test/next (start the venue with --allow-faults)")
            })?;
        Ok(())
    }

    fn venue_status(&self, deposit: &str) -> Result<Value> {
        Ok(
            ureq::get(format!("{VENUE}/v0/status?depositAddress={deposit}"))
                .call()?
                .body_mut()
                .read_json()?,
        )
    }

    fn balance(&self, address: &str) -> Result<u64> {
        Ok(self
            .chain
            .utxos(address)?
            .iter()
            .map(|u| u.coin.value)
            .sum())
    }
}

/// A swap of 0.01 ZEC to USDC on Solana that settles, a swap to SOL that the owner's floor denies,
/// a refund, and a short fill that suspends the wallet. The venue is the mock: the Zcash leg and
/// the refund are real Regtest transactions; the output on Solana is not.
fn s11(r: &mut Run) -> Result<()> {
    let sets = vec![
        format!("assets_out=[\"{USDC}\",\"{SOL}\"]"),
        format!("recipients=[\"{SOL_RECIPIENT}\"]"),
    ];
    let (p, _) = create_wallet(
        &r.host,
        &r.keys,
        &r.owner,
        r.agent.public(),
        "swaps",
        &sets,
        2,
    )?;
    let w = p.address.clone();
    let f = fund_wallet(r, &w, 5_000_000)?;
    step(&format!(
        "swaps wallet `{w}` (policy `swaps`: assets {USDC} and {SOL}, recipient `{SOL_RECIPIENT}`, max slippage 100 bps) funded with 0.05 ZEC in `{f}`"
    ));
    step(&format!(
        "venue {VENUE} (mock of 1Click); the host's independent prices: 1 ZEC = 40 USDC = 0.25 SOL"
    ));

    // 1. A swap that settles.
    let id = new_request_id();
    step("agent swaps 0.01 ZEC to USDC on Solana with min_out 0.39 USDC (390000 base units)");
    let o = r.agent_swap(&w, 1_000_000, USDC, 390_000, &id)?;
    let txid = r.sent_txid(&o);
    r.check(
        txid.is_some(),
        "the host quoted, the policy allowed it, the agent checked the quote and the deposit, both signed",
    );
    let txid = txid.unwrap_or_default();
    let v = r.agent_host.operation(&id)?;
    let s = v["operation"]["swap"].clone();
    let deposit = s["deposit_address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    step(&format!(
        "quote `{}`: deposit `{deposit}`, amountOut {}, minAmountOut {}, refundFee {}, deadline {}; signature `{}…`",
        s["correlation_id"].as_str().unwrap_or_default(),
        s["amount_out"].as_str().unwrap_or_default(),
        s["min_amount_out"].as_str().unwrap_or_default(),
        s["refund_fee"].as_str().unwrap_or_default(),
        allowit_zcash_host::swap::iso_from_unix(s["deadline"].as_u64().unwrap_or(0)),
        s["response"]["signature"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(24)
            .collect::<String>()
    ));
    step(&format!(
        "trace: {}",
        v["operation"]["trace"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|t| format!(
                "{}({} {} zat → {})",
                t["fn"].as_str().unwrap_or_default(),
                t["asset"].as_str().unwrap_or_default(),
                t["amount"],
                t["value"]
            ))
            .collect::<Vec<_>>()
            .join(" → ")
    ));
    r.check(
        s["request"]["refundTo"] == json!(w) && s["response"]["quoteRequest"] == s["request"],
        "the host asked with refundTo = the wallet and the venue echoed the request",
    );
    let tx = r.chain.get_tx(&txid)?.context("deposit on the node")?;
    let deposit_spk = allowit_zcash::address::TAddress::decode(&deposit, r.net)?.script_pubkey();
    r.check(
        tx.outputs
            .iter()
            .any(|o| o.script_pubkey == deposit_spk && o.value == 1_000_000)
            && tx.outputs.len() == 2
            && !tx.outputs.iter().any(|o| o.script_pubkey.first() == Some(&0x6a)),
        "the deposit pays exactly 0.01 ZEC to the quote's address, change to the wallet, no OP_RETURN",
    );
    let v = r.wait_final(&id, 30)?;
    let sw = &v["summary"]["swap"];
    step(&format!(
        "deposit `{txid}`; status {}, venue {}, delivered {} base units, destination tx {}",
        v["summary"]["status"],
        sw["venue_status"],
        sw["amount_out_delivered"],
        sw["destination_tx_hashes"]
    ));
    r.check(
        v["summary"]["status"] == "swap_settled",
        "the swap settles: the venue delivered at least the quoted minimum",
    );
    r.check(
        sw["destination_tx_hashes"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "the record names the destination transaction",
    );
    r.check(
        r.balance(&deposit)? == 1_000_000,
        "the deposit address holds the deposit (the mock keeps it)",
    );
    let used = r.wallet_state(&w)?["state"].clone();
    step(&format!(
        "usage: {} calls, {} zat spent (amount plus fee)",
        used["calls"], used["spent_total"]
    ));

    // 2. The owner's floor.
    let id = new_request_id();
    step(
        "agent swaps 0.01 ZEC to SOL with min_out 1: the venue quotes 0.2 SOL per ZEC, the independent price is 0.25",
    );
    let o = r.agent_swap(&w, 1_000_000, SOL, 1, &id);
    expect_denied(
        r,
        o,
        "below_floor",
        "a quote below the owner's floor is denied",
    );
    let s = r.agent_host.operation(&id)?["operation"]["swap"].clone();
    let unpaid = s["deposit_address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    step(&format!(
        "the denied quote is journaled (deposit `{unpaid}`, minAmountOut {})",
        s["min_amount_out"].as_str().unwrap_or_default()
    ));
    r.check(
        r.balance(&unpaid)? == 0,
        "nothing was paid to the denied quote's address",
    );

    // 3. A refund.
    r.venue_next("refund")?;
    let before = r.balance(&w)?;
    let id = new_request_id();
    step("fault at the venue: the next swap is refunded; agent swaps 0.01 ZEC to USDC");
    let o = r.agent_swap(&w, 1_000_000, USDC, 390_000, &id)?;
    r.check(r.sent_txid(&o).is_some(), "allowed and sent");
    let v = r.wait_final(&id, 30)?;
    let sw = &v["summary"]["swap"];
    let refund_txid = sw["refund_txid"].as_str().unwrap_or_default().to_string();
    step(&format!(
        "status {}, venue {}, refunded {} zat in `{refund_txid}`",
        v["summary"]["status"], sw["venue_status"], sw["refunded_amount"]
    ));
    r.check(
        v["summary"]["status"] == "refunded",
        "refunded once the refund is seen on the ledger",
    );
    let refund = r.chain.get_tx(&refund_txid)?;
    r.check(
        refund.is_some_and(|t| {
            t.outputs
                .iter()
                .any(|o| o.script_pubkey == p.script_pubkey() && o.value == 980_000)
        }),
        "the refund transaction pays 0.0098 ZEC (deposit less the 0.0002 refund fee) to the wallet",
    );
    let after = r.balance(&w)?;
    step(&format!(
        "wallet balance {} → {} ZEC",
        units::format_zec(before),
        units::format_zec(after)
    ));

    // 4. A short fill.
    r.venue_next("short")?;
    let id = new_request_id();
    step(
        "fault at the venue: the next swap delivers below its minimum; agent swaps 0.01 ZEC to USDC",
    );
    let o = r.agent_swap(&w, 1_000_000, USDC, 390_000, &id)?;
    r.check(r.sent_txid(&o).is_some(), "allowed and sent");
    let v = r.wait_final(&id, 30)?;
    let sw = &v["summary"]["swap"];
    step(&format!(
        "status {} ({}): {}",
        v["summary"]["status"],
        v["summary"]["code"].as_str().unwrap_or_default(),
        v["summary"]["message"].as_str().unwrap_or_default()
    ));
    r.check(
        v["summary"]["status"] == "breached",
        "a fill below the quoted minimum is a breach",
    );
    let venue = r.venue_status(&deposit_of(sw))?;
    r.check(
        venue["status"] == "SUCCESS",
        "the venue itself reports SUCCESS: only the host's check catches it",
    );
    let ws = r.wallet_state(&w)?;
    step(&format!(
        "wallet suspended: {}",
        ws["suspended"].as_str().unwrap_or("no")
    ));
    r.check(
        ws["suspended"].is_string(),
        "the host suspends the wallet for the owner",
    );
    let o = r.agent_swap(&w, 1_000_000, USDC, 390_000, &new_request_id());
    expect_denied(r, o, "wallet_paused", "a suspended wallet takes no request");
    step("owner resumes (signed version +1)");
    let v = change_config(&r.host, &r.keys, &r.owner, &w, |a| {
        a.paused = false;
        Ok(())
    })?;
    r.check(
        v["suspended"].is_null(),
        "the owner's signed approval lifts the suspension",
    );
    Ok(())
}

fn deposit_of(sw: &Value) -> String {
    sw["deposit_address"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// Starts the host, which outlives the runner.
fn restart_host(exe: &std::path::Path, logs: &std::path::Path) -> Result<()> {
    stop_inheriting_std_handles();
    std::process::Command::new(exe)
        .args(["--data-dir", "localnet/data/host", "--allow-faults"])
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(logs.join("host.out.log"))?)
        .stderr(std::fs::File::create(logs.join("host.log"))?)
        .spawn()
        .context("restart the host")?;
    Ok(())
}

/// On Windows a child inherits every inheritable handle of its parent, not only the three it is
/// given. When a shell captures the runner's output, the host would hold that pipe open and the
/// shell would wait for the host to exit. Clearing the flag on the runner's own standard handles
/// prevents that; the runner keeps using them.
#[cfg(windows)]
fn stop_inheriting_std_handles() {
    use std::ffi::c_void;
    unsafe extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn SetHandleInformation(handle: *mut c_void, mask: u32, flags: u32) -> i32;
    }
    const HANDLE_FLAG_INHERIT: u32 = 1;
    // STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE: -10, -11, -12 as DWORD.
    for which in [-10i32, -11, -12] {
        // SAFETY: both are plain kernel32 calls on a handle of this process; a null or invalid
        // handle makes SetHandleInformation fail, which is harmless here.
        unsafe {
            let h = GetStdHandle(which as u32);
            if !h.is_null() && h as isize != -1 {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

#[cfg(not(windows))]
fn stop_inheriting_std_handles() {}

impl Run {
    fn agent_clone(&self) -> KeyPair {
        KeyPair::from_secret_hex(&self.agent.secret_hex()).expect("same key")
    }
}
