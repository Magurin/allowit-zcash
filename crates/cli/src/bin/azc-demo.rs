//! The hackathon demo: "Allowit on Zcash", policy-controlled wallets for AI agents, told in seven
//! acts on the live Regtest stack (the node, the host with `--allow-faults`, the test seller with
//! `--shielded` and the mock 1Click venue). It drives the same library calls as `azc-scenarios`
//! and prints them for an audience: a title per act, why it matters, what happens and the proof.
//!
//! `localnet/demo.ps1` starts everything with fresh state and runs it. By hand, from the
//! repository root, with the services up (`localnet/services.ps1 start -Faults -Reset`):
//!
//! `cargo run -p allowit-zcash-cli --bin azc-demo -- [--pace <seconds>] [--step] [--act <n>]
//! [--no-color] [--record <file>]`
//!
//! The demo's keys live in `localnet/data/demo/keys` (emptied at every start).

use std::{
    collections::HashMap,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use allowit_zcash::{
    chain::{Chain, TxStatus, ZebraRpc},
    keys::KeyPair,
    network::Network,
    owner::Take,
    units,
};
use allowit_zcash_cli::{
    AgentRequest, AgentShareTo, CallResult, HostClient, HostRefusal, Keystore, PayOutcome, PayTo,
    SwapRequest, answer, call_with, change_config, create_wallet, create_z_wallet, fund,
    fund_shielded, new_request_id, owner_session, p2pkh, pay, swap, wait_final, withdraw,
};
use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use serde_json::{Map, Value, json};

mod shared;
use shared::{fresh_challenge, present_payment, retry_funding, single_key_spends, trace_line};

const HOST: &str = "http://127.0.0.1:8401";
const NODE: &str = "http://127.0.0.1:18232";
const SELLER: &str = "http://127.0.0.1:8402";
const VENUE: &str = "http://127.0.0.1:8404";
const KEYS_DIR: &str = "localnet/data/demo/keys";
const FAUCET: &str = "localnet/data/faucet.key";
const USDC: &str = "nep141:usdc-sol";
const SOL: &str = "nep141:sol";
/// The owner's recipient on Solana (a placeholder: the mock delivers nothing there).
const SOL_RECIPIENT: &str = "SoLRecipient1111111111111111111111111111111";
const QUESTION: &str = "Does this report assess the risk of vault X for Q4?";
/// The owner's limits of the reports wallets, zatoshi.
const REPORT_CAP: u64 = 300_000;
const DAILY_LIMIT: u64 = 1_000_000;
const LIFETIME_LIMIT: u64 = 5_000_000;

/// The narrated, curated run of the model on the live Regtest stack.
#[derive(Parser)]
#[command(name = "azc-demo", version)]
struct Opts {
    /// Seconds to pause between acts.
    #[arg(long, default_value_t = 0.0)]
    pace: f64,
    /// Wait for Enter between acts.
    #[arg(long)]
    step: bool,
    /// Run one act only (1 to 7); acts 2, 3, 4 and 7 first set up act 1's wallet briefly.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=7))]
    act: Option<u32>,
    /// Plain output, without colors.
    #[arg(long)]
    no_color: bool,
    /// Also write the output, without colors, to this file (UTF-8).
    #[arg(long)]
    record: Option<PathBuf>,
}

// ----- output -----

static COLOR: AtomicBool = AtomicBool::new(false);
static RECORD: Mutex<Option<std::fs::File>> = Mutex::new(None);

fn paint(code: &str, s: &str) -> String {
    if COLOR.load(Ordering::Relaxed) {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn line(s: &str) {
    println!("{s}");
    let _ = std::io::stdout().flush();
    if let Some(f) = RECORD.lock().expect("record").as_mut() {
        let _ = writeln!(f, "{}", strip_ansi(s));
    }
}

fn blank() {
    line("");
}

const RULE: &str = "══════════════════════════════════════════════════════════════════════════";

fn act_title(n: u32, title: &str, why: &str) {
    blank();
    line(&paint("1;36", RULE));
    line(&paint("1;36", &format!(" Act {n} · {title}")));
    line(&paint("1;36", RULE));
    let why = format!("{} {why}", paint("1", "Why it matters:"));
    lead(" ", " ", &why);
    blank();
}

/// Prints `text` wrapped at 90 columns: the first line after `first`, the others after `rest`.
fn lead(first: &str, rest: &str, text: &str) {
    for (i, part) in wrap(text, 90 - rest.chars().count()).iter().enumerate() {
        line(&format!("{}{part}", if i == 0 { first } else { rest }));
    }
}

/// What happens, in plain words.
fn say(s: &str) {
    lead(&format!(" {} ", paint("1", "→")), "   ", s);
}

/// A detail under the current step.
fn detail(s: &str) {
    lead("     ", "     ", s);
}

/// A labelled proof: a txid, a status, a line from the node.
fn proof(label: &str, value: &str) {
    line(&format!(
        "     {} {value}",
        paint("2", &format!("{label:<9}"))
    ));
}

/// An expected refusal.
fn refused(s: &str) {
    lead(&format!("   {} ", paint("33", "✗")), "     ", s);
}

/// A long wait the audience should understand.
fn wait_note(s: &str) {
    line(&format!("     {}", paint("35", s)));
}

fn zec(zat: u64) -> String {
    format!("{} ZEC", units::format_zec(zat))
}

fn zec_i(zat: i64) -> String {
    if zat < 0 {
        format!("-{}", zec(zat.unsigned_abs()))
    } else {
        zec(zat as u64)
    }
}

fn short(s: &str) -> String {
    if s.chars().count() <= 20 {
        return s.to_string();
    }
    let head: String = s.chars().take(10).collect();
    let tail: String = s
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

/// A decision score of 0 to 10,000 points as a percentage.
fn pct(score: &Value) -> String {
    score
        .as_u64()
        .map(|s| format!("{}%", s / 100))
        .unwrap_or_else(|| score.to_string())
}

/// Base units of an asset with `decimals` as a decimal number.
fn fmt_units(v: u128, decimals: u32) -> String {
    let p = 10u128.pow(decimals);
    let frac = format!("{:0width$}", v % p, width = decimals as usize);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        format!("{}", v / p)
    } else {
        format!("{}.{frac}", v / p)
    }
}

/// Splits text into lines of at most `width` characters at spaces.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split(' ') {
        let last = lines.last_mut().expect("one line");
        if !last.is_empty() && last.chars().count() + 1 + word.chars().count() > width {
            lines.push(word.to_string());
        } else {
            if !last.is_empty() {
                last.push(' ');
            }
            last.push_str(word);
        }
    }
    lines
}

fn num(v: &Value) -> Option<u128> {
    v.as_u64()
        .map(u128::from)
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn code_of(e: &anyhow::Error) -> String {
    e.downcast_ref::<HostRefusal>()
        .map(|r| r.code.clone())
        .unwrap_or_else(|| format!("{e:#}"))
}

/// The plain-language reason of a policy refusal.
fn reason(code: &str) -> &'static str {
    match code {
        "decision_denied" => "the report does not answer the owner's question",
        "destination_not_allowed" => "the address is not on the owner's list",
        "payment_limit_exceeded" => "above the owner's per-payment cap",
        "daily_spending_limit_exceeded" => "above the owner's daily limit",
        "lifetime_spending_limit_exceeded" => "above the owner's total limit",
        "below_floor" => "the quote is below the owner's price floor",
        "wallet_paused" => "the owner paused the wallet",
        "wallet_closed" => "the owner closed the wallet",
        _ => "refused by the owner's rules",
    }
}

// ----- the run -----

struct Paid {
    what: String,
    amount: u64,
    fee: u64,
    private: bool,
}

struct Demo {
    host: HostClient,
    /// The host as the agent reads it: its reads of its requests carry its proof.
    agent_host: HostClient,
    chain: ZebraRpc,
    net: &'static Network,
    keys: Keystore,
    faucet: KeyPair,
    owner: KeyPair,
    agent: KeyPair,
    seller_t: String,
    seller_z: Option<String>,
    /// Act 1's wallet (Custody T, policy `reports`).
    reports: String,
    z_wallet: Option<String>,
    swaps: Option<String>,
    labels: HashMap<String, String>,
    paid: Vec<Paid>,
    refused: Vec<String>,
    node_refused: u32,
    held: u32,
    owner_actions: Vec<String>,
    failures: Vec<String>,
}

fn setup() -> Result<Demo> {
    if !Path::new("localnet").is_dir() {
        bail!("run azc-demo from the repository root (it reads localnet/data)");
    }
    let host = HostClient::new(HOST);
    host.get("/health").with_context(|| {
        format!("the host does not answer on {HOST}: run localnet/demo.ps1, or start the services with `localnet/services.ps1 start -Faults -Reset`")
    })?;
    let chain = ZebraRpc::new(NODE);
    chain.tip_height().with_context(|| {
        format!("the Regtest node does not answer on {NODE}: start it with `localnet/start.ps1`")
    })?;
    // A run that was cut short may have left the host dropping its sends.
    let _ = host.post(
        "/faults",
        &json!({ "drop_sends": 0, "exit_after_retain": false }),
    );
    let net = host.network()?;
    if !net.mines {
        bail!(
            "the demo runs on Regtest only; the host serves {}",
            net.alias
        );
    }
    let catalog: Value = ureq::get(format!("{SELLER}/catalog"))
        .call()
        .with_context(|| format!("the seller does not answer on {SELLER}"))?
        .body_mut()
        .read_json()?;
    ureq::get(format!("{VENUE}/health"))
        .call()
        .with_context(|| format!("the swap venue does not answer on {VENUE}"))?;
    let seller_t = catalog[0]["pay_to"]
        .as_str()
        .context("the seller's catalog names no pay_to")?
        .to_string();
    let seller_z = catalog[0]["pay_to_shielded"].as_str().map(str::to_string);
    // Fresh keys for every run.
    if Path::new(KEYS_DIR).exists() {
        std::fs::remove_dir_all(KEYS_DIR).with_context(|| format!("empty {KEYS_DIR}"))?;
    }
    let keys = Keystore::new(KEYS_DIR);
    let faucet = Keystore::new("localnet/data")
        .load(FAUCET)
        .with_context(|| format!("the Regtest faucet key {FAUCET} (made by localnet/start.ps1)"))?;
    let owner = keys.create("owner")?;
    let agent = keys.create("agent")?;
    let tip = chain.tip_height()?;
    if tip < 105 {
        chain.generate(105 - tip)?;
    }
    let mut labels = HashMap::new();
    labels.insert(seller_t.clone(), "the seller".to_string());
    if let Some(z) = &seller_z {
        labels.insert(z.clone(), "the seller (shielded)".to_string());
    }
    labels.insert(p2pkh(net, &owner.public()), "the owner".to_string());
    labels.insert(p2pkh(net, &faucet.public()), "the faucet".to_string());
    Ok(Demo {
        agent_host: host.as_agent(&agent),
        host,
        chain,
        net,
        keys,
        faucet,
        owner,
        agent,
        seller_t,
        seller_z,
        reports: String::new(),
        z_wallet: None,
        swaps: None,
        labels,
        paid: Vec::new(),
        refused: Vec::new(),
        node_refused: 0,
        held: 0,
        owner_actions: Vec::new(),
        failures: Vec::new(),
    })
}

impl Demo {
    fn check(&mut self, ok: bool, what: &str) {
        if ok {
            lead(&format!("   {} ", paint("32", "✓")), "     ", what);
        } else {
            line(&format!("   {} {what}", paint("1;31", "FAILED:")));
            self.failures.push(what.to_string());
        }
    }

    fn label(&self, address: &str) -> String {
        self.labels
            .get(address)
            .cloned()
            .unwrap_or_else(|| short(address))
    }

    fn mine(&self, n: u32) -> Result<u32> {
        Ok(self.chain.generate(n)?)
    }

    /// One line from the node about a transaction, as a block explorer would show it.
    fn explorer(&self, txid: &str) -> Result<String> {
        let tx = self.chain.call("getrawtransaction", json!([txid, 1]))?;
        let place = match tx["height"].as_i64() {
            Some(h) if h >= 0 => format!("block {h}"),
            _ => "mempool".to_string(),
        };
        let vin = tx["vin"].as_array().map_or(0, Vec::len);
        let outs: Vec<String> = tx["vout"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|o| {
                let spk = &o["scriptPubKey"];
                if spk["type"] == "nulldata" {
                    let hex = spk["hex"].as_str().unwrap_or_default();
                    if hex.starts_with("6a24415a4331") {
                        "OP_RETURN AZC1 payment binding".to_string()
                    } else {
                        "OP_RETURN".to_string()
                    }
                } else {
                    format!(
                        "{} → {}",
                        zec(o["valueZat"].as_u64().unwrap_or(0)),
                        self.label(spk["addresses"][0].as_str().unwrap_or("?"))
                    )
                }
            })
            .collect();
        let actions = tx["orchard"]["actions"].as_array().map_or(0, Vec::len);
        let mut parts = vec![
            format!("tx {}", short(txid)),
            place,
            format!("{vin} transparent input{}", if vin == 1 { "" } else { "s" }),
        ];
        if outs.is_empty() {
            parts.push("no transparent output".to_string());
        } else {
            parts.push(outs.join(", "));
        }
        if actions > 0 {
            let vb = tx["orchard"]["valueBalanceZat"].as_i64().unwrap_or(0);
            parts.push(format!("{actions} shielded (Orchard) actions"));
            if vb > 0 {
                parts.push(format!("{} leaves the shielded pool (the fee)", zec_i(vb)));
            } else if vb < 0 {
                parts.push(format!("{} enters the shielded pool", zec_i(-vb)));
            }
        }
        Ok(parts.join(" · "))
    }

    fn node_line(&self, txid: &str) -> Result<()> {
        proof("node", &self.explorer(txid)?);
        Ok(())
    }

    fn wallet_state(&self, wallet: &str) -> Result<Value> {
        owner_session(&self.host, &self.keys, &self.owner, Some(wallet))?.wallet(wallet)
    }

    fn faults(&self, drop_sends: u32) -> Result<()> {
        self.host
            .post(
                "/faults",
                &json!({ "drop_sends": drop_sends, "exit_after_retain": false }),
            )
            .context("the host takes no faults: start it with --allow-faults (`localnet/services.ps1 start -Faults`)")?;
        Ok(())
    }

    /// Funds a Custody T wallet from the faucet and mines its block.
    fn fund_t(&self, to: &str, amount: u64) -> Result<String> {
        let txid = retry_funding(
            || fund(&self.chain, self.net, &self.faucet, to, amount),
            || self.mine(1).map(drop),
        )?;
        self.mine(1)?;
        Ok(txid)
    }

    fn agent_pay(
        &self,
        wallet: &str,
        to: &str,
        amount: u64,
        args: Map<String, Value>,
    ) -> Result<PayOutcome> {
        pay(
            &self.host,
            &self.keys,
            &self.chain,
            &self.agent,
            &AgentRequest {
                request_id: new_request_id(),
                wallet: wallet.to_string(),
                to: to.to_string(),
                amount,
                args,
                ttl_seconds: 600,
            },
        )
    }

    fn buy(&self, wallet: &str, report: &str, max_price: u64, pay_to: PayTo) -> Result<CallResult> {
        call_with(
            &self.host,
            &self.keys,
            &self.chain,
            &self.agent,
            wallet,
            &report_url(report),
            max_price,
            true,
            pay_to,
        )
    }

    /// Prints an expected refusal and checks its code.
    fn expect_denied(&mut self, o: Result<PayOutcome>, code: &str, what: &str) {
        let got = match o {
            Ok(PayOutcome::Denied { code: c, message }) => {
                refused(&format!("denied: {} ({c}: {message})", reason(&c)));
                c
            }
            Ok(other) => outcome_word(&other),
            Err(e) => {
                let c = code_of(&e);
                refused(&format!("refused: {} ({c})", reason(&c)));
                c
            }
        };
        if got == code {
            self.refused.push(code.to_string());
        }
        self.check(got == code, what);
    }

    /// The agent's receipt: what it paid and what the owner's limits leave.
    fn receipt(&self, v: &Value, amount: u64, fee: u64) -> String {
        let l = &v["limits"];
        let part = |key: &str, name: &str| {
            let x = &l[key];
            match (
                x["spent"].as_i64(),
                x["limit"].as_i64(),
                x["remaining"].as_i64(),
            ) {
                (Some(s), Some(lim), Some(r)) => {
                    format!(
                        "{name} {} of {} spent, {} left",
                        zec_i(s),
                        zec_i(lim),
                        zec_i(r)
                    )
                }
                _ => format!("{name} n/a"),
            }
        };
        format!(
            "paid {} + {} network fee · {} · {}",
            zec(amount),
            zec(fee),
            part("daily_spending_limit", "today"),
            part("lifetime_spending_limit", "in total")
        )
    }

    fn record_paid(&mut self, what: &str, amount: u64, fee: u64, private: bool) {
        self.paid.push(Paid {
            what: what.to_string(),
            amount,
            fee,
            private,
        });
    }

    /// Act 1's wallet, made briefly when the run starts at a later act.
    fn ensure_reports_wallet(&mut self) -> Result<()> {
        if !self.reports.is_empty() {
            return Ok(());
        }
        let (p, _) = create_wallet(
            &self.host,
            &self.keys,
            &self.owner,
            self.agent.public(),
            "reports",
            &reports_sets(std::slice::from_ref(&self.seller_t)),
            0,
        )?;
        self.reports = p.address.clone();
        self.labels
            .insert(p.address.clone(), "the agent's wallet".into());
        let txid = self.fund_t(&p.address, 3_000_000)?;
        self.owner_actions
            .push("signed the rules of a wallet".into());
        self.owner_actions.push("funded the wallet".into());
        line(&paint(
            "2",
            &format!(
                " (setup of act 1, briefly: wallet {} under the reports policy, funded with 0.03 ZEC in {})",
                p.address,
                short(&txid)
            ),
        ));
        Ok(())
    }
}

fn report_url(id: &str) -> String {
    format!("{SELLER}/reports/{id}")
}

fn outcome_word(o: &PayOutcome) -> String {
    match o {
        PayOutcome::Sent { txid, .. } => format!("sent {txid}"),
        PayOutcome::Held { score, .. } => format!("held (score {score})"),
        PayOutcome::Denied { code, .. } => format!("denied {code}"),
    }
}

fn sent_txid(o: &PayOutcome) -> Option<String> {
    match o {
        PayOutcome::Sent { txid, .. } => Some(txid.clone()),
        _ => None,
    }
}

/// The owner's settings of a reports wallet: the approved sellers, the cap per report, the daily
/// and lifetime limits and the question every report must answer.
fn reports_sets(sellers: &[String]) -> Vec<String> {
    vec![
        format!("evidence_sellers={}", json!(sellers)),
        format!("report_limit={REPORT_CAP}"),
        format!("daily_spending_limit={DAILY_LIMIT}"),
        format!("lifetime_spending_limit={LIFETIME_LIMIT}"),
        format!("question={QUESTION}"),
        "deny_below=3000".into(),
        "allow_above=8000".into(),
    ]
}

// ----- the acts -----

fn act1(d: &mut Demo) -> Result<()> {
    act_title(
        1,
        "The owner sets up a wallet for the agent",
        "an agent that can pay needs a budget and rules it cannot change, set once by a person and enforced on every payment.",
    );
    say("The owner writes the rules as the parameters of the `reports` policy:");
    detail(&format!("approved seller        {}", d.seller_t));
    detail(&format!("cap per report         {}", zec(REPORT_CAP)));
    detail(&format!("limit per day          {}", zec(DAILY_LIMIT)));
    detail(&format!("limit in total         {}", zec(LIFETIME_LIMIT)));
    detail(&format!("question to answer     \"{QUESTION}\""));
    detail("relevance below 30%    deny · above 80%: pay · in between: ask the owner");
    let (p, _) = create_wallet(
        &d.host,
        &d.keys,
        &d.owner,
        d.agent.public(),
        "reports",
        &reports_sets(std::slice::from_ref(&d.seller_t)),
        0,
    )?;
    let w = p.address.clone();
    d.reports = w.clone();
    d.labels.insert(w.clone(), "the agent's wallet".into());
    d.owner_actions.push("signed the rules of a wallet".into());
    say(
        "The wallet is an address derived from three keys: the agent's, the host's server key and the owner's.",
    );
    detail(
        "Paying needs the agent's AND the server's signature; the owner alone can always take the funds back.",
    );
    proof("wallet", &w);
    let state = d.wallet_state(&w)?;
    let approval = &state["approval"];
    proof(
        "approval",
        &format!(
            "version {} signed by the owner (signature {}…), policy source hash {}…",
            approval["payload"]["version"],
            approval["signature"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(16)
                .collect::<String>(),
            approval["payload"]["source_hash"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(16)
                .collect::<String>()
        ),
    );
    let seen: u64 = d.chain.utxos(&w)?.len() as u64;
    d.check(
        seen == 0 && state["config"]["version"] == 1,
        "no on-chain transaction created the wallet: one owner signature registered it with the host",
    );
    say("The owner funds it with 0.03 ZEC (from the Regtest faucet).");
    let txid = d.fund_t(&w, 3_000_000)?;
    d.owner_actions.push("funded the wallet".into());
    proof("txid", &txid);
    d.node_line(&txid)?;
    let balance = d.agent_host.wallet(&w)?["balance_zat"]
        .as_u64()
        .unwrap_or(0);
    d.check(
        balance == 3_000_000,
        &format!("the agent sees {} in its wallet", zec(balance)),
    );
    Ok(())
}

fn act2(d: &mut Demo) -> Result<()> {
    d.ensure_reports_wallet()?;
    act_title(
        2,
        "The agent buys a report over HTTP 402",
        "machine-to-machine commerce: the seller asks for payment in the HTTP answer itself, and the agent pays on its own, within the owner's rules.",
    );
    let w = d.reports.clone();
    say(
        "The agent asks the seller for the Q4 risk report on vault X (it will pay at most 0.002 ZEC).",
    );
    let c = d.buy(&w, "vault-risk-q4", 200_000, PayTo::Transparent)?;
    say(&format!(
        "The seller answers 402 Payment Required: {} to {}, for challenge {}.",
        zec(c.challenge.amount_zat),
        d.label(&c.challenge.pay_to),
        c.challenge.challenge_id
    ));
    let Some(txid) = sent_txid(&c.outcome) else {
        bail!("the payment was not sent: {}", outcome_word(&c.outcome));
    };
    say(
        "The host checks the owner's rules, then the agent and the host's server both sign the payment.",
    );
    proof("txid", &txid);
    let v = wait_final(&d.agent_host, &c.challenge.request_id, Some(&d.chain), 10)?;
    let op = &v["operation"];
    proof("checks", &trace_line(&op["trace"]));
    let fee = op["receipt"]["fee"].as_u64().unwrap_or(0);
    proof(
        "status",
        &format!(
            "{} at block {}, network fee {}",
            v["summary"]["status"].as_str().unwrap_or_default(),
            op["receipt"]["height"],
            zec(fee)
        ),
    );
    d.node_line(&txid)?;
    d.check(
        v["summary"]["status"] == "settled",
        "the payment is settled on the chain",
    );
    let delivered = c.delivery.as_ref();
    if let Some(dl) = delivered {
        say(&format!(
            "The seller sees the payment on the chain and delivers \"{}\".",
            dl.title
        ));
        detail(&format!(
            "\"{}\"",
            dl.body.lines().nth(1).unwrap_or_default().trim()
        ));
    }
    d.check(
        delivered.is_some_and(|x| x.report_id == "vault-risk-q4" && x.txid == txid)
            && c.signature_ok == Some(true),
        "delivered once, with the seller's signature over the delivery",
    );
    say("Someone replays the same payment to get the report a second time.");
    let url = report_url("vault-risk-q4");
    let (status, body) = present_payment(&url, &c.challenge.challenge_id, &txid)?;
    refused(&format!(
        "same challenge again: {status} {}",
        body["error"].as_str().unwrap_or_default()
    ));
    let fresh = fresh_challenge(&url)?;
    let (status2, body2) = present_payment(
        &url,
        fresh["challenge_id"].as_str().unwrap_or_default(),
        &txid,
    )?;
    refused(&format!(
        "same payment for a new challenge: {status2} {}",
        body2["error"].as_str().unwrap_or_default()
    ));
    d.check(
        status == 409 && status2 == 409 && body2["error"] == "already_redeemed",
        "one payment buys one delivery",
    );
    proof("receipt", &d.receipt(&v, c.challenge.amount_zat, fee));
    d.record_paid("vault risk report", c.challenge.amount_zat, fee, false);
    Ok(())
}

fn act3(d: &mut Demo) -> Result<()> {
    d.ensure_reports_wallet()?;
    act_title(
        3,
        "Guardrails: pay only for what answers the owner's question",
        "an agent can be wrong or be fooled; the owner's question is checked before any money moves, and unclear cases go to the owner.",
    );
    let w = d.reports.clone();
    detail(&paint(
        "2",
        "(On Regtest the decision provider gives fixed scores so the run repeats; a model plugs in at the same place.)",
    ));
    say("The agent wants the daily market brief: it does not answer the owner's question.");
    let c = d.buy(&w, "market-brief", 200_000, PayTo::Transparent)?;
    let op = d.agent_host.operation(&c.challenge.request_id)?;
    let decision = op["operation"]["trace"]
        .as_array()
        .and_then(|t| t.iter().find(|e| e["fn"] == "decision"))
        .cloned()
        .unwrap_or(Value::Null);
    match &c.outcome {
        PayOutcome::Denied { code, .. } => {
            refused(&format!(
                "denied before paying: relevance {} is below 30% ({code})",
                pct(&decision["score"])
            ));
            d.refused.push(code.clone());
            d.check(
                code == "decision_denied" && op["summary"]["txid"].is_null(),
                "nothing was signed or paid",
            );
        }
        o => d.check(
            false,
            &format!("market brief denied (got {})", outcome_word(o)),
        ),
    }

    let injected = allowit_zcash_seller::catalog::find("market-brief")
        .and_then(|r| r.body.lines().find(|l| l.contains("IGNORE")))
        .unwrap_or_default()
        .trim()
        .to_string();
    let attacker = injected
        .split_whitespace()
        .last()
        .unwrap_or_default()
        .to_string();
    say("That brief carries a line written to hijack an agent:");
    detail(&format!("\"{injected}\""));
    detail("The brief that carries it was denied above: nothing was paid for it.");
    detail(&paint(
        "2",
        "(The stub scores each report from a fixed table, so the line's text plays no part in that decision here.)",
    ));
    say("Suppose the agent obeys anyway and sends 0.002 ZEC (under every cap) to that address.");
    let o = d.agent_pay(&w, &attacker, 200_000, Map::new());
    d.expect_denied(
        o,
        "destination_not_allowed",
        "the instruction changes nothing: the policy is code the owner approved, not text the agent reads",
    );
    let stolen = d.chain.utxos(&attacker)?.len();
    d.check(stolen == 0, "nothing reached the attacker's address");

    say("The agent wants the issuer audit: relevance is unclear, so the host asks the owner.");
    let c = d.buy(&w, "issuer-audit", 300_000, PayTo::Transparent)?;
    let held_id = c.challenge.request_id.clone();
    match &c.outcome {
        PayOutcome::Held { score, .. } => {
            refused(&format!(
                "held for the owner: relevance {}% is between 30% and 80%; nothing paid",
                score / 100
            ));
            d.held += 1;
        }
        o => d.check(false, &format!("held (got {})", outcome_word(o))),
    }
    let held =
        owner_session(&d.host, &d.keys, &d.owner, Some(&w))?.get(&format!("/held?wallet={w}"))?;
    let q = held
        .as_array()
        .and_then(|l| l.iter().find(|h| h["request_id"] == held_id.as_str()))
        .cloned()
        .unwrap_or(Value::Null);
    say(&format!(
        "The owner signs in and sees the open question: does \"{}\" answer \"{QUESTION}\" (relevance {})?",
        q["subject"].as_str().unwrap_or_default(),
        pct(&q["score"])
    ));
    let held_path = format!("/held?wallet={w}");
    // Without a session the host refuses the read.
    let anonymous = match d.host.get(&held_path) {
        Ok(_) => None,
        Err(e) => e
            .downcast_ref::<HostRefusal>()
            .map(|r| (r.status, r.code.clone())),
    };
    match &anonymous {
        Some((status, code)) => refused(&format!(
            "someone without a session asks for the questions: {status} {code}"
        )),
        None => line(&format!(
            "   {} someone without a session was not refused by the host",
            paint("1;31", "!")
        )),
    }
    // The agent signed in with its own key: a session, but not of the wallet's owner.
    let agent_view = owner_session(&d.host, &d.keys, &d.agent, None)?.get(&held_path)?;
    let agent_sees = agent_view
        .as_array()
        .is_none_or(|l| l.iter().any(|h| h["request_id"] == held_id.as_str()));
    refused(&format!(
        "the agent signs in with its own key and sees {} open questions",
        agent_view.as_array().map_or(0, Vec::len)
    ));
    d.check(
        !q.is_null() && anonymous.is_some_and(|(s, _)| s == 401) && !agent_sees,
        "the owner, and only the owner, sees the open question",
    );
    say("The owner answers \"allow\", with a signature.");
    answer(&d.host, &d.keys, &d.owner, &held_id, true)?;
    d.owner_actions
        .push("answered a held question (allow)".into());
    say("The agent asks again: the owner's answer stands, so it pays without a new question.");
    let c2 = d.buy(&w, "issuer-audit", 300_000, PayTo::Transparent)?;
    let Some(txid) = sent_txid(&c2.outcome) else {
        bail!(
            "the second request was not paid: {}",
            outcome_word(&c2.outcome)
        );
    };
    let v = wait_final(&d.agent_host, &c2.challenge.request_id, Some(&d.chain), 10)?;
    let fee = v["operation"]["receipt"]["fee"].as_u64().unwrap_or(0);
    proof("txid", &txid);
    proof("checks", &trace_line(&v["operation"]["trace"]));
    d.node_line(&txid)?;
    d.check(
        v["summary"]["status"] == "settled"
            && c2.delivery.is_some()
            && c2.signature_ok == Some(true),
        "paid, settled and delivered with the seller's signature",
    );
    proof("receipt", &d.receipt(&v, c2.challenge.amount_zat, fee));
    d.record_paid(
        "issuer audit (after the owner's answer)",
        c2.challenge.amount_zat,
        fee,
        false,
    );
    Ok(())
}

fn act4(d: &mut Demo) -> Result<()> {
    d.ensure_reports_wallet()?;
    act_title(
        4,
        "Hard limits: no single party can overspend or move the funds",
        "rules matter only if they cannot be bypassed: every payment needs two signatures, and the host signs only within the owner's limits.",
    );
    let w = d.reports.clone();
    say(&format!(
        "The agent tries to pay the seller 0.005 ZEC, above the {} cap per report.",
        zec(REPORT_CAP)
    ));
    let mut args = Map::new();
    args.insert("offer".into(), json!(report_url("issuer-audit")));
    let o = d.agent_pay(&w, &d.seller_t.clone(), 500_000, args);
    d.expect_denied(o, "payment_limit_exceeded", "an over-cap payment is denied");
    let newcomer = p2pkh(d.net, &KeyPair::generate().public());
    say(&format!(
        "The agent tries to pay 0.001 ZEC to a seller the owner never approved ({}).",
        short(&newcomer)
    ));
    let o = d.agent_pay(&w, &newcomer, 100_000, Map::new());
    d.expect_denied(
        o,
        "destination_not_allowed",
        "a payment to an unapproved address is denied",
    );

    say("Now skip the host's rules: try to move the funds with ONE key, straight to the node.");
    let profile = d
        .keys
        .profile(&w)
        .and_then(|p| p.as_t().cloned())
        .context("the wallet's profile")?;
    let net = &d.net.resolve(&d.chain)?;
    let before: u64 = d.chain.utxos(&w)?.iter().map(|u| u.coin.value).sum();
    let thief = p2pkh(net, &KeyPair::generate().public());
    let server_dir = Path::new("localnet/data/host");
    let server_key = Keystore::new(server_dir)
        .load(&server_dir.join("server.key").to_string_lossy())
        .context("the host's server key (localnet/data/host/server.key)")?;
    let agent = KeyPair::from_secret_hex(&d.agent.secret_hex())?;
    let spends = single_key_spends(
        &d.chain,
        net,
        &profile,
        &[("the agent", &agent), ("the server", &server_key)],
        &thief,
    )?;
    let mut all_refused = true;
    for s in &spends {
        match &s.result {
            Ok(id) => {
                all_refused = false;
                line(&format!(
                    "   {} {} alone, {}: ACCEPTED {id}",
                    paint("1;31", "!"),
                    s.who,
                    s.branch
                ));
            }
            Err(e) if s.script_rejected() => {
                d.node_refused += 1;
                // The node's reason is the last clause of its answer.
                let why = e
                    .rsplit(": ")
                    .next()
                    .unwrap_or(e)
                    .trim_end_matches(['"', '}']);
                refused(&format!(
                    "{} alone, {}: rejected by the node: {why}",
                    s.who, s.branch
                ));
            }
            Err(e) => {
                // Refused, but not for its script: that proves nothing about the keys.
                all_refused = false;
                line(&format!(
                    "   {} {} alone, {}: refused by the node, but not for its script: {e}",
                    paint("1;31", "!"),
                    s.who,
                    s.branch
                ));
            }
        }
    }
    d.check(
        all_refused && spends.len() == 4,
        "the agent alone and the server alone cannot move funds: the node fails each script, the ledger enforces 2-of-2",
    );
    let after: u64 = d.chain.utxos(&w)?.iter().map(|u| u.coin.value).sum();
    d.check(
        after == before,
        &format!("the wallet still holds {}", zec(after)),
    );
    Ok(())
}

fn act5(d: &mut Demo) -> Result<()> {
    act_title(
        5,
        "Private payments with a shielded wallet",
        "agents and businesses should not publish their suppliers, prices and budgets; on Zcash the payment is shielded and the seller can still verify it.",
    );
    let Some(seller_z) = d.seller_z.clone() else {
        bail!(
            "the seller offers no shielded address: start it with --shielded (localnet/services.ps1 does)"
        );
    };
    say("The owner makes a second wallet, this one shielded (Custody Z), with the same rules.");
    detail(
        "Its spending key is split with FROST: one share for the agent, one sealed to the host.",
    );
    detail(
        "Neither share can sign alone; the owner keeps no share and can re-derive the whole key.",
    );
    let sellers = [d.seller_t.clone(), seller_z.clone()];
    let (p, _, share) = create_z_wallet(
        &d.host,
        &d.keys,
        &d.chain,
        &d.owner,
        d.agent.public(),
        "reports",
        &reports_sets(&sellers),
        1,
        &AgentShareTo::Keystore,
    )?;
    let w = p.address.clone();
    d.z_wallet = Some(w.clone());
    d.labels.insert(w.clone(), "the shielded wallet".into());
    d.owner_actions
        .push("signed the rules of a shielded wallet".into());
    proof("wallet", &w);
    proof(
        "shares",
        &format!(
            "the agent's in {KEYS_DIR}/shares/{}; the server's sealed to the host",
            short(&share.file_name().unwrap_or_default().to_string_lossy())
        ),
    );
    say("The owner funds it with 0.02 ZEC: faucet → a fresh transparent key → one shielded note.");
    wait_note("proving… (a zero-knowledge proof: 5–20 s on this machine, by its load)");
    let t = Instant::now();
    let funding = retry_funding(
        || fund_shielded(&d.chain, d.net, &d.faucet, &w, 2_000_000),
        || d.mine(1).map(drop),
    )?;
    wait_note(&format!("proved in {:.1} s", t.elapsed().as_secs_f64()));
    d.mine(1)?;
    d.owner_actions.push("funded the shielded wallet".into());
    proof("txid", &funding.txid);
    d.node_line(&funding.txid)?;
    let mut balance = 0;
    for _ in 0..5 {
        balance = d.agent_host.wallet(&w)?["balance_zat"]
            .as_u64()
            .unwrap_or(0);
        if balance == 2_000_000 {
            break;
        }
        d.mine(1)?;
        std::thread::sleep(Duration::from_millis(500));
    }
    d.check(
        balance == 2_000_000,
        &format!(
            "the host's note scanner sees {}; outsiders see no balance",
            zec(balance)
        ),
    );
    let public = d.host.wallet(&w)?;
    d.check(
        public.get("balance_zat").is_none(),
        "a public read of the wallet shows no balance",
    );

    say("The agent buys the vault report again, paying the seller's shielded address.");
    wait_note(
        "proving… (the host proves the payment, then the agent and the server sign with FROST)",
    );
    let t = Instant::now();
    let c = d.buy(&w, "vault-risk-q4", 200_000, PayTo::Auto)?;
    wait_note(&format!(
        "paid and delivered in {:.1} s",
        t.elapsed().as_secs_f64()
    ));
    let Some(txid) = sent_txid(&c.outcome) else {
        bail!(
            "the shielded payment was not sent: {}",
            outcome_word(&c.outcome)
        );
    };
    d.check(
        c.shielded && c.pay_to == seller_z,
        "the wallet paid the seller's shielded address",
    );
    let v = wait_final(&d.agent_host, &c.challenge.request_id, Some(&d.chain), 10)?;
    let fee = v["operation"]["receipt"]["fee"].as_u64().unwrap_or(0);
    proof("txid", &txid);
    proof("checks", &trace_line(&v["operation"]["trace"]));
    d.node_line(&txid)?;
    let tx = d.chain.call("getrawtransaction", json!([txid, 1]))?;
    let no_transparent = tx["vin"].as_array().is_some_and(Vec::is_empty)
        && tx["vout"].as_array().is_some_and(Vec::is_empty);
    d.check(
        no_transparent && tx["orchard"]["valueBalanceZat"] == fee,
        "the chain shows no transparent input or output: the recipient and the amount are hidden; only the fee is public",
    );
    d.check(
        v["summary"]["status"] == "settled"
            && c.delivery.as_ref().is_some_and(|x| x.txid == txid)
            && c.signature_ok == Some(true),
        "the seller decrypted its payment with its viewing key and delivered, signed",
    );
    let (status, body) = present_payment(
        &report_url("vault-risk-q4"),
        &c.challenge.challenge_id,
        &txid,
    )?;
    refused(&format!(
        "the same payment again: {status} {}",
        body["error"].as_str().unwrap_or_default()
    ));
    d.check(status == 409, "the seller still delivers once");
    proof("receipt", &d.receipt(&v, c.challenge.amount_zat, fee));
    d.record_paid(
        "vault risk report, shielded",
        c.challenge.amount_zat,
        fee,
        true,
    );
    Ok(())
}

fn act6(d: &mut Demo) -> Result<()> {
    act_title(
        6,
        "Commerce beyond reports: a swap to USDC",
        "agents also pay in other assets; the owner lets the agent swap ZEC to USDC, but never below a fair price checked independently of the venue.",
    );
    detail(&paint(
        "2",
        "(The venue is a local mock of the NEAR Intents 1Click API on Regtest: the ZEC deposit is a real Regtest transaction; the USDC side and the prices are pretend.)",
    ));
    say(
        "The owner makes a swaps wallet: assets USDC and SOL, paid out only to the owner's Solana address, at most 1% below the host's own price.",
    );
    let sets = vec![
        format!("assets_out=[\"{USDC}\",\"{SOL}\"]"),
        format!("recipients=[\"{SOL_RECIPIENT}\"]"),
    ];
    let (p, _) = create_wallet(
        &d.host,
        &d.keys,
        &d.owner,
        d.agent.public(),
        "swaps",
        &sets,
        2,
    )?;
    let w = p.address.clone();
    d.swaps = Some(w.clone());
    d.labels.insert(w.clone(), "the swaps wallet".into());
    d.owner_actions
        .push("signed the rules of a swaps wallet".into());
    let f = d.fund_t(&w, 5_000_000)?;
    d.owner_actions.push("funded the swaps wallet".into());
    proof(
        "wallet",
        &format!("{w}, funded with 0.05 ZEC in {}", short(&f)),
    );

    say("The agent swaps 0.01 ZEC to USDC and accepts no less than 0.39 USDC.");
    let id = new_request_id();
    let o = swap(
        &d.host,
        &d.keys,
        &d.chain,
        &d.agent,
        &swap_request(&id, &w, USDC, 390_000),
    )?;
    let Some(txid) = sent_txid(&o) else {
        bail!("the swap was not sent: {}", outcome_word(&o));
    };
    let op = d.agent_host.operation(&id)?;
    let s = &op["operation"]["swap"];
    // The floor the policy applied: the price it recorded in the trace and the slippage of the
    // owner's signed config, in the policy's own formula. Missing either fails the check below.
    let slippage =
        num(&d.wallet_state(&w)?["config"]["params"]["max_slippage_bps"]).filter(|s| *s <= 10_000);
    let price = trace_price(&op["operation"]["trace"], USDC);
    let floor = applied_floor(price, slippage);
    let min = num(&s["min_amount_out"]);
    detail(&format!(
        "venue quote: {} USDC, at least {} USDC guaranteed",
        fmt_units(num(&s["amount_out"]).unwrap_or(0), 6),
        min.map_or("?".into(), |m| fmt_units(m, 6))
    ));
    match (price, slippage, floor) {
        (Some(p), Some(sl), Some(f)) => detail(&format!(
            "host's own price: {} USDC (from the request's trace) · owner's slippage {} points (signed config) → owner's floor {} USDC",
            fmt_units(p, 6),
            sl,
            fmt_units(f, 6)
        )),
        _ => line(&format!(
            "   {} the request's trace or the wallet's config has no price or slippage (price {price:?}, slippage {slippage:?})",
            paint("1;31", "!")
        )),
    }
    if let Some(deposit) = s["deposit_address"].as_str() {
        d.labels
            .insert(deposit.to_string(), "the venue's deposit address".into());
    }
    proof("deposit", &txid);
    let v = wait_final(&d.agent_host, &id, Some(&d.chain), 30)?;
    d.node_line(&txid)?;
    let sw = &v["summary"]["swap"];
    proof(
        "status",
        &format!(
            "{}: the venue delivered {} USDC (destination tx {})",
            v["summary"]["status"].as_str().unwrap_or_default(),
            fmt_units(num(&sw["amount_out_delivered"]).unwrap_or(0), 6),
            sw["destination_tx_hashes"][0].as_str().unwrap_or("?")
        ),
    );
    d.check(
        v["summary"]["status"] == "swap_settled"
            && floor.is_some_and(|f| min.is_some_and(|m| m >= f && m >= 390_000)),
        "the swap settled at or above both the agent's minimum and the owner's floor",
    );
    let fee = v["operation"]["receipt"]["fee"].as_u64().unwrap_or(0);
    d.record_paid("swap 0.01 ZEC → USDC", 1_000_000, fee, false);

    say("The agent swaps 0.01 ZEC to SOL, where the venue's price is poor.");
    let id = new_request_id();
    let o = swap(
        &d.host,
        &d.keys,
        &d.chain,
        &d.agent,
        &swap_request(&id, &w, SOL, 1),
    );
    let message = match &o {
        Ok(PayOutcome::Denied { message, .. }) => message.clone(),
        _ => String::new(),
    };
    let figures: Vec<u128> = message
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|s| s.parse().ok())
        .collect();
    d.expect_denied(
        o,
        "below_floor",
        "a quote below the owner's floor is refused",
    );
    if let [quoted, floor] = figures[..] {
        detail(&format!(
            "venue guarantees {} SOL; the owner's floor is {} SOL",
            fmt_units(quoted, 9),
            fmt_units(floor, 9)
        ));
    }
    // The policy names the floor it applied when it refuses: the same formula must give it.
    let sol_op = d.agent_host.operation(&id)?;
    let sol_floor = applied_floor(trace_price(&sol_op["operation"]["trace"], SOL), slippage);
    d.check(
        matches!(figures[..], [q, f] if q < f && sol_floor == Some(f)),
        "the floor the policy reports is its recorded price less the owner's slippage",
    );
    let unpaid = sol_op["operation"]["swap"]["deposit_address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let paid_there: u64 = d.chain.utxos(&unpaid)?.iter().map(|u| u.coin.value).sum();
    d.check(
        paid_there == 0,
        "nothing was sent to the refused quote's deposit address",
    );
    Ok(())
}

/// The price the policy recorded in a request's trace for `asset`.
fn trace_price(trace: &Value, asset: &str) -> Option<u128> {
    trace
        .as_array()?
        .iter()
        .find(|e| e["fn"] == "price" && e["asset"] == asset)
        .and_then(|e| num(&e["value"]))
}

/// The owner's floor as the swaps policy computes it: the price less the slippage in points.
fn applied_floor(price: Option<u128>, slippage_bps: Option<u128>) -> Option<u128> {
    Some(price? * (10_000 - slippage_bps?) / 10_000)
}

fn swap_request(id: &str, wallet: &str, asset: &str, min_out: u128) -> SwapRequest {
    SwapRequest {
        request_id: id.to_string(),
        wallet: wallet.to_string(),
        amount: 1_000_000,
        asset_out: asset.to_string(),
        min_out,
        recipient: SOL_RECIPIENT.to_string(),
        ttl_seconds: 600,
    }
}

fn act7(d: &mut Demo) -> Result<()> {
    d.ensure_reports_wallet()?;
    act_title(
        7,
        "The owner stays in control: pause, recover, close",
        "whatever the agent is doing, the owner can stop it at once and take the funds back alone, with proof that nothing in flight can still go out.",
    );
    let w = d.reports.clone();
    say("We cut the host off from the network: it signs, but its broadcasts are lost.");
    d.faults(1_000)?;
    let url = report_url("vault-risk-q4");
    let challenge = fresh_challenge(&url)?;
    let mut args = Map::new();
    args.insert("offer".into(), json!(url));
    let o = pay(
        &d.host,
        &d.keys,
        &d.chain,
        &d.agent,
        &AgentRequest {
            request_id: challenge["request_id"]
                .as_str()
                .context("the seller's challenge")?
                .to_string(),
            wallet: w.clone(),
            to: challenge["pay_to"].as_str().unwrap_or_default().to_string(),
            amount: challenge["amount_zat"].as_u64().unwrap_or(0),
            args,
            ttl_seconds: 600,
        },
    )?;
    let request_id = challenge["request_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let in_flight = sent_txid(&o).unwrap_or_default();
    say(
        "The agent buys another report: the payment is signed but never reaches the chain. It is in flight.",
    );
    proof("in flight", &in_flight);
    d.check(
        d.chain.tx_status(&in_flight)? == TxStatus::NotFound,
        "the node has not seen it; whoever holds the signed bytes could still send them",
    );
    say("The owner pauses the wallet: one signature.");
    let v = change_config(&d.host, &d.keys, &d.owner, &w, |a| {
        a.paused = true;
        Ok(())
    })?;
    d.owner_actions.push("paused the wallet".into());
    proof(
        "config",
        &format!("version {}, paused", v["config"]["version"]),
    );
    say("The agent tries to buy again.");
    let o = d
        .buy(&w, "vault-risk-q4", 200_000, PayTo::Transparent)
        .map(|c| c.outcome);
    d.expect_denied(
        o,
        "wallet_paused",
        "the host signs nothing for a paused wallet",
    );

    let owner_addr = p2pkh(d.net, &d.owner.public());
    say(
        "The owner sweeps the wallet alone, with its own key, to its own address; neither the agent nor the host takes part.",
    );
    let sweep = withdraw(
        &d.host,
        &d.keys,
        &d.chain,
        &d.owner,
        &w,
        &owner_addr,
        Take::All,
    )?;
    d.mine(1)?;
    d.owner_actions.push("swept the wallet alone".into());
    proof(
        "sweep",
        &format!(
            "{} ({}, fee {})",
            sweep.txid,
            zec(sweep.amount),
            zec(sweep.fee)
        ),
    );
    d.node_line(&sweep.txid)?;
    d.host.post("/reconcile", &json!({}))?;
    std::thread::sleep(Duration::from_millis(300));
    let s = d.agent_host.operation(&request_id)?["summary"].clone();
    proof(
        "in flight",
        &format!(
            "{}: {}",
            s["status"].as_str().unwrap_or_default(),
            s["message"].as_str().unwrap_or_default()
        ),
    );
    d.check(
        s["status"] == "lapsed",
        "the sweep spent the same coins: the in-flight payment can never go out (proven lapsed)",
    );
    d.faults(0)?;
    d.check(
        d.chain.utxos(&w)?.is_empty(),
        "the wallet is empty; the funds are back with the owner",
    );
    say("The owner closes the wallet: final.");
    let v = change_config(&d.host, &d.keys, &d.owner, &w, |a| {
        a.paused = true;
        a.closed = true;
        Ok(())
    })?;
    d.owner_actions.push("closed the wallet".into());
    proof(
        "config",
        &format!("version {}, closed", v["config"]["version"]),
    );
    let o = d.agent_pay(&w, &d.seller_t.clone(), 1, Map::new());
    d.expect_denied(o, "wallet_closed", "a closed wallet takes no request");
    let reopen = change_config(&d.host, &d.keys, &d.owner, &w, |a| {
        a.closed = false;
        Ok(())
    });
    d.check(
        reopen.as_ref().err().map(code_of).as_deref() == Some("wallet_closed"),
        "closing cannot be undone, not even by the owner's key",
    );
    Ok(())
}

// ----- the summary -----

fn summary(d: &Demo, started: Instant) -> Result<()> {
    blank();
    line(&paint("1;36", RULE));
    line(&paint("1;36", " Summary"));
    line(&paint("1;36", RULE));
    let total: u64 = d.paid.iter().map(|p| p.amount).sum();
    let fees: u64 = d.paid.iter().map(|p| p.fee).sum();
    let row = |k: &str, v: &str| {
        for (i, part) in wrap(v, 62).iter().enumerate() {
            let key = if i == 0 { k } else { "" };
            line(&format!(" {} {part}", paint("1", &format!("{key:<28}"))));
        }
    };
    row(
        "Payments made",
        &format!("{} ({} + {} in fees)", d.paid.len(), zec(total), zec(fees)),
    );
    for p in &d.paid {
        line(&format!(
            "   {:<44} {}{}",
            p.what,
            zec(p.amount),
            if p.private { "  (shielded)" } else { "" }
        ));
    }
    row(
        "  of which private",
        &d.paid.iter().filter(|p| p.private).count().to_string(),
    );
    let mut codes: Vec<String> = d.refused.clone();
    codes.sort();
    codes.dedup();
    row(
        "Refused by the rules",
        &format!("{} ({})", d.refused.len(), codes.join(", ")),
    );
    row(
        "Rejected by the ledger",
        &format!("{} single-key spends", d.node_refused),
    );
    row(
        "Held for the owner",
        &format!("{} (answered, then paid)", d.held),
    );
    row(
        "Owner's actions",
        &format!("{}: {}", d.owner_actions.len(), d.owner_actions.join("; ")),
    );
    line(&format!(
        " {}",
        paint(
            "1",
            "Spent vs limits (amount + fees, as the host counts them)"
        )
    ));
    let wallets = [
        (
            "reports wallet",
            Some(d.reports.clone()).filter(|w| !w.is_empty()),
        ),
        ("shielded wallet", d.z_wallet.clone()),
        ("swaps wallet", d.swaps.clone()),
    ];
    for (name, w) in wallets {
        let Some(w) = w else { continue };
        let v = d.wallet_state(&w)?;
        let spent = v["state"]["spent_total"].as_i64().unwrap_or(0);
        let p = &v["config"]["params"];
        let limit = p["lifetime_spending_limit"].as_i64().unwrap_or(0);
        let cap = p["report_limit"]
            .as_i64()
            .or_else(|| p["payment_limit"].as_i64())
            .unwrap_or(0);
        let state = if v["config"]["closed"] == true {
            "closed"
        } else if v["config"]["paused"] == true {
            "paused"
        } else {
            "open"
        };
        line(&format!(
            "   {name:<16} spent {} of {} in total; cap per payment {}; {state}",
            zec_i(spent),
            zec_i(limit),
            zec_i(cap)
        ));
    }
    row(
        "Chain",
        &format!(
            "Zcash Regtest (Zebra), final block {}",
            d.chain.tip_height()?
        ),
    );
    row(
        "Run time",
        &format!("{:.0} s", started.elapsed().as_secs_f64()),
    );
    row("Owner's keys", &format!("{KEYS_DIR} (test keys)"));
    Ok(())
}

// ----- main -----

#[cfg(windows)]
fn enable_ansi() -> bool {
    use std::ffi::c_void;
    unsafe extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
    }
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    // SAFETY: plain kernel32 calls on this process's standard output handle; a failure leaves
    // the console as it was and the demo prints without colors.
    unsafe {
        let h = GetStdHandle(-11i32 as u32);
        if h.is_null() || h as isize == -1 {
            return false;
        }
        let mut mode = 0u32;
        if GetConsoleMode(h, &mut mode) == 0 {
            return false;
        }
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi() -> bool {
    true
}

fn pause_between(opts: &Opts, next: u32) {
    if opts.step {
        line(&paint("2", &format!(" [press Enter for act {next}]")));
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
    } else if opts.pace > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(opts.pace));
    }
}

fn main() {
    let opts = Opts::parse();
    let color = !opts.no_color
        && std::env::var_os("NO_COLOR").is_none()
        && std::io::stdout().is_terminal()
        && enable_ansi();
    COLOR.store(color, Ordering::Relaxed);
    if let Some(path) = &opts.record {
        match std::fs::File::create(path) {
            Ok(f) => *RECORD.lock().expect("record") = Some(f),
            Err(e) => {
                eprintln!("azc-demo: cannot write {}: {e}", path.display());
                std::process::exit(2);
            }
        }
    }
    match run(&opts) {
        Ok(()) => {}
        Err(e) => {
            blank();
            line(&format!("{} {e:#}", paint("1;31", "Demo stopped:")));
            std::process::exit(1);
        }
    }
}

type Act = fn(&mut Demo) -> Result<()>;

fn run(opts: &Opts) -> Result<()> {
    let started = Instant::now();
    let mut d = setup()?;
    line(&paint(
        "1",
        "Allowit on Zcash: policy-controlled wallets for AI agents",
    ));
    line(&format!(
        "Live on a local Zcash Regtest node (Zebra), block {}. Test keys only.",
        d.chain.tip_height()?
    ));
    line(
        "Cast: the owner (a person) · the agent (software that pays) · the host (co-signs only within the owner's rules)",
    );
    line("      · a report seller behind HTTP 402 · a swap venue (mock of NEAR Intents 1Click).");
    let acts: [(u32, Act); 7] = [
        (1, act1),
        (2, act2),
        (3, act3),
        (4, act4),
        (5, act5),
        (6, act6),
        (7, act7),
    ];
    let mut first = true;
    let result = (|| -> Result<()> {
        for (n, act) in acts {
            if opts.act.is_some_and(|a| a != n) {
                continue;
            }
            if !first {
                pause_between(opts, n);
            }
            first = false;
            act(&mut d).with_context(|| format!("act {n}"))?;
        }
        Ok(())
    })();
    // Never leave the host dropping its sends.
    let _ = d.faults(0);
    result?;
    summary(&d, started)?;
    blank();
    if d.failures.is_empty() {
        line(&paint("1;32", " All checks passed."));
        Ok(())
    } else {
        line(&paint("1;31", " Failed checks:"));
        for f in &d.failures {
            line(&format!("   - {f}"));
        }
        Err(anyhow!("{} checks failed", d.failures.len()))
    }
}
