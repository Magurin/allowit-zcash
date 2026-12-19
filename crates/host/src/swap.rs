//! The `swap` operation of spike S5: the shapes of the 1Click API that the host uses, the quote
//! request the host sends with fixed fields, the checks on the venue's answer, the venue client,
//! the independent price source and ISO times.
//!
//! The venue is reached only by the host, at a URL fixed in its configuration. The agent names the
//! output asset, its minimum and the recipient; it never supplies a deposit address, a refund
//! address or a quote.

use std::{collections::BTreeMap, time::Duration};

use allowit_zcash::{address::TAddress, network::Network};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// 1Click's asset id of native ZEC on the Zcash chain.
pub const ZEC_ASSET_ID: &str = "nep141:zec.omft.near";

/// Seconds a deposit needs before a quote's deadline when it can still be mined `blocks` blocks
/// from now, on `net` as resolved at the node's branch (its block spacing): those blocks and the
/// venue's `confirmations` at that spacing, and `margin` (S5 step 5). The host and the agent
/// both compute it here.
pub fn lead_seconds(net: &Network, blocks: u32, confirmations: u32, margin: u64) -> u64 {
    u64::from(blocks + confirmations) * u64::from(net.block_seconds) + margin
}

/// Venue statuses that mean the swap is still running.
pub const RUNNING: [&str; 3] = ["PENDING_DEPOSIT", "KNOWN_DEPOSIT_TX", "PROCESSING"];

/// What the host journals about one swap: the request it sent, the venue's whole answer (with its
/// signature and correlation id), the facts it read from them, and the swap layer's progress.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SwapRecord {
    /// The venue's base URL.
    pub venue: String,
    pub asset_out: String,
    /// The recipient on the output chain.
    pub recipient: String,
    /// The agent's minimum, base units of `asset_out`.
    pub min_out: String,
    /// Where a refund goes: the wallet itself.
    pub refund_to: String,
    /// The quote request as the host sent it.
    pub request: Value,
    /// The venue's answer, verbatim.
    pub response: Value,
    pub deposit_address: String,
    pub amount_in: u64,
    pub amount_out: String,
    pub min_amount_out: String,
    pub refund_fee: String,
    /// Unix seconds: the quote's deadline.
    pub deadline: u64,
    pub correlation_id: String,
    /// Whether the venue acknowledged `POST /v0/deposit/submit`.
    #[serde(default)]
    pub submitted: bool,
    /// The last status read from `GET /v0/status`.
    #[serde(default)]
    pub venue_status: Option<String>,
    #[serde(default)]
    pub status_body: Option<Value>,
    /// The output the venue reports as delivered.
    #[serde(default)]
    pub amount_out_delivered: Option<String>,
    #[serde(default)]
    pub destination_tx_hashes: Vec<String>,
    /// The refund transaction seen on the ledger.
    #[serde(default)]
    pub refund_txid: Option<String>,
    #[serde(default)]
    pub refunded_amount: Option<u64>,
}

/// What the agent asks for, as the host forwards it to the venue.
pub struct SwapAsk<'a> {
    pub amount: u64,
    pub asset_out: &'a str,
    pub recipient: &'a str,
    pub refund_to: &'a str,
    pub slippage_bps: u32,
    pub deadline: u64,
}

/// The quote request with every field fixed by the host (S5 step 1). Optional fields are sent
/// explicitly with their defaults, so the echo can be compared field for field.
pub fn quote_request(a: &SwapAsk) -> Value {
    json!({
        "dry": false,
        "swapType": "EXACT_INPUT",
        "slippageTolerance": a.slippage_bps,
        "originAsset": ZEC_ASSET_ID,
        "depositType": "ORIGIN_CHAIN",
        "destinationAsset": a.asset_out,
        "amount": a.amount.to_string(),
        "refundTo": a.refund_to,
        "refundType": "ORIGIN_CHAIN",
        "recipient": a.recipient,
        "recipientType": "DESTINATION_CHAIN",
        "deadline": iso_from_unix(a.deadline),
        "depositMode": "SIMPLE",
        "confidentiality": "public",
        "quoteWaitingTimeMs": 0,
        "insured": false,
        "appFees": [],
    })
}

/// The facts of a quote answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteFacts {
    pub deposit_address: String,
    pub amount_in: u128,
    pub amount_out: u128,
    pub min_amount_out: u128,
    pub refund_fee: u128,
    pub withdraw_fee: u128,
    pub deadline: u64,
    pub signature: String,
    pub correlation_id: String,
}

/// An integer in a decimal string, as 1Click writes amounts.
pub fn int(v: &Value) -> Option<u128> {
    match v {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().ok()
        }
        Value::Number(n) => n.as_u64().map(u128::from),
        _ => None,
    }
}

/// Reads a quote answer and checks it against the request the host sent (S5 step 2): the echo is
/// the request, `amountIn` is the amount, there is no memo, the deposit address is a transparent
/// address of `net` and not the wallet, the minimum does not exceed the quoted output, and the
/// envelope carries a signature, a timestamp and a correlation id. The deadline and the freshness
/// of the address need the clock and the journal: the engine checks them.
pub fn check_quote(net: &Network, sent: &Value, resp: &Value) -> Result<QuoteFacts, String> {
    if resp.get("quoteRequest") != Some(sent) {
        return Err("the echoed quoteRequest is not the request the host sent".into());
    }
    let q = resp.get("quote").ok_or("the answer has no quote")?;
    let field = |k: &str| int(&q[k]).ok_or_else(|| format!("quote.{k} is not an integer"));
    let amount_in = field("amountIn")?;
    if Some(amount_in) != int(&sent["amount"]) {
        return Err(format!(
            "quote.amountIn {amount_in} is not the amount {}",
            sent["amount"]
        ));
    }
    if q.get("depositMemo")
        .is_some_and(|m| !m.is_null() && m.as_str() != Some(""))
    {
        return Err("the quote asks for a deposit memo".into());
    }
    let deposit_address = q["depositAddress"]
        .as_str()
        .ok_or("the quote has no depositAddress")?
        .to_string();
    TAddress::decode(&deposit_address, net).map_err(|e| {
        format!(
            "depositAddress is not a transparent address of {}: {e}",
            net.label
        )
    })?;
    if Some(deposit_address.as_str()) == sent["refundTo"].as_str() {
        return Err("the deposit address is the wallet itself".into());
    }
    let amount_out = field("amountOut")?;
    let min_amount_out = field("minAmountOut")?;
    if min_amount_out > amount_out {
        return Err("quote.minAmountOut exceeds quote.amountOut".into());
    }
    let deadline = q["deadline"]
        .as_str()
        .and_then(unix_from_iso)
        .ok_or("the quote has no readable deadline")?;
    let text = |k: &str| {
        resp[k]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("the answer has no {k}"))
    };
    text("timestamp")?;
    Ok(QuoteFacts {
        deposit_address,
        amount_in,
        amount_out,
        min_amount_out,
        refund_fee: int(&q["refundFee"]).unwrap_or(0),
        withdraw_fee: int(&q["withdrawFee"]).unwrap_or(0),
        deadline,
        signature: text("signature")?,
        correlation_id: text("correlationId")?,
    })
}

/// The agent's own check of the quote the host shows it: the echoed request asks for this swap
/// with the fixed fields, refunds go to the wallet, and the quoted minimum meets the agent's.
/// Returns the facts the agent then checks the transaction against.
pub fn agent_check(
    net: &Network,
    record: &SwapRecord,
    wallet: &str,
    amount: u64,
    asset_out: &str,
    recipient: &str,
    min_out: u128,
) -> Result<QuoteFacts, String> {
    let echo = &record.response["quoteRequest"];
    let expect = [
        ("dry", json!(false)),
        ("swapType", json!("EXACT_INPUT")),
        ("originAsset", json!(ZEC_ASSET_ID)),
        ("depositType", json!("ORIGIN_CHAIN")),
        ("refundType", json!("ORIGIN_CHAIN")),
        ("recipientType", json!("DESTINATION_CHAIN")),
        ("destinationAsset", json!(asset_out)),
        ("recipient", json!(recipient)),
        ("refundTo", json!(wallet)),
        ("amount", json!(amount.to_string())),
    ];
    for (k, v) in expect {
        if echo.get(k) != Some(&v) {
            return Err(format!(
                "the quote's request has {k} = {}, not {v}",
                echo[k]
            ));
        }
    }
    let f = check_quote(net, echo, &record.response)?;
    if f.min_amount_out < min_out {
        return Err(format!(
            "the quoted minimum {} is below the agent's {min_out}",
            f.min_amount_out
        ));
    }
    if f.deposit_address != record.deposit_address {
        return Err("the host's record names another deposit address".into());
    }
    Ok(f)
}

/// A swap venue with the 1Click API.
pub trait Venue: Send + Sync {
    /// The base URL, for the journal.
    fn id(&self) -> String;
    /// `POST /v0/quote`. A non-success answer is an error with the venue's message.
    fn quote(&self, request: &Value) -> Result<Value, String>;
    /// `GET /v0/status?depositAddress=…`.
    fn status(&self, deposit_address: &str) -> Result<Value, String>;
    /// `POST /v0/deposit/submit`.
    fn submit(&self, tx_hash: &str, deposit_address: &str) -> Result<(), String>;
}

/// No venue configured: every call fails.
pub struct NoVenue;

impl Venue for NoVenue {
    fn id(&self) -> String {
        "none".into()
    }
    fn quote(&self, _: &Value) -> Result<Value, String> {
        Err("no venue is configured".into())
    }
    fn status(&self, _: &str) -> Result<Value, String> {
        Err("no venue is configured".into())
    }
    fn submit(&self, _: &str, _: &str) -> Result<(), String> {
        Err("no venue is configured".into())
    }
}

/// Longest wait for a status or a deposit submit: these run under the engine's lock.
const CALL_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest wait for a quote, which the API fetches outside the lock.
const QUOTE_TIMEOUT: Duration = Duration::from_secs(10);

/// The venue over HTTP.
pub struct HttpVenue {
    pub base: String,
}

impl HttpVenue {
    pub fn new(base: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_string(),
        }
    }

    fn agent(timeout: Duration) -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build()
            .into()
    }

    fn read(url: &str, mut resp: ureq::http::Response<ureq::Body>) -> Result<Value, String> {
        let status = resp.status().as_u16();
        let v: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| format!("{url}: unreadable answer: {e}"))?;
        if (200..300).contains(&status) {
            Ok(v)
        } else {
            Err(format!(
                "{url} answered {status}: {}",
                v["message"].as_str().unwrap_or_default()
            ))
        }
    }
}

impl Venue for HttpVenue {
    fn id(&self) -> String {
        self.base.clone()
    }

    fn quote(&self, request: &Value) -> Result<Value, String> {
        let url = format!("{}/v0/quote", self.base);
        let resp = Self::agent(QUOTE_TIMEOUT)
            .post(&url)
            .send_json(request)
            .map_err(|e| format!("{url}: {e}"))?;
        Self::read(&url, resp)
    }

    fn status(&self, deposit_address: &str) -> Result<Value, String> {
        let url = format!("{}/v0/status", self.base);
        let resp = Self::agent(CALL_TIMEOUT)
            .get(&url)
            .query("depositAddress", deposit_address)
            .call()
            .map_err(|e| format!("{url}: {e}"))?;
        Self::read(&url, resp)
    }

    fn submit(&self, tx_hash: &str, deposit_address: &str) -> Result<(), String> {
        let url = format!("{}/v0/deposit/submit", self.base);
        let resp = Self::agent(CALL_TIMEOUT)
            .post(&url)
            .send_json(json!({ "txHash": tx_hash, "depositAddress": deposit_address }))
            .map_err(|e| format!("{url}: {e}"))?;
        Self::read(&url, resp).map(|_| ())
    }
}

/// An independent price source for the owner's floor. It must not be the venue: judging a venue by
/// its own price is circular.
pub trait PriceOracle: Send + Sync {
    fn id(&self) -> String;
    /// Base units of `asset` that one ZEC is worth.
    fn per_zec(&self, asset: &str) -> Option<u128>;
}

/// Fixed prices, for repeatable runs.
pub struct FixedPrices(pub BTreeMap<String, u128>);

impl FixedPrices {
    /// The model's fixture: 1 ZEC = 40 USDC (6 decimals) = 0.25 SOL (9 decimals). The mock venue
    /// quotes from its own table: USDC a little above this, SOL well below it.
    pub fn scenario() -> Self {
        Self(
            [
                ("nep141:usdc-sol".to_string(), 40_000_000),
                ("nep141:sol".to_string(), 250_000_000),
            ]
            .into_iter()
            .collect(),
        )
    }
}

impl PriceOracle for FixedPrices {
    fn id(&self) -> String {
        "fixed-prices-v1".into()
    }

    fn per_zec(&self, asset: &str) -> Option<u128> {
        self.0.get(asset).copied()
    }
}

// ----- ISO 8601 times in UTC -----

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `2026-12-17T19:00:00Z`.
pub fn iso_from_unix(t: u64) -> String {
    let (y, m, d) = civil_from_days((t / 86_400) as i64);
    let s = t % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3_600,
        s / 60 % 60,
        s % 60
    )
}

/// `2026-12-17T19:00:00.123Z`.
pub fn iso_from_unix_millis(ms: u64) -> String {
    let base = iso_from_unix(ms / 1_000);
    format!("{}.{:03}Z", base.trim_end_matches('Z'), ms % 1_000)
}

/// Reads `YYYY-MM-DDTHH:MM:SS[.fff](Z|+00:00)` as Unix seconds.
pub fn unix_from_iso(s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z').or_else(|| s.strip_suffix("+00:00"))?;
    let (date, time) = s.split_once('T')?;
    let time = time.split_once('.').map_or(time, |(t, frac)| {
        if frac.bytes().all(|b| b.is_ascii_digit()) {
            t
        } else {
            ""
        }
    });
    let num = |p: &str, len: usize| -> Option<u32> {
        (p.len() == len && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse().ok())
            .flatten()
    };
    let mut d = date.split('-');
    let (y, mo, da) = (num(d.next()?, 4)?, num(d.next()?, 2)?, num(d.next()?, 2)?);
    let mut t = time.split(':');
    let (h, mi, se) = (num(t.next()?, 2)?, num(t.next()?, 2)?, num(t.next()?, 2)?);
    if d.next().is_some() || t.next().is_some() {
        return None;
    }
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let days = days_from_civil(i64::from(y), mo, da);
    u64::try_from(days * 86_400 + i64::from(h * 3_600 + mi * 60 + se)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_zcash::network::REGTEST;

    #[test]
    fn iso_round_trip() {
        assert_eq!(iso_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_from_iso("2026-12-17T19:00:00Z"), Some(1_797_534_000));
        assert_eq!(iso_from_unix(1_797_534_000), "2026-12-17T19:00:00Z");
        assert_eq!(
            unix_from_iso("2026-12-17T17:55:48.077Z"),
            Some(1_797_530_148)
        );
        assert_eq!(
            iso_from_unix_millis(1_797_530_148_077),
            "2026-12-17T17:55:48.077Z"
        );
        for t in [951_782_400u64, 1_709_164_800, 4_102_444_799] {
            assert_eq!(unix_from_iso(&iso_from_unix(t)), Some(t));
        }
        assert_eq!(unix_from_iso("2026-13-01T00:00:00Z"), None);
        assert_eq!(unix_from_iso("2026-12-17 19:00:00Z"), None);
        assert_eq!(unix_from_iso("2026-12-17T19:00:00"), None);
    }

    #[test]
    fn quote_checks() {
        let wallet = TAddress::P2sh([1; 20]).encode(&REGTEST);
        let deposit = TAddress::P2pkh([2; 20]).encode(&REGTEST);
        let sent = quote_request(&SwapAsk {
            amount: 1_000_000,
            asset_out: "nep141:usdc-sol",
            recipient: "SoL",
            refund_to: &wallet,
            slippage_bps: 100,
            deadline: 1_800_003_600,
        });
        let good = json!({
            "quote": { "depositAddress": deposit, "amountIn": "1000000", "amountOut": "406975",
                "minAmountOut": "402905", "deadline": iso_from_unix(1_800_003_600),
                "refundFee": "20000", "withdrawFee": "2000" },
            "quoteRequest": sent, "signature": "secp256k1:00", "timestamp": "t", "correlationId": "c",
        });
        let f = check_quote(&REGTEST, &sent, &good).unwrap();
        assert_eq!((f.min_amount_out, f.deadline), (402_905, 1_800_003_600));
        let bad = |path: &str, v: Value| {
            let mut r = good.clone();
            *r.pointer_mut(path).unwrap() = v;
            check_quote(&REGTEST, &sent, &r)
        };
        assert!(bad("/quoteRequest/recipient", json!("SoLOther")).is_err());
        assert!(bad("/quote/amountIn", json!("999999")).is_err());
        assert!(bad("/quote/depositAddress", json!(wallet)).is_err());
        assert!(bad("/quote/depositAddress", json!("1nc1nerator")).is_err());
        assert!(bad("/quote/minAmountOut", json!("406976")).is_err());
        assert!(bad("/quote/deadline", json!("soon")).is_err());
        assert!(bad("/signature", json!("")).is_err());
        let mut memo = good.clone();
        memo["quote"]["depositMemo"] = json!("123");
        assert!(check_quote(&REGTEST, &sent, &memo).is_err());
    }
}
