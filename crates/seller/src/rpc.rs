//! Node access (Zebra JSON-RPC 1.0 over HTTP) and parsing of verbose `getrawtransaction` results.

use std::future::Future;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use serde_json::{Value, json};

/// Zatoshi per ZEC.
pub const ZAT_PER_ZEC: i64 = 100_000_000;

/// The two node calls the seller needs. Tests use a fake.
pub trait NodeRpc: Send + Sync + 'static {
    /// Verbose `getrawtransaction [txid, 1]`. `Ok(None)` when the node does not know the transaction.
    fn get_raw_transaction_verbose(
        &self,
        txid: &str,
    ) -> impl Future<Output = anyhow::Result<Option<Value>>> + Send;

    /// `getblockcount []`: the tip height.
    fn get_block_count(&self) -> impl Future<Output = anyhow::Result<u64>> + Send;
}

/// JSON-RPC client for a Zebra node (no authentication).
#[derive(Clone)]
pub struct HttpRpc {
    url: String,
    client: reqwest::Client,
}

/// RPC error code for an unknown transaction (zcashd `RPC_INVALID_ADDRESS_OR_KEY`, also used by Zebra).
const RPC_NOT_FOUND: i64 = -5;

impl HttpRpc {
    pub fn new(url: impl Into<String>) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            url: url.into(),
            client,
        })
    }

    /// Calls `method`; returns `Ok(Err((code, message)))` for an RPC-level error.
    async fn call(
        &self,
        method: &str,
        params: Value,
    ) -> anyhow::Result<Result<Value, (i64, String)>> {
        let body =
            json!({"jsonrpc": "1.0", "id": "azc-seller", "method": method, "params": params});
        let resp = self
            .client
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("RPC {method} to {}", self.url))?;
        let status = resp.status();
        let text = resp.text().await.context("reading RPC response")?;
        let v: Value = serde_json::from_str(&text)
            .with_context(|| format!("RPC {method}: HTTP {status}, non-JSON body: {text}"))?;
        match v.get("error") {
            Some(e) if !e.is_null() => {
                let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
                let msg = e
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                Ok(Err((code, msg)))
            }
            _ => Ok(Ok(v.get("result").cloned().unwrap_or(Value::Null))),
        }
    }
}

impl NodeRpc for HttpRpc {
    async fn get_raw_transaction_verbose(&self, txid: &str) -> anyhow::Result<Option<Value>> {
        match self.call("getrawtransaction", json!([txid, 1])).await? {
            Ok(Value::Null) => Ok(None),
            Ok(v) => Ok(Some(v)),
            Err((code, msg)) if is_not_found(code, &msg) => Ok(None),
            Err((code, msg)) => Err(anyhow!("getrawtransaction error {code}: {msg}")),
        }
    }

    async fn get_block_count(&self) -> anyhow::Result<u64> {
        match self.call("getblockcount", json!([])).await? {
            Ok(v) => v
                .as_u64()
                .ok_or_else(|| anyhow!("getblockcount returned {v}")),
            Err((code, msg)) => Err(anyhow!("getblockcount error {code}: {msg}")),
        }
    }
}

fn is_not_found(code: i64, msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    code == RPC_NOT_FOUND
        || (code != RPC_METHOD_NOT_FOUND && (m.contains("no such") || m.contains("not found")))
}

/// JSON-RPC "method not found": a node problem, not a missing transaction.
const RPC_METHOD_NOT_FOUND: i64 = -32601;

/// One transparent output of a transaction, as far as the seller cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub n: Option<u64>,
    pub value_zat: i64,
    /// `scriptPubKey.hex`, lowercase, when present.
    pub script_hex: Option<String>,
    /// `scriptPubKey.addresses` (or a single `scriptPubKey.address`).
    pub addresses: Vec<String>,
}

/// The parts of a verbose transaction the seller uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInfo {
    pub txid: Option<String>,
    /// Block height when mined; `None` in the mempool (Zebra omits it; -1 is treated as absent).
    pub height: Option<u64>,
    /// `confirmations` when the node reports it (negative values become 0).
    pub confirmations: Option<u64>,
    pub outputs: Vec<TxOut>,
}

impl TxInfo {
    /// Confirmations: the reported field, else from `height` and the tip, else 0 (mempool).
    pub fn confirmations_at(&self, tip: Option<u64>) -> u64 {
        if let Some(c) = self.confirmations {
            return c;
        }
        match (self.height, tip) {
            (Some(h), Some(t)) if t >= h => t - h + 1,
            _ => 0,
        }
    }

    /// Whether some output's script hex equals `script` exactly.
    pub fn has_script(&self, script: &[u8]) -> bool {
        let expected = hex::encode(script);
        self.outputs
            .iter()
            .any(|o| o.script_hex.as_deref() == Some(expected.as_str()))
    }

    /// Sum of the outputs that pay exactly the P2PKH script `expected_script` (addressed `addr`).
    ///
    /// An output counts when its script hex equals the expected script. When the node gives no script hex,
    /// it counts when its address list is exactly `[addr]`.
    pub fn paid_to(&self, addr: &str, expected_script: &[u8]) -> i64 {
        let expected_hex = hex::encode(expected_script);
        self.outputs
            .iter()
            .filter(|o| match &o.script_hex {
                Some(h) => *h == expected_hex,
                None => o.addresses.len() == 1 && o.addresses[0] == addr,
            })
            .map(|o| o.value_zat)
            .sum()
    }
}

/// Parses a verbose `getrawtransaction` result defensively.
pub fn parse_verbose_tx(v: &Value) -> anyhow::Result<TxInfo> {
    let obj = v.as_object().context("transaction is not a JSON object")?;
    let txid = obj.get("txid").and_then(Value::as_str).map(str::to_string);
    let height = obj
        .get("height")
        .and_then(Value::as_i64)
        .and_then(|h| u64::try_from(h).ok());
    let confirmations = obj
        .get("confirmations")
        .and_then(Value::as_i64)
        .map(|c| u64::try_from(c).unwrap_or(0));
    let vout = match obj.get("vout") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a.clone(),
        Some(other) => bail!("vout is not an array: {other}"),
    };
    let mut outputs = Vec::with_capacity(vout.len());
    for (i, o) in vout.iter().enumerate() {
        outputs.push(parse_output(o).with_context(|| format!("vout[{i}]"))?);
    }
    Ok(TxInfo {
        txid,
        height,
        confirmations,
        outputs,
    })
}

fn parse_output(o: &Value) -> anyhow::Result<TxOut> {
    let value_zat = match o.get("valueZat").filter(|v| !v.is_null()) {
        Some(v) => v
            .as_i64()
            .with_context(|| format!("valueZat is not an integer: {v}"))?,
        None => match o.get("value") {
            Some(v) => zec_value_to_zat(v)?,
            None => bail!("output has neither valueZat nor value"),
        },
    };
    if value_zat < 0 {
        bail!("negative output value {value_zat}");
    }
    let spk = o.get("scriptPubKey");
    let script_hex = spk
        .and_then(|s| s.get("hex"))
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let mut addresses: Vec<String> = spk
        .and_then(|s| s.get("addresses"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if addresses.is_empty()
        && let Some(a) = spk.and_then(|s| s.get("address")).and_then(Value::as_str)
    {
        addresses.push(a.to_string());
    }
    Ok(TxOut {
        n: o.get("n").and_then(Value::as_u64),
        value_zat,
        script_hex,
        addresses,
    })
}

/// Converts a ZEC amount given as a JSON number or decimal string into zatoshi.
pub fn zec_value_to_zat(v: &Value) -> anyhow::Result<i64> {
    match v {
        Value::String(s) => parse_zec_decimal(s),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return i
                    .checked_mul(ZAT_PER_ZEC)
                    .context("ZEC amount overflows zatoshi");
            }
            let f = n.as_f64().context("ZEC amount is not a number")?;
            if !f.is_finite() || f < 0.0 || f > 21_000_000.0 {
                bail!("ZEC amount out of range: {f}");
            }
            // Exact for any decimal with at most 8 places below 2^53 zatoshi.
            Ok((f * ZAT_PER_ZEC as f64).round() as i64)
        }
        other => bail!("ZEC amount is not a number: {other}"),
    }
}

/// Parses a plain decimal ZEC string ("0.0025") exactly.
pub fn parse_zec_decimal(s: &str) -> anyhow::Result<i64> {
    let s = s.trim();
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if int.is_empty() && frac.is_empty()
        || !int.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
        || frac.len() > 8
    {
        bail!("invalid ZEC decimal {s:?}");
    }
    let int: i64 = if int.is_empty() { 0 } else { int.parse()? };
    let mut frac_padded = frac.to_string();
    while frac_padded.len() < 8 {
        frac_padded.push('0');
    }
    let frac: i64 = frac_padded.parse()?;
    int.checked_mul(ZAT_PER_ZEC)
        .and_then(|v| v.checked_add(frac))
        .context("ZEC amount overflows zatoshi")
}

/// Formats zatoshi as decimal ZEC without trailing zeros ("0.001", "1", "12.5").
pub fn format_zat_as_zec(zat: u64) -> String {
    let int = zat / ZAT_PER_ZEC as u64;
    let frac = zat % ZAT_PER_ZEC as u64;
    if frac == 0 {
        return int.to_string();
    }
    let frac = format!("{frac:08}");
    format!("{int}.{}", frac.trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zec_formatting() {
        assert_eq!(format_zat_as_zec(100_000), "0.001");
        assert_eq!(format_zat_as_zec(250_000), "0.0025");
        assert_eq!(format_zat_as_zec(50_000), "0.0005");
        assert_eq!(format_zat_as_zec(100_000_000), "1");
        assert_eq!(format_zat_as_zec(1_250_000_000), "12.5");
        assert_eq!(format_zat_as_zec(1), "0.00000001");
        assert_eq!(format_zat_as_zec(0), "0");
    }

    #[test]
    fn zec_parsing() {
        assert_eq!(parse_zec_decimal("0.0025").unwrap(), 250_000);
        assert_eq!(parse_zec_decimal("1").unwrap(), 100_000_000);
        assert_eq!(parse_zec_decimal(".5").unwrap(), 50_000_000);
        assert!(parse_zec_decimal("0.000000001").is_err());
        assert!(parse_zec_decimal("-1").is_err());
        assert!(parse_zec_decimal("").is_err());
        assert_eq!(zec_value_to_zat(&json!(0.001)).unwrap(), 100_000);
        assert_eq!(zec_value_to_zat(&json!(0.0025)).unwrap(), 250_000);
        assert_eq!(
            zec_value_to_zat(&json!(12.34567891)).unwrap(),
            1_234_567_891
        );
        assert_eq!(zec_value_to_zat(&json!(3)).unwrap(), 300_000_000);
        assert_eq!(zec_value_to_zat(&json!("0.1")).unwrap(), 10_000_000);
        assert!(zec_value_to_zat(&json!(-0.1)).is_err());
    }

    #[test]
    fn output_without_value_zat_uses_value() {
        let tx = parse_verbose_tx(&json!({
            "vout": [{"value": 0.0005, "n": 0, "scriptPubKey": {"address": "tmX"}}]
        }))
        .unwrap();
        assert_eq!(tx.outputs[0].value_zat, 50_000);
        assert_eq!(tx.outputs[0].addresses, vec!["tmX".to_string()]);
        assert_eq!(tx.outputs[0].script_hex, None);
        assert_eq!(tx.paid_to("tmX", &[1, 2, 3]), 50_000);
        assert_eq!(tx.confirmations_at(Some(10)), 0);
    }

    #[test]
    fn confirmations_rules() {
        let mut tx =
            parse_verbose_tx(&json!({"height": -1, "confirmations": 0, "vout": []})).unwrap();
        assert_eq!(tx.height, None);
        assert_eq!(tx.confirmations_at(Some(100)), 0);
        tx.confirmations = None;
        tx.height = Some(98);
        assert_eq!(tx.confirmations_at(Some(100)), 3);
        assert_eq!(tx.confirmations_at(None), 0);
        let tx = parse_verbose_tx(&json!({"confirmations": -1})).unwrap();
        assert_eq!(tx.confirmations, Some(0));
    }

    #[test]
    fn malformed_outputs_are_errors() {
        assert!(parse_verbose_tx(&json!([1, 2])).is_err());
        assert!(parse_verbose_tx(&json!({"vout": {}})).is_err());
        assert!(parse_verbose_tx(&json!({"vout": [{"n": 0}]})).is_err());
        assert!(parse_verbose_tx(&json!({"vout": [{"valueZat": "x"}]})).is_err());
        assert!(parse_verbose_tx(&json!({"vout": [{"valueZat": -5}]})).is_err());
    }

    #[test]
    fn not_found_detection() {
        assert!(is_not_found(-5, "anything"));
        assert!(is_not_found(0, "No such mempool or main chain transaction"));
        assert!(!is_not_found(-32601, "Method not found"));
        assert!(!is_not_found(-1, "connection reset"));
    }
}
