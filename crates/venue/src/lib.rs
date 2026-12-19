//! A mock of the NEAR Intents 1Click API on Zcash Regtest.
//!
//! 1Click has no testnet and this repository forbids mainnet, so the model's swaps run against
//! this mock. It keeps the shapes and field names that spike S5 read from the real API
//! (`POST /v0/quote`, `GET /v0/status`, `POST /v0/deposit/submit`, `GET /v0/tokens`) and is real
//! where Zcash is: each quote gets a fresh single-use P2PKH deposit address whose key the mock
//! holds, the status is read from the node, and a refund is a real Regtest transaction from the
//! deposit key to `refundTo`. Everything off the Zcash ledger is pretend: prices are a fixed table,
//! no solver fills anything, and the output "delivered" on the other chain is a `mock:` hash.
//!
//! The quote's `signature` is `secp256k1:` and a DER ECDSA signature by the venue key over
//! SHA-256(`allowit-zcash-mock-venue-quote-v1` ‖ 0x00 ‖ the JSON of `{correlationId, quote,
//! quoteRequest, timestamp}` with sorted keys). The public key is at `GET /v0/venue-key`. Real
//! 1Click signs with ed25519 under an undocumented key (S5).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, MemoryChain, TxStatus, ZebraRpc},
    keys::{KeyPair, sha256},
    network::Network,
    owner, units,
};
use allowit_zcash_host::swap::{ZEC_ASSET_ID, int, iso_from_unix_millis, unix_from_iso};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Domain of the quote signature.
pub const QUOTE_DOMAIN: &[u8] = b"allowit-zcash-mock-venue-quote-v1";

/// One output asset of the mock's fixed price table.
pub struct Asset {
    pub id: &'static str,
    pub blockchain: &'static str,
    pub symbol: &'static str,
    pub decimals: u32,
    /// Base units of the asset per ZEC, before fees.
    pub per_zec: u128,
    /// The withdraw fee in base units, taken from the output.
    pub withdraw_fee: u128,
}

/// The mock's prices. Separate from the host's independent prices on purpose: USDC is quoted a
/// little above the host's 40, SOL 20 % below the host's 0.25, so a swap to SOL meets the floor.
pub const ASSETS: &[Asset] = &[
    Asset {
        id: "nep141:usdc-sol",
        blockchain: "sol",
        symbol: "USDC",
        decimals: 6,
        per_zec: 41_000_000,
        withdraw_fee: 2_000,
    },
    Asset {
        id: "nep141:sol",
        blockchain: "sol",
        symbol: "SOL",
        decimals: 9,
        per_zec: 200_000_000,
        withdraw_fee: 50_000,
    },
];

/// The venue's fee on every swap, basis points (1Click without an API key: 25).
pub const FEE_BPS: u128 = 25;

/// What the next quote will end in, forced by a test.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Delivered at the quoted output.
    #[default]
    Success,
    /// The deposit less `refundFee` goes back to `refundTo` in a real transaction.
    Refund,
    /// The venue gives up: `FAILED`.
    Fail,
    /// Delivered below `minAmountOut`.
    Short,
}

/// One issued quote with its deposit key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuoteEntry {
    /// Test key of the deposit address: kept so the mock can refund.
    pub deposit_secret_hex: String,
    pub response: Value,
    pub destination_asset: String,
    pub amount_in: u64,
    pub amount_out: u128,
    pub min_amount_out: u128,
    pub refund_to: String,
    pub refund_fee: u64,
    pub deadline: u64,
    pub outcome: Outcome,
    pub created_at: u64,
    #[serde(default)]
    pub submitted_tx: Option<String>,
    /// The final status, once reached.
    #[serde(default)]
    pub final_status: Option<Value>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// The venue's signing key (test key), hex.
    #[serde(default)]
    pub signing_secret_hex: String,
    /// Quotes by deposit address.
    #[serde(default)]
    pub quotes: BTreeMap<String, QuoteEntry>,
    #[serde(default)]
    pub next_outcome: Option<Outcome>,
}

/// The node calls the mock needs.
pub trait Node: Chain {
    /// The txids in the mempool.
    fn mempool_txids(&self) -> allowit_zcash::Result<Vec<String>>;
}

impl Node for ZebraRpc {
    fn mempool_txids(&self) -> allowit_zcash::Result<Vec<String>> {
        let v = self.call("getrawmempool", json!([]))?;
        Ok(v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect())
    }
}

impl Node for MemoryChain {
    fn mempool_txids(&self) -> allowit_zcash::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

pub struct Config {
    pub network: &'static Network,
    /// Confirmations of the deposit before the mock acts on it.
    pub confirmations: u32,
    /// Zatoshi kept from a refund.
    pub refund_fee: u64,
    /// Accept `POST /v0/test/next`.
    pub allow_faults: bool,
}

/// A refusal in 1Click's error shape.
#[derive(Debug)]
pub struct VenueError {
    pub status: u16,
    pub message: String,
}

impl VenueError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn body(&self) -> Value {
        let error = match self.status {
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Internal Server Error",
        };
        json!({ "message": self.message, "error": error, "statusCode": self.status })
    }
}

type VResult<T> = std::result::Result<T, VenueError>;

pub struct Venue<N: Node> {
    pub cfg: Config,
    pub node: N,
    path: Option<PathBuf>,
    pub state: State,
    key: KeyPair,
}

fn bad(m: impl Into<String>) -> VenueError {
    VenueError::new(400, m)
}

fn formatted(v: u128, decimals: u32) -> String {
    let unit = 10u128.pow(decimals);
    let frac = v % unit;
    if frac == 0 {
        return (v / unit).to_string();
    }
    let f = format!("{frac:0width$}", width = decimals as usize);
    format!("{}.{}", v / unit, f.trim_end_matches('0'))
}

impl<N: Node> Venue<N> {
    /// Opens the state under `dir` (or keeps it in memory with `None`) and creates the signing key
    /// on first start.
    pub fn open(cfg: Config, node: N, dir: Option<&Path>) -> anyhow::Result<Self> {
        let (path, mut state) = match dir {
            Some(d) => {
                std::fs::create_dir_all(d)?;
                let p = d.join("venue-state.json");
                let s = if p.exists() {
                    serde_json::from_slice(&std::fs::read(&p)?)
                        .with_context(|| format!("reading {}", p.display()))?
                } else {
                    State::default()
                };
                (Some(p), s)
            }
            None => (None, State::default()),
        };
        let key = if state.signing_secret_hex.is_empty() {
            let k = KeyPair::generate();
            state.signing_secret_hex = k.secret_hex();
            k
        } else {
            KeyPair::from_secret_hex(&state.signing_secret_hex)?
        };
        let v = Self {
            cfg,
            node,
            path,
            state,
            key,
        };
        v.save()?;
        Ok(v)
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&self.state)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    fn persist(&self) -> VResult<()> {
        self.save()
            .map_err(|e| VenueError::new(500, format!("state: {e:#}")))
    }

    pub fn public_key(&self) -> String {
        self.key.public().to_hex()
    }

    /// `GET /v0/tokens`: ZEC and the output assets, with the mock's USD prices.
    pub fn tokens(&self) -> Value {
        let mut list = vec![
            json!({ "assetId": ZEC_ASSET_ID, "decimals": 8, "blockchain": "zec",
            "symbol": "ZEC", "price": 40.0 }),
        ];
        for a in ASSETS {
            let usd = if a.symbol == "USDC" {
                1.0
            } else {
                40.0 * 10f64.powi(a.decimals as i32) / a.per_zec as f64
            };
            list.push(
                json!({ "assetId": a.id, "decimals": a.decimals, "blockchain": a.blockchain,
                "symbol": a.symbol, "price": usd }),
            );
        }
        Value::Array(list)
    }

    /// `POST /v0/quote`, EXACT_INPUT only.
    pub fn quote(&mut self, req: &Value, now_ms: u64) -> VResult<Value> {
        let now = now_ms / 1_000;
        let net = self.cfg.network;
        let r = req
            .as_object()
            .ok_or_else(|| bad("the body is not an object"))?;
        let s = |k: &str| r.get(k).and_then(Value::as_str);
        let dry = r
            .get("dry")
            .and_then(Value::as_bool)
            .ok_or_else(|| bad("dry must be a boolean"))?;
        if s("swapType") != Some("EXACT_INPUT") {
            return Err(bad("swapType: this mock serves EXACT_INPUT only"));
        }
        let slippage = r
            .get("slippageTolerance")
            .and_then(Value::as_u64)
            .filter(|v| *v <= 10_000)
            .ok_or_else(|| bad("slippageTolerance must be basis points from 0 to 10000"))?;
        if s("originAsset") != Some(ZEC_ASSET_ID) {
            return Err(bad(format!(
                "originAsset: this mock takes {ZEC_ASSET_ID} only"
            )));
        }
        for (k, v) in [
            ("depositType", "ORIGIN_CHAIN"),
            ("refundType", "ORIGIN_CHAIN"),
            ("recipientType", "DESTINATION_CHAIN"),
        ] {
            if s(k) != Some(v) {
                return Err(bad(format!("{k} must be {v}")));
            }
        }
        if r.get("depositMode")
            .is_some_and(|m| m.as_str() != Some("SIMPLE"))
        {
            return Err(bad("depositMode must be SIMPLE for zec"));
        }
        if r.contains_key("customRecipientMsg") {
            return Err(bad("customRecipientMsg is not supported"));
        }
        if r.get("appFees")
            .is_some_and(|a| a.as_array().is_none_or(|a| !a.is_empty()))
        {
            return Err(bad("appFees are not supported by this mock"));
        }
        let asset = ASSETS
            .iter()
            .find(|a| Some(a.id) == s("destinationAsset"))
            .ok_or_else(|| bad("destinationAsset is not supported"))?;
        let amount_in = r
            .get("amount")
            .filter(|v| v.is_string())
            .and_then(int)
            .and_then(|v| u64::try_from(v).ok())
            .filter(|v| (1..=units::MAX_MONEY).contains(v))
            .ok_or_else(|| bad("amount must be a positive integer string of zatoshi"))?;
        let refund_to = s("refundTo").unwrap_or_default();
        if TAddress::decode(refund_to, net).is_err() {
            return Err(bad("refundTo is not valid"));
        }
        if s("recipient").is_none_or(|x| x.trim().is_empty()) {
            return Err(bad("recipient is not valid"));
        }
        let deadline = s("deadline")
            .and_then(unix_from_iso)
            .filter(|d| *d > now + 60)
            .ok_or_else(|| bad("deadline must be an ISO time in the future"))?;

        let gross = u128::from(amount_in) * asset.per_zec / u128::from(units::ZATOSHI_PER_ZEC);
        let amount_out = (gross * (10_000 - FEE_BPS) / 10_000)
            .checked_sub(asset.withdraw_fee)
            .filter(|v| *v > 0)
            .ok_or_else(|| bad("Amount is too low for bridge, try at least 0.001 ZEC"))?;
        let min_amount_out = amount_out * (10_000 - u128::from(slippage)) / 10_000;
        let mut quote = json!({
            "amountIn": amount_in.to_string(),
            "amountInFormatted": units::format_zec(amount_in),
            "minAmountIn": amount_in.to_string(),
            "amountOut": amount_out.to_string(),
            "amountOutFormatted": formatted(amount_out, asset.decimals),
            "minAmountOut": min_amount_out.to_string(),
            "timeEstimate": u64::from(self.cfg.confirmations) * u64::from(net.block_seconds) + 30,
            "refundFee": self.cfg.refund_fee.to_string(),
            "withdrawFee": asset.withdraw_fee.to_string(),
        });
        let deposit_key = KeyPair::generate();
        let deposit = TAddress::P2pkh(deposit_key.public().hash160()).encode(net);
        if !dry {
            quote["depositAddress"] = json!(deposit);
            quote["deadline"] = json!(s("deadline"));
            quote["timeWhenInactive"] = json!(s("deadline"));
        }
        let timestamp = iso_from_unix_millis(now_ms);
        let rnd = hex::encode(rand::random::<[u8; 16]>());
        let correlation_id = format!(
            "{}-{}-{}-{}-{}",
            &rnd[..8],
            &rnd[8..12],
            &rnd[12..16],
            &rnd[16..20],
            &rnd[20..]
        );
        let signed = json!({ "quote": quote, "quoteRequest": req, "timestamp": timestamp,
            "correlationId": correlation_id });
        let mut bytes = QUOTE_DOMAIN.to_vec();
        bytes.push(0);
        bytes.extend_from_slice(&serde_json::to_vec(&signed).expect("json"));
        let sig = self.key.sign(&sha256(&bytes));
        let mut response = signed;
        response["signature"] = json!(format!("secp256k1:{}", hex::encode(sig.serialize_der())));
        if !dry {
            let outcome = self.state.next_outcome.take().unwrap_or_default();
            self.state.quotes.insert(
                deposit.clone(),
                QuoteEntry {
                    deposit_secret_hex: deposit_key.secret_hex(),
                    response: response.clone(),
                    destination_asset: asset.id.to_string(),
                    amount_in,
                    amount_out,
                    min_amount_out,
                    refund_to: refund_to.to_string(),
                    refund_fee: self.cfg.refund_fee,
                    deadline,
                    outcome,
                    created_at: now,
                    submitted_tx: None,
                    final_status: None,
                },
            );
            self.persist()?;
            tracing::info!(deposit = %deposit, amount_in, amount_out = %amount_out,
                min_amount_out = %min_amount_out, ?outcome, "quote issued");
        }
        Ok(response)
    }

    /// `POST /v0/deposit/submit`.
    pub fn submit(&mut self, body: &Value) -> VResult<Value> {
        let tx = body["txHash"]
            .as_str()
            .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| bad("txHash is not valid"))?;
        let deposit = body["depositAddress"].as_str().unwrap_or_default();
        let e =
            self.state.quotes.get_mut(deposit).ok_or_else(|| {
                VenueError::new(404, format!("Deposit address {deposit} not found"))
            })?;
        e.submitted_tx = Some(tx.to_lowercase());
        self.persist()?;
        self.status(deposit, 0)
    }

    /// `POST /v0/test/next`: forces the outcome of the next quote.
    pub fn force_next(&mut self, body: &Value) -> VResult<Value> {
        if !self.cfg.allow_faults {
            return Err(VenueError::new(403, "start the venue with --allow-faults"));
        }
        let o: Outcome = serde_json::from_value(body["outcome"].clone())
            .map_err(|_| bad("outcome is success, refund, fail or short"))?;
        self.state.next_outcome = Some(o);
        self.persist()?;
        Ok(json!({ "next_outcome": o }))
    }

    /// Whether some mempool transaction pays the deposit address.
    fn seen_in_mempool(&self, e: &QuoteEntry, spk: &[u8]) -> bool {
        if let Some(t) = &e.submitted_tx
            && self.node.tx_status(t).ok() == Some(TxStatus::Mempool)
        {
            return true;
        }
        self.node
            .mempool_txids()
            .unwrap_or_default()
            .iter()
            .filter_map(|t| self.node.get_tx(t).ok().flatten())
            .any(|tx| tx.outputs.iter().any(|o| o.script_pubkey == spk))
    }

    /// `GET /v0/status?depositAddress=…`. Reads the deposit from the node; after the configured
    /// confirmations it settles the quote's outcome once and keeps that final status.
    pub fn status(&mut self, deposit: &str, now_ms: u64) -> VResult<Value> {
        let net = self.cfg.network;
        let e =
            self.state.quotes.get(deposit).cloned().ok_or_else(|| {
                VenueError::new(404, format!("Deposit address {deposit} not found"))
            })?;
        if let Some(f) = &e.final_status {
            return Ok(f.clone());
        }
        let node_err = |x: allowit_zcash::Error| VenueError::new(503, format!("node: {x}"));
        let spk = TAddress::decode(deposit, net)
            .map_err(|x| VenueError::new(500, x.to_string()))?
            .script_pubkey();
        let utxos = self.node.utxos(deposit).map_err(node_err)?;
        let tip = self.node.tip_height().map_err(node_err)?;
        let deposited: u64 = utxos.iter().map(|u| u.coin.value).sum();
        let origin: Vec<String> = utxos.iter().map(|u| u.outpoint.txid_display()).collect();
        let mut details = json!({
            "amountIn": e.amount_in.to_string(),
            "amountInFormatted": units::format_zec(e.amount_in),
            "depositedAmount": deposited.to_string(),
            "originChainTxHashes": origin,
            "destinationChainTxHashes": [],
            "intentHashes": [],
            "nearTxHashes": [],
        });
        let answer = |status: &str, details: Value| {
            json!({ "status": status, "updatedAt": iso_from_unix_millis(now_ms),
                "swapDetails": details, "quoteResponse": e.response })
        };
        if deposited == 0 {
            let st = if self.seen_in_mempool(&e, &spk) {
                "KNOWN_DEPOSIT_TX"
            } else {
                "PENDING_DEPOSIT"
            };
            return Ok(answer(st, details));
        }
        if deposited < e.amount_in {
            return Ok(answer("INCOMPLETE_DEPOSIT", details));
        }
        let newest = utxos.iter().map(|u| u.height).max().unwrap_or(tip);
        if tip + 1 < newest + self.cfg.confirmations {
            return Ok(answer("PROCESSING", details));
        }
        let mock_hash = || {
            let h = sha256(format!("{deposit}|{}", origin.join(",")).as_bytes());
            format!("mock:{}", hex::encode(&h[..16]))
        };
        let (status, extra) = match e.outcome {
            Outcome::Success => (
                "SUCCESS",
                json!({ "amountOut": e.amount_out.to_string(),
                    "destinationChainTxHashes": [mock_hash()] }),
            ),
            Outcome::Short => (
                "SUCCESS",
                json!({ "amountOut": (e.min_amount_out * 95 / 100).to_string(),
                    "destinationChainTxHashes": [mock_hash()] }),
            ),
            Outcome::Fail => ("FAILED", json!({ "refundReason": "FORCED_BY_TEST" })),
            Outcome::Refund => {
                let key = KeyPair::from_secret_hex(&e.deposit_secret_hex)
                    .map_err(|x| VenueError::new(500, x.to_string()))?;
                let refunded = deposited.saturating_sub(e.refund_fee);
                let tx = owner::pay_from_p2pkh(net, &key, &utxos, &e.refund_to, refunded, tip)
                    .map_err(|x| VenueError::new(500, format!("refund: {x}")))?;
                let txid = self.node.send_raw(&tx.tx.to_hex()).map_err(node_err)?;
                tracing::info!(deposit, refunded, txid = %txid, "refunded");
                (
                    "REFUNDED",
                    json!({ "refundedAmount": refunded.to_string(),
                        "refundedAmountFormatted": units::format_zec(refunded),
                        "refundReason": "FORCED_BY_TEST", "refundTxHashes": [txid] }),
                )
            }
        };
        for (k, v) in extra.as_object().expect("object") {
            details[k] = v.clone();
        }
        let f = answer(status, details);
        if let Some(q) = self.state.quotes.get_mut(deposit) {
            q.final_status = Some(f.clone());
        }
        self.persist()?;
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_zcash::network::REGTEST;
    use allowit_zcash_host::swap::{SwapAsk, check_quote, quote_request};

    const NOW: u64 = 1_800_000_000;

    fn venue(faults: bool) -> Venue<MemoryChain> {
        Venue::open(
            Config {
                network: &REGTEST,
                confirmations: 2,
                refund_fee: 20_000,
                allow_faults: faults,
            },
            MemoryChain::new(200),
            None,
        )
        .unwrap()
    }

    fn ask(wallet: &str, asset: &str) -> Value {
        quote_request(&SwapAsk {
            amount: 1_000_000,
            asset_out: asset,
            recipient: "SoLMine",
            refund_to: wallet,
            slippage_bps: 100,
            deadline: NOW + 3_600,
        })
    }

    #[test]
    fn quotes_follow_the_fixture_and_pass_the_hosts_checks() {
        let mut v = venue(false);
        let wallet = TAddress::P2sh([5; 20]).encode(&REGTEST);
        let sent = ask(&wallet, "nep141:usdc-sol");
        let resp = v.quote(&sent, NOW * 1_000).unwrap();
        let f = check_quote(&REGTEST, &sent, &resp).unwrap();
        assert_eq!(
            (f.amount_in, f.amount_out, f.min_amount_out),
            (1_000_000, 406_975, 402_905)
        );
        assert!(
            resp["signature"]
                .as_str()
                .unwrap()
                .starts_with("secp256k1:")
        );
        let again = v.quote(&sent, NOW * 1_000).unwrap();
        assert_ne!(
            again["quote"]["depositAddress"], resp["quote"]["depositAddress"],
            "a fresh address per quote"
        );
        let mut wrong = sent.clone();
        wrong["refundTo"] = json!("1nc1nerator11111111111111111111111111111111");
        assert_eq!(
            v.quote(&wrong, NOW * 1_000).unwrap_err().message,
            "refundTo is not valid"
        );
        let mut exact_out = sent.clone();
        exact_out["swapType"] = json!("EXACT_OUTPUT");
        assert!(v.quote(&exact_out, NOW * 1_000).is_err());
        let mut dry = sent;
        dry["dry"] = json!(true);
        assert!(v.quote(&dry, NOW * 1_000).unwrap()["quote"]["depositAddress"].is_null());
        assert!(
            v.force_next(&json!({ "outcome": "refund" })).is_err(),
            "faults off"
        );
    }

    #[test]
    fn status_runs_from_pending_to_success_or_refund() {
        let mut v = venue(true);
        let wallet = TAddress::P2sh([5; 20]).encode(&REGTEST);
        let sent = ask(&wallet, "nep141:usdc-sol");
        let d1 = v.quote(&sent, NOW * 1_000).unwrap()["quote"]["depositAddress"]
            .as_str()
            .unwrap()
            .to_string();
        v.force_next(&json!({ "outcome": "refund" })).unwrap();
        let d2 = v.quote(&sent, NOW * 1_000).unwrap()["quote"]["depositAddress"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(v.status(&d1, 0).unwrap()["status"], "PENDING_DEPOSIT");
        assert_eq!(v.status("tmNope", 0).unwrap_err().status, 404);
        for d in [&d1, &d2] {
            v.node
                .credit(&TAddress::decode(d, &REGTEST).unwrap(), 1_000_000);
        }
        assert_eq!(v.status(&d1, 0).unwrap()["status"], "PROCESSING");
        v.node.generate(1).unwrap();
        let s = v.status(&d1, 0).unwrap();
        assert_eq!(s["status"], "SUCCESS");
        assert_eq!(s["swapDetails"]["amountOut"], "406975");
        let r = v.status(&d2, 0).unwrap();
        assert_eq!(r["status"], "REFUNDED");
        assert_eq!(r["swapDetails"]["refundedAmount"], "980000");
        v.node.generate(1).unwrap();
        let paid: u64 = v
            .node
            .utxos(&wallet)
            .unwrap()
            .iter()
            .map(|u| u.coin.value)
            .sum();
        assert_eq!(
            paid, 980_000,
            "the refund is a real transaction to refundTo"
        );
        assert_eq!(v.status(&d2, 0).unwrap(), r, "the final status is kept");
    }
}
