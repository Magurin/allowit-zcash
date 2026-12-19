//! Reads and writes of the ledger: the Zebra JSON-RPC client and an in-memory ledger for tests.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Error, Result,
    address::TAddress,
    network::Network,
    tx::{Coin, OutPoint, Transaction, txid_to_display},
};

/// An unspent output of an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub coin: Coin,
    pub height: u32,
}

/// Where a transaction stands on the ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TxStatus {
    /// The node does not know the transaction.
    NotFound,
    /// In the mempool, not mined.
    Mempool,
    /// Mined at `height` with `confirmations` blocks on the best chain.
    Mined { height: u32, confirmations: u32 },
}

/// The ledger operations the rail needs. Every method is synchronous.
pub trait Chain: Send + Sync {
    fn tip_height(&self) -> Result<u32>;
    /// Confirmed unspent outputs of `address`.
    fn utxos(&self, address: &str) -> Result<Vec<Utxo>>;
    /// Submits a signed transaction. Returns the txid as displayed.
    fn send_raw(&self, tx_hex: &str) -> Result<String>;
    fn tx_status(&self, txid: &str) -> Result<TxStatus>;
    /// The transaction with this id, if the node knows it.
    fn get_tx(&self, txid: &str) -> Result<Option<Transaction>>;
    /// Whether an output is unspent in the best chain, mempool spends included.
    fn is_unspent(&self, outpoint: &OutPoint) -> Result<bool>;
    /// Whether an output is unspent in the best chain, ignoring the mempool. A spend that is only
    /// in the mempool can still vanish, so it proves nothing about a conflict.
    fn is_unspent_on_chain(&self, outpoint: &OutPoint) -> Result<bool>;
    /// Mines `n` blocks (Regtest only). Returns the new tip height.
    fn generate(&self, n: u32) -> Result<u32>;
    /// The consensus branch id of the node's next block (`getblockchaininfo` →
    /// `consensus.nextblock`). Read on networks whose branch is not fixed.
    fn next_branch_id(&self) -> Result<u32> {
        Err(Error::Rpc(
            "this ledger does not report its consensus branch".into(),
        ))
    }
    /// The height and the header time (Unix seconds) of the node's best block. Read on networks
    /// whose blocks have real times, to refuse a node that is not synced.
    fn tip_time(&self) -> Result<(u32, u64)> {
        Err(Error::Rpc(
            "this ledger does not report its tip time".into(),
        ))
    }
    /// The transaction with this id as the node describes it (`getrawtransaction` verbose 1:
    /// `vin`, `vout`, `orchard`, `height`, `confirmations`, ...), if the node knows it. Read only
    /// to show what the chain makes public.
    fn tx_verbose(&self, _txid: &str) -> Result<Option<Value>> {
        Err(Error::Rpc(
            "this ledger does not describe transactions".into(),
        ))
    }
}

/// JSON-RPC client of a Zebra node.
pub struct ZebraRpc {
    url: String,
    agent: ureq::Agent,
}

impl ZebraRpc {
    pub fn new(url: impl Into<String>) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(30)))
            .http_status_as_error(false)
            .build();
        Self {
            url: url.into(),
            agent: config.into(),
        }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc": "1.0", "id": "allowit", "method": method, "params": params});
        let mut resp = self
            .agent
            .post(&self.url)
            .send_json(&body)
            .map_err(|e| Error::Rpc(format!("{method}: {e}")))?;
        let v: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| Error::Rpc(format!("{method}: unreadable response: {e}")))?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            return Err(Error::Rpc(format!("{method}: {err}")));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    /// The CAIP-2 id of the node's chain: `bip122:` and the first 32 hex digits of the hash of
    /// block 0.
    pub fn chain_id(&self) -> Result<String> {
        let v = self.call("getblockhash", json!([0]))?;
        let h = v
            .as_str()
            .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| Error::Rpc(format!("getblockhash 0: {v}")))?;
        Ok(format!("bip122:{}", &h[..32]))
    }

    /// Refuses a node whose genesis block is not the one of `net`.
    pub fn check_network(&self, net: &Network) -> Result<()> {
        let id = self.chain_id()?;
        if id != net.id {
            return Err(Error::WrongNetwork(format!(
                "the node at {} serves {id}, not {} ({})",
                self.url, net.label, net.id
            )));
        }
        Ok(())
    }

    fn rpc_error_code(e: &Error) -> Option<i64> {
        // Messages look like `method: {"code":-5,"message":"..."}`.
        let Error::Rpc(m) = e else { return None };
        let start = m.find('{')?;
        let v: Value = serde_json::from_str(&m[start..]).ok()?;
        v.get("code")?.as_i64()
    }
}

/// Whether the node says it does not know the transaction. Only code -5 counts: this answer drives
/// lapse decisions, so an unrelated error (a missing method, a bad parameter) must stay an error.
fn not_found(e: &Error) -> bool {
    ZebraRpc::rpc_error_code(e) == Some(-5)
}

impl Chain for ZebraRpc {
    fn tip_height(&self) -> Result<u32> {
        let v = self.call("getblockcount", json!([]))?;
        v.as_u64()
            .map(|h| h as u32)
            .ok_or_else(|| Error::Rpc(format!("getblockcount: {v}")))
    }

    fn utxos(&self, address: &str) -> Result<Vec<Utxo>> {
        let v = self.call("getaddressutxos", json!([{ "addresses": [address] }]))?;
        let list = v
            .as_array()
            .ok_or_else(|| Error::Rpc(format!("getaddressutxos: {v}")))?;
        let mut out = Vec::new();
        for u in list {
            let txid = u["txid"]
                .as_str()
                .ok_or_else(|| Error::Rpc("utxo txid".into()))?;
            let index = u["outputIndex"]
                .as_u64()
                .ok_or_else(|| Error::Rpc("utxo outputIndex".into()))?;
            let value = u["satoshis"]
                .as_u64()
                .ok_or_else(|| Error::Rpc("utxo satoshis".into()))?;
            let script = u["script"]
                .as_str()
                .ok_or_else(|| Error::Rpc("utxo script".into()))?;
            let height = u["height"].as_u64().unwrap_or(0) as u32;
            out.push(Utxo {
                outpoint: OutPoint::from_display(txid, index as u32)?,
                coin: Coin {
                    value,
                    script_pubkey: hex::decode(script)
                        .map_err(|e| Error::Rpc(format!("utxo script: {e}")))?,
                },
                height,
            });
        }
        out.sort_by_key(|u| (u.height, u.outpoint));
        Ok(out)
    }

    fn send_raw(&self, tx_hex: &str) -> Result<String> {
        let v = self.call("sendrawtransaction", json!([tx_hex]))?;
        v.as_str()
            .map(str::to_string)
            .ok_or_else(|| Error::Rpc(format!("sendrawtransaction: {v}")))
    }

    fn tx_status(&self, txid: &str) -> Result<TxStatus> {
        match self.call("getrawtransaction", json!([txid, 1])) {
            Ok(v) => {
                let height = v.get("height").and_then(Value::as_i64).unwrap_or(-1);
                let conf = v.get("confirmations").and_then(Value::as_i64).unwrap_or(0);
                if height >= 0 && conf > 0 {
                    Ok(TxStatus::Mined {
                        height: height as u32,
                        confirmations: conf as u32,
                    })
                } else {
                    Ok(TxStatus::Mempool)
                }
            }
            Err(e) if not_found(&e) => Ok(TxStatus::NotFound),
            Err(e) => Err(e),
        }
    }

    fn get_tx(&self, txid: &str) -> Result<Option<Transaction>> {
        match self.call("getrawtransaction", json!([txid, 0])) {
            Ok(v) => {
                let hex = v
                    .as_str()
                    .ok_or_else(|| Error::Rpc(format!("getrawtransaction: {v}")))?;
                Transaction::from_hex(hex).map(Some)
            }
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn tx_verbose(&self, txid: &str) -> Result<Option<Value>> {
        match self.call("getrawtransaction", json!([txid, 1])) {
            Ok(Value::Null) => Ok(None),
            Ok(v) => Ok(Some(v)),
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn is_unspent(&self, outpoint: &OutPoint) -> Result<bool> {
        let v = self.call(
            "gettxout",
            json!([outpoint.txid_display(), outpoint.index, true]),
        )?;
        Ok(!v.is_null())
    }

    fn is_unspent_on_chain(&self, outpoint: &OutPoint) -> Result<bool> {
        let v = self.call(
            "gettxout",
            json!([outpoint.txid_display(), outpoint.index, false]),
        )?;
        Ok(!v.is_null())
    }

    fn generate(&self, n: u32) -> Result<u32> {
        self.call("generate", json!([n]))?;
        self.tip_height()
    }

    fn tip_time(&self) -> Result<(u32, u64)> {
        let hash = self.call("getbestblockhash", json!([]))?;
        let hash = hash
            .as_str()
            .ok_or_else(|| Error::Rpc(format!("getbestblockhash: {hash}")))?;
        let h = self.call("getblockheader", json!([hash, true]))?;
        match (h["height"].as_u64(), h["time"].as_u64()) {
            (Some(height), Some(time)) => Ok((height as u32, time)),
            _ => Err(Error::Rpc(format!(
                "getblockheader {hash}: no height or time"
            ))),
        }
    }

    fn next_branch_id(&self) -> Result<u32> {
        let v = self.call("getblockchaininfo", json!([]))?;
        let next = v["consensus"]["nextblock"].as_str().ok_or_else(|| {
            Error::Rpc(format!(
                "getblockchaininfo: no consensus.nextblock in {}",
                v["consensus"]
            ))
        })?;
        u32::from_str_radix(next, 16).map_err(|e| {
            Error::Rpc(format!(
                "getblockchaininfo: consensus.nextblock {next}: {e}"
            ))
        })
    }
}

/// An in-memory ledger for tests: it keeps unspent outputs, a mempool and a block height. It
/// checks that inputs exist and are unspent and that values balance. It does not run scripts:
/// tests of the rail check signatures with the rail's own verification.
#[derive(Default)]
pub struct MemoryChain {
    inner: Mutex<MemoryInner>,
}

#[derive(Default)]
struct MemoryInner {
    height: u32,
    utxos: BTreeMap<OutPoint, (Coin, u32)>,
    mempool: Vec<Transaction>,
    mined: HashMap<String, (Transaction, u32)>,
    spent_in_mempool: BTreeMap<OutPoint, String>,
    /// The coins that mined transactions spent, for `tx_verbose`.
    spent: BTreeMap<OutPoint, Coin>,
    /// When set, `send_raw` accepts but drops transactions (a node that loses them).
    pub drop_sends: bool,
    /// The branch `next_branch_id` reports; NU6 when unset.
    next_branch: Option<u32>,
    /// The tip's header time that `tip_time` reports; the current time when unset.
    tip_time: Option<u64>,
}

impl MemoryChain {
    pub fn new(height: u32) -> Self {
        let c = Self::default();
        c.inner.lock().unwrap().height = height;
        c
    }

    /// Creates an output out of nothing, as a mined coinbase would.
    pub fn credit(&self, address: &TAddress, value: u64) -> OutPoint {
        let mut i = self.inner.lock().unwrap();
        let n = i.utxos.len() as u32 + i.mined.len() as u32;
        let mut txid = [0u8; 32];
        txid[..4].copy_from_slice(&n.to_le_bytes());
        txid[31] = 0xcb;
        let op = OutPoint { txid, index: 0 };
        let h = i.height;
        i.utxos.insert(
            op,
            (
                Coin {
                    value,
                    script_pubkey: address.script_pubkey(),
                },
                h,
            ),
        );
        op
    }

    /// Sets the consensus branch id that `next_branch_id` reports.
    pub fn set_next_branch(&self, id: u32) {
        self.inner.lock().unwrap().next_branch = Some(id);
    }

    /// Sets the header time (Unix seconds) of the tip that `tip_time` reports.
    pub fn set_tip_time(&self, unix: u64) {
        self.inner.lock().unwrap().tip_time = Some(unix);
    }

    pub fn set_drop_sends(&self, drop: bool) {
        self.inner.lock().unwrap().drop_sends = drop;
    }

    pub fn mempool_len(&self) -> usize {
        self.inner.lock().unwrap().mempool.len()
    }

    /// Removes expired transactions from the mempool as a node does.
    fn evict_expired(i: &mut MemoryInner) {
        let h = i.height;
        let (keep, gone): (Vec<_>, Vec<_>) = std::mem::take(&mut i.mempool)
            .into_iter()
            .partition(|t| t.expiry_height == 0 || t.expiry_height > h);
        for t in gone {
            for inp in &t.inputs {
                i.spent_in_mempool.remove(&inp.prevout);
            }
        }
        i.mempool = keep;
    }
}

impl Chain for MemoryChain {
    fn tip_height(&self) -> Result<u32> {
        Ok(self.inner.lock().unwrap().height)
    }

    fn utxos(&self, address: &str) -> Result<Vec<Utxo>> {
        let i = self.inner.lock().unwrap();
        let mut out = Vec::new();
        for (op, (coin, h)) in &i.utxos {
            let net = &crate::network::REGTEST;
            let a = TAddress::from_script_pubkey(&coin.script_pubkey).map(|a| a.encode(net));
            if a.as_deref() == Some(address) {
                out.push(Utxo {
                    outpoint: *op,
                    coin: coin.clone(),
                    height: *h,
                });
            }
        }
        Ok(out)
    }

    fn send_raw(&self, tx_hex: &str) -> Result<String> {
        let tx = Transaction::from_hex(tx_hex)?;
        let txid = tx.txid_display();
        let mut i = self.inner.lock().unwrap();
        if i.mined.contains_key(&txid) || i.mempool.iter().any(|t| t.txid_display() == txid) {
            return Ok(txid);
        }
        // A transaction is valid in the block after the tip.
        if tx.expiry_height != 0 && tx.expiry_height <= i.height {
            return Err(Error::Rpc(format!(
                "sendrawtransaction: transaction expired at {}",
                tx.expiry_height
            )));
        }
        let mut input_total = 0u64;
        for inp in &tx.inputs {
            if inp.script_sig.is_empty() {
                return Err(Error::Rpc("sendrawtransaction: unsigned input".into()));
            }
            let (coin, _) = i.utxos.get(&inp.prevout).ok_or_else(|| {
                Error::Rpc(format!(
                    "sendrawtransaction: missing input {:?}",
                    inp.prevout
                ))
            })?;
            if i.spent_in_mempool.contains_key(&inp.prevout) {
                return Err(Error::Rpc(
                    "sendrawtransaction: input spent in mempool".into(),
                ));
            }
            input_total += coin.value;
        }
        if tx.output_total() > input_total {
            return Err(Error::Rpc(
                "sendrawtransaction: outputs exceed inputs".into(),
            ));
        }
        if i.drop_sends {
            return Ok(txid);
        }
        for inp in &tx.inputs {
            i.spent_in_mempool.insert(inp.prevout, txid.clone());
        }
        i.mempool.push(tx);
        Ok(txid)
    }

    fn tx_status(&self, txid: &str) -> Result<TxStatus> {
        let i = self.inner.lock().unwrap();
        if let Some((_, h)) = i.mined.get(txid) {
            return Ok(TxStatus::Mined {
                height: *h,
                confirmations: i.height - h + 1,
            });
        }
        if i.mempool.iter().any(|t| t.txid_display() == txid) {
            return Ok(TxStatus::Mempool);
        }
        Ok(TxStatus::NotFound)
    }

    fn get_tx(&self, txid: &str) -> Result<Option<Transaction>> {
        let i = self.inner.lock().unwrap();
        if let Some((t, _)) = i.mined.get(txid) {
            return Ok(Some(t.clone()));
        }
        Ok(i.mempool.iter().find(|t| t.txid_display() == txid).cloned())
    }

    /// A transparent transaction in the shape of Zebra's verbose answer: `vin` with the spent
    /// coin's `valueSat` and `address`, `vout` with `valueZat` and `scriptPubKey`, an empty
    /// `orchard` bundle; `height` and `confirmations` once mined.
    fn tx_verbose(&self, txid: &str) -> Result<Option<Value>> {
        let i = self.inner.lock().unwrap();
        let (tx, height) = match i.mined.get(txid) {
            Some((t, h)) => (t.clone(), Some(*h)),
            None => match i.mempool.iter().find(|t| t.txid_display() == txid) {
                Some(t) => (t.clone(), None),
                None => return Ok(None),
            },
        };
        let net = &crate::network::REGTEST;
        let address = |spk: &[u8]| TAddress::from_script_pubkey(spk).map(|a| a.encode(net));
        let vin: Vec<Value> = tx
            .inputs
            .iter()
            .map(|inp| {
                let coin = i
                    .spent
                    .get(&inp.prevout)
                    .or_else(|| i.utxos.get(&inp.prevout).map(|(c, _)| c));
                json!({
                    "txid": inp.prevout.txid_display(),
                    "vout": inp.prevout.index,
                    "valueSat": coin.map(|c| c.value),
                    "address": coin.and_then(|c| address(&c.script_pubkey)),
                })
            })
            .collect();
        let vout: Vec<Value> = tx
            .outputs
            .iter()
            .enumerate()
            .map(|(n, o)| {
                let kind = match (o.script_pubkey.first(), address(&o.script_pubkey)) {
                    (Some(0x6a), _) => "nulldata",
                    (_, Some(a)) if a.starts_with("t2") => "scripthash",
                    (_, Some(_)) => "pubkeyhash",
                    _ => "nonstandard",
                };
                json!({
                    "n": n,
                    "valueZat": o.value,
                    "scriptPubKey": {
                        "hex": hex::encode(&o.script_pubkey),
                        "type": kind,
                        "addresses": address(&o.script_pubkey).into_iter().collect::<Vec<_>>(),
                    },
                })
            })
            .collect();
        let mut v = json!({
            "txid": txid,
            "hex": tx.to_hex(),
            "vin": vin,
            "vout": vout,
            "valueBalanceZat": 0,
            "orchard": { "actions": [], "valueBalanceZat": 0 },
        });
        if let Some(h) = height {
            v["height"] = json!(h);
            v["confirmations"] = json!(i.height - h + 1);
        }
        Ok(Some(v))
    }

    fn is_unspent(&self, outpoint: &OutPoint) -> Result<bool> {
        let i = self.inner.lock().unwrap();
        Ok(i.utxos.contains_key(outpoint) && !i.spent_in_mempool.contains_key(outpoint))
    }

    fn is_unspent_on_chain(&self, outpoint: &OutPoint) -> Result<bool> {
        Ok(self.inner.lock().unwrap().utxos.contains_key(outpoint))
    }

    fn generate(&self, n: u32) -> Result<u32> {
        let mut i = self.inner.lock().unwrap();
        for _ in 0..n {
            i.height += 1;
            let h = i.height;
            Self::evict_expired(&mut i);
            let block = std::mem::take(&mut i.mempool);
            for t in block {
                let txid_bytes = t.txid();
                for inp in &t.inputs {
                    if let Some((coin, _)) = i.utxos.remove(&inp.prevout) {
                        i.spent.insert(inp.prevout, coin);
                    }
                    i.spent_in_mempool.remove(&inp.prevout);
                }
                for (n, o) in t.outputs.iter().enumerate() {
                    i.utxos.insert(
                        OutPoint {
                            txid: txid_bytes,
                            index: n as u32,
                        },
                        (o.clone(), h),
                    );
                }
                i.mined.insert(txid_to_display(&txid_bytes), (t, h));
            }
        }
        Ok(i.height)
    }

    fn next_branch_id(&self) -> Result<u32> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .next_branch
            .unwrap_or(crate::network::NU6_BRANCH_ID))
    }

    fn tip_time(&self) -> Result<(u32, u64)> {
        let i = self.inner.lock().unwrap();
        Ok((
            i.height,
            i.tip_time.unwrap_or_else(crate::network::unix_now),
        ))
    }
}

/// Blocks after which a coinbase output may be spent.
pub const COINBASE_MATURITY: u32 = 100;

/// Keeps the outputs that are spendable in the next block even if they are coinbase outputs.
/// The node's address index does not say which outputs are coinbase, so the faucet uses this.
pub fn mature(utxos: Vec<Utxo>, tip: u32) -> Vec<Utxo> {
    utxos
        .into_iter()
        .filter(|u| u.height + COINBASE_MATURITY <= tip)
        .collect()
}

/// Reads the ledger state of a network for display.
pub fn describe(net: &Network) -> String {
    format!("{} ({})", net.label, net.id)
}
