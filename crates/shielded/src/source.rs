//! Where the scanner and the owner read the chain: blocks by height, raw transactions, the
//! mempool, and the one write, sending a transaction.
//!
//! The rail's `Chain` reads transparent facts and parses transactions with the rail's own v5
//! parser, which refuses shielded parts. Custody Z reads raw bytes through this trait instead and
//! parses them with `zcash_primitives`.

use allowit_zcash::{Error as RailError, chain::ZebraRpc};
use anyhow::{Context, Result, anyhow};
use orchard::Anchor;
use serde_json::{Value, json};

/// What the scanner needs of one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockInfo {
    pub height: u32,
    /// Block hash, hex as displayed.
    pub hash: String,
    /// Hash of the block before it, hex as displayed; empty for the genesis block.
    pub prev_hash: String,
    /// The root of the Orchard note commitment tree after this block, hex of its byte encoding
    /// (`finalorchardroot`).
    pub orchard_root: String,
    /// Transaction ids in block order, as displayed.
    pub txids: Vec<String>,
}

/// The Orchard root of a chain with no Orchard note, as the node prints it.
pub fn empty_orchard_root() -> String {
    hex::encode(Anchor::empty_tree().to_bytes())
}

/// Blocks, transactions and the mempool of one chain.
pub trait BlockSource: Send + Sync {
    /// Height of the best chain's tip.
    fn tip(&self) -> Result<u32>;
    /// The block at `height` of the best chain.
    fn block(&self, height: u32) -> Result<BlockInfo>;
    /// The bytes of a transaction, mined or in the mempool; `None` when the node does not know it.
    fn raw_tx(&self, txid: &str) -> Result<Option<Vec<u8>>>;
    /// Ids of the transactions in the mempool, shielded ones included.
    fn mempool(&self) -> Result<Vec<String>>;
    /// Submits a transaction. Returns its txid as displayed.
    fn send(&self, bytes: &[u8]) -> Result<String>;
}

/// Whether the node answered "no such transaction" (code -5). Any other error stays an error:
/// the answer drives lapse decisions.
fn not_found(e: &RailError) -> bool {
    let RailError::Rpc(m) = e else { return false };
    m.find('{')
        .and_then(|start| serde_json::from_str::<Value>(&m[start..]).ok())
        .and_then(|v| v.get("code")?.as_i64())
        == Some(-5)
}

impl BlockSource for ZebraRpc {
    fn tip(&self) -> Result<u32> {
        let v = self.call("getblockcount", json!([]))?;
        Ok(v.as_u64().context("getblockcount")? as u32)
    }

    fn block(&self, height: u32) -> Result<BlockInfo> {
        let b = self.call("getblock", json!([height.to_string(), 1]))?;
        let got = b["height"].as_u64().context("getblock height")?;
        anyhow::ensure!(
            got == u64::from(height),
            "getblock {height} returned block {got}"
        );
        Ok(BlockInfo {
            height,
            hash: b["hash"].as_str().context("getblock hash")?.to_string(),
            prev_hash: b["previousblockhash"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            orchard_root: b["finalorchardroot"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(empty_orchard_root),
            txids: b["tx"]
                .as_array()
                .context("getblock tx list")?
                .iter()
                .map(|t| t.as_str().map(str::to_string).context("getblock txid"))
                .collect::<Result<_>>()?,
        })
    }

    fn raw_tx(&self, txid: &str) -> Result<Option<Vec<u8>>> {
        match self.call("getrawtransaction", json!([txid, 0])) {
            Ok(v) => Ok(Some(hex::decode(
                v.as_str().context("getrawtransaction hex")?,
            )?)),
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn mempool(&self) -> Result<Vec<String>> {
        let v = self.call("getrawmempool", json!([]))?;
        v.as_array()
            .context("getrawmempool")?
            .iter()
            .map(|t| t.as_str().map(str::to_string).context("mempool txid"))
            .collect()
    }

    fn send(&self, bytes: &[u8]) -> Result<String> {
        let v = self
            .call("sendrawtransaction", json!([hex::encode(bytes)]))
            .map_err(|e| anyhow!("{e}"))?;
        Ok(v.as_str().context("sendrawtransaction")?.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_code_minus_five_means_unknown() {
        let e = |m: &str| RailError::Rpc(m.to_string());
        assert!(not_found(&e(
            r#"getrawtransaction: {"code":-5,"message":"No such mempool or main chain transaction"}"#
        )));
        assert!(!not_found(&e(
            r#"getrawtransaction: {"code":-32601,"message":"Method not found"}"#
        )));
        assert!(!not_found(&e("getrawtransaction: connection refused")));
        assert!(!not_found(&RailError::Other("x".into())));
    }
}
