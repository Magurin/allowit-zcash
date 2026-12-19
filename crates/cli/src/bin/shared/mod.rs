//! Helpers that the scenario runner (`azc-scenarios`) and the narrated demo (`azc-demo`) share:
//! the same code paths, two ways of printing them.

use std::time::Duration;

use allowit_zcash::{
    chain::{Chain, ZebraRpc},
    keys::KeyPair,
    network::Network,
    payment::{self, PaymentIntent},
    wallet::WalletProfile,
};
use anyhow::Result;
use serde_json::{Value, json};

/// A request's trace as one line: `marketplace_search(3 offers) → decision(… → allowed)`.
pub fn trace_line(t: &Value) -> String {
    t.as_array()
        .into_iter()
        .flatten()
        .map(|e| match e["fn"].as_str().unwrap_or_default() {
            "decision" => format!(
                "decision({} about {}: {} → {})",
                e["question"].as_str().unwrap_or_default(),
                e["subject"].as_str().unwrap_or_default(),
                e["score"],
                e["outcome"].as_str().unwrap_or_default()
            ),
            "marketplace_search" => format!(
                "marketplace_search({} offers)",
                e["results"].as_array().map_or(0, |a| a.len())
            ),
            f => f.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" → ")
}

/// Funds from the faucet. Another process may spend the faucet at the same time: after a conflict
/// or missing inputs, `between` makes a block and the funding is tried again (four times).
pub fn retry_funding<T>(
    mut attempt: impl FnMut() -> Result<T>,
    mut between: impl FnMut() -> Result<()>,
) -> Result<T> {
    let mut last = None;
    for _ in 0..4 {
        match attempt() {
            Ok(v) => return Ok(v),
            Err(e) => {
                last = Some(e);
                between()?;
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
    Err(last.expect("tried"))
}

/// One forged spend of a Custody T wallet with a single key.
pub struct SingleKeySpend {
    pub who: String,
    pub branch: &'static str,
    /// The node's answer: the txid if it accepted the spend, its refusal otherwise.
    pub result: Result<String, String>,
}

impl SingleKeySpend {
    /// Whether the node refused the spend for its script, which is the only refusal that shows
    /// the ledger enforcing the 2-of-2. A refusal for any other reason (a fee, an expiry, a
    /// consensus branch, a timeout) proves nothing about the keys.
    pub fn script_rejected(&self) -> bool {
        self.result.as_ref().is_err_and(|e| is_script_rejection(e))
    }
}

/// Whether a node's refusal of a transaction is a failed script verification (Zebra: "could not
/// verify a transparent script: script verification failed").
pub fn is_script_rejection(error: &str) -> bool {
    error.contains("script verification failed")
}

/// Tries to move everything a Custody T wallet holds (less 0.001 ZEC) to `thief` with one key
/// alone, in both branches of the wallet's script: the 2-of-2 branch with that key's signature in
/// both places, and the owner branch. `net` is the network resolved at the node's branch.
pub fn single_key_spends(
    chain: &ZebraRpc,
    net: &Network,
    profile: &WalletProfile,
    keys: &[(&str, &KeyPair)],
    thief: &str,
) -> Result<Vec<SingleKeySpend>> {
    let tip = chain.tip_height()?;
    let utxos = chain.utxos(&profile.address)?;
    let total: u64 = utxos.iter().map(|u| u.coin.value).sum();
    let redeem = profile.redeem();
    let mut out = Vec::new();
    for (who, key) in keys {
        let intent =
            PaymentIntent::transfer(format!("forge-{who}"), thief.to_string(), total - 100_000);
        let p = payment::prepare(net, profile, &intent, &utxos, &[], tip)?;
        let sigs = payment::sign(profile, &p, key)?;
        for branch in ["2-of-2 branch", "owner branch"] {
            let mut tx = p.tx.clone();
            for (i, input) in tx.inputs.iter_mut().enumerate() {
                let sig = hex::decode(&sigs[i])?;
                input.script_sig = if branch == "owner branch" {
                    allowit_zcash::script::owner_script_sig(&sig, &redeem)
                } else {
                    allowit_zcash::script::multisig_script_sig(&sig, &sig, &redeem)
                };
            }
            let result = chain.send_raw(&tx.to_hex()).map_err(|e| e.to_string());
            out.push(SingleKeySpend {
                who: who.to_string(),
                branch,
                result,
            });
        }
    }
    Ok(out)
}

/// Presents a payment to a 402 resource again (`X-Payment`), as a second redeem would: the
/// seller's status and body.
pub fn present_payment(url: &str, challenge_id: &str, txid: &str) -> Result<(u16, Value)> {
    let proof = json!({ "challenge_id": challenge_id, "txid": txid }).to_string();
    let mut resp = http().get(url).header("X-Payment", &proof).call()?;
    Ok((resp.status().as_u16(), resp.body_mut().read_json()?))
}

/// A fresh 402 challenge of a resource, unpaid.
pub fn fresh_challenge(url: &str) -> Result<Value> {
    Ok(http().get(url).call()?.body_mut().read_json()?)
}

/// An HTTP client that returns every status as a response.
fn http() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent()
}
