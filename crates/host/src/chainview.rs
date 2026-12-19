//! What the chain shows of a payment: the transaction as the node describes it
//! (`getrawtransaction` verbose 1), reduced to what anyone who reads the chain learns and what it
//! keeps hidden. Nothing here comes from the host's own records except the names it compares
//! with: the wallet, the recipient the agent asked for and the request id of the binding.

use allowit_zcash::{address::TAddress, network::Network, payment::request_data_script, units};
use serde_json::{Value, json};

/// The inputs of the view that are not on the chain: what the host compares the chain with.
pub struct Expect<'a> {
    pub request_id: &'a str,
    pub txid: Option<&'a str>,
    /// `"t"` or `"z"`.
    pub custody: &'a str,
    pub wallet: &'a str,
    /// The recipient the agent asked for (a swap's deposit address for a swap).
    pub to: &'a str,
}

/// One transparent output as the chain shows it.
struct Out {
    n: u64,
    address: Option<String>,
    value_zat: Option<i64>,
    script_hex: String,
}

/// A transparent input: the coin it spends, if the node or the spent transaction tells.
struct In {
    address: Option<String>,
    value_zat: Option<i64>,
}

fn int(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
}

const MAX_MONEY: i64 = units::MAX_MONEY as i64;

/// A coin's value as the node states it, if it is one Zcash allows (0 to MAX_MONEY): a node that
/// answers anything else is not believed.
fn amount(v: &Value) -> Option<i64> {
    int(v).filter(|z| (0..=MAX_MONEY).contains(z))
}

/// A pool's value balance, if within ±MAX_MONEY.
fn balance(v: &Value) -> Option<i64> {
    int(v).filter(|z| (-MAX_MONEY..=MAX_MONEY).contains(z))
}

/// The address a scriptPubKey pays: from its hex when it is a standard script, else the node's
/// own `addresses` (or `address`).
fn address_of(spk: &Value, net: &Network) -> Option<String> {
    let from_hex = spk["hex"]
        .as_str()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| TAddress::from_script_pubkey(&b))
        .map(|a| a.encode(net));
    from_hex
        .or_else(|| spk["addresses"][0].as_str().map(str::to_string))
        .or_else(|| spk["address"].as_str().map(str::to_string))
}

fn outputs(tx: &Value, net: &Network) -> Vec<Out> {
    tx["vout"]
        .as_array()
        .map(|a| {
            a.iter()
                .enumerate()
                .map(|(i, o)| Out {
                    n: o["n"].as_u64().unwrap_or(i as u64),
                    address: address_of(&o["scriptPubKey"], net),
                    value_zat: amount(&o["valueZat"]),
                    script_hex: o["scriptPubKey"]["hex"]
                        .as_str()
                        .unwrap_or_default()
                        .to_ascii_lowercase(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The non-coinbase inputs of `tx`. A coin's value and address come from the input itself
/// (`valueSat`/`valueZat`, `address`) when the node gives them, else from the output it spends,
/// read with `prev` (the verbose transaction of a txid).
fn inputs(
    tx: &Value,
    net: &Network,
    prev: &mut dyn FnMut(&str) -> Option<Value>,
) -> (usize, Vec<In>) {
    let Some(vin) = tx["vin"].as_array() else {
        return (0, vec![]);
    };
    let mut out = Vec::new();
    for i in vin.iter().filter(|i| i.get("coinbase").is_none()) {
        let mut value = amount(&i["valueSat"]).or_else(|| amount(&i["valueZat"]));
        let mut address = i["address"].as_str().map(str::to_string);
        if (value.is_none() || address.is_none())
            && let (Some(txid), Some(n)) = (i["txid"].as_str(), i["vout"].as_u64())
            && let Some(p) = prev(txid)
            && let Some(o) = outputs(&p, net).into_iter().find(|o| o.n == n)
        {
            value = value.or(o.value_zat);
            address = address.or(o.address);
        }
        out.push(In {
            address,
            value_zat: value,
        });
    }
    (out.len(), out)
}

fn zec(zat: i64) -> String {
    let s = units::format_zec(zat.unsigned_abs());
    if zat < 0 { format!("-{s}") } else { s }
}

/// One line of the view: what it is, whether the chain makes it public, and its value when it does.
fn row(key: &str, label: &str, public: bool, value: Option<String>, note: &str) -> Value {
    json!({ "key": key, "label": label, "public": public, "value": value, "note": note })
}

/// The view of a payment whose transaction is `tx` (the node's verbose answer), or `None` when
/// the node does not know it. `prev` reads a spent transaction, for the values of transparent
/// inputs.
pub fn view(
    net: &Network,
    e: &Expect,
    tx: Option<&Value>,
    prev: &mut dyn FnMut(&str) -> Option<Value>,
) -> Value {
    let mut v = json!({
        "request_id": e.request_id, "txid": e.txid, "custody": e.custody,
        "wallet": e.wallet, "to": e.to,
    });
    let Some(tx) = tx else {
        v["state"] = json!(if e.txid.is_some() {
            "not_found"
        } else {
            "not_prepared"
        });
        v["mined"] = json!(false);
        return v;
    };
    let height = tx["height"].as_i64().filter(|h| *h >= 0);
    let confirmations = tx["confirmations"].as_i64().filter(|c| *c > 0);
    let mined = height.is_some() && confirmations.is_some();
    v["state"] = json!(if mined { "mined" } else { "mempool" });
    v["mined"] = json!(mined);
    v["height"] = json!(height);
    v["confirmations"] = json!(confirmations);

    let outs = outputs(tx, net);
    let (n_in, ins) = inputs(tx, net, prev);
    let actions = tx["orchard"]["actions"].as_array().map_or(0, Vec::len);
    let orchard_vb = balance(&tx["orchard"]["valueBalanceZat"]);
    let sapling_vb = balance(&tx["valueBalanceZat"]);
    let sapling_spends = tx["vShieldedSpend"].as_array().map_or(0, Vec::len);
    let sapling_outputs = tx["vShieldedOutput"].as_array().map_or(0, Vec::len);
    // Sums in i128: every term is within ±MAX_MONEY, so none of them can overflow.
    let in_total: Option<i128> = ins.iter().map(|i| i.value_zat.map(i128::from)).sum();
    let out_total: Option<i128> = outs.iter().map(|o| o.value_zat.map(i128::from)).sum();
    // ZIP 225: the fee is what the transparent inputs and the shielded pools release, less what
    // the transparent outputs take. A pool the node does not describe releases nothing; a value it
    // states out of range leaves the fee unknown.
    let pool = |v: &Value, b: Option<i64>| match (v.is_null(), b) {
        (true, _) => Some(0),
        (false, b) => b.map(i128::from),
    };
    let fee = match (
        in_total,
        out_total,
        pool(&tx["orchard"]["valueBalanceZat"], orchard_vb),
        pool(&tx["valueBalanceZat"], sapling_vb),
    ) {
        (Some(i), Some(o), Some(ob), Some(sb)) => i64::try_from(i - o + ob + sb)
            .ok()
            .filter(|f| (0..=MAX_MONEY).contains(f)),
        _ => None,
    };
    // A pool the node does not describe moves 0; one it describes out of range is unknown.
    let orchard_vb = pool(&tx["orchard"]["valueBalanceZat"], orchard_vb).map(|z| z as i64);
    let sapling_vb = pool(&tx["valueBalanceZat"], sapling_vb).map(|z| z as i64);
    let zec_or_unknown =
        |z: Option<i64>| z.map_or("unknown".to_string(), |z| format!("{} ZEC", zec(z)));
    let binding_hex = hex::encode(request_data_script(e.request_id));
    let binding = outs.iter().any(|o| o.script_hex == binding_hex);
    let op_returns = outs
        .iter()
        .filter(|o| o.script_hex.starts_with("6a"))
        .count();
    // The host pays the address as decoded, which ignores surrounding whitespace.
    let to = e.to.trim();
    let wallet = e.wallet.trim();
    let recipient = outs.iter().find(|o| o.address.as_deref() == Some(to));
    let change = outs
        .iter()
        .find(|o| o.address.as_deref() == Some(wallet) && wallet != to);
    let shielded = actions > 0 || sapling_spends > 0 || sapling_outputs > 0;

    v["transparent_inputs"] = json!(n_in);
    v["transparent_outputs"] = json!(outs.len());
    v["orchard_actions"] = json!(actions);
    v["orchard_value_balance_zat"] = json!(orchard_vb);
    v["sapling_spends"] = json!(sapling_spends);
    v["sapling_outputs"] = json!(sapling_outputs);
    v["sapling_value_balance_zat"] = json!(sapling_vb);
    v["fee_zat"] = json!(fee);
    v["op_return_outputs"] = json!(op_returns);
    v["binding"] = json!(binding);
    v["inputs"] = json!(
        ins.iter()
            .map(|i| json!({ "address": i.address, "value_zat": i.value_zat }))
            .collect::<Vec<_>>()
    );
    v["outputs"] = json!(
        outs.iter()
            .map(|o| {
                let role = if o.script_hex == binding_hex {
                    "binding"
                } else if o.script_hex.starts_with("6a") {
                    "data"
                } else if o.address.as_deref() == Some(to) {
                    "recipient"
                } else if o.address.as_deref() == Some(wallet) {
                    "change"
                } else {
                    "other"
                };
                json!({ "n": o.n, "address": o.address, "value_zat": o.value_zat, "role": role })
            })
            .collect::<Vec<_>>()
    );

    let mut payers: Vec<String> = ins.iter().filter_map(|i| i.address.clone()).collect();
    payers.sort();
    payers.dedup();
    let mut rows = vec![if n_in > 0 {
        row(
            "payer",
            "Paying wallet",
            true,
            Some(if payers.is_empty() {
                format!("{n_in} transparent input(s)")
            } else {
                payers.join(", ")
            }),
            "the transparent inputs name the coins spent and their address",
        )
    } else {
        row(
            "payer",
            "Paying wallet",
            false,
            None,
            "no transparent input: the notes spent stay inside the shielded pool",
        )
    }];
    match recipient {
        Some(o) => {
            rows.push(row(
                "recipient",
                "Recipient",
                true,
                o.address.clone(),
                "a transparent output names the address it pays",
            ));
            rows.push(row(
                "amount",
                "Amount",
                true,
                o.value_zat.map(|z| format!("{} ZEC", zec(z))),
                "the transparent output carries its value",
            ));
        }
        None if shielded => {
            rows.push(row(
                "recipient",
                "Recipient",
                false,
                None,
                "paid by an encrypted shielded output",
            ));
            rows.push(row(
                "amount",
                "Amount",
                false,
                None,
                "inside the encrypted shielded output",
            ));
        }
        // Every output is public, and none pays the address the agent asked for: say so rather
        // than list the recipient as hidden.
        None => rows.push(row(
            "recipient",
            "Recipient",
            true,
            Some("not among the outputs".into()),
            "the transparent outputs are public; none pays the requested address",
        )),
    }
    match change {
        Some(o) => rows.push(row(
            "change",
            "Change",
            true,
            o.value_zat
                .map(|z| format!("{} ZEC back to {}", zec(z), e.wallet)),
            "a transparent output back to the paying wallet",
        )),
        None if shielded => rows.push(row(
            "change",
            "Change",
            false,
            None,
            "any change goes to an encrypted shielded output",
        )),
        None => {}
    }
    rows.push(row(
        "fee",
        "Fee",
        true,
        fee.map(|f| format!("{} ZEC", zec(f))),
        "always public",
    ));
    rows.push(if binding {
        row(
            "binding",
            "Request binding",
            true,
            Some(format!(
                "OP_RETURN AZC1 ‖ SHA-256(request id), script {binding_hex}"
            )),
            "a data output: whoever knows the request id can match it",
        )
    } else if recipient.is_none() && shielded {
        row(
            "binding",
            "Request binding",
            false,
            None,
            "AZC1 ‖ SHA-256(request id) in the encrypted memo of the payment",
        )
    } else {
        row(
            "binding",
            "Request binding",
            true,
            Some("none".into()),
            "this transaction carries no binding data output",
        )
    });
    if shielded {
        let mut parts = Vec::new();
        if actions > 0 {
            parts.push(format!(
                "{actions} Orchard action(s), value balance {}",
                zec_or_unknown(orchard_vb)
            ));
        }
        if sapling_spends > 0 || sapling_outputs > 0 {
            parts.push(format!(
                "{sapling_spends} Sapling spend(s) and {sapling_outputs} output(s), value balance {}",
                zec_or_unknown(sapling_vb)
            ));
        }
        rows.push(row(
            "shielded",
            "Shielded part",
            true,
            Some(parts.join("; ")),
            "only the number of actions and the net value leaving each pool",
        ));
    }
    v["rows"] = Value::Array(rows);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_zcash::network::REGTEST;

    fn none(_: &str) -> Option<Value> {
        None
    }

    /// A Custody Z payment to an Orchard address, in the shape Zebra 8.0.1 answered on Regtest
    /// for txid 046ab2cf… (a Custody Z scenario run of 2026-12-18): no transparent input
    /// or output, two Orchard actions, 10 000 zat leaving the pool. Only the fee and the number
    /// of actions are public.
    #[test]
    fn a_shielded_payment_shows_only_its_fee_and_actions() {
        let tx = json!({
            "txid": "046ab2cfd79a9cd3c8661c3b1089e9ba06def74ffa872c3ccc64676f412ac31d",
            "height": 1090, "confirmations": 3, "vin": [], "vout": [],
            "vShieldedSpend": [], "vShieldedOutput": [], "valueBalance": 0.0, "valueBalanceZat": 0,
            "orchard": { "actions": [{}, {}], "valueBalance": 0.0001, "valueBalanceZat": 10_000 },
        });
        let e = Expect {
            request_id: "bfeb957e66e48691638afc208009d30e",
            txid: tx["txid"].as_str(),
            custody: "z",
            wallet: "uregtest1wallet",
            to: "uregtest1seller",
        };
        let v = view(&REGTEST, &e, Some(&tx), &mut none);
        assert_eq!(v["state"], "mined");
        assert_eq!(
            (&v["transparent_inputs"], &v["transparent_outputs"]),
            (&json!(0), &json!(0))
        );
        assert_eq!(v["orchard_actions"], 2);
        assert_eq!(v["fee_zat"], 10_000);
        assert_eq!(v["binding"], false);
        let rows: Vec<(&str, bool, &Value)> = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["key"].as_str().unwrap(),
                    r["public"].as_bool().unwrap(),
                    &r["value"],
                )
            })
            .collect();
        let null = Value::Null;
        assert_eq!(
            rows,
            [
                ("payer", false, &null),
                ("recipient", false, &null),
                ("amount", false, &null),
                ("change", false, &null),
                ("fee", true, &json!("0.0001 ZEC")),
                ("binding", false, &null),
                (
                    "shielded",
                    true,
                    &json!("2 Orchard action(s), value balance 0.0001 ZEC")
                ),
            ]
        );
    }

    /// The node does not know the transaction, or it waits in the mempool: not yet mined.
    #[test]
    fn an_unknown_or_unmined_transaction_is_not_mined() {
        let e = Expect {
            request_id: "r",
            txid: Some("00"),
            custody: "t",
            wallet: "t2w",
            to: "tmto",
        };
        let v = view(&REGTEST, &e, None, &mut none);
        assert_eq!(
            (v["state"].as_str(), v["mined"].as_bool()),
            (Some("not_found"), Some(false))
        );
        let v = view(
            &REGTEST,
            &e,
            Some(&json!({ "vin": [], "vout": [] })),
            &mut none,
        );
        assert_eq!(
            (v["state"].as_str(), v["mined"].as_bool()),
            (Some("mempool"), Some(false))
        );
    }

    /// A node that states impossible values (near i64::MAX) leaves the fee unknown and does not
    /// panic the host; an output that pays none of the requested addresses is not called hidden.
    #[test]
    fn impossible_values_from_the_node_give_no_fee_and_no_panic() {
        let to = TAddress::P2pkh([9; 20]);
        let other = TAddress::P2pkh([3; 20]);
        let spk = |a: &TAddress| hex::encode(a.script_pubkey());
        let tx = json!({
            "height": 5, "confirmations": 1,
            "vin": [
                { "txid": "aa", "vout": 0, "valueSat": i64::MAX },
                { "txid": "aa", "vout": 1, "valueSat": i64::MAX },
            ],
            "vout": [{ "n": 0, "valueZat": i64::MAX, "scriptPubKey": { "hex": spk(&other) } }],
            "orchard": { "actions": [], "valueBalanceZat": i64::MIN },
        });
        let t = to.encode(&REGTEST);
        let e = Expect {
            request_id: "r",
            txid: Some("bb"),
            custody: "t",
            wallet: "t2w",
            to: &t,
        };
        let v = view(&REGTEST, &e, Some(&tx), &mut none);
        assert_eq!(v["fee_zat"], Value::Null);
        assert_eq!(v["orchard_value_balance_zat"], Value::Null);
        let recipient = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["key"] == "recipient")
            .unwrap();
        assert_eq!(recipient["public"], true);
        assert_eq!(recipient["value"], "not among the outputs");
    }

    /// The requested address with surrounding whitespace still finds its output.
    #[test]
    fn a_padded_recipient_still_matches_its_output() {
        let to = TAddress::P2pkh([9; 20]);
        let tx = json!({
            "vin": [],
            "vout": [{ "n": 0, "valueZat": 5_000, "scriptPubKey": { "hex": hex::encode(to.script_pubkey()) } }],
        });
        let padded = format!("  {} ", to.encode(&REGTEST));
        let e = Expect {
            request_id: "r",
            txid: Some("bb"),
            custody: "t",
            wallet: "t2w",
            to: &padded,
        };
        let v = view(&REGTEST, &e, Some(&tx), &mut none);
        assert_eq!(v["outputs"][0]["role"], "recipient");
    }

    /// A transparent input without its value reads the value and address from the spent output.
    #[test]
    fn an_input_value_comes_from_the_spent_transaction() {
        let wallet = TAddress::P2sh([7; 20]);
        let to = TAddress::P2pkh([9; 20]);
        let spk = |a: &TAddress| hex::encode(a.script_pubkey());
        let tx = json!({
            "height": 5, "confirmations": 1,
            "vin": [{ "txid": "aa", "vout": 1 }],
            "vout": [
                { "n": 0, "valueZat": 60_000, "scriptPubKey": { "hex": spk(&to) } },
                { "n": 1, "valueZat": 30_000, "scriptPubKey": { "hex": spk(&wallet) } },
            ],
        });
        let prev = json!({ "vout": [
            { "n": 0, "valueZat": 1, "scriptPubKey": { "hex": spk(&to) } },
            { "n": 1, "valueZat": 100_000, "scriptPubKey": { "hex": spk(&wallet) } },
        ]});
        let (w, t) = (wallet.encode(&REGTEST), to.encode(&REGTEST));
        let e = Expect {
            request_id: "r",
            txid: Some("bb"),
            custody: "t",
            wallet: &w,
            to: &t,
        };
        let v = view(&REGTEST, &e, Some(&tx), &mut |txid| {
            (txid == "aa").then(|| prev.clone())
        });
        assert_eq!(v["fee_zat"], 10_000);
        assert_eq!(v["inputs"][0]["address"], json!(w));
        assert_eq!(v["rows"][0]["value"], json!(w));
        assert_eq!(v["rows"][1]["value"], json!(t));
    }
}
