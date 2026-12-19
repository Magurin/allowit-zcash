//! An agent payment: preparation by the server, the byte-exact check that both signers run, their
//! signatures, and the final transaction.
//!
//! The server prepares the unsigned transaction. The agent and then the server check it against the
//! request: every input is the wallet's, exactly one output pays the recipient the exact amount,
//! change returns to the wallet only, one data output binds the request id, the fee is the ZIP 317
//! fee, and the expiry is inside the deadline. Each signer computes the signature digests itself
//! and signs them; neither takes a digest from the other.

use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    address::TAddress,
    chain::Utxo,
    fee::{MULTISIG_SCRIPT_SIG_MAX, zip317_fee},
    keys::{KeyPair, PubKey, sha256, sig_from_hex, sig_to_hex},
    network::Network,
    script::multisig_script_sig,
    tx::{Coin, OutPoint, SEQUENCE_FINAL, Transaction, TxIn, TxOut},
    units::DUST_THRESHOLD,
    wallet::WalletProfile,
};

/// OP_RETURN.
const OP_RETURN: u8 = 0x6a;
/// Tag of the data output that binds a payment to its request id.
pub const REQUEST_TAG: &[u8; 4] = b"AZC1";

/// What the agent asked for. Both signers check the transaction against it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentIntent {
    pub request_id: String,
    /// Recipient's transparent address.
    pub to: String,
    /// Amount to the recipient, zatoshi.
    pub amount: u64,
    /// Whether the transaction carries the data output `"AZC1" ‖ SHA-256(request id)`. A transfer
    /// does; a swap deposit does not, because the venue's acceptance of an extra output is
    /// unverified (spike S5). Absent in JSON means true.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub bind: bool,
}

impl PaymentIntent {
    /// A transfer: bound to its request id by the data output.
    pub fn transfer(request_id: impl Into<String>, to: impl Into<String>, amount: u64) -> Self {
        Self {
            request_id: request_id.into(),
            to: to.into(),
            amount,
            bind: true,
        }
    }
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// An unsigned payment ready for the two signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prepared {
    pub intent: PaymentIntent,
    pub wallet: String,
    pub tx: Transaction,
    /// The outputs the inputs spend, in input order.
    pub coins: Vec<Coin>,
    pub fee: u64,
    pub change: u64,
    /// Chain height when prepared.
    pub prepared_at: u32,
}

impl Prepared {
    pub fn txid(&self) -> String {
        self.tx.txid_display()
    }

    pub fn outpoints(&self) -> Vec<OutPoint> {
        self.tx.inputs.iter().map(|i| i.prevout).collect()
    }
}

/// The data output of a request: OP_RETURN, a push of the tag and SHA-256 of the request id.
pub fn request_data_script(request_id: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(REQUEST_TAG);
    data.extend_from_slice(&sha256(request_id.as_bytes()));
    let mut s = vec![OP_RETURN];
    crate::script::push_data(&mut s, &data);
    s
}

/// The fee of a payment with `n_inputs` wallet inputs and the given output scripts.
pub fn payment_fee(net: &Network, n_inputs: usize, output_scripts: &[&[u8]]) -> u64 {
    let lens: Vec<u64> = output_scripts.iter().map(|s| s.len() as u64).collect();
    zip317_fee(
        net.marginal_fee,
        &vec![MULTISIG_SCRIPT_SIG_MAX; n_inputs],
        &lens,
    )
}

/// Prepares the payment from the wallet's unspent outputs. Outputs in `exclude` (inputs of
/// payments still in flight) are not used. Larger outputs are used first.
pub fn prepare(
    net: &Network,
    profile: &WalletProfile,
    intent: &PaymentIntent,
    utxos: &[Utxo],
    exclude: &[OutPoint],
    tip: u32,
) -> Result<Prepared> {
    if intent.amount < DUST_THRESHOLD {
        return Err(Error::InvalidAmount(format!(
            "{} zatoshi is below the dust threshold",
            intent.amount
        )));
    }
    // Bounded by the money supply, so no sum below can overflow.
    if intent.amount > crate::units::MAX_MONEY {
        return Err(Error::InvalidAmount(format!(
            "{} zatoshi exceeds the money supply",
            intent.amount
        )));
    }
    let to = TAddress::decode(&intent.to, net)?;
    if to == profile.taddress() {
        return Err(Error::InvalidAddress("the wallet cannot pay itself".into()));
    }
    let wallet_spk = profile.script_pubkey();
    let data = request_data_script(&intent.request_id);
    let to_spk = to.script_pubkey();
    let scripts: Vec<&[u8]> = if intent.bind {
        vec![&to_spk, &wallet_spk, &data]
    } else {
        vec![&to_spk, &wallet_spk]
    };

    let mut candidates: Vec<&Utxo> = utxos
        .iter()
        .filter(|u| u.coin.script_pubkey == wallet_spk && !exclude.contains(&u.outpoint))
        .collect();
    candidates.sort_by(|a, b| {
        b.coin
            .value
            .cmp(&a.coin.value)
            .then(a.outpoint.cmp(&b.outpoint))
    });
    let available: u64 = candidates.iter().map(|u| u.coin.value).sum();

    let mut chosen: Vec<&Utxo> = Vec::new();
    let mut total = 0u64;
    for u in candidates {
        chosen.push(u);
        total += u.coin.value;
        let fee = payment_fee(net, chosen.len(), &scripts);
        if total >= intent.amount + fee {
            break;
        }
    }
    let fee_with_change = payment_fee(net, chosen.len(), &scripts);
    let needed = intent.amount + fee_with_change;
    if total < needed || chosen.is_empty() {
        return Err(Error::InsufficientFunds { available, needed });
    }
    let mut change = total - intent.amount - fee_with_change;
    let mut fee = fee_with_change;
    let mut outputs = vec![TxOut {
        value: intent.amount,
        script_pubkey: to_spk,
    }];
    if change >= DUST_THRESHOLD {
        outputs.push(TxOut {
            value: change,
            script_pubkey: wallet_spk,
        });
    } else {
        // Change below dust goes to the fee.
        fee += change;
        change = 0;
    }
    if intent.bind {
        outputs.push(TxOut {
            value: 0,
            script_pubkey: data,
        });
    }
    let tx = Transaction {
        branch_id: net.branch()?,
        lock_time: 0,
        expiry_height: tip + net.payment_expiry_delta,
        inputs: chosen
            .iter()
            .map(|u| TxIn {
                prevout: u.outpoint,
                script_sig: Vec::new(),
                sequence: SEQUENCE_FINAL,
            })
            .collect(),
        outputs,
    };
    Ok(Prepared {
        intent: intent.clone(),
        wallet: profile.address.clone(),
        tx,
        coins: chosen.iter().map(|u| u.coin.clone()).collect(),
        fee,
        change,
        prepared_at: tip,
    })
}

/// The check that the agent and the server each run before they sign. `tip` is the signer's own
/// view of the chain height. Returns the fee.
pub fn check_prepared(
    net: &Network,
    profile: &WalletProfile,
    intent: &PaymentIntent,
    p: &Prepared,
    tip: u32,
) -> Result<u64> {
    let bad = |m: String| Err(Error::PreparationMismatch(m));
    if &p.intent != intent {
        return bad("the prepared intent is not the request".into());
    }
    if p.wallet != profile.address {
        return bad("prepared for another wallet".into());
    }
    let tx = &p.tx;
    if tx.branch_id != net.branch()? {
        return bad(format!("consensus branch {:#x}", tx.branch_id));
    }
    if tx.lock_time != 0 {
        return bad("lock time must be 0".into());
    }
    if tx.expiry_height <= tip || tx.expiry_height > tip + net.payment_expiry_delta {
        return bad(format!(
            "expiry {} is not within {} blocks after tip {}",
            tx.expiry_height, net.payment_expiry_delta, tip
        ));
    }
    if tx.inputs.is_empty() || tx.inputs.len() != p.coins.len() {
        return bad("inputs and coins differ".into());
    }
    let wallet_spk = profile.script_pubkey();
    let mut seen = std::collections::BTreeSet::new();
    for (i, (inp, coin)) in tx.inputs.iter().zip(&p.coins).enumerate() {
        if coin.script_pubkey != wallet_spk {
            return bad(format!("input {i} does not spend the wallet"));
        }
        if inp.sequence != SEQUENCE_FINAL || !inp.script_sig.is_empty() {
            return bad(format!("input {i} is not an unsigned final input"));
        }
        if !seen.insert(inp.prevout) {
            return bad(format!("input {i} repeats an outpoint"));
        }
    }
    let to = TAddress::decode(&intent.to, net)?;
    let to_spk = to.script_pubkey();
    let data = request_data_script(&intent.request_id);
    let mut paid = 0usize;
    let mut change = 0u64;
    let mut data_outputs = 0usize;
    for (i, o) in tx.outputs.iter().enumerate() {
        if o.script_pubkey == to_spk && o.value == intent.amount && paid == 0 {
            paid += 1;
        } else if o.script_pubkey == wallet_spk && change == 0 && o.value >= DUST_THRESHOLD {
            change = o.value;
        } else if o.script_pubkey == data && o.value == 0 {
            data_outputs += 1;
        } else {
            return bad(format!(
                "output {i} is neither the payment, the change nor the request data"
            ));
        }
    }
    if paid != 1 || data_outputs != usize::from(intent.bind) {
        return bad("the payment output or the request data output is missing or repeated".into());
    }
    if change != p.change {
        return bad("change differs from the preparation".into());
    }
    let inputs: u64 = p.coins.iter().map(|c| c.value).sum();
    let outputs = tx.output_total();
    if outputs > inputs {
        return bad("outputs exceed inputs".into());
    }
    let fee = inputs - outputs;
    let scripts: Vec<&[u8]> = tx
        .outputs
        .iter()
        .map(|o| o.script_pubkey.as_slice())
        .collect();
    let expected = payment_fee(net, tx.inputs.len(), &scripts);
    // With change the fee is exact. Without change the fee is the fee the transaction would have
    // had with a change output, plus change below dust.
    let ok = if change > 0 {
        fee == expected
    } else {
        let with_change = if intent.bind {
            payment_fee(net, tx.inputs.len(), &[&to_spk, &wallet_spk, &data])
        } else {
            payment_fee(net, tx.inputs.len(), &[&to_spk, &wallet_spk])
        };
        fee >= expected && fee < with_change + DUST_THRESHOLD
    };
    if !ok || fee != p.fee {
        return bad(format!("fee {fee} is not the ZIP 317 fee {expected}"));
    }
    Ok(fee)
}

/// Signs every input of a checked payment with `key`. Returns DER hex signatures in input order.
pub fn sign(_profile: &WalletProfile, p: &Prepared, key: &KeyPair) -> Result<Vec<String>> {
    (0..p.tx.inputs.len())
        .map(|i| Ok(sig_to_hex(&key.sign(&p.tx.sighash(&p.coins, i)?))))
        .collect()
}

/// Verifies one party's signatures over every input.
pub fn verify_signatures(
    _profile: &WalletProfile,
    p: &Prepared,
    key: &PubKey,
    sigs: &[String],
) -> Result<()> {
    if sigs.len() != p.tx.inputs.len() {
        return Err(Error::BadSignature(format!(
            "{} signatures for {} inputs",
            sigs.len(),
            p.tx.inputs.len()
        )));
    }
    for (i, s) in sigs.iter().enumerate() {
        let sig = sig_from_hex(s)?;
        if !key.verify(&p.tx.sighash(&p.coins, i)?, &sig) {
            return Err(Error::BadSignature(format!("input {i}")));
        }
    }
    Ok(())
}

/// Assembles the signed transaction from the agent's and the server's signatures, after checking
/// both sets.
pub fn finalize(
    profile: &WalletProfile,
    p: &Prepared,
    agent_sigs: &[String],
    server_sigs: &[String],
) -> Result<Transaction> {
    verify_signatures(profile, p, &profile.agent, agent_sigs)?;
    verify_signatures(profile, p, &profile.server, server_sigs)?;
    let redeem = profile.redeem();
    let mut tx = p.tx.clone();
    for (i, inp) in tx.inputs.iter_mut().enumerate() {
        let a = hex::decode(&agent_sigs[i]).expect("verified hex");
        let s = hex::decode(&server_sigs[i]).expect("verified hex");
        inp.script_sig = multisig_script_sig(&a, &s, &redeem);
    }
    Ok(tx)
}

/// What a settled payment did, read from the transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub txid: String,
    pub request_id: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub height: u32,
    pub confirmations: u32,
}

impl Receipt {
    pub fn of(p: &Prepared, height: u32, confirmations: u32) -> Self {
        Self {
            txid: p.txid(),
            request_id: p.intent.request_id.clone(),
            to: p.intent.to.clone(),
            amount: p.intent.amount,
            fee: p.fee,
            change: p.change,
            height,
            confirmations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        chain::{Chain, MemoryChain},
        network::REGTEST,
        script::parse_pushes,
    };

    struct Fixture {
        agent: KeyPair,
        server: KeyPair,
        profile: WalletProfile,
        chain: MemoryChain,
        recipient: String,
    }

    fn fixture(funds: &[u64]) -> Fixture {
        let owner = KeyPair::generate();
        let agent = KeyPair::generate();
        let server = KeyPair::generate();
        let (profile, _) =
            WalletProfile::for_owner(&REGTEST, &owner, agent.public(), server.public(), 0).unwrap();
        let chain = MemoryChain::new(200);
        for f in funds {
            chain.credit(&profile.taddress(), *f);
        }
        let recipient = TAddress::P2pkh(KeyPair::generate().public().hash160()).encode(&REGTEST);
        Fixture {
            agent,
            server,
            profile,
            chain,
            recipient,
        }
    }

    fn intent(f: &Fixture, amount: u64) -> PaymentIntent {
        PaymentIntent::transfer("req-1", f.recipient.clone(), amount)
    }

    #[test]
    fn an_unbound_payment_has_no_data_output_and_a_lower_fee() {
        let f = fixture(&[1_000_000]);
        let utxos = f.chain.utxos(&f.profile.address).unwrap();
        let mut i = intent(&f, 500_000);
        i.bind = false;
        let p = prepare(&REGTEST, &f.profile, &i, &utxos, &[], 200).unwrap();
        assert_eq!(p.tx.outputs.len(), 2, "payment and change only");
        assert!(p.fee < prepared(&f, 500_000).fee);
        check_prepared(&REGTEST, &f.profile, &i, &p, 200).unwrap();
        // The bound intent does not accept the unbound bytes, nor the reverse.
        assert!(check_prepared(&REGTEST, &f.profile, &intent(&f, 500_000), &p, 200).is_err());
        let bound = prepared(&f, 500_000);
        let mut q = bound.clone();
        q.intent.bind = false;
        assert!(check_prepared(&REGTEST, &f.profile, &i, &q, 200).is_err());
        // Transfers serialize as before: no `bind` key.
        let json = serde_json::to_value(intent(&f, 1)).unwrap();
        assert!(json.get("bind").is_none());
        assert!(serde_json::from_value::<PaymentIntent>(json).unwrap().bind);
    }

    fn prepared(f: &Fixture, amount: u64) -> Prepared {
        let utxos = f.chain.utxos(&f.profile.address).unwrap();
        prepare(&REGTEST, &f.profile, &intent(f, amount), &utxos, &[], 200).unwrap()
    }

    #[test]
    fn prepare_check_sign_finalize() {
        let f = fixture(&[1_000_000, 300_000]);
        let p = prepared(&f, 500_000);
        let fee = check_prepared(&REGTEST, &f.profile, &intent(&f, 500_000), &p, 200).unwrap();
        assert_eq!(fee, p.fee);
        assert_eq!(p.tx.inputs.len(), 1, "the larger coin covers it");
        let a = sign(&f.profile, &p, &f.agent).unwrap();
        let s = sign(&f.profile, &p, &f.server).unwrap();
        let tx = finalize(&f.profile, &p, &a, &s).unwrap();
        assert_eq!(tx.txid(), p.tx.txid(), "signatures do not change the txid");
        let items = parse_pushes(&tx.inputs[0].script_sig).unwrap();
        assert_eq!(items.len(), 5);
        assert_eq!(f.chain.send_raw(&tx.to_hex()).unwrap(), p.txid());
    }

    #[test]
    fn signatures_of_one_party_twice_are_refused() {
        let f = fixture(&[1_000_000]);
        let p = prepared(&f, 500_000);
        let a = sign(&f.profile, &p, &f.agent).unwrap();
        assert!(finalize(&f.profile, &p, &a, &a).is_err());
        let s = sign(&f.profile, &p, &f.server).unwrap();
        assert!(
            finalize(&f.profile, &p, &s, &a).is_err(),
            "order of the parties matters"
        );
    }

    #[test]
    fn tampered_preparations_are_refused() {
        let f = fixture(&[1_000_000]);
        let i = intent(&f, 500_000);
        let p = prepared(&f, 500_000);
        let check = |q: &Prepared| check_prepared(&REGTEST, &f.profile, &i, q, 200);
        check(&p).unwrap();

        let mut q = p.clone();
        q.tx.outputs[0].value += 1;
        assert!(check(&q).is_err(), "amount");

        let mut q = p.clone();
        q.tx.outputs[0].script_pubkey = TAddress::P2pkh([9; 20]).script_pubkey();
        assert!(check(&q).is_err(), "recipient");

        let mut q = p.clone();
        q.tx.outputs[1].value -= 1000;
        q.tx.outputs.push(TxOut {
            value: 1000,
            script_pubkey: TAddress::P2pkh([9; 20]).script_pubkey(),
        });
        assert!(check(&q).is_err(), "extra output");

        let mut q = p.clone();
        q.tx.outputs[1].value -= 5000;
        q.change -= 5000;
        q.fee += 5000;
        assert!(check(&q).is_err(), "higher fee");

        let mut q = p.clone();
        q.tx.expiry_height += 100;
        assert!(check(&q).is_err(), "later expiry");

        let mut q = p.clone();
        q.tx.outputs[2].script_pubkey = request_data_script("another");
        assert!(check(&q).is_err(), "request data");

        let mut q = p.clone();
        q.coins[0].script_pubkey = TAddress::P2pkh([1; 20]).script_pubkey();
        assert!(check(&q).is_err(), "foreign input");

        let mut q = p.clone();
        q.tx.lock_time = 5;
        assert!(check(&q).is_err(), "lock time");

        let mut q = p.clone();
        q.tx.branch_id = 0x1234;
        assert!(check(&q).is_err(), "branch");
    }

    /// On the testnet the branch comes from the node: a preparation under NU8 checks under NU8,
    /// and neither an unresolved network nor bytes under another branch pass.
    #[test]
    fn testnet_payments_use_the_branch_read_from_the_node() {
        use crate::network::{NU6_BRANCH_ID, NU8_BRANCH_ID, TESTNET};
        let f = fixture(&[1_000_000]);
        let utxos = f.chain.utxos(&f.profile.address).unwrap();
        let i = intent(&f, 500_000);
        let e = prepare(&TESTNET, &f.profile, &i, &utxos, &[], 200).unwrap_err();
        assert_eq!(e.code(), "unknown_branch");
        f.chain.set_next_branch(NU8_BRANCH_ID);
        let net = TESTNET.resolve(&f.chain).unwrap();
        let p = prepare(&net, &f.profile, &i, &utxos, &[], 200).unwrap();
        assert_eq!(p.tx.branch_id, NU8_BRANCH_ID);
        assert_eq!(p.tx.expiry_height, 200 + 60, "25 minutes at 25 s");
        check_prepared(&net, &f.profile, &i, &p, 200).unwrap();
        assert!(check_prepared(&TESTNET, &f.profile, &i, &p, 200).is_err());
        // The Regtest bytes (NU6) are refused under NU8, and the NU8 bytes on Regtest.
        let regtest = prepared(&f, 500_000);
        assert_eq!(regtest.tx.branch_id, NU6_BRANCH_ID);
        assert!(check_prepared(&net, &f.profile, &i, &regtest, 200).is_err());
        assert!(check_prepared(&REGTEST, &f.profile, &i, &p, 200).is_err());
    }

    #[test]
    fn insufficient_funds_and_dust() {
        let f = fixture(&[100_000]);
        let utxos = f.chain.utxos(&f.profile.address).unwrap();
        let e = prepare(&REGTEST, &f.profile, &intent(&f, 100_000), &utxos, &[], 200).unwrap_err();
        assert_eq!(e.code(), "insufficient_funds");
        let e = prepare(&REGTEST, &f.profile, &intent(&f, 10), &utxos, &[], 200).unwrap_err();
        assert_eq!(e.code(), "invalid_amount");
    }

    #[test]
    fn excluded_outputs_are_not_used() {
        let f = fixture(&[1_000_000]);
        let utxos = f.chain.utxos(&f.profile.address).unwrap();
        let ex = [utxos[0].outpoint];
        assert!(prepare(&REGTEST, &f.profile, &intent(&f, 1000), &utxos, &ex, 200).is_err());
    }

    #[test]
    fn small_change_goes_to_fee() {
        let f = fixture(&[1_000_000]);
        let fee = payment_fee(
            &REGTEST,
            1,
            &[
                &TAddress::decode(&f.recipient, &REGTEST)
                    .unwrap()
                    .script_pubkey(),
                &f.profile.script_pubkey(),
                &request_data_script("req-1"),
            ],
        );
        let amount = 1_000_000 - fee - 20;
        let p = prepared(&f, amount);
        assert_eq!(p.change, 0);
        assert_eq!(p.tx.outputs.len(), 2);
        check_prepared(&REGTEST, &f.profile, &intent(&f, amount), &p, 200).unwrap();
    }
}
