//! Spike S1 against a live Regtest node: fund a wallet from the faucet, pay through the agent and
//! server branch, refuse one-party spends, and sweep through the owner branch.
//!
//! `cargo run -p allowit-zcash --example spike_s1 -- <faucet-key-file> [rpc-url]`
//!
//! With only a key file that does not exist, it creates the faucet key and prints its address.

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, TxStatus, ZebraRpc},
    keys::KeyPair,
    network::REGTEST,
    owner::{self, Take},
    payment::{self, PaymentIntent},
    script::multisig_script_sig,
    wallet::WalletProfile,
};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let key_file = args.get(1).expect("faucet key file");
    let faucet = if std::path::Path::new(key_file).exists() {
        KeyPair::from_secret_hex(&std::fs::read_to_string(key_file).unwrap()).unwrap()
    } else {
        let k = KeyPair::generate();
        std::fs::write(key_file, k.secret_hex()).unwrap();
        k
    };
    let faucet_addr = TAddress::P2pkh(faucet.public().hash160()).encode(&REGTEST);
    let Some(url) = args.get(2) else {
        println!("{faucet_addr}");
        return;
    };
    let chain = ZebraRpc::new(url.clone());
    let net = &REGTEST;
    let mut tip = chain.tip_height().unwrap();
    println!("tip {tip}, faucet {faucet_addr}");
    if tip < 101 {
        tip = chain.generate(101 - tip + 1).unwrap();
        println!("mined to {tip}");
    }

    let owner = KeyPair::generate();
    let agent = KeyPair::generate();
    let server = KeyPair::generate();
    let (profile, owner_wallet) =
        WalletProfile::for_owner(net, &owner, agent.public(), server.public(), 0).unwrap();
    println!("wallet {}", profile.address);

    // Fund the wallet from the faucet.
    let utxos = allowit_zcash::chain::mature(chain.utxos(&faucet_addr).unwrap(), tip);
    println!("faucet coins: {}", utxos.len());
    let fund =
        owner::pay_from_p2pkh(net, &faucet, &utxos, &profile.address, 50_000_000, tip).unwrap();
    let fund_id = chain.send_raw(&fund.tx.to_hex()).unwrap();
    assert_eq!(fund_id, fund.tx.txid_display());
    println!("fund {fund_id} fee {}", fund.fee);
    tip = chain.generate(1).unwrap();
    println!("fund status {:?}", chain.tx_status(&fund_id).unwrap());

    // Agent and server pay a recipient.
    let recipient = KeyPair::generate();
    let to = TAddress::P2pkh(recipient.public().hash160()).encode(net);
    let intent = PaymentIntent::transfer("spike-1", to.clone(), 1_234_567);
    let wallet_utxos = chain.utxos(&profile.address).unwrap();
    let prepared = payment::prepare(net, &profile, &intent, &wallet_utxos, &[], tip).unwrap();
    payment::check_prepared(net, &profile, &intent, &prepared, tip).unwrap();
    let a = payment::sign(&profile, &prepared, &agent).unwrap();
    let s = payment::sign(&profile, &prepared, &server).unwrap();

    // One party alone: the agent's signature twice must be refused by the node.
    let mut forged = prepared.tx.clone();
    let redeem = profile.redeem();
    let sig = hex::decode(&a[0]).unwrap();
    forged.inputs[0].script_sig = multisig_script_sig(&sig, &sig, &redeem);
    match chain.send_raw(&forged.to_hex()) {
        Ok(id) => panic!("node accepted an agent-only spend {id}"),
        Err(e) => println!("agent-only spend refused: {e}"),
    }

    let tx = payment::finalize(&profile, &prepared, &a, &s).unwrap();
    let pay_id = chain.send_raw(&tx.to_hex()).unwrap();
    assert_eq!(pay_id, prepared.txid());
    println!(
        "payment {pay_id} fee {} change {}",
        prepared.fee, prepared.change
    );
    println!("payment status {:?}", chain.tx_status(&pay_id).unwrap());
    tip = chain.generate(1).unwrap();
    let st = chain.tx_status(&pay_id).unwrap();
    println!("payment status {st:?}");
    assert!(matches!(st, TxStatus::Mined { .. }));
    let got: u64 = chain.utxos(&to).unwrap().iter().map(|u| u.coin.value).sum();
    assert_eq!(got, 1_234_567);
    println!("recipient holds {got}");

    // The owner sweeps alone.
    let owner_addr = TAddress::P2pkh(owner.public().hash160()).encode(net);
    let wallet_utxos = chain.utxos(&profile.address).unwrap();
    let sweep = owner::withdraw(
        net,
        &profile,
        &owner_wallet,
        &wallet_utxos,
        &owner_addr,
        Take::All,
        tip,
    )
    .unwrap();
    let sweep_id = chain.send_raw(&sweep.tx.to_hex()).unwrap();
    chain.generate(1).unwrap();
    println!(
        "sweep {sweep_id} amount {} fee {} status {:?}",
        sweep.amount,
        sweep.fee,
        chain.tx_status(&sweep_id).unwrap()
    );
    assert!(chain.utxos(&profile.address).unwrap().is_empty());
    println!(
        "sizes: payment {} bytes, sweep {} bytes",
        tx.to_bytes().len(),
        sweep.tx.to_bytes().len()
    );
    println!("S1 OK");
}
