//! The flow of a Custody Z wallet through the crate's public API, with real proofs.
//!
//! `payment_and_owner_sweep_with_proofs` runs on the in-memory chain: activation material
//! (share file, sealed share), a payment to a transparent recipient with the binding output
//! signed by the two shares, and the owner's sweep with the whole key, which is also the
//! conflict proof of a payment prepared before it.
//!
//! `live_gate` runs the same payment against a Regtest node and is skipped unless
//! `ALLOWIT_ZCASH_RPC` names it. Optional: `ALLOWIT_ZCASH_FAUCET` (path of the faucet key,
//! default `../../localnet/data/faucet.key`), `ALLOWIT_ZCASH_GATE_TO`,
//! `ALLOWIT_ZCASH_GATE_AMOUNT`, `ALLOWIT_ZCASH_GATE_REQUEST` (the recipient, the amount in
//! zatoshi and the request id, for example a seller's challenge) and `ALLOWIT_ZCASH_GATE_OUT`
//! (a file that receives the run's facts as JSON).
//!
//! Every test body runs on a 256 MB stack; the proving and verifying keys are built once.

use std::{path::PathBuf, sync::OnceLock};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, TxStatus, ZebraRpc},
    keys::KeyPair,
    network::{Network, REGTEST},
    owner::Take,
    payment::{PaymentIntent, request_data_script},
};
use allowit_zcash_shielded::{
    build::{self, Keys},
    fund::fund_from_p2pkh,
    memchain::{MemoryBlocks, fake_orchard_tx},
    on_big_stack, owner,
    payment::{ZPrepared, check_prepared, plan, prepare},
    profile::{Profile, Signer, ZProfile, load_share, save_share},
    scan,
    scanner::Scanner,
    seal,
    session::{AgentShares, ZSession, agent_sign, finalize, host_finish, host_round1},
    source::BlockSource,
};
use orchard::{Anchor, keys::Scope};
use serde_json::json;

const NET: &Network = &REGTEST;

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        Keys::build(build::orchard_bundle_version(&build::regtest(), 1).expect("bundle version"))
    })
}

/// A directory for the run's test keys and scan state, outside the repository.
fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "azc-flow-{tag}-{}",
        &KeyPair::generate().public().to_hex()[2..14]
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The owner's side of a creation and the host's side of the activation: the agent's share in
/// the agent's keystore, the server's share sealed, opened, checked and stored by the host.
struct Parties {
    profile: ZProfile,
    owner_root: KeyPair,
    agent_dir: PathBuf,
    host_dir: PathBuf,
}

fn create_wallet(dir: &std::path::Path, birthday: u32) -> Parties {
    let owner_root = KeyPair::generate();
    let agent = KeyPair::generate();
    let server = KeyPair::generate();
    let (profile, _owner_key, split) = ZProfile::for_owner(
        NET,
        &owner_root,
        agent.public(),
        server.public(),
        0,
        birthday,
    )
    .unwrap();
    let agent_dir = dir.join("agent");
    let host_dir = dir.join("host");
    save_share(&agent_dir, &profile.address, &split.agent).unwrap();
    let sealed = seal::seal(&server.public(), &profile.address, &split.server).unwrap();
    // The owner keeps neither share nor the whole key: the key follows from the root key, and
    // the shares are dealt once and handed over.
    drop(split);

    // Activation on the host: the profile and the sealed share arrive as JSON.
    let wire = serde_json::to_string(&(Profile::from(profile.clone()), &sealed)).unwrap();
    let (received, sealed): (Profile, seal::SealedShare) = serde_json::from_str(&wire).unwrap();
    received.verify().unwrap();
    let received = received.as_z().unwrap().clone();
    let share = seal::open(&server, &received.address, &sealed).unwrap();
    received.check_share(Signer::Server, &share).unwrap();
    save_share(&host_dir, &received.address, &share).unwrap();
    Parties {
        profile: received,
        owner_root,
        agent_dir,
        host_dir,
    }
}

/// The payment from request to transaction bytes, as host and agent run it: the host plans,
/// prepares with a proof and opens a session; the agent, from the JSON it received, checks and
/// signs; the host checks again, finishes and finalizes.
fn pay(
    parties: &Parties,
    scanner: &Scanner,
    intent: &PaymentIntent,
    tip: u32,
) -> (ZPrepared, Vec<u8>) {
    let profile = &parties.profile;
    let server_share = load_share(&parties.host_dir, &profile.address).unwrap();
    let planned = plan(NET, profile, scanner, intent, &[], tip).unwrap();
    let prepared = prepare(NET, profile, scanner, &planned, Some(keys())).unwrap();
    let (round1, session) = host_round1(&server_share, &prepared).unwrap();

    let wire = serde_json::to_string(&(&prepared, &session)).unwrap();
    let (agent_prepared, agent_session): (ZPrepared, ZSession) =
        serde_json::from_str(&wire).unwrap();
    check_prepared(NET, profile, intent, &agent_prepared, tip).unwrap();
    let agent_share = load_share(&parties.agent_dir, &profile.address).unwrap();
    let shares = agent_sign(profile, &agent_share, &agent_prepared, &agent_session).unwrap();
    let shares: AgentShares =
        serde_json::from_str(&serde_json::to_string(&shares).unwrap()).unwrap();

    check_prepared(NET, profile, intent, &prepared, tip).unwrap();
    let signatures = host_finish(profile, &server_share, &prepared, round1, &shares).unwrap();
    if signatures.len() > 1 {
        // A signature under another action's key is refused when it is applied.
        let mut swapped = signatures.clone();
        swapped.swap(0, 1);
        let e = finalize(&prepared, &swapped, keys()).unwrap_err();
        assert_eq!(e.code(), "bad_signature", "{e}");
    }
    let bytes = finalize(&prepared, &signatures, keys()).unwrap();
    (prepared, bytes)
}

#[test]
fn payment_and_owner_sweep_with_proofs() {
    on_big_stack(|| {
        let dir = temp_dir("mem");
        let chain = MemoryBlocks::new(10);
        let parties = create_wallet(&dir, chain.tip().unwrap());
        let profile = &parties.profile;
        let wallet = profile.orchard_address().unwrap();
        for value in [300_000u64, 200_000] {
            let tx = fake_orchard_tx(Anchor::empty_tree(), vec![], &[(wallet, value)], 0).unwrap();
            chain.send(&tx).unwrap();
        }
        chain.mine(1);
        let mut scanner = Scanner::open(parties.host_dir.join("shielded-scan.json"));
        scanner
            .add_wallet(
                &chain,
                &profile.address,
                &profile.fvk().unwrap(),
                profile.birthday,
            )
            .unwrap();
        scanner.sync(&chain).unwrap();
        assert_eq!(scanner.balance(&profile.address).unwrap(), 500_000);

        // ----- a payment of two notes to a transparent recipient, bound to its request -----
        let recipient = TAddress::P2pkh([0x42; 20]);
        let intent = PaymentIntent::transfer("challenge-1", recipient.encode(NET), 350_000);
        let tip = chain.tip().unwrap();
        let (prepared, bytes) = pay(&parties, &scanner, &intent, tip);
        assert_eq!((prepared.fee, prepared.change), (25_000, 125_000));
        assert_eq!(prepared.nullifiers.len(), 2);
        // The transaction carries the recipient's script and the seller's binding script.
        assert!(contains(&bytes, &recipient.script_pubkey()));
        assert!(contains(&bytes, &request_data_script("challenge-1")));
        let tx = scan::parse_tx(&bytes).unwrap();
        assert_eq!(tx.txid().to_string(), prepared.txid);
        assert_eq!(u32::from(tx.expiry_height()), prepared.expiry_height);

        assert_eq!(chain.send(&bytes).unwrap(), prepared.txid);
        // In the mempool: the nullifiers are seen there, and prove nothing yet.
        let pending = scanner.mempool_nullifiers(&chain).unwrap();
        for nf in &prepared.nullifiers {
            assert_eq!(pending.get(nf), Some(&prepared.txid));
            assert!(scanner.spent_by(nf).is_none());
        }
        let height = chain.mine(1);
        scanner.sync(&chain).unwrap();
        for nf in &prepared.nullifiers {
            let by = scanner.spent_by(nf).unwrap();
            assert_eq!(
                (by.txid.as_str(), by.height),
                (prepared.txid.as_str(), height)
            );
        }
        assert_eq!(scanner.balance(&profile.address).unwrap(), 125_000);
        let change = scanner.spendable(&profile.address, 1, &[]).unwrap();
        assert_eq!(change.len(), 1);
        assert!(change[0].internal);
        assert_eq!(change[0].txid, prepared.txid);

        // ----- a second payment is prepared, then the owner sweeps -----
        let second = PaymentIntent::transfer("challenge-2", recipient.encode(NET), 50_000);
        let tip = chain.tip().unwrap();
        let planned = plan(NET, profile, &scanner, &second, &[], tip).unwrap();
        let waiting = prepare(NET, profile, &scanner, &planned, None).unwrap();
        check_prepared(NET, profile, &second, &waiting, tip).unwrap();

        let owner_key = profile.owner_key(&parties.owner_root).unwrap();
        let treasury = TAddress::P2pkh([0x77; 20]);
        let sweep = owner::withdraw(
            &chain,
            NET,
            profile,
            &owner_key,
            keys(),
            &treasury.encode(NET),
            Take::All,
            tip,
        )
        .unwrap();
        assert_eq!(
            (sweep.amount, sweep.fee, sweep.change),
            (110_000, 15_000, 0)
        );
        assert_eq!(sweep.nullifiers, waiting.nullifiers);
        assert_eq!(sweep.expiry_height, tip + NET.owner_expiry_delta);
        assert!(contains(
            &hex::decode(&sweep.tx).unwrap(),
            &treasury.script_pubkey()
        ));
        assert_eq!(chain.mempool().unwrap(), vec![sweep.txid.clone()]);
        let height = chain.mine(1);
        scanner.sync(&chain).unwrap();
        assert_eq!(scanner.balance(&profile.address).unwrap(), 0);
        // The conflict proof: the waiting payment's nullifier was mined by the sweep.
        let by = scanner.spent_by(&waiting.nullifiers[0]).unwrap();
        assert_eq!((by.txid.as_str(), by.height), (sweep.txid.as_str(), height));
        assert_ne!(by.txid, waiting.txid);

        // Nothing is left: a further withdrawal and a further payment are refused.
        let e = owner::withdraw(
            &chain,
            NET,
            profile,
            &owner_key,
            keys(),
            &treasury.encode(NET),
            Take::Amount(10_000),
            chain.tip().unwrap(),
        )
        .unwrap_err();
        assert_eq!(e.code(), "insufficient_funds");
        let e = plan(NET, profile, &scanner, &second, &[], chain.tip().unwrap()).unwrap_err();
        assert_eq!(e.code(), "insufficient_funds");
        // Another owner's key does not sign for this wallet.
        assert!(profile.owner_key(&KeyPair::generate()).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    });
}

fn mine_until(rpc: &ZebraRpc, txid: &str) -> u32 {
    for _ in 0..30 {
        match rpc.tx_status(txid).unwrap() {
            TxStatus::Mined { height, .. } => return height,
            TxStatus::Mempool => {
                rpc.generate(1).unwrap();
            }
            TxStatus::NotFound => panic!("the node does not know {txid}"),
        }
    }
    panic!("{txid} was not mined");
}

/// The gate of Z11.4 on a live Regtest node: a shielded wallet with a 2-of-2 key pays a
/// transparent recipient with the `OP_RETURN "AZC1" ‖ SHA-256(request id)` output, and the node
/// mines it.
#[test]
fn live_gate() {
    let Ok(url) = std::env::var("ALLOWIT_ZCASH_RPC") else {
        eprintln!("skipped: ALLOWIT_ZCASH_RPC is not set");
        return;
    };
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    on_big_stack(|| {
        let rpc = ZebraRpc::new(url);
        let faucet_path =
            env("ALLOWIT_ZCASH_FAUCET").unwrap_or_else(|| "../../localnet/data/faucet.key".into());
        let faucet = KeyPair::from_secret_hex(
            &std::fs::read_to_string(&faucet_path).expect("the faucet key file"),
        )
        .unwrap();
        let to = env("ALLOWIT_ZCASH_GATE_TO")
            .unwrap_or_else(|| TAddress::P2pkh(KeyPair::generate().public().hash160()).encode(NET));
        let amount: u64 = env("ALLOWIT_ZCASH_GATE_AMOUNT")
            .map(|a| a.parse().expect("amount in zatoshi"))
            .unwrap_or(250_000);
        let request_id = env("ALLOWIT_ZCASH_GATE_REQUEST")
            .unwrap_or_else(|| KeyPair::generate().public().to_hex()[2..34].to_string());

        let dir = temp_dir("live");
        let parties = create_wallet(&dir, rpc.tip().unwrap());
        let profile = &parties.profile;

        // ----- funding: faucet → fresh transparent key → the wallet's Orchard address -----
        let funding =
            fund_from_p2pkh(&rpc, NET, &faucet, keys(), &profile.address, 100_000_000).unwrap();
        let funding_height = mine_until(&rpc, &funding.txid);

        // ----- the host's scanner; it agrees with the spike's one-shot scan -----
        let mut scanner = Scanner::open(parties.host_dir.join("shielded-scan.json"));
        let fvk = profile.fvk().unwrap();
        scanner
            .add_wallet(&rpc, &profile.address, &fvk, profile.birthday)
            .unwrap();
        let report = scanner.sync(&rpc).unwrap();
        assert_eq!(scanner.balance(&profile.address).unwrap(), 100_000_000);
        let mut one_shot = scan::scan(
            &rpc,
            &[fvk.to_ivk(Scope::External), fvk.to_ivk(Scope::Internal)],
        )
        .unwrap();
        one_shot.mark_spent(&fvk);
        assert_eq!(one_shot.tip, report.tip);
        assert_eq!(one_shot.anchor(), scanner.anchor());
        assert_eq!(one_shot.leaves.len(), scanner.leaf_count());
        let notes = scanner.notes(&profile.address).unwrap();
        assert_eq!(notes.len(), one_shot.notes.len());
        for (a, b) in notes.iter().zip(&one_shot.notes) {
            assert_eq!((a.position, a.value), (b.position, b.note.value().inner()));
            assert_eq!(a.note().unwrap(), b.note);
            assert_eq!(a.txid, funding.txid);
        }

        // ----- the payment -----
        let intent = PaymentIntent::transfer(request_id.clone(), to.clone(), amount);
        let tip = rpc.tip().unwrap();
        let (prepared, bytes) = pay(&parties, &scanner, &intent, tip);
        assert_eq!(rpc.send(&bytes).unwrap(), prepared.txid);
        // `getrawmempool` lists the shielded transaction, and its nullifier is read from there.
        assert!(rpc.mempool().unwrap().contains(&prepared.txid));
        let pending = scanner.mempool_nullifiers(&rpc).unwrap();
        assert_eq!(pending.get(&prepared.nullifiers[0]), Some(&prepared.txid));
        let payment_height = mine_until(&rpc, &prepared.txid);

        // What the seller reads: `vout` of the verbose transaction.
        let verbose = rpc
            .call("getrawtransaction", json!([prepared.txid, 1]))
            .unwrap();
        let scripts: Vec<(String, u64)> = verbose["vout"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                (
                    o["scriptPubKey"]["hex"].as_str().unwrap().to_string(),
                    o["valueZat"].as_u64().unwrap(),
                )
            })
            .collect();
        let recipient_script = TAddress::decode(&to, NET).unwrap().script_pubkey();
        assert!(scripts.contains(&(hex::encode(&recipient_script), amount)));
        assert!(scripts.contains(&(hex::encode(request_data_script(&request_id)), 0)));
        assert_eq!(scripts.len(), 2);

        scanner.sync(&rpc).unwrap();
        let by = scanner.spent_by(&prepared.nullifiers[0]).unwrap().clone();
        assert_eq!(
            (by.txid.as_str(), by.height),
            (prepared.txid.as_str(), payment_height)
        );
        let left = 100_000_000 - amount - prepared.fee;
        assert_eq!(scanner.balance(&profile.address).unwrap(), left);

        // ----- the owner sweeps the rest with the whole key, alone -----
        let owner_key = profile.owner_key(&parties.owner_root).unwrap();
        let treasury = TAddress::P2pkh(KeyPair::generate().public().hash160()).encode(NET);
        let sweep = owner::withdraw(
            &rpc,
            NET,
            profile,
            &owner_key,
            keys(),
            &treasury,
            Take::All,
            rpc.tip().unwrap(),
        )
        .unwrap();
        let sweep_height = mine_until(&rpc, &sweep.txid);
        scanner.sync(&rpc).unwrap();
        assert_eq!(scanner.balance(&profile.address).unwrap(), 0);
        assert_eq!(sweep.amount, left - sweep.fee);

        let facts = json!({
            "wallet": profile.address,
            "funding_coin_txid": funding.coin_txid,
            "funding_txid": funding.txid,
            "funding_height": funding_height,
            "funding_fee": funding.fee,
            "request_id": request_id,
            "to": to,
            "amount": amount,
            "payment_txid": prepared.txid,
            "payment_height": payment_height,
            "payment_fee": prepared.fee,
            "payment_change": prepared.change,
            "payment_size": bytes.len(),
            "payment_expiry": prepared.expiry_height,
            "sweep_txid": sweep.txid,
            "sweep_height": sweep_height,
            "sweep_amount": sweep.amount,
            "sweep_fee": sweep.fee,
            "sweep_to": treasury,
        });
        eprintln!("{}", serde_json::to_string_pretty(&facts).unwrap());
        if let Some(out) = env("ALLOWIT_ZCASH_GATE_OUT") {
            std::fs::write(out, serde_json::to_vec_pretty(&facts).unwrap()).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    });
}
