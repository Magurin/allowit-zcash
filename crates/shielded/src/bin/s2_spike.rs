//! Spike S2 against a live Regtest node: Custody Z with a 2-of-2 FROST split of an Orchard
//! spend authorizing key. Prints a Markdown record of the run.
//!
//! ```text
//! cargo run -p allowit-zcash-shielded --bin s2-spike -- [--rpc URL] [--faucet PATH] [--out PATH]
//! ```
//!
//! Every key is generated in memory; the faucet key is read from `localnet/data/faucet.key`.

use std::{collections::BTreeMap, fmt::Write as _, time::Instant};

use allowit_zcash::{
    address::TAddress,
    chain::{Chain, TxStatus, ZebraRpc, mature},
    keys::KeyPair,
    network::REGTEST,
    owner,
};
use allowit_zcash_shielded::{
    binding_memo,
    build::{self, Keys, Payment, TransparentCoin},
    inspect::{PcztView, check_expiry, inspect, zip317_orchard_fee},
    keys::{OwnerKey, PlainAccount, WalletView, share_scalar, sign_with_scalar},
    memo_binds,
    scan::{self, FoundNote},
    sign,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use orchard::note::ExtractedNoteCommitment;
use pczt::Pczt;
use serde_json::json;
use zcash_primitives::transaction::fees::zip317;
use zcash_protocol::{consensus::BlockHeight, memo::MemoBytes};

/// The transparent coin that funds the wallet: 1 ZEC.
const FUND_COIN: u64 = 100_000_000;
/// The agent's payment to the recipient.
const PAYMENT: u64 = 12_345_670;
/// Blocks a prepared transaction stays valid, as in the transparent rail.
const EXPIRY_DELTA: u32 = 20;

struct Args {
    rpc: String,
    faucet: String,
    out: Option<String>,
}

fn args() -> Result<Args> {
    let mut a = Args {
        rpc: "http://127.0.0.1:18232".into(),
        faucet: "localnet/data/faucet.key".into(),
        out: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().with_context(|| format!("{k} needs a value"))?;
        match k.as_str() {
            "--rpc" => a.rpc = v,
            "--faucet" => a.faucet = v,
            "--out" => a.out = Some(v),
            _ => bail!("unknown argument {k}"),
        }
    }
    Ok(a)
}

/// The Markdown record.
#[derive(Default)]
struct Record(String);

impl Record {
    fn h(&mut self, title: &str) {
        let _ = writeln!(self.0, "\n### {title}\n");
        eprintln!("== {title}");
    }
    fn line(&mut self, s: impl AsRef<str>) {
        let _ = writeln!(self.0, "{}", s.as_ref());
        eprintln!("   {}", s.as_ref());
    }
    fn row(&mut self, k: &str, v: impl std::fmt::Display) {
        self.line(format!("| {k} | {v} |"));
    }
    fn table(&mut self) {
        self.line("| Item | Value |");
        self.line("| --- | --- |");
    }
}

fn wait_mined(rpc: &ZebraRpc, txid: &str) -> Result<(u32, u32)> {
    for _ in 0..30 {
        match rpc.tx_status(txid)? {
            TxStatus::Mined {
                height,
                confirmations,
            } => return Ok((height, confirmations)),
            TxStatus::Mempool => {
                rpc.generate(1)?;
            }
            TxStatus::NotFound => bail!("the node does not know {txid}"),
        }
    }
    bail!("{txid} was not mined")
}

fn send(rpc: &ZebraRpc, bytes: &[u8]) -> Result<String> {
    rpc.send_raw(&hex::encode(bytes))
        .map_err(|e| anyhow!("sendrawtransaction: {e}"))
}

fn addr_hex(a: &orchard::Address) -> String {
    hex::encode(a.to_raw_address_bytes())
}

fn short(h: &str) -> String {
    if h.len() > 20 {
        format!("{}…{}", &h[..10], &h[h.len() - 8..])
    } else {
        h.to_string()
    }
}

fn view_table(
    rec: &mut Record,
    who: &str,
    v: &PcztView,
    recipient: &orchard::Address,
    change: &orchard::Address,
) {
    rec.line(format!(
        "{who}: {} actions, fee {} zat (ZIP 317: {} zat), expiry height {}, branch {:08x}",
        v.n_actions, v.fee, v.zip317_fee, v.expiry_height, v.consensus_branch_id
    ));
    rec.line("");
    rec.line("| Action | Kind | Recipient | Value (zat) | Memo (first 37 bytes) |");
    rec.line("| --- | --- | --- | --- | --- |");
    for s in &v.spends {
        rec.line(format!(
            "| {} | spend of a wallet note, nullifier and rk checked | — | {} | — |",
            s.action, s.value
        ));
    }
    for o in &v.outputs {
        let to = if o.recipient == recipient.to_raw_address_bytes() {
            "the requested recipient"
        } else if o.recipient == change.to_raw_address_bytes() {
            "the wallet's change address"
        } else {
            "unknown"
        };
        let kind = if o.change {
            "change (internal key)"
        } else {
            "payment (recovered with the wallet's ovk)"
        };
        rec.line(format!(
            "| {} | {kind}, cmx checked | {to} | {} | `{}` |",
            o.action,
            o.value,
            hex::encode(&o.memo[..37])
        ));
    }
    for p in &v.padding {
        rec.line(format!(
            "| {p} | padding (dummy spend, zero output) | — | 0 | — |"
        ));
    }
    rec.line("");
}

/// The checks a signer makes before it signs, against its own copy of the request.
fn signer_checks(
    v: &PcztView,
    wallet: &WalletView,
    recipient: &orchard::Address,
    amount: u64,
    request_id: &str,
    max_expiry: u32,
) -> Result<()> {
    ensure!(v.spends.len() == 1, "one wallet spend");
    let payments: Vec<_> = v.outputs.iter().filter(|o| !o.change).collect();
    ensure!(payments.len() == 1, "exactly one payment");
    let p = payments[0];
    ensure!(p.recipient == recipient.to_raw_address_bytes(), "recipient");
    ensure!(p.value == amount, "amount");
    ensure!(p.ovk_recovered, "the wallet's ovk recovers the payment");
    ensure!(memo_binds(&p.memo, request_id), "memo binding");
    for c in v.outputs.iter().filter(|o| o.change) {
        ensure!(
            c.recipient == wallet.change_address().to_raw_address_bytes(),
            "change goes to the wallet"
        );
    }
    ensure!(v.fee == v.zip317_fee, "fee is the ZIP 317 fee");
    check_expiry(v.expiry_height, max_expiry)?;
    Ok(())
}

fn find_note<'a>(notes: impl Iterator<Item = &'a FoundNote>, txid: &str) -> Result<FoundNote> {
    let mut found: Vec<_> = notes.filter(|n| n.txid == txid).cloned().collect();
    ensure!(
        found.len() == 1,
        "one note of {txid}, found {}",
        found.len()
    );
    Ok(found.remove(0))
}

fn main() -> Result<()> {
    // Orchard proving and the PCZT types overflow Windows' 1 MB main-thread stack in an
    // unoptimized build: the spike runs on a thread with a larger stack.
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(run)?
        .join()
        .map_err(|_| anyhow!("the spike thread panicked"))?
}

fn run() -> Result<()> {
    let args = args()?;
    let rpc = ZebraRpc::new(args.rpc.clone());
    let mut rec = Record::default();
    let started = Instant::now();

    // ----- node -----
    let info = rpc.call("getblockchaininfo", json!([]))?;
    let next_branch = info["consensus"]["nextblock"]
        .as_str()
        .unwrap_or("?")
        .to_string();
    let tip0 = rpc.tip_height()?;
    let params = build::regtest();
    let version = build::orchard_bundle_version(&params, tip0 + 1)?;
    let marginal = u64::from(zip317::marginal_fee(
        &params,
        BlockHeight::from_u32(tip0 + 1),
    ));
    rec.h("Node and epoch");
    rec.table();
    rec.row("RPC", &args.rpc);
    rec.row("Tip at start", tip0);
    rec.row(
        "Consensus branch of the next block",
        format!("`{next_branch}`"),
    );
    rec.row(
        "Orchard bundle version",
        format!(
            "{:?}, circuit {:?}",
            version.protocol_version(),
            version.circuit_version()
        ),
    );
    rec.row(
        "ZIP 317 marginal fee (zcash_primitives `marginal_fee`)",
        format!("{marginal} zat"),
    );
    ensure!(next_branch == "c8e71055", "the next block is not NU6");
    let t = Instant::now();
    let keys = Keys::build(version);
    rec.row(
        "Proving and verifying keys built in",
        format!("{:.1} s", t.elapsed().as_secs_f64()),
    );

    // ----- 1. owner as dealer -----
    let owner = OwnerKey::generate();
    let split = owner.split()?;
    let wallet = WalletView::new(owner.fvk().clone());
    rec.h("1. Owner key and 2-of-2 split");
    rec.table();
    rec.row(
        "ak (FROST group key)",
        format!("`{}`", hex::encode(owner.ak_bytes())),
    );
    rec.row(
        "Group key from `frost_core::keys::split`",
        format!(
            "`{}` (equal to ak)",
            hex::encode(
                split
                    .public
                    .verifying_key()
                    .serialize()
                    .map_err(|e| anyhow!("{e}"))?
            )
        ),
    );
    rec.row(
        "Agent share",
        format!(
            "identifier `{}`, verifying share `{}`",
            hex::encode(split.agent.identifier().serialize()),
            short(&hex::encode(
                split
                    .agent
                    .verifying_share()
                    .serialize()
                    .map_err(|e| anyhow!("{e}"))?
            ))
        ),
    );
    rec.row(
        "Server share",
        format!(
            "identifier `{}`, verifying share `{}`",
            hex::encode(split.server.identifier().serialize()),
            short(&hex::encode(
                split
                    .server
                    .verifying_share()
                    .serialize()
                    .map_err(|e| anyhow!("{e}"))?
            ))
        ),
    );
    rec.row("min_signers", split.agent.min_signers());
    rec.row(
        "Wallet address (raw Orchard, 43 bytes)",
        format!("`{}`", addr_hex(&wallet.address())),
    );

    // ----- 2. funding -----
    rec.h("2. Funding the wallet");
    let faucet = KeyPair::from_secret_hex(
        &std::fs::read_to_string(&args.faucet).with_context(|| format!("read {}", args.faucet))?,
    )?;
    let faucet_addr = TAddress::P2pkh(faucet.public().hash160()).encode(&REGTEST);
    let funder = KeyPair::generate();
    let funder_addr = TAddress::P2pkh(funder.public().hash160()).encode(&REGTEST);
    let tip = rpc.tip_height()?;
    let utxos = mature(rpc.utxos(&faucet_addr)?, tip);
    let pre = owner::pay_from_p2pkh(&REGTEST, &faucet, &utxos, &funder_addr, FUND_COIN, tip)?;
    let pre_txid = rpc.send_raw(&pre.tx.to_hex())?;
    let (pre_h, _) = wait_mined(&rpc, &pre_txid)?;
    rec.table();
    rec.row(
        "Faucet to a fresh transparent key (rail `pay_from_p2pkh`)",
        format!("`{pre_txid}`, {FUND_COIN} zat, mined at {pre_h}"),
    );
    let coin = TransparentCoin {
        txid: pre.tx.txid(),
        index: 0,
        value: FUND_COIN,
        key: secp256k1::SecretKey::from_secret_bytes(
            hex::decode(funder.secret_hex())?
                .try_into()
                .map_err(|_| anyhow!("key length"))?,
        )?,
    };
    let tip = rpc.tip_height()?;
    let t = Instant::now();
    let (fund_tx, fund_fee) = build::fund(&params, &keys, tip + 1, &coin, wallet.address())?;
    let fund_build = t.elapsed().as_secs_f64();
    let fund_bytes = build::tx_bytes(&fund_tx)?;
    let fund_txid = send(&rpc, &fund_bytes)?;
    ensure!(fund_txid == build::txid_display(&fund_tx), "txid");
    let (fund_h, _) = wait_mined(&rpc, &fund_txid)?;
    let fund_actions = fund_tx
        .orchard_bundle()
        .map(|b| b.actions().len())
        .unwrap_or(0);
    rec.row(
        "Transparent coin to the wallet's Orchard address (PCZT roles)",
        format!("`{fund_txid}`, mined at {fund_h}"),
    );
    rec.row(
        "Funding size, fee",
        format!(
            "{} bytes, {fund_fee} zat (1 transparent input, {fund_actions} Orchard actions: {} logical actions)",
            fund_bytes.len(),
            1 + fund_actions
        ),
    );
    rec.row(
        "Funding PCZT built and proved in",
        format!("{fund_build:.1} s"),
    );

    // ----- 3. note and witness -----
    rec.h("3. Finding the note and its witness");
    let t = Instant::now();
    let mut s = scan::scan(&rpc, &wallet.ivks())?;
    s.mark_spent(&wallet.fvk);
    let note = find_note(s.unspent(), &fund_txid)?;
    let anchor = s.anchor();
    let node_root = scan::block_orchard_root(&rpc, s.tip)?;
    let tree_root = scan::treestate_orchard_root(&rpc, s.tip)?;
    let witness = s.witness(note.position)?;
    let cmx: ExtractedNoteCommitment = note.note.commitment().into();
    ensure!(
        witness.root(cmx) == anchor,
        "the witness does not reach the anchor"
    );
    ensure!(
        hex::encode(anchor.to_bytes()) == node_root,
        "anchor vs finalorchardroot"
    );
    ensure!(node_root == tree_root, "finalorchardroot vs z_gettreestate");
    rec.table();
    rec.row(
        "Scan",
        format!(
            "blocks 1..={}, {} with Orchard actions read, {} leaves, {:.1} s",
            s.tip,
            s.blocks_read.len(),
            s.leaves.len(),
            t.elapsed().as_secs_f64()
        ),
    );
    rec.row(
        "Note",
        format!(
            "{} zat at tree position {}, action {} of `{}`",
            note.note.value().inner(),
            note.position,
            note.action_index,
            short(&note.txid)
        ),
    );
    rec.row(
        "Computed root = `finalorchardroot` = `z_gettreestate` finalRoot",
        format!("`{tree_root}` at height {}", s.tip),
    );
    rec.row("Witness", "the auth path from the leaves reaches that root");

    // ----- 4. payment with two shares -----
    rec.h("4. Payment signed by agent and server (re-randomized FROST)");
    let seller = PlainAccount::generate();
    let request_id = hex::encode(rand_bytes::<16>());
    let memo = binding_memo(&request_id);
    let tip = rpc.tip_height()?;
    let expiry = tip + EXPIRY_DELTA;
    let t = Instant::now();
    let prepared = build::prepare_spend(
        &params,
        &keys,
        tip + 1,
        Some(expiry),
        &wallet.fvk,
        note.note,
        witness,
        anchor,
        &[Payment {
            to: seller.address(),
            value: PAYMENT,
            memo: MemoBytes::from_bytes(&memo).map_err(|e| anyhow!("memo: {e:?}"))?,
        }],
        Some(wallet.change_address()),
    )?;
    let prep_secs = t.elapsed().as_secs_f64();
    let pczt_bytes = prepared
        .pczt
        .clone()
        .serialize()
        .map_err(|e| anyhow!("serialize: {e:?}"))?;
    rec.table();
    rec.row("Request id", format!("`{request_id}`"));
    rec.row(
        "Memo",
        format!(
            "`{}` (0xFF, \"AZC1\", SHA-256 of the request id)",
            hex::encode(&memo)
        ),
    );
    rec.row(
        "Recipient (raw Orchard)",
        format!("`{}`", addr_hex(&seller.address())),
    );
    rec.row(
        "Server prepares: Creator, IO finalizer, Prover",
        format!(
            "{prep_secs:.1} s, PCZT of {} bytes, fee {} zat",
            pczt_bytes.len(),
            prepared.fee
        ),
    );
    rec.line("");

    // Each signer parses the bytes and checks them against its own copy of the request.
    let mut sighashes = BTreeMap::new();
    let mut views = BTreeMap::new();
    for who in ["Agent", "Server"] {
        let p = Pczt::parse(&pczt_bytes).map_err(|e| anyhow!("parse: {e:?}"))?;
        let v = inspect(&p, &wallet.fvk, marginal)?;
        signer_checks(&v, &wallet, &seller.address(), PAYMENT, &request_id, expiry)?;
        view_table(
            &mut rec,
            who,
            &v,
            &seller.address(),
            &wallet.change_address(),
        );
        sighashes.insert(who, build::shielded_sighash(&p)?);
        views.insert(who, v);
    }
    let sighash = sighashes["Agent"];
    ensure!(
        sighash == sighashes["Server"],
        "agent and server computed different sighashes"
    );
    let spend = views["Agent"].spends[0].clone();
    ensure!(
        spend.action == prepared.spend_actions[0],
        "spend action index"
    );
    ensure!(
        sign::randomized_key(&split.public, &spend.alpha)? == spend.rk,
        "ak + [alpha]G is not the action's rk"
    );
    rec.table();
    rec.row(
        "ZIP 244 shielded sighash (agent = server)",
        format!("`{}`", hex::encode(sighash)),
    );
    rec.row(
        "Spend action, rk",
        format!("{}, `{}`", spend.action, hex::encode(spend.rk)),
    );
    rec.row("Both check", "ak + [alpha] G = rk (alpha from the PCZT)");

    // Round 1: each signer commits.
    let (agent_nonces, agent_commitments) = sign::round1(&split.agent);
    let (server_nonces, server_commitments) = sign::round1(&split.server);
    let package = sign::signing_package(
        BTreeMap::from([
            (*split.agent.identifier(), agent_commitments),
            (*split.server.identifier(), server_commitments),
        ]),
        &sighash,
    );
    // Round 2: each signer checks the package and alpha, then signs.
    let agent_share = sign::round2(
        &split.agent,
        agent_nonces,
        &package,
        &spend.alpha,
        &spend.rk,
        &sighash,
    )?;
    let server_share = sign::round2(
        &split.server,
        server_nonces,
        &package,
        &spend.alpha,
        &spend.rk,
        &sighash,
    )?;
    let sig = sign::aggregate(
        &package,
        &BTreeMap::from([
            (*split.agent.identifier(), agent_share),
            (*split.server.identifier(), server_share),
        ]),
        &split.public,
        &spend.alpha,
    )?;
    sign::verify_spend_auth(&spend.rk, &sighash, &sig)?;
    rec.row("FROST round 1", "two commitments (hiding, binding nonces)");
    rec.row(
        "FROST round 2",
        "two signature shares with the randomizer alpha",
    );
    rec.row(
        "Aggregate",
        format!("`{}`, verifies under rk", short(&hex::encode(sig))),
    );

    // ----- 6. one share alone -----
    rec.h("6. One share alone");
    rec.table();
    let (n1, c1) = sign::round1(&split.agent);
    let solo = sign::signing_package(BTreeMap::from([(*split.agent.identifier(), c1)]), &sighash);
    let solo_result = sign::round2(&split.agent, n1, &solo, &spend.alpha, &spend.rk, &sighash)
        .and_then(|share| {
            sign::aggregate(
                &solo,
                &BTreeMap::from([(*split.agent.identifier(), share)]),
                &split.public,
                &spend.alpha,
            )
        });
    rec.row(
        "Agent alone runs both rounds and aggregates",
        match &solo_result {
            Ok(_) => "a signature (unexpected)".to_string(),
            Err(e) => format!("refused: `{e}`"),
        },
    );
    ensure!(solo_result.is_err(), "one share produced a signature");
    let forged_agent = sign_with_scalar(&share_scalar(&split.agent)?, &spend.alpha, &sighash);
    let forged_server = sign_with_scalar(&share_scalar(&split.server)?, &spend.alpha, &sighash);
    for (who, forged) in [("agent", &forged_agent), ("server", &forged_server)] {
        let v = sign::verify_spend_auth(&spend.rk, &sighash, forged);
        rec.row(
            &format!("The {who}'s share used as a whole RedPallas key"),
            match &v {
                Ok(()) => "verifies (unexpected)".into(),
                Err(e) => format!("does not verify under rk: `{e}`"),
            },
        );
        ensure!(v.is_err(), "a share alone verified");
    }
    let refused = build::apply_signature(prepared.pczt.clone(), spend.action, forged_agent);
    rec.row(
        "PCZT Signer `apply_orchard_signature` with the agent's forged signature",
        match &refused {
            Ok(_) => "accepted (unexpected)".into(),
            Err(e) => format!("refused: `{e}`"),
        },
    );
    ensure!(refused.is_err(), "the PCZT accepted a forged signature");

    // Finalize the real transaction, then send a copy carrying the forged signature first.
    let signed = build::apply_signature(prepared.pczt.clone(), spend.action, sig)?;
    let pay_tx = build::extract(signed, &keys)?;
    let pay_bytes = build::tx_bytes(&pay_tx)?;
    let n_actions = pay_tx
        .orchard_bundle()
        .map(|b| b.actions().len())
        .unwrap_or(0);
    let tampered = build::tamper_spend_auth_sig(&pay_bytes, n_actions, spend.action, &forged_agent);
    ensure!(
        scan::parse_tx(&tampered)?.txid() == pay_tx.txid(),
        "the v5 txid does not cover signatures"
    );
    let node_says = send(&rpc, &tampered);
    rec.row(
        "The node, sent the payment with the agent's signature in place of the aggregate",
        match &node_says {
            Ok(t) => format!("accepted `{t}` (unexpected)"),
            Err(e) => format!("refused: `{e}`"),
        },
    );
    ensure!(node_says.is_err(), "the node accepted a forged signature");
    // Which check failed: the proof does not cover signatures, so verify the parts locally.
    let tampered_tx = scan::parse_tx(&tampered)?;
    let tb = tampered_tx.orchard_bundle().context("orchard bundle")?;
    let proof_ok = tb.verify_proof(&keys.vk).is_ok();
    let action = &tb.actions()[spend.action];
    let sig_ok = action.rk().verify(&sighash, action.authorization()).is_ok();
    rec.row(
        "The same tampered bytes checked locally with `orchard`",
        format!(
            "Halo2 proof {}, spend authorization signature of action {} {}",
            if proof_ok { "valid" } else { "invalid" },
            spend.action,
            if sig_ok { "valid" } else { "invalid" }
        ),
    );
    ensure!(proof_ok && !sig_ok, "only the signature should fail");

    // ----- 4 (end). broadcast -----
    rec.h("4 (end). Broadcast of the two-share payment");
    let pay_txid = send(&rpc, &pay_bytes)?;
    ensure!(pay_txid == build::txid_display(&pay_tx), "txid");
    let (pay_h, _) = wait_mined(&rpc, &pay_txid)?;
    rec.table();
    rec.row("Payment", format!("`{pay_txid}`, mined at {pay_h}"));
    rec.row(
        "Size, fee",
        format!(
            "{} bytes, {} zat ({n_actions} Orchard actions)",
            pay_bytes.len(),
            prepared.fee
        ),
    );
    let seller_scan = scan::scan(&rpc, &[seller.fvk.to_ivk(orchard::keys::Scope::External)])?;
    let got = find_note(seller_scan.notes.iter(), &pay_txid)?;
    ensure!(got.note.value().inner() == PAYMENT, "recipient amount");
    ensure!(memo_binds(&got.memo, &request_id), "recipient memo");
    rec.row(
        "The recipient's scan",
        format!(
            "one note of {} zat, memo binds request `{}`",
            got.note.value().inner(),
            short(&request_id)
        ),
    );

    // ----- 5. owner sweep -----
    rec.h("5. Owner sweep with the whole key");
    let mut s = scan::scan(&rpc, &wallet.ivks())?;
    s.mark_spent(&wallet.fvk);
    let change = find_note(s.unspent(), &pay_txid)?;
    ensure!(change.ivk_index == 1, "the change note is internal");
    let owner_wallet = PlainAccount::generate();
    let tip = rpc.tip_height()?;
    let sweep_fee = zip317_orchard_fee(marginal, 2);
    let sweep_value = change.note.value().inner() - sweep_fee;
    let witness = s.witness(change.position)?;
    let t = Instant::now();
    let sweep = build::prepare_spend(
        &params,
        &keys,
        tip + 1,
        Some(tip + EXPIRY_DELTA),
        &wallet.fvk,
        change.note,
        witness,
        s.anchor(),
        &[Payment {
            to: owner_wallet.address(),
            value: sweep_value,
            memo: MemoBytes::empty(),
        }],
        None,
    )?;
    let sv = inspect(&sweep.pczt, &wallet.fvk, marginal)?;
    let sspend = sv.spends[0].clone();
    let ssighash = build::shielded_sighash(&sweep.pczt)?;
    let owner_sig = owner.sign_spend(&sspend.alpha, &ssighash);
    let sweep_tx = build::extract(
        build::apply_signature(sweep.pczt, sspend.action, owner_sig)?,
        &keys,
    )?;
    let sweep_secs = t.elapsed().as_secs_f64();
    let sweep_bytes = build::tx_bytes(&sweep_tx)?;
    let sweep_txid = send(&rpc, &sweep_bytes)?;
    let (sweep_h, _) = wait_mined(&rpc, &sweep_txid)?;
    let owner_scan = scan::scan(
        &rpc,
        &[owner_wallet.fvk.to_ivk(orchard::keys::Scope::External)],
    )?;
    let swept = find_note(owner_scan.notes.iter(), &sweep_txid)?;
    rec.table();
    rec.row(
        "Change note",
        format!(
            "{} zat at position {}",
            change.note.value().inner(),
            change.position
        ),
    );
    rec.row(
        "Owner signs alone",
        "plain RedPallas: (ask + alpha) signs the sighash; no share, no agent, no server",
    );
    rec.row("Sweep", format!("`{sweep_txid}`, mined at {sweep_h}"));
    rec.row(
        "Size, fee",
        format!(
            "{} bytes, {} zat ({} Orchard actions), built in {sweep_secs:.1} s",
            sweep_bytes.len(),
            sweep.fee,
            sv.n_actions
        ),
    );
    rec.row(
        "The owner's own wallet holds",
        format!("{} zat", swept.note.value().inner()),
    );

    rec.h("Summary");
    rec.table();
    rec.row("Funding", format!("`{fund_txid}`"));
    rec.row("Two-share payment", format!("`{pay_txid}`"));
    rec.row("Owner sweep", format!("`{sweep_txid}`"));
    rec.row(
        "Run time",
        format!("{:.0} s", started.elapsed().as_secs_f64()),
    );

    if let Some(path) = &args.out {
        std::fs::write(path, &rec.0)?;
    }
    println!("{}", rec.0);
    Ok(())
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    use rand_core_06::RngCore;
    let mut b = [0u8; N];
    rand_core_06::OsRng.fill_bytes(&mut b);
    b
}
