//! What the agent and the server read and check in a PCZT before they sign.
//!
//! Each party parses the PCZT bytes itself and, with the wallet's full viewing key:
//!
//! - for each spend: the note value, that the nullifier and `rk` follow from the note and the
//!   wallet's key (`Spend::verify_nullifier`, `Spend::verify_rk`), and the `alpha` to sign with;
//! - for each output: recipient, value and the note's `rseed`, checked against the note
//!   commitment (`Output::verify_note_commitment`), and `cv_net` against the value and trapdoor
//!   (`Action::verify_cv_net`). The memo of a payment is read the way its recipient will read
//!   it, from what the PCZT discloses: the note built from the disclosed recipient, value and
//!   `rseed` gives `esk`, the shared secret with the recipient's `pk_d` decrypts the note
//!   ciphertext, and the result must be that note ([`disclosed_memo`]). When the wallet's outgoing
//!   viewing key also recovers the output, both readings must agree. Change is read with the
//!   wallet's internal incoming viewing key;
//! - no transparent, Sapling or other non-Orchard part: a signer refuses the PCZT otherwise, since
//!   its Orchard-only reading would not see where such value goes;
//! - the action count: exactly `max(2, wallet spends, outputs)` ([`expected_actions`]), so that no
//!   extra dummy action inflates the fee;
//! - the fee: spends minus outputs, against ZIP 317 for that expected action count;
//! - the expiry height (above zero, at most the signer's limit: `check_expiry`) and the
//!   consensus branch;
//! - the sighash, computed by its own Signer role, which it then signs.
//!
//! `pczt` has no memo rule: the memo check is ours.
//!
//! A payment of task Z11 pays a transparent recipient from the shielded wallet, or (Z11.9) an
//! Orchard recipient with the request binding in the memo. [`inspect_parts`]
//! reads such a PCZT: Orchard as above, the transparent outputs as they are (value and script),
//! and no transparent input, Sapling or Ironwood part. [`inspect`] is the Orchard-only reading
//! of the spike.

use std::convert::Infallible;

use anyhow::{Result, anyhow, bail};
use orchard::{
    Note,
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope},
    note::Rho,
    note_encryption::OrchardDomain,
    pczt::{Action, Bundle},
};
use pasta_curves::pallas;
use pczt::{Pczt, roles::verifier::Verifier};
use zcash_note_encryption::{Domain, try_output_recovery_with_pkd_esk};

/// A spend as a signer sees it.
#[derive(Clone, Debug)]
pub struct SpendView {
    pub action: usize,
    pub value: u64,
    pub rk: [u8; 32],
    pub alpha: pallas::Scalar,
    /// The nullifier the spend reveals, checked against the note and the wallet's key.
    pub nullifier: [u8; 32],
}

/// A transparent output of the PCZT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransparentOut {
    pub value: u64,
    pub script: Vec<u8>,
}

/// An output as a signer sees it.
#[derive(Clone, Debug)]
pub struct OutputView {
    pub action: usize,
    pub recipient: [u8; 43],
    pub value: u64,
    pub memo: [u8; 512],
    /// The output goes back to the wallet (decrypted with its internal key).
    pub change: bool,
    /// The wallet's outgoing viewing key recovers the output: external for a payment, internal
    /// for change. Without it the owner keeps no outgoing record of the output; a payment check
    /// refuses such a valued output (`crate::payment::check_prepared`).
    pub ovk_recovered: bool,
}

/// Everything a signer reads from a PCZT, after every check passed.
#[derive(Clone, Debug)]
pub struct PcztView {
    pub spends: Vec<SpendView>,
    pub outputs: Vec<OutputView>,
    /// Actions that carry neither a wallet spend nor a readable output (padding).
    pub padding: Vec<usize>,
    pub n_actions: usize,
    /// Transparent outputs in transaction order (none in an Orchard-only PCZT).
    pub transparent_outputs: Vec<TransparentOut>,
    /// Orchard spends minus Orchard outputs minus transparent outputs.
    pub fee: u64,
    pub zip317_fee: u64,
    pub expiry_height: u32,
    pub consensus_branch_id: u32,
    pub tx_version: u32,
    pub version_group_id: u32,
}

/// The number of actions of an Orchard bundle with `spends` wallet spends and `outputs` outputs:
/// the builder pairs them and pads to two, `max(2, spends, outputs)`. A signer accepts no other
/// count: every extra dummy action is one more logical action of ZIP 317 paid by the wallet.
pub fn expected_actions(spends: usize, outputs: usize) -> usize {
    spends
        .max(outputs)
        .max(zcash_primitives::transaction::fees::zip317::GRACE_ACTIONS)
}

/// ZIP 317 for an Orchard-only transaction: marginal fee times max(2, actions). The marginal
/// fee is 5,000 zat before ZIP 2009 (NU7 on a regtest network) and 1,000 zat after.
pub fn zip317_orchard_fee(marginal_fee: u64, n_actions: usize) -> u64 {
    marginal_fee
        * (n_actions.max(zcash_primitives::transaction::fees::zip317::GRACE_ACTIONS) as u64)
}

/// ZIP 317 for a transaction with Orchard actions and transparent outputs and no transparent
/// input: marginal fee times max(2, ⌈output bytes / 34⌉ + actions). An output takes 8 bytes of
/// value, the compact size of its script length and the script.
pub fn zip317_fee(marginal_fee: u64, output_script_lens: &[usize], n_actions: usize) -> u64 {
    let bytes: usize = output_script_lens
        .iter()
        .map(|len| 8 + if *len < 253 { 1 } else { 3 } + len)
        .sum();
    let logical = bytes.div_ceil(34) + n_actions;
    marginal_fee * (logical.max(zcash_primitives::transaction::fees::zip317::GRACE_ACTIONS) as u64)
}

/// Refuses a PCZT with a transparent input, a Sapling part or an Ironwood action. Transparent
/// outputs are allowed: the caller reads and prices them.
pub fn check_shielded_source(pczt: &Pczt) -> Result<()> {
    let t = pczt.transparent();
    if !t.inputs().is_empty() || !t.pq_inputs().is_empty() || !t.pq_outputs().is_empty() {
        bail!(
            "the PCZT has a transparent input or a post-quantum transparent part ({} inputs)",
            t.inputs().len() + t.pq_inputs().len()
        );
    }
    let s = pczt.sapling();
    if !s.spends().is_empty() || !s.outputs().is_empty() || *s.value_sum() != 0 {
        bail!(
            "the PCZT has a Sapling part ({} spends, {} outputs)",
            s.spends().len(),
            s.outputs().len()
        );
    }
    if !pczt.ironwood().actions().is_empty() {
        bail!("the PCZT has Ironwood actions");
    }
    Ok(())
}

/// Refuses a PCZT with a transparent input or output, a Sapling spend, output or value, or an
/// Ironwood action: the signers read and price Orchard only.
pub fn check_orchard_only(pczt: &Pczt) -> Result<()> {
    let t = pczt.transparent();
    if !t.inputs().is_empty()
        || !t.outputs().is_empty()
        || !t.pq_inputs().is_empty()
        || !t.pq_outputs().is_empty()
    {
        bail!(
            "the PCZT has a transparent part ({} inputs, {} outputs)",
            t.inputs().len(),
            t.outputs().len()
        );
    }
    let s = pczt.sapling();
    if !s.spends().is_empty() || !s.outputs().is_empty() || *s.value_sum() != 0 {
        bail!(
            "the PCZT has a Sapling part ({} spends, {} outputs)",
            s.spends().len(),
            s.outputs().len()
        );
    }
    if !pczt.ironwood().actions().is_empty() {
        bail!("the PCZT has Ironwood actions");
    }
    Ok(())
}

/// The expiry a signer accepts: a height above zero (zero means the transaction never expires)
/// and at most `max_expiry`.
pub fn check_expiry(expiry_height: u32, max_expiry: u32) -> Result<()> {
    if expiry_height == 0 {
        bail!("the transaction never expires (expiry height 0)");
    }
    if expiry_height > max_expiry {
        bail!("expiry height {expiry_height} is past the limit {max_expiry}");
    }
    Ok(())
}

/// Parses and checks an Orchard-only PCZT with the wallet's full viewing key.
pub fn inspect(pczt: &Pczt, fvk: &FullViewingKey, marginal_fee: u64) -> Result<PcztView> {
    check_orchard_only(pczt)?;
    inspect_parts(pczt, fvk, marginal_fee)
}

/// Parses and checks a PCZT that spends from the shielded wallet and may pay transparent
/// outputs: every Orchard check of [`inspect`], and the transparent outputs listed and counted in
/// the fee.
pub fn inspect_parts(pczt: &Pczt, fvk: &FullViewingKey, marginal_fee: u64) -> Result<PcztView> {
    check_shielded_source(pczt)?;
    let transparent_outputs: Vec<TransparentOut> = pczt
        .transparent()
        .outputs()
        .iter()
        .map(|o| TransparentOut {
            value: *o.value(),
            script: o.script_pubkey().clone(),
        })
        .collect();
    let global = Global {
        expiry_height: *pczt.global().expiry_height(),
        consensus_branch_id: *pczt.global().consensus_branch_id(),
        tx_version: *pczt.global().tx_version(),
        version_group_id: *pczt.global().version_group_id(),
    };
    let mut result: Option<Result<PcztView>> = None;
    Verifier::new(pczt.clone())
        .map_err(|e| anyhow!("verifier: {e:?}"))?
        .with_orchard::<Infallible, _>(|bundle| {
            result = Some(read_bundle(
                bundle,
                fvk,
                &global,
                &transparent_outputs,
                marginal_fee,
            ));
            Ok(())
        })
        .map_err(|e| anyhow!("orchard bundle: {e:?}"))?;
    result.unwrap_or_else(|| Err(anyhow!("no Orchard bundle")))
}

struct Global {
    expiry_height: u32,
    consensus_branch_id: u32,
    tx_version: u32,
    version_group_id: u32,
}

fn read_bundle(
    bundle: &Bundle,
    fvk: &FullViewingKey,
    global: &Global,
    transparent_outputs: &[TransparentOut],
    marginal_fee: u64,
) -> Result<PcztView> {
    let version = *bundle.bundle_version();
    let ovk = fvk.to_ovk(Scope::External);
    let internal_ovk = fvk.to_ovk(Scope::Internal);
    let internal = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal));
    let mut view = PcztView {
        spends: vec![],
        outputs: vec![],
        padding: vec![],
        n_actions: bundle.actions().len(),
        transparent_outputs: transparent_outputs.to_vec(),
        fee: 0,
        // Set below from the expected action count.
        zip317_fee: 0,
        expiry_height: global.expiry_height,
        consensus_branch_id: global.consensus_branch_id,
        tx_version: global.tx_version,
        version_group_id: global.version_group_id,
    };
    let (mut spent, mut created) = (0u64, 0u64);
    for (i, action) in bundle.actions().iter().enumerate() {
        action
            .verify_cv_net()
            .map_err(|e| anyhow!("action {i}: value commitment: {e}"))?;
        let spend = action.spend();
        let output = action.output();
        output
            .verify_note_commitment(spend)
            .map_err(|e| anyhow!("action {i}: note commitment: {e}"))?;
        let spend_value = spend.value().map(|v| v.inner()).unwrap_or(0);
        let ours = spend.dummy_sk().is_none() && spend.fvk().as_ref() == Some(fvk);
        if ours {
            spend
                .verify_nullifier(Some(fvk))
                .map_err(|e| anyhow!("action {i}: nullifier: {e}"))?;
            spend
                .verify_rk(Some(fvk))
                .map_err(|e| anyhow!("action {i}: rk: {e}"))?;
            let alpha = spend
                .alpha()
                .ok_or_else(|| anyhow!("action {i}: no alpha"))?;
            view.spends.push(SpendView {
                action: i,
                value: spend_value,
                rk: <[u8; 32]>::from(spend.rk()),
                alpha,
                nullifier: spend.nullifier().to_bytes(),
            });
        } else if spend_value != 0 {
            bail!("action {i} spends {spend_value} zat of a note that is not the wallet's");
        }
        spent += spend_value;

        let value = output.value().map(|v| v.inner()).unwrap_or(0);
        created += value;
        let recipient = output
            .recipient()
            .map(|a| a.to_raw_address_bytes())
            .ok_or_else(|| anyhow!("action {i}: no recipient"))?;
        let recovered = action
            .recover_output_with_ovk(&ovk, version)
            .map_err(|e| anyhow!("action {i}: {e}"))?;
        let change = action
            .decrypt_output_with_ivk(&internal, version)
            .map_err(|e| anyhow!("action {i}: {e}"))?;
        match (recovered, change) {
            (Some((note, addr, memo)), _) => {
                check_same(i, &note, &addr, value, &recipient)?;
                // The recipient reads the ciphertext, not the sender's copy: both must agree.
                if disclosed_memo(i, action)? != memo {
                    bail!(
                        "action {i}: the memo the recipient reads differs from the sender's copy"
                    );
                }
                view.outputs.push(OutputView {
                    action: i,
                    recipient,
                    value,
                    memo,
                    change: false,
                    ovk_recovered: true,
                });
            }
            (None, Some((note, addr, memo))) => {
                check_same(i, &note, &addr, value, &recipient)?;
                // The change's outgoing record: recovered with the wallet's internal `ovk`.
                let ovk_recovered = action
                    .recover_output_with_ovk(&internal_ovk, version)
                    .map_err(|e| anyhow!("action {i}: {e}"))?
                    .is_some();
                view.outputs.push(OutputView {
                    action: i,
                    recipient,
                    value,
                    memo,
                    change: true,
                    ovk_recovered,
                });
            }
            (None, None) if value == 0 => {
                if !ours {
                    view.padding.push(i);
                }
            }
            // An output the wallet's outgoing viewing key does not recover (added without it):
            // read through the disclosed note, as its recipient will, or refused. Marked as not
            // recovered: a payment check refuses it, since the owner would keep no record of it.
            (None, None) => {
                let memo = disclosed_memo(i, action).map_err(|e| {
                    anyhow!("action {i} creates {value} zat that the wallet cannot read: {e}")
                })?;
                view.outputs.push(OutputView {
                    action: i,
                    recipient,
                    value,
                    memo,
                    change: false,
                    ovk_recovered: false,
                });
            }
        }
    }
    // The Orchard builder pads a bundle to max(2, spends, outputs) actions and no further. Each
    // action is a logical action of ZIP 317, so padding beyond that only burns fee out of the
    // change: the action count, and with it the fee, is computed here from what the wallet
    // spends and receives, never taken from the PCZT.
    let expected = expected_actions(view.spends.len(), view.outputs.len());
    if view.n_actions != expected {
        bail!(
            "the bundle has {} actions; {} wallet spends and {} outputs need {expected} (padding beyond the minimum burns fee)",
            view.n_actions,
            view.spends.len(),
            view.outputs.len()
        );
    }
    view.zip317_fee = zip317_fee(
        marginal_fee,
        &transparent_outputs
            .iter()
            .map(|o| o.script.len())
            .collect::<Vec<_>>(),
        expected,
    );
    let paid_out = transparent_outputs
        .iter()
        .try_fold(created, |sum, o| sum.checked_add(o.value))
        .ok_or_else(|| anyhow!("the outputs overflow"))?;
    if spent < paid_out {
        bail!("outputs of {paid_out} zat exceed spends of {spent} zat");
    }
    view.fee = spent - paid_out;
    Ok(view)
}

/// The memo of an action's output as its recipient will read it, from the note plaintext fields
/// the PCZT discloses for the signer (`recipient`, `value`, `rseed`): the note they make (with
/// `rho` from the action's spend) gives `esk`; `esk` and the recipient's `pk_d` give the shared
/// secret that decrypts the note ciphertext; the decrypted note must commit to the action's `cmx`
/// under the action's ephemeral key, and be that note. Needs no key of the recipient or the
/// wallet. Refused when a field is missing or the ciphertext does not decrypt to the disclosed
/// note, since the recipient could not read it either.
pub fn disclosed_memo(i: usize, action: &Action) -> Result<[u8; 512]> {
    let output = action.output();
    let recipient = output
        .recipient()
        .ok_or_else(|| anyhow!("action {i}: no disclosed recipient"))?;
    let value = output
        .value()
        .ok_or_else(|| anyhow!("action {i}: no disclosed value"))?;
    let rseed = output
        .rseed()
        .ok_or_else(|| anyhow!("action {i}: no disclosed rseed"))?;
    let rho = Option::<Rho>::from(Rho::from_bytes(&action.spend().nullifier().to_bytes()))
        .ok_or_else(|| anyhow!("action {i}: the spend's nullifier is not a field element"))?;
    let note = Option::<Note>::from(Note::from_parts(
        recipient,
        value,
        rho,
        rseed,
        *output.note_version(),
    ))
    .ok_or_else(|| anyhow!("action {i}: the disclosed fields make no note"))?;
    let esk = OrchardDomain::derive_esk(&note)
        .ok_or_else(|| anyhow!("action {i}: no ephemeral key for the note"))?;
    let pk_d = OrchardDomain::get_pk_d(&note);
    let domain = OrchardDomain::for_pczt_action(action);
    let (decrypted, addr, memo) = try_output_recovery_with_pkd_esk(&domain, pk_d, esk, action)
        .ok_or_else(|| {
            anyhow!("action {i}: the note ciphertext does not decrypt with the disclosed note")
        })?;
    check_same(
        i,
        &decrypted,
        &addr,
        value.inner(),
        &recipient.to_raw_address_bytes(),
    )?;
    Ok(memo)
}

fn check_same(
    i: usize,
    note: &orchard::Note,
    addr: &orchard::Address,
    value: u64,
    recipient: &[u8; 43],
) -> Result<()> {
    if note.value().inner() != value || &addr.to_raw_address_bytes() != recipient {
        bail!("action {i}: the encrypted note differs from the PCZT's fields");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::{self, TransparentCoin};
    use pczt::roles::creator::Creator;
    use zcash_primitives::transaction::{builder::PcztResult, fees::zip317};

    #[test]
    fn zip317_counts_transparent_output_bytes() {
        // Orchard only: the spike's rule.
        assert_eq!(zip317_fee(5_000, &[], 2), zip317_orchard_fee(5_000, 2));
        assert_eq!(zip317_fee(5_000, &[], 3), 15_000);
        // One P2PKH output (34 bytes) is one logical action; with the 38-byte binding script
        // (47 bytes) the two take 81 bytes: three.
        assert_eq!(zip317_fee(5_000, &[25], 2), 15_000);
        assert_eq!(zip317_fee(5_000, &[25, 38], 2), 25_000);
        assert_eq!(zip317_fee(5_000, &[23, 38], 2), 25_000);
        assert_eq!(zip317_fee(1_000, &[25, 38], 4), 7_000);
    }

    #[test]
    fn an_expiry_of_zero_or_past_the_limit_is_refused() {
        assert!(check_expiry(0, 300).is_err());
        assert!(check_expiry(301, 300).is_err());
        assert!(check_expiry(1, 300).is_ok());
        assert!(check_expiry(300, 300).is_ok());
    }

    /// A PCZT with a transparent input is refused before any Orchard check (built without
    /// proving: the Creator role only). On a large stack: the PCZT types overflow Windows' 1 MB
    /// default in an unoptimized build.
    #[test]
    fn a_pczt_with_a_transparent_part_is_refused() {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(|| {
                let params = build::regtest();
                let sk: Option<orchard::keys::SpendingKey> =
                    orchard::keys::SpendingKey::from_bytes([7; 32]).into();
                let sk = sk.unwrap();
                let fvk = orchard::keys::FullViewingKey::from(&sk);
                let addr = fvk.address_at(0u32, orchard::keys::Scope::External);
                let coin = TransparentCoin {
                    txid: [1; 32],
                    index: 0,
                    value: 1_000_000,
                    key: secp256k1::SecretKey::from_secret_bytes([3; 32]).unwrap(),
                };
                let fee = build::funding_fee(&params, 10, &coin, addr).unwrap();
                let b = build::funding_builder(
                    &params,
                    10,
                    &coin,
                    addr,
                    zcash_protocol::value::Zatoshis::from_u64(coin.value - fee).unwrap(),
                )
                .unwrap();
                let PcztResult { pczt_parts, .. } = b
                    .build_for_pczt(build::rng(), &zip317::FeeRule::standard())
                    .unwrap();
                let pczt = Creator::build_from_parts(pczt_parts).unwrap();
                let e = check_orchard_only(&pczt).unwrap_err();
                assert!(e.to_string().contains("transparent"), "{e}");
                let e = inspect(&pczt, &fvk, 5_000).unwrap_err();
                assert!(e.to_string().contains("transparent"), "{e}");
                let e = inspect_parts(&pczt, &fvk, 5_000).unwrap_err();
                assert!(e.to_string().contains("transparent input"), "{e}");
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
