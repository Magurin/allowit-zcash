//! Transactions as PCZTs (ZIP 374): the funding payment from a transparent coin to the wallet,
//! and a spend of a wallet note, through the roles of the `pczt` crate.
//!
//! Creator: `zcash_primitives` `Builder::build_for_pczt` then `Creator::build_from_parts`.
//! IO finalizer: `IoFinalizer::finalize_io` (binding signature key, dummy spends signed).
//! Prover: `Prover::create_orchard_proof` with the proving key of the epoch's circuit.
//! Signer: `Signer::orchard_sighash` gives the ZIP 244 shielded sighash; a signature made
//! elsewhere (FROST or the owner) goes in with `Signer::apply_orchard_signature`, which checks it
//! against the action's `rk`.
//! Transaction extractor: `TransactionExtractor::extract` adds the binding signature and checks
//! the proof and every signature.

use std::convert::Infallible;

use anyhow::{Context, Result, anyhow, ensure};
use orchard::{
    Address, Anchor, Note,
    bundle::BundleVersion,
    circuit::{ProvingKey, VerifyingKey},
    keys::{FullViewingKey, OutgoingViewingKey, Scope},
    tree::MerklePath,
};
use pczt::{
    Pczt,
    roles::{
        creator::Creator, io_finalizer::IoFinalizer, prover::Prover, signer::Signer,
        spend_finalizer::SpendFinalizer, tx_extractor::TransactionExtractor,
    },
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_primitives::transaction::{
    Transaction,
    builder::{BuildConfig, Builder, BundlePadding, PcztResult},
    components::orchard::bundle_version_for_branch,
    fees::{FeeRule, transparent::InputSize, zip317},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::Zatoshis,
};
use zcash_transparent::{
    address::TransparentAddress,
    bundle::{OutPoint, TxOut},
};

/// The local network the node runs: every upgrade through NU6 at height 1, nothing after.
pub fn regtest() -> LocalNetwork {
    LocalNetwork::new(&[(NetworkUpgrade::Nu6, BlockHeight::from_u32(1))])
        .expect("one activation step is in order")
}

/// The Orchard bundle version (and so the circuit) of the epoch at `height`.
pub fn orchard_bundle_version(params: &LocalNetwork, height: u32) -> Result<BundleVersion> {
    let branch = BranchId::for_height(params, BlockHeight::from_u32(height));
    bundle_version_for_branch(branch, orchard::ValuePool::Orchard)
        .ok_or_else(|| anyhow!("no Orchard pool in branch {branch:?}"))
}

/// The proving and verifying keys of one circuit version. Building them takes seconds.
pub struct Keys {
    pub version: BundleVersion,
    pub pk: ProvingKey,
    pub vk: VerifyingKey,
}

impl Keys {
    pub fn build(version: BundleVersion) -> Self {
        let circuit = version.circuit_version();
        Self {
            version,
            pk: ProvingKey::build(circuit),
            vk: VerifyingKey::build(circuit),
        }
    }
}

fn err<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> anyhow::Error {
    move |e| anyhow!("{what}: {e:?}")
}

pub(crate) fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

fn standard_config(anchor: Anchor) -> BuildConfig {
    padded_config(anchor, BundlePadding::DEFAULT)
}

fn padded_config(anchor: Anchor, orchard_padding: BundlePadding) -> BuildConfig {
    BuildConfig::Standard {
        sapling_anchor: None,
        orchard_anchor: Some(anchor),
        ironwood_anchor: None,
        orchard_padding,
        ironwood_padding: BundlePadding::DEFAULT,
    }
}

/// A transparent P2PKH coin owned by a secp256k1 key.
pub struct TransparentCoin {
    /// Txid in internal byte order.
    pub txid: [u8; 32],
    pub index: u32,
    pub value: u64,
    pub key: secp256k1::SecretKey,
}

/// A PCZT with the facts the builder reported.
pub struct Prepared {
    pub pczt: Pczt,
    pub fee: u64,
    /// Action index of each spend, in the order the spends were added.
    pub spend_actions: Vec<usize>,
    /// Action index of each output (payments, then change), in the order added.
    pub output_actions: Vec<usize>,
}

/// The ZIP 317 fee the builder computes for a funding payment of one P2PKH coin to one Orchard
/// output, everything to the output.
pub fn funding_fee(
    params: &LocalNetwork,
    target: u32,
    coin: &TransparentCoin,
    to: Address,
) -> Result<u64> {
    let b = funding_builder(params, target, coin, to, Zatoshis::const_from_u64(1))?;
    let fee = b
        .get_fee(&zip317::FeeRule::standard())
        .map_err(err("fee"))?;
    Ok(u64::from(fee))
}

pub(crate) fn funding_builder(
    params: &LocalNetwork,
    target: u32,
    coin: &TransparentCoin,
    to: Address,
    amount: Zatoshis,
) -> Result<Builder<LocalNetwork, ()>> {
    let pubkey = secp256k1::PublicKey::from_secret_key(&coin.key);
    let hash = allowit_zcash::keys::hash160(&pubkey.serialize());
    let script = TransparentAddress::PublicKeyHash(hash).script();
    let mut b = Builder::new(
        *params,
        BlockHeight::from_u32(target),
        standard_config(Anchor::empty_tree()),
    );
    b.add_transparent_p2pkh_input(
        pubkey,
        OutPoint::new(coin.txid, coin.index),
        TxOut::new(
            Zatoshis::from_u64(coin.value).map_err(err("coin value"))?,
            script.into(),
        ),
    )
    .map_err(err("transparent input"))?;
    b.add_orchard_output::<Infallible>(None, to, amount, MemoBytes::empty())
        .map_err(err("orchard output"))?;
    Ok(b)
}

/// Funds an Orchard address from one transparent coin: Creator, IO finalizer, Prover, Signer
/// (transparent), Spend finalizer, Transaction extractor. Returns the transaction and its fee.
pub fn fund(
    params: &LocalNetwork,
    keys: &Keys,
    target: u32,
    coin: &TransparentCoin,
    to: Address,
) -> Result<(Transaction, u64)> {
    let fee = funding_fee(params, target, coin, to)?;
    ensure!(coin.value > fee, "the coin does not cover the fee");
    let amount = Zatoshis::from_u64(coin.value - fee).map_err(err("amount"))?;
    let b = funding_builder(params, target, coin, to, amount)?;
    let PcztResult { pczt_parts, .. } = b
        .build_for_pczt(rng(), &zip317::FeeRule::standard())
        .map_err(err("build_for_pczt"))?;
    let pczt = Creator::build_from_parts(pczt_parts).map_err(err("creator"))?;
    let pczt = IoFinalizer::new(pczt)
        .finalize_io(rng())
        .map_err(err("io finalizer"))?;
    let pczt = Prover::new(pczt)
        .map_err(err("prover"))?
        .create_orchard_proof(rng(), &keys.pk)
        .map_err(err("orchard proof"))?
        .finish();
    let mut signer = Signer::new(pczt, NetworkType::Regtest).map_err(err("signer"))?;
    signer
        .sign_transparent(0, &coin.key)
        .map_err(err("transparent signature"))?;
    let pczt = SpendFinalizer::new(signer.finish())
        .finalize_spends()
        .map_err(err("spend finalizer"))?;
    let tx = extract(pczt, keys)?;
    Ok((tx, fee))
}

/// One payment of a spend PCZT.
pub struct Payment {
    pub to: Address,
    pub value: u64,
    pub memo: MemoBytes,
}

/// The spend of one wallet note: Creator (with the note, its witness and the anchor), IO
/// finalizer and Prover. The result waits for the spend authorization signature.
///
/// `change_to` receives `note - payments - fee` as a wallet change output when it is positive.
#[allow(clippy::too_many_arguments)]
pub fn prepare_spend(
    params: &LocalNetwork,
    keys: &Keys,
    target: u32,
    expiry: Option<u32>,
    fvk: &FullViewingKey,
    note: Note,
    witness: MerklePath,
    anchor: Anchor,
    payments: &[Payment],
    change_to: Option<Address>,
) -> Result<Prepared> {
    let ovk: OutgoingViewingKey = fvk.to_ovk(Scope::External);
    let mut b = Builder::new(
        *params,
        BlockHeight::from_u32(target),
        standard_config(anchor),
    );
    if let Some(e) = expiry {
        b = b.with_expiry_height(BlockHeight::from_u32(e));
    }
    b.add_orchard_spend::<Infallible>(fvk.clone(), note, witness)
        .map_err(err("orchard spend"))?;
    let mut paid = 0u64;
    for p in payments {
        b.add_orchard_output::<Infallible>(
            Some(ovk.clone()),
            p.to,
            Zatoshis::from_u64(p.value).map_err(err("value"))?,
            p.memo.clone(),
        )
        .map_err(err("orchard output"))?;
        paid += p.value;
    }
    let fee: u64 = b
        .get_fee(&zip317::FeeRule::standard())
        .map_err(err("fee"))?
        .into();
    let available = note.value().inner();
    ensure!(
        available >= paid + fee,
        "note of {available} zat does not cover {paid} zat and a fee of {fee} zat"
    );
    let change = available - paid - fee;
    if change > 0 {
        let to = change_to.context("change is due but no change address was given")?;
        b.add_orchard_change_output::<Infallible>(
            fvk.clone(),
            Some(fvk.to_ovk(Scope::Internal)),
            to,
            Zatoshis::from_u64(change).map_err(err("change"))?,
            MemoBytes::empty(),
        )
        .map_err(err("change output"))?;
        // The change output adds no action: one spend and up to two outputs pad to two.
        let fee_after: u64 = b
            .get_fee(&zip317::FeeRule::standard())
            .map_err(err("fee"))?
            .into();
        ensure!(fee_after == fee, "the change output changed the fee");
    }
    let n_outputs = payments.len() + usize::from(change > 0);
    let PcztResult {
        pczt_parts,
        orchard_meta,
        ..
    } = b
        .build_for_pczt(rng(), &zip317::FeeRule::standard())
        .map_err(err("build_for_pczt"))?;
    let spend_actions = vec![orchard_meta.spend_action_index(0).context("spend index")?];
    let output_actions = (0..n_outputs)
        .map(|i| orchard_meta.output_action_index(i).context("output index"))
        .collect::<Result<Vec<_>>>()?;
    let pczt = Creator::build_from_parts(pczt_parts).map_err(err("creator"))?;
    let pczt = IoFinalizer::new(pczt)
        .finalize_io(rng())
        .map_err(err("io finalizer"))?;
    let pczt = Prover::new(pczt)
        .map_err(err("prover"))?
        .create_orchard_proof(rng(), &keys.pk)
        .map_err(err("orchard proof"))?
        .finish();
    Ok(Prepared {
        pczt,
        fee,
        spend_actions,
        output_actions,
    })
}

/// A spend from the shielded wallet as the Creator sees it: wallet notes in, transparent outputs,
/// null-data outputs, Orchard outputs and the wallet's change out.
///
/// [`crate::payment`] drafts a payment to a transparent recipient with the binding output;
/// [`crate::owner`] drafts the owner's withdrawal. Tests draft what a dishonest server would.
pub struct Draft {
    /// The height the transaction is built for: the tip plus one.
    pub target: u32,
    pub expiry: u32,
    pub anchor: Anchor,
    /// The wallet: its change address and outgoing viewing keys.
    pub fvk: FullViewingKey,
    /// Notes to spend, each with the viewing key that owns it and its witness.
    pub spends: Vec<(FullViewingKey, Note, MerklePath)>,
    /// Transparent outputs in order.
    pub transparent: Vec<(allowit_zcash::address::TAddress, u64)>,
    /// Payloads of zero-value `OP_RETURN` outputs, after the transparent outputs.
    pub data: Vec<Vec<u8>>,
    /// Orchard outputs to other addresses (recoverable with the wallet's external `ovk`): the
    /// address, the value and the memo's bytes, zero-padded to 512 (ZIP 302); no bytes is the
    /// empty memo (`0xF6`).
    pub orchard: Vec<(Address, u64, Vec<u8>)>,
    /// Change to the wallet's internal address; no output when zero.
    pub change: u64,
    /// A fee other than the ZIP 317 fee (tests of the fee check).
    pub fixed_fee: Option<u64>,
    /// Pads the Orchard bundle to at least this many actions instead of the builder's two
    /// (tests of the padding check: a dishonest server inflating the fee). `None` in every real
    /// draft.
    pub pad_to: Option<u8>,
    /// Adds the Orchard outputs without the wallet's outgoing viewing key (tests of the
    /// outgoing-record check: the owner could not recover them). `false` in every real draft.
    pub outputs_without_ovk: bool,
    /// Adds the change without the wallet's internal outgoing viewing key (tests, as above).
    pub change_without_ovk: bool,
}

/// A fee rule that charges one given fee whatever the transaction holds.
struct FixedFee(Zatoshis);

impl FeeRule for FixedFee {
    type Error = Infallible;

    fn fee_required<P: zcash_protocol::consensus::Parameters>(
        &self,
        _params: &P,
        _target_height: BlockHeight,
        _transparent_input_sizes: impl IntoIterator<Item = InputSize>,
        _transparent_output_sizes: impl IntoIterator<Item = usize>,
        _sapling_input_count: usize,
        _sapling_output_count: usize,
        _orchard_action_count: usize,
        _ironwood_action_count: usize,
    ) -> std::result::Result<Zatoshis, Self::Error> {
        Ok(self.0)
    }
}

/// The PCZT of a [`Draft`]: created, IO-finalized and, unless built unproved, proved.
pub struct Built {
    pub pczt: Pczt,
    pub fee: u64,
    /// Action index of each spend, in the order of [`Draft::spends`].
    pub spend_actions: Vec<usize>,
}

impl Draft {
    fn builder(&self, params: &LocalNetwork) -> Result<Builder<LocalNetwork, ()>> {
        let zat = |v: u64| Zatoshis::from_u64(v).map_err(err("value"));
        let padding = match self.pad_to {
            None => BundlePadding::DEFAULT,
            Some(n) => BundlePadding {
                bundle_required: false,
                pad_to_minimum: Some(n),
            },
        };
        let mut b = Builder::new(
            *params,
            BlockHeight::from_u32(self.target),
            padded_config(self.anchor, padding),
        )
        .with_expiry_height(BlockHeight::from_u32(self.expiry));
        for (fvk, note, path) in &self.spends {
            b.add_orchard_spend::<Infallible>(fvk.clone(), *note, path.clone())
                .map_err(err("orchard spend"))?;
        }
        for (to, value) in &self.transparent {
            let to = match to {
                allowit_zcash::address::TAddress::P2pkh(h) => TransparentAddress::PublicKeyHash(*h),
                allowit_zcash::address::TAddress::P2sh(h) => TransparentAddress::ScriptHash(*h),
            };
            b.add_transparent_output(&to, zat(*value)?)
                .map_err(err("transparent output"))?;
        }
        for data in &self.data {
            b.add_transparent_null_data_output::<Infallible>(data)
                .map_err(err("null data output"))?;
        }
        for (to, value, memo) in &self.orchard {
            let memo = if memo.is_empty() {
                MemoBytes::empty()
            } else {
                MemoBytes::from_bytes(memo).map_err(err("memo"))?
            };
            b.add_orchard_output::<Infallible>(
                (!self.outputs_without_ovk).then(|| self.fvk.to_ovk(Scope::External)),
                *to,
                zat(*value)?,
                memo,
            )
            .map_err(err("orchard output"))?;
        }
        if self.change > 0 {
            b.add_orchard_change_output::<Infallible>(
                self.fvk.clone(),
                (!self.change_without_ovk).then(|| self.fvk.to_ovk(Scope::Internal)),
                self.fvk.address_at(0u32, Scope::Internal),
                zat(self.change)?,
                MemoBytes::empty(),
            )
            .map_err(err("change output"))?;
        }
        Ok(b)
    }

    /// The ZIP 317 fee the builder computes for this draft, without building or proving.
    pub fn fee(&self, params: &LocalNetwork) -> Result<u64> {
        let fee = self
            .builder(params)?
            .get_fee(&zip317::FeeRule::standard())
            .map_err(err("fee"))?;
        Ok(u64::from(fee))
    }

    /// Creator and IO finalizer, then the Prover when `keys` is given. Without `keys` the PCZT
    /// has no proof (tests of the checks): it has every other field, and its txid is final,
    /// since the txid commits to the effects only.
    pub fn build(&self, params: &LocalNetwork, keys: Option<&Keys>) -> Result<Built> {
        match self.fixed_fee {
            Some(fee) => self.finish(
                params,
                keys,
                &FixedFee(Zatoshis::from_u64(fee).map_err(err("fee"))?),
                fee,
            ),
            None => self.finish(
                params,
                keys,
                &zip317::FeeRule::standard(),
                self.fee(params)?,
            ),
        }
    }

    fn finish<FR: FeeRule>(
        &self,
        params: &LocalNetwork,
        keys: Option<&Keys>,
        rule: &FR,
        fee: u64,
    ) -> Result<Built>
    where
        FR::Error: std::fmt::Debug,
    {
        let PcztResult {
            pczt_parts,
            orchard_meta,
            ..
        } = self
            .builder(params)?
            .build_for_pczt(rng(), rule)
            .map_err(err("build_for_pczt"))?;
        let spend_actions = (0..self.spends.len())
            .map(|i| orchard_meta.spend_action_index(i).context("spend index"))
            .collect::<Result<Vec<_>>>()?;
        let pczt = Creator::build_from_parts(pczt_parts).map_err(err("creator"))?;
        let mut pczt = IoFinalizer::new(pczt)
            .finalize_io(rng())
            .map_err(err("io finalizer"))?;
        if let Some(keys) = keys {
            pczt = Prover::new(pczt)
                .map_err(err("prover"))?
                .create_orchard_proof(rng(), &keys.pk)
                .map_err(err("orchard proof"))?
                .finish();
        }
        Ok(Built {
            pczt,
            fee,
            spend_actions,
        })
    }
}

/// The ZIP 244 shielded sighash of a PCZT, computed by the Signer role.
pub fn shielded_sighash(pczt: &Pczt) -> Result<[u8; 32]> {
    let signer = Signer::new(pczt.clone(), NetworkType::Regtest).map_err(err("signer"))?;
    signer.shielded_sighash().map_err(err("sighash"))
}

/// Applies a spend authorization signature to an action (checked against its `rk`).
pub fn apply_signature(pczt: Pczt, action: usize, sig: [u8; 64]) -> Result<Pczt> {
    let mut signer = Signer::new(pczt, NetworkType::Regtest).map_err(err("signer"))?;
    signer
        .apply_orchard_signature(action, orchard::primitives::redpallas::Signature::from(sig))
        .map_err(err("apply signature"))?;
    Ok(signer.finish())
}

/// Transaction extractor: binding signature, then the proof and every signature are verified.
pub fn extract(pczt: Pczt, keys: &Keys) -> Result<Transaction> {
    TransactionExtractor::new(pczt)
        .with_orchard(&keys.vk)
        .extract(rng())
        .map_err(err("extract"))
}

/// The v5 encoding of a transaction.
pub fn tx_bytes(tx: &Transaction) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    tx.write(&mut out)?;
    Ok(out)
}

/// The txid as displayed (reversed).
pub fn txid_display(tx: &Transaction) -> String {
    tx.txid().to_string()
}

/// Replaces the spend authorization signature of `action` in the v5 encoding. In v5 the Orchard
/// bundle ends with `vSpendAuthSigsOrchard` (64 bytes per action) and `bindingSigOrchard`.
pub fn tamper_spend_auth_sig(
    bytes: &[u8],
    n_actions: usize,
    action: usize,
    sig: &[u8; 64],
) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let start = bytes.len() - 64 - 64 * (n_actions - action);
    out[start..start + 64].copy_from_slice(sig);
    out
}
