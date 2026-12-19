//! A payment from a Custody Z wallet: plan, prepare, check.
//!
//! The transaction spends Orchard notes of the wallet and pays one of two kinds of recipient
//! ([`Recipient`], read from the intent's `to`):
//!
//! - a transparent address: one transparent output to it, the data output
//!   `OP_RETURN "AZC1" ‖ SHA-256(request id)` when the intent binds, and at most one Orchard change
//!   output to the wallet's internal address. Public on the chain: the amount and the recipient.
//!   Private: the paying wallet, its balance and its change.
//! - an Orchard-only unified address of the network (task Z11.9): one Orchard output to it whose
//!   encrypted memo carries the binding ([`payment_memo`]: ZIP 302 `0xFF`, then the same
//!   `"AZC1" ‖ SHA-256(request id)`), the change as above and no transparent output at all.
//!   Public on the chain: that an Orchard transaction happened, and its fee. Private as well: the
//!   recipient, the amount and the memo.
//!
//! - [`plan`] is cheap: it selects notes, reads the fee from the builder and fixes the expiry.
//!   The host runs the policy on the plan's figures, so a denied or held request costs no proof.
//! - [`prepare`] builds the PCZT (Creator, IO finalizer, Prover). Its txid is final: the txid of
//!   a version 5 transaction commits to the effects only.
//! - [`check_prepared`] is what each signer runs on the PCZT bytes with its own copy of the
//!   profile, the request and the chain tip before it signs.

use allowit_zcash::{
    Error, Result,
    address::TAddress,
    network::Network,
    payment::{PaymentIntent, REQUEST_TAG, request_data_script},
    units::DUST_THRESHOLD,
};
use orchard::keys::Scope;
use pczt::Pczt;
use serde::{Deserialize, Serialize};
use zcash_address::unified::{self, Encoding};
use zcash_protocol::memo::MemoBytes;

use crate::{
    binding_memo,
    build::{self, Draft, Keys},
    inspect::{PcztView, expected_actions, inspect_parts, zip317_fee},
    other,
    profile::{ZProfile, decode_orchard_ua, network_type},
    scanner::{Scanner, WalletNote},
};

/// Confirmations a note needs before a payment spends it.
pub const PAYMENT_CONFIRMATIONS: u32 = 1;
/// The version group id of a version 5 transaction.
const V5_VERSION_GROUP_ID: u32 = 0x26A7_270A;

/// What a payment will spend and cost, before any proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZPlan {
    pub intent: PaymentIntent,
    pub wallet: String,
    /// The notes to spend, largest first.
    pub notes: Vec<WalletNote>,
    /// Sum of the notes.
    pub total: u64,
    pub fee: u64,
    pub change: u64,
    pub expiry_height: u32,
    /// Chain height when planned.
    pub prepared_at: u32,
    /// The scanned height whose Orchard root is the anchor.
    pub anchor_height: u32,
}

/// A prepared payment: the PCZT with a proof, waiting for the two signature shares. This is
/// what the host journals and what the agent receives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZPrepared {
    pub intent: PaymentIntent,
    pub wallet: String,
    /// The PCZT, hex of its serialization.
    pub pczt: String,
    /// The transaction id, as displayed. It is final from preparation on.
    pub txid: String,
    pub fee: u64,
    pub change: u64,
    pub expiry_height: u32,
    /// Chain height when prepared.
    pub prepared_at: u32,
    pub anchor_height: u32,
    /// The nullifier of each wallet spend, hex, in the order of `spend_actions`.
    pub nullifiers: Vec<String>,
    /// The action that carries each wallet spend.
    pub spend_actions: Vec<usize>,
}

impl ZPrepared {
    /// Parses the PCZT bytes.
    pub fn parse(&self) -> Result<Pczt> {
        let bytes =
            hex::decode(&self.pczt).map_err(|e| Error::Encoding(format!("PCZT hex: {e}")))?;
        Pczt::parse(&bytes).map_err(|e| Error::Encoding(format!("PCZT: {e:?}")))
    }
}

/// The hex serialization of a PCZT.
pub fn pczt_hex(pczt: &Pczt) -> Result<String> {
    Ok(hex::encode(pczt.clone().serialize().map_err(|e| {
        Error::Encoding(format!("PCZT serialization: {e:?}"))
    })?))
}

/// The txid of the transaction a PCZT describes, as displayed.
pub fn pczt_txid(pczt: &Pczt) -> Result<String> {
    Ok(pczt
        .txid()
        .map_err(|e| Error::Encoding(format!("PCZT txid: {e:?}")))?
        .to_string())
}

/// The payload of the binding output: `"AZC1" ‖ SHA-256(request id)`.
pub fn binding_data(request_id: &str) -> Vec<u8> {
    let mut data = REQUEST_TAG.to_vec();
    data.extend_from_slice(&allowit_zcash::keys::sha256(request_id.as_bytes()));
    data
}

/// Where a payment goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// A transparent address: a transparent output, the binding in an `OP_RETURN` output.
    Transparent(TAddress),
    /// An Orchard address, named by an Orchard-only unified address of the network: an Orchard
    /// output, the binding in its encrypted memo.
    Orchard(orchard::Address),
}

/// Reads the recipient of `to`: a unified address must be an Orchard-only one of `net`; anything
/// else must be a transparent address of `net`.
pub fn recipient(net: &Network, to: &str) -> Result<Recipient> {
    if unified::Address::decode(to.trim()).is_ok() {
        return Ok(Recipient::Orchard(decode_orchard_ua(net, to)?));
    }
    Ok(Recipient::Transparent(TAddress::decode(to, net)?))
}

/// The memo of a payment to an Orchard recipient, all 512 bytes: when the intent binds, ZIP 302
/// "arbitrary data" (`0xFF`) followed by `"AZC1" ‖ SHA-256(request id)` (the bytes of the
/// `OP_RETURN` data of a transparent payment), zero-padded; otherwise the empty memo (`0xF6`).
pub fn payment_memo(intent: &PaymentIntent) -> [u8; 512] {
    if !intent.bind {
        return *MemoBytes::empty().as_array();
    }
    let mut memo = [0u8; 512];
    let b = binding_memo(&intent.request_id);
    memo[..b.len()].copy_from_slice(&b);
    memo
}

fn mismatch(m: impl Into<String>) -> Error {
    Error::PreparationMismatch(m.into())
}

/// The draft of a planned payment against the scanner's current tree.
pub(crate) fn draft(
    net: &Network,
    profile: &ZProfile,
    scanner: &Scanner,
    plan: &ZPlan,
) -> Result<Draft> {
    let fvk = profile.fvk()?;
    let spends = plan
        .notes
        .iter()
        .map(|n| {
            Ok((
                fvk.clone(),
                n.note().map_err(other)?,
                scanner.witness(n.position).map_err(other)?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let intent = &plan.intent;
    let (transparent, data, orchard) = match recipient(net, &intent.to)? {
        Recipient::Transparent(to) => (
            vec![(to, intent.amount)],
            if intent.bind {
                vec![binding_data(&intent.request_id)]
            } else {
                vec![]
            },
            vec![],
        ),
        Recipient::Orchard(to) => (
            vec![],
            vec![],
            vec![(
                to,
                intent.amount,
                if intent.bind {
                    binding_memo(&intent.request_id)
                } else {
                    vec![]
                },
            )],
        ),
    };
    Ok(Draft {
        target: plan.prepared_at + 1,
        expiry: plan.expiry_height,
        anchor: scanner.anchor(),
        fvk,
        spends,
        transparent,
        data,
        orchard,
        change: plan.change,
        fixed_fee: None,
        pad_to: None,
        outputs_without_ovk: false,
        change_without_ovk: false,
    })
}

/// Plans the payment from the wallet's notes: larger notes first, each with at least one
/// confirmation, without the notes whose nullifiers are in `exclude` (inputs of payments still
/// in flight). The fee is the builder's ZIP 317 fee; nothing is proved.
///
/// The scanner must be synced; `tip` is the chain height the expiry counts from.
pub fn plan(
    net: &Network,
    profile: &ZProfile,
    scanner: &Scanner,
    intent: &PaymentIntent,
    exclude: &[String],
    tip: u32,
) -> Result<ZPlan> {
    network_type(net)?;
    if profile.network != net.id {
        return Err(Error::WrongNetwork(profile.network.clone()));
    }
    // A transparent address, or an Orchard-only unified address of the network.
    let to = recipient(net, &intent.to)?;
    if !(DUST_THRESHOLD..=allowit_zcash::units::MAX_MONEY).contains(&intent.amount) {
        return Err(Error::InvalidAmount(intent.amount.to_string()));
    }
    let notes = scanner
        .spendable(&profile.address, PAYMENT_CONFIRMATIONS, exclude)
        .map_err(other)?;
    let available: u64 = notes.iter().map(|n| n.value).sum();
    let params = build::regtest();
    let mut p = ZPlan {
        intent: intent.clone(),
        wallet: profile.address.clone(),
        notes: vec![],
        total: 0,
        fee: 0,
        change: 0,
        expiry_height: tip + net.payment_expiry_delta,
        prepared_at: tip,
        anchor_height: scanner.scanned(),
    };
    for note in notes {
        p.total += note.value;
        p.notes.push(note);
        p.fee = draft(net, profile, scanner, &p)?
            .fee(&params)
            .map_err(other)?;
        if p.total >= intent.amount + p.fee {
            p.change = p.total - intent.amount - p.fee;
            return Ok(p);
        }
    }
    if p.notes.is_empty() {
        // The fee of the smallest payment, for the message.
        p.fee = match to {
            Recipient::Transparent(_) => zip317_fee(net.marginal_fee, &[25, 38], 2),
            Recipient::Orchard(_) => zip317_fee(net.marginal_fee, &[], 2),
        };
    }
    Err(Error::InsufficientFunds {
        available,
        needed: intent.amount + p.fee,
    })
}

/// Builds the PCZT of a plan: Creator, IO finalizer and, with `keys`, the Prover (seconds).
/// Without `keys` the PCZT carries no proof: tests of the checks use it, and it can never be
/// finalized. The scanner must stand where it stood for the plan.
pub fn prepare(
    net: &Network,
    profile: &ZProfile,
    scanner: &Scanner,
    plan: &ZPlan,
    keys: Option<&Keys>,
) -> Result<ZPrepared> {
    if scanner.scanned() != plan.anchor_height {
        return Err(mismatch(format!(
            "the scanner moved from height {} to {} since the plan",
            plan.anchor_height,
            scanner.scanned()
        )));
    }
    let built = draft(net, profile, scanner, plan)?
        .build(&build::regtest(), keys)
        .map_err(other)?;
    if built.fee != plan.fee {
        return Err(mismatch(format!(
            "the builder's fee {} differs from the plan's {}",
            built.fee, plan.fee
        )));
    }
    Ok(ZPrepared {
        intent: plan.intent.clone(),
        wallet: plan.wallet.clone(),
        pczt: pczt_hex(&built.pczt)?,
        txid: pczt_txid(&built.pczt)?,
        fee: plan.fee,
        change: plan.change,
        expiry_height: plan.expiry_height,
        prepared_at: plan.prepared_at,
        anchor_height: plan.anchor_height,
        nullifiers: plan.notes.iter().map(|n| n.nullifier.clone()).collect(),
        spend_actions: built.spend_actions,
    })
}

/// Checks a prepared payment against the signer's own copy of the profile, the request and the
/// chain tip. A signer signs only what passes.
///
/// Refused unless:
///
/// - the intent, the wallet and the txid (recomputed from the PCZT) match;
/// - the transaction is version 5 of the network's consensus branch and
///   `tip < expiry ≤ tip + payment_expiry_delta`;
/// - there is no transparent input, no Sapling and no Ironwood part;
/// - every spend of value is the wallet's (nullifier and `rk` follow from the note and the
///   viewing key) and the spends' nullifiers are the journal's, action by action;
/// - every action's value commitment and note commitment verify;
/// - to a transparent recipient: exactly one transparent output pays the recipient's script the
///   exact amount, exactly `bind` zero-value binding outputs carry the request id, nothing else
///   is transparent, and no Orchard output but the change has value;
/// - to an Orchard recipient: no transparent output; exactly one Orchard output pays the
///   recipient the exact amount, read from the note plaintext the PCZT discloses (recipient,
///   value, `rseed`, checked against the note commitment) and decrypted with that note's `esk`
///   and the recipient's `pk_d`, as the recipient will read it; its memo is [`payment_memo`];
/// - every other Orchard output is the change: at most one, to the wallet's internal address,
///   readable with its internal key, equal to `change`;
/// - the bundle has exactly `max(2, wallet spends, Orchard outputs)` actions: no padding beyond
///   the builder's minimum, which would burn fee out of the change;
/// - fee = inputs − outputs = the ZIP 317 fee computed from that action count and the
///   recipient's and binding outputs (none for an Orchard recipient), not from the PCZT's own
///   count.
///
/// The proof is not checked here: the extractor verifies it before the transaction is sent.
pub fn check_prepared(
    net: &Network,
    profile: &ZProfile,
    intent: &PaymentIntent,
    p: &ZPrepared,
    tip: u32,
) -> Result<PcztView> {
    if &p.intent != intent {
        return Err(mismatch("the preparation is for another request"));
    }
    if p.wallet != profile.address {
        return Err(mismatch("the preparation is for another wallet"));
    }
    if profile.network != net.id {
        return Err(Error::WrongNetwork(profile.network.clone()));
    }
    let fvk = profile.fvk()?;
    let pczt = p.parse()?;
    if pczt_txid(&pczt)? != p.txid {
        return Err(mismatch("the txid is not the PCZT's"));
    }
    let view = inspect_parts(&pczt, &fvk, net.marginal_fee).map_err(|e| mismatch(e.to_string()))?;

    if view.tx_version != 5 || view.version_group_id != V5_VERSION_GROUP_ID {
        return Err(mismatch("not a version 5 transaction"));
    }
    if Some(view.consensus_branch_id) != net.branch_id {
        return Err(mismatch("another consensus branch"));
    }
    if view.expiry_height != p.expiry_height {
        return Err(mismatch("the expiry height is not the journal's"));
    }
    if view.expiry_height <= tip {
        return Err(Error::Expired {
            expiry: view.expiry_height,
            tip,
        });
    }
    if view.expiry_height > tip + net.payment_expiry_delta {
        return Err(mismatch(format!(
            "expiry height {} is past the limit {}",
            view.expiry_height,
            tip + net.payment_expiry_delta
        )));
    }

    if view.spends.is_empty() {
        return Err(mismatch("the PCZT spends no note of the wallet"));
    }
    let spends: Vec<(usize, String)> = view
        .spends
        .iter()
        .map(|s| (s.action, hex::encode(s.nullifier)))
        .collect();
    let mut journal: Vec<(usize, String)> = p
        .spend_actions
        .iter()
        .copied()
        .zip(p.nullifiers.iter().cloned())
        .collect();
    journal.sort();
    if p.spend_actions.len() != p.nullifiers.len() || spends != journal {
        return Err(mismatch(
            "the spends' nullifiers are not the journal's nullifiers",
        ));
    }

    // The recipient's part: what is paid, and the transparent scripts the fee counts.
    let (payment, scripts) = match recipient(net, &intent.to)? {
        Recipient::Transparent(to) => {
            let script = to.script_pubkey();
            let binding = request_data_script(&intent.request_id);
            let pays = view
                .transparent_outputs
                .iter()
                .filter(|o| o.script == script && o.value == intent.amount)
                .count();
            if pays != 1 {
                return Err(mismatch(
                    "not exactly one output of the exact amount to the recipient",
                ));
            }
            let binds = view
                .transparent_outputs
                .iter()
                .filter(|o| o.script == binding && o.value == 0)
                .count();
            if binds != usize::from(intent.bind) {
                return Err(mismatch(format!(
                    "{binds} binding outputs of the request id, expected {}",
                    usize::from(intent.bind)
                )));
            }
            if view.transparent_outputs.len() != pays + binds {
                return Err(mismatch("an extra transparent output"));
            }
            let mut scripts = vec![script.len()];
            if intent.bind {
                scripts.push(binding.len());
            }
            (None, scripts)
        }
        Recipient::Orchard(to) => {
            // Nothing transparent: a transparent output would show a payment the recipient's
            // address hides, and the fee below counts none.
            if !view.transparent_outputs.is_empty() {
                return Err(mismatch(
                    "a transparent output in a payment to an Orchard recipient",
                ));
            }
            // The payment as the recipient will read it: the note the PCZT discloses for this
            // action, its ciphertext decrypted with that note's esk and the recipient's pk_d.
            let to = to.to_raw_address_bytes();
            let pays: Vec<usize> = view
                .outputs
                .iter()
                .enumerate()
                .filter(|(_, o)| !o.change && o.recipient == to && o.value == intent.amount)
                .map(|(i, _)| i)
                .collect();
            let [pay] = pays[..] else {
                return Err(mismatch(
                    "not exactly one Orchard output of the exact amount to the recipient",
                ));
            };
            // The owner's outgoing record of the payment: the wallet's ovk must recover it.
            if !view.outputs[pay].ovk_recovered {
                return Err(mismatch(
                    "the payment is not recoverable with the wallet's outgoing viewing key",
                ));
            }
            if view.outputs[pay].memo != payment_memo(intent) {
                return Err(mismatch(if intent.bind {
                    "the payment's memo does not bind the request id"
                } else {
                    "the payment's memo is not the empty memo"
                }));
            }
            (Some(pay), vec![])
        }
    };

    // Every other Orchard output is the change: at most one, to the wallet's internal address,
    // readable with its internal key, equal to the journal's.
    let change_address = fvk.address_at(0u32, Scope::Internal).to_raw_address_bytes();
    let rest: Vec<_> = view
        .outputs
        .iter()
        .enumerate()
        .filter(|(i, _)| Some(*i) != payment)
        .map(|(_, o)| o)
        .collect();
    if rest
        .iter()
        .any(|o| !o.change || o.recipient != change_address)
    {
        return Err(mismatch(
            "an Orchard output that is not change to the wallet's internal address",
        ));
    }
    if rest.iter().any(|o| !o.ovk_recovered) {
        return Err(mismatch(
            "the change is not recoverable with the wallet's internal outgoing viewing key",
        ));
    }
    let change: u64 = rest.iter().map(|o| o.value).sum();
    if rest.len() > 1 || change != p.change || (p.change > 0) != (rest.len() == 1) {
        return Err(mismatch("the change is not the journal's change"));
    }

    // The action count and the fee follow from what the payment must contain, never from the
    // PCZT's own count: max(2, wallet spends, Orchard outputs) actions, and on the transparent
    // side the recipient's output with the binding output, if any.
    let actions = expected_actions(view.spends.len(), view.outputs.len());
    if view.n_actions != actions {
        return Err(mismatch(format!(
            "{} actions where the payment needs {actions}: extra padding",
            view.n_actions
        )));
    }
    let expected_fee = zip317_fee(net.marginal_fee, &scripts, actions);
    if view.fee != p.fee || view.fee != expected_fee {
        return Err(mismatch(format!(
            "the fee of {} zatoshi is not the ZIP 317 fee of {expected_fee} zatoshi",
            view.fee
        )));
    }
    Ok(view)
}

/// A funded test wallet on an in-memory chain.
#[cfg(test)]
pub(crate) mod fixture {
    use allowit_zcash::{keys::KeyPair, network::REGTEST};
    use orchard::Anchor;

    use super::*;
    use crate::{
        keys::{OwnerKey, PlainAccount, Split},
        memchain::{MemoryBlocks, fake_orchard_tx},
        source::BlockSource,
    };

    pub(crate) const NET: &Network = &REGTEST;

    pub(crate) struct Fixture {
        pub chain: MemoryBlocks,
        pub scanner: Scanner,
        pub profile: ZProfile,
        pub owner_root: KeyPair,
        pub owner: OwnerKey,
        pub split: Split,
        /// A transparent recipient.
        pub recipient: String,
        /// Another Orchard account, registered with the scanner as `"stranger"`, holding one
        /// note of 40,000 zatoshi.
        pub stranger: PlainAccount,
    }

    impl Fixture {
        pub(crate) fn tip(&self) -> u32 {
            self.chain.tip().unwrap()
        }

        pub(crate) fn intent(&self, request_id: &str, amount: u64) -> PaymentIntent {
            PaymentIntent::transfer(request_id, self.recipient.clone(), amount)
        }

        pub(crate) fn plan(&self, intent: &PaymentIntent) -> Result<ZPlan> {
            plan(NET, &self.profile, &self.scanner, intent, &[], self.tip())
        }

        /// Plans and prepares without a proof.
        pub(crate) fn prepare_unproved(&self, intent: &PaymentIntent) -> ZPrepared {
            let plan = self.plan(intent).unwrap();
            prepare(NET, &self.profile, &self.scanner, &plan, None).unwrap()
        }
    }

    /// A wallet at tip 11 holding one note per value, mined at height 11.
    pub(crate) fn fixture(notes: &[u64]) -> Fixture {
        let chain = MemoryBlocks::new(10);
        let owner_root = KeyPair::generate();
        let (profile, owner, split) = ZProfile::for_owner(
            NET,
            &owner_root,
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
            10,
        )
        .unwrap();
        let stranger = PlainAccount::generate();
        let address = profile.orchard_address().unwrap();
        for value in notes {
            let tx =
                fake_orchard_tx(Anchor::empty_tree(), vec![], &[(address, *value)], 0).unwrap();
            chain.send(&tx).unwrap();
        }
        let tx = fake_orchard_tx(
            Anchor::empty_tree(),
            vec![],
            &[(stranger.address(), 40_000)],
            0,
        )
        .unwrap();
        chain.send(&tx).unwrap();
        chain.mine(1);
        let mut scanner = Scanner::in_memory();
        scanner
            .add_wallet(&chain, &profile.address, owner.fvk(), profile.birthday)
            .unwrap();
        scanner
            .add_wallet(&chain, "stranger", &stranger.fvk, 0)
            .unwrap();
        scanner.sync(&chain).unwrap();
        Fixture {
            chain,
            scanner,
            profile,
            owner_root,
            owner,
            split,
            recipient: TAddress::P2pkh([0x11; 20]).encode(NET),
            stranger,
        }
    }
}

#[cfg(test)]
mod tests {
    use allowit_zcash::keys::KeyPair;

    use super::{fixture::*, *};
    use crate::{keys::PlainAccount, memo_binds, on_big_stack, profile::encode_orchard_ua};

    /// The fees of the plan's table at a marginal fee of 5,000 zatoshi, from the builder.
    #[test]
    fn the_fee_table_holds() {
        on_big_stack(|| {
            let f = fixture(&[400_000, 300_000, 200_000]);
            let params = build::regtest();

            // Z→T with the binding output: 5 logical actions.
            let bound = f.plan(&f.intent("r1", 100_000)).unwrap();
            assert_eq!(bound.fee, 25_000);
            assert_eq!(bound.notes.len(), 1);
            // Z→T without it: 3.
            let mut unbound = f.intent("r1", 100_000);
            unbound.bind = false;
            assert_eq!(f.plan(&unbound).unwrap().fee, 15_000);
            // Z→Z (an Orchard recipient and change): 2 actions.
            let mut d = draft(NET, &f.profile, &f.scanner, &bound).unwrap();
            d.transparent.clear();
            d.data.clear();
            d.orchard = vec![(f.stranger.address(), 100_000, vec![])];
            assert_eq!(d.fee(&params).unwrap(), 10_000);
            // Three notes: three actions and three transparent logical actions.
            let three = f.plan(&f.intent("r1", 850_000)).unwrap();
            assert_eq!((three.notes.len(), three.fee), (3, 30_000));
            assert_eq!(three.change, 20_000);
            // A P2SH recipient costs the same as a P2PKH one.
            let p2sh = PaymentIntent::transfer("r1", TAddress::P2sh([3; 20]).encode(NET), 100_000);
            assert_eq!(f.plan(&p2sh).unwrap().fee, 25_000);

            // The checker's own ZIP 317 arithmetic agrees with the builder on each.
            for intent in [
                f.intent("r1", 100_000),
                unbound,
                f.intent("r1", 850_000),
                p2sh,
            ] {
                let p = f.prepare_unproved(&intent);
                let view = check_prepared(NET, &f.profile, &intent, &p, f.tip()).unwrap();
                assert_eq!((view.fee, view.zip317_fee), (p.fee, p.fee));
            }
        });
    }

    #[test]
    fn an_unproved_payment_passes_the_check() {
        on_big_stack(|| {
            let f = fixture(&[400_000]);
            let intent = f.intent("request-1", 100_000);
            let p = f.prepare_unproved(&intent);
            assert_eq!((p.fee, p.change), (25_000, 275_000));
            assert_eq!(p.expiry_height, f.tip() + NET.payment_expiry_delta);
            assert_eq!((p.prepared_at, p.anchor_height), (11, 11));
            assert_eq!(p.nullifiers.len(), 1);
            assert_eq!(p.txid.len(), 64);

            let view = check_prepared(NET, &f.profile, &intent, &p, f.tip()).unwrap();
            assert_eq!(view.n_actions, 2);
            assert_eq!(view.spends.len(), 1);
            assert_eq!(view.spends[0].value, 400_000);
            assert_eq!(view.spends[0].action, p.spend_actions[0]);
            assert_eq!(view.outputs.len(), 1);
            assert!(view.outputs[0].change);
            // The null-data script the builder wrote is the rail's request data script, which
            // is what the seller looks for.
            let scripts: Vec<&[u8]> = view
                .transparent_outputs
                .iter()
                .map(|o| o.script.as_slice())
                .collect();
            assert_eq!(scripts.len(), 2);
            assert!(scripts.contains(&request_data_script("request-1").as_slice()));
            assert!(
                scripts.contains(
                    &TAddress::decode(&f.recipient, NET)
                        .unwrap()
                        .script_pubkey()
                        .as_slice()
                )
            );

            // The journal form survives JSON, and the check holds until the expiry.
            let back: ZPrepared =
                serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
            assert_eq!(back, p);
            check_prepared(NET, &f.profile, &intent, &back, p.expiry_height - 1).unwrap();
            let e = check_prepared(NET, &f.profile, &intent, &p, p.expiry_height).unwrap_err();
            assert_eq!(e.code(), "expired");

            // Preparing the same plan again gives another transaction (fresh randomness).
            let again = f.prepare_unproved(&intent);
            assert_ne!(again.txid, p.txid);
            assert_eq!(again.nullifiers, p.nullifiers);

            // A payment of the whole note has no change output.
            let all = f.intent("request-2", 375_000);
            let p = f.prepare_unproved(&all);
            assert_eq!(p.change, 0);
            let view = check_prepared(NET, &f.profile, &all, &p, f.tip()).unwrap();
            assert!(view.outputs.is_empty());
        });
    }

    #[test]
    fn the_plan_takes_larger_notes_first_and_refuses_what_it_cannot_pay() {
        on_big_stack(|| {
            let mut f = fixture(&[50_000, 200_000, 100_000]);
            let one = f.plan(&f.intent("r", 150_000)).unwrap();
            assert_eq!(
                one.notes.iter().map(|n| n.value).collect::<Vec<_>>(),
                vec![200_000]
            );
            assert_eq!((one.total, one.fee, one.change), (200_000, 25_000, 25_000));

            let two = f.plan(&f.intent("r", 250_000)).unwrap();
            assert_eq!(
                two.notes.iter().map(|n| n.value).collect::<Vec<_>>(),
                vec![200_000, 100_000]
            );
            assert_eq!((two.fee, two.change), (25_000, 25_000));

            let e = f.plan(&f.intent("r", 330_000)).unwrap_err();
            assert_eq!(e.code(), "insufficient_funds");
            assert!(
                matches!(
                    e,
                    Error::InsufficientFunds {
                        available: 350_000,
                        needed: 360_000
                    }
                ),
                "{e}"
            );

            // A note in flight is not planned twice.
            let exclude = vec![one.notes[0].nullifier.clone()];
            let rest = plan(
                NET,
                &f.profile,
                &f.scanner,
                &f.intent("r", 100_000),
                &exclude,
                f.tip(),
            )
            .unwrap();
            assert_eq!(
                rest.notes.iter().map(|n| n.value).collect::<Vec<_>>(),
                vec![100_000, 50_000]
            );

            // A shielded recipient is planned at the Z→Z fee; a unified address of another
            // network or with a transparent receiver, a recipient of another network and dust
            // are refused.
            let ua = encode_orchard_ua(NET, &f.stranger.address()).unwrap();
            let z = f
                .plan(&PaymentIntent::transfer("r", ua.clone(), 100_000))
                .unwrap();
            assert_eq!((z.fee, z.change), (10_000, 90_000));
            let main = unified::Address::try_from_items(
                unified::Revision::R0,
                vec![unified::Uitem::Data(unified::Receiver::Orchard(
                    f.stranger.address().to_raw_address_bytes(),
                ))],
            )
            .unwrap()
            .encode(&zcash_protocol::consensus::NetworkType::Main);
            let e = f
                .plan(&PaymentIntent::transfer("r", main, 100_000))
                .unwrap_err();
            assert_eq!(e.code(), "wrong_network", "{e}");
            let mixed = unified::Address::try_from_items(
                unified::Revision::R0,
                vec![
                    unified::Uitem::Data(unified::Receiver::Orchard(
                        f.stranger.address().to_raw_address_bytes(),
                    )),
                    unified::Uitem::Data(unified::Receiver::P2pkh([1; 20])),
                ],
            )
            .unwrap()
            .encode(&zcash_protocol::consensus::NetworkType::Regtest);
            let e = f
                .plan(&PaymentIntent::transfer("r", mixed, 100_000))
                .unwrap_err();
            assert_eq!(e.code(), "invalid_address", "{e}");
            let mainnet = Network {
                p2pkh_prefix: [0x1c, 0xb8],
                ..NET.clone()
            };
            let e = f
                .plan(&PaymentIntent::transfer(
                    "r",
                    TAddress::P2pkh([1; 20]).encode(&mainnet),
                    100_000,
                ))
                .unwrap_err();
            assert_eq!(e.code(), "wrong_network", "{e}");
            assert_eq!(
                f.plan(&f.intent("r", 53)).unwrap_err().code(),
                "invalid_amount"
            );

            // A plan does not survive a scanner that moved on.
            f.chain.mine(1);
            f.scanner.sync(&f.chain).unwrap();
            let e = prepare(NET, &f.profile, &f.scanner, &one, None).unwrap_err();
            assert_eq!(e.code(), "preparation_mismatch");

            // An empty wallet names what the smallest payment needs.
            let empty = fixture(&[]);
            assert!(matches!(
                empty.plan(&empty.intent("r", 1_000)).unwrap_err(),
                Error::InsufficientFunds {
                    available: 0,
                    needed: 26_000
                }
            ));
        });
    }

    /// A seller's Orchard account and a bound payment of 100,000 zatoshi to its unified address.
    fn to_orchard(request_id: &str) -> (PlainAccount, PaymentIntent) {
        let seller = PlainAccount::generate();
        let ua = encode_orchard_ua(NET, &seller.address()).unwrap();
        (seller, PaymentIntent::transfer(request_id, ua, 100_000))
    }

    #[test]
    fn a_payment_to_an_orchard_recipient_carries_the_binding_in_its_memo() {
        on_big_stack(|| {
            let f = fixture(&[400_000]);
            let (seller, intent) = to_orchard("request-1");
            assert!(intent.bind);
            let p = f.prepare_unproved(&intent);
            // Z→Z: one spend, the payment and the change are two actions.
            assert_eq!((p.fee, p.change), (10_000, 290_000));
            let view = check_prepared(NET, &f.profile, &intent, &p, f.tip()).unwrap();
            assert!(
                view.transparent_outputs.is_empty(),
                "nothing is transparent"
            );
            assert_eq!(
                (view.n_actions, view.fee, view.zip317_fee),
                (2, 10_000, 10_000)
            );
            let pay: Vec<_> = view.outputs.iter().filter(|o| !o.change).collect();
            assert_eq!(pay.len(), 1);
            assert_eq!(pay[0].recipient, seller.address().to_raw_address_bytes());
            assert_eq!(pay[0].value, 100_000);
            // ZIP 302 arbitrary data, then the bytes of the transparent binding's OP_RETURN data.
            assert_eq!(pay[0].memo[0], 0xFF);
            assert_eq!(pay[0].memo[1..37], binding_data("request-1")[..]);
            assert!(memo_binds(&pay[0].memo, "request-1"));
            assert_eq!(pay[0].memo, payment_memo(&intent));
            assert!(view.outputs.iter().any(|o| o.change && o.value == 290_000));

            // The signer's own request decides: another request id is another memo.
            let e = check_prepared(
                NET,
                &f.profile,
                &PaymentIntent::transfer("request-2", intent.to.clone(), 100_000),
                &p,
                f.tip(),
            )
            .unwrap_err();
            assert!(e.to_string().contains("another request"), "{e}");

            // Without the binding the memo is the empty memo, at the same fee.
            let mut unbound = intent.clone();
            unbound.bind = false;
            let p = f.prepare_unproved(&unbound);
            let view = check_prepared(NET, &f.profile, &unbound, &p, f.tip()).unwrap();
            let pay = view.outputs.iter().find(|o| !o.change).unwrap();
            assert_eq!(pay.memo, *MemoBytes::empty().as_array());
            assert_eq!(p.fee, 10_000);

            // The whole note to the recipient: no change output, still two actions.
            let all = PaymentIntent::transfer("request-3", intent.to.clone(), 390_000);
            let p = f.prepare_unproved(&all);
            assert_eq!((p.fee, p.change), (10_000, 0));
            let view = check_prepared(NET, &f.profile, &all, &p, f.tip()).unwrap();
            assert_eq!(view.outputs.len(), 1);
        });
    }

    #[test]
    fn every_tampered_orchard_payment_is_refused() {
        on_big_stack(|| {
            let f = fixture(&[400_000]);
            let (_, intent) = to_orchard("request-1");
            let elsewhere = f.stranger.address();

            let honest = tampered(&f, &intent, |_, _| {});
            check_prepared(NET, &f.profile, &intent, &honest, f.tip()).unwrap();

            // The memo binds another request, or carries no binding.
            let p = tampered(&f, &intent, |d, _| {
                d.orchard[0].2 = binding_memo("request-2")
            });
            refused(&f, &intent, &p, "memo does not bind the request id");
            let p = tampered(&f, &intent, |d, _| d.orchard[0].2.clear());
            refused(&f, &intent, &p, "memo does not bind the request id");
            let p = tampered(&f, &intent, |d, _| d.orchard[0].2 = b"AZC1".to_vec());
            refused(&f, &intent, &p, "memo does not bind the request id");
            // An intent without the binding, paid with one all the same.
            let mut unbound = intent.clone();
            unbound.bind = false;
            let p = tampered(&f, &unbound, |d, _| {
                d.orchard[0].2 = binding_memo("request-1")
            });
            refused(&f, &unbound, &p, "not the empty memo");

            // Another recipient, another amount, the recipient paid twice.
            let p = tampered(&f, &intent, |d, _| d.orchard[0].0 = elsewhere);
            refused(&f, &intent, &p, "exact amount to the recipient");
            let p = tampered(&f, &intent, |d, _| {
                d.orchard[0].1 += 1;
                d.change -= 1;
            });
            refused(&f, &intent, &p, "exact amount to the recipient");
            let p = tampered(&f, &intent, |d, _| {
                let again = d.orchard[0].clone();
                d.orchard.push(again);
                d.change -= 100_000 + 5_000;
            });
            refused(&f, &intent, &p, "exact amount to the recipient");

            // An extra valued Orchard output, taken from the change (one more action).
            let p = tampered(&f, &intent, |d, _| {
                d.orchard.push((elsewhere, 1_000, vec![]));
                d.change -= 1_000 + 5_000;
            });
            refused(
                &f,
                &intent,
                &p,
                "not change to the wallet's internal address",
            );
            // The change sent elsewhere.
            let p = tampered(&f, &intent, |d, _| {
                d.orchard.push((elsewhere, d.change, vec![]));
                d.change = 0;
            });
            refused(
                &f,
                &intent,
                &p,
                "not change to the wallet's internal address",
            );

            // A transparent output beside the Orchard payment, or the OP_RETURN binding as well.
            let p = tampered(&f, &intent, |d, _| {
                d.transparent.push((TAddress::P2pkh([0x22; 20]), 1_000));
                d.change -= 1_000 + 5_000;
            });
            refused(&f, &intent, &p, "a transparent output");
            let p = tampered(&f, &intent, |d, _| {
                d.data = vec![binding_data("request-1")];
                d.change -= 10_000;
            });
            refused(&f, &intent, &p, "a transparent output");

            // A higher fee taken from the change, and padding beyond two actions.
            let p = tampered(&f, &intent, |d, _| {
                d.fixed_fee = Some(15_000);
                d.change -= 5_000;
            });
            refused(&f, &intent, &p, "is not the ZIP 317 fee");
            let p = tampered(&f, &intent, |d, _| {
                d.pad_to = Some(3);
                d.fixed_fee = Some(15_000);
                d.change -= 5_000;
            });
            refused(&f, &intent, &p, "padding");

            // The payment, or the change, added without the wallet's outgoing viewing key: the
            // recipient reads it, but the owner keeps no outgoing record.
            let p = tampered(&f, &intent, |d, _| d.outputs_without_ovk = true);
            let view =
                inspect_parts(&p.parse().unwrap(), &f.profile.fvk().unwrap(), 5_000).unwrap();
            assert!(view.outputs.iter().any(|o| !o.change && !o.ovk_recovered));
            refused(&f, &intent, &p, "payment is not recoverable");
            let p = tampered(&f, &intent, |d, _| d.change_without_ovk = true);
            refused(&f, &intent, &p, "change is not recoverable");
            let view =
                inspect_parts(&honest.parse().unwrap(), &f.profile.fvk().unwrap(), 5_000).unwrap();
            assert!(view.outputs.iter().all(|o| o.ovk_recovered));

            // The journal's change.
            let mut p = honest.clone();
            p.change += 1;
            refused(&f, &intent, &p, "change");
        });
    }

    /// Builds what a dishonest server would send: the honest draft changed by `change_draft`,
    /// with a journal record that agrees with the changed PCZT, so that the refusal comes from
    /// the check named in the test and not from the txid.
    fn tampered(
        f: &Fixture,
        intent: &PaymentIntent,
        change_draft: impl FnOnce(&mut Draft, &ZPlan),
    ) -> ZPrepared {
        let plan = f.plan(intent).unwrap();
        let mut d = draft(NET, &f.profile, &f.scanner, &plan).unwrap();
        change_draft(&mut d, &plan);
        let built = d.build(&build::regtest(), None).unwrap();
        ZPrepared {
            intent: intent.clone(),
            wallet: plan.wallet.clone(),
            pczt: pczt_hex(&built.pczt).unwrap(),
            txid: pczt_txid(&built.pczt).unwrap(),
            fee: built.fee,
            change: d.change,
            expiry_height: d.expiry,
            prepared_at: plan.prepared_at,
            anchor_height: plan.anchor_height,
            nullifiers: plan.notes.iter().map(|n| n.nullifier.clone()).collect(),
            spend_actions: built.spend_actions[..plan.notes.len()].to_vec(),
        }
    }

    fn refused(f: &Fixture, intent: &PaymentIntent, p: &ZPrepared, why: &str) {
        let e = check_prepared(NET, &f.profile, intent, p, f.tip())
            .expect_err(&format!("accepted a PCZT that should fail on: {why}"));
        assert_eq!(e.code(), "preparation_mismatch", "{why}: {e}");
        assert!(e.to_string().contains(why), "expected `{why}` in `{e}`");
    }

    #[test]
    fn every_tampered_preparation_is_refused() {
        on_big_stack(|| {
            let f = fixture(&[400_000]);
            let intent = f.intent("request-1", 100_000);
            let other_t = TAddress::P2pkh([0x22; 20]);

            // The control: the same path with no change passes.
            let honest = tampered(&f, &intent, |_, _| {});
            check_prepared(NET, &f.profile, &intent, &honest, f.tip()).unwrap();

            // A larger amount to the recipient, taken from the change.
            let p = tampered(&f, &intent, |d, _| {
                d.transparent[0].1 += 1;
                d.change -= 1;
            });
            refused(&f, &intent, &p, "exact amount to the recipient");

            // A smaller amount, the rest to the change.
            let p = tampered(&f, &intent, |d, _| {
                d.transparent[0].1 -= 1;
                d.change += 1;
            });
            refused(&f, &intent, &p, "exact amount to the recipient");

            // Another recipient.
            let p = tampered(&f, &intent, |d, _| d.transparent[0].0 = other_t);
            refused(&f, &intent, &p, "exact amount to the recipient");

            // The recipient paid twice.
            let p = tampered(&f, &intent, |d, _| {
                d.transparent.push(d.transparent[0]);
                d.change -= 100_000 + 5_000;
            });
            refused(&f, &intent, &p, "exact amount to the recipient");

            // The binding output is missing (the fee kept, so only the binding is wrong).
            let p = tampered(&f, &intent, |d, _| {
                d.data.clear();
                d.fixed_fee = Some(25_000);
            });
            refused(&f, &intent, &p, "0 binding outputs");

            // The binding output twice.
            let p = tampered(&f, &intent, |d, _| {
                d.data.push(d.data[0].clone());
                d.change -= 5_000;
            });
            refused(&f, &intent, &p, "2 binding outputs");

            // The binding of another request.
            let p = tampered(&f, &intent, |d, _| d.data = vec![binding_data("request-2")]);
            refused(&f, &intent, &p, "0 binding outputs");

            // An intent that does not bind, with a binding output all the same.
            let mut unbound = intent.clone();
            unbound.bind = false;
            let p = tampered(&f, &unbound, |d, _| {
                d.data = vec![binding_data("request-1")];
                d.change -= 10_000;
            });
            refused(&f, &unbound, &p, "1 binding outputs");

            // An extra transparent output, taken from the change.
            let p = tampered(&f, &intent, |d, _| {
                d.transparent.push((other_t, 50_000));
                d.change -= 50_000 + 5_000;
            });
            refused(&f, &intent, &p, "extra transparent output");

            // An extra data output that binds nothing.
            let p = tampered(&f, &intent, |d, _| d.data.push(b"hello".to_vec()));
            refused(&f, &intent, &p, "extra transparent output");

            // The change goes to another Orchard address.
            let p = tampered(&f, &intent, |d, _| {
                d.orchard = vec![(f.stranger.address(), d.change, vec![])];
                d.change = 0;
            });
            refused(
                &f,
                &intent,
                &p,
                "not change to the wallet's internal address",
            );

            // The change goes to the wallet's external address: readable, but not the change
            // address the signer expects.
            let p = tampered(&f, &intent, |d, _| {
                d.orchard = vec![(f.profile.orchard_address().unwrap(), d.change, vec![])];
                d.change = 0;
            });
            refused(
                &f,
                &intent,
                &p,
                "not change to the wallet's internal address",
            );

            // Part of the change goes elsewhere.
            let p = tampered(&f, &intent, |d, _| {
                d.orchard = vec![(f.stranger.address(), 1_000, vec![])];
                d.change -= 1_000;
            });
            refused(
                &f,
                &intent,
                &p,
                "not change to the wallet's internal address",
            );

            // A higher fee, taken from the change.
            let p = tampered(&f, &intent, |d, _| {
                d.fixed_fee = Some(30_000);
                d.change -= 5_000;
            });
            refused(&f, &intent, &p, "is not the ZIP 317 fee");

            // A lower fee.
            let p = tampered(&f, &intent, |d, _| {
                d.fixed_fee = Some(20_000);
                d.change += 5_000;
            });
            refused(&f, &intent, &p, "is not the ZIP 317 fee");

            // Dummy actions beyond the builder's two, with the fee of the PCZT's own action
            // count taken from the change: ZIP 317 of 4 actions and 3 transparent logical
            // actions is 35,000 zatoshi, so the PCZT agrees with itself. The signer counts the
            // actions the payment needs instead.
            let p = tampered(&f, &intent, |d, _| {
                d.pad_to = Some(4);
                d.fixed_fee = Some(35_000);
                d.change -= 10_000;
            });
            assert_eq!((p.fee, p.change), (35_000, 265_000));
            let view = inspect_parts(&p.parse().unwrap(), &f.profile.fvk().unwrap(), 5_000);
            assert!(
                view.unwrap_err().to_string().contains("padding"),
                "the reading of the PCZT refuses the extra actions"
            );
            refused(&f, &intent, &p, "padding");
            // The extra actions with the honest fee are refused as well.
            let p = tampered(&f, &intent, |d, _| {
                d.pad_to = Some(3);
                d.fixed_fee = Some(25_000);
            });
            refused(&f, &intent, &p, "padding");

            // A later expiry, and no expiry.
            let p = tampered(&f, &intent, |d, _| d.expiry += 1);
            refused(&f, &intent, &p, "past the limit");
            let p = tampered(&f, &intent, |d, _| d.expiry = 0);
            let e = check_prepared(NET, &f.profile, &intent, &p, f.tip()).unwrap_err();
            assert_eq!(e.code(), "expired");

            // A note of another wallet among the spends.
            let foreign = f.scanner.notes("stranger").unwrap().remove(0);
            let p = tampered(&f, &intent, |d, _| {
                d.spends.push((
                    f.stranger.fvk.clone(),
                    foreign.note().unwrap(),
                    f.scanner.witness(foreign.position).unwrap(),
                ));
                d.change += foreign.value;
            });
            refused(&f, &intent, &p, "not the wallet's");

            // Records that do not describe the PCZT.
            let mut p = honest.clone();
            p.txid = "00".repeat(32);
            refused(&f, &intent, &p, "txid");
            let mut p = honest.clone();
            p.nullifiers = vec!["11".repeat(32)];
            refused(&f, &intent, &p, "nullifiers");
            let mut p = honest.clone();
            p.spend_actions = vec![1 - p.spend_actions[0]];
            refused(&f, &intent, &p, "nullifiers");
            let mut p = honest.clone();
            p.nullifiers.clear();
            p.spend_actions.clear();
            refused(&f, &intent, &p, "nullifiers");
            let mut p = honest.clone();
            p.change += 1;
            refused(&f, &intent, &p, "change");
            let mut p = honest.clone();
            p.fee += 1;
            refused(&f, &intent, &p, "fee");
            let mut p = honest.clone();
            p.expiry_height += 1;
            refused(&f, &intent, &p, "expiry");
            let mut p = honest.clone();
            p.pczt.truncate(40);
            assert_eq!(
                check_prepared(NET, &f.profile, &intent, &p, f.tip())
                    .unwrap_err()
                    .code(),
                "invalid_encoding"
            );

            // The signer's own request and wallet decide, not the record's.
            refused(
                &f,
                &f.intent("request-2", 100_000),
                &honest,
                "another request",
            );
            refused(
                &f,
                &f.intent("request-1", 99_999),
                &honest,
                "another request",
            );
            let (other_profile, _, _) = ZProfile::for_owner(
                NET,
                &KeyPair::generate(),
                f.profile.agent,
                f.profile.server,
                0,
                10,
            )
            .unwrap();
            let e = check_prepared(NET, &other_profile, &intent, &honest, f.tip()).unwrap_err();
            assert!(e.to_string().contains("another wallet"), "{e}");
            // The same record under another wallet's name: its spends are not that wallet's.
            let mut p = honest.clone();
            p.wallet = other_profile.address.clone();
            let e = check_prepared(NET, &other_profile, &intent, &p, f.tip()).unwrap_err();
            assert_eq!(e.code(), "preparation_mismatch", "{e}");
        });
    }
}
