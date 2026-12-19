//! The owner's own transactions on a Custody Z wallet: a withdrawal or a sweep, built and
//! signed with the whole key.
//!
//! The owner derives the wallet's whole Orchard key from the root key
//! ([`crate::profile::ZProfile::owner_key`]), scans the chain with the viewing key, and signs
//! each spend with a plain RedPallas signature under the action's `rk`. No share and no host
//! take part: the owner needs only the node. A sweep reveals the nullifier of every note, so a
//! payment prepared earlier over one of them can never settle.

use allowit_zcash::{
    Error, Result, address::TAddress, network::Network, owner::Take, units::DUST_THRESHOLD,
};
use serde::{Deserialize, Serialize};

use crate::{
    build::{self, Draft, Keys},
    inspect::inspect_parts,
    keys::OwnerKey,
    other,
    payment::PAYMENT_CONFIRMATIONS,
    profile::{ZProfile, decode_orchard_ua},
    scanner::{Scanner, WalletNote},
    session::extract_signed,
    source::BlockSource,
};

/// A signed and sent owner transaction with its figures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZOwnerTx {
    /// The transaction bytes, hex.
    pub tx: String,
    pub txid: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub expiry_height: u32,
    /// The nullifiers the transaction reveals for the wallet's notes, hex.
    pub nullifiers: Vec<String>,
}

/// Where an owner transaction pays.
enum Destination {
    Transparent(TAddress),
    Orchard(orchard::Address),
}

/// Builds, signs with the whole key and sends a withdrawal ([`Take::Amount`], larger notes
/// first, the rest back to the wallet's internal address) or a sweep ([`Take::All`], every mined
/// note, no change). `to` is a transparent address or an Orchard-only unified address.
///
/// The chain is scanned from height 1 with the wallet's viewing key on every call.
#[allow(clippy::too_many_arguments)]
pub fn withdraw(
    src: &dyn BlockSource,
    net: &Network,
    profile: &ZProfile,
    owner: &OwnerKey,
    keys: &Keys,
    to: &str,
    take: Take,
    tip: u32,
) -> Result<ZOwnerTx> {
    let fvk = profile.fvk()?;
    if owner.fvk() != &fvk {
        return Err(Error::InvalidKey(
            "this key is not the owner's key of the wallet".into(),
        ));
    }
    let destination = match TAddress::decode(to, net) {
        Ok(t) => Destination::Transparent(t),
        Err(e) => match decode_orchard_ua(net, to) {
            Ok(a) => Destination::Orchard(a),
            Err(_) => return Err(e),
        },
    };

    let mut scanner = Scanner::in_memory();
    scanner
        .add_wallet(src, &profile.address, &fvk, profile.birthday)
        .map_err(other)?;
    scanner.sync(src).map_err(other)?;
    let notes = scanner
        .spendable(&profile.address, PAYMENT_CONFIRMATIONS, &[])
        .map_err(other)?;
    let available: u64 = notes.iter().map(|n| n.value).sum();

    let params = build::regtest();
    let draft_of = |chosen: &[WalletNote], amount: u64, change: u64| -> Result<Draft> {
        let spends = chosen
            .iter()
            .map(|n| {
                Ok((
                    fvk.clone(),
                    n.note().map_err(other)?,
                    scanner.witness(n.position).map_err(other)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let (transparent, orchard) = match &destination {
            Destination::Transparent(t) => (vec![(*t, amount)], vec![]),
            Destination::Orchard(a) => (vec![], vec![(*a, amount, vec![])]),
        };
        Ok(Draft {
            target: tip + 1,
            expiry: tip + net.owner_expiry_delta,
            anchor: scanner.anchor(),
            fvk: fvk.clone(),
            spends,
            transparent,
            data: vec![],
            orchard,
            change,
            fixed_fee: None,
            pad_to: None,
            outputs_without_ovk: false,
            change_without_ovk: false,
        })
    };

    let short = |needed: u64| Error::InsufficientFunds { available, needed };
    let (chosen, amount, fee, change) = match take {
        Take::All => {
            if notes.is_empty() {
                return Err(short(DUST_THRESHOLD));
            }
            let fee = draft_of(&notes, 1, 0)?.fee(&params).map_err(other)?;
            if available < fee + DUST_THRESHOLD {
                return Err(short(fee + DUST_THRESHOLD));
            }
            (notes, available - fee, fee, 0)
        }
        Take::Amount(amount) => {
            if !(DUST_THRESHOLD..=allowit_zcash::units::MAX_MONEY).contains(&amount) {
                return Err(Error::InvalidAmount(amount.to_string()));
            }
            let mut chosen: Vec<WalletNote> = vec![];
            let mut total = 0;
            let mut fee = 0;
            for note in notes {
                total += note.value;
                chosen.push(note);
                fee = draft_of(&chosen, amount, 1)?.fee(&params).map_err(other)?;
                if total >= amount + fee {
                    break;
                }
            }
            if chosen.is_empty() || total < amount + fee {
                return Err(short(amount + fee));
            }
            (chosen, amount, fee, total - amount - fee)
        }
    };

    let draft = draft_of(&chosen, amount, change)?;
    let built = draft.build(&params, Some(keys)).map_err(other)?;
    if built.fee != fee {
        return Err(Error::Other(format!(
            "the builder's fee {} differs from the planned {fee}",
            built.fee
        )));
    }
    let sighash = build::shielded_sighash(&built.pczt).map_err(other)?;
    let view = inspect_parts(&built.pczt, &fvk, net.marginal_fee).map_err(other)?;
    let signatures: Vec<(usize, [u8; 64])> = view
        .spends
        .iter()
        .map(|s| (s.action, owner.sign_spend(&s.alpha, &sighash)))
        .collect();
    if signatures.len() != chosen.len() {
        return Err(Error::Other(
            "the PCZT does not carry every spend of the wallet".into(),
        ));
    }
    let (bytes, txid) = extract_signed(built.pczt, &signatures, keys)?;
    let sent = src.send(&bytes).map_err(|e| Error::Rpc(e.to_string()))?;
    if sent != txid {
        return Err(Error::Rpc(format!(
            "the node answered txid {sent} for transaction {txid}"
        )));
    }
    Ok(ZOwnerTx {
        tx: hex::encode(bytes),
        txid,
        to: to.to_string(),
        amount,
        fee,
        change,
        expiry_height: draft.expiry,
        nullifiers: chosen.iter().map(|n| n.nullifier.clone()).collect(),
    })
}
