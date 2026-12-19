//! The signing session of a prepared payment: two HTTP round trips, as on Custody T.
//!
//! 1. The host runs round 1 for every wallet spend ([`host_round1`]) and sends its commitments
//!    with the prepared PCZT ([`ZSession`]). Its nonces stay in memory in [`HostRound1`].
//! 2. The agent checks the PCZT ([`crate::payment::check_prepared`]), runs both of its rounds
//!    ([`agent_sign`]) and answers with its commitments and signature shares ([`AgentShares`]).
//! 3. The host takes its nonces out of memory, signs its half and aggregates
//!    ([`host_finish`]), then finalizes the transaction ([`finalize`]): the extractor verifies
//!    the proof and every signature.
//!
//! Nonces: one pair per spend per session, from the operating system's generator. A
//! [`HostRound1`] cannot be serialized, cloned or printed, and [`host_finish`] consumes it: one
//! session signs at most once, whatever the outcome. A host that restarts loses the session and
//! opens a new one over the same PCZT. The agent draws its nonces inside [`agent_sign`] and
//! drops them there.
//!
//! The host's commitments come before the agent's. FROST allows it: each party's nonces are
//! fresh, and the binding factors of both depend on both commitments and the sighash.

use std::collections::BTreeMap;

use allowit_zcash::{Error, Result};
use frost_core::{
    keys::KeyPackage,
    round1::{SigningCommitments, SigningNonces},
};
use pczt::{Pczt, roles::spend_finalizer::SpendFinalizer};
use rand_core_06::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    build::{self, Keys},
    inspect::{SpendView, inspect_parts},
    keys::{
        Frost, agent_id, commitments_from_hex, commitments_to_hex, server_id,
        signature_share_from_hex, signature_share_to_hex,
    },
    other,
    payment::ZPrepared,
    profile::{Signer, ZProfile},
    sign,
};

/// The host's half of round 1, kept in memory until the agent answers. It holds the nonces:
/// it is not `Serialize`, `Clone` or `Debug`, and signing consumes it.
pub struct HostRound1 {
    id: String,
    txid: String,
    nonces: Vec<SigningNonces<Frost>>,
    commitments: Vec<SigningCommitments<Frost>>,
}

impl HostRound1 {
    /// The session id the agent must answer to.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The transaction the session signs.
    pub fn txid(&self) -> &str {
        &self.txid
    }
}

/// What the host sends with the prepared PCZT: the session id and its round-1 commitments, one
/// per wallet spend in the order of `ZPrepared::spend_actions`. Public values only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZSession {
    pub id: String,
    pub txid: String,
    pub commitments: Vec<String>,
}

/// The agent's answer: its round-1 commitments and its signature shares, one of each per
/// wallet spend. Public values only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentShares {
    pub session: String,
    pub txid: String,
    pub commitments: Vec<String>,
    pub shares: Vec<String>,
}

fn mismatch(m: impl Into<String>) -> Error {
    Error::PreparationMismatch(m.into())
}

/// What both signers sign: the PCZT, its ZIP 244 shielded sighash, and each wallet spend
/// (`alpha`, `rk`) in the order of the record. Each spend's nullifier and `rk` are checked
/// against the viewing key here; the payment's content is checked by `check_prepared`.
fn context(profile: &ZProfile, p: &ZPrepared) -> Result<(Pczt, [u8; 32], Vec<SpendView>)> {
    if p.wallet != profile.address {
        return Err(mismatch("the preparation is for another wallet"));
    }
    let pczt = p.parse()?;
    let net = profile.network()?;
    let view = inspect_parts(&pczt, &profile.fvk()?, net.marginal_fee)
        .map_err(|e| mismatch(e.to_string()))?;
    if p.spend_actions.is_empty()
        || p.spend_actions.len() != p.nullifiers.len()
        || p.spend_actions.len() != view.spends.len()
    {
        return Err(mismatch("the record does not list the wallet's spends"));
    }
    let spends = p
        .spend_actions
        .iter()
        .zip(&p.nullifiers)
        .map(|(action, nullifier)| {
            view.spends
                .iter()
                .find(|s| s.action == *action && hex::encode(s.nullifier) == *nullifier)
                .cloned()
                .ok_or_else(|| mismatch(format!("action {action} is not the recorded spend")))
        })
        .collect::<Result<Vec<_>>>()?;
    let sighash = build::shielded_sighash(&pczt).map_err(other)?;
    Ok((pczt, sighash, spends))
}

/// Round 1 of the host: fresh nonces for every wallet spend of the prepared payment. The
/// returned [`HostRound1`] stays in the host's memory; the [`ZSession`] goes to the agent.
pub fn host_round1(server: &KeyPackage<Frost>, p: &ZPrepared) -> Result<(HostRound1, ZSession)> {
    if p.spend_actions.is_empty() {
        return Err(mismatch("the preparation spends nothing"));
    }
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    let (nonces, commitments): (Vec<_>, Vec<_>) =
        p.spend_actions.iter().map(|_| sign::round1(server)).unzip();
    let session = ZSession {
        id: hex::encode(id),
        txid: p.txid.clone(),
        commitments: commitments
            .iter()
            .map(|c| commitments_to_hex(c).map_err(other))
            .collect::<Result<_>>()?,
    };
    Ok((
        HostRound1 {
            id: session.id.clone(),
            txid: p.txid.clone(),
            nonces,
            commitments,
        },
        session,
    ))
}

/// The agent's two rounds over the host's commitments: for every wallet spend it draws fresh
/// nonces, checks that `ak + [alpha] G` is the action's `rk`, and signs the sighash it computed
/// from the PCZT itself. The agent calls [`crate::payment::check_prepared`] first: this
/// function signs what the PCZT says, whatever it pays.
pub fn agent_sign(
    profile: &ZProfile,
    agent: &KeyPackage<Frost>,
    p: &ZPrepared,
    session: &ZSession,
) -> Result<AgentShares> {
    profile.check_share(Signer::Agent, agent)?;
    if session.txid != p.txid {
        return Err(mismatch("the session signs another transaction"));
    }
    let (_, sighash, spends) = context(profile, p)?;
    if session.commitments.len() != spends.len() {
        return Err(mismatch("one host commitment per wallet spend is needed"));
    }
    let mut out = AgentShares {
        session: session.id.clone(),
        txid: p.txid.clone(),
        commitments: vec![],
        shares: vec![],
    };
    for (spend, host) in spends.iter().zip(&session.commitments) {
        let host = commitments_from_hex(host).map_err(|e| mismatch(e.to_string()))?;
        let (nonces, commitments) = sign::round1(agent);
        let package = sign::signing_package(
            BTreeMap::from([(agent_id(), commitments), (server_id(), host)]),
            &sighash,
        );
        let share = sign::round2(agent, nonces, &package, &spend.alpha, &spend.rk, &sighash)
            .map_err(|e| mismatch(e.to_string()))?;
        out.commitments
            .push(commitments_to_hex(&commitments).map_err(other)?);
        out.shares.push(signature_share_to_hex(&share));
    }
    Ok(out)
}

/// The host's round 2 and the aggregation. It consumes the session: the nonces are gone when
/// this returns, signed or refused. Returns one spend authorization signature per wallet spend,
/// each verified under its action's `rk`.
///
/// A share that does not verify is `bad_signature`: the agent's share, since the host's own is
/// made here. The host calls [`crate::payment::check_prepared`] again before this.
pub fn host_finish(
    profile: &ZProfile,
    server: &KeyPackage<Frost>,
    p: &ZPrepared,
    round1: HostRound1,
    agent: &AgentShares,
) -> Result<Vec<[u8; 64]>> {
    let HostRound1 {
        id,
        txid,
        nonces,
        commitments,
    } = round1;
    if agent.session != id {
        return Err(mismatch("the shares answer another signing session"));
    }
    if txid != p.txid || agent.txid != p.txid {
        return Err(mismatch("the session signs another transaction"));
    }
    profile.check_share(Signer::Server, server)?;
    let (_, sighash, spends) = context(profile, p)?;
    if spends.len() != nonces.len()
        || agent.commitments.len() != spends.len()
        || agent.shares.len() != spends.len()
    {
        return Err(mismatch(
            "one commitment and one share per wallet spend are needed",
        ));
    }
    let public = profile.public_package()?;
    let bad = |e: anyhow::Error| Error::BadSignature(e.to_string());
    let mut signatures = Vec::with_capacity(spends.len());
    for (i, (spend, (nonces, host))) in spends
        .iter()
        .zip(nonces.into_iter().zip(commitments))
        .enumerate()
    {
        let agent_commitments = commitments_from_hex(&agent.commitments[i]).map_err(bad)?;
        let agent_share = signature_share_from_hex(&agent.shares[i]).map_err(bad)?;
        let package = sign::signing_package(
            BTreeMap::from([(agent_id(), agent_commitments), (server_id(), host)]),
            &sighash,
        );
        let share = sign::round2(server, nonces, &package, &spend.alpha, &spend.rk, &sighash)
            .map_err(|e| mismatch(e.to_string()))?;
        let signature = sign::aggregate(
            &package,
            &BTreeMap::from([(agent_id(), agent_share), (server_id(), share)]),
            &public,
            &spend.alpha,
        )
        .map_err(bad)?;
        sign::verify_spend_auth(&spend.rk, &sighash, &signature).map_err(bad)?;
        signatures.push(signature);
    }
    Ok(signatures)
}

/// Applies one signature per recorded spend action, finalizes the spends and extracts the
/// transaction: the extractor adds the binding signature and verifies the proof and every
/// signature. Returns the transaction bytes; their txid is the prepared txid.
pub fn finalize(p: &ZPrepared, signatures: &[[u8; 64]], keys: &Keys) -> Result<Vec<u8>> {
    if signatures.len() != p.spend_actions.len() {
        return Err(mismatch("one signature per wallet spend is needed"));
    }
    let signed: Vec<(usize, [u8; 64])> = p
        .spend_actions
        .iter()
        .copied()
        .zip(signatures.iter().copied())
        .collect();
    let (bytes, txid) = extract_signed(p.parse()?, &signed, keys)?;
    if txid != p.txid {
        return Err(mismatch(format!(
            "the extracted transaction is {txid}, prepared {}",
            p.txid
        )));
    }
    Ok(bytes)
}

/// Signer (external signatures), Spend finalizer and Transaction extractor over a proved PCZT.
/// Returns the transaction bytes and its txid as displayed.
pub(crate) fn extract_signed(
    mut pczt: Pczt,
    signatures: &[(usize, [u8; 64])],
    keys: &Keys,
) -> Result<(Vec<u8>, String)> {
    for (action, signature) in signatures {
        pczt = build::apply_signature(pczt, *action, *signature)
            .map_err(|e| Error::BadSignature(e.to_string()))?;
    }
    let pczt = SpendFinalizer::new(pczt)
        .finalize_spends()
        .map_err(|e| Error::Other(format!("spend finalizer: {e:?}")))?;
    let tx = build::extract(pczt, keys).map_err(other)?;
    Ok((
        build::tx_bytes(&tx).map_err(other)?,
        build::txid_display(&tx),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        on_big_stack,
        payment::{check_prepared, fixture::*},
    };

    #[test]
    fn a_session_signs_once_and_refuses_what_is_not_its_own() {
        on_big_stack(|| {
            // Two notes: two spends, two nonce pairs on each side.
            let f = fixture(&[200_000, 150_000]);
            let intent = f.intent("request-1", 300_000);
            let p = f.prepare_unproved(&intent);
            assert_eq!(p.spend_actions.len(), 2);
            check_prepared(NET, &f.profile, &intent, &p, f.tip()).unwrap();
            let (agent, server) = (&f.split.agent, &f.split.server);

            // The honest session: every signature verifies under its action's rk (checked in
            // `host_finish`), and nothing sent over the wire holds a nonce or a share secret.
            let (round1, session) = host_round1(server, &p).unwrap();
            assert_eq!((round1.id(), round1.txid()), (&*session.id, &*p.txid));
            assert_eq!(session.commitments.len(), 2);
            assert_ne!(session.commitments[0], session.commitments[1]);
            let shares = agent_sign(&f.profile, agent, &p, &session).unwrap();
            let wire = serde_json::to_string(&(&session, &shares)).unwrap();
            for key in [agent, server] {
                assert!(!wire.contains(&hex::encode(key.signing_share().serialize())));
            }
            let back: (ZSession, AgentShares) = serde_json::from_str(&wire).unwrap();
            assert_eq!(back, (session.clone(), shares.clone()));
            let signatures = host_finish(&f.profile, server, &p, round1, &shares).unwrap();
            assert_eq!(signatures.len(), 2);
            // `round1` is moved: the same nonces cannot sign again (a second use does not
            // compile). The owner's whole key signs under the same randomized keys.
            let (_, sighash, spends) = context(&f.profile, &p).unwrap();
            for (spend, signature) in spends.iter().zip(&signatures) {
                sign::verify_spend_auth(&spend.rk, &sighash, signature).unwrap();
                let owner = f.owner.sign_spend(&spend.alpha, &sighash);
                sign::verify_spend_auth(&spend.rk, &sighash, &owner).unwrap();
            }
            assert_eq!(
                f.profile.owner_key(&f.owner_root).unwrap().ak_bytes(),
                f.owner.ak_bytes()
            );

            // A new session over the same PCZT has new commitments; the old answer does not
            // fit it, by id or, with the id forged, by signature.
            let (second, second_session) = host_round1(server, &p).unwrap();
            assert_ne!(second_session.id, session.id);
            assert_ne!(second_session.commitments, session.commitments);
            let e = host_finish(&f.profile, server, &p, second, &shares).unwrap_err();
            assert!(e.to_string().contains("another signing session"), "{e}");
            let (third, third_session) = host_round1(server, &p).unwrap();
            let mut replayed = shares.clone();
            replayed.session = third_session.id.clone();
            let e = host_finish(&f.profile, server, &p, third, &replayed).unwrap_err();
            assert_eq!(e.code(), "bad_signature", "{e}");

            // A forged share: the agent's share of one spend in place of the other's.
            let (round1, session) = host_round1(server, &p).unwrap();
            let mut forged = agent_sign(&f.profile, agent, &p, &session).unwrap();
            forged.shares.swap(0, 1);
            let e = host_finish(&f.profile, server, &p, round1, &forged).unwrap_err();
            assert_eq!(e.code(), "bad_signature", "{e}");

            // The server's share cannot stand in for the agent's, and one share is not two.
            let (round1, session) = host_round1(server, &p).unwrap();
            assert!(agent_sign(&f.profile, server, &p, &session).is_err());
            let mut short = agent_sign(&f.profile, agent, &p, &session).unwrap();
            short.shares.pop();
            let e = host_finish(&f.profile, server, &p, round1, &short).unwrap_err();
            assert_eq!(e.code(), "preparation_mismatch", "{e}");

            // The agent refuses a session for another transaction or with too few commitments,
            // and a record whose spends are not the PCZT's.
            let (_, session) = host_round1(server, &p).unwrap();
            let mut other_tx = session.clone();
            other_tx.txid = "00".repeat(32);
            assert!(agent_sign(&f.profile, agent, &p, &other_tx).is_err());
            let mut few = session.clone();
            few.commitments.pop();
            assert!(agent_sign(&f.profile, agent, &p, &few).is_err());
            let mut wrong = p.clone();
            wrong.nullifiers.swap(0, 1);
            assert!(agent_sign(&f.profile, agent, &wrong, &session).is_err());
            let mut garbage = session.clone();
            garbage.commitments[0] = "00".into();
            assert!(agent_sign(&f.profile, agent, &p, &garbage).is_err());

            // An unproved PCZT cannot become a transaction, whatever signs it.
            let keys = Keys::build(build::orchard_bundle_version(&build::regtest(), 1).unwrap());
            let e = finalize(&p, &signatures, &keys).unwrap_err();
            assert!(!e.to_string().is_empty());
            assert!(finalize(&p, &signatures[..1], &keys).is_err());
        });
    }
}
