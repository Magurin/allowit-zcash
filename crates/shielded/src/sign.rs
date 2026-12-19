//! Spend authorization with two FROST shares, re-randomized by the action's `alpha`.
//!
//! In Orchard the randomizer `alpha` of a spend is chosen when the transaction is constructed
//! (the PCZT carries it), and `rk = ak + [alpha] G` is fixed before anyone signs. The FROST
//! signers therefore take `alpha` from the PCZT, check it against `rk` themselves, and use
//! `frost_rerandomized`'s randomizer-taking `sign` (marked deprecated in 3.0.0 in favour of a
//! randomizer derived from the round-1 commitments, which Orchard's flow cannot use). That
//! function is the Zcash Foundation's (it randomizes the key package and calls
//! `frost_core::round2::sign`); `alpha` is fixed in the proved PCZT before any round-1
//! commitment exists, so it cannot depend on the commitments.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, ensure};
use frost_core::{
    Identifier, SigningPackage,
    keys::{KeyPackage, PublicKeyPackage},
    round1::{SigningCommitments, SigningNonces},
    round2::SignatureShare,
};
use frost_rerandomized::{RandomizedParams, Randomizer};
use group::GroupEncoding;
use pasta_curves::pallas;
use rand_core_06::OsRng;

use crate::{
    frost_pallas::{frost_scalar, spendauth_basepoint},
    keys::Frost,
};

/// Round 1 of one signer: its nonces (kept) and its commitments (sent to the coordinator).
///
/// The nonces are single-use: `round2` consumes them, and a signer draws new ones for every
/// signing package. One nonce pair over two different messages reveals the signing share.
pub fn round1(key: &KeyPackage<Frost>) -> (SigningNonces<Frost>, SigningCommitments<Frost>) {
    frost_core::round1::commit(key.signing_share(), &mut OsRng)
}

/// The coordinator's signing package: both commitments and the ZIP 244 sighash.
pub fn signing_package(
    commitments: BTreeMap<Identifier<Frost>, SigningCommitments<Frost>>,
    sighash: &[u8; 32],
) -> SigningPackage<Frost> {
    SigningPackage::new(commitments, sighash)
}

/// The randomized group key `ak + [alpha] G`, as the signer recomputes it to compare with the
/// action's `rk` before signing.
pub fn randomized_key(
    public: &PublicKeyPackage<Frost>,
    alpha: &pallas::Scalar,
) -> Result<[u8; 32]> {
    let params = RandomizedParams::from_randomizer(
        public.verifying_key(),
        Randomizer::from_scalar(frost_scalar(alpha)),
    );
    let bytes = params
        .randomized_verifying_key()
        .serialize()
        .map_err(|e| anyhow!("randomized key: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("randomized key length"))
}

/// Round 2 of one signer. The signer refuses unless `ak + [alpha] G` equals the action's `rk`
/// and the package signs the sighash the signer computed itself.
///
/// `nonces` are taken by value and dropped here, signed or refused: a nonce pair signs at most
/// one package (reuse over two messages reveals the share).
pub fn round2(
    key: &KeyPackage<Frost>,
    nonces: SigningNonces<Frost>,
    package: &SigningPackage<Frost>,
    alpha: &pallas::Scalar,
    expected_rk: &[u8; 32],
    expected_sighash: &[u8; 32],
) -> Result<SignatureShare<Frost>> {
    ensure!(
        package.message().as_slice() == expected_sighash,
        "the signing package does not sign this transaction"
    );
    let ak = pallas::Point::from_bytes(
        &key.verifying_key()
            .serialize()
            .map_err(|e| anyhow!("group key: {e}"))?
            .try_into()
            .map_err(|_| anyhow!("group key length"))?,
    );
    let ak: Option<pallas::Point> = ak.into();
    let ak = ak.ok_or_else(|| anyhow!("group key point"))?;
    let rk = (ak + spendauth_basepoint() * alpha).to_bytes();
    ensure!(
        &rk == expected_rk,
        "alpha does not randomize ak to the action's rk"
    );
    #[allow(deprecated)]
    frost_rerandomized::sign(
        package,
        &nonces,
        key,
        Randomizer::from_scalar(frost_scalar(alpha)),
    )
    .map_err(|e| anyhow!("round 2: {e}"))
}

/// Aggregates the signature shares into one RedPallas `SpendAuthSig` under `rk`.
pub fn aggregate(
    package: &SigningPackage<Frost>,
    shares: &BTreeMap<Identifier<Frost>, SignatureShare<Frost>>,
    public: &PublicKeyPackage<Frost>,
    alpha: &pallas::Scalar,
) -> Result<[u8; 64]> {
    let params = RandomizedParams::from_randomizer(
        public.verifying_key(),
        Randomizer::from_scalar(frost_scalar(alpha)),
    );
    let sig = frost_rerandomized::aggregate(package, shares, public, &params)
        .map_err(|e| anyhow!("aggregate: {e}"))?;
    let bytes = sig.serialize().map_err(|e| anyhow!("signature: {e}"))?;
    bytes.try_into().map_err(|_| anyhow!("signature length"))
}

/// Both rounds with both shares in one process (tests and the spike; in the model the agent and
/// the server run their halves in their own processes and exchange only commitments and shares).
pub fn sign_two_of_two(
    agent: &KeyPackage<Frost>,
    server: &KeyPackage<Frost>,
    public: &PublicKeyPackage<Frost>,
    alpha: &pallas::Scalar,
    rk: &[u8; 32],
    sighash: &[u8; 32],
) -> Result<[u8; 64]> {
    let (agent_nonces, agent_commitments) = round1(agent);
    let (server_nonces, server_commitments) = round1(server);
    let package = signing_package(
        BTreeMap::from([
            (*agent.identifier(), agent_commitments),
            (*server.identifier(), server_commitments),
        ]),
        sighash,
    );
    let agent_share = round2(agent, agent_nonces, &package, alpha, rk, sighash)?;
    let server_share = round2(server, server_nonces, &package, alpha, rk, sighash)?;
    aggregate(
        &package,
        &BTreeMap::from([
            (*agent.identifier(), agent_share),
            (*server.identifier(), server_share),
        ]),
        public,
        alpha,
    )
}

/// Checks a `SpendAuthSig` against `rk` and the sighash, as the node does.
pub fn verify_spend_auth(rk: &[u8; 32], sighash: &[u8; 32], sig: &[u8; 64]) -> Result<()> {
    use orchard::primitives::redpallas::{Signature, SpendAuth, VerificationKey};
    let vk = VerificationKey::<SpendAuth>::try_from(*rk).map_err(|e| anyhow!("rk: {e}"))?;
    vk.verify(sighash, &Signature::<SpendAuth>::from(*sig))
        .map_err(|e| anyhow!("spend authorization signature: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        frost_pallas::scalar_from_wide,
        keys::{OwnerKey, share_scalar, sign_with_scalar},
    };

    fn alpha() -> pallas::Scalar {
        scalar_from_wide(&[7u8; 64])
    }

    #[test]
    fn two_shares_sign_one_does_not() {
        let owner = OwnerKey::generate();
        let split = owner.split().unwrap();
        let alpha = alpha();
        let rk = randomized_key(&split.public, &alpha).unwrap();
        let sighash = [42u8; 32];

        let sig = sign_two_of_two(
            &split.agent,
            &split.server,
            &split.public,
            &alpha,
            &rk,
            &sighash,
        )
        .unwrap();
        verify_spend_auth(&rk, &sighash, &sig).unwrap();

        // The owner's whole key signs under the same rk.
        let owner_sig = owner.sign_spend(&alpha, &sighash);
        verify_spend_auth(&rk, &sighash, &owner_sig).unwrap();

        // A share used as a whole key does not.
        let forged = sign_with_scalar(&share_scalar(&split.agent).unwrap(), &alpha, &sighash);
        assert!(verify_spend_auth(&rk, &sighash, &forged).is_err());

        // Aggregation with one share is refused.
        let (nonces, commitments) = round1(&split.agent);
        let package = signing_package(
            BTreeMap::from([(*split.agent.identifier(), commitments)]),
            &sighash,
        );
        let one = round2(&split.agent, nonces, &package, &alpha, &rk, &sighash);
        if let Ok(share) = one {
            let agg = aggregate(
                &package,
                &BTreeMap::from([(*split.agent.identifier(), share)]),
                &split.public,
                &alpha,
            );
            assert!(agg.is_err());
        }
    }

    /// A 2-of-2 signature through the Zcash Foundation's ciphersuite, re-randomized by `alpha`,
    /// is an Orchard `SpendAuthSig` under `rk = ak + [alpha] G`: `orchard`'s own randomization
    /// of `ak` gives the same `rk`, and both `orchard`'s verifier (`reddsa` 0.6.1) and `reddsa`
    /// 0.5.2's `orchard::SpendAuth` verifier accept the signature; a different sighash or `rk`
    /// is refused.
    #[test]
    fn zf_two_of_two_signature_verifies_as_orchard_spend_auth() {
        use orchard::primitives::redpallas::{SpendAuth, VerificationKey};
        for i in 0..8u8 {
            let owner = OwnerKey::generate();
            let split = owner.split().unwrap();
            let alpha = scalar_from_wide(&[i.wrapping_mul(31).wrapping_add(1); 64]);
            let rk = randomized_key(&split.public, &alpha).unwrap();

            let ak = VerificationKey::<SpendAuth>::try_from(owner.ak_bytes()).unwrap();
            assert_eq!(<[u8; 32]>::from(&ak.randomize(&alpha)), rk);

            let sighash = [i; 32];
            let sig = sign_two_of_two(
                &split.agent,
                &split.server,
                &split.public,
                &alpha,
                &rk,
                &sighash,
            )
            .unwrap();
            verify_spend_auth(&rk, &sighash, &sig).unwrap();

            let zf_rk =
                reddsa::VerificationKey::<reddsa::orchard::SpendAuth>::try_from(rk).unwrap();
            zf_rk
                .verify(
                    &sighash,
                    &reddsa::Signature::<reddsa::orchard::SpendAuth>::from(sig),
                )
                .unwrap();

            assert!(verify_spend_auth(&rk, &[i ^ 0xFF; 32], &sig).is_err());
            assert!(verify_spend_auth(&owner.ak_bytes(), &sighash, &sig).is_err());
        }
    }

    #[test]
    fn a_wrong_alpha_is_refused_before_signing() {
        let owner = OwnerKey::generate();
        let split = owner.split().unwrap();
        let rk = randomized_key(&split.public, &alpha()).unwrap();
        let other = scalar_from_wide(&[9u8; 64]);
        assert!(
            sign_two_of_two(
                &split.agent,
                &split.server,
                &split.public,
                &other,
                &rk,
                &[1; 32]
            )
            .is_err()
        );
    }
}
