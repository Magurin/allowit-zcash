//! The RedPallas ciphersuite for `frost-core` 3.0.0 and `frost-rerandomized` 3.0.0.
//!
//! `reddsa` 0.6.1 no longer ships a FROST ciphersuite (0.5.1 did, on `frost-rerandomized`
//! 0.6), and the Zcash Foundation publishes no `frost-redpallas` crate, so the ciphersuite is
//! defined here over `pasta_curves` 0.6.4, the curve crate `orchard` 0.17.0 uses. It follows the
//! hash definitions of ZIP 312 (draft) and of `reddsa` 0.5.1 `frost::redpallas`:
//!
//! - the group is Pallas with the Orchard `SpendAuthSig` basepoint
//!   `GroupHash("z.cash:Orchard", "G")` as generator, so a FROST group key is an Orchard `ak`
//!   and a re-randomized group key is an action's `rk`;
//! - the challenge `H2` is RedPallas's own `H*` (BLAKE2b-512 personalized
//!   `"Zcash_RedPallasH"`, reduced wide), so an aggregated signature is an ordinary RedPallas
//!   `SpendAuthSig` that the node verifies;
//! - `H1`, `H3`, `H4`, `H5`, the key-generation, identifier and randomizer hashes are BLAKE2b-512
//!   with the personalizations `FROST_RedPallas{R,N,M,C,D,I,A}`.

use blake2b_simd::Params;
use ff::{Field as _, FromUniformBytes, PrimeField};
use frost_core::{Ciphersuite, Field, FieldError, Group, GroupError};
use frost_rerandomized::RandomizedCiphersuite;
use group::{Group as _, GroupEncoding};
use pasta_curves::pallas;
use rand_core_06::{CryptoRng, RngCore};

/// The ciphersuite id, as in ZIP 312 and `reddsa` 0.5.1.
pub const CONTEXT_STRING: &str = "FROST(Pallas, BLAKE2b-512)";

/// `GroupHash^P("z.cash:Orchard", "G")`: the basepoint of Orchard spend authorization signatures.
pub const SPENDAUTH_BASEPOINT_BYTES: [u8; 32] = [
    99, 201, 117, 184, 132, 114, 26, 141, 12, 161, 112, 123, 227, 12, 127, 12, 95, 68, 95, 62, 124,
    24, 141, 59, 6, 214, 241, 40, 179, 35, 85, 183,
];

/// The Orchard spend authorization basepoint.
pub fn spendauth_basepoint() -> pallas::Point {
    pallas::Point::from_bytes(&SPENDAUTH_BASEPOINT_BYTES).expect("a valid point encoding")
}

/// A scalar from 64 uniform bytes, as RedPallas's `H*` reduces its output.
pub fn scalar_from_wide(bytes: &[u8; 64]) -> pallas::Scalar {
    pallas::Scalar::from_uniform_bytes(bytes)
}

fn hash(personal: &[u8; 16], m: &[u8]) -> [u8; 64] {
    *Params::new()
        .hash_length(64)
        .personal(personal)
        .to_state()
        .update(m)
        .finalize()
        .as_array()
}

fn hash_to_scalar(personal: &[u8; 16], m: &[u8]) -> pallas::Scalar {
    scalar_from_wide(&hash(personal, m))
}

/// The scalar field of Pallas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PallasScalarField;

impl Field for PallasScalarField {
    type Scalar = pallas::Scalar;
    type Serialization = [u8; 32];

    fn zero() -> Self::Scalar {
        pallas::Scalar::ZERO
    }

    fn one() -> Self::Scalar {
        pallas::Scalar::ONE
    }

    fn invert(scalar: &Self::Scalar) -> Result<Self::Scalar, FieldError> {
        Option::from(scalar.invert()).ok_or(FieldError::InvalidZeroScalar)
    }

    fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self::Scalar {
        let mut bytes = [0u8; 64];
        rng.fill_bytes(&mut bytes);
        scalar_from_wide(&bytes)
    }

    fn serialize(scalar: &Self::Scalar) -> Self::Serialization {
        scalar.to_repr()
    }

    fn little_endian_serialize(scalar: &Self::Scalar) -> Self::Serialization {
        scalar.to_repr()
    }

    fn deserialize(buf: &Self::Serialization) -> Result<Self::Scalar, FieldError> {
        Option::from(pallas::Scalar::from_repr(*buf)).ok_or(FieldError::MalformedScalar)
    }
}

/// Pallas with the Orchard spend authorization generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PallasSpendAuthGroup;

impl Group for PallasSpendAuthGroup {
    type Field = PallasScalarField;
    type Element = pallas::Point;
    type Serialization = [u8; 32];

    fn cofactor() -> pallas::Scalar {
        pallas::Scalar::ONE
    }

    fn identity() -> Self::Element {
        pallas::Point::identity()
    }

    fn generator() -> Self::Element {
        spendauth_basepoint()
    }

    fn serialize(element: &Self::Element) -> Result<Self::Serialization, GroupError> {
        if bool::from(element.is_identity()) {
            return Err(GroupError::InvalidIdentityElement);
        }
        Ok(element.to_bytes())
    }

    fn deserialize(buf: &Self::Serialization) -> Result<Self::Element, GroupError> {
        let point: Option<pallas::Point> = pallas::Point::from_bytes(buf).into();
        match point {
            None => Err(GroupError::MalformedElement),
            Some(p) if bool::from(p.is_identity()) => Err(GroupError::InvalidIdentityElement),
            Some(p) => Ok(p),
        }
    }
}

/// FROST(Pallas, BLAKE2b-512) with Orchard's spend authorization generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PallasBlake2b512;

impl Ciphersuite for PallasBlake2b512 {
    const ID: &'static str = CONTEXT_STRING;

    type Group = PallasSpendAuthGroup;
    type HashOutput = [u8; 64];
    type SignatureSerialization = [u8; 64];

    fn H1(m: &[u8]) -> pallas::Scalar {
        hash_to_scalar(b"FROST_RedPallasR", m)
    }

    fn H2(m: &[u8]) -> pallas::Scalar {
        hash_to_scalar(b"Zcash_RedPallasH", m)
    }

    fn H3(m: &[u8]) -> pallas::Scalar {
        hash_to_scalar(b"FROST_RedPallasN", m)
    }

    fn H4(m: &[u8]) -> Self::HashOutput {
        hash(b"FROST_RedPallasM", m)
    }

    fn H5(m: &[u8]) -> Self::HashOutput {
        hash(b"FROST_RedPallasC", m)
    }

    fn HDKG(m: &[u8]) -> Option<pallas::Scalar> {
        Some(hash_to_scalar(b"FROST_RedPallasD", m))
    }

    fn HID(m: &[u8]) -> Option<pallas::Scalar> {
        Some(hash_to_scalar(b"FROST_RedPallasI", m))
    }
}

impl RandomizedCiphersuite for PallasBlake2b512 {
    fn hash_randomizer(m: &[u8]) -> Option<pallas::Scalar> {
        Some(hash_to_scalar(b"FROST_RedPallasA", m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasta_curves::arithmetic::CurveExt;

    #[test]
    fn basepoint_is_the_orchard_group_hash() {
        let p = pallas::Point::hash_to_curve("z.cash:Orchard")(b"G");
        assert_eq!(p.to_bytes(), SPENDAUTH_BASEPOINT_BYTES);
    }
}
