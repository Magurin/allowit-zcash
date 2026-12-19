//! The FROST ciphersuite of Custody Z: the Zcash Foundation's `reddsa` 0.5.2
//! `frost::redpallas::PallasBlake2b512`, FROST(Pallas, BLAKE2b-512), on `frost-core` and
//! `frost-rerandomized` 3.0.0. No ciphersuite code lives in this repository.
//!
//! In `reddsa` 0.5.2 the group is Pallas with the Orchard `SpendAuthSig` basepoint
//! `GroupHash("z.cash:Orchard", "G")` as generator (a group key is an Orchard `ak`, a
//! re-randomized group key an action's `rk`), the challenge `H2` is RedPallas's own `H*`
//! (BLAKE2b-512 personalized `"Zcash_RedPallasH"`), so an aggregated signature is an ordinary
//! `SpendAuthSig`, and key generation negates the key when needed so that `ak` has ỹ = 0.
//!
//! `reddsa` 0.5.2 is built on `pasta_curves` 0.5, `orchard` 0.17.0 on `pasta_curves` 0.6.4: the
//! two curve types meet only through their canonical 32-byte encodings, here and in
//! [`crate::sign`].

use ff::{FromUniformBytes, PrimeField};
use frost_core::{Ciphersuite, Field, Group};
use group::GroupEncoding;
use pasta_curves::pallas;

pub use reddsa::frost::redpallas::PallasBlake2b512;

/// The ciphersuite id, as in ZIP 312 and `reddsa`.
pub const CONTEXT_STRING: &str = <PallasBlake2b512 as Ciphersuite>::ID;

/// `GroupHash^P("z.cash:Orchard", "G")`: the basepoint of Orchard spend authorization signatures.
pub const SPENDAUTH_BASEPOINT_BYTES: [u8; 32] = [
    99, 201, 117, 184, 132, 114, 26, 141, 12, 161, 112, 123, 227, 12, 127, 12, 95, 68, 95, 62, 124,
    24, 141, 59, 6, 214, 241, 40, 179, 35, 85, 183,
];

/// The Orchard spend authorization basepoint, as a point of the curve `orchard` uses.
pub fn spendauth_basepoint() -> pallas::Point {
    pallas::Point::from_bytes(&SPENDAUTH_BASEPOINT_BYTES).expect("a valid point encoding")
}

/// A scalar from 64 uniform bytes, as RedPallas's `H*` reduces its output.
pub fn scalar_from_wide(bytes: &[u8; 64]) -> pallas::Scalar {
    pallas::Scalar::from_uniform_bytes(bytes)
}

/// A scalar of `orchard`'s curve as a scalar of the ciphersuite (the same canonical encoding).
pub fn frost_scalar(s: &pallas::Scalar) -> frost_core::Scalar<PallasBlake2b512> {
    <<PallasBlake2b512 as Ciphersuite>::Group as Group>::Field::deserialize(&s.to_repr())
        .expect("a canonical scalar encoding")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasta_curves::arithmetic::CurveExt;

    #[test]
    fn basepoint_is_the_orchard_group_hash_and_the_ciphersuite_generator() {
        let p = pallas::Point::hash_to_curve("z.cash:Orchard")(b"G");
        assert_eq!(p.to_bytes(), SPENDAUTH_BASEPOINT_BYTES);
        let g = <PallasBlake2b512 as Ciphersuite>::Group::generator();
        assert_eq!(
            <PallasBlake2b512 as Ciphersuite>::Group::serialize(&g).unwrap(),
            SPENDAUTH_BASEPOINT_BYTES
        );
        assert_eq!(CONTEXT_STRING, "FROST(Pallas, BLAKE2b-512)");
    }

    #[test]
    fn scalars_cross_between_the_two_curve_crates() {
        let s = scalar_from_wide(&[0xA5; 64]);
        let f = frost_scalar(&s);
        assert_eq!(
            <<PallasBlake2b512 as Ciphersuite>::Group as Group>::Field::serialize(&f),
            s.to_repr()
        );
        // [s] G agrees on both curve crates.
        let g = <PallasBlake2b512 as Ciphersuite>::Group::generator();
        assert_eq!(
            <PallasBlake2b512 as Ciphersuite>::Group::serialize(&(g * f)).unwrap(),
            (spendauth_basepoint() * s).to_bytes()
        );
    }
}
