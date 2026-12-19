//! The owner's Orchard key, its 2-of-2 FROST split, and the wallet's viewing keys.
//!
//! The owner is the dealer (ZIP 312, trusted-dealer key generation). The owner draws:
//!
//! - a spend authorizing scalar `ask`, negated if needed so that `ak = [ask] G` has ỹ = 0, as
//!   Orchard requires of `ak`;
//! - a random Orchard spending key `sk`, used only for its nullifier key `nk` and its
//!   `rivk` (`orchard` exposes them through the raw full viewing key encoding).
//!
//! The full viewing key is `ak ‖ nk ‖ rivk`. It is not split: agent, server and owner all hold
//! it, because the party that builds the proof needs it and every party must read the wallet.
//! `ask` is split with `frost_core::keys::split` into an agent share and a server share. The
//! owner keeps `ask` and spends alone with it.

use std::collections::BTreeMap;

use allowit_zcash::keys::{KeyPair, PubKey};
use anyhow::{Context, Result, anyhow, bail, ensure};
use ff::{Field as _, PrimeField};
use frost_core::{
    Identifier,
    keys::{IdentifierList, KeyPackage, PublicKeyPackage},
    round1::SigningCommitments,
    round2::SignatureShare,
};
use group::GroupEncoding;
use orchard::{
    Address,
    keys::{FullViewingKey, IncomingViewingKey, OutgoingViewingKey, Scope, SpendingKey},
    primitives::redpallas::{self, SpendAuth},
};
use pasta_curves::pallas;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use rand_core_06::{OsRng, RngCore};

use crate::frost_pallas::{PallasBlake2b512, frost_scalar, scalar_from_wide, spendauth_basepoint};

/// The FROST ciphersuite of the wallet: the Zcash Foundation's FROST(Pallas, BLAKE2b-512).
pub type Frost = PallasBlake2b512;

/// The owner's whole key. It never leaves the owner's process.
pub struct OwnerKey {
    ask: pallas::Scalar,
    fvk: FullViewingKey,
}

impl std::fmt::Debug for OwnerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OwnerKey(ak {})", hex::encode(self.ak_bytes()))
    }
}

/// The result of the owner's split: one key package for each signer and the public package.
pub struct Split {
    pub agent: KeyPackage<Frost>,
    pub server: KeyPackage<Frost>,
    pub public: PublicKeyPackage<Frost>,
}

impl OwnerKey {
    /// Draws a new owner key.
    pub fn generate() -> Self {
        loop {
            let mut wide = [0u8; 64];
            OsRng.fill_bytes(&mut wide);
            let mut sk_bytes = [0u8; 32];
            OsRng.fill_bytes(&mut sk_bytes);
            if let Some(key) = Self::from_parts(scalar_from_wide(&wide), sk_bytes) {
                return key;
            }
        }
    }

    /// Derives the owner's whole key for one wallet from the owner's root key: the rail's wallet
    /// key `w` of (network, agent, server, index), then `ask` from BLAKE2b-512 personalized
    /// `AZC_CustodyZ_ask` and the spending-key bytes (for `nk` and `rivk`) from BLAKE2b-256
    /// personalized `AZC_CustodyZ_sk_`, both over `w ‖ counter`. The counter is bumped on the
    /// negligible values Orchard rejects. The owner keeps no new secret.
    pub fn derive(
        owner_root: &KeyPair,
        network_id: &str,
        agent: &PubKey,
        server: &PubKey,
        index: u32,
    ) -> Self {
        let w = owner_root.derive_wallet_key(network_id, agent, server, index);
        let w = hex::decode(w.secret_hex()).expect("a key pair holds valid hex");
        let mut counter: u32 = 0;
        loop {
            let hash = |personal: &[u8; 16], len: usize| {
                blake2b_simd::Params::new()
                    .hash_length(len)
                    .personal(personal)
                    .to_state()
                    .update(&w)
                    .update(&counter.to_be_bytes())
                    .finalize()
            };
            let wide: [u8; 64] = *hash(b"AZC_CustodyZ_ask", 64).as_array();
            let mut sk = [0u8; 32];
            sk.copy_from_slice(hash(b"AZC_CustodyZ_sk_", 32).as_bytes());
            if let Some(key) = Self::from_parts(scalar_from_wide(&wide), sk) {
                return key;
            }
            counter += 1;
        }
    }

    /// Builds the key from a spend authorizing scalar and the bytes of the spending key that
    /// gives `nk` and `rivk`. Returns `None` for the negligible cases Orchard rejects.
    pub fn from_parts(ask: pallas::Scalar, sk_bytes: [u8; 32]) -> Option<Self> {
        if bool::from(ask.is_zero()) {
            return None;
        }
        // Orchard requires ỹ(ak) = 0: the top bit of the point encoding is the sign of y.
        let ask = if (spendauth_basepoint() * ask).to_bytes()[31] >> 7 == 1 {
            -ask
        } else {
            ask
        };
        let sk: Option<SpendingKey> = SpendingKey::from_bytes(sk_bytes).into();
        let base = FullViewingKey::from(&sk?).to_bytes();
        let mut raw = [0u8; 96];
        raw[..32].copy_from_slice(&(spendauth_basepoint() * ask).to_bytes());
        raw[32..].copy_from_slice(&base[32..]);
        let fvk = FullViewingKey::from_bytes(&raw)?;
        Some(Self { ask, fvk })
    }

    /// `I2LEOSP_256(ak)`: the spend validating key and the FROST group key.
    pub fn ak_bytes(&self) -> [u8; 32] {
        let mut ak = [0u8; 32];
        ak.copy_from_slice(&self.fvk.to_bytes()[..32]);
        ak
    }

    pub fn fvk(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// Splits `ask` 2-of-2: identifier 1 is the agent, identifier 2 the server. Each share is
    /// checked against the dealer's commitment, and the group key against `ak`.
    pub fn split(&self) -> Result<Split> {
        let key = frost_core::SigningKey::<Frost>::from_scalar(frost_scalar(&self.ask))
            .map_err(|e| anyhow!("signing key: {e}"))?;
        let (shares, public) =
            frost_core::keys::split(&key, 2, 2, IdentifierList::Default, &mut OsRng)
                .map_err(|e| anyhow!("split: {e}"))?;
        let group = public
            .verifying_key()
            .serialize()
            .map_err(|e| anyhow!("group key: {e}"))?;
        ensure!(group == self.ak_bytes(), "the FROST group key is not ak");
        let mut packages = shares
            .into_values()
            .map(|s| KeyPackage::try_from(s).map_err(|e| anyhow!("share: {e}")))
            .collect::<Result<Vec<_>>>()?;
        ensure!(packages.len() == 2, "two shares");
        let server = packages.pop().context("server share")?;
        let agent = packages.pop().context("agent share")?;
        Ok(Split {
            agent,
            server,
            public,
        })
    }

    /// The owner's plain RedPallas spend authorization: `ask` randomized by the action's
    /// `alpha`, signing the ZIP 244 shielded sighash.
    pub fn sign_spend(&self, alpha: &pallas::Scalar, sighash: &[u8; 32]) -> [u8; 64] {
        sign_with_scalar(&self.ask, alpha, sighash)
    }
}

/// A RedPallas `SpendAuthSig` by `[scalar + alpha]`. With the whole `ask` this is the owner's
/// signature; with a FROST share it is the forgery attempt of a single signer.
pub fn sign_with_scalar(
    scalar: &pallas::Scalar,
    alpha: &pallas::Scalar,
    sighash: &[u8; 32],
) -> [u8; 64] {
    let sk = redpallas::SigningKey::<SpendAuth>::try_from(scalar.to_repr())
        .expect("a canonical scalar is a signing key");
    let rsk = sk.randomize(alpha);
    <[u8; 64]>::from(&rsk.sign(UnwrapErr(SysRng), sighash))
}

/// The secret scalar of a FROST share (the "share used as a key" case of the negative test).
pub fn share_scalar(key: &KeyPackage<Frost>) -> Result<pallas::Scalar> {
    let bytes: [u8; 32] = key
        .signing_share()
        .serialize()
        .try_into()
        .map_err(|_| anyhow!("share encoding"))?;
    Option::from(pallas::Scalar::from_repr(bytes)).context("share scalar")
}

/// The viewing keys of the wallet, held by owner, agent and server alike.
pub struct WalletView {
    pub fvk: FullViewingKey,
}

impl WalletView {
    pub fn new(fvk: FullViewingKey) -> Self {
        Self { fvk }
    }

    /// The external address at diversifier index 0: the wallet's receiving address.
    pub fn address(&self) -> Address {
        self.fvk.address_at(0u32, Scope::External)
    }

    /// The internal (change) address at index 0.
    pub fn change_address(&self) -> Address {
        self.fvk.address_at(0u32, Scope::Internal)
    }

    pub fn ivks(&self) -> [IncomingViewingKey; 2] {
        [
            self.fvk.to_ivk(Scope::External),
            self.fvk.to_ivk(Scope::Internal),
        ]
    }

    pub fn ovk(&self, scope: Scope) -> OutgoingViewingKey {
        self.fvk.to_ovk(scope)
    }
}

/// A plain Orchard account from a random spending key (the recipient, the owner's own wallet).
pub struct PlainAccount {
    pub sk: SpendingKey,
    pub fvk: FullViewingKey,
}

impl PlainAccount {
    pub fn generate() -> Self {
        loop {
            let mut bytes = [0u8; 32];
            OsRng.fill_bytes(&mut bytes);
            let sk: Option<SpendingKey> = SpendingKey::from_bytes(bytes).into();
            if let Some(sk) = sk {
                let fvk = FullViewingKey::from(&sk);
                return Self { sk, fvk };
            }
        }
    }

    pub fn address(&self) -> Address {
        self.fvk.address_at(0u32, Scope::External)
    }
}

/// The agent's FROST identifier: 1.
pub fn agent_id() -> Identifier<Frost> {
    Identifier::try_from(1u16).expect("1 is a valid identifier")
}

/// The server's FROST identifier: 2.
pub fn server_id() -> Identifier<Frost> {
    Identifier::try_from(2u16).expect("2 is a valid identifier")
}

fn unhex(what: &str, s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim()).with_context(|| format!("{what}: hex"))
}

/// A key package (a signer's secret share with the group's public facts) as hex of
/// `frost-core`'s own encoding. It holds a secret: it goes to a share file or a sealed message
/// only.
pub fn key_package_to_hex(key: &KeyPackage<Frost>) -> Result<String> {
    Ok(hex::encode(
        key.serialize().map_err(|e| anyhow!("key package: {e}"))?,
    ))
}

pub fn key_package_from_hex(s: &str) -> Result<KeyPackage<Frost>> {
    KeyPackage::deserialize(&unhex("key package", s)?).map_err(|e| anyhow!("key package: {e}"))
}

/// The public key package (group key and verifying shares) as hex.
pub fn public_package_to_hex(public: &PublicKeyPackage<Frost>) -> Result<String> {
    Ok(hex::encode(
        public
            .serialize()
            .map_err(|e| anyhow!("public key package: {e}"))?,
    ))
}

pub fn public_package_from_hex(s: &str) -> Result<PublicKeyPackage<Frost>> {
    PublicKeyPackage::deserialize(&unhex("public key package", s)?)
        .map_err(|e| anyhow!("public key package: {e}"))
}

/// Round-1 commitments as hex.
pub fn commitments_to_hex(c: &SigningCommitments<Frost>) -> Result<String> {
    Ok(hex::encode(
        c.serialize().map_err(|e| anyhow!("commitments: {e}"))?,
    ))
}

pub fn commitments_from_hex(s: &str) -> Result<SigningCommitments<Frost>> {
    SigningCommitments::deserialize(&unhex("commitments", s)?)
        .map_err(|e| anyhow!("commitments: {e}"))
}

/// A round-2 signature share as hex.
pub fn signature_share_to_hex(share: &SignatureShare<Frost>) -> String {
    hex::encode(share.serialize())
}

pub fn signature_share_from_hex(s: &str) -> Result<SignatureShare<Frost>> {
    SignatureShare::deserialize(&unhex("signature share", s)?)
        .map_err(|e| anyhow!("signature share: {e}"))
}

/// Collects the signature shares of a round into the map `aggregate` takes.
pub fn shares_map<T>(
    items: Vec<(frost_core::Identifier<Frost>, T)>,
) -> Result<BTreeMap<frost_core::Identifier<Frost>, T>> {
    let mut m = BTreeMap::new();
    for (id, t) in items {
        if m.insert(id, t).is_some() {
            bail!("duplicate identifier");
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_group_key_is_ak_with_even_y() {
        let owner = OwnerKey::generate();
        assert_eq!(owner.ak_bytes()[31] >> 7, 0);
        let split = owner.split().unwrap();
        assert_eq!(
            split.public.verifying_key().serialize().unwrap(),
            owner.ak_bytes()
        );
        assert_ne!(split.agent.identifier(), split.server.identifier());
        assert_eq!(*split.agent.identifier(), agent_id());
        assert_eq!(*split.server.identifier(), server_id());
    }

    #[test]
    fn the_owner_key_follows_from_the_root_key_and_the_wallet() {
        let root = KeyPair::from_secret_bytes([5; 32]).unwrap();
        let agent = KeyPair::from_secret_bytes([6; 32]).unwrap().public();
        let server = KeyPair::from_secret_bytes([7; 32]).unwrap().public();
        let a = OwnerKey::derive(&root, "net", &agent, &server, 0);
        let b = OwnerKey::derive(&root, "net", &agent, &server, 0);
        assert_eq!(a.fvk().to_bytes(), b.fvk().to_bytes());
        assert_eq!(a.ask, b.ask);
        assert_eq!(a.ak_bytes()[31] >> 7, 0);
        for other in [
            OwnerKey::derive(&root, "net", &agent, &server, 1),
            OwnerKey::derive(&root, "other", &agent, &server, 0),
            OwnerKey::derive(&root, "net", &server, &agent, 0),
            OwnerKey::derive(
                &KeyPair::from_secret_bytes([8; 32]).unwrap(),
                "net",
                &agent,
                &server,
                0,
            ),
        ] {
            assert_ne!(a.fvk().to_bytes(), other.fvk().to_bytes());
            assert_ne!(a.ak_bytes(), other.ak_bytes());
        }
    }

    /// Key packages written before the move to the Zcash Foundation's ciphersuite (by this
    /// repository's own FROST(Pallas, BLAKE2b-512) code at commit 42b5d8a, for the owner key
    /// derived below): the share format is unchanged (same ciphersuite id, same encodings), so
    /// stored shares and sealed activations load, re-encode to the same bytes and still sign.
    mod stored_before_zf {
        pub const AK: &str = "7bb47f1208c24184aca46bd1f671be532d4f6f4b4ba7bc79c2a0961d8ab02803";
        pub const AGENT: &str = "00ffbdabd201000000000000000000000000000000000000000000000000000000000000009e38079584a35b10f6171fe5a53a5db64f9e776d7b68361418e023a17a88ab31a2ad411ccdd9f689bb330f2abd18f5ae963d42d7a2d941c33d40840e4a57f7187bb47f1208c24184aca46bd1f671be532d4f6f4b4ba7bc79c2a0961d8ab0280302";
        pub const SERVER: &str = "00ffbdabd2020000000000000000000000000000000000000000000000000000000000000029aaf5133dd8cd517bc34ceaa7cb20b4357a4d68e4d3bf914649838244a94c2cf98140194325fe62964c6c391369e5ca1c189e0bbadd80e7d4ccdab543bdb9277bb47f1208c24184aca46bd1f671be532d4f6f4b4ba7bc79c2a0961d8ab0280302";
        pub const PUBLIC: &str = "00ffbdabd2020100000000000000000000000000000000000000000000000000000000000000a2ad411ccdd9f689bb330f2abd18f5ae963d42d7a2d941c33d40840e4a57f7180200000000000000000000000000000000000000000000000000000000000000f98140194325fe62964c6c391369e5ca1c189e0bbadd80e7d4ccdab543bdb9277bb47f1208c24184aca46bd1f671be532d4f6f4b4ba7bc79c2a0961d8ab028030102";
        /// `alpha = scalar_from_wide([3; 64])`, sighash `[9; 32]`, signed by the old code.
        pub const RK: &str = "137beb66a6016cbd6b40ab7509ef7f7610d8c944688ae1e6c2351c12ccb7ef07";
        pub const SIG: &str = "582b4f2c3802ade1e3a627ac762b2a15b0c6a66bcc440d74c2837d84f60c473a37018d5b812cf3c4a489eaecc7f93d4dce03e8a439cca788ed89358ddf244b17";
    }

    #[test]
    fn shares_stored_before_the_zf_ciphersuite_still_load_and_sign() {
        use stored_before_zf as old;
        let root = KeyPair::from_secret_bytes([5; 32]).unwrap();
        let agent_pk = KeyPair::from_secret_bytes([6; 32]).unwrap().public();
        let server_pk = KeyPair::from_secret_bytes([7; 32]).unwrap().public();
        let owner = OwnerKey::derive(&root, "regtest", &agent_pk, &server_pk, 0);
        assert_eq!(hex::encode(owner.ak_bytes()), old::AK);

        let agent = key_package_from_hex(old::AGENT).unwrap();
        let server = key_package_from_hex(old::SERVER).unwrap();
        let public = public_package_from_hex(old::PUBLIC).unwrap();
        assert_eq!(key_package_to_hex(&agent).unwrap(), old::AGENT);
        assert_eq!(key_package_to_hex(&server).unwrap(), old::SERVER);
        assert_eq!(public_package_to_hex(&public).unwrap(), old::PUBLIC);
        assert_eq!(*agent.identifier(), agent_id());
        assert_eq!(*server.identifier(), server_id());
        assert_eq!(
            public.verifying_key().serialize().unwrap(),
            owner.ak_bytes()
        );
        // The two shares interpolate to the owner's ask: 2·s1 − s2 = ask.
        let two = pallas::Scalar::from(2u64);
        let ask = two * share_scalar(&agent).unwrap() - share_scalar(&server).unwrap();
        assert_eq!(ask, owner.ask);

        let alpha = scalar_from_wide(&[3; 64]);
        let rk = crate::sign::randomized_key(&public, &alpha).unwrap();
        assert_eq!(hex::encode(rk), old::RK);
        let sig: [u8; 64] = hex::decode(old::SIG).unwrap().try_into().unwrap();
        crate::sign::verify_spend_auth(&rk, &[9; 32], &sig).unwrap();

        let sig =
            crate::sign::sign_two_of_two(&agent, &server, &public, &alpha, &rk, &[9; 32]).unwrap();
        crate::sign::verify_spend_auth(&rk, &[9; 32], &sig).unwrap();
    }

    /// A split by the ZF ciphersuite has the shape the host and the profile check: group key
    /// `ak` (ỹ = 0, so the ciphersuite's even-Y step leaves it as is), verifying shares of the
    /// shares, and `2·VS1 − VS2 = ak`.
    #[test]
    fn a_zf_split_has_the_checked_shape() {
        for _ in 0..8 {
            let owner = OwnerKey::generate();
            let split = owner.split().unwrap();
            let vs = |k: &KeyPackage<Frost>| {
                <[u8; 32]>::try_from(k.verifying_share().serialize().unwrap()).unwrap()
            };
            for k in [&split.agent, &split.server] {
                assert_eq!(
                    (spendauth_basepoint() * share_scalar(k).unwrap()).to_bytes(),
                    vs(k)
                );
                assert_eq!(*k.min_signers(), 2);
            }
            let point = |b: [u8; 32]| Option::<pallas::Point>::from(pallas::Point::from_bytes(&b));
            let two = pallas::Scalar::from(2u64);
            let ak = point(vs(&split.agent)).unwrap() * two - point(vs(&split.server)).unwrap();
            assert_eq!(ak.to_bytes(), owner.ak_bytes());
        }
    }

    /// `frost-core` 3.0.0 serializes every FROST object of the ciphersuite and reads it
    /// back (the fact Z11.1 had to show).
    #[test]
    fn frost_objects_round_trip_through_hex() {
        let owner = OwnerKey::generate();
        let split = owner.split().unwrap();
        for key in [&split.agent, &split.server] {
            let back = key_package_from_hex(&key_package_to_hex(key).unwrap()).unwrap();
            assert_eq!(&back, key);
            assert_eq!(*back.min_signers(), 2);
        }
        let public = public_package_from_hex(&public_package_to_hex(&split.public).unwrap());
        assert_eq!(public.unwrap(), split.public);

        let (nonces, commitments) = crate::sign::round1(&split.agent);
        let back = commitments_from_hex(&commitments_to_hex(&commitments).unwrap()).unwrap();
        assert_eq!(back, commitments);
        let (server_nonces, server_commitments) = crate::sign::round1(&split.server);
        let alpha = scalar_from_wide(&[3; 64]);
        let rk = crate::sign::randomized_key(&split.public, &alpha).unwrap();
        let package = crate::sign::signing_package(
            BTreeMap::from([(agent_id(), commitments), (server_id(), server_commitments)]),
            &[9; 32],
        );
        let share =
            crate::sign::round2(&split.agent, nonces, &package, &alpha, &rk, &[9; 32]).unwrap();
        let back = signature_share_from_hex(&signature_share_to_hex(&share)).unwrap();
        assert_eq!(back, share);
        drop(server_nonces);
        assert!(key_package_from_hex("00").is_err());
        assert!(public_package_from_hex("zz").is_err());
    }
}
