//! secp256k1 keys of the owner, the agent and the server.
//!
//! The agent and the server each hold one key. The owner holds one root key; the owner's key for a
//! wallet is derived from it, so each wallet of the same agent and server has its own address.

use hmac::{Hmac, Mac};
use ripemd::Ripemd160;
use secp256k1::{Message, PublicKey, SecretKey, ecdsa::Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::{Error, Result};

/// A compressed secp256k1 public key, hex-encoded in JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PubKey(pub [u8; 33]);

impl PubKey {
    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|e| Error::InvalidKey(e.to_string()))?;
        Self::from_slice(&bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let pk = PublicKey::from_slice(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        Ok(Self(pk.serialize()))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn point(&self) -> PublicKey {
        PublicKey::from_slice(&self.0).expect("validated on construction")
    }

    /// HASH160 of the compressed key: RIPEMD-160 of SHA-256.
    pub fn hash160(&self) -> [u8; 20] {
        hash160(&self.0)
    }

    /// Verifies an ECDSA signature over a 32-byte digest.
    pub fn verify(&self, digest: &[u8; 32], sig: &Signature) -> bool {
        secp256k1::ecdsa::verify(sig, Message::from_digest(*digest), &self.point()).is_ok()
    }
}

impl Serialize for PubKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for PubKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        PubKey::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// A secret key. It never appears in `Debug` output.
#[derive(Clone)]
pub struct KeyPair {
    secret: SecretKey,
    public: PubKey,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyPair({})", self.public.to_hex())
    }
}

impl KeyPair {
    /// A new random key.
    pub fn generate() -> Self {
        loop {
            let bytes: [u8; 32] = rand::random();
            if let Ok(k) = Self::from_secret_bytes(bytes) {
                return k;
            }
        }
    }

    pub fn from_secret_bytes(bytes: [u8; 32]) -> Result<Self> {
        let secret =
            SecretKey::from_secret_bytes(bytes).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let public = PubKey(PublicKey::from_secret_key(&secret).serialize());
        Ok(Self { secret, public })
    }

    pub fn from_secret_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s.trim()).map_err(|e| Error::InvalidKey(e.to_string()))?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::InvalidKey("a secret key has 32 bytes".into()))?;
        Self::from_secret_bytes(bytes)
    }

    pub fn secret_hex(&self) -> String {
        hex::encode(self.secret.to_secret_bytes())
    }

    pub fn public(&self) -> PubKey {
        self.public
    }

    /// Signs a 32-byte digest. The signature is low-S, as the network's policy requires.
    pub fn sign(&self, digest: &[u8; 32]) -> Signature {
        let mut sig = secp256k1::ecdsa::sign(Message::from_digest(*digest), &self.secret);
        sig.normalize_s();
        sig
    }

    /// Derives the owner's key for one wallet: HMAC-SHA512 keyed by the owner's root secret over
    /// the wallet's identity, reduced to a valid secret key. Anyone without the root secret cannot
    /// derive it; the owner can always derive it again.
    pub fn derive_wallet_key(
        &self,
        network_id: &str,
        agent: &PubKey,
        server: &PubKey,
        index: u32,
    ) -> KeyPair {
        let mut counter: u32 = 0;
        loop {
            let mut mac = Hmac::<Sha512>::new_from_slice(&self.secret.to_secret_bytes())
                .expect("HMAC takes any key length");
            mac.update(b"allowit-zcash-owner-wallet-key-v1");
            mac.update(network_id.as_bytes());
            mac.update(&agent.0);
            mac.update(&server.0);
            mac.update(&index.to_be_bytes());
            mac.update(&counter.to_be_bytes());
            let out = mac.finalize().into_bytes();
            let bytes: [u8; 32] = out[..32].try_into().expect("64 bytes");
            if let Ok(k) = KeyPair::from_secret_bytes(bytes) {
                return k;
            }
            counter += 1;
        }
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(data)).into()
}

/// Encodes a signature as DER hex.
pub fn sig_to_hex(sig: &Signature) -> String {
    hex::encode(sig.serialize_der())
}

/// Decodes a DER hex signature and requires low S.
pub fn sig_from_hex(s: &str) -> Result<Signature> {
    let bytes = hex::decode(s).map_err(|e| Error::BadSignature(e.to_string()))?;
    let sig = Signature::from_der(&bytes).map_err(|e| Error::BadSignature(e.to_string()))?;
    let mut normalized = sig;
    normalized.normalize_s();
    if normalized != sig {
        return Err(Error::BadSignature("signature is not low-S".into()));
    }
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let k = KeyPair::generate();
        let digest = sha256(b"x");
        let sig = k.sign(&digest);
        assert!(k.public().verify(&digest, &sig));
        assert!(!k.public().verify(&sha256(b"y"), &sig));
        let back = sig_from_hex(&sig_to_hex(&sig)).unwrap();
        assert_eq!(back, sig);
    }

    #[test]
    fn wallet_key_is_deterministic_and_distinct_per_index() {
        let owner = KeyPair::generate();
        let a = KeyPair::generate().public();
        let s = KeyPair::generate().public();
        let k0 = owner.derive_wallet_key("n", &a, &s, 0);
        let k0b = owner.derive_wallet_key("n", &a, &s, 0);
        let k1 = owner.derive_wallet_key("n", &a, &s, 1);
        assert_eq!(k0.public(), k0b.public());
        assert_ne!(k0.public(), k1.public());
    }

    #[test]
    fn generator_point_hash160() {
        // Secret key 1: the public key is the generator point G (well known).
        let k = KeyPair::from_secret_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        assert_eq!(
            k.public().to_hex(),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        // HASH160(G compressed) is the well-known Bitcoin vector 751e76e8...
        assert_eq!(
            hex::encode(k.public().hash160()),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
    }
}
