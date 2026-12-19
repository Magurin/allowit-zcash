//! The server's share on its way from the owner to the server: sealed to the server's secp256k1
//! key (ECIES).
//!
//! The owner draws an ephemeral secp256k1 key, takes the ECDH secret with the server's key, and
//! encrypts the key package with ChaCha20-Poly1305 under
//! `SHA-256("allowit-zcash-share-v1" ‖ shared ‖ ephemeral ‖ server)`, with the wallet address as
//! associated data. The ephemeral key is used for one message, so the key is used once and the
//! nonce is zero. Only the holder of the server's secret key opens it, and only for the wallet
//! it was sealed for.

use allowit_zcash::{
    Error, Result,
    keys::{KeyPair, PubKey, sha256},
};
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use frost_core::keys::KeyPackage;
use secp256k1::{SecretKey, ecdh::SharedSecret};
use serde::{Deserialize, Serialize};

use crate::{
    keys::{Frost, key_package_from_hex, key_package_to_hex},
    other,
};

const DOMAIN: &[u8] = b"allowit-zcash-share-v1";

/// A share sealed to the server's key. It carries no secret in the clear.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedShare {
    /// The owner's ephemeral public key.
    pub ephemeral: PubKey,
    /// ChaCha20-Poly1305 ciphertext and tag of the key package, hex.
    pub ciphertext: String,
}

fn secret_of(key: &KeyPair) -> Result<SecretKey> {
    let bytes: [u8; 32] = hex::decode(key.secret_hex())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::InvalidKey("secret key encoding".into()))?;
    SecretKey::from_secret_bytes(bytes).map_err(|e| Error::InvalidKey(e.to_string()))
}

fn cipher(shared: &SharedSecret, ephemeral: &PubKey, server: &PubKey) -> ChaCha20Poly1305 {
    let mut m = Vec::with_capacity(DOMAIN.len() + 32 + 33 + 33);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(shared.as_secret_bytes());
    m.extend_from_slice(&ephemeral.0);
    m.extend_from_slice(&server.0);
    ChaCha20Poly1305::new(&Key::from(sha256(&m)))
}

/// Seals a share to the server's key for the wallet `wallet` (its address).
pub fn seal(server: &PubKey, wallet: &str, share: &KeyPackage<Frost>) -> Result<SealedShare> {
    let ephemeral = KeyPair::generate();
    let shared = SharedSecret::new(&server.point(), &secret_of(&ephemeral)?);
    let plain = hex::decode(key_package_to_hex(share).map_err(other)?).map_err(other)?;
    let ciphertext = cipher(&shared, &ephemeral.public(), server)
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: &plain,
                aad: wallet.as_bytes(),
            },
        )
        .map_err(|_| Error::Other("sealing the share failed".into()))?;
    Ok(SealedShare {
        ephemeral: ephemeral.public(),
        ciphertext: hex::encode(ciphertext),
    })
}

/// Opens a sealed share with the server's key. Refused for another key or another wallet.
pub fn open(server: &KeyPair, wallet: &str, sealed: &SealedShare) -> Result<KeyPackage<Frost>> {
    let refused = || Error::InvalidKey("the sealed share does not open for this wallet".into());
    let shared = SharedSecret::new(&sealed.ephemeral.point(), &secret_of(server)?);
    let ciphertext = hex::decode(&sealed.ciphertext).map_err(|_| refused())?;
    let plain = cipher(&shared, &sealed.ephemeral, &server.public())
        .decrypt(
            &Nonce::default(),
            Payload {
                msg: &ciphertext,
                aad: wallet.as_bytes(),
            },
        )
        .map_err(|_| refused())?;
    key_package_from_hex(&hex::encode(plain)).map_err(|_| refused())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::OwnerKey;

    #[test]
    fn a_share_opens_only_with_the_server_key_and_the_wallet() {
        let split = OwnerKey::generate().split().unwrap();
        let server = KeyPair::generate();
        let sealed = seal(&server.public(), "uregtest1wallet", &split.server).unwrap();
        assert_eq!(
            open(&server, "uregtest1wallet", &sealed).unwrap(),
            split.server
        );
        // The message does not show the share.
        let secret = hex::encode(split.server.signing_share().serialize());
        assert!(!sealed.ciphertext.contains(&secret));

        assert!(open(&KeyPair::generate(), "uregtest1wallet", &sealed).is_err());
        assert!(open(&server, "uregtest1other", &sealed).is_err());

        let mut bad = sealed.clone();
        let mut bytes = hex::decode(&bad.ciphertext).unwrap();
        bytes[5] ^= 1;
        bad.ciphertext = hex::encode(bytes);
        assert!(open(&server, "uregtest1wallet", &bad).is_err());

        let mut bad = sealed.clone();
        bad.ephemeral = KeyPair::generate().public();
        assert!(open(&server, "uregtest1wallet", &bad).is_err());

        // Two seals of one share differ (a fresh ephemeral key each time).
        let again = seal(&server.public(), "uregtest1wallet", &split.server).unwrap();
        assert_ne!(again, sealed);
        let json = serde_json::to_string(&sealed).unwrap();
        assert_eq!(serde_json::from_str::<SealedShare>(&json).unwrap(), sealed);
    }
}
