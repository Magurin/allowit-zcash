//! Transparent Zcash addresses (P2PKH and P2SH) for the test networks.
//!
//! Regtest uses the Testnet encodings: Base58Check of a two-byte prefix followed by a 20-byte hash.

use anyhow::{Context, bail};
use ripemd::Ripemd160;
use secp256k1::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

/// Testnet / regtest P2PKH prefix ("tmвЂ¦").
pub const TESTNET_P2PKH_PREFIX: [u8; 2] = [0x1D, 0x25];
/// Testnet / regtest P2SH prefix ("t2вЂ¦").
pub const TESTNET_P2SH_PREFIX: [u8; 2] = [0x1C, 0xBA];

/// Network served by the seller. Both use the Testnet address encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Regtest,
    Testnet,
}

impl Network {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s {
            "regtest" => Ok(Network::Regtest),
            "testnet" => Ok(Network::Testnet),
            other => bail!("unsupported network {other:?}: use regtest or testnet"),
        }
    }

    /// Network name used in the 402 body, e.g. `zcash:regtest`.
    pub fn caip_like(&self) -> &'static str {
        match self {
            Network::Regtest => "zcash:regtest",
            Network::Testnet => "zcash:testnet",
        }
    }

    pub fn p2pkh_prefix(&self) -> [u8; 2] {
        TESTNET_P2PKH_PREFIX
    }
}

/// RIPEMD160(SHA256(data)).
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let rip = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&rip);
    out
}

/// Base58Check of `prefix || hash`.
pub fn encode(prefix: [u8; 2], hash: &[u8; 20]) -> String {
    let mut payload = Vec::with_capacity(22);
    payload.extend_from_slice(&prefix);
    payload.extend_from_slice(hash);
    bs58::encode(payload).with_check().into_string()
}

/// Decodes a transparent address into its prefix and 20-byte hash.
pub fn decode(addr: &str) -> anyhow::Result<([u8; 2], [u8; 20])> {
    let raw = bs58::decode(addr)
        .with_check(None)
        .into_vec()
        .context("invalid Base58Check address")?;
    if raw.len() != 22 {
        bail!("address payload has {} bytes, expected 22", raw.len());
    }
    let prefix = [raw[0], raw[1]];
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&raw[2..]);
    Ok((prefix, hash))
}

/// P2PKH address of a compressed public key.
pub fn p2pkh_address(network: Network, pubkey: &PublicKey) -> String {
    encode(network.p2pkh_prefix(), &hash160(&pubkey.serialize()))
}

/// P2PKH address of a secret key.
pub fn p2pkh_address_of_secret(network: Network, sk: &SecretKey) -> String {
    p2pkh_address(network, &PublicKey::from_secret_key(sk))
}

/// `OP_DUP OP_HASH160 <20> hash OP_EQUALVERIFY OP_CHECKSIG`.
pub fn p2pkh_script(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.extend_from_slice(&[0x76, 0xa9, 0x14]);
    s.extend_from_slice(hash);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

/// A fresh random secret key.
pub fn random_secret_key() -> SecretKey {
    loop {
        let bytes: [u8; 32] = rand::random();
        if let Ok(sk) = SecretKey::from_secret_bytes(bytes) {
            return sk;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_one() -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = 1;
        SecretKey::from_secret_bytes(b).unwrap()
    }

    #[test]
    fn generator_point_vector() {
        let sk = secret_one();
        let pk = PublicKey::from_secret_key(&sk);
        // Compressed generator point G (SEC 2).
        assert_eq!(
            hex::encode(pk.serialize()),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        // HASH160 of compressed G: the well-known hash of Bitcoin address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH.
        let h = hash160(&pk.serialize());
        assert_eq!(hex::encode(h), "751e76e8199196d454941c45d1b3a323f1433bd6");

        // Self-derived vector: Testnet/regtest P2PKH of secret key 0x00..01, computed by this code
        // and fixed here; cross-checked below by decoding back to the hash above.
        let addr = p2pkh_address(Network::Regtest, &pk);
        assert_eq!(addr, GENERATOR_TM_ADDRESS);
        assert!(addr.starts_with("tm"));

        let decoded = bs58::decode(&addr).with_check(None).into_vec().unwrap();
        assert_eq!(&decoded[..2], &TESTNET_P2PKH_PREFIX);
        assert_eq!(&decoded[2..], &h);
        assert_eq!(decode(&addr).unwrap(), (TESTNET_P2PKH_PREFIX, h));
    }

    #[test]
    fn p2sh_prefix_gives_t2() {
        let addr = encode(TESTNET_P2SH_PREFIX, &[0u8; 20]);
        assert!(addr.starts_with("t2"), "{addr}");
        let addr = encode(TESTNET_P2SH_PREFIX, &[0xffu8; 20]);
        assert!(addr.starts_with("t2"), "{addr}");
    }

    #[test]
    fn decode_rejects_bad_checksum() {
        let mut addr = GENERATOR_TM_ADDRESS.to_string();
        let last = addr.pop().unwrap();
        addr.push(if last == '1' { '2' } else { '1' });
        assert!(decode(&addr).is_err());
    }

    #[test]
    fn script_shape() {
        let s = p2pkh_script(&[7u8; 20]);
        assert_eq!(s.len(), 25);
        assert_eq!(&s[..3], &[0x76, 0xa9, 0x14]);
        assert_eq!(&s[23..], &[0x88, 0xac]);
    }

    /// Self-derived, see `generator_point_vector`. Also reproduced with a separate 10-line Python Base58Check
    /// encoder over `1d25 || 751e76…3bd6` on 2026-12-17.
    const GENERATOR_TM_ADDRESS: &str = "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs";
}
