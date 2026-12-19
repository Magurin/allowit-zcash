//! Transparent Zcash addresses: Base58Check of a two-byte prefix and a 20-byte hash.

use serde::{Deserialize, Serialize};

use crate::{Error, Result, network::Network, script};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "hash", rename_all = "snake_case")]
pub enum TAddress {
    /// Pay to public key hash.
    P2pkh(#[serde(with = "hex20")] [u8; 20]),
    /// Pay to script hash.
    P2sh(#[serde(with = "hex20")] [u8; 20]),
}

impl TAddress {
    pub fn encode(&self, net: &Network) -> String {
        let (prefix, hash) = match self {
            TAddress::P2pkh(h) => (net.p2pkh_prefix, h),
            TAddress::P2sh(h) => (net.p2sh_prefix, h),
        };
        let mut payload = Vec::with_capacity(22);
        payload.extend_from_slice(&prefix);
        payload.extend_from_slice(hash);
        bs58::encode(payload).with_check().into_string()
    }

    /// Decodes an address and requires the prefix of `net`.
    pub fn decode(s: &str, net: &Network) -> Result<Self> {
        let payload = bs58::decode(s.trim())
            .with_check(None)
            .into_vec()
            .map_err(|e| Error::InvalidAddress(format!("{s}: {e}")))?;
        if payload.len() != 22 {
            return Err(Error::InvalidAddress(format!(
                "{s}: a transparent address carries 22 bytes"
            )));
        }
        let prefix = [payload[0], payload[1]];
        let hash: [u8; 20] = payload[2..].try_into().expect("20 bytes");
        if prefix == net.p2pkh_prefix {
            Ok(TAddress::P2pkh(hash))
        } else if prefix == net.p2sh_prefix {
            Ok(TAddress::P2sh(hash))
        } else {
            Err(Error::WrongNetwork(s.to_string()))
        }
    }

    /// The scriptPubKey that pays this address.
    pub fn script_pubkey(&self) -> Vec<u8> {
        match self {
            TAddress::P2pkh(h) => script::p2pkh_script_pubkey(h),
            TAddress::P2sh(h) => script::p2sh_script_pubkey(h),
        }
    }

    /// Reads the address that a standard scriptPubKey pays, if any.
    pub fn from_script_pubkey(spk: &[u8]) -> Option<Self> {
        if spk.len() == 25
            && spk[0] == 0x76
            && spk[1] == 0xa9
            && spk[2] == 0x14
            && spk[23] == 0x88
            && spk[24] == 0xac
        {
            return Some(TAddress::P2pkh(spk[3..23].try_into().ok()?));
        }
        if spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87 {
            return Some(TAddress::P2sh(spk[2..22].try_into().ok()?));
        }
        None
    }
}

mod hex20 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 20], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 20], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(s).map_err(serde::de::Error::custom)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 20 bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keys::KeyPair, network::REGTEST};

    #[test]
    fn regtest_prefixes() {
        let k = KeyPair::generate();
        let a = TAddress::P2pkh(k.public().hash160()).encode(&REGTEST);
        assert!(a.starts_with("tm"), "{a}");
        let p = TAddress::P2sh([9; 20]).encode(&REGTEST);
        assert!(p.starts_with("t2"), "{p}");
        assert_eq!(
            TAddress::decode(&a, &REGTEST).unwrap(),
            TAddress::P2pkh(k.public().hash160())
        );
    }

    #[test]
    fn zebra_regtest_example_miner_address_decodes_as_p2sh() {
        // The miner address of Zebra's Regtest documentation.
        let a = TAddress::decode("t27eWDgjFYJGVXmzrXeVjnb5J3uXDM9xH9v", &REGTEST).unwrap();
        assert!(matches!(a, TAddress::P2sh(_)));
    }

    #[test]
    fn script_pubkey_round_trip() {
        for a in [TAddress::P2pkh([1; 20]), TAddress::P2sh([2; 20])] {
            assert_eq!(TAddress::from_script_pubkey(&a.script_pubkey()), Some(a));
        }
        assert_eq!(TAddress::from_script_pubkey(&[0x51]), None);
    }

    #[test]
    fn bad_checksum_and_mainnet_prefix() {
        assert!(TAddress::decode("t27eWDgjFYJGVXmzrXeVjnb5J3uXDM9xH9w", &REGTEST).is_err());
        // A mainnet P2PKH prefix (t1) is another network.
        let mut payload = vec![0x1c, 0xb8];
        payload.extend_from_slice(&[0; 20]);
        let mainnet = bs58::encode(payload).with_check().into_string();
        assert!(matches!(
            TAddress::decode(&mainnet, &REGTEST),
            Err(Error::WrongNetwork(_))
        ));
    }
}
