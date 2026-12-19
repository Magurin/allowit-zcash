//! The public profile of a Native wallet.
//!
//! The wallet is the P2SH address of its redeem script. Anyone who knows the agent's and the
//! server's keys and the owner's key for the wallet derives the same address; no transaction
//! creates it. The profile carries no secret.

use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    address::TAddress,
    keys::{KeyPair, PubKey, hash160},
    network::{self, Network},
    script::{parse_wallet_redeem_script, wallet_redeem_script},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletProfile {
    /// CAIP-2 id of the network.
    pub network: String,
    /// The owner's root public key: identifies the owner across wallets.
    pub owner: PubKey,
    /// The owner's key for this wallet: the key of the owner branch.
    pub owner_wallet_key: PubKey,
    pub agent: PubKey,
    pub server: PubKey,
    /// Index of this wallet among the owner's wallets for the same agent and server.
    pub index: u32,
    /// The redeem script, hex.
    pub redeem_script: String,
    /// The P2SH address of the wallet.
    pub address: String,
}

impl WalletProfile {
    /// Builds the profile on the owner's side, deriving the owner's key for the wallet.
    pub fn for_owner(
        net: &Network,
        owner_root: &KeyPair,
        agent: PubKey,
        server: PubKey,
        index: u32,
    ) -> Result<(Self, KeyPair)> {
        let owner_wallet = owner_root.derive_wallet_key(net.id, &agent, &server, index);
        let profile = Self::from_keys(
            net,
            owner_root.public(),
            owner_wallet.public(),
            agent,
            server,
            index,
        )?;
        Ok((profile, owner_wallet))
    }

    pub fn from_keys(
        net: &Network,
        owner: PubKey,
        owner_wallet_key: PubKey,
        agent: PubKey,
        server: PubKey,
        index: u32,
    ) -> Result<Self> {
        if agent == server || agent == owner_wallet_key || server == owner_wallet_key {
            return Err(Error::InvalidKey(
                "the owner's, the agent's and the server's keys must all differ".into(),
            ));
        }
        let redeem = wallet_redeem_script(&agent, &server, &owner_wallet_key);
        let address = TAddress::P2sh(hash160(&redeem)).encode(net);
        Ok(Self {
            network: net.id.to_string(),
            owner,
            owner_wallet_key,
            agent,
            server,
            index,
            redeem_script: hex::encode(&redeem),
            address,
        })
    }

    /// Checks that every field follows from the keys. Run on every profile read from outside.
    pub fn verify(&self) -> Result<&'static Network> {
        let net = network::by_id(&self.network)
            .ok_or_else(|| Error::WrongNetwork(self.network.clone()))?;
        let expected = Self::from_keys(
            net,
            self.owner,
            self.owner_wallet_key,
            self.agent,
            self.server,
            self.index,
        )?;
        if &expected != self {
            return Err(Error::InvalidAddress(
                "the profile's script or address does not follow from its keys".into(),
            ));
        }
        let redeem = self.redeem();
        if parse_wallet_redeem_script(&redeem)
            != Some((self.agent, self.server, self.owner_wallet_key))
        {
            return Err(Error::InvalidAddress("redeem script form".into()));
        }
        Ok(net)
    }

    pub fn redeem(&self) -> Vec<u8> {
        hex::decode(&self.redeem_script).expect("profile holds valid hex")
    }

    pub fn taddress(&self) -> TAddress {
        TAddress::P2sh(hash160(&self.redeem()))
    }

    pub fn script_pubkey(&self) -> Vec<u8> {
        self.taddress().script_pubkey()
    }

    pub fn network(&self) -> Result<&'static Network> {
        network::by_id(&self.network).ok_or_else(|| Error::WrongNetwork(self.network.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::REGTEST;

    #[test]
    fn profile_verifies_and_tampering_fails() {
        let owner = KeyPair::generate();
        let (p, owner_wallet) = WalletProfile::for_owner(
            &REGTEST,
            &owner,
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
        )
        .unwrap();
        assert_eq!(p.owner_wallet_key, owner_wallet.public());
        assert!(p.address.starts_with("t2"));
        p.verify().unwrap();
        let mut bad = p.clone();
        bad.address = TAddress::P2sh([0; 20]).encode(&REGTEST);
        assert!(bad.verify().is_err());
        let mut swapped = p.clone();
        std::mem::swap(&mut swapped.agent, &mut swapped.server);
        assert!(swapped.verify().is_err());
    }

    #[test]
    fn equal_keys_are_refused() {
        let k = KeyPair::generate().public();
        assert!(
            WalletProfile::from_keys(&REGTEST, k, KeyPair::generate().public(), k, k, 0).is_err()
        );
    }
}
