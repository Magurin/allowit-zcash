//! The public profile of a Custody Z wallet, and the profile of either custody.
//!
//! A Custody Z wallet is an Orchard account whose spend authorizing key is split 2-of-2 between
//! the agent (FROST identifier 1) and the server (identifier 2). Its id is the Orchard-only
//! unified address of the full viewing key's external address at index 0. The profile carries
//! no secret, but the full viewing key in it shows the whole wallet to whoever holds it.
//!
//! [`Profile`] is serde-untagged: a Custody T record keeps the bytes it had before Custody Z.

use std::path::{Path, PathBuf};

use allowit_zcash::{
    Error, Result,
    keys::{KeyPair, PubKey},
    network::{self, Network},
    wallet::WalletProfile,
};
use frost_core::keys::{KeyPackage, PublicKeyPackage};
use group::GroupEncoding;
use orchard::{
    Address,
    keys::{FullViewingKey, Scope},
};
use pasta_curves::pallas;
use serde::{Deserialize, Serialize};
use zcash_address::unified::{self, Container, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

use crate::{
    frost_pallas::spendauth_basepoint,
    keys::{
        Frost, OwnerKey, Split, WalletView, agent_id, key_package_from_hex, key_package_to_hex,
        public_package_from_hex, public_package_to_hex, server_id, share_scalar,
    },
    other,
};

/// The custody of a wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Custody {
    /// A transparent P2SH wallet: agent and server 2-of-2, or the owner alone.
    T,
    /// An Orchard wallet with a FROST 2-of-2 spend authorizing key.
    Z,
}

/// The marker of a Custody Z profile: serializes as `"z"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustodyZ {
    #[default]
    #[serde(rename = "z")]
    Z,
}

/// The two signers of a Custody Z wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    Agent,
    Server,
}

impl Signer {
    pub fn identifier(self) -> frost_core::Identifier<Frost> {
        match self {
            Signer::Agent => agent_id(),
            Signer::Server => server_id(),
        }
    }
}

/// The public profile of a Custody Z wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZProfile {
    pub custody: CustodyZ,
    /// CAIP-2 id of the network.
    pub network: String,
    /// The owner's root public key (secp256k1): approvals, answers, sign-in.
    pub owner: PubKey,
    /// The agent's key (secp256k1): request proofs.
    pub agent: PubKey,
    /// The server's key (secp256k1): the host's identity; the server's share is sealed to it.
    pub server: PubKey,
    /// Index of this wallet among the owner's wallets for the same agent and server.
    pub index: u32,
    /// The full viewing key, hex of 96 bytes: `ak ‖ nk ‖ rivk`.
    pub fvk: String,
    /// The FROST public key package, hex: group key = `ak`, verifying shares of identifiers 1
    /// (agent) and 2 (server).
    pub frost_public: String,
    /// Chain tip height when the wallet was created: no note of the wallet is older.
    pub birthday: u32,
    /// The Orchard-only unified address of the wallet: its id.
    pub address: String,
}

/// The profile of a wallet of either custody.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Profile {
    T(WalletProfile),
    Z(ZProfile),
}

impl Profile {
    pub fn custody(&self) -> Custody {
        match self {
            Profile::T(_) => Custody::T,
            Profile::Z(_) => Custody::Z,
        }
    }

    /// The wallet's id: the P2SH address or the unified address.
    pub fn address(&self) -> &str {
        match self {
            Profile::T(p) => &p.address,
            Profile::Z(p) => &p.address,
        }
    }

    pub fn network_id(&self) -> &str {
        match self {
            Profile::T(p) => &p.network,
            Profile::Z(p) => &p.network,
        }
    }

    pub fn owner(&self) -> PubKey {
        match self {
            Profile::T(p) => p.owner,
            Profile::Z(p) => p.owner,
        }
    }

    pub fn agent(&self) -> PubKey {
        match self {
            Profile::T(p) => p.agent,
            Profile::Z(p) => p.agent,
        }
    }

    pub fn server(&self) -> PubKey {
        match self {
            Profile::T(p) => p.server,
            Profile::Z(p) => p.server,
        }
    }

    pub fn index(&self) -> u32 {
        match self {
            Profile::T(p) => p.index,
            Profile::Z(p) => p.index,
        }
    }

    /// Checks that every field follows from the keys. Run on every profile read from outside.
    pub fn verify(&self) -> Result<&'static Network> {
        match self {
            Profile::T(p) => p.verify(),
            Profile::Z(p) => p.verify(),
        }
    }

    pub fn as_t(&self) -> Option<&WalletProfile> {
        match self {
            Profile::T(p) => Some(p),
            Profile::Z(_) => None,
        }
    }

    pub fn as_z(&self) -> Option<&ZProfile> {
        match self {
            Profile::T(_) => None,
            Profile::Z(p) => Some(p),
        }
    }
}

impl From<WalletProfile> for Profile {
    fn from(p: WalletProfile) -> Self {
        Profile::T(p)
    }
}

impl From<ZProfile> for Profile {
    fn from(p: ZProfile) -> Self {
        Profile::Z(p)
    }
}

/// Why Custody Z is not served on the public testnet.
pub const TESTNET_REFUSAL: &str = "Custody Z is not served on Zcash Testnet: from NU6.3 the Orchard \
pool is exit-only (orchard 0.17 `BundleVersion::orchard_v3` mandates the cross-address restriction: \
every Orchard action pays the address it spends from, so no new note can reach a wallet; new value \
goes to the Ironwood pool), and this model builds Orchard only. Use a Custody T wallet there.";

/// The Zcash network type of a rail network. The model serves Custody Z on Regtest only; on
/// the testnet it refuses with `custody_not_served` ([`TESTNET_REFUSAL`]).
pub fn network_type(net: &Network) -> Result<NetworkType> {
    if net.id == network::REGTEST.id {
        Ok(NetworkType::Regtest)
    } else if net.id == network::TESTNET.id {
        Err(Error::NotServed(TESTNET_REFUSAL.into()))
    } else {
        Err(Error::WrongNetwork(net.id.to_string()))
    }
}

/// Encodes an Orchard address as an Orchard-only unified address (ZIP 316 Revision 0:
/// `uregtest1…` on Regtest).
pub fn encode_orchard_ua(net: &Network, address: &Address) -> Result<String> {
    let ua = unified::Address::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Receiver::Orchard(
            address.to_raw_address_bytes(),
        ))],
    )
    .map_err(|e| Error::InvalidAddress(e.to_string()))?;
    Ok(ua.encode(&network_type(net)?))
}

/// Decodes an Orchard-only unified address of `net`. An address with any other receiver is
/// refused: the wallet's id names one Orchard address and nothing else.
pub fn decode_orchard_ua(net: &Network, s: &str) -> Result<Address> {
    let s = s.trim();
    let (network, revision, ua) =
        unified::Address::decode(s).map_err(|e| Error::InvalidAddress(format!("{s}: {e}")))?;
    if network != network_type(net)? {
        return Err(Error::WrongNetwork(s.to_string()));
    }
    if revision != Revision::R0 {
        return Err(Error::InvalidAddress(format!(
            "{s}: not a Revision 0 unified address"
        )));
    }
    match ua.items_as_parsed() {
        [Uitem::Data(Receiver::Orchard(raw))] => Option::from(Address::from_raw_address_bytes(raw))
            .ok_or_else(|| Error::InvalidAddress(format!("{s}: not an Orchard address"))),
        _ => Err(Error::InvalidAddress(format!(
            "{s}: not an Orchard-only unified address"
        ))),
    }
}

/// The canonical form of a destination, as the policy's lists compare it: a unified address is
/// decoded and encoded again (no surrounding space, lower case; an Orchard-only address in
/// Revision 0, whatever revision named it), so that an equivalent encoding of a listed address
/// names the same string. Any other string (a transparent address, whose Base58Check encoding is
/// already unique) is returned unchanged.
pub fn canonical_destination(s: &str) -> String {
    let Ok((network, _, ua)) = unified::Address::decode(s.trim()) else {
        return s.to_string();
    };
    match ua.items_as_parsed() {
        [Uitem::Data(Receiver::Orchard(raw))] => unified::Address::try_from_items(
            Revision::R0,
            vec![Uitem::Data(Receiver::Orchard(*raw))],
        )
        .map(|a| a.encode(&network))
        .unwrap_or_else(|_| ua.encode(&network)),
        _ => ua.encode(&network),
    }
}

impl ZProfile {
    /// Builds the profile on the owner's side: derives the whole Orchard key from the root key,
    /// deals the 2-of-2 split (random, once) and returns the owner's key and both shares. The
    /// caller hands the agent's share to the agent's keystore and seals the server's share to
    /// the server key; the owner keeps neither.
    pub fn for_owner(
        net: &Network,
        owner_root: &KeyPair,
        agent: PubKey,
        server: PubKey,
        index: u32,
        birthday: u32,
    ) -> Result<(Self, OwnerKey, Split)> {
        network_type(net)?;
        let key = OwnerKey::derive(owner_root, net.id, &agent, &server, index);
        let split = key.split().map_err(other)?;
        let profile = Self::from_parts(
            net,
            owner_root.public(),
            agent,
            server,
            index,
            key.fvk(),
            &split.public,
            birthday,
        )?;
        Ok((profile, key, split))
    }

    /// The owner's whole key of this wallet, derived again from the root key. Refused unless it
    /// gives the profile's full viewing key.
    pub fn owner_key(&self, owner_root: &KeyPair) -> Result<OwnerKey> {
        let net = self.network()?;
        let key = OwnerKey::derive(owner_root, net.id, &self.agent, &self.server, self.index);
        if hex::encode(key.fvk().to_bytes()) != self.fvk {
            return Err(Error::InvalidKey(
                "this root key is not the owner's key of the wallet".into(),
            ));
        }
        Ok(key)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        net: &Network,
        owner: PubKey,
        agent: PubKey,
        server: PubKey,
        index: u32,
        fvk: &FullViewingKey,
        public: &PublicKeyPackage<Frost>,
        birthday: u32,
    ) -> Result<Self> {
        if agent == server || agent == owner || server == owner {
            return Err(Error::InvalidKey(
                "the owner's, the agent's and the server's keys must all differ".into(),
            ));
        }
        let fvk_bytes = fvk.to_bytes();
        let group = public
            .verifying_key()
            .serialize()
            .map_err(|e| Error::InvalidKey(format!("group key: {e}")))?;
        if group[..] != fvk_bytes[..32] {
            return Err(Error::InvalidKey(
                "the FROST group key is not the viewing key's ak".into(),
            ));
        }
        let shares = public.verifying_shares();
        if shares.len() != 2
            || !shares.contains_key(&agent_id())
            || !shares.contains_key(&server_id())
        {
            return Err(Error::InvalidKey(
                "the FROST public package must hold the verifying shares of identifiers 1 and 2"
                    .into(),
            ));
        }
        if public.min_signers().is_some_and(|m| m != 2) {
            return Err(Error::InvalidKey("the split is not 2-of-2".into()));
        }
        // The verifying shares must be shares of `ak`: Lagrange interpolation at zero over the
        // identifiers 1 and 2 has the coefficients 2 and −1, so 2·VS1 − VS2 is the group key.
        // Without it a profile could pair the right `ak` with verifying shares of another key,
        // and a share checked against them would not sign for this wallet.
        let point = |what: &str, bytes: Vec<u8>| -> Result<pallas::Point> {
            let b: [u8; 32] = bytes
                .try_into()
                .map_err(|_| Error::InvalidKey(format!("{what}: not 32 bytes")))?;
            Option::from(pallas::Point::from_bytes(&b))
                .ok_or_else(|| Error::InvalidKey(format!("{what}: not a point")))
        };
        let share_point = |id, what: &str| {
            point(
                what,
                shares[&id]
                    .serialize()
                    .map_err(|e| Error::InvalidKey(format!("{what}: {e}")))?,
            )
        };
        let vs1 = share_point(agent_id(), "the agent's verifying share")?;
        let vs2 = share_point(server_id(), "the server's verifying share")?;
        if vs1 + vs1 - vs2 != point("the group key", group.clone())? {
            return Err(Error::InvalidKey(
                "the verifying shares do not interpolate to the group key ak".into(),
            ));
        }
        Ok(Self {
            custody: CustodyZ::Z,
            network: net.id.to_string(),
            owner,
            agent,
            server,
            index,
            fvk: hex::encode(fvk_bytes),
            frost_public: public_package_to_hex(public).map_err(other)?,
            birthday,
            address: encode_orchard_ua(net, &fvk.address_at(0u32, Scope::External))?,
        })
    }

    /// Checks that every field follows from the keys: the viewing key parses, the group key is
    /// its `ak`, identifiers 1 and 2 are present, the address follows from the viewing key and
    /// the three secp256k1 keys differ. Run on every profile read from outside.
    pub fn verify(&self) -> Result<&'static Network> {
        let net = self.network()?;
        if self.network != net.id {
            return Err(Error::WrongNetwork(self.network.clone()));
        }
        let expected = Self::from_parts(
            net,
            self.owner,
            self.agent,
            self.server,
            self.index,
            &self.fvk()?,
            &self.public_package()?,
            self.birthday,
        )?;
        if &expected != self {
            return Err(Error::InvalidAddress(
                "the profile's address or keys do not follow from its viewing key".into(),
            ));
        }
        Ok(net)
    }

    pub fn network(&self) -> Result<&'static Network> {
        network::by_id(&self.network).ok_or_else(|| Error::WrongNetwork(self.network.clone()))
    }

    pub fn fvk(&self) -> Result<FullViewingKey> {
        let bytes: [u8; 96] = hex::decode(&self.fvk)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::InvalidKey("the viewing key is not 96 bytes of hex".into()))?;
        FullViewingKey::from_bytes(&bytes)
            .ok_or_else(|| Error::InvalidKey("the viewing key is not valid".into()))
    }

    pub fn view(&self) -> Result<WalletView> {
        Ok(WalletView::new(self.fvk()?))
    }

    pub fn public_package(&self) -> Result<PublicKeyPackage<Frost>> {
        public_package_from_hex(&self.frost_public).map_err(|e| Error::InvalidKey(e.to_string()))
    }

    /// The wallet's receiving address.
    pub fn orchard_address(&self) -> Result<Address> {
        Ok(self.view()?.address())
    }

    /// Checks a signer's share against the profile: its identifier, the group key, its verifying
    /// share (as listed in the public package and as `[share] G`) and `min_signers == 2`.
    pub fn check_share(&self, who: Signer, key: &KeyPackage<Frost>) -> Result<()> {
        let bad = |m: &str| Error::InvalidKey(format!("the share is not this wallet's: {m}"));
        let public = self.public_package()?;
        let id = who.identifier();
        if *key.identifier() != id {
            return Err(bad("wrong identifier"));
        }
        if key.verifying_key() != public.verifying_key() {
            return Err(bad("wrong group key"));
        }
        if public.verifying_shares().get(&id) != Some(key.verifying_share()) {
            return Err(bad("wrong verifying share"));
        }
        if *key.min_signers() != 2 {
            return Err(bad("the split is not 2-of-2"));
        }
        let point = spendauth_basepoint() * share_scalar(key).map_err(other)?;
        let listed = key
            .verifying_share()
            .serialize()
            .map_err(|e| bad(&e.to_string()))?;
        if point.to_bytes()[..] != listed[..] {
            return Err(bad("the secret does not give the verifying share"));
        }
        Ok(())
    }
}

/// Where a signer keeps its share of a wallet: `<dir>/shares/<address>.share`.
pub fn share_path(dir: &Path, address: &str) -> PathBuf {
    dir.join("shares").join(format!("{address}.share"))
}

/// Writes a share file (hex of the key package), replacing one that is there (the host, whose
/// activation refuses a wallet it already serves). The directory is a keystore or the host's data
/// directory: test keys only, never under version control (`*.share` is git-ignored).
///
/// On Unix the file is created with mode 0600 (owner read and write only). On Windows it takes
/// the directory's inherited ACL: the model does not set one, so the data directory must sit
/// where only its user can read it.
pub fn save_share(dir: &Path, address: &str, key: &KeyPackage<Frost>) -> Result<PathBuf> {
    let path = share_path(dir, address);
    let io = |e: std::io::Error| Error::Other(format!("{}: {e}", path.display()));
    std::fs::create_dir_all(path.parent().expect("a share path has a parent")).map_err(io)?;
    let tmp = path.with_extension("share.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_private(&tmp, key_package_to_hex(key).map_err(other)?.as_bytes()).map_err(io)?;
    std::fs::rename(&tmp, &path).map_err(io)?;
    Ok(path)
}

/// Writes a share file that must not exist yet: the agent's key store never replaces a share
/// it holds, since a second split of the same wallet would not match the host's share. Same
/// permissions as [`save_share`].
pub fn save_new_share(dir: &Path, address: &str, key: &KeyPackage<Frost>) -> Result<PathBuf> {
    let path = share_path(dir, address);
    let io = |e: std::io::Error| Error::Other(format!("{}: {e}", path.display()));
    std::fs::create_dir_all(path.parent().expect("a share path has a parent")).map_err(io)?;
    write_private(&path, key_package_to_hex(key).map_err(other)?.as_bytes()).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::InvalidKey(format!(
                "{} exists: a share is never replaced",
                path.display()
            ))
        } else {
            io(e)
        }
    })?;
    Ok(path)
}

/// Creates `path` (it must not exist) readable and writable by its owner only where the
/// operating system allows it, and writes `bytes`.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Reads a share file.
pub fn load_share(dir: &Path, address: &str) -> Result<KeyPackage<Frost>> {
    let path = share_path(dir, address);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    key_package_from_hex(&text).map_err(|e| Error::InvalidKey(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_zcash::network::REGTEST;

    fn sample() -> (ZProfile, OwnerKey, Split, KeyPair) {
        let owner = KeyPair::generate();
        let (p, key, split) = ZProfile::for_owner(
            &REGTEST,
            &owner,
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
            120,
        )
        .unwrap();
        (p, key, split, owner)
    }

    /// Orchard is exit-only on the testnet after NU6.3: no Custody Z wallet is made there, and
    /// a testnet profile or address is refused with `custody_not_served`.
    #[test]
    fn the_testnet_is_refused_with_custody_not_served() {
        use allowit_zcash::network::TESTNET;
        let owner = KeyPair::generate();
        let k = || KeyPair::generate().public();
        let Err(e) = ZProfile::for_owner(&TESTNET, &owner, k(), k(), 0, 1) else {
            panic!("a Custody Z wallet was made on the testnet");
        };
        assert_eq!(e.code(), "custody_not_served");
        assert!(e.to_string().contains("exit-only"), "{e}");
        assert_eq!(
            network_type(&TESTNET).unwrap_err().code(),
            "custody_not_served"
        );
        let (p, ..) = sample();
        assert_eq!(
            decode_orchard_ua(&TESTNET, &p.address).unwrap_err().code(),
            "custody_not_served"
        );
        let mut moved = p.clone();
        moved.network = TESTNET.id.into();
        assert_eq!(moved.verify().unwrap_err().code(), "custody_not_served");
    }

    #[test]
    fn profile_verifies_and_round_trips() {
        let (p, key, split, owner) = sample();
        assert_eq!(p.verify().unwrap().id, REGTEST.id);
        assert!(p.address.starts_with("uregtest1"), "{}", p.address);
        assert_eq!(p.fvk().unwrap(), *key.fvk());
        assert_eq!(p.public_package().unwrap(), split.public);
        assert_eq!(p.owner_key(&owner).unwrap().ak_bytes(), key.ak_bytes());
        assert!(p.owner_key(&KeyPair::generate()).is_err());

        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json["custody"], "z");
        let back: ZProfile = serde_json::from_value(json).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn the_address_is_an_orchard_only_unified_address() {
        let (p, key, _, _) = sample();
        let addr = decode_orchard_ua(&REGTEST, &p.address).unwrap();
        assert_eq!(addr, key.fvk().address_at(0u32, Scope::External));
        assert_eq!(encode_orchard_ua(&REGTEST, &addr).unwrap(), p.address);
        // A transparent address, a damaged string and a unified address with a second receiver
        // are refused.
        assert!(decode_orchard_ua(&REGTEST, "tmEUfekwCArJoFTMEL2kFwQyrsDMCNX5ZFf").is_err());
        let mut damaged = p.address.clone();
        damaged.pop();
        damaged.push(if p.address.ends_with('q') { 'p' } else { 'q' });
        assert!(decode_orchard_ua(&REGTEST, &damaged).is_err());
        let two = unified::Address::try_from_items(
            Revision::R0,
            vec![
                Uitem::Data(Receiver::Orchard(addr.to_raw_address_bytes())),
                Uitem::Data(Receiver::P2pkh([7; 20])),
            ],
        )
        .unwrap()
        .encode(&NetworkType::Regtest);
        assert!(decode_orchard_ua(&REGTEST, &two).is_err());
        let main = unified::Address::try_from_items(
            Revision::R0,
            vec![Uitem::Data(Receiver::Orchard(addr.to_raw_address_bytes()))],
        )
        .unwrap()
        .encode(&NetworkType::Main);
        assert!(decode_orchard_ua(&REGTEST, &main).is_err());
    }

    #[test]
    fn an_equivalent_encoding_of_a_unified_address_has_one_canonical_form() {
        let (p, _, _, _) = sample();
        assert_eq!(canonical_destination(&p.address), p.address);
        // Bech32m reads an all-upper-case string as the same address.
        let upper = p.address.to_uppercase();
        assert_ne!(upper, p.address);
        assert_eq!(
            decode_orchard_ua(&REGTEST, &upper).unwrap(),
            decode_orchard_ua(&REGTEST, &p.address).unwrap()
        );
        assert_eq!(canonical_destination(&upper), p.address);
        assert_eq!(
            canonical_destination(&format!(" {} ", p.address)),
            p.address
        );
        // Anything else is left as it is.
        let t = "tmEUfekwCArJoFTMEL2kFwQyrsDMCNX5ZFf";
        assert_eq!(canonical_destination(t), t);
        assert_eq!(canonical_destination("not an address"), "not an address");
        let mut damaged = p.address.clone();
        damaged.pop();
        assert_eq!(canonical_destination(&damaged), damaged);
    }

    #[test]
    fn a_tampered_profile_is_refused() {
        let (p, _, _, _) = sample();
        let (q, _, _, _) = sample();

        let mut bad = p.clone();
        bad.address = q.address.clone();
        assert!(bad.verify().is_err());

        // Another wallet's viewing key: the group key is no longer its ak.
        let mut bad = p.clone();
        bad.fvk = q.fvk.clone();
        assert!(bad.verify().is_err());

        // Another wallet's shares under this viewing key.
        let mut bad = p.clone();
        bad.frost_public = q.frost_public.clone();
        assert!(bad.verify().is_err());

        // The right group key (ak) with a verifying share of another split: the shares do not
        // interpolate to ak, so the profile is refused, and with it a share matching the
        // substituted verifying share.
        let (_, _, other, _) = sample();
        let own = p.public_package().unwrap();
        let mut shares = own.verifying_shares().clone();
        shares.insert(
            server_id(),
            *other.public.verifying_shares().get(&server_id()).unwrap(),
        );
        let substituted = PublicKeyPackage::new(shares, *own.verifying_key(), own.min_signers());
        let mut bad = p.clone();
        bad.frost_public = public_package_to_hex(&substituted).unwrap();
        let e = bad.verify().unwrap_err();
        assert!(e.to_string().contains("interpolate"), "{e}");
        let e = ZProfile::from_parts(
            &REGTEST,
            p.owner,
            p.agent,
            p.server,
            p.index,
            &p.fvk().unwrap(),
            &substituted,
            p.birthday,
        )
        .unwrap_err();
        assert!(e.to_string().contains("interpolate"), "{e}");
        // The agent's share swapped as well: still not shares of ak.
        let mut both = own.verifying_shares().clone();
        both.insert(
            agent_id(),
            *other.public.verifying_shares().get(&agent_id()).unwrap(),
        );
        both.insert(
            server_id(),
            *other.public.verifying_shares().get(&server_id()).unwrap(),
        );
        let mut bad = p.clone();
        bad.frost_public = public_package_to_hex(&PublicKeyPackage::new(
            both,
            *own.verifying_key(),
            own.min_signers(),
        ))
        .unwrap();
        assert!(bad.verify().is_err());

        let mut bad = p.clone();
        bad.fvk = "00".repeat(96);
        assert!(bad.verify().is_err());

        let mut bad = p.clone();
        bad.agent = bad.server;
        assert!(bad.verify().is_err());

        let mut bad = p.clone();
        bad.network = "regtest".into();
        assert!(bad.verify().is_err());
        bad.network = "zcash:mainnet".into();
        assert!(bad.verify().is_err());

        // The birthday, the index and the secp256k1 keys do not enter the address: they are
        // bound by the owner's approval of the profile, not by `verify`.
        let mut moved = p.clone();
        moved.birthday += 1;
        moved.verify().unwrap();
    }

    #[test]
    fn untagged_profile_keeps_custody_t_bytes() {
        let owner = KeyPair::generate();
        let (t, _) = WalletProfile::for_owner(
            &REGTEST,
            &owner,
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            3,
        )
        .unwrap();
        let t_json = serde_json::to_string(&t).unwrap();
        let wrapped = Profile::from(t.clone());
        assert_eq!(serde_json::to_string(&wrapped).unwrap(), t_json);
        let back: Profile = serde_json::from_str(&t_json).unwrap();
        assert_eq!(back, wrapped);
        assert_eq!(back.custody(), Custody::T);
        assert_eq!(back.address(), t.address);
        back.verify().unwrap();

        let (z, _, _, _) = sample();
        let z_json = serde_json::to_string(&z).unwrap();
        let back: Profile = serde_json::from_str(&z_json).unwrap();
        assert_eq!(back.custody(), Custody::Z);
        assert_eq!(back.as_z(), Some(&z));
        assert_eq!(serde_json::to_string(&back).unwrap(), z_json);
        back.verify().unwrap();
        assert_eq!(serde_json::to_string(&Custody::Z).unwrap(), "\"z\"");
    }

    #[test]
    fn shares_are_checked_against_the_profile() {
        let (p, _, split, _) = sample();
        p.check_share(Signer::Agent, &split.agent).unwrap();
        p.check_share(Signer::Server, &split.server).unwrap();
        assert!(p.check_share(Signer::Server, &split.agent).is_err());
        assert!(p.check_share(Signer::Agent, &split.server).is_err());
        let (_, _, other_split, _) = sample();
        assert!(p.check_share(Signer::Server, &other_split.server).is_err());
    }

    #[test]
    fn share_files_round_trip() {
        let (p, _, split, _) = sample();
        let dir = std::env::temp_dir().join(format!(
            "azc-share-test-{}",
            hex::encode(&allowit_zcash::keys::sha256(p.address.as_bytes())[..8])
        ));
        let path = save_share(&dir, &p.address, &split.agent).unwrap();
        assert!(path.ends_with(format!("shares/{}.share", p.address)));
        assert_eq!(load_share(&dir, &p.address).unwrap(), split.agent);
        // A new share never replaces one that is there; the host's write does.
        let e = save_new_share(&dir, &p.address, &split.server).unwrap_err();
        assert!(e.to_string().contains("never replaced"), "{e}");
        assert_eq!(load_share(&dir, &p.address).unwrap(), split.agent);
        save_share(&dir, &p.address, &split.server).unwrap();
        assert_eq!(load_share(&dir, &p.address).unwrap(), split.server);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
        save_new_share(&dir, &p.address, &split.agent).unwrap();
        assert_eq!(load_share(&dir, &p.address).unwrap(), split.agent);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(load_share(&dir, &p.address).is_err());
    }
}
