//! Service sign-in: the owner proves an address of their own wallet by signing a message.
//!
//! The format is the one of `zcash-cli signmessage` (and Bitcoin's `signmessage` with another
//! magic): a 65-byte compact recoverable ECDSA signature, base64, over the double SHA-256 of
//! `varint(len magic) || magic || varint(len message) || message`. The header byte is 27 + the
//! recovery id, plus 4 when the key is compressed. No seed and no key leaves the wallet; the
//! console only learns the address.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use allowit_zcash::{
    address::TAddress,
    keys::{KeyPair, hash160},
    network::Network,
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use secp256k1::{
    Message, PublicKey, SecretKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};
use sha2::{Digest, Sha256};

/// The magic string Zcash prefixes to a signed message.
pub const ZCASH_MAGIC: &str = "Zcash Signed Message:\n";
/// How long a challenge may be answered.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(10 * 60);
/// How long a session lasts.
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// At most this many unanswered challenges are kept.
pub const MAX_PENDING: usize = 100;
/// At most this many sessions are kept.
pub const MAX_SESSIONS: usize = 100;

fn varint(out: &mut Vec<u8>, n: usize) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
}

/// The digest a wallet signs for `message` under `magic`.
pub fn message_digest(magic: &str, message: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(magic.len() + message.len() + 10);
    varint(&mut buf, magic.len());
    buf.extend_from_slice(magic.as_bytes());
    varint(&mut buf, message.len());
    buf.extend_from_slice(message.as_bytes());
    Sha256::digest(Sha256::digest(&buf)).into()
}

/// Signs `message` as `zcash-cli signmessage` does, with the compressed key: base64 of 65 bytes.
pub fn sign_message(key: &KeyPair, message: &str) -> anyhow::Result<String> {
    sign_with_magic(key, ZCASH_MAGIC, message)
}

fn sign_with_magic(key: &KeyPair, magic: &str, message: &str) -> anyhow::Result<String> {
    let bytes: [u8; 32] = hex::decode(key.secret_hex())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("a secret key is 32 bytes"))?;
    let sk = SecretKey::from_secret_bytes(bytes)?;
    let sig = RecoverableSignature::sign_ecdsa_recoverable(
        Message::from_digest(message_digest(magic, message)),
        &sk,
    );
    let (rec, compact) = sig.serialize_compact();
    let mut out = [0u8; 65];
    out[0] = 27 + 4 + rec.to_u8();
    out[1..].copy_from_slice(&compact);
    Ok(B64.encode(out))
}

/// Why a signature does not prove an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    BadSignature,
    BadAddress,
    WrongNetwork,
}

impl VerifyError {
    pub fn code(self) -> &'static str {
        match self {
            VerifyError::BadSignature => "bad_signature",
            VerifyError::BadAddress => "bad_address",
            VerifyError::WrongNetwork => "wrong_network",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            VerifyError::BadSignature => "the signature was not made by this address's key",
            VerifyError::BadAddress => "this is not a transparent P2PKH address (t1…/tm…)",
            VerifyError::WrongNetwork => "this address belongs to another network",
        }
    }
}

/// The P2PKH hash of `address` on `net`.
pub fn p2pkh_hash(net: &Network, address: &str) -> Result<[u8; 20], VerifyError> {
    match TAddress::decode(address, net) {
        Ok(TAddress::P2pkh(h)) => Ok(h),
        Ok(TAddress::P2sh(_)) => Err(VerifyError::BadAddress),
        Err(allowit_zcash::Error::WrongNetwork(_)) => Err(VerifyError::WrongNetwork),
        Err(_) => Err(VerifyError::BadAddress),
    }
}

/// Checks that `signature` (base64) over `message` was made by the key of `address` on `net`.
pub fn verify_message(
    net: &Network,
    address: &str,
    message: &str,
    signature: &str,
) -> Result<(), VerifyError> {
    let hash = p2pkh_hash(net, address)?;
    verify_hash(&hash, ZCASH_MAGIC, message, signature)
}

fn verify_hash(
    hash: &[u8; 20],
    magic: &str,
    message: &str,
    signature: &str,
) -> Result<(), VerifyError> {
    let raw = B64
        .decode(signature.trim())
        .map_err(|_| VerifyError::BadSignature)?;
    if raw.len() != 65 || !(27..=34).contains(&raw[0]) {
        return Err(VerifyError::BadSignature);
    }
    let compressed = raw[0] >= 31;
    let rec = RecoveryId::from_u8_masked((raw[0] - 27) & 3);
    let sig = RecoverableSignature::from_compact(&raw[1..], rec)
        .map_err(|_| VerifyError::BadSignature)?;
    let pk: PublicKey = sig
        .recover_ecdsa(Message::from_digest(message_digest(magic, message)))
        .map_err(|_| VerifyError::BadSignature)?;
    let got = if compressed {
        hash160(&pk.serialize())
    } else {
        hash160(&pk.serialize_uncompressed())
    };
    if &got == hash {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// `secs` as RFC 3339 UTC, such as `2026-12-20T18:00:00Z`.
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// A challenge the console handed out.
#[derive(Clone, Debug)]
pub struct Challenge {
    pub id: String,
    pub message: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug)]
struct Session {
    address: String,
    expires_at: u64,
}

/// Why a sign-in failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInError {
    /// No such challenge: never issued, expired or already used.
    NoChallenge,
    Verify(VerifyError),
}

/// Challenges and sessions, in memory: a restart signs everyone out.
#[derive(Debug, Default)]
pub struct SignIn {
    challenges: HashMap<String, Challenge>,
    sessions: HashMap<String, Session>,
}

impl SignIn {
    /// A store with one session already open, for tests of the routes behind the sign-in.
    pub fn with_session(token: &str, address: &str) -> Self {
        let mut s = Self::default();
        s.sessions.insert(
            token.to_string(),
            Session {
                address: address.to_string(),
                expires_at: u64::MAX,
            },
        );
        s
    }

    /// A new challenge for `network` (its alias) and the console at `console` (host:port).
    pub fn challenge(&mut self, network: &str, console: &str, now: u64) -> Challenge {
        self.challenges.retain(|_, c| c.expires_at > now);
        while self.challenges.len() >= MAX_PENDING {
            let oldest = self
                .challenges
                .values()
                .min_by_key(|c| c.expires_at)
                .map(|c| c.id.clone());
            match oldest {
                Some(id) => self.challenges.remove(&id),
                None => break,
            };
        }
        let id = hex::encode(rand::random::<[u8; 16]>());
        let nonce = hex::encode(rand::random::<[u8; 16]>());
        let message = format!(
            "Sign in to Allowit on Zcash {network}\nConsole: {console}\nNonce: {nonce}\nIssued: {}",
            rfc3339(now)
        );
        let c = Challenge {
            id: id.clone(),
            message,
            expires_at: now + CHALLENGE_TTL.as_secs(),
        };
        self.challenges.insert(id, c.clone());
        c
    }

    /// Answers challenge `id`: on success the challenge is spent and a session token is minted.
    /// A wrong signature leaves the challenge open, so a typo can be fixed.
    pub fn verify(
        &mut self,
        net: &Network,
        id: &str,
        address: &str,
        signature: &str,
        now: u64,
    ) -> Result<String, SignInError> {
        let c = match self.challenges.get(id) {
            Some(c) if c.expires_at > now => c.clone(),
            Some(_) => {
                self.challenges.remove(id);
                return Err(SignInError::NoChallenge);
            }
            None => return Err(SignInError::NoChallenge),
        };
        verify_message(net, address, &c.message, signature).map_err(SignInError::Verify)?;
        self.challenges.remove(id);
        self.sessions.retain(|_, s| s.expires_at > now);
        while self.sessions.len() >= MAX_SESSIONS {
            let oldest = self
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.expires_at)
                .map(|(t, _)| t.clone());
            match oldest {
                Some(t) => self.sessions.remove(&t),
                None => break,
            };
        }
        let token = hex::encode(rand::random::<[u8; 16]>());
        self.sessions.insert(
            token.clone(),
            Session {
                address: address.trim().to_string(),
                expires_at: now.saturating_add(SESSION_TTL.as_secs()),
            },
        );
        Ok(token)
    }

    /// The address signed in with `token`, while the session lasts.
    pub fn session(&mut self, token: &str, now: u64) -> Option<String> {
        match self.sessions.get(token) {
            Some(s) if s.expires_at > now => Some(s.address.clone()),
            Some(_) => {
                self.sessions.remove(token);
                None
            }
            None => None,
        }
    }

    /// Ends the session of `token`.
    pub fn sign_out(&mut self, token: &str) {
        self.sessions.remove(token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_zcash::network;

    const BITCOIN_MAGIC: &str = "Bitcoin Signed Message:\n";

    fn addr(k: &KeyPair) -> String {
        TAddress::P2pkh(k.public().hash160()).encode(&network::TESTNET)
    }

    #[test]
    fn a_signature_of_the_helper_verifies_and_another_key_does_not() {
        let k = KeyPair::generate();
        let other = KeyPair::generate();
        let sig = sign_message(&k, "hello").unwrap();
        assert_eq!(B64.decode(&sig).unwrap().len(), 65);
        assert_eq!(
            verify_message(&network::TESTNET, &addr(&k), "hello", &sig),
            Ok(())
        );
        assert_eq!(
            verify_message(&network::TESTNET, &addr(&k), "hellO", &sig),
            Err(VerifyError::BadSignature)
        );
        let theirs = sign_message(&other, "hello").unwrap();
        assert_eq!(
            verify_message(&network::TESTNET, &addr(&k), "hello", &theirs),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify_message(&network::TESTNET, &addr(&k), "hello", "not base64!"),
            Err(VerifyError::BadSignature)
        );
        // The same key on another network's address is refused as such.
        let mut mainnet = network::TESTNET.clone();
        mainnet.p2pkh_prefix = [0x1c, 0xb8];
        let main = TAddress::P2pkh(k.public().hash160()).encode(&mainnet);
        assert_eq!(
            verify_message(&network::TESTNET, &main, "hello", &sig),
            Err(VerifyError::WrongNetwork)
        );
        assert_eq!(
            verify_message(&network::TESTNET, "tmNotAnAddress", "hello", &sig),
            Err(VerifyError::BadAddress)
        );
    }

    #[test]
    fn the_magic_is_part_of_the_digest() {
        let k = KeyPair::generate();
        let sig = sign_with_magic(&k, BITCOIN_MAGIC, "m").unwrap();
        let h = k.public().hash160();
        assert_eq!(verify_hash(&h, BITCOIN_MAGIC, "m", &sig), Ok(()));
        assert_eq!(
            verify_hash(&h, ZCASH_MAGIC, "m", &sig),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn the_digest_follows_signmessage() {
        // varint(22) || magic || varint(5) || "hello", hashed twice.
        let mut pre = vec![22u8];
        pre.extend_from_slice(ZCASH_MAGIC.as_bytes());
        pre.push(5);
        pre.extend_from_slice(b"hello");
        let want: [u8; 32] = Sha256::digest(Sha256::digest(&pre)).into();
        assert_eq!(message_digest(ZCASH_MAGIC, "hello"), want);
        let mut long = Vec::new();
        varint(&mut long, 300);
        assert_eq!(long, [0xfd, 0x2c, 0x01]);
    }

    #[test]
    fn rfc3339_prints_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_798_221_600), "2026-12-25T18:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn a_challenge_is_single_use_and_expires() {
        let k = KeyPair::generate();
        let net = &network::TESTNET;
        let mut s = SignIn::default();
        let c = s.challenge("testnet", "127.0.0.1:8403", 1_000);
        assert!(
            c.message.starts_with(
                "Sign in to Allowit on Zcash testnet\nConsole: 127.0.0.1:8403\nNonce: "
            )
        );
        let sig = sign_message(&k, &c.message).unwrap();
        // A wrong key leaves the challenge open.
        let other = sign_message(&KeyPair::generate(), &c.message).unwrap();
        assert_eq!(
            s.verify(net, &c.id, &addr(&k), &other, 1_001),
            Err(SignInError::Verify(VerifyError::BadSignature))
        );
        let token = s.verify(net, &c.id, &addr(&k), &sig, 1_002).unwrap();
        assert_eq!(s.session(&token, 1_003), Some(addr(&k)));
        assert_eq!(
            s.verify(net, &c.id, &addr(&k), &sig, 1_004),
            Err(SignInError::NoChallenge)
        );
        let c2 = s.challenge("testnet", "127.0.0.1:8403", 2_000);
        let sig2 = sign_message(&k, &c2.message).unwrap();
        assert_eq!(
            s.verify(
                net,
                &c2.id,
                &addr(&k),
                &sig2,
                2_000 + CHALLENGE_TTL.as_secs()
            ),
            Err(SignInError::NoChallenge)
        );
        assert_eq!(s.session(&token, 1_002 + SESSION_TTL.as_secs()), None);
        s.sign_out("nothing");
    }

    #[test]
    fn pending_challenges_are_capped() {
        let mut s = SignIn::default();
        let first = s.challenge("testnet", "c", 10);
        for i in 0..MAX_PENDING {
            s.challenge("testnet", "c", 11 + i as u64);
        }
        assert_eq!(s.challenges.len(), MAX_PENDING);
        assert!(!s.challenges.contains_key(&first.id));
    }
}
