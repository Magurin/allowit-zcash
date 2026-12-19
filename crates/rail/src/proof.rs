//! Signed messages: the agent's request proof and the owner's approvals.
//!
//! A message digest is SHA-256 of a domain, a zero byte and the JSON encoding of the payload. The
//! payload types are Rust structs, so the field order and thus the bytes are fixed.

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    Error, Result,
    keys::{KeyPair, PubKey, sha256, sig_from_hex, sig_to_hex},
};

/// Domain of an agent's request.
pub const REQUEST_DOMAIN: &str = "allowit-zcash-request-v1";
/// Domain of an owner's approval of a policy configuration.
pub const APPROVAL_DOMAIN: &str = "allowit-zcash-approval-v1";
/// Domain of an owner's answer to a held question.
pub const ANSWER_DOMAIN: &str = "allowit-zcash-answer-v1";
/// Domain of a sign-in challenge.
pub const SIGN_IN_DOMAIN: &str = "allowit-zcash-sign-in-v1";
/// Domain of an agent's proof for a read of its own request or wallet, and for its signature
/// posts (the `X-Agent-Proof` header of the host).
pub const READ_DOMAIN: &str = "allowit-zcash-read-v1";

pub fn digest<T: Serialize>(domain: &str, payload: &T) -> Result<[u8; 32]> {
    let mut bytes = domain.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend(serde_json::to_vec(payload).map_err(|e| Error::Other(e.to_string()))?);
    Ok(sha256(&bytes))
}

/// A payload with the signer's key and signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed<T> {
    pub payload: T,
    pub signer: PubKey,
    /// DER hex.
    pub signature: String,
}

impl<T: Serialize + DeserializeOwned + Clone> Signed<T> {
    pub fn sign(domain: &str, payload: T, key: &KeyPair) -> Result<Self> {
        let d = digest(domain, &payload)?;
        Ok(Self {
            payload,
            signer: key.public(),
            signature: sig_to_hex(&key.sign(&d)),
        })
    }

    /// Verifies the signature and that the signer is `expected`.
    pub fn verify(&self, domain: &str, expected: &PubKey) -> Result<&T> {
        if &self.signer != expected {
            return Err(Error::BadProof("signed by another key".into()));
        }
        let sig = sig_from_hex(&self.signature).map_err(|e| Error::BadProof(e.to_string()))?;
        if !self.signer.verify(&digest(domain, &self.payload)?, &sig) {
            return Err(Error::BadProof("signature does not verify".into()));
        }
        Ok(&self.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct P {
        a: u32,
        b: String,
    }

    #[test]
    fn sign_verify_and_domain_separation() {
        let k = KeyPair::generate();
        let s = Signed::sign(
            REQUEST_DOMAIN,
            P {
                a: 1,
                b: "x".into(),
            },
            &k,
        )
        .unwrap();
        assert_eq!(s.verify(REQUEST_DOMAIN, &k.public()).unwrap().a, 1);
        assert!(s.verify(APPROVAL_DOMAIN, &k.public()).is_err());
        assert!(
            s.verify(REQUEST_DOMAIN, &KeyPair::generate().public())
                .is_err()
        );
        let mut t = s.clone();
        t.payload.a = 2;
        assert!(t.verify(REQUEST_DOMAIN, &k.public()).is_err());
    }
}
