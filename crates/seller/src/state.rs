//! Persistent seller state: one JSON file, written atomically (temp file + rename).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// One issued payment challenge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Challenge {
    pub challenge_id: String,
    pub report_id: String,
    /// The seller's stable payment address at the time the challenge was issued.
    pub pay_to: String,
    pub amount_zat: u64,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redeemed: Option<Redemption>,
}

/// Record of the one delivery a challenge paid for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Redemption {
    pub txid: String,
    pub paid_zat: i64,
    pub delivered_at: u64,
}

/// Whole state file.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct State {
    /// Long-lived seller signing key (signs deliveries), hex. Generated on first start.
    #[serde(default)]
    pub seller_secret_hex: String,
    /// Long-lived payment key, hex: its P2PKH address is the seller's one `pay_to`. Generated on first start.
    /// Test seller only: kept in plain hex so that received funds can be swept.
    #[serde(default)]
    pub payment_secret_hex: String,
    /// Orchard spending key, hex of 32 bytes, when the seller also takes shielded payments
    /// (`--shielded`): its Orchard-only unified address is the seller's one `pay_to_shielded`.
    /// Generated on the first start with `--shielded`. Test seller only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub orchard_secret_hex: String,
    #[serde(default)]
    pub challenges: BTreeMap<String, Challenge>,
}

/// State plus where it is stored. `path == None` keeps it in memory (tests).
pub struct Store {
    path: Option<PathBuf>,
    pub state: State,
}

impl Store {
    pub fn in_memory(state: State) -> Self {
        Self { path: None, state }
    }

    /// Loads `<dir>/seller-state.json`, or starts empty if it does not exist.
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = dir.join("seller-state.json");
        let state = if path.exists() {
            let text =
                fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?
        } else {
            State::default()
        };
        Ok(Self {
            path: Some(path),
            state,
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Writes the state atomically. A no-op in memory.
    pub fn save(&self) -> anyhow::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let tmp = path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(&self.state)?;
        {
            let mut f =
                fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_reload() {
        let dir = std::env::temp_dir().join(format!(
            "azc-seller-test-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        let mut store = Store::open(&dir).unwrap();
        store.state.seller_secret_hex = "ab".into();
        store.state.payment_secret_hex = "cd".into();
        store.state.challenges.insert(
            "c1".into(),
            Challenge {
                challenge_id: "c1".into(),
                report_id: "r".into(),
                pay_to: "tm".into(),
                amount_zat: 5,
                nonce: "n".into(),
                created_at: 1,
                expires_at: 2,
                redeemed: Some(Redemption {
                    txid: "t".into(),
                    paid_zat: 5,
                    delivered_at: 3,
                }),
            },
        );
        store.save().unwrap();
        store.save().unwrap(); // rename over an existing file
        let again = Store::open(&dir).unwrap();
        assert_eq!(again.state.seller_secret_hex, "ab");
        assert_eq!(again.state.payment_secret_hex, "cd");
        assert_eq!(again.state.challenges, store.state.challenges);
        fs::remove_dir_all(&dir).unwrap();
    }
}
