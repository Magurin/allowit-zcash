//! The policy sources this model ships. Each source is an ordinary Rust file, compiled into the host
//! and hashed byte for byte: the owner approves the SHA-256 of the exact file, and the host runs only
//! a source whose hash the owner approved.

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{AllowitContext, Params, Result};

// A formatter must not touch an approved source: any byte it changes changes the hash, and every
// wallet approved under the old hash stops. `source_hashes_are_pinned` catches such a change.
#[rustfmt::skip]
#[path = "invoices.rs"]
mod invoices;
#[rustfmt::skip]
#[path = "reports.rs"]
mod reports;
#[rustfmt::skip]
#[path = "swaps.rs"]
mod swaps;

/// A policy source known to the host.
pub struct PolicySource {
    pub id: &'static str,
    pub title: &'static str,
    /// The source text, exactly as approved.
    pub source: &'static str,
    pub execute: fn(&AllowitContext) -> Result,
    /// Example parameters for a new wallet. Addresses are filled in by the caller.
    pub example_params: fn() -> Params,
}

impl PolicySource {
    /// SHA-256 of the source bytes, hex.
    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(self.source.as_bytes()))
    }
}

pub const SOURCES: &[PolicySource] = &[
    PolicySource {
        id: "invoices",
        title: "Pay approved vendors within limits",
        source: include_str!("invoices.rs"),
        execute: invoices::execute,
        example_params: || {
            obj(json!({
                "payment_limit": 2_000_000,
                "lifetime_spending_limit": 10_000_000,
                "destinations": []
            }))
        },
    },
    PolicySource {
        id: "reports",
        title: "Buy relevant reports from approved sellers (white paper, transfer branch)",
        source: include_str!("reports.rs"),
        execute: reports::execute,
        example_params: || {
            obj(json!({
                "operations": ["transfer"],
                "tokens": ["ZEC"],
                "expires_at": 4_102_444_800u64,
                "lifetime_spending_limit": 5_000_000,
                "daily_spending_limit": 1_000_000,
                "daily_volume_limit": 1_500_000,
                "evidence_sellers": [],
                "report_limit": 300_000,
                "topic": "",
                "question": "Does this report assess the risk of vault X for Q4?",
                "deny_below": 3_000,
                "allow_above": 8_000
            }))
        },
    },
    PolicySource {
        id: "swaps",
        title: "Swap ZEC to listed assets for listed recipients, above an independent floor",
        source: include_str!("swaps.rs"),
        execute: swaps::execute,
        example_params: || {
            obj(json!({
                "operations": ["swap"],
                "tokens": ["ZEC"],
                "expires_at": 4_102_444_800u64,
                "payment_limit": 2_000_000,
                "lifetime_spending_limit": 10_000_000,
                "daily_spending_limit": 5_000_000,
                "daily_volume_limit": 6_000_000,
                "assets_out": ["nep141:usdc-sol"],
                "recipients": [],
                "max_slippage_bps": 100,
                "swap_window_seconds": 3_600,
                "max_refund_fee": 50_000
            }))
        },
    },
];

fn obj(v: serde_json::Value) -> Params {
    v.as_object().expect("object").clone()
}

pub fn by_id(id: &str) -> Option<&'static PolicySource> {
    SOURCES.iter().find(|s| s.id == id)
}

pub fn by_hash(hash: &str) -> Option<&'static PolicySource> {
    SOURCES.iter().find(|s| s.hash() == hash)
}
