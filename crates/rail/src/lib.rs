//! Zcash rail of the standalone Allowit model.
//!
//! A Native policy wallet on Zcash is a transparent P2SH address whose redeem script has two
//! branches: the agent and the server together (2 of 2), or the owner alone. No program runs on the
//! ledger: the server evaluates the owner's whole policy before it co-signs, and the ledger checks
//! only the signatures. The owner bounds the exposure of the wallet through funding.
//!
//! The crate holds everything that knows Zcash: networks and units, keys, addresses, the wallet
//! script, version 5 transaction encoding with its ZIP 244 digests, ZIP 317 fees, the preparation and
//! the byte-exact check of a payment, signing, the owner's own transactions, the Zebra JSON-RPC
//! client, the lapse proof, request proofs and receipts.

pub mod address;
pub mod chain;
pub mod encoding;
pub mod error;
pub mod fee;
pub mod keys;
pub mod network;
pub mod owner;
pub mod payment;
pub mod proof;
pub mod script;
pub mod tx;
pub mod units;
pub mod wallet;

pub use error::{Error, Result};
