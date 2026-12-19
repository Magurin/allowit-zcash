//! Typed refusals of the rail.
//!
//! Each variant has a stable `code` that the host and the CLI show and that tests match.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("address is for another network: {0}")]
    WrongNetwork(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("invalid transaction encoding: {0}")]
    Encoding(String),
    #[error("prepared transaction does not match the request: {0}")]
    PreparationMismatch(String),
    #[error("signature is not valid: {0}")]
    BadSignature(String),
    #[error("the wallet's spendable balance {available} zatoshi does not cover {needed} zatoshi")]
    InsufficientFunds { available: u64, needed: u64 },
    #[error("amount is below the dust threshold or not positive: {0}")]
    InvalidAmount(String),
    #[error("the transaction has expired at height {expiry}, tip {tip}")]
    Expired { expiry: u32, tip: u32 },
    #[error("an input of the transaction is already spent: {0}")]
    InputSpent(String),
    #[error("chain RPC error: {0}")]
    Rpc(String),
    #[error("invalid request proof: {0}")]
    BadProof(String),
    #[error("unknown consensus branch: {0}")]
    UnknownBranch(String),
    #[error("the node is not synced: {0}")]
    NodeNotSynced(String),
    #[error("{0}")]
    NotServed(String),
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// A stable short code for the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Error::InvalidAddress(_) => "invalid_address",
            Error::WrongNetwork(_) => "wrong_network",
            Error::InvalidKey(_) => "invalid_key",
            Error::Encoding(_) => "invalid_encoding",
            Error::PreparationMismatch(_) => "preparation_mismatch",
            Error::BadSignature(_) => "bad_signature",
            Error::InsufficientFunds { .. } => "insufficient_funds",
            Error::InvalidAmount(_) => "invalid_amount",
            Error::Expired { .. } => "expired",
            Error::InputSpent(_) => "input_spent",
            Error::Rpc(_) => "chain_unavailable",
            Error::BadProof(_) => "bad_request_proof",
            Error::UnknownBranch(_) => "unknown_branch",
            Error::NodeNotSynced(_) => "node_not_synced",
            Error::NotServed(_) => "custody_not_served",
            Error::Other(_) => "rail_error",
        }
    }
}
