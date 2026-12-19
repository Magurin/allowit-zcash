use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Why a policy run did not allow the request. Only an error that the policy returns denies; a
/// `Held` error sends the question to the owner.
#[derive(Clone, Debug, Error, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum PolicyError {
    #[error("operation {op} is not allowed")]
    OperationNotAllowed { op: String },
    #[error("token {token} is not allowed")]
    TokenNotAllowed { token: String },
    #[error("destination {to} is not allowed")]
    DestinationNotAllowed { to: String },
    #[error("amount {amount} exceeds the payment limit {limit}")]
    PaymentLimitExceeded { amount: i128, limit: i128 },
    #[error("lifetime spending {would_be} would exceed {limit}")]
    LifetimeSpendingLimitExceeded { would_be: i128, limit: i128 },
    #[error("daily spending {would_be} would exceed {limit}")]
    DailySpendingLimitExceeded { would_be: i128, limit: i128 },
    #[error("daily volume {would_be} would exceed {limit}")]
    DailyVolumeLimitExceeded { would_be: i128, limit: i128 },
    #[error("call limit {limit} reached")]
    CallLimitExceeded { limit: i128 },
    #[error("the policy or the request has expired")]
    Expired,
    #[error("missing parameter {key}")]
    MissingParam { key: String },
    #[error("parameter {key} has the wrong type: {expected}")]
    InvalidParam { key: String, expected: String },
    #[error("decision {question} denied with score {score}")]
    Denied { question: String, score: u32 },
    #[error("decision {question} needs the owner (score {score})")]
    Held { question: String, score: u32 },
    #[error("assertion failed: {message}")]
    AssertionFailed { message: String },
    #[error("evidence unavailable: {message}")]
    Evidence { message: String },
    #[error("the quoted minimum {quoted} is below the agent's minimum {min_out}")]
    MinOutNotMet { quoted: i128, min_out: i128 },
    #[error("the quoted minimum {quoted} is below the owner's floor {floor}")]
    BelowFloor { quoted: i128, floor: i128 },
}

impl PolicyError {
    /// A stable short code.
    pub fn code(&self) -> &'static str {
        match self {
            PolicyError::OperationNotAllowed { .. } => "operation_not_allowed",
            PolicyError::TokenNotAllowed { .. } => "token_not_allowed",
            PolicyError::DestinationNotAllowed { .. } => "destination_not_allowed",
            PolicyError::PaymentLimitExceeded { .. } => "payment_limit_exceeded",
            PolicyError::LifetimeSpendingLimitExceeded { .. } => "lifetime_spending_limit_exceeded",
            PolicyError::DailySpendingLimitExceeded { .. } => "daily_spending_limit_exceeded",
            PolicyError::DailyVolumeLimitExceeded { .. } => "daily_volume_limit_exceeded",
            PolicyError::CallLimitExceeded { .. } => "call_limit_exceeded",
            PolicyError::Expired => "expired",
            PolicyError::MissingParam { .. } => "missing_param",
            PolicyError::InvalidParam { .. } => "invalid_param",
            PolicyError::Denied { .. } => "decision_denied",
            PolicyError::Held { .. } => "held_for_owner",
            PolicyError::AssertionFailed { .. } => "assertion_failed",
            PolicyError::Evidence { .. } => "evidence_unavailable",
            PolicyError::MinOutNotMet { .. } => "min_out_not_met",
            PolicyError::BelowFloor { .. } => "below_floor",
        }
    }
}
