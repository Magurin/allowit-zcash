//! The policy side of the model, as the white paper describes it.
//!
//! A policy is source that orders checks, owner parameters that hold editable limits and allowed
//! values, and state that records accumulated usage. All three are evaluated against facts about
//! the operation actually being performed. The rules here keep the names and the meaning of the
//! canonical rules: `operations`, `tokens`, `destinations`, `payment_limit`,
//! `lifetime_spending_limit`, `daily_spending_limit`, `daily_volume_limit`, `call_limit` and
//! `expires_at`. Server functions (`marketplace_search`, `fetch`, `decision`, `price`,
//! `new_decision_context`) reach the host through the [`Host`] trait and record an ordered trace.
//!
//! Three sources ship: `invoices`, `reports` (the white paper's transfer branch) and `swaps` (the
//! `swap` operation of spike S5: a quote fetched by the host, judged against the agent's minimum
//! and the owner's floor at an independent price).
//!
//! On Zcash only the Native wallet kind exists: the ledger runs no policy, so the host evaluates the
//! whole source before it co-signs.

mod context;
mod error;
mod host;
pub mod policies;
mod rules;
mod state;

pub use context::{AllowitContext, Env, Params, Request};
pub use error::PolicyError;
pub use host::{
    Assessment, Fetched, Host, NoHost, Offer, TraceEntry, decision, fetch, marketplace_search,
    new_decision_context, price,
};
pub use rules::*;
pub use state::{SECONDS_PER_DAY, State, post_flight};

/// The result of a policy run.
pub type Result<T = ()> = std::result::Result<T, PolicyError>;

/// Everything a policy file needs.
pub mod prelude {
    pub use crate::{
        AllowitContext, PolicyError, Result,
        host::{decision, fetch, marketplace_search, new_decision_context, price},
        rules::*,
    };
}

/// Parameter keys of the canonical rules.
pub const OPERATIONS: &str = "operations";
pub const TOKENS: &str = "tokens";
pub const DESTINATIONS: &str = "destinations";
pub const PAYMENT_LIMIT: &str = "payment_limit";
pub const LIFETIME_SPENDING_LIMIT: &str = "lifetime_spending_limit";
pub const DAILY_SPENDING_LIMIT: &str = "daily_spending_limit";
pub const DAILY_VOLUME_LIMIT: &str = "daily_volume_limit";
pub const CALL_LIMIT: &str = "call_limit";
pub const EXPIRES_AT: &str = "expires_at";
/// Decision thresholds in basis points (0 to 10,000).
pub const DENY_BELOW: &str = "deny_below";
pub const ALLOW_ABOVE: &str = "allow_above";

/// The nine canonical parameter keys.
pub const STANDARD_PARAMS: [&str; 9] = [
    OPERATIONS,
    TOKENS,
    DESTINATIONS,
    PAYMENT_LIMIT,
    LIFETIME_SPENDING_LIMIT,
    DAILY_SPENDING_LIMIT,
    DAILY_VOLUME_LIMIT,
    CALL_LIMIT,
    EXPIRES_AT,
];
