//! Server functions. They run only on the host: a contract could not call them, and on Zcash no
//! contract runs at all. Each call appends to an ordered trace that the host keeps with the
//! request. A failed retrieval stops the run before any assessment, so a partial record is never
//! judged.

use serde::{Deserialize, Serialize};

use crate::{ALLOW_ABOVE, AllowitContext, DENY_BELOW, PolicyError, Result};

/// A service offer found in the marketplace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub id: String,
    pub seller: String,
    pub title: String,
    pub description: String,
    pub price_zat: i64,
    pub url: String,
    /// The seller's payment address.
    pub pay_to: String,
}

/// A retrieved resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fetched {
    pub url: String,
    pub status: u16,
    pub body: String,
}

/// A decision model's answer to one named question about one subject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub question: String,
    pub subject: String,
    /// Basis points, 0 to 10,000.
    pub score: u32,
    /// The model or provider that produced the score.
    pub model: String,
    /// The owner's earlier answer to the same question about the same subject, if any.
    pub owner_answer: Option<bool>,
}

/// One record of the ordered trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "fn", rename_all = "snake_case")]
pub enum TraceEntry {
    MarketplaceSearch {
        query: String,
        results: Vec<String>,
    },
    Fetch {
        url: String,
        status: u16,
        bytes: usize,
    },
    Decision {
        question: String,
        subject: String,
        score: u32,
        model: String,
        deny_below: u32,
        allow_above: u32,
        owner_answer: Option<bool>,
        outcome: String,
    },
    Price {
        asset: String,
        #[serde(deserialize_with = "wide_int")]
        amount: i128,
        #[serde(deserialize_with = "wide_int")]
        value: i128,
    },
    NewDecisionContext,
}

/// Reads an `i128` field of an internally tagged enum. Serde buffers such an enum's fields
/// before it knows the variant, and its buffer has no 128-bit integers: a plain `i128` field
/// written by `serde_json` cannot be read back. The buffer keeps 64-bit numbers and strings.
fn wide_int<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<i128, D::Error> {
    use serde::de::Error;
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Number(n) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
            .ok_or_else(|| D::Error::custom(format!("not an integer: {n}"))),
        serde_json::Value::String(s) => s
            .parse()
            .map_err(|_| D::Error::custom(format!("not an integer: {s}"))),
        v => Err(D::Error::custom(format!("not an integer: {v}"))),
    }
}

/// What the host provides to a policy run.
pub trait Host {
    fn search(&self, query: &str) -> std::result::Result<Vec<Offer>, String>;
    fn get(&self, url: &str) -> std::result::Result<Fetched, String>;
    /// Assesses `question` about `subject` with the evidence recorded so far in this context.
    fn assess(
        &self,
        question: &str,
        subject: &str,
        evidence: &[TraceEntry],
    ) -> std::result::Result<Assessment, String>;
    fn quote(&self, asset: &str, amount: i128) -> std::result::Result<i128, String>;
    fn record(&self, entry: TraceEntry);
    /// The records of the current decision context.
    fn context_records(&self) -> Vec<TraceEntry>;
    fn open_context(&self);
}

/// A host with no server functions: every call fails. Used where a policy runs without evidence.
pub struct NoHost;

impl Host for NoHost {
    fn search(&self, _: &str) -> std::result::Result<Vec<Offer>, String> {
        Err("no marketplace".into())
    }
    fn get(&self, _: &str) -> std::result::Result<Fetched, String> {
        Err("no fetch".into())
    }
    fn assess(
        &self,
        _: &str,
        _: &str,
        _: &[TraceEntry],
    ) -> std::result::Result<Assessment, String> {
        Err("no decision model".into())
    }
    fn quote(&self, _: &str, _: i128) -> std::result::Result<i128, String> {
        Err("no price".into())
    }
    fn record(&self, _: TraceEntry) {}
    fn context_records(&self) -> Vec<TraceEntry> {
        Vec::new()
    }
    fn open_context(&self) {}
}

fn evidence(message: String) -> PolicyError {
    PolicyError::Evidence { message }
}

/// Retrieves candidate services with their sources.
pub fn marketplace_search(ctx: &AllowitContext, query: &str) -> Result<Vec<Offer>> {
    let offers = ctx.host.search(query).map_err(evidence)?;
    ctx.host.record(TraceEntry::MarketplaceSearch {
        query: query.to_string(),
        results: offers.iter().map(|o| o.id.clone()).collect(),
    });
    Ok(offers)
}

/// Retrieves a resource. A non-success status is a failed retrieval.
pub fn fetch(ctx: &AllowitContext, url: &str) -> Result<Fetched> {
    let f = ctx.host.get(url).map_err(evidence)?;
    ctx.host.record(TraceEntry::Fetch {
        url: url.to_string(),
        status: f.status,
        bytes: f.body.len(),
    });
    if !(200..300).contains(&f.status) {
        return Err(evidence(format!("{url} answered {}", f.status)));
    }
    Ok(f)
}

/// Assesses one scoped question against the preceding records of the decision context, and
/// compares the score with the owner's thresholds: below `deny_below` denies, at or above
/// `allow_above` passes, and anything between goes to the owner. An owner's earlier answer to the
/// same question about the same subject decides instead of the score.
pub fn decision(ctx: &AllowitContext, question: &str, subject: &str) -> Result<u32> {
    let deny_below = threshold(ctx, DENY_BELOW)?;
    let allow_above = threshold(ctx, ALLOW_ABOVE)?;
    if deny_below > allow_above {
        return Err(PolicyError::AssertionFailed {
            message: "deny_below <= allow_above <= 10000".into(),
        });
    }
    let records = ctx.host.context_records();
    let a = ctx
        .host
        .assess(question, subject, &records)
        .map_err(evidence)?;
    let score = a.score.min(10_000);
    let outcome = match a.owner_answer {
        Some(true) => "allowed_by_owner",
        Some(false) => "denied_by_owner",
        None if score < deny_below => "denied",
        None if score >= allow_above => "allowed",
        None => "held",
    };
    ctx.host.record(TraceEntry::Decision {
        question: question.to_string(),
        subject: subject.to_string(),
        score,
        model: a.model.clone(),
        deny_below,
        allow_above,
        owner_answer: a.owner_answer,
        outcome: outcome.to_string(),
    });
    match outcome {
        "allowed_by_owner" | "allowed" => Ok(score),
        "held" => Err(PolicyError::Held {
            question: question.to_string(),
            score,
        }),
        _ => Err(PolicyError::Denied {
            question: question.to_string(),
            score,
        }),
    }
}

fn threshold(ctx: &AllowitContext, key: &str) -> Result<u32> {
    let v = ctx.param_int(key)?;
    u32::try_from(v)
        .ok()
        .filter(|v| *v <= 10_000)
        .ok_or_else(|| PolicyError::InvalidParam {
            key: key.to_string(),
            expected: "basis points from 0 to 10000".into(),
        })
}

/// Supplies an asset/amount-bound conversion input.
pub fn price(ctx: &AllowitContext, asset: &str, amount: i128) -> Result<i128> {
    let value = ctx.host.quote(asset, amount).map_err(evidence)?;
    ctx.host.record(TraceEntry::Price {
        asset: asset.to_string(),
        amount,
        value,
    });
    Ok(value)
}

/// Starts a new decision context: later assessments see only records made after it.
pub fn new_decision_context(ctx: &AllowitContext) {
    ctx.host.open_context();
    ctx.host.record(TraceEntry::NewDecisionContext);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_price_record_reads_back() {
        let e = TraceEntry::Price {
            asset: "nep141:usdc-sol".into(),
            amount: 1_000_000,
            value: 400_000,
        };
        let text = serde_json::to_string(&e).unwrap();
        assert_eq!(serde_json::from_str::<TraceEntry>(&text).unwrap(), e);
        let quoted = r#"{"fn":"price","asset":"x","amount":"5","value":-7}"#;
        assert_eq!(
            serde_json::from_str::<TraceEntry>(quoted).unwrap(),
            TraceEntry::Price {
                asset: "x".into(),
                amount: 5,
                value: -7
            }
        );
        assert!(
            serde_json::from_str::<TraceEntry>(
                r#"{"fn":"price","asset":"x","amount":1.5,"value":1}"#
            )
            .is_err()
        );
    }
}
