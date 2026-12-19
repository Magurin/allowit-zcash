use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{PolicyError, Result, host::Host, state::State};

/// The owner's parameters: a JSON object of typed values.
pub type Params = Map<String, Value>;

/// The backend that evaluates the policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Env {
    /// The rail: `zcash`.
    pub rail: String,
    /// CAIP-2 id of the network.
    pub network: String,
    /// The wallet kind: `native` on Zcash.
    pub wallet_kind: String,
    /// The wallet's address.
    pub wallet: String,
}

/// Authenticated facts about the operation actually being performed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub request_id: String,
    /// `transfer` (the only operation this rail serves).
    pub op: String,
    /// The installed asset: `ZEC`.
    pub asset: String,
    /// The recipient address.
    pub to: String,
    /// Gross amount to the recipient, in zatoshi.
    pub amount: i128,
    /// The network fee the wallet pays, in zatoshi.
    pub fee: i128,
    /// Unix seconds after which the agent's request is void.
    pub expires_at: u64,
    /// Unix seconds of the evaluation.
    pub now: u64,
    /// The agent's per-call arguments.
    pub args: Map<String, Value>,
}

impl Request {
    /// Irreversible expense of the request: a transfer for a consumed service is an expense, and
    /// the network fee is always one.
    pub fn expense(&self) -> i128 {
        self.amount + self.fee
    }

    /// Gross volume plus attributable gas.
    pub fn volume(&self) -> i128 {
        self.amount + self.fee
    }

    pub fn arg_str(&self, key: &str) -> Option<&str> {
        self.args.get(key).and_then(Value::as_str)
    }

    /// An integer argument: a JSON integer or a decimal string (amounts of other chains can exceed
    /// a JSON number).
    pub fn arg_int(&self, key: &str) -> Option<i128> {
        match self.args.get(key)? {
            Value::Number(n) => n.as_i64().map(i128::from),
            Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse().ok()
            }
            _ => None,
        }
    }
}

/// What a policy reads: environment, parameters, state and request, and the host's functions.
pub struct AllowitContext<'a> {
    pub env: Env,
    pub params: &'a Params,
    pub state: &'a State,
    pub request: &'a Request,
    pub host: &'a dyn Host,
}

impl AllowitContext<'_> {
    pub fn has_param(&self, key: &str) -> bool {
        self.params.contains_key(key)
    }

    fn get(&self, key: &str) -> Result<&Value> {
        self.params
            .get(key)
            .ok_or_else(|| PolicyError::MissingParam {
                key: key.to_string(),
            })
    }

    /// A required integer parameter (a JSON number or a decimal string).
    pub fn param_int(&self, key: &str) -> Result<i128> {
        let v = self.get(key)?;
        let bad = || PolicyError::InvalidParam {
            key: key.to_string(),
            expected: "integer".into(),
        };
        match v {
            Value::Number(n) => n.as_i64().map(i128::from).ok_or_else(bad),
            Value::String(s) => s.parse::<i128>().map_err(|_| bad()),
            _ => Err(bad()),
        }
    }

    pub fn param_str(&self, key: &str) -> Result<String> {
        self.get(key)?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| PolicyError::InvalidParam {
                key: key.to_string(),
                expected: "string".into(),
            })
    }

    pub fn param_list(&self, key: &str) -> Result<Vec<String>> {
        let bad = || PolicyError::InvalidParam {
            key: key.to_string(),
            expected: "list of strings".into(),
        };
        self.get(key)?
            .as_array()
            .ok_or_else(bad)?
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or_else(bad))
            .collect()
    }
}
