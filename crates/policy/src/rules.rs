//! The canonical rules. Each takes the context and the parameter key it reads, and returns the
//! constraint it established or an error. A rule whose parameter is absent fails with
//! `MissingParam`: the source decides which rules run.

use crate::{AllowitContext, PolicyError, Result};

/// Allows only listed operation names and returns the operation for a `match`.
pub fn operations<'a>(ctx: &AllowitContext<'a>, key: &str) -> Result<&'a str> {
    let list = ctx.param_list(key)?;
    let op = ctx.request.op.as_str();
    if list.iter().any(|o| o == op) {
        Ok(op)
    } else {
        Err(PolicyError::OperationNotAllowed { op: op.to_string() })
    }
}

/// Allows only listed assets. An empty list denies all.
pub fn tokens(ctx: &AllowitContext, key: &str) -> Result<String> {
    let list = ctx.param_list(key)?;
    let asset = &ctx.request.asset;
    if list.iter().any(|t| t == asset) {
        Ok(asset.clone())
    } else {
        Err(PolicyError::TokenNotAllowed {
            token: asset.clone(),
        })
    }
}

/// Allows only listed destinations. An empty list denies all. Returns the matched destination.
pub fn destinations(ctx: &AllowitContext, key: &str) -> Result<String> {
    let list = ctx.param_list(key)?;
    let to = &ctx.request.to;
    if list.iter().any(|d| d == to) {
        Ok(to.clone())
    } else {
        Err(PolicyError::DestinationNotAllowed { to: to.clone() })
    }
}

/// Limits the gross amount of one operation. Returns the room left under the limit.
pub fn payment_limit(ctx: &AllowitContext, key: &str) -> Result<i128> {
    let limit = ctx.param_int(key)?;
    let amount = ctx.request.amount;
    if amount <= limit {
        Ok(limit - amount)
    } else {
        Err(PolicyError::PaymentLimitExceeded { amount, limit })
    }
}

/// Limits cumulative irreversible expense. Returns the capacity left after this request.
pub fn lifetime_spending_limit(ctx: &AllowitContext, key: &str) -> Result<i128> {
    let limit = ctx.param_int(key)?;
    let would_be = ctx.state.spent_total + ctx.request.expense();
    if would_be <= limit {
        Ok(limit - would_be)
    } else {
        Err(PolicyError::LifetimeSpendingLimitExceeded { would_be, limit })
    }
}

/// Limits irreversible expense per UTC day. Returns the capacity left after this request.
pub fn daily_spending_limit(ctx: &AllowitContext, key: &str) -> Result<i128> {
    let limit = ctx.param_int(key)?;
    let (spent, _) = ctx.state.daily(ctx.request.now);
    let would_be = spent + ctx.request.expense();
    if would_be <= limit {
        Ok(limit - would_be)
    } else {
        Err(PolicyError::DailySpendingLimitExceeded { would_be, limit })
    }
}

/// Limits gross volume plus attributable fees per UTC day. Returns the capacity left after this
/// request.
pub fn daily_volume_limit(ctx: &AllowitContext, key: &str) -> Result<i128> {
    let limit = ctx.param_int(key)?;
    let (_, volume) = ctx.state.daily(ctx.request.now);
    let would_be = volume + ctx.request.volume();
    if would_be <= limit {
        Ok(limit - would_be)
    } else {
        Err(PolicyError::DailyVolumeLimitExceeded { would_be, limit })
    }
}

/// Limits the number of successful operations; zero denies all. Returns the calls left after this
/// one.
pub fn call_limit(ctx: &AllowitContext, key: &str) -> Result<i128> {
    let limit = ctx.param_int(key)?;
    let calls = ctx.state.calls as i128;
    if calls < limit {
        Ok(limit - calls - 1)
    } else {
        Err(PolicyError::CallLimitExceeded { limit })
    }
}

/// Denies from a Unix timestamp on, and requires each request to expire no later than it.
pub fn expires_at(ctx: &AllowitContext, key: &str) -> Result<i128> {
    let at = ctx.param_int(key)?;
    let now = ctx.request.now as i128;
    if now < at
        && (ctx.request.expires_at as i128) <= at
        && ctx.request.now <= ctx.request.expires_at
    {
        Ok(at - now)
    } else {
        Err(PolicyError::Expired)
    }
}

/// Fails the run with a message, as a failed assertion of the source does.
pub fn require(cond: bool, message: &str) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(PolicyError::AssertionFailed {
            message: message.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NoHost, Params, Request, State, context::Env};
    use serde_json::json;

    fn env() -> Env {
        Env {
            rail: "zcash".into(),
            network: "n".into(),
            wallet_kind: "native".into(),
            wallet: "w".into(),
        }
    }

    fn req(amount: i128) -> Request {
        Request {
            request_id: "r".into(),
            op: "transfer".into(),
            asset: "ZEC".into(),
            to: "tmA".into(),
            amount,
            fee: 10,
            expires_at: 1_000,
            now: 900,
            args: Default::default(),
        }
    }

    fn with<T>(
        params: serde_json::Value,
        state: State,
        r: Request,
        f: impl Fn(&AllowitContext) -> T,
    ) -> T {
        let params: Params = params.as_object().unwrap().clone();
        let ctx = AllowitContext {
            env: env(),
            params: &params,
            state: &state,
            request: &r,
            host: &NoHost,
        };
        f(&ctx)
    }

    #[test]
    fn each_rule_passes_and_fails() {
        let p = json!({
            "operations": ["transfer"], "tokens": ["ZEC"], "destinations": ["tmA"],
            "payment_limit": 100, "lifetime_spending_limit": 500, "daily_spending_limit": "200",
            "daily_volume_limit": 300, "call_limit": 2, "expires_at": 950,
            "none": [], "zero": 0
        });
        with(p.clone(), State::default(), req(100), |c| {
            assert_eq!(operations(c, "operations").unwrap(), "transfer");
            tokens(c, "tokens").unwrap();
            destinations(c, "destinations").unwrap();
            assert_eq!(payment_limit(c, "payment_limit").unwrap(), 0);
            assert_eq!(
                lifetime_spending_limit(c, "lifetime_spending_limit").unwrap(),
                390
            );
            assert_eq!(daily_spending_limit(c, "daily_spending_limit").unwrap(), 90);
            assert_eq!(daily_volume_limit(c, "daily_volume_limit").unwrap(), 190);
            assert_eq!(call_limit(c, "call_limit").unwrap(), 1);
            assert!(
                expires_at(c, "expires_at").is_err(),
                "request outlives the policy"
            );
            assert!(destinations(c, "none").is_err());
            assert!(call_limit(c, "zero").is_err());
            assert_eq!(
                payment_limit(c, "absent").unwrap_err().code(),
                "missing_param"
            );
            assert_eq!(
                tokens(c, "payment_limit").unwrap_err().code(),
                "invalid_param"
            );
        });
        with(p.clone(), State::default(), req(101), |c| {
            assert_eq!(
                payment_limit(c, "payment_limit").unwrap_err().code(),
                "payment_limit_exceeded"
            );
        });
        let used = State {
            calls: 2,
            day: 0,
            spent_day: 150,
            spent_total: 450,
            volume_day: 250,
        };
        with(p, used, req(50), |c| {
            assert!(lifetime_spending_limit(c, "lifetime_spending_limit").is_err());
            assert!(daily_spending_limit(c, "daily_spending_limit").is_err());
            assert!(daily_volume_limit(c, "daily_volume_limit").is_err());
            assert!(call_limit(c, "call_limit").is_err());
        });
    }
}
