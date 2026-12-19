use crate::prelude::*;
/// Let my agent swap ZEC for the assets I list, paid out only to my addresses on the other chain.
/// The host asks the venue for the quote; my agent never names a deposit address.
/// Never accept less than my agent asked for, nor less than my floor at an independent price.
/// Bound every swap, the spending and the volume of each day, the asset and expiry.
pub fn execute(ctx: &AllowitContext) -> Result {
    // The owner's limits. The amount and the network fee count as spent, as for a transfer.
    let operation = operations(ctx, crate::OPERATIONS)?;
    tokens(ctx, crate::TOKENS)?;
    expires_at(ctx, crate::EXPIRES_AT)?;
    payment_limit(ctx, crate::PAYMENT_LIMIT)?;
    lifetime_spending_limit(ctx, crate::LIFETIME_SPENDING_LIMIT)?;
    daily_spending_limit(ctx, crate::DAILY_SPENDING_LIMIT)?;
    daily_volume_limit(ctx, crate::DAILY_VOLUME_LIMIT)?;
    match operation {
        "swap" => {
            // "for the assets I list"
            let asset_out = ctx.request.arg_str("asset_out").unwrap_or_default();
            if !ctx.param_list("assets_out")?.iter().any(|a| a == asset_out) {
                return Err(PolicyError::TokenNotAllowed { token: asset_out.to_string() });
            }
            // "paid out only to my addresses on the other chain"
            let recipient = ctx.request.arg_str("recipient").unwrap_or_default();
            if !ctx.param_list("recipients")?.iter().any(|r| r == recipient) {
                return Err(PolicyError::DestinationNotAllowed { to: recipient.to_string() });
            }
            // The quote the host fetched itself: its minimum output after slippage.
            let quoted = ctx.request.arg_int("quote_min_amount_out");
            let min_out = ctx.request.arg_int("min_out");
            require(quoted.is_some() && min_out.is_some(), "the quote and the agent's minimum are known")?;
            let (quoted, min_out) = (quoted.unwrap(), min_out.unwrap());
            // "Never accept less than my agent asked for"
            if quoted < min_out {
                return Err(PolicyError::MinOutNotMet { quoted, min_out });
            }
            // "nor less than my floor at an independent price"
            let max_slippage = ctx.param_int("max_slippage_bps")?;
            require((0..=10_000).contains(&max_slippage), "the slippage fits 10,000 points")?;
            let value = price(ctx, asset_out, ctx.request.amount)?;
            let floor = value * (10_000 - max_slippage) / 10_000;
            if quoted < floor {
                return Err(PolicyError::BelowFloor { quoted, floor });
            }
            // A refund costs a fee and the venue owes none: bound what it may keep.
            let max_refund_fee = ctx.param_int("max_refund_fee")?;
            let refund_fee = ctx.request.arg_int("quote_refund_fee");
            require(refund_fee.is_some_and(|f| f <= max_refund_fee), "the venue's refund fee is within my cap")?;
            // A deposit mined late may be lost: the quote must stay open long after the expiry.
            require(ctx.param_int("swap_window_seconds")? >= 3_600, "the quote window is at least one hour")?;
        }
        _ => {
            return Err(PolicyError::OperationNotAllowed {
                op: operation.to_string(),
            });
        }
    }
    Ok(())
}
