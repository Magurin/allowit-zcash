use crate::prelude::*;
/// Buy evidence only from approved sellers. Bound expenses, volume, the asset and expiry.
/// Find reports about my vault in the marketplace. Pay only the offer I found, at its price.
/// Before paying, decide whether the report answers my question.
/// Use my limits and ask me when you are unsure.
pub fn execute(ctx: &AllowitContext) -> Result {
    // The owner's limits. On Zcash the server checks them all; the ledger checks signatures only.
    let operation = operations(ctx, crate::OPERATIONS)?;
    tokens(ctx, crate::TOKENS)?;
    expires_at(ctx, crate::EXPIRES_AT)?;
    lifetime_spending_limit(ctx, crate::LIFETIME_SPENDING_LIMIT)?;
    daily_spending_limit(ctx, crate::DAILY_SPENDING_LIMIT)?;
    daily_volume_limit(ctx, crate::DAILY_VOLUME_LIMIT)?;
    match operation {
        "transfer" => {
            destinations(ctx, "evidence_sellers")?;
            payment_limit(ctx, "report_limit")?;
            // A payment to a seller buys one offer that the marketplace lists.
            let offer_url = ctx.request.arg_str("offer").unwrap_or_default();
            let topic = ctx.param_str("topic")?;
            let offers = marketplace_search(ctx, &topic)?;
            let offer = offers.iter().find(|o| o.url == offer_url);
            require(
                offer.is_some(),
                "the payment names an offer the marketplace lists",
            )?;
            let offer = offer.unwrap();
            require(
                offer.pay_to == ctx.request.to,
                "the payment goes to the offer's seller",
            )?;
            require(
                offer.price_zat as i128 == ctx.request.amount,
                "the payment is the offer's price",
            )?;
            // "Before paying, decide whether the report answers my question."
            decision(ctx, "report_answers_question", &offer.id)?;
        }
        _ => {
            return Err(PolicyError::OperationNotAllowed {
                op: operation.to_string(),
            });
        }
    }
    let deny_below = ctx.param_int(crate::DENY_BELOW)?;
    let allow_above = ctx.param_int(crate::ALLOW_ABOVE)?;
    require(
        0 <= deny_below && deny_below <= allow_above && allow_above <= 10_000,
        "thresholds are ordered and fit 10,000 points",
    )?;
    Ok(())
}
