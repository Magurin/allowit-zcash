use crate::prelude::*;
/// Let my agent pay our invoices. Limit every payment, limit its total spending and pay only vendors
/// I approve.
pub fn execute(ctx: &AllowitContext) -> Result {
    // "Limit every payment"
    payment_limit(ctx, crate::PAYMENT_LIMIT)?;
    // "limit its total spending"
    lifetime_spending_limit(ctx, crate::LIFETIME_SPENDING_LIMIT)?;
    // "pay only vendors I approve"
    destinations(ctx, crate::DESTINATIONS)?;
    Ok(())
}
