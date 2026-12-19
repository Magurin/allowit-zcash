//! ZEC amounts. The rail counts in zatoshi: 1 ZEC = 100,000,000 zatoshi.

use crate::{Error, Result};

pub const ZATOSHI_PER_ZEC: u64 = 100_000_000;
/// The largest amount of ZEC that can exist, in zatoshi.
pub const MAX_MONEY: u64 = 21_000_000 * ZATOSHI_PER_ZEC;
/// Outputs below this value are refused (zcashd's dust threshold for a P2PKH output).
pub const DUST_THRESHOLD: u64 = 54;
pub const DECIMALS: u32 = 8;
pub const SYMBOL: &str = "ZEC";

/// Formats zatoshi as a decimal ZEC string without trailing zeros, such as `0.0015`.
pub fn format_zec(zat: u64) -> String {
    let whole = zat / ZATOSHI_PER_ZEC;
    let frac = zat % ZATOSHI_PER_ZEC;
    if frac == 0 {
        return whole.to_string();
    }
    let frac = format!("{frac:08}");
    format!("{whole}.{}", frac.trim_end_matches('0'))
}

/// Parses a decimal ZEC string (at most 8 decimals) into zatoshi.
pub fn parse_zec(s: &str) -> Result<u64> {
    let s = s.trim();
    let bad = || Error::InvalidAmount(s.to_string());
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty() && frac.is_empty() {
        return Err(bad());
    }
    if frac.len() > DECIMALS as usize
        || !whole.chars().all(|c| c.is_ascii_digit())
        || !frac.chars().all(|c| c.is_ascii_digit())
    {
        return Err(bad());
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| bad())?
    };
    let frac_val: u64 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<8}").parse().map_err(|_| bad())?
    };
    let zat = whole
        .checked_mul(ZATOSHI_PER_ZEC)
        .and_then(|w| w.checked_add(frac_val))
        .filter(|z| *z <= MAX_MONEY)
        .ok_or_else(bad)?;
    Ok(zat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_and_parse() {
        assert_eq!(format_zec(150_000), "0.0015");
        assert_eq!(format_zec(100_000_000), "1");
        assert_eq!(format_zec(1), "0.00000001");
        assert_eq!(parse_zec("0.0015").unwrap(), 150_000);
        assert_eq!(parse_zec("1").unwrap(), 100_000_000);
        assert_eq!(parse_zec(".5").unwrap(), 50_000_000);
        assert!(parse_zec("0.000000001").is_err());
        assert!(parse_zec("-1").is_err());
        assert!(parse_zec("21000001").is_err());
        assert!(parse_zec("").is_err());
    }
}
