//! A ZIP 321 payment request for one payment, and its QR matrix.
//!
//! Grammar (ZIP 321, re-read 2026-12-20 from <https://zips.z.cash/zip-0321>):
//! `zcashurn = "zcash:" ( zcashaddress [ "?" zcashparams ] / "?" zcashparams )`,
//! `amountparam = "amount" [ paramindex ] "=" 1*DIGIT [ "." 1*8DIGIT ]` (at most 21,000,000 ZEC),
//! `qchar = unreserved / pct-encoded / allowed-delims / ":" / "@"` with
//! `allowed-delims = "!" / "$" / "'" / "(" / ")" / "*" / "+" / "," / ";"`.
//! One payment uses no parameter index.

use allowit_zcash::units::{MAX_MONEY, ZATOSHI_PER_ZEC};
use anyhow::{Result, bail};
use qrcode::{Color, EcLevel, QrCode};
use serde::Serialize;

/// The amount of a payment request: decimal ZEC with no exponent, no trailing zero in the
/// fraction and at most 8 decimals; refused above 21,000,000 ZEC.
pub fn amount(zat: u64) -> Result<String> {
    if zat > MAX_MONEY {
        bail!("an amount above 21,000,000 ZEC");
    }
    let whole = zat / ZATOSHI_PER_ZEC;
    let frac = zat % ZATOSHI_PER_ZEC;
    if frac == 0 {
        return Ok(whole.to_string());
    }
    let frac = format!("{frac:08}");
    Ok(format!("{whole}.{}", frac.trim_end_matches('0')))
}

/// Whether a byte stands for itself in a query value (`qchar` without `pct-encoded`). `+` is
/// written as `%2B` although the grammar allows it: a reader that decodes a form would read a
/// space.
fn qchar_literal(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$'()*,;:@".contains(&b)
}

/// Percent-encodes a query value: every byte of its UTF-8 that is not a literal `qchar`.
pub fn encode_qchars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if qchar_literal(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `zcash:<address>[?amount=<zec>][&message=<text>]` for one payment. The address is a
/// transparent address or a unified address: Base58 or Bech32m characters only.
pub fn payment_uri(
    address: &str,
    amount_zat: Option<u64>,
    message: Option<&str>,
) -> Result<String> {
    if address.is_empty() || !address.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("not an address: {address:?}");
    }
    let mut params = Vec::new();
    if let Some(zat) = amount_zat {
        params.push(format!("amount={}", amount(zat)?));
    }
    if let Some(m) = message.filter(|m| !m.is_empty()) {
        params.push(format!("message={}", encode_qchars(m)));
    }
    let mut uri = format!("zcash:{address}");
    if !params.is_empty() {
        uri.push('?');
        uri.push_str(&params.join("&"));
    }
    Ok(uri)
}

/// A QR code as rows of `0` (light) and `1` (dark) modules, without the quiet zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct QrMatrix {
    pub size: usize,
    pub rows: Vec<String>,
}

/// The QR code of `data` at error correction level M.
pub fn qr(data: &str) -> Result<QrMatrix> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
        .map_err(|e| anyhow::anyhow!("QR code: {e:?}"))?;
    let size = code.width();
    let colors = code.to_colors();
    let rows = colors
        .chunks(size)
        .map(|row| {
            row.iter()
                .map(|c| if *c == Color::Dark { '1' } else { '0' })
                .collect()
        })
        .collect();
    Ok(QrMatrix { size, rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_have_no_trailing_zero_and_no_exponent() {
        assert_eq!(amount(0).unwrap(), "0");
        assert_eq!(amount(1).unwrap(), "0.00000001");
        assert_eq!(amount(5_000_000).unwrap(), "0.05");
        assert_eq!(amount(100_000_000).unwrap(), "1");
        assert_eq!(amount(123_456_789).unwrap(), "1.23456789");
        assert_eq!(amount(150_000_000).unwrap(), "1.5");
        assert_eq!(amount(MAX_MONEY).unwrap(), "21000000");
        assert!(amount(MAX_MONEY + 1).is_err());
        // Every amount matches `1*DIGIT [ "." 1*8DIGIT ]`.
        for zat in [0, 1, 10, 99_999_999, 100_000_001, MAX_MONEY] {
            let a = amount(zat).unwrap();
            let (w, f) = a.split_once('.').unwrap_or((&a, ""));
            assert!(
                !w.is_empty() && w.chars().all(|c| c.is_ascii_digit()),
                "{a}"
            );
            assert!(f.len() <= 8 && f.chars().all(|c| c.is_ascii_digit()), "{a}");
            assert!(
                !a.contains('.') || !f.is_empty() && !f.ends_with('0'),
                "{a}"
            );
            assert_eq!(allowit_zcash::units::parse_zec(&a).unwrap(), zat);
        }
    }

    /// The first valid example of ZIP 321 without its `memo` (this builder writes none):
    /// address, `amount=1` and the message percent-encoded as the ZIP writes it.
    #[test]
    fn the_zips_example_without_its_memo() {
        let addr = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez";
        assert_eq!(
            payment_uri(addr, Some(100_000_000), Some("Thank you for your purchase")).unwrap(),
            format!("zcash:{addr}?amount=1&message=Thank%20you%20for%20your%20purchase")
        );
    }

    #[test]
    fn single_payment_uris() {
        let t = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
        assert_eq!(payment_uri(t, None, None).unwrap(), format!("zcash:{t}"));
        assert_eq!(
            payment_uri(t, Some(5_000_000), None).unwrap(),
            format!("zcash:{t}?amount=0.05")
        );
        assert_eq!(
            payment_uri(t, None, Some("")).unwrap(),
            format!("zcash:{t}"),
            "an empty message is left out"
        );
        assert_eq!(
            payment_uri(t, None, Some("a&b=c+d é/?#%")).unwrap(),
            format!("zcash:{t}?message=a%26b%3Dc%2Bd%20%C3%A9%2F%3F%23%25")
        );
        assert_eq!(
            payment_uri(t, None, Some("ok:@!$'()*,;-._~")).unwrap(),
            format!("zcash:{t}?message=ok:@!$'()*,;-._~")
        );
        // Never `zcash://` (an invalid example of the ZIP), never a separator in the address.
        assert!(
            !payment_uri(t, Some(1), None)
                .unwrap()
                .starts_with("zcash://")
        );
        for bad in ["", "t?x", "a b", "//t", "t&amount=1"] {
            assert!(payment_uri(bad, None, None).is_err(), "{bad}");
        }
        assert!(payment_uri(t, Some(MAX_MONEY + 1), None).is_err());
    }

    fn finder_at(m: &QrMatrix, r0: usize, c0: usize) -> bool {
        let at = |r: usize, c: usize| m.rows[r0 + r].as_bytes()[c0 + c] == b'1';
        (0..7).all(|r| {
            (0..7).all(|c| {
                let ring = r == 0 || r == 6 || c == 0 || c == 6;
                let core = (2..=4).contains(&r) && (2..=4).contains(&c);
                at(r, c) == (ring || core)
            })
        })
    }

    #[test]
    fn a_qr_matrix_has_its_size_and_three_finder_patterns() {
        // "HELLO" fits version 1 at level M: 21 modules.
        let m = qr("HELLO").unwrap();
        assert_eq!(m.size, 21);
        assert_eq!(m.rows.len(), 21);
        assert!(
            m.rows
                .iter()
                .all(|r| r.len() == 21 && r.bytes().all(|b| b == b'0' || b == b'1'))
        );
        assert!(finder_at(&m, 0, 0));
        assert!(finder_at(&m, 0, 21 - 7));
        assert!(finder_at(&m, 21 - 7, 0));
        // The separator around the top-left pattern is light; the bottom-right corner has none.
        assert!(m.rows[7].as_bytes()[..8].iter().all(|b| *b == b'0'));
        assert!(!finder_at(&m, 21 - 7, 21 - 7));
        // The always-dark module sits at row n - 8, column 8 (a transposed matrix has it at
        // row 8, column n - 8).
        assert_eq!(m.rows[21 - 8].as_bytes()[8], b'1');

        let t = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU";
        let m = qr(&payment_uri(t, Some(5_000_000), None).unwrap()).unwrap();
        assert_eq!((m.size - 17) % 4, 0, "size = 17 + 4 * version");
        assert!(m.size > 21);
        let n = m.size;
        assert!(finder_at(&m, 0, 0) && finder_at(&m, 0, n - 7) && finder_at(&m, n - 7, 0));
        assert_eq!(m.rows[n - 8].as_bytes()[8], b'1');
    }
}
