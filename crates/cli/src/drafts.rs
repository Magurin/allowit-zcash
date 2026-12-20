//! Policy drafts: the owner describes in their own words what the agent may do, and the console
//! turns the text into a draft of a policy's parameters to review and sign.
//!
//! The parser is deterministic (no model): it picks the policy from keywords, reads amounts in
//! ZEC, addresses, a topic and an end date, fills the rest with the policy's example values and
//! says in `notes` what it assumed. A follow-up message starts from the previous draft and changes
//! only what the new text says; one that switches the policy replays the owner's messages for the
//! new policy, so earlier corrections and removals hold. Text that says nothing the parser reads
//! makes no draft. Drafts are kept in `drafts.json` in the key store.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use allowit_zcash::{address::TAddress, keys::PubKey, network, units};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// The longest message the owner may send, in characters.
pub const MAX_TEXT: usize = 2000;
/// The most unsigned drafts the store keeps. Signed drafts stay with their wallets and do not
/// count.
pub const MAX_DRAFTS: usize = 200;
/// No end date: 2100-01-01, as the policies' example parameters.
const NEVER: u64 = 4_102_444_800;
const DAY: u64 = 86_400;
/// The default lifetime of a permission when the owner names no end date.
const DEFAULT_DAYS: u64 = 30;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub label: String,
    pub value: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub text: String,
    /// The restatement of an owner's message the reader read in its place (the console's
    /// optional model help); none when the reader read the owner's words as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_as: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Draft {
    pub id: String,
    pub title: String,
    pub revision: u32,
    pub created_at: String,
    pub updated_at: String,
    pub policy_id: String,
    pub params: Map<String, Value>,
    pub workflow: Vec<Row>,
    pub notes: Vec<String>,
    pub conversation: Vec<Message>,
    pub wallet: Option<String>,
    /// The revision whose parameters the owner signed last, for a draft linked to its wallet: a
    /// later revision is a change the owner has not signed yet.
    #[serde(default)]
    pub signed_revision: Option<u32>,
    /// The agent's public key (compressed secp256k1, lowercase hex), set when the agent pairs
    /// with the draft (`POST /pair/{code}`).
    #[serde(default)]
    pub agent: Option<String>,
    /// The pairing code (32 hex characters) the agent's CLI sends its public key to; the code is
    /// the secret.
    #[serde(default)]
    pub pairing: Option<String>,
    /// The amount the owner means to fund the wallet with, a decimal ZEC string such as `0.01`.
    #[serde(default)]
    pub funding_zec: Option<String>,
}

// ----- the parser -----

#[derive(Clone, Debug)]
struct Tok {
    raw: String,
    low: String,
    /// The word ended a phrase: a comma, a full stop or the like followed it.
    ends: bool,
}

fn tokenize(text: &str) -> Vec<Tok> {
    let text = text.replace('/', " per ");
    let mut out = Vec::new();
    for piece in text.split_whitespace() {
        let start = piece.trim_start_matches(['(', '"', '\'', '[', '\u{201c}', '\u{2018}']);
        let core = start.trim_end_matches([
            ',', '.', ';', ':', '!', '?', ')', '"', '\'', ']', '\u{201d}', '\u{2019}', '\u{2026}',
        ]);
        let ends = core.len() != start.len();
        if core.is_empty() {
            continue;
        }
        // Curly apostrophes as straight ones: `don’t` is `don't`.
        let low = core.to_lowercase().replace('\u{2019}', "'");
        // `0.01zec`, `0.01taz`, `1%`: the number and its unit as two words.
        let split = ["zec", "taz", "%"].iter().find_map(|u| {
            low.strip_suffix(u)
                .filter(|n| is_number(n))
                .map(|n| (n.to_string(), u.to_string()))
        });
        match split {
            Some((n, u)) => {
                out.push(Tok {
                    raw: n.clone(),
                    low: n,
                    ends: false,
                });
                out.push(Tok {
                    raw: u.clone(),
                    low: u,
                    ends,
                });
            }
            None => out.push(Tok {
                raw: core.to_string(),
                low,
                ends,
            }),
        }
    }
    out
}

fn is_number(s: &str) -> bool {
    !s.is_empty()
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_digit() || c == '.')
        && s.matches('.').count() <= 1
}

const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// A Zcash transparent address: `t1`/`t3` on mainnet, `tm`/`t2` on testnet and regtest. A
/// testnet form must pass its Base58Check.
fn t_address(s: &str) -> Option<bool> {
    let prefix_ok = ["t1", "t3", "tm", "t2"].iter().any(|p| s.starts_with(p));
    if !prefix_ok || !(33..=36).contains(&s.len()) || !s.chars().all(|c| BASE58.contains(c)) {
        return None;
    }
    if s.starts_with("tm") || s.starts_with("t2") {
        return Some(TAddress::decode(s, &network::REGTEST).is_ok());
    }
    Some(true)
}

/// An address on another chain, as a swap's payout: Base58 of 32 to 44 characters with digits,
/// capitals and small letters (a Solana address), and not a Zcash transparent address.
fn other_chain_address(s: &str) -> bool {
    (32..=44).contains(&s.len())
        && s.chars().all(|c| BASE58.contains(c))
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().any(|c| c.is_ascii_uppercase())
        && s.chars().any(|c| c.is_ascii_lowercase())
        && t_address(s).is_none()
}

fn is_address(s: &str) -> bool {
    t_address(s).is_some() || other_chain_address(s)
}

/// Whether `s` is a transparent address of the console's networks (regtest and testnet share
/// their prefixes).
pub fn is_network_t_address(s: &str) -> bool {
    network::NETWORKS
        .iter()
        .any(|n| TAddress::decode(s, n).is_ok())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Per,
    Daily,
    Total,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Per => "per-payment",
            Kind::Daily => "daily",
            Kind::Total => "total",
        }
    }
}

const DAY_WORDS: &[&str] = &["day", "daily", "days", "everyday"];
const TOTAL_WORDS: &[&str] = &[
    "total",
    "overall",
    "altogether",
    "lifetime",
    "budget",
    "all",
    "cap",
];
const PER_WORDS: &[&str] = &[
    "payment",
    "payments",
    "invoice",
    "invoices",
    "report",
    "reports",
    "swap",
    "swaps",
    "purchase",
    "transaction",
    "each",
    "bill",
    "order",
    "transfer",
    "item",
    "paper",
    "trade",
    "conversion",
    "single",
    "one",
];
const DURATION_WORDS: &[(&str, u64)] = &[
    ("hour", 3_600),
    ("hours", 3_600),
    ("day", DAY),
    ("days", DAY),
    ("week", 7 * DAY),
    ("weeks", 7 * DAY),
    ("month", 30 * DAY),
    ("months", 30 * DAY),
    ("year", 365 * DAY),
    ("years", 365 * DAY),
    ("fortnight", 14 * DAY),
    ("fortnights", 14 * DAY),
];
/// Numbers in words a lifetime may be counted in: `two weeks`, `ten days`.
const NUMBER_WORDS: &[&str] = &[
    "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
    "twelve",
];
/// Words a lifetime follows: `for a week`, `make it last a month`.
const LIFETIME_WORDS: &[&str] = &["for", "last", "lasts", "lasting", "next", "within"];
/// Words that end a lifetime at a month's end: `until March`, `end of March`.
const UNTIL_WORDS: &[&str] = &["until", "till", "til", "through", "thru"];
/// Words that name the addresses of a policy, for a message that takes them off.
const ADDRESS_WORDS: &[&str] = &[
    "seller",
    "sellers",
    "vendor",
    "vendors",
    "supplier",
    "suppliers",
    "recipient",
    "recipients",
    "payee",
    "payees",
    "address",
    "addresses",
    "them",
    "everyone",
];
/// Words a number of things follows: `3 reports a day` counts reports, it sets no amount.
const COUNT_PLURALS: &[&str] = &[
    "reports",
    "payments",
    "invoices",
    "swaps",
    "purchases",
    "transactions",
    "transfers",
    "items",
    "papers",
    "orders",
    "bills",
    "trades",
    "conversions",
    "times",
    "calls",
    "requests",
    "sellers",
    "vendors",
    "suppliers",
    "contractors",
    "agents",
    "addresses",
    "people",
];
const COUNT_SINGULARS: &[&str] = &[
    "report",
    "payment",
    "invoice",
    "swap",
    "purchase",
    "transaction",
    "transfer",
    "item",
    "paper",
    "order",
    "bill",
    "trade",
    "time",
    "call",
    "request",
    "seller",
    "vendor",
    "supplier",
    "contractor",
    "agent",
    "address",
];
/// Words that put an amount right after them: `at most 3`, `limit 3`, `make it 3`.
const MONEY_WORDS: &[&str] = &[
    "most", "max", "maximum", "up", "upto", "under", "below", "limit", "limits", "cap", "budget",
    "spend", "spending", "pay", "paying", "it", "is", "be", "than", "to", "at", "of", "set",
    "make", "only",
];
const MONTHS: &[&str] = &[
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];
/// Words that take an address off the list when they stand in its phrase.
const REMOVE_WORDS: &[&str] = &[
    "remove", "removed", "drop", "dropped", "delete", "deleted", "exclude", "excluded", "revoke",
    "revoked", "except", "without", "not", "don't", "dont", "never", "stop", "longer", "anymore",
];
/// Words that add an address, said before it.
const ADD_WORDS: &[&str] = &["add", "approve", "allow", "include", "also", "plus"];
const LINK_WORDS: &[&str] = &["and", "or", "&"];
const CLAUSE_STOPS: &[&str] = &["but", "and", "or", "then"];
/// Words that say the addresses given replace the list.
const REPLACE_WORDS: &[&str] = &["only", "instead", "replace", "replacing"];
/// Words that say the addresses given join the list.
const JOIN_WORDS: &[&str] = &["add", "also", "too", "plus", "another", "additionally"];
const NEGATIONS: &[&str] = &[
    "not",
    "don't",
    "dont",
    "never",
    "no",
    "without",
    "nor",
    "doesn't",
    "won't",
    "can't",
    "cannot",
    "shouldn't",
    "mustn't",
];
/// Words that ask to switch a draft to another policy.
const SWITCH_WORDS: &[&str] = &[
    "instead",
    "switch",
    "switching",
    "actually",
    "rather",
    "change",
    "turn",
];

/// What one message says.
#[derive(Debug, Default)]
struct Said {
    amounts: Vec<(Option<Kind>, u64)>,
    week_or_month: Vec<u64>,
    /// Zcash addresses to add, and to take off.
    addresses: Vec<String>,
    removed: Vec<String>,
    /// Addresses on another chain to add, and to take off.
    other_chain: Vec<String>,
    other_removed: Vec<String>,
    /// The addresses given replace the list.
    replace: bool,
    bad_addresses: Vec<String>,
    mainnet: Vec<String>,
    topic: Option<String>,
    expiry: Option<u64>,
    past_expiry: bool,
    slippage_bps: Option<u64>,
    too_precise: Vec<String>,
    /// `3 reports`: a count, not an amount.
    counts: Vec<String>,
    /// A whole number with no unit and nothing that makes it money.
    unmarked: Vec<String>,
    /// The agent's public key, lowercase hex; none when the message gives two different keys.
    agent: Option<String>,
    /// The message gives more than one distinct agent key: none of them is taken.
    agent_conflict: bool,
    /// The funding amount, a decimal ZEC string; never a limit too.
    funding_zec: Option<String>,
    /// A funding amount of zero was given.
    zero_funding: bool,
}

impl Said {
    /// Whether the message says anything the parser reads.
    fn anything(&self) -> bool {
        !(self.amounts.is_empty()
            && self.week_or_month.is_empty()
            && self.addresses.is_empty()
            && self.removed.is_empty()
            && self.other_chain.is_empty()
            && self.other_removed.is_empty()
            && self.bad_addresses.is_empty()
            && self.topic.is_none()
            && self.expiry.is_none()
            && !self.past_expiry
            && self.slippage_bps.is_none()
            && self.too_precise.is_empty()
            && self.counts.is_empty()
            && self.unmarked.is_empty()
            && self.agent.is_none()
            && !self.agent_conflict
            && self.funding_zec.is_none()
            && !self.zero_funding)
    }

    fn set_expiry(&mut self, at: u64, now: u64) {
        if at > now {
            self.expiry = Some(at);
        } else {
            self.past_expiry = true;
        }
    }
}

fn push_new(l: &mut Vec<String>, s: &str) {
    if !l.iter().any(|x| x == s) {
        l.push(s.to_string());
    }
}

fn classify_after(toks: &[Tok], from: usize) -> Option<Kind> {
    let mut seen_day = false;
    let mut seen_total = false;
    let mut seen_per = false;
    for t in toks.iter().skip(from).take(5) {
        if is_number(&t.low) || is_address(&t.raw) {
            break;
        }
        let w = t.low.as_str();
        seen_day |= DAY_WORDS.contains(&w);
        seen_total |= TOTAL_WORDS.contains(&w);
        seen_per |= PER_WORDS.contains(&w);
        if t.ends {
            break;
        }
    }
    if seen_day {
        Some(Kind::Daily)
    } else if seen_total {
        Some(Kind::Total)
    } else if seen_per {
        Some(Kind::Per)
    } else {
        None
    }
}

/// The words of the phrase before `at`, nearest first: up to `n`, stopping at the end of a
/// phrase, a number or an address.
fn before(toks: &[Tok], at: usize, n: usize) -> impl Iterator<Item = &Tok> {
    toks[at.saturating_sub(n)..at]
        .iter()
        .rev()
        .take_while(|t| !(is_number(&t.low) || is_address(&t.raw) || t.ends))
}

fn classify_before(toks: &[Tok], at: usize) -> Option<Kind> {
    for t in before(toks, at, 4) {
        let w = t.low.as_str();
        if DAY_WORDS.contains(&w) {
            return Some(Kind::Daily);
        }
        if TOTAL_WORDS.contains(&w) {
            return Some(Kind::Total);
        }
        if PER_WORDS.contains(&w) || w == "per" {
            return Some(Kind::Per);
        }
    }
    None
}

/// A money word right before the number at `at`: `at most 3`, `limit 3`, `make it 3`. A limit
/// word alone does not make a bare number money: in `0.01 each for 2 hires`, 2 counts hires.
fn money_before(toks: &[Tok], at: usize) -> bool {
    before(toks, at, 3).any(|t| MONEY_WORDS.contains(&t.low.as_str()))
}

/// Whether the address at `at` stands in a phrase that takes it off the list: `remove tmA`,
/// `stop paying tmA`, `not tmA`, `tmA is no longer approved`. An address in a list shares the
/// list's verb: `remove tmA and tmB`.
fn removing(toks: &[Tok], at: usize) -> bool {
    let mut seen_word = false;
    for t in toks[..at].iter().rev() {
        if is_address(&t.raw) {
            if seen_word {
                break;
            }
            continue;
        }
        if t.ends || is_number(&t.low) {
            break;
        }
        let w = t.low.as_str();
        if REMOVE_WORDS.contains(&w) {
            return true;
        }
        if ADD_WORDS.contains(&w) {
            return false;
        }
        if !LINK_WORDS.contains(&w) {
            seen_word = true;
        }
    }
    if toks[at].ends {
        return false;
    }
    for t in &toks[at + 1..] {
        let w = t.low.as_str();
        if is_address(&t.raw) || is_number(w) || CLAUSE_STOPS.contains(&w) {
            break;
        }
        if REMOVE_WORDS.contains(&w) {
            return true;
        }
        if t.ends {
            break;
        }
    }
    false
}

/// Whether the word at `at` is negated in its phrase: `don't let it swap`.
fn negated(toks: &[Tok], at: usize) -> bool {
    before(toks, at, 3).any(|t| NEGATIONS.contains(&t.low.as_str()))
}

const TOPIC_STOP: &[&str] = &[
    "at", "up", "upto", "until", "till", "for", "with", "only", "to", "and", "but", "under",
    "below", "max", "maximum", "no", "per", "a", "within", "from", "pay", "paying", "each",
    "daily", "spend", "by", "of", "zec", "taz", "never", "not", "is", "are", "if",
];

fn topic_at(toks: &[Tok], at: usize) -> Option<String> {
    let mut words = Vec::new();
    for (k, t) in toks.iter().enumerate().skip(at + 1) {
        let w = t.low.as_str();
        if is_number(w) || is_address(&t.raw) || TOPIC_STOP.contains(&w) {
            break;
        }
        if !(words.is_empty() && (w == "the" || w == "our" || w == "my")) {
            words.push(t.raw.clone());
        }
        if t.ends || words.len() >= 8 || k > at + 10 {
            break;
        }
    }
    (!words.is_empty()).then(|| words.join(" "))
}

fn parse_date(s: &str) -> Option<u64> {
    let mut it = s.split('-');
    let (y, m, d) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return None;
    }
    let (y, m, d): (i64, u32, u32) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) || y < 1970 {
        return None;
    }
    Some((days_from_civil(y, m, d) as u64) * DAY)
}

/// `march`, `mar`, `sept`: the month's number.
fn month_of(s: &str) -> Option<u32> {
    let s = s.trim_end_matches('.');
    MONTHS
        .iter()
        .position(|m| {
            *m == s || (s.len() == 3 && m.starts_with(s)) || (s == "sept" && *m == "september")
        })
        .map(|i| i as u32 + 1)
}

/// `5`, `5th`, `21st`: a day of a month.
fn day_of(s: &str) -> Option<u32> {
    let n = ["st", "nd", "rd", "th"]
        .iter()
        .find_map(|x| s.strip_suffix(x))
        .unwrap_or(s);
    if n.is_empty() || n.len() > 2 || !n.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    n.parse().ok().filter(|d| (1..=31).contains(d))
}

/// A year a date names: four digits from 1970 to 2199.
fn year_of(s: &str) -> Option<i64> {
    if s.len() != 4 || !s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|y| (1970..=2199).contains(y))
}

/// A date in words at `at`: `March 2027` (the month's end), `March 5, 2027`, `5 March 2027`,
/// `5th of March`, `March 5` (this year's, or next year's once passed). A month name alone is
/// no date (`may`). Returns the time and the number of words read.
fn date_at(toks: &[Tok], at: usize, now: u64) -> Option<(u64, usize)> {
    let get = |k: usize| toks.get(k).map(|t| t.low.as_str());
    let (m, day, mut k) = if let Some(m) = month_of(&toks[at].low) {
        match get(at + 1).and_then(day_of) {
            Some(d) => (m, Some(d), at + 2),
            None => (m, None, at + 1),
        }
    } else {
        let d = day_of(&toks[at].low)?;
        let mut k = at + 1;
        if get(k) == Some("of") {
            k += 1;
        }
        (get(k).and_then(month_of)?, Some(d), k + 1)
    };
    let year = get(k).and_then(year_of);
    if year.is_some() {
        k += 1;
    }
    let (this_year, _, _) = civil_from_days((now / DAY) as i64);
    let on =
        |y: i64, d: u32| (d <= days_in_month(y, m)).then(|| days_from_civil(y, m, d) as u64 * DAY);
    let time = match (day, year) {
        (Some(d), Some(y)) => on(y, d)?,
        (None, Some(y)) => {
            let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            days_from_civil(ny, nm, 1) as u64 * DAY
        }
        (Some(d), None) => match on(this_year, d)? {
            t if t > now => t,
            _ => on(this_year + 1, d)?,
        },
        (None, None) => return None,
    };
    Some((time, k - at))
}

/// A compressed secp256k1 public key in hex (66 characters, `02` or `03` first), lowercased.
fn agent_key(s: &str) -> Option<String> {
    let low = s.to_ascii_lowercase();
    (low.len() == 66
        && (low.starts_with("02") || low.starts_with("03"))
        && low.chars().all(|c| c.is_ascii_hexdigit())
        && PubKey::from_hex(&low).is_ok())
    .then_some(low)
}

const FUND_WORDS: &[&str] = &[
    "fund",
    "funds",
    "funded",
    "funding",
    "fundit",
    "allowance",
    "deposit",
    "deposits",
    "deposited",
    "depositing",
    "topup",
    "top-up",
    "prefund",
    "load",
];

/// A funding phrase right before the number at `at`: `fund 0.01`, `fund it with 0.02`,
/// `allowance 0.01`, `deposit 0.01`, `top up 0.05`, `put in 0.01`.
/// A limit word nearer the number than the funding word makes it a limit: `daily allowance 0.01`.
fn funding_before(toks: &[Tok], at: usize) -> bool {
    let words: Vec<&str> = before(toks, at, 4).map(|t| t.low.as_str()).collect();
    for (n, w) in words.iter().enumerate() {
        let next = words.get(n + 1).copied();
        if FUND_WORDS.contains(w)
            || (*w == "up" && next == Some("top"))
            || (*w == "in" && next == Some("put"))
        {
            return true;
        }
        if DAY_WORDS.contains(w) || TOTAL_WORDS.contains(w) || PER_WORDS.contains(w) || *w == "per"
        {
            return false;
        }
    }
    false
}

/// A lifetime in words at `at`: `two weeks`, `a month` after `for` or `last`, `a fortnight`.
/// Not after `per`, `every` or `each`, and `a day` alone is no lifetime (`0.01 a day`).
fn lifetime_in_words(toks: &[Tok], at: usize) -> Option<u64> {
    let w = toks[at].low.as_str();
    let (_, unit) = DURATION_WORDS
        .iter()
        .find(|(d, _)| Some(*d) == toks.get(at + 1).map(|t| t.low.as_str()))?;
    let prev = at.checked_sub(1).map(|k| toks[k].low.as_str());
    if matches!(prev, Some("per" | "every" | "each")) {
        return None;
    }
    let n = match NUMBER_WORDS.iter().position(|n| *n == w) {
        Some(k) => k as u64 + 1,
        None if matches!(w, "a" | "an") && prev.is_some_and(|p| LIFETIME_WORDS.contains(&p)) => 1,
        None => return None,
    };
    Some(n * unit)
}

/// The end of the month named alone at `at` after `end of` or `until`: `until March`, `end of
/// March` (this year's, or next year's once passed).
fn month_end_at(toks: &[Tok], at: usize, now: u64) -> Option<u64> {
    let m = month_of(&toks[at].low)?;
    let word = |k: usize| {
        at.checked_sub(k)
            .map(|k| toks[k].low.as_str())
            .unwrap_or_default()
    };
    let end_of = word(1) == "of" && word(2) == "end";
    if !end_of && !UNTIL_WORDS.contains(&word(1)) {
        return None;
    }
    let (this_year, _, _) = civil_from_days((now / DAY) as i64);
    let end = |y: i64| {
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        days_from_civil(ny, nm, 1) as u64 * DAY
    };
    Some(match end(this_year) {
        t if t > now => t,
        _ => end(this_year + 1),
    })
}

/// Whether the owner's `text` takes addresses off: a removing word with an address or a word for
/// the addresses (`remove the seller`, `drop tm...`).
pub fn takes_addresses_off(text: &str) -> bool {
    let toks = tokenize(text);
    let removing = toks.iter().any(|t| REMOVE_WORDS.contains(&t.low.as_str()));
    let names = toks
        .iter()
        .any(|t| ADDRESS_WORDS.contains(&t.low.as_str()) || is_address(&t.raw));
    removing && names
}

fn read(text: &str, now: u64) -> Said {
    let toks = tokenize(text);
    let low = text.to_lowercase();
    let mut said = Said {
        replace: toks.iter().any(|t| REPLACE_WORDS.contains(&t.low.as_str()))
            && !toks.iter().any(|t| JOIN_WORDS.contains(&t.low.as_str())),
        ..Said::default()
    };
    let mut i = 0;
    while i < toks.len() {
        let t = &toks[i];
        // An agent key in the owner's words is not read: the agent pairs with the draft.
        if agent_key(&t.raw).is_some() {
            i += 1;
            continue;
        }
        if let Some(valid) = t_address(&t.raw) {
            if !valid {
                push_new(&mut said.bad_addresses, &t.raw);
            } else {
                if t.raw.starts_with("t1") || t.raw.starts_with("t3") {
                    push_new(&mut said.mainnet, &t.raw);
                }
                if removing(&toks, i) {
                    push_new(&mut said.removed, &t.raw);
                } else {
                    push_new(&mut said.addresses, &t.raw);
                }
            }
            i += 1;
            continue;
        }
        if other_chain_address(&t.raw) {
            if removing(&toks, i) {
                push_new(&mut said.other_removed, &t.raw);
            } else {
                push_new(&mut said.other_chain, &t.raw);
            }
            i += 1;
            continue;
        }
        if let Some(at) = parse_date(&t.low) {
            said.set_expiry(at, now);
            i += 1;
            continue;
        }
        if let Some((at, used)) = date_at(&toks, i, now) {
            said.set_expiry(at, now);
            i += used;
            continue;
        }
        if let Some(at) = month_end_at(&toks, i, now) {
            said.expiry = Some(at);
            i += 1;
            continue;
        }
        if let Some(span) = lifetime_in_words(&toks, i) {
            said.expiry = Some(now + span);
            i += 2;
            continue;
        }
        if (t.low == "about" || t.low == "on" || t.low == "regarding") && said.topic.is_none() {
            said.topic = topic_at(&toks, i);
        }
        // "Change the topic to vault risk", "topic: vault risk", "subject is audits".
        if (t.low == "topic" || t.low == "subject") && said.topic.is_none() {
            let mut at = i;
            while toks
                .get(at + 1)
                .is_some_and(|n| matches!(n.low.as_str(), "to" | "is" | "be" | "=" | ":"))
            {
                at += 1;
            }
            said.topic = topic_at(&toks, at);
        }
        if !is_number(&t.low) {
            i += 1;
            continue;
        }
        let next = toks.get(i + 1).map(|t| t.low.as_str()).unwrap_or_default();
        if next == "%" || next == "percent" {
            if let Ok(v) = t.low.parse::<f64>() {
                said.slippage_bps = Some((v * 100.0).round().clamp(0.0, 10_000.0) as u64);
            }
            i += 2;
            continue;
        }
        if next == "bps" || next == "bp" || next == "basis" {
            if let Ok(v) = t.low.parse::<u64>() {
                said.slippage_bps = Some(v.min(10_000));
            }
            i += 2;
            continue;
        }
        if let Some((_, unit)) = DURATION_WORDS.iter().find(|(w, _)| *w == next) {
            if let Ok(n) = t.low.parse::<u64>() {
                said.expiry = Some(now + n.min(36_500 * 24) * unit);
            }
            i += 2;
            continue;
        }
        let zat_unit = matches!(next, "zat" | "zats" | "zatoshi" | "zatoshis");
        let zec_unit = matches!(next, "zec" | "taz");
        // A funding amount: what goes into the wallet, never a limit.
        let unit_less_count = !zat_unit
            && !zec_unit
            && (COUNT_PLURALS.contains(&next) || COUNT_SINGULARS.contains(&next));
        if funding_before(&toks, i) && !unit_less_count {
            let unit_len = usize::from(zat_unit || zec_unit);
            let after = i + 1 + unit_len;
            if classify_after(&toks, after).is_none() {
                let parsed = if zat_unit {
                    t.low.parse::<u64>().ok()
                } else {
                    units::parse_zec(&t.low).ok()
                };
                match parsed {
                    Some(0) => said.zero_funding = true,
                    Some(z) => said.funding_zec = Some(units::format_zec(z)),
                    None => said.too_precise.push(t.raw.clone()),
                }
                i = after;
                continue;
            }
        }
        if !zat_unit && !zec_unit {
            let whole = !t.low.contains('.');
            let money = money_before(&toks, i);
            // A day or a year of a date, not an amount: `March 5`, `until 2027`.
            let after_month = i > 0 && month_of(&toks[i - 1].low).is_some();
            if after_month || (year_of(&t.low).is_some() && !money) {
                i += 1;
                continue;
            }
            let then = toks.get(i + 2).map(|t| t.low.as_str()).unwrap_or_default();
            if COUNT_PLURALS.contains(&next)
                || (whole && COUNT_SINGULARS.contains(&next) && !matches!(then, "limit" | "cap"))
            {
                said.counts.push(format!("{} {}", t.raw, toks[i + 1].raw));
                i += 2;
                continue;
            }
            if whole && !money && classify_after(&toks, i + 1).is_none() {
                said.unmarked.push(t.raw.clone());
                i += 1;
                continue;
            }
        }
        let (zat, unit_len) = if zat_unit {
            match t.low.parse::<u64>() {
                Ok(z) => (z, 1),
                Err(_) => {
                    said.too_precise.push(t.raw.clone());
                    i += 2;
                    continue;
                }
            }
        } else {
            let unit_len = usize::from(zec_unit);
            match units::parse_zec(&t.low) {
                Ok(z) => (z, unit_len),
                Err(_) => {
                    said.too_precise.push(t.raw.clone());
                    i += 1 + unit_len;
                    continue;
                }
            }
        };
        let after = i + 1 + unit_len;
        let window: Vec<&str> = toks
            .iter()
            .skip(after)
            .take(3)
            .map(|t| t.low.as_str())
            .collect();
        if window
            .iter()
            .any(|w| matches!(*w, "week" | "month" | "weekly" | "monthly"))
        {
            said.week_or_month.push(zat);
        } else {
            let kind = classify_after(&toks, after).or_else(|| classify_before(&toks, i));
            said.amounts.push((kind, zat));
        }
        i = after;
    }
    if said.expiry.is_none() {
        if low.contains("end of the month")
            || low.contains("end of month")
            || low.contains("end of this month")
        {
            let (y, m, _) = civil_from_days((now / DAY) as i64);
            let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            said.expiry = Some(days_from_civil(ny, nm, 1) as u64 * DAY - 1);
        } else if low.contains("end of the year")
            || low.contains("end of year")
            || low.contains("end of this year")
        {
            let (y, _, _) = civil_from_days((now / DAY) as i64);
            said.expiry = Some(days_from_civil(y + 1, 1, 1) as u64 * DAY - 1);
        } else if low.contains("never expire")
            || low.contains("no expiry")
            || low.contains("no end date")
            || low.contains("no expiration")
        {
            said.expiry = Some(NEVER);
        }
    }
    // Two different agent keys: which one is meant is not clear, so neither is taken.
    if said.agent_conflict {
        said.agent = None;
    }
    said
}

const SWAP_WORDS: &[&str] = &[
    "swap",
    "swaps",
    "swapping",
    "swapped",
    "exchange",
    "exchanges",
    "exchanging",
    "convert",
    "converts",
    "converting",
    "conversion",
    "conversions",
];
const REPORT_WORDS: &[&str] = &[
    "research",
    "report",
    "reports",
    "data",
    "analysis",
    "analyses",
    "analytics",
    "analyst",
    "analysts",
    "paper",
    "papers",
    "study",
    "studies",
];
const INVOICE_WORDS: &[&str] = &[
    "vendor",
    "vendors",
    "supplier",
    "suppliers",
    "invoice",
    "invoices",
    "bill",
    "bills",
    "contractor",
    "contractors",
];

/// The policies a text names, in order of precedence: swaps, reports, invoices. A word counts
/// whole and not negated: `don't let it swap` names no swaps, `billion` names no bill.
fn named_policies(text: &str) -> Vec<&'static str> {
    let toks = tokenize(text);
    let has = |words: &[&str]| {
        toks.iter()
            .enumerate()
            .any(|(k, t)| words.contains(&t.low.as_str()) && !negated(&toks, k))
    };
    [
        ("swaps", SWAP_WORDS),
        ("reports", REPORT_WORDS),
        ("invoices", INVOICE_WORDS),
    ]
    .into_iter()
    .filter(|(_, words)| has(words))
    .map(|(p, _)| p)
    .collect()
}

/// Whether a text asks to switch: `instead`, `switch to`, `actually`.
fn asks_switch(text: &str) -> bool {
    tokenize(text)
        .iter()
        .any(|t| SWITCH_WORDS.contains(&t.low.as_str()))
}

/// A policy in the owner's words.
fn policy_words(policy: &str) -> &'static str {
    match policy {
        "reports" => "research reports",
        "swaps" => "swaps",
        _ => "vendor payments",
    }
}

/// The parameters of a fresh draft: the policy's example values with an end date 30 days ahead.
fn default_params(policy: &str, now: u64) -> Map<String, Value> {
    let expires = now + DEFAULT_DAYS * DAY;
    let v = match policy {
        "reports" => json!({
            "operations": ["transfer"],
            "tokens": ["ZEC"],
            "expires_at": expires,
            "lifetime_spending_limit": 5_000_000,
            "daily_spending_limit": 1_000_000,
            "daily_volume_limit": 1_500_000,
            "evidence_sellers": [],
            "report_limit": 300_000,
            "topic": "",
            "question": "Does this report answer the owner's request?",
            "deny_below": 3_000,
            "allow_above": 8_000
        }),
        "swaps" => json!({
            "operations": ["swap"],
            "tokens": ["ZEC"],
            "expires_at": expires,
            "payment_limit": 2_000_000,
            "lifetime_spending_limit": 10_000_000,
            "daily_spending_limit": 5_000_000,
            "daily_volume_limit": 7_500_000,
            "assets_out": ["nep141:usdc-sol"],
            "recipients": [],
            "max_slippage_bps": 100,
            "swap_window_seconds": 3_600,
            "max_refund_fee": 50_000
        }),
        _ => json!({
            "payment_limit": 2_000_000,
            "lifetime_spending_limit": 10_000_000,
            "destinations": []
        }),
    };
    v.as_object().expect("object").clone()
}

/// The parameter names of a policy: per payment, daily, total, destinations.
fn keys_of(
    policy: &str,
) -> (
    &'static str,
    Option<&'static str>,
    &'static str,
    &'static str,
) {
    match policy {
        "reports" => (
            "report_limit",
            Some("daily_spending_limit"),
            "lifetime_spending_limit",
            "evidence_sellers",
        ),
        "swaps" => (
            "payment_limit",
            Some("daily_spending_limit"),
            "lifetime_spending_limit",
            "recipients",
        ),
        _ => (
            "payment_limit",
            None,
            "lifetime_spending_limit",
            "destinations",
        ),
    }
}

fn zec(zat: u64) -> String {
    format!("{} ZEC", units::format_zec(zat))
}

fn int(p: &Map<String, Value>, k: &str) -> u64 {
    p.get(k).and_then(Value::as_u64).unwrap_or_default()
}

fn list(p: &Map<String, Value>, k: &str) -> Vec<String> {
    p.get(k)
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn short(addr: &str) -> String {
    format!("{}…", addr.chars().take(4).collect::<String>())
}

fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// Note prefixes of the assumptions a later message may answer.
const NOTE_PER: &str = "No per-payment limit given";
const NOTE_DAILY: &str = "No daily limit given";
const NOTE_TOTAL: &str = "No total limit given";
const NOTE_DEST: &str = "No address given";
const NOTE_TOPIC: &str = "No topic given";
const NOTE_EXPIRY: &str = "No end date given";

/// The values a text gives: its numbers (written plainly: `.50` is `0.5`), every address and
/// agent key, and every other long word with a digit, as written. A restatement of the owner's
/// words may give only values the owner's words or the current draft give.
pub fn values_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for t in tokenize(text) {
        if let Some(k) = agent_key(&t.raw) {
            out.push(k);
        } else if is_address(&t.raw)
            || (t.raw.chars().count() >= 20 && t.raw.chars().any(|c| c.is_ascii_digit()))
        {
            out.push(t.raw.clone());
        } else {
            for piece in t.low.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
                let piece = piece.trim_end_matches('.');
                if !piece.chars().any(|c| c.is_ascii_digit()) {
                    continue;
                }
                out.push(if is_number(piece) {
                    plain_number(piece)
                } else {
                    piece.to_string()
                });
            }
        }
    }
    out
}

/// A decimal number without leading or trailing zeros: `007.50` is `7.5`, `.5` is `0.5`.
fn plain_number(s: &str) -> String {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    let int = match int.trim_start_matches('0') {
        "" => "0",
        i => i,
    };
    match frac.trim_end_matches('0') {
        "" => int.to_string(),
        f => format!("{int}.{f}"),
    }
}

/// The draft in one line, as the model that restates a follow-up sees it: its kind, its rows,
/// its agent key and its funding.
pub fn summary(d: &Draft) -> String {
    let mut parts = vec![format!("a policy for {}", policy_words(&d.policy_id))];
    for r in workflow(&d.policy_id, &d.params) {
        let v = match &r.value {
            Value::String(s) => s.clone(),
            Value::Array(l) => and_list(
                &l.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect::<Vec<_>>(),
            ),
            other => other.to_string(),
        };
        parts.push(format!("{}: {v}", r.label));
    }
    if let Some(k) = &d.agent {
        parts.push(format!("agent key {k}"));
    }
    if let Some(f) = &d.funding_zec {
        parts.push(format!("fund {f} ZEC"));
    }
    parts.join("; ")
}

/// Puts the owner's own words back as the draft's last owner message, and the restatement the
/// reader read in their place beside them.
pub fn keep_owner_words(d: &mut Draft, original: &str, read_as: &str) {
    if let Some(m) = d.conversation.iter_mut().rev().find(|m| m.role == "owner") {
        m.text = original.trim().to_string();
        m.read_as = (read_as.trim() != m.text).then(|| read_as.trim().to_string());
    }
}

/// A new draft from the owner's text, or the next revision of `previous` from a follow-up; none
/// when the text says nothing the parser reads.
pub fn draft_from_text(text: &str, previous: Option<&Draft>) -> Option<Draft> {
    draft_at(text, previous, crate::now())
}

pub fn draft_at(text: &str, previous: Option<&Draft>, now: u64) -> Option<Draft> {
    let text = text.trim();
    let named = named_policies(text);
    if !read(text, now).anything() && named.is_empty() {
        return None;
    }
    let Some(prev) = previous else {
        let policy = named.first().copied().unwrap_or("invoices");
        return Some(step(text, None, now, policy, Vec::new()));
    };
    // A follow-up keeps the policy unless it asks to switch to another one; a signed draft
    // keeps its policy, as its wallet does.
    let signed = prev.wallet.is_some();
    let other = named
        .first()
        .copied()
        .filter(|_| !named.contains(&prev.policy_id.as_str()));
    match other {
        Some(n) if !signed && asks_switch(text) => {
            // The owner's messages again, one by one, for the new policy: what they corrected
            // or removed stays corrected or removed.
            let mut acc: Option<Draft> = None;
            for m in prev.conversation.iter().filter(|m| m.role == "owner") {
                let said = m.read_as.as_deref().unwrap_or(&m.text);
                acc = Some(step(said, acc.as_ref(), now, n, Vec::new()));
            }
            let switched = format!("Switched to {}.", policy_words(n));
            let d = step(text, acc.as_ref(), now, n, vec![switched]);
            Some(adopt(d, prev, text, now))
        }
        Some(n) => {
            let hint = if signed {
                format!(
                    "A signed policy keeps its kind: start a new policy for {}.",
                    policy_words(n)
                )
            } else {
                format!(
                    "This stays a policy for {}. Say \"switch to {}\" to change it.",
                    policy_words(&prev.policy_id),
                    policy_words(n)
                )
            };
            let policy = prev.policy_id.clone();
            Some(step(text, Some(prev), now, &policy, vec![hint]))
        }
        None => {
            let policy = prev.policy_id.clone();
            Some(step(text, Some(prev), now, &policy, Vec::new()))
        }
    }
}

/// A draft replayed for another policy, made the next revision of `prev`.
fn adopt(mut d: Draft, prev: &Draft, text: &str, now: u64) -> Draft {
    d.id = prev.id.clone();
    d.revision = prev.revision + 1;
    d.created_at = prev.created_at.clone();
    d.wallet = prev.wallet.clone();
    d.signed_revision = prev.signed_revision;
    d.pairing = prev.pairing.clone().or(d.pairing);
    let mut conversation = prev.conversation.clone();
    conversation.push(Message {
        role: "owner".into(),
        text: text.to_string(),
        read_as: None,
    });
    conversation.push(Message {
        role: "allowit".into(),
        text: format!(
            "{}{}",
            reply(&d.policy_id, &d.params, true),
            mentions(&read(text, now), d.agent.as_deref())
        ),
        read_as: None,
    });
    d.conversation = conversation;
    d
}

/// Applies one message to `previous` (or to `policy`'s defaults) for `policy`.
fn step(text: &str, previous: Option<&Draft>, now: u64, policy: &str, extra: Vec<String>) -> Draft {
    let first = previous.is_none();
    let (mut params, mut notes) = match previous {
        Some(p) => (p.params.clone(), p.notes.clone()),
        None => (default_params(policy, now), Vec::new()),
    };
    let said = read(text, now);
    let (per_k, daily_k, total_k, dest_k) = keys_of(policy);
    // Notes about what this message says replace the earlier ones; assumptions it answers go.
    let mut fresh: Vec<String> = extra;

    // Amounts: a classified amount goes to its limit; an unclassified one fills the first of
    // per payment, daily, total that this message leaves unset. Two amounts of one kind are
    // said, the later one used.
    let mut per = None;
    let mut daily = None;
    let mut total = None;
    for (kind, zat) in said.amounts.iter().filter(|(k, _)| k.is_some()) {
        let kind = kind.expect("classified");
        let slot = match kind {
            Kind::Per => &mut per,
            Kind::Daily => &mut daily,
            Kind::Total => &mut total,
        };
        if let Some(old) = *slot
            && old != *zat
        {
            fresh.push(format!(
                "Two {} limits were given ({} and {}): {} is used.",
                kind.word(),
                zec(old),
                zec(*zat),
                zec(*zat)
            ));
        }
        *slot = Some(*zat);
    }
    for (_, zat) in said.amounts.iter().filter(|(k, _)| k.is_none()) {
        if per.is_none() {
            per = Some(*zat);
        } else if daily.is_none() && daily_k.is_some() {
            daily = Some(*zat);
        } else if total.is_none() {
            total = Some(*zat);
        }
    }
    if let Some(z) = per {
        params.insert(per_k.into(), json!(z));
        notes.retain(|n| !n.starts_with(NOTE_PER));
    }
    let per_note_at = notes.len();
    match (daily_k, daily) {
        (Some(k), Some(z)) => {
            params.insert(k.into(), json!(z));
            notes.retain(|n| !n.starts_with(NOTE_DAILY));
        }
        (Some(k), None) if first => {
            let floor = per.unwrap_or_default();
            if int(&params, k) < floor {
                params.insert(k.into(), json!(floor));
            }
            if let Some(t) = total.filter(|t| int(&params, k) > *t) {
                params.insert(k.into(), json!(t));
            }
            notes.push(format!("{NOTE_DAILY}: set to {}.", zec(int(&params, k))));
        }
        (None, Some(z)) => fresh.push(format!(
            "This policy has no daily limit: {} a day was not applied. Set a total limit instead.",
            zec(z)
        )),
        _ => {}
    }
    if let Some(z) = total {
        params.insert(total_k.into(), json!(z));
        notes.retain(|n| !n.starts_with(NOTE_TOTAL));
    } else if first {
        let floor = daily_k
            .map(|k| int(&params, k))
            .unwrap_or_default()
            .max(int(&params, per_k));
        if int(&params, total_k) < floor {
            params.insert(total_k.into(), json!(floor));
        }
        notes.push(format!(
            "{NOTE_TOTAL}: set to {}.",
            zec(int(&params, total_k))
        ));
    }
    if per.is_none() && first {
        // An unsaid per-payment limit never exceeds the limits the owner gave.
        let cap = daily_k
            .map(|k| int(&params, k))
            .unwrap_or(u64::MAX)
            .min(int(&params, total_k));
        if int(&params, per_k) > cap {
            params.insert(per_k.into(), json!(cap));
        }
        notes.insert(
            per_note_at,
            format!("{NOTE_PER}: set to {}.", zec(int(&params, per_k))),
        );
    }
    for z in &said.week_or_month {
        fresh.push(format!(
            "There is no weekly or monthly limit: {} was not applied.",
            zec(*z)
        ));
    }
    for s in &said.too_precise {
        fresh.push(format!(
            "{s} is not an amount in ZEC (at most 8 decimals): ignored."
        ));
    }
    for c in &said.counts {
        fresh.push(format!(
            "\"{c}\" is a count, not an amount: ignored. Limits are in ZEC."
        ));
    }
    for n in &said.unmarked {
        fresh.push(format!(
            "{n} has no unit: ignored. Write {n} ZEC to set a limit."
        ));
    }
    // Limits that contradict each other are said, not silently changed.
    let per_v = int(&params, per_k);
    let total_v = int(&params, total_k);
    if let Some(k) = daily_k {
        let daily_v = int(&params, k);
        if per_v > daily_v {
            fresh.push(format!(
                "The per-payment limit is above the daily limit: no payment above {} can go through.",
                zec(daily_v)
            ));
        }
        if daily_v > total_v {
            fresh.push(format!(
                "The daily limit is above the total limit: the agent stops at {} in all.",
                zec(total_v)
            ));
        }
        // The daily volume bounds the spending and the fees of a day: half again the spending.
        params.insert(
            "daily_volume_limit".into(),
            json!(daily_v.saturating_add(daily_v / 2)),
        );
    } else if per_v > total_v {
        fresh.push(format!(
            "The per-payment limit is above the total limit: the agent stops at {} in all.",
            zec(total_v)
        ));
    }

    // Addresses: each one is added or taken off by its own phrase; `only`/`instead` with new
    // addresses replaces the list.
    let (adds, removes, strays) = if policy == "swaps" {
        (&said.other_chain, &said.other_removed, &said.addresses)
    } else {
        (&said.addresses, &said.removed, &said.other_chain)
    };
    if !adds.is_empty() || !removes.is_empty() {
        let mut current = list(&params, dest_k);
        current.retain(|a| !removes.contains(a));
        if said.replace && !adds.is_empty() {
            current.clear();
        }
        for a in adds {
            push_new(&mut current, a);
        }
        params.insert(dest_k.into(), json!(current));
        notes.retain(|n| !n.starts_with(NOTE_DEST));
    }
    if policy == "swaps" {
        if !strays.is_empty() || !said.removed.is_empty() {
            fresh.push(
                "Swaps pay out on the other chain: the Zcash addresses were not used as recipients."
                    .into(),
            );
        }
    } else {
        for a in strays {
            fresh.push(format!("{} is not a Zcash address: skipped.", short(a)));
        }
    }
    if list(&params, dest_k).is_empty() && !notes.iter().any(|n| n.starts_with(NOTE_DEST)) {
        notes.push(match policy {
            "swaps" => format!(
                "{NOTE_DEST}: add your payout addresses on the other chain before signing."
            ),
            "reports" => format!(
                "{NOTE_DEST}: add the seller's t-address before signing; the agent can pay no one yet."
            ),
            _ => format!(
                "{NOTE_DEST}: add the vendor's t-address before signing; the agent can pay no one yet."
            ),
        });
    }
    for a in &said.mainnet {
        fresh.push(format!(
            "{} is a mainnet address: this console runs on testnet.",
            short(a)
        ));
    }
    for a in &said.bad_addresses {
        fresh.push(format!("{} is not a valid address: skipped.", short(a)));
    }

    // Topic, for reports.
    if policy == "reports" {
        if let Some(t) = said.topic.clone() {
            params.insert(
                "question".into(),
                json!(format!("Does this report cover {t}?")),
            );
            params.insert("topic".into(), json!(t));
            notes.retain(|n| !n.starts_with(NOTE_TOPIC));
        } else if first {
            notes.push(format!(
                "{NOTE_TOPIC}: the agent may buy reports on any subject the seller lists."
            ));
        }
    }

    // End date, where the policy has one.
    if params.contains_key("expires_at") {
        if let Some(at) = said.expiry {
            params.insert("expires_at".into(), json!(at));
            notes.retain(|n| !n.starts_with(NOTE_EXPIRY));
        } else if first {
            notes.push(format!(
                "{NOTE_EXPIRY}: the permission ends on {}.",
                date(int(&params, "expires_at"))
            ));
        }
        if said.past_expiry {
            fresh.push("The date given has passed: the end date was not changed.".into());
        }
    } else if let Some(at) = said.expiry {
        fresh.push(format!(
            "This policy has no end date: {} was not applied.",
            date(at)
        ));
    }
    if let (true, Some(bps)) = (policy == "swaps", said.slippage_bps) {
        params.insert("max_slippage_bps".into(), json!(bps));
    }

    // The agent's key and the funding: a follow-up keeps them unless it gives new ones. A signed
    // policy keeps its agent.
    let prev_agent = previous.and_then(|p| p.agent.clone());
    let signed = previous.is_some_and(|p| p.wallet.is_some());
    let agent = match (&said.agent, signed) {
        (Some(k), true) if prev_agent.as_deref() != Some(k.as_str()) => {
            fresh.push(
                "A signed policy keeps its agent: start a new policy for another agent.".into(),
            );
            prev_agent
        }
        (Some(k), _) => Some(k.clone()),
        (None, _) => prev_agent,
    };
    let funding_zec = said
        .funding_zec
        .clone()
        .or_else(|| previous.and_then(|p| p.funding_zec.clone()));
    if said.zero_funding {
        fresh.push("A funding amount must be above 0 ZEC: ignored.".into());
    }
    if said.agent_conflict {
        fresh.push(NOTE_ONE_KEY.into());
    }

    // Notes about an earlier message's wording do not carry over; assumptions do.
    notes.retain(|n| {
        [
            NOTE_PER,
            NOTE_DAILY,
            NOTE_TOTAL,
            NOTE_DEST,
            NOTE_TOPIC,
            NOTE_EXPIRY,
        ]
        .iter()
        .any(|p| n.starts_with(p))
    });
    notes.extend(fresh);

    let stamp = rfc3339(now);
    let reply = format!(
        "{}{}",
        reply(policy, &params, previous.is_some()),
        mentions(&said, agent.as_deref())
    );
    let mut conversation = previous.map(|p| p.conversation.clone()).unwrap_or_default();
    conversation.push(Message {
        role: "owner".into(),
        text: text.to_string(),
        read_as: None,
    });
    conversation.push(Message {
        role: "allowit".into(),
        text: reply,
        read_as: None,
    });
    Draft {
        id: previous
            .map(|p| p.id.clone())
            .unwrap_or_else(|| format!("d_{}", hex::encode(rand::random::<[u8; 4]>()))),
        title: title(policy, &params),
        revision: previous.map_or(1, |p| p.revision + 1),
        created_at: previous.map_or_else(|| stamp.clone(), |p| p.created_at.clone()),
        updated_at: stamp,
        workflow: workflow(policy, &params),
        policy_id: policy.to_string(),
        params,
        notes,
        conversation,
        wallet: previous.and_then(|p| p.wallet.clone()),
        signed_revision: previous.and_then(|p| p.signed_revision),
        agent,
        pairing: previous
            .and_then(|p| p.pairing.clone())
            .or_else(|| Some(new_pairing())),
        funding_zec,
    }
}

/// A fresh pairing code: 16 random bytes in hex.
pub fn new_pairing() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// The values a drafting model gives for a policy, already checked (`gemini`): amounts in
/// zatoshi, addresses verbatim from the owner's words or the draft.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Values {
    pub per: Option<u64>,
    pub daily: Option<u64>,
    pub total: Option<u64>,
    pub addresses: Vec<String>,
    pub topic: Option<String>,
    pub expires_in_days: Option<u64>,
    pub funding_zec: Option<String>,
}

/// Whether `a` is an address `policy` can pay: a testnet t-address, or for swaps an address on
/// another chain.
pub fn address_for(policy: &str, a: &str) -> bool {
    if policy == "swaps" {
        other_chain_address(a)
    } else {
        t_address(a) == Some(true) && is_network_t_address(a)
    }
}

/// The draft a drafting model's full `v` makes for `policy`, as the next revision of `previous`
/// when given. A follow-up on a draft of the same policy keeps the draft's value for whatever
/// `v` leaves out (null), with the draft's note about it; otherwise unsaid values take the
/// policy's defaults with a note, as the reader's drafts do. An empty address list keeps the
/// draft's addresses unless the owner's `text` takes them off. The reply is the model's; the
/// conversation keeps the owner's `text`.
pub fn draft_from_values(
    policy: &str,
    v: &Values,
    text: &str,
    reply_text: &str,
    previous: Option<&Draft>,
    now: u64,
) -> Draft {
    let follow = previous.filter(|p| p.policy_id == policy);
    let mut params = follow.map_or_else(|| default_params(policy, now), |p| p.params.clone());
    let topic = v.topic.as_deref().map(str::trim).filter(|t| !t.is_empty());
    // The draft's notes about what this answer leaves unsaid still hold.
    let mut notes: Vec<String> = follow
        .map(|p| {
            p.notes
                .iter()
                .filter(|n| {
                    (n.starts_with(NOTE_PER) && v.per.is_none())
                        || (n.starts_with(NOTE_DAILY) && v.daily.is_none())
                        || (n.starts_with(NOTE_TOTAL) && v.total.is_none())
                        || (n.starts_with(NOTE_TOPIC) && topic.is_none())
                        || (n.starts_with(NOTE_EXPIRY) && v.expires_in_days.is_none())
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let first = follow.is_none();
    let (per_k, daily_k, total_k, dest_k) = keys_of(policy);
    if let Some(z) = v.per {
        params.insert(per_k.into(), json!(z));
    }
    if let (Some(k), Some(z)) = (daily_k, v.daily) {
        params.insert(k.into(), json!(z));
    }
    if let Some(z) = v.total {
        params.insert(total_k.into(), json!(z));
    }
    if let Some(k) = daily_k
        && v.daily.is_none()
        && first
    {
        let floor = v.per.unwrap_or_default();
        if int(&params, k) < floor {
            params.insert(k.into(), json!(floor));
        }
        if let Some(t) = v.total.filter(|t| int(&params, k) > *t) {
            params.insert(k.into(), json!(t));
        }
        notes.push(format!("{NOTE_DAILY}: set to {}.", zec(int(&params, k))));
    }
    if v.total.is_none() && first {
        let floor = daily_k
            .map(|k| int(&params, k))
            .unwrap_or_default()
            .max(int(&params, per_k));
        if int(&params, total_k) < floor {
            params.insert(total_k.into(), json!(floor));
        }
        notes.push(format!(
            "{NOTE_TOTAL}: set to {}.",
            zec(int(&params, total_k))
        ));
    }
    if v.per.is_none() && first {
        let cap = daily_k
            .map(|k| int(&params, k))
            .unwrap_or(u64::MAX)
            .min(int(&params, total_k));
        if int(&params, per_k) > cap {
            params.insert(per_k.into(), json!(cap));
        }
        notes.insert(
            0,
            format!("{NOTE_PER}: set to {}.", zec(int(&params, per_k))),
        );
    }
    let per_v = int(&params, per_k);
    let total_v = int(&params, total_k);
    if let Some(k) = daily_k {
        let daily_v = int(&params, k);
        if per_v > daily_v {
            notes.push(format!(
                "The per-payment limit is above the daily limit: no payment above {} can go through.",
                zec(daily_v)
            ));
        }
        if daily_v > total_v {
            notes.push(format!(
                "The daily limit is above the total limit: the agent stops at {} in all.",
                zec(total_v)
            ));
        }
        params.insert(
            "daily_volume_limit".into(),
            json!(daily_v.saturating_add(daily_v / 2)),
        );
    } else if per_v > total_v {
        notes.push(format!(
            "The per-payment limit is above the total limit: the agent stops at {} in all.",
            zec(total_v)
        ));
    }
    let mut addrs = Vec::new();
    for a in &v.addresses {
        push_new(&mut addrs, a);
    }
    if addrs.is_empty() && !first && !takes_addresses_off(text) {
        addrs = list(&params, dest_k);
    }
    params.insert(dest_k.into(), json!(addrs));
    if addrs.is_empty() {
        notes.push(match policy {
            "swaps" => format!(
                "{NOTE_DEST}: add your payout addresses on the other chain before signing."
            ),
            "reports" => format!(
                "{NOTE_DEST}: add the seller's t-address before signing; the agent can pay no one yet."
            ),
            _ => format!(
                "{NOTE_DEST}: add the vendor's t-address before signing; the agent can pay no one yet."
            ),
        });
    }
    if policy == "reports" {
        match topic {
            Some(t) => {
                params.insert(
                    "question".into(),
                    json!(format!("Does this report cover {t}?")),
                );
                params.insert("topic".into(), json!(t));
            }
            None if first => notes.push(format!(
                "{NOTE_TOPIC}: the agent may buy reports on any subject the seller lists."
            )),
            None => {}
        }
    }
    if params.contains_key("expires_at") {
        match v.expires_in_days {
            Some(n) => {
                params.insert("expires_at".into(), json!(now + n * DAY));
            }
            None if first => notes.push(format!(
                "{NOTE_EXPIRY}: the permission ends on {}.",
                date(int(&params, "expires_at"))
            )),
            None => {}
        }
    }
    let stamp = rfc3339(now);
    let mut conversation = previous.map(|p| p.conversation.clone()).unwrap_or_default();
    conversation.push(Message {
        role: "owner".into(),
        text: text.trim().to_string(),
        read_as: None,
    });
    conversation.push(Message {
        role: "allowit".into(),
        text: reply_text.to_string(),
        read_as: None,
    });
    Draft {
        id: previous
            .map(|p| p.id.clone())
            .unwrap_or_else(|| format!("d_{}", hex::encode(rand::random::<[u8; 4]>()))),
        title: title(policy, &params),
        revision: previous.map_or(1, |p| p.revision + 1),
        created_at: previous.map_or_else(|| stamp.clone(), |p| p.created_at.clone()),
        updated_at: stamp,
        workflow: workflow(policy, &params),
        policy_id: policy.to_string(),
        params,
        notes,
        conversation,
        wallet: previous.and_then(|p| p.wallet.clone()),
        signed_revision: previous.and_then(|p| p.signed_revision),
        agent: previous.and_then(|p| p.agent.clone()),
        pairing: previous
            .and_then(|p| p.pairing.clone())
            .or_else(|| Some(new_pairing())),
        funding_zec: v
            .funding_zec
            .clone()
            .or_else(|| previous.and_then(|p| p.funding_zec.clone())),
    }
}

/// The sentence of a reply that notes the agent's key.
fn agent_sentence(key: &str) -> String {
    format!(
        " Agent key {}…{} noted.",
        &key[..4.min(key.len())],
        &key[key.len().saturating_sub(2)..]
    )
}

/// What a reply adds for the agent's key and the funding given in this message: the key only
/// when the draft took it.
fn mentions(said: &Said, agent: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(k) = said.agent.as_deref().filter(|k| agent == Some(*k)) {
        out.push_str(&agent_sentence(k));
    }
    if let Some(f) = &said.funding_zec {
        out.push_str(&format!(" Funding: {f} ZEC."));
    }
    out
}

/// The note when a message gives more than one agent key.
pub const NOTE_ONE_KEY: &str = "Send just one agent key.";

/// Whether `a` and `b` agree on every amount the owner set: the per-payment, daily and total
/// limits (by their role, whatever the policy calls them), the address list, the funding and
/// the agent. A model's restatement may change the topic or the policy, never these.
pub fn same_money(a: &Draft, b: &Draft) -> bool {
    fn roles(d: &Draft) -> [Option<&Value>; 4] {
        let (per, daily, total, dest) = keys_of(&d.policy_id);
        [
            d.params.get(per),
            daily.and_then(|k| d.params.get(k)),
            d.params.get(total),
            d.params.get(dest),
        ]
    }
    roles(a) == roles(b) && a.funding_zec == b.funding_zec && a.agent == b.agent
}

/// The note when the owner gives their own key as the agent's.
pub const NOTE_OWN_KEY: &str = "That is your own key, not the agent's.";

/// Refuses `own` (the owner's key, hex) as the draft's agent: the agent goes back to
/// `previous` (none when that is the owner's key too), the reply stops noting it, and when
/// `text` (this message) gives the key a note says why.
pub fn refuse_agent(d: &mut Draft, own: &str, previous: Option<&str>, text: &str) {
    let own = own.to_ascii_lowercase();
    if d.agent.as_deref() != Some(own.as_str()) {
        return;
    }
    d.agent = previous.map(str::to_ascii_lowercase).filter(|k| *k != own);
    let sentence = agent_sentence(&own);
    if let Some(m) = d.conversation.last_mut().filter(|m| m.role == "allowit") {
        m.text = m.text.replace(&sentence, "");
    }
    if text.to_ascii_lowercase().contains(&own) && !d.notes.iter().any(|n| n == NOTE_OWN_KEY) {
        d.notes.push(NOTE_OWN_KEY.into());
    }
}

fn title_case(s: &str) -> String {
    s.split_whitespace()
        .map(|w| {
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn title(policy: &str, p: &Map<String, Value>) -> String {
    match policy {
        "reports" => {
            let topic = p.get("topic").and_then(Value::as_str).unwrap_or_default();
            if topic.is_empty() || topic.len() > 40 {
                "Research Supplier Payments".into()
            } else {
                format!("Research on {}", title_case(topic))
            }
        }
        "swaps" => "Swap ZEC".into(),
        _ => "Pay Approved Vendors".into(),
    }
}

fn workflow(policy: &str, p: &Map<String, Value>) -> Vec<Row> {
    let (per_k, daily_k, total_k, dest_k) = keys_of(policy);
    let row = |label: &str, value: Value| Row {
        label: label.into(),
        value,
    };
    let mut rows = vec![row(
        "Operations",
        json!(match policy {
            "reports" => "Buy research reports",
            "swaps" => "Swap ZEC to USDC on Solana",
            _ => "Pay invoices",
        }),
    )];
    rows.push(row("Per payment", json!(zec(int(p, per_k)))));
    if let Some(k) = daily_k {
        rows.push(row("Daily spending", json!(zec(int(p, k)))));
    }
    rows.push(row("Total", json!(zec(int(p, total_k)))));
    let dest = list(p, dest_k);
    rows.push(row(
        "Destinations",
        if !dest.is_empty() {
            json!(dest)
        } else if policy == "swaps" {
            json!("None yet: add your payout addresses")
        } else {
            json!("None yet: add an address before signing")
        },
    ));
    if policy == "reports" {
        let t = p.get("topic").and_then(Value::as_str).unwrap_or_default();
        rows.push(row(
            "Topic",
            json!(if t.is_empty() { "Any topic" } else { t }),
        ));
    }
    if policy == "swaps" {
        let bps = int(p, "max_slippage_bps");
        rows.push(row(
            "Max slippage",
            json!(format!("{}.{:02}%", bps / 100, bps % 100)),
        ));
    }
    if p.contains_key("expires_at") {
        let at = int(p, "expires_at");
        rows.push(row(
            "Expires at",
            json!(if at >= NEVER {
                "Never".into()
            } else {
                date(at)
            }),
        ));
    }
    rows
}

fn reply(policy: &str, p: &Map<String, Value>, followup: bool) -> String {
    let (per_k, daily_k, total_k, dest_k) = keys_of(policy);
    let lead = if followup { "Updated." } else { "Done." };
    let per = zec(int(p, per_k));
    let daily = daily_k.map(|k| zec(int(p, k))).unwrap_or_default();
    let total = zec(int(p, total_k));
    let dest: Vec<String> = list(p, dest_k).iter().map(|a| short(a)).collect();
    let body = match policy {
        "reports" => {
            let topic = p.get("topic").and_then(Value::as_str).unwrap_or_default();
            let about = if topic.is_empty() {
                String::new()
            } else {
                format!(" about {topic}")
            };
            let from = if dest.is_empty() {
                "but no seller is approved yet".to_string()
            } else {
                format!("only from {}", and_list(&dest))
            };
            format!(
                "The agent may buy research reports{about} up to {per} each and {daily} a day ({total} in total), {from}."
            )
        }
        "swaps" => {
            let to = if dest.is_empty() {
                " No payout address yet.".to_string()
            } else {
                format!(" Payouts go only to {}.", and_list(&dest))
            };
            format!(
                "The agent may swap ZEC to USDC on Solana, up to {per} per swap and {daily} a day ({total} in total).{to}"
            )
        }
        _ => {
            let to = if dest.is_empty() {
                "but no vendor is approved yet".to_string()
            } else {
                format!("only to {}", and_list(&dest))
            };
            format!("The agent may pay invoices up to {per} each and {total} in total, {to}.")
        }
    };
    format!("{lead} {body}")
}

// ----- dates -----

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a civil date (H. Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn date(secs: u64) -> String {
    let (y, m, d) = civil_from_days((secs / DAY) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `2026-12-20T15:35:00Z`.
pub fn rfc3339(secs: u64) -> String {
    let s = secs % DAY;
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        date(secs),
        s / 3600,
        s % 3600 / 60,
        s % 60
    )
}

// ----- the store -----

/// The drafts of this key store, newest last in memory, in `drafts.json`.
#[derive(Debug)]
pub struct DraftStore {
    path: PathBuf,
    drafts: Vec<Draft>,
    /// False for a store whose file could not be read: it refuses writes rather than overwrite
    /// drafts it never saw.
    writable: bool,
}

/// A write to a store whose `drafts.json` could not be read at start.
#[derive(Debug)]
pub struct Unavailable;

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("drafts cannot be saved: the console could not read drafts.json at start")
    }
}

impl std::error::Error for Unavailable {}

#[derive(Serialize, Deserialize)]
struct DraftFile {
    drafts: Vec<Draft>,
}

impl DraftStore {
    /// The drafts of the key store in `dir`; none when it has no `drafts.json`. A file that does
    /// not parse is moved aside to `drafts.json.corrupt-<unix time>` and the store starts empty:
    /// drafts are never worth a console that does not start.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("drafts.json");
        let drafts = match std::fs::read(&path) {
            Ok(b) => match serde_json::from_slice::<DraftFile>(&b) {
                Ok(f) => f.drafts,
                Err(e) => {
                    let aside = path.with_extension(format!("json.corrupt-{}", crate::now()));
                    std::fs::rename(&path, &aside)
                        .with_context(|| format!("move the unreadable {} aside", path.display()))?;
                    eprintln!(
                        "drafts: {} did not parse ({e}); moved to {} and started with no drafts",
                        path.display(),
                        aside.display()
                    );
                    Vec::new()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
        };
        Ok(Self {
            path,
            drafts,
            writable: true,
        })
    }

    /// An empty store at `dir`, for a console whose `drafts.json` cannot be read: it shows no
    /// drafts and refuses every write, so the unread file stays as it is.
    pub fn unavailable(dir: &Path) -> Self {
        Self {
            path: dir.join("drafts.json"),
            drafts: Vec::new(),
            writable: false,
        }
    }

    /// Newest first.
    pub fn list(&self) -> Vec<Draft> {
        let mut l = self.drafts.clone();
        l.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        l
    }

    pub fn get(&self, id: &str) -> Option<&Draft> {
        self.drafts.iter().find(|d| d.id == id)
    }

    /// The draft with pairing code `code`.
    pub fn by_pairing(&self, code: &str) -> Option<&Draft> {
        self.drafts
            .iter()
            .find(|d| d.pairing.as_deref() == Some(code))
    }

    /// The draft linked to `wallet`, if any.
    pub fn linked_to(&self, wallet: &str) -> Option<&Draft> {
        self.drafts
            .iter()
            .find(|d| d.wallet.as_deref() == Some(wallet))
    }

    pub fn len(&self) -> usize {
        self.drafts.len()
    }

    /// The drafts not linked to a wallet: the ones the cap counts.
    pub fn unsigned_len(&self) -> usize {
        self.drafts.iter().filter(|d| d.wallet.is_none()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.drafts.is_empty()
    }

    /// Inserts or replaces the draft of the same id and writes the file.
    pub fn put(&mut self, d: Draft) -> Result<()> {
        let mut next = self.drafts.clone();
        match next.iter_mut().find(|x| x.id == d.id) {
            Some(x) => *x = d,
            None => next.push(d),
        }
        self.write(&next)?;
        self.drafts = next;
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<()> {
        let next: Vec<Draft> = self.drafts.iter().filter(|d| d.id != id).cloned().collect();
        self.write(&next)?;
        self.drafts = next;
        Ok(())
    }

    /// Writes a temporary file beside `drafts.json`, flushes it to the disk and renames it over
    /// the old one, so a crash leaves the old file or the new one, never a part.
    fn write(&self, drafts: &[Draft]) -> Result<()> {
        if !self.writable {
            return Err(Unavailable.into());
        }
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // One temporary name per process, so two consoles on one key store never share it.
        let tmp = self
            .path
            .with_extension(format!("json.{}.tmp", std::process::id()));
        let bytes = serde_json::to_vec_pretty(&json!({ "drafts": drafts }))?;
        let mut f =
            std::fs::File::create(&tmp).with_context(|| format!("write {}", tmp.display()))?;
        f.write_all(&bytes)
            .and_then(|()| f.sync_all())
            .with_context(|| format!("write {}", tmp.display()))?;
        drop(f);
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("rename to {}", self.path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-20T15:35:00Z.
    const NOW: u64 = 1_797_780_900;
    const SELLER: &str = "tmYqqGpKMJFwTj7SqfDHkPyuJry9jCcH6p4";

    fn draft(text: &str, previous: Option<&Draft>, now: u64) -> Draft {
        draft_at(text, previous, now).unwrap_or_else(|| panic!("no draft from {text:?}"))
    }

    /// A second valid regtest address, for the tests of lists.
    fn other_address() -> String {
        TAddress::P2pkh([7u8; 20]).encode(&network::REGTEST)
    }

    const AGENT: &str = "027b1bb2e26f695993ff58f2c4bba0ac10e17e655a915ed1794239d873314a2c2d";

    #[test]
    fn funding_never_becomes_a_limit() {
        for (text, fund) in [
            (
                "Pay vendors up to 0.005 each, fund it with 0.02 ZEC",
                "0.02",
            ),
            ("Pay vendors up to 0.005 each and top up 0.05", "0.05"),
            ("Pay vendors up to 0.005 each, put in 0.01", "0.01"),
            ("Pay vendors up to 0.005 each, deposit 0.01", "0.01"),
            ("Pay vendors up to 0.005 each; allowance 0.01", "0.01"),
        ] {
            let d = draft(text, None, NOW);
            assert_eq!(d.funding_zec.as_deref(), Some(fund), "{text}");
            let base = draft("Pay vendors up to 0.005 each", None, NOW);
            assert_eq!(d.params, base.params, "{text}");
            assert_eq!(d.params["payment_limit"], 500_000, "{text}");
        }
        // Funding alone is a message the parser reads; it changes no limit.
        let d = draft("Pay vendors up to 0.005 each", None, NOW);
        let d2 = draft("fund 0.03", Some(&d), NOW);
        assert_eq!(d2.params, d.params);
        assert_eq!(d2.funding_zec.as_deref(), Some("0.03"));
        assert!(d2.conversation[3].text.ends_with(" Funding: 0.03 ZEC."));
        // Zero and too precise amounts are not funding.
        let d3 = draft("fund 0", Some(&d), NOW);
        assert_eq!(d3.funding_zec, None);
        let d4 = draft("fund 0.000000001", Some(&d), NOW);
        assert_eq!(d4.funding_zec, None);
        assert_eq!(d4.params, d.params);
    }

    /// A fresh valid compressed key, hex.
    fn fresh_key() -> String {
        allowit_zcash::keys::KeyPair::generate().public().to_hex()
    }

    /// An agent key in the owner's words is not read: the agent pairs with the draft. Funding
    /// is still read.
    #[test]
    fn agent_keys_in_the_words_are_not_read() {
        let other = fresh_key();
        let d = draft(
            &format!("Swap up to 0.01 ZEC a day, agent {AGENT} or {other}, fund 0.02"),
            None,
            NOW,
        );
        assert_eq!(d.agent, None);
        assert_eq!(d.funding_zec.as_deref(), Some("0.02"));
        assert!(d.pairing.as_ref().is_some_and(|p| p.len() == 32));
        assert_eq!(draft_at(&format!("agent {AGENT}"), None, NOW), None);
    }

    #[test]
    fn old_drafts_load_without_agent_or_funding() {
        let d = draft("Swap up to 0.01 ZEC a day", None, NOW);
        let mut v = serde_json::to_value(&d).unwrap();
        let o = v.as_object_mut().unwrap();
        o.remove("agent");
        o.remove("funding_zec");
        let back: Draft = serde_json::from_value(v).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn dates_round_trip() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(NOW), "2026-12-20T15:35:00Z");
        assert_eq!(parse_date("2027-01-01"), Some(1_798_761_600));
        assert_eq!(date(NEVER), "2100-01-01");
        assert_eq!(parse_date("2027-02-30"), None);
        for d in [0i64, 59, 365, 11_016, 20_442, 47_482] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
    }

    #[test]
    fn the_seller_address_is_valid() {
        assert_eq!(t_address(SELLER), Some(true));
        assert!(is_network_t_address(SELLER));
        assert!(is_network_t_address(&other_address()));
        assert!(!is_network_t_address("tmYqqGpKMJFwTj7SqfDHkPyuJry9jCcH6p5"));
        assert!(!is_network_t_address("t1abc"));
        assert!(!other_chain_address(SELLER));
        assert!(other_chain_address(
            "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
        ));
        assert!(!other_chain_address("Pay vendors up to 0.01 each"));
    }

    #[test]
    fn a_research_supplier_with_limits_and_one_seller() {
        let d = draft(
            &format!(
                "Pay the research supplier at most 0.002 per payment and 0.01 per day, only to {SELLER}"
            ),
            None,
            NOW,
        );
        assert_eq!(d.policy_id, "reports");
        assert!(d.id.starts_with("d_") && d.id.len() == 10);
        assert_eq!(d.revision, 1);
        assert_eq!(d.title, "Research Supplier Payments");
        assert_eq!(d.params["report_limit"], 200_000);
        assert_eq!(d.params["daily_spending_limit"], 1_000_000);
        assert_eq!(d.params["daily_volume_limit"], 1_500_000);
        assert_eq!(d.params["lifetime_spending_limit"], 5_000_000);
        assert_eq!(d.params["evidence_sellers"], json!([SELLER]));
        assert_eq!(d.params["expires_at"], NOW + 30 * DAY);
        assert!(d.notes.iter().any(|n| n.starts_with(NOTE_TOTAL)));
        assert!(d.notes.iter().any(|n| n.starts_with(NOTE_TOPIC)));
        assert!(!d.notes.iter().any(|n| n.starts_with(NOTE_DEST)));
        assert_eq!(d.conversation.len(), 2);
        assert_eq!(
            d.conversation[1].text,
            "Done. The agent may buy research reports up to 0.002 ZEC each and 0.01 ZEC a day (0.05 ZEC in total), only from tmYq…."
        );
        assert_eq!(d.workflow[1].value, "0.002 ZEC");
        assert_eq!(d.created_at, "2026-12-20T15:35:00Z");
        assert_eq!(d.wallet, None);
    }

    #[test]
    fn vendors_have_no_daily_limit() {
        let d = draft(
            "Pay our approved vendors up to 0.005 ZEC per invoice and 0.02 a day",
            None,
            NOW,
        );
        assert_eq!(d.policy_id, "invoices");
        assert_eq!(d.title, "Pay Approved Vendors");
        assert_eq!(d.params["payment_limit"], 500_000);
        assert_eq!(d.params["lifetime_spending_limit"], 10_000_000);
        assert_eq!(d.params["destinations"], json!([]));
        assert!(d.notes.iter().any(|n| n.contains("no daily limit")));
        assert!(d.notes.iter().any(|n| n.starts_with(NOTE_DEST)));
        assert!(!d.params.contains_key("expires_at"));
    }

    #[test]
    fn swaps_with_a_daily_limit_slippage_and_a_payout_address() {
        let d = draft("Swap up to 0.01 ZEC a day, slippage 0.5%", None, NOW);
        assert_eq!(d.policy_id, "swaps");
        assert_eq!(d.title, "Swap ZEC");
        assert_eq!(d.params["daily_spending_limit"], 1_000_000);
        assert_eq!(d.params["payment_limit"], 1_000_000);
        assert_eq!(d.params["max_slippage_bps"], 50);
        assert!(!d.notes.iter().any(|n| n.contains("above")));
        assert!(d.notes.iter().any(|n| n.starts_with(NOTE_DEST)));
        let sol = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
        let d2 = draft(&format!("Pay out to {sol}"), Some(&d), NOW + 60);
        assert_eq!(d2.params["recipients"], json!([sol]));
        assert!(!d2.notes.iter().any(|n| n.starts_with(NOTE_DEST)));
        // On another policy, a Solana address is no destination.
        let v = draft(&format!("Pay vendors up to 0.01 each, to {sol}"), None, NOW);
        assert_eq!(v.params["destinations"], json!([]));
        assert!(v.notes.iter().any(|n| n.contains("not a Zcash address")));
    }

    #[test]
    fn amounts_totals_topics_and_end_dates() {
        let d = draft(
            "Buy reports about Zcash privacy, up to 5 ZEC a day, 0.05 in total, each report at most 0.002 zec, until 2027-01-01",
            None,
            NOW,
        );
        assert_eq!(d.params["daily_spending_limit"], 500_000_000);
        assert_eq!(d.params["lifetime_spending_limit"], 5_000_000);
        assert_eq!(d.params["report_limit"], 200_000);
        assert_eq!(d.params["topic"], "Zcash privacy");
        assert_eq!(d.params["expires_at"], 1_798_761_600);
        assert_eq!(d.title, "Research on Zcash Privacy");
        let d = draft("Research on vault risk for 7 days", None, NOW);
        assert_eq!(d.params["topic"], "vault risk");
        assert_eq!(d.params["expires_at"], NOW + 7 * DAY);
        let d = draft("Research data until the end of the month", None, NOW);
        assert_eq!(
            rfc3339(int(&d.params, "expires_at")),
            "2026-12-31T23:59:59Z"
        );
    }

    /// The topic can be named outright, also in a follow-up.
    #[test]
    fn a_topic_named_outright() {
        let first = draft(
            "Buy research reports up to 0.002 each about Zcash adoption",
            None,
            NOW,
        );
        assert_eq!(first.params["topic"], "Zcash adoption");
        let next = draft("Change the topic to vault risk", Some(&first), NOW);
        assert_eq!(next.params["topic"], "vault risk");
        assert_eq!(next.params["report_limit"], 200_000);
        let d = draft("Research reports, topic: issuer audits", None, NOW);
        assert_eq!(d.params["topic"], "issuer audits");
    }

    /// Years, days and counts are no amounts: they never become a limit.
    #[test]
    fn years_days_and_counts_are_no_amounts() {
        let d = draft("Pay vendors up to 0.01 each until March 2027", None, NOW);
        assert_eq!(d.params["payment_limit"], 1_000_000);
        assert_eq!(d.params["lifetime_spending_limit"], 10_000_000);
        assert!(
            d.notes
                .iter()
                .any(|n| n.contains("no end date: 2027-04-01"))
        );
        let d = draft(
            "Buy research reports up to 0.001 each, at most 3 reports a day",
            None,
            NOW,
        );
        assert_eq!(d.params["report_limit"], 100_000);
        assert_eq!(d.params["daily_spending_limit"], 1_000_000);
        assert_eq!(d.params["lifetime_spending_limit"], 5_000_000);
        assert!(
            d.notes
                .iter()
                .any(|n| n.contains("\"3 reports\" is a count"))
        );
        let d = draft(
            "Research reports, 0.002 each, until March 5, 2027",
            None,
            NOW,
        );
        assert_eq!(d.params["report_limit"], 200_000);
        assert_eq!(
            rfc3339(int(&d.params, "expires_at")),
            "2027-03-05T00:00:00Z"
        );
        let d = draft("Research reports until 5th of February", None, NOW);
        assert_eq!(
            rfc3339(int(&d.params, "expires_at")),
            "2027-02-05T00:00:00Z"
        );
        // A whole number without a unit or a limit word is said, not used.
        let d = draft("Pay vendors 0.01 each for 2 contractors", None, NOW);
        assert_eq!(d.params["payment_limit"], 1_000_000);
        assert!(d.notes.iter().any(|n| n.contains("is a count")));
        let d = draft("Pay vendors 0.01 each for 2 hires", None, NOW);
        assert_eq!(d.params["payment_limit"], 1_000_000);
        assert!(d.notes.iter().any(|n| n.starts_with("2 has no unit")));
        let d = draft("Pay vendors 0.01 each, ref 42", None, NOW);
        assert_eq!(d.params["payment_limit"], 1_000_000);
        assert!(d.notes.iter().any(|n| n.starts_with("42 has no unit")));
        // `at most 3` and `3 a day` are amounts.
        let d = draft("Research reports at most 3 a day", None, NOW);
        assert_eq!(d.params["daily_spending_limit"], 300_000_000);
        // Two limits of one kind are said.
        let d = draft("Pay vendors 0.01 each, no, 0.02 each", None, NOW);
        assert_eq!(d.params["payment_limit"], 2_000_000);
        assert!(
            d.notes
                .iter()
                .any(|n| n.starts_with("Two per-payment limits"))
        );
    }

    #[test]
    fn the_default_policy_is_invoices_and_unclear_text_makes_no_draft() {
        let d = draft("Pay at most 0.001", None, NOW);
        assert_eq!(d.policy_id, "invoices");
        assert_eq!(d.params["payment_limit"], 100_000);
        assert!(draft_at("hi", None, NOW).is_none());
        assert!(draft_at("What can my agent spend today?", None, NOW).is_none());
        assert!(draft_at(&"a".repeat(2000), None, NOW).is_none());
        assert!(draft_at("hello", Some(&d), NOW).is_none());
    }

    #[test]
    fn a_follow_up_changes_only_what_it_says() {
        let d = draft(
            &format!("Pay the research supplier at most 0.002 per payment, only to {SELLER}"),
            None,
            NOW,
        );
        assert!(d.notes.iter().any(|n| n.starts_with(NOTE_DAILY)));
        let d2 = draft("Make it 0.02 a day and 0.1 in total", Some(&d), NOW + 60);
        assert_eq!(d2.id, d.id);
        assert_eq!(d2.revision, 2);
        assert_eq!(d2.created_at, d.created_at);
        assert_ne!(d2.updated_at, d.updated_at);
        assert_eq!(d2.params["report_limit"], 200_000);
        assert_eq!(d2.params["daily_spending_limit"], 2_000_000);
        assert_eq!(d2.params["lifetime_spending_limit"], 10_000_000);
        assert_eq!(d2.params["evidence_sellers"], json!([SELLER]));
        assert!(!d2.notes.iter().any(|n| n.starts_with(NOTE_DAILY)));
        assert!(!d2.notes.iter().any(|n| n.starts_with(NOTE_TOTAL)));
        assert_eq!(d2.conversation.len(), 4);
        assert!(d2.conversation[3].text.starts_with("Updated."));
        let d3 = draft(&format!("Remove {SELLER}"), Some(&d2), NOW + 120);
        assert_eq!(d3.params["evidence_sellers"], json!([]));
        assert!(d3.notes.iter().any(|n| n.starts_with(NOTE_DEST)));
        // A follow-up that switches the policy replays the owner's messages.
        let d4 = draft("Actually, swap instead", Some(&d3), NOW + 180);
        assert_eq!(d4.policy_id, "swaps");
        assert_eq!(d4.id, d.id);
        assert_eq!(d4.revision, 4);
        assert_eq!(d4.conversation.len(), 8);
        assert_eq!(d4.params["payment_limit"], 200_000);
        assert_eq!(d4.params["daily_spending_limit"], 2_000_000);
        assert!(d4.notes.iter().any(|n| n == "Switched to swaps."));
    }

    /// A lifetime or a limit alone changes an existing draft and keeps the rest.
    #[test]
    fn a_lifetime_or_a_limit_alone_changes_a_draft() {
        let d = draft(
            &format!(
                "Buy research reports about vault risk from {SELLER}, at most 0.002 per report, \
                 0.006 a day and 0.05 in total"
            ),
            None,
            NOW,
        );
        assert_eq!(d.policy_id, "reports");
        // 2027-04-01T00:00:00Z: the end of March.
        let april = 1_806_537_600;
        for (text, expires) in [
            ("Make it last two weeks", NOW + 60 + 14 * DAY),
            ("make it last a month", NOW + 60 + 30 * DAY),
            ("for 14 days", NOW + 60 + 14 * DAY),
            ("for a fortnight", NOW + 60 + 14 * DAY),
            ("until end of March", april),
            ("until March", april),
        ] {
            let d2 = draft(text, Some(&d), NOW + 60);
            assert_eq!(d2.params["expires_at"], json!(expires), "{text}");
            for k in [
                "report_limit",
                "daily_spending_limit",
                "lifetime_spending_limit",
                "evidence_sellers",
                "topic",
            ] {
                assert_eq!(d2.params[k], d.params[k], "{text}: {k}");
            }
        }
        let d2 = draft("total 0.01", Some(&d), NOW + 60);
        assert_eq!(d2.params["lifetime_spending_limit"], 1_000_000);
        assert_eq!(d2.params["report_limit"], d.params["report_limit"]);
        assert_eq!(d2.params["expires_at"], d.params["expires_at"]);
        // A limit a day is no lifetime.
        let d3 = draft("0.01 a day", Some(&d), NOW + 60);
        assert_eq!(d3.params["daily_spending_limit"], 1_000_000);
        assert_eq!(d3.params["expires_at"], d.params["expires_at"]);
    }

    /// Each address is added or taken off by its own phrase, whole words only.
    #[test]
    fn addresses_follow_their_own_phrase() {
        let other = other_address();
        let d = draft(
            &format!("Pay the vendor {SELLER} only, not to anyone else"),
            None,
            NOW,
        );
        assert_eq!(d.params["destinations"], json!([SELLER]));
        assert!(!d.notes.iter().any(|n| n.starts_with(NOTE_DEST)));
        let d2 = draft(
            &format!("Also add {other}, adjust nothing else"),
            Some(&d),
            NOW + 60,
        );
        assert_eq!(d2.params["destinations"], json!([SELLER, other.clone()]));
        let d2b = draft(
            &format!("Add {other}, he is commonly used"),
            Some(&d),
            NOW + 60,
        );
        assert_eq!(d2b.params["destinations"], json!([SELLER, other.clone()]));
        let d3 = draft(
            &format!("Pay {other} too, stop paying {SELLER}"),
            Some(&d),
            NOW + 60,
        );
        assert_eq!(d3.params["destinations"], json!([other.clone()]));
        let d4 = draft(&format!("Remove {SELLER} and {other}"), Some(&d2), NOW + 60);
        assert_eq!(d4.params["destinations"], json!([]));
        let d5 = draft(
            &format!("Remove {SELLER} and pay {other}"),
            Some(&d),
            NOW + 60,
        );
        assert_eq!(d5.params["destinations"], json!([other.clone()]));
        let d6 = draft(&format!("Pay {other} only"), Some(&d), NOW + 60);
        assert_eq!(d6.params["destinations"], json!([other.clone()]));
        let d7 = draft(
            &format!("{SELLER} is no longer approved"),
            Some(&d2),
            NOW + 60,
        );
        assert_eq!(d7.params["destinations"], json!([other]));
    }

    /// A removal or a correction holds when a later message switches the policy.
    #[test]
    fn a_switch_keeps_earlier_corrections() {
        let d = draft(
            &format!("Pay vendors up to 0.01 each to {SELLER}"),
            None,
            NOW,
        );
        assert_eq!(d.params["destinations"], json!([SELLER]));
        let d = draft(&format!("Remove {SELLER}"), Some(&d), NOW + 60);
        assert_eq!(d.params["destinations"], json!([]));
        let d = draft("Actually buy research reports instead", Some(&d), NOW + 120);
        assert_eq!(d.policy_id, "reports");
        assert_eq!(d.params["evidence_sellers"], json!([]));
        assert_eq!(d.params["report_limit"], 1_000_000);

        let d = draft("Pay at most 0.001", None, NOW);
        let d = draft("Make it 0.002", Some(&d), NOW + 60);
        assert_eq!(d.params["payment_limit"], 200_000);
        let d = draft("Actually it's for research data", Some(&d), NOW + 120);
        assert_eq!(d.policy_id, "reports");
        assert_eq!(d.params["report_limit"], 200_000);
    }

    /// A follow-up switches the policy only when it asks to; a negated or passing mention does
    /// not.
    #[test]
    fn a_passing_mention_does_not_switch() {
        let d = draft("Pay vendors up to 0.01 each", None, NOW);
        assert!(draft_at("Don't let it swap anything", Some(&d), NOW + 60).is_none());
        let d2 = draft(
            &format!("Add {SELLER}, they are our data vendor"),
            Some(&d),
            NOW + 60,
        );
        assert_eq!(d2.policy_id, "invoices");
        assert_eq!(d2.params["payment_limit"], 1_000_000);
        assert_eq!(d2.params["destinations"], json!([SELLER]));
        let d3 = draft("Make it 0.02 each, for the data feed", Some(&d), NOW + 60);
        assert_eq!(d3.policy_id, "invoices");
        assert!(
            d3.notes
                .iter()
                .any(|n| n.contains("switch to research reports"))
        );
        // `billion` is no bill, `database` no data.
        assert!(named_policies("a billion rows in the database").is_empty());
        assert_eq!(named_policies("never swap, pay vendors"), vec!["invoices"]);
        // A signed draft keeps its policy.
        let mut signed = d.clone();
        signed.wallet = Some(SELLER.into());
        let s = draft("Actually, swap instead, 0.03 each", Some(&signed), NOW + 60);
        assert_eq!(s.policy_id, "invoices");
        assert_eq!(s.wallet.as_deref(), Some(SELLER));
        assert_eq!(s.params["payment_limit"], 3_000_000);
        assert!(
            s.notes
                .iter()
                .any(|n| n.starts_with("A signed policy keeps its kind"))
        );
    }

    #[test]
    fn the_store_writes_and_reads_its_file() {
        let dir = std::env::temp_dir().join(format!("azc-drafts-{}", crate::new_request_id()));
        let mut s = DraftStore::load(&dir).unwrap();
        assert!(s.is_empty());
        let d = draft("Swap up to 0.01 ZEC a day", None, NOW);
        s.put(d.clone()).unwrap();
        let mut linked = draft("Pay vendors 0.01 each", None, NOW);
        linked.wallet = Some(SELLER.into());
        s.put(linked.clone()).unwrap();
        assert_eq!((s.len(), s.unsigned_len()), (2, 1));
        assert_eq!(s.linked_to(SELLER).map(|d| d.id.clone()), Some(linked.id));
        let s2 = DraftStore::load(&dir).unwrap();
        assert_eq!(s2.get(&d.id), Some(&d));
        let mut s2 = s2;
        s2.remove(&d.id).unwrap();
        assert_eq!(DraftStore::load(&dir).unwrap().len(), 1);
        assert!(
            !dir.join(format!("drafts.json.{}.tmp", std::process::id()))
                .exists()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store whose file could not be read refuses writes, and the file stays as it was.
    #[test]
    fn an_unavailable_store_refuses_writes() {
        let dir = std::env::temp_dir().join(format!("azc-drafts-na-{}", crate::new_request_id()));
        let mut s = DraftStore::load(&dir).unwrap();
        let d = draft("Swap up to 0.01 ZEC a day", None, NOW);
        s.put(d.clone()).unwrap();
        let before = std::fs::read(dir.join("drafts.json")).unwrap();
        let mut na = DraftStore::unavailable(&dir);
        assert!(na.is_empty());
        let e = na
            .put(draft("Pay vendors 0.01 each", None, NOW))
            .unwrap_err();
        assert!(e.downcast_ref::<Unavailable>().is_some(), "{e:#}");
        assert!(na.remove(&d.id).unwrap_err().is::<Unavailable>());
        assert!(na.is_empty());
        assert_eq!(std::fs::read(dir.join("drafts.json")).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `drafts.json` that does not parse is moved aside; the store starts empty and writes a
    /// new file.
    #[test]
    fn a_corrupt_store_is_moved_aside() {
        let dir = std::env::temp_dir().join(format!("azc-drafts-bad-{}", crate::new_request_id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("drafts.json"), b"{\"drafts\": [").unwrap();
        let mut s = DraftStore::load(&dir).unwrap();
        assert!(s.is_empty());
        let aside: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("drafts.json.corrupt-")
            })
            .collect();
        assert_eq!(aside.len(), 1);
        s.put(draft("Swap up to 0.01 ZEC a day", None, NOW))
            .unwrap();
        assert_eq!(DraftStore::load(&dir).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
