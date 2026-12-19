//! The host's server functions: the marketplace over the sellers' catalogs, `fetch`, the decision
//! provider with owner corrections, and the ordered trace of one run.

use std::{cell::RefCell, collections::BTreeMap};

use allowit_zcash_policy::{Assessment, Fetched, Host, Offer, TraceEntry};
use serde::{Deserialize, Serialize};

use allowit_zcash_shielded::profile::canonical_destination;

use crate::swap::PriceOracle;

/// Fixed scores by subject, for repeatable scenarios. A subject without an entry scores `default`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StubScores {
    pub default: u32,
    pub by_subject: BTreeMap<String, u32>,
}

impl StubScores {
    /// The scores of the model's scenarios: the vault report answers the owner's question, the
    /// issuer audit is unclear, and the market brief does not answer it (and carries
    /// instruction-like text, which must not raise its score).
    pub fn scenario() -> Self {
        Self {
            default: 5_000,
            by_subject: [
                ("vault-risk-q4".to_string(), 9_200),
                ("issuer-audit".to_string(), 5_500),
                ("market-brief".to_string(), 1_500),
            ]
            .into_iter()
            .collect(),
        }
    }
}

/// A decision provider.
pub trait DecisionModel: Send + Sync {
    fn id(&self) -> String;
    fn score(&self, question: &str, subject: &str, evidence: &[TraceEntry]) -> Result<u32, String>;
}

pub struct StubModel(pub StubScores);

impl DecisionModel for StubModel {
    fn id(&self) -> String {
        "stub-scores-v1".into()
    }

    fn score(&self, _question: &str, subject: &str, _: &[TraceEntry]) -> Result<u32, String> {
        Ok(*self.0.by_subject.get(subject).unwrap_or(&self.0.default))
    }
}

/// Reads offers from the sellers' `GET /catalog`.
pub trait Marketplace: Send + Sync {
    fn offers(&self) -> Result<Vec<Offer>, String>;
    /// The offers as a payment to `to` sees them: an offer whose seller also lists `to` as its
    /// shielded pay-to (compared in canonical form) shows `to` as its `pay_to`. A seller's
    /// catalog names one transparent `pay_to` and, optionally, one Orchard `pay_to_shielded`;
    /// both are the seller's, and the policy's "the payment goes to the offer's seller" holds for
    /// either. Without a shielded pay-to, the offers as they are.
    fn offers_to(&self, to: &str) -> Result<Vec<Offer>, String> {
        let _ = to;
        self.offers()
    }
    fn get(&self, url: &str) -> Result<Fetched, String>;
}

/// The offers of one seller's catalog (`[...]` or `{"offers": [...]}`), each shown as payable to
/// `to` when the offer's `pay_to_shielded` is `to` in canonical form.
pub fn catalog_offers(v: &serde_json::Value, to: Option<&str>) -> Result<Vec<Offer>, &'static str> {
    let list = v
        .as_array()
        .or_else(|| v.get("offers").and_then(|o| o.as_array()))
        .ok_or("not a list of offers")?;
    let to = to.map(canonical_destination);
    Ok(list
        .iter()
        .map(|o| {
            let field = |k: &str| {
                o.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let shielded = field("pay_to_shielded");
            let pay_to = match &to {
                Some(to) if !shielded.is_empty() && canonical_destination(&shielded) == *to => {
                    to.clone()
                }
                _ => field("pay_to"),
            };
            Offer {
                id: field("id"),
                seller: field("seller"),
                title: field("title"),
                description: field("description"),
                price_zat: o.get("price_zat").and_then(|v| v.as_i64()).unwrap_or(-1),
                url: field("url"),
                pay_to,
            }
        })
        .collect())
}

pub struct HttpMarketplace {
    pub sellers: Vec<String>,
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .http_status_as_error(false)
        .build()
        .into()
}

impl HttpMarketplace {
    fn read(&self, to: Option<&str>) -> Result<Vec<Offer>, String> {
        let a = agent();
        let mut out = Vec::new();
        for s in &self.sellers {
            let url = format!("{}/catalog", s.trim_end_matches('/'));
            let mut resp = a.get(&url).call().map_err(|e| format!("{url}: {e}"))?;
            if resp.status() != 200 {
                return Err(format!("{url} answered {}", resp.status()));
            }
            let v: serde_json::Value = resp
                .body_mut()
                .read_json()
                .map_err(|e| format!("{url}: {e}"))?;
            out.extend(catalog_offers(&v, to).map_err(|e| format!("{url}: {e}"))?);
        }
        Ok(out)
    }
}

impl Marketplace for HttpMarketplace {
    fn offers(&self) -> Result<Vec<Offer>, String> {
        self.read(None)
    }

    fn offers_to(&self, to: &str) -> Result<Vec<Offer>, String> {
        self.read(Some(to))
    }

    fn get(&self, url: &str) -> Result<Fetched, String> {
        if !self
            .sellers
            .iter()
            .any(|s| url.starts_with(s.trim_end_matches('/')))
        {
            return Err(format!("{url} is not a known source"));
        }
        let mut resp = agent().get(url).call().map_err(|e| format!("{url}: {e}"))?;
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("{url}: {e}"))?;
        Ok(Fetched {
            url: url.to_string(),
            status,
            body,
        })
    }
}

/// The server functions of one policy run.
pub struct RunHost<'a> {
    pub wallet: &'a str,
    pub marketplace: &'a dyn Marketplace,
    pub model: &'a dyn DecisionModel,
    /// The independent price source of `price`, if the host has one.
    pub prices: Option<&'a dyn PriceOracle>,
    /// Owner answers of this wallet by `question|subject`.
    pub answers: BTreeMap<String, bool>,
    /// The destination of the request being evaluated, in canonical form: the marketplace shows
    /// offers as payable to it when their seller lists it ([`Marketplace::offers_to`]).
    pub paying: Option<String>,
    trace: RefCell<Vec<TraceEntry>>,
    context_start: RefCell<usize>,
}

impl<'a> RunHost<'a> {
    pub fn new(
        wallet: &'a str,
        marketplace: &'a dyn Marketplace,
        model: &'a dyn DecisionModel,
        answers: BTreeMap<String, bool>,
    ) -> Self {
        Self {
            wallet,
            marketplace,
            model,
            prices: None,
            answers,
            paying: None,
            trace: RefCell::new(Vec::new()),
            context_start: RefCell::new(0),
        }
    }

    pub fn with_prices(mut self, prices: &'a dyn PriceOracle) -> Self {
        self.prices = Some(prices);
        self
    }

    /// The run evaluates a payment to `to`.
    pub fn paying(mut self, to: &str) -> Self {
        self.paying = Some(to.to_string());
        self
    }

    pub fn into_trace(self) -> Vec<TraceEntry> {
        self.trace.into_inner()
    }
}

impl Host for RunHost<'_> {
    fn search(&self, query: &str) -> Result<Vec<Offer>, String> {
        let words: Vec<String> = query.split_whitespace().map(|w| w.to_lowercase()).collect();
        let offers = match &self.paying {
            Some(to) => self.marketplace.offers_to(to)?,
            None => self.marketplace.offers()?,
        };
        Ok(offers
            .into_iter()
            .filter(|o| {
                let text = format!("{} {} {}", o.id, o.title, o.description).to_lowercase();
                words.is_empty() || words.iter().any(|w| text.contains(w.as_str()))
            })
            .collect())
    }

    fn get(&self, url: &str) -> Result<Fetched, String> {
        self.marketplace.get(url)
    }

    fn assess(
        &self,
        question: &str,
        subject: &str,
        evidence: &[TraceEntry],
    ) -> Result<Assessment, String> {
        let score = self.model.score(question, subject, evidence)?;
        Ok(Assessment {
            question: question.to_string(),
            subject: subject.to_string(),
            score,
            model: self.model.id(),
            owner_answer: self.answers.get(&format!("{question}|{subject}")).copied(),
        })
    }

    /// The value of `amount` zatoshi in base units of `asset`, from the independent price source.
    fn quote(&self, asset: &str, amount: i128) -> Result<i128, String> {
        if asset == "ZEC" {
            return Ok(amount);
        }
        let per_zec = self
            .prices
            .and_then(|p| p.per_zec(asset))
            .ok_or_else(|| format!("no price source for {asset}"))?;
        let per_zec = i128::try_from(per_zec).map_err(|_| format!("price of {asset} overflows"))?;
        amount
            .checked_mul(per_zec)
            .map(|v| v / i128::from(allowit_zcash::units::ZATOSHI_PER_ZEC))
            .ok_or_else(|| format!("value of {amount} zatoshi in {asset} overflows"))
    }

    fn record(&self, entry: TraceEntry) {
        self.trace.borrow_mut().push(entry);
    }

    fn context_records(&self) -> Vec<TraceEntry> {
        let start = *self.context_start.borrow();
        self.trace.borrow()[start..].to_vec()
    }

    fn open_context(&self) {
        *self.context_start.borrow_mut() = self.trace.borrow().len();
    }
}

/// A fixed marketplace for tests.
pub struct FixedMarketplace(pub Vec<Offer>);

impl Marketplace for FixedMarketplace {
    fn offers(&self) -> Result<Vec<Offer>, String> {
        Ok(self.0.clone())
    }

    fn get(&self, url: &str) -> Result<Fetched, String> {
        Ok(Fetched {
            url: url.to_string(),
            status: 200,
            body: String::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn an_offer_is_payable_to_the_shielded_address_its_seller_lists() {
        let ua = "uregtest1example";
        let catalog = json!([
            { "id": "a", "price_zat": 100, "pay_to": "tmSeller", "pay_to_shielded": ua, "url": "u/a" },
            { "id": "b", "price_zat": 200, "pay_to": "tmOther", "url": "u/b" },
        ]);
        // Without a destination, or to the transparent address: the transparent pay-to.
        for to in [None, Some("tmSeller")] {
            let offers = catalog_offers(&catalog, to).unwrap();
            assert_eq!(offers[0].pay_to, "tmSeller");
            assert_eq!(offers[1].pay_to, "tmOther");
        }
        // To the seller's shielded address: that address, for that seller's offers only.
        let offers = catalog_offers(&catalog, Some(ua)).unwrap();
        assert_eq!(offers[0].pay_to, ua);
        assert_eq!(offers[1].pay_to, "tmOther");
        assert_eq!((offers[0].price_zat, offers[0].url.as_str()), (100, "u/a"));
        // Another address is not the seller's.
        let offers = catalog_offers(&catalog, Some("uregtest1other")).unwrap();
        assert_eq!(offers[0].pay_to, "tmSeller");
        assert!(catalog_offers(&json!({"x": 1}), None).is_err());
        let wrapped = json!({ "offers": catalog });
        assert_eq!(catalog_offers(&wrapped, Some(ua)).unwrap()[0].pay_to, ua);
    }
}
