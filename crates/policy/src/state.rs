use serde::{Deserialize, Serialize};

use crate::context::Request;

pub const SECONDS_PER_DAY: u64 = 86_400;

/// The cumulated figures that the canonical rules read. The host keeps them per wallet and updates
/// them with [`post_flight`] when an operation settles.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Successful operations.
    pub calls: u64,
    /// UTC day number (Unix seconds / 86,400) of the daily figures.
    pub day: u64,
    /// Irreversible expense on `day`.
    pub spent_day: i128,
    /// Irreversible expense over the wallet's life.
    pub spent_total: i128,
    /// Gross volume plus fees on `day`.
    pub volume_day: i128,
}

impl State {
    /// Daily figures as seen at `now`: zero on a new UTC day.
    pub fn daily(&self, now: u64) -> (i128, i128) {
        if now / SECONDS_PER_DAY == self.day {
            (self.spent_day, self.volume_day)
        } else {
            (0, 0)
        }
    }
}

/// The state after an approved operation settles. The same function runs for a reservation (the
/// host counts a payment in flight as spent) and for the settled payment.
pub fn post_flight(state: &State, request: &Request) -> State {
    let day = request.now / SECONDS_PER_DAY;
    let (spent_day, volume_day) = state.daily(request.now);
    State {
        calls: state.calls + 1,
        day,
        spent_day: spent_day + request.expense(),
        spent_total: state.spent_total + request.expense(),
        volume_day: volume_day + request.volume(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(now: u64, amount: i128) -> Request {
        Request {
            request_id: "r".into(),
            op: "transfer".into(),
            asset: "ZEC".into(),
            to: "t".into(),
            amount,
            fee: 10,
            expires_at: now + 60,
            now,
            args: Default::default(),
        }
    }

    #[test]
    fn day_rolls_over() {
        let s = post_flight(&State::default(), &req(SECONDS_PER_DAY * 5 + 10, 100));
        assert_eq!(
            (s.calls, s.day, s.spent_day, s.volume_day),
            (1, 5, 110, 110)
        );
        let s = post_flight(&s, &req(SECONDS_PER_DAY * 5 + 20, 100));
        assert_eq!((s.spent_day, s.spent_total), (220, 220));
        let s = post_flight(&s, &req(SECONDS_PER_DAY * 6, 1));
        assert_eq!(
            (s.day, s.spent_day, s.spent_total, s.calls),
            (6, 11, 231, 3)
        );
    }
}
