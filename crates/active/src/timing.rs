//! Timing helper for blind, time-based checks: send a payload that asks the
//! server to pause for `delay` and a control that does not, and confirm the
//! slow request is reliably slower across repeats. Adapted from the timing
//! helpers in brainproxy's `scan/active/rules/injection/timing.rs` (Apache-2.0).
//!
//! The rule supplies two async closures (how to send the slow and the control
//! request); this module decides, so the logic stays pure and testable with a
//! fake clock. A time-based check is intrusive (it makes the server wait) and
//! so its rule declares `intrusive()`.

use std::time::Duration;

/// Verdict of a timing check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timing {
    /// The slow request was reliably slower by about the requested delay.
    Confirmed,
    /// No reliable difference; not time-based (or too noisy).
    Rejected,
}

/// Decide from measured durations whether a `delay`-second pause is attributable
/// to the payload. `slow` and `control` are the measured round trips of the
/// repeated confirmation rounds (one entry per round, newest or oldest order
/// does not matter). All rounds must show the slow request at least `delay`
/// longer than its control, and every control must stay below `delay`.
pub fn attributable(delay: Duration, rounds: &[(Duration, Duration)]) -> Timing {
    if rounds.is_empty() {
        return Timing::Rejected;
    }
    // The slow request must take at least `delay`, the control must stay below
    // it, and the gap between them must be a large fraction of `delay` (half),
    // leaving room for baseline latency and jitter.
    let ok = rounds.iter().all(|(slow, control)| {
        *control < delay && *slow >= delay && slow.saturating_sub(*control) >= delay / 2
    });
    if ok {
        Timing::Confirmed
    } else {
        Timing::Rejected
    }
}

/// The delays to try for a strength, longest first is avoided: start small so a
/// scan does not sit waiting. Returns whole seconds.
pub fn delays(strength: crate::policy::Strength) -> &'static [u64] {
    strength.pick([&[5][..], &[5][..], &[5, 10][..], &[2, 5, 10, 15][..]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Strength;

    #[test]
    fn confirms_only_consistent_delays() {
        let d = Duration::from_secs(5);
        // Slow ~5.1s, control ~0.1s, both rounds: confirmed.
        let rounds = [
            (Duration::from_millis(5100), Duration::from_millis(100)),
            (Duration::from_millis(5050), Duration::from_millis(120)),
        ];
        assert_eq!(attributable(d, &rounds), Timing::Confirmed);

        // One noisy round where the control was also slow: rejected.
        let rounds = [
            (Duration::from_millis(5100), Duration::from_millis(100)),
            (Duration::from_millis(5050), Duration::from_millis(5200)),
        ];
        assert_eq!(attributable(d, &rounds), Timing::Rejected);

        // The slow one was not slow enough.
        let rounds = [(Duration::from_millis(3000), Duration::from_millis(100))];
        assert_eq!(attributable(d, &rounds), Timing::Rejected);
        assert_eq!(attributable(d, &[]), Timing::Rejected);
    }

    #[test]
    fn delays_grow_with_strength() {
        assert_eq!(delays(Strength::Low), &[5]);
        assert_eq!(delays(Strength::Insane), &[2, 5, 10, 15]);
    }
}
