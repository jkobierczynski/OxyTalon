//! A token-bucket rate limiter. Time is passed in, so it is tested without
//! sleeping; the caller sleeps for the delay it returns.

use std::time::{Duration, Instant};

/// Allows `per_second` requests per second on average, with bursts of at
/// most `burst` (at least 1). `per_second` 0 means no limit.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    per_second: f64,
    burst: f64,
    tokens: f64,
    last: Option<Instant>,
}

impl RateLimiter {
    pub fn new(per_second: f64, burst: u32) -> Self {
        let burst = f64::from(burst.max(1));
        Self {
            per_second: per_second.max(0.0),
            burst,
            tokens: burst,
            last: None,
        }
    }

    /// Change the rate (0: no limit); slots already taken stay taken.
    pub fn set_rate(&mut self, per_second: f64) {
        self.per_second = per_second.max(0.0);
    }

    /// Take a slot at `now`: returns how long to wait before sending. The
    /// slot is taken either way, so callers that wait stay in order.
    pub fn acquire(&mut self, now: Instant) -> Duration {
        if self.per_second == 0.0 {
            return Duration::ZERO;
        }
        if let Some(last) = self.last {
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        }
        self.last = Some(now);
        self.tokens -= 1.0;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.per_second)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_then_paces() {
        let t0 = Instant::now();
        let mut r = RateLimiter::new(10.0, 2);
        assert_eq!(r.acquire(t0), Duration::ZERO);
        assert_eq!(r.acquire(t0), Duration::ZERO);
        // Third and fourth at the same instant: 100 ms, then 200 ms.
        assert_eq!(r.acquire(t0).as_millis(), 100);
        assert_eq!(r.acquire(t0).as_millis(), 200);
        // After a second the debt is repaid and the bucket refills to burst,
        // never more.
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(r.acquire(t1), Duration::ZERO);
        assert_eq!(r.acquire(t1), Duration::ZERO);
        assert!(r.acquire(t1) > Duration::ZERO);
    }

    #[test]
    fn long_run_average_holds() {
        // Simulate callers that sleep exactly as told: 50 requests at 20/s
        // take about 2.45 s of simulated time (burst 1).
        let mut r = RateLimiter::new(20.0, 1);
        let start = Instant::now();
        let mut now = start;
        for _ in 0..50 {
            now += r.acquire(now);
        }
        let took = now - start;
        assert!((2.40..=2.50).contains(&took.as_secs_f64()), "{took:?}");
    }

    #[test]
    fn zero_is_unlimited() {
        let mut r = RateLimiter::new(0.0, 1);
        let t = Instant::now();
        for _ in 0..1000 {
            assert_eq!(r.acquire(t), Duration::ZERO);
        }
    }
}
