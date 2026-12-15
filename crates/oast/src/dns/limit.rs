//! A per-source token bucket, so the DNS server cannot be used to flood a
//! third party with answers to queries carrying its spoofed address. Time is
//! passed in (milliseconds), so tests need no sleeping.

use std::collections::HashMap;
use std::net::IpAddr;

/// Default sustained queries per second per source.
pub const DEFAULT_RATE: u32 = 50;
/// Default burst per source.
pub const DEFAULT_BURST: u32 = 100;
/// Sources tracked at once; past it, sources whose bucket has refilled are
/// forgotten (they would start full anyway), then, if needed, all of them.
pub const MAX_SOURCES: usize = 65_536;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_ms: u64,
}

/// Per-source token buckets. IPv6 sources are keyed by their /64, since one
/// host can use a whole /64.
#[derive(Debug)]
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    buckets: HashMap<IpAddr, Bucket>,
}

/// The key of a source: the address, or an IPv6 address's /64.
fn key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

impl RateLimiter {
    pub fn new(rate: u32, burst: u32) -> Self {
        Self {
            rate: rate.max(1) as f64,
            burst: burst.max(1) as f64,
            buckets: HashMap::new(),
        }
    }

    /// Whether a query from `ip` at `now_ms` may be answered.
    pub fn allow(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        let k = key(ip);
        if !self.buckets.contains_key(&k) && self.buckets.len() >= MAX_SOURCES {
            let (rate, burst) = (self.rate, self.burst);
            self.buckets.retain(|_, b| {
                let elapsed = now_ms.saturating_sub(b.last_ms) as f64 / 1000.0;
                b.tokens + elapsed * rate < burst
            });
            if self.buckets.len() >= MAX_SOURCES {
                self.buckets.clear();
            }
        }
        let b = self.buckets.entry(k).or_insert(Bucket {
            tokens: self.burst,
            last_ms: now_ms,
        });
        let elapsed = now_ms.saturating_sub(b.last_ms) as f64 / 1000.0;
        b.tokens = (b.tokens + elapsed * self.rate).min(self.burst);
        b.last_ms = b.last_ms.max(now_ms);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Sources tracked now.
    pub fn sources(&self) -> usize {
        self.buckets.len()
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_RATE, DEFAULT_BURST)
    }
}
