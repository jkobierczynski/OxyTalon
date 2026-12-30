//! Throttling and retries for jobs that send many requests: what a
//! rate-limited answer looks like, how long to wait before asking again,
//! how fast and how wide to send, and what became of each request.
//!
//! Nothing here does I/O or reads the clock: time and randomness are passed
//! in, so every rule is tested without sleeping.
//!
//! - [`classify`]: a throttled answer (429; 503 with `Retry-After` or
//!   rate-limit words; a WAF's rate-limit page) versus an ordinary answer.
//!   A 500 or a plain 503 is an answer: a payload may have caused it. A
//!   throttled answer is never a test result.
//! - [`retry_after`]: both forms of `Retry-After` (delay-seconds and an
//!   HTTP-date in any of the three formats of RFC 9110).
//! - [`backoff`]: exponential backoff with jitter.
//! - [`Adaptive`]: concurrency and rate that halve on throttling and grow
//!   back slowly while answers are good (AIMD).
//! - [`Pacer`]: the job's host rate, per-endpoint rates and pauses: a
//!   throttled endpoint waits alone, unless the host as a whole is
//!   throttling (a WAF, or several endpoints throttled at once).
//! - [`Outcome`]: tested, failed (the payload went out, no answer),
//!   throttled, unreachable, not sent or refused.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::RateLimiter;

/// Retries of a throttled or unreachable request, by default.
pub const DEFAULT_MAX_RETRIES: u32 = 4;
/// At most this many retries per request.
pub const MAX_RETRIES: u32 = 10;
/// A `Retry-After` longer than this is cut to it.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);
/// The first backoff step (doubled per attempt).
pub const BACKOFF_BASE: Duration = Duration::from_secs(1);
/// Backoff never waits longer than this.
pub const BACKOFF_CAP: Duration = Duration::from_secs(60);
/// The adaptive rate never goes below this many requests per second.
pub const MIN_RATE: f64 = 0.2;
/// Throttles on this many different endpoints within [`HOST_WINDOW`] pause
/// the whole host.
pub const HOST_ENDPOINTS: usize = 2;
pub const HOST_WINDOW: Duration = Duration::from_secs(30);

/// What became of one request of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The target answered: a result to judge.
    Tested,
    /// The payload went out but no answer came (timeout, reset, closed). It
    /// may be the payload's effect, so it counts as tested and is not sent
    /// again.
    Failed,
    /// Every attempt was throttled (429, a WAF's rate limit): never tested.
    Throttled,
    /// The target could not be reached (connect, TLS): never tested.
    Unreachable,
    /// The request could not be built (a payload workflow, transform tags
    /// or an HTTP/2 head refused it): never sent, and it would not be next
    /// time either.
    NotSent,
    /// Scope refused it: never sent.
    Refused,
}

impl Outcome {
    pub const ALL: [Outcome; 6] = [
        Outcome::Tested,
        Outcome::Failed,
        Outcome::Throttled,
        Outcome::Unreachable,
        Outcome::NotSent,
        Outcome::Refused,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Tested => "tested",
            Outcome::Failed => "failed",
            Outcome::Throttled => "throttled",
            Outcome::Unreachable => "unreachable",
            Outcome::NotSent => "not_sent",
            Outcome::Refused => "refused",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Outcome::ALL
            .into_iter()
            .find(|o| o.as_str() == s || (s == "not-sent" && *o == Outcome::NotSent))
    }

    /// The payload reached the target (answered or not).
    pub fn tested(self) -> bool {
        matches!(self, Outcome::Tested | Outcome::Failed)
    }

    /// Never tested for a passing reason: continuing a job sends it again.
    pub fn retry_later(self) -> bool {
        matches!(self, Outcome::Throttled | Outcome::Unreachable)
    }
}

/// A throttled answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Throttle {
    /// The WAF or CDN whose page it was, when recognised.
    pub waf: Option<&'static str>,
    /// What the server asked for (`Retry-After`), cut to [`MAX_RETRY_AFTER`].
    #[serde(serialize_with = "ser_ms")]
    pub retry_after: Option<Duration>,
    /// Why it counts as throttling, for people.
    pub reason: String,
}

fn ser_ms<S: serde::Serializer>(d: &Option<Duration>, s: S) -> Result<S::Ok, S::Error> {
    match d {
        Some(d) => s.serialize_some(&(d.as_millis() as u64)),
        None => s.serialize_none(),
    }
}

const RATE_WORDS: [&str; 12] = [
    "rate limit",
    "rate-limit",
    "ratelimit",
    "too many requests",
    "error 1015",
    "you are being rate limited",
    "slow down",
    "throttl",
    "quota exceeded",
    "request limit",
    "requests per",
    "try again later",
];

/// Headers and body text that name a WAF or CDN. Each entry: the name,
/// header lines (lower case, `name: value` prefix), body words.
const WAFS: [(&str, &[&str], &[&str]); 9] = [
    (
        "cloudflare",
        &["cf-ray:", "server: cloudflare", "cf-mitigated:"],
        &["cloudflare ray id", "attention required! | cloudflare"],
    ),
    (
        "akamai",
        &["server: akamaighost", "x-akamai-"],
        &["access denied</title>", "reference&#32;&#35;"],
    ),
    (
        "aws-waf",
        &["x-amzn-waf-", "x-amzn-errortype: throttl"],
        &["request blocked.", "generated by cloudfront"],
    ),
    (
        "imperva",
        &["x-iinfo:", "x-cdn: imperva", "x-cdn: incapsula"],
        &["incapsula incident id", "powered by incapsula"],
    ),
    (
        "sucuri",
        &["x-sucuri-id:", "server: sucuri", "x-sucuri-block:"],
        &["sucuri website firewall"],
    ),
    (
        "f5-asm",
        &["x-wa-info:"],
        &["the requested url was rejected. please consult with your administrator"],
    ),
    (
        "modsecurity",
        &["server: mod_security"],
        &[
            "mod_security",
            "modsecurity",
            "this error was generated by mod_security",
        ],
    ),
    (
        "azure-front-door",
        &["x-azure-ref:"],
        &["azure front door", "the request is blocked."],
    ),
    (
        "barracuda",
        &["set-cookie: barra_counter_session"],
        &["barracuda networks"],
    ),
];

/// At most this much of a body is looked at.
const BODY_SCAN: usize = 64 * 1024;

pub(crate) fn lower(b: &[u8], max: usize) -> String {
    String::from_utf8_lossy(&b[..b.len().min(max)]).to_ascii_lowercase()
}

/// Header lines of a raw head (HTTP/1.x or a rendered HTTP/2 head), lower
/// case, with the space after the colon kept as one.
pub(crate) fn header_lines(head: &[u8]) -> Vec<String> {
    lower(head, 64 * 1024)
        .split('\n')
        .skip(1)
        .map(|l| {
            let l = l.trim_end_matches('\r');
            match l.split_once(':') {
                Some((n, v)) => format!("{}: {}", n.trim(), v.trim()),
                None => l.to_string(),
            }
        })
        .collect()
}

pub(crate) fn header<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
    lines.iter().find_map(|l| {
        l.strip_prefix(name)
            .and_then(|r| r.strip_prefix(": "))
            .map(str::trim)
    })
}

/// Whether a page (lower case) talks of a rate limit.
pub(crate) fn says_rate_limit(text: &str) -> bool {
    RATE_WORDS.iter().any(|w| text.contains(w))
}

/// The WAF or CDN a response came from, when it says so.
pub fn waf(head: &[u8], body: &[u8]) -> Option<&'static str> {
    let lines = header_lines(head);
    let text = lower(body, BODY_SCAN);
    WAFS.iter()
        .find(|(_, hs, ws)| {
            lines.iter().any(|l| hs.iter().any(|h| l.starts_with(h)))
                || ws.iter().any(|w| text.contains(w))
        })
        .map(|(n, _, _)| *n)
}

/// Whether an answer is throttling. `None` for an ordinary answer, which
/// includes 500s and a 503 without `Retry-After` or rate-limit words: those
/// are results (a payload may have caused them).
pub fn classify(status: u16, head: &[u8], body: &[u8], now: SystemTime) -> Option<Throttle> {
    let lines = header_lines(head);
    let retry = header(&lines, "retry-after").and_then(|v| retry_after(v, now));
    let text = lower(body, BODY_SCAN);
    let words = RATE_WORDS.iter().find(|w| text.contains(*w));
    let found = waf(head, body);
    let limit_spent = header(&lines, "x-ratelimit-remaining")
        .or_else(|| header(&lines, "ratelimit-remaining"))
        .is_some_and(|v| v.trim() == "0");
    let reason = match status {
        429 => Some("429 Too Many Requests".to_string()),
        503 if retry.is_some() => Some("503 with Retry-After".to_string()),
        503 if words.is_some() => Some(format!("503 saying {:?}", words.unwrap())),
        503 if found.is_some() => Some(format!("503 from {}", found.unwrap())),
        // A WAF's rate-limit page under another status (Cloudflare's 1015
        // is a 429 or 403; AWS WAF throttles with 403).
        400..=599 if found.is_some() && words.is_some() => Some(format!(
            "{status} from {} saying {:?}",
            found.unwrap(),
            words.unwrap()
        )),
        400..=599 if limit_spent && (retry.is_some() || words.is_some()) => {
            Some(format!("{status} with the rate limit spent"))
        }
        _ => None,
    }?;
    Some(Throttle {
        waf: found,
        retry_after: retry,
        reason,
    })
}

/// `Retry-After` as a delay from `now`: delay-seconds, or an HTTP-date
/// (IMF-fixdate, RFC 850 or asctime). A date in the past is no wait.
/// Cut to [`MAX_RETRY_AFTER`]; `None` when it does not parse.
pub fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let v = value.trim();
    let d = if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        Duration::from_secs(v.parse::<u64>().unwrap_or(u64::MAX))
    } else {
        let at = parse_http_date(v)?;
        at.duration_since(now).unwrap_or(Duration::ZERO)
    };
    Some(d.min(MAX_RETRY_AFTER))
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

fn month(s: &str) -> Option<u32> {
    let s = s.to_ascii_lowercase();
    MONTHS.iter().position(|m| *m == s).map(|i| i as u32 + 1)
}

fn time_of_day(s: &str) -> Option<(u32, u32, u32)> {
    let mut it = s.split(':');
    let h = it.next()?.parse().ok()?;
    let m = it.next()?.parse().ok()?;
    let sec = it.next()?.parse().ok()?;
    if it.next().is_some() || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    Some((h, m, sec))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// An HTTP-date (RFC 9110 5.6.7): `Sun, 06 Nov 1994 08:49:37 GMT`,
/// `Sunday, 06-Nov-94 08:49:37 GMT` or `Sun Nov  6 08:49:37 1994`.
pub fn parse_http_date(s: &str) -> Option<SystemTime> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    let (y, mo, d, t) = match parts.as_slice() {
        // IMF-fixdate.
        [wd, d, mo, y, t, "GMT"] if wd.ends_with(',') && y.len() == 4 => (
            y.parse::<i64>().ok()?,
            month(mo)?,
            d.parse::<u32>().ok()?,
            *t,
        ),
        // RFC 850: two-digit year, read as within 50 years (RFC 9110).
        [wd, dmy, t, "GMT"] if wd.ends_with(',') => {
            let mut it = dmy.split('-');
            let d = it.next()?.parse::<u32>().ok()?;
            let mo = month(it.next()?)?;
            let yy = it.next()?;
            if yy.len() != 2 || it.next().is_some() {
                return None;
            }
            let yy = yy.parse::<i64>().ok()?;
            (if yy < 70 { 2000 + yy } else { 1900 + yy }, mo, d, *t)
        }
        // asctime.
        [_, mo, d, t, y] if y.len() == 4 => (
            y.parse::<i64>().ok()?,
            month(mo)?,
            d.parse::<u32>().ok()?,
            *t,
        ),
        _ => return None,
    };
    let (h, mi, se) = time_of_day(t)?;
    let max_day = match mo {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=max_day).contains(&d) || y < 1970 {
        return None;
    }
    let secs = days_from_civil(y, mo, d) * 86_400
        + i64::from(h) * 3600
        + i64::from(mi) * 60
        + i64::from(se);
    Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).ok()?))
}

/// Exponential backoff with "equal jitter": attempt 0 waits between half
/// and all of [`BACKOFF_BASE`], each attempt doubles that, up to
/// [`BACKOFF_CAP`]. `random` is any random number.
pub fn backoff(attempt: u32, random: u64) -> Duration {
    let step = BACKOFF_BASE
        .saturating_mul(1u32 << attempt.min(16))
        .min(BACKOFF_CAP);
    let half = step / 2;
    let ms = half.as_millis() as u64;
    half + Duration::from_millis(if ms == 0 { 0 } else { random % (ms + 1) })
}

/// How long to wait after a throttled answer: what the server asked for
/// (plus up to 10% jitter, so parallel requests do not all come back at
/// once), else [`backoff`].
pub fn wait_after(throttle: &Throttle, attempt: u32, random: u64) -> Duration {
    match throttle.retry_after {
        Some(d) if !d.is_zero() => {
            let ms = (d.as_millis() as u64) / 10;
            d + Duration::from_millis(if ms == 0 { 0 } else { random % (ms + 1) })
        }
        _ => backoff(attempt, random),
    }
}

/// Concurrency and rate that adapt to throttling: halved on a throttled
/// answer, grown back one step at a time after a run of good answers, never
/// above what the job asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct Adaptive {
    max_concurrency: u32,
    max_rate: f64,
    concurrency: u32,
    rate: f64,
    good: u32,
    /// Times it slowed down.
    pub slowdowns: u64,
}

impl Adaptive {
    pub fn new(concurrency: u32, rate: f64) -> Self {
        let concurrency = concurrency.max(1);
        Self {
            max_concurrency: concurrency,
            max_rate: rate,
            concurrency,
            rate,
            good: 0,
            slowdowns: 0,
        }
    }

    pub fn concurrency(&self) -> u32 {
        self.concurrency
    }

    pub fn rate(&self) -> f64 {
        self.rate
    }

    /// Change the ceilings (a resource pool's limits changed under way). The
    /// current values are brought within the new ceilings, so a lowered pool
    /// slows at once and a raised one may grow back up to the new maximum.
    pub fn retune(&mut self, concurrency: u32, rate: f64) {
        self.max_concurrency = concurrency.max(1);
        self.max_rate = rate;
        self.concurrency = self.concurrency.min(self.max_concurrency).max(1);
        self.rate = self.rate.min(self.max_rate);
        self.good = 0;
    }

    /// A throttled answer: halve both.
    pub fn throttled(&mut self) {
        self.concurrency = (self.concurrency / 2).max(1);
        self.rate = (self.rate / 2.0).max(MIN_RATE.min(self.max_rate));
        self.good = 0;
        self.slowdowns += 1;
    }

    /// An ordinary answer. After `2 * concurrency + 8` of them in a row, one
    /// more request in flight and a quarter more rate. Returns whether it
    /// grew.
    pub fn answered(&mut self) -> bool {
        if self.concurrency >= self.max_concurrency && self.rate >= self.max_rate {
            return false;
        }
        self.good += 1;
        if self.good < 2 * self.concurrency + 8 {
            return false;
        }
        self.good = 0;
        self.concurrency = (self.concurrency + 1).min(self.max_concurrency);
        self.rate = (self.rate * 1.25).min(self.max_rate);
        true
    }
}

/// Whether a throttle paused one endpoint or the whole host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseScope {
    Endpoint,
    Host,
}

/// What [`Pacer::ready`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ready {
    /// Paused: wait this long, then ask again.
    Paused(Duration),
    /// A slot is taken: send after this long.
    Go(Duration),
}

#[derive(Debug, Clone)]
struct Lane {
    limiter: Option<RateLimiter>,
    until: Option<Instant>,
}

/// The host rate, per-endpoint rates and pauses of one job. An endpoint is
/// any key the caller picks (method and route).
#[derive(Debug, Clone)]
pub struct Pacer {
    host: RateLimiter,
    endpoint_rate: Option<f64>,
    lanes: HashMap<String, Lane>,
    host_until: Option<Instant>,
    recent: Vec<(Instant, String)>,
}

/// At most this many endpoint lanes are kept; the idle ones go first.
const MAX_LANES: usize = 10_000;

impl Pacer {
    /// `rate`: the host's requests per second; `endpoint_rate`: each
    /// endpoint's, if limited.
    pub fn new(rate: f64, endpoint_rate: Option<f64>) -> Self {
        Self {
            host: RateLimiter::new(rate, 1),
            endpoint_rate: endpoint_rate.filter(|r| *r > 0.0),
            lanes: HashMap::new(),
            host_until: None,
            recent: Vec::new(),
        }
    }

    /// Change the host rate (the adaptive rate).
    pub fn set_rate(&mut self, rate: f64) {
        self.host.set_rate(rate);
    }

    /// The host is paused until then (another job's throttle, say).
    pub fn pause_host_until(&mut self, until: Instant) {
        if self.host_until.is_none_or(|u| u < until) {
            self.host_until = Some(until);
        }
    }

    /// When a request to `key` may go at `now`.
    pub fn ready(&mut self, key: &str, now: Instant) -> Ready {
        let lane_until = self.lanes.get(key).and_then(|l| l.until);
        let until = [self.host_until, lane_until]
            .into_iter()
            .flatten()
            .filter(|u| *u > now)
            .max();
        if let Some(u) = until {
            return Ready::Paused(u - now);
        }
        let host = self.host.acquire(now);
        let lane = self.lane(key);
        let ep = lane
            .limiter
            .as_mut()
            .map(|l| l.acquire(now + host))
            .unwrap_or_default();
        Ready::Go(host + ep)
    }

    fn lane(&mut self, key: &str) -> &mut Lane {
        if !self.lanes.contains_key(key) && self.lanes.len() >= MAX_LANES {
            self.lanes.retain(|_, l| l.until.is_some());
            if self.lanes.len() >= MAX_LANES {
                self.lanes.clear();
            }
        }
        let rate = self.endpoint_rate;
        self.lanes.entry(key.to_string()).or_insert_with(|| Lane {
            limiter: rate.map(|r| RateLimiter::new(r, 1)),
            until: None,
        })
    }

    /// Whether `key` is paused now: what is refused meanwhile was sent before
    /// the pause.
    pub fn is_paused(&self, key: &str, now: Instant) -> bool {
        self.lanes
            .get(key)
            .and_then(|l| l.until)
            .is_some_and(|u| now < u)
    }

    /// A throttled answer from `key`: pause it for `wait`. The host as a
    /// whole is paused when a WAF answered, or when [`HOST_ENDPOINTS`]
    /// endpoints were throttled within [`HOST_WINDOW`].
    pub fn throttled(&mut self, key: &str, waf: bool, wait: Duration, now: Instant) -> PauseScope {
        let until = now + wait;
        let lane = self.lane(key);
        if lane.until.is_none_or(|u| u < until) {
            lane.until = Some(until);
        }
        self.recent
            .retain(|(t, k)| now.saturating_duration_since(*t) < HOST_WINDOW && k != key);
        self.recent.push((now, key.to_string()));
        if waf || self.recent.len() >= HOST_ENDPOINTS {
            self.pause_host_until(until);
            PauseScope::Host
        } else {
            PauseScope::Endpoint
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn retry_after_takes_seconds_and_all_three_dates() {
        let now = at(784_111_777 - 30);
        assert_eq!(retry_after("120", now), Some(Duration::from_secs(120)));
        assert_eq!(retry_after(" 0 ", now), Some(Duration::ZERO));
        assert_eq!(retry_after("99999999", now), Some(MAX_RETRY_AFTER));
        for d in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(retry_after(d, now), Some(Duration::from_secs(30)), "{d}");
        }
        // In the past: no wait.
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:49:37 GMT", at(784_111_777 + 5)),
            Some(Duration::ZERO)
        );
        for bad in [
            "",
            "-5",
            "1.5",
            "soon",
            "Sun, 31 Feb 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 25:49:37 GMT",
        ] {
            assert_eq!(retry_after(bad, now), None, "{bad:?}");
        }
    }

    fn head(status: u16, headers: &[&str]) -> Vec<u8> {
        let mut h = format!("HTTP/1.1 {status} X\r\n");
        for l in headers {
            h.push_str(l);
            h.push_str("\r\n");
        }
        h.push_str("\r\n");
        h.into_bytes()
    }

    #[test]
    fn throttling_is_told_apart_from_server_errors() {
        let now = at(1_000_000);
        // 429 always, with its Retry-After.
        let t = classify(429, &head(429, &["Retry-After: 7"]), b"", now).unwrap();
        assert_eq!(t.retry_after, Some(Duration::from_secs(7)));
        assert!(t.waf.is_none());
        // HTTP/2 rendered heads too.
        let h2 = b":status: 429\r\nretry-after: 3\r\n\r\n";
        assert_eq!(
            classify(429, h2, b"", now).unwrap().retry_after,
            Some(Duration::from_secs(3))
        );
        // A plain 500 or 503 is an answer: the payload may have caused it.
        assert!(classify(500, &head(500, &[]), b"Internal Server Error", now).is_none());
        assert!(classify(503, &head(503, &[]), b"Service Unavailable", now).is_none());
        assert!(classify(502, &head(502, &[]), b"Bad gateway", now).is_none());
        // A 503 asking to come back, or saying it is a rate limit, is not.
        assert!(classify(503, &head(503, &["Retry-After: 10"]), b"", now).is_some());
        assert!(classify(503, &head(503, &[]), b"Rate limit exceeded", now).is_some());
        // Cloudflare's rate limit under 403; a Cloudflare block of a payload
        // (no rate words) is an answer.
        let cf = head(403, &["Server: cloudflare", "CF-RAY: 1-AMS"]);
        let t = classify(403, &cf, b"Error 1015 You are being rate limited", now).unwrap();
        assert_eq!(t.waf, Some("cloudflare"));
        assert!(classify(403, &cf, b"Sorry, you have been blocked", now).is_none());
        assert_eq!(waf(&cf, b""), Some("cloudflare"));
        // A plain 403 or 200 never.
        assert!(classify(403, &head(403, &[]), b"Forbidden", now).is_none());
        assert!(
            classify(
                200,
                &head(200, &["Retry-After: 5"]),
                b"too many requests",
                now
            )
            .is_none()
        );
        // Spent rate limit headers with a 403 and Retry-After.
        assert!(
            classify(
                403,
                &head(403, &["X-RateLimit-Remaining: 0", "Retry-After: 2"]),
                b"",
                now
            )
            .is_some()
        );
        // Recognised WAFs.
        assert_eq!(waf(&head(403, &["X-Iinfo: 1"]), b""), Some("imperva"));
        assert_eq!(
            waf(&head(403, &[]), b"<h1>ModSecurity Action</h1>"),
            Some("modsecurity")
        );
        assert_eq!(waf(&head(200, &[]), b"hello"), None);
    }

    #[test]
    fn backoff_grows_with_jitter_and_stops_at_the_cap() {
        for attempt in 0..8 {
            let step = BACKOFF_BASE.saturating_mul(1 << attempt).min(BACKOFF_CAP);
            for r in [0u64, 1, 12345, u64::MAX] {
                let d = backoff(attempt, r);
                assert!(d >= step / 2 && d <= step, "{attempt} {r} {d:?}");
            }
        }
        assert!(backoff(30, 7) <= BACKOFF_CAP);
        assert_ne!(backoff(3, 1), backoff(3, 999));
        let t = Throttle {
            waf: None,
            retry_after: Some(Duration::from_secs(10)),
            reason: String::new(),
        };
        let w = wait_after(&t, 0, 123);
        assert!(w >= Duration::from_secs(10) && w <= Duration::from_secs(11));
        let none = Throttle {
            retry_after: None,
            ..t
        };
        assert!(wait_after(&none, 2, 5) <= Duration::from_secs(4));
    }

    #[test]
    fn adaptive_halves_and_grows_back_slowly() {
        let mut a = Adaptive::new(8, 20.0);
        a.throttled();
        assert_eq!((a.concurrency(), a.rate()), (4, 10.0));
        a.throttled();
        a.throttled();
        a.throttled();
        assert_eq!(a.concurrency(), 1);
        assert_eq!(a.slowdowns, 4);
        let mut grew = 0;
        for _ in 0..2000 {
            if a.answered() {
                grew += 1;
            }
        }
        assert_eq!((a.concurrency(), a.rate()), (8, 20.0));
        assert!(grew >= 7);
        // Nothing grows past what was asked.
        assert!(!a.answered());
        let mut slow = Adaptive::new(1, 0.1);
        slow.throttled();
        assert_eq!(slow.rate(), 0.1);
    }

    #[test]
    fn pacer_pauses_an_endpoint_then_the_host() {
        let t0 = Instant::now();
        let mut p = Pacer::new(0.0, None);
        assert_eq!(p.ready("GET /a", t0), Ready::Go(Duration::ZERO));
        let s = p.throttled("GET /a", false, Duration::from_secs(5), t0);
        assert_eq!(s, PauseScope::Endpoint);
        assert_eq!(p.ready("GET /a", t0), Ready::Paused(Duration::from_secs(5)));
        // Another endpoint goes on.
        assert_eq!(p.ready("GET /b", t0), Ready::Go(Duration::ZERO));
        // A second endpoint throttled soon after pauses the host.
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(
            p.throttled("GET /b", false, Duration::from_secs(4), t1),
            PauseScope::Host
        );
        assert_eq!(p.ready("GET /c", t1), Ready::Paused(Duration::from_secs(4)));
        let t2 = t0 + Duration::from_secs(6);
        assert_eq!(p.ready("GET /c", t2), Ready::Go(Duration::ZERO));
        // A WAF pauses the host at once.
        let mut w = Pacer::new(0.0, None);
        assert_eq!(
            w.throttled("GET /a", true, Duration::from_secs(2), t0),
            PauseScope::Host
        );
        assert!(matches!(w.ready("POST /x", t0), Ready::Paused(_)));
    }

    #[test]
    fn pacer_keeps_host_and_endpoint_rates() {
        let t0 = Instant::now();
        let mut p = Pacer::new(10.0, Some(1.0));
        assert_eq!(p.ready("a", t0), Ready::Go(Duration::ZERO));
        // The host's next slot is 100 ms off; the endpoint's a second.
        assert_eq!(p.ready("b", t0), Ready::Go(Duration::from_millis(100)));
        match p.ready("a", t0) {
            Ready::Go(d) => assert!(d >= Duration::from_millis(900), "{d:?}"),
            r => panic!("{r:?}"),
        }
        p.set_rate(0.0);
        assert_eq!(p.ready("c", t0), Ready::Go(Duration::ZERO));
    }

    #[test]
    fn outcomes() {
        for o in Outcome::ALL {
            assert_eq!(Outcome::parse(o.as_str()), Some(o));
        }
        assert!(Outcome::Failed.tested() && !Outcome::Throttled.tested());
        assert!(Outcome::Throttled.retry_later() && Outcome::Unreachable.retry_later());
        assert!(!Outcome::NotSent.retry_later() && !Outcome::Tested.retry_later());
    }
}
