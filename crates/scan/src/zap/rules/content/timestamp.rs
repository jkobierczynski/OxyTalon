//! Ported from ZAP TimestampDisclosureScanRule (pscanrules, Apache License 2.0).
//! Adapted from brainproxy's port, crates/core/src/scan/passive/rules/content/timestamp.rs
//! (Apache License 2.0); see NOTICE.

use std::sync::LazyLock;

use crate::zap::util::{civil_from_days, days_from_civil, now_unix};
use regex::Regex;

use super::common::{is_css, is_font, is_javascript};
use crate::zap::{AlertDef, Confidence, Finding, Message, PassiveRule, Risk};

static ALERT: AlertDef = AlertDef {
    alert_ref: "10096",
    name: "Timestamp Disclosure - Unix",
    risk: Risk::Low,
    confidence: Confidence::Low,
    cwe: 497,
    wasc: 13,
    description: "A timestamp was disclosed by the application/web server. - Unix",
    solution: "Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to \
        disclose exploitable patterns.",
    references: &["https://cwe.mitre.org/data/definitions/200.html"],
    tags: &[
        "OWASP_2025_A01",
        "OWASP_2021_A01",
        "OWASP_2017_A03",
        "SYSTEMIC",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const EPOCH_Y2038: i64 = 2_147_483_647;

/// `\b(?:1\d|2[0-2])\d{8}\b`; ZAP's `(?!%)` is checked in code.
static PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:\b)(?:1[0-9]|2[0-2])[0-9]{8}(?-u:\b)").unwrap());

const IGNORED_HEADERS: [&str; 11] = [
    "keep-alive",
    "cache-control",
    "etag",
    "age",
    "strict-transport-security",
    "report-to",
    "nel",
    "expect-ct",
    "ratelimit-reset",
    "x-ratelimit-reset",
    "x-rate-limit-reset",
];

/// `t` (Unix seconds) moved by whole years, the day of month kept (29
/// February becomes the 28th where needed), like ZAP's `plusYears`.
fn shift_years(t: i64, years: i64) -> i64 {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    let y = y + years;
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let d = if m == 2 && d == 29 && !leap { 28 } else { d };
    days_from_civil(y, m, d) * 86_400 + secs
}

/// MEDIUM threshold range: [now - 10 years, min(Y2038, now + 10 years)].
fn range() -> (i64, i64) {
    let now = now_unix();
    (shift_years(now, -10), shift_years(now, 10).min(EPOCH_Y2038))
}

/// `yyyy-MM-dd HH:mm:ss` (UTC).
fn format_ts(ts: i64) -> String {
    let (days, secs) = (ts.div_euclid(86_400), ts.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// The most other matches a finding's other info lists.
const MORE: usize = 5;

/// One finding for `text` (a header's value or the body), with its first timestamp as
/// evidence. Diverges from ZAP, which raises one per match: a bundle or a list of records
/// raised hundreds from one response, each counted as a hit.
fn scan_text(name: &str, text: &str, (start, stop): (i64, i64), out: &mut Vec<Finding>) {
    let mut found = PATTERN.find_iter(text).filter_map(|m| {
        if text.as_bytes().get(m.end()) == Some(&b'%') || in_url(text, m.start()) {
            return None;
        }
        let ts = m
            .as_str()
            .parse::<i64>()
            .ok()
            .filter(|ts| (start..=stop).contains(ts))?;
        Some((m.as_str(), ts))
    });
    let Some((first, ts)) = found.next() else {
        return;
    };
    let mut other = format!("{first}, which evaluates to: {}.", format_ts(ts));
    let rest: Vec<&str> = found.map(|(m, _)| m).collect();
    if !rest.is_empty() {
        let shown = rest
            .iter()
            .take(MORE)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        let more = rest.len().saturating_sub(MORE);
        other += &format!(
            "\nAlso: {shown}{}.",
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        );
    }
    out.push(ALERT.raise(name, first).other_info(other));
}

/// Whether the number at `at` is part of a URL (`/item/1700000000`, `?id=1969196030`): ids
/// in links, not times. Looks back over the token it is in, to whitespace, a quote or a bracket.
fn in_url(text: &str, at: usize) -> bool {
    let token_start = text[..at]
        .rfind(|c: char| c.is_whitespace() || "\"'`<>()[]{},".contains(c))
        .map_or(0, |i| i + 1);
    let token = &text[token_start..at];
    token.contains('/') || token.contains('?') || token.contains('&')
}

pub struct Timestamp;

impl PassiveRule for Timestamp {
    fn id(&self) -> u32 {
        10096
    }

    fn name(&self) -> &'static str {
        "Timestamp Disclosure"
    }

    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }

    fn scan(&self, msg: &Message, out: &mut Vec<Finding>) {
        if is_font(msg) {
            return;
        }
        let r = range();
        for (k, v) in &msg.resp_headers {
            if !IGNORED_HEADERS.iter().any(|h| k.eq_ignore_ascii_case(h)) {
                scan_text(k, v, r, out);
            }
        }
        // Diverges from ZAP: numbers in scripts and stylesheets are build constants, ids and
        // sizes (a gas fee of 1500000000), not times the server disclosed.
        if !is_javascript(msg) && !is_css(msg) {
            scan_text("", msg.body(), r, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zap::util::testing::msg;

    fn now() -> i64 {
        now_unix()
    }

    #[test]
    fn flags_recent_timestamps_in_headers_and_body() {
        let ts = (now() - 86_400).to_string();
        let f = msg("https://a.test/")
            .header("X-Generated", &ts)
            .header("ETag", &ts)
            .body(&format!("{{\"created\":{ts}}}"))
            .scan(&Timestamp);
        assert_eq!(f.len(), 2);
        assert_eq!(
            (f[0].param.as_str(), f[0].evidence.as_str()),
            ("X-Generated", ts.as_str())
        );
        assert_eq!(f[1].param, "");
        assert!(
            f[1].other_info
                .starts_with(&format!("{ts}, which evaluates to: "))
        );
        assert_eq!(format_ts(1704114087), "2024-01-01 13:01:27");
    }

    /// One finding per response part however many numbers it has (520 hits came from one
    /// bundle), and none for ids in URLs or for constants in scripts.
    #[test]
    fn one_finding_per_part_and_not_ids_in_urls_or_scripts() {
        // The clock is read once: read per value, a second can tick between two of them.
        let base = now();
        let ts = |d: i64| (base - d).to_string();
        let records: String = (1..=8)
            .map(|d| format!("{{\"t\":{}}},", ts(d * 60)))
            .collect();
        let f = msg("https://a.test/")
            .header("Content-Type", "application/json")
            .body(&records)
            .scan(&Timestamp);
        assert_eq!((f.len(), f[0].evidence.as_str()), (1, ts(60).as_str()));
        assert!(
            f[0].other_info.contains("and 2 more"),
            "{}",
            f[0].other_info
        );

        let steam = format!(
            r#"{{"url":"https://store.test/app?id={a}","img":"/items/{a}/x.png","next":"?p=1&since={a}"}}"#,
            a = ts(1)
        );
        assert!(
            msg("https://a.test/")
                .header("Content-Type", "application/json")
                .body(&steam)
                .scan(&Timestamp)
                .is_empty()
        );
        let js = format!("const fee = z.from(\"{}\");", ts(1));
        assert!(
            msg("https://a.test/c.js")
                .body(&js)
                .scan(&Timestamp)
                .is_empty()
        );
        let js = msg("https://a.test/c")
            .header("Content-Type", "text/javascript")
            .body(&js);
        assert!(js.scan(&Timestamp).is_empty());
    }

    #[test]
    fn ignores_out_of_range_percent_and_fonts() {
        let old = (now() - 11 * 366 * 86_400).to_string();
        let recent = now().to_string();
        let body = format!("{old} {recent}% 12345678901 {recent}0");
        assert!(
            msg("https://a.test/")
                .body(&body)
                .scan(&Timestamp)
                .is_empty()
        );
        let font = msg("https://a.test/f.woff2").body(&recent);
        assert!(font.scan(&Timestamp).is_empty());
    }
}
