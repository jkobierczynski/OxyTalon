//! Baseline and differential comparison helpers shared by the rules that
//! judge whether two responses are "the same page". Adapted from ZAP's
//! `SqlInjectionScanRule.stripOff` / commonlib `ComparableResponse` and
//! brainproxy's `scan/active/rules/injection/common.rs` (Apache-2.0).

use std::collections::HashMap;

use crate::encode::{form_encode, xml_encode};
use crate::probe::Response;

/// ZAP `getHTMLEncode`: only `<` and `>` are encoded.
fn zap_html_encode(s: &str) -> String {
    s.replace('<', "&#60;").replace('>', "&#62;")
}

/// HTML escaping as web frameworks do it, with `apos` for a single quote.
fn framework_html_escape(s: &str, apos: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', apos)
}

/// Remove `pattern` from `body` in every form an app may echo it: as sent,
/// URL-encoded, HTML-encoded (raw and URL-encoded), XML-escaped, the framework
/// quote escapes, and as a JSON string.
pub fn strip_off(body: &str, pattern: &str) -> String {
    if pattern.is_empty() {
        return body.to_string();
    }
    let url = form_encode(pattern);
    let html1 = zap_html_encode(pattern);
    let html2 = zap_html_encode(&url);
    let xml = xml_encode(pattern);
    let html_dec = framework_html_escape(pattern, "&#39;");
    let html_hex = framework_html_escape(pattern, "&#x27;");
    let json = serde_json::to_string(pattern)
        .map(|j| j[1..j.len() - 1].to_string())
        .unwrap_or_default();
    let mut result = body.to_string();
    for p in [&url, &html2, &html1, &xml, &html_dec, &html_hex, &json] {
        if !p.is_empty() {
            result = result.replace(p.as_str(), "");
        }
    }
    result.replace(pattern, "")
}

/// Remove both the original and the attack value (ZAP `stripOffOriginalAndAttackParam`).
pub fn strip_off_both(body: &str, original: &str, attack: &str) -> String {
    strip_off(&strip_off(body, attack), original)
}

/// The last `Location` header (case-insensitive).
fn location(resp: &Response) -> Option<&str> {
    resp.headers
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.as_str())
}

/// Whether two responses are "the same page": same status, equal bodies once
/// both sent values are stripped, and (on a redirect) the same `Location`.
/// `a_sent`/`b_sent` are the values injected to produce each.
pub fn same_page(a: &Response, a_sent: &str, b: &Response, b_sent: &str) -> bool {
    if a.status != b.status {
        return false;
    }
    if (300..400).contains(&a.status) && location(a) != location(b) {
        return false;
    }
    strip_off_both(a.body_str(), a_sent, b_sent) == strip_off_both(b.body_str(), a_sent, b_sent)
}

/// Word-count bag of a text (alphanumeric runs), optionally masking any word
/// that contains a digit (clocks, counters, tokens) to one token.
fn words(s: &str, mask: bool) -> HashMap<String, u32> {
    let mut m = HashMap::new();
    for w in s
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
    {
        let w = if mask && w.contains(|c: char| c.is_ascii_digit()) {
            "0".to_string()
        } else {
            w.to_string()
        };
        *m.entry(w).or_insert(0) += 1;
    }
    m
}

/// 1 minus the Dice coefficient of two texts' word counts: 0 for the same
/// words, 1 for none shared.
pub fn word_distance(a: &str, b: &str, mask: bool) -> f64 {
    let (wa, wb) = (words(a, mask), words(b, mask));
    let total: u32 = wa.values().sum::<u32>() + wb.values().sum::<u32>();
    if total == 0 {
        return 0.0;
    }
    let shared: u32 = wa
        .iter()
        .map(|(w, n)| (*n).min(wb.get(w).copied().unwrap_or(0)))
        .sum();
    1.0 - f64::from(2 * shared) / f64::from(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str) -> Response {
        Response::new(status, vec![], body.as_bytes().to_vec())
    }

    #[test]
    fn strip_variants() {
        assert_eq!(
            strip_off(
                "You searched for 1 AND 1=1 -- , 1+AND+1%3D1+--+.",
                "1 AND 1=1 -- "
            ),
            "You searched for , ."
        );
        assert_eq!(strip_off("x &#60;x&#62; y", "<x>"), "x  y");
        assert_eq!(strip_off("a 'q' &apos;q&apos;", "'q'"), "a  ");
        assert_eq!(
            strip_off_both("about cats. You sent cats AND 1=1", "cats", "cats AND 1=1"),
            "about . You sent "
        );
    }

    #[test]
    fn same_page_strips_sent_values() {
        let a = resp(200, "Results for 1: apple, pear");
        let b = resp(200, "Results for 1 AND 1=1 -- : apple, pear");
        assert!(same_page(&a, "1", &b, "1 AND 1=1 -- "));
        let c = resp(200, "Results for 1 AND 1=2 -- : (none)");
        assert!(!same_page(&a, "1", &c, "1 AND 1=2 -- "));
    }

    #[test]
    fn distances() {
        assert_eq!(word_distance("a b c", "a b c", false), 0.0);
        assert!(word_distance("a b c", "x y z", false) > 0.9);
        // Masking a counter word makes two pages match.
        assert!(
            word_distance("count 41", "count 42", true)
                < word_distance("count 41", "count 42", false)
        );
    }
}
