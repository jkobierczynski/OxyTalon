//! Helpers shared by the ported active rules.
//!
//! Adapted from brainproxy's `scan/active/rules/injection/common.rs` and
//! `scan/active/rules/differential.rs` (Apache-2.0), themselves rebuilt from
//! OWASP ZAP core (`AbstractPlugin`, `SqlInjectionScanRule.stripOff`,
//! `MessageFormat`, commons-text) the ascanrules classes rely on. The
//! differential helper backs the LDAP (40015) and XPath (90021) rules.

use crate::diff::{strip_off_both, word_distance};
use crate::encode::unescape_html4;
use crate::policy::Strength;
use crate::probe::Response;
use crate::rule::Cx;
use crate::util::rand_u64;

/// Pick the value for an attack strength from `[LOW, MEDIUM, HIGH, INSANE]`.
pub(crate) fn by_strength<T: Copy>(s: Strength, v: [T; 4]) -> T {
    s.pick(v)
}

/// The parameter label and original (decoded) value of the point under attack.
pub(crate) fn point(cx: &Cx) -> (String, String) {
    let p = cx.point();
    (p.label(), p.value.clone())
}

/// `java.util.regex` source to Rust `regex` source: `\Q...\E` quoted sections
/// become escaped literals; everything else is kept.
#[allow(dead_code)]
pub(crate) fn java_regex(src: &str) -> String {
    let mut out = String::new();
    let mut rest = src;
    while let Some(i) = rest.find(r"\Q") {
        out.push_str(&rest[..i]);
        let quoted = &rest[i + 2..];
        let end = quoted.find(r"\E").unwrap_or(quoted.len());
        out.push_str(&regex::escape(&quoted[..end]));
        rest = quoted.get(end + 2..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Java `String.valueOf(double)` for the small whole numbers rules use as delays
/// (`5.0`), which ZAP puts in some payloads.
#[allow(dead_code)]
pub(crate) fn java_double(x: f64) -> String {
    if x.fract() == 0.0 && x.abs() < 1e7 {
        format!("{x:.1}")
    } else {
        format!("{x}")
    }
}

/// A number as `java.text.MessageFormat` prints it in alert texts (`5,012`).
pub(crate) fn grouped(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 {
        out.insert(0, '-');
    }
    out
}

/// Java `String.length()` (UTF-16 code units).
#[allow(dead_code)]
pub(crate) fn java_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// A random value for control requests: 8 digits for a numeric original, else 8
/// lowercase letters. Error checks send it in front of their error characters:
/// a syntax error doesn't depend on the value before the quote; content the
/// attack value happened to find does.
pub(crate) fn control_token(numeric: bool) -> String {
    crate::util::control_token(numeric)
}

/// ZAP `CommandInjectionScanRule.insertUninitVar`: puts an uninitialised shell
/// variable (`$a`, `$ab`) before each whitespace and `/` to evade filters.
#[allow(dead_code)]
pub(crate) fn insert_uninit_var(cmd: &str) -> String {
    let r = rand_u64();
    let len = 1 + (r % 2) as usize; // 1 or 2 letters after '$'
    let mut var = String::from("$");
    for i in 0..len {
        var.push((b'a' + ((r >> (8 * (i + 1))) % 26) as u8) as char);
    }
    let mut out = String::with_capacity(cmd.len() * 2);
    for c in cmd.chars() {
        if c.is_whitespace() {
            out.push_str(&var);
            out.push(' ');
        } else if c == '/' {
            out.push_str(&var);
            out.push('/');
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Boolean differential (LDAP 40015, XPath 90021)
// ---------------------------------------------------------------------------

/// Above this distance between two requests for the original page, nothing is comparable.
const MAX_NOISE: f64 = 0.15;
/// How far above the noise a page may be and still be "the same page".
const SAME_SLACK: f64 = 0.01;
/// The least distance, besides twice the noise, that makes a page "a different page".
const DIFF_MIN: f64 = 0.03;

/// Which value of the pair gave the original page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kept {
    /// The always-true condition: it was ANDed with the original condition.
    ByTrue,
    /// The always-false condition: it was ORed with the original condition.
    ByFalse,
}

/// `body` with the values sent taken out, in the forms an app may echo them.
/// Entities are decoded first: stripping the original value out of an
/// entity-encoded attack would leave the rest of the attack behind.
fn normalize(body: &str, a: &str, b: &str) -> String {
    strip_off_both(&unescape_html4(body), a, b)
}

/// How pages are compared for one insertion point.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Scale {
    noise: f64,
    mask: bool,
}

/// How different two pages are, with the values sent for each stripped from both.
/// A different status is a different page.
fn distance(a: &Response, a_sent: &str, b: &Response, b_sent: &str, mask: bool) -> f64 {
    if a.status != b.status {
        return 1.0;
    }
    word_distance(
        &normalize(a.body_str(), a_sent, b_sent),
        &normalize(b.body_str(), a_sent, b_sent),
        mask,
    )
}

/// How to compare pages, from two requests for the original page (sent `orig`);
/// None when they differ too much to compare anything.
fn scale(one: &Response, two: &Response, orig: &str) -> Option<Scale> {
    let raw = distance(one, orig, two, orig, false);
    let masked = distance(one, orig, two, orig, true);
    let scale = if masked < raw {
        Scale {
            noise: masked,
            mask: true,
        }
    } else {
        Scale {
            noise: raw,
            mask: false,
        }
    };
    (scale.noise <= MAX_NOISE).then_some(scale)
}

/// An answer the app gave on purpose: not a server error or a rate limit.
fn ordinary(r: &Response) -> bool {
    r.status < 500 && r.status != 429
}

fn verdict(
    sc: Scale,
    orig: &str,
    base: &Response,
    t: (&Response, &str),
    f: (&Response, &str),
) -> Option<Kept> {
    if !ordinary(t.0) || !ordinary(f.0) {
        return None;
    }
    let same = |d: f64| d <= sc.noise + SAME_SLACK;
    let differs = |d: f64| d >= 2.0 * sc.noise + DIFF_MIN;
    if !differs(distance(t.0, t.1, f.0, f.1, sc.mask)) {
        return None;
    }
    let dt = distance(base, orig, t.0, t.1, sc.mask);
    let df = distance(base, orig, f.0, f.1, sc.mask);
    if same(dt) && differs(df) {
        Some(Kept::ByTrue)
    } else if same(df) && differs(dt) {
        Some(Kept::ByFalse)
    } else {
        None
    }
}

/// The original page and how much it changes by itself, for one insertion point.
pub(crate) struct Differential<'a> {
    cx: &'a Cx<'a>,
    orig: String,
    scale: Scale,
}

impl<'a> Differential<'a> {
    /// Request the original page twice; None when it fails, is an error, or is too unstable.
    pub(crate) async fn new(cx: &'a Cx<'a>) -> Option<Differential<'a>> {
        let orig = cx.point().value.clone();
        let one = cx.send(cx.base_request().to_vec()).await.ok()?;
        let two = cx.send(cx.base_request().to_vec()).await.ok()?;
        if !ordinary(&one) || !ordinary(&two) {
            return None;
        }
        let scale = scale(&one, &two, &orig)?;
        Some(Differential { cx, orig, scale })
    }

    fn verdict(&self, base: &Response, t: (&Response, &str), f: (&Response, &str)) -> Option<Kept> {
        verdict(self.scale, &self.orig, base, t, f)
    }

    /// Send the pair; when one value keeps the original page and the other
    /// changes it, send the original and the pair again and require agreement.
    /// Returns which value kept it and the response to the always-true value.
    pub(crate) async fn test(&self, t: &str, f: &str) -> Option<(Kept, Response)> {
        let base = self.cx.send(self.cx.base_request().to_vec()).await.ok()?;
        let tr = self.cx.send_payload(t).await.ok()?;
        let fr = self.cx.send_payload(f).await.ok()?;
        let kept = self.verdict(&base, (&tr, t), (&fr, f))?;
        if self.cx.stopped() {
            return None;
        }
        let base2 = self.cx.send(self.cx.base_request().to_vec()).await.ok()?;
        let tr2 = self.cx.send_payload(t).await.ok()?;
        let fr2 = self.cx.send_payload(f).await.ok()?;
        (self.verdict(&base2, (&tr2, t), (&fr2, f)) == Some(kept)).then_some((kept, tr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str) -> Response {
        Response::new(status, vec![], body.as_bytes().to_vec())
    }

    #[test]
    fn java_regex_quotes() {
        assert_eq!(java_regex(r"\Q[Microsoft]\E"), r"\[Microsoft\]");
        assert_eq!(
            java_regex(r#"near ".+": syntax error"#),
            r#"near ".+": syntax error"#
        );
        assert_eq!(java_regex(r"a\Q.\Eb\Q*\E"), r"a\.b\*");
    }

    #[test]
    fn java_formatting() {
        assert_eq!(java_double(5.0), "5.0");
        assert_eq!(grouped(5012), "5,012");
        assert_eq!(grouped(1234567), "1,234,567");
        assert_eq!(java_len("a\u{1F600}"), 3);
        assert_eq!(by_strength(Strength::High, [1, 2, 3, 4]), 3);
    }

    #[test]
    fn uninit_var() {
        for _ in 0..20 {
            let s = insert_uninit_var("cat /etc/passwd");
            let var = &s[3..s.find(' ').unwrap()];
            assert!(var.starts_with('$') && (2..=3).contains(&var.len()), "{s}");
            assert!(var[1..].chars().all(|c| c.is_ascii_lowercase()), "{s}");
            assert_eq!(s, format!("cat{var} {var}/etc{var}/passwd"));
        }
    }

    #[test]
    fn verdicts() {
        let v = |base: &Response, t: (&Response, &str), f: (&Response, &str)| {
            verdict(
                Scale {
                    noise: 0.0,
                    mask: false,
                },
                "alice",
                base,
                t,
                f,
            )
        };
        let found = resp(200, "<p>alice: Alice Smith, 1 Main St</p>");
        let none = resp(200, "<p>nothing found</p>");
        let all = resp(
            200,
            "<p>alice: Alice Smith, 1 Main St</p><p>bob: Bob Jones, 2 High St</p>",
        );
        assert_eq!(v(&found, (&found, "t"), (&none, "f")), Some(Kept::ByTrue));
        assert_eq!(v(&found, (&all, "t"), (&found, "f")), Some(Kept::ByFalse));
        assert_eq!(v(&found, (&none, "t"), (&none, "f")), None);
        assert_eq!(v(&found, (&found, "t"), (&resp(500, "x"), "f")), None);
    }

    #[test]
    fn echoed_values_are_stripped_entity_encoded() {
        let a = resp(200, "nothing found for (uid=alice)");
        let b = resp(
            200,
            "nothing found for &#x28;uid&#x3d;alice&#x29;&#x28;objectClass&#x3d;&#x2a;&#x29;",
        );
        assert_eq!(
            distance(&a, "alice", &b, "alice)(objectClass=*", false),
            0.0
        );
    }
}
