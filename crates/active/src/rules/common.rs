//! Helpers shared by the ported active rules.
//!
//! Adapted from brainproxy's `scan/active/rules/injection/common.rs` and
//! `scan/active/rules/differential.rs` (Apache-2.0), themselves rebuilt from
//! OWASP ZAP core (`AbstractPlugin`, `SqlInjectionScanRule.stripOff`,
//! `MessageFormat`, commons-text) the ascanrules classes rely on. The
//! differential helper backs the LDAP (40015) and XPath (90021) rules.

/// Implements the fixed part of [`crate::rule::ActiveRule`] for a probe rule;
/// `$run` is an `async fn(&Cx)` doing the scan.
macro_rules! probe_rule {
    (
        $ty:ident, $id:literal, $name:literal, zap: $zap:literal, cwe: $cwe:literal, wasc: $wasc:literal,
        $cat:ident, $scope:ident, $alerts:ident, $run:path $(, intrusive: $intr:literal)?
    ) => {
        pub struct $ty;

        impl $crate::rule::ActiveRule for $ty {
            fn id(&self) -> &'static str {
                $id
            }
            fn name(&self) -> &'static str {
                $name
            }
            fn zap_plugin_id(&self) -> u32 {
                $zap
            }
            fn cwe(&self) -> u32 {
                $cwe
            }
            fn wasc(&self) -> u32 {
                $wasc
            }
            fn category(&self) -> $crate::rule::Category {
                $crate::rule::Category::$cat
            }
            fn alerts(&self) -> &'static [&'static $crate::rule::AlertDef] {
                &$alerts
            }
            fn scope(&self) -> $crate::rule::RuleScope {
                $crate::rule::RuleScope::$scope
            }
            fn intrusive(&self) -> bool {
                false $(|| $intr)?
            }
            fn scan<'a>(&'a self, cx: &'a $crate::rule::Cx<'a>) -> $crate::probe::BoxFuture<'a, ()> {
                Box::pin($run(cx))
            }
        }
    };
}

use std::time::Duration;

use crate::diff::{strip_off_both, word_distance};
use crate::encode::unescape_html4;
use crate::policy::Strength;
use crate::probe::Response;
use crate::rule::Cx;
use crate::timing::{self, Timing};
use crate::util::rand_u64;
use crate::verify::proof::delayed;

/// Pick the value for an attack strength from `[LOW, MEDIUM, HIGH, INSANE]`.
pub(crate) fn by_strength<T: Copy>(s: Strength, v: [T; 4]) -> T {
    s.pick(v)
}

/// One HTML tag found in a document: its lower-cased name and its raw text
/// (`<a href="x">`), enough to read attributes from.
#[derive(Debug, Clone)]
pub(crate) struct Tag {
    pub name: String,
    pub raw: String,
    /// Byte offset just past the tag's `>` (start of element content).
    pub end: usize,
}

impl Tag {
    /// The value of attribute `name` (case-insensitive), with HTML entities decoded.
    pub fn attr(&self, name: &str) -> Option<String> {
        attr_value(&self.raw, name)
    }
}

/// A lenient scan for opening tags whose name is in `names` (lower-case), in
/// document order. Good enough for the active rules that read `meta`, `script`,
/// `input`, `a` and `form` tags; not a full HTML parser.
pub(crate) fn tags(body: &str, names: &[&str]) -> Vec<Tag> {
    scan_tags(body, |n| names.contains(&n))
}

/// Every opening tag in document order (closing tags, doctypes and comments
/// left out).
pub(crate) fn all_tags(body: &str) -> Vec<Tag> {
    scan_tags(body, |n| n.starts_with(|c: char| c.is_ascii_alphabetic()))
}

fn scan_tags(body: &str, keep: impl Fn(&str) -> bool) -> Vec<Tag> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = body[i..].find('<') {
        let at = i + off;
        let rest = &body[at..];
        // Skip comments.
        if let Some(c) = rest.strip_prefix("<!--") {
            i = c.find("-->").map(|e| at + 4 + e + 3).unwrap_or(body.len());
            continue;
        }
        // Read the tag name.
        let after = &body[at + 1..];
        let name_len = after
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(after.len());
        let name = after[..name_len].to_ascii_lowercase();
        // Find the tag's closing '>'.
        let close = bytes[at..].iter().position(|&b| b == b'>').map(|p| at + p);
        let Some(close) = close else { break };
        if keep(&name) {
            out.push(Tag {
                name,
                raw: body[at..=close].to_string(),
                end: close + 1,
            });
        }
        i = close + 1;
    }
    out
}

/// The value of an attribute in a single tag's raw text (quoted or bare).
pub(crate) fn attr_value(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    loop {
        let rel = lower[from..].find(&name.to_ascii_lowercase())?;
        let at = from + rel;
        // Must be preceded by whitespace or `<tagname` boundary.
        let before_ok = at == 0 || lower.as_bytes()[at - 1].is_ascii_whitespace();
        let after = at + name.len();
        let mut j = after;
        while j < tag.len() && tag.as_bytes()[j].is_ascii_whitespace() {
            j += 1;
        }
        if before_ok && tag.as_bytes().get(j) == Some(&b'=') {
            j += 1;
            while j < tag.len() && tag.as_bytes()[j].is_ascii_whitespace() {
                j += 1;
            }
            let value = match tag.as_bytes().get(j) {
                Some(&q @ (b'"' | b'\'')) => {
                    let start = j + 1;
                    let end = tag[start..]
                        .find(q as char)
                        .map(|e| start + e)
                        .unwrap_or(tag.len());
                    &tag[start..end]
                }
                _ => {
                    let start = j;
                    let end = tag[start..]
                        .find(|c: char| c.is_whitespace() || c == '>')
                        .map(|e| start + e)
                        .unwrap_or(tag.len());
                    &tag[start..end]
                }
            };
            return Some(unescape_html4(value.trim_end_matches('/')));
        }
        from = at + name.len();
    }
}

// ---------------------------------------------------------------------------
// Small in-house base64 and hex (no extra crate), for the padding-oracle rule.
// ---------------------------------------------------------------------------

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_encode_with(alphabet: &[u8; 64], pad: bool, data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(alphabet[(n >> 18) as usize & 63] as char);
        out.push(alphabet[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(n >> 6) as usize & 63] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[n as usize & 63] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

/// Standard base64 encode, with padding.
pub(crate) fn b64_encode(data: &[u8]) -> String {
    b64_encode_with(STD, true, data)
}

/// URL-safe base64 encode, without padding.
pub(crate) fn b64url_encode(data: &[u8]) -> String {
    b64_encode_with(URL, false, data)
}

fn b64_decode_with(alphabet: &[u8; 64], s: &str) -> Option<Vec<u8>> {
    let mut idx = [255u8; 256];
    for (i, &c) in alphabet.iter().enumerate() {
        idx[c as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = idx[c as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Standard base64 decode (lenient: missing padding and trailing bits allowed).
pub(crate) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    b64_decode_with(STD, s)
}

/// URL-safe base64 decode (lenient).
pub(crate) fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    b64_decode_with(URL, s)
}

/// Lower-case hex encode.
pub(crate) fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Hex decode; None on an odd length or a non-hex digit.
pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Case-insensitive substring search from `start`.
pub(crate) fn find_ci(haystack: &str, needle: &str, start: usize) -> Option<usize> {
    if needle.is_empty() || start > haystack.len() {
        return None;
    }
    haystack[start..]
        .to_ascii_lowercase()
        .find(&needle.to_ascii_lowercase())
        .map(|p| p + start)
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

/// Run a param-scoped out-of-band (OAST) check at the current insertion point.
///
/// Registers one callback probe, sends every payload `build` makes from it
/// (raw, unescaped, so template/JNDI syntax reaches the sink), and then either
/// reports `alert` immediately when a callback is already in, or hands the probe
/// to the engine's end-of-scan sweep for a late one. Does nothing when the
/// project has no OAST configured. The finding names the insertion point and
/// carries the payload that was sent. With `encode` the payload is escaped for
/// its location (markup with spaces and quotes); without it, it goes in as
/// written (lookup strings a server must see verbatim).
pub(crate) async fn param_oob_check(
    cx: &crate::rule::Cx<'_>,
    alert: &'static crate::rule::AlertDef,
    build: impl Fn(&crate::oast::OastProbe) -> Vec<String>,
    note: &str,
    encode: bool,
) {
    let Some(oast) = cx.oast() else {
        return;
    };
    if cx.stopped() {
        return;
    }
    let Ok(probe) = oast.register().await else {
        return;
    };
    let label = cx.point().label();
    let payloads = build(&probe);
    let mut last = None;
    for payload in &payloads {
        if cx.stopped() {
            return;
        }
        let sent = if encode {
            cx.send_payload(payload).await
        } else {
            cx.send_payload_raw(payload).await
        };
        if let Ok(resp) = sent {
            last = Some((resp, payload.clone()));
        }
    }
    let Some((resp, payload)) = last else {
        return;
    };
    let finding = |extra: &str| {
        let info = if extra.is_empty() {
            note.to_string()
        } else {
            format!("{note} {extra}")
        };
        alert
            .raise(Some(label.clone()), probe.url.clone())
            .payload(payload.clone())
            .other_info(info)
    };
    match oast.poll(&probe).await {
        Ok(hits) if !hits.is_empty() => {
            let kinds = kinds_note(&hits);
            let mut f = finding(&kinds);
            if let Some(p) = oob_proof(&probe, &payload) {
                f = f.proof_raw(p);
            }
            cx.report(f, &resp);
        }
        _ => cx.watch_oast(probe.clone(), finding(""), &resp),
    }
}

/// Asks for a delay with a timing `template` (see [`delayed`]) and for none, in
/// alternating rounds. The payload and its answer when every asked-for delay,
/// and only those, came. A proof with the same template has the verifier ask
/// for other delays than these.
pub(crate) async fn confirm_delay(cx: &Cx<'_>, template: &str) -> Option<(String, Response)> {
    const ROUNDS: usize = 2;
    for &secs in timing::delays(cx.strength()) {
        let delay = Duration::from_secs(secs);
        let payload = delayed(template, secs);
        let mut rounds = Vec::new();
        let mut last = None;
        for _ in 0..ROUNDS {
            if cx.stopped() {
                return None;
            }
            let slow = cx.send_payload_delayed(&payload, delay).await.ok()?;
            let control = cx.send_payload(&delayed(template, 0)).await.ok()?;
            rounds.push((slow.duration, control.duration));
            last = Some(slow);
        }
        if timing::attributable(delay, &rounds) == Timing::Confirmed {
            return Some((payload, last?));
        }
    }
    None
}

/// The finding's timing proof gives the payload the rule sent.
#[cfg(test)]
pub(crate) fn delay_proof_fits(f: &crate::rule::Finding) -> bool {
    use crate::verify::ProofKind;
    let Some(proof) = &f.proof else { return false };
    let ProofKind::Timing { template } = &proof.kind else {
        return false;
    };
    proof.check().is_ok() && f.payload == delayed(template, 5)
}

/// The proof of a finding whose payload already called back: the payload
/// with the probe's URL (or host) as `{oob}`. `None` when the payload does
/// not carry either.
pub(crate) fn oob_proof(
    probe: &crate::oast::OastProbe,
    payload: &str,
) -> Option<crate::verify::Proof> {
    use crate::verify::{Proof, ProofKind};
    let template = if payload.contains(&probe.url) {
        payload.replace(&probe.url, "{oob}")
    } else if !probe.host.is_empty() && payload.contains(&probe.host) {
        payload.replace(&probe.host, "{oob}")
    } else {
        return None;
    };
    let mut p = Proof::new(ProofKind::Oob { template });
    p.payload = Some(payload.to_string());
    p.oob_seen = true;
    p.check().ok().map(|()| p)
}

/// A short note of the protocols a set of callbacks arrived over.
pub(crate) fn kinds_note(hits: &[crate::oast::OastHit]) -> String {
    let mut kinds: Vec<&str> = hits.iter().map(|h| h.kind.as_str()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    format!("Out-of-band callback received ({}).", kinds.join(", "))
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
