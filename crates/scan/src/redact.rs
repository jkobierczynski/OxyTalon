//! Secret detection and redaction. Findings, reports and every evidence
//! excerpt show a secret only as a short prefix and its length, so a report
//! never becomes a second copy of the credentials it describes.

use std::borrow::Cow;
use std::sync::OnceLock;

use oxytalon_model::Severity;
use regex::bytes::Regex;

/// One kind of secret.
pub struct SecretKind {
    /// Used as the finding's parameter (`aws-access-key-id`).
    pub kind: &'static str,
    pub label: &'static str,
    pub severity: Severity,
    pattern: &'static str,
    /// Characters kept in the clear: a known, non-secret prefix.
    keep: usize,
}

/// Formats looked for. Each needs a fixed prefix or structure, so random
/// text rarely matches.
const KINDS: &[SecretKind] = &[
    SecretKind {
        kind: "private-key",
        label: "private key",
        severity: Severity::High,
        pattern: r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----",
        keep: usize::MAX,
    },
    SecretKind {
        kind: "aws-access-key-id",
        label: "AWS access key id",
        severity: Severity::Medium,
        pattern: r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        keep: 4,
    },
    SecretKind {
        kind: "github-token",
        label: "GitHub token",
        severity: Severity::High,
        pattern: r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b",
        keep: 4,
    },
    SecretKind {
        kind: "gitlab-token",
        label: "GitLab personal access token",
        severity: Severity::High,
        pattern: r"\bglpat-[A-Za-z0-9_\-]{20,}",
        keep: 6,
    },
    SecretKind {
        kind: "slack-token",
        label: "Slack token",
        severity: Severity::High,
        pattern: r"\bxox[abposr]-[A-Za-z0-9-]{10,}",
        keep: 5,
    },
    SecretKind {
        kind: "stripe-secret-key",
        label: "Stripe secret key",
        severity: Severity::High,
        pattern: r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}",
        keep: 8,
    },
    SecretKind {
        kind: "google-api-key",
        label: "Google API key",
        severity: Severity::Medium,
        pattern: r"\bAIza[0-9A-Za-z_\-]{35}",
        keep: 4,
    },
    SecretKind {
        kind: "anthropic-api-key",
        label: "Anthropic API key",
        severity: Severity::High,
        pattern: r"\bsk-ant-[A-Za-z0-9_\-]{20,}",
        keep: 7,
    },
    SecretKind {
        kind: "openai-api-key",
        label: "OpenAI API key",
        severity: Severity::High,
        pattern: r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}T3BlbkFJ[A-Za-z0-9_\-]{16,}",
        keep: 3,
    },
];

/// JSON Web Tokens: header and payload are base64url JSON objects.
const JWT: &str = r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*";

/// Values that are not secrets to report but must not be shown in the clear
/// in an excerpt, other info or a report: crypt-format password hashes,
/// session ids (by parameter name; the name is kept) and card numbers
/// (Luhn-checked).
const HASH: &str = r"\$(?:2[abxy]?|1|5|6|apr1|md5)\$[./A-Za-z0-9$]{8,}";
const SESSION: &str = r"(?i)\b((?:jsessionid|phpsessid|aspsessionid[a-z]*|asp\.net_sessionid|sessionid|session_id|sessid|sid|cfid|cftoken|zenid|password|passwd|pwd)\s*=\s*)([^&;#?\s\x22'<>]{4,})";
/// Credentials embedded in a URI (`scheme://user:password@host`): keep the
/// scheme, user and `@`, redact the password.
const URI_CRED: &str = r"(?i)(://[^:@/\s]+:)([^@/\s]+)(@)";
const CARD: &str = r"\b[0-9]{13,19}\b";

struct Compiled {
    kinds: Vec<Regex>,
    jwt: Regex,
    /// A private key block up to its END line (or the end of the text).
    key_block: Regex,
    hash: Regex,
    session: Regex,
    uri_cred: Regex,
    card: Regex,
}

fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| Compiled {
        kinds: KINDS
            .iter()
            .map(|k| Regex::new(&format!("(?-u){}", k.pattern)).expect("valid secret pattern"))
            .collect(),
        jwt: Regex::new(&format!("(?-u){JWT}")).expect("valid JWT pattern"),
        key_block: Regex::new(
            r"(?s-u)(-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----).*?(-----END [A-Z0-9 ]{0,40}-----|\z)",
        )
        .expect("valid key pattern"),
        hash: Regex::new(&format!("(?-u){HASH}")).expect("valid hash pattern"),
        session: Regex::new(&format!("(?-u){SESSION}")).expect("valid session pattern"),
        uri_cred: Regex::new(&format!("(?-u){URI_CRED}")).expect("valid uri-cred pattern"),
        card: Regex::new(&format!("(?-u){CARD}")).expect("valid card pattern"),
    })
}

/// The Luhn checksum of a string of ASCII digits.
fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| {
            let d = u32::from(d - b'0');
            if i % 2 == 1 {
                if d * 2 > 9 { d * 2 - 9 } else { d * 2 }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// A secret found in some bytes.
pub struct SecretMatch {
    pub kind: &'static SecretKind,
    pub start: usize,
    pub end: usize,
}

/// The JWT kind, reported by its own check.
pub static JWT_KIND: SecretKind = SecretKind {
    kind: "jwt",
    label: "JSON Web Token",
    severity: Severity::Info,
    pattern: JWT,
    keep: 6,
};

/// Every secret in `bytes` (JWTs excluded), in order of kind then position.
pub fn find_secrets(bytes: &[u8]) -> Vec<SecretMatch> {
    let c = compiled();
    let mut out = Vec::new();
    for (kind, re) in KINDS.iter().zip(&c.kinds) {
        for m in re.find_iter(bytes) {
            out.push(SecretMatch {
                kind,
                start: m.start(),
                end: m.end(),
            });
        }
    }
    out
}

/// Every JWT in `bytes`.
pub fn find_jwts(bytes: &[u8]) -> Vec<(usize, usize)> {
    compiled()
        .jwt
        .find_iter(bytes)
        .map(|m| (m.start(), m.end()))
        .collect()
}

/// Where in `bytes` anything stands that [`redact_secrets`] hides: secrets
/// and JWTs, the material of private keys, password hashes, session id
/// values, passwords in URIs and card numbers. Not sorted; they can overlap.
pub fn secret_ranges(bytes: &[u8]) -> Vec<std::ops::Range<usize>> {
    let c = compiled();
    let mut out: Vec<_> = KINDS
        .iter()
        .zip(&c.kinds)
        // Its pattern is the BEGIN line only.
        .filter(|(k, _)| k.kind != "private-key")
        .map(|(_, re)| re)
        .chain([&c.jwt, &c.hash])
        .flat_map(|re| re.find_iter(bytes).map(|m| m.range()))
        .collect();
    for m in c.key_block.captures_iter(bytes) {
        let end = m[2].len();
        let all = m.get(0).expect("the whole match");
        out.push(all.start() + m[1].len()..all.end() - end);
    }
    for re in [&c.session, &c.uri_cred] {
        out.extend(
            re.captures_iter(bytes)
                .filter_map(|m| Some(m.get(2)?.range())),
        );
    }
    let cards = c.card.find_iter(bytes).filter(|m| luhn(m.as_bytes()));
    out.extend(cards.map(|m| m.range()));
    out
}

/// `AKIA...[redacted, 20 chars]`: the first `keep` characters and the length.
pub fn redacted(secret: &str, keep: usize) -> String {
    let n = secret.chars().count();
    let keep = keep.min(n / 3);
    let prefix: String = secret.chars().take(keep).collect();
    format!("{prefix}...[redacted, {n} chars]")
}

/// A value (cookie, token, password) shown only by its length, with a
/// two-character prefix for long values.
pub fn redact_value(value: &str) -> String {
    let n = value.chars().count();
    if n == 0 {
        return String::new();
    }
    redacted(value, if n >= 12 { 2 } else { 0 })
}

/// `text` with every secret (and JWT) replaced by its redacted form, and
/// password hashes, session id values and card numbers too (see [`HASH`]).
pub fn redact_secrets(text: &str) -> Cow<'_, str> {
    let c = compiled();
    let mut cur: Cow<'_, str> = Cow::Borrowed(text);
    // Private keys: keep the BEGIN line, drop the key material.
    if c.key_block.is_match(cur.as_bytes()) {
        let replaced = c
            .key_block
            .replace_all(cur.as_bytes(), &b"$1 [key material redacted] $2"[..])
            .into_owned();
        cur = Cow::Owned(String::from_utf8_lossy(&replaced).into_owned());
    }
    let kinds = KINDS
        .iter()
        .zip(&c.kinds)
        .filter(|(k, _)| k.kind != "private-key")
        .map(|(k, re)| (k.keep, re))
        .chain(std::iter::once((JWT_KIND.keep, &c.jwt)));
    for (keep, re) in kinds {
        if !re.is_match(cur.as_bytes()) {
            continue;
        }
        let replaced = re
            .replace_all(cur.as_bytes(), |caps: &regex::bytes::Captures<'_>| {
                redacted(&String::from_utf8_lossy(&caps[0]), keep).into_bytes()
            })
            .into_owned();
        cur = Cow::Owned(String::from_utf8_lossy(&replaced).into_owned());
    }
    if c.hash.is_match(cur.as_bytes()) {
        let replaced = c
            .hash
            .replace_all(cur.as_bytes(), |caps: &regex::bytes::Captures<'_>| {
                redacted(&String::from_utf8_lossy(&caps[0]), 4).into_bytes()
            })
            .into_owned();
        cur = Cow::Owned(String::from_utf8_lossy(&replaced).into_owned());
    }
    if c.session.is_match(cur.as_bytes()) {
        let replaced = c
            .session
            .replace_all(cur.as_bytes(), |caps: &regex::bytes::Captures<'_>| {
                let mut out = caps[1].to_vec();
                out.extend(redact_value(&String::from_utf8_lossy(&caps[2])).into_bytes());
                out
            })
            .into_owned();
        cur = Cow::Owned(String::from_utf8_lossy(&replaced).into_owned());
    }
    if c.uri_cred.is_match(cur.as_bytes()) {
        let replaced = c
            .uri_cred
            .replace_all(cur.as_bytes(), |caps: &regex::bytes::Captures<'_>| {
                let mut out = caps[1].to_vec();
                out.extend(redact_value(&String::from_utf8_lossy(&caps[2])).into_bytes());
                out.extend_from_slice(&caps[3]);
                out
            })
            .into_owned();
        cur = Cow::Owned(String::from_utf8_lossy(&replaced).into_owned());
    }
    if c.card.find_iter(cur.as_bytes()).any(|m| luhn(m.as_bytes())) {
        let replaced = c
            .card
            .replace_all(cur.as_bytes(), |caps: &regex::bytes::Captures<'_>| {
                if luhn(&caps[0]) {
                    redacted(&String::from_utf8_lossy(&caps[0]), 0).into_bytes()
                } else {
                    caps[0].to_vec()
                }
            })
            .into_owned();
        cur = Cow::Owned(String::from_utf8_lossy(&replaced).into_owned());
    }
    cur
}

/// A header line (`Name: value`) with credential values redacted: cookie
/// values of Cookie and Set-Cookie (names and attributes kept), and the
/// credentials of Authorization and Proxy-Authorization (scheme kept).
/// Other lines go through [`redact_secrets`].
pub fn redact_header_line(line: &str) -> String {
    let Some((name, value)) = line.split_once(':') else {
        return redact_secrets(line).into_owned();
    };
    let lower = name.trim().to_ascii_lowercase();
    let value = value.trim();
    let redacted = match lower.as_str() {
        "cookie" => value
            .split(';')
            .map(|c| match c.split_once('=') {
                Some((k, v)) => format!("{}={}", k.trim(), redact_value(v.trim())),
                None => c.trim().to_string(),
            })
            .collect::<Vec<_>>()
            .join("; "),
        "set-cookie" | "set-cookie2" => {
            let (first, attrs) = value.split_once(';').unwrap_or((value, ""));
            let first = match first.split_once('=') {
                Some((k, v)) => format!("{}={}", k.trim(), redact_value(v.trim())),
                None => first.trim().to_string(),
            };
            if attrs.is_empty() {
                first
            } else {
                format!("{first};{attrs}")
            }
        }
        "authorization" | "proxy-authorization" => match value.split_once(' ') {
            Some((scheme, cred)) => format!("{scheme} {}", redact_value(cred.trim())),
            None => redact_value(value),
        },
        _ => return redact_secrets(line).into_owned(),
    };
    format!("{}: {redacted}", name.trim())
}

/// A request head (HTTP/1 request line and headers, or a rendered HTTP/2
/// head) with credentials redacted line by line ([`redact_header_line`];
/// the request line and pseudo-headers through [`redact_secrets`]).
pub fn redact_request_head(head: &str) -> String {
    let mut out = String::with_capacity(head.len());
    for (i, line) in head.split_inclusive('\n').enumerate() {
        let (text, end) = match line.strip_suffix("\r\n") {
            Some(t) => (t, "\r\n"),
            None => match line.strip_suffix('\n') {
                Some(t) => (t, "\n"),
                None => (line, ""),
            },
        };
        if text.is_empty() || (i == 0 && !text.starts_with(':')) || text.starts_with(':') {
            out.push_str(&redact_secrets(text));
        } else {
            out.push_str(&redact_header_line(text));
        }
        out.push_str(end);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn hashes_session_ids_and_card_numbers_are_redacted() {
        let text = "h=$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy \
            /a;jsessionid=0123456789ABCDEF0123?PHPSESSID=abcdef123456&q=1 \
            card 4111111111111111, order 4111111111111112, ts 1700000000";
        let r = super::redact_secrets(text);
        assert!(r.contains("$2a$...[redacted, 60 chars]"), "{r}");
        assert!(r.contains(";jsessionid=01...[redacted, 20 chars]?"), "{r}");
        assert!(r.contains("PHPSESSID=ab...[redacted, 12 chars]&q=1"), "{r}");
        assert!(r.contains("card ...[redacted, 16 chars],"), "{r}");
        assert!(r.contains("order 4111111111111112"), "not Luhn-valid: {r}");
        assert!(r.contains("ts 1700000000"), "{r}");
    }

    #[test]
    fn connection_string_credentials_are_redacted() {
        // URI embedded credentials: scheme, user and @ kept, password hidden.
        let uri = super::redact_secrets("mongodb://admin:s3cr3tpw@db.internal:27017/app");
        assert!(!uri.contains("s3cr3tpw"), "{uri}");
        assert!(
            uri.contains("mongodb://admin:") && uri.contains("@db.internal"),
            "{uri}"
        );
        // ADO.NET key-value password.
        let ado = super::redact_secrets("Server=db;User Id=sa;Password=hunter2secret;");
        assert!(!ado.contains("hunter2secret"), "{ado}");
        assert!(ado.contains("Password="), "{ado}");
    }

    use super::*;

    const GH: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    const JWT_SAMPLE: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";

    #[test]
    fn finds_each_kind() {
        // Assembled at run time so secret scanners do not flag the source.
        let stripe = ["sk", "live", "abcdefghijklmnopqrstuvwx"].join("_");
        let text = format!(
            "a AKIAIOSFODNN7EXAMPLE b {GH} c xoxb-1234567890-abcdef d {stripe} \
             e AIzaSyA-abcdefghijklmnopqrstuvwxyz012345 f sk-ant-api03-abcdefghijklmnopqrstuv \
             g glpat-abcdefghijklmnopqrst h -----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"
        );
        let kinds: Vec<&str> = find_secrets(text.as_bytes())
            .iter()
            .map(|m| m.kind.kind)
            .collect();
        for k in [
            "aws-access-key-id",
            "github-token",
            "slack-token",
            "stripe-secret-key",
            "google-api-key",
            "anthropic-api-key",
            "gitlab-token",
            "private-key",
        ] {
            assert!(kinds.contains(&k), "{k} not found in {kinds:?}");
        }
        assert_eq!(find_jwts(JWT_SAMPLE.as_bytes()).len(), 1);
    }

    #[test]
    fn ordinary_text_is_not_a_secret() {
        for t in [
            "AKIA is a prefix",
            "ghp_short",
            "the sk_test_abcdefghijklmnopqrstuvwxyz test key",
            "eyJ alone",
            "BEGIN PUBLIC KEY",
            "-----BEGIN CERTIFICATE-----",
        ] {
            assert!(find_secrets(t.as_bytes()).is_empty(), "{t}");
            assert!(find_jwts(t.as_bytes()).is_empty(), "{t}");
            assert_eq!(redact_secrets(t), t);
        }
    }

    #[test]
    fn redaction_keeps_only_a_prefix() {
        let text = format!(
            "key={GH}; jwt={JWT_SAMPLE}; aws=AKIAIOSFODNN7EXAMPLE\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\nafter"
        );
        let r = redact_secrets(&text);
        assert!(!r.contains(GH) && !r.contains("abcdefghij"), "{r}");
        assert!(!r.contains(JWT_SAMPLE) && !r.contains("dozjg"), "{r}");
        assert!(!r.contains("AKIAIOSFODNN7EXAMPLE"), "{r}");
        assert!(!r.contains("MIIEvQ"), "{r}");
        assert!(r.contains("ghp_...[redacted, 40 chars]"), "{r}");
        assert!(r.contains("AKIA...[redacted, 20 chars]"), "{r}");
        assert!(
            r.contains("-----BEGIN PRIVATE KEY----- [key material redacted]"),
            "{r}"
        );
        assert!(r.contains("after"));
        // A key cut off before its END line is still redacted.
        let cut = redact_secrets("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBkg");
        assert!(!cut.contains("MHcC"), "{cut}");
        assert_eq!(redact_value("abc"), "...[redacted, 3 chars]");
        assert_eq!(
            redact_value("0123456789abcdef"),
            "01...[redacted, 16 chars]"
        );
    }

    #[test]
    fn header_lines() {
        assert_eq!(
            redact_header_line("Set-Cookie: sid=0123456789abcdef; Path=/; HttpOnly"),
            "Set-Cookie: sid=01...[redacted, 16 chars]; Path=/; HttpOnly"
        );
        assert_eq!(
            redact_header_line("Cookie: a=1; b=secretvalue12"),
            "Cookie: a=...[redacted, 1 chars]; b=se...[redacted, 13 chars]"
        );
        assert_eq!(
            redact_header_line("Authorization: Basic dXNlcjpwYXNzd29yZA=="),
            "Authorization: Basic dX...[redacted, 20 chars]"
        );
        assert_eq!(redact_header_line("Server: nginx/1.2"), "Server: nginx/1.2");
    }

    #[test]
    fn request_heads_lose_their_credentials() {
        let h = redact_request_head(
            "GET /a?id=1 HTTP/1.1\r\nHost: a.test\r\nCookie: sid=abcdef123456\r\n\
             Authorization: Bearer verysecrettoken\r\n\r\n",
        );
        assert!(
            h.starts_with("GET /a?id=1 HTTP/1.1\r\nHost: a.test\r\n"),
            "{h}"
        );
        assert!(
            h.contains("Cookie: sid=") && !h.contains("abcdef123456"),
            "{h}"
        );
        assert!(
            h.contains("Authorization: Bearer ") && !h.contains("verysecrettoken"),
            "{h}"
        );
        assert!(h.ends_with("\r\n\r\n"), "{h:?}");
    }
}
