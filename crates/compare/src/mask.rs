//! Dynamic values: what changes from one response to the next without
//! meaning anything (timestamps, request ids, CSRF tokens, nonces). Each
//! match is replaced by a placeholder such as `⟪uuid⟫`, so two responses
//! that differ only there compare equal.

use std::collections::BTreeMap;

use regex::{Captures, Regex};

/// The placeholder for a masked value of kind `label`.
pub fn placeholder(label: &str) -> String {
    format!("⟪{label}⟫")
}

/// Names whose values are dynamic: JSON keys, XML and HTML element names,
/// form fields (`name="csrf_token"`), headers.
const DYNAMIC_KEY: &str = r"(?i)^(?:[\w.-]*(?:csrf|xsrf|nonce|token|request[_.-]?id|trace[_.-]?id|span[_.-]?id|correlation[_.-]?id|timestamp|time[_.-]?stamp|expires?[_.-]?(?:at|in)|issued[_.-]?at|generated[_.-]?at|created[_.-]?at|updated[_.-]?at|server[_.-]?time|signature|etag)[\w.-]*|ts|iat|exp|nbf|jti|time|date|now|sig|_)$";

/// Headers that differ on every response.
pub const DYNAMIC_HEADERS: &[&str] = &[
    "date",
    "expires",
    "last-modified",
    "age",
    "etag",
    "content-length",
    "x-request-id",
    "x-correlation-id",
    "request-id",
    "x-trace-id",
    "x-amzn-requestid",
    "x-amzn-trace-id",
    "x-amz-cf-id",
    "x-amz-request-id",
    "x-amz-id-2",
    "cf-ray",
    "x-runtime",
    "x-response-time",
    "server-timing",
    "traceparent",
    "tracestate",
    "x-b3-traceid",
    "x-b3-spanid",
    "x-cache",
    "x-served-by",
    "x-timer",
    "report-to",
    "nel",
];

struct Rule {
    label: &'static str,
    re: Regex,
    /// Mask only this group (its prefix stays), or the whole match (0).
    group: usize,
    /// The match must hold both a letter and a digit (opaque tokens, not words).
    mixed: bool,
}

/// Replaces dynamic values with placeholders.
pub struct Masker {
    rules: Vec<Rule>,
    custom: Vec<Regex>,
    key: Regex,
    keys: Vec<String>,
}

/// A masked text and how many values of each kind were masked.
#[derive(Debug, Clone, Default)]
pub struct Masked {
    pub text: String,
    pub counts: BTreeMap<String, usize>,
}

impl Masker {
    /// `defaults`: the built-in rules. `patterns`: extra regexes, masked
    /// whole (or their first group). `keys`: extra dynamic key names
    /// (case-insensitive) or JSON paths (`$.data.id`).
    pub fn new(defaults: bool, patterns: &[String], keys: &[String]) -> Result<Masker, String> {
        let rule = |label, re: &str, group, mixed| Rule {
            label,
            re: Regex::new(re).expect("built-in pattern"),
            group,
            mixed,
        };
        let rules = if defaults {
            vec![
                rule("jwt", r"\beyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]*", 0, false),
                rule(
                    "uuid",
                    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
                    0,
                    false,
                ),
                rule(
                    "timestamp",
                    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?",
                    0,
                    false,
                ),
                rule(
                    "date",
                    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} (?:GMT|UTC|[+-]\d{4})",
                    0,
                    false,
                ),
                // A form field, meta tag or parameter that names itself a token.
                rule(
                    "csrf token",
                    r#"(?i)(name=["'][^"']*(?:csrf|xsrf|nonce|token|authenticity)[^"']*["'][^>]*?\b(?:value|content)=["'])([^"']+)"#,
                    2,
                    false,
                ),
                rule(
                    "csrf token",
                    r#"(?i)((?:csrf|xsrf|nonce|authenticity_token|_token|requestverificationtoken)[\w-]*["']?\s*[:=]\s*["']?)([^"'&\s<>,;}]{6,})"#,
                    2,
                    false,
                ),
                // Unix time in seconds or milliseconds, 2017 to 2033.
                rule("epoch", r"\b1[5-9]\d{8}(?:\d{3})?\b", 0, false),
                rule("hex id", r"\b[0-9a-fA-F]{24,}\b", 0, false),
                rule("token", r"[A-Za-z0-9_\-+/]{32,}={0,2}", 0, true),
            ]
        } else {
            Vec::new()
        };
        let custom = patterns
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .map(|p| Regex::new(p).map_err(|e| format!("ignore pattern {p:?}: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Masker {
            rules,
            custom,
            key: Regex::new(if defaults { DYNAMIC_KEY } else { r"^\b$" }).expect("key pattern"),
            keys: keys
                .iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .filter(|k| !k.is_empty())
                .collect(),
        })
    }

    /// Mask the dynamic values in `text`.
    pub fn mask(&self, text: &str) -> Masked {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut text = text.to_string();
        for (i, re) in self.custom.iter().enumerate() {
            let label = format!("ignored {}", i + 1);
            let mut n = 0;
            let out = re.replace_all(&text, |c: &Captures| {
                n += 1;
                match c.get(1) {
                    Some(g) => {
                        let whole = c.get(0).expect("match");
                        format!(
                            "{}{}{}",
                            &whole.as_str()[..g.start() - whole.start()],
                            placeholder(&label),
                            &whole.as_str()[g.end() - whole.start()..]
                        )
                    }
                    None => placeholder(&label),
                }
            });
            if n > 0 {
                text = out.into_owned();
                *counts.entry(label).or_default() += n;
            }
        }
        for r in &self.rules {
            let mut n = 0;
            let out = r.re.replace_all(&text, |c: &Captures| {
                let whole = c.get(0).expect("match").as_str();
                let target = c.get(r.group).map_or(whole, |g| g.as_str());
                if r.mixed
                    && !(target.bytes().any(|b| b.is_ascii_digit())
                        && target.bytes().any(|b| b.is_ascii_alphabetic()))
                {
                    return whole.to_string();
                }
                n += 1;
                if r.group == 0 {
                    placeholder(r.label)
                } else {
                    format!(
                        "{}{}",
                        c.get(1).map_or("", |g| g.as_str()),
                        placeholder(r.label)
                    )
                }
            });
            if n > 0 {
                text = out.into_owned();
                *counts.entry(r.label.to_string()).or_default() += n;
            }
        }
        Masked { text, counts }
    }

    /// Whether the value under key `name` (or at JSON path `path`) is dynamic.
    pub fn dynamic_key(&self, name: &str, path: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        let lpath = path.to_ascii_lowercase();
        self.key.is_match(name) || self.keys.iter().any(|k| *k == lower || *k == lpath)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> String {
        Masker::new(true, &[], &[]).unwrap().mask(s).text
    }

    #[test]
    fn masks_the_usual_suspects() {
        assert_eq!(
            m("id 3f2504e0-4f89-11d3-9a0c-0305e82c3301 at 2026-12-07T10:15:02.123Z"),
            "id ⟪uuid⟫ at ⟪timestamp⟫"
        );
        assert_eq!(m("Date: Mon, 07 Dec 2026 10:15:02 GMT"), "Date: ⟪date⟫");
        assert_eq!(
            m(r#"<input type="hidden" name="csrf_token" value="a1b2c3d4">"#),
            r#"<input type="hidden" name="csrf_token" value="⟪csrf token⟫">"#
        );
        assert_eq!(
            m(r#"{"csrf":"Zx81kQ","n":1}"#),
            r#"{"csrf":"⟪csrf token⟫","n":1}"#
        );
        assert_eq!(m("t=1796595751131&x=2"), "t=⟪epoch⟫&x=2");
        assert_eq!(m("rid 5f3c9a0e1b2d4c6e8f0a1b2c"), "rid ⟪hex id⟫");
        assert_eq!(
            m("auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"),
            "auth ⟪jwt⟫"
        );
        assert_eq!(m("k=Q2hhbmdlTWVQbGVhc2UxMjM0NTY3ODkwYWJjZGVm"), "k=⟪token⟫");
        // Plain words and small numbers stay.
        assert_eq!(
            m("Welcome back, alice (id 42)"),
            "Welcome back, alice (id 42)"
        );
        assert_eq!(
            m("abcdefghijklmnopqrstuvwxyzabcdefghij"),
            "abcdefghijklmnopqrstuvwxyzabcdefghij"
        );
    }

    #[test]
    fn custom_patterns_keys_and_counts() {
        let k = Masker::new(false, &["order-(\\d+)".into()], &["$.meta.v".into()]).unwrap();
        let out = k.mask("order-77 and order-78, 2026-12-07T10:15:02Z");
        assert_eq!(
            out.text,
            "order-⟪ignored 1⟫ and order-⟪ignored 1⟫, 2026-12-07T10:15:02Z"
        );
        assert_eq!(out.counts["ignored 1"], 2);
        assert!(k.dynamic_key("v", "$.meta.v"));
        assert!(!k.dynamic_key("csrf", "$.csrf"), "no defaults");
        let d = Masker::new(true, &[], &[]).unwrap();
        for key in [
            "csrf_token",
            "requestId",
            "X-Request-ID",
            "timestamp",
            "createdAt",
            "nonce",
            "ts",
        ] {
            assert!(d.dynamic_key(key, ""), "{key}");
        }
        for key in ["id", "name", "role", "email", "status"] {
            assert!(!d.dynamic_key(key, ""), "{key}");
        }
        assert!(Masker::new(true, &["(".into()], &[]).is_err());
    }
}
