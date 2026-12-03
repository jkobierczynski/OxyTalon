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

struct Compiled {
    kinds: Vec<Regex>,
    jwt: Regex,
    /// A private key block up to its END line (or the end of the text).
    key_block: Regex,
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
    })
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

/// `text` with every secret (and JWT) replaced by its redacted form.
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
    cur
}

#[cfg(test)]
mod tests {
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
}
