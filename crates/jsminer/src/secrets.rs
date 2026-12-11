//! Secrets that show up in JavaScript. The general credential formats (AWS,
//! GitHub, Stripe, Google API keys, private keys, JWTs, ...) are found by
//! `oxytalon-scan`'s patterns, which the engine runs over every asset too;
//! these are the kinds that live in front-end code: service DSNs and
//! webhooks, hard-coded `Authorization` values, Firebase configurations and
//! credentials assigned to suspicious names.
//!
//! Values are kept in full in the items (the project decided agents and
//! people see extracted values whole); the engine redacts finding evidence.

use std::sync::OnceLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;
use serde_json::json;

use crate::lex::Kind;
use crate::{Collector, Cx, ItemKind, extra};

struct Pattern {
    kind: &'static str,
    label: &'static str,
    severity: Severity,
    re: &'static str,
}

const PATTERNS: &[Pattern] = &[
    Pattern {
        kind: "sentry-dsn-secret",
        label: "Sentry DSN with a secret key",
        severity: Severity::High,
        re: r"https://[0-9a-f]{32}:[0-9a-f]{32}@[a-z0-9.\-]+(?::\d+)?/\d+",
    },
    Pattern {
        kind: "sentry-dsn",
        label: "Sentry DSN",
        severity: Severity::Info,
        re: r"https://[0-9a-f]{32}@[a-z0-9.\-]*sentry[a-z0-9.\-]*(?::\d+)?/\d+",
    },
    Pattern {
        kind: "mapbox-secret-token",
        label: "Mapbox secret token",
        severity: Severity::High,
        re: r"\bsk\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}",
    },
    Pattern {
        kind: "twilio-api-key",
        label: "Twilio API key",
        severity: Severity::Medium,
        re: r"\bSK[0-9a-fA-F]{32}\b",
    },
    Pattern {
        kind: "sendgrid-api-key",
        label: "SendGrid API key",
        severity: Severity::High,
        re: r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
    },
    Pattern {
        kind: "mailgun-api-key",
        label: "Mailgun API key",
        severity: Severity::High,
        re: r"\bkey-[0-9a-f]{32}\b",
    },
    Pattern {
        kind: "slack-webhook",
        label: "Slack incoming webhook",
        severity: Severity::High,
        re: r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}",
    },
    Pattern {
        kind: "discord-webhook",
        label: "Discord webhook",
        severity: Severity::High,
        re: r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{30,}",
    },
    Pattern {
        kind: "square-token",
        label: "Square access token",
        severity: Severity::High,
        re: r"\bsq0(?:atp|csp)-[A-Za-z0-9_\-]{22,43}\b",
    },
    Pattern {
        kind: "shopify-token",
        label: "Shopify access token",
        severity: Severity::High,
        re: r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
    },
    Pattern {
        kind: "npm-token",
        label: "npm access token",
        severity: Severity::High,
        re: r"\bnpm_[A-Za-z0-9]{36}\b",
    },
    Pattern {
        kind: "bearer-token",
        label: "Hard-coded bearer token",
        severity: Severity::High,
        re: r"^(?i:bearer)\s+[A-Za-z0-9._~+/\-]{16,}=*$",
    },
    Pattern {
        kind: "basic-credentials",
        label: "Hard-coded Basic credentials",
        severity: Severity::High,
        re: r"^(?i:basic)\s+[A-Za-z0-9+/]{12,}=*$",
    },
];

fn compiled() -> &'static [Regex] {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        PATTERNS
            .iter()
            .map(|p| Regex::new(p.re).expect("secret pattern"))
            .collect()
    })
}

/// Names of variables and keys that hold credentials.
fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|passwd|pwd|client[_\-]?secret|access[_\-]?key|private[_\-]?key|auth[_\-]?key|credential)",
        )
        .expect("name regex")
    })
}

/// Name endings that describe a credential without holding one.
const NOT_VALUES: &[&str] = &[
    "type",
    "name",
    "field",
    "label",
    "key_name",
    "url",
    "uri",
    "endpoint",
    "path",
    "header",
    "length",
    "expiry",
    "expires",
    "storage",
    "storagekey",
    "param",
    "placeholder",
    "id",
    "selector",
    "policy",
    "regex",
    "pattern",
    "hint",
    "error",
    "message",
    "required",
    "visible",
];

const PLACEHOLDERS: &[&str] = &[
    "your",
    "xxx",
    "example",
    "change",
    "placeholder",
    "dummy",
    "sample",
    "redacted",
    "<",
    "{",
    "process.env",
    "undefined",
    "null",
    "****",
    "enter",
    "insert",
    "todo",
];

pub(crate) fn run(cx: &Cx<'_>, c: &mut Collector<'_>) {
    let res = compiled();
    for i in 0..cx.len() {
        let Some(v) = cx.literal(i) else { continue };
        patterns(c, res, v, cx.offset(i));
    }
    for com in &cx.lx.comments {
        patterns(c, res, cx.lx.comment(com), com.start);
    }
    firebase(cx, c);
    assignments(cx, c);
    algolia(cx, c);
}

fn patterns(c: &mut Collector<'_>, res: &[Regex], text: &str, offset: usize) {
    if text.len() < 12 {
        return;
    }
    let mut seen_dsn_secret = false;
    for (p, re) in PATTERNS.iter().zip(res) {
        for m in re.find_iter(text) {
            if p.kind == "sentry-dsn-secret" {
                seen_dsn_secret = true;
            }
            if p.kind == "sentry-dsn" && seen_dsn_secret {
                continue;
            }
            found(
                c,
                p.kind,
                p.label,
                p.severity,
                Confidence::High,
                m.as_str(),
                offset + m.start(),
            );
        }
    }
}

fn found(
    c: &mut Collector<'_>,
    kind: &str,
    label: &str,
    severity: Severity,
    confidence: Confidence,
    value: &str,
    offset: usize,
) {
    c.add(
        ItemKind::Secret,
        value,
        offset,
        extra([("secret", json!(kind)), ("label", json!(label))]),
    );
    c.hint(
        &format!("jsminer/secret/{kind}"),
        &format!("{label} in JavaScript"),
        severity,
        confidence,
        value,
        format!("The script contains a {}.", label.to_ascii_lowercase()),
        offset,
    );
}

/// `apiKey: "..."`, `const SECRET = "..."`, `this.password = "..."`.
fn assignments(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 0..cx.len() {
        let name = match cx.kind(i) {
            Some(Kind::Ident) => cx.text(i),
            Some(Kind::Str) => cx.tok(i).value.as_str(),
            _ => continue,
        };
        if !(cx.is(i + 1, ":") || cx.is(i + 1, "=")) || cx.kind(i + 2) != Some(Kind::Str) {
            continue;
        }
        // `a ? "b" : "c"` and `x == "y"` are not assignments.
        if cx.is(i + 1, ":") && i > 0 && !(cx.is(i - 1, "{") || cx.is(i - 1, ",")) {
            continue;
        }
        if !name_re().is_match(name) {
            continue;
        }
        let lower = name.to_ascii_lowercase().replace(['-', '_'], "");
        if NOT_VALUES
            .iter()
            .any(|n| lower.ends_with(&n.replace('_', "")))
        {
            continue;
        }
        let v = cx.tok(i + 2).value.as_str();
        // Google API keys are `oxytalon-scan`'s (and Firebase's, above).
        if !credential_like(v) || v.starts_with("AIza") {
            continue;
        }
        found(
            c,
            "hardcoded-credential",
            "Hard-coded credential",
            Severity::Medium,
            Confidence::Low,
            v,
            cx.offset(i + 2),
        );
    }
}

/// A value that could be a real credential: long enough, no white space,
/// not a placeholder, a URL, a path or a word, and varied enough.
fn credential_like(v: &str) -> bool {
    if v.len() < 12 || v.len() > 512 || v.chars().any(char::is_whitespace) {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    if PLACEHOLDERS.iter().any(|p| lower.contains(p))
        || lower.contains("://")
        || v.starts_with('/')
        || v.starts_with('#')
        || v.starts_with('.')
    {
        return false;
    }
    if v.chars()
        .all(|c| c.is_ascii_alphabetic() || c == '-' || c == '_')
        && !v.chars().any(|c| c.is_ascii_uppercase())
    {
        // A word or an identifier-like name (`password-reset-form`).
        return false;
    }
    entropy(v) >= 3.2
}

/// Shannon entropy in bits per character.
pub(crate) fn entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&k| k > 0)
        .map(|&k| {
            let p = k as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// A Firebase web configuration: an object with `apiKey` and `authDomain`
/// or `projectId`. Public by design, but it tells which project to check
/// for open database and storage rules.
fn firebase(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 0..cx.len() {
        if !cx.is(i, "{") {
            continue;
        }
        let keys = cx.object_keys(i);
        let get = |name: &str| {
            keys.iter()
                .find(|(k, _, _)| k == name)
                .and_then(|(_, _, v)| crate::endpoints::single_literal(cx, *v))
        };
        let (Some(key), Some(project)) = (get("apiKey"), get("projectId").or(get("authDomain")))
        else {
            continue;
        };
        if !key.starts_with("AIza") {
            continue;
        }
        let at = cx.offset(i);
        c.add(
            ItemKind::Secret,
            key,
            at,
            extra([
                ("secret", json!("firebase-config")),
                ("label", json!("Firebase configuration")),
                ("project", json!(project)),
                ("database", json!(get("databaseURL"))),
                ("bucket", json!(get("storageBucket"))),
            ]),
        );
        c.hint(
            "jsminer/secret/firebase-config",
            "Firebase configuration in JavaScript",
            Severity::Info,
            Confidence::High,
            project,
            format!(
                "The script carries the Firebase configuration of project {project}. The key is public by design; check the project's database and storage security rules."
            ),
            at,
        );
    }
}

/// `algoliasearch("APPID", "<32 hex>")`: the key may be an admin key.
fn algolia(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 1..cx.len() {
        if !cx.is(i, "(") {
            continue;
        }
        let name = cx.text(i - 1);
        if !(name == "algoliasearch"
            || name == "searchClient"
            || name.eq_ignore_ascii_case("algoliaClient"))
        {
            continue;
        }
        let args = cx.args(i);
        if args.len() < 2 {
            continue;
        }
        let Some(key) = crate::endpoints::single_literal(cx, args[1]) else {
            continue;
        };
        if key.len() == 32 && key.chars().all(|c| c.is_ascii_hexdigit()) {
            found(
                c,
                "algolia-api-key",
                "Algolia API key",
                Severity::Low,
                Confidence::Medium,
                key,
                cx.offset(args[1].0),
            );
        }
    }
}
