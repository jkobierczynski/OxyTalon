//! Which messages in a browser's console matter to a security test.
//!
//! A console holds a lot: analytics, framework chatter, greetings. What a
//! tester wants out of it is a secret that was logged, an address inside the
//! target's network, a browser rule that blocked something (CSP, CORS, mixed
//! content), an error, or the sign of a development build. [`topics`] says
//! which of these a message is about; none means that nothing is known about
//! it, not that it is harmless.

use std::sync::LazyLock;

use regex::Regex;

use crate::redact::{find_jwts, find_secrets, redact_secrets, redact_value};

/// Why a message matters, the most important first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Topic {
    /// A token, key or password was written out.
    Secret,
    /// An address inside a network, or of a test or development system.
    Internal,
    /// A browser rule blocked something, or warned that it will.
    Policy,
    /// Code failed, in the page or on the server.
    Error,
    /// The page runs a development build.
    Debug,
}

impl Topic {
    pub fn as_str(self) -> &'static str {
        match self {
            Topic::Secret => "secret",
            Topic::Internal => "internal",
            Topic::Policy => "policy",
            Topic::Error => "error",
            Topic::Debug => "debug",
        }
    }
}

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a console pattern compiles")
}

/// A value behind a name that says what it is, as code logs it:
/// `token: x`, `"apiKey":"x"`, `console.log("session id", x)`.
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)(?:password|passwd|pwd|secret|api[ _-]?key|token|session[ _-]?id|bearer|jwt)["']?\s*(?:[:=]|=>|\s)\s*["']?([a-z0-9+/_.=~-]{8,})"#,
    )
});

/// An address: an http(s) or WebSocket URL's host, or an IPv4 address.
static HOST: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)(?:\b(?:https?|wss?)://(?:[^\s/@]*@)?([a-z0-9._-]+))|\b((?:\d{1,3}\.){3}\d{1,3})\b")
});

static INTERNAL_NAME: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(?:^localhost$|\.(?:internal|local|lan|corp|intranet|localdomain|home\.arpa)$|(?:^|[.-])(?:dev|develop|staging|stage|stg|uat|qa|preprod|sandbox)\d*[.-])",
    )
});

static POLICY: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)content[ -]security[ -]policy|cors policy|mixed content|x-frame-options|cross-origin-|samesite|subresource integrity|'integrity' attribute|permissions[ -]policy|document is sandboxed|was loaded over an insecure connection",
    )
});

/// Traces and messages of a server's code that ended up in the page.
static SERVER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)traceback \(most recent|sqlstate|ora-\d{5}|syntax error .{0,40}sql|sql syntax|\.(?:php|py|rb|java|cs|go):\d+|\bin \S+\.php on line \d+|status of 5\d\d",
    )
});

static DEBUG: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(?:development|debug|dev) (?:build|mode|version)\b|\brunning in (?:development|debug)\b|\bnot a production build\b",
    )
});

fn named(text: &str) -> impl Iterator<Item = regex::Match<'_>> {
    NAMED
        .captures_iter(text)
        .filter_map(|c| c.get(1))
        // Words ("token undefined") are not values.
        .filter(|m| m.as_str().bytes().any(|b| b.is_ascii_digit()))
}

/// The host in a URL, in lower case.
fn host_of(url: &str) -> Option<String> {
    let c = HOST.captures(url)?;
    Some(c.get(1).or(c.get(2))?.as_str().to_ascii_lowercase())
}

fn internal(text: &str, own: Option<&str>) -> bool {
    HOST.captures_iter(text)
        .filter_map(|c| c.get(1).or(c.get(2)))
        .map(|m| m.as_str().to_ascii_lowercase())
        // A lab's own address says nothing about it.
        .filter(|h| own != Some(h.as_str()))
        .any(|h| match h.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => ip.is_private(),
            Err(_) => INTERNAL_NAME.is_match(&h),
        })
}

/// What a message is about, the most important first. `kind` is `exception`,
/// `console` or the browser's own word for where it came from; `page` is the
/// address of the page.
pub fn topics(kind: &str, level: &str, text: &str, page: &str) -> Vec<Topic> {
    let bytes = text.as_bytes();
    let secret = !find_secrets(bytes).is_empty()
        || !find_jwts(bytes).is_empty()
        || named(text).next().is_some();
    let policy = kind == "security" || POLICY.is_match(text);
    // A resource that did not load is no failure of code.
    let failed = kind == "exception" || (level == "error" && kind != "network" && !policy);
    [
        (secret, Topic::Secret),
        (internal(text, host_of(page).as_deref()), Topic::Internal),
        (policy, Topic::Policy),
        (failed || SERVER.is_match(text), Topic::Error),
        (DEBUG.is_match(text), Topic::Debug),
    ]
    .into_iter()
    .filter_map(|(yes, t)| yes.then_some(t))
    .collect()
}

/// `text` with the secrets in it hidden.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for m in named(text) {
        out.push_str(&text[at..m.start()]);
        out.push_str(&redact_value(m.as_str()));
        at = m.end();
    }
    out.push_str(&text[at..]);
    redact_secrets(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "https://shop.test/cart";

    fn of(kind: &str, level: &str, text: &str) -> Vec<Topic> {
        topics(kind, level, text, PAGE)
    }

    #[test]
    fn messages_that_matter_are_told_from_chatter() {
        use Topic::*;
        for (kind, level, text, want) in [
            ("console", "log", "auth token 9f8e7d6c5b4a", vec![Secret]),
            (
                "console",
                "debug",
                r#"{"apiKey":"k3y-000111222"}"#,
                vec![Secret],
            ),
            (
                "console",
                "info",
                "Authorization: Bearer abc.def-12345",
                vec![Secret],
            ),
            (
                "console",
                "log",
                "GET http://10.1.2.3:8080/v1",
                vec![Internal],
            ),
            (
                "console",
                "log",
                "api at https://api.staging.shop.test/",
                vec![Internal],
            ),
            ("console", "log", "ws://build.corp/socket", vec![Internal]),
            (
                "javascript",
                "error",
                "Access to fetch at 'https://b.test/' from origin 'https://shop.test' has been \
                 blocked by CORS policy",
                vec![Policy],
            ),
            ("security", "warning", "anything", vec![Policy]),
            (
                "exception",
                "error",
                "Uncaught TypeError: a is undefined",
                vec![Error],
            ),
            ("console", "error", "could not save", vec![Error]),
            (
                "network",
                "error",
                "Failed to load resource: the server responded with a status of 500 ()",
                vec![Error],
            ),
            (
                "console",
                "log",
                "You are running Vue in development mode.",
                vec![Debug],
            ),
        ] {
            assert_eq!(of(kind, level, text), want, "{text}");
        }
    }

    #[test]
    fn chatter_is_left_alone() {
        for (kind, level, text) in [
            ("console", "log", "cart loaded in 12 ms"),
            ("console", "log", "token undefined, password required"),
            ("console", "warning", "Unexpected token '<'"),
            ("console", "log", "see https://shop.test/local.internal/x"),
            ("console", "log", "https://developer.mozilla.org/docs"),
            (
                "network",
                "error",
                "Failed to load resource: the server responded with a status of 404 ()",
            ),
        ] {
            let got = of(kind, level, text);
            assert!(got.is_empty(), "{text}: {got:?}");
        }
        // The page's own address, in a lab.
        let own = topics(
            "console",
            "log",
            "at http://10.0.0.5/a",
            "http://10.0.0.5:80/",
        );
        assert!(own.is_empty());
    }

    #[test]
    fn secrets_are_hidden_and_the_rest_kept() {
        let t = redact("login ok, token=9f8e7d6c5b4a33, user 7");
        assert!(t.starts_with("login ok, token=9f...[redacted") && t.ends_with(", user 7"));
        assert_eq!(redact("nothing here"), "nothing here");
    }
}
