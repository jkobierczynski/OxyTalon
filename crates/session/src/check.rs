//! The session check: one request that tells whether a profile is still
//! logged in (Burp's "validate session"), and the macro that logs in again
//! when it says no.
//!
//! The check's condition is what the answer to its request looks like:
//! a list of statuses and/or a regex over the head and the decoded body
//! (either matching is enough), describing a logged-in answer
//! ([`Expect::LoggedIn`]) or a logged-out one ([`Expect::LoggedOut`]).
//! An answer that never came (a connection error) says nothing: the
//! engine logs in again only on an answer that says logged out.
//!
//! When it runs: before main request 1, 1 + `every`, 1 + 2 × `every`...
//! of sends with the profile (`every` 0: only by hand and in browser
//! crawls), and in a browser crawl before every `every`-th action.

use oxytalon_model::Error;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

use crate::Step;

/// Longest check condition regex, in bytes.
pub const PATTERN_MAX: usize = 4096;

/// What the check's condition describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    /// The condition matches a logged-in answer (`200`, "Log out").
    LoggedIn,
    /// The condition matches a logged-out answer (`302`, "Sign in").
    LoggedOut,
}

impl Expect {
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "logged_in" | "in" => Ok(Expect::LoggedIn),
            "logged_out" | "out" => Ok(Expect::LoggedOut),
            other => Err(Error::invalid(format!(
                "invalid check expectation {other:?}: use logged-in or logged-out"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Expect::LoggedIn => "logged_in",
            Expect::LoggedOut => "logged_out",
        }
    }
}

/// A profile's session check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCheck {
    /// The request that shows whether the session is alive (copied when
    /// the check was set). It is sent prepared with the profile.
    pub step: Step,
    /// What `statuses` and `pattern` describe.
    pub expect: Expect,
    #[serde(default)]
    pub statuses: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Check before every `every`-th request with the profile (and in a
    /// browser crawl before every `every`-th action); 0: only by hand and
    /// when a browser crawl's traffic looks logged out.
    #[serde(default)]
    pub every: u32,
    /// The macro that logs in again.
    pub login: String,
}

impl SessionCheck {
    pub fn validate(&self) -> Result<(), Error> {
        if self.step.request.is_empty() {
            return Err(Error::invalid("the session check's request is empty"));
        }
        let pattern = self.pattern.as_deref().filter(|p| !p.is_empty());
        if self.statuses.is_empty() && pattern.is_none() {
            return Err(Error::invalid(
                "a session check needs statuses, a pattern or both to judge its answer by",
            ));
        }
        if self.statuses.len() > 20 || self.statuses.iter().any(|s| !(100..=599).contains(s)) {
            return Err(Error::invalid(
                "a session check takes at most 20 statuses, each 100 to 599",
            ));
        }
        if let Some(p) = pattern {
            if p.len() > PATTERN_MAX {
                return Err(Error::invalid(format!(
                    "the session check's pattern is longer than {PATTERN_MAX} bytes"
                )));
            }
            compile(p)?;
        }
        crate::validate_name("macro", &self.login)?;
        Ok(())
    }

    /// One line for listings and approvals.
    pub fn describe(&self) -> String {
        let mut cond = Vec::new();
        if !self.statuses.is_empty() {
            cond.push(format!(
                "status {}",
                self.statuses
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        if let Some(p) = self.pattern.as_deref().filter(|p| !p.is_empty()) {
            cond.push(format!("matches {p:?}"));
        }
        let when = if self.every == 0 {
            "by hand and in browser crawls".to_string()
        } else {
            format!("every {} request(s)", self.every)
        };
        format!(
            "{} {}: {} when {}, else run macro {} ({when})",
            self.step.url(),
            self.step.first_line(),
            match self.expect {
                Expect::LoggedIn => "logged in",
                Expect::LoggedOut => "logged out",
            },
            cond.join(" or "),
            self.login
        )
    }

    /// Whether the check is due before main request `n` (1 is the first).
    pub fn due(&self, n: u64) -> bool {
        self.every > 0 && n.saturating_sub(1).is_multiple_of(u64::from(self.every))
    }
}

pub(crate) fn compile(p: &str) -> Result<Regex, Error> {
    regex::bytes::RegexBuilder::new(p)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| Error::invalid(format!("invalid session check pattern: {e}")))
}

/// A check with its regex compiled.
#[derive(Debug, Clone)]
pub struct CompiledCheck {
    pub check: SessionCheck,
    pattern: Option<Regex>,
}

impl CompiledCheck {
    pub fn new(check: SessionCheck) -> Result<Self, Error> {
        check.validate()?;
        let pattern = match check.pattern.as_deref().filter(|p| !p.is_empty()) {
            Some(p) => Some(compile(p)?),
            None => None,
        };
        Ok(Self { check, pattern })
    }

    /// Whether an answer says the session is logged in.
    pub fn logged_in(&self, status: u16, head: &[u8], body: &[u8]) -> bool {
        let matched = self.check.statuses.contains(&status)
            || self
                .pattern
                .as_ref()
                .is_some_and(|re| re.is_match(head) || re.is_match(body));
        match self.check.expect {
            Expect::LoggedIn => matched,
            Expect::LoggedOut => !matched,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{HttpVersion, Scheme};

    fn check(expect: Expect, statuses: Vec<u16>, pattern: Option<&str>) -> SessionCheck {
        SessionCheck {
            step: Step {
                scheme: Scheme::Http,
                host: "app.test".into(),
                port: 80,
                sni: None,
                http_version: HttpVersion::Http11,
                request: b"GET /me HTTP/1.1\r\nHost: app.test\r\n\r\n".to_vec(),
                source: None,
            },
            expect,
            statuses,
            pattern: pattern.map(str::to_string),
            every: 0,
            login: "login".into(),
        }
    }

    #[test]
    fn answers_are_judged_by_status_or_pattern() {
        let c = CompiledCheck::new(check(Expect::LoggedIn, vec![200], None)).unwrap();
        assert!(c.logged_in(200, b"", b""));
        assert!(!c.logged_in(302, b"", b""));

        let c = CompiledCheck::new(check(
            Expect::LoggedOut,
            vec![302, 401],
            Some("(?i)sign in"),
        ))
        .unwrap();
        assert!(c.logged_in(200, b"HTTP/1.1 200 OK\r\n\r\n", b"Welcome back"));
        assert!(!c.logged_in(401, b"", b""));
        assert!(!c.logged_in(200, b"", b"Please Sign In"));
        assert!(!c.logged_in(302, b"Location: /login\r\n", b""));

        let c = CompiledCheck::new(check(Expect::LoggedIn, vec![], Some("Log out"))).unwrap();
        assert!(c.logged_in(200, b"", b"<a>Log out</a>"));
        assert!(!c.logged_in(200, b"", b"<a>Log in</a>"));
    }

    #[test]
    fn checks_are_validated() {
        assert!(check(Expect::LoggedIn, vec![], None).validate().is_err());
        assert!(check(Expect::LoggedIn, vec![700], None).validate().is_err());
        assert!(
            check(Expect::LoggedIn, vec![], Some("("))
                .validate()
                .is_err()
        );
        let mut c = check(Expect::LoggedIn, vec![200], None);
        c.login = String::new();
        assert!(c.validate().is_err());
        c.login = "login".into();
        c.step.request.clear();
        assert!(c.validate().is_err());
        assert_eq!(Expect::parse("logged-out").unwrap(), Expect::LoggedOut);
        assert!(Expect::parse("maybe").is_err());
    }

    #[test]
    fn the_check_is_due_every_n_requests() {
        let mut c = check(Expect::LoggedIn, vec![200], None);
        assert!(!c.due(1));
        c.every = 3;
        let due: Vec<u64> = (1..=8).filter(|n| c.due(*n)).collect();
        assert_eq!(due, vec![1, 4, 7]);
    }
}
