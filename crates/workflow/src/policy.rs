//! A workflow's execution policy: what a run may send, where, how fast and
//! how much. Checked when the workflow is compiled and enforced by the
//! engine on every request the run sends. Scope still decides first: a
//! policy can only narrow, never widen.
//!
//! ```json
//! "policy": {"max_requests": 200, "rate": 2, "hosts": ["*.example.com"],
//!            "methods": ["GET", "POST"], "daily_cap": 1000,
//!            "approval": "always", "max_minutes": 10}
//! ```
//!
//! A workflow without a `policy` block runs under [`Policy::default`].

use std::fmt;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

/// Default requests per run.
pub const DEFAULT_MAX_REQUESTS: u32 = 500;
/// At most this many requests per run.
pub const MAX_REQUESTS: u32 = 100_000;
/// Default requests per second.
pub const DEFAULT_RATE: f64 = 5.0;
/// At most this many requests per second.
pub const MAX_RATE: f64 = 1000.0;
/// Default requests per UTC day, every run of the workflow together.
pub const DEFAULT_DAILY_CAP: u32 = 5_000;
/// At most this many requests per day.
pub const MAX_DAILY_CAP: u32 = 1_000_000;
/// Default wall clock per run, in minutes.
pub const DEFAULT_MAX_MINUTES: u32 = 30;
/// At most this many minutes per run (a day).
pub const MAX_MINUTES: u32 = 24 * 60;
/// The methods a default policy allows: they do not change state.
pub const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];
/// At most this many host patterns, methods or tools.
pub const MAX_ENTRIES: usize = 100;

/// When a run waits for a person's approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    /// Every agent and background run is held for approval.
    #[default]
    Always,
    /// An agent's run: the agent policy decides. A background run: held
    /// when its budget is more than what is left of the daily cap.
    OverBudget,
    /// An agent's run: the agent policy decides (a policy cannot skip it).
    /// A background run: runs (it still stops at the daily cap).
    Never,
}

impl Approval {
    pub fn as_str(self) -> &'static str {
        match self {
            Approval::Always => "always",
            Approval::OverBudget => "over_budget",
            Approval::Never => "never",
        }
    }
}

/// What a run may send. Every field has a default, so `{}` is the
/// default policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Requests per run (the run's sends; child jobs once they exist).
    pub max_requests: u32,
    /// Requests per second.
    pub rate: f64,
    /// Hosts the run may send to: `example.com`, `*.example.com` (the
    /// domain and every name below it) or `*`. Empty: every host in scope.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Methods the run may send, upper case.
    pub methods: Vec<String>,
    /// Tools a `job` step may start (none by default).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    /// Requests per UTC day, every run of this workflow together.
    pub daily_cap: u32,
    /// When an agent's or a background run waits for approval.
    pub approval: Approval,
    /// Wall clock per run.
    pub max_minutes: u32,
    /// End the run at the first request the policy refuses (default: the
    /// request is refused and counted, and the run goes on).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stop_on_refusal: bool,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy {
            max_requests: DEFAULT_MAX_REQUESTS,
            rate: DEFAULT_RATE,
            hosts: Vec::new(),
            methods: SAFE_METHODS.iter().map(|m| m.to_string()).collect(),
            tools: Vec::new(),
            daily_cap: DEFAULT_DAILY_CAP,
            approval: Approval::Always,
            max_minutes: DEFAULT_MAX_MINUTES,
            stop_on_refusal: false,
        }
    }
}

/// Why the policy refused a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Method(String),
    Host(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Method(m) => write!(
                f,
                "method {m} is not in the workflow's policy (add it to \"policy\": {{\"methods\": [...]}})"
            ),
            Refusal::Host(h) => write!(
                f,
                "host {h} is not in the workflow's policy (add it to \"policy\": {{\"hosts\": [...]}})"
            ),
        }
    }
}

impl Policy {
    /// Checks the fields and normalizes them (methods upper case, hosts
    /// lower case, duplicates dropped).
    pub fn check(&mut self) -> Result<(), Error> {
        if self.max_requests == 0 || self.max_requests > MAX_REQUESTS {
            return Err(Error::invalid(format!(
                "policy.max_requests is {}; 1 to {MAX_REQUESTS}",
                self.max_requests
            )));
        }
        if !self.rate.is_finite() || self.rate <= 0.0 || self.rate > MAX_RATE {
            return Err(Error::invalid(format!(
                "policy.rate is {}; above 0, at most {MAX_RATE}",
                self.rate
            )));
        }
        if self.daily_cap == 0 || self.daily_cap > MAX_DAILY_CAP {
            return Err(Error::invalid(format!(
                "policy.daily_cap is {}; 1 to {MAX_DAILY_CAP}",
                self.daily_cap
            )));
        }
        if self.max_minutes == 0 || self.max_minutes > MAX_MINUTES {
            return Err(Error::invalid(format!(
                "policy.max_minutes is {}; 1 to {MAX_MINUTES}",
                self.max_minutes
            )));
        }
        for (what, list) in [
            ("hosts", &self.hosts),
            ("methods", &self.methods),
            ("tools", &self.tools),
        ] {
            if list.len() > MAX_ENTRIES {
                return Err(Error::invalid(format!(
                    "policy.{what} has {} entries; at most {MAX_ENTRIES}",
                    list.len()
                )));
            }
        }
        if self.methods.is_empty() {
            return Err(Error::invalid(
                "policy.methods is empty; name at least one method",
            ));
        }
        let mut methods = Vec::new();
        for m in &self.methods {
            let m = m.trim().to_ascii_uppercase();
            if m.is_empty()
                || m.len() > 32
                || !m
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(Error::invalid(format!(
                    "policy.methods: {m:?} is not a method"
                )));
            }
            if !methods.contains(&m) {
                methods.push(m);
            }
        }
        self.methods = methods;
        let mut hosts = Vec::new();
        for h in &self.hosts {
            let raw = h.trim().to_ascii_lowercase();
            let (wild, name) = match raw.strip_prefix("*.") {
                Some(rest) => (true, rest.trim_end_matches('.')),
                None => (false, raw.trim_end_matches('.')),
            };
            let h = if wild {
                format!("*.{name}")
            } else {
                name.to_string()
            };
            let ok = h == "*"
                || (!name.is_empty()
                    && name.len() <= 253
                    && name.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'-' | b'.' | b'_' | b':' | b'[' | b']')
                    }));
            if !ok {
                return Err(Error::invalid(format!(
                    "policy.hosts: {h:?} is not a host, *.domain or *"
                )));
            }
            if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
        self.hosts = hosts;
        let mut tools = Vec::new();
        for t in &self.tools {
            let t = t.trim().to_ascii_lowercase();
            if t.is_empty()
                || t.len() > 64
                || !t
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(Error::invalid(format!(
                    "policy.tools: {t:?} is not a tool name"
                )));
            }
            if !tools.contains(&t) {
                tools.push(t);
            }
        }
        self.tools = tools;
        Ok(())
    }

    /// Whether the policy lets a request with `method` to `host` go.
    pub fn allows(&self, method: &str, host: &str) -> Result<(), Refusal> {
        let method = method.to_ascii_uppercase();
        if !self.methods.contains(&method) {
            return Err(Refusal::Method(method));
        }
        if !self.allows_host(host) {
            return Err(Refusal::Host(host.to_string()));
        }
        Ok(())
    }

    /// Whether `host` is one of the policy's hosts (any when there are
    /// none).
    pub fn allows_host(&self, host: &str) -> bool {
        if self.hosts.is_empty() {
            return true;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.hosts.iter().any(|p| {
            if p == "*" {
                return true;
            }
            match p.strip_prefix("*.") {
                Some(d) => host == d || host.ends_with(&format!(".{d}")),
                None => *p == host,
            }
        })
    }

    /// What it allows beyond the default: methods that may change state
    /// and tools. Saving such a policy is for a person.
    pub fn widens(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .methods
            .iter()
            .filter(|m| !SAFE_METHODS.contains(&m.as_str()))
            .map(|m| format!("method {m}"))
            .collect();
        out.extend(self.tools.iter().map(|t| format!("tool {t}")));
        out
    }

    /// One line for approvals and logs.
    pub fn describe(&self) -> String {
        let hosts = if self.hosts.is_empty() {
            "every host in scope".to_string()
        } else {
            self.hosts.join(", ")
        };
        let tools = if self.tools.is_empty() {
            "none".to_string()
        } else {
            self.tools.join(", ")
        };
        format!(
            "policy: at most {} requests at {}/s, hosts {hosts}, methods {}, tools {tools}, {} a day, {} min, approval {}{}",
            self.max_requests,
            self.rate,
            self.methods.join(" "),
            self.daily_cap,
            self.max_minutes,
            self.approval.as_str(),
            if self.stop_on_refusal {
                ", stop on refusal"
            } else {
                ""
            }
        )
    }
}

/// The method of a request as written: the first word of an HTTP/1.x
/// request line, or the `:method` line of a rendered HTTP/2 head.
pub fn request_method(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&raw[..raw.len().min(8192)]);
    let text = text.trim_start_matches(['\r', '\n']);
    if text.starts_with(':') {
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                break;
            }
            if let Some(v) = line.strip_prefix(":method:") {
                return Some(v.trim().to_string()).filter(|m| !m.is_empty());
            }
        }
        return None;
    }
    let word = text.split([' ', '\t', '\r', '\n']).next()?;
    (!word.is_empty()).then(|| word.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_allows_safe_methods_to_any_host() {
        let p = Policy::default();
        assert!(p.allows("GET", "a.example").is_ok());
        assert!(p.allows("head", "b.test").is_ok());
        assert_eq!(
            p.allows("POST", "a.example"),
            Err(Refusal::Method("POST".into()))
        );
        assert!(p.widens().is_empty());
        let json: Policy = serde_json::from_str("{}").unwrap();
        assert_eq!(json, p);
    }

    #[test]
    fn hosts_and_methods_are_normalized_and_matched() {
        let mut p: Policy = serde_json::from_value(serde_json::json!({
            "hosts": ["*.Example.com.", "api.test"],
            "methods": ["get", "post", "GET"],
            "tools": ["Active_Scan"]
        }))
        .unwrap();
        p.check().unwrap();
        assert_eq!(p.methods, vec!["GET", "POST"]);
        assert!(p.allows("POST", "example.com").is_ok());
        assert!(p.allows("GET", "www.EXAMPLE.com").is_ok());
        assert!(p.allows("GET", "api.test").is_ok());
        assert_eq!(
            p.allows("GET", "evilexample.com"),
            Err(Refusal::Host("evilexample.com".into()))
        );
        assert_eq!(
            p.allows("GET", "x.api.test"),
            Err(Refusal::Host("x.api.test".into()))
        );
        assert_eq!(p.widens(), vec!["method POST", "tool active_scan"]);
        assert!(p.describe().contains("methods GET POST"));
    }

    #[test]
    fn bad_policies_are_refused() {
        for bad in [
            serde_json::json!({"max_requests": 0}),
            serde_json::json!({"rate": 0}),
            serde_json::json!({"rate": 5000}),
            serde_json::json!({"daily_cap": 0}),
            serde_json::json!({"max_minutes": 0}),
            serde_json::json!({"methods": []}),
            serde_json::json!({"methods": ["GE T"]}),
            serde_json::json!({"hosts": ["a/b"]}),
            serde_json::json!({"hosts": ["*."]}),
        ] {
            let mut p: Policy = serde_json::from_value(bad.clone()).unwrap();
            assert!(p.check().is_err(), "{bad}");
        }
        assert!(serde_json::from_value::<Policy>(serde_json::json!({"max_request": 1})).is_err());
    }

    #[test]
    fn methods_are_read_from_both_head_forms() {
        assert_eq!(
            request_method(b"POST /x HTTP/1.1\r\nHost: a\r\n\r\n").as_deref(),
            Some("POST")
        );
        assert_eq!(
            request_method(b":method: DELETE\r\n:path: /x\r\n:authority: a\r\n\r\n").as_deref(),
            Some("DELETE")
        );
        assert_eq!(request_method(b""), None);
    }
}
