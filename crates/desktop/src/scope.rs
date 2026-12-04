//! Scope editing in the app, without a window: drafts of allow and deny
//! rules as typed, checked with the parser the daemon uses
//! (`oxytalon_api::convert::scope_from_pb`), and what a host refused by
//! scope calls for. The app only ever sends a draft through
//! `SetWorkingScope` or `NewEngagement`; nothing here widens scope.

use oxytalon_api::pb;

/// One rule as typed: empty fields are unset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleDraft {
    pub host: String,
    pub cidr: String,
    /// Comma or space separated: `443, 8000-8100`.
    pub ports: String,
    pub path: String,
}

fn opt(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

impl RuleDraft {
    pub fn host(pattern: &str) -> Self {
        RuleDraft {
            host: pattern.to_string(),
            ..Default::default()
        }
    }

    /// The rule naming one target: an IP address as a one-address cidr
    /// (special ranges such as loopback are only reachable by cidr), a name
    /// or `*.domain` as a host pattern.
    pub fn for_target(target: &str) -> Self {
        let t = target.trim().trim_start_matches('[').trim_end_matches(']');
        match t.parse::<std::net::IpAddr>() {
            Ok(ip) => RuleDraft {
                cidr: format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }),
                ..Default::default()
            },
            Err(_) => RuleDraft::host(&t.to_ascii_lowercase()),
        }
    }

    pub fn from_pb(r: &pb::Rule) -> Self {
        RuleDraft {
            host: r.host.clone().unwrap_or_default(),
            cidr: r.cidr.clone().unwrap_or_default(),
            ports: r.ports.join(", "),
            path: r.path.clone().unwrap_or_default(),
        }
    }

    pub fn to_pb(&self) -> pb::Rule {
        pb::Rule {
            host: opt(&self.host),
            cidr: opt(&self.cidr),
            ports: self
                .ports
                .split([',', ' '])
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect(),
            path: opt(&self.path),
        }
    }

    pub fn is_blank(&self) -> bool {
        [&self.host, &self.cidr, &self.ports, &self.path]
            .iter()
            .all(|s| s.trim().is_empty())
    }

    /// What is wrong with this rule on its own, as the daemon would say it.
    pub fn error(&self, allow: bool) -> Option<String> {
        if self.is_blank() {
            return None;
        }
        let path = self.path.trim();
        if !path.is_empty() && !path.starts_with('/') {
            return Some(format!("path {path:?} must start with /"));
        }
        let r = self.to_pb();
        let s = if allow {
            pb::Scope {
                allow: vec![r],
                deny: Vec::new(),
            }
        } else {
            pb::Scope {
                allow: Vec::new(),
                deny: vec![r],
            }
        };
        oxytalon_api::convert::scope_from_pb(s)
            .err()
            .map(|e| e.message)
    }
}

/// A scope layer being edited.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeDraft {
    pub allow: Vec<RuleDraft>,
    pub deny: Vec<RuleDraft>,
}

/// Where a validation error is: allow or deny, and the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub allow: bool,
    pub row: usize,
    pub message: String,
}

impl ScopeDraft {
    pub fn from_pb(s: Option<&pb::Scope>) -> Self {
        let Some(s) = s else {
            return ScopeDraft::default();
        };
        ScopeDraft {
            allow: s.allow.iter().map(RuleDraft::from_pb).collect(),
            deny: s.deny.iter().map(RuleDraft::from_pb).collect(),
        }
    }

    /// The draft as the API takes it; blank rows are left out.
    pub fn to_pb(&self) -> pb::Scope {
        let rules = |v: &[RuleDraft]| {
            v.iter()
                .filter(|r| !r.is_blank())
                .map(RuleDraft::to_pb)
                .collect()
        };
        pb::Scope {
            allow: rules(&self.allow),
            deny: rules(&self.deny),
        }
    }

    /// Every row's error, to show next to the row.
    pub fn errors(&self) -> Vec<RuleError> {
        let mut out = Vec::new();
        for (allow, rows) in [(true, &self.allow), (false, &self.deny)] {
            for (row, r) in rows.iter().enumerate() {
                if let Some(message) = r.error(allow) {
                    out.push(RuleError {
                        allow,
                        row,
                        message,
                    });
                }
            }
        }
        out
    }

    /// The scope to send, or why it cannot be sent. A layer without an
    /// allow rule would refuse everything, so it needs one.
    pub fn validate(&self) -> Result<pb::Scope, String> {
        if let Some(e) = self.errors().first() {
            return Err(format!(
                "{} rule {}: {}",
                if e.allow { "allow" } else { "deny" },
                e.row + 1,
                e.message
            ));
        }
        let s = self.to_pb();
        if s.allow.is_empty() {
            return Err(
                "add at least one allow rule (a layer without one refuses everything)".into(),
            );
        }
        oxytalon_api::convert::scope_from_pb(s.clone()).map_err(|e| e.message)?;
        Ok(s)
    }

    /// Allow `pattern` (a host, `*.domain` or an IP address, see
    /// [`RuleDraft::for_target`]): add an allow rule unless an identical one
    /// exists, and drop deny rules that name exactly this target and
    /// nothing else (they would win over the allow rule).
    /// Returns whether the draft changed.
    pub fn allow_host(&mut self, pattern: &str) -> bool {
        let rule = RuleDraft::for_target(pattern);
        let before = self.clone();
        self.deny.retain(|r| r.to_pb() != rule.to_pb());
        if !self.allow.iter().any(|r| r.to_pb() == rule.to_pb()) {
            self.allow.push(rule);
        }
        *self != before
    }

    /// Deny `pattern` (narrows only).
    pub fn deny_host(&mut self, pattern: &str) -> bool {
        let rule = RuleDraft::for_target(pattern);
        if self.deny.iter().any(|r| r.to_pb() == rule.to_pb()) {
            return false;
        }
        self.deny.push(rule);
        true
    }

    /// The draft's allow rules: what the engagement lets through, as a
    /// starting point for a working scope.
    pub fn allow_only(&self) -> ScopeDraft {
        ScopeDraft {
            allow: self.allow.clone(),
            deny: Vec::new(),
        }
    }
}

/// Rules in `to` that are not in `from`, and rules in `from` that are not
/// in `to`, as text: the change a new engagement makes.
pub fn scope_change(from: Option<&pb::Scope>, to: &pb::Scope) -> Vec<String> {
    let empty = pb::Scope::default();
    let from = from.unwrap_or(&empty);
    let mut out = Vec::new();
    for (kind, old, new) in [
        ("allow", &from.allow, &to.allow),
        ("deny", &from.deny, &to.deny),
    ] {
        for r in new.iter().filter(|r| !old.contains(r)) {
            out.push(format!("+ {kind} {}", rule_text(r)));
        }
        for r in old.iter().filter(|r| !new.contains(r)) {
            out.push(format!("- {kind} {}", rule_text(r)));
        }
    }
    out
}

/// `host *.acme.test ports 443 path /api`, `*` for a rule matching all.
pub fn rule_text(r: &pb::Rule) -> String {
    let mut parts = Vec::new();
    if let Some(h) = &r.host {
        parts.push(h.clone());
    }
    if let Some(c) = &r.cidr {
        parts.push(c.clone());
    }
    if !r.ports.is_empty() {
        parts.push(format!("ports {}", r.ports.join(",")));
    }
    if let Some(p) = &r.path {
        parts.push(format!("path {p}"));
    }
    if parts.is_empty() {
        "*".into()
    } else {
        parts.join(" ")
    }
}

/// `*.web-security-academy.net` for `0ac5.web-security-academy.net`: the
/// pattern for a platform that gives every lab its own host. `None` for a
/// name with fewer than three labels or an IP address.
pub fn parent_wildcard(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() || h.starts_with('[') {
        return None;
    }
    let (_, parent) = h.split_once('.')?;
    (parent.contains('.')).then(|| format!("*.{parent}"))
}

/// What a host calls for, from a `CheckScope` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advice {
    /// Every layer allows it.
    InScope,
    /// The engagement allows it; the working scope narrows it out.
    AddToWorking { reason: String },
    /// The engagement does not allow it (or none is open): only a new
    /// engagement can, after an explicit confirmation.
    NewEngagement { reason: String },
    /// The administrator's system scope refuses it: nothing in the app can
    /// change that.
    System { reason: String },
}

impl Advice {
    pub fn from_check(r: &pb::CheckScopeReply) -> Advice {
        if r.allowed {
            return Advice::InScope;
        }
        let refused: Vec<&pb::AddressDecision> =
            r.addresses.iter().filter(|a| !a.allowed).collect();
        let by = |layer: &str| refused.iter().find(|a| a.layer == layer);
        let why = |a: &pb::AddressDecision| format!("{} ({} scope): {}", a.ip, a.layer, a.reason);
        if let Some(a) = by("system") {
            Advice::System { reason: why(a) }
        } else if let Some(a) = by("engagement") {
            Advice::NewEngagement { reason: why(a) }
        } else if let Some(a) = by("working") {
            Advice::AddToWorking { reason: why(a) }
        } else {
            Advice::NewEngagement {
                reason: "no address was allowed".into(),
            }
        }
    }

    /// One line: what decided, by which layer.
    pub fn summary(&self) -> String {
        match self {
            Advice::InScope => "in scope: allowed by every layer".into(),
            Advice::AddToWorking { reason } => format!("refused by the working scope: {reason}"),
            Advice::NewEngagement { reason } => format!("refused by the engagement: {reason}"),
            Advice::System { reason } => format!("refused by the system scope: {reason}"),
        }
    }
}

/// A suggested engagement name for widening `current` with `host`.
pub fn widened_name(current: Option<&str>, host: &str) -> String {
    let base = current.unwrap_or("engagement");
    let mut name = format!("{base} + {host}");
    if name.len() > 120 {
        name = host.chars().take(120).collect();
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_wildcards() {
        assert_eq!(
            parent_wildcard("0ac5.web-security-academy.net").as_deref(),
            Some("*.web-security-academy.net")
        );
        assert_eq!(parent_wildcard("example.com"), None);
        assert_eq!(parent_wildcard("10.0.0.1"), None);
    }
}
