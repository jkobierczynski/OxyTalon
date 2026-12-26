//! Scope rules and their evaluation.
//!
//! Scope is checked on the *resolved* address at connect time (see `oxytalon-net`),
//! never on a URL string. Three layers apply and the narrowest wins: an
//! administrator-owned system file, the locked engagement scope, and the tester's
//! working scope. A target must be allowed by every layer that is present.
//!
//! Inside one layer: deny rules win over allow rules, and anything not allowed is
//! denied. Loopback, private, link-local (cloud metadata), CGNAT and similar
//! ranges are denied unless an allow rule names them by CIDR; a host-name rule
//! alone never unlocks them, which closes DNS-rebinding escapes.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::Error;

/// A host name pattern: `example.com` matches only that name,
/// `*.example.com` matches any subdomain (not the apex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern {
    wildcard: bool,
    /// Lowercase, no trailing dot. For a wildcard, the suffix without `*.`.
    name: String,
}

impl HostPattern {
    pub fn matches(&self, host: &str) -> bool {
        let host = normalize_host(host);
        if self.wildcard {
            host.len() > self.name.len() + 1
                && host.ends_with(&self.name)
                && host.as_bytes()[host.len() - self.name.len() - 1] == b'.'
        } else {
            host == self.name
        }
    }
}

/// Lowercase and strip one trailing dot and IPv6 brackets.
pub fn normalize_host(host: &str) -> String {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase()
}

impl FromStr for HostPattern {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let (wildcard, rest) = match s.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        let name = normalize_host(rest);
        let valid = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
            && !name.starts_with('.')
            && !name.contains("..");
        if !valid {
            return Err(Error::invalid(format!(
                "invalid host pattern {s:?}: use a name like example.com or *.example.com, without scheme, port or path"
            )));
        }
        Ok(Self { wildcard, name })
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.wildcard {
            write!(f, "*.{}", self.name)
        } else {
            f.write_str(&self.name)
        }
    }
}

/// An inclusive port range; `443` or `8000-8100`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

impl FromStr for PortRange {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let bad = || Error::invalid(format!("invalid port or port range {s:?}"));
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        let start: u16 = a.trim().parse().map_err(|_| bad())?;
        let end: u16 = b.trim().parse().map_err(|_| bad())?;
        if start == 0 || start > end {
            return Err(bad());
        }
        Ok(Self { start, end })
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

macro_rules! string_serde {
    ($t:ty) => {
        impl Serialize for $t {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}
string_serde!(HostPattern);
string_serde!(PortRange);

/// One scope rule. Every field that is set must match; unset fields match anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostPattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<IpNet>,
    /// Empty means any port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortRange>,
    /// Path prefix, compared against the request path before `?`. Only applies
    /// to request-level checks; it matches the literal path, so it is a focus
    /// tool, not a security boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if let Some(h) = &self.host {
            parts.push(format!("host={h}"));
        }
        if let Some(c) = &self.cidr {
            parts.push(format!("cidr={c}"));
        }
        if !self.ports.is_empty() {
            let p: Vec<String> = self.ports.iter().map(|p| p.to_string()).collect();
            parts.push(format!("ports={}", p.join(",")));
        }
        if let Some(p) = &self.path {
            parts.push(format!("path={p}"));
        }
        if parts.is_empty() {
            f.write_str("any")
        } else {
            f.write_str(&parts.join(" "))
        }
    }
}

/// What is being checked. `path` is `None` at connect time.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub host: &'a str,
    pub ip: IpAddr,
    pub port: u16,
    pub path: Option<&'a str>,
}

impl Rule {
    fn matches(&self, t: &Target<'_>, is_allow: bool) -> bool {
        if let Some(h) = &self.host
            && !h.matches(t.host)
        {
            return false;
        }
        if let Some(c) = &self.cidr
            && !c.contains(&canonical_ip(t.ip))
        {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.iter().any(|p| p.contains(t.port)) {
            return false;
        }
        match (&self.path, t.path) {
            (None, _) => true,
            // Connect time: an allow-with-path still lets the connection open (the
            // request is checked later); a deny-with-path does not block it.
            (Some(_), None) => is_allow,
            (Some(prefix), Some(path)) => {
                let path = path.split(['?', '#']).next().unwrap_or("");
                path.starts_with(prefix.as_str())
            }
        }
    }
}

/// One layer's rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    #[serde(default)]
    pub allow: Vec<Rule>,
    #[serde(default)]
    pub deny: Vec<Rule>,
}

impl Scope {
    /// Reject rules that are almost certainly mistakes.
    pub fn validate(&self) -> Result<(), Error> {
        for r in &self.allow {
            if r.host.is_none() && r.cidr.is_none() {
                return Err(Error::invalid(format!(
                    "allow rule `{r}` needs a host or a cidr; an allow rule that matches every host is refused"
                )));
            }
        }
        Ok(())
    }

    /// Evaluate this layer alone. `Err` carries the reason for a denial.
    pub fn check(&self, t: &Target<'_>) -> Result<(), String> {
        if let Some(r) = self.deny.iter().find(|r| r.matches(t, false)) {
            return Err(format!("matches deny rule `{r}`"));
        }
        let special = special_range(t.ip);
        let allowed = self
            .allow
            .iter()
            .find(|r| r.matches(t, true) && (special.is_none() || r.cidr.is_some()));
        match (allowed, special) {
            (Some(_), _) => Ok(()),
            (None, Some(kind)) => Err(format!(
                "{} is a {kind} address; it is only reachable when an allow rule lists it by cidr",
                t.ip
            )),
            (None, None) => Err("no allow rule matches".into()),
        }
    }
}

/// The scope layers, narrowest wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "scope", rename_all = "snake_case")]
pub enum SystemScope {
    /// No system file: this layer does not restrict anything.
    Absent,
    Present(Scope),
    /// The file exists but could not be read or parsed: all traffic is refused.
    Unreadable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    System,
    Engagement,
    Working,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Layer::System => "system",
            Layer::Engagement => "engagement",
            Layer::Working => "working",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeLayers {
    pub system: SystemScope,
    /// `None` until an engagement is opened; nothing is reachable before that.
    pub engagement: Option<Scope>,
    /// `None` means no narrowing beyond the engagement scope.
    pub working: Option<Scope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub allowed: bool,
    /// The layer that refused, if any.
    pub layer: Option<Layer>,
    pub reason: String,
}

impl Decision {
    fn deny(layer: Layer, reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            layer: Some(layer),
            reason: reason.into(),
        }
    }
}

/// What the scope rules say about a name before it is looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameScope {
    /// A layer refuses it whatever address it has; the reason, naming the layer.
    Refused(String),
    /// An allow rule of every layer spells out this very name.
    Named,
    /// Every layer has a host rule for it, at least one of them a wildcard.
    Covered,
    /// Only its address can tell (a rule by cidr alone could match).
    ByAddress,
}

impl ScopeLayers {
    /// Judge `host` by name alone, so a caller can refuse a name without a
    /// DNS query. This only ever refuses early: a name it does not refuse
    /// still has to pass [`ScopeLayers::check`] on its resolved address.
    pub fn check_name(&self, host: &str, port: u16) -> NameScope {
        let mut layers = Vec::new();
        match &self.system {
            SystemScope::Absent => {}
            SystemScope::Unreadable(why) => {
                return NameScope::Refused(format!(
                    "{} scope: the scope file is unreadable ({why})",
                    Layer::System
                ));
            }
            SystemScope::Present(s) => layers.push((Layer::System, s)),
        }
        let Some(engagement) = &self.engagement else {
            return NameScope::Refused(format!(
                "{} scope: no engagement is open",
                Layer::Engagement
            ));
        };
        layers.push((Layer::Engagement, engagement));
        if let Some(w) = &self.working {
            layers.push((Layer::Working, w));
        }
        let mut best = NameScope::Named;
        for (layer, scope) in layers {
            let on_port =
                |r: &&Rule| r.ports.is_empty() || r.ports.iter().any(|p| p.contains(port));
            if let Some(r) = scope.deny.iter().filter(on_port).find(|r| {
                r.cidr.is_none()
                    && r.path.is_none()
                    && r.host.as_ref().is_none_or(|h| h.matches(host))
            }) {
                return NameScope::Refused(format!("{layer} scope: matches deny rule `{r}`"));
            }
            let (mut named, mut covered, mut by_address) = (false, false, false);
            for r in scope.allow.iter().filter(on_port) {
                match &r.host {
                    Some(h) if h.matches(host) && !h.wildcard => named = true,
                    Some(h) if h.matches(host) => covered = true,
                    Some(_) => {}
                    None => by_address = true,
                }
            }
            best = match best {
                _ if !named && !covered && !by_address => {
                    return NameScope::Refused(format!(
                        "{layer} scope: no allow rule names this host and port"
                    ));
                }
                NameScope::ByAddress => NameScope::ByAddress,
                b if named => b,
                _ if covered => NameScope::Covered,
                _ => NameScope::ByAddress,
            };
        }
        best
    }

    pub fn check(&self, t: &Target<'_>) -> Decision {
        match &self.system {
            SystemScope::Absent => {}
            SystemScope::Unreadable(why) => {
                return Decision::deny(
                    Layer::System,
                    format!(
                        "system scope file is present but unreadable ({why}); all traffic is refused"
                    ),
                );
            }
            SystemScope::Present(s) => {
                if let Err(why) = s.check(t) {
                    return Decision::deny(Layer::System, why);
                }
            }
        }
        let Some(engagement) = &self.engagement else {
            return Decision::deny(
                Layer::Engagement,
                "no engagement is open; open one to set scope",
            );
        };
        if let Err(why) = engagement.check(t) {
            return Decision::deny(Layer::Engagement, why);
        }
        if let Some(working) = &self.working
            && let Err(why) = working.check(t)
        {
            return Decision::deny(Layer::Working, why);
        }
        Decision {
            allowed: true,
            layer: None,
            reason: "in scope".into(),
        }
    }
}

/// Unwrap IPv4-mapped and IPv4-compatible IPv6 addresses to IPv4, so that
/// `::ffff:127.0.0.1` is treated exactly like `127.0.0.1`.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Address ranges that are never reachable by host name alone.
pub fn special_range(ip: IpAddr) -> Option<&'static str> {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => special_v4(v4),
        IpAddr::V6(v6) => special_v6(v6),
    }
}

fn special_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    Some(match o {
        _ if ip.is_unspecified() || o[0] == 0 => "unspecified",
        _ if ip.is_loopback() => "loopback",
        _ if ip.is_private() => "private",
        _ if ip.is_link_local() => "link-local (includes cloud metadata)",
        [100, b, ..] if (64..128).contains(&b) => "shared (CGNAT)",
        [192, 0, 0, _] => "IETF protocol assignment",
        [198, b, ..] if b == 18 || b == 19 => "benchmarking",
        _ if ip.is_multicast() => "multicast",
        _ if ip.is_broadcast() || o[0] >= 240 => "reserved",
        _ => return None,
    })
}

fn special_v6(ip: Ipv6Addr) -> Option<&'static str> {
    let s = ip.segments();
    Some(match s {
        _ if ip.is_unspecified() => "unspecified",
        _ if ip.is_loopback() => "loopback",
        [a, ..] if a & 0xfe00 == 0xfc00 => "unique local (private)",
        [a, ..] if a & 0xffc0 == 0xfe80 => "link-local",
        [a, ..] if a & 0xff00 == 0xff00 => "multicast",
        // NAT64 well-known prefix and the deprecated IPv4-compatible form: judge
        // by the embedded IPv4 address.
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] | [0, 0, 0, 0, 0, 0, hi, lo] => {
            let v4 = Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
            return special_v4(v4).map(|_| "IPv4-embedding to a special range");
        }
        // 6to4: embedded IPv4 in segments 1 and 2.
        [0x2002, hi, lo, ..] => {
            let v4 = Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
            return special_v4(v4).map(|_| "6to4 to a special range");
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(json: &str) -> Scope {
        let s: Scope = serde_json::from_str(json).unwrap();
        s.validate().unwrap();
        s
    }

    fn t(host: &str, ip: &str, port: u16) -> Target<'static> {
        Target {
            host: Box::leak(host.into()),
            ip: ip.parse().unwrap(),
            port,
            path: None,
        }
    }

    fn layers(engagement: &str) -> ScopeLayers {
        ScopeLayers {
            system: SystemScope::Absent,
            engagement: Some(scope(engagement)),
            working: None,
        }
    }

    #[test]
    fn host_patterns() {
        let exact: HostPattern = "Example.COM.".parse().unwrap();
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("www.example.com"));
        let wild: HostPattern = "*.example.com".parse().unwrap();
        assert!(wild.matches("a.b.example.com"));
        assert!(!wild.matches("example.com"));
        assert!(!wild.matches("badexample.com"));
        for bad in ["", "*", "http://x", "x/y", "a..b", "*.", "x:80/"] {
            assert!(
                bad.parse::<HostPattern>().is_err(),
                "{bad} should be rejected"
            );
        }
    }

    #[test]
    fn names_are_judged_without_an_address() {
        let l = layers(
            r#"{"allow":[{"host":"a.test"},{"host":"*.w.test","ports":["443"]}],"deny":[{"host":"no.w.test"},{"host":"part.w.test","path":"/x"}]}"#,
        );
        assert_eq!(l.check_name("a.test", 80), NameScope::Named);
        assert_eq!(l.check_name("x.w.test", 443), NameScope::Covered);
        assert_eq!(l.check_name("part.w.test", 443), NameScope::Covered);
        for (h, p) in [("x.w.test", 80), ("no.w.test", 443), ("other.test", 443)] {
            assert!(matches!(l.check_name(h, p), NameScope::Refused(_)), "{h}");
        }
        // A rule by address alone could match any name.
        let mut l = layers(r#"{"allow":[{"cidr":"10.0.0.0/8"}]}"#);
        assert_eq!(l.check_name("a.test", 80), NameScope::ByAddress);
        // The narrower layer decides.
        l.working = Some(scope(r#"{"allow":[{"host":"a.test"}]}"#));
        assert_eq!(l.check_name("a.test", 80), NameScope::ByAddress);
        assert!(matches!(l.check_name("b.test", 80), NameScope::Refused(_)));
        l.engagement = None;
        assert!(matches!(l.check_name("a.test", 80), NameScope::Refused(_)));
    }

    #[test]
    fn default_deny_and_deny_wins() {
        let l =
            layers(r#"{"allow":[{"host":"*.example.com"}],"deny":[{"host":"admin.example.com"}]}"#);
        assert!(l.check(&t("www.example.com", "93.184.216.34", 443)).allowed);
        assert!(
            !l.check(&t("admin.example.com", "93.184.216.34", 443))
                .allowed
        );
        assert!(!l.check(&t("other.org", "93.184.216.34", 443)).allowed);
    }

    #[test]
    fn rebinding_to_special_ranges_is_refused() {
        let l = layers(r#"{"allow":[{"host":"*.example.com"}]}"#);
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "::1",
            "::ffff:127.0.0.1",
            "fd00:ec2::254",
            "fe80::1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::1",
        ] {
            let d = l.check(&t("www.example.com", ip, 443));
            assert!(!d.allowed, "{ip} should be refused");
            assert_eq!(d.layer, Some(Layer::Engagement));
        }
    }

    #[test]
    fn special_range_listed_by_cidr_is_allowed() {
        let l = layers(r#"{"allow":[{"cidr":"10.0.0.0/8","ports":["8080"]}]}"#);
        assert!(l.check(&t("intranet", "10.1.2.3", 8080)).allowed);
        assert!(!l.check(&t("intranet", "10.1.2.3", 22)).allowed);
        assert!(!l.check(&t("intranet", "127.0.0.1", 8080)).allowed);
        // A mapped address is judged as its IPv4 form.
        assert!(l.check(&t("intranet", "::ffff:10.1.2.3", 8080)).allowed);
    }

    #[test]
    fn layers_narrowest_wins() {
        let mut l = layers(r#"{"allow":[{"host":"*.example.com"}]}"#);
        l.working = Some(scope(r#"{"allow":[{"host":"api.example.com"}]}"#));
        assert!(l.check(&t("api.example.com", "93.184.216.34", 443)).allowed);
        let d = l.check(&t("www.example.com", "93.184.216.34", 443));
        assert_eq!(d.layer, Some(Layer::Working));
        // Working scope cannot widen the engagement.
        l.working = Some(scope(r#"{"allow":[{"host":"other.org"}]}"#));
        assert_eq!(
            l.check(&t("other.org", "1.1.1.1", 443)).layer,
            Some(Layer::Engagement)
        );
        // System layer refuses first, and an unreadable file refuses everything.
        l.working = None;
        l.system = SystemScope::Present(scope(
            r#"{"allow":[{"host":"*.example.com"}],"deny":[{"ports":["25"]}]}"#,
        ));
        assert_eq!(
            l.check(&t("www.example.com", "93.184.216.34", 25)).layer,
            Some(Layer::System)
        );
        l.system = SystemScope::Unreadable("permission denied".into());
        assert_eq!(
            l.check(&t("www.example.com", "93.184.216.34", 443)).layer,
            Some(Layer::System)
        );
    }

    #[test]
    fn no_engagement_refuses_everything() {
        let l = ScopeLayers {
            system: SystemScope::Absent,
            engagement: None,
            working: None,
        };
        assert!(!l.check(&t("example.com", "93.184.216.34", 443)).allowed);
    }

    #[test]
    fn path_rules() {
        let l = layers(
            r#"{"allow":[{"host":"example.com","path":"/api/"}],"deny":[{"host":"example.com","path":"/api/admin"}]}"#,
        );
        let mut target = t("example.com", "93.184.216.34", 443);
        assert!(
            l.check(&target).allowed,
            "connect is allowed; requests are checked later"
        );
        target.path = Some("/api/users?x=1");
        assert!(l.check(&target).allowed);
        target.path = Some("/api/admin/x");
        assert!(!l.check(&target).allowed);
        target.path = Some("/login");
        assert!(!l.check(&target).allowed);
    }

    #[test]
    fn match_everything_allow_rule_is_refused() {
        let s: Scope = serde_json::from_str(r#"{"allow":[{"ports":["443"]}]}"#).unwrap();
        assert!(s.validate().is_err());
        assert!(serde_json::from_str::<Scope>(r#"{"allow":[{"hosts":"x"}]}"#).is_err());
    }
}
