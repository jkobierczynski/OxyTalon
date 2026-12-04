//! Passive scan rules ported from OWASP ZAP.
//!
//! The rules under `rules/` are ports of the passive scan rules in ZAP's
//! `pscanrules` and `pscanrulesBeta` add-ons and its `retire` add-on
//! (https://github.com/zaproxy/zap-extensions, Copyright the ZAP development
//! team, Apache License 2.0), including their alert texts. Most were taken
//! from brainproxy's ports (https://github.com/r4nd0mth1ngs/brainproxy,
//! Copyright 2026 the brainproxy authors, Apache License 2.0) and adapted to
//! this crate. Each file names the ZAP class it was ported from; `NOTICE` at
//! the repository root has the attribution, `zap-sync.json` the upstream
//! commit and paths, and `docs/RULE_UPDATES.md` how upstream changes are
//! picked up.
//!
//! A ZAP rule ([`PassiveRule`]) raises ZAP-style [`Finding`]s against an
//! [`AlertDef`]. [`ports`] turns each rule, or a group of rules, into an
//! OxyTalon [`Check`](crate::Check): the table [`PORTS`] gives the check id,
//! the de-duplication and the documentation, and [`ZapCheck`] maps risk,
//! confidence, texts, CWE/WASC and references onto the [`Issue`].

use oxytalon_model::{Dedup, Issue, Location, Taxonomy};

use crate::{Check, CheckInfo, CheckSource, Exchange, checks::RunFn};

pub mod data;
pub mod message;
pub(crate) mod rules;
pub mod util;

pub use message::Message;

/// ZAP's risk levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Info,
    Low,
    Medium,
    High,
}

impl Risk {
    pub fn severity(self) -> oxytalon_model::Severity {
        use oxytalon_model::Severity;
        match self {
            Risk::Info => Severity::Info,
            Risk::Low => Severity::Low,
            Risk::Medium => Severity::Medium,
            Risk::High => Severity::High,
        }
    }
}

/// ZAP's confidence levels (rules never raise "false positive", and
/// "confirmed" is a person's call).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn ours(self) -> oxytalon_model::Confidence {
        use oxytalon_model::Confidence as C;
        match self {
            Confidence::Low => C::Low,
            Confidence::Medium => C::Medium,
            Confidence::High => C::High,
        }
    }
}

/// One alert a ZAP rule can raise (ZAP's "alert ref"), with its texts.
#[derive(Debug, Clone)]
pub struct AlertDef {
    /// `10020`, or `10020-1` for the rule's further alerts.
    pub alert_ref: &'static str,
    pub name: &'static str,
    pub risk: Risk,
    pub confidence: Confidence,
    /// 0 when ZAP gives none.
    pub cwe: u32,
    pub wasc: u32,
    pub description: &'static str,
    pub solution: &'static str,
    pub references: &'static [&'static str],
    /// ZAP's alert tags (OWASP Top 10 and WSTG ids).
    pub tags: &'static [&'static str],
}

impl AlertDef {
    pub fn raise(&'static self, param: impl Into<String>, evidence: impl Into<String>) -> Finding {
        Finding {
            def: self,
            risk: self.risk,
            confidence: self.confidence,
            param: param.into(),
            evidence: evidence.into(),
            other_info: String::new(),
        }
    }
}

/// One alert raised on one message.
#[derive(Debug, Clone)]
pub struct Finding {
    pub def: &'static AlertDef,
    /// Usually the definition's risk; some rules adjust it per instance.
    pub risk: Risk,
    pub confidence: Confidence,
    pub param: String,
    /// The text that shows it, as found in the message (may be empty).
    pub evidence: String,
    pub other_info: String,
}

impl Finding {
    pub fn other_info(mut self, s: impl Into<String>) -> Self {
        self.other_info = s.into();
        self
    }

    pub fn risk(mut self, r: Risk) -> Self {
        self.risk = r;
        self
    }

    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }
}

/// A ported ZAP passive rule: inspects one request/response pair.
pub trait PassiveRule: Send + Sync {
    /// ZAP plugin id.
    fn id(&self) -> u32;
    fn name(&self) -> &'static str;
    /// Every alert this rule can raise.
    fn alerts(&self) -> &'static [&'static AlertDef];
    fn scan(&self, msg: &Message<'_>, out: &mut Vec<Finding>);
    /// Whether it judges only the page a response serves (its headers and
    /// markup), never the request or URL.
    fn page_level(&self) -> bool {
        false
    }
}

/// How ZAP rules become one OxyTalon check.
pub struct Port {
    /// OxyTalon check id.
    pub id: &'static str,
    /// ZAP plugin ids run by this check, main one first.
    pub zap: &'static [u32],
    pub dedup: Dedup,
    /// What the check looks for, in a few sentences.
    pub docs: &'static str,
    /// OxyTalon logic kept from before the port, for what the ZAP rules do
    /// not look at. It sees the issues the ZAP rules raised on this exchange
    /// (first in `out`) and must not raise them again.
    pub extra: Option<RunFn>,
}

/// Longest ZAP "other info" kept in a finding's description, in bytes.
const OTHER_INFO_MAX: usize = 8192;

/// A check running one or more ZAP rules.
pub struct ZapCheck {
    info: CheckInfo,
    rules: Vec<Box<dyn PassiveRule>>,
    extra: Option<RunFn>,
}

impl Check for ZapCheck {
    fn info(&self) -> &CheckInfo {
        &self.info
    }

    fn run(&self, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
        let msg = ex.zap_message();
        let mut own = Vec::new();
        let mut found = Vec::new();
        for r in &self.rules {
            found.clear();
            r.scan(msg, &mut found);
            for f in found.drain(..) {
                own.push(self.issue(ex, &f));
            }
        }
        if let Some(extra) = self.extra {
            extra(&self.info, ex, &mut own);
        }
        out.append(&mut own);
    }
}

impl ZapCheck {
    fn issue(&self, ex: &Exchange<'_>, f: &Finding) -> Issue {
        let d = f.def;
        let mut description = d.description.to_string();
        if !f.other_info.trim().is_empty() {
            description.push_str("\n\n");
            let other = crate::redact::redact_secrets(f.other_info.trim());
            description.push_str(&oxytalon_model::clip(&other, OTHER_INFO_MAX));
        }
        Issue {
            check_id: self.info.id.clone(),
            title: d.name.to_string(),
            severity: f.risk.severity(),
            confidence: f.confidence.ours(),
            dedup: self.info.dedup,
            param: (!f.param.is_empty()).then(|| f.param.clone()),
            description,
            remediation: d.solution.to_string(),
            evidence: locate(ex, f),
            taxonomy: taxonomy(d),
        }
    }
}

fn taxonomy(d: &AlertDef) -> Taxonomy {
    Taxonomy {
        zap_alert: Some(d.alert_ref.to_string()),
        cwe: (d.cwe != 0).then_some(d.cwe),
        wasc: (d.wasc != 0).then_some(d.wasc),
        references: d.references.iter().map(|r| r.to_string()).collect(),
    }
}

/// Plugin ids whose evidence is a value to protect (session ids, values of
/// sensitive URL parameters, card and social security numbers, hashes): it
/// is shown by its length and a short prefix only.
const SENSITIVE: &[u32] = &[3, 10024, 10025, 10062, 10097];

fn sensitive(alert_ref: &str) -> bool {
    alert_ref
        .split('-')
        .next()
        .and_then(|id| id.parse().ok())
        .is_some_and(|id| SENSITIVE.contains(&id))
}

/// Evidence for a ZAP evidence string: found in the response body, the
/// response head, the request head, the URL or the request body (in that
/// order); else the text alone. Empty evidence points at the response's
/// start line. Header lines are shown whole with credentials redacted,
/// URLs with their query values redacted, request bodies (which may hold
/// passwords) by the match only, and every excerpt goes through
/// [`redact_secrets`](crate::redact::redact_secrets).
fn locate(ex: &Exchange<'_>, f: &Finding) -> oxytalon_model::Evidence {
    use crate::redact::{redact_header_line, redact_value};
    let evidence = f.evidence.as_str();
    if evidence.is_empty() {
        return crate::missing_evidence(Location::ResponseHead, &ex.response);
    }
    let protect = sensitive(f.def.alert_ref);
    let shown = || {
        let value = redact_value(evidence);
        if f.param.is_empty() || f.param == evidence {
            if f.param == evidence {
                evidence.to_string()
            } else {
                value
            }
        } else {
            format!("{}={value}", f.param)
        }
    };
    let needle = evidence.as_bytes();
    let parts: [(Location, &[u8]); 5] = [
        (Location::ResponseBody, ex.response.body),
        (Location::ResponseHead, ex.response.head),
        (Location::RequestHead, ex.request.head),
        (Location::Url, ex.target.as_bytes()),
        (Location::RequestBody, ex.request.body),
    ];
    for (loc, bytes) in parts {
        let Some(at) = find(bytes, needle) else {
            continue;
        };
        let range = Some((at, at + needle.len()));
        if protect {
            return crate::evidence(loc, range, &shown());
        }
        let end = at + needle.len();
        return match loc {
            Location::ResponseHead | Location::RequestHead => {
                let from = bytes[..at]
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map_or(0, |i| i + 1);
                let to = bytes[end..]
                    .iter()
                    .position(|b| *b == b'\r' || *b == b'\n')
                    .map_or(bytes.len(), |i| end + i);
                let line = redact_header_line(&String::from_utf8_lossy(&bytes[from..to]));
                crate::evidence(loc, range, &line)
            }
            Location::Url => crate::evidence(loc, range, &redact_query(ex.target)),
            Location::RequestBody => crate::evidence(loc, range, evidence),
            Location::ResponseBody => crate::match_evidence(loc, bytes, at, end),
        };
    }
    let text = if protect {
        shown()
    } else {
        evidence.to_string()
    };
    crate::evidence(Location::ResponseHead, None, &text)
}

/// A request target with every query value redacted.
fn redact_query(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_string();
    };
    let query: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => format!("{k}={}", crate::redact::redact_value(v)),
            None => pair.to_string(),
        })
        .collect();
    format!("{path}?{}", query.join("&"))
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The OxyTalon checks made of ZAP rules: one per [`PORTS`] entry.
pub fn ports() -> Vec<Box<dyn Check>> {
    let mut all: Vec<Option<Box<dyn PassiveRule>>> = rules::all().into_iter().map(Some).collect();
    PORTS
        .iter()
        .map(|p| {
            let rules: Vec<Box<dyn PassiveRule>> = p
                .zap
                .iter()
                .map(|id| {
                    all.iter_mut()
                        .find(|r| r.as_ref().is_some_and(|r| r.id() == *id))
                        .and_then(Option::take)
                        .unwrap_or_else(|| {
                            panic!("ZAP rule {id} of check {} is not built in", p.id)
                        })
                })
                .collect();
            Box::new(build(p, rules)) as Box<dyn Check>
        })
        .collect()
}

fn build(p: &Port, rules: Vec<Box<dyn PassiveRule>>) -> ZapCheck {
    let main = rules[0].alerts()[0];
    ZapCheck {
        info: CheckInfo {
            id: p.id.into(),
            name: rules[0].name().into(),
            severity: main.risk.severity(),
            confidence: main.confidence.ours(),
            dedup: p.dedup,
            description: main.description.into(),
            remediation: main.solution.into(),
            docs: p.docs.into(),
            source: CheckSource::Builtin,
            zap_ids: p.zap.to_vec(),
            taxonomy: Taxonomy {
                zap_alert: None,
                ..taxonomy(main)
            },
        },
        rules,
        extra: p.extra,
    }
}

pub use ports_table::PORTS;
mod ports_table;
