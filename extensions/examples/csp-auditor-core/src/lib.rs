//! Content-Security-Policy and security-header analysis for OxyTalon, pure
//! and `no_std`.
//!
//! [`audit`] reads one response (and the little it needs of its request)
//! and returns a [`Report`]: what each header leaves open, a grade, and
//! stricter headers to start from. [`Report::to_report`] keeps the few
//! findings OxyTalon's built-in passive checks do not raise, so running this
//! next to them reports nothing twice.
//!
//! A policy is judged by what a browser would do with it: `'unsafe-inline'`
//! next to a nonce is ignored, hosts next to `'strict-dynamic'` are ignored,
//! a second directive of the same name is ignored, and with several policies
//! only what every one of them allows is allowed.
//!
//! Nothing here is an exploit or proof of one: a weak header matters when
//! there is something to inject.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

mod csp;
mod headers;
mod hosts;
mod message;
#[cfg(test)]
mod tests;

pub use csp::{Policy, looks_like_policy};
pub use message::{Head, META_SEARCH, meta_policies};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    fn penalty(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 5,
            Severity::Medium => 20,
            Severity::High => 35,
        }
    }
}

/// What a finding is about; reports group by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    Csp,
    Transport,
    Framing,
    ContentType,
    Referrer,
    Permissions,
    Isolation,
    Cors,
    Cookies,
    Other,
}

impl Area {
    pub const ALL: [Area; 10] = [
        Area::Csp,
        Area::Transport,
        Area::Framing,
        Area::ContentType,
        Area::Referrer,
        Area::Permissions,
        Area::Isolation,
        Area::Cors,
        Area::Cookies,
        Area::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Area::Csp => "Content-Security-Policy",
            Area::Transport => "HTTPS (HSTS)",
            Area::Framing => "Framing",
            Area::ContentType => "Content type",
            Area::Referrer => "Referrer",
            Area::Permissions => "Browser features",
            Area::Isolation => "Isolation",
            Area::Cors => "Cross-origin reads (CORS)",
            Area::Cookies => "Cookies",
            Area::Other => "Other headers",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable within one response: the kind of problem, and the host or
    /// directive it is about.
    pub id: String,
    pub area: Area,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// What shows it. Never a cookie's value.
    pub evidence: String,
    pub param: Option<String>,
    /// Whether the passive check reports it: the built-in checks do not.
    pub report: bool,
}

/// One response to audit.
#[derive(Default)]
pub struct Input<'a> {
    /// Empty when unknown; then the page is taken for an HTTPS one.
    pub url: &'a str,
    pub request_head: &'a str,
    pub response_head: &'a str,
    /// The body's start, for policies in `<meta>` elements.
    pub body: &'a str,
}

pub struct Report {
    /// Whether the response is a page. Other responses have no use for a
    /// policy, so they are not marked down for lacking one.
    pub page: bool,
    /// The policies in force, header ones first.
    pub enforced: Vec<Policy>,
    pub report_only: Vec<Policy>,
    /// Worst first within each area.
    pub findings: Vec<Finding>,
    /// 0 to 100.
    pub score: u32,
    /// Header lines to start from, without the ones already fine.
    pub suggested: Vec<(String, String)>,
}

impl Report {
    pub fn grade(&self) -> &'static str {
        match self.score {
            95.. => "A+",
            85.. => "A",
            70.. => "B",
            55.. => "C",
            40.. => "D",
            _ => "F",
        }
    }

    pub fn area(&self, area: Area) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(move |f| f.area == area)
    }

    /// The findings for the passive check.
    pub fn to_report(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.report)
    }

    /// The nonces the policies in force give to scripts.
    pub fn nonces(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for n in self.enforced.iter().flat_map(Policy::script_nonces) {
            if !out.contains(&n) {
                out.push(n);
            }
        }
        out
    }

    /// One line on what the policy does about injected scripts.
    pub fn csp_verdict(&self) -> &'static str {
        let worst = self.area(Area::Csp).map(|f| f.severity).max();
        match (self.enforced.is_empty(), worst) {
            (true, _) if !self.report_only.is_empty() => "report-only",
            (true, _) => "none",
            (_, Some(Severity::High)) => "ineffective",
            (_, Some(Severity::Medium)) => "weak",
            _ => "good",
        }
    }
}

/// The findings about the policies in force. What one policy forbids is
/// forbidden whatever the others allow, so an opening counts only when every
/// policy has it. A mistake in the text counts wherever it is.
fn effective(policies: &[Policy]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for f in policies.iter().flat_map(csp::mistakes) {
        if !out.iter().any(|o| o.id == f.id) {
            out.push(f);
        }
    }
    let judged: Vec<Vec<Finding>> = policies.iter().map(csp::judge).collect();
    if let Some((first, others)) = judged.split_first() {
        for f in first {
            let shared = others.iter().all(|j| j.iter().any(|o| o.id == f.id));
            if shared && !out.iter().any(|o| o.id == f.id) {
                out.push(f.clone());
            }
        }
    }
    out
}

/// Most a single area takes off, so ten poor cookies do not hide the rest.
const MAX_AREA_PENALTY: u32 = 40;

/// The best score of a page whose policy does not stop injected scripts.
const NO_XSS_DEFENCE_CAP: u32 = 69;

pub fn audit(input: &Input<'_>) -> Report {
    let head = Head::parse(input.response_head);
    let request = Head::parse(input.request_head);
    let page = head.is_page();

    let collect = |name: &str| -> Vec<Policy> {
        head.all(name)
            .flat_map(|v| csp::parse_list(v, false))
            .collect()
    };
    let mut enforced = collect("content-security-policy");
    let report_only = collect("content-security-policy-report-only");
    if page {
        for m in meta_policies(input.body) {
            enforced.extend(csp::parse_list(&m, true));
        }
    }

    // A policy on anything but a page does next to nothing.
    let mut findings = Vec::new();
    if page && enforced.is_empty() {
        findings.push(missing_policy(&report_only));
    } else if page {
        findings = effective(&enforced);
    }
    headers::check(
        &headers::Page {
            head: &head,
            request: &request,
            url: input.url,
            page,
            policies: &enforced,
        },
        &mut findings,
    );
    let current = enforced.first().or(report_only.first());
    let suggested = if page {
        headers::suggest(&head, input.url, &findings, current)
    } else {
        Vec::new()
    };
    finish(page, enforced, report_only, findings, suggested)
}

/// Audits what somebody pasted: a response head, some of its header lines,
/// or only a policy. A policy alone is graded alone.
pub fn audit_text(text: &str, url: &str) -> Result<Report, String> {
    let text = text.trim();
    let head = Head::parse(text);
    let policy = if looks_like_policy(text) {
        Some(text.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
    } else {
        head.only("content-security-policy").map(String::from)
    };
    let Some(policy) = policy else {
        if head.is_empty() {
            return Err("paste response headers or a policy".to_string());
        }
        return Ok(audit(&Input {
            url,
            response_head: text,
            ..Input::default()
        }));
    };
    let enforced = csp::parse_list(&policy, false);
    let findings = effective(&enforced);
    let suggested = if findings.iter().any(|f| f.severity > Severity::Info) {
        let line = csp::suggest(enforced.first(), "'self'");
        Vec::from([(headers::REPORT_ONLY.to_string(), line)])
    } else {
        Vec::new()
    };
    Ok(finish(true, enforced, Vec::new(), findings, suggested))
}

fn finish(
    page: bool,
    enforced: Vec<Policy>,
    report_only: Vec<Policy>,
    mut findings: Vec<Finding>,
    suggested: Vec<(String, String)>,
) -> Report {
    findings.sort_by_key(|f| core::cmp::Reverse(f.severity));
    let taken: u32 = Area::ALL
        .iter()
        .map(|a| {
            let sum: u32 = findings
                .iter()
                .filter(|f| f.area == *a)
                .map(|f| f.severity.penalty())
                .sum();
            sum.min(MAX_AREA_PENALTY)
        })
        .sum();
    let mut score = 100u32.saturating_sub(taken);
    let open = enforced.is_empty()
        || findings
            .iter()
            .any(|f| f.area == Area::Csp && f.severity == Severity::High);
    if page && open {
        score = score.min(NO_XSS_DEFENCE_CAP);
    }
    Report {
        page,
        enforced,
        report_only,
        findings,
        score,
        suggested,
    }
}

fn missing_policy(report_only: &[Policy]) -> Finding {
    let (id, title, detail) = if report_only.is_empty() {
        (
            "no-csp",
            "No Content-Security-Policy",
            "Nothing limits what an injected script may do. A policy is the second line of \
             defence against cross-site scripting.",
        )
    } else {
        (
            "report-only",
            "The policy only reports",
            "The page has Content-Security-Policy-Report-Only and no policy in force. Browsers \
             report violations and block nothing.",
        )
    };
    Finding {
        id: id.to_string(),
        area: Area::Csp,
        severity: Severity::Medium,
        title: title.to_string(),
        detail: detail.to_string(),
        evidence: String::new(),
        param: None,
        report: false,
    }
}

/// The finding for a nonce seen on two pages.
pub fn reused_nonce(nonce: &str, earlier_url: &str) -> Finding {
    Finding {
        id: "reused-nonce".to_string(),
        area: Area::Csp,
        severity: Severity::Medium,
        title: "The CSP nonce is used again".to_string(),
        detail: format!(
            "This response has the same script nonce as {earlier_url}. A nonce protects only when \
             every response gets a new random one. Whoever can read it once, from their own visit \
             or a cached page, can put it on an injected script. Common causes are a fixed value, \
             a nonce kept for the whole session, and a cache in front of the pages."
        ),
        evidence: format!("'nonce-{nonce}'"),
        param: Some("script-src".to_string()),
        report: true,
    }
}
