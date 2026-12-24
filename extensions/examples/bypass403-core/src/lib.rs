//! Access-control checking for OxyTalon, pure and `no_std`.
//!
//! Given a request that a server answers with 401 or 403, [`run`] re-sends
//! it with small, well-known variations of the request-line path, of a few
//! request headers, and of the method, and reports which variation made the
//! server answer differently. It is an everyday way to check whether a path
//! is actually protected or only hidden behind a front-end rule that is easy
//! to sidestep (broken access control, CWE-285).
//!
//! It never touches the network itself: every request goes out through the
//! function the caller passes in, which in OxyTalon is the scope-checked
//! sender, so nothing leaves for a host the engagement does not cover, and
//! every request is recorded in History.
//!
//! The variations are the published, non-destructive ones: they change only
//! the path spelling (a trailing slash, an encoded character, a path
//! parameter), add a header a reverse proxy might trust (`X-Forwarded-For`,
//! `X-Original-URL`), or swap the method for a read-only one. Methods that
//! could change data on the target are only tried when the caller opts in.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

mod catalogue;
mod request;

pub use catalogue::{Category, Variation, variations};
pub use request::{Request, from_capture, is_safe_method};

/// Fewest requests a run can do anything with (a baseline and one trial).
pub const MIN_REQUESTS: u32 = 2;
/// Trials in a row that get no answer before the run stops.
const MAX_FAILURES: u32 = 3;

/// A response, its body decoded.
pub struct Response {
    pub status: u16,
    /// The length of the decoded body, for the report.
    pub body_len: usize,
    /// The flow OxyTalon recorded, so the result can link to it.
    pub flow_id: i64,
}

/// Sends one raw request and returns the answer.
pub type Send<'a> = dyn FnMut(&[u8]) -> Result<Response, String> + 'a;

pub struct Options {
    /// Also try methods that may change data on the target (POST, PUT, …).
    pub include_unsafe: bool,
    /// The address put in the spoofed forwarding headers.
    pub ip: String,
    /// Most requests the run may send, baseline included.
    pub max_requests: u32,
}

/// How a trial's answer compares to the original request's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The original was 4xx and the trial got a 2xx: the control was
    /// sidestepped.
    Opened,
    /// The original was 4xx and the trial got a 3xx redirect.
    Redirect,
    /// The status changed, but not into a success or redirect.
    StatusChanged,
    /// Same status as the original.
    Same,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Opened => "opened",
            Verdict::Redirect => "redirect",
            Verdict::StatusChanged => "status changed",
            Verdict::Same => "no change",
        }
    }

    /// Whether this is worth the tester's attention.
    pub fn is_interesting(self) -> bool {
        !matches!(self, Verdict::Same)
    }
}

/// Compare a trial status to the original request's status.
pub fn judge(baseline: u16, trial: u16) -> Verdict {
    let forbidden = (400..500).contains(&baseline);
    match trial {
        200..=299 if forbidden => Verdict::Opened,
        300..=399 if forbidden => Verdict::Redirect,
        s if s == baseline => Verdict::Same,
        _ => Verdict::StatusChanged,
    }
}

/// One trial's outcome.
#[derive(Debug, Clone)]
pub struct Trial {
    pub id: String,
    pub category: Category,
    pub label: String,
    /// What the variation did, for the report.
    pub detail: String,
    pub method: String,
    pub target: String,
    /// The header a header variation added, as `Name: value`; empty for the
    /// path and method variations.
    pub header: String,
    /// `None` when the request got no answer.
    pub status: Option<u16>,
    pub body_len: usize,
    pub verdict: Verdict,
    pub flow_id: i64,
    /// Why there was no answer, when there was none.
    pub error: String,
}

#[derive(Debug)]
pub struct Report {
    pub base_url: String,
    pub baseline_status: u16,
    pub baseline_len: usize,
    pub trials: Vec<Trial>,
    /// Trials whose verdict is [`Verdict::Opened`].
    pub opened: usize,
    /// Trials with any interesting verdict.
    pub interesting: usize,
    pub requests_sent: u32,
    /// Why the run ended before every variation was tried.
    pub stopped: Option<String>,
    pub notes: Vec<String>,
}

/// Re-send `req` with each variation and report what changed. The `base_url`
/// is the scheme, authority and path the sender routes and scope-checks on;
/// the variations change only the raw request bytes.
///
/// An error means no baseline could be established (the original request got
/// no answer), so nothing could be compared.
pub fn run(req: &Request, opts: &Options, send: &mut Send) -> Result<Report, String> {
    if opts.max_requests < MIN_REQUESTS {
        return Err(format!("at least {MIN_REQUESTS} requests are needed"));
    }
    if !req.is_safe() && !opts.include_unsafe {
        return Err(format!(
            "the original request is a {} request, which may change data on the target each time \
             it is re-sent; allow that first (allow_unsafe)",
            req.method()
        ));
    }

    // Baseline: the request exactly as given.
    let base_raw = req.render(req.method(), req.target(), &[]);
    let base = send(&base_raw).map_err(|e| format!("the original request got no answer: {e}"))?;
    let baseline_status = base.status;
    let baseline_len = base.body_len;

    let mut notes: Vec<String> = req.notes().to_vec();
    if !(400..500).contains(&baseline_status) {
        notes.push(format!(
            "The original request was answered with {baseline_status}, not a 401 or 403. A \
             variation that reaches 2xx is only flagged when the original was 4xx."
        ));
    }

    let all = variations(req, opts);
    let mut trials: Vec<Trial> = Vec::new();
    let mut sent: u32 = 1;
    let mut failures: u32 = 0;
    let mut stopped = None;

    for v in all {
        if sent >= opts.max_requests {
            stopped = Some(format!(
                "the request limit of {} was reached; raise it to try the rest",
                opts.max_requests
            ));
            break;
        }
        let raw = req.render(&v.method, &v.target, &v.headers);
        sent += 1;
        let mut trial = Trial {
            id: v.id.clone(),
            category: v.category,
            label: v.label.clone(),
            detail: v.detail.clone(),
            method: v.method.clone(),
            target: v.target.clone(),
            header: v
                .headers
                .first()
                .map(|(n, val)| format!("{n}: {val}"))
                .unwrap_or_default(),
            status: None,
            body_len: 0,
            verdict: Verdict::Same,
            flow_id: 0,
            error: String::new(),
        };
        match send(&raw) {
            Ok(r) => {
                failures = 0;
                if r.status == 429 && baseline_status != 429 {
                    stopped = Some(
                        "the target is limiting the rate (status 429); run it again later"
                            .to_string(),
                    );
                    break;
                }
                trial.status = Some(r.status);
                trial.body_len = r.body_len;
                trial.flow_id = r.flow_id;
                trial.verdict = judge(baseline_status, r.status);
                trials.push(trial);
            }
            Err(e) => {
                failures += 1;
                trial.error = e.clone();
                trials.push(trial);
                if failures >= MAX_FAILURES {
                    stopped = Some(format!(
                        "{MAX_FAILURES} requests in a row got no answer: {e}"
                    ));
                    break;
                }
            }
        }
    }

    let opened = trials
        .iter()
        .filter(|t| t.verdict == Verdict::Opened && t.status.is_some())
        .count();
    let interesting = trials
        .iter()
        .filter(|t| t.verdict.is_interesting() && t.status.is_some())
        .count();

    Ok(Report {
        base_url: req.base_url().unwrap_or_default(),
        baseline_status,
        baseline_len,
        trials,
        opened,
        interesting,
        requests_sent: sent,
        stopped,
        notes,
    })
}

/// A helper the catalogue uses: percent-encode one byte as `%XX`.
pub(crate) fn pct(byte: u8) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(3);
    s.push('%');
    s.push(HEX[(byte >> 4) as usize] as char);
    s.push(HEX[(byte & 0xf) as usize] as char);
    s
}

/// Join a path with the original query/fragment again.
pub(crate) fn with_query(path: &str, query: &str) -> String {
    let mut s = String::with_capacity(path.len() + query.len());
    s.push_str(path);
    s.push_str(query);
    s
}

#[cfg(test)]
mod tests;
