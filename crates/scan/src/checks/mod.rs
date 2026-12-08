//! Built-in passive checks. Each has a stable id, documentation and tests
//! with positive and negative cases next to it.
//!
//! Most are ports of ZAP rules ([`crate::zap`]); the modules here hold
//! OxyTalon's own checks, and in [`extra`] what they add to a port that
//! covers the same ground.

use oxytalon_model::{Confidence, Dedup, Issue, Severity};

use crate::{Check, CheckInfo, CheckSource, Exchange};

mod cache;
mod content;
mod disclosure;
pub(crate) mod extra;
mod forms;
mod headers;
mod secrets;
mod url;

pub(crate) type RunFn = fn(&CheckInfo, &Exchange<'_>, &mut Vec<Issue>);

/// A check written as a Rust function.
struct Builtin {
    info: CheckInfo,
    run: RunFn,
}

impl Check for Builtin {
    fn info(&self) -> &CheckInfo {
        &self.info
    }
    fn run(&self, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
        (self.run)(&self.info, ex, out)
    }
}

/// The static description of a built-in check.
pub(crate) struct Def {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub dedup: Dedup,
    pub description: &'static str,
    pub remediation: &'static str,
    pub docs: &'static str,
    pub run: RunFn,
}

fn info(d: &Def) -> CheckInfo {
    CheckInfo {
        id: d.id.into(),
        name: d.name.into(),
        severity: d.severity,
        confidence: d.confidence,
        dedup: d.dedup,
        description: d.description.into(),
        remediation: d.remediation.into(),
        docs: d.docs.into(),
        source: CheckSource::Builtin,
        zap_ids: Vec::new(),
        taxonomy: Default::default(),
    }
}

fn build(d: &Def) -> Box<dyn Check> {
    Box::new(Builtin {
        info: info(d),
        run: d.run,
    })
}

/// Every built-in check, in a stable order: the ZAP ports, then
/// OxyTalon's own.
pub fn builtin() -> Vec<Box<dyn Check>> {
    let mut all = crate::zap::ports();
    all.extend(
        [
            headers::DEFS,
            disclosure::DEFS,
            secrets::DEFS,
            cache::DEFS,
            forms::DEFS,
            content::DEFS,
        ]
        .iter()
        .flat_map(|defs| defs.iter())
        .map(build),
    );
    all
}

/// Directive `name` of a `;`- or `,`-separated header value, lower-cased
/// name match, value as written (quotes removed).
pub(crate) fn directive<'a>(value: &'a str, name: &str) -> Option<&'a str> {
    value.split([';', ',']).find_map(|part| {
        let part = part.trim();
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().trim_matches('"'))
    })
}
