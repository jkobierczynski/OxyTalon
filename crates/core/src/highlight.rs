//! The Highlighter & Extractor in the engine (module `highlighter`).
//!
//! The project's rules (setting `highlight.rules`; the default set of
//! `oxytalon_highlight::defaults` until someone changes them) run on the
//! passive worker for every scanned flow, before the passive checks. What
//! they find is stored with the flow: the strongest colour
//! (`flows.auto_highlight`, kept apart from the person's own highlight),
//! the ids of the rules that matched and the distinct values (see
//! `oxytalon_store::highlight`). Rules with `finding` also raise an
//! informational finding (source `highlight`, check `highlight/<id>`).
//!
//! Nothing here sends a request. Rule changes are audited
//! (`highlight.rules.set`); agents change them through
//! `Action::HighlightRulesSet` (class Change).

use std::sync::Arc;

use oxytalon_highlight::{Compiled, Exchange, Matched, Rule};
use oxytalon_model::{
    Confidence, Dedup, Error, Evidence, Issue, Location as FindingLocation, Origin, Severity,
    Taxonomy,
};
use oxytalon_store::{ExtractQuery, ExtractValue, FindingFlow, FlowReader, NewExtract, Query};
use serde::Serialize;

use crate::{Engine, EventKind};

pub(crate) const SETTING: &str = "highlight.rules";
/// Module id.
pub const MODULE: &str = "highlighter";
/// Body bytes matched per side (as the passive checks see).
const BODY_MAX: usize = 1 << 20;

/// The rules as running: compiled, with each enabled rule's parsed `when`
/// and whether it raises findings.
#[derive(Default)]
pub(crate) struct LiveRules {
    compiled: Compiled,
    when: Vec<Option<Query>>,
    rules: Vec<Rule>,
}

impl LiveRules {
    fn new(rules: &[Rule]) -> Result<Self, Error> {
        let compiled = oxytalon_highlight::compile(rules)?;
        let mut when = Vec::new();
        let mut enabled = Vec::new();
        for r in rules.iter().filter(|r| r.enabled) {
            when.push(
                r.when
                    .as_deref()
                    .map(|w| {
                        Query::parse(w).map_err(|e| {
                            Error::invalid(format!("rule {:?}: bad `when` filter: {e}", r.id))
                        })
                    })
                    .transpose()?,
            );
            enabled.push(r.clone());
        }
        Ok(Self {
            compiled,
            when,
            rules: enabled,
        })
    }
}

/// The rules and whether they are the default set.
#[derive(Debug, Clone, Serialize)]
pub struct HighlightRules {
    pub rules: Vec<Rule>,
    /// The project has not changed them: these are the defaults.
    pub defaults: bool,
}

/// What a rule test found in one flow.
#[derive(Debug, Clone, Serialize)]
pub struct HighlightTest {
    pub flow_id: i64,
    #[serde(flatten)]
    pub matched: Matched,
}

impl Engine {
    /// The project's rules (the defaults until changed).
    pub fn highlight_rules(&self) -> Result<HighlightRules, Error> {
        Ok(match self.store().setting(SETTING)? {
            Some(v) => HighlightRules {
                rules: serde_json::from_value(v).map_err(|e| {
                    Error::internal(format!("stored highlight rules are corrupt: {e}"))
                })?,
                defaults: false,
            },
            None => HighlightRules {
                rules: oxytalon_highlight::defaults(),
                defaults: true,
            },
        })
    }

    pub(crate) fn load_highlight_rules(&self) -> Result<(), Error> {
        let rules = self.highlight_rules()?.rules;
        let live = LiveRules::new(&rules).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "highlight rules not loaded");
            LiveRules::default()
        });
        *self.highlight.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(live);
        Ok(())
    }

    /// Replace the rules (checked and compiled first). Older flows keep
    /// what the previous rules found until they are scanned again
    /// (`RescanPassive` with `restart`). Agents come through `perform`.
    pub fn set_highlight_rules(
        &self,
        actor: &Origin,
        mut rules: Vec<Rule>,
    ) -> Result<HighlightRules, Error> {
        self.require_module(MODULE)?;
        oxytalon_highlight::check(&mut rules)?;
        let live = LiveRules::new(&rules)?;
        let value = serde_json::to_value(&rules).map_err(|e| Error::internal(e.to_string()))?;
        let summary: Vec<_> = rules
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "enabled": r.enabled,
                    "color": r.color,
                    "finding": r.finding,
                    "regex_sha256": crate::jobs::sha256_hex(r.regex.as_bytes()),
                })
            })
            .collect();
        self.store().set_setting(
            actor,
            SETTING,
            &value,
            "highlight.rules.set",
            &serde_json::json!({ "rules": summary }),
        )?;
        *self.highlight.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(live);
        self.publish(actor, EventKind::HighlightRulesChanged);
        Ok(HighlightRules {
            rules,
            defaults: false,
        })
    }

    fn live_highlight(&self) -> Arc<LiveRules> {
        self.highlight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Run the rules on a scanned flow (decoded bodies) and store what they
    /// found. Returns the issues to raise as findings. Errors are logged:
    /// highlighting must never stop a scan.
    pub(crate) fn highlight_flow(
        &self,
        reader: &FlowReader,
        flow: &FindingFlow<'_>,
        ex: &Exchange<'_>,
    ) -> Vec<Issue> {
        let live = self.live_highlight();
        let ex = Exchange {
            request_head: ex.request_head,
            request_body: cap(ex.request_body),
            response_head: ex.response_head,
            response_body: cap(ex.response_body),
        };
        let m = live.compiled.run(&ex, |i| match &live.when[i] {
            None => true,
            Some(q) => reader.matches(q, flow.id).unwrap_or(false),
        });
        let values: Vec<NewExtract<'_>> = m
            .hits
            .iter()
            .map(|h| NewExtract {
                rule: &h.rule,
                part: h.part,
                value: &h.value,
            })
            .collect();
        if let Err(e) = self
            .store()
            .record_extracts(flow.id, m.color, &m.rules, &values)
        {
            tracing::warn!(flow = flow.id, error = %e, "storing highlight results failed");
        }
        live.rules
            .iter()
            .filter(|r| r.finding && m.rules.contains(&r.id))
            .map(|r| {
                let hits: Vec<_> = m.hits.iter().filter(|h| h.rule == r.id).collect();
                issue(r, flow.id, &hits)
            })
            .collect()
    }

    /// Run `rules` (not saved) on stored flow `flow_id`: what they would
    /// find. A read: nothing is stored or audited.
    pub fn test_highlight_rules(
        &self,
        rules: &[Rule],
        flow_id: i64,
    ) -> Result<HighlightTest, Error> {
        let live = LiveRules::new(rules)?;
        let reader = self.reader();
        let flow = reader.flow(flow_id)?;
        let limits = self.decode_limits();
        let req_body = reader.body(flow.request.body_hash.as_deref())?;
        let req = oxytalon_http::decode_message(
            &flow.request.head,
            &req_body,
            flow.request.body_truncated,
            &limits,
        );
        let (resp_head, resp_body) =
            match flow.original_response.as_ref().or(flow.response.as_ref()) {
                Some(r) => {
                    let body = reader.body(r.body_hash.as_deref())?;
                    let d =
                        oxytalon_http::decode_message(&r.head, &body, r.body_truncated, &limits);
                    (r.head.clone(), d.body)
                }
                None => (Vec::new(), Vec::new()),
            };
        let ex = Exchange {
            request_head: &flow.request.head,
            request_body: cap(&req.body),
            response_head: &resp_head,
            response_body: cap(&resp_body),
        };
        let matched = live.compiled.run(&ex, |i| match &live.when[i] {
            None => true,
            Some(q) => reader.matches(q, flow_id).unwrap_or(false),
        });
        Ok(HighlightTest { flow_id, matched })
    }

    /// Distinct values the rules found.
    pub fn extracts(&self, q: &ExtractQuery<'_>) -> Result<Vec<ExtractValue>, Error> {
        self.reader().extracts(q)
    }
}

fn cap(b: &[u8]) -> &[u8] {
    &b[..b.len().min(BODY_MAX)]
}

/// The informational finding a rule with `finding` raises on a flow.
fn issue(r: &Rule, flow_id: i64, hits: &[&oxytalon_highlight::Hit]) -> Issue {
    let location = match hits.first().map(|h| h.part) {
        Some("request.head") => FindingLocation::RequestHead,
        Some("request.body") => FindingLocation::RequestBody,
        Some("response.head") => FindingLocation::ResponseHead,
        _ => FindingLocation::ResponseBody,
    };
    let shown: Vec<String> = hits
        .iter()
        .take(5)
        .map(|h| oxytalon_scan::redact::redact_secrets(&h.value).into_owned())
        .collect();
    let group = if r.group.is_empty() {
        String::new()
    } else {
        format!(" ({})", r.group)
    };
    Issue {
        check_id: format!("highlight/{}", r.id),
        title: r.label().to_string(),
        severity: Severity::Info,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        param: None,
        description: format!(
            "Highlighter rule `{}`{group} matched {} value(s) in this exchange.",
            r.id,
            hits.len()
        ),
        remediation: "Review the values the rule found (Highlighter view, or \
             `oxytalon extracts list --rule ID`) and whether they should be exposed."
            .into(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location,
            start: None,
            end: None,
            excerpt: shown.join("\n"),
        },
        taxonomy: Taxonomy::default(),
    }
}
