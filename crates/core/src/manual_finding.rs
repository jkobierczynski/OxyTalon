//! Recording a finding by hand: what a tester saw in a request and its
//! response, written down so that it stands in Findings and in the report
//! beside what the scanners found ([`oxytalon_store::ManualFinding`]).
//!
//! The writer's word decides how sure it is (`confirmed` unless they say
//! otherwise). An agent's word is worth less: it needs approval under
//! `ask`, says `likely` at most, and must point at text the flow really
//! holds. Nothing is sent.

use std::ops::Range;

use oxytalon_model::{
    Confidence, Dedup, EVIDENCE_MAX, Error, Evidence, Issue, Location, Origin, Severity, Taxonomy,
    Tier,
};
use oxytalon_store::{Finding, FindingFlow, ManualEdit, ManualFinding, SOURCE_MANUAL};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Engine, EventKind};

/// Longest title, in characters.
pub const TITLE_MAX: usize = 200;
/// Longest description or remediation, in bytes.
pub const TEXT_MAX: usize = 64 << 10;
/// Longest parameter name, in characters.
const PARAM_MAX: usize = 200;
const REFERENCES_MAX: usize = 20;
const REFERENCE_MAX: usize = 2048;
/// More flows of one finding named in one call.
const FLOWS_MAX: usize = 100;

/// A finding to record by hand.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecordFinding {
    /// The flow that shows it.
    pub flow: i64,
    pub title: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    pub description: String,
    pub remediation: String,
    pub cwe: Option<u32>,
    pub references: Vec<String>,
    /// The parameter, header or cookie it is in.
    pub param: Option<String>,
    /// Text of the flow that shows it.
    pub evidence: Option<String>,
    /// Which part that text is in; found by itself when left out.
    pub evidence_in: Option<Location>,
    /// More flows that show it.
    pub flows: Vec<i64>,
    /// How to reproduce it, one step each.
    pub steps: Vec<String>,
    /// `confirmed` (what a person's finding is unless they say otherwise),
    /// `likely` (an agent's, and the most it can say) or `tentative`.
    pub tier: Option<String>,
}

/// A change of a finding recorded by hand: what is left out stays.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EditFinding {
    pub id: i64,
    pub title: Option<String>,
    pub severity: Option<String>,
    pub description: Option<String>,
    pub remediation: Option<String>,
    /// 0 takes it away.
    pub cwe: Option<u32>,
    pub references: Option<Vec<String>>,
    /// An empty text takes it away.
    pub evidence: Option<String>,
    pub evidence_in: Option<Location>,
    pub steps: Option<Vec<String>>,
    /// Flows to add.
    pub flows: Vec<i64>,
    pub tier: Option<String>,
}

/// `manual/<the title's words>`: what tells findings on one place apart.
fn check_id(title: &str) -> String {
    let mut slug = String::new();
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.truncate(60);
    let slug = slug.trim_end_matches('-');
    // A title that does not fit, or is in another script, keeps its own id.
    if title.is_ascii() && title.len() <= 60 && !slug.is_empty() {
        return format!("{SOURCE_MANUAL}/{slug}");
    }
    let hash = hex::encode(&Sha256::digest(title.as_bytes())[..4]);
    let sep = if slug.is_empty() { "" } else { "-" };
    format!("{SOURCE_MANUAL}/{slug}{sep}{hash}")
}

fn title(t: &str) -> Result<String, Error> {
    let t = t.trim();
    if t.is_empty() {
        return Err(Error::invalid("a finding needs a title"));
    }
    if t.chars().count() > TITLE_MAX || t.chars().any(char::is_control) {
        return Err(Error::invalid(format!(
            "a title is one line of at most {TITLE_MAX} characters"
        )));
    }
    Ok(t.to_string())
}

fn text(what: &str, t: &str) -> Result<String, Error> {
    if t.len() > TEXT_MAX {
        return Err(Error::invalid(format!(
            "the {what} is over {} KiB",
            TEXT_MAX >> 10
        )));
    }
    Ok(t.trim().to_string())
}

fn references(r: &[String]) -> Result<Vec<String>, Error> {
    let r: Vec<String> = r
        .iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect();
    if r.len() > REFERENCES_MAX
        || r.iter()
            .any(|r| r.len() > REFERENCE_MAX || r.chars().any(char::is_control))
    {
        return Err(Error::invalid(format!(
            "at most {REFERENCES_MAX} references of one line each"
        )));
    }
    Ok(r)
}

/// How sure the writer is.
fn tier(actor: &Origin, t: Option<&str>) -> Result<Tier, Error> {
    let agent = matches!(actor, Origin::Agent(_));
    match t.map(str::trim).filter(|t| !t.is_empty()) {
        None if agent => Ok(Tier::Likely),
        None => Ok(Tier::Confirmed),
        Some(t) => match Tier::parse(t)? {
            Tier::Confirmed if agent => Err(Error::invalid(
                "an agent records a finding as likely at most; a person or a retest confirms it",
            )),
            Tier::Refuted => Err(Error::invalid(
                "a finding is confirmed, likely or tentative; mark it as a false positive instead",
            )),
            t => Ok(t),
        },
    }
}

fn confidence(t: Tier) -> Confidence {
    match t {
        Tier::Confirmed => Confidence::High,
        Tier::Likely => Confidence::Medium,
        _ => Confidence::Low,
    }
}

fn more_flows(main: i64, flows: &[i64]) -> Result<Vec<i64>, Error> {
    let mut f: Vec<i64> = flows.iter().copied().filter(|&f| f != main).collect();
    f.sort_unstable();
    f.dedup();
    if f.len() > FLOWS_MAX {
        return Err(Error::invalid(format!("at most {FLOWS_MAX} more flows")));
    }
    Ok(f)
}

/// Checked, and ready to store.
struct Prepared {
    issue: Issue,
    flow: oxytalon_store::FlowRecord,
    flows: Vec<i64>,
    tier: Tier,
}

impl Engine {
    /// The evidence `text` makes: where in `flow` it stands, with secrets
    /// cut as in every finding.
    fn manual_evidence(
        &self,
        actor: &Origin,
        flow: &oxytalon_store::FlowRecord,
        text: Option<&str>,
        place: Option<Location>,
    ) -> Result<Evidence, Error> {
        let text = text.filter(|t| !t.trim().is_empty());
        let mut found = None;
        if let Some(t) = text {
            // As written, else as the message has it: the desktop's Pretty
            // view lays JSON out on lines of its own.
            for find in [exact as Find, spaced as Find] {
                found = self.locate(flow, t.as_bytes(), place, find)?;
                if found.is_some() {
                    break;
                }
            }
            if found.is_none() && matches!(actor, Origin::Agent(_)) {
                return Err(Error::invalid(format!(
                    "the evidence is not in flow {}: give text exactly as the message has it",
                    flow.id.0
                )));
            }
        }
        let mut excerpt = found
            .as_ref()
            .map(|f| f.text.as_str())
            .or(text)
            .map(|t| oxytalon_scan::redact::redact_secrets(t).into_owned())
            .unwrap_or_default();
        if excerpt.len() > EVIDENCE_MAX {
            excerpt.truncate(excerpt.floor_char_boundary(EVIDENCE_MAX));
        }
        let (location, range) = match found {
            Some(f) => (f.location, Some(f.range)),
            None => (place.unwrap_or(Location::ResponseBody), None),
        };
        Ok(Evidence {
            flow_id: Some(flow.id.0),
            location,
            start: range.as_ref().map(|r| r.start as u64),
            end: range.map(|r| r.end as u64),
            excerpt,
        })
    }

    /// Where `needle` first stands in a flow's messages (bodies decoded):
    /// the response before the request, bodies before heads.
    fn locate(
        &self,
        flow: &oxytalon_store::FlowRecord,
        needle: &[u8],
        place: Option<Location>,
        find: Find,
    ) -> Result<Option<Found>, Error> {
        let found = |location, hay: &[u8]| {
            find(hay, needle).map(|range| Found {
                location,
                text: String::from_utf8_lossy(&hay[range.clone()]).into_owned(),
                range,
            })
        };
        let sides = [
            (
                flow.response.as_ref(),
                Location::ResponseBody,
                Location::ResponseHead,
            ),
            (
                Some(&flow.request),
                Location::RequestBody,
                Location::RequestHead,
            ),
        ];
        for (msg, in_body, in_head) in sides {
            let Some(msg) = msg else { continue };
            let wanted = |l: Location| place.is_none_or(|p| p == l);
            if wanted(in_body) {
                let body = self.reader().body(msg.body_hash.as_deref())?;
                let decoded = oxytalon_http::decode_message(
                    &msg.head,
                    &body,
                    msg.body_truncated,
                    &self.decode_limits(),
                );
                if let Some(f) = found(in_body, &decoded.body) {
                    return Ok(Some(f));
                }
            }
            if wanted(in_head)
                && let Some(f) = found(in_head, &msg.head)
            {
                return Ok(Some(f));
            }
        }
        if place == Some(Location::Url)
            && let Some(f) = found(Location::Url, flow.target.as_bytes())
        {
            return Ok(Some(f));
        }
        Ok(None)
    }

    fn prepare_finding(&self, actor: &Origin, r: &RecordFinding) -> Result<Prepared, Error> {
        let title = title(&r.title)?;
        if r.severity.trim().is_empty() {
            return Err(Error::invalid(
                "a finding needs a severity: info, low, medium, high or critical",
            ));
        }
        let severity = Severity::parse(r.severity.trim())?;
        let tier = tier(actor, r.tier.as_deref())?;
        let param = r
            .param
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        if param
            .as_ref()
            .is_some_and(|p| p.chars().count() > PARAM_MAX || p.chars().any(char::is_control))
        {
            return Err(Error::invalid(format!(
                "a parameter is one line of at most {PARAM_MAX} characters"
            )));
        }
        let description = text("description", &r.description)?;
        let remediation = text("remediation", &r.remediation)?;
        let references = references(&r.references)?;
        let flows = more_flows(r.flow, &r.flows)?;
        let flow = self.reader().flow(r.flow)?;
        let evidence = self.manual_evidence(actor, &flow, r.evidence.as_deref(), r.evidence_in)?;
        Ok(Prepared {
            issue: Issue {
                check_id: check_id(&title),
                title,
                severity,
                confidence: confidence(tier),
                dedup: Dedup::Path,
                param,
                description,
                remediation,
                evidence,
                taxonomy: Taxonomy {
                    cwe: r.cwe.filter(|&c| c > 0),
                    references,
                    ..Default::default()
                },
            },
            flow,
            flows,
            tier,
        })
    }

    /// Whether a finding would be accepted, for an agent's call before a
    /// person is asked. Returns the URL it is about.
    pub(crate) fn check_new_finding(
        &self,
        actor: &Origin,
        r: &RecordFinding,
    ) -> Result<String, Error> {
        let p = self.prepare_finding(actor, r)?;
        Ok(oxytalon_store::findings::url_of(
            p.flow.scheme,
            &p.flow.host,
            p.flow.port,
            &p.flow.path,
        ))
    }

    /// Record a finding by hand. Through [`Engine::perform`] for agents.
    pub(crate) fn record_finding(
        &self,
        actor: &Origin,
        r: &RecordFinding,
    ) -> Result<Finding, Error> {
        let p = self.prepare_finding(actor, r)?;
        let f = self.store().create_manual_finding(
            actor,
            &ManualFinding {
                issue: p.issue,
                flow: FindingFlow {
                    id: p.flow.id.0,
                    scheme: p.flow.scheme,
                    host: &p.flow.host,
                    port: p.flow.port,
                    path: &p.flow.path,
                    started_ms: p.flow.started_ms,
                },
                flows: &p.flows,
                steps: &r.steps,
                tier: p.tier,
            },
        )?;
        self.publish(
            actor,
            EventKind::FindingRaised {
                id: f.id,
                check_id: f.check_id.clone(),
                title: crate::cut(f.title.clone()),
                severity: f.severity.as_str().to_string(),
                host: crate::cut(f.host.clone()),
                flow_id: p.flow.id.0,
                reopened: false,
            },
        );
        Ok(f)
    }

    fn prepare_edit(&self, actor: &Origin, e: &EditFinding) -> Result<ManualEdit, Error> {
        let evidence = match &e.evidence {
            None if e.evidence_in.is_some() => {
                return Err(Error::invalid("evidence_in goes with evidence"));
            }
            None => None,
            Some(t) => {
                let f = self.finding(e.id)?.finding;
                let flow = f
                    .evidence
                    .flow_id
                    .or(f.first_flow_id)
                    .ok_or_else(|| Error::invalid(format!("finding {} has no flow", e.id)))?;
                let flow = self.reader().flow(flow)?;
                Some(self.manual_evidence(actor, &flow, Some(t), e.evidence_in)?)
            }
        };
        Ok(ManualEdit {
            title: e.title.as_deref().map(title).transpose()?,
            severity: e
                .severity
                .as_deref()
                .map(|s| Severity::parse(s.trim()))
                .transpose()?,
            description: e
                .description
                .as_deref()
                .map(|t| text("description", t))
                .transpose()?,
            remediation: e
                .remediation
                .as_deref()
                .map(|t| text("remediation", t))
                .transpose()?,
            cwe: e.cwe.map(|c| (c > 0).then_some(c)),
            references: e.references.as_deref().map(references).transpose()?,
            evidence,
            steps: e.steps.clone(),
            flows: more_flows(0, &e.flows)?,
            tier: e
                .tier
                .as_deref()
                .map(|t| tier(actor, Some(t)))
                .transpose()?,
        })
    }

    /// The finding an edit is about, when the edit would be accepted.
    pub(crate) fn check_finding_edit(
        &self,
        actor: &Origin,
        e: &EditFinding,
    ) -> Result<Finding, Error> {
        let f = self.finding(e.id)?.finding;
        if f.source != SOURCE_MANUAL {
            return Err(Error::invalid(format!(
                "finding {} was raised by a scan ({}); only findings written by hand can be edited",
                f.id, f.source
            )));
        }
        self.prepare_edit(actor, e)?;
        Ok(f)
    }

    /// Change a finding recorded by hand. Through [`Engine::perform`] for
    /// agents.
    pub(crate) fn edit_finding(&self, actor: &Origin, e: &EditFinding) -> Result<Finding, Error> {
        let edit = self.prepare_edit(actor, e)?;
        let f = self.store().edit_manual_finding(actor, e.id, &edit)?;
        self.publish(
            actor,
            EventKind::FindingChanged {
                id: f.id,
                status: f.status.as_str().to_string(),
            },
        );
        Ok(f)
    }
}

/// Where evidence stands in a flow, and the text there.
struct Found {
    location: Location,
    range: Range<usize>,
    text: String,
}

type Find = fn(&[u8], &[u8]) -> Option<Range<usize>>;

fn exact(hay: &[u8], needle: &[u8]) -> Option<Range<usize>> {
    memfind(hay, needle).map(|at| at..at + needle.len())
}

/// `needle` in `hay` whatever the white space in either.
fn spaced(hay: &[u8], needle: &[u8]) -> Option<Range<usize>> {
    let needle: Vec<u8> = needle
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if needle.is_empty() {
        return None;
    }
    let (at, dense): (Vec<usize>, Vec<u8>) = hay
        .iter()
        .enumerate()
        .filter(|(_, b)| !b.is_ascii_whitespace())
        .map(|(i, b)| (i, *b))
        .unzip();
    let from = memfind(&dense, &needle)?;
    Some(at[from]..at[from + needle.len() - 1] + 1)
}

fn memfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles_make_ids() {
        assert_eq!(check_id("IDOR in /orders"), "manual/idor-in-orders");
        assert_eq!(check_id("  !! x  "), "manual/x");
        // Two long titles that start alike, and other scripts, stay apart.
        let long = "a ".repeat(60);
        assert_ne!(check_id(&format!("{long}1")), check_id(&format!("{long}2")));
        assert_ne!(check_id("Ошибка"), check_id("Утечка"));
        assert!(check_id("Ошибка").starts_with("manual/"));
    }

    #[test]
    fn evidence_is_found_whatever_its_layout() {
        let hay = br#"{"id":7,"owner":"bob","total":1}"#;
        let shown = b"\"owner\": \"bob\",\n  \"total\": 1";
        assert_eq!(exact(hay, shown), None);
        let r = spaced(hay, shown).unwrap();
        assert_eq!(&hay[r], br#""owner":"bob","total":1"#);
        assert_eq!(spaced(hay, b"\"owner\": \"eve\""), None);
        assert_eq!(spaced(hay, b" \n"), None);
    }

    #[test]
    fn an_agent_never_confirms() {
        let agent = Origin::Agent("a".into());
        let me = Origin::User("me".into());
        assert_eq!(tier(&me, None).unwrap(), Tier::Confirmed);
        assert_eq!(tier(&agent, None).unwrap(), Tier::Likely);
        assert!(tier(&agent, Some("confirmed")).is_err());
        assert!(tier(&me, Some("refuted")).is_err());
    }
}
