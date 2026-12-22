//! What a workflow's `finding` step records besides the finding itself
//! (WP5 of the workflow plan): the mode (create, update or upsert), more
//! flows, manual reproduction steps, a proof to verify it again, the
//! workflow's own verification (verifier `workflow:<name>`) and a screenshot
//! of a response page, drawn offline by a headless browser and stored as an
//! attachment.

use std::time::Duration;

use oxytalon_active::verify::Proof;
use oxytalon_http::{DecodeLimits, decode_message};
use oxytalon_model::{Dedup, Evidence, Issue, Location, Origin};
use oxytalon_store::{FindingFlow, NewAttachment, NewVerification, VerifyOutcome, VerifyTrigger};
use oxytalon_workflow::{FindingMode, RaisedFinding};

use crate::workflows::{COMPONENT, RunFinding};
use crate::{Engine, EventKind};

/// The width a screenshot is drawn at, in CSS pixels.
const SHOT_WIDTH: u32 = 1280;
/// The height a screenshot is drawn down to.
const SHOT_HEIGHT: u32 = 2400;
/// How long the browser may take for one screenshot.
const SHOT_TIMEOUT: Duration = Duration::from_secs(30);

/// A finding step recorded: what the run reports and the step's `into`.
pub(crate) struct Recorded {
    pub run: RunFinding,
    pub json: serde_json::Value,
}

impl Engine {
    /// Record one finding a workflow raised, with its evidence. `screenshot`
    /// is the drawn page of `f.screenshot_flow` (or why there is none).
    /// Every check runs before anything is stored, so a refused step stores
    /// nothing.
    pub(crate) fn record_workflow_finding(
        &self,
        actor: &Origin,
        workflow: &str,
        f: &RaisedFinding,
        screenshot: Option<Result<Vec<u8>, String>>,
    ) -> Result<Recorded, String> {
        let check_id = format!("{COMPONENT}/{workflow}/{}", f.check);
        let Some(flow_id) = f.flow_id else {
            return Err(format!(
                "{check_id} ({}): no flow to attach it to; run the workflow on a flow or send first",
                f.step
            ));
        };
        let flow = self
            .reader()
            .flow(flow_id)
            .map_err(|e| format!("{check_id}: flow {flow_id}: {}", e.message))?;
        let excerpt = f
            .evidence
            .as_deref()
            .map(|e| {
                let mut e = oxytalon_scan::redact::redact_secrets(e).into_owned();
                cut(&mut e, oxytalon_model::EVIDENCE_MAX);
                e
            })
            .unwrap_or_default();
        let issue = Issue {
            check_id: check_id.clone(),
            title: f.title.clone(),
            severity: f.severity,
            confidence: f.confidence,
            dedup: Dedup::Path,
            param: f.param.clone().filter(|p| !p.is_empty()),
            description: f.detail.clone(),
            remediation: String::new(),
            evidence: Evidence {
                flow_id: Some(flow_id),
                location: Location::ResponseBody,
                start: None,
                end: None,
                excerpt,
            },
            taxonomy: Default::default(),
        };
        // Checks first.
        let proof = match f.reproduction.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(text) => {
                let p: Proof = serde_json::from_str(text)
                    .map_err(|e| format!("{check_id}: reproduction is not a proof: {e}"))?;
                p.check()
                    .map_err(|e| format!("{check_id}: reproduction: {e}"))?;
                Some(serde_json::to_string(&p).map_err(|e| e.to_string())?)
            }
        };
        let verified = match f.verified.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(v) => Some(
                VerifyOutcome::parse(v)
                    .map_err(|e| format!("{check_id}: verified: {}", e.message))?,
            ),
        };
        let mut extra: Vec<i64> = f
            .flows
            .iter()
            .copied()
            .filter(|&id| id != flow_id)
            .collect();
        extra.sort_unstable();
        extra.dedup();
        let existing = self
            .store()
            .finding_by_key(&issue, &flow.host, &flow.path)
            .map_err(|e| format!("{check_id}: {}", e.message))?;
        match (f.mode, existing) {
            (FindingMode::Create, Some(id)) => {
                return Err(format!(
                    "{check_id}: finding #{id} already exists on {}{} (mode create); use mode upsert or update",
                    flow.host, flow.path
                ));
            }
            (FindingMode::Update, None) => {
                return Err(format!(
                    "{check_id}: no finding to update on {}{} (mode update); use mode upsert or create",
                    flow.host, flow.path
                ));
            }
            _ => {}
        }
        let ff = FindingFlow {
            id: flow_id,
            scheme: flow.scheme,
            host: &flow.host,
            port: flow.port,
            path: &flow.path,
            started_ms: flow.started_ms,
        };
        let mut notes = Vec::new();
        let rec = {
            let mut store = self.store();
            let rec = store
                .record_workflow_issues(&ff, std::slice::from_ref(&issue), actor)
                .map_err(|e| format!("{check_id}: {}", e.message))?
                .into_iter()
                .next()
                .ok_or_else(|| format!("{check_id}: not recorded"))?;
            let id = rec.finding_id;
            if !extra.is_empty() {
                store
                    .link_finding_flows(id, &extra)
                    .map_err(|e| format!("{check_id}: flows: {}", e.message))?;
            }
            if !f.steps.is_empty() {
                store
                    .set_finding_steps(id, &f.steps)
                    .map_err(|e| format!("{check_id}: steps: {}", e.message))?;
            }
            if let Some(p) = &proof {
                store
                    .set_finding_proof(id, p)
                    .map_err(|e| format!("{check_id}: reproduction: {}", e.message))?;
            }
            if let Some(outcome) = verified {
                let mut flows = vec![flow_id];
                flows.extend(&extra);
                let verifier = format!("{COMPONENT}:{workflow}");
                store
                    .record_verification(&NewVerification {
                        finding_id: id,
                        actor,
                        job_id: None,
                        trigger: VerifyTrigger::Scan,
                        verifier: &verifier,
                        outcome,
                        tier: None,
                        flows: &flows,
                        note: Some(&format!("step {}", f.step)),
                    })
                    .map_err(|e| format!("{check_id}: verified: {}", e.message))?;
            }
            rec
        };
        let id = rec.finding_id;
        let mut attachments = Vec::new();
        match (screenshot, f.screenshot_flow) {
            (Some(Ok(png)), Some(shot_flow)) => {
                let caption = format!("{} (flow {shot_flow}, step {})", f.title, f.step);
                let a = self
                    .store()
                    .add_finding_attachment(&NewAttachment {
                        finding_id: id,
                        kind: "screenshot",
                        media_type: "image/png",
                        bytes: &png,
                        caption: &caption,
                        flow_id: Some(shot_flow),
                        actor,
                    })
                    .map_err(|e| format!("{check_id}: screenshot: {}", e.message))?;
                attachments.push(a.id);
            }
            (Some(Err(why)), _) => notes.push(format!("screenshot not taken: {why}")),
            (None, Some(_)) => {
                notes.push("screenshot not taken: passive workflows take no screenshots".into())
            }
            _ => {}
        }
        if rec.new || rec.reopened {
            self.publish(
                actor,
                EventKind::FindingRaised {
                    id,
                    check_id: check_id.clone(),
                    title: crate::cut(issue.title.clone()),
                    severity: issue.severity.as_str().to_string(),
                    host: crate::cut(flow.host.clone()),
                    flow_id,
                    reopened: rec.reopened,
                },
            );
        }
        let tier = self
            .store()
            .finding(id)
            .map(|d| d.finding.tier.as_str().to_string())
            .unwrap_or_default();
        let json = serde_json::json!({
            "id": id,
            "new": rec.new,
            "check": check_id,
            "mode": f.mode.as_str(),
            "tier": tier,
            "url": format!("{}://{}:{}{}", flow.scheme.as_str(), flow.host, flow.port, flow.path),
            "flow": flow_id,
            "flows": extra,
            "attachments": attachments,
            "notes": notes,
        });
        Ok(Recorded {
            run: RunFinding {
                check_id,
                finding_id: id,
                new: rec.new,
                flow_id,
                attachments,
                notes,
            },
            json,
        })
    }

    /// Draw the response page of `flow_id` offline (nothing leaves: the page
    /// gets no network). Blocking: a headless browser runs.
    pub(crate) fn screenshot_flow(&self, flow_id: i64) -> Result<Vec<u8>, String> {
        let flow = self.reader().flow(flow_id).map_err(|e| e.message)?;
        let resp = flow
            .response
            .as_ref()
            .ok_or_else(|| format!("flow {flow_id} has no response"))?;
        let body = self
            .reader()
            .body(resp.body_hash.as_deref())
            .map_err(|e| e.message)?;
        let decoded = decode_message(
            &resp.head,
            &body,
            resp.body_truncated,
            &DecodeLimits::default(),
        );
        let content_type = header(&resp.head, "content-type");
        if !oxytalon_cdp::snapshot::renders_as_page(content_type.as_deref(), &decoded.body) {
            return Err(format!(
                "the response of flow {flow_id} is not an HTML page ({})",
                content_type.as_deref().unwrap_or("no content type")
            ));
        }
        let browser = oxytalon_cdp::find(None).map_err(|e| e.message)?;
        let base_url = if flow.target.starts_with("http://") || flow.target.starts_with("https://")
        {
            flow.target.clone()
        } else {
            format!(
                "{}://{}:{}{}",
                flow.scheme.as_str(),
                flow.host,
                flow.port,
                flow.target
            )
        };
        let charset = content_type
            .as_deref()
            .and_then(charset)
            .map(str::to_string);
        let xhtml = content_type
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().starts_with("application/xhtml+xml"));
        let page = oxytalon_cdp::snapshot::Page {
            body: &decoded.body,
            base_url: Some(&base_url),
            charset: charset.as_deref(),
            xhtml,
        };
        let opts = oxytalon_cdp::snapshot::Options {
            browser: browser.path,
            width: SHOT_WIDTH,
            height: SHOT_HEIGHT,
            scale: 1.0,
            scripts: false,
            network: oxytalon_cdp::snapshot::Network::Offline,
            timeout: SHOT_TIMEOUT,
        };
        oxytalon_cdp::snapshot::render(&page, &opts).map_err(|e| e.message)
    }
}

/// Take the screenshot a finding step asks for, off the async threads.
pub(crate) async fn screenshot_for(
    engine: &std::sync::Arc<Engine>,
    f: &RaisedFinding,
) -> Option<Result<Vec<u8>, String>> {
    let flow = f.screenshot_flow?;
    let engine = engine.clone();
    Some(
        tokio::task::spawn_blocking(move || engine.screenshot_flow(flow))
            .await
            .unwrap_or_else(|e| Err(format!("the screenshot task failed: {e}"))),
    )
}

/// A header's value from an HTTP/1.x or a rendered HTTP/2 head.
fn header(head: &[u8], name: &str) -> Option<String> {
    head.split(|&b| b == b'\n').skip(1).find_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().skip(1).position(|&b| b == b':')? + 1;
        line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(name.as_bytes())
            .then(|| String::from_utf8_lossy(line[colon + 1..].trim_ascii()).into_owned())
    })
}

/// The `charset` parameter of a `Content-Type` value.
fn charset(content_type: &str) -> Option<&str> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| v.trim().trim_matches('"'))
    })
}

fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_and_charsets_are_read() {
        let h1 = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=ISO-8859-1\r\n\r\n";
        assert_eq!(
            header(h1, "content-type").as_deref(),
            Some("text/html; charset=ISO-8859-1")
        );
        let h2 = b":status: 200\r\ncontent-type: application/xhtml+xml\r\n\r\n";
        assert_eq!(
            header(h2, "Content-Type").as_deref(),
            Some("application/xhtml+xml")
        );
        assert_eq!(charset("text/html; charset=\"utf-8\""), Some("utf-8"));
        assert_eq!(charset("text/html"), None);
    }
}
