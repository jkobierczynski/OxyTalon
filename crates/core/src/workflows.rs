//! Workflows in the engine: stored definitions (checked before saving) and
//! runs on demand, against a flow or a target URL.
//!
//! A run's sends go through the scope-checked connector like replay: each
//! is recorded as a flow (component `workflow`, test = the workflow's
//! name), an out-of-scope send ends the run with nothing sent, and an
//! agent's run is one approval whose cost is the workflow's `max_sends`.
//! Findings a run raises are stored with source `workflow` and check id
//! `workflow/<name>/<check>`. Every run is audited (`workflow.run`).

use std::collections::BTreeMap;
use std::sync::Arc;

use oxytalon_model::{Dedup, Error, Evidence, Issue, Location, Origin};
use oxytalon_replay::SendOptions;
use oxytalon_store::{FindingFlow, FlowSource, StoredWorkflow};
use oxytalon_workflow::{Host, HostError, Report, RunInput, RunStatus, SendRequest, Sent, Workflow};
use serde::{Deserialize, Serialize};

use crate::Engine;
use crate::replay::{ReplaySource, SessionTarget, target_of};

/// The flows' component and the findings' source.
pub const COMPONENT: &str = "workflow";

/// What to run, and on what.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowRunSpec {
    /// A saved workflow's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    /// Or a definition to run without saving it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<serde_json::Value>,
    /// The input flow: its request, response and target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<i64>,
    /// The target (`https://host[:port]`) when there is no flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    /// A value for the `payload` variable (text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// The definition that runs, fixed when an agent's run is held for
    /// approval: the approved run is the one the person saw.
    #[serde(skip)]
    pub resolved: Option<Box<Workflow>>,
}

/// A finding a run stored.
#[derive(Debug, Clone, Serialize)]
pub struct RunFinding {
    pub check_id: String,
    pub finding_id: i64,
    pub new: bool,
    pub flow_id: i64,
}

/// The result of a run.
#[derive(Debug, Clone, Serialize)]
pub struct WorkflowRun {
    pub workflow: String,
    pub sends_workflow: bool,
    pub report: Report,
    /// Findings stored (de-duplicated like every other source).
    pub findings: Vec<RunFinding>,
    /// Findings that could not be stored, and why (no flow to attach to).
    pub skipped_findings: Vec<String>,
}

impl Engine {
    /// Saved workflows, by name.
    pub fn workflows(&self) -> Result<Vec<StoredWorkflow>, Error> {
        self.store().workflows()
    }

    pub fn workflow(&self, name: &str) -> Result<StoredWorkflow, Error> {
        self.store().workflow(name)
    }

    /// Check and save a definition (create or replace by name).
    pub fn save_workflow(&self, actor: &Origin, def: &Workflow) -> Result<StoredWorkflow, Error> {
        def.compile()?;
        let value = serde_json::to_value(def).map_err(|e| Error::internal(e.to_string()))?;
        self.store().save_workflow(actor, &def.name, &value)
    }

    pub fn delete_workflow(&self, actor: &Origin, name: &str) -> Result<StoredWorkflow, Error> {
        self.store().delete_workflow(actor, name)
    }

    /// The definition a spec runs: the snapshot, the inline one or the
    /// saved one.
    pub fn resolve_workflow(&self, spec: &WorkflowRunSpec) -> Result<Workflow, Error> {
        if let Some(w) = &spec.resolved {
            return Ok((**w).clone());
        }
        match (&spec.workflow, &spec.definition) {
            (Some(name), None) => {
                let stored = self.workflow(name)?;
                let text = serde_json::to_vec(&stored.definition)
                    .map_err(|e| Error::internal(e.to_string()))?;
                Workflow::from_json(&text)
            }
            (None, Some(def)) => {
                let text = serde_json::to_vec(def).map_err(|e| Error::internal(e.to_string()))?;
                Workflow::from_json(&text)
            }
            _ => Err(Error::invalid(
                "give a saved workflow's name or a definition, not both",
            )),
        }
    }

    /// Run a workflow now. Agents call this through `perform` when the
    /// workflow sends; a workflow that never sends only reads and raises
    /// findings, so it runs directly (still audited).
    pub async fn run_workflow(
        self: &Arc<Self>,
        actor: &Origin,
        spec: WorkflowRunSpec,
    ) -> Result<WorkflowRun, Error> {
        if matches!(actor, Origin::Agent(_)) && self.agents_stopped() {
            return Err(Error::permission_denied("agents are stopped (kill switch)"));
        }
        let def = self.resolve_workflow(&spec)?;
        let compiled = def.compile()?;
        if def.sends() && matches!(actor, Origin::Agent(_)) && spec.resolved.is_none() {
            // A sending run by an agent must come through `perform`, which
            // fixes the definition and counts the budget.
            return Err(Error::permission_denied(
                "an agent's sending workflow run must go through the approval path",
            ));
        }

        let mut input = RunInput {
            params: spec.params.clone(),
            payload: spec.payload.clone().map(String::into_bytes),
            ..RunInput::default()
        };
        let mut input_target: Option<(String, SessionTarget)> = None;
        if let Some(id) = spec.flow {
            let (target, request, _, _) = self.replay_source(ReplaySource::Flow(id))?;
            let url = url_of(&target);
            input.request = Some(request);
            input.response = self.decoded_response(id)?;
            input.flow_id = Some(id);
            input.target = Some(url.clone());
            input_target = Some((url, target));
        } else if let Some(url) = &spec.url {
            let (target, _, _, _) = self.replay_source(ReplaySource::Raw {
                url: url.clone(),
                request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                sni: None,
                http_version: None,
            })?;
            let u = url_of(&target);
            input.target = Some(u.clone());
            input_target = Some((u, target));
        }

        let mut host = EngineHost {
            engine: self.clone(),
            actor: actor.clone(),
            workflow: def.name.clone(),
            input_target,
        };
        let report = oxytalon_workflow::run(&compiled, input, &mut host).await;

        let (findings, skipped) = self.store_run_findings(actor, &def.name, &report);
        let status = match &report.status {
            RunStatus::Completed => "ok",
            RunStatus::Stopped { .. } => "stopped",
            RunStatus::Failed { .. } => "failed",
            RunStatus::OutOfScope { .. } => "out_of_scope",
        };
        let _ = self.store().append_audit(
            actor,
            "workflow.run",
            &serde_json::json!({
                "workflow": def.name,
                "saved": spec.workflow.is_some(),
                "flow": spec.flow,
                "url": spec.url,
                "params": spec.params,
                "sends": report.sends.iter().map(|s| s.flow_id).collect::<Vec<_>>(),
                "findings": findings.iter().map(|f| f.finding_id).collect::<Vec<_>>(),
                "status": report.status,
            }),
            status,
        );
        Ok(WorkflowRun {
            workflow: def.name.clone(),
            sends_workflow: def.sends(),
            report,
            findings,
            skipped_findings: skipped,
        })
    }

    /// A flow's response with its body decoded, as head + body.
    fn decoded_response(&self, id: i64) -> Result<Option<Vec<u8>>, Error> {
        let reader = self.reader();
        let flow = reader.flow(id)?;
        let Some(resp) = &flow.response else {
            return Ok(None);
        };
        let body = reader.body(resp.body_hash.as_deref())?;
        let d = oxytalon_http::decode_message(
            &resp.head,
            &body,
            resp.body_truncated,
            &self.decode_limits(),
        );
        Ok(Some([resp.head.clone(), d.body].concat()))
    }

    fn store_run_findings(
        &self,
        actor: &Origin,
        workflow: &str,
        report: &Report,
    ) -> (Vec<RunFinding>, Vec<String>) {
        let mut stored = Vec::new();
        let mut skipped = Vec::new();
        for f in &report.findings {
            let check_id = format!("{COMPONENT}/{workflow}/{}", f.check);
            let Some(flow_id) = f.flow_id else {
                skipped.push(format!(
                    "{check_id} ({}): no flow to attach it to; run the workflow on a flow or send first",
                    f.step
                ));
                continue;
            };
            let flow = match self.reader().flow(flow_id) {
                Ok(flow) => flow,
                Err(e) => {
                    skipped.push(format!("{check_id}: flow {flow_id}: {}", e.message));
                    continue;
                }
            };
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
            let ff = FindingFlow {
                id: flow_id,
                scheme: flow.scheme,
                host: &flow.host,
                port: flow.port,
                path: &flow.path,
                started_ms: flow.started_ms,
            };
            match self
                .store()
                .record_workflow_issues(&ff, std::slice::from_ref(&issue), actor)
            {
                Ok(r) => {
                    for rec in r {
                        stored.push(RunFinding {
                            check_id: check_id.clone(),
                            finding_id: rec.finding_id,
                            new: rec.new,
                            flow_id,
                        });
                    }
                }
                Err(e) => skipped.push(format!("{check_id}: {}", e.message)),
            }
        }
        (stored, skipped)
    }
}

/// `https://host:port` of a target (always with the port, so a rendered
/// `{{target}}` compares equal).
fn url_of(t: &SessionTarget) -> String {
    let host = if t.host.contains(':') {
        format!("[{}]", t.host)
    } else {
        t.host.clone()
    };
    format!("{}://{host}:{}", t.scheme.as_str(), t.port)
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

/// The engine as a workflow's way out.
struct EngineHost {
    engine: Arc<Engine>,
    actor: Origin,
    workflow: String,
    /// The input target, by URL: a send to that URL keeps its SNI and
    /// HTTP version.
    input_target: Option<(String, SessionTarget)>,
}

impl Host for EngineHost {
    fn send(
        &mut self,
        req: SendRequest,
    ) -> impl std::future::Future<Output = Result<Sent, HostError>> + Send {
        async move {
            if matches!(self.actor, Origin::Agent(_)) && self.engine.agents_stopped() {
                return Err(HostError::Stopped("agents are stopped (kill switch)".into()));
            }
            let target = match &self.input_target {
                Some((url, t)) if *url == req.target => t.clone(),
                _ => {
                    let (t, _, _, _) = self
                        .engine
                        .replay_source(ReplaySource::Raw {
                            url: req.target.clone(),
                            request: req.raw.clone(),
                            sni: None,
                            http_version: None,
                        })
                        .map_err(|e| HostError::Failed(e.message))?;
                    t
                }
            };
            if req.raw.is_empty() {
                return Err(HostError::Failed("the request is empty".into()));
            }
            let mut opts = SendOptions::new(self.actor.clone());
            opts.update_content_length = req.update_content_length;
            let sent =
                oxytalon_replay::send(self.engine.connector(), &target_of(&target), &req.raw, &opts)
                    .await
                    .map_err(|e| HostError::Failed(e.message))?;
            if let Some(r) = &sent.refusal {
                return Err(HostError::OutOfScope(r.message.clone()));
            }
            let source = FlowSource::new(COMPONENT).test(Some(&format!("{} {}", self.workflow, req.step)));
            let flow_id = self.engine.store_flow_as(&sent.flow, source).ok();
            let response = match &sent.flow.response {
                Some(r) => {
                    let d = oxytalon_http::decode_message(
                        &r.head,
                        &r.body,
                        r.body_truncated,
                        &self.engine.decode_limits(),
                    );
                    [r.head.clone(), d.body].concat()
                }
                None => Vec::new(),
            };
            Ok(Sent {
                response,
                flow_id,
                error: sent.flow.error.clone(),
            })
        }
    }

    fn stopped(&self) -> bool {
        matches!(self.actor, Origin::Agent(_)) && self.engine.agents_stopped()
    }
}

#[cfg(test)]
mod tests {
    use super::url_of;
    use crate::replay::SessionTarget;
    use oxytalon_model::{HttpVersion, Scheme};

    #[test]
    fn urls_carry_the_port() {
        let t = |host: &str| SessionTarget {
            scheme: Scheme::Https,
            host: host.into(),
            port: 8443,
            sni: None,
            http_version: HttpVersion::Http11,
        };
        assert_eq!(url_of(&t("a.test")), "https://a.test:8443");
        assert_eq!(url_of(&t("::1")), "https://[::1]:8443");
    }
}
