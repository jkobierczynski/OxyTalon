//! How to reproduce a finding by hand: the request that showed it (with a
//! curl command), what the response must show, the control, and the last
//! verification. `oxytalon findings proof` and the reports' "How to
//! reproduce" read it; nothing is sent.

use std::collections::BTreeMap;

use oxytalon_active::verify::Proof;
use oxytalon_http::{DecodeLimits, curl, decode_message};
use oxytalon_model::Error;
use oxytalon_scan::redact::{redact_request_head, redact_secrets};
use oxytalon_scan::report::{
    MAX_CURL_REQUEST, MAX_REPRO_REQUEST, ReproRequest, ReproVerification, Reproduction,
};
use oxytalon_store::{Finding, FlowReader, Verification};
use serde::Deserialize;

use crate::Engine;

/// A `GetFindingProof` request (JSON).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingProofReq {
    pub finding_id: i64,
    /// Hide credentials (cookies, Authorization, recognised secrets).
    #[serde(default)]
    pub redact: bool,
}

impl Engine {
    /// How to reproduce finding `id`. A read: nothing is sent or stored.
    pub fn reproduction(&self, id: i64, redact: bool) -> Result<Reproduction, Error> {
        let (finding, proof, last) = {
            let store = self.store();
            let detail = store.finding(id)?;
            let proof = store.finding_proof(id)?;
            (
                detail.finding,
                proof,
                detail.verifications.into_iter().next(),
            )
        };
        let reader = self.reader();
        Ok(reproduction_of(
            &reader,
            &finding,
            proof.as_deref(),
            last.as_ref(),
            redact,
        ))
    }

    /// [`Engine::reproduction`] as JSON, for the API.
    pub fn finding_proof_json(&self, req: &FindingProofReq) -> Result<serde_json::Value, Error> {
        let r = self.reproduction(req.finding_id, req.redact)?;
        serde_json::to_value(r).map_err(|e| Error::internal(e.to_string()))
    }

    /// Reproductions of `findings` for a report (credentials redacted).
    pub(crate) fn reproductions(
        &self,
        findings: &[Finding],
    ) -> Result<BTreeMap<i64, Reproduction>, Error> {
        let mut stored = Vec::with_capacity(findings.len());
        {
            let store = self.store();
            for f in findings {
                let proof = store.finding_proof(f.id)?;
                let last = store.verifications(f.id, 1)?.into_iter().next();
                stored.push((proof, last));
            }
        }
        let reader = self.reader();
        Ok(findings
            .iter()
            .zip(stored)
            .map(|(f, (proof, last))| {
                (
                    f.id,
                    reproduction_of(&reader, f, proof.as_deref(), last.as_ref(), true),
                )
            })
            .collect())
    }
}

fn reproduction_of(
    reader: &FlowReader,
    f: &Finding,
    proof_json: Option<&str>,
    last: Option<&Verification>,
    redact: bool,
) -> Reproduction {
    let proof = proof_json.and_then(|j| serde_json::from_str::<Proof>(j).ok());
    let request = f
        .evidence
        .flow_id
        .or(f.last_flow_id)
        .or(f.first_flow_id)
        .and_then(|id| request_of(reader, id, redact));
    let last_verification = last.map(|v| ReproVerification {
        ts_ms: v.ts_ms,
        trigger: v.trigger.as_str().to_string(),
        verifier: v.verifier.clone(),
        outcome: v.outcome.as_str().to_string(),
        flows: v.flows.clone(),
        note: v.note.clone(),
    });
    match proof {
        Some(p) => Reproduction {
            finding_id: f.id,
            kind: p.kind.name().to_string(),
            point: p.point.clone().or_else(|| f.param.clone()),
            payload: p.payload.clone().or_else(|| f.payload.clone()),
            request,
            look_for: p.look_for(),
            control: p.control(),
            last_verification,
            proof: serde_json::to_value(&p).ok(),
        },
        None => Reproduction {
            finding_id: f.id,
            kind: "evidence".into(),
            point: f.param.clone(),
            payload: f.payload.clone(),
            request,
            look_for: evidence_look_for(f),
            control: None,
            last_verification,
            proof: None,
        },
    }
}

/// `Send the request: the response body shows `...`.`
fn evidence_look_for(f: &Finding) -> String {
    let ex = redact_secrets(&f.evidence.excerpt);
    let ex = oxytalon_model::clip(ex.trim(), 300);
    if ex.is_empty() {
        return format!("Send the request and look for: {}", f.title);
    }
    let place = f.evidence.location.as_str().replace('_', " ");
    format!("Send the request: the {place} shows `{ex}`.")
}

/// The stored request of flow `id`, as text and curl.
fn request_of(reader: &FlowReader, id: i64, redact: bool) -> Option<ReproRequest> {
    let flow = reader.flow(id).ok()?;
    let mut body = reader.body(flow.request.body_hash.as_deref()).ok()?;
    let head = flow.request.head.clone();
    let mut dechunked = false;
    if !body.is_empty() {
        let d = decode_message(
            &head,
            &body,
            flow.request.body_truncated,
            &DecodeLimits::default(),
        );
        if d.undone == ["chunked"] && d.remaining.is_empty() && d.complete {
            body = d.body;
            dechunked = true;
        }
    }
    let (head, body) = if redact {
        (
            redact_request_head(&String::from_utf8_lossy(&head)).into_bytes(),
            redact_secrets(&String::from_utf8_lossy(&body))
                .into_owned()
                .into_bytes(),
        )
    } else {
        (head, body)
    };
    let http_version = flow.http_version.as_str();
    let r = curl::Request {
        scheme: flow.scheme.as_str(),
        host: &flow.host,
        port: u32::from(flow.port),
        http_version,
        method: &flow.method,
        target: &flow.target,
        head: &head,
        body: &body,
        dechunked,
    };
    let curl = (head.len() + body.len() <= MAX_CURL_REQUEST).then(|| curl::command(&r));
    let mut raw = String::from_utf8_lossy(&head).into_owned();
    raw.push_str(&String::from_utf8_lossy(&body));
    let truncated = raw.len() > MAX_REPRO_REQUEST;
    if truncated {
        let mut end = MAX_REPRO_REQUEST;
        while !raw.is_char_boundary(end) {
            end -= 1;
        }
        raw.truncate(end);
    }
    Some(ReproRequest {
        flow_id: id,
        method: flow.method.clone(),
        url: r.url(),
        http_version: http_version.to_string(),
        raw,
        truncated,
        curl,
        redacted: redact,
    })
}
