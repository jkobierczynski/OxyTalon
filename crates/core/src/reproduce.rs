//! How to reproduce a finding by hand: the request that showed it (with a
//! curl command), what the response must show, the control, and the last
//! verification. `oxytalon findings proof` and the reports' "How to
//! reproduce" read it; nothing is sent.

use std::collections::BTreeMap;

use base64::Engine as _;
use oxytalon_active::verify::Proof;
use oxytalon_http::{DecodeLimits, curl, decode_message};
use oxytalon_model::Error;
use oxytalon_scan::redact::redact_secrets;
use oxytalon_scan::report::{
    MAX_CURL_REQUEST, MAX_REPRO_REQUEST, ReproAttachment, ReproRequest, ReproVerification,
    Reproduction,
};
use oxytalon_store::{Attachment, Finding, FlowReader, Store, Verification};
use serde::Deserialize;

use crate::Engine;
use crate::hide::{Hidden, Hider};

/// A `GetFindingProof` request (JSON).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingProofReq {
    pub finding_id: i64,
    /// Show credentials as they are instead of hiding them.
    #[serde(default)]
    pub include_credentials: bool,
}

/// A `ListFindingAttachments` request (JSON).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingAttachmentsReq {
    pub finding_id: i64,
}

/// A `GetFindingAttachment` request (JSON).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingAttachmentReq {
    pub id: i64,
    /// Give a text with its credentials instead of hiding them.
    #[serde(default)]
    pub include_credentials: bool,
}

impl Engine {
    /// A finding's attachments, without their bytes. A read.
    pub fn finding_attachments_json(
        &self,
        req: &FindingAttachmentsReq,
    ) -> Result<serde_json::Value, Error> {
        let store = self.store();
        store.finding(req.finding_id)?;
        let list = store.finding_attachments(req.finding_id)?;
        Ok(serde_json::json!({ "finding_id": req.finding_id, "attachments": list }))
    }

    /// One attachment with its bytes (base64), credentials hidden unless
    /// they are asked for. In a picture none can be found: `note` says so.
    /// A read.
    pub fn finding_attachment_json(
        &self,
        req: &FindingAttachmentReq,
    ) -> Result<serde_json::Value, Error> {
        let (a, mut bytes) = self.store().finding_attachment(req.id)?;
        let mut notes = Vec::new();
        if !req.include_credentials {
            if std::str::from_utf8(&bytes).is_ok() {
                let h = self.hider();
                bytes = h.bytes(&bytes);
                notes = h.said().notes;
            } else {
                notes.push(format!(
                    "this is {}: credentials it shows cannot be hidden, so look at it before you share it",
                    a.media_type
                ));
            }
        }
        Ok(serde_json::json!({
            "attachment": a,
            "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            "notes": notes,
        }))
    }

    /// How to reproduce finding `id`. A read: nothing is sent or stored.
    pub fn reproduction(&self, id: i64, credentials: bool) -> Result<Reproduction, Error> {
        Ok(self.reproduce(id, credentials)?.0)
    }

    fn reproduce(
        &self,
        id: i64,
        credentials: bool,
    ) -> Result<(Reproduction, Option<Hidden>), Error> {
        let hider = (!credentials).then(|| self.hider());
        let (finding, proof, last, extra) = {
            let store = self.store();
            let detail = store.finding(id)?;
            let proof = store.finding_proof(id)?;
            let extra = evidence_of(&store, id, false)?;
            (
                detail.finding,
                proof,
                detail.verifications.into_iter().next(),
                extra,
            )
        };
        let reader = self.reader();
        let mut r = reproduction_of(
            &reader,
            &finding,
            proof.as_deref(),
            last.as_ref(),
            hider.as_ref(),
        );
        (r.steps, r.attachments) = extra;
        if let Some(h) = &hider {
            h.value_of(&mut r)?;
        }
        Ok((r, hider.map(|h| h.said())))
    }

    /// [`Engine::reproduction`] as JSON, for the API.
    pub fn finding_proof_json(&self, req: &FindingProofReq) -> Result<serde_json::Value, Error> {
        let (r, hidden) = self.reproduce(req.finding_id, req.include_credentials)?;
        let mut v = serde_json::to_value(r).map_err(|e| Error::internal(e.to_string()))?;
        if let Some(h) = hidden {
            v["hidden"] = serde_json::json!(h);
        }
        Ok(v)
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
                let extra = evidence_of(&store, f.id, true)?;
                stored.push((proof, last, extra));
            }
        }
        let hider = self.hider();
        let reader = self.reader();
        Ok(findings
            .iter()
            .zip(stored)
            .map(|(f, (proof, last, extra))| {
                let mut r =
                    reproduction_of(&reader, f, proof.as_deref(), last.as_ref(), Some(&hider));
                (r.steps, r.attachments) = extra;
                (f.id, r)
            })
            .collect())
    }
}

/// Largest image a report shows inline.
const MAX_INLINE_IMAGE: u64 = 4 * 1024 * 1024;

/// A finding's manual steps and attachments; `inline` reads screenshots
/// for the HTML report.
fn evidence_of(
    store: &Store,
    id: i64,
    inline: bool,
) -> Result<(Vec<String>, Vec<ReproAttachment>), Error> {
    let steps = store.finding_steps(id)?;
    let mut out = Vec::new();
    for a in store.finding_attachments(id)? {
        let data_uri = (inline && a.media_type == "image/png" && a.size as u64 <= MAX_INLINE_IMAGE)
            .then(|| store.finding_attachment(a.id).ok())
            .flatten()
            .map(|(_, bytes)| {
                format!(
                    "data:image/png;base64,{}",
                    base64::engine::general_purpose::STANDARD.encode(bytes)
                )
            });
        out.push(repro_attachment(a, data_uri));
    }
    Ok((steps, out))
}

fn repro_attachment(a: Attachment, data_uri: Option<String>) -> ReproAttachment {
    ReproAttachment {
        id: a.id,
        kind: a.kind,
        media_type: a.media_type,
        size: a.size.max(0) as u64,
        caption: a.caption,
        flow_id: a.flow_id,
        data_uri,
    }
}

fn reproduction_of(
    reader: &FlowReader,
    f: &Finding,
    proof_json: Option<&str>,
    last: Option<&Verification>,
    hide: Option<&Hider>,
) -> Reproduction {
    let proof = proof_json.and_then(|j| serde_json::from_str::<Proof>(j).ok());
    let request = f
        .evidence
        .flow_id
        .or(f.last_flow_id)
        .or(f.first_flow_id)
        .and_then(|id| request_of(reader, id, hide));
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
            steps: Vec::new(),
            attachments: Vec::new(),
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
            steps: Vec::new(),
            attachments: Vec::new(),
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
fn request_of(reader: &FlowReader, id: i64, hide: Option<&Hider>) -> Option<ReproRequest> {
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
    let (mut head, mut target) = (head, flow.target.clone());
    if let Some(h) = hide {
        (head, body) = (h.bytes(&head), h.bytes(&body));
        h.string(&mut target);
    }
    let http_version = flow.http_version.as_str();
    let r = curl::Request {
        scheme: flow.scheme.as_str(),
        host: &flow.host,
        port: u32::from(flow.port),
        http_version,
        method: &flow.method,
        target: &target,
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
        redacted: hide.is_some(),
    })
}
