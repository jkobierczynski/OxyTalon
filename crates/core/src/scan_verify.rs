//! Verification inside an active scan: each finding a rule raises is
//! re-tested with its proof (`oxytalon-verify`) before it is recorded, and
//! the outcome sets its tier.
//!
//! Every verification request goes through the unit's [`ActiveProbe`], so
//! the scan's scope check, request budget, per-host cap, rate limit, cancel
//! and kill switch apply to it as to the rule's own requests; verification
//! may also use at most its share of the budget
//! ([`crate::active::verify_budget`]). The exchanges are recorded as flows of
//! component `verify`.

use std::time::Duration;

use oxytalon_active::verify::{Next, Obs, Outcome, Proof, ProofKind, Send, Verifier};
use oxytalon_active::{self as av, InsertionPoint};
use oxytalon_model::Severity;

use crate::active::{ActiveProbe, VerifyLevel};

/// A finding's verification, ready to record.
#[derive(Debug, Clone)]
pub(crate) struct Verified {
    pub outcome: Outcome,
    pub proof_json: String,
    /// The verification exchanges: buffer index and note.
    pub flows: Vec<(usize, String)>,
}

/// Whether a scan at `level` verifies `f`.
pub(crate) fn wants(level: VerifyLevel, f: &av::Finding) -> bool {
    match level {
        VerifyLevel::Off => false,
        VerifyLevel::Standard => f.alert.severity >= Severity::Medium,
        VerifyLevel::Thorough => true,
    }
}

/// Kinds that re-inject values at the insertion point.
fn needs_point(k: &ProofKind) -> bool {
    !matches!(
        k,
        ProofKind::Content { .. } | ProofKind::Disclosure | ProofKind::Generic
    )
}

/// The proof `f` is re-tested with: the rule's, or a generic one. `None`
/// when a generic proof has no evidence the response showed (a finding
/// about the request, say), since re-sending could only refute it wrongly.
pub(crate) fn proof_for(
    f: &av::Finding,
    point: Option<&InsertionPoint>,
    evidence_in_response: bool,
) -> Option<Proof> {
    let mut p = match f.proof.clone() {
        Some(p) if point.is_some() || !needs_point(&p.kind) || p.oob_seen => p,
        _ => {
            if f.evidence.trim().is_empty() || !evidence_in_response {
                return None;
            }
            let mut p = Proof::new(ProofKind::Generic);
            p.evidence = Some(f.evidence.clone());
            p
        }
    };
    if p.point.is_none() {
        p.point = f.param.clone();
    }
    if p.payload.is_none() && !f.payload.is_empty() {
        p.payload = Some(f.payload.clone());
    }
    if p.evidence.is_none() && !f.evidence.trim().is_empty() {
        p.evidence = Some(f.evidence.clone());
    }
    if p.target.is_none() {
        p.target = Some(crate::active::request_target(&f.attack_request));
    }
    if p.original.is_none() {
        p.original = point.map(|pt| pt.value.clone());
    }
    p.raw = f.proof_raw;
    p.check().ok().map(|()| p)
}

/// Re-test `f`, raised in the unit whose base request is `base` (at `point`
/// for a param rule). `None` when it is not verified at this level or has
/// nothing to re-test with.
pub(crate) async fn verify(
    probe: &ActiveProbe,
    level: VerifyLevel,
    base: &[u8],
    point: Option<&InsertionPoint>,
    f: &av::Finding,
    evidence_in_response: bool,
    seed: u64,
) -> Option<Verified> {
    // A callback that already arrived for the payload's own id costs no
    // request to confirm, so it is recorded even with verification off.
    let seen_oob = f
        .proof
        .as_ref()
        .is_some_and(|p| p.oob_seen && matches!(p.kind, ProofKind::Oob { .. }));
    if (!seen_oob && !wants(level, f)) || f.attack_request.is_empty() {
        return None;
    }
    let proof = proof_for(f, point, evidence_in_response)?;
    // A callback that already arrived for the payload's own id is the
    // proof: no re-send inside the scan, at any level.
    let level = if proof.oob_seen && matches!(proof.kind, ProofKind::Oob { .. }) {
        VerifyLevel::Standard
    } else {
        level
    };
    let opts = oxytalon_active::verify::Options {
        level,
        seed,
        ..Default::default()
    };
    let mut v = Verifier::new(&proof, &opts).ok()?;
    let shared = &probe.shared;
    let mut flows = Vec::new();
    while let Next::Send(p) = v.step() {
        if shared
            .verify_sent
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            >= shared.verify_budget
        {
            v.abort("the scan's verification budget ran out");
            continue;
        }
        if p.oob {
            v.abort("out-of-band re-tests are not run inside a scan");
            continue;
        }
        let req = match &p.send {
            Send::Inject { value } => match point {
                Some(pt) => av::points::inject(base, pt, value, !f.proof_raw),
                None => {
                    v.abort("the finding has no insertion point to re-inject");
                    continue;
                }
            },
            Send::Original => base.to_vec(),
            Send::Resend => f.attack_request.clone(),
            Send::Sibling { name } => sibling_request(&f.attack_request, name),
        };
        let timeout = p.timeout_ms.map(Duration::from_millis);
        match probe.send_with(&req, timeout).await {
            Ok(resp) => {
                let s = av::rule::seen(&resp);
                let obs = Obs {
                    status: s.status,
                    head: s.head.as_bytes(),
                    body: &resp.body,
                    elapsed_ms: s.elapsed_ms,
                    ..Obs::default()
                };
                v.record(p.id, &obs);
                if let Some(i) = resp.flow_id {
                    flows.push((i as usize, p.note.clone()));
                }
            }
            Err(av::ProbeError::OutOfScope(m)) => v.abort(&format!("refused: {m}")),
            Err(av::ProbeError::Failed(m)) => {
                let timed_out = m.contains("[timeout]");
                let obs = Obs {
                    error: (!timed_out).then_some(m.as_str()),
                    timed_out,
                    ..Obs::default()
                };
                v.record(p.id, &obs);
            }
        }
    }
    let outcome = v.outcome()?.clone();
    Some(Verified {
        outcome,
        proof_json: serde_json::to_string(&proof).ok()?,
        flows,
    })
}

/// The request with the last segment of its path replaced by `name` (a
/// trailing `/` kept, the query dropped): a random sibling of the target.
/// HTTP/1.x start lines and rendered HTTP/2 heads (`:path:`).
pub(crate) fn sibling_request(raw: &[u8], name: &str) -> Vec<u8> {
    let swap = |target: &str| -> String {
        // Absolute form: keep the scheme and authority.
        let (prefix, rest) = match target.find("://") {
            Some(i) => {
                let after = i + 3;
                let slash = target[after..]
                    .find('/')
                    .map(|j| after + j)
                    .unwrap_or(target.len());
                (&target[..slash], &target[slash..])
            }
            None => ("", target),
        };
        let path = rest.split(['?', '#']).next().unwrap_or("");
        let dir = path.ends_with('/') && path.len() > 1;
        let trimmed = path.trim_end_matches('/');
        let parent = match trimmed.rfind('/') {
            Some(i) => &trimmed[..=i],
            None => "/",
        };
        format!("{prefix}{parent}{name}{}", if dir { "/" } else { "" })
    };
    let text = String::from_utf8_lossy(raw);
    let head_end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(raw.len());
    if raw.first() == Some(&b':') {
        // HTTP/2 rendered head: rewrite the `:path:` line.
        let mut out = Vec::with_capacity(raw.len() + name.len());
        let mut done = false;
        for line in raw.split_inclusive(|&b| b == b'\n') {
            if !done && line.starts_with(b":path: ") {
                let value = String::from_utf8_lossy(&line[7..]);
                let ending = if value.ends_with("\r\n") {
                    "\r\n"
                } else {
                    "\n"
                };
                out.extend_from_slice(b":path: ");
                out.extend_from_slice(swap(value.trim_end()).as_bytes());
                out.extend_from_slice(ending.as_bytes());
                done = true;
            } else {
                out.extend_from_slice(line);
            }
        }
        return out;
    }
    let line = &text[..head_end.min(text.len())];
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return raw.to_vec();
    };
    let version = parts.next();
    let mut out = format!("{method} {}", swap(target)).into_bytes();
    if let Some(v) = version {
        out.push(b' ');
        out.extend_from_slice(v.as_bytes());
    }
    out.extend_from_slice(&raw[head_end..]);
    out
}

/// What a scan already knows about a finding, recorded as a verification
/// (trigger `scan`) without sending anything: the smuggler's rounds, Param
/// Miner's canaries and confirmation rounds, an access scan's expectation,
/// a saved authorization policy. The outcome sets the tier as any
/// verification does; a failure is logged, never fatal to the scan.
#[allow(clippy::too_many_arguments)]
pub(crate) fn note_verification(
    engine: &crate::Engine,
    finding_id: i64,
    actor: &oxytalon_model::Origin,
    job_id: Option<i64>,
    verifier: &str,
    outcome: oxytalon_store::VerifyOutcome,
    flows: &[i64],
    note: &str,
) {
    let r = engine
        .store()
        .record_verification(&oxytalon_store::NewVerification {
            finding_id,
            actor,
            job_id,
            trigger: oxytalon_store::VerifyTrigger::Scan,
            verifier,
            outcome,
            tier: None,
            flows,
            note: Some(note),
        });
    if let Err(e) = r {
        tracing::warn!(finding_id, error = %e.message, "verification not recorded");
    }
}

/// A seed for one finding's verification: fresh per scan and finding.
pub(crate) fn seed(job_id: i64, unit: usize, finding: usize) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    now ^ (job_id as u64).rotate_left(40) ^ ((unit as u64) << 16) ^ finding as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siblings_replace_the_last_segment() {
        let r = sibling_request(b"GET /a/.env?x=1 HTTP/1.1\r\nHost: h\r\n\r\n", "oxvq.env");
        assert_eq!(r, b"GET /a/oxvq.env HTTP/1.1\r\nHost: h\r\n\r\n");
        let r = sibling_request(b"GET /files/ HTTP/1.1\r\n\r\n", "oxvq");
        assert_eq!(r, b"GET /oxvq/ HTTP/1.1\r\n\r\n");
        let r = sibling_request(b"GET / HTTP/1.1\r\n\r\n", "oxvq");
        assert_eq!(r, b"GET /oxvq HTTP/1.1\r\n\r\n");
        let r = sibling_request(b"GET http://h:8080/x/y HTTP/1.1\r\n\r\n", "z");
        assert_eq!(r, b"GET http://h:8080/x/z HTTP/1.1\r\n\r\n");
        let r = sibling_request(
            b":method: GET\r\n:path: /actuator/health\r\n:authority: h\r\n\r\n",
            "oxvq",
        );
        assert_eq!(
            r,
            b":method: GET\r\n:path: /actuator/oxvq\r\n:authority: h\r\n\r\n".to_vec()
        );
    }
}
