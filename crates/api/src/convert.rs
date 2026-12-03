//! Conversions between core types and the wire schema.

use oxytalon_core::jobs::{
    Attack, AutoKind, FuzzSpec, Grep, GrepKind, Job, JobLimits, JobResultRow, JobSource, Markers,
    PayloadSet, PointSpec, Processor, RaceSpec, StopOn,
};
use oxytalon_core::replay::{
    BodyDiff, DiffSide, FlowDiff, LineOp, ReplaySend, ReplaySendResult, ReplaySession, TextDiff,
};
use oxytalon_core::{
    EngagementInfo, Event, EventKind, FlowDetail, FlowPage, FlowSummary, HeldItem,
    InterceptSettings, MatchKind, MatchReplaceRule, MessageDetail, Part, RuleDirection, RulePart,
    RuleSpec,
};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Error, HttpVersion, Rule, Scope, ScopeLayers};
use oxytalon_net::AddressDecision;

use crate::pb;

pub fn scope_to_pb(s: &Scope) -> pb::Scope {
    let rule = |r: &Rule| pb::Rule {
        host: r.host.as_ref().map(|h| h.to_string()),
        cidr: r.cidr.map(|c| c.to_string()),
        ports: r.ports.iter().map(|p| p.to_string()).collect(),
        path: r.path.clone(),
    };
    pb::Scope {
        allow: s.allow.iter().map(rule).collect(),
        deny: s.deny.iter().map(rule).collect(),
    }
}

pub fn scope_from_pb(s: pb::Scope) -> Result<Scope, Error> {
    let rule = |r: pb::Rule| -> Result<Rule, Error> {
        Ok(Rule {
            host: r.host.map(|h| h.parse()).transpose()?,
            cidr: r
                .cidr
                .map(|c| {
                    c.parse()
                        .map_err(|_| Error::invalid(format!("invalid cidr {c:?}")))
                })
                .transpose()?,
            ports: r
                .ports
                .iter()
                .map(|p| p.parse())
                .collect::<Result<_, _>>()?,
            path: r.path,
        })
    };
    let scope = Scope {
        allow: s.allow.into_iter().map(rule).collect::<Result<_, _>>()?,
        deny: s.deny.into_iter().map(rule).collect::<Result<_, _>>()?,
    };
    scope.validate()?;
    Ok(scope)
}

pub fn scopes_to_pb(l: &ScopeLayers) -> pb::Scopes {
    let (system_state, system, system_error) = match &l.system {
        SystemScope::Absent => ("absent", None, String::new()),
        SystemScope::Present(s) => ("present", Some(scope_to_pb(s)), String::new()),
        SystemScope::Unreadable(e) => ("unreadable", None, e.clone()),
    };
    pb::Scopes {
        system_state: system_state.into(),
        system,
        system_error,
        engagement: l.engagement.as_ref().map(scope_to_pb),
        working: l.working.as_ref().map(scope_to_pb),
    }
}

pub fn engagement_to_pb(e: &EngagementInfo) -> pb::Engagement {
    pb::Engagement {
        id: e.id,
        name: e.name.clone(),
        created_ms: e.created_ms,
        created_by: e.created_by.clone(),
    }
}

pub fn address_to_pb(a: &AddressDecision) -> pb::AddressDecision {
    pb::AddressDecision {
        ip: a.ip.to_string(),
        allowed: a.decision.allowed,
        layer: a.decision.layer.map(|l| l.to_string()).unwrap_or_default(),
        reason: a.decision.reason.clone(),
    }
}

pub fn event_to_pb(e: Event) -> pb::Event {
    use pb::event::Kind;
    let kind = match e.kind {
        EventKind::EngagementOpened { id, name } => {
            Kind::EngagementOpened(pb::EngagementOpened { id, name })
        }
        EventKind::WorkingScopeChanged => Kind::WorkingScopeChanged(pb::WorkingScopeChanged {}),
        EventKind::SystemScopeChanged { state } => {
            Kind::SystemScopeChanged(pb::SystemScopeChanged { state })
        }
        EventKind::ProxyStarted { listen } => Kind::ProxyStarted(pb::ProxyStarted { listen }),
        EventKind::ProxyStopped => Kind::ProxyStopped(pb::ProxyStopped {}),
        EventKind::ShuttingDown => Kind::ShuttingDown(pb::ShuttingDown {}),
        EventKind::InterceptHeld {
            id,
            direction,
            method,
            host,
            port,
            target,
            http_version,
        } => Kind::InterceptHeld(pb::InterceptHeld {
            id,
            direction,
            method,
            host,
            port: port.into(),
            target,
            http_version,
        }),
        EventKind::InterceptReleased { id, action } => {
            Kind::InterceptReleased(pb::InterceptReleased { id, action })
        }
        EventKind::InterceptChanged {
            enabled,
            filter,
            responses,
        } => Kind::InterceptChanged(pb::InterceptChanged {
            enabled,
            filter,
            responses,
        }),
        EventKind::MatchReplaceChanged => Kind::MatchReplaceChanged(pb::MatchReplaceChanged {}),
        EventKind::ApprovalRequested {
            id,
            action,
            summary,
        } => Kind::ApprovalRequested(pb::ApprovalRequested {
            id,
            action,
            summary,
        }),
        EventKind::ApprovalDecided { id, state, reason } => {
            Kind::ApprovalDecided(pb::ApprovalDecided { id, state, reason })
        }
        EventKind::AgentPolicyChanged {
            mode,
            max_requests_per_hour,
            stopped,
        } => Kind::AgentPolicyChanged(pb::AgentPolicyChanged {
            mode,
            max_requests_per_hour,
            stopped,
        }),
        EventKind::FlowRecorded {
            id,
            method,
            host,
            path,
            status,
            origin,
        } => Kind::FlowRecorded(pb::FlowRecorded {
            id,
            method,
            host,
            path,
            status: status.map(u32::from),
            origin,
        }),
        EventKind::JobUpdated {
            id,
            kind,
            state,
            total,
            sent,
            refused,
            errors,
            message,
        } => Kind::JobUpdated(pb::JobUpdated {
            id,
            kind,
            state,
            total,
            sent,
            refused,
            errors,
            message,
        }),
    };
    pb::Event {
        seq: e.seq,
        ts_ms: e.ts_ms,
        actor: e.actor,
        kind: Some(kind),
    }
}

pub fn flow_page_to_pb(p: FlowPage) -> pb::QueryFlowsReply {
    pb::QueryFlowsReply {
        flows: p.flows.into_iter().map(flow_summary_to_pb).collect(),
        next_after_id: p.next_after,
    }
}

pub fn flow_summary_to_pb(f: FlowSummary) -> pb::FlowSummary {
    pb::FlowSummary {
        id: f.id,
        origin: f.origin,
        scheme: f.scheme,
        host: f.host,
        port: f.port.into(),
        method: f.method,
        path: f.path,
        target: f.target,
        status: f.status.map(u32::from),
        started_ms: f.started_ms,
        duration_ms: f.duration_ms,
        content_type: f.content_type,
        response_body_len: f.response_body_len,
        error: f.error,
        truncated: f.truncated,
        http_version: f.http_version,
    }
}

fn part_to_pb(p: Part) -> pb::Part {
    pb::Part {
        data: p.data,
        offset: p.offset,
        total_len: p.total_len,
        truncated: p.truncated,
    }
}

fn message_to_pb(m: MessageDetail) -> pb::FlowMessage {
    pb::FlowMessage {
        head: Some(part_to_pb(m.head)),
        body: Some(part_to_pb(m.body)),
        content_type: m.content_type,
        body_hash: m.body_hash,
        body_capture_truncated: m.body_capture_truncated,
        decoded_body: m.decoded_body.map(part_to_pb),
        decoding: m.decoding.map(decoding_to_pb),
    }
}

pub fn decoding_to_pb(d: oxytalon_core::DecodeInfo) -> pb::Decoding {
    pb::Decoding {
        undone: d.undone,
        remaining: d.remaining,
        complete: d.complete,
        limited: d.limited,
        notes: d.notes,
    }
}

pub fn flow_detail_to_pb(d: FlowDetail) -> pb::Flow {
    let f = d.flow;
    pb::Flow {
        id: f.id.0,
        origin: f.origin.to_string(),
        scheme: f.scheme.as_str().into(),
        host: f.host,
        port: f.port.into(),
        ip: f.ip.map(|ip| ip.to_string()),
        http_version: f.http_version.as_str().into(),
        method: f.method,
        target: f.target,
        path: f.path,
        status: f.status.map(u32::from),
        started_ms: f.started_ms,
        ttfb_ms: f.ttfb_ms,
        duration_ms: f.duration_ms,
        tls: f.tls.map(|t| pb::TlsInfo {
            sni: t.sni,
            version: t.version,
            cipher: t.cipher,
            alpn: t.alpn,
        }),
        error: f.error,
        request: Some(message_to_pb(d.request)),
        response: d.response.map(message_to_pb),
        original_request: d.original_request.map(message_to_pb),
        original_response: d.original_response.map(message_to_pb),
        hooks: f
            .hooks
            .into_iter()
            .map(|h| pb::HookEvent {
                stage: h.stage,
                action: h.action,
                direction: h.direction,
                actor: h.actor.map(|a| a.to_string()),
                detail: h.detail,
            })
            .collect(),
    }
}

pub fn intercept_settings_to_pb(s: InterceptSettings) -> pb::InterceptSettings {
    pb::InterceptSettings {
        enabled: s.enabled,
        filter: s.filter,
        responses: s.responses,
    }
}

pub fn intercept_settings_from_pb(s: pb::InterceptSettings) -> InterceptSettings {
    InterceptSettings {
        enabled: s.enabled,
        filter: s.filter,
        responses: s.responses,
    }
}

pub fn held_item_to_pb(i: HeldItem) -> pb::InterceptedItem {
    pb::InterceptedItem {
        id: i.id,
        direction: i.direction,
        scheme: i.scheme,
        host: i.host,
        port: i.port.into(),
        method: i.method,
        target: i.target,
        http_version: i.http_version,
        status: i.status.map(u32::from),
        held_ms: i.held_ms,
        raw: i.raw,
        raw_len: i.raw_len,
        decoded_raw: i.decoded_raw.unwrap_or_default(),
        decoding: i.decoding.map(decoding_to_pb),
    }
}

fn enum_text<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn enum_from<T: serde::de::DeserializeOwned>(
    what: &str,
    v: &str,
    allowed: &str,
) -> Result<T, Error> {
    serde_json::from_value(serde_json::Value::String(v.to_string()))
        .map_err(|_| Error::invalid(format!("{what} must be one of {allowed}, not {v:?}")))
}

pub fn rule_spec_to_pb(s: RuleSpec) -> pb::MatchReplaceRuleSpec {
    pb::MatchReplaceRuleSpec {
        enabled: s.enabled,
        name: s.name,
        direction: enum_text(&s.direction),
        part: enum_text(&s.part),
        header_name: s.header_name,
        regex: s.match_kind == MatchKind::Regex,
        pattern: s.pattern,
        replacement: s.replacement,
        filter: s.filter,
        update_content_length: s.update_content_length,
    }
}

pub fn rule_spec_from_pb(s: pb::MatchReplaceRuleSpec) -> Result<RuleSpec, Error> {
    Ok(RuleSpec {
        enabled: s.enabled,
        name: s.name,
        direction: enum_from::<RuleDirection>("direction", &s.direction, "request, response")?,
        part: enum_from::<RulePart>(
            "part",
            &s.part,
            "start_line, header, header_line, head, body",
        )?,
        header_name: s.header_name,
        match_kind: if s.regex {
            MatchKind::Regex
        } else {
            MatchKind::Literal
        },
        pattern: s.pattern,
        replacement: s.replacement,
        filter: s.filter,
        update_content_length: s.update_content_length,
    })
}

pub fn rule_to_pb(r: MatchReplaceRule) -> pb::MatchReplaceRule {
    pb::MatchReplaceRule {
        id: r.id,
        position: r.position,
        spec: Some(rule_spec_to_pb(r.spec)),
    }
}

pub fn rules_to_pb(rules: Vec<MatchReplaceRule>) -> pb::MatchReplaceRules {
    pb::MatchReplaceRules {
        rules: rules.into_iter().map(rule_to_pb).collect(),
    }
}

/// `HTTP/1.0`, `HTTP/1.1` or `HTTP/2` (also `1.0`, `1.1`, `2`, `h2`, any case).
pub fn http_version_from_str(s: &str) -> Result<HttpVersion, Error> {
    let v = s.trim().to_ascii_uppercase();
    match v.strip_prefix("HTTP/").unwrap_or(&v) {
        "1.0" => Ok(HttpVersion::Http10),
        "1.1" => Ok(HttpVersion::Http11),
        "2" | "2.0" | "H2" => Ok(HttpVersion::Http2),
        _ => Err(Error::invalid(format!(
            "invalid HTTP version {s:?}: use HTTP/1.1 or HTTP/2"
        ))),
    }
}

pub fn replay_session_to_pb(s: ReplaySession) -> pb::ReplaySession {
    pb::ReplaySession {
        id: s.id,
        name: s.name,
        target: Some(pb::ReplayTarget {
            scheme: s.target.scheme.as_str().into(),
            host: s.target.host,
            port: s.target.port.into(),
            sni: s.target.sni,
            http_version: s.target.http_version.as_str().into(),
        }),
        request: s.request,
        request_len: s.request_len,
        source_flow_id: s.source_flow,
        created_ms: s.created_ms,
        updated_ms: s.updated_ms,
        send_count: s.send_count,
    }
}

pub fn replay_send_to_pb(s: ReplaySend) -> pb::ReplaySend {
    pb::ReplaySend {
        flow_id: s.flow_id,
        sent_ms: s.sent_ms,
        status: s.status.map(u32::from),
        duration_ms: s.duration_ms,
        error: s.error,
    }
}

pub fn send_result_to_pb(r: ReplaySendResult) -> pb::SendReplayReply {
    pb::SendReplayReply {
        session_id: r.session_id,
        flow: Some(flow_summary_to_pb(r.flow)),
        response: r.response.map(message_to_pb),
    }
}

fn text_diff_to_pb(d: TextDiff) -> pb::TextDiff {
    pb::TextDiff {
        identical: d.identical,
        added: d.added as u64,
        removed: d.removed as u64,
        hunks: d
            .hunks
            .into_iter()
            .map(|h| pb::DiffHunk {
                a_start: h.a_start as u64,
                a_len: h.a_len as u64,
                b_start: h.b_start as u64,
                b_len: h.b_len as u64,
                lines: h
                    .lines
                    .into_iter()
                    .map(|l| pb::DiffLine {
                        op: match l.op {
                            LineOp::Keep => "keep",
                            LineOp::Add => "add",
                            LineOp::Remove => "remove",
                        }
                        .into(),
                        text: l.text,
                    })
                    .collect(),
            })
            .collect(),
        truncated: d.truncated,
    }
}

pub fn flow_diff_to_pb(d: FlowDiff) -> pb::DiffFlowsReply {
    let (kind, dechunked) = match d.diff.body {
        BodyDiff::Text { diff, dechunked } => {
            (pb::body_diff::Kind::Text(text_diff_to_pb(diff)), dechunked)
        }
        BodyDiff::Binary(b) => (
            pb::body_diff::Kind::Binary(pb::BinaryDiff {
                identical: b.identical,
                a_len: b.a_len as u64,
                b_len: b.b_len as u64,
                common_prefix: b.common_prefix as u64,
                common_suffix: b.common_suffix as u64,
            }),
            d.diff.decoding.undone.iter().any(|c| c == "chunked"),
        ),
    };
    pb::DiffFlowsReply {
        a: d.a,
        b: d.b,
        side: match d.side {
            DiffSide::Request => "request",
            DiffSide::Response => "response",
        }
        .into(),
        identical: d.diff.identical,
        head: Some(text_diff_to_pb(d.diff.head)),
        body: Some(pb::BodyDiff {
            kind: Some(kind),
            dechunked,
            undone: d.diff.decoding.undone,
            decode_notes: d.diff.decoding.notes,
            raw: d.diff.decoding.raw,
        }),
    }
}

/// Serialise raw bytes for JSON output: a string when they are UTF-8,
/// otherwise `{"base64": "..."}` (the same shape as captured messages).
pub fn serialize_bytes<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    match std::str::from_utf8(bytes) {
        Ok(text) => s.serialize_str(text),
        Err(_) => {
            let mut m = s.serialize_map(Some(1))?;
            m.serialize_entry("base64", &base64(bytes))?;
            m.end()
        }
    }
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn agent_policy_to_pb(v: oxytalon_core::agent::PolicyView) -> pb::AgentPolicy {
    let p = v.policy;
    pb::AgentPolicy {
        mode: p.mode.as_str().to_string(),
        max_requests_per_hour: p.max_requests_per_hour,
        stopped: p.stopped,
        stopped_by: p.stopped_by,
        stopped_ms: p.stopped_ms,
        stop_reason: p.stop_reason,
        usage: v
            .usage
            .into_iter()
            .map(|(agent, n)| pb::AgentUsage {
                agent,
                requests_last_hour: n,
            })
            .collect(),
    }
}

pub fn approval_to_pb(a: oxytalon_core::agent::Approval) -> pb::Approval {
    use oxytalon_core::agent::ActionClass;
    pb::Approval {
        id: a.id,
        actor: a.actor,
        action: a.action,
        class: match a.class {
            ActionClass::Send => "send",
            ActionClass::Change => "change",
            ActionClass::Halt => "halt",
        }
        .into(),
        cost: a.cost,
        summary: a.summary,
        args_json: a.args.to_string(),
        target: a.target,
        request: a.request.unwrap_or_default(),
        request_len: a.request_len,
        state: a.state.as_str().into(),
        created_ms: a.created_ms,
        decided_ms: a.decided_ms,
        decided_by: a.decided_by,
        reason: a.reason,
        outcome: a.outcome.map(|o| pb::ApprovalOutcome {
            ok: o.ok,
            code: o.code,
            message: o.message,
            flow_id: o.flow_id,
            result_json: o.result.to_string(),
        }),
    }
}

pub fn job_to_pb(j: Job) -> pb::Job {
    pb::Job {
        id: j.id,
        kind: j.kind,
        actor: j.actor,
        state: j.state,
        target: j.target,
        request: j.request,
        request_len: j.request_len,
        config_json: j.config.to_string(),
        total: j.total,
        sent: j.sent,
        refused: j.refused,
        errors: j.errors,
        created_ms: j.created_ms,
        started_ms: j.started_ms,
        finished_ms: j.finished_ms,
        message: j.message,
        summary_json: j.summary.map(|s| s.to_string()),
    }
}

fn texts(v: Vec<Option<String>>) -> Vec<pb::OptionalText> {
    v.into_iter()
        .map(|value| pb::OptionalText { value })
        .collect()
}

pub fn job_result_to_pb(r: JobResultRow) -> pb::JobResult {
    pb::JobResult {
        seq: r.seq,
        flow_id: r.flow_id,
        payloads: texts(r.payloads),
        status: r.status.map(u32::from),
        length: r.length,
        time_ms: r.time_ms,
        words: r.words,
        lines: r.lines,
        matches: texts(r.matches),
        anomalies: r.anomalies,
        error: r.error,
        refused: r.refused,
        extra_json: r.extra.map(|e| e.to_string()),
    }
}

pub fn job_source_from_pb(s: Option<pb::JobSource>) -> Result<JobSource, Error> {
    use pb::job_source::Source;
    match s.and_then(|s| s.source) {
        Some(Source::FlowId(id)) => Ok(JobSource::Flow(id)),
        Some(Source::Session(name)) => Ok(JobSource::Session(name)),
        Some(Source::Raw(raw)) => Ok(JobSource::Raw {
            url: raw.url,
            request: raw.request,
            sni: raw.sni.filter(|s| !s.is_empty()),
            http_version: raw
                .http_version
                .as_deref()
                .map(http_version_from_str)
                .transpose()?,
        }),
        None => Err(Error::invalid(
            "give a source: a flow id, a replay session, or a raw request with a target URL",
        )),
    }
}

pub fn payload_set_from_pb(s: pb::PayloadSet) -> Result<PayloadSet, Error> {
    use pb::payload_source::Source as S;
    let sources = s
        .sources
        .into_iter()
        .map(|src| match src.source {
            Some(S::List(l)) => Ok(oxytalon_core::jobs::Source::List { items: l.items }),
            Some(S::Numbers(n)) => Ok(oxytalon_core::jobs::Source::Numbers {
                from: n.from,
                to: n.to,
                step: n.step,
                width: n.width as usize,
                hex: n.hex,
            }),
            None => Err(Error::invalid(
                "a payload source needs a list or a number range",
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let processors = s
        .processors
        .iter()
        .map(|p| Processor::parse(p))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PayloadSet {
        sources,
        processors,
    })
}

fn markers(start: Vec<u8>, end: Vec<u8>) -> Markers {
    let d = Markers::default();
    match (start.is_empty(), end.is_empty()) {
        (true, true) => d,
        (false, true) => Markers {
            end: start.clone(),
            start,
        },
        (true, false) => Markers {
            start: end.clone(),
            end,
        },
        (false, false) => Markers { start, end },
    }
}

pub fn fuzz_spec_from_pb(r: pb::StartFuzzRequest) -> Result<FuzzSpec, Error> {
    let defaults = JobLimits::default();
    let l = r.limits.unwrap_or_default();
    let limits = JobLimits {
        concurrency: if l.concurrency == 0 {
            defaults.concurrency
        } else {
            l.concurrency
        },
        rate_per_s: if l.rate_per_s == 0.0 {
            defaults.rate_per_s
        } else {
            l.rate_per_s
        },
        max_requests: if l.max_requests == 0 {
            defaults.max_requests
        } else {
            l.max_requests
        },
        timeout_ms: if l.timeout_ms == 0 {
            defaults.timeout_ms
        } else {
            u64::from(l.timeout_ms)
        },
        stop: StopOn {
            statuses: l
                .stop_on_status
                .iter()
                .map(|s| u16::try_from(*s).map_err(|_| Error::invalid(format!("bad status {s}"))))
                .collect::<Result<_, _>>()?,
            error_rate: l.stop_error_rate,
            max_time_ms: l.stop_time_ms,
        },
    };
    let points = if r.auto_points {
        PointSpec::Auto(
            r.auto_kinds
                .iter()
                .map(|k| AutoKind::parse(k))
                .collect::<Result<_, _>>()?,
        )
    } else {
        PointSpec::Markers(markers(r.marker_start, r.marker_end))
    };
    Ok(FuzzSpec {
        source: job_source_from_pb(r.source)?,
        points,
        attack: if r.attack.is_empty() {
            Attack::default()
        } else {
            Attack::parse(&r.attack)?
        },
        sets: r
            .sets
            .into_iter()
            .map(payload_set_from_pb)
            .collect::<Result<_, _>>()?,
        limits,
        grep: r
            .grep
            .into_iter()
            .map(|g| Grep {
                kind: if g.regex {
                    GrepKind::Regex
                } else {
                    GrepKind::Literal
                },
                pattern: g.pattern,
            })
            .collect(),
        update_content_length: r.update_content_length,
        baseline: r.baseline,
    })
}

pub fn race_spec_from_pb(r: pb::StartRaceRequest) -> Result<RaceSpec, Error> {
    Ok(RaceSpec {
        source: job_source_from_pb(r.source)?,
        count: r.count,
        markers: markers(r.marker_start, r.marker_end),
        payloads: r.variants.map(payload_set_from_pb).transpose()?,
        update_content_length: r.update_content_length,
        timeout_ms: if r.timeout_ms == 0 {
            oxytalon_core::jobs::DEFAULT_JOB_TIMEOUT_MS
        } else {
            u64::from(r.timeout_ms)
        },
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn bytes_print_as_text_or_base64() {
        let part = |data: &[u8]| crate::pb::Part {
            data: data.to_vec(),
            ..Default::default()
        };
        let json = serde_json::to_value(part(b"GET / HTTP/1.1")).unwrap();
        assert_eq!(json["data"], "GET / HTTP/1.1");
        let json = serde_json::to_value(part(b"\xff\x00ab")).unwrap();
        assert_eq!(json["data"]["base64"], "/wBhYg==");
        assert_eq!(super::base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(super::base64(b"f"), "Zg==");
    }
}
