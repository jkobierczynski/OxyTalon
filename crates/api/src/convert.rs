//! Conversions between core types and the wire schema.

use oxytalon_core::replay::{
    BodyDiff, DiffSide, FlowDiff, LineOp, ReplaySend, ReplaySendResult, ReplaySession, TextDiff,
};
use oxytalon_core::{
    EngagementInfo, Event, EventKind, FlowDetail, FlowPage, FlowSummary, MessageDetail, Part,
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
            false,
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
