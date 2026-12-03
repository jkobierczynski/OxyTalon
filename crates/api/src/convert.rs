//! Conversions between core types and the wire schema.

use oxytalon_core::{
    EngagementInfo, Event, EventKind, FlowDetail, FlowPage, FlowSummary, HeldItem,
    InterceptSettings, MatchKind, MatchReplaceRule, MessageDetail, Part, RuleDirection, RulePart,
    RuleSpec,
};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Error, Rule, Scope, ScopeLayers};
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
