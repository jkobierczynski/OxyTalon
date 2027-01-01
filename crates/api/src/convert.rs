//! Conversions between core types and the wire schema.

use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::jobs::{
    Attack, AutoKind, FuzzSpec, Grep, GrepKind, Job, JobLimits, JobResultRow, JobSource, Markers,
    PayloadSet, PointSpec, Processor, RaceSpec, StopOn,
};
use oxytalon_core::replay::{
    BodyDiff, DiffSide, FlowDiff, FollowRedirects, LineOp, ReplaySend, ReplaySendResult,
    ReplaySession, ReplaySettings, TextDiff,
};
use oxytalon_core::request_source::{SourceKey, SourceReport};
use oxytalon_core::templates::{
    TemplateCheck, TemplateFilter, TemplateLimits, TemplateListing, TemplateScanSpec,
    TemplateSettings, TemplateSeverity, TemplateTargets, TemplateView, split_list,
};
use oxytalon_core::{
    CheckView, Finding, FindingCounts, FindingDetail, FindingFilter, PassiveStatus, Report,
    RescanProgress,
};
use oxytalon_core::{
    EngagementInfo, Event, EventKind, FlowDetail, FlowPage, FlowSummary, HeldItem,
    InterceptSettings, MatchKind, MatchReplaceRule, MessageDetail, Part, RuleDirection, RulePart,
    RuleSpec, WsMatchReplaceRule, WsRuleDirection, WsRuleSpec,
};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{
    DomLead, Error, Evidence, FindingStatus, HttpVersion, RequestSource, Rule, Scope, ScopeLayers,
    Severity, SourceFrame, SourceKind, Tier,
};
use oxytalon_net::AddressDecision;
use std::path::PathBuf;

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
            person,
        } => Kind::InterceptHeld(pb::InterceptHeld {
            id,
            direction,
            method,
            host,
            port: port.into(),
            target,
            http_version,
            person,
        }),
        EventKind::InterceptReleased { id, action, person } => {
            Kind::InterceptReleased(pb::InterceptReleased { id, action, person })
        }
        EventKind::InterceptChanged {
            enabled,
            filter,
            responses,
            websockets,
            person,
        } => Kind::InterceptChanged(pb::InterceptChanged {
            enabled,
            filter,
            responses,
            websockets,
            person,
        }),
        EventKind::MatchReplaceChanged => Kind::MatchReplaceChanged(pb::MatchReplaceChanged {}),
        EventKind::WsMatchReplaceChanged => {
            Kind::WsMatchReplaceChanged(pb::WsMatchReplaceChanged {})
        }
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
        EventKind::SessionChanged { name } => Kind::SessionChanged(pb::SessionChanged { name }),
        EventKind::FindingRaised {
            id,
            check_id,
            title,
            severity,
            host,
            flow_id,
            reopened,
        } => Kind::FindingRaised(pb::FindingRaised {
            id,
            check_id,
            title,
            severity,
            host,
            flow_id,
            reopened,
        }),
        EventKind::FindingChanged { id, status } => {
            Kind::FindingChanged(pb::FindingChanged { id, status })
        }
        EventKind::ModulesChanged => Kind::ModulesChanged(pb::ModulesChanged {}),
        EventKind::HighlightRulesChanged => {
            Kind::HighlightRulesChanged(pb::HighlightRulesChanged {})
        }
        EventKind::InterceptRulesChanged => {
            Kind::InterceptRulesChanged(pb::InterceptRulesChanged {})
        }
        EventKind::CaChanged => Kind::CaChanged(pb::CaChanged {}),
        EventKind::ProxyListenersChanged => {
            Kind::ProxyListenersChanged(pb::ProxyListenersChanged {})
        }
        EventKind::ProxyLoggingChanged => Kind::ProxyLoggingChanged(pb::ProxyLoggingChanged {}),
        EventKind::ResponseModsChanged => Kind::ResponseModsChanged(pb::ResponseModsChanged {}),
        EventKind::SuppressRulesChanged => Kind::SuppressRulesChanged(pb::SuppressRulesChanged {}),
        EventKind::SavedSearchesChanged => Kind::SavedSearchesChanged(pb::SavedSearchesChanged {}),
        EventKind::SearchAlert {
            search_id,
            name,
            new,
        } => Kind::SearchAlert(pb::SearchAlert {
            search_id,
            name,
            new,
        }),
        EventKind::NotesChanged { id } => Kind::NotesChanged(pb::NotesChanged { id }),
        EventKind::Saved { thing, change } => Kind::Saved(pb::Saved { thing, change }),
        EventKind::OpenChanged => Kind::OpenChanged(pb::OpenChanged {}),
        EventKind::ServerActivity {
            kind,
            id,
            at_ms,
            name,
            detail,
            result,
        } => Kind::ServerActivity(pb::ServerActivity {
            kind: kind.into(),
            id,
            at_ms,
            name,
            detail,
            result,
        }),
        EventKind::DomLeadsChanged { new } => Kind::DomLeadsChanged(pb::DomLeadsChanged { new }),
        EventKind::FlowSourcesKnown { flows } => Kind::FlowSourcesKnown(pb::FlowSourcesKnown {
            flows: flows
                .into_iter()
                .map(|f| pb::FlowSourceKnown {
                    id: f.id,
                    sent_by: f.sent_by,
                    page: f.page,
                    tab: f.tab,
                })
                .collect(),
        }),
        EventKind::ResourcePoolsChanged => Kind::ResourcePoolsChanged(pb::ResourcePoolsChanged {}),
        EventKind::ProxyConnectionChanged => {
            Kind::ProxyConnectionChanged(pb::ProxyConnectionChanged {})
        }
        EventKind::CheckChanged { id, enabled } => {
            Kind::CheckChanged(pb::CheckChanged { id, enabled })
        }
        EventKind::OastInteraction {
            id,
            payload_id,
            kind,
            remote_addr,
            label,
            job_id,
            late,
        } => Kind::OastInteraction(pb::OastInteractionEvent {
            id,
            payload_id,
            kind,
            remote_addr,
            label,
            job_id,
            late,
        }),
        EventKind::OrganizerChanged { item, collection } => {
            Kind::OrganizerChanged(pb::OrganizerChanged { item, collection })
        }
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
        hidden: None,
    }
}

pub fn site_map_to_pb(p: oxytalon_core::SiteMapPage) -> pb::SiteMapReply {
    pb::SiteMapReply {
        nodes: p
            .nodes
            .into_iter()
            .map(|n| pb::SiteNode {
                host: n.host,
                path: n.path,
                name: n.name,
                level: n.level,
                flows: n.flows,
                methods: n.methods,
                status_1xx: n.status.s1xx,
                status_2xx: n.status.s2xx,
                status_3xx: n.status.s3xx,
                status_4xx: n.status.s4xx,
                status_5xx: n.status.s5xx,
                no_response: n.status.none,
                refused: n.refused,
                errors: n.errors,
                ports: n.ports.into_iter().map(u32::from).collect(),
                schemes: n.schemes,
                has_children: n.has_children,
                last_id: n.last_id,
                query: n.query,
            })
            .collect(),
        next_after: p.next_after,
        truncated: p.truncated,
        window_limited: p.window_limited,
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
        ip: f.ip,
        tls: f.tls,
        request_content_type: f.request_content_type,
        request_body_len: f.request_body_len,
        ttfb_ms: f.ttfb_ms,
        component: f.component,
        job_id: f.job_id,
        identity: f.identity,
        test: f.test,
        title: f.title,
        server: f.server,
        location: f.location,
        set_cookies: f.set_cookies,
        highlight: f.highlight,
        comment: f.comment,
        headers: f.headers.into_iter().collect(),
        auto_highlight: f.auto_highlight,
        extracts: f.extracts,
        sent_by: f.sent_by,
        page: f.page,
        tab: f.tab,
        sort_key: f.sort_key,
        person: f.person,
    }
}

fn frame_to_pb(f: SourceFrame) -> pb::SourceFrame {
    pb::SourceFrame {
        function: f.function,
        url: f.url,
        line: f.line,
        column: f.column,
        after: f.after,
    }
}

fn frame_from_pb(f: pb::SourceFrame) -> SourceFrame {
    SourceFrame {
        function: f.function,
        url: f.url,
        line: f.line,
        column: f.column,
        after: f.after,
    }
}

pub fn dom_lead_to_pb(l: DomLead) -> pb::DomLead {
    pb::DomLead {
        page: l.page,
        tab: l.tab,
        source: l.source,
        name: l.name,
        sink: l.sink,
        value: l.value,
        stack: l.stack.into_iter().map(frame_to_pb).collect(),
    }
}

pub fn dom_lead_from_pb(l: pb::DomLead) -> DomLead {
    DomLead {
        page: l.page,
        tab: l.tab,
        source: l.source,
        name: l.name,
        sink: l.sink,
        value: l.value,
        stack: l.stack.into_iter().map(frame_from_pb).collect(),
    }
}

pub fn request_source_to_pb(s: RequestSource) -> pb::RequestSource {
    pb::RequestSource {
        kind: s.kind.as_str().into(),
        url: s.url,
        line: s.line,
        page: s.page,
        tab: s.tab,
        redirected: s.redirected,
        stack: s.stack.into_iter().map(frame_to_pb).collect(),
    }
}

pub fn request_source_from_pb(s: pb::RequestSource) -> RequestSource {
    RequestSource {
        kind: SourceKind::from_name(&s.kind),
        url: s.url,
        line: s.line,
        page: s.page,
        tab: s.tab,
        redirected: s.redirected,
        stack: s.stack.into_iter().map(frame_from_pb).collect(),
    }
}

pub fn source_report_from_pb(r: pb::SourceReport) -> Result<SourceReport, Error> {
    use pb::source_report::Request;
    let key = match r.request {
        Some(Request::Label(l)) => SourceKey::Label(l),
        Some(Request::WebsocketKey(k)) => SourceKey::WebSocket(k),
        None => return Err(Error::invalid("a report names a label or a websocket_key")),
    };
    Ok(SourceReport {
        key,
        source: request_source_from_pb(r.source.unwrap_or_default()),
    })
}

pub fn highlight_rule_to_pb(r: oxytalon_highlight::Rule) -> pb::HighlightRule {
    pb::HighlightRule {
        id: r.id,
        name: r.name,
        group: r.group,
        part: r.part.as_str().into(),
        regex: r.regex,
        capture: r.capture,
        color: r.color,
        when: r.when,
        finding: r.finding,
        enabled: r.enabled,
    }
}

pub fn highlight_rule_from_pb(r: pb::HighlightRule) -> Result<oxytalon_highlight::Rule, Error> {
    Ok(oxytalon_highlight::Rule {
        part: if r.part.trim().is_empty() {
            oxytalon_highlight::Part::Any
        } else {
            oxytalon_highlight::Part::parse(&r.part)
                .map_err(|e| Error::invalid(format!("rule {:?}: {}", r.id, e.message)))?
        },
        id: r.id,
        name: r.name,
        group: r.group,
        regex: r.regex,
        capture: r.capture,
        color: r.color,
        when: r.when,
        finding: r.finding,
        enabled: r.enabled,
    })
}

pub fn highlight_rules_to_pb(
    r: oxytalon_core::highlight::HighlightRules,
) -> pb::HighlightRulesReply {
    pb::HighlightRulesReply {
        rules: r.rules.into_iter().map(highlight_rule_to_pb).collect(),
        defaults: r.defaults,
        default_rules: oxytalon_highlight::defaults()
            .into_iter()
            .map(highlight_rule_to_pb)
            .collect(),
    }
}

fn intercept_rule_to_pb(r: oxytalon_core::intercept_rules::InterceptRule) -> pb::InterceptRule {
    use oxytalon_core::intercept_rules::Join;
    pb::InterceptRule {
        enabled: r.enabled,
        join: match r.join {
            Join::And => "and",
            Join::Or => "or",
        }
        .into(),
        field: r.field.as_str().into(),
        negate: r.negate,
        condition: r.condition,
    }
}

fn intercept_rule_set_to_pb(
    r: oxytalon_core::intercept_rules::InterceptRules,
) -> pb::InterceptRules {
    pb::InterceptRules {
        request: r.request.into_iter().map(intercept_rule_to_pb).collect(),
        response: r.response.into_iter().map(intercept_rule_to_pb).collect(),
        on_start: r.on_start.as_str().into(),
        update_content_length: Some(r.update_content_length),
        fix_newlines: Some(r.fix_newlines),
    }
}

pub fn intercept_rules_to_pb(
    r: oxytalon_core::intercept_rules::InterceptRulesView,
) -> pb::InterceptRulesReply {
    pb::InterceptRulesReply {
        rules: Some(intercept_rule_set_to_pb(r.rules)),
        defaults: r.defaults,
        default_rules: Some(intercept_rule_set_to_pb(
            oxytalon_core::intercept_rules::InterceptRules::defaults(),
        )),
    }
}

fn intercept_rule_from_pb(
    r: pb::InterceptRule,
    table: &str,
    n: usize,
) -> Result<oxytalon_core::intercept_rules::InterceptRule, Error> {
    use oxytalon_core::intercept_rules::{InterceptRule, Join, RuleField};
    let join = match r.join.as_str() {
        "" | "and" => Join::And,
        "or" => Join::Or,
        other => {
            return Err(Error::invalid(format!(
                "{table} rule {n}: join must be \"and\" or \"or\", not {other:?}"
            )));
        }
    };
    let field = RuleField::parse(&r.field).ok_or_else(|| {
        Error::invalid(format!(
            "{table} rule {n}: unknown field {:?} (one of {})",
            r.field,
            RuleField::ALL.map(RuleField::as_str).join(", ")
        ))
    })?;
    Ok(InterceptRule {
        enabled: r.enabled,
        join,
        field,
        negate: r.negate,
        condition: r.condition,
    })
}

pub fn intercept_rules_from_pb(
    r: pb::InterceptRules,
) -> Result<oxytalon_core::intercept_rules::InterceptRules, Error> {
    use oxytalon_core::intercept_rules::{InterceptRules, OnStart};
    let table = |rows: Vec<pb::InterceptRule>, name: &str| {
        rows.into_iter()
            .enumerate()
            .map(|(i, r)| intercept_rule_from_pb(r, name, i + 1))
            .collect::<Result<Vec<_>, _>>()
    };
    Ok(InterceptRules {
        request: table(r.request, "request")?,
        response: table(r.response, "response")?,
        on_start: OnStart::parse(&r.on_start).ok_or_else(|| {
            Error::invalid(format!(
                "on_start must be \"off\" or \"restore\", not {:?}",
                r.on_start
            ))
        })?,
        update_content_length: r.update_content_length.unwrap_or(true),
        fix_newlines: r.fix_newlines.unwrap_or(true),
    })
}

pub fn highlight_test_to_pb(
    t: oxytalon_core::highlight::HighlightTest,
) -> pb::TestHighlightRulesReply {
    pb::TestHighlightRulesReply {
        color: t.matched.color.map(Into::into),
        rules: t.matched.rules,
        hits: t
            .matched
            .hits
            .into_iter()
            .map(|h| pb::ExtractHit {
                rule: h.rule,
                part: h.part.into(),
                value: h.value,
            })
            .collect(),
        dropped: t.matched.dropped as u64,
    }
}

pub fn extract_value_to_pb(v: oxytalon_store::ExtractValue) -> pb::ExtractValue {
    pb::ExtractValue {
        rule: v.rule,
        value: v.value,
        part: v.part,
        flows: v.flows,
        hosts: v.hosts,
        first_flow: v.first_flow,
        last_flow: v.last_flow,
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
        trailers: m.trailers,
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

pub fn flow_search_from_pb(
    r: pb::SearchFlowBodiesRequest,
) -> Result<oxytalon_core::flow_search::SearchSpec, Error> {
    use oxytalon_core::flow_search::SearchPart;
    let mut parts = Vec::new();
    for p in &r.parts {
        parts.extend(SearchPart::parse(p)?);
    }
    Ok(oxytalon_core::flow_search::SearchSpec {
        ids: r.ids,
        filter: r.filter,
        max_flows: r.max_flows as usize,
        pattern: r.pattern,
        regex: r.regex,
        case_sensitive: r.case_sensitive,
        parts,
        raw: r.raw,
        hide_credentials: r.hide_credentials,
        context_bytes: r.context_bytes as usize,
        context_lines: r.context_lines as usize,
        max_matches: r.max_matches as usize,
        skip: r.skip as usize,
        max_match_bytes: r.max_match_bytes as usize,
        group: r.group as usize,
    })
}

pub fn hidden_to_pb(h: oxytalon_core::hide::Hidden) -> pb::HiddenCredentials {
    pb::HiddenCredentials {
        credentials: h.credentials,
        notes: h.notes,
    }
}

pub fn flow_search_to_pb(r: oxytalon_core::flow_search::SearchResult) -> pb::SearchFlowBodiesReply {
    pb::SearchFlowBodiesReply {
        matches: r
            .matches
            .into_iter()
            .map(|m| pb::BodyMatch {
                flow_id: m.flow_id,
                part: m.part.to_string(),
                offset: m.offset,
                length: m.length,
                line: m.line,
                column: m.column,
                matched: m.matched,
                matched_truncated: m.matched_truncated,
                before: m.before,
                after: m.after,
                group: m.group,
            })
            .collect(),
        total_hits: r.total_hits,
        total_capped: r.total_capped,
        next_skip: r.next_skip,
        flows: r
            .flows
            .into_iter()
            .map(|f| pb::FlowBodyHits {
                flow_id: f.flow_id,
                method: f.method,
                url: f.url,
                status: f.status.map(u32::from),
                hits: f.hits,
                notes: f.notes,
            })
            .collect(),
        flows_limited: r.flows_limited,
        hidden: r.hidden.map(hidden_to_pb),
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
        source: d.source.map(request_source_to_pb),
    }
}

pub fn intercept_settings_to_pb(
    (person, s): (Option<String>, InterceptSettings),
) -> pb::InterceptSettings {
    pb::InterceptSettings {
        enabled: s.enabled,
        filter: s.filter,
        responses: s.responses,
        websockets: s.websockets,
        person,
    }
}

pub fn intercept_settings_from_pb(s: pb::InterceptSettings) -> InterceptSettings {
    InterceptSettings {
        enabled: s.enabled,
        filter: s.filter,
        responses: s.responses,
        websockets: s.websockets,
    }
}

pub fn held_item_to_pb(i: HeldItem) -> pb::InterceptedItem {
    let file_extension = if i.websocket {
        String::new()
    } else {
        oxytalon_core::intercept_rules::file_extension(&i.target)
    };
    pb::InterceptedItem {
        file_extension,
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
        websocket: i.websocket,
        person: i.person,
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
        transform: s.transform.map(|t| pb::RuleTransform {
            steps: t.steps,
            group: t.group,
            restore: t.restore,
            back: t.back,
        }),
    }
}

pub fn rule_test_to_pb(t: oxytalon_core::RuleTest) -> pb::TestMatchReplaceRuleReply {
    pb::TestMatchReplaceRuleReply {
        changed: t.changed,
        decoded: t.decoded as u32,
        encodes_the_same: t.encodes_the_same,
        head: t.head,
        body: t.body,
        notes: t.notes,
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
            "start_line, header, header_line, head, body, param_name, param_value",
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
        transform: s.transform.map(|t| oxytalon_store::RuleTransform {
            steps: t.steps,
            group: t.group,
            restore: t.restore,
            back: t.back,
        }),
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

pub fn ws_rule_spec_to_pb(s: WsRuleSpec) -> pb::WsMatchReplaceRuleSpec {
    pb::WsMatchReplaceRuleSpec {
        enabled: s.enabled,
        name: s.name,
        direction: s.direction.as_str().into(),
        regex: s.match_kind == MatchKind::Regex,
        pattern: s.pattern,
        replacement: s.replacement,
        filter: s.filter,
    }
}

pub fn ws_rule_spec_from_pb(s: pb::WsMatchReplaceRuleSpec) -> Result<WsRuleSpec, Error> {
    Ok(WsRuleSpec {
        enabled: s.enabled,
        name: s.name,
        direction: match s.direction.as_str() {
            "to_server" | "client" | "out" | ">" => WsRuleDirection::ToServer,
            "to_client" | "server" | "in" | "<" => WsRuleDirection::ToClient,
            other => {
                return Err(Error::invalid(format!(
                    "direction must be to_server or to_client, not {other:?}"
                )));
            }
        },
        match_kind: if s.regex {
            MatchKind::Regex
        } else {
            MatchKind::Literal
        },
        pattern: s.pattern,
        replacement: s.replacement,
        filter: s.filter,
    })
}

pub fn ws_rule_to_pb(r: WsMatchReplaceRule) -> pb::WsMatchReplaceRule {
    pb::WsMatchReplaceRule {
        id: r.id,
        position: r.position,
        spec: Some(ws_rule_spec_to_pb(r.spec)),
    }
}

pub fn ws_rules_to_pb(rules: Vec<WsMatchReplaceRule>) -> pb::WsMatchReplaceRules {
    pb::WsMatchReplaceRules {
        rules: rules.into_iter().map(ws_rule_to_pb).collect(),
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
        settings: s.settings.map(replay_settings_to_pb),
        collection: s.collection,
        note: s.note,
        closed_ms: None,
    }
}

pub fn replay_settings_to_pb(s: ReplaySettings) -> pb::ReplaySettings {
    pb::ReplaySettings {
        update_content_length: s.update_content_length,
        unpack_compressed: s.unpack_compressed,
        follow_redirects: s.follow_redirects.as_str().into(),
        redirect_cookies: s.redirect_cookies,
        enforce_protocol: s.enforce_protocol,
        normalize_line_endings: s.normalize_line_endings,
        http1_reuse: s.http1_reuse,
        http2_reuse: s.http2_reuse,
        strip_http2_connection: s.strip_http2_connection,
        http2_alpn_override: s.http2_alpn_override,
        stream_timeout_ms: s.stream_timeout_ms,
    }
}

pub fn replay_settings_from_pb(s: pb::ReplaySettings) -> Result<ReplaySettings, Error> {
    let settings = ReplaySettings {
        update_content_length: s.update_content_length,
        unpack_compressed: s.unpack_compressed,
        follow_redirects: FollowRedirects::parse(&s.follow_redirects).ok_or_else(|| {
            Error::invalid(format!(
                "follow_redirects {:?}: use never, on_site or in_scope",
                s.follow_redirects
            ))
        })?,
        redirect_cookies: s.redirect_cookies,
        enforce_protocol: s.enforce_protocol,
        normalize_line_endings: s.normalize_line_endings,
        http1_reuse: s.http1_reuse,
        http2_reuse: s.http2_reuse,
        strip_http2_connection: s.strip_http2_connection,
        http2_alpn_override: s.http2_alpn_override,
        stream_timeout_ms: s.stream_timeout_ms,
    };
    settings.validate()?;
    Ok(settings)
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
        session_flows: r.session_flows,
        redirect_flows: r.redirect_flows,
        redirect_note: r.redirect_note,
        settings: Some(replay_settings_to_pb(r.settings)),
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

/// [`serialize_bytes`] for optional bytes (`null` when unset).
pub fn serialize_opt_bytes<S: serde::Serializer>(
    bytes: &Option<Vec<u8>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match bytes {
        Some(b) => serialize_bytes(b, s),
        None => s.serialize_none(),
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
        import_dir: p.import_dir,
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
        budget_warning: a.budget_warning,
        trigger: a.trigger,
        not_yours: None,
        extra_requests: a
            .extra_requests
            .into_iter()
            .map(|r| pb::ApprovalRequest {
                label: r.label,
                target: r.target,
                request: r.request,
                request_len: r.request_len,
            })
            .collect(),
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
        outcome: r.outcome.unwrap_or_default(),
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
            Some(S::Dates(d)) => Ok(oxytalon_core::jobs::Source::Dates {
                from: d.from,
                to: d.to,
                step: d.step.max(1),
                unit: if d.unit.is_empty() {
                    oxytalon_core::jobs::DateUnit::Day
                } else {
                    oxytalon_core::jobs::DateUnit::parse(&d.unit)?
                },
                format: d.format,
            }),
            Some(S::BruteForce(b)) => Ok(oxytalon_core::jobs::Source::BruteForce {
                charset: b.charset,
                min_len: b.min_len,
                max_len: b.max_len,
            }),
            Some(S::Null(n)) => Ok(oxytalon_core::jobs::Source::Null {
                count: n.count,
                value: n.value,
            }),
            Some(S::Library(l)) => Ok(oxytalon_core::jobs::Source::Library {
                group: l.group,
                params: l.params,
                items: Vec::new(),
            }),
            Some(S::Variants(v)) => {
                use oxytalon_core::jobs::{CaseMode, VariantKind};
                let variant = match v.kind.as_str() {
                    "char_substitution" | "substitution" => VariantKind::CharSubstitution {
                        rules: v.substitutions.into_iter().map(|r| (r.from, r.to)).collect(),
                    },
                    "case" => VariantKind::Case {
                        modes: v
                            .case_modes
                            .iter()
                            .map(|m| CaseMode::parse(m))
                            .collect::<Result<_, _>>()?,
                    },
                    "bit_flip" => VariantKind::BitFlip {
                        bits: v
                            .bits
                            .iter()
                            .map(|b| {
                                u8::try_from(*b)
                                    .ok()
                                    .filter(|b| *b < 8)
                                    .ok_or_else(|| Error::invalid("bits to flip are 0 to 7"))
                            })
                            .collect::<Result<_, _>>()?,
                    },
                    "usernames" => VariantKind::Usernames,
                    other => {
                        return Err(Error::invalid(format!(
                            "unknown payload variants {other:?}; use char_substitution, case, bit_flip or usernames"
                        )));
                    }
                };
                Ok(oxytalon_core::jobs::Source::Variants {
                    variant,
                    base: v.base,
                    index: Default::default(),
                })
            }
            None => Err(Error::invalid(
                "a payload source needs a list, numbers, dates, brute_force, null or variants",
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
            throttled: l.stop_throttled,
        },
        max_retries: l.max_retries.unwrap_or(defaults.max_retries),
        endpoint_rate: l.endpoint_rate,
        adaptive: l.adaptive.unwrap_or(defaults.adaptive),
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
    let follow_redirects =
        oxytalon_model::FollowRedirects::parse(&r.follow_redirects).ok_or_else(|| {
            Error::invalid(format!("unknown follow_redirects {:?}", r.follow_redirects))
        })?;
    let copies: Vec<Option<usize>> = r
        .sets
        .iter()
        .map(|s| s.copy_point.map(|p| p as usize))
        .collect();
    let copies = if copies.iter().any(Option::is_some) {
        copies
    } else {
        Vec::new()
    };
    let recursive = r
        .recursive_grep
        .map(|g| oxytalon_core::jobs::RecursiveGrep {
            grep: Grep {
                kind: if g.regex {
                    GrepKind::Regex
                } else {
                    GrepKind::Literal
                },
                pattern: g.pattern,
            },
            seed: r.recursive_seed,
        });
    Ok(FuzzSpec {
        transform: r.transform,
        flag_reflected: r.flag_reflected,
        follow_redirects,
        recursive,
        redirect_cookies: r.redirect_cookies,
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
        copies,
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
        session: session_sel(r.session_profile),
        payload_workflow: Some(r.payload_workflow)
            .filter(|n| !n.is_empty())
            .map(|name| oxytalon_core::jobs::PayloadWorkflow {
                name,
                definition: None,
            }),
        ws: r.ws.map(|w| oxytalon_core::jobs::WsFuzzSpec {
            settle: std::time::Duration::from_millis(u64::from(w.settle_ms)),
            message: Some(w.message).filter(|m| !m.is_empty()),
        }),
        pool: Some(r.pool).filter(|p| !p.is_empty()),
    })
}

pub fn race_spec_from_pb(r: pb::StartRaceRequest) -> Result<RaceSpec, Error> {
    Ok(RaceSpec {
        transform: r.transform,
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
        session: session_sel(r.session_profile),
    })
}

pub fn script_spec_from_pb(
    r: pb::StartScriptAttackRequest,
) -> Result<oxytalon_core::script::ScriptSpec, Error> {
    Ok(oxytalon_core::script::ScriptSpec {
        source: job_source_from_pb(r.source)?,
        code: r.code,
        pool: r
            .pool
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty()),
        session: session_sel(r.session_profile),
        timeout_ms: if r.timeout_ms == 0 {
            oxytalon_core::jobs::DEFAULT_JOB_TIMEOUT_MS
        } else {
            u64::from(r.timeout_ms)
        },
        max_duration_ms: if r.max_duration_ms == 0 {
            None
        } else {
            Some(r.max_duration_ms)
        },
    })
}

fn active_strength(s: &str) -> Result<oxytalon_active::Strength, Error> {
    oxytalon_active::Strength::parse(s).ok_or_else(|| {
        Error::invalid(format!(
            "unknown strength {s:?}; use low, medium, high or insane"
        ))
    })
}

fn active_threshold(s: &str) -> Result<oxytalon_active::Threshold, Error> {
    oxytalon_active::Threshold::parse(s)
        .ok_or_else(|| Error::invalid(format!("unknown threshold {s:?}; use low, medium or high")))
}

pub fn active_policy_from_pb(p: pb::ActivePolicy) -> Result<oxytalon_active::Policy, Error> {
    use std::collections::BTreeMap;
    let mut categories = BTreeMap::new();
    for c in p.categories {
        let cat = oxytalon_active::Category::parse(&c.category)
            .ok_or_else(|| Error::invalid(format!("unknown rule category {:?}", c.category)))?;
        categories.insert(cat, c.enabled);
    }
    let mut rules = BTreeMap::new();
    for (id, s) in p.rules {
        rules.insert(
            id,
            oxytalon_active::RuleSetting {
                enabled: s.enabled,
                strength: s.strength.as_deref().map(active_strength).transpose()?,
                threshold: s.threshold.as_deref().map(active_threshold).transpose()?,
            },
        );
    }
    Ok(oxytalon_active::Policy {
        enabled: p.enabled,
        strength: active_strength(&p.strength)?,
        threshold: active_threshold(&p.threshold)?,
        include_intrusive: p.include_intrusive,
        categories,
        rules,
    })
}

pub fn active_policy_to_pb(p: &oxytalon_active::Policy) -> pb::ActivePolicy {
    pb::ActivePolicy {
        enabled: p.enabled,
        strength: p.strength.as_str().to_string(),
        threshold: p.threshold.as_str().to_string(),
        include_intrusive: p.include_intrusive,
        categories: p
            .categories
            .iter()
            .map(|(c, &enabled)| pb::ActiveCategorySetting {
                category: c.as_str().to_string(),
                enabled,
            })
            .collect(),
        rules: p
            .rules
            .iter()
            .map(|(id, s)| {
                (
                    id.clone(),
                    pb::ActiveRuleSetting {
                        enabled: s.enabled,
                        strength: s.strength.map(|v| v.as_str().to_string()),
                        threshold: s.threshold.map(|v| v.as_str().to_string()),
                    },
                )
            })
            .collect(),
    }
}

fn active_points_from_pb(p: Option<pb::ActivePoints>) -> oxytalon_active::PointOptions {
    let d = oxytalon_active::PointOptions::default();
    let Some(p) = p else { return d };
    let mut headers = p.headers;
    if p.default_headers {
        for h in oxytalon_active::points::DEFAULT_HEADERS {
            if !headers.iter().any(|x| x.eq_ignore_ascii_case(h)) {
                headers.push((*h).to_string());
            }
        }
    }
    oxytalon_active::PointOptions {
        query: p.query.unwrap_or(d.query),
        form: p.form.unwrap_or(d.form),
        json: p.json.unwrap_or(d.json),
        multipart: p.multipart.unwrap_or(d.multipart),
        xml: p.xml.unwrap_or(d.xml),
        path: p.path.unwrap_or(d.path),
        cookies: p.cookies.unwrap_or(d.cookies),
        graphql: p.graphql.unwrap_or(d.graphql),
        protobuf: p.protobuf.unwrap_or(d.protobuf),
        names: p.names.unwrap_or(d.names),
        headers,
    }
}

/// An API target: a stored model's operations.
fn api_target(a: pb::ApiTarget) -> ActiveTargetSel {
    ActiveTargetSel::Api {
        api: a.api,
        filter: oxytalon_core::apis::ApiFilter {
            operations: a.operations,
            tags: a.tags,
            path: a.path,
            include_unsafe: a.include_unsafe,
        },
    }
}

pub fn active_spec_from_pb(r: pb::StartActiveScanRequest) -> Result<ActiveSpec, Error> {
    use pb::start_active_scan_request::Targets;
    let targets = match r.targets {
        Some(Targets::Flows(f)) => ActiveTargetSel::Flows(f.ids),
        Some(Targets::Subtree(s)) => ActiveTargetSel::Subtree {
            host: s.host,
            path: s.path,
        },
        Some(Targets::Api(a)) => api_target(a),
        Some(Targets::Raw(raw)) => {
            let http_version = if raw.http_version.is_empty() {
                None
            } else {
                Some(http_version_from_str(&raw.http_version)?)
            };
            ActiveTargetSel::Raw {
                url: raw.url,
                request: raw.request,
                sni: raw.sni,
                http_version,
            }
        }
        None => {
            return Err(Error::invalid(
                "an active scan needs targets (flows, subtree, raw or api)",
            ));
        }
    };
    let defaults = ActiveLimits::default();
    let l = r.limits.unwrap_or_default();
    let max_requests = if l.max_requests == 0 {
        defaults.max_requests
    } else {
        l.max_requests
    };
    let limits = ActiveLimits {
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
        max_requests,
        per_host: if r.per_host == 0 {
            max_requests
        } else {
            r.per_host
        },
        timeout_ms: if l.timeout_ms == 0 {
            defaults.timeout_ms
        } else {
            u64::from(l.timeout_ms)
        },
        max_duration_ms: (r.max_duration_ms != 0).then_some(r.max_duration_ms),
    };
    let policy = match r.policy {
        Some(p) => active_policy_from_pb(p)?,
        None => oxytalon_active::Policy::default(),
    };
    Ok(ActiveSpec {
        targets,
        policy,
        points: active_points_from_pb(r.points),
        limits,
        record_all: r.record_all,
        session: session_sel(r.session_profile),
        found_inputs: r.found_inputs,
        scan_forms: r.scan_forms.unwrap_or(true),
        verification: verify_level(&r.verification)?,
        pool: Some(r.pool).filter(|p| !p.is_empty()),
    })
}

/// A scan's verification level; empty is the default (`standard`).
pub fn verify_level(s: &str) -> Result<oxytalon_core::active::VerifyLevel, Error> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(oxytalon_core::active::VerifyLevel::default());
    }
    oxytalon_core::active::VerifyLevel::parse(s).map_err(Error::invalid)
}

pub fn active_rule_info_to_pb(r: oxytalon_core::active::ActiveRuleInfo) -> pb::ActiveRuleInfo {
    pb::ActiveRuleInfo {
        id: r.id,
        name: r.name,
        zap_plugin_id: r.zap_plugin_id,
        cwe: r.cwe,
        wasc: r.wasc,
        category: r.category,
        intrusive: r.intrusive,
        scope: r.scope,
        enabled: r.enabled,
        alerts: r.alerts,
    }
}

/// The serde name of a unit enum value (`false_positive`, `host`).
fn name<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

/// Every source a finding can have (`findings.source`), in the order clients
/// list them. The CLI's `--source`, the MCP `findings_list` schema and the
/// API's filter all take exactly these; a test checks them against the store.
pub const FINDING_SOURCES: &[&str] = &[
    "passive",
    "template",
    "active",
    "access",
    "sequencer",
    "workflow",
    "extension",
    "miner",
    "highlight",
    "auth",
    "jsminer",
    "smuggle",
    "api",
    "dom",
    "vuln",
    "everywhere",
    "upload",
    "manual",
];

pub fn finding_filter_from_pb(
    f: Option<pb::FindingFilter>,
    limit: u32,
    offset: u32,
) -> Result<FindingFilter, Error> {
    let f = f.unwrap_or_default();
    Ok(FindingFilter {
        severities: f
            .severities
            .iter()
            .flat_map(|s| s.split(','))
            .filter(|s| !s.trim().is_empty())
            .map(Severity::parse)
            .collect::<Result<_, _>>()?,
        min_severity: f.min_severity.as_deref().map(Severity::parse).transpose()?,
        statuses: f
            .statuses
            .iter()
            .flat_map(|s| s.split(','))
            .filter(|s| !s.trim().is_empty())
            .map(FindingStatus::parse)
            .collect::<Result<_, _>>()?,
        host: f
            .host
            .filter(|h| !h.trim().is_empty())
            .map(|h| h.trim().parse())
            .transpose()?,
        check_id: f.check_id.filter(|c| !c.is_empty()),
        source: match f.source.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(s) if FINDING_SOURCES.contains(&s) => Some(s.to_string()),
            Some(other) => {
                return Err(Error::invalid(format!(
                    "unknown finding source {other:?}; use one of {}",
                    FINDING_SOURCES.join(", ")
                )));
            }
        },
        tiers: tiers_from_pb(&f.tiers)?,
        job_id: f.job_id.filter(|j| *j > 0),
        limit: limit as usize,
        offset: offset as usize,
    })
}

/// Tier names (comma-separated or repeated); `all` (or none) is every tier.
pub fn tiers_from_pb(names: &[String]) -> Result<Vec<Tier>, Error> {
    let mut out = Vec::new();
    for name in names.iter().flat_map(|s| s.split(',')).map(str::trim) {
        if name.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("all") {
            return Ok(Tier::ALL.to_vec());
        }
        let t = Tier::parse(name)?;
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

pub fn evidence_to_pb(e: Evidence) -> pb::Evidence {
    pb::Evidence {
        flow_id: e.flow_id,
        location: e.location.as_str().to_string(),
        start: e.start,
        end: e.end,
        excerpt: e.excerpt,
    }
}

pub fn findings_diff_to_pb(r: oxytalon_core::scan::FindingsDiffReport) -> pb::FindingsDiffReply {
    let f = |v: Vec<Finding>| v.into_iter().map(finding_to_pb).collect();
    pb::FindingsDiffReply {
        was_job_id: r.was_job,
        now_job_id: r.now_job,
        was_from_ms: r.was_from_ms,
        was_to_ms: r.was_to_ms,
        now_from_ms: r.now_from_ms,
        now_to_ms: r.now_to_ms,
        still_present: f(r.diff.still),
        new: f(r.diff.new),
        not_seen: f(r.diff.not_seen),
        reopened: f(r.diff.reopened),
    }
}

pub fn finding_to_pb(f: Finding) -> pb::Finding {
    pb::Finding {
        id: f.id,
        check_id: f.check_id,
        title: f.title,
        severity: f.severity.as_str().to_string(),
        confidence: f.confidence.as_str().to_string(),
        scheme: f.scheme,
        host: f.host,
        port: u32::from(f.port),
        path: f.path,
        param: f.param,
        url: f.url,
        dedup: name(&f.dedup),
        description: f.description,
        remediation: f.remediation,
        evidence: Some(evidence_to_pb(f.evidence)),
        status: f.status.as_str().to_string(),
        status_by: f.status_by,
        status_ms: f.status_ms,
        status_note: f.status_note,
        raised_by: f.raised_by,
        occurrences: f.occurrences,
        first_flow_id: f.first_flow_id,
        last_flow_id: f.last_flow_id,
        created_ms: f.created_ms,
        updated_ms: f.updated_ms,
        zap_alert: f.taxonomy.zap_alert,
        cwe: f.taxonomy.cwe,
        wasc: f.taxonomy.wasc,
        references: f.taxonomy.references,
        source: f.source,
        template_json: f.template.map(|v| v.to_string()),
        payload: f.payload,
        tier: f.tier.as_str().to_string(),
        tier_note: f.tier_note,
        suppressed_by: f.suppressed_by,
        last_retest: f.last_retest.map(|r| pb::FindingRetest {
            outcome: r.outcome.as_str().into(),
            verdict: r.verdict().into(),
            ts_ms: r.ts_ms,
            job_id: r.job_id.unwrap_or(0),
        }),
    }
}

pub fn finding_detail_to_pb(d: FindingDetail) -> pb::GetFindingReply {
    pb::GetFindingReply {
        finding: Some(finding_to_pb(d.finding)),
        occurrences: d
            .occurrences
            .into_iter()
            .map(|o| pb::Occurrence {
                flow_id: o.flow_id,
                seen_ms: o.seen_ms,
                evidence: o.evidence.map(evidence_to_pb),
            })
            .collect(),
        verifications: d
            .verifications
            .into_iter()
            .map(|v| pb::FindingVerification {
                id: v.id,
                ts_ms: v.ts_ms,
                actor: v.actor,
                job_id: v.job_id,
                trigger: v.trigger.as_str().to_string(),
                verifier: v.verifier,
                outcome: v.outcome.as_str().to_string(),
                tier_before: v.tier_before.as_str().to_string(),
                tier_after: v.tier_after.as_str().to_string(),
                flows: v.flows,
                note: v.note,
            })
            .collect(),
    }
}

pub fn finding_counts_to_pb(c: FindingCounts) -> pb::FindingCounts {
    pb::FindingCounts {
        total: c.total,
        open: c.open,
        info: c.by_severity[0],
        low: c.by_severity[1],
        medium: c.by_severity[2],
        high: c.by_severity[3],
        critical: c.by_severity[4],
        confirmed: c.by_tier[Tier::Confirmed as usize],
        likely: c.by_tier[Tier::Likely as usize],
        tentative: c.by_tier[Tier::Tentative as usize],
        refuted: c.by_tier[Tier::Refuted as usize],
    }
}

pub fn check_to_pb(c: CheckView) -> pb::CheckInfo {
    pb::CheckInfo {
        source: name(&c.info.source),
        dedup: name(&c.info.dedup),
        severity: c.info.severity.as_str().to_string(),
        confidence: c.info.confidence.as_str().to_string(),
        id: c.info.id,
        name: c.info.name,
        description: c.info.description,
        remediation: c.info.remediation,
        docs: c.info.docs,
        enabled: c.enabled,
        zap_ids: c.info.zap_ids,
        cwe: c.info.taxonomy.cwe,
        wasc: c.info.taxonomy.wasc,
        references: c.info.taxonomy.references,
    }
}

pub fn passive_status_to_pb(s: PassiveStatus) -> pb::PassiveScanStatusReply {
    pb::PassiveScanStatusReply {
        checks_enabled: s.checks_enabled as u32,
        checks_total: s.checks_total as u32,
        queue_capacity: s.queue_capacity as u32,
        queued: s.queued,
        scanned: s.scanned,
        skipped: s.skipped,
        dropped: s.dropped,
        issues: s.issues,
        new_findings: s.new_findings,
        errors: s.errors,
        rescan_cursor: s.rescan_cursor,
        findings: Some(finding_counts_to_pb(s.findings)),
    }
}

pub fn rescan_to_pb(p: RescanProgress) -> pb::RescanPassiveReply {
    pb::RescanPassiveReply {
        processed: p.processed,
        scanned: p.scanned,
        issues: p.issues,
        new_findings: p.new_findings,
        remaining: p.remaining,
        cursor: p.cursor,
    }
}

pub fn report_to_pb(r: Report) -> pb::GenerateReportReply {
    pb::GenerateReportReply {
        format: r.format.extension().to_string(),
        media_type: r.media_type.to_string(),
        findings: r.findings as u32,
        content: r.content,
        below_min_tier: r.below_min_tier as u32,
        components: r.components as u32,
    }
}

/// A report's lowest tier in its body: empty is `likely` (lower tiers go
/// in the appendix), `all` every tier.
pub fn min_tier_from_pb(name: &str) -> Result<Tier, Error> {
    match name.trim() {
        "" => Ok(Tier::Likely),
        n if n.eq_ignore_ascii_case("all") => Ok(Tier::Refuted),
        n => Tier::parse(n),
    }
}

fn session_sel(p: Option<String>) -> Option<oxytalon_core::session::SessionSel> {
    p.map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(oxytalon_core::session::SessionSel::named)
}

pub fn crawl_spec_from_pb(r: pb::StartCrawlRequest) -> oxytalon_core::crawl::CrawlSpec {
    let d = oxytalon_core::crawl::CrawlSpec::default();
    oxytalon_core::crawl::CrawlSpec {
        seeds: r.seeds,
        max_depth: if r.max_depth == 0 {
            d.max_depth
        } else {
            r.max_depth
        },
        max_pages: if r.max_pages == 0 {
            d.max_pages
        } else {
            r.max_pages as usize
        },
        per_host: r.per_host as usize,
        same_host: r.same_host,
        extra_hosts: r.extra_hosts,
        include_forms: r.include_forms,
        submit_forms: r.submit_forms,
        follow_robots: r.follow_robots,
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
    }
}

pub fn browser_crawl_spec_from_pb(
    r: pb::StartBrowserCrawlRequest,
) -> oxytalon_core::browser_crawl::BrowserCrawlSpec {
    let d = oxytalon_core::browser_crawl::BrowserCrawlSpec::default();
    let or = |v: u64, d: u64| if v == 0 { d } else { v };
    oxytalon_core::browser_crawl::BrowserCrawlSpec {
        seeds: r.seeds,
        max_states: or(r.max_states, d.max_states as u64) as usize,
        max_depth: if r.max_depth == 0 {
            d.max_depth
        } else {
            r.max_depth
        },
        max_actions_per_state: or(r.max_actions_per_state, d.max_actions_per_state as u64) as usize,
        same_host: r.same_host,
        extra_hosts: r.extra_hosts,
        fill_forms: r.fill_forms,
        submit_posts: r.submit_posts,
        form_values: r
            .form_values
            .into_iter()
            .map(|v| oxytalon_core::browser_crawl::FormValue {
                name: v.name.trim().to_lowercase(),
                value: v.value,
            })
            .collect(),
        max_requests: or(r.max_requests, d.max_requests),
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        action_timeout_ms: or(r.action_timeout_ms, d.action_timeout_ms),
        quiet_ms: or(r.quiet_ms, d.quiet_ms),
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
        js_seeds: r.js_seeds,
        load_assets: r.load_assets,
    }
}

pub fn dom_scan_spec_from_pb(r: pb::StartDomScanRequest) -> oxytalon_core::dom_scan::DomScanSpec {
    let d = oxytalon_core::dom_scan::DomScanSpec::default();
    let or = |v: u64, d: u64| if v == 0 { d } else { v };
    oxytalon_core::dom_scan::DomScanSpec {
        urls: r.urls,
        max_pages: or(r.max_pages, d.max_pages as u64) as usize,
        per_page: or(r.per_page, d.per_page as u64) as usize,
        max_requests: or(r.max_requests, d.max_requests),
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        nav_timeout_ms: or(r.nav_timeout_ms, d.nav_timeout_ms),
        quiet_ms: or(r.quiet_ms, d.quiet_ms),
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
    }
}

pub fn browser_crawl_settings_to_pb(
    list: oxytalon_core::browser_crawl::DoNotClick,
) -> pb::BrowserCrawlSettings {
    pb::BrowserCrawlSettings {
        do_not_click: list.words,
        default_do_not_click: oxytalon_core::browser_crawl::DEFAULT_DO_NOT_CLICK
            .iter()
            .map(|w| w.to_string())
            .collect(),
    }
}

pub fn discover_spec_from_pb(
    r: pb::StartDiscoveryRequest,
) -> Result<oxytalon_core::discover::DiscoverSpec, Error> {
    let d = oxytalon_core::discover::DiscoverSpec::default();
    let lists = r
        .lists
        .iter()
        .map(|l| {
            oxytalon_core::discover::List::parse(l).ok_or_else(|| {
                Error::invalid(format!(
                    "unknown list {l:?}: dirs, files, config, api or backups"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(oxytalon_core::discover::DiscoverSpec {
        urls: r.urls,
        lists,
        words: r.words,
        extensions: r.extensions,
        observed: r.observed.unwrap_or(d.observed),
        params: r.params.unwrap_or(d.params),
        routes: r.routes.unwrap_or(d.routes),
        max_depth: r.max_depth.unwrap_or(d.max_depth),
        max_requests: if r.max_requests == 0 {
            d.max_requests
        } else {
            usize::try_from(r.max_requests).unwrap_or(usize::MAX)
        },
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_duration_ms: r.max_duration_ms,
        exclude: r.exclude,
        session: session_sel(r.session_profile),
        seclists: seclists_size_from_pb(&r.seclists)?,
    })
}

fn raw_target(raw: pb::RawTarget) -> Result<ActiveTargetSel, Error> {
    let http_version = if raw.http_version.is_empty() {
        None
    } else {
        Some(http_version_from_str(&raw.http_version)?)
    };
    Ok(ActiveTargetSel::Raw {
        url: raw.url,
        request: raw.request,
        sni: raw.sni,
        http_version,
    })
}

pub fn mine_spec_from_pb(r: pb::StartMineRequest) -> Result<oxytalon_core::mine::MineSpec, Error> {
    use pb::start_mine_request::Targets;
    let d = oxytalon_core::mine::MineSpec::default();
    let targets = match r.targets {
        Some(Targets::Flows(f)) => ActiveTargetSel::Flows(f.ids),
        Some(Targets::Subtree(s)) => ActiveTargetSel::Subtree {
            host: s.host,
            path: s.path,
        },
        Some(Targets::Api(a)) => api_target(a),
        Some(Targets::Raw(raw)) => raw_target(raw)?,
        None => {
            return Err(Error::invalid(
                "mining needs targets (flows, subtree, raw or api)",
            ));
        }
    };
    let locations = r
        .locations
        .iter()
        .map(|l| {
            oxytalon_core::mine::LocationKind::parse(l).ok_or_else(|| {
                Error::invalid(format!(
                    "unknown place {l:?}: query, form, json, header or cookie"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(oxytalon_core::mine::MineSpec {
        targets,
        locations,
        params: r.params,
        headers: r.headers,
        cookies: r.cookies,
        builtin: r.builtin.unwrap_or(d.builtin),
        learned: r.learned.unwrap_or(d.learned),
        seclists: seclists_size_from_pb(&r.seclists)?,
        values: r.values,
        per_endpoint: usize::try_from(r.per_endpoint).unwrap_or(usize::MAX),
        max_requests: usize::try_from(r.max_requests).unwrap_or(usize::MAX),
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
        cache: r.cache,
        verification: verify_level(&r.verification)?,
        pool: Some(r.pool).filter(|p| !p.is_empty()),
    })
}

pub fn oauth_redirect_spec_from_pb(
    r: pb::StartOAuthRedirectRequest,
) -> Result<oxytalon_core::oauth_redirect::OauthRedirectSpec, Error> {
    let d = oxytalon_core::oauth_redirect::OauthRedirectSpec::default();
    Ok(oxytalon_core::oauth_redirect::OauthRedirectSpec {
        authorize_url: r.authorize_url,
        params: Vec::new(),
        redirect_uri: r.redirect_uri.filter(|s| !s.trim().is_empty()),
        attacker_host: r.attacker_host,
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_requests: if r.max_requests == 0 {
            d.max_requests
        } else {
            r.max_requests
        },
        timeout_ms: if r.timeout_ms == 0 {
            d.timeout_ms
        } else {
            r.timeout_ms
        },
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
    })
}

pub fn smuggle_spec_from_pb(
    r: pb::StartSmuggleScanRequest,
) -> Result<oxytalon_core::smuggle::SmuggleSpec, Error> {
    use pb::start_smuggle_scan_request::Targets;
    let d = oxytalon_core::smuggle::SmuggleSpec::default();
    let targets = match r.targets {
        Some(Targets::Flows(f)) => ActiveTargetSel::Flows(f.ids),
        Some(Targets::Subtree(s)) => ActiveTargetSel::Subtree {
            host: s.host,
            path: s.path,
        },
        Some(Targets::Api(a)) => api_target(a),
        Some(Targets::Raw(raw)) => raw_target(raw)?,
        None => {
            return Err(Error::invalid(
                "a smuggle scan needs targets (flows, subtree, raw or api)",
            ));
        }
    };
    Ok(oxytalon_core::smuggle::SmuggleSpec {
        targets,
        techniques: r
            .techniques
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_requests: if r.max_requests == 0 {
            d.max_requests
        } else {
            r.max_requests
        },
        per_endpoint: if r.per_endpoint == 0 {
            d.per_endpoint
        } else {
            usize::try_from(r.per_endpoint).unwrap_or(usize::MAX)
        },
        timing_timeout_ms: if r.timing_timeout_ms == 0 {
            d.timing_timeout_ms
        } else {
            r.timing_timeout_ms
        },
        diff_timeout_ms: if r.diff_timeout_ms == 0 {
            d.diff_timeout_ms
        } else {
            r.diff_timeout_ms
        },
        verify_rounds: if r.verify_rounds == 0 {
            d.verify_rounds
        } else {
            usize::try_from(r.verify_rounds).unwrap_or(usize::MAX)
        },
        max_duration_ms: r.max_duration_ms,
        pool: Some(r.pool).filter(|p| !p.is_empty()),
    })
}

pub fn smuggle_technique_info_to_pb(
    t: oxytalon_core::smuggle::TechniqueInfo,
) -> pb::SmuggleTechniqueInfo {
    pb::SmuggleTechniqueInfo {
        id: t.id,
        label: t.label,
        description: t.description,
        cwe: t.cwe,
    }
}

pub fn upload_spec_from_pb(
    r: pb::StartUploadScanRequest,
) -> Result<oxytalon_core::upload::UploadSpec, Error> {
    use pb::start_upload_scan_request::Targets;
    let d = oxytalon_core::upload::UploadSpec::default();
    let targets = match r.targets {
        Some(Targets::Flows(f)) => ActiveTargetSel::Flows(f.ids),
        Some(Targets::Subtree(s)) => ActiveTargetSel::Subtree {
            host: s.host,
            path: s.path,
        },
        Some(Targets::Api(a)) => api_target(a),
        Some(Targets::Raw(raw)) => raw_target(raw)?,
        None => {
            return Err(Error::invalid(
                "an upload scan needs targets (flows, subtree, raw or api)",
            ));
        }
    };
    Ok(oxytalon_core::upload::UploadSpec {
        targets,
        field: Some(r.field).filter(|f| !f.trim().is_empty()),
        techniques: r
            .techniques
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        strength: if r.strength.trim().is_empty() {
            d.strength
        } else {
            active_strength(&r.strength)?
        },
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_requests: if r.max_requests == 0 {
            d.max_requests
        } else {
            r.max_requests
        },
        timeout_ms: if r.timeout_ms == 0 {
            d.timeout_ms
        } else {
            r.timeout_ms
        },
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
    })
}

pub fn upload_technique_info_to_pb(
    t: oxytalon_core::upload::TechniqueInfo,
) -> pb::UploadTechniqueInfo {
    pb::UploadTechniqueInfo {
        id: t.id.to_string(),
        title: t.title.to_string(),
        description: t.description.to_string(),
        needs_oast: t.needs_oast,
    }
}

pub fn js_map_fetch_spec_from_pb(
    r: pb::StartJsMapFetchRequest,
) -> oxytalon_core::jsmap_fetch::JsMapFetchSpec {
    let d = oxytalon_core::jsmap_fetch::JsMapFetchSpec::default();
    oxytalon_core::jsmap_fetch::JsMapFetchSpec {
        assets: r
            .assets
            .into_iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect(),
        host: r.host.filter(|h| !h.trim().is_empty()),
        guess: r.guess,
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_requests: if r.max_requests == 0 {
            d.max_requests
        } else {
            r.max_requests
        },
        timeout_ms: if r.timeout_ms == 0 {
            d.timeout_ms
        } else {
            r.timeout_ms
        },
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
        resolved: None,
    }
}

pub fn js_chunk_fetch_spec_from_pb(
    r: pb::StartJsChunkFetchRequest,
) -> oxytalon_core::jschunk_fetch::JsChunkFetchSpec {
    let d = oxytalon_core::jschunk_fetch::JsChunkFetchSpec::default();
    oxytalon_core::jschunk_fetch::JsChunkFetchSpec {
        assets: r
            .assets
            .into_iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect(),
        host: r.host.filter(|h| !h.trim().is_empty()),
        retry: r.retry,
        follow: r.follow.unwrap_or(d.follow),
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_requests: if r.max_requests == 0 {
            d.max_requests
        } else {
            r.max_requests
        },
        timeout_ms: if r.timeout_ms == 0 {
            d.timeout_ms
        } else {
            r.timeout_ms
        },
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
        resolved: None,
    }
}

/// A retest's spec. Findings by id win over the filter; without either the
/// engine refuses it.
pub fn retest_spec_from_pb(
    r: pb::StartRetestRequest,
) -> Result<oxytalon_core::retest::RetestSpec, Error> {
    let d = oxytalon_core::retest::RetestSpec::default();
    let filter = if r.finding_ids.is_empty() {
        r.filter
            .map(|f| finding_filter_from_pb(Some(f), 0, 0))
            .transpose()?
    } else {
        None
    };
    Ok(oxytalon_core::retest::RetestSpec {
        findings: r.finding_ids,
        filter,
        level: verify_level(&r.level)?,
        mark_fixed: r.mark_fixed,
        allow_unsafe: r.allow_unsafe,
        rate: if r.rate_per_s <= 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        max_requests: if r.max_requests == 0 {
            d.max_requests
        } else {
            r.max_requests
        },
        timeout_ms: if r.timeout_ms == 0 {
            d.timeout_ms
        } else {
            r.timeout_ms
        },
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
        resolved: None,
    })
}

pub fn miner_input_to_pb(i: oxytalon_core::mine::MinerInput) -> pb::MinerInput {
    pb::MinerInput {
        id: i.id,
        scheme: i.scheme,
        host: i.host,
        port: u32::from(i.port),
        method: i.method,
        path: i.path,
        location: i.location,
        name: i.name,
        value: i.value,
        signal: i.signal,
        reason: i.reason,
        flow_id: i.flow_id,
        job_id: i.job_id,
        seen: i.seen,
        first_ms: i.first_ms,
        last_ms: i.last_ms,
    }
}

pub fn miner_word_to_pb(w: oxytalon_core::mine::MinerWord) -> pb::MinerWord {
    pb::MinerWord {
        kind: w.kind,
        name: w.name,
        host: w.host,
        seen: w.seen,
        first_ms: w.first_ms,
        last_ms: w.last_ms,
    }
}

pub fn miner_auto_to_pb(s: oxytalon_core::mine_auto::MinerAuto) -> pb::MinerAutoSettings {
    pb::MinerAutoSettings {
        enabled: s.enabled,
        rate_per_s: s.rate,
        per_endpoint: s.per_endpoint as u64,
        daily_cap: s.daily_cap,
        remine_days: s.remine_days,
        methods: s.methods,
        locations: s.locations.iter().map(|l| l.as_str().to_string()).collect(),
        seclists: s
            .seclists
            .map(|z| z.as_str().to_string())
            .unwrap_or_default(),
    }
}

/// Zero and empty fields take the defaults; the engine checks the rest.
pub fn miner_auto_from_pb(
    r: pb::MinerAutoSettings,
) -> Result<oxytalon_core::mine_auto::MinerAuto, Error> {
    let d = oxytalon_core::mine_auto::MinerAuto::default();
    let locations = r
        .locations
        .iter()
        .map(|l| {
            oxytalon_core::mine::LocationKind::parse(l).ok_or_else(|| {
                Error::invalid(format!(
                    "unknown place {l:?}: query, form, json, header or cookie"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(oxytalon_core::mine_auto::MinerAuto {
        enabled: r.enabled,
        rate: if r.rate_per_s == 0.0 {
            d.rate
        } else {
            r.rate_per_s
        },
        per_endpoint: if r.per_endpoint == 0 {
            d.per_endpoint
        } else {
            usize::try_from(r.per_endpoint).unwrap_or(usize::MAX)
        },
        daily_cap: if r.daily_cap == 0 {
            d.daily_cap
        } else {
            r.daily_cap
        },
        remine_days: r.remine_days,
        methods: if r.methods.is_empty() {
            d.methods
        } else {
            r.methods
        },
        locations,
        seclists: seclists_size_from_pb(&r.seclists)?,
    })
}

pub fn miner_auto_status_to_pb(
    s: oxytalon_core::mine_auto::MinerAutoStatus,
) -> pb::MinerAutoStatus {
    pb::MinerAutoStatus {
        settings: Some(miner_auto_to_pb(s.settings)),
        queued: s.queued,
        used_today: s.used_today,
        job_id: s.job_id,
        idle: s.idle.unwrap_or_default(),
    }
}

pub fn miner_endpoint_to_pb(e: oxytalon_core::mine_auto::MinerEndpoint) -> pb::MinerEndpoint {
    pb::MinerEndpoint {
        host: e.host,
        port: u32::from(e.port),
        method: e.method,
        route: e.route,
        flow_id: e.flow_id,
        state: e.state,
        queued_ms: e.queued_ms,
        mined_ms: e.mined_ms,
        job_id: e.job_id,
    }
}

/// `""` is none; else small, medium or large.
pub fn seclists_size_from_pb(s: &str) -> Result<Option<oxytalon_core::wordlists::Size>, Error> {
    if s.trim().is_empty() {
        return Ok(None);
    }
    oxytalon_core::wordlists::Size::parse(s)
        .map(Some)
        .ok_or_else(|| {
            Error::invalid(format!(
                "unknown SecLists size {s:?}: small, medium or large"
            ))
        })
}

pub fn wordlist_settings_to_pb(
    s: oxytalon_core::wordlists::WordlistSettings,
) -> pb::WordlistSettings {
    pb::WordlistSettings {
        dirs: s.dirs.iter().map(|d| path_text(d)).collect(),
        env: s.env.as_deref().map(path_text).unwrap_or_default(),
        searched: s.searched.iter().map(|d| path_text(d)).collect(),
        root: s.root.as_deref().map(path_text).unwrap_or_default(),
        lists: s
            .lists
            .into_iter()
            .map(|l| pb::WordlistInfo {
                kind: l.kind.as_str().into(),
                size: l.size.as_str().into(),
                files: l.files.iter().map(|f| path_text(f)).collect(),
                complete: l.complete,
            })
            .collect(),
    }
}

pub fn capture_spec_from_pb(
    r: pb::StartSequencerCaptureRequest,
) -> Result<oxytalon_core::sequencer::CaptureSpec, Error> {
    use oxytalon_core::sequencer as sq;
    let location = sq::Location::parse(&r.location).ok_or_else(|| {
        Error::invalid(format!(
            "unknown token location {:?}: cookie, header or body",
            r.location
        ))
    })?;
    Ok(sq::CaptureSpec {
        source: job_source_from_pb(r.source)?,
        extract: sq::Extract {
            location,
            name: r.name,
            regex: r.regex.filter(|x| !x.trim().is_empty()),
        },
        samples: if r.samples == 0 {
            sq::DEFAULT_SAMPLES
        } else {
            r.samples
        },
        rate: if r.rate_per_s <= 0.0 {
            sq::DEFAULT_RATE
        } else {
            r.rate_per_s
        },
        concurrency: r.concurrency.max(1),
        strip_cookies: !r.keep_cookies,
        record_all: r.record_all,
        max_duration_ms: r.max_duration_ms,
        session: session_sel(r.session_profile),
    })
}

pub fn compare_options_from_pb(
    o: Option<pb::CompareOptions>,
) -> oxytalon_core::compare::CompareOptions {
    let o = o.unwrap_or_default();
    oxytalon_core::compare::CompareOptions {
        defaults: !o.strict,
        ignore_patterns: o.ignore_patterns,
        ignore_keys: o.ignore_keys,
        ignore_headers: o.ignore_headers,
        timing_ms: if o.timing_ms == 0 {
            oxytalon_core::compare::CompareOptions::default().timing_ms
        } else {
            o.timing_ms
        },
    }
}

pub fn identity_spec_from_pb(
    r: pb::CompareIdentitiesRequest,
) -> Result<oxytalon_core::compare::IdentitySpec, Error> {
    Ok(oxytalon_core::compare::IdentitySpec {
        source: job_source_from_pb(r.source)?,
        identities: r
            .identities
            .into_iter()
            .map(|i| i.trim().to_string())
            .filter(|i| !i.is_empty())
            .collect(),
        baseline: r.baseline_profile.filter(|p| !p.trim().is_empty()),
        repeat: r.repeat.max(1),
        options: compare_options_from_pb(r.options),
    })
}

pub fn compare_report_to_pb(r: &oxytalon_core::compare::CompareReport) -> pb::CompareReply {
    pb::CompareReply {
        report_json: serde_json::to_string(r).unwrap_or_default(),
        target: r.target.clone(),
        rows: r
            .rows
            .iter()
            .map(|x| pb::CompareRow {
                label: x.label.clone(),
                flow_ids: x.flow_ids.clone(),
                status: x.status.map(u32::from),
                verdict: x
                    .comparison
                    .as_ref()
                    .map_or("baseline", |c| c.verdict.as_str())
                    .to_string(),
                differs: x
                    .comparison
                    .as_ref()
                    .map(|c| c.differs.iter().map(|d| d.as_str().to_string()).collect())
                    .unwrap_or_default(),
                similarity: x.comparison.as_ref().map_or(1.0, |c| c.similarity),
                summary: x
                    .comparison
                    .as_ref()
                    .map(|c| c.summary.clone())
                    .unwrap_or_default(),
                median_ms: x.median_ms,
                error: x.error.clone(),
            })
            .collect(),
    }
}

pub fn analysis_to_pb(a: &oxytalon_core::sequencer::Analysis) -> pb::AnalyzeTokensReply {
    pb::AnalyzeTokensReply {
        analysis_json: serde_json::to_string(a).unwrap_or_default(),
        samples: a.samples as u64,
        effective_bits: a.effective_bits,
        rating: a.rating.label().to_string(),
        summary: a.summary.clone(),
    }
}

/// A `session_profile` field as a selection (empty means none).
pub fn session_sel_from_pb(p: Option<String>) -> Option<oxytalon_core::session::SessionSel> {
    session_sel(p)
}

pub fn session_rule_to_pb(r: &oxytalon_core::session::SessionRule) -> pb::SessionRule {
    pb::SessionRule {
        id: r.id,
        kind: r.kind.as_str().into(),
        variable: r.variable.clone(),
        location: r.location.as_str().into(),
        name: r.name.clone(),
        group: r.group,
        raw: r.raw,
        enabled: r.enabled,
        text: r.describe(),
    }
}

/// A rule from the wire: typed fields, or a `VAR=LOCATION:NAME` spec in
/// `text` when `location` is empty. `default_kind` applies when `kind` is empty.
pub fn session_rule_from_pb(
    r: pb::SessionRule,
    default_kind: oxytalon_core::session::SessionRuleKind,
) -> Result<oxytalon_core::session::SessionRule, Error> {
    use oxytalon_core::session::{Location, SessionRule, SessionRuleKind};
    let kind = if r.kind.is_empty() {
        default_kind
    } else {
        SessionRuleKind::parse(&r.kind)?
    };
    let mut rule = if r.location.is_empty() {
        SessionRule::parse_spec(kind, &r.text)?
    } else {
        SessionRule {
            id: 0,
            enabled: true,
            kind,
            variable: r.variable,
            location: Location::parse(&r.location)?,
            name: r.name,
            group: r.group,
            raw: false,
        }
    };
    rule.raw = r.raw;
    if r.location.is_empty() && r.group != 0 {
        rule.group = r.group;
    }
    rule.validate()?;
    Ok(rule)
}

pub fn session_to_pb(p: oxytalon_core::session::SessionProfile) -> pb::SessionProfile {
    pb::SessionProfile {
        id: p.id,
        name: p.name,
        rules: p.config.rules.iter().map(session_rule_to_pb).collect(),
        macros: p
            .config
            .macros
            .iter()
            .map(|m| pb::SessionMacro {
                name: m.name.clone(),
                trigger: m.trigger.text(),
                steps: m
                    .steps
                    .iter()
                    .map(|s| pb::SessionMacroStep {
                        target: s.url(),
                        sni: s.sni.clone(),
                        http_version: s.http_version.as_str().into(),
                        request: s.request.clone(),
                        request_line: s.first_line(),
                    })
                    .collect(),
                extract: m.extract.iter().map(session_rule_to_pb).collect(),
            })
            .collect(),
        track_hosts: p.config.track_hosts,
        use_jar: p.config.use_jar,
        cookies: p
            .state
            .jar
            .cookies
            .into_iter()
            .map(|c| pb::SessionCookie {
                name: c.name,
                value: c.value,
                domain: c.domain,
                host_only: c.host_only,
                path: c.path,
                secure: c.secure,
                http_only: c.http_only,
                expires_ms: c.expires_ms,
                created_ms: c.created_ms,
            })
            .collect(),
        variables: p
            .state
            .vars
            .into_iter()
            .map(|(name, v)| pb::SessionVariable {
                name,
                value: v.value,
                updated_ms: v.updated_ms,
                source: v.source,
            })
            .collect(),
        sent: p
            .state
            .sent
            .into_iter()
            .map(|s| pb::SessionSent {
                what: s.what.to_string(),
                to: s.to,
                by: s.by,
                at_ms: s.at_ms,
            })
            .collect(),
        requests: p.state.requests,
        created_ms: p.created_ms,
        updated_ms: p.updated_ms,
        credential_json: p
            .config
            .credential
            .as_ref()
            .and_then(|c| serde_json::to_string(c).ok())
            .unwrap_or_default(),
        secrets: p.secrets,
        locked: p.locked.unwrap_or_default(),
        has_token: p.has_token,
        token_json: p
            .state
            .token
            .as_ref()
            .and_then(|t| serde_json::to_string(t).ok())
            .unwrap_or_default(),
        signer_json: p
            .config
            .signer
            .as_ref()
            .and_then(|sg| serde_json::to_string(sg).ok())
            .unwrap_or_default(),
        resign_hosts: p.config.resign_hosts.clone(),
        check: p.config.check.as_ref().map(|c| pb::SessionCheck {
            step: Some(pb::SessionMacroStep {
                target: c.step.url(),
                sni: c.step.sni.clone(),
                http_version: c.step.http_version.as_str().into(),
                request: c.step.request.clone(),
                request_line: c.step.first_line(),
            }),
            expect: c.expect.as_str().into(),
            statuses: c.statuses.iter().map(|s| u32::from(*s)).collect(),
            pattern: c.pattern.clone(),
            every: c.every,
            login: c.login.clone(),
            text: c.describe(),
        }),
    }
}

pub fn session_change_from_pb(
    c: Option<pb::update_session_profile_request::Change>,
) -> Result<oxytalon_core::session::SessionChange, Error> {
    use oxytalon_core::session::{SessionChange, SessionRuleKind, Trigger};
    use pb::update_session_profile_request::Change as C;
    Ok(match c {
        None => return Err(Error::invalid("say what to change")),
        Some(C::AddRule(r)) => {
            SessionChange::AddRule(session_rule_from_pb(r, SessionRuleKind::Extract)?)
        }
        Some(C::RemoveRule(id)) => SessionChange::RemoveRule(id),
        Some(C::AddMacro(m)) => SessionChange::AddMacro {
            name: m.name,
            trigger: Trigger::parse(if m.trigger.is_empty() {
                "before"
            } else {
                &m.trigger
            })?,
            steps: m
                .steps
                .into_iter()
                .map(|s| job_source_from_pb(Some(s)))
                .collect::<Result<_, _>>()?,
            extract: m
                .extract
                .into_iter()
                .map(|r| session_rule_from_pb(r, SessionRuleKind::Extract))
                .collect::<Result<_, _>>()?,
        },
        Some(C::RemoveMacro(m)) => SessionChange::RemoveMacro(m),
        Some(C::ClearJar(true)) => SessionChange::ClearJar,
        Some(C::ClearJar(false)) => return Err(Error::invalid("clear_jar must be true")),
        Some(C::SeedJarFromFlow(f)) => SessionChange::SeedJar(f),
        Some(C::SetVariable(v)) => SessionChange::SetVariable {
            name: v.name,
            value: v.value,
        },
        Some(C::SetTrackHosts(h)) => SessionChange::SetTracking(h.hosts),
        Some(C::UseJar(on)) => SessionChange::UseJar(on),
        Some(C::SetCredential(c)) if c.json.trim().is_empty() => SessionChange::SetCredential(None),
        Some(C::SetCredential(c)) => SessionChange::SetCredential(Some(
            serde_json::from_str(&c.json)
                .map_err(|e| Error::invalid(format!("invalid credential: {e}")))?,
        )),
        Some(C::SetSecret(s)) => SessionChange::SetSecret {
            name: s.name,
            value: s.value,
        },
        Some(C::ClearToken(true)) => SessionChange::ClearToken,
        Some(C::ForgetSent(true)) => SessionChange::ForgetSent,
        Some(C::ForgetSent(false)) => return Err(Error::invalid("forget_sent must be true")),
        Some(C::ClearToken(false)) => return Err(Error::invalid("clear_token must be true")),
        Some(C::SetSigner(sg)) if sg.json.trim().is_empty() => SessionChange::SetSigner(None),
        Some(C::SetSigner(sg)) => SessionChange::SetSigner(Some(
            serde_json::from_str(&sg.json)
                .map_err(|e| Error::invalid(format!("invalid signer: {e}")))?,
        )),
        Some(C::SetResignHosts(h)) => SessionChange::SetResignHosts(h.hosts),
        Some(C::SetCheck(c)) => {
            let statuses = c
                .statuses
                .iter()
                .map(|s| {
                    u16::try_from(*s).map_err(|_| Error::invalid(format!("invalid status {s}")))
                })
                .collect::<Result<_, _>>()?;
            SessionChange::SetCheck(Some(Box::new(oxytalon_core::session::CheckSpec {
                step: job_source_from_pb(c.step)?,
                expect: oxytalon_core::session::SessionCheckExpect::parse(
                    if c.expect.is_empty() {
                        "logged_in"
                    } else {
                        &c.expect
                    },
                )?,
                statuses,
                pattern: c.pattern.filter(|p| !p.is_empty()),
                every: c.every,
                login: c.login,
            })))
        }
        Some(C::RemoveCheck(true)) => SessionChange::SetCheck(None),
        Some(C::RemoveCheck(false)) => return Err(Error::invalid("remove_check must be true")),
    })
}

pub fn check_run_to_pb(r: oxytalon_core::session::CheckRun) -> pb::RunSessionCheckReply {
    let m = macro_run_to_pb(oxytalon_core::session::MacroRun {
        profile: r.profile,
        macro_name: String::new(),
        steps: r.steps,
        extracted: r.extracted,
        session: r.session,
    });
    pb::RunSessionCheckReply {
        logged_in: r.logged_in,
        status: r.status.map(u32::from),
        flow_id: r.flow_id,
        error: r.error,
        relogged_in: r.relogged_in,
        logged_in_after: r.logged_in_after,
        steps: m.steps,
        extracted: m.extracted,
        profile: m.profile,
    }
}

pub fn macro_run_to_pb(r: oxytalon_core::session::MacroRun) -> pb::RunSessionMacroReply {
    pb::RunSessionMacroReply {
        steps: r
            .steps
            .into_iter()
            .map(|s| pb::SessionStepRun {
                r#macro: s.macro_name,
                step: s.step,
                url: s.url,
                request_line: s.request_line,
                flow_id: s.flow_id,
                status: s.status.map(u32::from),
                error: s.error,
                refused: s.refused,
            })
            .collect(),
        extracted: r
            .extracted
            .into_iter()
            .map(|e| pb::SessionExtracted {
                variable: e.variable,
                value: e.value,
                rule: e.rule,
                flow_id: e.flow_id,
            })
            .collect(),
        profile: Some(session_to_pb(r.session)),
    }
}

pub fn session_link_to_pb(l: oxytalon_core::session::SessionFlowLink) -> pb::SessionFlowLink {
    pb::SessionFlowLink {
        flow_id: l.flow_id,
        main_flow_id: l.main_flow_id,
        profile: l.profile,
        r#macro: l.macro_name,
        step: l.step,
        role: l.role,
    }
}

// Templates.

pub fn template_filter_from_pb(f: Option<pb::TemplateFilter>) -> Result<TemplateFilter, Error> {
    let f = f.unwrap_or_default();
    let lower = |v: &[String]| -> Vec<String> {
        split_list(v)
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect()
    };
    Ok(TemplateFilter {
        ids: split_list(&f.ids),
        tags: lower(&f.tags),
        exclude_tags: lower(&f.exclude_tags),
        include_tags: lower(&f.include_tags),
        severities: split_list(&f.severities)
            .iter()
            .map(|s| {
                TemplateSeverity::parse(s).ok_or_else(|| {
                    Error::invalid(format!(
                        "unknown severity {s:?}; use info, low, medium, high or critical"
                    ))
                })
            })
            .collect::<Result<_, _>>()?,
        authors: split_list(&f.authors),
    })
}

fn reasons_to_pb(r: Vec<(String, usize)>) -> Vec<pb::ReasonCount> {
    r.into_iter()
        .map(|(reason, n)| pb::ReasonCount {
            reason,
            count: n as u64,
        })
        .collect()
}

fn paths_from_pb(v: &[String]) -> Vec<PathBuf> {
    v.iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn path_text(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

pub fn template_paths_from_pb(v: &[String]) -> Vec<PathBuf> {
    paths_from_pb(v)
}

pub fn template_check_to_pb(c: TemplateCheck) -> pb::CheckTemplatesReply {
    pb::CheckTemplatesReply {
        files: c.files as u64,
        loaded: c.loaded as u64,
        skipped: reasons_to_pb(c.skipped),
        errors: c
            .errors
            .into_iter()
            .map(|e| pb::TemplateLoadError {
                file: path_text(&e.file),
                line: e.line,
                id: e.id,
                message: e.message,
            })
            .collect(),
        error_count: c.error_count as u64,
        truncated: c.truncated,
    }
}

pub fn template_info_to_pb(t: TemplateView) -> pb::TemplateInfo {
    pb::TemplateInfo {
        id: t.id,
        name: t.name,
        severity: t.severity,
        authors: t.authors,
        tags: t.tags,
        description: t.description,
        references: t.references,
        cve_ids: t.classification.cve_ids,
        cwe_ids: t.classification.cwe_ids,
        cvss_score: t.classification.cvss_score,
        cvss_metrics: t.classification.cvss_metrics,
        file: path_text(&t.file),
        requests: t.requests,
        methods: t.methods,
    }
}

pub fn template_listing_to_pb(l: TemplateListing) -> pb::ListTemplatesReply {
    pb::ListTemplatesReply {
        dirs: l.dirs.iter().map(|d| path_text(d)).collect(),
        templates: l.templates.into_iter().map(template_info_to_pb).collect(),
        total: l.total as u64,
        loaded: l.loaded as u64,
        filtered: reasons_to_pb(l.filtered),
        skipped: reasons_to_pb(l.skipped),
        errors: l.errors as u64,
    }
}

pub fn template_scan_spec_from_pb(
    r: pb::StartTemplateScanRequest,
) -> Result<TemplateScanSpec, Error> {
    let d = TemplateLimits::default();
    let l = r.limits.unwrap_or_default();
    let t = r.targets.unwrap_or_default();
    Ok(TemplateScanSpec {
        dirs: paths_from_pb(&r.dirs),
        filter: template_filter_from_pb(r.filter)?,
        targets: TemplateTargets {
            urls: split_list(&t.urls),
            from_sitemap: t.from_sitemap,
            hosts: split_list(&t.hosts),
            api: t.api,
        },
        limits: TemplateLimits {
            concurrency: if l.concurrency == 0 {
                d.concurrency
            } else {
                l.concurrency
            },
            rate_per_s: if l.rate_per_s == 0.0 {
                d.rate_per_s
            } else {
                l.rate_per_s
            },
            per_host: if l.per_host == 0 {
                d.per_host
            } else {
                l.per_host
            },
            max_requests: if l.max_requests == 0 {
                d.max_requests
            } else {
                l.max_requests
            },
            timeout_ms: if l.timeout_ms == 0 {
                d.timeout_ms
            } else {
                u64::from(l.timeout_ms)
            },
        },
        resolved: None,
        verification: verify_level(&r.verification)?,
        pool: Some(r.pool).filter(|p| !p.is_empty()),
        session: session_sel(r.session_profile),
    })
}

pub fn template_settings_to_pb(s: TemplateSettings) -> pb::TemplateSettings {
    pb::TemplateSettings {
        dirs: s.dirs.iter().map(|d| path_text(d)).collect(),
        project_dir: path_text(&s.project_dir),
        project_dir_exists: s.project_dir_exists,
    }
}

// --- Network settings ---

pub fn network_settings_to_pb(s: oxytalon_core::network::NetworkSettings) -> pb::NetworkSettings {
    pb::NetworkSettings {
        hosts: s
            .hosts
            .into_iter()
            .map(|h| pb::HostOverride {
                host: h.host,
                addresses: h.addresses.iter().map(|ip| ip.to_string()).collect(),
            })
            .collect(),
        upstream: s
            .upstream
            .into_iter()
            .map(|u| pb::UpstreamRule {
                host: u.host,
                proxy: u.proxy.unwrap_or_default(),
                has_password: u.has_password,
                keep_password: false,
            })
            .collect(),
        passthrough: s.passthrough,
        client_certs: s
            .client_certs
            .into_iter()
            .map(|c| pb::ClientCertificateInfo {
                host: c.host,
                sha256: c.sha256,
                chain_len: c.chain_len as u32,
            })
            .collect(),
    }
}

pub fn upstream_rules_from_pb(
    rules: Vec<pb::UpstreamRule>,
) -> Vec<oxytalon_core::network::UpstreamInput> {
    rules
        .into_iter()
        .map(|r| oxytalon_core::network::UpstreamInput {
            host: r.host,
            proxy: (!r.proxy.trim().is_empty()).then_some(r.proxy),
            keep_password: r.keep_password,
        })
        .collect()
}

pub fn host_overrides_from_pb(
    hosts: Vec<pb::HostOverride>,
) -> Result<Vec<oxytalon_core::network::HostOverride>, Error> {
    hosts
        .into_iter()
        .map(|h| {
            let addresses = h
                .addresses
                .iter()
                .map(|a| {
                    a.trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse()
                        .map_err(|_| {
                            Error::invalid(format!("{}: {a:?} is not an IP address", h.host))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(oxytalon_core::network::HostOverride {
                host: h.host,
                addresses,
            })
        })
        .collect()
}

// --- OAST ---

pub fn oast_config_from_pb(
    r: pb::ConfigureOastRequest,
) -> Result<(oxytalon_core::oast::OastConfig, Option<String>), Error> {
    let opt = |s: String| (!s.trim().is_empty()).then(|| s.trim().to_string());
    let config = oxytalon_core::oast::OastConfig {
        provider: r.provider.parse()?,
        servers: r
            .servers
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        public_url: opt(r.public_url),
        listen: opt(r.listen),
        wildcard: r.wildcard,
        allow_remote: r.allow_remote,
        dns_domain: opt(r.dns_domain),
        dns_listen: opt(r.dns_listen),
        dns_answer: r
            .dns_answer
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    };
    Ok((config, r.token))
}

pub fn oast_settings_to_pb(s: oxytalon_core::oast::OastSettings) -> pb::OastSettings {
    pb::OastSettings {
        provider: s.config.provider.to_string(),
        servers: s.config.servers,
        token_set: s.token_set,
        public_url: s.config.public_url.unwrap_or_default(),
        listen: s.config.listen.unwrap_or_default(),
        wildcard: s.config.wildcard,
        allow_remote: s.config.allow_remote,
        note: s.note.map(str::to_string),
        dns_domain: s.config.dns_domain.unwrap_or_default(),
        dns_listen: s.config.dns_listen.unwrap_or_default(),
        dns_answer: s.config.dns_answer,
    }
}

pub fn oast_probe_to_pb(p: oxytalon_core::oast::Probe) -> pb::OastProbe {
    pb::OastProbe {
        host_carries_id: p.host_carries_id(),
        id: p.id,
        url: p.url,
        host: p.host,
    }
}

pub fn oast_status_to_pb(s: oxytalon_core::oast::OastStatus) -> pb::OastStatusReply {
    pb::OastStatusReply {
        settings: Some(oast_settings_to_pb(s.settings)),
        running: s.running,
        backend: s.backend,
        server: s.server,
        listening: s.listening,
        sample: s.sample.map(oast_probe_to_pb),
        error: s.error,
        dns: s.dns.map(|d| pb::OastDnsStatus {
            zone: d.zone,
            udp: d.udp.to_string(),
            tcp: d.tcp.to_string(),
            answers: d.answers.iter().map(ToString::to_string).collect(),
            queries: d.counters.queries,
            matched: d.counters.matched,
            unmatched: d.counters.unmatched,
            refused: d.counters.refused,
            rate_limited: d.counters.rate_limited,
            malformed: d.counters.malformed,
            last_query_ms: d.counters.last_query.map(ms_of),
        }),
        protocols: s.protocols,
    }
}

/// Milliseconds since the Unix epoch.
fn ms_of(t: std::time::SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn oast_interaction_to_pb(
    i: oxytalon_core::collaborator::OastInteraction,
) -> pb::OastInteraction {
    pb::OastInteraction {
        kind: i.kind,
        remote_addr: i.remote_addr,
        at_ms: i.at_ms,
        raw: i.raw,
    }
}

pub fn horizontal_spec_from_pb(
    r: pb::RunHorizontalScanRequest,
) -> oxytalon_core::access::HorizontalSpec {
    oxytalon_core::access::HorizontalSpec {
        flow_id: r.flow,
        swaps: r
            .swaps
            .into_iter()
            .map(|s| oxytalon_core::access::IdSwap {
                profile: s.profile,
                source_flows: s.source_flows,
            })
            .collect(),
        similarity: r.similarity,
    }
}

pub fn horizontal_report_to_pb(
    report: oxytalon_core::access::HorizontalReport,
) -> pb::HorizontalScanReply {
    let comparisons = report
        .comparisons
        .into_iter()
        .map(|c| {
            let (verdict, similarity) = verdict_pb(&c.verdict);
            pb::HorizontalComparison {
                flow_id: c.flow_id,
                profile: c.profile,
                slot: c.slot,
                was: c.was,
                with: c.with,
                verdict: verdict.to_string(),
                similarity,
                baseline_status: u32::from(c.baseline_status),
                test_status: c.test_status.map_or(0, u32::from),
                test_flow_id: c.test_flow_id,
            }
        })
        .collect();
    pb::HorizontalScanReply {
        comparisons,
        findings: report.findings,
    }
}

pub fn vertical_spec_from_pb(r: pb::RunVerticalScanRequest) -> oxytalon_core::access::VerticalSpec {
    oxytalon_core::access::VerticalSpec {
        flow_id: r.flow,
        profiles: r.profiles,
        methods: r.methods,
        similarity: r.similarity,
        expect_denied: r.expect_denied,
    }
}

pub fn vertical_report_to_pb(
    report: oxytalon_core::access::VerticalReport,
) -> pb::VerticalScanReply {
    let comparisons = report
        .comparisons
        .into_iter()
        .map(|c| {
            let (verdict, similarity) = verdict_pb(&c.verdict);
            pb::VerticalComparison {
                flow_id: c.flow_id,
                profile: c.profile,
                method: c.method,
                verdict: verdict.to_string(),
                similarity,
                baseline_status: u32::from(c.baseline_status),
                test_status: c.test_status.map_or(0, u32::from),
                test_flow_id: c.test_flow_id,
            }
        })
        .collect();
    pb::VerticalScanReply {
        comparisons,
        findings: report.findings,
    }
}

/// A verdict as the wire string and its similarity, if it carries one.
pub fn verdict_pb(v: &oxytalon_core::access::AccessVerdict) -> (&'static str, f64) {
    use oxytalon_core::access::AccessVerdict;
    match v {
        AccessVerdict::SameResource { similarity } => ("same_resource", *similarity),
        AccessVerdict::Enforced => ("enforced", 0.0),
        AccessVerdict::Different { similarity } => ("different", *similarity),
        AccessVerdict::BaselineNotProtected => ("baseline_not_protected", 0.0),
        AccessVerdict::TestError => ("test_error", 0.0),
    }
}

pub fn access_spec_from_pb(r: pb::RunAccessScanRequest) -> oxytalon_core::access::AccessSpec {
    oxytalon_core::access::AccessSpec {
        flows: r.flows,
        profiles: r.profiles,
        baseline_profile: r.baseline_profile,
        similarity: r.similarity,
        expect_denied: r.expect_denied,
    }
}

pub fn access_report_to_pb(report: oxytalon_core::access::AccessReport) -> pb::AccessScanReply {
    use oxytalon_core::access::AccessVerdict;
    let comparisons = report
        .comparisons
        .into_iter()
        .map(|c| {
            let (verdict, similarity) = match c.verdict {
                AccessVerdict::SameResource { similarity } => ("same_resource", similarity),
                AccessVerdict::Enforced => ("enforced", 0.0),
                AccessVerdict::Different { similarity } => ("different", similarity),
                AccessVerdict::BaselineNotProtected => ("baseline_not_protected", 0.0),
                AccessVerdict::TestError => ("test_error", 0.0),
            };
            pb::AccessComparison {
                flow_id: c.flow_id,
                profile: c.profile,
                verdict: verdict.to_string(),
                similarity,
                baseline_status: u32::from(c.baseline_status),
                test_status: c.test_status.map_or(0, u32::from),
                test_flow_id: c.test_flow_id,
            }
        })
        .collect();
    pb::AccessScanReply {
        comparisons,
        findings: report.findings,
    }
}

pub fn ws_connection_to_pb(c: oxytalon_core::ws::WsConnection) -> pb::WsConnection {
    pb::WsConnection {
        flow_id: c.flow_id,
        scheme: c.scheme,
        host: c.host,
        port: u32::from(c.port),
        path: c.path,
        started_ms: c.started_ms,
        messages: c.messages,
        to_server: c.to_server,
        to_client: c.to_client,
        last_ms: c.last_ms,
        origin: c.origin,
    }
}

pub fn ws_query_from_pb(
    r: &pb::ListWsMessagesRequest,
) -> Result<oxytalon_core::ws::WsQuery, Error> {
    use oxytalon_model::{WsDirection, WsOpcode};
    let direction = match r.direction.as_str() {
        "" => None,
        d => Some(WsDirection::parse(d).ok_or_else(|| {
            Error::invalid(format!("unknown direction {d:?}: to_server or to_client"))
        })?),
    };
    let opcode = match r.opcode.as_str() {
        "" => None,
        o => Some(WsOpcode::parse(o).ok_or_else(|| {
            Error::invalid(format!(
                "unknown opcode {o:?}: text, binary, close, ping or pong"
            ))
        })?),
    };
    Ok(oxytalon_core::ws::WsQuery {
        direction,
        opcode,
        contains: (!r.contains.is_empty()).then(|| r.contains.clone()),
        after_seq: r.after_seq,
        limit: r.limit as usize,
    })
}

pub fn ws_message_to_pb(m: oxytalon_core::ws::WsMessage) -> pb::WsMessage {
    pb::WsMessage {
        id: m.id,
        flow_id: m.flow_id,
        seq: m.seq,
        direction: m.direction.as_str().to_string(),
        opcode: m.opcode.as_str().to_string(),
        payload: m.payload,
        length: m.length,
        truncated: m.truncated,
        compressed: m.compressed,
        decode_error: m.decode_error,
        at_ms: m.at_ms,
        hook: m.hook,
        original: m.original,
    }
}

/// A WebSocket replay request as the engine's spec.
pub fn ws_replay_spec_from_pb(
    r: pb::ReplayWebSocketRequest,
) -> Result<oxytalon_core::ws::WsReplaySpec, Error> {
    use oxytalon_core::ws::{DEFAULT_SETTLE, WsReplaySpec, WsStep};
    let messages = r
        .messages
        .into_iter()
        .map(|m| {
            let opcode = oxytalon_model::WsOpcode::parse(&m.opcode)
                .filter(|o| o.is_data())
                .ok_or_else(|| {
                    Error::invalid(format!(
                        "unknown message opcode {:?}: use text or binary",
                        m.opcode
                    ))
                })?;
            Ok(WsStep {
                opcode,
                payload: m.payload,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let mut spec = WsReplaySpec::new(r.flow_id, messages);
    spec.handshake = r.handshake;
    spec.session = session_sel(r.session_profile);
    spec.settle = match r.settle_ms {
        0 => DEFAULT_SETTLE,
        n => std::time::Duration::from_millis(n.into()),
    };
    if r.timeout_ms > 0 {
        spec.timeout = std::time::Duration::from_millis(r.timeout_ms.into());
    }
    Ok(spec)
}

pub fn ws_replay_result_to_pb(r: oxytalon_core::ws::WsReplayResult) -> pb::ReplayWebSocketReply {
    pb::ReplayWebSocketReply {
        flow_id: r.flow_id,
        status: r.status.map(u32::from),
        error: r.error,
        messages: r.messages.into_iter().map(ws_message_to_pb).collect(),
        session_flows: r.session_flows,
    }
}

pub fn import_summary_to_pb(s: oxytalon_core::import::ImportSummary) -> pb::ImportSummary {
    pb::ImportSummary {
        id: s.id,
        created_ms: s.created_ms,
        created_by: s.created_by,
        kind: s.kind,
        name: s.name,
        title: s.title,
        operations: s.operations,
        skipped: s.skipped,
    }
}

fn import_skipped_to_pb(s: oxytalon_core::import::ImportSkipped) -> pb::ImportSkipped {
    pb::ImportSkipped {
        label: s.label,
        reason: s.reason,
    }
}

pub fn import_report_to_pb(r: oxytalon_core::import::ImportReport) -> pb::ImportApiReply {
    pb::ImportApiReply {
        import: r.import.map(import_summary_to_pb),
        kind: r.kind,
        title: r.title,
        operations: r
            .operations
            .into_iter()
            .map(|o| pb::ImportOperation {
                operation: o.operation,
                method: o.method,
                url: o.url,
                flow_id: o.flow_id,
                status: o.status.map(u32::from),
            })
            .collect(),
        skipped: r.skipped.into_iter().map(import_skipped_to_pb).collect(),
        out_of_scope: r
            .out_of_scope
            .into_iter()
            .map(|h| pb::ImportHost {
                host: h.host,
                requests: h.requests,
                reason: h.reason,
            })
            .collect(),
        api_id: r.api.as_ref().map(|a| a.id),
        api_operations: r.api.as_ref().map_or(0, |a| a.operations),
        api_note: r.api_note,
        api_skipped: r
            .api_skipped
            .into_iter()
            .map(import_skipped_to_pb)
            .collect(),
    }
}

pub fn import_detail_to_pb(d: oxytalon_core::import::ImportDetail) -> pb::GetImportReply {
    pb::GetImportReply {
        import: Some(import_summary_to_pb(d.summary)),
        operations: d
            .operations
            .into_iter()
            .map(|o| {
                let host = if o.host.contains(':') {
                    format!("[{}]", o.host)
                } else {
                    o.host
                };
                let default = matches!((o.scheme.as_str(), o.port), ("http", 80) | ("https", 443));
                let authority = if default {
                    host
                } else {
                    format!("{host}:{}", o.port)
                };
                pb::ImportOperation {
                    operation: o.operation,
                    method: o.method,
                    url: format!("{}://{authority}{}", o.scheme, o.target),
                    flow_id: Some(o.flow_id),
                    status: o.status.map(u32::from),
                }
            })
            .collect(),
        skipped: d.skipped.into_iter().map(import_skipped_to_pb).collect(),
    }
}

pub fn extension_to_pb(x: oxytalon_core::extensions::ExtensionView) -> pb::ExtensionInfo {
    pb::ExtensionInfo {
        id: x.stored.id.clone(),
        name: x.stored.name,
        version: x.stored.version,
        description: x.stored.description,
        sha256: x.stored.sha256,
        size: x.stored.size,
        requested: x.stored.requested,
        granted: x.stored.granted,
        missing_grants: x.missing_grants,
        provides: x.provides,
        enabled: x.stored.enabled,
        loaded: x.loaded,
        fault: x.fault.unwrap_or_default(),
        installed_ms: x.stored.installed_ms,
        updated_ms: x.stored.updated_ms,
        commands: x
            .commands
            .into_iter()
            .map(|c| pb::ExtensionCommandInfo {
                name: c.name,
                description: c.description,
                risk: c.risk.as_str().into(),
                max_sends: c.max_sends,
                params_schema: c.params.map(|p| p.to_string()).unwrap_or_default(),
            })
            .collect(),
        hook: x.hook.map(|h| pb::ExtensionHookInfo {
            directions: h.directions,
            body: h.body,
            when: h.when.unwrap_or_default(),
            suspended: x.hook_suspended.unwrap_or_default(),
        }),
        rules: x
            .rules
            .into_iter()
            .map(|r| pb::ExtensionRuleInfo {
                rule_id: oxytalon_core::ext_rules::rule_id(&x.stored.id, &r.name),
                name: r.name,
                title: r.title,
                severity: r.severity,
                category: r.category,
                scope: r.scope,
                intrusive: r.intrusive,
                max_requests: r.max_requests,
                cwe: r.cwe,
            })
            .collect(),
        views: x
            .views
            .into_iter()
            .map(|v| pb::ExtensionViewInfo {
                view_id: oxytalon_core::ext_views::view_id(&x.stored.id, &v.name),
                name: v.name,
                title: v.title,
                kind: v.kind.as_str().into(),
                description: v.description,
                when: v.when.unwrap_or_default(),
            })
            .collect(),
        actions: x
            .actions
            .into_iter()
            .map(|a| pb::ExtensionActionInfo {
                action_id: oxytalon_core::ext_views::view_id(&x.stored.id, &a.name),
                name: a.name,
                title: a.title,
                description: a.description,
                command: a.command,
                target: a.target.as_str().into(),
            })
            .collect(),
        transforms: x
            .transforms
            .into_iter()
            .map(|t| pb::ExtensionTransformInfo {
                transform_id: oxytalon_core::ext_views::view_id(&x.stored.id, &t.name),
                name: t.name,
                title: t.title,
                description: t.description,
                command: t.command,
            })
            .collect(),
        columns: x
            .columns
            .into_iter()
            .map(|c| pb::ExtensionColumnInfo {
                column_id: oxytalon_core::ext_views::view_id(&x.stored.id, &c.name),
                name: c.name,
                title: c.title,
                description: c.description,
                command: c.command,
            })
            .collect(),
        statuses: x
            .statuses
            .into_iter()
            .map(|s| pb::ExtensionStatusInfo {
                status_id: oxytalon_core::ext_views::view_id(&x.stored.id, &s.name),
                name: s.name,
                title: s.title,
                description: s.description,
                command: s.command,
            })
            .collect(),
        payloads: x
            .payloads
            .into_iter()
            .map(|p| pb::ExtensionPayloadInfo {
                group_id: format!(
                    "{}{}/{}",
                    oxytalon_core::extensions::MODULE_PREFIX,
                    x.stored.id,
                    p.name
                ),
                name: p.name,
                title: p.title,
                description: p.description,
                params: p.params,
            })
            .collect(),
        signature: x.signature.map(|s| pb::ExtensionSignatureInfo {
            publisher: s.publisher,
            trusted: s.trusted,
            key: s.key,
            fingerprint: s.fingerprint,
        }),
        blocked: x.blocked.unwrap_or_default(),
        pinned: x.stored.pinned,
        previous_version: x.stored.previous.unwrap_or_default(),
        source: x.stored.source.unwrap_or_default(),
        settings: x.settings,
        settings_needed: x.settings_needed,
        requires: Some(pb::ExtensionRequires {
            oxytalon: x.requires.oxytalon.unwrap_or_default(),
            modules: x.requires.modules,
            extensions: x.requires.extensions.into_iter().collect(),
        }),
    }
}

pub fn publishers_to_pb(
    list: Vec<oxytalon_core::ext_trust::PublisherView>,
) -> pb::ListExtensionPublishersReply {
    pb::ListExtensionPublishersReply {
        publishers: list
            .into_iter()
            .map(|p| pb::ExtensionPublisher {
                name: p.name,
                key: p.key,
                fingerprint: p.fingerprint,
                added_ms: p.added_ms,
                extensions: p.extensions,
            })
            .collect(),
    }
}

pub fn rendered_view_to_pb(
    r: oxytalon_core::ext_views::RenderedView,
) -> pb::RenderExtensionViewReply {
    pb::RenderExtensionViewReply {
        extension: r.extension,
        view: r.view,
        title: r.title,
        kind: r.kind.as_str().into(),
        tree_json: serde_json::to_string(&r.tree).unwrap_or_default(),
        text: r.text,
        form_json: serde_json::Value::Object(r.form).to_string(),
    }
}

pub fn flow_ext_view_to_pb(v: oxytalon_core::ext_views::FlowView) -> pb::FlowExtensionView {
    pb::FlowExtensionView {
        extension: v.extension,
        view: v.view,
        title: v.title,
        description: v.description,
    }
}

pub fn command_run_to_pb(r: oxytalon_core::extensions::CommandRun) -> pb::ExtensionCommandReply {
    pb::ExtensionCommandReply {
        extension: r.extension,
        command: r.command,
        risk: r.risk,
        output: r.output.unwrap_or_default(),
        error: r.error.unwrap_or_default(),
        sends: r.sends,
        flow_ids: r.flow_ids,
    }
}

pub fn loadable_to_pb(l: oxytalon_core::modules::Loadable) -> pb::ModuleLoadable {
    pb::ModuleLoadable {
        denied: l.denied.into_iter().collect(),
        allow_unsigned: l.allow_unsigned,
    }
}

pub fn loadable_from_pb(l: pb::ModuleLoadable) -> oxytalon_core::modules::Loadable {
    oxytalon_core::modules::Loadable {
        denied: l.denied.into_iter().collect(),
        allow_unsigned: l.allow_unsigned,
    }
}

pub fn module_to_pb(m: oxytalon_core::modules::ModuleInfo) -> pb::ModuleInfo {
    pb::ModuleInfo {
        id: m.id,
        name: m.name,
        version: m.version,
        kind: m.kind.as_str().to_string(),
        description: m.description,
        enabled: m.enabled,
        loadable: m.loadable,
        requires: m.requires,
        views: m
            .views
            .into_iter()
            .map(|v| pb::ModuleView {
                id: v.id,
                title: v.title,
                hint: v.hint,
                order: v.order,
            })
            .collect(),
        actions: m
            .actions
            .into_iter()
            .map(|a| pb::ModuleAction {
                id: a.id,
                title: a.title,
                target: a.target.as_str().to_string(),
                view: a.view.unwrap_or_default(),
                command: a.command.unwrap_or_default(),
            })
            .collect(),
    }
}

pub fn ca_info_to_pb(i: oxytalon_core::proxy::CaInfo) -> pb::CaInfo {
    pb::CaInfo {
        subject: i.subject,
        sha256: i.sha256.to_vec(),
        not_before: i.not_before,
        not_after: i.not_after,
        imported: i.imported,
        leaf_spki_sha256: i.leaf_spki_sha256.to_vec(),
    }
}

pub fn proxy_logging_from_pb(
    p: pb::ProxyLoggingSettings,
) -> Result<oxytalon_core::logging::HistoryLogging, Error> {
    use oxytalon_core::logging::{DEFAULT_CAPTURE_LIMIT, HistoryLogging, StaticAssets};
    Ok(HistoryLogging {
        record_refused: p.record_refused,
        hide_refused: p.hide_refused,
        static_assets: StaticAssets::parse(&p.static_assets)?,
        static_extensions: p.static_extensions,
        capture_limit: p.capture_limit.unwrap_or(DEFAULT_CAPTURE_LIMIT),
        paused: p.paused,
    })
}

fn proxy_logging_settings_to_pb(
    s: oxytalon_core::logging::HistoryLogging,
) -> pb::ProxyLoggingSettings {
    pb::ProxyLoggingSettings {
        record_refused: s.record_refused,
        hide_refused: s.hide_refused,
        static_assets: s.static_assets.as_str().into(),
        static_extensions: s.static_extensions,
        capture_limit: Some(s.capture_limit),
        paused: s.paused,
    }
}

pub fn proxy_logging_to_pb(v: oxytalon_core::logging::LoggingView) -> pb::ProxyLogging {
    pb::ProxyLogging {
        settings: Some(proxy_logging_settings_to_pb(v.settings)),
        is_default: v.is_default,
        defaults: Some(proxy_logging_settings_to_pb(Default::default())),
        not_recorded_paused: v.not_recorded.paused,
        not_recorded_refused: v.not_recorded.refused,
        not_recorded_static: v.not_recorded.static_assets,
    }
}

pub fn response_mods_from_pb(
    p: Vec<pb::ResponseMod>,
) -> oxytalon_core::response_mods::ResponseMods {
    oxytalon_core::response_mods::ResponseMods {
        mods: p
            .into_iter()
            .map(|m| oxytalon_core::response_mods::ResponseMod {
                id: m.id,
                enabled: m.enabled,
                filter: Some(m.filter).filter(|f| !f.trim().is_empty()),
            })
            .collect(),
    }
}

pub fn project_defaults_to_pb(v: oxytalon_core::defaults::DefaultsView) -> pb::ProjectDefaults {
    pb::ProjectDefaults {
        path: v.path.unwrap_or_default(),
        exists: v.exists,
        sections: v.sections.iter().map(|s| s.as_str().to_string()).collect(),
        saved_ms: v.saved_ms.unwrap_or(0),
        content_json: if v.content.is_null() {
            String::new()
        } else {
            v.content.to_string()
        },
        notes: v.notes,
    }
}

pub fn defaults_sections_from_pb(
    s: &[String],
) -> Result<Vec<oxytalon_core::defaults::Section>, Error> {
    s.iter()
        .map(|s| oxytalon_core::defaults::Section::parse(s))
        .collect()
}

pub fn proxy_connection_from_pb(
    s: pb::ProxyConnectionSettings,
) -> oxytalon_core::connection::ConnectionSettings {
    oxytalon_core::connection::ConnectionSettings {
        http10_requests: s.http10_requests,
        http10_responses: s.http10_responses,
        close_requests: s.close_requests,
        close_responses: s.close_responses,
    }
}

pub fn proxy_connection_to_pb(v: oxytalon_core::connection::ConnectionView) -> pb::ProxyConnection {
    let s = v.settings;
    pb::ProxyConnection {
        settings: Some(pb::ProxyConnectionSettings {
            http10_requests: s.http10_requests,
            http10_responses: s.http10_responses,
            close_requests: s.close_requests,
            close_responses: s.close_responses,
        }),
        is_default: v.is_default,
    }
}

pub fn pwnfox_from_pb(s: pb::PwnFoxSettings) -> oxytalon_core::pwnfox::PwnFoxSettings {
    oxytalon_core::pwnfox::PwnFoxSettings {
        enabled: s.enabled.unwrap_or(true),
    }
}

pub fn pwnfox_to_pb(v: oxytalon_core::pwnfox::PwnFoxView) -> pb::PwnFox {
    pb::PwnFox {
        settings: Some(pb::PwnFoxSettings {
            enabled: Some(v.settings.enabled),
        }),
        is_default: v.is_default,
    }
}

pub fn collab_everywhere_from_pb(
    s: pb::CollabEverywhereSettings,
) -> oxytalon_core::collab_everywhere::CollabEverywhereSettings {
    oxytalon_core::collab_everywhere::CollabEverywhereSettings {
        headers: s.headers,
        hosts: s.hosts,
    }
}

pub fn collab_everywhere_to_pb(
    v: oxytalon_core::collab_everywhere::CollabEverywhereView,
) -> pb::CollabEverywhere {
    pb::CollabEverywhere {
        settings: Some(pb::CollabEverywhereSettings {
            headers: v.settings.headers,
            hosts: v.settings.hosts,
        }),
        is_default: v.is_default,
        default_headers: v.default_headers,
    }
}

pub fn response_mods_to_pb(v: oxytalon_core::response_mods::ResponseModsView) -> pb::ResponseMods {
    pb::ResponseMods {
        mods: v
            .mods
            .into_iter()
            .map(|m| pb::ResponseMod {
                id: m.id,
                enabled: m.enabled,
                filter: m.filter.unwrap_or_default(),
            })
            .collect(),
        catalogue: v
            .catalogue
            .iter()
            .map(|i| pb::ResponseModInfo {
                id: i.id.into(),
                title: i.title.into(),
                description: i.description.into(),
                risky: i.risky,
            })
            .collect(),
        is_default: v.is_default,
    }
}

pub fn proxy_listener_from_pb(
    l: pb::ProxyListener,
) -> Result<oxytalon_core::listeners::ListenerSpec, Error> {
    let listen = l.listen.parse().map_err(|_| {
        Error::invalid(format!(
            "listener {}: invalid listen address {:?}; use ip:port",
            l.name, l.listen
        ))
    })?;
    Ok(oxytalon_core::listeners::ListenerSpec {
        name: l.name,
        listen,
        allow_remote: l.allow_remote,
        start_with_daemon: l.start_with_daemon,
        http1_only: l.http1_only,
        ca_page: l.ca_page.unwrap_or(true),
        person: Some(l.person).filter(|p| !p.is_empty()),
    })
}

pub fn proxy_listeners_to_pb(l: oxytalon_core::listeners::Listeners) -> pb::ProxyListeners {
    pb::ProxyListeners {
        listeners: l
            .listeners
            .into_iter()
            .map(|v| pb::ProxyListener {
                name: v.spec.name,
                listen: v.spec.listen.to_string(),
                allow_remote: v.spec.allow_remote,
                start_with_daemon: v.spec.start_with_daemon,
                http1_only: v.spec.http1_only,
                ca_page: Some(v.spec.ca_page),
                person: v.spec.person.unwrap_or_default(),
                running: v.running.map(|a| a.to_string()).unwrap_or_default(),
            })
            .collect(),
        adhoc_listen: l.adhoc.map(|a| a.to_string()).unwrap_or_default(),
        people: l
            .people
            .into_iter()
            .map(|r| pb::PersonListener {
                person: r.person.unwrap_or_default(),
                listen: r.listen.to_string(),
            })
            .collect(),
    }
}

pub fn resource_pool_from_pb(p: pb::ResourcePool) -> oxytalon_core::pools::ResourcePool {
    oxytalon_core::pools::ResourcePool {
        name: p.name,
        max_concurrency: p.max_concurrency,
        rate_per_s: p.rate_per_s,
        description: p.description,
        default: p.default_pool,
    }
}

pub fn resource_pools_to_pb(p: oxytalon_core::pools::ResourcePools) -> pb::ResourcePools {
    pb::ResourcePools {
        pools: p
            .pools
            .into_iter()
            .map(|v| pb::ResourcePoolView {
                pool: Some(pb::ResourcePool {
                    name: v.pool.name,
                    max_concurrency: v.pool.max_concurrency,
                    rate_per_s: v.pool.rate_per_s,
                    description: v.pool.description,
                    default_pool: v.pool.default,
                }),
                in_flight: v.in_flight,
                concurrency: v.concurrency,
                rate_per_s: v.rate_per_s,
                jobs: v.jobs,
            })
            .collect(),
    }
}

pub fn transform_tag_to_pb(t: &oxytalon_core::transform::TagInfo) -> pb::TransformTagInfo {
    use oxytalon_core::transform::Form;
    pb::TransformTagInfo {
        name: t.name.into(),
        category: t.category.name().into(),
        form: match t.form {
            Form::Wrap => "wrap",
            Form::Empty => "empty",
        }
        .into(),
        args: t
            .args
            .iter()
            .map(|a| pb::TransformTagArg {
                name: a.name.into(),
                required: a.required,
                default_value: a.default.into(),
            })
            .collect(),
        summary: t.summary.into(),
        example: t.example.into(),
        example_output: t.example_output.into(),
    }
}

pub fn expand_spec_from_pb(r: pb::ExpandTransformRequest) -> oxytalon_core::transform::ExpandSpec {
    oxytalon_core::transform::ExpandSpec {
        input: r.input,
        request: r.request,
        check_only: r.check_only,
        vars: r.vars.into_iter().collect(),
        seed: r.seed,
        now_ms: r.now_ms,
    }
}

pub fn expanded_to_pb(
    r: Result<oxytalon_core::transform::Expanded, oxytalon_core::transform::TagError>,
) -> pb::ExpandTransformReply {
    match r {
        Ok(x) => pb::ExpandTransformReply {
            output: x.bytes,
            tags: u32::try_from(x.tags).unwrap_or(u32::MAX),
            vars: x.vars.into_iter().collect(),
            notes: x.notes,
            ..Default::default()
        },
        Err(e) => pb::ExpandTransformReply {
            error: Some(e.message),
            error_position: e.position.map(|p| p as u64),
            error_tag: e.tag,
            ..Default::default()
        },
    }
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

    #[test]
    fn tiers_are_parsed_and_all_includes_refuted() {
        use oxytalon_model::Tier;
        let t =
            |v: &[&str]| super::tiers_from_pb(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(t(&[]).unwrap(), Vec::<Tier>::new());
        assert_eq!(
            t(&["confirmed,likely", " likely "]).unwrap(),
            [Tier::Confirmed, Tier::Likely]
        );
        assert_eq!(t(&["all"]).unwrap(), Tier::ALL.to_vec());
        assert!(t(&["certain"]).is_err());
    }

    #[test]
    fn every_stored_finding_source_can_be_filtered_on() {
        use oxytalon_store as s;
        let stored = [
            s::SOURCE_PASSIVE,
            s::SOURCE_TEMPLATE,
            s::SOURCE_ACTIVE,
            s::SOURCE_ACCESS,
            s::SOURCE_SEQUENCER,
            s::SOURCE_WORKFLOW,
            s::SOURCE_EXTENSION,
            s::SOURCE_MINER,
            s::SOURCE_HIGHLIGHT,
            s::SOURCE_AUTH,
            s::SOURCE_JSMINER,
            s::SOURCE_SMUGGLE,
            s::SOURCE_API,
            s::SOURCE_DOM,
            s::SOURCE_VULN,
            s::SOURCE_EVERYWHERE,
            s::SOURCE_UPLOAD,
            s::SOURCE_MANUAL,
        ];
        assert_eq!(stored.len(), super::FINDING_SOURCES.len());
        for src in stored {
            assert!(super::FINDING_SOURCES.contains(&src), "{src} missing");
            let f = super::finding_filter_from_pb(
                Some(crate::pb::FindingFilter {
                    source: Some(src.to_string()),
                    ..Default::default()
                }),
                20,
                0,
            )
            .unwrap();
            assert_eq!(f.source.as_deref(), Some(src));
        }
    }
}
