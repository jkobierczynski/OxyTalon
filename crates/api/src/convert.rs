//! Conversions between core types and the wire schema.

use oxytalon_core::{EngagementInfo, Event, EventKind};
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
    };
    pb::Event {
        seq: e.seq,
        ts_ms: e.ts_ms,
        actor: e.actor,
        kind: Some(kind),
    }
}
