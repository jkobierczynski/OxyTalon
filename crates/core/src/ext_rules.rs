//! Extension active rules (phase 7, M4c).
//!
//! An extension that provides `active-rule` (its `[[rule]]` tables) and was
//! granted the `probe` capability adds rules to the active scanner. They
//! are listed with the built-in rules (`ListActiveRules`), switched by the
//! same policy (by id `ext:<extension>/<rule>`, category and the intrusive
//! opt-in) and run in the same jobs. A rule's probes go through the unit's
//! [`Probe`](oxytalon_active::Probe), so scope, the job's request budget and
//! per-host cap, the rate limit, cancel and the kill switch apply exactly as
//! for built-in rules; each call may send at most the rule's
//! `max_requests`. The wasm call runs on a blocking thread and its probes
//! are answered by the unit's async task over a channel.
//!
//! Findings carry the rule's id as check id, the manifest's title,
//! severity, CWE and texts, and source `active`; evidence and payloads are
//! redacted like those of built-in rules.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use oxytalon_active::{self as av, ActiveRule, AlertDef, Category, Cx, RuleScope};
use oxytalon_ext::manifest::RuleDef;
use oxytalon_ext::{
    Component, Grants, Host, Level, Limits, Loaded, ProbeResponse, Prober, active_rule,
};
use oxytalon_model::{Confidence, Error, Severity};
use tokio::sync::{mpsc, oneshot};

use crate::ext_hooks::ServicesFn;

/// One extension's rule instance and what it needs to load another.
pub(crate) struct RuleSlot {
    ext: String,
    host: Host,
    component: Component,
    grants: Grants,
    services: ServicesFn,
    inst: Mutex<Option<Loaded>>,
}

impl RuleSlot {
    pub(crate) fn load(
        ext: &str,
        host: Host,
        component: Component,
        grants: Grants,
        services: ServicesFn,
    ) -> Result<Self, Error> {
        let loaded = host.load(&component, &grants, Limits::default(), services())?;
        Ok(Self {
            ext: ext.to_string(),
            host,
            component,
            grants,
            services,
            inst: Mutex::new(Some(loaded)),
        })
    }

    fn log(&self, msg: &str) {
        (self.services)().log(Level::Error, msg);
    }

    /// Run one unit. Units of one extension take turns on its instance; a
    /// faulted instance is loaded again for the next unit.
    fn scan(
        &self,
        target: &active_rule::Target,
        prober: Box<dyn Prober>,
    ) -> Result<oxytalon_ext::Scanned, String> {
        let mut inst = self.inst.lock().unwrap_or_else(|p| p.into_inner());
        if inst.as_ref().is_none_or(|l| l.faulted().is_some()) {
            *inst = Some(
                self.host
                    .load(
                        &self.component,
                        &self.grants,
                        Limits::default(),
                        (self.services)(),
                    )
                    .map_err(|e| format!("cannot load the extension again: {}", e.message))?,
            );
        }
        let loaded = inst.as_mut().expect("loaded above");
        loaded.scan(target, prober).map_err(|e| e.message)
    }
}

/// The parts of a rule the `ActiveRule` trait needs as `'static`. Made
/// once per extension version and rule definition and kept for the life of
/// the daemon, so loading the same extension again does not allocate more.
struct Statics {
    id: &'static str,
    name: &'static str,
    alert: &'static AlertDef,
    alerts: &'static [&'static AlertDef],
}

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn statics(sha256: &str, ext: &str, def: &RuleDef) -> &'static Statics {
    static CACHE: OnceLock<Mutex<HashMap<String, &'static Statics>>> = OnceLock::new();
    let key = format!(
        "{sha256}\x1f{ext}\x1f{}",
        serde_json::to_string(def).unwrap_or_default()
    );
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(s) = cache.get(&key) {
        return s;
    }
    let id = leak(rule_id(ext, &def.name));
    let alert: &'static AlertDef = Box::leak(Box::new(AlertDef {
        alert_ref: id,
        name: leak(def.title.clone()),
        severity: Severity::parse(&def.severity).unwrap_or(Severity::Info),
        confidence: Confidence::Medium,
        cwe: def.cwe,
        wasc: def.wasc,
        description: leak(def.description.clone()),
        solution: leak(def.solution.clone()),
        references: &[],
    }));
    let s: &'static Statics = Box::leak(Box::new(Statics {
        id,
        name: leak(format!("{} ({ext})", def.title)),
        alert,
        alerts: Box::leak(vec![alert].into_boxed_slice()),
    }));
    cache.insert(key, s);
    s
}

/// The check id of an extension's rule.
pub fn rule_id(ext: &str, rule: &str) -> String {
    format!("{}{ext}/{rule}", crate::extensions::MODULE_PREFIX)
}

/// One extension rule as the active scanner sees it.
pub(crate) struct ExtActiveRule {
    s: &'static Statics,
    rule: String,
    category: Category,
    scope: RuleScope,
    intrusive: bool,
    max_requests: u32,
    slot: Arc<RuleSlot>,
}

impl ExtActiveRule {
    pub(crate) fn new(slot: Arc<RuleSlot>, sha256: &str, def: &RuleDef) -> Self {
        Self {
            s: statics(sha256, &slot.ext, def),
            rule: def.name.clone(),
            category: Category::parse(&def.category).unwrap_or(Category::Other),
            scope: match def.scope.as_str() {
                "page" => RuleScope::Page,
                "host" => RuleScope::Host,
                _ => RuleScope::Param,
            },
            intrusive: def.intrusive,
            max_requests: def.max_requests,
            slot,
        }
    }
}

/// A probe the wasm call asks the unit's task to send.
enum Ask {
    Send(Vec<u8>, oneshot::Sender<Result<ProbeResponse, String>>),
    Stopped(oneshot::Sender<bool>),
}

/// The blocking side of a unit's probes.
struct Bridge {
    tx: mpsc::Sender<Ask>,
    base: Vec<u8>,
    point: Option<av::InsertionPoint>,
    left: u32,
}

impl Prober for Bridge {
    fn send(&mut self, raw: &[u8]) -> Result<ProbeResponse, String> {
        if self.left == 0 {
            return Err("this rule used up its max_requests for this unit".into());
        }
        self.left -= 1;
        let (otx, orx) = oneshot::channel();
        self.tx
            .blocking_send(Ask::Send(raw.to_vec(), otx))
            .map_err(|_| "the scan stopped".to_string())?;
        orx.blocking_recv()
            .unwrap_or_else(|_| Err("the scan stopped".into()))
    }

    fn inject(&mut self, payload: &str) -> Result<Vec<u8>, String> {
        match &self.point {
            Some(p) => Ok(av::points::inject(&self.base, p, payload, true)),
            None => Err("this unit has no insertion point (a page or host rule)".into()),
        }
    }

    fn stopped(&mut self) -> bool {
        let (otx, orx) = oneshot::channel();
        if self.tx.blocking_send(Ask::Stopped(otx)).is_err() {
            return true;
        }
        orx.blocking_recv().unwrap_or(true)
    }
}

fn head_of(r: &av::Response) -> Vec<u8> {
    let mut h = format!("{}\r\n", r.status_line);
    for (k, v) in &r.headers {
        h.push_str(&format!("{k}: {v}\r\n"));
    }
    h.push_str("\r\n");
    h.into_bytes()
}

impl ActiveRule for ExtActiveRule {
    fn id(&self) -> &'static str {
        self.s.id
    }
    fn name(&self) -> &'static str {
        self.s.name
    }
    fn zap_plugin_id(&self) -> u32 {
        0
    }
    fn cwe(&self) -> u32 {
        self.s.alert.cwe
    }
    fn wasc(&self) -> u32 {
        self.s.alert.wasc
    }
    fn category(&self) -> Category {
        self.category
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        self.s.alerts
    }
    fn scope(&self) -> RuleScope {
        self.scope
    }
    fn intrusive(&self) -> bool {
        self.intrusive
    }
    fn max_requests(&self) -> Option<u64> {
        Some(u64::from(self.max_requests))
    }

    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> av::BoxFuture<'a, ()> {
        Box::pin(async move {
            if cx.stopped() {
                return;
            }
            let point = cx.point_opt().cloned();
            let base = cx.base_response();
            let target = active_rule::Target {
                rule: self.rule.clone(),
                base_request: cx.base_request().to_vec(),
                base_status: base.status,
                base_body: base.body.clone(),
                point: point.as_ref().map(|p| active_rule::Point {
                    label: p.label(),
                    value: p.value.clone(),
                }),
                strength: cx.strength().as_str().to_string(),
            };
            let (tx, mut rx) = mpsc::channel(1);
            let bridge = Bridge {
                tx,
                base: cx.base_request().to_vec(),
                point,
                left: self.max_requests,
            };
            let slot = self.slot.clone();
            let task = tokio::task::spawn_blocking(move || slot.scan(&target, Box::new(bridge)));
            let mut responses: Vec<av::Response> = Vec::new();
            while let Some(ask) = rx.recv().await {
                match ask {
                    Ask::Send(raw, reply) => {
                        let r = match cx.send(raw).await {
                            Ok(resp) => {
                                responses.push(resp.clone());
                                Ok(ProbeResponse {
                                    id: responses.len() as u32,
                                    status: resp.status,
                                    head: head_of(&resp),
                                    body: resp.body.clone(),
                                })
                            }
                            Err(e) => Err(e.to_string()),
                        };
                        let _ = reply.send(r);
                    }
                    Ask::Stopped(reply) => {
                        let _ = reply.send(cx.stopped());
                    }
                }
            }
            let scanned = match task.await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    self.slot.log(&format!("rule {}: {e}", self.rule));
                    return;
                }
                Err(e) => {
                    self.slot
                        .log(&format!("rule {}: the scan task failed: {e}", self.rule));
                    return;
                }
            };
            if scanned.dropped > 0 {
                self.slot.log(&format!(
                    "rule {}: {} reports over the limit dropped",
                    self.rule, scanned.dropped
                ));
            }
            for r in scanned.reports {
                let resp = (r.probe as usize)
                    .checked_sub(1)
                    .and_then(|i| responses.get(i))
                    .unwrap_or(base);
                let confidence = match r.confidence {
                    active_rule::Confidence::Low => Confidence::Low,
                    active_rule::Confidence::Medium => Confidence::Medium,
                    active_rule::Confidence::High => Confidence::High,
                };
                let finding = self
                    .s
                    .alert
                    .raise(r.param, crate::cut(r.evidence))
                    .payload(crate::cut(r.payload))
                    .confidence(confidence)
                    .other_info(crate::cut(r.detail));
                cx.report(finding, resp);
            }
        })
    }
}
