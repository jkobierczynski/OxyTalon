//! Extension traffic hooks (phase 7, M4b).
//!
//! An extension that provides `traffic-hook` and was granted the `traffic`
//! capability sees proxied messages as its manifest's `[hook]` table
//! selects (directions, bodies, a flow-query `when`). The hooks run as one
//! pipeline stage after match-and-replace and before intercept, in
//! extension-id order, each on the message as the hooks before it left it.
//!
//! The stage fails open: a hook that errors, faults or is not done within
//! [`HOOK_WAIT`] leaves the message as it was, and the flow's hook notes
//! say so. A hook runs in an instance of its own (not the one that runs
//! the extension's checks and commands), with [`Limits::hook`]: about a
//! tenth of the fuel of other calls. After a fault the instance is loaded
//! again; after [`MAX_FAULTS`] faults within a minute the hook is
//! suspended until the extension is loaded again (disable and enable, or
//! an update). Scope is checked again by the proxy on what a hook returns,
//! so a hook cannot redirect traffic, and a hook never sends: its instance
//! has no sender.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use oxytalon_ext::manifest::HookDef;
use oxytalon_ext::traffic_hook::{self, Verdict as HookVerdict};
use oxytalon_ext::{Component, Grants, Host, Limits, Loaded, Services};
use oxytalon_model::{Error, HookEvent};
use oxytalon_proxy::{BoxFuture, Direction, Interest, Message, Outcome, Stage, Verdict};
use oxytalon_store::Query;

use crate::Engine;

/// How long a message waits for one hook before it passes unchanged.
pub const HOOK_WAIT: Duration = Duration::from_millis(250);
/// Faults within [`FAULT_WINDOW`] that suspend a hook.
pub const MAX_FAULTS: usize = 5;
pub const FAULT_WINDOW: Duration = Duration::from_secs(60);
/// Longest drop reason passed on to the client.
const MAX_REASON: usize = 200;

/// What a hook is called for, from its manifest.
#[derive(Debug, Clone)]
pub(crate) struct HookCfg {
    requests: bool,
    responses: bool,
    body: bool,
    when: Option<Query>,
}

impl HookCfg {
    pub(crate) fn new(def: &HookDef) -> Result<Self, Error> {
        let when = def.when.as_deref().map(Query::parse).transpose()?;
        Ok(Self {
            requests: def.requests(),
            responses: def.responses(),
            body: def.body,
            when,
        })
    }

    fn direction(&self, d: Direction) -> bool {
        match d {
            Direction::Request => self.requests,
            Direction::Response => self.responses,
        }
    }

    fn interest(&self, msg: &Message) -> Interest {
        if !self.direction(msg.direction) {
            Interest::None
        } else if self.body || self.when.as_ref().is_some_and(Query::needs_body) {
            Interest::Body
        } else {
            Interest::Head
        }
    }
}

/// Makes the services of a fresh instance.
pub(crate) type ServicesFn = Box<dyn Fn() -> Box<dyn Services> + Send + Sync>;

struct Inst {
    loaded: Option<Loaded>,
    faults: VecDeque<Instant>,
    suspended: Option<String>,
}

/// One extension's hook: its instance and what it needs to load another.
pub(crate) struct HookSlot {
    pub(crate) id: String,
    cfg: HookCfg,
    host: Host,
    component: Component,
    grants: Grants,
    services: ServicesFn,
    inst: Mutex<Inst>,
}

impl HookSlot {
    pub(crate) fn load(
        id: &str,
        cfg: HookCfg,
        host: Host,
        component: Component,
        grants: Grants,
        services: ServicesFn,
    ) -> Result<Self, Error> {
        let loaded = host.load(&component, &grants, Limits::hook(), services())?;
        Ok(Self {
            id: id.to_string(),
            cfg,
            host,
            component,
            grants,
            services,
            inst: Mutex::new(Inst {
                loaded: Some(loaded),
                faults: VecDeque::new(),
                suspended: None,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inst> {
        self.inst.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Why the hook is not called any more, if it is not.
    pub(crate) fn suspended(&self) -> Option<String> {
        self.lock().suspended.clone()
    }

    /// Run the hook. An error is a line for the extension's log; the
    /// second value says whether the hook was suspended by this call.
    fn call(&self, msg: &traffic_hook::Message) -> Result<HookVerdict, (String, bool)> {
        let mut inst = self.lock();
        if let Some(why) = &inst.suspended {
            return Err((why.clone(), false));
        }
        let Some(loaded) = inst.loaded.as_mut() else {
            return Err(("the hook is not loaded".into(), false));
        };
        let e = match loaded.on_message(msg) {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        if loaded.faulted().is_none() {
            return Err((e.message, false));
        }
        // A fault: count it, then load a fresh instance or suspend.
        let now = Instant::now();
        inst.faults.push_back(now);
        while inst
            .faults
            .front()
            .is_some_and(|t| now.duration_since(*t) > FAULT_WINDOW)
        {
            inst.faults.pop_front();
        }
        inst.loaded = None;
        if inst.faults.len() >= MAX_FAULTS {
            inst.suspended = Some(format!(
                "traffic hook suspended after {MAX_FAULTS} faults within a minute (last: {}); \
                 disable and enable the extension to load it again",
                e.message
            ));
            return Err((e.message, true));
        }
        match self.host.load(
            &self.component,
            &self.grants,
            Limits::hook(),
            (self.services)(),
        ) {
            Ok(l) => inst.loaded = Some(l),
            Err(le) => {
                inst.suspended = Some(format!(
                    "traffic hook suspended: it could not be loaded again ({})",
                    le.message
                ));
                return Err((e.message, true));
            }
        }
        Err((e.message, false))
    }
}

impl Engine {
    /// For tests: another wait than [`HOOK_WAIT`], which a busy machine can
    /// miss. Only the first call counts.
    #[doc(hidden)]
    pub fn use_hook_wait(&self, wait: Duration) {
        let _ = self.hook_wait.set(wait);
    }
}

/// The pipeline stage that runs every loaded hook.
pub(crate) struct ExtHookStage(pub(crate) Weak<Engine>);

impl ExtHookStage {
    fn slots(&self) -> Vec<Arc<HookSlot>> {
        self.0.upgrade().map(|e| e.hook_slots()).unwrap_or_default()
    }
}

fn hook_message(
    msg: &Message,
    head: &[u8],
    body: Option<&Vec<u8>>,
    cfg: &HookCfg,
) -> traffic_hook::Message {
    let scheme = msg.scheme.as_str();
    traffic_hook::Message {
        direction: match msg.direction {
            Direction::Request => traffic_hook::Direction::Request,
            Direction::Response => traffic_hook::Direction::Response,
        },
        method: msg.method.clone(),
        // Plain-HTTP proxy requests carry the absolute form: the whole URL.
        url: if msg.target.get(..8).is_some_and(|h| {
            let h = h.to_ascii_lowercase();
            h.starts_with("http://") || h.starts_with("https://")
        }) {
            msg.target.clone()
        } else {
            format!("{scheme}://{}:{}{}", msg.host, msg.port, msg.target)
        },
        status: msg.status().unwrap_or(0),
        head: head.to_vec(),
        body: if cfg.body { body.cloned() } else { None },
    }
}

fn cut_reason(s: &str) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() <= MAX_REASON {
        clean
    } else {
        let mut c: String = clean.chars().take(MAX_REASON).collect();
        c.push('…');
        c
    }
}

impl Stage for ExtHookStage {
    fn name(&self) -> &'static str {
        "extensions"
    }

    fn interest(&self, msg: &Message) -> Interest {
        self.slots()
            .iter()
            .map(|s| s.cfg.interest(msg))
            .max()
            .unwrap_or(Interest::None)
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        Box::pin(async move {
            let Some(engine) = self.0.upgrade() else {
                return Verdict::pass();
            };
            let slots = engine.hook_slots();
            let wait = engine.hook_wait.get().copied().unwrap_or(HOOK_WAIT);
            let mut head = msg.head.clone();
            let mut body = msg.body.clone();
            let mut changed = Vec::new();
            let mut notes = Vec::new();
            for slot in slots {
                if slot.cfg.interest(msg) == Interest::None {
                    continue;
                }
                if let Some(q) = &slot.cfg.when {
                    let mut current = msg.clone();
                    current.head = head.clone();
                    current.body = body.clone();
                    if !q.matches_flow(None, &crate::hooks::flow_view(&current)) {
                        continue;
                    }
                }
                let hmsg = hook_message(msg, &head, body.as_ref(), &slot.cfg);
                let s = slot.clone();
                let asked = Instant::now();
                let task = tokio::task::spawn_blocking(move || {
                    let result = s.call(&hmsg);
                    (result, asked.elapsed())
                });
                let late = |suspended| {
                    let why = format!("no verdict within {} ms", wait.as_millis());
                    Err((why, suspended))
                };
                // When the hook was done decides, not when this task got to
                // look, which on a busy machine is later.
                let result = match tokio::time::timeout(wait, task).await {
                    Ok(Ok((r, took))) if took > wait => late(matches!(r, Err((_, true)))),
                    Ok(Ok((r, _))) => r,
                    Ok(Err(e)) => Err((format!("the hook task failed: {e}"), false)),
                    Err(_) => late(false),
                };
                let id = &slot.id;
                match result {
                    Ok(HookVerdict::Pass) => {}
                    Ok(HookVerdict::Replace(r)) => {
                        head = r.head;
                        if slot.cfg.body
                            && body.is_some()
                            && let Some(b) = r.body
                        {
                            body = Some(b);
                        }
                        changed.push(id.clone());
                    }
                    Ok(HookVerdict::Drop(reason)) => {
                        let reason = cut_reason(&reason);
                        let mut detail = format!("ext:{id} dropped it: {reason}");
                        if !changed.is_empty() {
                            detail.push_str(&format!(
                                "; changed before by ext:{}",
                                changed.join(", ext:")
                            ));
                        }
                        return Verdict {
                            outcome: Outcome::Drop {
                                reason: format!("extension {id}: {reason}"),
                            },
                            event: Some(HookEvent {
                                stage: "extensions".into(),
                                action: "dropped".into(),
                                direction: msg.direction.as_str().into(),
                                actor: None,
                                detail: Some(detail),
                            }),
                        };
                    }
                    Err((why, suspended)) => {
                        engine.ext_log_line(
                            id,
                            "error",
                            &format!("traffic hook: {why}; the message passed unchanged"),
                        );
                        if suspended {
                            engine.ext_log_line(
                                id,
                                "error",
                                &format!("traffic hook suspended after {MAX_FAULTS} faults within a minute"),
                            );
                            engine.publish(
                                &oxytalon_model::Origin::System,
                                crate::EventKind::ModulesChanged,
                            );
                        }
                        notes.push(format!("ext:{id} passed it unchanged ({why})"));
                    }
                }
            }
            if changed.is_empty() && notes.is_empty() {
                return Verdict::pass();
            }
            let mut detail = Vec::new();
            if !changed.is_empty() {
                detail.push(format!("changed by ext:{}", changed.join(", ext:")));
            }
            detail.extend(notes);
            let event = Some(HookEvent {
                stage: "extensions".into(),
                action: if changed.is_empty() {
                    "failed_open"
                } else {
                    "modified"
                }
                .into(),
                direction: msg.direction.as_str().into(),
                actor: None,
                detail: Some(detail.join("; ")),
            });
            if changed.is_empty() {
                return Verdict {
                    outcome: Outcome::Pass,
                    event,
                };
            }
            let body = if body != msg.body { body } else { None };
            Verdict {
                outcome: Outcome::Replace { head, body },
                event,
            }
        })
    }
}
