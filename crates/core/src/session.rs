//! Session profiles on the engine: a cookie jar, variables, extraction and
//! injection rules and macros, used by replay sends, fuzz jobs and races
//! (`--session NAME`).
//!
//! A send with a profile ([`Engine::session_send`]):
//!
//! 1. counts the request and runs the macros due before it (`before`,
//!    `every:N`);
//! 2. prepares the request (placeholders, the jar's cookies merged into
//!    `Cookie`, injection rules; see `oxytalon_session`);
//! 3. sends it through `oxytalon_replay` (the scope-checked connector);
//! 4. learns from the response (`Set-Cookie` into the jar, extraction rules
//!    into variables);
//! 5. when an on-match macro's condition holds, records that first attempt,
//!    runs the macro and sends the request once more.
//!
//! Macro steps are sent the same way (prepared, scope-checked, learnt from)
//! and recorded as flows with the caller as origin, a `session` hook note,
//! and a row in `session_flows` linking them to the main request. A step
//! that scope refuses ends the send with `out_of_scope`; one that fails on
//! the wire is noted and the send goes on.
//!
//! Variables found during one send are kept for that send (so concurrent
//! fuzz requests each use the token their own macro fetched) and also
//! become the profile's current values. The jar is shared.
//!
//! Profile definitions change through [`Engine::change_session`]
//! (`Engine::perform` for agents), audited as `session.*`. The live state
//! (jar, variables, request count) is changed by traffic and not audited.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use oxytalon_model::{CapturedMessage, Error, ErrorCode, HookEvent, NewFlow, Origin, Scheme};
use oxytalon_replay::{SendOptions, Sent, Target};
use oxytalon_session::{Compiled, Macro, ProfileConfig, ProfileState, Rule, RuleKind, Step};
pub use oxytalon_session::{
    Cookie, CookieJar, Location, Macro as SessionMacro, ProfileConfig as SessionConfig,
    ProfileState as SessionState, Rule as SessionRule, RuleKind as SessionRuleKind,
    Step as SessionStep, Trigger, Variable,
};
pub use oxytalon_store::SessionFlowLink;
use oxytalon_store::{StoredProfile, now_ms};
use serde::Serialize;

use crate::jobs::JobSource;
use crate::{Engine, EventKind};

/// A profile chosen for a send or job. `snapshot` is the definition an
/// approval showed; the approved action uses it instead of the stored one.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionSel {
    pub profile: String,
    pub snapshot: Option<Box<ProfileConfig>>,
}

impl SessionSel {
    pub fn named(profile: impl Into<String>) -> Self {
        Self {
            profile: profile.into(),
            snapshot: None,
        }
    }
}

/// A profile as shown: definition and live state.
#[derive(Debug, Clone, Serialize)]
pub struct SessionProfile {
    pub id: i64,
    pub name: String,
    pub config: ProfileConfig,
    pub state: ProfileState,
    pub created_ms: i64,
    pub updated_ms: i64,
}

/// A change to a profile.
#[derive(Debug, Clone)]
pub enum SessionChange {
    Create,
    Delete,
    AddRule(Rule),
    RemoveRule(u32),
    AddMacro {
        name: String,
        trigger: Trigger,
        steps: Vec<JobSource>,
        extract: Vec<Rule>,
    },
    RemoveMacro(String),
    ClearJar,
    /// Take the cookies of a flow: those its request sent and those its
    /// response set.
    SeedJar(i64),
    /// Set (`Some`) or remove a variable.
    SetVariable {
        name: String,
        value: Option<String>,
    },
    /// Proxied traffic to these hosts updates the jar (empty: none).
    SetTracking(Vec<String>),
    /// Apply and update the cookie jar, or not.
    UseJar(bool),
}

impl SessionChange {
    /// The audit action.
    pub fn kind(&self) -> &'static str {
        match self {
            SessionChange::Create => "session.create",
            SessionChange::Delete => "session.delete",
            SessionChange::AddRule(_) => "session.rule.add",
            SessionChange::RemoveRule(_) => "session.rule.remove",
            SessionChange::AddMacro { .. } => "session.macro.add",
            SessionChange::RemoveMacro(_) => "session.macro.remove",
            SessionChange::ClearJar => "session.jar.clear",
            SessionChange::SeedJar(_) => "session.jar.seed",
            SessionChange::SetVariable { .. } => "session.var.set",
            SessionChange::SetTracking(_) => "session.track.set",
            SessionChange::UseJar(_) => "session.jar.use",
        }
    }

    /// One line for approvals.
    pub fn describe(&self, profile: &str) -> String {
        match self {
            SessionChange::Create => format!("create session profile {profile:?}"),
            SessionChange::Delete => format!("delete session profile {profile:?}"),
            SessionChange::AddRule(r) => format!("session {profile:?}: add rule {}", r.describe()),
            SessionChange::RemoveRule(id) => format!("session {profile:?}: remove rule {id}"),
            SessionChange::AddMacro {
                name,
                trigger,
                steps,
                ..
            } => format!(
                "session {profile:?}: add macro {name:?} ({}, {} step(s))",
                trigger.text(),
                steps.len()
            ),
            SessionChange::RemoveMacro(n) => format!("session {profile:?}: remove macro {n:?}"),
            SessionChange::ClearJar => format!("session {profile:?}: clear the cookie jar"),
            SessionChange::SeedJar(f) => {
                format!("session {profile:?}: take the cookies of flow {f}")
            }
            SessionChange::SetVariable {
                name,
                value: Some(_),
            } => {
                format!("session {profile:?}: set variable {name}")
            }
            SessionChange::SetVariable { name, value: None } => {
                format!("session {profile:?}: remove variable {name}")
            }
            SessionChange::SetTracking(h) if h.is_empty() => {
                format!("session {profile:?}: stop tracking browser cookies")
            }
            SessionChange::SetTracking(h) => format!(
                "session {profile:?}: track browser cookies for {}",
                h.join(", ")
            ),
            SessionChange::UseJar(on) => format!(
                "session {profile:?}: {} the cookie jar",
                if *on { "use" } else { "do not use" }
            ),
        }
    }
}

/// One step of a macro run.
#[derive(Debug, Clone, Serialize)]
pub struct StepRun {
    pub macro_name: String,
    /// 1-based.
    pub step: u32,
    pub url: String,
    pub request_line: String,
    /// The recorded flow (absent when the request could not be built).
    pub flow_id: Option<i64>,
    pub status: Option<u16>,
    pub error: Option<String>,
    pub refused: bool,
}

/// A value an extraction rule found.
#[derive(Debug, Clone, Serialize)]
pub struct Extracted {
    pub variable: String,
    pub value: String,
    /// `csrf=form:csrf`.
    pub rule: String,
    pub flow_id: Option<i64>,
}

/// What [`Engine::run_session_macro`] did.
#[derive(Debug, Clone, Serialize)]
pub struct MacroRun {
    pub profile: String,
    pub macro_name: String,
    pub steps: Vec<StepRun>,
    pub extracted: Vec<Extracted>,
    /// The profile afterwards.
    pub session: SessionProfile,
}

/// A profile's live state, shared by every send and job that uses it.
pub(crate) struct Live {
    id: i64,
    state: Mutex<ProfileState>,
    /// Held from running a send's macros until its request is prepared, so
    /// concurrent sends (a fuzz job) don't each log in to a new server
    /// session and then go out with another send's cookie.
    turn: tokio::sync::Mutex<()>,
}

impl Live {
    fn lock(&self) -> MutexGuard<'_, ProfileState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Loaded profiles and the tracked-host list (for proxied traffic).
#[derive(Default)]
pub(crate) struct Sessions {
    live: HashMap<i64, Arc<Live>>,
    /// Profiles with tracked hosts: id and definition.
    tracked: Vec<(i64, ProfileConfig)>,
}

/// A profile in use by one send or job.
pub(crate) struct SessionUse {
    live: Arc<Live>,
    pub(crate) name: String,
    compiled: Compiled,
}

/// The main exchange of a send with a profile, not yet recorded, and the
/// flows its macros caused (recorded; linked once the main flow is).
pub(crate) struct SessionSent {
    pub sent: Sent,
    pub links: Vec<SessionFlowLink>,
}

/// One send's working set.
struct Run<'a> {
    u: &'a SessionUse,
    actor: &'a Origin,
    /// Values found during this send; they win over the profile's.
    overlay: BTreeMap<String, String>,
    links: Vec<SessionFlowLink>,
    steps: Vec<StepRun>,
    extracted: Vec<Extracted>,
    notes: Vec<String>,
}

fn parse_config(p: &StoredProfile) -> Result<ProfileConfig, Error> {
    serde_json::from_value(p.config.clone()).map_err(|e| {
        Error::internal(format!(
            "stored session profile {:?} is corrupt: {e}",
            p.name
        ))
    })
}

fn parse_state(p: &StoredProfile) -> ProfileState {
    serde_json::from_value(p.state.clone()).unwrap_or_default()
}

fn to_json<T: Serialize>(v: &T) -> Result<serde_json::Value, Error> {
    serde_json::to_value(v).map_err(|e| Error::internal(e.to_string()))
}

fn step_target(s: &Step) -> Target {
    Target {
        scheme: s.scheme,
        host: s.host.clone(),
        port: s.port,
        sni: s.sni.clone(),
        http_version: s.http_version,
    }
}

fn session_hook(action: &str, detail: String) -> HookEvent {
    HookEvent {
        stage: "session".into(),
        action: action.into(),
        direction: "request".into(),
        actor: None,
        detail: Some(detail),
    }
}

/// Split a captured flow request into the bytes that were sent.
fn captured(raw: &[u8], capture_limit: usize) -> CapturedMessage {
    let m = oxytalon_session::Message::parse(raw);
    let body = m.body();
    CapturedMessage {
        head: m.head().to_vec(),
        body: body[..body.len().min(capture_limit)].to_vec(),
        body_truncated: body.len() > capture_limit,
    }
}

impl Engine {
    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Load the tracked-host list (at open).
    pub(crate) fn load_session_tracking(&self) -> Result<(), Error> {
        let profiles = self.store().session_profiles()?;
        let tracked = profiles
            .iter()
            .filter_map(|p| parse_config(p).ok().map(|c| (p.id, c)))
            .filter(|(_, c)| !c.track_hosts.is_empty())
            .collect();
        self.sessions().tracked = tracked;
        Ok(())
    }

    fn live_of(&self, p: &StoredProfile) -> Arc<Live> {
        self.sessions()
            .live
            .entry(p.id)
            .or_insert_with(|| {
                Arc::new(Live {
                    id: p.id,
                    state: Mutex::new(parse_state(p)),
                    turn: tokio::sync::Mutex::new(()),
                })
            })
            .clone()
    }

    fn view_of(&self, p: StoredProfile) -> Result<SessionProfile, Error> {
        let config = parse_config(&p)?;
        let state = match self.sessions().live.get(&p.id) {
            Some(l) => l.lock().clone(),
            None => parse_state(&p),
        };
        Ok(SessionProfile {
            id: p.id,
            name: p.name,
            config,
            state,
            created_ms: p.created_ms,
            updated_ms: p.updated_ms,
        })
    }

    /// All profiles, oldest first.
    pub fn list_sessions(&self) -> Result<Vec<SessionProfile>, Error> {
        let stored = self.store().session_profiles()?;
        stored.into_iter().map(|p| self.view_of(p)).collect()
    }

    /// One profile, by name or id.
    pub fn get_session(&self, profile: &str) -> Result<SessionProfile, Error> {
        let p = self.store().session_profile(profile)?;
        self.view_of(p)
    }

    fn save_state(&self, live: &Live) {
        let json = match serde_json::to_value(&*live.lock()) {
            Ok(j) => j,
            Err(_) => return,
        };
        if let Err(e) = self.store().save_session_state(live.id, &json) {
            tracing::warn!(profile = live.id, error = %e, "session state not stored");
        }
    }

    fn session_changed(&self, actor: &Origin, name: &str) {
        self.publish(
            actor,
            EventKind::SessionChanged {
                name: name.to_string(),
            },
        );
    }

    /// Resolve the step sources of an `AddMacro` (so an approval shows,
    /// and the approved change stores, exactly these requests).
    pub(crate) fn resolve_session_change(&self, change: &mut SessionChange) -> Result<(), Error> {
        if let SessionChange::AddMacro { steps, .. } = change {
            for s in steps.iter_mut() {
                if !matches!(s, JobSource::Resolved { .. }) {
                    let (target, request) = self.resolve_job_source(s)?;
                    *s = JobSource::Resolved { target, request };
                }
            }
        }
        Ok(())
    }

    /// Change a profile (people directly; agents through `Engine::perform`).
    /// Returns the profile afterwards (before deletion, for `Delete`).
    pub fn change_session(
        &self,
        actor: &Origin,
        profile: &str,
        mut change: SessionChange,
    ) -> Result<SessionProfile, Error> {
        let action = change.kind();
        if let SessionChange::Create = change {
            oxytalon_session::validate_name("session profile", profile)?;
            let cfg = to_json(&ProfileConfig::default())?;
            let state = to_json(&ProfileState::default())?;
            let p = self
                .store()
                .create_session_profile(actor, profile, &cfg, &state)?;
            self.session_changed(actor, &p.name);
            return self.view_of(p);
        }
        if let SessionChange::Delete = change {
            let p = self.store().delete_session_profile(actor, profile)?;
            {
                let mut s = self.sessions();
                s.live.remove(&p.id);
                s.tracked.retain(|(id, _)| *id != p.id);
            }
            self.session_changed(actor, &p.name);
            return self.view_of(p);
        }
        self.resolve_session_change(&mut change)?;
        let stored = self.store().session_profile(profile)?;
        let mut config = parse_config(&stored)?;
        let live = self.live_of(&stored);
        let mut state_changed = false;
        let now = now_ms();
        let args = match change {
            SessionChange::Create | SessionChange::Delete => unreachable!("handled above"),
            SessionChange::AddRule(r) => {
                let r = config.add_rule(r)?;
                serde_json::json!({ "rule": r })
            }
            SessionChange::RemoveRule(id) => {
                let before = config.rules.len();
                config.rules.retain(|r| r.id != id);
                if config.rules.len() == before {
                    return Err(Error::new(
                        ErrorCode::NotFound,
                        format!("session profile {:?} has no rule {id}", stored.name),
                    ));
                }
                serde_json::json!({ "rule_id": id })
            }
            SessionChange::AddMacro {
                name,
                trigger,
                steps,
                extract,
            } => {
                if config.macros.iter().any(|m| m.name == name) {
                    return Err(Error::new(
                        ErrorCode::Conflict,
                        format!(
                            "session profile {:?} already has a macro named {name:?}",
                            stored.name
                        ),
                    ));
                }
                let mut out = Vec::new();
                for (i, s) in steps.into_iter().enumerate() {
                    let JobSource::Resolved { target, request } = s else {
                        unreachable!("resolved above");
                    };
                    out.push(Step {
                        scheme: target.scheme,
                        host: target.host,
                        port: target.port,
                        sni: target.sni,
                        http_version: target.http_version,
                        request,
                        source: Some(format!("step {}", i + 1)),
                    });
                }
                let extract = extract
                    .into_iter()
                    .map(|mut r| {
                        r.kind = RuleKind::Extract;
                        r
                    })
                    .collect();
                let m = Macro {
                    name,
                    trigger,
                    steps: out,
                    extract,
                };
                m.validate()?;
                let args = serde_json::json!({
                    "macro": m.name,
                    "trigger": m.trigger.text(),
                    "steps": m.steps.iter().map(|s| serde_json::json!({
                        "target": s.url(),
                        "request": s.first_line(),
                        "request_len": s.request.len(),
                    })).collect::<Vec<_>>(),
                    "extract": m.extract.iter().map(Rule::spec).collect::<Vec<_>>(),
                });
                config.macros.push(m);
                args
            }
            SessionChange::RemoveMacro(name) => {
                let before = config.macros.len();
                config.macros.retain(|m| m.name != name);
                if config.macros.len() == before {
                    return Err(Error::new(
                        ErrorCode::NotFound,
                        format!("session profile {:?} has no macro {name:?}", stored.name),
                    ));
                }
                serde_json::json!({ "macro": name })
            }
            SessionChange::ClearJar => {
                let n = {
                    let mut st = live.lock();
                    let n = st.jar.len();
                    st.jar.clear();
                    n
                };
                state_changed = true;
                serde_json::json!({ "removed": n })
            }
            SessionChange::SeedJar(flow_id) => {
                let flow = self.reader().flow(flow_id)?;
                let https = flow.scheme == Scheme::Https;
                let (taken, set) = {
                    let mut st = live.lock();
                    let request = &flow.request.head;
                    let taken = oxytalon_session::seed_from_request(
                        &mut st.jar,
                        request,
                        &flow.host,
                        https,
                        now,
                    );
                    let set = flow
                        .response
                        .as_ref()
                        .map(|r| {
                            oxytalon_session::learn_cookies(
                                &mut st.jar,
                                request,
                                &flow.host,
                                https,
                                &r.head,
                                now,
                            )
                        })
                        .unwrap_or_default();
                    (taken, set)
                };
                state_changed = true;
                serde_json::json!({ "flow_id": flow_id, "from_request": taken, "from_response": set })
            }
            SessionChange::SetVariable { name, value } => {
                oxytalon_session::validate_name("variable", &name)?;
                {
                    let mut st = live.lock();
                    match &value {
                        Some(v) => st.set_var(&name, v, format!("set by {actor}"), now),
                        None => {
                            st.vars.remove(&name);
                        }
                    }
                }
                state_changed = true;
                // The value itself is not audited (tokens are secrets).
                serde_json::json!({ "variable": name, "set": value.is_some(), "len": value.map(|v| v.len()) })
            }
            SessionChange::SetTracking(hosts) => {
                let hosts: Vec<String> = hosts
                    .into_iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect();
                for h in &hosts {
                    let bare = h.strip_prefix("*.").unwrap_or(h);
                    if bare.is_empty() || bare.contains(['/', ' ', '*', ':']) {
                        return Err(Error::invalid(format!(
                            "invalid host {h:?}: use a host name or *.domain"
                        )));
                    }
                }
                config.track_hosts = hosts.clone();
                serde_json::json!({ "hosts": hosts })
            }
            SessionChange::UseJar(on) => {
                config.use_jar = on;
                serde_json::json!({ "use_jar": on })
            }
        };
        config.validate()?;
        let mut args = args;
        args["profile"] = serde_json::json!(stored.name);
        let state = if state_changed {
            Some(to_json(&*live.lock())?)
        } else {
            None
        };
        let p = self.store().update_session_profile(
            actor,
            stored.id,
            &to_json(&config)?,
            state.as_ref(),
            action,
            &args,
        )?;
        {
            let mut s = self.sessions();
            s.tracked.retain(|(id, _)| *id != p.id);
            if !config.track_hosts.is_empty() {
                s.tracked.push((p.id, config.clone()));
            }
        }
        self.session_changed(actor, &p.name);
        self.view_of(p)
    }

    /// Take a profile for a send or job.
    pub(crate) fn session_use(&self, sel: &SessionSel) -> Result<Arc<SessionUse>, Error> {
        let stored = self.store().session_profile(&sel.profile)?;
        let config = match &sel.snapshot {
            Some(c) => (**c).clone(),
            None => parse_config(&stored)?,
        };
        Ok(Arc::new(SessionUse {
            live: self.live_of(&stored),
            name: stored.name,
            compiled: Compiled::new(config)?,
        }))
    }

    /// The stored definition of a profile (what an approval snapshots).
    pub(crate) fn session_config(&self, profile: &str) -> Result<(String, ProfileConfig), Error> {
        let stored = self.store().session_profile(profile)?;
        let c = parse_config(&stored)?;
        Ok((stored.name, c))
    }

    /// Proxied traffic to a tracked host updates the jar of the profiles
    /// that track it.
    pub(crate) fn track_session_cookies(&self, f: &NewFlow) {
        if f.origin != Origin::Proxy {
            return;
        }
        let ids: Vec<i64> = {
            let s = self.sessions();
            if s.tracked.is_empty() {
                return;
            }
            s.tracked
                .iter()
                .filter(|(_, c)| c.tracks(&f.host))
                .map(|(id, _)| *id)
                .collect()
        };
        for id in ids {
            let Ok(stored) = self.store().session_profile(&id.to_string()) else {
                continue;
            };
            let live = self.live_of(&stored);
            let now = now_ms();
            let https = f.scheme == Scheme::Https;
            {
                let mut st = live.lock();
                oxytalon_session::seed_from_request(
                    &mut st.jar,
                    &f.request.head,
                    &f.host,
                    https,
                    now,
                );
                if let Some(r) = &f.response {
                    oxytalon_session::learn_cookies(
                        &mut st.jar,
                        &f.request.head,
                        &f.host,
                        https,
                        &r.head,
                        now,
                    );
                }
            }
            self.save_state(&live);
        }
    }

    /// Prepare `raw` for `target` with the profile and this send's values.
    fn session_prepare(
        &self,
        run: &Run<'_>,
        raw: &[u8],
        target: &Target,
    ) -> oxytalon_session::Prepared {
        let view = {
            let mut v = run.u.live.lock().clone();
            for (k, val) in &run.overlay {
                v.set_var(k, val, String::new(), 0);
            }
            v
        };
        run.u.compiled.prepare(
            raw,
            &target.host,
            target.scheme == Scheme::Https,
            &view,
            now_ms(),
        )
    }

    /// Learn from a response: cookies into the jar, extraction rules (the
    /// profile's and, for a macro step, the macro's) into variables.
    fn session_learn(
        &self,
        run: &mut Run<'_>,
        macro_index: Option<usize>,
        sent_request: &[u8],
        target: &Target,
        flow: &NewFlow,
        flow_id: Option<i64>,
    ) -> Vec<String> {
        let Some(resp) = &flow.response else {
            return Vec::new();
        };
        let now = now_ms();
        let mut notes = {
            let mut st = run.u.live.lock();
            run.u.compiled.learn_cookies(
                &mut st,
                sent_request,
                &target.host,
                target.scheme == Scheme::Https,
                &resp.head,
                now,
            )
        };
        let decoded = oxytalon_http::decode_message(
            &resp.head,
            &resp.body,
            resp.body_truncated,
            &self.decode_limits(),
        );
        let found = run
            .u
            .compiled
            .extract(macro_index, &resp.head, &decoded.body);
        if !found.is_empty() {
            let mut st = run.u.live.lock();
            let source = match flow_id {
                Some(id) => format!("flow {id}"),
                None => format!("response to {} {}", flow.method, flow.target),
            };
            for (var, value, rule) in &found {
                st.set_var(var, value, format!("{source} ({rule})"), now);
                run.overlay.insert(var.clone(), value.clone());
            }
            notes.push(format!(
                "extracted {}",
                found
                    .iter()
                    .map(|(v, _, _)| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        for (variable, value, rule) in found {
            run.extracted.push(Extracted {
                variable,
                value,
                rule,
                flow_id,
            });
        }
        notes
    }

    async fn record_now(self: &Arc<Self>, flow: NewFlow) -> Result<i64, Error> {
        let engine = self.clone();
        tokio::task::spawn_blocking(move || engine.record_flow(flow).map(|id| id.0))
            .await
            .map_err(|e| Error::internal(e.to_string()))?
    }

    /// Run one macro's steps in order.
    async fn run_macro_steps(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        index: usize,
        why: &str,
        opts: &SendOptions,
    ) -> Result<(), Error> {
        let m = run.u.compiled.config.macros[index].clone();
        let n = m.steps.len();
        for (k, step) in m.steps.iter().enumerate() {
            let target = step_target(step);
            let prepared = self.session_prepare(run, &step.request, &target);
            let mut step_opts = opts.clone();
            step_opts.origin = run.actor.clone();
            // Macro steps are sent as prepared: Content-Length was fixed if needed.
            step_opts.update_content_length = false;
            let mut result = StepRun {
                macro_name: m.name.clone(),
                step: k as u32 + 1,
                url: step.url(),
                request_line: step.first_line(),
                flow_id: None,
                status: None,
                error: None,
                refused: false,
            };
            let mut sent =
                match oxytalon_replay::send(self.connector(), &target, &prepared.bytes, &step_opts)
                    .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        result.error = Some(e.message.clone());
                        run.notes.push(format!(
                            "macro {} step {}: not sent: {}",
                            m.name, result.step, e.message
                        ));
                        run.steps.push(result);
                        continue;
                    }
                };
            let refusal = sent.refusal.take();
            let mut notes = prepared.notes.clone();
            if refusal.is_none() {
                notes.extend(self.session_learn(
                    run,
                    Some(index),
                    &prepared.bytes,
                    &target,
                    &sent.flow,
                    None,
                ));
            }
            sent.flow.hooks.push(session_hook(
                "macro_step",
                format!(
                    "profile {}, macro {} ({why}), step {}/{n}{}",
                    run.u.name,
                    m.name,
                    k + 1,
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", notes.join("; "))
                    }
                ),
            ));
            if prepared.bytes != step.request {
                sent.flow.original_request = Some(captured(&step.request, opts.capture_limit));
            }
            result.status = sent.flow.status;
            result.error = sent.flow.error.clone();
            result.refused = refusal.is_some();
            let id = self.record_now(sent.flow).await?;
            result.flow_id = Some(id);
            // Now that the step has a flow id, say where the values came from.
            {
                let mut st = run.u.live.lock();
                for e in run.extracted.iter_mut().filter(|e| e.flow_id.is_none()) {
                    e.flow_id = Some(id);
                    if let Some(v) = st.vars.get_mut(&e.variable)
                        && v.value == e.value
                    {
                        v.source = format!("flow {id} ({})", e.rule);
                    }
                }
            }
            run.links.push(SessionFlowLink {
                flow_id: id,
                main_flow_id: None,
                profile_id: run.u.live.id,
                profile: run.u.name.clone(),
                macro_name: Some(m.name.clone()),
                step: Some(k as u32 + 1),
                role: "macro".into(),
            });
            if let Some(err) = &result.error
                && refusal.is_none()
            {
                run.notes.push(format!(
                    "macro {} step {} failed: {err} (flow {id})",
                    m.name, result.step
                ));
            }
            run.steps.push(result);
            if let Some(e) = refusal {
                return Err(Error::new(
                    ErrorCode::OutOfScope,
                    format!(
                        "session profile {}: macro {} step {} was refused: {} (recorded as flow {id})",
                        run.u.name,
                        m.name,
                        k + 1,
                        e.message
                    ),
                ));
            }
        }
        run.notes.push(format!("ran macro {} ({why})", m.name));
        Ok(())
    }

    /// Run the macros `due`, then prepare and send one main request; learn
    /// from its response. The macros and the preparing hold the profile's
    /// turn; the send doesn't.
    async fn session_send_once(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        due: &[usize],
        target: &Target,
        raw: &[u8],
        opts: &SendOptions,
    ) -> Result<Sent, Error> {
        let u = run.u;
        let prepared = {
            let _turn = u.live.turn.lock().await;
            for &i in due {
                let why = u.compiled.config.macros[i].trigger.text();
                self.run_macro_steps(run, i, &why, opts).await?;
            }
            self.session_prepare(run, raw, target)
        };
        let mut sent =
            oxytalon_replay::send(self.connector(), target, &prepared.bytes, opts).await?;
        if prepared.bytes != raw {
            sent.flow.original_request = Some(captured(raw, opts.capture_limit));
        }
        run.notes.extend(prepared.notes);
        if sent.refusal.is_none() {
            let notes = self.session_learn(run, None, &prepared.bytes, target, &sent.flow, None);
            run.notes.extend(notes);
        }
        Ok(sent)
    }

    /// Send `raw` to `target` with a profile (see the module docs). With
    /// `retry`, an on-match macro may run and the request be sent once more.
    pub(crate) async fn session_send(
        self: &Arc<Self>,
        u: &SessionUse,
        actor: &Origin,
        target: &Target,
        raw: &[u8],
        opts: &SendOptions,
        retry: bool,
    ) -> Result<SessionSent, Error> {
        let mut run = Run {
            u,
            actor,
            overlay: BTreeMap::new(),
            links: Vec::new(),
            steps: Vec::new(),
            extracted: Vec::new(),
            notes: Vec::new(),
        };
        let n = {
            let mut st = u.live.lock();
            st.requests += 1;
            st.requests
        };
        let result = self
            .session_send_inner(&mut run, n, target, raw, opts, retry)
            .await;
        self.save_state(&u.live);
        let mut sent = match result {
            Ok(s) => s,
            Err(e) => {
                // Macro flows already recorded stay linked to nothing.
                let _ = self.link_session(&run.links, None);
                return Err(e);
            }
        };
        sent.flow.hooks.push(session_hook(
            "applied",
            format!("profile {}: {}", u.name, run.notes.join("; ")),
        ));
        Ok(SessionSent {
            sent,
            links: run.links,
        })
    }

    async fn session_send_inner(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        n: u64,
        target: &Target,
        raw: &[u8],
        opts: &SendOptions,
        retry: bool,
    ) -> Result<Sent, Error> {
        let due = run.u.compiled.before_macros(n);
        let sent = self.session_send_once(run, &due, target, raw, opts).await?;
        if !retry || sent.refusal.is_some() {
            return Ok(sent);
        }
        let Some(resp) = &sent.flow.response else {
            return Ok(sent);
        };
        let decoded = oxytalon_http::decode_message(
            &resp.head,
            &resp.body,
            resp.body_truncated,
            &self.decode_limits(),
        );
        let Some(i) = run
            .u
            .compiled
            .retry_macro(sent.flow.status, &resp.head, &decoded.body)
        else {
            return Ok(sent);
        };
        let name = run.u.compiled.config.macros[i].name.clone();
        let mut first = sent;
        first.flow.hooks.push(session_hook(
            "retried",
            format!(
                "profile {}: {}; the response matched macro {name}'s trigger: macro run and request sent again",
                run.u.name,
                run.notes.join("; ")
            ),
        ));
        let id = self.record_now(first.flow).await?;
        run.links.push(SessionFlowLink {
            flow_id: id,
            main_flow_id: None,
            profile_id: run.u.live.id,
            profile: run.u.name.clone(),
            macro_name: Some(name.clone()),
            step: None,
            role: "attempt".into(),
        });
        run.notes = vec![format!("retry of flow {id}")];
        self.session_send_once(run, &[i], target, raw, opts).await
    }

    /// Prepare the requests of a race with a profile: the macros due run
    /// once, and every copy gets the same values.
    pub(crate) async fn session_prepare_batch(
        self: &Arc<Self>,
        u: &SessionUse,
        actor: &Origin,
        target: &Target,
        requests: &[Vec<u8>],
        opts: &SendOptions,
    ) -> Result<(Vec<Vec<u8>>, Vec<SessionFlowLink>, String), Error> {
        let mut run = Run {
            u,
            actor,
            overlay: BTreeMap::new(),
            links: Vec::new(),
            steps: Vec::new(),
            extracted: Vec::new(),
            notes: Vec::new(),
        };
        let first = {
            let mut st = u.live.lock();
            st.requests += 1;
            let first = st.requests;
            st.requests += requests.len().saturating_sub(1) as u64;
            first
        };
        let turn = u.live.turn.lock().await;
        let mut result = Ok(());
        for i in u.compiled.before_macros(first) {
            let why = u.compiled.config.macros[i].trigger.text();
            result = self.run_macro_steps(&mut run, i, &why, opts).await;
            if result.is_err() {
                break;
            }
        }
        self.save_state(&u.live);
        if let Err(e) = result {
            let _ = self.link_session(&run.links, None);
            return Err(e);
        }
        let mut out = Vec::new();
        for r in requests {
            let p = self.session_prepare(&run, r, target);
            if out.is_empty() {
                run.notes.extend(p.notes);
            }
            out.push(p.bytes);
        }
        drop(turn);
        Ok((
            out,
            run.links,
            format!("profile {}: {}", u.name, run.notes.join("; ")),
        ))
    }

    /// Prepare a request the browser crawler's proxy is forwarding: the
    /// profile's placeholders, jar cookies and injection rules, with no
    /// macros (they ran when the crawl started).
    pub(crate) fn session_prepare_proxied(
        &self,
        u: &SessionUse,
        raw: &[u8],
        host: &str,
        https: bool,
    ) -> oxytalon_session::Prepared {
        let view = u.live.lock().clone();
        let p = u.compiled.prepare(raw, host, https, &view, now_ms());
        {
            let mut st = u.live.lock();
            st.requests += 1;
        }
        p
    }

    /// Learn from one race response (cookies and extraction rules).
    pub(crate) fn session_learn_response(
        &self,
        u: &SessionUse,
        sent_request: &[u8],
        target: &Target,
        flow: &NewFlow,
    ) {
        let actor = flow.origin.clone();
        let mut run = Run {
            u,
            actor: &actor,
            overlay: BTreeMap::new(),
            links: Vec::new(),
            steps: Vec::new(),
            extracted: Vec::new(),
            notes: Vec::new(),
        };
        self.session_learn(&mut run, None, sent_request, target, flow, None);
        self.save_state(&u.live);
    }

    /// Link recorded macro flows to their main flow.
    pub(crate) fn link_session(
        &self,
        links: &[SessionFlowLink],
        main: Option<i64>,
    ) -> Result<(), Error> {
        let links: Vec<SessionFlowLink> = links
            .iter()
            .cloned()
            .map(|mut l| {
                l.main_flow_id = main;
                l
            })
            .collect();
        self.store().link_session_flows(&links)
    }

    /// Flows a profile caused for (or as) this flow.
    pub fn session_flow_links(&self, flow_id: i64) -> Result<Vec<SessionFlowLink>, Error> {
        self.store().session_flow_links(flow_id)
    }

    /// Run a macro now (`session macro run`, the desktop's Test macro),
    /// as `actor`, and show what it extracted. `snapshot` is the macro an
    /// approval showed. Audited as `session.macro.run`.
    pub async fn run_session_macro(
        self: &Arc<Self>,
        actor: &Origin,
        profile: &str,
        macro_name: &str,
        snapshot: Option<Box<ProfileConfig>>,
    ) -> Result<MacroRun, Error> {
        let u = self.session_use(&SessionSel {
            profile: profile.to_string(),
            snapshot,
        })?;
        let index = u
            .compiled
            .config
            .macros
            .iter()
            .position(|m| m.name == macro_name)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("session profile {:?} has no macro {macro_name:?}", u.name),
                )
            })?;
        let mut run = Run {
            u: &u,
            actor,
            overlay: BTreeMap::new(),
            links: Vec::new(),
            steps: Vec::new(),
            extracted: Vec::new(),
            notes: Vec::new(),
        };
        let opts = SendOptions::new(actor.clone());
        let result = {
            let _turn = u.live.turn.lock().await;
            self.run_macro_steps(&mut run, index, "run by hand", &opts)
                .await
        };
        self.save_state(&u.live);
        let _ = self.link_session(&run.links, None);
        let audit = serde_json::json!({
            "profile": u.name,
            "macro": macro_name,
            "flows": run.steps.iter().filter_map(|s| s.flow_id).collect::<Vec<_>>(),
            "extracted": run.extracted.iter().map(|e| &e.variable).collect::<Vec<_>>(),
        });
        let code = match &result {
            Ok(()) => "ok",
            Err(e) => e.code.as_str(),
        };
        self.store()
            .append_audit(actor, "session.macro.run", &audit, code)?;
        result?;
        let session = self.get_session(&u.name)?;
        Ok(MacroRun {
            profile: u.name.clone(),
            macro_name: macro_name.to_string(),
            steps: run.steps,
            extracted: run.extracted,
            session,
        })
    }
}

/// What an approval shows about a profile used by a send: its macros with
/// their requests (as `(label, target, bytes)`) and a JSON description.
pub(crate) fn describe_use(
    name: &str,
    config: &ProfileConfig,
) -> (serde_json::Value, Vec<(String, String, Vec<u8>)>) {
    let mut requests = Vec::new();
    let macros: Vec<serde_json::Value> = config
        .macros
        .iter()
        .filter(|m| m.trigger != Trigger::Manual)
        .map(|m| {
            for (i, s) in m.steps.iter().enumerate() {
                requests.push((
                    format!("macro {} ({}) step {}", m.name, m.trigger.text(), i + 1),
                    format!("{} {}", s.url(), s.http_version.as_str()),
                    s.request.clone(),
                ));
            }
            serde_json::json!({
                "name": m.name,
                "trigger": m.trigger.text(),
                "steps": m.steps.iter().map(|s| serde_json::json!({
                    "target": s.url(),
                    "request": s.first_line(),
                    "request_len": s.request.len(),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let json = serde_json::json!({
        "profile": name,
        "use_jar": config.use_jar,
        "rules": config.rules.iter().map(Rule::describe).collect::<Vec<_>>(),
        "macros": macros,
    });
    (json, requests)
}
