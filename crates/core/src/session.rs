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
//!
//! A profile's **credential** (`oxytalon_session::credential`) is applied
//! last when a request is prepared. Its secrets live in `profile_secrets`,
//! are set by people only, audited by name and never shown. An OAuth 2
//! credential gets its access token from the token endpoint when there is
//! none or it expires within 30 s, single-flight per profile (concurrent
//! sends wait for one token request), and again once when a response has
//! one of its `refresh_on` statuses, after which the request is sent once
//! more. A refresh token the endpoint issued is used (and kept when it
//! rotates). Token requests go through the scope-checked connector, count
//! against the budget like macro steps, and are recorded per the
//! credential's `record` option: with the secrets and issued tokens masked
//! (default), as sent, or not at all.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use oxytalon_model::{CapturedMessage, Error, ErrorCode, HookEvent, NewFlow, Origin, Scheme};
use oxytalon_replay::{SendOptions, Sent, Target};
use oxytalon_session::credential::{
    self, ACCESS_TOKEN_KEY, Credential, ROTATED_REFRESH_KEY, TokenMeta, TokenRecording,
};
pub use oxytalon_session::credential::{
    ClientAuth, Credential as SessionCredential, Grant, KeyLocation, OAuth2, Param as TokenParam,
    TokenMeta as SessionTokenMeta, TokenRecording as SessionTokenRecording,
};
pub use oxytalon_session::signer::{
    HmacAlg, HmacSigner, KeyEncoding, SigEncoding, SigV4, Signer as SessionSigner, TimeFormat,
};
use oxytalon_session::signer::{SECRET_AWS_SESSION_TOKEN, SignKeys, Signer};
use oxytalon_session::{
    Came, Carried, CheckExpect, Compiled, Macro, ProfileConfig, ProfileState, Rule, RuleKind,
    SessionCheck, Step,
};
pub use oxytalon_session::{CheckExpect as SessionCheckExpect, SessionCheck as SessionCheckConfig};
pub use oxytalon_session::{
    Cookie, CookieJar, Location, Macro as SessionMacro, ProfileConfig as SessionConfig,
    ProfileState as SessionState, Rule as SessionRule, RuleKind as SessionRuleKind,
    Step as SessionStep, Trigger, Variable,
};
pub use oxytalon_store::SessionFlowLink;
use oxytalon_store::vault::{self, SecretId};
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
    /// The secrets set (names only; values are never shown).
    pub secrets: Vec<String>,
    /// An issued access token is kept.
    pub has_token: bool,
    /// Why its rules, macros, cookies and variables cannot be read. They are
    /// left out here then, and the profile is not used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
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
    /// Set or remove the credential (people only). Tokens issued for the
    /// old one are dropped.
    SetCredential(Option<Credential>),
    /// Set (`Some`) or remove a secret (people only; never audited or
    /// shown).
    SetSecret {
        name: String,
        value: Option<String>,
    },
    /// Forget the tokens a token endpoint issued (the next send gets new
    /// ones).
    ClearToken,
    /// Forget where a person let something of the profile go: an agent's
    /// send there asks again.
    ForgetSent,
    /// Set or remove the request signer (people only). Removing it also
    /// stops proxy re-signing.
    SetSigner(Option<Signer>),
    /// Proxied requests to these hosts are signed again by the proxy
    /// (people only; empty: none).
    SetResignHosts(Vec<String>),
    /// Set or remove the session check (the request that tells whether
    /// the profile is still logged in, and the macro that logs in again).
    SetCheck(Option<Box<CheckSpec>>),
}

/// A session check as asked for: its request comes from a flow, a replay
/// session or raw bytes, copied when the change is resolved.
#[derive(Debug, Clone)]
pub struct CheckSpec {
    pub step: JobSource,
    pub expect: CheckExpect,
    pub statuses: Vec<u16>,
    pub pattern: Option<String>,
    pub every: u32,
    pub login: String,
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
            SessionChange::SetCredential(_) => "session.credential.set",
            SessionChange::SetSecret { .. } => "session.secret.set",
            SessionChange::ClearToken => "session.token.clear",
            SessionChange::ForgetSent => "session.sent.forget",
            SessionChange::SetSigner(_) => "session.signer.set",
            SessionChange::SetResignHosts(_) => "session.resign.set",
            SessionChange::SetCheck(_) => "session.check.set",
        }
    }

    /// Changes only a person may make: a credential decides where secrets
    /// are sent, and secrets are never an agent's to see or set.
    pub fn person_only(&self) -> bool {
        matches!(
            self,
            SessionChange::SetCredential(_)
                | SessionChange::SetSecret { .. }
                | SessionChange::SetSigner(_)
                | SessionChange::SetResignHosts(_)
        )
    }

    /// Whether it can change what an extracted variable holds.
    fn moves_values(&self) -> bool {
        matches!(
            self,
            SessionChange::AddRule(_)
                | SessionChange::RemoveRule(_)
                | SessionChange::AddMacro { .. }
                | SessionChange::RemoveMacro(_)
                | SessionChange::SetCheck(_)
        )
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
            SessionChange::SetCredential(Some(c)) => {
                format!("session {profile:?}: use {}", c.describe())
            }
            SessionChange::SetCredential(None) => {
                format!("session {profile:?}: remove the credential")
            }
            SessionChange::SetSecret {
                name,
                value: Some(_),
            } => format!("session {profile:?}: set secret {name}"),
            SessionChange::SetSecret { name, value: None } => {
                format!("session {profile:?}: remove secret {name}")
            }
            SessionChange::ClearToken => {
                format!("session {profile:?}: forget the issued tokens")
            }
            SessionChange::ForgetSent => {
                format!("session {profile:?}: forget where its values may be sent")
            }
            SessionChange::SetSigner(Some(sg)) => {
                format!("session {profile:?}: sign with {}", sg.describe())
            }
            SessionChange::SetSigner(None) => {
                format!("session {profile:?}: remove the signer")
            }
            SessionChange::SetResignHosts(h) if h.is_empty() => {
                format!("session {profile:?}: stop re-signing proxied requests")
            }
            SessionChange::SetResignHosts(h) => format!(
                "session {profile:?}: re-sign proxied requests to {}",
                h.join(", ")
            ),
            SessionChange::SetCheck(Some(c)) => format!(
                "session {profile:?}: check the session ({} when {}{}{}), log in again with macro {:?}{}",
                match c.expect {
                    CheckExpect::LoggedIn => "logged in",
                    CheckExpect::LoggedOut => "logged out",
                },
                if c.statuses.is_empty() {
                    String::new()
                } else {
                    format!(
                        "status {}",
                        c.statuses
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                },
                if !c.statuses.is_empty() && c.pattern.is_some() {
                    " or "
                } else {
                    ""
                },
                c.pattern
                    .as_ref()
                    .map(|p| format!("matches {p:?}"))
                    .unwrap_or_default(),
                c.login,
                if c.every == 0 {
                    String::new()
                } else {
                    format!(", every {} request(s)", c.every)
                }
            ),
            SessionChange::SetCheck(None) => {
                format!("session {profile:?}: remove the session check")
            }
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

/// What [`Engine::run_session_check`] found.
#[derive(Debug, Clone, Serialize)]
pub struct CheckRun {
    pub profile: String,
    /// What the check's answer said (`None`: no answer came).
    pub logged_in: Option<bool>,
    pub status: Option<u16>,
    pub flow_id: Option<i64>,
    pub error: Option<String>,
    /// The login macro ran.
    pub relogged_in: bool,
    /// What the check said after logging in again.
    pub logged_in_after: Option<bool>,
    /// The login macro's steps.
    pub steps: Vec<StepRun>,
    pub extracted: Vec<Extracted>,
    /// The profile afterwards.
    pub session: SessionProfile,
}

/// What one session check request found.
#[derive(Debug, Clone, Default)]
pub(crate) struct Checked {
    pub logged_in: Option<bool>,
    pub status: Option<u16>,
    pub flow_id: Option<i64>,
    pub error: Option<String>,
}

/// Why a browser crawl wants its profile logged in again.
#[derive(Debug, Clone, Default)]
pub(crate) struct ReloginSignal {
    /// An on-match macro's condition held on a crawl response.
    pub macro_index: Option<usize>,
    /// A response had one of the OAuth 2 credential's `refresh_on`
    /// statuses.
    pub token_refused: bool,
    /// Run the session check (it is due).
    pub check: bool,
}

/// What [`Engine::session_relogin`] did.
#[derive(Debug, Clone, Default)]
pub(crate) struct Relogin {
    /// The profile logged in again (a macro ran or a new token came).
    pub relogged: bool,
    /// Requests recorded (the check, macro steps, recorded token requests).
    pub requests: u64,
    pub notes: Vec<String>,
}

/// A profile's live state, shared by every send and job that uses it.
pub(crate) struct Live {
    id: i64,
    state: Mutex<ProfileState>,
    /// Held from running a send's macros until its request is prepared, so
    /// concurrent sends (a fuzz job) don't each log in to a new server
    /// session and then go out with another send's cookie.
    turn: tokio::sync::Mutex<()>,
    /// Held while a token is fetched: one token request at a time per
    /// profile, the others wait and use its token.
    token: tokio::sync::Mutex<()>,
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
    /// Profiles whose signer the proxy applies again: id, name and
    /// definition.
    resign: Vec<(i64, String, ProfileConfig)>,
}

/// A profile in use by one send or job.
pub(crate) struct SessionUse {
    live: Arc<Live>,
    pub(crate) name: String,
    compiled: Compiled,
    /// The job it is in use by: what the profile sends names that job.
    job: std::sync::OnceLock<i64>,
}

/// A job uses its session profile from here on.
pub(crate) fn use_for_job(session: &Option<Arc<SessionUse>>, job: i64) {
    if let Some(u) = session {
        u.of_job(job);
    }
}

/// What a profile can put into requests (see [`Engine::profile_values`]).
pub(crate) struct ProfileValues {
    /// Its definition, credential and variables.
    pub(crate) values: Vec<String>,
    /// Its cookies: domain and value.
    pub(crate) cookies: Vec<(String, String)>,
}

impl SessionUse {
    /// See [`use_for_job`].
    pub(crate) fn of_job(&self, job: i64) {
        let _ = self.job.set(job);
    }

    /// The source of a flow the profile causes by itself (`component` empty
    /// for a main request's first attempt: it gets the main request's).
    fn source(&self, component: &str, test: Option<String>) -> oxytalon_store::FlowSource {
        oxytalon_store::FlowSource {
            component: component.into(),
            job_id: self.job.get().copied(),
            identity: Some(self.name.clone()),
            test,
            person: None,
        }
    }

    /// The profile's definition, compiled.
    pub(crate) fn compiled(&self) -> &Compiled {
        &self.compiled
    }

    /// The profile's session check, compiled, when it has one. A scan uses it
    /// to tell whether a probe's answer means the session was logged out.
    pub(crate) fn check(&self) -> Option<&oxytalon_session::CompiledCheck> {
        self.compiled.check()
    }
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
    overlay: BTreeMap<String, oxytalon_session::Variable>,
    links: Vec<SessionFlowLink>,
    steps: Vec<StepRun>,
    extracted: Vec<Extracted>,
    notes: Vec<String>,
    /// The token generation this send used (OAuth 2).
    token_gen: Option<u64>,
}

impl<'a> Run<'a> {
    fn new(u: &'a SessionUse, actor: &'a Origin) -> Self {
        Self {
            u,
            actor,
            overlay: BTreeMap::new(),
            links: Vec::new(),
            steps: Vec::new(),
            extracted: Vec::new(),
            notes: Vec::new(),
            token_gen: None,
        }
    }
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
        trailers: Vec::new(),
    }
}

/// Refuse a profile that cannot be read whole: without its macros and
/// cookies a request would be sent as somebody who is logged out.
fn unlocked(p: &StoredProfile) -> Result<(), Error> {
    match &p.locked {
        Some(why) => Err(Error::new(
            ErrorCode::Conflict,
            format!("session profile {}: {why}", p.name),
        )),
        None => Ok(()),
    }
}

impl Engine {
    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Load the tracked-host list (at open, and when a locked project opens).
    pub(crate) fn load_session_tracking(&self) -> Result<(), Error> {
        let profiles = self.store().session_profiles()?;
        let tracked = profiles
            .iter()
            .filter_map(|p| parse_config(p).ok().map(|c| (p.id, c)))
            .filter(|(_, c)| !c.track_hosts.is_empty())
            .collect();
        let resign = profiles
            .iter()
            .filter_map(|p| parse_config(p).ok().map(|c| (p.id, p.name.clone(), c)))
            .filter(|(_, _, c)| c.signer.is_some() && !c.resign_hosts.is_empty())
            .collect();
        let mut s = self.sessions();
        s.tracked = tracked;
        s.resign = resign;
        Ok(())
    }

    fn live_of(&self, p: &StoredProfile) -> Result<Arc<Live>, Error> {
        unlocked(p)?;
        Ok(self
            .sessions()
            .live
            .entry(p.id)
            .or_insert_with(|| {
                Arc::new(Live {
                    id: p.id,
                    state: Mutex::new(parse_state(p)),
                    turn: tokio::sync::Mutex::new(()),
                    token: tokio::sync::Mutex::new(()),
                })
            })
            .clone())
    }

    fn view_of(&self, p: StoredProfile) -> Result<SessionProfile, Error> {
        let config = parse_config(&p)?;
        let state = match self.sessions().live.get(&p.id) {
            Some(l) => l.lock().clone(),
            None => parse_state(&p),
        };
        let names = self.store().profile_secret_names(p.id)?;
        let has_token = names.iter().any(|n| n == ACCESS_TOKEN_KEY);
        let secrets = names.into_iter().filter(|n| !n.starts_with('@')).collect();
        Ok(SessionProfile {
            id: p.id,
            name: p.name,
            config,
            state,
            secrets,
            has_token,
            locked: p.locked,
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

    /// Drop a profile's encrypted cookies and variables, or its rules, macros
    /// and check, without reading them.
    pub(crate) fn forget_session_part(
        &self,
        actor: &Origin,
        profile: &str,
        part: &str,
    ) -> Result<(), Error> {
        let p = self.store().session_profile(profile)?;
        self.store().forget_profile_part(actor, p.id, part)?;
        self.sessions().live.remove(&p.id);
        self.load_session_tracking()?;
        self.session_changed(actor, &p.name);
        Ok(())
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
        let sources: Vec<&mut JobSource> = match change {
            SessionChange::AddMacro { steps, .. } => steps.iter_mut().collect(),
            SessionChange::SetCheck(Some(c)) => vec![&mut c.step],
            _ => Vec::new(),
        };
        for s in sources {
            if !matches!(s, JobSource::Resolved { .. }) {
                let (target, request) = self.resolve_job_source(s)?;
                *s = JobSource::Resolved { target, request };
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
                s.resign.retain(|(id, _, _)| *id != p.id);
            }
            self.session_changed(actor, &p.name);
            return self.view_of(p);
        }
        if change.person_only() {
            crate::agent::human_only(
                actor,
                "set a session profile's credential, signer or secrets",
            )?;
        }
        if let SessionChange::SetSecret { name, value } = &change {
            credential::validate_secret_name(name)?;
            if let Some(v) = value {
                credential::validate_secret_value(v)?;
            }
            let stored = self.store().session_profile(profile)?;
            self.store().set_profile_secret(
                actor,
                stored.id,
                &stored.name,
                name,
                value.as_deref(),
            )?;
            self.session_changed(actor, &stored.name);
            return self.view_of(stored);
        }
        self.resolve_session_change(&mut change)?;
        let stored = self.store().session_profile(profile)?;
        let live = self.live_of(&stored)?;
        let mut config = parse_config(&stored)?;
        let mut state_changed = false;
        let now = now_ms();
        if matches!(actor, Origin::Agent(_)) && change.moves_values() {
            // Another rule can take something else from the same site into
            // the same variable: what a person let go was the old one.
            let mut st = live.lock();
            let before = st.sent.len();
            st.sent
                .retain(|s| !matches!(s.what, Carried::Variable { site: Some(_), .. }));
            state_changed = st.sent.len() != before;
        }
        if matches!(
            change,
            SessionChange::SetCredential(_) | SessionChange::SetSigner(_)
        ) {
            // Another credential was sent nowhere yet.
            let mut st = live.lock();
            st.sent.retain(|s| s.what != Carried::Credential);
            state_changed = true;
        }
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
                        Some(v) => {
                            let from = match actor {
                                Origin::Agent(_) => Came::Agent,
                                _ => Came::Person,
                            };
                            st.set_var(&name, v, format!("set by {actor}"), from, now);
                        }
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
                let hosts = normalize_hosts(hosts)?;
                config.track_hosts = hosts.clone();
                serde_json::json!({ "hosts": hosts })
            }
            SessionChange::SetSigner(sg) => {
                if let Some(sg) = &sg {
                    sg.validate()?;
                }
                if sg.is_none() {
                    config.resign_hosts.clear();
                }
                config.signer = sg.clone();
                // The signer holds no secret, so it is audited whole.
                serde_json::json!({ "signer": sg })
            }
            SessionChange::SetResignHosts(hosts) => {
                let hosts = normalize_hosts(hosts)?;
                config.resign_hosts = hosts.clone();
                serde_json::json!({ "hosts": hosts })
            }
            SessionChange::SetCheck(None) => {
                config.check = None;
                serde_json::json!({ "check": null })
            }
            SessionChange::SetCheck(Some(c)) => {
                let c = *c;
                let JobSource::Resolved { target, request } = c.step else {
                    unreachable!("resolved above");
                };
                let check = SessionCheck {
                    step: Step {
                        scheme: target.scheme,
                        host: target.host,
                        port: target.port,
                        sni: target.sni,
                        http_version: target.http_version,
                        request,
                        source: Some("check".into()),
                    },
                    expect: c.expect,
                    statuses: c.statuses,
                    pattern: c.pattern.filter(|p| !p.is_empty()),
                    every: c.every,
                    login: c.login,
                };
                check.validate()?;
                let args = serde_json::json!({
                    "check": {
                        "target": check.step.url(),
                        "request": check.step.first_line(),
                        "request_len": check.step.request.len(),
                        "expect": check.expect.as_str(),
                        "statuses": check.statuses,
                        "pattern": check.pattern,
                        "every": check.every,
                        "login": check.login,
                    }
                });
                config.check = Some(check);
                args
            }
            SessionChange::UseJar(on) => {
                config.use_jar = on;
                serde_json::json!({ "use_jar": on })
            }
            SessionChange::SetCredential(c) => {
                if let Some(c) = &c {
                    c.validate()?;
                }
                let changed = config.credential != c;
                config.credential = c.clone();
                if changed {
                    self.forget_tokens(&live)?;
                    state_changed = true;
                }
                // The credential holds no secret, so it is audited whole.
                serde_json::json!({ "credential": c })
            }
            SessionChange::ClearToken => {
                self.forget_tokens(&live)?;
                state_changed = true;
                serde_json::json!({})
            }
            SessionChange::ForgetSent => {
                let mut st = live.lock();
                st.sent.clear();
                st.sent_only = true;
                state_changed = true;
                serde_json::json!({})
            }
            SessionChange::SetSecret { .. } => unreachable!("handled above"),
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
        // What was replaced may hold a cookie, a variable or a macro's login.
        self.store().cut_log();
        {
            let mut s = self.sessions();
            s.tracked.retain(|(id, _)| *id != p.id);
            if !config.track_hosts.is_empty() {
                s.tracked.push((p.id, config.clone()));
            }
            s.resign.retain(|(id, _, _)| *id != p.id);
            if config.signer.is_some() && !config.resign_hosts.is_empty() {
                s.resign.push((p.id, p.name.clone(), config.clone()));
            }
        }
        self.session_changed(actor, &p.name);
        self.view_of(p)
    }

    /// Take a profile for a send or job.
    pub(crate) fn session_use(&self, sel: &SessionSel) -> Result<Arc<SessionUse>, Error> {
        let stored = self.store().session_profile(&sel.profile)?;
        let live = self.live_of(&stored)?;
        let config = match &sel.snapshot {
            Some(c) => (**c).clone(),
            None => parse_config(&stored)?,
        };
        if config.credential.is_some() || config.signer.is_some() {
            self.secrets_readable(stored.id, &stored.name)?;
        }
        Ok(Arc::new(SessionUse {
            live,
            name: stored.name,
            compiled: Compiled::new(config)?,
            job: std::sync::OnceLock::new(),
        }))
    }

    /// Refuse a profile whose secrets are there but cannot be read: a request
    /// without its credential would be sent as somebody who is logged out.
    fn secrets_readable(&self, id: i64, name: &str) -> Result<(), Error> {
        let owner = id.to_string();
        let store = self.store();
        for row in store.secret_rows()? {
            if row.kind == vault::SESSION_PROFILE && row.owner == owner {
                store
                    .peek_secret(&SecretId::new(vault::SESSION_PROFILE, &owner, &row.name))
                    .map_err(|e| {
                        Error::new(e.code, format!("session profile {name}: {}", e.message))
                    })?;
            }
        }
        Ok(())
    }

    /// The stored definition of a profile (what an approval snapshots).
    pub(crate) fn session_config(&self, profile: &str) -> Result<(String, ProfileConfig), Error> {
        let stored = self.store().session_profile(profile)?;
        unlocked(&stored)?;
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
            let Ok(live) = self.live_of(&stored) else {
                continue;
            };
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

    /// Prepare `raw` for `target` with the profile and this send's values;
    /// with `auth` (`Some`: a main request, not a macro step), the
    /// credential (its value, if any) and the signer too. An agent's is
    /// refused when it takes something of the profile to a site where no
    /// person sent it (`profile_sends`).
    fn session_prepare(
        &self,
        run: &Run<'_>,
        raw: &[u8],
        target: &Target,
        auth: Option<Option<&str>>,
        keep: &oxytalon_session::Keep,
    ) -> Result<oxytalon_session::Prepared, Error> {
        let view = {
            let mut v = run.u.live.lock().clone();
            v.vars.extend(run.overlay.clone());
            v
        };
        let https = target.scheme == Scheme::Https;
        let prepared = match auth {
            Some(a) => {
                let now = now_ms();
                let keys = self.signer_keys(run.u.live.id, run.u.compiled.config.signer.as_ref());
                let k = keys.as_ref().map(|k| k.keys(now));
                run.u.compiled.prepare_auth(
                    raw,
                    &target.host,
                    https,
                    &view,
                    now,
                    a,
                    k.as_ref(),
                    keep,
                )
            }
            None => run
                .u
                .compiled
                .prepare(raw, &target.host, https, &view, now_ms(), keep),
        };
        let vetted = self.vet_profile(
            run.actor,
            &run.u.compiled.config,
            &view,
            &prepared,
            auth.flatten(),
            &target.host,
        );
        if let Some(e) = vetted.error(&run.u.name, &target.host) {
            return Err(e);
        }
        self.keep_vetted(run.u, vetted, &target.host);
        Ok(prepared)
    }

    fn keep_vetted(&self, u: &SessionUse, v: crate::profile_sends::Vetted, host: &str) {
        let to = crate::agent_tokens::site_of(host);
        self.keep_sends(u, v.keep.into_iter().map(|(w, by)| (w, to.clone(), by)));
    }

    /// Keep where a person let something of a profile go (what, to, by).
    pub(crate) fn keep_sends(
        &self,
        u: &SessionUse,
        sends: impl Iterator<Item = (Carried, String, String)>,
    ) {
        let mut new = false;
        {
            let mut st = u.live.lock();
            for (what, to, by) in sends {
                new |= crate::profile_sends::keep(&mut st, what, &to, &by);
            }
        }
        if new {
            self.save_state(&u.live);
        }
    }

    /// The signer's secrets as they stand (`None`: the profile has no
    /// signer), with a fresh nonce.
    fn signer_keys(&self, id: i64, signer: Option<&Signer>) -> Option<OwnedKeys> {
        let signer = signer?;
        let store = self.store();
        let secret = store.profile_secret(id, signer.key_secret()).ok().flatten();
        let session_token = match signer {
            Signer::AwsSigv4(_) => store
                .profile_secret(id, SECRET_AWS_SESSION_TOKEN)
                .ok()
                .flatten(),
            Signer::Hmac(_) => None,
        };
        Some(OwnedKeys {
            secret,
            session_token,
            nonce: new_nonce(),
        })
    }

    /// Sign a proxied request again with the first profile whose re-sign
    /// hosts name `host` (the proxy's `signer` stage): the profile's name,
    /// the result and the signer's description. `None`: no profile
    /// re-signs it.
    pub(crate) fn resign_proxied(
        &self,
        raw: &[u8],
        host: &str,
    ) -> Option<(String, oxytalon_session::inject::Edited, String)> {
        let (id, name, signer) = {
            let s = self.sessions();
            let (id, name, c) = s.resign.iter().find(|(_, _, c)| c.resigns(host))?;
            (*id, name.clone(), c.signer.clone()?)
        };
        let keys = self.signer_keys(id, Some(&signer))?;
        let e = signer.sign(raw, host, &keys.keys(now_ms()));
        Some((name, e, signer.describe()))
    }

    /// Whether a proxied request to `host` is re-signed (`Some`), and
    /// whether its body is needed for that.
    pub(crate) fn resign_interest(&self, host: &str) -> Option<bool> {
        let s = self.sessions();
        s.resign
            .iter()
            .find(|(_, _, c)| c.resigns(host))
            .and_then(|(_, _, c)| c.signer.as_ref().map(Signer::needs_body))
    }

    /// Drop the tokens a token endpoint issued for a profile.
    fn forget_tokens(&self, live: &Live) -> Result<(), Error> {
        let store = self.store();
        store.store_profile_token(live.id, ACCESS_TOKEN_KEY, None)?;
        store.store_profile_token(live.id, ROTATED_REFRESH_KEY, None)?;
        drop(store);
        live.lock().token = None;
        Ok(())
    }

    /// The credential's value as it stands, without fetching anything: the
    /// secret of a static credential, the kept access token of OAuth 2.
    fn current_auth(&self, u: &SessionUse) -> Option<String> {
        self.current_auth_of(u.live.id, &u.compiled.config)
    }

    pub(crate) fn current_auth_of(&self, id: i64, config: &ProfileConfig) -> Option<String> {
        let key = match config.credential.as_ref()? {
            Credential::Bearer { .. } => credential::SECRET_TOKEN,
            Credential::ApiKey { .. } => credential::SECRET_API_KEY,
            Credential::Basic { .. } => credential::SECRET_PASSWORD,
            Credential::Oauth2(_) => ACCESS_TOKEN_KEY,
        };
        self.store().profile_secret(id, key).ok().flatten()
    }

    /// The values a profile can put into a request, for the check on tokens
    /// an agent sends (`agent_tokens`).
    pub(crate) fn profile_values(&self, name: &str) -> Result<ProfileValues, Error> {
        let u = self.session_use(&SessionSel::named(name))?;
        // Macro steps go to their own targets, not to the send's.
        let mut config = u.compiled.config.clone();
        config.macros.clear();
        let mut values = vec![serde_json::to_string(&config).unwrap_or_default()];
        values.extend(self.current_auth(&u));
        let state = u.live.lock();
        // A value a macro took is followed by where it came from, also when
        // it is another one by the time it goes out (`profile_sends`).
        let written = state
            .vars
            .values()
            .filter(|v| !matches!(v.from, Came::Host(_)));
        values.extend(written.map(|v| v.value.clone()));
        let cookies = state
            .jar
            .cookies
            .iter()
            .filter(|_| config.use_jar)
            .map(|c| (c.domain.clone(), c.value.clone()))
            .collect();
        Ok(ProfileValues { values, cookies })
    }

    /// The credential's value for a send (`None`: the profile has none).
    /// An OAuth 2 token is fetched when there is none, it expires soon,
    /// or (`stale`) it is still the generation a response refused.
    async fn session_auth(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        opts: &SendOptions,
        stale: Option<u64>,
    ) -> Result<Option<Option<String>>, Error> {
        let u = run.u;
        let Some(cred) = &u.compiled.config.credential else {
            return Ok(None);
        };
        let Credential::Oauth2(o) = cred else {
            return Ok(Some(self.current_auth(u)));
        };
        let _one = u.live.token.lock().await;
        let meta = u.live.lock().token.clone();
        let kept = self.store().profile_secret(u.live.id, ACCESS_TOKEN_KEY)?;
        if let (Some(t), Some(m)) = (&kept, &meta)
            && credential::is_fresh(m.expires_ms, now_ms())
            && stale.is_none_or(|g| g != m.generation)
        {
            run.token_gen = Some(m.generation);
            return Ok(Some(Some(t.clone())));
        }
        let (token, generation) = self.fetch_token(run, o, opts).await?;
        run.token_gen = Some(generation);
        Ok(Some(Some(token)))
    }

    /// Ask the token endpoint for a token (the caller holds the profile's
    /// token lock). A kept refresh token is tried first; when it is refused
    /// and the grant is another, the grant is tried once.
    async fn fetch_token(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        o: &OAuth2,
        opts: &SendOptions,
    ) -> Result<(String, u64), Error> {
        let id = run.u.live.id;
        let rotated = self.store().profile_secret(id, ROTATED_REFRESH_KEY)?;
        let configured = self
            .store()
            .profile_secret(id, credential::SECRET_REFRESH_TOKEN)?;
        let first = match (&rotated, o.grant) {
            (Some(r), _) => Some(r.clone()),
            (None, credential::Grant::RefreshToken) => configured.clone(),
            _ => None,
        };
        match self.token_exchange(run, o, opts, first.as_deref()).await {
            Err(e) if rotated.is_some() && e.code != ErrorCode::OutOfScope => {
                // The kept refresh token no longer works: drop it and use the
                // configured grant (or configured refresh token) once.
                self.store()
                    .store_profile_token(id, ROTATED_REFRESH_KEY, None)?;
                let again = match o.grant {
                    credential::Grant::RefreshToken => configured,
                    _ => None,
                };
                if o.grant == credential::Grant::RefreshToken && again.is_none() {
                    return Err(e);
                }
                self.token_exchange(run, o, opts, again.as_deref()).await
            }
            r => r,
        }
    }

    /// Send one token request and keep what it issued.
    async fn token_exchange(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        o: &OAuth2,
        opts: &SendOptions,
        refresh: Option<&str>,
    ) -> Result<(String, u64), Error> {
        let u = run.u;
        let id = u.live.id;
        let secret = |n: &str| self.store().profile_secret(id, n).ok().flatten();
        let fail = |why: String| {
            Error::new(
                ErrorCode::Conflict,
                format!("session profile {}: no token: {why}", u.name),
            )
        };
        let req = credential::token_request(o, &secret, refresh).map_err(fail)?;
        let target = Target {
            scheme: req.url.scheme,
            host: req.url.host.clone(),
            port: req.url.port,
            sni: None,
            http_version: oxytalon_model::HttpVersion::Http11,
        };
        let mut send_opts = opts.clone();
        send_opts.origin = run.actor.clone();
        send_opts.update_content_length = false;
        let sent = oxytalon_replay::send(self.connector(), &target, &req.bytes, &send_opts).await;
        let mut sent = match sent {
            Ok(s) => s,
            Err(e) => {
                self.note_token_error(u, &e.message);
                return Err(fail(format!("token request not sent: {}", e.message)));
            }
        };
        let refusal = sent.refusal.take();
        let now = now_ms();
        let result = match (&refusal, &sent.flow.response) {
            (Some(_), _) => Err("refused".to_string()),
            (None, Some(r)) => {
                let decoded = oxytalon_http::decode_message(
                    &r.head,
                    &r.body,
                    r.body_truncated,
                    &self.decode_limits(),
                );
                credential::parse_token_response(sent.flow.status, &decoded.body, now)
            }
            (None, None) => Err(sent
                .flow
                .error
                .clone()
                .unwrap_or_else(|| "no response".into())),
        };
        // What the history keeps.
        let grant = req.grant.as_str();
        let mut flow_id = None;
        if o.record != TokenRecording::None {
            let mut flow = sent.flow;
            let mut note = format!("profile {}, {grant} grant", u.name);
            if o.record == TokenRecording::Masked {
                flow.request = captured(&req.masked, opts.capture_limit);
                let mut values: Vec<(&str, String)> = Vec::new();
                if let Ok(g) = &result {
                    values.push((g.access_token.as_str(), "«token:access»".into()));
                    if let Some(r) = &g.refresh_token {
                        values.push((r.as_str(), "«token:refresh»".into()));
                    }
                }
                if let Some(r) = flow.response.as_mut()
                    && !values.is_empty()
                {
                    r.body = credential::mask_values(&r.body, &values);
                    r.head = credential::mask_values(&r.head, &values);
                }
                note.push_str(
                    "; secrets and issued tokens masked as «secret:name» and «token:kind»",
                );
            }
            if let Err(why) = &result {
                note.push_str(&format!("; failed: {why}"));
            }
            flow.hooks.push(session_hook("token_request", note));
            let source = u.source("session-token", Some(format!("token ({grant})")));
            let fid = self.record_now(flow, source).await?;
            flow_id = Some(fid);
            run.links.push(SessionFlowLink {
                flow_id: fid,
                main_flow_id: None,
                profile_id: id,
                profile: u.name.clone(),
                macro_name: Some(format!("token ({grant})")),
                step: None,
                role: "token".into(),
            });
        }
        let at = flow_id.map(|f| format!(" (flow {f})")).unwrap_or_default();
        if let Some(e) = refusal {
            self.note_token_error(u, &format!("refused: {}", e.message));
            return Err(Error::new(
                ErrorCode::OutOfScope,
                format!(
                    "session profile {}: the token request to {} was refused: {}{at}",
                    u.name,
                    target.url(),
                    e.message
                ),
            ));
        }
        let g = match result {
            Ok(g) => g,
            Err(why) => {
                self.note_token_error(u, &why);
                return Err(fail(format!("{why}{at}")));
            }
        };
        {
            let store = self.store();
            store.store_profile_token(id, ACCESS_TOKEN_KEY, Some(&g.access_token))?;
            if let Some(r) = &g.refresh_token {
                store.store_profile_token(id, ROTATED_REFRESH_KEY, Some(r))?;
            }
        }
        let generation = {
            let mut st = u.live.lock();
            let had_refresh = st.token.as_ref().is_some_and(|t| t.has_refresh);
            let generation = st.token.as_ref().map_or(0, |t| t.generation) + 1;
            st.token = Some(TokenMeta {
                obtained_ms: now,
                expires_ms: g.expires_ms,
                token_type: g.token_type.clone(),
                scope: g.scope.clone(),
                has_refresh: g.refresh_token.is_some() || (had_refresh && refresh.is_some()),
                generation,
                grant: Some(grant.to_string()),
                last_error: None,
                last_flow: flow_id,
            });
            generation
        };
        self.save_state(&u.live);
        run.notes
            .push(format!("token obtained ({grant} grant){at}"));
        Ok((g.access_token, generation))
    }

    fn note_token_error(&self, u: &SessionUse, why: &str) {
        {
            let mut st = u.live.lock();
            let t = st.token.get_or_insert_with(TokenMeta::default);
            t.last_error = Some(why.chars().take(500).collect());
        }
        self.save_state(&u.live);
    }

    /// Get a token now (`session token fetch`, the desktop's Test token):
    /// people only, audited as `session.token.fetch` (the flow, never the
    /// token).
    pub async fn fetch_session_token(
        self: &Arc<Self>,
        actor: &Origin,
        profile: &str,
    ) -> Result<SessionProfile, Error> {
        crate::agent::person_only(
            actor,
            oxytalon_model::Role::Tester,
            "fetch a session profile's token",
        )?;
        let u = self.session_use(&SessionSel::named(profile))?;
        let Some(Credential::Oauth2(o)) = u.compiled.config.credential.clone() else {
            return Err(Error::invalid(format!(
                "session profile {:?} has no OAuth 2 credential",
                u.name
            )));
        };
        let mut run = Run::new(&u, actor);
        let opts = SendOptions::new(actor.clone());
        let result = {
            let _one = u.live.token.lock().await;
            self.fetch_token(&mut run, &o, &opts).await
        };
        let _ = self.link_session(&run.links, None);
        let audit = serde_json::json!({
            "profile": u.name,
            "flows": run.links.iter().map(|l| l.flow_id).collect::<Vec<_>>(),
        });
        let code = match &result {
            Ok(_) => "ok",
            Err(e) => e.code.as_str(),
        };
        self.store()
            .append_audit(actor, "session.token.fetch", &audit, code)?;
        result?;
        self.get_session(&u.name)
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
                let from = Came::Host(target.host.clone());
                st.set_var(var, value, format!("{source} ({rule})"), from, now);
                if let Some(v) = st.vars.get(var) {
                    run.overlay.insert(var.clone(), v.clone());
                }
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

    async fn record_now(
        self: &Arc<Self>,
        flow: NewFlow,
        source: oxytalon_store::FlowSource,
    ) -> Result<i64, Error> {
        let engine = self.clone();
        tokio::task::spawn_blocking(move || {
            engine.record_flow_from(flow, Some(&source)).map(|id| id.0)
        })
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
            let prepared = self.session_prepare(
                run,
                &step.request,
                &target,
                None,
                &oxytalon_session::Keep::default(),
            )?;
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
            let test = format!("{} step {}", m.name, k + 1);
            let source = run.u.source("macro", Some(test));
            let id = self.record_now(sent.flow, source).await?;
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

    /// Send the profile's session check request (the caller holds the
    /// profile's turn) and judge its answer. It is prepared like a main
    /// request (jar, rules, the credential as it stands, the signer),
    /// recorded and linked with role `check`. A refusal ends with
    /// `out_of_scope`; a request that got no answer says nothing.
    async fn run_check(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        opts: &SendOptions,
    ) -> Result<Checked, Error> {
        let Some(check) = run.u.compiled.check().cloned() else {
            return Ok(Checked::default());
        };
        let step = &check.check.step;
        let target = step_target(step);
        let auth = run
            .u
            .compiled
            .config
            .credential
            .is_some()
            .then(|| self.current_auth(run.u));
        let prepared = self.session_prepare(
            run,
            &step.request,
            &target,
            Some(auth.as_ref().and_then(|a| a.as_deref())),
            &oxytalon_session::Keep::default(),
        )?;
        let mut step_opts = opts.clone();
        step_opts.origin = run.actor.clone();
        step_opts.update_content_length = false;
        let mut sent =
            match oxytalon_replay::send(self.connector(), &target, &prepared.bytes, &step_opts)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    run.notes
                        .push(format!("session check not sent: {}", e.message));
                    return Ok(Checked {
                        error: Some(e.message),
                        ..Checked::default()
                    });
                }
            };
        let refusal = sent.refusal.take();
        let mut out = Checked {
            status: sent.flow.status,
            error: sent.flow.error.clone(),
            ..Checked::default()
        };
        let mut notes = prepared.notes.clone();
        if refusal.is_none() {
            notes.extend(self.session_learn(run, None, &prepared.bytes, &target, &sent.flow, None));
            if let (Some(status), Some(resp)) = (sent.flow.status, &sent.flow.response) {
                let decoded = oxytalon_http::decode_message(
                    &resp.head,
                    &resp.body,
                    resp.body_truncated,
                    &self.decode_limits(),
                );
                out.logged_in = Some(check.logged_in(status, &resp.head, &decoded.body));
            }
        }
        sent.flow.hooks.push(session_hook(
            "check",
            format!(
                "profile {}: session check: {}{}",
                run.u.name,
                match out.logged_in {
                    Some(true) => "logged in",
                    Some(false) => "logged out",
                    None => "no answer",
                },
                if notes.is_empty() {
                    String::new()
                } else {
                    format!("; {}", notes.join("; "))
                }
            ),
        ));
        if prepared.bytes != step.request {
            sent.flow.original_request = Some(captured(&step.request, opts.capture_limit));
        }
        let source = run.u.source("session-check", Some("session check".into()));
        let id = self.record_now(sent.flow, source).await?;
        out.flow_id = Some(id);
        run.links.push(SessionFlowLink {
            flow_id: id,
            main_flow_id: None,
            profile_id: run.u.live.id,
            profile: run.u.name.clone(),
            macro_name: None,
            step: None,
            role: "check".into(),
        });
        if let Some(e) = refusal {
            return Err(Error::new(
                ErrorCode::OutOfScope,
                format!(
                    "session profile {}: the session check was refused: {} (recorded as flow {id})",
                    run.u.name, e.message
                ),
            ));
        }
        run.notes.push(format!(
            "session check {} (flow {id})",
            match out.logged_in {
                Some(true) => "says logged in",
                Some(false) => "says logged out",
                None => "got no answer",
            }
        ));
        Ok(out)
    }

    /// Run the session check and, when it says logged out, the login
    /// macro (unless `skip` holds it: it runs anyway). The caller holds
    /// the profile's turn. Returns the check and whether the macro ran.
    async fn check_and_relogin(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        opts: &SendOptions,
        skip: &[usize],
    ) -> Result<(Checked, bool), Error> {
        let checked = self.run_check(run, opts).await?;
        if checked.logged_in != Some(false) {
            return Ok((checked, false));
        }
        let Some(login) = run.u.compiled.check_login() else {
            return Ok((checked, false));
        };
        if skip.contains(&login) {
            return Ok((checked, false));
        }
        self.run_macro_steps(run, login, "session check: logged out", opts)
            .await?;
        Ok((checked, true))
    }

    /// Run the macros `due` (after the session check when `check`), then
    /// prepare and send one main request; learn from its response. The
    /// macros and the preparing hold the profile's turn; the send doesn't.
    #[allow(clippy::too_many_arguments)]
    async fn session_send_once(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        due: &[usize],
        check: bool,
        target: &Target,
        raw: &[u8],
        opts: &SendOptions,
        keep: &oxytalon_session::Keep,
    ) -> Result<Sent, Error> {
        let u = run.u;
        let prepared = {
            let _turn = u.live.turn.lock().await;
            if check {
                // A login macro that is due anyway runs below.
                self.check_and_relogin(run, opts, due).await?;
            }
            for &i in due {
                let why = u.compiled.config.macros[i].trigger.text();
                self.run_macro_steps(run, i, &why, opts).await?;
            }
            let auth = self.session_auth(run, opts, None).await?;
            self.session_prepare(
                run,
                raw,
                target,
                Some(auth.as_ref().and_then(|a| a.as_deref())),
                keep,
            )?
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
        self.session_send_keep(
            u,
            actor,
            target,
            raw,
            opts,
            retry,
            &oxytalon_session::Keep::default(),
        )
        .await
    }

    /// Like [`session_send`](Self::session_send), but `keep` names the cookies
    /// and headers the request set its own value for (an active-scan rule's
    /// attack on an insertion point): the profile's jar, credential and
    /// injection rules leave those alone, so the payload reaches the target.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn session_send_keep(
        self: &Arc<Self>,
        u: &SessionUse,
        actor: &Origin,
        target: &Target,
        raw: &[u8],
        opts: &SendOptions,
        retry: bool,
        keep: &oxytalon_session::Keep,
    ) -> Result<SessionSent, Error> {
        let mut run = Run::new(u, actor);
        let n = {
            let mut st = u.live.lock();
            st.requests += 1;
            st.requests
        };
        let result = self
            .session_send_inner(&mut run, n, target, raw, opts, retry, keep)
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

    #[allow(clippy::too_many_arguments)]
    async fn session_send_inner(
        self: &Arc<Self>,
        run: &mut Run<'_>,
        n: u64,
        target: &Target,
        raw: &[u8],
        opts: &SendOptions,
        retry: bool,
        keep: &oxytalon_session::Keep,
    ) -> Result<Sent, Error> {
        let due = run.u.compiled.before_macros(n);
        let check = run.u.compiled.check().is_some_and(|c| c.check.due(n));
        let mut sent = self
            .session_send_once(run, &due, check, target, raw, opts, keep)
            .await?;
        if !retry || sent.refusal.is_some() {
            return Ok(sent);
        }
        // A refused token: get a new one (unless another send already did)
        // and send once more.
        if let Some(generation) = run.token_gen
            && let Some(cred) = &run.u.compiled.config.credential
            && sent
                .flow
                .status
                .is_some_and(|s| cred.refresh_on().contains(&s))
        {
            let status = sent.flow.status.unwrap_or_default();
            let mut first = sent;
            first.flow.hooks.push(session_hook(
                "retried",
                format!(
                    "profile {}: {}; the response was {status}: new token and request sent again",
                    run.u.name,
                    run.notes.join("; ")
                ),
            ));
            let id = self.record_now(first.flow, run.u.source("", None)).await?;
            run.links.push(SessionFlowLink {
                flow_id: id,
                main_flow_id: None,
                profile_id: run.u.live.id,
                profile: run.u.name.clone(),
                macro_name: Some("token refresh".into()),
                step: None,
                role: "attempt".into(),
            });
            run.notes = vec![format!("retry of flow {id} with a new token")];
            {
                let _turn = run.u.live.turn.lock().await;
                self.session_auth(run, opts, Some(generation)).await?;
            }
            sent = self
                .session_send_once(run, &[], false, target, raw, opts, keep)
                .await?;
            if sent.refusal.is_some() {
                return Ok(sent);
            }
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
        let id = self.record_now(first.flow, run.u.source("", None)).await?;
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
        self.session_send_once(run, &[i], false, target, raw, opts, keep)
            .await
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
        let mut run = Run::new(u, actor);
        let first = {
            let mut st = u.live.lock();
            st.requests += 1;
            let first = st.requests;
            st.requests += requests.len().saturating_sub(1) as u64;
            first
        };
        let turn = u.live.turn.lock().await;
        let due = u.compiled.before_macros(first);
        let mut result = Ok(());
        if u.compiled.check().is_some_and(|c| c.check.due(first)) {
            result = self
                .check_and_relogin(&mut run, opts, &due)
                .await
                .map(|_| ());
        }
        for i in due {
            if result.is_err() {
                break;
            }
            let why = u.compiled.config.macros[i].trigger.text();
            result = self.run_macro_steps(&mut run, i, &why, opts).await;
            if result.is_err() {
                break;
            }
        }
        let auth = match result {
            Ok(()) => self.session_auth(&mut run, opts, None).await,
            Err(e) => Err(e),
        };
        self.save_state(&u.live);
        let auth = match auth {
            Ok(a) => a,
            Err(e) => {
                let _ = self.link_session(&run.links, None);
                return Err(e);
            }
        };
        let mut out = Vec::new();
        for r in requests {
            let p = self.session_prepare(
                &run,
                r,
                target,
                Some(auth.as_ref().and_then(|a| a.as_deref())),
                &oxytalon_session::Keep::default(),
            );
            let p = match p {
                Ok(p) => p,
                Err(e) => {
                    let _ = self.link_session(&run.links, None);
                    return Err(e);
                }
            };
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
    /// macros (they ran when the crawl started). What an agent may not
    /// send to this host (`profile_sends`) is left out with a note: a page
    /// asks for things on many hosts.
    pub(crate) fn session_prepare_proxied(
        &self,
        u: &SessionUse,
        actor: &Origin,
        raw: &[u8],
        host: &str,
        https: bool,
    ) -> oxytalon_session::Prepared {
        let mut view = u.live.lock().clone();
        let config = &u.compiled.config;
        let auth = self.current_auth(u);
        let prepare = |view: &ProfileState, credential: bool| {
            let now = now_ms();
            let keep = oxytalon_session::Keep::default();
            if !credential {
                return u.compiled.prepare(raw, host, https, view, now, &keep);
            }
            let keys = self.signer_keys(u.live.id, config.signer.as_ref());
            let k = keys.as_ref().map(|k| k.keys(now));
            u.compiled.prepare_auth(
                raw,
                host,
                https,
                view,
                now,
                auth.as_deref(),
                k.as_ref(),
                &keep,
            )
        };
        let credential = config.credential.is_some() || config.signer.is_some();
        let mut p = prepare(&view, credential);
        let vetted = self.vet_profile(actor, config, &view, &p, auth.as_deref(), host);
        if !vetted.refused.is_empty() {
            for w in &vetted.refused {
                if let Carried::Variable { name, .. } = w {
                    view.vars.remove(name);
                }
            }
            let credential = credential && !vetted.refused.contains(&Carried::Credential);
            p = prepare(&view, credential);
            p.notes.extend(
                vetted
                    .refused
                    .iter()
                    .map(|w| format!("left out {w}: no person sent it to {host} or allowed it")),
            );
        }
        // Where a page's own requests go is no person's choice.
        if matches!(actor, Origin::Agent(_)) {
            self.keep_vetted(u, vetted, host);
        }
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
        let mut run = Run::new(u, &actor);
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
        let mut run = Run::new(&u, actor);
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

    /// Run the profile's session check now (`session check run`, the
    /// desktop's Test check) as `actor`; with `relogin`, run the login
    /// macro when it says logged out, then check once more. `snapshot` is
    /// the definition an approval showed. Audited as `session.check.run`.
    pub async fn run_session_check(
        self: &Arc<Self>,
        actor: &Origin,
        profile: &str,
        relogin: bool,
        snapshot: Option<Box<ProfileConfig>>,
    ) -> Result<CheckRun, Error> {
        let u = self.session_use(&SessionSel {
            profile: profile.to_string(),
            snapshot,
        })?;
        if u.compiled.check().is_none() {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("session profile {:?} has no session check", u.name),
            ));
        }
        let mut run = Run::new(&u, actor);
        let opts = SendOptions::new(actor.clone());
        let result = async {
            let _turn = u.live.turn.lock().await;
            let first = self.run_check(&mut run, &opts).await?;
            let mut relogged = false;
            let mut after = None;
            if relogin
                && first.logged_in == Some(false)
                && let Some(login) = u.compiled.check_login()
            {
                self.run_macro_steps(&mut run, login, "session check: logged out", &opts)
                    .await?;
                relogged = true;
                after = self.run_check(&mut run, &opts).await?.logged_in;
            }
            Ok::<_, Error>((first, relogged, after))
        }
        .await;
        self.save_state(&u.live);
        let _ = self.link_session(&run.links, None);
        let audit = serde_json::json!({
            "profile": u.name,
            "relogin": relogin,
            "logged_in": result.as_ref().ok().and_then(|r| r.0.logged_in),
            "relogged_in": result.as_ref().ok().map(|r| r.1),
            "logged_in_after": result.as_ref().ok().and_then(|r| r.2),
            "flows": run.links.iter().map(|l| l.flow_id).collect::<Vec<_>>(),
        });
        let code = match &result {
            Ok(_) => "ok",
            Err(e) => e.code.as_str(),
        };
        self.store()
            .append_audit(actor, "session.check.run", &audit, code)?;
        let (first, relogged, after) = result?;
        let session = self.get_session(&u.name)?;
        Ok(CheckRun {
            profile: u.name.clone(),
            logged_in: first.logged_in,
            status: first.status,
            flow_id: first.flow_id,
            error: first.error,
            relogged_in: relogged,
            logged_in_after: after,
            steps: run.steps,
            extracted: run.extracted,
            session,
        })
    }

    /// Log a browser crawl's profile in again between two actions (the
    /// crawl's own requests go through its proxy listener, which cannot
    /// run macros): a refused OAuth 2 token is renewed, an on-match
    /// macro whose condition a crawl response met runs, and a due session
    /// check runs (with its login macro when it says logged out). An
    /// OAuth 2 token that expires soon is renewed in any case. Every
    /// request is recorded as a flow of the profile, like a send's macro
    /// steps.
    pub(crate) async fn session_relogin(
        self: &Arc<Self>,
        u: &SessionUse,
        actor: &Origin,
        opts: &SendOptions,
        signal: &ReloginSignal,
    ) -> Result<Relogin, Error> {
        let mut run = Run::new(u, actor);
        let mut out = Relogin::default();
        let result = async {
            let _turn = u.live.turn.lock().await;
            if let Some(i) = signal.macro_index {
                let name = u.compiled.config.macros[i].name.clone();
                self.run_macro_steps(&mut run, i, "browser crawl: logged out", opts)
                    .await?;
                out.relogged = true;
                out.notes.push(format!("ran macro {name}"));
            } else if signal.check {
                let (checked, relogged) = self.check_and_relogin(&mut run, opts, &[]).await?;
                out.relogged |= relogged;
                out.notes.push(match (checked.logged_in, relogged) {
                    (_, true) => "session check said logged out: logged in again".to_string(),
                    (Some(true), _) => "session check: logged in".to_string(),
                    (Some(false), false) => "session check said logged out".to_string(),
                    (None, _) => "session check got no answer".to_string(),
                });
            }
            if matches!(u.compiled.config.credential, Some(Credential::Oauth2(_))) {
                let before = u.live.lock().token.as_ref().map(|t| t.generation);
                let stale = if signal.token_refused { before } else { None };
                self.session_auth(&mut run, opts, stale).await?;
                let after = u.live.lock().token.as_ref().map(|t| t.generation);
                if after != before {
                    out.relogged |= signal.token_refused;
                    out.notes.push("new access token".into());
                }
            }
            Ok::<(), Error>(())
        }
        .await;
        self.save_state(&u.live);
        let _ = self.link_session(&run.links, None);
        out.requests = run.links.len() as u64;
        result?;
        Ok(out)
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
        "credential": config.credential.as_ref().map(Credential::describe),
        "signer": config.signer.as_ref().map(Signer::describe),
    });
    (json, requests)
}

/// A signer's secrets and nonce, owned (see [`SignKeys`]).
struct OwnedKeys {
    secret: Option<String>,
    session_token: Option<String>,
    nonce: String,
}

impl OwnedKeys {
    fn keys(&self, now_ms: i64) -> SignKeys<'_> {
        SignKeys {
            secret: self.secret.as_deref(),
            session_token: self.session_token.as_deref(),
            now_ms,
            nonce: &self.nonce,
        }
    }
}

/// 16 random bytes, hex.
fn new_nonce() -> String {
    let b: [u8; 16] = rand::random();
    hex::encode(b)
}

/// Host names for tracking and re-signing: trimmed, lower-cased, `host` or
/// `*.domain`.
fn normalize_hosts(hosts: Vec<String>) -> Result<Vec<String>, Error> {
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
    Ok(hosts)
}
