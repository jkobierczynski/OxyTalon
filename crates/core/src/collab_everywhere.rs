//! Collaborator Everywhere: as a tester browses through the proxy, a unique
//! out-of-band payload is injected into trust headers of every in-scope
//! request (headers some back-ends read to build absolute URLs, resolve the
//! client or route the request: `X-Forwarded-Host`, `Referer`,
//! `X-Forwarded-For`, `True-Client-IP`, `Forwarded`, ...). When a back-end
//! acts on the injected value out of band, the Collaborator's watcher
//! receives a DNS, HTTP or SMTP callback for the payload's own random id and
//! raises a finding on the flow and header that carried it. This is Burp's
//! "Collaborator Everywhere" extension.
//!
//! It sends nothing of its own: it rides the tester's traffic. The proxy
//! stage [`CollabEverywhereStage`] runs after match-and-replace and before
//! intercept, only adds a header when the request does not already carry it
//! (it never clobbers one the browser or an earlier stage set), and leaves a
//! hook note naming each payload id it injected, which [`Engine::record_flow`]
//! reads to link the payload to the flow. One payload is reused per (host,
//! port, header), minted the first time that vector is seen and watched for
//! the rest of the session.
//!
//! The module `collaborator-everywhere` is off by default and requires
//! `oast`. The headers to inject and an optional host filter are the setting
//! `collaborator.everywhere`; the module switch is the on/off.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

use oxytalon_model::finding::{Dedup, Evidence, Issue, Location as EvLocation, Taxonomy};
use oxytalon_model::{Confidence, Error, HookEvent, Origin, Severity};
use oxytalon_oast::{Oast, Probe};
use oxytalon_proxy::{BoxFuture, Direction, Interest, Message, Outcome, Stage, Verdict};
use oxytalon_store::{NewOastPayload, OAST_SOURCE_EVERYWHERE, VerifyOutcome};
use serde::{Deserialize, Serialize};

use crate::collaborator::PendingFinding;
use crate::{Engine, cut};

/// The module id and the stage's name in flow notes.
pub const MODULE: &str = "collaborator-everywhere";
pub const STAGE: &str = "collaborator-everywhere";
/// The note's action when a request takes payloads.
pub const INJECTED: &str = "injected";
/// The setting holding the headers and host filter.
pub(crate) const SETTING: &str = "collaborator.everywhere";
/// The check id of the findings a callback raises.
pub const CHECK_ID: &str = "collaborator-everywhere/out-of-band-header";
/// Most vectors to keep per session (a bound on minted payloads).
const MAX_VECTORS: usize = 5000;

/// The trust headers injected by default, in the order Burp's extension
/// uses. `Referer` carries the full callback URL; the rest carry the bare
/// callback host.
pub const DEFAULT_HEADERS: &[&str] = &[
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "Referer",
    "True-Client-IP",
    "X-Real-IP",
    "Forwarded",
    "X-Forwarded-Server",
    "X-Host",
    "Client-IP",
    "CF-Connecting-IP",
];

/// How a header carries the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// The full callback URL (`http://{id}.{host}/`).
    Url,
    /// The bare callback host (needs a host that carries the id).
    Host,
    /// `host={callback host}` for the `Forwarded` header.
    Forwarded,
}

fn header_form(name: &str) -> Form {
    match name.to_ascii_lowercase().as_str() {
        "referer" | "x-original-url" | "x-rewrite-url" => Form::Url,
        "forwarded" => Form::Forwarded,
        _ => Form::Host,
    }
}

fn host_only(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}

/// The settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CollabEverywhereSettings {
    /// The headers injected when a request does not already carry them.
    pub headers: Vec<String>,
    /// Host globs to narrow injection to (`*` and `*.suffix`); empty means
    /// every in-scope host the tester browses.
    pub hosts: Vec<String>,
}

impl Default for CollabEverywhereSettings {
    fn default() -> Self {
        Self {
            headers: DEFAULT_HEADERS.iter().map(|h| (*h).to_string()).collect(),
            hosts: Vec::new(),
        }
    }
}

/// The settings with whether any are stored.
#[derive(Debug, Clone, Serialize)]
pub struct CollabEverywhereView {
    pub settings: CollabEverywhereSettings,
    /// No setting is stored: the defaults apply.
    pub is_default: bool,
    /// The default header list (shown to clients offering a reset).
    pub default_headers: Vec<String>,
}

/// One minted vector for a (host, port, header): the payload id and the
/// value to inject, or `None` when that header cannot be correlated on this
/// backend (a host-form header in path mode).
type Vector = Option<(String, String)>;

#[derive(Default)]
struct Cache {
    /// The OAST backend generation these vectors belong to.
    generation: u64,
    /// Whether the backend's hosts carry the id (so host-form headers work),
    /// learned from the first mint.
    host_form_works: Option<bool>,
    vectors: HashMap<(String, u16, String), Vector>,
}

impl Cache {
    fn reset(&mut self, generation: u64) {
        self.generation = generation;
        self.host_form_works = None;
        self.vectors.clear();
    }
}

/// The engine's live settings and the per-session vector cache.
#[derive(Default)]
pub(crate) struct CollabEverywhereState {
    settings: Mutex<CollabEverywhereSettings>,
    cache: Mutex<Cache>,
}

impl CollabEverywhereState {
    fn settings(&self) -> CollabEverywhereSettings {
        self.settings
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn set(&self, s: CollabEverywhereSettings) {
        *self.settings.lock().unwrap_or_else(|p| p.into_inner()) = s;
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Whether a head already carries a header of this name (line-start match,
/// case-insensitive; HTTP/1.x and rendered HTTP/2 heads). Unlike a raw byte
/// scan, a value that merely mentions the name does not count.
fn header_present(head: &[u8], name: &str) -> bool {
    let name = name.as_bytes();
    let mut first = true;
    for line in head.split_inclusive(|b| *b == b'\n') {
        let text = line
            .strip_suffix(b"\n")
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .unwrap_or(line);
        if first {
            first = false;
            continue;
        }
        if text.is_empty() {
            break; // end of the head
        }
        if matches!(text.first(), Some(b' ' | b'\t')) {
            continue; // a folded continuation line
        }
        if let Some(colon) = text.iter().position(|b| *b == b':')
            && text[..colon].trim_ascii().eq_ignore_ascii_case(name)
        {
            return true;
        }
    }
    false
}

/// Whether a host matches a glob (`*`, `*.suffix`, or an exact name).
fn host_matches(glob: &str, host: &str) -> bool {
    let host = host_only(host).to_ascii_lowercase();
    let glob = glob.trim().to_ascii_lowercase();
    if glob == "*" {
        return true;
    }
    match glob.strip_prefix("*.") {
        Some(suffix) => host == suffix || host.ends_with(&format!(".{suffix}")),
        None => host == glob,
    }
}

fn note(action: &str, detail: String) -> HookEvent {
    HookEvent {
        stage: STAGE.into(),
        action: action.into(),
        direction: Direction::Request.as_str().into(),
        actor: None,
        detail: Some(detail),
    }
}

/// The payload ids a flow's hook notes say the stage injected.
pub fn injected_ids(hooks: &[HookEvent]) -> Vec<String> {
    hooks
        .iter()
        .filter(|h| h.stage == STAGE && h.action == INJECTED)
        .filter_map(|h| h.detail.as_deref())
        .flat_map(|d| d.split(", "))
        .filter_map(|seg| seg.split_once(' ').map(|(_, id)| id.to_string()))
        .collect()
}

/// The finding raised when a callback arrives for a payload a header carried.
fn everywhere_issue(header: &str, host: &str) -> Issue {
    Issue {
        check_id: CHECK_ID.into(),
        title: format!("Out-of-band interaction from an injected `{header}` header"),
        // Raised to High at callback time when the callback is HTTP or SMTP.
        severity: Severity::Medium,
        confidence: Confidence::High,
        dedup: Dedup::Path,
        param: Some(header.to_string()),
        description: format!(
            "Collaborator Everywhere added a unique out-of-band payload to the `{header}` \
             request header on in-scope traffic to {host} (a header some back-ends trust to \
             build absolute URLs, resolve the client or route the request), and the \
             Collaborator later received a callback for that payload's own random identifier. \
             The back-end therefore read the header and acted on its value out of band, a \
             blind interaction that is often server-side request forgery or a trust-header \
             injection. OxyTalon only rode the proxied request; it sent nothing to the \
             callback host itself.\n\nThe severity reflects the callback kind: an HTTP or SMTP \
             callback (the back-end fetched the injected URL) is High; a DNS lookup alone is \
             Medium, since resolving the host without fetching it is weaker evidence of an \
             exploitable request."
        ),
        remediation: format!(
            "Do not trust the `{header}` header for building absolute URLs, resolving the \
             client address, or routing. Where a value from it must be used, validate it \
             against an allowlist and never issue a server-side request to a host taken from a \
             client-supplied header."
        ),
        evidence: Evidence {
            flow_id: None,
            location: EvLocation::RequestHead,
            start: None,
            end: None,
            excerpt: format!("injected into the {header} header"),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            // CWE-918: server-side request forgery.
            cwe: Some(918),
            wasc: None,
            references: vec![
                "https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface".into(),
                "https://github.com/PortSwigger/collaborator-everywhere".into(),
            ],
        },
    }
}

impl Engine {
    fn stored_collab_everywhere(&self) -> Result<Option<CollabEverywhereSettings>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| Error::internal(format!("{SETTING}: {e}"))),
        }
    }

    /// Read the stored settings into the live copy (at open).
    pub(crate) fn load_collab_everywhere(&self) -> Result<(), Error> {
        let s = self.stored_collab_everywhere()?.unwrap_or_default();
        self.collab_ew.set(s);
        Ok(())
    }

    /// The Collaborator Everywhere settings. A read.
    pub fn collab_everywhere(&self) -> Result<CollabEverywhereView, Error> {
        Ok(CollabEverywhereView {
            settings: self.collab_ew.settings(),
            is_default: self.stored_collab_everywhere()?.is_none(),
            default_headers: DEFAULT_HEADERS.iter().map(|h| (*h).to_string()).collect(),
        })
    }

    /// Replace the settings (person-only, audited
    /// `collaborator.everywhere.set`). They apply to the next request; the
    /// vector cache is cleared so a changed header list is re-minted.
    pub fn set_collab_everywhere(
        &self,
        actor: &Origin,
        mut settings: CollabEverywhereSettings,
    ) -> Result<CollabEverywhereView, Error> {
        crate::agent::human_only(actor, "change the Collaborator Everywhere settings")?;
        settings.headers = settings
            .headers
            .iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect();
        for h in &settings.headers {
            if h.len() > 256
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b':' && !b.is_ascii_whitespace())
            {
                return Err(Error::invalid(format!("not a header name: {h:?}")));
            }
        }
        if settings.headers.len() > 64 {
            return Err(Error::invalid("at most 64 headers"));
        }
        if settings.hosts.len() > 64 {
            return Err(Error::invalid("at most 64 host filters"));
        }
        let v = serde_json::to_value(&settings).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, SETTING, &v, "collaborator.everywhere.set", &v)?;
        self.collab_ew.set(settings);
        // Force the next request to re-mint against the new header list.
        self.collab_ew.cache().reset(0);
        self.collab_everywhere()
    }

    /// Inject the configured trust headers into a proxied request, minting or
    /// reusing a payload per (host, port, header). Returns the edited head
    /// and a hook note, or `Verdict::pass()` when nothing was injected.
    pub(crate) async fn collab_everywhere_inject(self: &Arc<Self>, msg: &Message) -> Verdict {
        if msg.direction != Direction::Request || !self.module_enabled(MODULE) {
            return Verdict::pass();
        }
        let settings = self.collab_ew.settings();
        if !settings.hosts.is_empty() && !settings.hosts.iter().any(|g| host_matches(g, &msg.host))
        {
            return Verdict::pass();
        }
        let absent: Vec<&String> = settings
            .headers
            .iter()
            .filter(|h| !header_present(&msg.head, h))
            .collect();
        if absent.is_empty() {
            return Verdict::pass();
        }
        // The module requires `oast`, but the backend may be off or unable to
        // start; then inject nothing rather than break the traffic.
        let backend = match self.oast().await {
            Ok(Some(b)) => b,
            _ => return Verdict::pass(),
        };
        let mut head = msg.head.clone();
        let mut notes: Vec<String> = Vec::new();
        for header in absent {
            match self.collab_everywhere_vector(&backend, msg, header).await {
                Ok(Some((id, value))) => {
                    head = oxytalon_session::inject::inject(
                        &head,
                        oxytalon_session::inject::Into::Header,
                        header,
                        &value,
                        false,
                    )
                    .bytes;
                    notes.push(format!("{header} {id}"));
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e.message, header, "Collaborator Everywhere: payload not minted");
                }
            }
        }
        if notes.is_empty() {
            return Verdict::pass();
        }
        Verdict {
            outcome: Outcome::Replace { head, body: None },
            event: Some(note(INJECTED, notes.join(", "))),
        }
    }

    /// Get or mint the payload for a (host, port, header), building the value
    /// for the header's form. Returns `None` when the header cannot carry a
    /// correlated payload on this backend.
    async fn collab_everywhere_vector(
        self: &Arc<Self>,
        backend: &Arc<dyn Oast>,
        msg: &Message,
        header: &str,
    ) -> Result<Vector, Error> {
        let key = (
            msg.host.to_ascii_lowercase(),
            msg.port,
            header.to_ascii_lowercase(),
        );
        let form = header_form(header);
        {
            let mut cache = self.collab_ew.cache();
            let generation = self.oast_generation.load(Ordering::Acquire);
            if cache.generation != generation {
                cache.reset(generation);
            }
            if let Some(v) = cache.vectors.get(&key) {
                return Ok(v.clone());
            }
            // A host-form header cannot be correlated on a backend whose hosts
            // do not carry the id (self-hosted path mode): do not mint one.
            if form != Form::Url && cache.host_form_works == Some(false) {
                cache.vectors.insert(key, None);
                return Ok(None);
            }
            if cache.vectors.len() >= MAX_VECTORS {
                return Ok(None);
            }
        }
        let probe = backend.register().await?;
        let carries = probe.host_carries_id();
        let value = match form {
            Form::Url => Some(probe.url.clone()),
            Form::Host => carries.then(|| host_only(&probe.host).to_string()),
            Form::Forwarded => carries.then(|| format!("host={}", host_only(&probe.host))),
        };
        let result = match &value {
            Some(value) => {
                self.store_everywhere_payload(backend, &probe, msg, header, value)?;
                Some((probe.id.clone(), value.clone()))
            }
            None => None,
        };
        let mut cache = self.collab_ew.cache();
        cache.host_form_works = Some(carries || cache.host_form_works.unwrap_or(false));
        cache.vectors.insert(key, result.clone());
        Ok(result)
    }

    /// Store a minted payload with the finding to raise on its callback, and
    /// watch it in the running backend.
    fn store_everywhere_payload(
        &self,
        backend: &Arc<dyn Oast>,
        probe: &Probe,
        msg: &Message,
        header: &str,
        value: &str,
    ) -> Result<(), Error> {
        let pending = PendingFinding {
            job_id: 0,
            actor: Origin::System,
            issue: everywhere_issue(header, &msg.host),
            payload: Some(value.to_string()),
            flow_ids: Vec::new(),
            scheme: msg.scheme,
            host: msg.host.clone(),
            port: msg.port,
            path: String::new(),
            source: OAST_SOURCE_EVERYWHERE.to_string(),
            base: None,
        };
        let json = serde_json::to_string(&pending).map_err(|e| Error::internal(e.to_string()))?;
        self.store().insert_oast_payload(
            &Origin::System,
            &NewOastPayload {
                id: probe.id.clone(),
                source: OAST_SOURCE_EVERYWHERE.into(),
                label: Some(cut(format!("{header} @ {}:{}", msg.host, msg.port))),
                url: probe.url.clone(),
                host: probe.host.clone(),
                provider: backend.provider().to_string(),
                watched: true,
                ..Default::default()
            },
        )?;
        self.store().watch_oast_payload(&probe.id, Some(&json))?;
        self.oast_watch(backend, probe.clone());
        Ok(())
    }

    /// Link each payload a recorded flow carried to that flow (once), so a
    /// callback knows the flow to raise its finding on.
    pub(crate) fn collab_everywhere_link(&self, flow_id: i64, hooks: &[HookEvent]) {
        for id in injected_ids(hooks) {
            if let Err(e) = self.store().set_oast_flow(&id, flow_id) {
                tracing::warn!(error = %e.message, payload = id, "Collaborator Everywhere: flow not linked");
            }
        }
    }

    /// A callback for a Collaborator Everywhere payload confirms the finding
    /// (verifier `everywhere-callback`): an HTTP or SMTP callback confirms it,
    /// a DNS lookup alone reproduces it (likely).
    pub(crate) fn note_everywhere_callback(
        &self,
        finding_id: i64,
        p: &PendingFinding,
        kinds: &str,
        outcome: VerifyOutcome,
    ) {
        let note = if outcome == VerifyOutcome::Confirmed {
            format!("an out-of-band callback ({kinds}) fetched the injected payload's unique host")
        } else {
            format!("a DNS lookup ({kinds}) resolved the injected payload's unique host")
        };
        crate::scan_verify::note_verification(
            self,
            finding_id,
            &p.actor,
            None,
            "everywhere-callback",
            outcome,
            &p.flow_ids,
            &note,
        );
    }
}

/// The proxy stage.
pub(crate) struct CollabEverywhereStage(pub(crate) Weak<Engine>);

impl Stage for CollabEverywhereStage {
    fn name(&self) -> &'static str {
        STAGE
    }

    fn interest(&self, msg: &Message) -> Interest {
        match self.0.upgrade() {
            Some(e) if msg.direction == Direction::Request && e.module_enabled(MODULE) => {
                Interest::Head
            }
            _ => Interest::None,
        }
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        Box::pin(async move {
            match self.0.upgrade() {
                Some(engine) => engine.collab_everywhere_inject(msg).await,
                None => Verdict::pass(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_default_to_the_trust_headers() {
        let s = CollabEverywhereSettings::default();
        assert!(s.headers.iter().any(|h| h == "X-Forwarded-Host"));
        assert!(s.headers.iter().any(|h| h == "Referer"));
        assert!(s.hosts.is_empty());
        let from_empty: CollabEverywhereSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty, s);
    }

    #[test]
    fn header_forms_pick_url_host_and_forwarded() {
        assert_eq!(header_form("Referer"), Form::Url);
        assert_eq!(header_form("referer"), Form::Url);
        assert_eq!(header_form("Forwarded"), Form::Forwarded);
        assert_eq!(header_form("X-Forwarded-Host"), Form::Host);
        assert_eq!(header_form("X-Unknown-Trust"), Form::Host);
    }

    #[test]
    fn header_present_matches_line_starts_not_values() {
        let head = b"GET / HTTP/1.1\r\nHost: a\r\nReferer: http://x/\r\n\r\n";
        assert!(header_present(head, "Referer"));
        assert!(header_present(head, "referer"));
        assert!(header_present(head, "Host"));
        assert!(!header_present(head, "X-Forwarded-For"));
        // A value that merely mentions the name is not the header.
        let sly = b"GET /?X-Forwarded-For=1 HTTP/1.1\r\nHost: a\r\n\r\n";
        assert!(!header_present(sly, "X-Forwarded-For"));
        // HTTP/2 rendered head: pseudo-headers start with ':'.
        let h2 = b":method: GET\r\n:path: /\r\nx-forwarded-host: y\r\n\r\n";
        assert!(header_present(h2, "X-Forwarded-Host"));
        assert!(!header_present(h2, "Referer"));
    }

    #[test]
    fn host_globs() {
        assert!(host_matches("*", "anything.test"));
        assert!(host_matches("app.test", "app.test"));
        assert!(host_matches("app.test", "app.test:8443"));
        assert!(!host_matches("app.test", "other.test"));
        assert!(host_matches("*.test", "a.test"));
        assert!(host_matches("*.test", "test"));
        assert!(!host_matches("*.test", "nottest"));
    }

    #[test]
    fn injected_ids_reads_the_note() {
        let hooks = vec![note(INJECTED, "Referer abc, X-Forwarded-For def".into())];
        assert_eq!(injected_ids(&hooks), vec!["abc", "def"]);
        assert!(injected_ids(&[]).is_empty());
    }

    #[test]
    fn the_finding_is_ssrf_deduped_per_host_and_header() {
        let issue = everywhere_issue("X-Forwarded-Host", "app.test");
        assert_eq!(issue.check_id, CHECK_ID);
        assert_eq!(issue.dedup, Dedup::Path);
        assert_eq!(issue.param.as_deref(), Some("X-Forwarded-Host"));
        assert_eq!(issue.taxonomy.cwe, Some(918));
    }
}
