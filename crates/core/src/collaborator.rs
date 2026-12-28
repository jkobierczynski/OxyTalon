//! The Collaborator: OAST as a testing tool of its own. A person or an
//! agent mints a payload (a unique callback URL, host name and e-mail
//! address), optionally tied to a flow, a job or a finding, puts it
//! anywhere, and sees every DNS lookup, HTTP request or SMTP conversation
//! it causes. Active scans record their payloads here too, with the rule
//! and request that carried each, so a callback that arrives after the
//! scan stopped polling is still matched to its attempt and, for a check
//! that was waiting for it, raises the finding.
//!
//! A watcher task polls every watched payload of the running backend every
//! [`WATCH_EVERY`]. Payloads outlive the session where the backend allows:
//! a self-hosted listener with the same public URL takes its old ids back
//! (see [`oxytalon_oast::Oast::adopt`]); an interactsh registration ends
//! with the session, so its payloads stop receiving then.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use oxytalon_model::finding::Issue;
use oxytalon_model::{Error, ErrorCode, Origin, Scheme, Severity};
use oxytalon_oast::{Interaction, Oast, Probe};
use oxytalon_store::{FindingFlow, NewOastInteraction, NewOastPayload, OAST_SOURCE_MANUAL};
pub use oxytalon_store::{
    MAX_OAST_LIST, OastInteraction, OastInteractionFilter, OastPayload, OastPayloadFilter,
};
use serde::{Deserialize, Serialize};

use crate::{Engine, EventKind};

/// How often the watcher polls the backend.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);
/// Longest label or note.
pub const MAX_LABEL: usize = 200;
pub const MAX_NOTE: usize = 2000;

/// What a new payload is for.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OastPayloadSpec {
    pub label: Option<String>,
    pub note: Option<String>,
    pub flow_id: Option<i64>,
    pub job_id: Option<i64>,
    pub finding_id: Option<i64>,
}

/// A payload with the forms to put in a test.
#[derive(Debug, Clone, Serialize)]
pub struct OastPayloadView {
    #[serde(flatten)]
    pub payload: OastPayload,
    /// A bare host name that carries the id: a DNS lookup of it, or any
    /// request to it, is a callback. `None` for a self-hosted listener in
    /// path mode (only the URL works there).
    pub dns: Option<String>,
    /// An e-mail address on the payload's domain (when the backend
    /// receives SMTP).
    pub email: Option<String>,
    /// The callbacks the backend receives (`dns`, `http`, `smtp`, ...).
    pub protocols: Vec<String>,
    /// The running backend polls it now.
    pub live: bool,
}

/// A finding to raise when a payload's first callback arrives after its
/// scan finished (see [`Engine::oast_hand_over`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingFinding {
    pub job_id: i64,
    pub actor: Origin,
    pub issue: Issue,
    pub payload: Option<String>,
    pub flow_ids: Vec<i64>,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// Which scanner the finding belongs to: the OAST payload source
    /// ([`OAST_SOURCE_ACTIVE`] for active scans, which is the default so a
    /// pending finding stored before this field reads as active;
    /// [`oxytalon_store::OAST_SOURCE_EVERYWHERE`] for Collaborator
    /// Everywhere). It picks the store wrapper and the callback's grading.
    #[serde(default = "default_pending_source")]
    pub source: String,
    /// The request the rule started from, for a later retest.
    #[serde(default)]
    pub base: Option<oxytalon_store::FindingBase>,
}

fn default_pending_source() -> String {
    oxytalon_store::OAST_SOURCE_ACTIVE.to_string()
}

fn host_only(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}

/// The backend kind from the stored provider description.
fn protocols_of(provider: &str) -> &'static [&'static str] {
    if provider.starts_with("interactsh") {
        &["dns", "http", "https", "smtp", "ldap", "ftp"]
    } else {
        &["http"]
    }
}

fn view(payload: OastPayload, live: bool) -> OastPayloadView {
    let protocols = protocols_of(&payload.provider);
    let probe = Probe {
        id: payload.id.clone(),
        url: payload.url.clone(),
        host: payload.host.clone(),
    };
    let dns = probe
        .host_carries_id()
        .then(|| host_only(&payload.host).to_string());
    let email = match (&dns, protocols.contains(&"smtp")) {
        (Some(d), true) => Some(format!("oxytalon@{d}")),
        _ => None,
    };
    OastPayloadView {
        payload,
        dns,
        email,
        protocols: protocols.iter().map(|s| s.to_string()).collect(),
        live,
    }
}

fn clean(s: Option<String>, max: usize, what: &str) -> Result<Option<String>, Error> {
    let Some(s) = s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() > max || s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(Error::invalid(format!(
            "the {what} must be at most {max} bytes, without control characters"
        )));
    }
    Ok(Some(s))
}

fn ms(t: std::time::SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Engine {
    fn oast_live(&self, id: &str) -> bool {
        self.oast_slot()
            .as_ref()
            .is_some_and(|s| s.watched.contains_key(id))
    }

    /// Watch `probe` in the running session, if `backend` is still it.
    pub(crate) fn oast_watch(&self, backend: &Arc<dyn Oast>, probe: Probe) {
        if let Some(s) = self.oast_slot().as_mut()
            && Arc::ptr_eq(&s.backend, backend)
        {
            s.watch(probe);
        }
    }

    /// Take back the newest watched payloads a new session can still
    /// receive (a self-hosted listener with the same public URL).
    pub(crate) fn adopt_watched(&self, session: &mut crate::oast::OastSession) {
        let backend = session.backend.clone();
        let Ok(stored) = self.store().watched_oast_payloads(crate::oast::MAX_WATCHED) else {
            return;
        };
        let mut adopted = 0usize;
        // Oldest first, so the newest end up last in the eviction order.
        for p in stored.into_iter().rev() {
            let probe = Probe {
                id: p.id,
                url: p.url,
                host: p.host,
            };
            if backend.adopt(&probe) {
                session.watch(probe);
                adopted += 1;
            }
        }
        if adopted > 0 {
            tracing::info!(adopted, "OAST: watching payloads of an earlier session");
        }
    }

    /// Poll every watched payload until the session ends.
    pub(crate) fn spawn_oast_watcher(self: &Arc<Self>, generation: u64, backend: Arc<dyn Oast>) {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut failures = 0u32;
            loop {
                tokio::time::sleep(WATCH_EVERY * (1 << failures.min(4))).await;
                let Some(engine) = weak.upgrade() else { return };
                if engine.oast_generation.load(Ordering::Acquire) != generation {
                    return;
                }
                let probes: Vec<Probe> = match engine.oast_slot().as_ref() {
                    Some(s) if Arc::ptr_eq(&s.backend, &backend) => s
                        .watch_order
                        .iter()
                        .filter_map(|id| s.watched.get(id).cloned())
                        .collect(),
                    _ => return,
                };
                if probes.is_empty() {
                    continue;
                }
                match backend.poll_many(&probes).await {
                    Ok(hits) => {
                        failures = 0;
                        if !hits.is_empty() {
                            let e = engine.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Err(err) = e.record_oast_hits(hits, true) {
                                    tracing::warn!(error = %err.message, "OAST: cannot record callbacks");
                                }
                            })
                            .await;
                        }
                    }
                    Err(e) => {
                        failures += 1;
                        tracing::warn!(error = %e.message, "OAST: polling failed");
                    }
                }
            }
        });
    }

    /// Store callbacks, publish them and raise the findings waiting for
    /// them. `watcher`: they came from the Collaborator's watcher (for an
    /// active scan's payload, after the scan stopped polling it: late).
    pub(crate) fn record_oast_hits(
        &self,
        hits: Vec<(String, Interaction)>,
        watcher: bool,
    ) -> Result<(), Error> {
        let mut by_payload: Vec<(String, Vec<Interaction>)> = Vec::new();
        for (id, i) in hits {
            match by_payload.iter_mut().find(|(p, _)| *p == id) {
                Some((_, v)) => v.push(i),
                None => by_payload.push((id, vec![i])),
            }
        }
        for (id, items) in by_payload {
            let payload = match self.store().oast_payload(&id) {
                Ok(p) => p,
                // Minted outside the Collaborator (a status sample): not kept.
                Err(e) if e.code == ErrorCode::NotFound => continue,
                Err(e) => return Err(e),
            };
            let late = watcher && payload.source == oxytalon_store::OAST_SOURCE_ACTIVE;
            let new: Vec<NewOastInteraction> = items
                .iter()
                .map(|i| NewOastInteraction {
                    kind: i.kind.as_str().to_string(),
                    remote_addr: i.remote_addr.clone(),
                    at_ms: ms(i.at),
                    late,
                    raw: i.raw.clone(),
                })
                .collect();
            let ids = self.store().insert_oast_interactions(&id, &new)?;
            for (iid, i) in ids.iter().zip(&new) {
                self.publish(
                    &Origin::System,
                    EventKind::OastInteraction {
                        id: *iid,
                        payload_id: id.clone(),
                        kind: i.kind.clone(),
                        remote_addr: crate::cut(i.remote_addr.clone()),
                        label: payload.label.clone().map(crate::cut),
                        job_id: payload.job_id,
                        late,
                    },
                );
            }
            // Peek, so a Collaborator Everywhere payload whose injecting flow
            // is not recorded yet keeps its pending finding for a later
            // callback rather than losing it.
            let pending = if payload.finding_pending {
                self.store().oast_peek_pending(&id)?
            } else {
                None
            };
            if let Some(json) = pending {
                match serde_json::from_str::<PendingFinding>(&json) {
                    Ok(mut pending) => {
                        // Collaborator Everywhere mints a payload before its
                        // flow is recorded; the flow id lands on the payload
                        // row a moment later. Until it does, leave the
                        // pending in place.
                        if pending.flow_ids.is_empty() {
                            pending.flow_ids = payload.flow_id.into_iter().collect();
                        }
                        if pending.flow_ids.is_empty() {
                            continue;
                        }
                        // The finding can be raised now: consume the pending.
                        self.store().take_oast_pending(&id)?;
                        let mut kinds: Vec<&str> = new.iter().map(|i| i.kind.as_str()).collect();
                        kinds.sort_unstable();
                        kinds.dedup();
                        let kinds_s = kinds.join(", ");
                        if pending.source == oxytalon_store::OAST_SOURCE_EVERYWHERE {
                            // An HTTP or SMTP callback means the back-end
                            // fetched the injected URL (High, confirmed); a
                            // DNS lookup alone is weaker (Medium, reproduced).
                            let strong = kinds
                                .iter()
                                .any(|k| matches!(*k, "http" | "https" | "smtp"));
                            pending.issue.severity = if strong {
                                Severity::High
                            } else {
                                Severity::Medium
                            };
                            pending.issue.evidence.excerpt = oxytalon_model::clip(
                                &format!(
                                    "an out-of-band callback ({kinds_s}) arrived for the payload \
                                     injected into the {} header",
                                    pending.issue.param.as_deref().unwrap_or("header"),
                                ),
                                oxytalon_model::EVIDENCE_MAX,
                            );
                            if let (_, Some(fid)) = self.record_pending_finding(&pending)? {
                                self.store().set_oast_finding(&id, fid)?;
                                let outcome = if strong {
                                    oxytalon_store::VerifyOutcome::Confirmed
                                } else {
                                    oxytalon_store::VerifyOutcome::Reproduced
                                };
                                self.note_everywhere_callback(fid, &pending, &kinds_s, outcome);
                            }
                        } else {
                            pending.issue.evidence.excerpt = oxytalon_model::clip(
                                &format!(
                                    "{} [late out-of-band callback ({kinds_s}) for payload {id}]",
                                    pending.issue.evidence.excerpt,
                                ),
                                oxytalon_model::EVIDENCE_MAX,
                            );
                            if let (_, Some(fid)) = self.record_pending_finding(&pending)? {
                                self.store().set_oast_finding(&id, fid)?;
                                self.note_oob_callback(fid, &pending, &kinds_s);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "OAST: a stored pending finding is corrupt")
                    }
                }
            }
        }
        Ok(())
    }

    /// Record an active finding on each of its flows: the number of new
    /// findings and the finding's id.
    pub(crate) fn record_pending_finding(
        &self,
        p: &PendingFinding,
    ) -> Result<(u64, Option<i64>), Error> {
        let mut first = None;
        let mut new = 0;
        for &fid in &p.flow_ids {
            let flow = FindingFlow {
                id: fid,
                scheme: p.scheme,
                host: &p.host,
                port: p.port,
                path: &p.path,
                started_ms: oxytalon_store::now_ms(),
            };
            let issues = std::slice::from_ref(&p.issue);
            let payloads = std::slice::from_ref(&p.payload);
            let recorded = if p.source == oxytalon_store::OAST_SOURCE_EVERYWHERE {
                self.store()
                    .record_everywhere_issues(&flow, issues, payloads, &p.actor)?
            } else {
                self.store()
                    .record_active_issues(&flow, issues, payloads, &p.actor)?
            };
            for rec in &recorded {
                first.get_or_insert(rec.finding_id);
                if rec.new || rec.reopened {
                    new += u64::from(rec.new);
                    self.publish(
                        &p.actor,
                        EventKind::FindingRaised {
                            id: rec.finding_id,
                            check_id: p.issue.check_id.clone(),
                            title: crate::cut(p.issue.title.clone()),
                            severity: p.issue.severity.as_str().to_string(),
                            host: crate::cut(p.host.clone()),
                            flow_id: fid,
                            reopened: rec.reopened,
                        },
                    );
                }
            }
        }
        if let (Some(id), Some(base)) = (first, &p.base) {
            self.store().set_finding_base(id, base)?;
        }
        Ok((new, first))
    }

    /// A callback for a payload's own random id arrived: that confirms the
    /// finding (verifier `oob-callback`), whenever it came.
    pub(crate) fn note_oob_callback(&self, finding_id: i64, p: &PendingFinding, kinds: &str) {
        crate::scan_verify::note_verification(
            self,
            finding_id,
            &p.actor,
            Some(p.job_id),
            "oob-callback",
            oxytalon_store::VerifyOutcome::Confirmed,
            &p.flow_ids,
            &format!("an out-of-band callback ({kinds}) arrived for the payload's own random id"),
        );
    }

    /// An active scan stopped polling these payloads: the watcher takes
    /// them over, each with the finding to raise on its first callback.
    pub(crate) fn oast_hand_over(
        &self,
        backend: &Arc<dyn Oast>,
        items: Vec<(Probe, PendingFinding)>,
    ) {
        for (probe, pending) in items {
            let json = match serde_json::to_string(&pending) {
                Ok(j) => j,
                Err(e) => {
                    tracing::warn!(error = %e, "OAST: cannot store a pending finding");
                    continue;
                }
            };
            if let Err(e) = self.store().watch_oast_payload(&probe.id, Some(&json)) {
                tracing::warn!(error = %e.message, "OAST: cannot hand a payload over");
                continue;
            }
            self.oast_watch(backend, probe);
        }
    }

    /// Mint a payload: register it with the backend (starting it if
    /// needed), store it with what it belongs to and watch it. Sends
    /// nothing to any target.
    pub async fn oast_new_payload(
        self: &Arc<Self>,
        actor: &Origin,
        spec: OastPayloadSpec,
    ) -> Result<OastPayloadView, Error> {
        self.require_module("oast")?;
        let label = clean(spec.label, MAX_LABEL, "label")?;
        let note = clean(spec.note, MAX_NOTE, "note")?;
        if let Some(id) = spec.flow_id {
            self.reader().flow(id)?;
        }
        {
            let store = self.store();
            if let Some(id) = spec.job_id {
                store.job(id)?;
            }
            if let Some(id) = spec.finding_id {
                store.finding(id)?;
            }
        }
        let backend = Self::oast_or_off(self.oast().await?)?;
        let probe = backend.register().await?;
        self.store().insert_oast_payload(
            actor,
            &NewOastPayload {
                id: probe.id.clone(),
                source: OAST_SOURCE_MANUAL.into(),
                label,
                note,
                url: probe.url.clone(),
                host: probe.host.clone(),
                provider: backend.provider().to_string(),
                flow_id: spec.flow_id,
                job_id: spec.job_id,
                finding_id: spec.finding_id,
                watched: true,
                ..Default::default()
            },
        )?;
        let id = probe.id.clone();
        self.oast_watch(&backend, probe);
        let payload = self.store().oast_payload(&id)?;
        Ok(view(payload, self.oast_live(&id)))
    }

    /// Mint a payload through the API's `OastRegister` (no association).
    pub async fn oast_register(self: &Arc<Self>, actor: &Origin) -> Result<Probe, Error> {
        self.require_module("oast")?;
        let v = self
            .oast_new_payload(actor, OastPayloadSpec::default())
            .await?;
        Ok(Probe {
            id: v.payload.id,
            url: v.payload.url,
            host: v.payload.host,
        })
    }

    /// The callbacks of a payload not handed out by an earlier call (polling
    /// the backend for it first, when it is live).
    pub async fn oast_poll(&self, id: &str) -> Result<Vec<OastInteraction>, Error> {
        self.store().oast_payload(id)?;
        let live = self
            .oast_slot()
            .as_ref()
            .and_then(|s| s.watched.get(id).map(|p| (s.backend.clone(), p.clone())));
        if let Some((backend, probe)) = live {
            let hits = backend.poll(&probe).await?;
            if !hits.is_empty() {
                self.record_oast_hits(
                    hits.into_iter().map(|i| (id.to_string(), i)).collect(),
                    true,
                )?;
            }
        }
        self.store().oast_deliver(id)
    }

    pub fn oast_payload(&self, id: &str) -> Result<OastPayloadView, Error> {
        let p = self.store().oast_payload(id)?;
        Ok(view(p, self.oast_live(id)))
    }

    pub fn oast_payloads(&self, f: &OastPayloadFilter) -> Result<Vec<OastPayloadView>, Error> {
        let list = self.store().oast_payloads(f)?;
        let slot = self.oast_slot();
        Ok(list
            .into_iter()
            .map(|p| {
                let live = slot.as_ref().is_some_and(|s| s.watched.contains_key(&p.id));
                view(p, live)
            })
            .collect())
    }

    pub fn oast_interactions(
        &self,
        f: &OastInteractionFilter,
    ) -> Result<Vec<OastInteraction>, Error> {
        self.store().oast_interactions(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms() {
        let p = |provider: &str, url: &str, host: &str| OastPayload {
            id: "abcdefghij0123456789".into(),
            created_ms: 0,
            created_by: "t".into(),
            source: "manual".into(),
            label: None,
            note: None,
            url: url.into(),
            host: host.into(),
            provider: provider.into(),
            flow_id: None,
            job_id: None,
            finding_id: None,
            rule_id: None,
            target: None,
            param: None,
            watched: true,
            finding_pending: false,
            interactions: 0,
            last_ms: None,
        };
        let id = "abcdefghij0123456789";
        let v = view(
            p(
                "interactsh (oast.fun)",
                &format!("http://{id}.oast.fun"),
                &format!("{id}.oast.fun"),
            ),
            true,
        );
        assert_eq!(v.dns.as_deref(), Some(&*format!("{id}.oast.fun")));
        assert_eq!(
            v.email.as_deref(),
            Some(&*format!("oxytalon@{id}.oast.fun"))
        );
        assert!(v.protocols.contains(&"dns".to_string()));
        // Self-hosted, wildcard: a host with a port; no SMTP.
        let v = view(
            p(
                "self-hosted (http://o.test:8081)",
                "",
                &format!("{id}.o.test:8081"),
            ),
            false,
        );
        assert_eq!(v.dns.as_deref(), Some(&*format!("{id}.o.test")));
        assert_eq!(v.email, None);
        assert_eq!(v.protocols, ["http"]);
        // Path mode: the URL only.
        let v = view(
            p("self-hosted (http://o.test)", "http://o.test/x", "o.test"),
            false,
        );
        assert_eq!(v.dns, None);
        assert!(clean(Some("a\u{0}".into()), 10, "label").is_err());
        assert_eq!(clean(Some("  ".into()), 10, "label").unwrap(), None);
    }
}
