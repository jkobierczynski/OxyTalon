//! The automatic miner: traffic in, hidden inputs out.
//!
//! While the setting `miner.auto` is on (off by default; person-only,
//! audited `miner.auto.set`) and the `discover` module is on, the passive
//! worker queues every new endpoint (host, port, method and route) it sees
//! in proxied, in-scope traffic, in the store's `miner_endpoints` table. A
//! background task takes queued endpoints in small batches and mines them
//! with an ordinary `param_mine` job started by `system`, at a gentle rate,
//! within a daily request cap, and mines an endpoint again only after
//! `remine_days`. Only the methods listed (GET by default) are queued:
//! mining sends a request hundreds of times, and a POST may change state
//! each time. Static files and answers that are not pages or data are
//! left out. Turning it off cancels the running job and keeps the queue.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use oxytalon_model::{Error, Origin};
pub use oxytalon_store::MinerEndpoint;
use oxytalon_store::now_ms;
use serde::{Deserialize, Serialize};

use crate::Engine;
use crate::active::ActiveTargetSel;
use crate::jobs::JobOp;
use crate::mine::{LocationKind, MineSpec};
use crate::wordlists::Size;

/// The setting's key.
pub const SETTING: &str = "miner.auto";
/// Endpoints mined per job.
const BATCH: usize = 10;
/// How often the worker looks at the queue when nothing wakes it.
const TICK: Duration = Duration::from_secs(30);
/// How often a running job is checked.
const POLL: Duration = Duration::from_millis(250);
const DAY_MS: i64 = 86_400_000;

/// How the automatic miner runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MinerAuto {
    pub enabled: bool,
    /// Requests per second.
    pub rate: f64,
    /// Requests per endpoint.
    pub per_endpoint: usize,
    /// Requests per UTC day, all automatic jobs together.
    pub daily_cap: u64,
    /// Days before an endpoint is mined again.
    pub remine_days: u32,
    /// Methods queued (upper case).
    pub methods: Vec<String>,
    /// Places mined (empty: all).
    pub locations: Vec<LocationKind>,
    /// SecLists lists added (when found; none when not).
    pub seclists: Option<Size>,
}

impl Default for MinerAuto {
    fn default() -> Self {
        MinerAuto {
            enabled: false,
            rate: 5.0,
            per_endpoint: 300,
            daily_cap: 20_000,
            remine_days: 7,
            methods: vec!["GET".into()],
            locations: Vec::new(),
            seclists: None,
        }
    }
}

impl MinerAuto {
    pub fn validate(&mut self) -> Result<(), Error> {
        if !(self.rate > 0.0 && self.rate <= 100.0) {
            return Err(Error::invalid("the rate must be between 0 and 100/s"));
        }
        if self.per_endpoint == 0 || self.per_endpoint > crate::mine::MAX_PER_ENDPOINT {
            return Err(Error::invalid(format!(
                "requests per endpoint must be 1 to {}",
                crate::mine::MAX_PER_ENDPOINT
            )));
        }
        if self.daily_cap == 0 || self.daily_cap > 1_000_000 {
            return Err(Error::invalid("the daily cap must be 1 to 1000000"));
        }
        if self.remine_days > 365 {
            return Err(Error::invalid("re-mine after at most 365 days"));
        }
        for m in &mut self.methods {
            *m = m.trim().to_ascii_uppercase();
            if m.is_empty() || !m.bytes().all(|b| b.is_ascii_uppercase()) || m.len() > 16 {
                return Err(Error::invalid(format!("not a method: {m:?}")));
            }
        }
        self.methods.sort();
        self.methods.dedup();
        if self.methods.is_empty() {
            return Err(Error::invalid("name at least one method (GET)"));
        }
        if self.methods.iter().any(|m| m == "CONNECT") {
            return Err(Error::invalid("CONNECT requests are not mined"));
        }
        Ok(())
    }
}

/// The worker's state in the engine.
#[derive(Default)]
pub(crate) struct AutoState {
    /// The setting, cached (read at open and on every change).
    settings: Mutex<MinerAuto>,
    wake: Arc<tokio::sync::Notify>,
    /// (UTC day, requests sent that day).
    used: Mutex<(i64, u64)>,
    /// The job running now.
    job: Mutex<Option<i64>>,
}

/// What `miner_auto_status` reports.
#[derive(Debug, Clone, Serialize)]
pub struct MinerAutoStatus {
    pub settings: MinerAuto,
    /// Endpoints waiting.
    pub queued: i64,
    /// Requests sent today (UTC) by automatic jobs.
    pub used_today: u64,
    /// The job mining now.
    pub job_id: Option<i64>,
    /// Why nothing runs, when nothing can.
    pub idle: Option<String>,
}

fn today() -> i64 {
    now_ms().div_euclid(DAY_MS)
}

/// Whether a response is worth mining: a page or data, not a file.
fn minable_type(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ct.is_empty()
        || ["html", "json", "xml", "text/plain"]
            .iter()
            .any(|t| ct.contains(t))
}

impl Engine {
    pub(crate) fn load_miner_auto(&self) -> Result<(), Error> {
        let s = match self.store().setting(SETTING)? {
            Some(v) => serde_json::from_value(v).unwrap_or_default(),
            None => MinerAuto::default(),
        };
        *self.auto.settings.lock().unwrap_or_else(|p| p.into_inner()) = s;
        self.store().requeue_running_miner_endpoints()?;
        Ok(())
    }

    fn auto_settings(&self) -> MinerAuto {
        self.auto
            .settings
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The automatic miner's settings and queue.
    pub fn miner_auto_status(&self) -> Result<MinerAutoStatus, Error> {
        let settings = self.auto_settings();
        let queued = self.reader().miner_queue_len()?;
        let used_today = self.used_today();
        let idle = if !settings.enabled {
            Some("off (oxytalon mine auto on)".to_string())
        } else if !self.module_enabled("attack-surface") {
            Some("the Attack surface module is off".to_string())
        } else if used_today >= settings.daily_cap {
            Some(format!(
                "today's cap of {} requests is used",
                settings.daily_cap
            ))
        } else {
            None
        };
        Ok(MinerAutoStatus {
            settings,
            queued,
            used_today,
            job_id: *self.auto.job.lock().unwrap_or_else(|p| p.into_inner()),
            idle,
        })
    }

    /// Change the automatic miner (person-only). Turning it off cancels the
    /// job mining now; the queue is kept.
    pub fn set_miner_auto(
        &self,
        actor: &Origin,
        mut settings: MinerAuto,
    ) -> Result<MinerAutoStatus, Error> {
        crate::agent::human_only(actor, "change the automatic miner")?;
        settings.validate()?;
        if settings.enabled {
            self.require_module("attack-surface")?;
        }
        let v = serde_json::to_value(&settings).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, SETTING, &v, "miner.auto.set", &v)?;
        *self.auto.settings.lock().unwrap_or_else(|p| p.into_inner()) = settings.clone();
        if !settings.enabled {
            let running = *self.auto.job.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(id) = running {
                let _ = self.control_job(actor, id, JobOp::Cancel);
            }
        }
        self.auto.wake.notify_one();
        self.miner_auto_status()
    }

    /// Forget the endpoints waiting (person-only, audited).
    pub fn clear_miner_queue(&self, actor: &Origin) -> Result<usize, Error> {
        crate::agent::human_only(actor, "clear the automatic miner's queue")?;
        let n = self.store().clear_miner_queue()?;
        self.store().append_audit(
            actor,
            "miner.queue.clear",
            &serde_json::json!({ "removed": n }),
            "ok",
        )?;
        Ok(n)
    }

    /// The queue and what was mined.
    pub fn miner_endpoints(
        &self,
        state: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MinerEndpoint>, Error> {
        self.reader().miner_endpoints(state, limit)
    }

    fn used_today(&self) -> u64 {
        let used = self.auto.used.lock().unwrap_or_else(|p| p.into_inner());
        if used.0 == today() { used.1 } else { 0 }
    }

    fn add_used(&self, n: u64) {
        let mut used = self.auto.used.lock().unwrap_or_else(|p| p.into_inner());
        let day = today();
        if used.0 != day {
            *used = (day, 0);
        }
        used.1 = used.1.saturating_add(n);
    }

    /// From the passive worker: queue the endpoint of a proxied, in-scope
    /// flow when the automatic miner is on.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn queue_for_mining(
        &self,
        flow_id: i64,
        host: &str,
        port: u16,
        method: &str,
        target: &str,
        status: Option<u16>,
        response_head: &[u8],
    ) {
        let s = self.auto_settings();
        if !s.enabled || !s.methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
            return;
        }
        if status.is_none_or(|c| c == 404 || (300..400).contains(&c)) {
            return;
        }
        let route = oxytalon_active::points::route(target);
        if route.contains("{asset}") {
            return;
        }
        let ct = crate::crawl::header_value(response_head, "content-type");
        if !minable_type(&ct) {
            return;
        }
        let remine_before = now_ms() - i64::from(s.remine_days) * DAY_MS;
        match self.store().queue_miner_endpoint(
            host,
            port,
            &method.to_ascii_uppercase(),
            &route,
            flow_id,
            remine_before,
        ) {
            Ok(true) => self.auto.wake.notify_one(),
            Ok(false) => {}
            Err(e) => tracing::warn!(error = %e.message, "endpoint not queued for mining"),
        }
    }
}

/// Start the worker (needs a tokio runtime; without one nothing is mined
/// automatically, and the queue waits).
pub(crate) fn start(engine: &Arc<Engine>) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(worker(Arc::downgrade(engine)));
    }
}

async fn worker(weak: Weak<Engine>) {
    loop {
        let Some(engine) = weak.upgrade() else {
            return;
        };
        let wait = match run_once(&engine).await {
            // Mined a batch: go on at once.
            Ok(true) => None,
            Ok(false) => Some(TICK),
            Err(e) => {
                tracing::warn!(error = %e.message, "automatic mining failed");
                Some(TICK)
            }
        };
        if let Some(wait) = wait {
            // `notify_one` keeps a permit when nobody waits, so a wake sent
            // between the batch and here is not lost.
            let wake = Arc::clone(&engine.auto.wake);
            drop(engine);
            let notified = wake.notified();
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }
}

/// Mine one batch if there is one and it may run. `true` when it did.
async fn run_once(engine: &Arc<Engine>) -> Result<bool, Error> {
    let s = engine.auto_settings();
    if !s.enabled || !engine.module_enabled("attack-surface") {
        return Ok(false);
    }
    let left = s.daily_cap.saturating_sub(engine.used_today());
    if left == 0 {
        return Ok(false);
    }
    let taken = engine.store().take_miner_endpoints(BATCH)?;
    if taken.is_empty() {
        return Ok(false);
    }
    let spec = MineSpec {
        targets: ActiveTargetSel::Flows(taken.iter().map(|e| e.flow_id).collect()),
        locations: s.locations.clone(),
        seclists: s.seclists,
        per_endpoint: s.per_endpoint,
        max_requests: usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(crate::mine::MAX_REQUESTS),
        rate: s.rate,
        ..MineSpec::default()
    };
    let job = match engine.start_mine(&Origin::System, spec.clone()) {
        Ok(j) => j,
        // SecLists gone since it was set: mine without it.
        Err(e) if e.code == oxytalon_model::ErrorCode::NotFound && spec.seclists.is_some() => {
            match engine.start_mine(
                &Origin::System,
                MineSpec {
                    seclists: None,
                    ..spec
                },
            ) {
                Ok(j) => j,
                Err(e) => {
                    engine
                        .store()
                        .finish_miner_endpoints(&taken, "failed", None)?;
                    return Err(e);
                }
            }
        }
        Err(e) => {
            engine
                .store()
                .finish_miner_endpoints(&taken, "failed", None)?;
            return Err(e);
        }
    };
    *engine.auto.job.lock().unwrap_or_else(|p| p.into_inner()) = Some(job.id);
    engine
        .store()
        .finish_miner_endpoints(&taken, "running", Some(job.id))?;
    let done = loop {
        tokio::time::sleep(POLL).await;
        let j = engine.get_job(job.id)?;
        if !oxytalon_store::job_state_live(&j.state) {
            break j;
        }
    };
    *engine.auto.job.lock().unwrap_or_else(|p| p.into_inner()) = None;
    engine.add_used(done.sent);
    // Cancelled because the miner was switched off: those endpoints wait
    // in the queue for it to come back on.
    let state = if done.state == "cancelled" && !engine.auto_settings().enabled {
        "queued"
    } else {
        done.state.as_str()
    };
    engine
        .store()
        .finish_miner_endpoints(&taken, state, Some(job.id))?;
    Ok(done.state == "done")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_checked() {
        let mut s = MinerAuto::default();
        s.validate().unwrap();
        s.methods = vec!["get".into(), "GET".into(), " post ".into()];
        s.validate().unwrap();
        assert_eq!(s.methods, ["GET", "POST"]);
        for bad in [
            MinerAuto {
                rate: 0.0,
                ..Default::default()
            },
            MinerAuto {
                per_endpoint: 0,
                ..Default::default()
            },
            MinerAuto {
                daily_cap: 0,
                ..Default::default()
            },
            MinerAuto {
                methods: vec![],
                ..Default::default()
            },
            MinerAuto {
                methods: vec!["CONNECT".into()],
                ..Default::default()
            },
            MinerAuto {
                methods: vec!["G T".into()],
                ..Default::default()
            },
        ] {
            let mut b = bad.clone();
            assert!(b.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_pages_and_data_are_mined() {
        for ok in [
            "text/html; charset=utf-8",
            "application/json",
            "",
            "text/plain",
        ] {
            assert!(minable_type(ok), "{ok}");
        }
        for no in [
            "image/png",
            "text/css",
            "application/javascript",
            "font/woff2",
        ] {
            assert!(!minable_type(no), "{no}");
        }
    }
}
