//! The engine every interface drives. It knows nothing about gRPC, the CLI or
//! MCP: those are clients of the methods here, and each call passes through
//! the same checks.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Error, ErrorCode, Origin, Scope, ScopeLayers};
use oxytalon_net::{Connector, Resolution, Resolver};
use oxytalon_store::{AuditEntry, Engagement, Store, now_ms};
use serde::Serialize;
use tokio::sync::{broadcast, watch};

pub mod proxy;

/// The administrator-owned system scope file. Deliberately not configurable by
/// flag or environment variable: nothing a tester or agent controls can move it.
#[cfg(unix)]
pub const SYSTEM_SCOPE_PATH: &str = "/etc/oxytalon/scope.json";
#[cfg(windows)]
pub const SYSTEM_SCOPE_PATH: &str = r"C:\ProgramData\OxyTalon\scope.json";

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The file whose presence makes a directory a project.
pub const PROJECT_MARKER: &str = oxytalon_store::DB_FILE;

/// Create a project directory and return its absolute path.
pub fn create_project(dir: &Path) -> Result<PathBuf, Error> {
    let store = Store::create(dir)?;
    std::fs::canonicalize(store.dir()).map_err(|e| Error::internal(e.to_string()))
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    EngagementOpened {
        id: i64,
        name: String,
    },
    WorkingScopeChanged,
    /// The system scope file was added, changed, removed or became unreadable.
    SystemScopeChanged {
        state: String,
    },
    ShuttingDown,
    ProxyStarted {
        listen: String,
    },
    ProxyStopped,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub seq: u64,
    pub ts_ms: i64,
    pub actor: String,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub version: &'static str,
    pub project: PathBuf,
    pub pid: u32,
    pub started_ms: i64,
    pub scope: ScopeLayers,
    pub engagement: Option<EngagementInfo>,
    /// The proxy's listen address, when it is running.
    pub proxy_listen: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngagementInfo {
    pub id: i64,
    pub name: String,
    pub created_ms: i64,
    pub created_by: String,
}

impl From<&Engagement> for EngagementInfo {
    fn from(e: &Engagement) -> Self {
        Self {
            id: e.id,
            name: e.name.clone(),
            created_ms: e.created_ms,
            created_by: e.created_by.clone(),
        }
    }
}

/// Where the system scope layer comes from.
pub enum SystemScopeSource {
    /// Read from a file and re-read every [`SYSTEM_SCOPE_POLL`] while the engine runs.
    File(PathBuf),
    /// A fixed value (tests and embedding).
    Fixed(SystemScope),
}

/// How often the system scope file is re-read.
pub const SYSTEM_SCOPE_POLL: Duration = Duration::from_secs(2);

/// The lock file that makes one engine (daemon or one-shot) own a project.
pub fn lock_path(project: &Path) -> PathBuf {
    project.join("run").join("engine.lock")
}

pub struct Engine {
    store: Mutex<Store>,
    /// Held for the engine's lifetime; the OS releases it if the process dies.
    _lock: std::fs::File,
    scope_tx: watch::Sender<Arc<ScopeLayers>>,
    events: broadcast::Sender<Event>,
    seq: AtomicU64,
    connector: Connector,
    started_ms: i64,
    project: PathBuf,
    ca: Mutex<Option<Arc<oxytalon_proxy::CertificateAuthority>>>,
    proxy: Mutex<Option<proxy::Running>>,
}

/// Read the system scope file. Absent is fine; present-but-unusable refuses all traffic.
pub fn load_system_scope(path: &Path) -> SystemScope {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SystemScope::Absent,
        Err(e) => SystemScope::Unreadable(e.to_string()),
        Ok(text) => match serde_json::from_str::<Scope>(&text) {
            Ok(s) => match s.validate() {
                Ok(()) => SystemScope::Present(s),
                Err(e) => SystemScope::Unreadable(e.to_string()),
            },
            Err(e) => SystemScope::Unreadable(format!("parse error: {e}")),
        },
    }
}

fn system_state(s: &SystemScope) -> &'static str {
    match s {
        SystemScope::Absent => "absent",
        SystemScope::Present(_) => "present",
        SystemScope::Unreadable(_) => "unreadable",
    }
}

/// Take the project's engine lock, or fail if another engine holds it.
fn lock_project(project: &Path) -> Result<std::fs::File, Error> {
    let path = lock_path(project);
    let dir = path.parent().expect("lock has a parent");
    std::fs::create_dir_all(dir).map_err(|e| Error::internal(format!("{}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::internal(format!("{}: {e}", dir.display())))?;
    }
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| Error::internal(format!("{}: {e}", path.display())))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::new(
            ErrorCode::Conflict,
            "another OxyTalon engine (a daemon or a --oneshot command) is using this project",
        )),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(Error::internal(format!("{}: {e}", path.display())))
        }
    }
}

impl Engine {
    /// Open a project and take its lock. `mode` is recorded in the audit log
    /// (`daemon` or `oneshot`). Must be called inside a Tokio runtime when the
    /// system scope comes from a file, so it can be watched.
    pub fn open(
        project: &Path,
        system: SystemScopeSource,
        resolver: Resolver,
        mode: &str,
    ) -> Result<Arc<Self>, Error> {
        let store = Store::open(project)?;
        let lock = lock_project(project)?;
        let (system_scope, watch_path) = match system {
            SystemScopeSource::File(p) => (load_system_scope(&p), Some(p)),
            SystemScopeSource::Fixed(s) => (s, None),
        };
        let layers = ScopeLayers {
            system: system_scope,
            engagement: store.current_engagement()?.map(|e| e.scope),
            working: store.working_scope()?,
        };
        let (scope_tx, scope_rx) = watch::channel(Arc::new(layers));
        let (events, _) = broadcast::channel(1024);
        let engine = Arc::new(Self {
            store: Mutex::new(store),
            _lock: lock,
            scope_tx,
            events,
            seq: AtomicU64::new(0),
            connector: Connector::new(scope_rx, resolver),
            started_ms: now_ms(),
            project: project.to_path_buf(),
            ca: Mutex::new(None),
            proxy: Mutex::new(None),
        });
        engine.store().append_audit(
            &Origin::System,
            "engine.start",
            &serde_json::json!({ "pid": std::process::id(), "mode": mode }),
            "ok",
        )?;
        if let Some(path) = watch_path {
            tokio::spawn(watch_system_scope(Arc::downgrade(&engine), path));
        }
        Ok(engine)
    }

    /// Replace the system layer if it differs from the current one.
    fn update_system_scope(&self, next: SystemScope) {
        let changed = self.scope_tx.send_if_modified(|l| {
            if l.system == next {
                return false;
            }
            let mut layers = (**l).clone();
            layers.system = next.clone();
            *l = Arc::new(layers);
            true
        });
        if changed {
            let state = system_state(&next).to_string();
            tracing::warn!(%state, "system scope changed");
            let _ = self.store().append_audit(
                &Origin::System,
                "scope.system.changed",
                &serde_json::json!({ "system": next }),
                "ok",
            );
            self.publish(&Origin::System, EventKind::SystemScopeChanged { state });
        }
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        // A panic while holding the lock leaves SQLite consistent (transactions
        // roll back), so a poisoned lock is safe to reuse.
        self.store.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn publish(&self, actor: &Origin, kind: EventKind) {
        let event = Event {
            seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            ts_ms: now_ms(),
            actor: actor.to_string(),
            kind,
        };
        // No subscribers is not an error.
        let _ = self.events.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// The one outbound path for every tool.
    pub fn connector(&self) -> &Connector {
        &self.connector
    }

    pub fn status(&self) -> Result<Status, Error> {
        let store = self.store();
        Ok(Status {
            version: VERSION,
            project: store.dir().to_path_buf(),
            pid: std::process::id(),
            started_ms: self.started_ms,
            scope: (**self.scope_tx.borrow()).clone(),
            engagement: store
                .current_engagement()?
                .as_ref()
                .map(EngagementInfo::from),
            proxy_listen: self.proxy_listen().map(|a| a.to_string()),
        })
    }

    pub fn new_engagement(
        &self,
        actor: &Origin,
        name: &str,
        scope: Scope,
    ) -> Result<EngagementInfo, Error> {
        if name.trim().is_empty() {
            return Err(Error::invalid("an engagement needs a name"));
        }
        let engagement = self.store().new_engagement(actor, name.trim(), &scope)?;
        self.scope_tx.send_modify(|l| {
            let mut next = (**l).clone();
            next.engagement = Some(scope);
            next.working = None;
            *l = Arc::new(next);
        });
        tracing::info!(id = engagement.id, name = %engagement.name, %actor, "engagement opened");
        self.publish(
            actor,
            EventKind::EngagementOpened {
                id: engagement.id,
                name: engagement.name.clone(),
            },
        );
        Ok(EngagementInfo::from(&engagement))
    }

    pub fn set_working_scope(&self, actor: &Origin, scope: Option<Scope>) -> Result<(), Error> {
        if self.scope_tx.borrow().engagement.is_none() {
            return Err(Error::invalid(
                "open an engagement before setting a working scope",
            ));
        }
        self.store().set_working_scope(actor, scope.as_ref())?;
        self.scope_tx.send_modify(|l| {
            let mut next = (**l).clone();
            next.working = scope;
            *l = Arc::new(next);
        });
        self.publish(actor, EventKind::WorkingScopeChanged);
        Ok(())
    }

    /// Store a captured flow and publish it on the event bus.
    ///
    /// Phase 1 contract: producers (the proxy first) call this for every
    /// completed or failed exchange. The store implementation lands with the
    /// flows work; until then this refuses.
    pub fn record_flow(
        &self,
        flow: oxytalon_model::NewFlow,
    ) -> Result<oxytalon_model::FlowId, Error> {
        let _ = flow;
        Err(Error::internal("flow storage is not implemented yet"))
    }

    /// Resolve and check a target without connecting.
    pub async fn check(
        &self,
        host: &str,
        port: u16,
        path: Option<&str>,
    ) -> Result<Resolution, Error> {
        self.connector.check(host, port, path).await
    }

    pub fn audit(&self, limit: u32) -> Result<Vec<AuditEntry>, Error> {
        self.store().audit_entries(limit)
    }

    pub fn verify_audit(&self) -> Result<usize, Error> {
        self.store().verify_audit()
    }

    pub fn shutting_down(&self, actor: &Origin) {
        let _ = self.stop_proxy(actor);
        let _ = self
            .store()
            .append_audit(actor, "engine.stop", &serde_json::json!({}), "ok");
        self.publish(actor, EventKind::ShuttingDown);
    }
}

async fn watch_system_scope(engine: Weak<Engine>, path: PathBuf) {
    let mut tick = tokio::time::interval(SYSTEM_SCOPE_POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let p = path.clone();
        let next = match tokio::task::spawn_blocking(move || load_system_scope(&p)).await {
            Ok(s) => s,
            Err(e) => SystemScope::Unreadable(e.to_string()),
        };
        match engine.upgrade() {
            Some(engine) => engine.update_system_scope(next),
            None => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn engagement_changes_live_scope_and_publishes() {
        let dir = tempfile::tempdir().unwrap();
        drop(Store::create(dir.path()).unwrap());
        let resolver = Resolver::Static(
            [(
                "www.acme.test".to_string(),
                vec!["93.184.216.34".parse().unwrap()],
            )]
            .into(),
        );
        let engine = Engine::open(
            dir.path(),
            SystemScopeSource::Fixed(SystemScope::Absent),
            resolver,
            "test",
        )
        .unwrap();
        let mut events = engine.subscribe();
        let me = Origin::User("t".into());

        assert!(
            !engine
                .check("www.acme.test", 443, None)
                .await
                .unwrap()
                .any_allowed()
        );
        assert!(engine.set_working_scope(&me, None).is_err());
        let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
        engine.new_engagement(&me, "acme", scope).unwrap();
        assert!(
            engine
                .check("www.acme.test", 443, None)
                .await
                .unwrap()
                .any_allowed()
        );
        assert!(matches!(
            events.recv().await.unwrap().kind,
            EventKind::EngagementOpened { id: 1, .. }
        ));

        let narrow: Scope =
            serde_json::from_str(r#"{"allow":[{"host":"api.acme.test"}]}"#).unwrap();
        engine.set_working_scope(&me, Some(narrow)).unwrap();
        assert!(
            !engine
                .check("www.acme.test", 443, None)
                .await
                .unwrap()
                .any_allowed()
        );
        assert!(matches!(
            events.recv().await.unwrap().kind,
            EventKind::WorkingScopeChanged
        ));
        assert_eq!(engine.verify_audit().unwrap(), 4);
    }

    #[tokio::test]
    async fn one_engine_per_project() {
        let dir = tempfile::tempdir().unwrap();
        drop(Store::create(dir.path()).unwrap());
        let open = || {
            Engine::open(
                dir.path(),
                SystemScopeSource::Fixed(SystemScope::Absent),
                Resolver::System,
                "test",
            )
        };
        let first = open().unwrap();
        assert_eq!(open().err().unwrap().code, ErrorCode::Conflict);
        drop(first);
        open().unwrap();
    }

    #[tokio::test]
    async fn system_scope_file_is_watched() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        drop(Store::create(&project).unwrap());
        let file = dir.path().join("scope.json");
        let engine = Engine::open(
            &project,
            SystemScopeSource::File(file.clone()),
            Resolver::System,
            "test",
        )
        .unwrap();
        let mut events = engine.subscribe();
        assert_eq!(engine.status().unwrap().scope.system, SystemScope::Absent);
        std::fs::write(&file, "{broken").unwrap();
        let event = tokio::time::timeout(SYSTEM_SCOPE_POLL * 3, events.recv())
            .await
            .expect("change noticed")
            .unwrap();
        assert!(
            matches!(event.kind, EventKind::SystemScopeChanged { ref state } if state == "unreadable")
        );
        assert!(matches!(
            engine.status().unwrap().scope.system,
            SystemScope::Unreadable(_)
        ));
    }

    #[test]
    fn system_scope_file_states() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("scope.json");
        assert_eq!(load_system_scope(&p), SystemScope::Absent);
        std::fs::write(&p, "{not json").unwrap();
        assert!(matches!(load_system_scope(&p), SystemScope::Unreadable(_)));
        std::fs::write(&p, r#"{"allow":[{"host":"*.lab.test"}]}"#).unwrap();
        assert!(matches!(load_system_scope(&p), SystemScope::Present(_)));
    }
}
