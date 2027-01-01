//! A project is a directory. `project.db` holds metadata, scope, settings,
//! the audit log and captured flows (metadata and heads); bodies go in the
//! content-addressed `blobs/` store. Copying the directory moves the engagement.
//!
//! The engagement scope and the audit log are append-only, enforced by SQLite
//! triggers, not just by this API.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use oxytalon_model::{Error, ErrorCode, Origin, Scope};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub mod access;
pub mod apis;
pub mod attachments;
pub mod backup;
pub mod blob;
pub mod components;
pub mod dom;
pub mod extensions;
mod finding_base;
pub mod findings;
mod flow_sort;
mod flows;
pub mod highlight;
mod imports;
pub mod jobs;
pub mod jsminer;
pub mod leads;
mod logger;
mod manual;
mod marks;
pub mod miner;
pub mod moving;
pub mod note_pictures;
pub mod notes;
mod oast;
mod organizer;
mod people;
pub mod query;
pub mod registries;
mod replay;
pub mod rules;
pub mod search;
mod secrets;
mod sends;
pub mod server_log;
mod sessions;
mod settings;
pub mod sitemap;
mod sources;
pub mod suppress;
pub mod vault;
pub mod versions;
mod workflows;
pub mod ws;

pub use access::{Access, Cipher};
pub use apis::{
    API_HITS_MAX, ApiFlowHit, ApiHitGroup, ApiOperationRow, ApiSummary, ApiUnmatched, NewApi,
    NewApiHit, NewApiOperation,
};
pub use attachments::{Attachment, NewAttachment};
pub use blob::BlobStore;
pub use components::{
    COMPONENT_PAGE, Component, ComponentAdvisory, ComponentNeed, ComponentQuery, HostFact,
    NewComponent, RecordedComponent,
};
pub use finding_base::FindingBase;
pub use findings::{
    Finding, FindingCounts, FindingDetail, FindingDiff, FindingFilter, FindingFlow, LastRetest,
    NewVerification, Occurrence, Recorded, SOURCE_ACCESS, SOURCE_ACTIVE, SOURCE_API, SOURCE_AUTH,
    SOURCE_DOM, SOURCE_EVERYWHERE, SOURCE_EXTENSION, SOURCE_HIGHLIGHT, SOURCE_JSMINER,
    SOURCE_MANUAL, SOURCE_MINER, SOURCE_PASSIVE, SOURCE_SEQUENCER, SOURCE_SMUGGLE, SOURCE_TEMPLATE,
    SOURCE_UPLOAD, SOURCE_VULN, SOURCE_WORKFLOW, VERIFICATIONS_SHOWN, Verification, VerifyOutcome,
    VerifyTrigger, initial_tier,
};
pub use flow_sort::{FLOW_SORT_COLUMNS, FlowSort};
pub use flows::{
    FTS_BODY_MAX, FlowReader, FlowRecord, FlowSummary, Page, ReindexProgress, SUMMARY_TEXT_MAX,
    StoredMessage, content_type, path_of, search_body,
};
pub use highlight::{
    EXTRACTS_MAX, EXTRACTS_PAGE, ExtractQuery, ExtractValue, NewExtract, extracts_column,
    extracts_ids,
};
pub use imports::{ImportDetail, ImportSkipped, ImportSummary, ImportedOperation, NewImport};
pub use jobs::{
    JOB_STATES, JobProgress, JobRecord, JobResult, JobsDeleted, RETRY_OUTCOMES, ResultPage,
    ResultQuery, ResultSort, job_state_live,
};
pub use jsminer::{
    JS_ITEMS_MAX, JS_MAP_STATES, JS_PAGE, JsAnswer, JsAsset, JsAssetQuery, JsChunkIds, JsItem,
    JsItemQuery, NewJsAsset, NewJsItem,
};
pub use logger::{
    FLOW_COMPONENTS, FlowSource, FlowTrace, LOG_KINDS, LogEntry, MAX_LOG_PAGE, TimelineFilter,
    TimelinePage, TraceFinding, TraceJob, TraceOast, TraceRef, TraceStep, job_component,
    request_result,
};
pub use manual::{ManualEdit, ManualFinding};
pub use marks::{
    COMMENT_MAX, FlowMark, MARK_MAX, MAX_HEADER_COLUMNS, check_header_names, flow_highlight,
};
pub use miner::{
    MINER_INPUTS_MAX, MINER_QUEUE_MAX, MINER_WORDS_MAX, MinerEndpoint, MinerInput, MinerInputQuery,
    MinerWord, MinerWordQuery, NewMinerInput,
};
pub use oast::{
    MAX_OAST_LIST, NewOastInteraction, NewOastPayload, OAST_SOURCE_ACTIVE, OAST_SOURCE_EVERYWHERE,
    OAST_SOURCE_MANUAL, OastInteraction, OastInteractionFilter, OastPayload, OastPayloadFilter,
    StoredOast,
};
pub use organizer::{
    MAX_ORGANIZER_LIST, NewOrganizerItem, ORGANIZER_HIGHLIGHTS, ORGANIZER_LINK_KINDS,
    ORGANIZER_STATUSES, OrganizerChange, OrganizerCollection, OrganizerFilter, OrganizerItem,
    OrganizerItemDetail, OrganizerLink, OrganizerNote, OrganizerSaved, endpoint_url,
    organizer_highlight, organizer_link, organizer_status, organizer_tag,
};
pub use people::person_of;
pub use query::{Query, QueryError};
pub use replay::{
    ClosedSession, ReplaySend, ReplaySession, ReplayUpdate, SESSION_NAME_MAX, SessionRef,
    SessionTarget, validate_session_name,
};
pub use rules::{
    MatchKind, MatchReplaceRule, RULE_TRANSFORM_STEPS_MAX, RuleDirection, RulePart, RuleSpec,
    RuleTransform, WsMatchReplaceRule, WsRuleDirection, WsRuleSpec, added_header_name,
};
pub use search::{
    AlertSelection, SavedSearch, SearchAlert, SearchDoc, SearchFlow, SearchGroup,
    SearchHistoryEntry, SearchMarks, Span,
};
pub use sends::{MAX_SEND_FLOWS, NOT_SENDS, RUN_GAP_MS, SendFilter, SendPage, SendRun};
pub use sessions::{PROFILE_DEFINITION, PROFILE_STATE, SessionFlowLink, StoredProfile};
pub use sitemap::{SiteMapPage, SiteMapQuery, SiteNode, StatusCounts};
pub use suppress::{
    STORM_PATHS, SUPPRESS_RULES_MAX, SUPPRESS_SETTING, SuppressAction, SuppressApplied,
    SuppressRule, SuppressTest,
};
pub use versions::Change;
pub use workflows::StoredWorkflow;

pub const DB_FILE: &str = "project.db";

/// Schema migrations, applied in order. `PRAGMA user_version` records how many ran.
///
/// Someone who tried a newer OxyTalon must be able to go back, so a migration
/// only adds, and one that cannot raises [`OLDEST_READER`].
const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE engagements (
    id          INTEGER PRIMARY KEY,
    created_ms  INTEGER NOT NULL,
    name        TEXT NOT NULL,
    scope_json  TEXT NOT NULL,
    created_by  TEXT NOT NULL
);
CREATE TRIGGER engagements_no_update BEFORE UPDATE ON engagements
BEGIN SELECT RAISE(ABORT, 'engagement records are write-once; open a new engagement'); END;
CREATE TRIGGER engagements_no_delete BEFORE DELETE ON engagements
BEGIN SELECT RAISE(ABORT, 'engagement records are write-once'); END;

CREATE TABLE working_scope (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    scope_json  TEXT
);
INSERT INTO working_scope (id, scope_json) VALUES (1, NULL);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    args_json   TEXT NOT NULL,
    result      TEXT NOT NULL,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
"#,
    flows::MIGRATION,
    flows::MIGRATION_HOOKS,
    replay::MIGRATION,
    flows::MIGRATION_DECODED,
    findings::MIGRATION,
    jobs::MIGRATION,
    sitemap::MIGRATION,
    sessions::MIGRATION,
    findings::TAXONOMY_MIGRATION,
    findings::SOURCE_MIGRATION,
    findings::PAYLOAD_MIGRATION,
    oast::MIGRATION,
    ws::MIGRATION,
    ws::MIGRATION_HOOK,
    ws::MIGRATION_RULES,
    imports::MIGRATION,
    oast::COLLABORATOR_MIGRATION,
    organizer::MIGRATION,
    logger::MIGRATION,
    marks::MIGRATION,
    replay::SETTINGS_MIGRATION,
    workflows::MIGRATION,
    extensions::MIGRATION,
    miner::MIGRATION,
    miner::INPUTS_MIGRATION,
    miner::QUEUE_MIGRATION,
    highlight::MIGRATION,
    jsminer::MIGRATION,
    apis::MIGRATION,
    apis::HITS_MIGRATION,
    sessions::SECRETS_MIGRATION,
    apis::MULTI_HITS_MIGRATION,
    flows::TRAILERS_MIGRATION,
    findings::TIER_MIGRATION,
    suppress::MIGRATION,
    jobs::OUTCOME_MIGRATION,
    dom::MIGRATION,
    attachments::MIGRATION,
    extensions::SIGNATURE_MIGRATION,
    registries::MIGRATION,
    search::MIGRATION,
    extensions::VERSIONS_MIGRATION,
    extensions::SETTINGS_MIGRATION,
    components::MIGRATION,
    components::CONDITIONS_MIGRATION,
    components::TESTS_MIGRATION,
    notes::MIGRATION,
    jsminer::CHUNKS_MIGRATION,
    sources::MIGRATION,
    leads::MIGRATION,
    note_pictures::MIGRATION,
    replay::CLOSED_MIGRATION,
    finding_base::MIGRATION,
    vault::MIGRATION,
    vault::REST_MIGRATION,
    people::MIGRATION,
    versions::MIGRATION,
    server_log::MIGRATION,
];

/// How many of [`MIGRATIONS`] a build has to know to work on a project that has
/// them all. Every project carries this number, and an older build that knows
/// at least as many opens it.
///
/// It stays as it is when the migrations after it only add things an older
/// build can leave alone: tables, indexes, columns that may be left out
/// (`newer_migrations_only_add` checks that much). Set it to
/// `MIGRATIONS.len()` when an older build would misread or spoil the project:
/// a changed or dropped column, a new trigger or unique index on an older
/// table, another meaning of a stored value, a new field in stored JSON whose
/// reader refuses unknown fields, or a rule (scope, audit, secrets) that an
/// older build would not hold to.
const OLDEST_READER: usize = 58;

/// The settings row that carries [`OLDEST_READER`].
const OLDEST_READER_KEY: &str = "schema.oldest_reader";

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize)]
pub struct Engagement {
    pub id: i64,
    pub created_ms: i64,
    pub name: String,
    pub created_by: String,
    pub scope: Scope,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts_ms: i64,
    pub actor: String,
    pub action: String,
    pub args: serde_json::Value,
    pub result: String,
    pub hash: String,
}

pub struct Store {
    dir: PathBuf,
    conn: Connection,
    /// Caps decoding of stored bodies for search.
    decode_limits: oxytalon_http::DecodeLimits,
    /// The suppression rules as last read (the stored text and compiled).
    suppress_cache: Option<(String, std::sync::Arc<suppress::CompiledSuppress>)>,
    /// The write-ahead log still has to be cut (`secrets.rs`).
    log_due: std::cell::Cell<bool>,
    /// Encrypts and decrypts the stored secrets (`vault.rs`).
    vault: Option<std::sync::Arc<dyn vault::Vault>>,
    /// Secrets an older version stored could not be encrypted yet.
    plain_left: std::cell::Cell<bool>,
    /// Told of every change of what people edit (`versions.rs`).
    on_change: Option<versions::OnChange>,
    /// What opens the project when it is encrypted (`access.rs`).
    access: Option<Access>,
}

pub(crate) fn db_err(e: rusqlite::Error) -> Error {
    Error::internal(format!("project store: {e}"))
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Store {
    /// Create a new project directory. Fails if it already holds a project.
    pub fn create(dir: &Path) -> Result<Self, Error> {
        access::check_new(dir)?;
        Self::create_db(dir, None)
    }

    /// Create a new project directory whose data is encrypted with what
    /// `access` has. `key` is the key behind it as its holder keeps it, and
    /// is all of the project that can be read without that holder.
    pub fn create_encrypted(
        dir: &Path,
        access: Access,
        key: &vault::KeyRow,
    ) -> Result<Self, Error> {
        access::check_new(dir)?;
        let cipher = access.cipher();
        let store = Self::create_db(dir, Some(access))?;
        // Last: a directory without this file is no project.
        access::write_stub(dir, cipher, std::slice::from_ref(key))?;
        Ok(store)
    }

    fn create_db(dir: &Path, access: Option<Access>) -> Result<Self, Error> {
        std::fs::create_dir_all(dir)
            .map_err(|e| Error::internal(format!("cannot create {}: {e}", dir.display())))?;
        let cipher = access.as_ref().map(|a| a.cipher().name());
        let store = Self::open_db(dir, access)?;
        let args = match cipher {
            Some(c) => serde_json::json!({ "encrypted": c }),
            None => serde_json::json!({}),
        };
        store.append_audit(&Origin::System, "project.create", &args, "ok")?;
        Ok(store)
    }

    /// Open an existing project directory.
    pub fn open(dir: &Path) -> Result<Self, Error> {
        if access::sealed(dir)?.is_some() {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{} is encrypted, and its key was not given", dir.display()),
            ));
        }
        Self::open_db(dir, None)
    }

    /// Open a project that [`access::sealed`] says is encrypted.
    pub fn open_encrypted(dir: &Path, access: Access) -> Result<Self, Error> {
        if access::sealed(dir)?.is_none() {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{} is not encrypted", dir.display()),
            ));
        }
        Self::open_db(dir, Some(access))
    }

    /// Another connection to the same project. It has no [`vault::Vault`].
    pub fn open_again(&self) -> Result<Self, Error> {
        Self::open_db(&self.dir, self.access.clone())
    }

    pub fn is_encrypted(&self) -> bool {
        self.access.is_some()
    }

    fn blobs(&self) -> blob::BlobStore {
        access::blobs(&self.dir, self.access.as_ref())
    }

    fn open_db(dir: &Path, access: Option<Access>) -> Result<Self, Error> {
        let conn = Connection::open(access::data_file(dir, access.as_ref())).map_err(db_err)?;
        access::start(&conn, access.as_ref())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;",
        )
        .and_then(|()| conn.busy_timeout(secrets::BUSY_WAIT))
        .map_err(db_err)?;
        let mut store = Self {
            dir: dir.to_path_buf(),
            conn,
            decode_limits: oxytalon_http::DecodeLimits::default(),
            suppress_cache: None,
            log_due: std::cell::Cell::new(false),
            vault: None,
            plain_left: std::cell::Cell::new(false),
            on_change: None,
            access,
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<(), Error> {
        self.migrate_with(MIGRATIONS, OLDEST_READER)
    }

    fn migrate_with(&mut self, migrations: &[&str], oldest_reader: usize) -> Result<(), Error> {
        let mut version: usize = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .map_err(db_err)? as usize;
        if version > migrations.len() {
            return self.check_newer(version, migrations.len());
        }
        if version == migrations.len() {
            return Ok(());
        }
        // One transaction for all of them: each commit waits for the disk
        // (seconds in all for a new project on a slow one), and an upgrade
        // that fails leaves the project as the older build knew it.
        let tx = self.conn.transaction().map_err(db_err)?;
        // Version 0.2.0 had `imports` as its 16th migration; the WebSocket
        // rules were put before it afterwards.
        if version == 16 && tx.table_exists(None, "imports").map_err(db_err)? {
            tx.execute_batch(ws::MIGRATION_RULES).map_err(db_err)?;
            version = 17;
        }
        for sql in &migrations[version..] {
            tx.execute_batch(sql).map_err(db_err)?;
        }
        tx.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![OLDEST_READER_KEY, oldest_reader.to_string()],
        )
        .map_err(db_err)?;
        tx.pragma_update(None, "user_version", migrations.len() as i64)
            .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    /// Whether this build, which knows `known` migrations, may work on a
    /// project that a newer one brought to `version`. Its schema is left as
    /// it is.
    fn check_newer(&self, version: usize, known: usize) -> Result<(), Error> {
        let needs = self
            .setting(OLDEST_READER_KEY)
            .ok()
            .flatten()
            .and_then(|v| v.as_u64());
        if needs.is_some_and(|n| n <= known as u64) {
            tracing::info!(
                "{} was last used by a newer OxyTalon (schema {version}, this one knows {known}); what the newer one added is kept and not shown",
                self.dir.display()
            );
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::Conflict,
            format!(
                "{} was last used by a newer OxyTalon, and this version cannot work with it (schema {version}, this one knows {known}): use the newer OxyTalon, or a copy of the project from before the upgrade",
                self.dir.display()
            ),
        ))
    }

    /// Limits for decoding bodies when flows are stored or reindexed.
    pub fn set_decode_limits(&mut self, limits: oxytalon_http::DecodeLimits) {
        self.decode_limits = limits;
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn current_engagement(&self) -> Result<Option<Engagement>, Error> {
        self.conn
            .query_row(
                "SELECT id, created_ms, name, created_by, scope_json FROM engagements ORDER BY id DESC LIMIT 1",
                [],
                |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get::<_, String>(4)?))
                },
            )
            .optional()
            .map_err(db_err)?
            .map(|(id, created_ms, name, created_by, json)| {
                let scope = serde_json::from_str(&json)
                    .map_err(|e| Error::internal(format!("stored engagement scope is corrupt: {e}")))?;
                Ok(Engagement { id, created_ms, name, created_by, scope })
            })
            .transpose()
    }

    /// Open a new engagement with a locked scope. Earlier engagements stay on
    /// record; the newest one is in force. The working scope is reset.
    pub fn new_engagement(
        &mut self,
        actor: &Origin,
        name: &str,
        scope: &Scope,
    ) -> Result<Engagement, Error> {
        scope.validate()?;
        let json = serde_json::to_string(scope).map_err(|e| Error::internal(e.to_string()))?;
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO engagements (created_ms, name, scope_json, created_by) VALUES (?1, ?2, ?3, ?4)",
            params![now, name, json, actor.to_string()],
        )
        .map_err(db_err)?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "UPDATE working_scope SET scope_json = NULL WHERE id = 1",
            [],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "engagement.new",
            &serde_json::json!({ "id": id, "name": name, "scope": scope }),
            "ok",
        )?;
        let change = versions::changed(&tx, actor, versions::WORKING_SCOPE)?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(Engagement {
            id,
            created_ms: now,
            name: name.into(),
            created_by: actor.to_string(),
            scope: scope.clone(),
        })
    }

    pub fn working_scope(&self) -> Result<Option<Scope>, Error> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT scope_json FROM working_scope WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        json.map(|j| {
            serde_json::from_str(&j)
                .map_err(|e| Error::internal(format!("stored working scope is corrupt: {e}")))
        })
        .transpose()
    }

    /// Set or clear (`None`) the working scope. It can only narrow the engagement scope.
    pub fn set_working_scope(
        &mut self,
        actor: &Origin,
        scope: Option<&Scope>,
    ) -> Result<(), Error> {
        if let Some(s) = scope {
            s.validate()?;
        }
        let json = scope
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| Error::internal(e.to_string()))?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "UPDATE working_scope SET scope_json = ?1 WHERE id = 1",
            params![json],
        )
        .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "scope.working.set",
            &serde_json::json!({ "scope": scope }),
            "ok",
        )?;
        let change = versions::changed(&tx, actor, versions::WORKING_SCOPE)?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(())
    }

    pub fn append_audit(
        &self,
        actor: &Origin,
        action: &str,
        args: &serde_json::Value,
        result: &str,
    ) -> Result<(), Error> {
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        append_audit_tx(&tx, actor, action, args, result)?;
        tx.commit().map_err(db_err)
    }

    /// The newest `limit` entries, oldest first.
    pub fn audit_entries(&self, limit: u32) -> Result<Vec<AuditEntry>, Error> {
        self.audit_where("1", [limit])
    }

    /// Every entry of the actions named, oldest first.
    pub fn audit_of(&self, actions: &[&str]) -> Result<Vec<AuditEntry>, Error> {
        let any = vec!["?"; actions.len()].join(", ");
        self.audit_where(
            &format!("action IN ({any})"),
            rusqlite::params_from_iter(
                actions
                    .iter()
                    .map(|a| rusqlite::types::Value::from((*a).to_string()))
                    .chain([i64::MAX.into()]),
            ),
        )
    }

    /// The last parameter is how many.
    fn audit_where(
        &self,
        condition: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<AuditEntry>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT id, ts_ms, actor, action, args_json, result, hash FROM
                 (SELECT * FROM audit_log WHERE {condition} ORDER BY id DESC LIMIT ?) ORDER BY id"
            ))
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params, |r| {
                let args: String = r.get(4)?;
                Ok(AuditEntry {
                    id: r.get(0)?,
                    ts_ms: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    args: serde_json::from_str(&args).unwrap_or(serde_json::Value::String(args)),
                    result: r.get(5)?,
                    hash: r.get(6)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// Recompute the hash chain. Returns the number of entries checked, or the
    /// id of the first entry that does not match.
    pub fn verify_audit(&self) -> Result<usize, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, ts_ms, actor, action, args_json, result, prev_hash, hash FROM audit_log ORDER BY id")
            .map_err(db_err)?;
        let mut rows = stmt.query([]).map_err(db_err)?;
        let mut prev = GENESIS.to_string();
        let mut n = 0;
        while let Some(r) = rows.next().map_err(db_err)? {
            let id: i64 = r.get(0).map_err(db_err)?;
            let row_prev: String = r.get(6).map_err(db_err)?;
            let hash: String = r.get(7).map_err(db_err)?;
            let expected = chain_hash(
                &prev,
                id,
                r.get(1).map_err(db_err)?,
                &r.get::<_, String>(2).map_err(db_err)?,
                &r.get::<_, String>(3).map_err(db_err)?,
                &r.get::<_, String>(4).map_err(db_err)?,
                &r.get::<_, String>(5).map_err(db_err)?,
            );
            if row_prev != prev || hash != expected {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!("audit log chain breaks at entry {id}"),
                ));
            }
            prev = hash;
            n += 1;
        }
        Ok(n)
    }
}

fn chain_hash(
    prev: &str,
    id: i64,
    ts_ms: i64,
    actor: &str,
    action: &str,
    args: &str,
    result: &str,
) -> String {
    let body = serde_json::json!([id, ts_ms, actor, action, args, result]).to_string();
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(b"\n");
    h.update(body.as_bytes());
    hex::encode(h.finalize())
}

fn append_audit_tx(
    tx: &rusqlite::Transaction<'_>,
    actor: &Origin,
    action: &str,
    args: &serde_json::Value,
    result: &str,
) -> Result<(), Error> {
    let (last_id, prev): (i64, String) = tx
        .query_row(
            "SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db_err)?
        .unwrap_or((0, GENESIS.to_string()));
    let id = last_id + 1;
    let ts = now_ms();
    let actor = actor.to_string();
    let args = args.to_string();
    let hash = chain_hash(&prev, id, ts, &actor, action, &args, result);
    tx.execute(
        "INSERT INTO audit_log (id, ts_ms, actor, action, args_json, result, prev_hash, hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![id, ts, actor, action, args, result, prev, hash],
    )
    .map_err(db_err)?;
    Ok(())
}

#[cfg(test)]
mod compat;

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(json: &str) -> Scope {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn engagement_is_write_once_and_audited() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        assert!(s.current_engagement().unwrap().is_none());
        let me = Origin::User("tester".into());
        s.new_engagement(&me, "acme", &scope(r#"{"allow":[{"host":"*.acme.test"}]}"#))
            .unwrap();
        s.set_working_scope(&me, Some(&scope(r#"{"allow":[{"host":"api.acme.test"}]}"#)))
            .unwrap();
        // The database itself refuses edits to the engagement and the log.
        assert!(
            s.conn
                .execute("UPDATE engagements SET scope_json = '{}'", [])
                .is_err()
        );
        assert!(s.conn.execute("DELETE FROM audit_log", []).is_err());
        // A new engagement resets the working scope.
        let e = s
            .new_engagement(
                &me,
                "acme-2",
                &scope(r#"{"allow":[{"host":"*.acme.test"}]}"#),
            )
            .unwrap();
        assert_eq!(e.id, 2);
        assert!(s.working_scope().unwrap().is_none());
        drop(s);
        let s = Store::open(dir.path()).unwrap();
        assert_eq!(s.current_engagement().unwrap().unwrap().name, "acme-2");
        assert_eq!(s.verify_audit().unwrap(), 4);
        let actions: Vec<String> = s
            .audit_entries(10)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert_eq!(
            actions,
            [
                "project.create",
                "engagement.new",
                "scope.working.set",
                "engagement.new"
            ]
        );
    }

    #[test]
    fn tampering_breaks_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(dir.path()).unwrap();
        s.append_audit(&Origin::System, "a", &serde_json::json!({}), "ok")
            .unwrap();
        s.append_audit(&Origin::System, "b", &serde_json::json!({}), "ok")
            .unwrap();
        s.conn
            .execute_batch(
                "DROP TRIGGER audit_no_update; UPDATE audit_log SET actor = 'x' WHERE id = 2;",
            )
            .unwrap();
        assert!(s.verify_audit().is_err());
    }

    #[test]
    fn create_refuses_existing_and_open_refuses_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            Store::open(dir.path()).err().unwrap().code,
            ErrorCode::NotFound
        );
        drop(Store::create(dir.path()).unwrap());
        assert_eq!(
            Store::create(dir.path()).err().unwrap().code,
            ErrorCode::Conflict
        );
    }
}
