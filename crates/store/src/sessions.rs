//! Session profiles (migration 9): a named definition (rules, macros,
//! tracked hosts; JSON, audited on every change) and its live state (cookie
//! jar, variables, request counter; JSON, written by traffic and not
//! audited, like flows). The store does not interpret either: the engine
//! does (`oxytalon-session`). It only knows which parts of them may hold a
//! login ([`Half::parts`]): those are encrypted, apart from the rest.
//!
//! `session_flows` links the flows a profile's macros caused (and a first
//! attempt that was retried) to the main request they were sent for.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::vault::{self, SecretId};
use crate::{Store, append_audit_tx, db_err, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE session_profiles (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    config      TEXT NOT NULL,
    state       TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    updated_ms  INTEGER NOT NULL
);
CREATE TABLE session_flows (
    flow_id       INTEGER PRIMARY KEY REFERENCES flows (id),
    main_flow_id  INTEGER REFERENCES flows (id),
    profile_id    INTEGER NOT NULL,
    profile       TEXT NOT NULL,
    macro         TEXT,
    step          INTEGER,
    role          TEXT NOT NULL
);
CREATE INDEX session_flows_main ON session_flows (main_flow_id);
"#;

/// Migration 31: a profile credential's secrets (client secrets, passwords,
/// static tokens, API keys) and the tokens a token endpoint issued (names
/// starting with `@`). Values are never audited and never returned by the
/// API; only people set them.
pub(crate) const SECRETS_MIGRATION: &str = r#"
CREATE TABLE profile_secrets (
    profile_id  INTEGER NOT NULL REFERENCES session_profiles (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    value       TEXT NOT NULL,
    updated_ms  INTEGER NOT NULL,
    PRIMARY KEY (profile_id, name)
);
"#;

/// The name of a profile's encrypted rules, macros and check.
pub const PROFILE_DEFINITION: &str = "@definition";
/// The name of a profile's encrypted cookies and variables.
pub const PROFILE_STATE: &str = "@state";

/// One of a profile's two JSON columns.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Half {
    Definition,
    State,
}

impl Half {
    pub(crate) const BOTH: [Half; 2] = [Half::Definition, Half::State];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Half::Definition => PROFILE_DEFINITION,
            Half::State => PROFILE_STATE,
        }
    }

    pub(crate) fn column(self) -> &'static str {
        match self {
            Half::Definition => "config",
            Half::State => "state",
        }
    }

    /// The keys whose values are encrypted: a macro's requests log in, and
    /// cookies and variables are the login.
    fn parts(self) -> &'static [&'static str] {
        match self {
            Half::Definition => &["rules", "macros", "check"],
            Half::State => &["jar", "vars"],
        }
    }

    /// The encrypted parts of `v` as JSON, when there is anything in them.
    pub(crate) fn secret(self, v: &Value) -> Option<String> {
        let parts: Map<String, Value> = self
            .parts()
            .iter()
            .filter_map(|k| Some(((*k).to_owned(), v.get(*k)?.clone())))
            .collect();
        (!parts.values().all(is_empty)).then(|| Value::Object(parts).to_string())
    }

    /// `v` without the encrypted parts.
    pub(crate) fn rest(self, mut v: Value) -> Value {
        if let Some(o) = v.as_object_mut() {
            o.retain(|k, _| !self.parts().contains(&k.as_str()));
        }
        v
    }
}

/// Whether there is no value in it at any depth.
fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a.iter().all(is_empty),
        Value::Object(o) => o.values().all(is_empty),
        _ => false,
    }
}

/// A stored profile; `config` and `state` are the engine's JSON.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoredProfile {
    pub id: i64,
    pub name: String,
    pub config: Value,
    pub state: Value,
    /// Why the encrypted parts of `config` or `state` cannot be read. They
    /// are missing then: **the profile must not be used, and what is stored
    /// must not be replaced**.
    pub locked: Option<String>,
    pub created_ms: i64,
    pub updated_ms: i64,
}

/// A flow a profile caused for a main request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionFlowLink {
    pub flow_id: i64,
    /// The request it was sent for; `None` for a macro run by hand.
    pub main_flow_id: Option<i64>,
    pub profile_id: i64,
    pub profile: String,
    pub macro_name: Option<String>,
    /// 1-based step of the macro.
    pub step: Option<u32>,
    /// `macro`, `token` (a credential's token request; `macro_name` then
    /// names the grant), `check` (the profile's session check) or
    /// `attempt` (a main request that was retried).
    pub role: String,
}

fn profile(r: &Row<'_>) -> rusqlite::Result<StoredProfile> {
    let json = |i: usize| -> rusqlite::Result<Value> {
        let t: String = r.get(i)?;
        serde_json::from_str(&t).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, Box::new(e))
        })
    };
    Ok(StoredProfile {
        id: r.get(0)?,
        name: r.get(1)?,
        config: json(2)?,
        state: json(3)?,
        locked: None,
        created_ms: r.get(4)?,
        updated_ms: r.get(5)?,
    })
}

const COLS: &str = "id, name, config, state, created_ms, updated_ms";

/// A profile by id (all digits) or name.
fn lookup(r: &str) -> (&'static str, rusqlite::types::Value) {
    let r = r.trim();
    match r.parse::<i64>() {
        Ok(id) if r.bytes().all(|b| b.is_ascii_digit()) => {
            ("id = ?1", rusqlite::types::Value::Integer(id))
        }
        _ => ("name = ?1", rusqlite::types::Value::Text(r.to_string())),
    }
}

fn not_found(r: &str) -> Error {
    Error::new(ErrorCode::NotFound, format!("no session profile {r}"))
}

impl Store {
    pub fn create_session_profile(
        &mut self,
        actor: &Origin,
        name: &str,
        config: &Value,
        state: &Value,
    ) -> Result<StoredProfile, Error> {
        let now = now_ms();
        self.key_for(&[(Half::Definition, config), (Half::State, state)])?;
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        tx.execute(
            "INSERT INTO session_profiles (name, config, state, created_ms, updated_ms)
             VALUES (?1, '{}', '{}', ?2, ?2)",
            params![name, now],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                Error::new(
                    ErrorCode::Conflict,
                    format!("a session profile named {name:?} already exists"),
                )
            }
            e => db_err(e),
        })?;
        let id = tx.last_insert_rowid();
        self.put_half(&tx, id, Half::Definition, config)?;
        self.put_half(&tx, id, Half::State, state)?;
        append_audit_tx(
            &tx,
            actor,
            "session.create",
            &serde_json::json!({ "id": id, "name": name }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.session_profile(&id.to_string())
    }

    /// All profiles, oldest first.
    pub fn session_profiles(&self) -> Result<Vec<StoredProfile>, Error> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {COLS} FROM session_profiles ORDER BY id"))
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], profile)
            .map_err(db_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_err)?;
        rows.into_iter().map(|p| self.whole(p)).collect()
    }

    /// Put the encrypted parts back.
    fn whole(&self, mut p: StoredProfile) -> Result<StoredProfile, Error> {
        let owner = p.id.to_string();
        for half in Half::BOTH {
            let json = match half {
                Half::Definition => &mut p.config,
                Half::State => &mut p.state,
            };
            let plain = half.secret(json).is_some();
            let id = SecretId::new(vault::SESSION_PROFILE, &owner, half.name());
            let read = match self.peek_sealed(&id) {
                // Not encrypted yet, so not to be used either.
                Ok(None) if plain => Err(vault::not_encrypted()),
                other => other,
            };
            match read {
                Ok(None) => {}
                Ok(Some(text)) => {
                    let parts: Map<String, Value> = serde_json::from_str(&text)
                        .map_err(|e| Error::internal(format!("session profile {owner}: {e}")))?;
                    if let Some(o) = json.as_object_mut() {
                        o.extend(parts);
                    }
                }
                Err(e) if e.code == ErrorCode::Conflict => {
                    *json = half.rest(std::mem::take(json));
                    p.locked = Some(e.message);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(p)
    }

    /// To call before the transaction that stores these halves.
    fn key_for(&self, halves: &[(Half, &Value)]) -> Result<(), Error> {
        if halves.iter().any(|(h, v)| h.secret(v).is_some()) {
            self.make_key()?;
        }
        Ok(())
    }

    /// Store one half of a profile, with what may be secret in it encrypted.
    fn put_half(&self, tx: &Connection, id: i64, half: Half, json: &Value) -> Result<(), Error> {
        let owner = id.to_string();
        let secret = SecretId::new(vault::SESSION_PROFILE, &owner, half.name());
        let kept = match half.secret(json) {
            Some(text) => {
                vault::put(tx, &secret, &self.seal(&secret, &text)?, now_ms())?;
                half.rest(json.clone())
            }
            None => {
                vault::delete(tx, &secret)?;
                json.clone()
            }
        };
        tx.execute(
            &format!(
                "UPDATE session_profiles SET {} = ?2 WHERE id = ?1",
                half.column()
            ),
            params![id, kept.to_string()],
        )
        .map(|_| ())
        .map_err(db_err)
    }

    /// The profile, refused when a write would replace what cannot be read.
    fn writable(&self, id: i64) -> Result<StoredProfile, Error> {
        let p = self.session_profile(&id.to_string())?;
        match p.locked {
            Some(why) => Err(Error::new(ErrorCode::Conflict, why)),
            None => Ok(p),
        }
    }

    /// A profile by name or id.
    pub fn session_profile(&self, r: &str) -> Result<StoredProfile, Error> {
        let (cond, arg) = lookup(r);
        let p = self
            .conn
            .query_row(
                &format!("SELECT {COLS} FROM session_profiles WHERE {cond}"),
                [arg],
                profile,
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(r))?;
        self.whole(p)
    }

    /// Replace a profile's definition (and, with `state`, its state too:
    /// clearing the jar, setting a variable) and audit it as `action`.
    pub fn update_session_profile(
        &mut self,
        actor: &Origin,
        id: i64,
        config: &Value,
        state: Option<&Value>,
        action: &str,
        args: &Value,
    ) -> Result<StoredProfile, Error> {
        self.writable(id)?;
        self.key_for(&[(Half::Definition, config)])?;
        if let Some(s) = state {
            self.key_for(&[(Half::State, s)])?;
        }
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        self.put_half(&tx, id, Half::Definition, config)?;
        if let Some(s) = state {
            self.put_half(&tx, id, Half::State, s)?;
        }
        tx.execute(
            "UPDATE session_profiles SET updated_ms = ?2 WHERE id = ?1",
            params![id, now_ms()],
        )
        .map_err(db_err)?;
        append_audit_tx(&tx, actor, action, args, "ok")?;
        tx.commit().map_err(db_err)?;
        self.session_profile(&id.to_string())
    }

    /// Write a profile's live state (jar, variables). Not audited: traffic
    /// changes it, like flows. A deleted profile is ignored.
    pub fn save_session_state(&self, id: i64, state: &Value) -> Result<(), Error> {
        match self.writable(id) {
            Ok(_) => {}
            Err(e) if e.code == ErrorCode::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        self.key_for(&[(Half::State, state)])?;
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        self.put_half(&tx, id, Half::State, state)?;
        tx.commit().map_err(db_err)
    }

    /// Delete a profile. Flows and their links stay.
    pub fn delete_session_profile(
        &mut self,
        actor: &Origin,
        r: &str,
    ) -> Result<StoredProfile, Error> {
        let p = self.session_profile(r)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        vault::delete_owner(&tx, vault::SESSION_PROFILE, &p.id.to_string())?;
        tx.execute("DELETE FROM session_profiles WHERE id = ?1", [p.id])
            .map_err(db_err)?;
        append_audit_tx(
            &tx,
            actor,
            "session.delete",
            &serde_json::json!({ "id": p.id, "name": p.name }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.cut_log();
        Ok(p)
    }

    /// Set (`Some`) or remove a profile's secret, audited as
    /// `session.secret.set` with the name only (never the value). Returns
    /// whether the secret existed before.
    pub fn set_profile_secret(
        &mut self,
        actor: &Origin,
        profile_id: i64,
        profile: &str,
        name: &str,
        value: Option<&str>,
    ) -> Result<bool, Error> {
        let owner = profile_id.to_string();
        let id = SecretId::new(vault::SESSION_PROFILE, &owner, name);
        let sealed = value.map(|v| self.seal(&id, v)).transpose()?;
        let tx = self.conn.transaction().map_err(db_err)?;
        let existed = vault::delete(&tx, &id)?;
        if let Some(sealed) = &sealed {
            vault::put(&tx, &id, sealed, now_ms())?;
        }
        append_audit_tx(
            &tx,
            actor,
            "session.secret.set",
            &serde_json::json!({
                "profile": profile,
                "name": name,
                "set": value.is_some(),
                "replaced": existed,
            }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.cut_log();
        Ok(existed)
    }

    /// Keep or drop a token a token endpoint issued (`@` names). Not
    /// audited: traffic changes it, like the profile's state.
    pub fn store_profile_token(
        &self,
        profile_id: i64,
        name: &str,
        value: Option<&str>,
    ) -> Result<(), Error> {
        let owner = profile_id.to_string();
        let id = SecretId::new(vault::SESSION_PROFILE, &owner, name);
        match value {
            Some(v) => {
                let sealed = self.seal(&id, v)?;
                let tx = self.conn.unchecked_transaction().map_err(db_err)?;
                // The profile can be deleted while its token is fetched.
                let there: bool = tx
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM session_profiles WHERE id = ?1)",
                        [profile_id],
                        |r| r.get(0),
                    )
                    .map_err(db_err)?;
                if there {
                    vault::put(&tx, &id, &sealed, now_ms())?;
                }
                tx.commit().map_err(db_err)?;
            }
            None => {
                vault::delete(&self.conn, &id)?;
            }
        }
        self.cut_log();
        Ok(())
    }

    /// A profile's secret or stored token, to use it.
    pub fn profile_secret(&self, profile_id: i64, name: &str) -> Result<Option<String>, Error> {
        self.use_secret(&SecretId::new(
            vault::SESSION_PROFILE,
            &profile_id.to_string(),
            name,
        ))
    }

    /// Forget one encrypted part of a profile ([`PROFILE_DEFINITION`] or
    /// [`PROFILE_STATE`]), also when it cannot be read.
    pub fn forget_profile_part(&self, actor: &Origin, id: i64, name: &str) -> Result<(), Error> {
        let half = Half::BOTH
            .into_iter()
            .find(|h| h.name() == name)
            .ok_or_else(|| Error::invalid(format!("a session profile has no part {name:?}")))?;
        let p = self.session_profile(&id.to_string())?;
        let json = match half {
            Half::Definition => p.config,
            Half::State => p.state,
        };
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        // Without its encrypted parts nothing is left to encrypt.
        self.put_half(&tx, id, half, &half.rest(json))?;
        append_audit_tx(
            &tx,
            actor,
            "session.forget",
            &serde_json::json!({ "profile": p.name, "part": name }),
            "ok",
        )?;
        tx.commit().map_err(db_err)?;
        self.cut_log();
        Ok(())
    }

    /// The names of a profile's secrets and stored tokens, sorted: not the
    /// encrypted parts of its definition and state.
    pub fn profile_secret_names(&self, profile_id: i64) -> Result<Vec<String>, Error> {
        let owner = profile_id.to_string();
        Ok(self
            .secret_rows()?
            .into_iter()
            .filter(|r| r.kind == vault::SESSION_PROFILE && r.owner == owner)
            .map(|r| r.name)
            .filter(|n| Half::BOTH.iter().all(|h| h.name() != n))
            .collect())
    }

    /// Record flows a profile caused, linked to their main request.
    pub fn link_session_flows(&self, links: &[SessionFlowLink]) -> Result<(), Error> {
        if links.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction().map_err(db_err)?;
        for l in links {
            tx.execute(
                "INSERT OR REPLACE INTO session_flows
                    (flow_id, main_flow_id, profile_id, profile, macro, step, role)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    l.flow_id,
                    l.main_flow_id,
                    l.profile_id,
                    l.profile,
                    l.macro_name,
                    l.step,
                    l.role
                ],
            )
            .map_err(db_err)?;
            let step = l.step.map(|s| format!(" step {s}")).unwrap_or_default();
            let source = match l.role.as_str() {
                // A token request of the profile's credential.
                "token" => crate::FlowSource {
                    component: "session-token".into(),
                    job_id: None,
                    identity: Some(l.profile.clone()),
                    test: l.macro_name.clone(),
                    person: None,
                },
                // The profile's session check request.
                "check" => crate::FlowSource {
                    component: "session-check".into(),
                    job_id: None,
                    identity: Some(l.profile.clone()),
                    test: Some("session check".into()),
                    person: None,
                },
                "macro" => crate::FlowSource {
                    component: "macro".into(),
                    job_id: None,
                    identity: Some(l.profile.clone()),
                    test: l.macro_name.as_ref().map(|m| format!("{m}{step}")),
                    person: None,
                },
                // A retried first attempt: the main request's source comes
                // when it is tagged; the identity is known now.
                _ => crate::FlowSource {
                    identity: Some(l.profile.clone()),
                    ..Default::default()
                },
            };
            if source.component.is_empty() {
                tx.execute(
                    "UPDATE flows SET identity = COALESCE(identity, ?2) WHERE id = ?1",
                    params![l.flow_id, l.profile],
                )
                .map_err(db_err)?;
            } else {
                crate::logger::tag_flow(&tx, l.flow_id, &source)?;
            }
            if let Some(main) = l.main_flow_id {
                tx.execute(
                    "UPDATE flows SET identity = COALESCE(identity, ?2) WHERE id = ?1",
                    params![main, l.profile],
                )
                .map_err(db_err)?;
                // Sent for a job's request, it belongs to that job.
                tx.execute(
                    "UPDATE flows SET job_id = COALESCE(job_id,
                        (SELECT job_id FROM flows WHERE id = ?2)) WHERE id = ?1",
                    params![l.flow_id, main],
                )
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }

    /// Links of a flow: the flows sent for it (when it is a main request)
    /// and its own link (when a profile caused it), in flow order.
    pub fn session_flow_links(&self, flow_id: i64) -> Result<Vec<SessionFlowLink>, Error> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT flow_id, main_flow_id, profile_id, profile, macro, step, role
                 FROM session_flows WHERE main_flow_id = ?1 OR flow_id = ?1 ORDER BY flow_id",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([flow_id], |r| {
                Ok(SessionFlowLink {
                    flow_id: r.get(0)?,
                    main_flow_id: r.get(1)?,
                    profile_id: r.get(2)?,
                    profile: r.get(3)?,
                    macro_name: r.get(4)?,
                    step: r.get(5)?,
                    role: r.get(6)?,
                })
            })
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Scheme};

    fn flow(s: &mut Store) -> i64 {
        s.insert_flow(&NewFlow {
            origin: Origin::User("t".into()),
            scheme: Scheme::Http,
            host: "a.test".into(),
            port: 80,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: "/".into(),
            request: CapturedMessage {
                head: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                body: Vec::new(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: None,
            status: None,
            started_ms: 1,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        })
        .unwrap()
        .0
    }

    #[test]
    fn profiles_are_stored_audited_and_linked() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::vault::testing::store(dir.path());
        let me = Origin::User("t".into());
        let cfg = serde_json::json!({ "rules": [] });
        let p = s
            .create_session_profile(&me, "lab", &cfg, &serde_json::json!({}))
            .unwrap();
        assert_eq!(
            s.create_session_profile(&me, "lab", &cfg, &serde_json::json!({}))
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        assert_eq!(s.session_profile(&p.id.to_string()).unwrap().name, "lab");
        let cfg2 = serde_json::json!({ "rules": [1] });
        let p2 = s
            .update_session_profile(&me, p.id, &cfg2, None, "session.rule.add", &cfg2)
            .unwrap();
        assert_eq!(p2.config, cfg2);
        s.save_session_state(p.id, &serde_json::json!({ "requests": 3 }))
            .unwrap();
        assert_eq!(s.session_profile("lab").unwrap().state["requests"], 3);

        let (main, m1, m2) = (flow(&mut s), flow(&mut s), flow(&mut s));
        let link = |f, role: &str| SessionFlowLink {
            flow_id: f,
            main_flow_id: Some(main),
            profile_id: p.id,
            profile: "lab".into(),
            macro_name: Some("login".into()),
            step: Some(1),
            role: role.into(),
        };
        s.link_session_flows(&[link(m1, "macro"), link(m2, "attempt")])
            .unwrap();
        assert_eq!(s.session_flow_links(main).unwrap().len(), 2);
        assert_eq!(s.session_flow_links(m2).unwrap()[0].role, "attempt");

        // Secrets: audited by name only, never the value.
        assert!(
            !s.set_profile_secret(&me, p.id, "lab", "client_secret", Some("S3CRET-VALUE"))
                .unwrap()
        );
        assert!(
            s.set_profile_secret(&me, p.id, "lab", "client_secret", Some("S3CRET-2"))
                .unwrap()
        );
        s.store_profile_token(p.id, "@access_token", Some("AT-1"))
            .unwrap();
        s.store_profile_token(p.id, "@access_token", Some("AT-2"))
            .unwrap();
        s.store_profile_token(9999, "@access_token", Some("lost"))
            .unwrap();
        assert_eq!(
            s.profile_secret(p.id, "client_secret").unwrap().as_deref(),
            Some("S3CRET-2")
        );
        assert_eq!(
            s.profile_secret(p.id, "@access_token").unwrap().as_deref(),
            Some("AT-2")
        );
        assert_eq!(
            s.profile_secret_names(p.id).unwrap(),
            ["@access_token", "client_secret"]
        );
        assert!(s.profile_secret_names(9999).unwrap().is_empty());
        let audit = serde_json::to_string(&s.audit_entries(5).unwrap()).unwrap();
        assert!(
            audit.contains("session.secret.set") && !audit.contains("S3CRET"),
            "{audit}"
        );

        s.delete_session_profile(&me, "lab").unwrap();
        assert!(s.profile_secret_names(p.id).unwrap().is_empty());
        assert_eq!(
            s.session_profile("lab").unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(s.session_flow_links(main).unwrap().len(), 2);
        let actions: Vec<String> = s
            .audit_entries(10)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert!(actions.ends_with(&[
            "session.create".into(),
            "session.rule.add".into(),
            "session.secret.set".into(),
            "session.secret.set".into(),
            "session.delete".into()
        ]));
    }
}
