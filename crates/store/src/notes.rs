//! The notebook (migration 46): a project's own notes, as Markdown text in
//! folders. A note can refer to what the project holds (`[[flow:12]]`,
//! `[[replay:3]]`, `[[finding:7]]`, `[[note:4]]`, `[[picture:2]]`, each also with a label:
//! `[[flow:12|the login]]`); the references of every note are kept in a
//! table of their own, so a flow can name the notes that mention it.
//!
//! The same migration gives a Replay session a collection (a name; a
//! collection exists while a session is in it) and a note of its own.
//!
//! Every change is audited, with the length and hash of the text and never
//! the text itself.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Store, append_audit_tx, db_err, note_pictures, now_ms};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE notes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    folder      TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL,
    revision    INTEGER NOT NULL DEFAULT 1,
    created_ms  INTEGER NOT NULL,
    created_by  TEXT NOT NULL,
    updated_ms  INTEGER NOT NULL,
    updated_by  TEXT NOT NULL
);
CREATE TABLE note_refs (
    note_id  INTEGER NOT NULL REFERENCES notes (id) ON DELETE CASCADE,
    kind     TEXT NOT NULL,
    target   INTEGER NOT NULL,
    PRIMARY KEY (note_id, kind, target)
) WITHOUT ROWID;
CREATE INDEX note_refs_target ON note_refs (kind, target);
ALTER TABLE replay_sessions ADD COLUMN collection TEXT NOT NULL DEFAULT '';
ALTER TABLE replay_sessions ADD COLUMN note TEXT NOT NULL DEFAULT '';
"#;

/// Longest title, in bytes.
pub const NOTE_TITLE_MAX: usize = 200;
/// Longest folder, in bytes: names separated by `/`.
pub const NOTE_FOLDER_MAX: usize = 200;
/// Longest text of a note, in bytes.
pub const NOTE_BODY_MAX: usize = 256 * 1024;
/// Notes per project.
pub const NOTES_MAX: i64 = 10_000;

/// What a note can refer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    Flow,
    Replay,
    Finding,
    Note,
    /// See [`crate::note_pictures`].
    Picture,
}

impl RefKind {
    pub const ALL: [RefKind; 5] = [
        RefKind::Flow,
        RefKind::Replay,
        RefKind::Finding,
        RefKind::Note,
        RefKind::Picture,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            RefKind::Flow => "flow",
            RefKind::Replay => "replay",
            RefKind::Finding => "finding",
            RefKind::Note => "note",
            RefKind::Picture => "picture",
        }
    }

    fn table(self) -> &'static str {
        match self {
            RefKind::Flow => "flows",
            RefKind::Replay => "replay_sessions",
            RefKind::Finding => "findings",
            RefKind::Note => "notes",
            RefKind::Picture => "note_pictures",
        }
    }
}

/// A thing a note refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteRef {
    pub kind: RefKind,
    pub id: i64,
}

impl std::fmt::Display for NoteRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[[{}:{}]]", self.kind.as_str(), self.id)
    }
}

/// A piece of a note's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoteSpan<'a> {
    Text(&'a str),
    /// A reference with its label, when it has one.
    Ref(NoteRef, Option<&'a str>),
}

/// Text cut into plain text and references. What only looks like a
/// reference stays text.
pub fn note_spans(text: &str) -> Vec<NoteSpan<'_>> {
    let mut out = Vec::new();
    let (mut from, mut at) = (0, 0);
    while let Some(i) = text[at..].find("[[") {
        let open = at + i;
        let inner = open + 2;
        let Some(len) = text[inner..].find("]]") else {
            break;
        };
        match reference(&text[inner..inner + len]) {
            Some((r, label)) => {
                if from < open {
                    out.push(NoteSpan::Text(&text[from..open]));
                }
                out.push(NoteSpan::Ref(r, label));
                at = inner + len + 2;
                from = at;
            }
            None => at = inner,
        }
    }
    if from < text.len() {
        out.push(NoteSpan::Text(&text[from..]));
    }
    out
}

fn reference(s: &str) -> Option<(NoteRef, Option<&str>)> {
    let (what, label) = match s.split_once('|') {
        Some((w, l)) => (w, Some(l.trim()).filter(|l| !l.is_empty())),
        None => (s, None),
    };
    if label.is_some_and(|l| l.contains(['\n', '['])) {
        return None;
    }
    let (kind, id) = what.split_once(':')?;
    let kind = RefKind::ALL
        .into_iter()
        .find(|k| k.as_str().eq_ignore_ascii_case(kind.trim()))?;
    let id = id.trim();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((
        NoteRef {
            kind,
            id: id.parse().ok()?,
        },
        label,
    ))
}

/// The things a text refers to, each once, in order.
pub fn note_refs(text: &str) -> Vec<NoteRef> {
    let mut out: Vec<NoteRef> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for s in note_spans(text) {
        if let NoteSpan::Ref(r, _) = s
            && seen.insert(r)
        {
            out.push(r);
        }
    }
    out
}

/// A note without its text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NoteSummary {
    pub id: i64,
    pub title: String,
    /// `/`-separated; empty at the top.
    pub folder: String,
    /// The start of the text, on one line.
    pub excerpt: String,
    pub body_len: u64,
    /// Goes up with every change; a change can name the one it is based on.
    pub revision: i64,
    pub created_ms: i64,
    pub created_by: String,
    pub updated_ms: i64,
    pub updated_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Note {
    #[serde(flatten)]
    pub summary: NoteSummary,
    pub body: String,
}

/// Which notes to list; empty: all of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NoteFilter {
    /// This folder and those in it.
    pub folder: Option<String>,
    /// In the title or the text, ignoring ASCII case.
    pub text: String,
    /// Notes that refer to this.
    pub mentions: Option<NoteRef>,
}

/// A change to a note; `None` leaves a field as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NoteEdit {
    pub title: Option<String>,
    pub folder: Option<String>,
    pub body: Option<String>,
    /// Refuse when the note is no longer at this revision.
    pub revision: Option<i64>,
}

/// A line of text for a name: trimmed, no control characters, not longer
/// than `max` bytes.
fn line(s: &str, max: usize, what: &str) -> Result<String, Error> {
    let s = s.trim();
    if s.chars().any(char::is_control) {
        return Err(Error::invalid(format!("the {what} must be one line")));
    }
    if s.len() > max {
        return Err(Error::invalid(format!(
            "the {what} is longer than {max} bytes"
        )));
    }
    Ok(s.to_string())
}

/// A folder as stored: names joined with `/`, without empty ones.
pub fn note_folder(s: &str) -> Result<String, Error> {
    let s = line(s, NOTE_FOLDER_MAX, "folder")?;
    Ok(s.split('/')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("/"))
}

/// The name of a Replay collection; empty for none.
pub fn replay_collection(s: &str) -> Result<String, Error> {
    line(
        s,
        crate::organizer::MAX_ORGANIZER_COLLECTION,
        "collection name",
    )
}

fn body(s: &str) -> Result<String, Error> {
    if s.len() > NOTE_BODY_MAX {
        return Err(Error::invalid(format!(
            "a note is at most {} KiB; start another one",
            NOTE_BODY_MAX / 1024
        )));
    }
    if s.contains('\0') {
        return Err(Error::invalid("a note cannot hold a NUL character"));
    }
    Ok(s.replace("\r\n", "\n"))
}

/// The title given, or the first line of the text with its references as
/// words: a title is not a place for markup.
fn title(given: &str, body: &str) -> Result<String, Error> {
    let t = line(given, NOTE_TITLE_MAX, "title")?;
    if !t.is_empty() {
        return Ok(t);
    }
    let first = body
        .lines()
        .map(|l| l.trim_start_matches(['#', ' ', '\t']).trim())
        .find(|l| !l.is_empty())
        .unwrap_or("Untitled note");
    let words: String = note_spans(first)
        .into_iter()
        .map(|s| match s {
            NoteSpan::Text(t) => t.to_owned(),
            NoteSpan::Ref(_, Some(label)) => label.to_owned(),
            NoteSpan::Ref(r, None) => format!("{} #{}", r.kind.as_str(), r.id),
        })
        .collect();
    Ok(words
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect::<String>())
}

const COLS: &str = "n.id, n.title, n.folder, substr(n.body, 1, 400), \
    length(CAST(n.body AS BLOB)), n.revision, n.created_ms, n.created_by, n.updated_ms, \
    n.updated_by";

fn summary(r: &Row<'_>) -> rusqlite::Result<NoteSummary> {
    let start: String = r.get(3)?;
    let excerpt = start.split_whitespace().collect::<Vec<_>>().join(" ");
    Ok(NoteSummary {
        id: r.get(0)?,
        title: r.get(1)?,
        folder: r.get(2)?,
        excerpt: excerpt.chars().take(160).collect(),
        body_len: r.get::<_, i64>(4)?.max(0) as u64,
        revision: r.get(5)?,
        created_ms: r.get(6)?,
        created_by: r.get(7)?,
        updated_ms: r.get(8)?,
        updated_by: r.get(9)?,
    })
}

fn not_found(id: i64) -> Error {
    Error::new(ErrorCode::NotFound, format!("no note {id}"))
}

fn write_refs(tx: &Transaction<'_>, id: i64, body: &str) -> Result<(), Error> {
    tx.execute("DELETE FROM note_refs WHERE note_id = ?1", [id])
        .map_err(db_err)?;
    for r in note_refs(body) {
        tx.execute(
            "INSERT INTO note_refs (note_id, kind, target) VALUES (?1, ?2, ?3)",
            params![id, r.kind.as_str(), r.id],
        )
        .map_err(db_err)?;
    }
    note_pictures::mark_used(tx)
}

fn audit(
    tx: &Transaction<'_>,
    actor: &Origin,
    action: &str,
    id: i64,
    title: &str,
    folder: &str,
    body: &str,
) -> Result<(), Error> {
    let sha: String = Sha256::digest(body.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    append_audit_tx(
        tx,
        actor,
        action,
        &serde_json::json!({
            "note_id": id,
            "title": title,
            "folder": folder,
            "length": body.len(),
            "sha256": sha,
        }),
        "ok",
    )?;
    Ok(())
}

impl Store {
    /// A new note. An empty title takes the first line of the text.
    pub fn create_note(
        &mut self,
        actor: &Origin,
        folder: &str,
        name: &str,
        text: &str,
    ) -> Result<Note, Error> {
        let (folder, text) = (note_folder(folder)?, body(text)?);
        let name = title(name, &text)?;
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let n: i64 = tx
            .query_row("SELECT count(*) FROM notes", [], |r| r.get(0))
            .map_err(db_err)?;
        if n >= NOTES_MAX {
            return Err(Error::invalid(format!(
                "a project keeps at most {NOTES_MAX} notes"
            )));
        }
        tx.execute(
            "INSERT INTO notes (title, folder, body, created_ms, created_by, updated_ms, \
             updated_by) VALUES (?1, ?2, ?3, ?4, ?5, ?4, ?5)",
            params![name, folder, text, now, actor.to_string()],
        )
        .map_err(db_err)?;
        let id = tx.last_insert_rowid();
        write_refs(&tx, id, &text)?;
        audit(&tx, actor, "note.create", id, &name, &folder, &text)?;
        tx.commit().map_err(db_err)?;
        self.note(id)
    }

    /// Change a note. With `edit.revision`, a note changed since is a
    /// `conflict` and stays as it is.
    pub fn update_note(&mut self, actor: &Origin, id: i64, edit: &NoteEdit) -> Result<Note, Error> {
        let old = self.note(id)?;
        if let Some(r) = edit.revision
            && r != old.summary.revision
        {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "note {id} was changed by {} since it was read (revision {}, not {r}); read it again",
                    old.summary.updated_by, old.summary.revision
                ),
            ));
        }
        let text = match &edit.body {
            Some(b) => body(b)?,
            None => old.body.clone(),
        };
        let folder = match &edit.folder {
            Some(f) => note_folder(f)?,
            None => old.summary.folder.clone(),
        };
        let name = match &edit.title {
            Some(t) => title(t, &text)?,
            None => old.summary.title.clone(),
        };
        if text == old.body && folder == old.summary.folder && name == old.summary.title {
            return Ok(old);
        }
        self.write_note(actor, "note.update", id, &name, &folder, &text)
    }

    /// Add text at the end of a note, on a line of its own.
    pub fn append_note(&mut self, actor: &Origin, id: i64, text: &str) -> Result<Note, Error> {
        let old = self.note(id)?;
        if text.trim().is_empty() {
            return Err(Error::invalid("nothing to add"));
        }
        let mut all = old.body;
        if !all.is_empty() && !all.ends_with('\n') {
            all.push('\n');
        }
        all.push_str(text.trim_end());
        all.push('\n');
        let all = body(&all)?;
        let s = old.summary;
        self.write_note(actor, "note.append", id, &s.title, &s.folder, &all)
    }

    fn write_note(
        &mut self,
        actor: &Origin,
        action: &str,
        id: i64,
        name: &str,
        folder: &str,
        text: &str,
    ) -> Result<Note, Error> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "UPDATE notes SET title = ?2, folder = ?3, body = ?4, revision = revision + 1, \
             updated_ms = ?5, updated_by = ?6 WHERE id = ?1",
            params![id, name, folder, text, now_ms(), actor.to_string()],
        )
        .map_err(db_err)?;
        write_refs(&tx, id, text)?;
        audit(&tx, actor, action, id, name, folder, text)?;
        tx.commit().map_err(db_err)?;
        self.note(id)
    }

    pub fn delete_note(&mut self, actor: &Origin, id: i64) -> Result<NoteSummary, Error> {
        let n = self.note(id)?;
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM notes WHERE id = ?1", [id])
            .map_err(db_err)?;
        let pictures: Vec<i64> = note_refs(&n.body)
            .into_iter()
            .filter(|r| r.kind == RefKind::Picture)
            .map(|r| r.id)
            .collect();
        note_pictures::drop_unused(&tx, &pictures)?;
        let s = &n.summary;
        audit(&tx, actor, "note.delete", id, &s.title, &s.folder, &n.body)?;
        tx.commit().map_err(db_err)?;
        Ok(n.summary)
    }

    pub fn note(&self, id: i64) -> Result<Note, Error> {
        self.conn
            .query_row(
                &format!("SELECT {COLS}, n.body FROM notes n WHERE n.id = ?1"),
                [id],
                |r| {
                    Ok(Note {
                        summary: summary(r)?,
                        body: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| not_found(id))
    }

    /// The notes a filter selects, by folder and title.
    pub fn notes(&self, f: &NoteFilter) -> Result<Vec<NoteSummary>, Error> {
        let mut sql = format!("SELECT {COLS} FROM notes n WHERE 1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(folder) = &f.folder {
            let folder = note_folder(folder)?;
            sql.push_str(" AND (n.folder = ? OR substr(n.folder, 1, length(?) + 1) = ? || '/')");
            args.extend(std::iter::repeat_n(folder.into(), 3));
        }
        if !f.text.trim().is_empty() {
            sql.push_str(" AND instr(lower(n.title || char(10) || n.body), lower(?)) > 0");
            args.push(f.text.trim().to_string().into());
        }
        if let Some(r) = f.mentions {
            sql.push_str(
                " AND EXISTS (SELECT 1 FROM note_refs x WHERE x.note_id = n.id \
                 AND x.kind = ? AND x.target = ?)",
            );
            args.push(r.kind.as_str().to_string().into());
            args.push(r.id.into());
        }
        sql.push_str(" ORDER BY n.folder COLLATE NOCASE, n.title COLLATE NOCASE, n.id");
        let mut stmt = self.conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(args), summary)
            .map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// What a reference stands for, on one line, or `None` when it is gone.
    pub fn note_ref_title(&self, r: NoteRef) -> Result<Option<String>, Error> {
        let what = match r.kind {
            RefKind::Flow => {
                "method || ' ' || CASE WHEN instr(target, '://') > 0 THEN target ELSE \
                 scheme || '://' || host || CASE WHEN (scheme = 'https' AND port = 443) \
                 OR (scheme = 'http' AND port = 80) THEN '' ELSE ':' || port END || path END"
            }
            RefKind::Replay => "name",
            RefKind::Finding => "title || ' (' || severity || ') on ' || host",
            RefKind::Note => "title",
            RefKind::Picture => {
                "width || ' × ' || height || ', ' || ((size + 1023) / 1024) || ' KiB'"
            }
        };
        self.conn
            .query_row(
                &format!("SELECT {what} FROM {} WHERE id = ?1", r.kind.table()),
                [r.id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    /// Put Replay sessions into a collection (empty: none): those named,
    /// and every one in the collection `from`. Returns how many moved.
    pub fn move_replay_sessions(
        &mut self,
        actor: &Origin,
        ids: &[i64],
        from: Option<&str>,
        to: &str,
    ) -> Result<usize, Error> {
        let to = replay_collection(to)?;
        let from = from.map(replay_collection).transpose()?;
        if ids.is_empty() && from.is_none() {
            return Err(Error::invalid(
                "name the replay sessions to move, or the collection they are in",
            ));
        }
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut n = 0;
        for id in ids {
            let known = tx
                .execute(
                    "UPDATE replay_sessions SET collection = ?2 WHERE id = ?1",
                    params![id, to],
                )
                .map_err(db_err)?;
            if known == 0 {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("no replay session {id}"),
                ));
            }
            n += known;
        }
        if let Some(from) = &from {
            let moved = tx
                .execute(
                    "UPDATE replay_sessions SET collection = ?2 WHERE collection = ?1",
                    params![from, to],
                )
                .map_err(db_err)?;
            if moved == 0 {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("no replay session is in a collection {from:?}"),
                ));
            }
            n += moved;
        }
        append_audit_tx(
            &tx,
            actor,
            "replay.move",
            &serde_json::json!({
                "session_ids": ids,
                "from": from,
                "collection": to,
                "moved": n,
            }),
            "ok",
        )?;
        let change = crate::versions::changed(&tx, actor, "replay.sessions")?;
        tx.commit().map_err(db_err)?;
        self.tell([change]);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = Store::create(dir.path()).expect("store");
        (dir, s)
    }

    fn who() -> Origin {
        Origin::User("tester".into())
    }

    fn r(kind: RefKind, id: i64) -> NoteRef {
        NoteRef { kind, id }
    }

    #[test]
    fn references_are_read_and_lookalikes_stay_text() {
        let t =
            "See [[flow:12]] and [[Finding: 3 | the XSS]], not [[flow:x]], [[wiki]] or [[flow:9";
        assert_eq!(note_refs(t), [r(RefKind::Flow, 12), r(RefKind::Finding, 3)]);
        let spans = note_spans(t);
        assert_eq!(spans[0], NoteSpan::Text("See "));
        assert_eq!(
            spans[3],
            NoteSpan::Ref(r(RefKind::Finding, 3), Some("the XSS"))
        );
        assert_eq!(
            spans[4],
            NoteSpan::Text(", not [[flow:x]], [[wiki]] or [[flow:9")
        );
        assert_eq!(
            note_refs("[[ [[replay:4]] [[replay:4]]"),
            [r(RefKind::Replay, 4)]
        );
        assert!(note_refs("[[flow:99999999999999999999]]").is_empty());
        assert_eq!(note_spans("é[[note:1]]é").len(), 3);
    }

    #[test]
    fn notes_are_kept_by_folder_and_found_by_what_they_mention() {
        let (_d, mut s) = store();
        let a = s
            .create_note(
                &who(),
                " auth / login ",
                "",
                "# Login flow\r\nsee [[flow:1]]",
            )
            .expect("create");
        assert_eq!(a.summary.title, "Login flow");
        assert_eq!(a.summary.folder, "auth/login");
        assert_eq!(a.body, "# Login flow\nsee [[flow:1]]");
        let b = s
            .create_note(&who(), "authors", "Other", "100% _done_")
            .expect("create");
        let list = |s: &Store, f: NoteFilter| -> Vec<i64> {
            s.notes(&f).expect("list").iter().map(|n| n.id).collect()
        };
        let folder = |f: &str| NoteFilter {
            folder: Some(f.into()),
            ..Default::default()
        };
        assert_eq!(list(&s, folder("auth")), [a.summary.id]);
        assert_eq!(list(&s, NoteFilter::default()).len(), 2);
        let text = |t: &str| NoteFilter {
            text: t.into(),
            ..Default::default()
        };
        // Not a pattern: % and _ are themselves.
        assert_eq!(list(&s, text("0% _DONE")), [b.summary.id]);
        assert!(list(&s, text("l%n")).is_empty());
        let mentions = |k, id| NoteFilter {
            mentions: Some(r(k, id)),
            ..Default::default()
        };
        assert_eq!(list(&s, mentions(RefKind::Flow, 1)), [a.summary.id]);

        let a2 = s
            .append_note(&who(), a.summary.id, "- [[finding:2]]")
            .expect("append");
        assert_eq!(a2.body, "# Login flow\nsee [[flow:1]]\n- [[finding:2]]\n");
        assert_eq!(list(&s, mentions(RefKind::Finding, 2)), [a.summary.id]);
        // A change based on the text before the addition does not undo it.
        let stale = NoteEdit {
            body: Some("mine".into()),
            revision: Some(a.summary.revision),
            ..Default::default()
        };
        let e = s
            .update_note(&who(), a.summary.id, &stale)
            .expect_err("stale");
        assert_eq!(e.code, ErrorCode::Conflict);
        assert_eq!(s.note(a.summary.id).expect("note"), a2);
        let edit = NoteEdit {
            revision: Some(a2.summary.revision),
            ..stale
        };
        s.update_note(&who(), a.summary.id, &edit).expect("update");
        assert!(list(&s, mentions(RefKind::Flow, 1)).is_empty());

        s.delete_note(&who(), a.summary.id).expect("delete");
        assert_eq!(
            s.note(a.summary.id).expect_err("gone").code,
            ErrorCode::NotFound
        );
        // Its id is not used again: a reference never means another note.
        let c = s.create_note(&who(), "", "", "").expect("create");
        assert!(c.summary.id > b.summary.id);
        assert_eq!(c.summary.title, "Untitled note");
    }

    #[test]
    fn note_changes_are_audited_without_their_text() {
        let (_d, mut s) = store();
        let n = s
            .create_note(&who(), "", "t", "hunter2")
            .expect("create")
            .summary
            .id;
        s.append_note(&who(), n, "hunter3").expect("append");
        s.delete_note(&who(), n).expect("delete");
        let log = s.audit_entries(100).expect("audit");
        let of: Vec<_> = log
            .iter()
            .filter(|e| e.action.starts_with("note."))
            .collect();
        assert_eq!(of.len(), 3);
        assert!(of.iter().all(|e| !format!("{e:?}").contains("hunter")));
    }

    #[test]
    fn bad_notes_are_refused() {
        let (_d, mut s) = store();
        let big = "x".repeat(NOTE_BODY_MAX + 1);
        for (folder, title, body) in [
            ("a\nb", "", ""),
            ("", "a\nb", ""),
            ("", "", big.as_str()),
            ("", "", "a\0b"),
            (&big[..NOTE_FOLDER_MAX + 1], "", ""),
        ] {
            let e = s
                .create_note(&who(), folder, title, body)
                .expect_err("refused");
            assert_eq!(e.code, ErrorCode::InvalidArgument);
        }
        assert!(s.notes(&NoteFilter::default()).expect("list").is_empty());
    }
}
