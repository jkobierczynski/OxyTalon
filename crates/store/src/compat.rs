//! Going back to an older OxyTalon after a newer one used the project.

use rusqlite::Connection;

use super::*;

/// A migration of a build newer than this one, which only adds.
const ADDS: &str = "CREATE TABLE later (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    INSERT INTO later (name) VALUES ('kept');
    ALTER TABLE flows ADD COLUMN later TEXT;
    CREATE INDEX later_name ON later (name);";

fn version(s: &Store) -> i64 {
    s.conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

/// A project of this build, as a newer build left it.
fn used_by_newer(migration: &str, oldest_reader: usize) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::create(dir.path()).unwrap();
    let mut newer = MIGRATIONS.to_vec();
    newer.push(migration);
    s.migrate_with(&newer, oldest_reader).unwrap();
    dir
}

#[test]
fn a_project_a_newer_build_only_added_to_opens() {
    let dir = used_by_newer(ADDS, OLDEST_READER);
    let mut s = Store::open(dir.path()).unwrap();
    // It works, and the newer build finds its own things as it left them.
    let me = Origin::User("me".into());
    s.set_setting(
        &me,
        "x",
        &serde_json::json!(1),
        "x.set",
        &serde_json::json!({}),
    )
    .unwrap();
    assert_eq!(version(&s), MIGRATIONS.len() as i64 + 1);
    let kept: String = s
        .conn
        .query_row("SELECT name FROM later", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, "kept");
    drop(s);
    Store::open(dir.path()).unwrap();
}

#[test]
fn a_project_a_newer_build_changed_is_refused_and_left_alone() {
    let changes = "ALTER TABLE flows RENAME COLUMN method TO verb;";
    let dir = used_by_newer(changes, MIGRATIONS.len() + 1);
    let e = Store::open(dir.path()).err().unwrap();
    assert_eq!(e.code, ErrorCode::Conflict);
    assert!(
        e.message.contains("use the newer OxyTalon"),
        "{}",
        e.message
    );
    let conn = Connection::open(dir.path().join(DB_FILE)).unwrap();
    conn.prepare("SELECT verb FROM flows").unwrap();

    // Without a readable number nothing is known about the changes.
    for sql in [
        "UPDATE settings SET value = '\"?\"' WHERE key = 'schema.oldest_reader'",
        "DELETE FROM settings WHERE key = 'schema.oldest_reader'",
    ] {
        let dir = used_by_newer(ADDS, OLDEST_READER);
        let conn = Connection::open(dir.path().join(DB_FILE)).unwrap();
        assert_eq!(conn.execute(sql, []).unwrap(), 1);
        drop(conn);
        assert!(Store::open(dir.path()).is_err(), "{sql}");
    }
}

/// What `migrations` do to a project of the first `base` of them that a build
/// knowing only those could trip over, as far as the schema shows it.
fn not_only_added(migrations: &[&str], base: usize) -> Vec<String> {
    type Item = (String, String, String, String);
    let items = |conn: &Connection| -> Vec<Item> {
        conn.prepare("SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let conn = Connection::open_in_memory().unwrap();
    for sql in &migrations[..base] {
        conn.execute_batch(sql).unwrap();
    }
    let before = items(&conn);
    for sql in &migrations[base..] {
        conn.execute_batch(sql).unwrap();
    }
    let after = items(&conn);
    let mut problems = Vec::new();
    for (kind, name, _, sql) in &before {
        // A column added later stands before the closing parenthesis.
        let start = match kind.as_str() {
            "table" => &sql[..sql.rfind(')').unwrap_or(sql.len())],
            _ => sql,
        };
        let same = after
            .iter()
            .any(|(k, n, _, s)| k == kind && n == name && s.starts_with(start.trim_end()));
        if !same {
            problems.push(format!("{kind} {name} is changed or gone"));
        }
    }
    let old_table = |t: &str| before.iter().any(|(k, n, _, _)| k == "table" && n == t);
    for (kind, name, table, sql) in &after {
        let new = !before.iter().any(|(k, n, _, _)| k == kind && n == name);
        let acts = kind == "trigger" || sql.to_uppercase().starts_with("CREATE UNIQUE");
        if new && acts && old_table(table) {
            problems.push(format!("{kind} {name} acts on the older table {table}"));
        }
        if kind == "table" && old_table(name) {
            let needed: Vec<String> = conn
                .prepare(
                    "SELECT name FROM pragma_table_info(?1)
                     WHERE \"notnull\" AND dflt_value IS NULL AND pk = 0",
                )
                .unwrap()
                .query_map([name], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let old = &before.iter().find(|(_, n, _, _)| n == name).unwrap().3;
            for c in needed.iter().filter(|c| !old.contains(c.as_str())) {
                problems.push(format!("{name}.{c} must be filled in"));
            }
        }
    }
    problems
}

#[test]
fn newer_migrations_only_add() {
    assert!(OLDEST_READER <= MIGRATIONS.len());
    let problems = not_only_added(MIGRATIONS, OLDEST_READER);
    assert!(
        problems.is_empty(),
        "an older OxyTalon could not work with a project that has these migrations: change \
         them, or set OLDEST_READER (crates/store/src/lib.rs) to {}: {problems:#?}",
        MIGRATIONS.len()
    );
}

#[test]
fn migrations_that_do_more_than_add_are_noticed() {
    let after = |sql: &'static str| {
        let mut all = MIGRATIONS.to_vec();
        all.push(sql);
        not_only_added(&all, MIGRATIONS.len())
    };
    assert_eq!(after(ADDS), Vec::<String>::new());
    for bad in [
        "ALTER TABLE flows RENAME COLUMN method TO verb",
        "ALTER TABLE flows DROP COLUMN req_trailers; ALTER TABLE flows ADD COLUMN req_trailers TEXT",
        "DROP TRIGGER audit_no_update",
        "DROP TABLE settings",
        "CREATE UNIQUE INDEX one_host ON flows (host)",
        "CREATE TRIGGER t BEFORE INSERT ON flows BEGIN SELECT RAISE(ABORT, 'no'); END",
        "ALTER TABLE settings RENAME TO s2; DROP TABLE s2;
         CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, kind TEXT NOT NULL)",
    ] {
        assert!(!after(bad).is_empty(), "{bad}");
    }
}
