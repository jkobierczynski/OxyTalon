//! Source code disclosure via a served `.svn` folder.
//!
//! Ported from OWASP ZAP's `SourceCodeDisclosureSvnScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 42, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/svn_disclosure.rs` (Apache-2.0).
//!
//! For a page with a file name: the pre-1.7 working copy's
//! `.svn/text-base/<file>.svn-base` in its folder, then the 1.7+ working copy
//! database `.svn/wc.db` in its folder and each folder above, whose `nodes`
//! table names the file's pristine copy. The database is read in memory by
//! [`super::sqlite_read`] (brainproxy writes it to a temporary file for
//! rusqlite; rules here do no I/O). As in brainproxy, a missing file moves on
//! to the next folder and the root is tried too.

use oxytalon_model::{Confidence, Severity};

use super::common::{base_path, request_for};
use super::git_disclosure::{SOURCE_DESC, WASC_34_REFS, file_name, matches_extension};
use super::sqlite_read::{Db, Value, columns};
use crate::policy::Strength;
use crate::probe::Response;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "42",
    name: "Source Code Disclosure - SVN",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 541,
    wasc: 34,
    description: SOURCE_DESC,
    solution: "Ensure that SVN metadata files are not deployed to the web server or application server.",
    references: WASC_34_REFS,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// Redirects and 404: the file isn't there (ZAP's UNWANTED_RESPONSE_CODES).
const UNWANTED: [u16; 7] = [301, 302, 303, 304, 305, 307, 404];

fn usable(cx: &Cx, resp: &Response) -> bool {
    !UNWANTED.contains(&resp.status) && resp.status < 400 && resp.body != cx.base_response().body
}

/// The pristine copy `wc.db` names for `relpath`, as a path under `.svn/`.
fn pristine(db: &[u8], relpath: &str) -> Option<String> {
    let db = Db::open(db)?;
    // SVN 1.7 to 1.14 (formats 29 to 31), as ZAP.
    if !(29..=31).contains(&db.user_version()) {
        return None;
    }
    let (root, sql) = db.table("nodes")?;
    let cols = columns(&sql);
    let at = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
    let (wc, rel, sum) = (at("wc_id")?, at("local_relpath")?, at("checksum")?);
    let mut best: Option<(i64, String)> = None;
    db.rows(root, &mut |row| {
        if row.get(rel).and_then(Value::as_text) == Some(relpath)
            && let Some(sum) = row.get(sum).and_then(Value::as_text)
        {
            let id = row.get(wc).and_then(Value::as_int).unwrap_or(i64::MAX);
            if best.as_ref().is_none_or(|(b, _)| id < *b) {
                best = Some((id, sum.to_string()));
            }
        }
        true
    })?;
    let sum = best?.1;
    let hex = sum.strip_prefix("$sha1$")?;
    (hex.len() >= 2 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("pristine/{}/{hex}.svn-base", &hex[..2]))
}

fn raise(cx: &Cx, resp: &Response, name: &str, ext: Option<&str>) -> bool {
    let Some(evidence) = matches_extension(resp.body_str(), ext) else {
        return false;
    };
    // ZAP passes over a file type it has no check for at the MEDIUM threshold.
    if evidence.is_empty() {
        return false;
    }
    let url = super::common::request_line_of(resp)
        .split(' ')
        .nth(1)
        .unwrap_or("")
        .to_string();
    let f = ALERT
        .raise(None::<String>, evidence)
        .payload(url.clone())
        .other_info(format!("The source code for [{name}] was found at [{url}]"))
        .proof(crate::verify::Proof::new(
            crate::verify::ProofKind::Content {
                // The pristine copy is source of a known type (the extension
                // checks): one of these markers is in it, and a made-up name next
                // to it 404s, so a catch-all serving the same page is ruled out.
                signature: r"(?i)(<\?php|<\?=|<%|\bclass\b|<html)".to_string(),
            },
        ));
    cx.report(f, resp);
    true
}

async fn run(cx: &Cx<'_>) {
    if cx.strength() <= Strength::Medium && cx.base_response().status == 404 {
        return;
    }
    let path = base_path(cx);
    let Some((name, ext)) = file_name(&path) else {
        return;
    };
    if path.contains("/.svn/") || path.ends_with("/.svn") {
        return;
    }
    let Some(slash) = path.rfind('/') else {
        return;
    };
    let mut dir = path[..=slash].to_string();
    // Before SVN 1.7: a copy of each file next to it.
    let text_base = format!("{dir}.svn/text-base/{name}.svn-base");
    if let Ok(resp) = cx.send(request_for(cx, "GET", &text_base)).await
        && usable(cx, &resp)
        && raise(cx, &resp, &name, ext.as_deref())
    {
        return;
    }
    // SVN 1.7 and later: one database at the working copy's root.
    loop {
        if cx.stopped() {
            return;
        }
        let wc_db = format!("{dir}.svn/wc.db");
        if let Ok(resp) = cx.send(request_for(cx, "GET", &wc_db)).await
            && usable(cx, &resp)
        {
            let relpath = &path[dir.len()..];
            let Some(file) = pristine(&resp.body, relpath) else {
                return;
            };
            let Ok(copy) = cx
                .send(request_for(cx, "GET", &format!("{dir}.svn/{file}")))
                .await
            else {
                return;
            };
            if usable(cx, &copy) {
                raise(cx, &copy, &name, ext.as_deref());
            }
            return;
        }
        if dir == "/" {
            return;
        }
        let up = dir.trim_end_matches('/');
        let Some(slash) = up.rfind('/') else {
            return;
        };
        dir = up[..=slash].to_string();
    }
}

probe_rule!(SvnDisclosure, "active/source-code-disclosure-svn", "Source Code Disclosure - SVN", zap: 42,
    cwe: 541, wasc: 34, Disclosure, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    const SOURCE: &str = "<?php\n$password = 'hunter2';\n";

    fn wc_db(relpath: &str, sha: &str) -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!("oxytalon-wcdb-{:x}", crate::util::rand_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("wc.db");
        {
            let c = rusqlite::Connection::open(&file).unwrap();
            c.execute_batch(
                "PRAGMA user_version = 31;
                 CREATE TABLE NODES (wc_id INTEGER NOT NULL, local_relpath TEXT NOT NULL, op_depth INTEGER,
                   checksum TEXT, PRIMARY KEY (wc_id, local_relpath, op_depth));",
            )
            .unwrap();
            c.execute(
                "INSERT INTO NODES VALUES (1, 'other.php', 0, '$sha1$0000')",
                [],
            )
            .unwrap();
            c.execute(
                "INSERT INTO NODES VALUES (1, ?1, 0, ?2)",
                rusqlite::params![relpath, format!("$sha1${sha}")],
            )
            .unwrap();
        }
        let bytes = std::fs::read(&file).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        bytes
    }

    #[test]
    fn pristine_paths() {
        let sha = "ab".repeat(20);
        let db = wc_db("app/page.php", &sha);
        assert_eq!(
            pristine(&db, "app/page.php").unwrap(),
            format!("pristine/ab/{sha}.svn-base")
        );
        assert!(pristine(&db, "missing.php").is_none());
    }

    #[tokio::test]
    async fn text_base_copy_is_found() {
        let f = scan_page(&SvnDisclosure, "/app/page.php", |r| {
            if r.path() == "/app/.svn/text-base/page.php.svn-base" {
                text(200, SOURCE)
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence, "<?php");
    }

    #[tokio::test]
    async fn wc_db_pristine_is_found() {
        let sha = "cd".repeat(20);
        let db = wc_db("app/page.php", &sha);
        let pristine = format!("/.svn/pristine/cd/{sha}.svn-base");
        let f = scan_page(&SvnDisclosure, "/app/page.php", move |r| match r.path() {
            "/.svn/wc.db" => crate::probe::Response::new(200, vec![], db.clone()),
            p if p == pristine => text(200, SOURCE),
            _ => not_found(),
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn no_svn_is_quiet() {
        let f = scan_page(&SvnDisclosure, "/app/page.php", |_| not_found()).await;
        assert!(f.is_empty());
    }
}
