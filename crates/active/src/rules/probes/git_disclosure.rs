//! Source code disclosure via a served `.git` folder.
//!
//! Ported from OWASP ZAP's `SourceCodeDisclosureGitScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 41, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/git_disclosure.rs` (Apache-2.0).
//!
//! For a page with a file name, looks for a `.git/index` in its folder and each
//! folder above, finds the file's blob there, and reads the blob (loose, or
//! from the pack `objects/info/packs` names). Source that differs from the page
//! and looks like its type is a finding. At most 20 Git files are fetched per
//! page, as in ZAP. (brainproxy also shares an index or pack across pages of a
//! scan; OxyTalon's `Cx` has no scan-wide cache, so each page fetches its own.)

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::common::{base_path, request_for};
use super::git_metadata::{PackIndex, index_entries, is_sha1, loose_blob, pack_name, packed_blob};
use crate::policy::Strength;
use crate::probe::Response;
use crate::rule::{AlertDef, Cx};

pub(crate) const SOURCE_DESC: &str =
    "The source code for the current page was disclosed by the web server.";
pub(crate) const WASC_34_REFS: &[&str] = &[
    "https://projects.webappsec.org/w/page/13246953/Predictable%20Resource%20Location",
    "https://cwe.mitre.org/data/definitions/425.html",
];

static ALERT: AlertDef = AlertDef {
    alert_ref: "41",
    name: "Source Code Disclosure - Git",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 541,
    wasc: 34,
    description: SOURCE_DESC,
    solution: "Ensure that Git metadata files are not deployed to the web server or application server.",
    references: WASC_34_REFS,
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// ZAP's limit on Git URLs requested for one page.
const MAX_GIT_REQUESTS: usize = 20;

static JSP: LazyLock<Regex> = LazyLock::new(|| Regex::new("<%.*%>").unwrap());

/// Whether `data` looks like source of a file with `ext` (upper case): ZAP's
/// checks for JSP, PHP, Java and HTML; any other type is taken as it is.
pub(crate) fn matches_extension(data: &str, ext: Option<&str>) -> Option<String> {
    let found = |needle: &str| data.contains(needle).then(|| needle.to_string());
    match ext {
        Some("JSP") => JSP.find(data).map(|m| m.as_str().to_string()),
        Some("PHP") => found("<?php"),
        Some("JAVA") => found("class"),
        Some("HTML") => found("<html"),
        _ => Some(String::new()),
    }
}

/// The last path segment and its extension (upper case), if it has a name.
pub(crate) fn file_name(path: &str) -> Option<(String, Option<String>)> {
    let name = path.rsplit('/').next().filter(|n| !n.is_empty())?;
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_uppercase());
    Some((name.to_string(), ext))
}

/// Fetches Git files for one page, counting them against [`MAX_GIT_REQUESTS`].
struct Fetcher<'a, 'b> {
    cx: &'a Cx<'b>,
    sent: usize,
    used: Vec<String>,
}

impl Fetcher<'_, '_> {
    async fn get(&mut self, path: &str) -> Option<Response> {
        if self.sent >= MAX_GIT_REQUESTS || self.cx.stopped() {
            return None;
        }
        self.sent += 1;
        let resp = self.cx.send(request_for(self.cx, "GET", path)).await.ok()?;
        if resp.status != 200 {
            return None;
        }
        self.used.push(path.to_string());
        Some(resp)
    }
}

/// The blob of the file at `path` in a `.git` folder at or above it, with the
/// response that held it.
async fn find(path: &str, git: &mut Fetcher<'_, '_>) -> Option<(Vec<u8>, Response)> {
    let mut dir = &path[..path.rfind('/')? + 1];
    let (sha, base) = loop {
        let index = format!("{dir}.git/index");
        if let Some(resp) = git.get(&index).await {
            let entries = index_entries(&resp.body).unwrap_or_default();
            if let Some((_, sha)) = entries
                .iter()
                .find(|(name, _)| format!("{dir}{name}") == path)
            {
                break (sha.clone(), format!("{dir}.git/"));
            }
        }
        if dir == "/" || dir.is_empty() || git.cx.stopped() {
            return None;
        }
        let up = dir.trim_end_matches('/');
        dir = &up[..up.rfind('/')? + 1];
    };
    if !is_sha1(&sha) {
        return None;
    }
    let loose = format!("{base}objects/{}/{}", &sha[..2], &sha[2..]);
    if let Some(resp) = git.get(&loose).await {
        return loose_blob(&resp.body).map(|b| (b, resp));
    }
    let info = git.get(&format!("{base}objects/info/packs")).await?;
    let pack = pack_name(&info.body)?;
    let idx = git
        .get(&format!(
            "{base}objects/pack/{}.idx",
            pack.trim_end_matches(".pack")
        ))
        .await?;
    let index = PackIndex::parse(&idx.body)?;
    let pack = git.get(&format!("{base}objects/pack/{pack}")).await?;
    packed_blob(&pack.body, &index, &sha).map(|b| (b, pack))
}

async fn run(cx: &Cx<'_>) {
    if cx.strength() <= Strength::Medium && cx.base_response().status == 404 {
        return;
    }
    let path = base_path(cx);
    let Some((name, ext)) = file_name(&path) else {
        return;
    };
    let mut git = Fetcher {
        cx,
        sent: 0,
        used: Vec::new(),
    };
    let Some((source, resp)) = find(&path, &mut git).await else {
        return;
    };
    if source == cx.base_response().body {
        // Served as it is: not source the server keeps to itself.
        return;
    }
    let text = String::from_utf8_lossy(&source);
    if matches_extension(&text, ext.as_deref()).is_none() {
        return;
    }
    let evidence = format!(
        "The source code for [{name}] was extracted using [{}]",
        git.used.join(", ")
    );
    cx.report(
        ALERT
            .raise(None::<String>, evidence)
            .other_info(text.into_owned())
            .proof(crate::verify::Proof::new(
                crate::verify::ProofKind::Disclosure,
            )),
        &resp,
    );
}

probe_rule!(GitDisclosure, "active/source-code-disclosure-git", "Source Code Disclosure - Git", zap: 41,
    cwe: 541, wasc: 34, Disclosure, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::git_metadata::tests::{index_v2, pack_with_delta, sha1_hex, zlib};
    use super::super::testkit::*;
    use super::*;

    const SOURCE: &[u8] =
        b"<?php\n$db = new PDO('mysql:host=db', 'app', 'hunter2');\necho 'Hello';\n";

    fn bytes(body: Vec<u8>) -> Response {
        Response::new(
            200,
            vec![("Content-Type".into(), "application/octet-stream".into())],
            body,
        )
    }

    #[test]
    fn extension_checks() {
        assert_eq!(
            matches_extension("<% out.print(1); %>", Some("JSP")).unwrap(),
            "<% out.print(1); %>"
        );
        assert!(matches_extension("a php mention", Some("PHP")).is_none());
        assert_eq!(matches_extension("x", Some("ASPX")).unwrap(), "");
        assert_eq!(
            file_name("/a/b.php").unwrap(),
            ("b.php".into(), Some("PHP".into()))
        );
        assert!(file_name("/a/").is_none());
    }

    #[tokio::test]
    async fn loose_blob_two_folders_up() {
        let blob = [format!("blob {}\0", SOURCE.len()).as_bytes(), SOURCE].concat();
        let sha = sha1_hex(&blob);
        let loose = zlib(&blob);
        let index = index_v2(&[("app/sub/page.php", &sha)]);
        let obj = format!("/.git/objects/{}/{}", &sha[..2], &sha[2..]);
        let (f, sent) = run_with(
            &GitDisclosure,
            get("/app/sub/page.php"),
            html(200, "<html>Hello</html>"),
            Strength::Medium,
            move |r| match r.path() {
                "/.git/index" => bytes(index.clone()),
                p if p == obj => bytes(loose.clone()),
                _ => not_found(),
            },
        )
        .await;
        assert_eq!(f.len(), 1);
        assert!(
            f[0].evidence
                .starts_with("The source code for [page.php] was extracted using [")
        );
        assert!(f[0].other_info.as_deref().unwrap().contains("hunter2"));
        // /app/sub/.git/index, /app/.git/index, /.git/index, then the object.
        assert_eq!(sent.len(), 4);
    }

    #[tokio::test]
    async fn packed_blob_is_found() {
        let base = b"<?php\n// the first version of the page, long enough to copy from\n$a = 1;\n"
            .to_vec();
        let target = [
            &base[..base.len() / 2],
            b"\n$password = 'hunter2';\n".as_slice(),
        ]
        .concat();
        let (pack, idx, _, target_sha) = pack_with_delta(&base, &target);
        let index = index_v2(&[("page.php", &target_sha)]);
        let name = format!("pack-{}", "ab".repeat(20));
        let (pack_path, idx_path) = (
            format!("/.git/objects/pack/{name}.pack"),
            format!("/.git/objects/pack/{name}.idx"),
        );
        let info = format!("P {name}.pack\n\n").into_bytes();
        let (f, _) = run_with(
            &GitDisclosure,
            get("/page.php"),
            html(200, "<html>page</html>"),
            Strength::Medium,
            move |r| match r.path() {
                "/.git/index" => bytes(index.clone()),
                "/.git/objects/info/packs" => bytes(info.clone()),
                p if p == pack_path => bytes(pack.clone()),
                p if p == idx_path => bytes(idx.clone()),
                _ => not_found(),
            },
        )
        .await;
        assert_eq!(f.len(), 1);
        assert!(f[0].other_info.as_deref().unwrap().contains("hunter2"));
    }

    #[tokio::test]
    async fn site_without_git_is_quiet() {
        let (f, sent) = run_with(
            &GitDisclosure,
            get("/app/page.php"),
            html(200, "<html>ok</html>"),
            Strength::Medium,
            |_| not_found(),
        )
        .await;
        assert!(f.is_empty());
        assert_eq!(sent.len(), 2);
    }
}
