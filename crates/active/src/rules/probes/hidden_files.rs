//! Hidden file finder.
//!
//! Ported from OWASP ZAP's `HiddenFilesScanRule` (zap-extensions `ascanrules`,
//! plugin 40035, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/hidden_files.rs` (Apache-2.0). The file list is
//! ZAP's `zapHomeFiles/json/hidden_files.json` (from snallygaster), embedded as
//! `crates/active/data/hidden_files.json` and tracked for drift.
//!
//! A 200 whose content matches the file's signature is High confidence; any
//! other 200 that is unlike the host's answer for a missing file is Low (ZAP
//! raises those only at the LOW threshold, which the engine's threshold filter
//! reproduces). ZAP's LOW-threshold Info alert for 401/403 is not ported.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use serde::Deserialize;

use super::common::{ComparableResponse, NotFound, base_path, request_for};
use crate::probe::Response;
use crate::rule::{AlertDef, Cx};
use crate::util::rand_u64;

static ALERT: AlertDef = AlertDef {
    alert_ref: "40035",
    name: "Hidden File Found",
    severity: Severity::Medium,
    confidence: Confidence::High,
    cwe: 538,
    wasc: 13,
    description: "A sensitive file was identified as accessible or available. This may leak administrative, \
        configuration, or credential information which can be leveraged by a malicious individual to further attack \
        the system or conduct social engineering efforts.",
    solution: "Consider whether or not the component is actually required in production, if it isn't then disable \
        it. If it is then ensure access to it requires appropriate authentication and authorization, or limit \
        exposure to internal systems or specific source IPs, etc.",
    references: &[
        "https://blog.hboeck.de/archives/892-Introducing-Snallygaster-a-Tool-to-Scan-for-Secrets-on-Web-Servers.html",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// ZAP's built-in "Hidden-File" payloads (custom files: Low confidence only).
const CUSTOM_FILES: [&str; 4] = [".hg", ".bzr", "._darcs", "BitKeeper"];

#[derive(Debug, Default, Deserialize)]
struct HiddenFile {
    path: String,
    #[serde(default)]
    content: Vec<String>,
    #[serde(default)]
    not_content: Vec<String>,
    #[serde(default)]
    binary: String,
    #[serde(default)]
    links: Vec<String>,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    extra: String,
    #[serde(skip)]
    custom: bool,
}

#[derive(Deserialize)]
struct HiddenFiles {
    files: Vec<HiddenFile>,
}

const EMBEDDED: &str = include_str!("../../../data/hidden_files.json");

static FILES: LazyLock<Vec<HiddenFile>> = LazyLock::new(|| {
    let mut files = serde_json::from_str::<HiddenFiles>(EMBEDDED)
        .map(|f| f.files)
        .unwrap_or_default();
    files.extend(CUSTOM_FILES.iter().map(|p| HiddenFile {
        path: p.to_string(),
        custom: true,
        ..Default::default()
    }));
    files
});

/// ZAP's `generatePath` (note: `indexOf`, so a file path maps to the root).
fn generate_path(base_path: &str, hidden: &str) -> String {
    if base_path.contains('/') {
        if base_path.ends_with('/') {
            format!("{base_path}{hidden}")
        } else {
            format!(
                "{}/{hidden}",
                &base_path[..base_path.find('/').unwrap_or(0)]
            )
        }
    } else {
        format!("{base_path}/{hidden}")
    }
}

/// ZAP's `hexCompile`: `\xNN` escapes to bytes, `\\xNN` kept literally.
fn hex_compile(binary: &str) -> Vec<u8> {
    let b = binary.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let is_hex = |i: usize| b.get(i).is_some_and(u8::is_ascii_hexdigit);
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && b.get(i + 1) == Some(&b'\\')
            && b.get(i + 2) == Some(&b'x')
            && is_hex(i + 3)
            && is_hex(i + 4)
        {
            out.extend_from_slice(&b[i + 1..i + 5]);
            i += 5;
        } else if b[i] == b'\\' && b.get(i + 1) == Some(&b'x') && is_hex(i + 2) && is_hex(i + 3) {
            out.push(u8::from_str_radix(&binary[i + 2..i + 4], 16).unwrap_or(0));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn content_matches(file: &HiddenFile, body: &[u8], text: &str) -> bool {
    let all = |list: &[String]| list.iter().all(|s| text.contains(s.as_str()));
    let not_content_ok = file.not_content.is_empty() || !all(&file.not_content);
    not_content_ok && all(&file.content) && body.starts_with(&hex_compile(&file.binary))
}

fn other_info(file: &HiddenFile) -> String {
    let mut s = file.kind.clone();
    if !file.extra.trim().is_empty() {
        s.push_str("\n\n");
        s.push_str(&file.extra);
    }
    if !file.links.is_empty() {
        if !s.is_empty() {
            s.push_str("\n\n");
        }
        s.push_str("References:\n");
        s.push_str(&file.links.join("\n"));
    }
    s
}

async fn request(cx: &Cx<'_>, base: &str, path: &str) -> Option<Response> {
    cx.send(request_for(cx, "GET", &generate_path(base, path)))
        .await
        .ok()
}

async fn run(cx: &Cx<'_>) {
    let base = base_path(cx);
    let Some(missing) = request(cx, &base, &format!("zap{}", rand_u64() >> 1)).await else {
        return;
    };
    let Some(missing_dot) = request(cx, &base, &format!(".zap{}", rand_u64() >> 1)).await else {
        return;
    };
    let not_found = NotFound::learn(cx).await;
    let missing = ComparableResponse::from_response(&missing, "");
    let missing_dot = ComparableResponse::from_response(&missing_dot, "");
    for file in FILES.iter() {
        if cx.stopped() {
            return;
        }
        let Some(resp) = request(cx, &base, &file.path).await else {
            continue;
        };
        if !not_found.page_200(&resp) {
            continue;
        }
        let reference = if file.path.starts_with('.') {
            &missing_dot
        } else {
            &missing
        };
        if ComparableResponse::from_response(&resp, "").compare_with(reference) >= 0.9 {
            continue;
        }
        let confidence = if !file.custom && content_matches(file, &resp.body, resp.body_str()) {
            Confidence::High
        } else {
            Confidence::Low
        };
        let f = ALERT
            .raise(None::<String>, resp.status_line.clone())
            .payload(file.path.clone())
            .confidence(confidence)
            .other_info(other_info(file));
        cx.report(f, &resp);
    }
}

probe_rule!(HiddenFilesRule, "active/hidden-files", "Hidden File Finder", zap: 40035, cwe: 538, wasc: 13,
    Disclosure, Host, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[test]
    fn loads_payloads() {
        assert_eq!(FILES.len(), 46 + 4);
        let git = FILES.iter().find(|f| f.path == ".git/config").unwrap();
        assert_eq!(git.content, vec!["[core]"]);
        assert_eq!(git.kind, "git_dir");
    }

    #[test]
    fn paths() {
        assert_eq!(generate_path("/", ".git/config"), "/.git/config");
        assert_eq!(generate_path("/app/", ".git/config"), "/app/.git/config");
        assert_eq!(
            generate_path("/app/index.php", ".git/config"),
            "/.git/config"
        );
    }

    #[test]
    fn hex() {
        assert_eq!(hex_compile("\\x7fELF"), b"\x7fELF");
        assert_eq!(hex_compile("\\\\x41"), b"\\x41");
        assert_eq!(hex_compile("SQLite format"), b"SQLite format");
    }

    #[test]
    fn content_checks() {
        let cvs = FILES.iter().find(|f| f.path == "CVS/root").unwrap();
        assert!(content_matches(
            cvs,
            b":pserver:anon@cvs",
            ":pserver:anon@cvs"
        ));
        assert!(!content_matches(cvs, b"<html>:</html>", "<html>:</html>"));
    }

    #[tokio::test]
    async fn git_config_is_found_high() {
        let f = scan_page(&HiddenFilesRule, "/", |r| {
            if r.path() == "/.git/config" {
                text(200, "[core]\n\trepositoryformatversion = 0\n")
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::High);
    }

    #[tokio::test]
    async fn catch_all_200_is_quiet() {
        // A site answering every path with the same page: nothing is hidden.
        let f = scan_page(&HiddenFilesRule, "/", |_| {
            html(200, "<html><body><p>Welcome</p></body></html>")
        })
        .await;
        assert!(f.is_empty(), "{f:?}");
    }
}
