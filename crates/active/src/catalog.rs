//! Keeps the active rules' section of `docs/CHECKS.md` in step with the code
//! (everything after `<!-- active rules -->`). Tests only:
//! `OXYTALON_BLESS=1 cargo test -p oxytalon-active catalog` rewrites it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::rules;

const MARKER: &str = "\n<!-- active rules -->\n";

/// What each rule does, by rule id. Every rule needs an entry.
const DOCS: &[(&str, &str)] = &[
    (
        "active/xss-reflected",
        "Sends a harmless eye-catcher to find where the value is reflected, works out the HTML context there (text, tag, script, comment, or an attribute in single, double or no quotes) and sends a payload that would run in it (a script tag, a comment or script breakout, an attribute breakout with an event handler). Raised only when the payload comes back unescaped in a response a browser renders as HTML (not JSON or plain text).",
    ),
    (
        "active/sql-injection",
        "Error-based: appends a quote or double quote and looks for a database error message (MySQL, PostgreSQL, Microsoft SQL Server, Oracle, SQLite, and generic SQL errors) that the original page did not show. Boolean-based: sends a true and a false condition (`AND 1=1` / `AND 1=2`, plain, quoted and with a comment); raised when the true one keeps the page and the false one changes it, confirmed by a repeat.",
    ),
    (
        "active/path-traversal",
        "Replaces the value with absolute paths and paths that climb out of the web root (`/etc/passwd`, `../../../etc/passwd`, `file:///etc/passwd`, `/proc/version`, `c:/Windows/win.ini`, `..\\..\\Windows\\win.ini`) and with directory roots (`/`, `c:/`). Raised when the response shows the file's tell-tale contents (`root:x:0:0`, `Linux version`, `[fonts]`) or a directory listing that the original page lacked.",
    ),
    (
        "active/command-injection",
        "Feedback-based: appends shell metacharacters (`;`, `&`, `|`, `&&`, `||`, backticks, newline, quote breakouts) with a harmless read-only command for Unix (`cat /etc/passwd`), Windows (`type %SYSTEMROOT%\\\\win.ini`) and PowerShell (`get-help`). Raised when the command's output appears and the same payload with the command commented out does not show it (so a page that echoes the input is not reported).",
    ),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// The active section as it should be (from the marker on).
fn active_md() -> String {
    let mut md = String::from(MARKER);
    md.push_str(
        "\n# Active scan rules\n\n\
         <!-- Generated from the code: OXYTALON_BLESS=1 cargo test -p oxytalon-active catalog -->\n\n\
         Active rules send attack variants of a recorded request, one insertion point at a time \
         (query, form, JSON, multipart and XML values by default; path segments, cookies, chosen \
         headers and parameter names on request), and raise a finding from what comes back. They \
         run only as `active_scan` jobs (`oxytalon active scan`, MCP `active_scan_start`, the \
         desktop's **Active scan…**), through the scope-checked connector, never following \
         redirects. `oxytalon active rules` shows the same list.\n\n\
         The rules are ports of ZAP's active scan rules (the `ascanrules` add-on of \
         [zap-extensions](https://github.com/zaproxy/zap-extensions), Apache License 2.0) by way \
         of brainproxy (Apache License 2.0). Their findings have source `active` and keep ZAP's \
         alert id, CWE and WASC, plus the insertion point and the payload. **Strength** (low, \
         medium, high, insane) sets how many payloads a rule tries; **threshold** (low, medium, \
         high) the confidence a finding needs to be reported. A finding is the same finding when \
         rule, host, path and insertion point match. **Intrusive** rules (state-changing or heavy) \
         are off unless the policy opts in.\n\n\
         | Rule | ZAP rule | CWE | WASC | Category | Severity | Intrusive | What it does |\n\
         |---|---|---|---|---|---|---|---|\n",
    );
    for r in rules::all() {
        let doc = DOCS
            .iter()
            .find(|(id, _)| *id == r.id())
            .map(|(_, d)| *d)
            .unwrap_or_else(|| panic!("add {} to DOCS in crates/active/src/catalog.rs", r.id()));
        let mut sev: Vec<&str> = r.alerts().iter().map(|a| a.severity.as_str()).collect();
        sev.dedup();
        writeln!(
            md,
            "| `{}` | {} | {} | {} | {} | {} | {} | {} |",
            r.id(),
            r.zap_plugin_id(),
            r.cwe(),
            r.wasc(),
            r.category().as_str(),
            sev.join(", "),
            if r.intrusive() { "yes" } else { "no" },
            cell(doc)
        )
        .unwrap();
    }
    md
}

#[test]
fn catalog_lists_every_active_rule() {
    let path = repo_root().join("docs/CHECKS.md");
    let current = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\r\n", "\n");
    let passive = match current.find(MARKER) {
        Some(i) => &current[..i],
        None => current.as_str(),
    };
    let want = active_md();
    if std::env::var_os("OXYTALON_BLESS").is_some() {
        std::fs::write(&path, format!("{passive}{want}")).unwrap();
        return;
    }
    assert!(
        current[passive.len()..] == want,
        "docs/CHECKS.md (active rules) is out of date: run OXYTALON_BLESS=1 cargo test -p oxytalon-active catalog"
    );
    assert!(
        DOCS.iter()
            .all(|(id, _)| rules::all().iter().any(|r| r.id() == *id))
    );
}
