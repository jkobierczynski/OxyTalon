//! JS Miner in the engine (module `jsminer`).
//!
//! The passive worker hands every in-scope flow the browser fetched
//! (origin `proxy`) to [`Engine::mine_js`]. A JavaScript response, an HTML
//! page with inline scripts or a source map is analysed with
//! `oxytalon_jsminer` once per distinct text (keyed by its SHA-256; a known
//! hash only links the new flow), and what it holds goes to the store
//! (`oxytalon_store::jsminer`): endpoints, parameters, hosts, GraphQL
//! operations, secrets (also the passive scanner's general patterns),
//! source-map references and weaknesses. A map inlined as a `data:` URL is
//! analysed as an asset of its own, and so is each application source a
//! map carries, linked to their parent. The analysis's hints become
//! findings (source `jsminer`, values redacted), and the parameter names go
//! to Param Miner's learned words while Discovery is on.
//!
//! Nothing here sends a request: a referenced map is only marked
//! `referenced` until it shows up in traffic (or a map-fetch job, J4,
//! fetches it).

use oxytalon_jsminer::{Asset, AssetKind, Hint, ItemKind, Limits, Report};
use oxytalon_model::{
    Dedup, Error, Evidence, Issue, Location as FindingLocation, Origin, Scheme, Taxonomy,
};
use oxytalon_store::{
    FindingFlow, JsAsset, JsAssetQuery, JsItem, JsItemQuery, NewJsAsset, NewJsItem,
};
use serde_json::json;

use crate::jobs::sha256_hex;
use crate::{Engine, EventKind};

/// Module id.
pub const MODULE: &str = "jsminer";
/// Sources of one map analysed as assets of their own.
const MAX_SOURCES: usize = 200;

/// The flow an asset came from, as the passive worker has it.
pub(crate) struct JsFlow<'a> {
    pub id: i64,
    pub scheme: Scheme,
    pub host: &'a str,
    pub port: u16,
    pub target: &'a str,
    pub path: &'a str,
    pub status: Option<u16>,
    pub started_ms: i64,
    pub response_head: &'a [u8],
    /// The decoded response body.
    pub body: &'a [u8],
}

/// What one flow's analysis raised.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Mined {
    pub issues: u64,
    pub new_findings: u64,
}

/// One asset to analyse and record.
struct Job<'a> {
    url: String,
    kind: AssetKind,
    body: &'a [u8],
    hash: String,
    /// The flow to link (none for derived assets).
    link: Option<i64>,
    parent: Option<String>,
    /// A `SourceMap` / `X-SourceMap` response header, already resolved.
    header_map: Option<String>,
}

impl Engine {
    /// Analyse a flow's response if it is a JavaScript asset, an HTML page
    /// with inline scripts or a source map. Failures are logged, never
    /// passed on: mining must not stop a scan.
    pub(crate) fn mine_js(&self, f: &JsFlow<'_>) -> Mined {
        let mut out = Mined::default();
        if !matches!(f.status, Some(200..=299)) || f.body.is_empty() {
            return out;
        }
        let ct = oxytalon_store::content_type(f.response_head).unwrap_or_default();
        let Some(kind) = oxytalon_jsminer::classify(&ct, f.path, f.body) else {
            return out;
        };
        let url = asset_url(f.scheme, f.host, f.port, f.target);
        // An HTML page counts by its inline scripts only, so pages that
        // differ elsewhere share the analysis.
        let hash = if kind == AssetKind::Inline {
            let text = String::from_utf8_lossy(f.body);
            let scripts = oxytalon_jsminer::inline_scripts(&text);
            if scripts.iter().all(|(_, s)| s.trim().is_empty()) {
                return out;
            }
            let joined: Vec<&str> = scripts.iter().map(|(_, s)| *s).collect();
            sha256_hex(joined.join("\0").as_bytes())
        } else {
            sha256_hex(f.body)
        };
        match self.store().link_js_flow(&hash, f.id) {
            Ok(true) => return out,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(flow = f.id, error = %e, "JS Miner: linking failed");
                return out;
            }
        }
        let header_map = ["sourcemap", "x-sourcemap"]
            .iter()
            .map(|h| crate::crawl::header_value(f.response_head, h))
            .find(|v| !v.is_empty())
            .and_then(|v| oxytalon_jsminer::sourcemap::map_from_header(&url, &v));
        let ff = FindingFlow {
            id: f.id,
            scheme: f.scheme,
            host: f.host,
            port: f.port,
            path: f.path.split(';').next().unwrap_or("/"),
            started_ms: f.started_ms,
        };
        let job = Job {
            url,
            kind,
            body: f.body,
            hash,
            link: Some(f.id),
            parent: None,
            header_map,
        };
        self.mine_asset(&ff, job, &mut out);
        out
    }

    /// Analyse one asset, record it with its items and findings, then the
    /// assets derived from it (an inline map, a map's sources).
    fn mine_asset(&self, ff: &FindingFlow<'_>, job: Job<'_>, out: &mut Mined) {
        let report = oxytalon_jsminer::analyze(
            &Asset {
                url: &job.url,
                kind: job.kind,
                body: job.body,
            },
            &Limits::default(),
        );
        let map_url = report.map_url.clone().or(job.header_map.clone());
        let map_state = if report.inline_map.is_some() {
            "inline"
        } else if map_url.is_some() {
            "referenced"
        } else {
            "none"
        };
        let mut items = item_rows(&report);
        if job.kind != AssetKind::Map {
            scan_secrets(&report, job.body, &mut items);
        }
        let rows: Vec<NewJsItem<'_>> = items
            .iter()
            .map(|i| NewJsItem {
                kind: &i.kind,
                value: &i.value,
                line: i.line,
                col: i.col,
                snippet: &i.snippet,
                extra: i.extra.as_deref(),
            })
            .collect();
        let notes = (!report.notes.is_empty())
            .then(|| serde_json::to_string(&report.notes).unwrap_or_default());
        let asset = NewJsAsset {
            hash: &job.hash,
            kind: job.kind.as_str(),
            url: &job.url,
            host: ff.host,
            size: job.body.len() as i64,
            truncated: report.truncated,
            notes: notes.as_deref(),
            flow: job.link,
            map_url: map_url.as_deref(),
            map_state,
            parent: job.parent.as_deref(),
        };
        if let Err(e) = self.store().record_js_asset(&asset, &rows) {
            tracing::warn!(flow = ff.id, url = %job.url, error = %e, "JS Miner: asset not stored");
            return;
        }
        self.js_findings(ff, &job.url, &report.hints, out);
        if self.module_enabled("discover") {
            let names: Vec<(&str, &str)> = report
                .of(ItemKind::Param)
                .map(|i| ("param", i.value.as_str()))
                .collect();
            if !names.is_empty()
                && let Err(e) = self.store().record_miner_words(ff.host, &names)
            {
                tracing::warn!(host = ff.host, error = %e, "JS Miner: names not learned");
            }
        }
        // Derived assets: the inline map, then a map's application sources.
        if let Some(map) = &report.inline_map {
            let map_job = Job {
                url: format!("{}#sourcemap", job.url.split('#').next().unwrap_or("")),
                kind: AssetKind::Map,
                body: map,
                hash: sha256_hex(map),
                link: None,
                parent: Some(job.hash.clone()),
                header_map: None,
            };
            self.mine_derived(ff, map_job, out);
        }
        for src in report.sources.iter().take(MAX_SOURCES) {
            let src_job = Job {
                url: src.path.clone(),
                kind: AssetKind::Source,
                body: src.content.as_bytes(),
                hash: sha256_hex(src.content.as_bytes()),
                link: None,
                parent: Some(job.hash.clone()),
                header_map: None,
            };
            self.mine_derived(ff, src_job, out);
        }
    }

    /// A derived asset already known (another map holding the same
    /// source) is not analysed again.
    fn mine_derived(&self, ff: &FindingFlow<'_>, job: Job<'_>, out: &mut Mined) {
        match self.reader().js_asset(&job.hash) {
            Ok(Some(_)) => {}
            Ok(None) => self.mine_asset(ff, job, out),
            Err(e) => tracing::warn!(error = %e, "JS Miner: lookup failed"),
        }
    }

    /// Record the hints as findings and announce new ones.
    fn js_findings(&self, ff: &FindingFlow<'_>, url: &str, hints: &[Hint], out: &mut Mined) {
        if hints.is_empty() {
            return;
        }
        let issues: Vec<Issue> = hints.iter().map(|h| hint_issue(ff.id, url, h)).collect();
        out.issues += issues.len() as u64;
        match self
            .store()
            .record_jsminer_issues(ff, &issues, &Origin::System)
        {
            Ok(recorded) => {
                for (r, issue) in recorded.iter().zip(&issues) {
                    if r.new {
                        out.new_findings += 1;
                    }
                    if r.new || r.reopened {
                        self.publish(
                            &Origin::System,
                            EventKind::FindingRaised {
                                id: r.finding_id,
                                check_id: issue.check_id.clone(),
                                title: crate::cut(issue.title.clone()),
                                severity: issue.severity.as_str().to_string(),
                                host: crate::cut(ff.host.to_string()),
                                flow_id: ff.id,
                                reopened: r.reopened,
                            },
                        );
                    }
                }
            }
            Err(e) => tracing::warn!(flow = ff.id, error = %e, "JS Miner findings not stored"),
        }
    }

    /// Analysed assets, newest seen first.
    pub fn js_assets(&self, q: &JsAssetQuery<'_>) -> Result<Vec<JsAsset>, Error> {
        self.require_module(MODULE)?;
        self.reader().js_assets(q)
    }

    /// One asset by hash (or a unique prefix of 8+ hex characters), with
    /// the flows it was seen in (newest first, at most `flows`).
    pub fn js_asset(&self, hash: &str, flows: usize) -> Result<(JsAsset, Vec<i64>), Error> {
        self.require_module(MODULE)?;
        let r = self.reader();
        let a = r.js_asset(hash)?.ok_or_else(|| {
            Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!("no JS asset {hash}"),
            )
        })?;
        let ids = r.js_asset_flows(&a.hash, flows)?;
        Ok((a, ids))
    }

    /// Items found in the analysed assets.
    pub fn js_items(&self, q: &JsItemQuery<'_>) -> Result<Vec<JsItem>, Error> {
        self.require_module(MODULE)?;
        self.reader().js_items(q)
    }
}

/// The URL a script was fetched from, without a default port (so it
/// matches the URLs scripts reference their maps by).
fn asset_url(scheme: Scheme, host: &str, port: u16, target: &str) -> String {
    let default = matches!((scheme, port), (Scheme::Http, 80) | (Scheme::Https, 443));
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if default {
        format!("{}://{host}{target}", scheme.as_str())
    } else {
        format!("{}://{host}:{port}{target}", scheme.as_str())
    }
}

/// An item as the store takes it (owned).
struct Row {
    kind: String,
    value: String,
    line: i64,
    col: i64,
    snippet: String,
    extra: Option<String>,
}

fn item_rows(r: &Report) -> Vec<Row> {
    r.items
        .iter()
        .map(|i| Row {
            kind: i.kind.as_str().to_string(),
            value: i.value.clone(),
            line: i.line.into(),
            col: i.col.into(),
            snippet: i.snippet.clone(),
            extra: (!i.extra.is_empty())
                .then(|| serde_json::Value::Object(i.extra.clone()).to_string()),
        })
        .collect()
}

/// The passive scanner's general secret patterns, as `secret` items (the
/// passive checks raise their findings, so no hint here). A value the
/// analysis already listed is left to it.
fn scan_secrets(r: &Report, body: &[u8], items: &mut Vec<Row>) {
    let body = &body[..body.len().min(oxytalon_jsminer::MAX_ASSET)];
    let known: std::collections::HashSet<&str> = r.values(ItemKind::Secret).into_iter().collect();
    let mut seen = std::collections::HashSet::new();
    let mut add = Vec::new();
    for m in oxytalon_scan::redact::find_secrets(body) {
        let Ok(value) = std::str::from_utf8(&body[m.start..m.end]) else {
            continue;
        };
        if known.contains(value) || !seen.insert(value) {
            continue;
        }
        let (line, col) = line_col(body, m.start);
        add.push(Row {
            kind: "secret".into(),
            value: value.to_string(),
            line,
            col,
            snippet: snippet(body, m.start),
            extra: Some(json!({ "secret": m.kind.kind, "from": "scanner" }).to_string()),
        });
    }
    items.extend(add);
}

fn line_col(b: &[u8], at: usize) -> (i64, i64) {
    let before = &b[..at];
    let line = before.iter().filter(|&&c| c == b'\n').count() + 1;
    let col = at
        - before
            .iter()
            .rposition(|&c| c == b'\n')
            .map_or(0, |p| p + 1)
        + 1;
    (line as i64, col as i64)
}

fn snippet(b: &[u8], at: usize) -> String {
    let start = at.saturating_sub(60);
    let end = (at + 100).min(b.len());
    let s = String::from_utf8_lossy(&b[start..end]);
    s.split(['\n', '\r'])
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A finding for one hint: one per check, host, path and value (by a short
/// hash of the value, so the value itself is not in the key).
fn hint_issue(flow_id: i64, url: &str, h: &Hint) -> Issue {
    let key = &sha256_hex(h.value.as_bytes())[..12];
    let (cwe, remediation, references) = guidance(&h.check);
    Issue {
        check_id: h.check.clone(),
        title: h.title.clone(),
        severity: h.severity,
        confidence: h.confidence,
        dedup: Dedup::Path,
        param: Some(key.to_string()),
        description: format!(
            "{}\n\nFound by JS Miner in {} at line {}, column {}.",
            h.detail,
            oxytalon_scan::redact::redact_secrets(url),
            h.line,
            h.col
        ),
        remediation: remediation.into(),
        evidence: Evidence {
            flow_id: Some(flow_id),
            location: FindingLocation::ResponseBody,
            start: None,
            end: None,
            excerpt: oxytalon_scan::redact::redact_secrets(&h.snippet).into_owned(),
        },
        taxonomy: Taxonomy {
            cwe,
            references: references.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        },
    }
}

/// CWE, remediation and references per kind of hint.
fn guidance(check: &str) -> (Option<u32>, &'static str, &'static [&'static str]) {
    match check {
        "jsminer/dom-xss" => (
            Some(79),
            "Do not pass data an attacker controls (the URL, referrer, window name, \
             messages) to HTML or script sinks; use textContent, safe DOM APIs or a \
             sanitizer such as DOMPurify. Confirm the flow in a browser before reporting.",
            &["https://portswigger.net/web-security/cross-site-scripting/dom-based"],
        ),
        "jsminer/open-redirect" => (
            Some(601),
            "Navigate only to relative paths or an allow-list of destinations; never \
             assign a URL taken from the page's location or referrer.",
            &["https://portswigger.net/web-security/dom-based/open-redirection"],
        ),
        "jsminer/postmessage-origin" => (
            Some(346),
            "Check event.origin against the expected origins before using a message's data.",
            &["https://portswigger.net/web-security/dom-based/controlling-the-web-message-source"],
        ),
        "jsminer/token-storage" => (
            Some(922),
            "Keep session tokens out of web storage, where any script on the origin can \
             read them; prefer HttpOnly, Secure, SameSite cookies.",
            &[
                "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage",
            ],
        ),
        "jsminer/internal-host" => (
            Some(200),
            "Remove references to internal hosts from client code shipped to users.",
            &[],
        ),
        "jsminer/cloud-storage" => (
            None,
            "Check the bucket's access policy: it should not allow listing or writing by anyone.",
            &[],
        ),
        "jsminer/source-map-exposed" => (
            Some(540),
            "Do not deploy source maps to production, or serve them only to authenticated \
             staff; they expose the original source, comments included.",
            &["https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Source_maps"],
        ),
        c if c.starts_with("jsminer/secret/") => (
            Some(798),
            "Revoke the credential and remove it from the client code; client code is \
             public, so only keys meant to be public (and restricted) belong there.",
            &[],
        ),
        _ => (
            None,
            "Review the code JS Miner points at and whether it is reachable by an attacker.",
            &[],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_and_snippets_are_one_based_and_one_line() {
        let b = b"a\nbc secret\nd";
        assert_eq!(line_col(b, 0), (1, 1));
        assert_eq!(line_col(b, 5), (2, 4));
        assert_eq!(snippet(b, 5), "a bc secret d");
    }

    #[test]
    fn hints_become_findings_keyed_by_a_hash_of_the_value() {
        let h = Hint {
            check: "jsminer/dom-xss".into(),
            title: "DOM XSS".into(),
            severity: oxytalon_model::Severity::Medium,
            confidence: oxytalon_model::Confidence::Low,
            value: "innerHTML = location.hash".into(),
            detail: "d".into(),
            line: 3,
            col: 4,
            snippet: "x.innerHTML = location.hash".into(),
        };
        let i = hint_issue(9, "https://a.test/app.js", &h);
        assert_eq!(i.param.as_deref().map(str::len), Some(12));
        assert_eq!(i.taxonomy.cwe, Some(79));
        assert_eq!(i.evidence.flow_id, Some(9));
        assert!(i.description.contains("line 3, column 4"));
    }
}
