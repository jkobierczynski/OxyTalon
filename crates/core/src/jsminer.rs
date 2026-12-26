//! JS Miner in the engine (module `jsminer`).
//!
//! The passive worker hands every in-scope flow the browser fetched
//! (origin `proxy`) to [`Engine::mine_js`]. A JavaScript response, an HTML
//! page with inline scripts or a source map is analysed with
//! `oxytalon_jsminer` once per distinct text (keyed by its SHA-256; a known
//! hash only links the new flow), and what it holds goes to the store
//! (`oxytalon_store::jsminer`): endpoints, parameters, hosts, GraphQL
//! operations, secrets (also the passive scanner's general patterns),
//! source-map references, weaknesses and chunks. A map inlined as a `data:` URL is
//! analysed as an asset of its own, and so is each application source a
//! map carries, linked to their parent. So is what an obfuscated or packed
//! script says once its strings are decoded (`<url>#unpacked`). The analysis's hints become
//! findings (source `jsminer`, values redacted), and the parameter names go
//! to Param Miner's learned words while Discovery is on.
//!
//! Nothing here sends a request: a referenced map is only marked
//! `referenced` until it shows up in traffic, or a map-fetch job
//! (`crate::jsmap_fetch`) fetches it, and the script files a site loads
//! only later (its chunks) are only listed until a chunk-fetch job
//! (`crate::jschunk_fetch`) does.

use oxytalon_jsminer::{Asset, AssetKind, Hint, ItemKind, Limits, Report};
use oxytalon_model::{
    Dedup, Error, Evidence, Issue, Location as FindingLocation, Origin, Scheme, Taxonomy,
};
use oxytalon_store::{
    FindingFlow, JsAsset, JsAssetQuery, JsItem, JsItemQuery, NewJsAsset, NewJsItem,
};
use serde::Deserialize;
use serde_json::{Value, json};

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
        let header_map = header_map(&url, f.response_head);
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

    /// A source map the map-fetch job fetched (flow `ff.id`): analysed and
    /// recorded like a captured one, its sources included. A map already
    /// known by its bytes only links the flow. Returns the number of
    /// application sources the map carried.
    pub(crate) fn mine_fetched_map(
        &self,
        ff: &FindingFlow<'_>,
        url: &str,
        body: &[u8],
        out: &mut Mined,
    ) -> usize {
        let hash = sha256_hex(body);
        let linked = self.store().link_js_flow(&hash, ff.id);
        match linked {
            Ok(true) => {}
            Ok(false) => {
                let job = Job {
                    url: url.to_string(),
                    kind: AssetKind::Map,
                    body,
                    hash: hash.clone(),
                    link: Some(ff.id),
                    parent: None,
                    header_map: None,
                };
                self.mine_asset(ff, job, out);
            }
            Err(e) => {
                tracing::warn!(flow = ff.id, error = %e, "JS Miner: linking failed");
                return 0;
            }
        }
        self.reader()
            .js_assets(&JsAssetQuery {
                parent: Some(&hash),
                limit: MAX_SOURCES,
                ..Default::default()
            })
            .map(|v| v.len())
            .unwrap_or(0)
    }

    /// A script the chunk-fetch job fetched (flow `ff.id`): analysed and
    /// recorded like a captured one. Returns its hash.
    pub(crate) fn mine_fetched_script(
        &self,
        ff: &FindingFlow<'_>,
        url: &str,
        head: &[u8],
        body: &[u8],
        out: &mut Mined,
    ) -> String {
        let hash = sha256_hex(body);
        let linked = self.store().link_js_flow(&hash, ff.id);
        match linked {
            Ok(true) => {}
            Ok(false) => {
                let job = Job {
                    url: url.to_string(),
                    kind: AssetKind::Script,
                    body,
                    hash: hash.clone(),
                    link: Some(ff.id),
                    parent: None,
                    header_map: header_map(url, head),
                };
                self.mine_asset(ff, job, out);
            }
            Err(e) => tracing::warn!(flow = ff.id, error = %e, "JS Miner: linking failed"),
        }
        hash
    }

    /// Look for chunks in an asset analysed before JS Miner did, reading
    /// it again from one of its flows.
    pub(crate) fn find_older_chunks(
        &self,
        reader: &oxytalon_store::FlowReader,
        hash: &str,
        flow: i64,
    ) -> Result<(), Error> {
        let asset = reader.js_asset(hash)?;
        let read = asset.and_then(|a| {
            let kind = AssetKind::parse(&a.kind)?;
            let r = self.js_response(reader, flow).ok()?;
            Some((a, kind, r.body))
        });
        // An asset whose flow is gone is marked as looked at all the same.
        let Some((asset, kind, body)) = read else {
            self.store().add_js_chunks(hash, &[], "[]")?;
            return Ok(());
        };
        let report = oxytalon_jsminer::analyze(
            &Asset {
                url: &asset.url,
                kind,
                body: &body,
            },
            &Limits::default(),
        );
        let items = item_rows(&report);
        let rows: Vec<NewJsItem<'_>> = items
            .iter()
            .filter(|i| i.kind == ItemKind::Chunk.as_str())
            .map(Row::as_new)
            .collect();
        let ids = json!(report.chunk_ids).to_string();
        self.store().add_js_chunks(hash, &rows, &ids)?;
        Ok(())
    }

    /// A stored flow's response as the server sent it, decoded.
    fn js_response(&self, reader: &oxytalon_store::FlowReader, id: i64) -> Result<Decoded, Error> {
        let flow = reader.flow(id)?;
        let resp = flow
            .original_response
            .as_ref()
            .or(flow.response.as_ref())
            .ok_or_else(|| Error::invalid(format!("flow {id} has no response")))?;
        let raw = reader.body(resp.body_hash.as_deref())?;
        let decoded = oxytalon_http::decode_message(
            &resp.head,
            &raw,
            resp.body_truncated,
            &self.decode_limits(),
        );
        Ok(Decoded {
            content_type: oxytalon_store::content_type(&resp.head).unwrap_or_default(),
            body: decoded.body,
            flow,
        })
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
        let rows: Vec<NewJsItem<'_>> = items.iter().map(Row::as_new).collect();
        let notes = (!report.notes.is_empty())
            .then(|| serde_json::to_string(&report.notes).unwrap_or_default());
        let chunk_ids = json!(report.chunk_ids).to_string();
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
            chunk_ids: Some(&chunk_ids),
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
        if job.parent.is_none()
            && let Some(text) = unpacked_text(job.kind, job.body)
        {
            let text_job = Job {
                url: format!("{}#unpacked", job.url.split('#').next().unwrap_or("")),
                kind: AssetKind::Script,
                body: text.as_bytes(),
                hash: sha256_hex(text.as_bytes()),
                link: None,
                parent: Some(job.hash.clone()),
                header_map: None,
            };
            self.mine_derived(ff, text_job, out);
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

/// Rows a list returns when the caller names no limit.
const DEFAULT_LIMIT: usize = 200;
/// Flows listed with one asset when the caller names no number.
const DEFAULT_FLOWS: usize = 20;
/// Script text [`Engine::js_analyze_json`] takes from a caller.
const MAX_SCRIPT: usize = oxytalon_jsminer::MAX_ASSET;

/// `ListJsAssets`: which assets.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JsAssetsReq {
    pub host: Option<String>,
    /// `script`, `inline`, `map` or `source`.
    pub kind: Option<String>,
    /// One of `oxytalon_store::JS_MAP_STATES`.
    pub map_state: Option<String>,
    /// Text in the URL (case-insensitive).
    pub contains: Option<String>,
    /// Assets derived from this one (an inline map, a map's sources).
    pub parent: Option<String>,
    pub limit: usize,
}

/// `GetJsAsset`: one asset by hash or a unique prefix of 8+ hex.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JsAssetReq {
    pub hash: String,
    /// Flows to list (default 20).
    pub flows: usize,
}

/// `ListJsItems`: which items.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JsItemsReq {
    pub asset: Option<String>,
    /// `endpoint`, `param`, `host`, `graphql`, `secret`, `sourcemap`,
    /// `weakness` or `chunk`.
    pub kind: Option<String>,
    pub host: Option<String>,
    /// Text in the value (case-insensitive).
    pub contains: Option<String>,
    /// Items after this id (paging: the reply's `next_after`).
    pub after: Option<i64>,
    pub limit: usize,
}

/// `AnalyzeJs`: analyse a stored flow's response or a script given as
/// text, on demand. Nothing is stored or sent.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JsAnalyzeReq {
    pub flow: Option<i64>,
    pub script: Option<String>,
    /// The script's URL (resolves a relative source-map reference).
    pub url: Option<String>,
    /// `script`, `inline` (an HTML page), `map` or `source`; default: from
    /// the flow's content type, or `script` for text.
    pub kind: Option<String>,
}

/// `BeautifyJs`: a script laid out for reading, from a stored flow's
/// response or given as text. Nothing is stored or sent.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JsBeautifyReq {
    pub flow: Option<i64>,
    /// The flow's response as received, before a hook changed it.
    pub original: bool,
    pub script: Option<String>,
    /// Only what the script's bytes from `offset` on (`length` of them; 0:
    /// all) become, laid out as in the whole script.
    pub offset: usize,
    pub length: usize,
    /// First line to return, from 1 (0: the first), and how many (0: all).
    pub from_line: usize,
    pub lines: usize,
    /// Stop before the line that would pass this many bytes (0: no limit).
    pub max_bytes: usize,
}

fn opt(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn limit(n: usize) -> usize {
    if n == 0 { DEFAULT_LIMIT } else { n }
}

fn check_kind(kind: Option<&str>) -> Result<(), Error> {
    if let Some(k) = kind
        && ItemKind::parse(k).is_none()
    {
        return Err(Error::invalid(format!(
            "unknown item kind {k:?}; use {}",
            ItemKind::ALL.map(|k| k.as_str()).join(", ")
        )));
    }
    Ok(())
}

fn check_asset_kind(kind: Option<&str>) -> Result<Option<AssetKind>, Error> {
    kind.map(|k| {
        AssetKind::parse(k).ok_or_else(|| {
            Error::invalid(format!(
                "unknown asset kind {k:?}; use script, inline, map or source"
            ))
        })
    })
    .transpose()
}

impl Engine {
    /// `ListJsAssets` as JSON: the assets and the store's totals.
    pub fn js_assets_json(&self, r: JsAssetsReq) -> Result<Value, Error> {
        check_asset_kind(opt(&r.kind))?;
        if let Some(s) = opt(&r.map_state)
            && !oxytalon_store::JS_MAP_STATES.contains(&s)
        {
            return Err(Error::invalid(format!(
                "unknown source-map state {s:?}; use {}",
                oxytalon_store::JS_MAP_STATES.join(", ")
            )));
        }
        let assets = self.js_assets(&JsAssetQuery {
            host: opt(&r.host),
            kind: opt(&r.kind),
            map_state: opt(&r.map_state),
            contains: opt(&r.contains),
            parent: opt(&r.parent),
            limit: limit(r.limit),
        })?;
        let (total_assets, total_items) = self.reader().js_counts()?;
        Ok(json!({
            "assets": assets,
            "total_assets": total_assets,
            "total_items": total_items,
        }))
    }

    /// `GetJsAsset` as JSON: the asset, its flows, item counts per kind
    /// and the assets derived from it.
    pub fn js_asset_json(&self, r: JsAssetReq) -> Result<Value, Error> {
        let flows = if r.flows == 0 { DEFAULT_FLOWS } else { r.flows };
        let (asset, flow_ids) = self.js_asset(r.hash.trim(), flows)?;
        let reader = self.reader();
        let mut kinds = serde_json::Map::new();
        for k in ItemKind::ALL {
            let n = reader
                .js_items(&JsItemQuery {
                    asset: Some(&asset.hash),
                    kind: Some(k.as_str()),
                    limit: oxytalon_store::JS_PAGE,
                    ..Default::default()
                })?
                .len();
            if n > 0 {
                kinds.insert(k.as_str().into(), json!(n));
            }
        }
        let children = reader.js_assets(&JsAssetQuery {
            parent: Some(&asset.hash),
            limit: DEFAULT_LIMIT,
            ..Default::default()
        })?;
        Ok(json!({
            "asset": asset,
            "flows": flow_ids,
            "items_by_kind": kinds,
            "derived": children,
        }))
    }

    /// `ListJsItems` as JSON: the items and the id to page on from.
    pub fn js_items_json(&self, r: JsItemsReq) -> Result<Value, Error> {
        check_kind(opt(&r.kind))?;
        let lim = limit(r.limit);
        let items = self.js_items(&JsItemQuery {
            asset: opt(&r.asset),
            kind: opt(&r.kind),
            host: opt(&r.host),
            contains: opt(&r.contains),
            after: r.after,
            limit: lim,
        })?;
        let next = (items.len() >= lim.min(oxytalon_store::JS_PAGE))
            .then(|| items.last().map(|i| i.id))
            .flatten();
        Ok(json!({ "items": items, "next_after": next }))
    }

    /// `AnalyzeJs`: run the analysis on a stored flow's response or on
    /// given text and return the report (items, hints, map reference,
    /// source files listed by path). A read: nothing is stored, sent or
    /// audited. For a flow, says whether the same text was already mined
    /// (`stored`).
    pub fn js_analyze_json(&self, r: JsAnalyzeReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let asked = check_asset_kind(opt(&r.kind))?;
        let (url, body, kind) = match (r.flow, &r.script) {
            (Some(_), Some(_)) => {
                return Err(Error::invalid("give a flow or a script, not both"));
            }
            (None, None) => return Err(Error::invalid("give a flow or a script")),
            (None, Some(text)) => {
                if text.len() > MAX_SCRIPT {
                    return Err(Error::invalid(format!(
                        "the script is {} bytes; at most {MAX_SCRIPT}",
                        text.len()
                    )));
                }
                let url = opt(&r.url).unwrap_or("").to_string();
                (
                    url,
                    text.as_bytes().to_vec(),
                    asked.unwrap_or(AssetKind::Script),
                )
            }
            (Some(id), None) => {
                let reader = self.reader();
                let Decoded {
                    flow,
                    content_type: ct,
                    body,
                } = self.js_response(&reader, id)?;
                let kind = match asked {
                    Some(k) => k,
                    None => {
                        oxytalon_jsminer::classify(&ct, &flow.path, &body).ok_or_else(|| {
                            Error::invalid(format!(
                                "flow {id} is not JavaScript, an HTML page or a source map \
                                 (content type {ct:?}); pass kind to analyse it anyway"
                            ))
                        })?
                    }
                };
                let url = opt(&r.url)
                    .map(str::to_string)
                    .unwrap_or_else(|| asset_url(flow.scheme, &flow.host, flow.port, &flow.target));
                (url, body, kind)
            }
        };
        let report = oxytalon_jsminer::analyze(
            &Asset {
                url: &url,
                kind,
                body: &body,
            },
            &Limits::default(),
        );
        let stored = if r.flow.is_some() && kind != AssetKind::Inline {
            self.reader().js_asset(&sha256_hex(&body))?
        } else {
            None
        };
        let sources: Vec<&str> = report.sources.iter().map(|s| s.path.as_str()).collect();
        Ok(json!({
            "url": url,
            "kind": kind.as_str(),
            "size": body.len(),
            "report": report,
            "inline_map": report.inline_map.is_some(),
            "source_files": sources,
            "stored": stored,
        }))
    }

    /// A flow's response as a person sees it, or `original`: as received
    /// before a hook changed it. One that cannot be decoded is an error.
    pub(crate) fn shown_response(
        &self,
        id: i64,
        original: bool,
        notes: &mut Vec<String>,
    ) -> Result<Decoded, Error> {
        let reader = self.reader();
        let flow = reader.flow(id)?;
        let resp = original
            .then_some(flow.original_response.as_ref())
            .flatten()
            .or(flow.response.as_ref())
            .ok_or_else(|| Error::invalid(format!("flow {id} has no response")))?;
        let raw = reader.body(resp.body_hash.as_deref())?;
        let decoded = oxytalon_http::decode_message(
            &resp.head,
            &raw,
            resp.body_truncated,
            &self.decode_limits(),
        );
        if !decoded.remaining.is_empty() {
            return Err(Error::invalid(format!(
                "the response of flow {id} could not be decoded: {}",
                decoded.remaining.join(", ")
            )));
        }
        if resp.body_truncated || decoded.limited {
            notes.push("the stored script is incomplete: its end is missing".into());
        }
        Ok(Decoded {
            content_type: oxytalon_store::content_type(&resp.head).unwrap_or_default(),
            body: decoded.body,
            flow,
        })
    }

    /// `BeautifyJs`: the script with one statement per line and its blocks
    /// indented; only white space differs. A read: nothing is stored, sent
    /// or audited. It is a way to look at a message, so it does not need the
    /// JS Miner module.
    pub fn js_beautify_json(&self, r: JsBeautifyReq) -> Result<Value, Error> {
        use oxytalon_codec::beautify::{MAX_INPUT, beautify, beautify_range, looks_minified};
        let mut notes: Vec<String> = Vec::new();
        let (url, body) = match (r.flow, r.script) {
            (Some(_), Some(_)) => {
                return Err(Error::invalid("give a flow or a script, not both"));
            }
            (None, None) => return Err(Error::invalid("give a flow or a script")),
            (None, Some(text)) => (None, text.into_bytes()),
            (Some(id), None) => {
                let d = self.shown_response(id, r.original, &mut notes)?;
                let f = &d.flow;
                (
                    Some(asset_url(f.scheme, &f.host, f.port, &f.target)),
                    d.body,
                )
            }
        };
        if body.len() > MAX_INPUT {
            return Err(Error::invalid(format!(
                "the script is {} bytes; at most {MAX_INPUT}",
                body.len()
            )));
        }
        let pretty = if r.offset > 0 || r.length > 0 {
            let end = match r.length {
                0 => body.len(),
                n => r.offset.saturating_add(n),
            };
            beautify_range(&body, r.offset..end).ok_or_else(|| {
                Error::invalid(format!(
                    "no code starts in bytes {}..{end} of the script ({} bytes); they may be \
                     inside one long string",
                    r.offset,
                    body.len()
                ))
            })?
        } else {
            beautify(&body)
        };
        if pretty.cut {
            notes.push("the script grew too large: its end is as it was".into());
        }
        let text = String::from_utf8_lossy(&pretty.bytes);
        let page = page_lines(&text, r.from_line, r.lines, r.max_bytes);
        if page.line_cut {
            notes.push(format!(
                "line {} is longer than {} bytes and was cut",
                page.from, r.max_bytes
            ));
        }
        Ok(json!({
            "url": url,
            "size": body.len(),
            "minified": looks_minified(&body),
            "text": page.text,
            "from_line": page.from,
            "lines": page.lines,
            "total_lines": page.total,
            "next_line": page.next,
            "notes": notes,
        }))
    }
}

/// The code of a script, or of a page's inline scripts one after another.
pub(crate) fn code_of(kind: AssetKind, body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    if kind != AssetKind::Inline {
        return text.into_owned();
    }
    let scripts: Vec<&str> = oxytalon_jsminer::inline_scripts(&text)
        .iter()
        .map(|(_, s)| *s)
        .collect();
    scripts.join("\n;\n")
}

/// What a script says once its strings are decoded, when it hides any.
fn unpacked_text(kind: AssetKind, body: &[u8]) -> Option<String> {
    if !matches!(kind, AssetKind::Script | AssetKind::Inline)
        || body.len() > oxytalon_jsminer::MAX_ASSET
    {
        return None;
    }
    oxytalon_jsminer::unpack::decoded(&code_of(kind, body))
}

/// Some lines of a text.
pub(crate) struct Page<'a> {
    pub text: &'a str,
    /// Lines count from 1.
    pub from: usize,
    pub lines: usize,
    pub total: usize,
    pub next: Option<usize>,
    /// The only line returned did not fit.
    pub line_cut: bool,
}

/// At most `lines` lines from line `from` on, stopping before one that would
/// pass `max_bytes` (0: no limit, for each). A first line that is longer by
/// itself is cut, so paging always gets on.
pub(crate) fn page_lines(text: &str, from: usize, lines: usize, max_bytes: usize) -> Page<'_> {
    let from = from.max(1);
    let limit = |n: usize| if n == 0 { usize::MAX } else { n };
    let (lines, max_bytes) = (limit(lines), limit(max_bytes));
    let (mut start, mut end) = (text.len(), text.len());
    let (mut at, mut total, mut taken) = (0, 0, 0);
    let (mut full, mut line_cut) = (false, false);
    for line in text.split_inclusive('\n') {
        total += 1;
        if total >= from && !full {
            if taken == 0 {
                start = at;
                end = at;
            }
            if taken < lines && at + line.len() - start <= max_bytes {
                end = at + line.len();
                taken += 1;
            } else {
                full = true;
                if taken == 0 {
                    end = text.floor_char_boundary(start + max_bytes);
                    taken = 1;
                    line_cut = true;
                }
            }
        }
        at += line.len();
    }
    let next = from + taken;
    Page {
        text: &text[start..end],
        from,
        lines: taken,
        total,
        next: (taken > 0 && next <= total).then_some(next),
        line_cut,
    }
}

/// The URL of a flow, without a default port (so a script's matches the
/// URLs scripts reference their maps by). Extensions are given it too.
pub(crate) fn asset_url(scheme: Scheme, host: &str, port: u16, target: &str) -> String {
    // A plain-HTTP request through a proxy (the browser crawler's listener
    // too) carries the absolute form, which is the whole URL already.
    if is_absolute(target) {
        return target.to_string();
    }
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

fn is_absolute(target: &str) -> bool {
    let head = target.get(..8).unwrap_or(target).to_ascii_lowercase();
    head.starts_with("http://") || head.starts_with("https://")
}

/// A stored response with its codings undone.
pub(crate) struct Decoded {
    pub flow: oxytalon_store::FlowRecord,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// The map a `SourceMap` / `X-SourceMap` response header names, resolved.
fn header_map(url: &str, head: &[u8]) -> Option<String> {
    ["sourcemap", "x-sourcemap"]
        .iter()
        .map(|h| crate::crawl::header_value(head, h))
        .find(|v| !v.is_empty())
        .and_then(|v| oxytalon_jsminer::sourcemap::map_from_header(url, &v))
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

impl Row {
    fn as_new(&self) -> NewJsItem<'_> {
        NewJsItem {
            kind: &self.kind,
            value: &self.value,
            line: self.line,
            col: self.col,
            snippet: &self.snippet,
            extra: self.extra.as_deref(),
        }
    }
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
    fn pages_of_lines() {
        let t = "one\ntwo\nthree";
        let page = |from, lines, max| {
            let p = page_lines(t, from, lines, max);
            (p.text, p.from, p.lines, p.total, p.next, p.line_cut)
        };
        assert_eq!(page(0, 0, 0), (t, 1, 3, 3, None, false));
        assert_eq!(page(1, 2, 0), ("one\ntwo\n", 1, 2, 3, Some(3), false));
        assert_eq!(page(3, 5, 0), ("three", 3, 1, 3, None, false));
        assert_eq!(page(1, 0, 9), ("one\ntwo\n", 1, 2, 3, Some(3), false));
        // A line that does not fit by itself is cut, and paging gets on.
        assert_eq!(page(1, 0, 2), ("on", 1, 1, 3, Some(2), true));
        assert_eq!(page(4, 0, 0), ("", 4, 0, 3, None, false));
        assert_eq!(page_lines("é", 1, 0, 1).text, "");
        assert_eq!(page_lines("", 1, 0, 0).total, 0);
    }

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

    #[test]
    fn asset_urls_name_the_origin_once() {
        use super::asset_url;
        use oxytalon_model::Scheme;
        // Proxied plain HTTP (and browser-crawler flows) keep the absolute form.
        assert_eq!(
            asset_url(
                Scheme::Http,
                "192.168.56.102",
                80,
                "http://192.168.56.102/mutillidae/"
            ),
            "http://192.168.56.102/mutillidae/"
        );
        assert_eq!(
            asset_url(Scheme::Http, "app.test", 8080, "HTTP://app.test:8080/a.js"),
            "HTTP://app.test:8080/a.js"
        );
        assert_eq!(
            asset_url(Scheme::Https, "app.test", 443, "/a.js"),
            "https://app.test/a.js"
        );
        assert_eq!(
            asset_url(Scheme::Http, "app.test", 8080, "/a.js"),
            "http://app.test:8080/a.js"
        );
    }
}
