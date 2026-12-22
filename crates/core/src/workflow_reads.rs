//! The `findings` and `endpoints` read steps of a workflow: what the project
//! already knows, as JSON a workflow walks with `each` and hands to job
//! steps. Reads send nothing, store nothing and are not audited.

use std::collections::BTreeSet;
use std::sync::Arc;

use oxytalon_model::{Error, FindingStatus, HostPattern, Severity, Tier};
use oxytalon_store::{FindingFilter, JsItemQuery, MinerInputQuery};
use oxytalon_workflow::{HostError, ReadRequest};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;

/// Rows a read returns when the step names no limit.
const DEFAULT_LIMIT: usize = 200;
/// Most rows a read returns.
pub const MAX_READ: usize = 1000;
/// Flows looked at for the site map routes of a host (newest first).
const SITEMAP_WINDOW: usize = 5000;
/// Endpoint sources, in the order they are listed.
pub const ENDPOINT_SOURCES: &[&str] = &["sitemap", "miner", "jsminer"];

/// A `findings` step's filter.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FindingsReq {
    host: Option<String>,
    check: Option<String>,
    source: Option<String>,
    /// The lowest severity.
    severity: Option<String>,
    tiers: Vec<String>,
    statuses: Vec<String>,
    job: Option<i64>,
    limit: Option<usize>,
}

/// An `endpoints` step's filter.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EndpointsReq {
    host: String,
    path: Option<String>,
    /// Empty: every source.
    sources: Vec<String>,
    limit: Option<usize>,
}

/// Answer a read step.
pub(crate) async fn read_step(engine: &Arc<Engine>, req: ReadRequest) -> Result<String, HostError> {
    let engine = engine.clone();
    tokio::task::spawn_blocking(move || match req.what.as_str() {
        "findings" => read_findings(&engine, &req.params),
        "endpoints" => read_endpoints(&engine, &req.params),
        other => Err(Error::invalid(format!("unknown read {other:?}"))),
    })
    .await
    .map_err(|e| HostError::Failed(format!("the read task failed: {e}")))?
    .map(|v| v.to_string())
    .map_err(|e| HostError::Failed(e.message))
}

fn limit(asked: Option<usize>) -> usize {
    asked
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_LIMIT)
        .min(MAX_READ)
}

fn parse<T: for<'de> Deserialize<'de>>(params: &str) -> Result<T, Error> {
    serde_json::from_str(params).map_err(|e| Error::invalid(format!("params: {e}")))
}

fn read_findings(engine: &Engine, params: &str) -> Result<Value, Error> {
    let r: FindingsReq = parse(params)?;
    let filter = FindingFilter {
        host: r
            .host
            .as_deref()
            .map(|h| {
                h.parse::<HostPattern>()
                    .map_err(|e| Error::invalid(format!("host: {}", e.message)))
            })
            .transpose()?,
        check_id: r.check,
        source: r.source,
        min_severity: r.severity.as_deref().map(Severity::parse).transpose()?,
        tiers: r
            .tiers
            .iter()
            .map(|t| Tier::parse(t))
            .collect::<Result<_, _>>()?,
        statuses: r
            .statuses
            .iter()
            .map(|s| FindingStatus::parse(s))
            .collect::<Result<_, _>>()?,
        job_id: r.job,
        limit: limit(r.limit),
        ..Default::default()
    };
    let rows = engine.findings(&filter)?;
    let ids: Vec<i64> = rows.iter().map(|f| f.id).collect();
    let findings: Vec<Value> = rows
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "check": f.check_id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "tier": f.tier,
                "url": f.url,
                "host": f.host,
                "path": f.path,
                "param": f.param,
                "status": f.status,
                "source": f.source,
            })
        })
        .collect();
    Ok(json!({ "count": rows.len(), "ids": ids, "findings": findings }))
}

fn read_endpoints(engine: &Engine, params: &str) -> Result<Value, Error> {
    let r: EndpointsReq = parse(params)?;
    let host = r.host.trim().to_ascii_lowercase();
    if host.is_empty() {
        return Err(Error::invalid("endpoints needs a host"));
    }
    for s in &r.sources {
        if !ENDPOINT_SOURCES.contains(&s.as_str()) {
            return Err(Error::invalid(format!(
                "unknown source {s:?}; one of {}",
                ENDPOINT_SOURCES.join(", ")
            )));
        }
    }
    let wants = |s: &str| r.sources.is_empty() || r.sources.iter().any(|x| x == s);
    let prefix = r
        .path
        .as_deref()
        .map(|p| p.trim_end_matches('/').to_string())
        .unwrap_or_default();
    let under = |p: &str| prefix.is_empty() || p == prefix || p.starts_with(&format!("{prefix}/"));
    let max = limit(r.limit);
    let mut endpoints: Vec<Value> = Vec::new();
    let mut flows: Vec<i64> = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    let mut seen_urls = BTreeSet::new();
    let mut push_url = |u: &str, urls: &mut Vec<String>| {
        if seen_urls.insert(u.to_string()) {
            urls.push(u.to_string());
        }
    };

    if wants("sitemap") {
        let reader = engine.store().flow_reader()?;
        let q = oxytalon_store::Query::parse(&format!("host:{host}"))
            .map_err(|e| Error::invalid(format!("host: {}", e.message)))?;
        let rows = reader.query(
            &q,
            oxytalon_store::Page {
                after: None,
                limit: SITEMAP_WINDOW,
                oldest_first: false,
            },
        )?;
        let mut seen = BTreeSet::new();
        for row in rows {
            if endpoints.len() >= max {
                break;
            }
            // Answered routes only, and not the tools' own probes.
            let answered = matches!(row.status, Some(s) if s < 400 || s == 401 || s == 403);
            let probe = row
                .component
                .as_deref()
                .is_some_and(|c| crate::apis::TOOL_SOURCES.contains(&c));
            let path = oxytalon_store::path_of(&row.target);
            if !answered || probe || !under(path) {
                continue;
            }
            let route = oxytalon_active::points::route_with_query(&row.target);
            if !seen.insert(format!("{} {route}", row.method)) {
                continue;
            }
            let url = origin_url(&row.scheme, &row.host, row.port, &row.target);
            let params = query_names(&row.target);
            push_url(&url, &mut urls);
            flows.push(row.id);
            endpoints.push(json!({
                "source": "sitemap",
                "method": row.method,
                "url": url,
                "path": path,
                "params": params,
                "status": row.status,
                "flow": row.id,
            }));
        }
    }

    if wants("miner") && endpoints.len() < max {
        let inputs = engine.miner_inputs(&MinerInputQuery {
            host: Some(&host),
            path: (!prefix.is_empty()).then_some(prefix.as_str()),
            limit: MAX_READ,
            ..Default::default()
        })?;
        // One endpoint per method and path, with every input found there.
        let mut groups: Vec<(String, String, Value)> = Vec::new();
        for i in inputs {
            let url = origin_url(&i.scheme, &i.host, i.port, &i.path);
            let input = json!({ "location": i.location, "name": i.name, "signal": i.signal });
            match groups
                .iter_mut()
                .find(|(m, u, _)| *m == i.method && *u == url)
            {
                Some((_, _, v)) => {
                    if let Some(a) = v["inputs"].as_array_mut() {
                        a.push(input);
                    }
                }
                None => groups.push((
                    i.method.clone(),
                    url.clone(),
                    json!({
                        "source": "miner",
                        "method": i.method,
                        "url": url,
                        "path": i.path,
                        "params": [],
                        "inputs": [input],
                        "flow": i.flow_id,
                    }),
                )),
            }
        }
        for (_, url, mut v) in groups {
            if endpoints.len() >= max {
                break;
            }
            let names: Vec<Value> = v["inputs"]
                .as_array()
                .map(|a| a.iter().map(|x| x["name"].clone()).collect())
                .unwrap_or_default();
            v["params"] = Value::Array(names);
            push_url(&url, &mut urls);
            endpoints.push(v);
        }
    }

    if wants("jsminer") && endpoints.len() < max && engine.require_module("jsminer").is_ok() {
        let items = engine.js_items(&JsItemQuery {
            kind: Some("endpoint"),
            host: Some(&host),
            limit: MAX_READ,
            ..Default::default()
        })?;
        let mut seen = BTreeSet::new();
        for it in items {
            if endpoints.len() >= max {
                break;
            }
            let extra: Value = serde_json::from_str(&it.extra).unwrap_or(Value::Null);
            let method = extra
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            // A path is joined to the script's origin; a full URL must be on
            // the host asked for. A placeholder in the path leaves the value
            // out; one in the query only drops the query.
            if it.value.starts_with("ws") {
                continue;
            }
            let (path_part, query) = match it.value.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (it.value.as_str(), None),
            };
            if path_part.contains('{') {
                continue;
            }
            let value = match query {
                Some(q) if !q.contains('{') => it.value.clone(),
                _ => path_part.to_string(),
            };
            let resolved = if value.starts_with('/') {
                oxytalon_crawl::Url::parse(&it.asset_url).and_then(|b| b.resolve(&value))
            } else {
                oxytalon_crawl::Url::parse(&value)
            };
            let Some(u) = resolved.filter(|u| u.host.eq_ignore_ascii_case(&host)) else {
                continue;
            };
            let url = u.to_string();
            if !under(&u.path) || !seen.insert(format!("{method} {url}")) {
                continue;
            }
            let path = u.path.clone();
            let params = query_names(&it.value);
            push_url(&url, &mut urls);
            endpoints.push(json!({
                "source": "jsminer",
                "method": method,
                "url": url,
                "path": path,
                "params": params,
                "flow": Value::Null,
            }));
        }
    }

    Ok(json!({
        "count": endpoints.len(),
        "urls": urls,
        "flows": flows,
        "endpoints": endpoints,
    }))
}

/// `scheme://host[:port]` and the request target.
fn origin_url(scheme: &str, host: &str, port: u16, target: &str) -> String {
    let default = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    if default {
        format!("{scheme}://{host}{target}")
    } else {
        format!("{scheme}://{host}:{port}{target}")
    }
}

/// The parameter names of a target's query.
fn query_names(target: &str) -> Vec<String> {
    let Some((_, q)) = target.split_once('?') else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for pair in q.split('&') {
        let name = pair.split('=').next().unwrap_or("");
        if !name.is_empty() && !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_query_names() {
        assert_eq!(
            origin_url("https", "a.test", 443, "/x?y=1"),
            "https://a.test/x?y=1"
        );
        assert_eq!(
            origin_url("http", "a.test", 8080, "/"),
            "http://a.test:8080/"
        );
        assert_eq!(query_names("/s?q=1&page=2&q=3"), ["q", "page"]);
        assert!(query_names("/s").is_empty());
        assert_eq!(limit(None), DEFAULT_LIMIT);
        assert_eq!(limit(Some(50_000)), MAX_READ);
    }
}
