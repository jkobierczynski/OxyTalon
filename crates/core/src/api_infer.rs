//! Build an API model from captured traffic, for an API with no
//! description to import. Groups in-scope request lines by
//! method and inferred route (`/users/42` and `/users/9` →
//! `GET /users/{id}`), stores the result as an `inferred` model, and
//! matches the flows against it so the coverage view and the authorization
//! matrix have operations to work with. Requests answered "not found"
//! (404, 405, 410, 501) or not at all, the tools' own probes and content
//! discovery's guesses that found nothing are left out. Sends nothing.

use serde::Deserialize;
use serde_json::{Value, json};

use oxytalon_apimodel::infer::{ObservedRequest, infer_api, is_evidence};
use oxytalon_model::{Error, Origin};

use crate::Engine;
use crate::apis::{MODULE, TOOL_SOURCES, new_api};

/// Build a model from captured traffic.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InferApiSpec {
    /// A title for the model (default `Inferred from traffic`).
    pub title: Option<String>,
    /// Only build from flows to these hosts (`host` or `host:port`, IPv6
    /// in brackets with a port); empty means every host that has in-scope
    /// traffic.
    pub hosts: Vec<String>,
    /// Walk at most this many recent flows (0 = a default of 20,000).
    pub limit: u32,
}

/// Components whose requests are never evidence of an operation: the
/// tools' own probes, and the verifier's controls (random sibling names).
fn is_probe(component: &str) -> bool {
    TOOL_SOURCES.contains(&component) || component == "verify"
}

/// The query parameter names of a request target, in order, without values.
fn query_names(target: &str) -> Vec<String> {
    let Some(q) = target.split_once('?').map(|(_, q)| q) else {
        return Vec::new();
    };
    let q = q.split('#').next().unwrap_or(q);
    let mut out = Vec::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let name = pair.split('=').next().unwrap_or(pair);
        if !name.is_empty() && !out.iter().any(|n: &String| n == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// A host filter as typed: `app`, `app:8180`, `[::1]:8080` or `::1`.
/// The host is lower-cased; a port, when given, narrows to that port.
fn host_filter(raw: &str) -> Result<(String, Option<u16>), Error> {
    let bad = || Error::invalid(format!("host filter {raw:?}: expected HOST or HOST:PORT"));
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        // Bracketed IPv6, with or without a port.
        let (h, after) = rest.split_once(']').ok_or_else(bad)?;
        match after {
            "" => (h, None),
            p => (h, Some(p.strip_prefix(':').ok_or_else(bad)?)),
        }
    } else {
        match raw.rsplit_once(':') {
            // More than one colon and no brackets: a bare IPv6 address.
            Some((h, _)) if h.contains(':') => (raw, None),
            Some((h, p)) => (h, Some(p)),
            None => (raw, None),
        }
    };
    if host.is_empty() {
        return Err(bad());
    }
    let port = match port {
        Some(p) => Some(p.parse::<u16>().ok().filter(|&p| p != 0).ok_or_else(bad)?),
        None => None,
    };
    Ok((host.to_ascii_lowercase(), port))
}

impl Engine {
    /// Build and store an inferred model, then match the flows against it.
    /// Returns the new model's summary as JSON. Audited `api.create` (and
    /// `api.rematch` for the matching pass).
    pub fn infer_api(&self, actor: &Origin, spec: &InferApiSpec) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let limit = if spec.limit == 0 {
            20_000
        } else {
            spec.limit.min(200_000)
        };
        let servers: Vec<(String, Option<u16>)> = spec
            .hosts
            .iter()
            .map(|h| h.trim())
            .filter(|h| !h.is_empty())
            .map(host_filter)
            .collect::<Result<_, _>>()?;

        let ids = self.reader().flow_ids_for_servers(&servers, limit)?;
        // Content discovery guesses names: only the ones it found count.
        let discovered = self.reader().job_result_flow_ids("discover")?;
        let mut reqs: Vec<ObservedRequest> = Vec::new();
        let (mut probes, mut guesses, mut not_found) = (0u64, 0u64, 0u64);
        for &fid in &ids {
            // Leave out the tools' own probes: the model describes the app,
            // not what a scan sent at it.
            match self.reader().flow_component(fid) {
                Ok(Some(c)) if is_probe(&c) => {
                    probes += 1;
                    continue;
                }
                Ok(Some(c)) if c == "discover" && !discovered.contains(&fid) => {
                    guesses += 1;
                    continue;
                }
                _ => {}
            }
            let Ok(flow) = self.reader().flow(fid) else {
                continue;
            };
            // Only requests whose host is in scope on the live scope.
            let in_scope = flow
                .ip
                .map(|ip| {
                    self.connector
                        .decide(&flow.host, ip, flow.port, Some(&flow.path))
                        .allowed
                })
                .unwrap_or(false);
            if !in_scope {
                continue;
            }
            // A request answered "not found" (or not at all) shows no
            // operation: scanners' and crawlers' misses stay out.
            if !is_evidence(flow.status) {
                not_found += 1;
                continue;
            }
            reqs.push(ObservedRequest {
                method: flow.method.clone(),
                scheme: flow.scheme.as_str().to_string(),
                host: flow.host.clone(),
                port: flow.port,
                path: flow.path.clone(),
                query: query_names(&flow.target),
                flow_id: fid,
                status: flow.status,
            });
        }
        if reqs.is_empty() {
            return Err(Error::invalid(
                "no in-scope captured traffic answered by the app to infer an \
                 API from (crawl or proxy the app first; requests answered \
                 \"not found\" and the tools' probes do not count)",
            ));
        }

        let title = spec
            .title
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or("Inferred from traffic")
            .to_string();
        let (api, seeds) = infer_api(&title, &reqs);
        api.check()?;
        let sha = crate::jobs::sha256_hex(
            serde_json::to_string(&api)
                .map_err(|e| Error::internal(e.to_string()))?
                .as_bytes(),
        );
        // record_inferred_api takes the seeds separately; op.seed is unused.
        let new = new_api(&api, sha, |_| None)?;
        let summary = self.store().record_inferred_api(actor, &new, &seeds)?;

        // Match the traffic against the new model so coverage and the
        // authorization matrix see per-identity flows.
        self.api_models_changed();
        let matched = self.rematch_api(actor, summary.id, limit)?;

        Ok(json!({
            "id": summary.id,
            "title": summary.title,
            "kind": summary.kind,
            "operations": summary.operations,
            "servers": api.servers.iter().map(|s| json!({
                "scheme": s.scheme,
                "host": s.host,
                "port": s.port,
            })).collect::<Vec<_>>(),
            "from_flows": reqs.len(),
            "left_out": {
                "tool_probes": probes,
                "discovery_misses": guesses,
                "not_found": not_found,
            },
            "matched": matched["matched"],
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::{host_filter, query_names};

    #[test]
    fn host_filters_take_an_optional_port() {
        assert_eq!(host_filter("App.Test").unwrap(), ("app.test".into(), None));
        assert_eq!(
            host_filter("192.168.56.102:8180").unwrap(),
            ("192.168.56.102".into(), Some(8180))
        );
        assert_eq!(
            host_filter("[::1]:8080").unwrap(),
            ("::1".into(), Some(8080))
        );
        assert_eq!(host_filter("[::1]").unwrap(), ("::1".into(), None));
        assert_eq!(host_filter("::1").unwrap(), ("::1".into(), None));
        assert!(host_filter("app:x").is_err());
        assert!(host_filter("app:0").is_err());
        assert!(host_filter(":80").is_err());
    }

    #[test]
    fn query_names_are_taken_without_values() {
        assert_eq!(query_names("/x?a=1&b=2&a=3"), ["a", "b"]);
        assert_eq!(query_names("/x"), Vec::<String>::new());
        assert_eq!(query_names("/x?flag&y=1#frag"), ["flag", "y"]);
    }
}
