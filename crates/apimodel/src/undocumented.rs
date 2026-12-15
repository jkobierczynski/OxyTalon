//! Candidate requests for undocumented endpoints, built from a model.
//!
//! [`candidates`] lists what a bounded probe (the `api_undocumented` job)
//! should try next to what the description documents, in this order:
//!
//! - **methods**: other methods on documented paths (`OPTIONS`, then `GET`
//!   or `HEAD` where the path documents no read; `POST`, `PUT`, `PATCH` and
//!   `DELETE` only when unsafe methods are included);
//! - **versions**: a version segment (`/v1`) moved to its neighbours and to
//!   `beta`, `internal` and `admin`;
//! - **actions**: the description's own nouns (first path segments) with
//!   common actions (`export`, `search`, `count`, `bulk`, `me`, `debug`);
//! - **suffixes**: `.json` and `.xml` after documented read paths;
//! - **descriptions**: old API description documents (`swagger.json`,
//!   `/v2/api-docs`, `openapi.yaml`, `/graphql`, ...).
//!
//! Anything the model documents is left out. Path parameters are filled
//! with the parameter's example, else `1`. Pure: judging the answers is
//! the engine's (with `oxytalon_compare::notfound`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{Api, Match, OpKind, Operation, ParamLoc};

/// Most candidates one call builds.
pub const MAX_CANDIDATES: usize = 5000;

/// Which list a candidate comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateKind {
    Method,
    Version,
    Action,
    Suffix,
    Description,
}

impl CandidateKind {
    pub const ALL: [CandidateKind; 5] = [
        CandidateKind::Method,
        CandidateKind::Version,
        CandidateKind::Action,
        CandidateKind::Suffix,
        CandidateKind::Description,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CandidateKind::Method => "method",
            CandidateKind::Version => "version",
            CandidateKind::Action => "action",
            CandidateKind::Suffix => "suffix",
            CandidateKind::Description => "description",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s.trim())
    }
}

/// One request to try.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub kind: CandidateKind,
    /// Upper case.
    pub method: String,
    /// The path from the root, base path included, no query.
    pub path: String,
    /// The documented operation (or path) it was built from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The method does not change state.
    pub safe: bool,
}

/// What to build.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Empty: every kind.
    pub kinds: Vec<CandidateKind>,
    /// Also `POST`, `PUT`, `PATCH` and `DELETE` on documented paths.
    pub include_unsafe: bool,
    /// 0: [`MAX_CANDIDATES`].
    pub max: usize,
}

const ACTIONS: [&str; 6] = ["export", "search", "count", "bulk", "me", "debug"];
const ROOT_ACTIONS: [&str; 2] = ["me", "debug"];
const VERSION_WORDS: [&str; 3] = ["beta", "internal", "admin"];
const SUFFIXES: [&str; 2] = [".json", ".xml"];
const DESCRIPTIONS: [&str; 11] = [
    "swagger.json",
    "swagger.yaml",
    "openapi.json",
    "openapi.yaml",
    "api-docs",
    "v2/api-docs",
    "v3/api-docs",
    "swagger-ui.html",
    "swagger/index.html",
    "graphql",
    ".well-known/openapi.json",
];
const UNSAFE_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

/// A path parameter's value: its example (a string or a number), else `1`.
fn param_value(op: &Operation, name: &str) -> String {
    op.params
        .iter()
        .find(|p| p.location == ParamLoc::Path && p.name == name)
        .and_then(|p| p.schema.example.as_ref())
        .and_then(|v| match v {
            serde_json::Value::String(s) if !s.is_empty() && !s.contains(['/', '?', '#']) => {
                Some(s.clone())
            }
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_else(|| "1".to_string())
}

/// The template with every `{param}` filled.
pub fn fill(op: &Operation) -> String {
    let mut out = String::with_capacity(op.path.len());
    let mut rest = op.path.as_str();
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let Some(close) = rest[open..].find('}') else {
            out.push_str(&rest[open..]);
            return out;
        };
        out.push_str(&param_value(op, &rest[open + 1..open + close]));
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out
}

fn join(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    if path.is_empty() {
        if base.is_empty() {
            "/".into()
        } else {
            base.into()
        }
    } else {
        format!("{base}/{path}")
    }
}

/// The first literal segment of a template (`/pets/{id}` → `pets`).
fn noun(template: &str) -> Option<&str> {
    template
        .split('/')
        .find(|s| !s.is_empty())
        .filter(|s| !s.contains('{') && !s.contains('.') && s.len() <= 64)
}

fn version_of(seg: &str) -> Option<u32> {
    let n = seg.strip_prefix(['v', 'V'])?;
    if n.is_empty() || n.len() > 3 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

struct Builder<'a> {
    api: &'a Api,
    router: crate::Router,
    seen: BTreeSet<(String, String)>,
    out: Vec<Candidate>,
    max: usize,
}

impl Builder<'_> {
    fn push(&mut self, kind: CandidateKind, method: &str, path: String, from: Option<&str>) {
        if self.out.len() >= self.max {
            return;
        }
        let method = method.to_ascii_uppercase();
        // A documented literal path is left out; one a parameter would
        // swallow (`/pets/export` against `/pets/{id}`) is still tried.
        if kind != CandidateKind::Method
            && matches!(self.router.route(&method, &path), Match::Operation { params, .. } if params.is_empty())
        {
            return;
        }
        if kind == CandidateKind::Method
            && !matches!(
                self.router.route(&method, &path),
                Match::MethodNotDocumented { .. }
            )
        {
            return;
        }
        if !self.seen.insert((method.clone(), path.clone())) {
            return;
        }
        let safe = crate::is_safe_method(&method);
        self.out.push(Candidate {
            kind,
            method,
            path,
            from: from.map(str::to_string),
            safe,
        });
    }
}

/// The candidates for one server whose base path is `base_path` (`/api`,
/// or empty for the root).
pub fn candidates(api: &Api, base_path: &str, opts: &Options) -> Vec<Candidate> {
    let wants = |k: CandidateKind| opts.kinds.is_empty() || opts.kinds.contains(&k);
    let mut b = Builder {
        api,
        router: api.router(),
        seen: BTreeSet::new(),
        out: Vec::new(),
        max: if opts.max == 0 {
            MAX_CANDIDATES
        } else {
            opts.max.min(MAX_CANDIDATES)
        },
    };
    let http: Vec<&Operation> = b
        .api
        .operations
        .iter()
        .filter(|o| o.kind == OpKind::Http)
        .collect();

    // Documented paths with their methods, in the description's order.
    let mut paths: Vec<(&str, BTreeSet<String>, &Operation)> = Vec::new();
    for op in &http {
        let text = op.path.trim_end_matches('/');
        match paths.iter_mut().find(|(t, _, _)| *t == text) {
            Some((_, methods, _)) => {
                methods.insert(op.method.to_ascii_uppercase());
            }
            None => paths.push((text, BTreeSet::from([op.method.to_ascii_uppercase()]), op)),
        }
    }

    if wants(CandidateKind::Method) {
        for (text, methods, op) in &paths {
            let path = join(base_path, &fill(op));
            let from = Some(*text);
            if !methods.contains("OPTIONS") {
                b.push(CandidateKind::Method, "OPTIONS", path.clone(), from);
            }
            if !methods.contains("GET") {
                b.push(CandidateKind::Method, "GET", path.clone(), from);
                if !methods.contains("HEAD") {
                    b.push(CandidateKind::Method, "HEAD", path.clone(), from);
                }
            }
            if opts.include_unsafe {
                for m in UNSAFE_METHODS {
                    if !methods.contains(m) {
                        b.push(CandidateKind::Method, m, path.clone(), from);
                    }
                }
            }
        }
    }

    let reads: Vec<&Operation> = http
        .iter()
        .copied()
        .filter(|o| o.method.eq_ignore_ascii_case("GET"))
        .collect();

    if wants(CandidateKind::Version) {
        for op in &reads {
            let full = join(base_path, &fill(op));
            let segs: Vec<&str> = full.split('/').collect();
            for (i, seg) in segs.iter().enumerate() {
                let Some(n) = version_of(seg) else {
                    continue;
                };
                let mut alts: Vec<String> = vec![format!("v{}", n + 1), format!("v{}", n + 2)];
                if n > 1 {
                    alts.push(format!("v{}", n - 1));
                }
                if n != 0 {
                    alts.push(format!("v{}", 0));
                }
                alts.extend(VERSION_WORDS.iter().map(|w| w.to_string()));
                for alt in alts {
                    let mut s = segs.clone();
                    s[i] = &alt;
                    let path = s.join("/");
                    b.push(CandidateKind::Version, "GET", path, Some(&op.key));
                }
                break;
            }
        }
    }

    if wants(CandidateKind::Action) {
        let mut nouns: Vec<&str> = Vec::new();
        for op in &http {
            if let Some(n) = noun(&op.path)
                && !nouns.contains(&n)
            {
                nouns.push(n);
            }
        }
        for n in &nouns {
            for a in ACTIONS {
                b.push(
                    CandidateKind::Action,
                    "GET",
                    join(base_path, &format!("{n}/{a}")),
                    Some(n),
                );
            }
        }
        for a in ROOT_ACTIONS {
            b.push(CandidateKind::Action, "GET", join(base_path, a), None);
        }
    }

    if wants(CandidateKind::Suffix) {
        for op in &reads {
            let last = op
                .path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("");
            if last.is_empty() || last.contains(['{', '.']) {
                continue;
            }
            for s in SUFFIXES {
                let path = format!("{}{s}", join(base_path, &fill(op)));
                b.push(CandidateKind::Suffix, "GET", path, Some(&op.key));
            }
        }
    }

    if wants(CandidateKind::Description) {
        let mut roots = vec![base_path.trim_end_matches('/').to_string()];
        if !roots[0].is_empty() {
            roots.push(String::new());
        }
        for root in roots {
            for d in DESCRIPTIONS {
                b.push(CandidateKind::Description, "GET", join(&root, d), None);
            }
        }
    }

    b.out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openapi::from_openapi;

    fn api() -> Api {
        let doc = serde_json::json!({
            "openapi": "3.0.3",
            "info": {"title": "Pets", "version": "1"},
            "servers": [{"url": "https://api.test/api/v1"}],
            "paths": {
                "/pets": {
                    "get": {"responses": {"200": {"description": "ok"}}},
                    "post": {"responses": {"201": {"description": "made"}}}
                },
                "/pets/{petId}": {
                    "parameters": [{"name": "petId", "in": "path", "required": true,
                                    "schema": {"type": "integer"}, "example": 7}],
                    "get": {"responses": {"200": {"description": "ok"}}}
                },
                "/orders/{id}/cancel": {
                    "post": {"responses": {"200": {"description": "ok"}}}
                },
                "/swagger.json": {
                    "get": {"responses": {"200": {"description": "the description"}}}
                }
            }
        });
        from_openapi(&doc).unwrap().api
    }

    fn has(c: &[Candidate], kind: CandidateKind, method: &str, path: &str) -> bool {
        c.iter()
            .any(|x| x.kind == kind && x.method == method && x.path == path)
    }

    #[test]
    fn candidates_cover_every_kind_and_skip_what_is_documented() {
        let a = api();
        let c = candidates(&a, "/api/v1", &Options::default());
        use CandidateKind::*;
        // Methods: a read on a write-only path, OPTIONS everywhere; no
        // unsafe ones unless asked.
        assert!(has(&c, Method, "GET", "/api/v1/orders/1/cancel"));
        assert!(has(&c, Method, "HEAD", "/api/v1/orders/1/cancel"));
        assert!(has(&c, Method, "OPTIONS", "/api/v1/pets/7"));
        assert!(!c.iter().any(|x| x.method == "DELETE"));
        // GET /pets is documented: never a candidate.
        assert!(!has(&c, Method, "GET", "/api/v1/pets"));
        // Versions, from the example-filled path.
        assert!(has(&c, Version, "GET", "/api/v2/pets"));
        assert!(has(&c, Version, "GET", "/api/v3/pets/7"));
        assert!(has(&c, Version, "GET", "/api/internal/pets"));
        assert!(has(&c, Version, "GET", "/api/v0/pets"));
        // Nouns with actions.
        assert!(has(&c, Action, "GET", "/api/v1/pets/export"));
        assert!(has(&c, Action, "GET", "/api/v1/orders/count"));
        assert!(has(&c, Action, "GET", "/api/v1/me"));
        // Suffixes on literal read paths only.
        assert!(has(&c, Suffix, "GET", "/api/v1/pets.json"));
        assert!(!c.iter().any(|x| x.path.starts_with("/api/v1/pets/7.")));
        // Description documents, under the base and the root; the
        // documented one left out.
        assert!(has(&c, Description, "GET", "/api/v1/v2/api-docs"));
        assert!(has(&c, Description, "GET", "/openapi.yaml"));
        assert!(!has(&c, Description, "GET", "/api/v1/swagger.json"));
        // No duplicates.
        let mut keys: Vec<_> = c.iter().map(|x| (&x.method, &x.path)).collect();
        let n = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), n);
        assert!(c.iter().all(|x| x.safe));
    }

    #[test]
    fn unsafe_methods_kinds_and_the_cap() {
        let a = api();
        let c = candidates(
            &a,
            "/api/v1",
            &Options {
                include_unsafe: true,
                ..Default::default()
            },
        );
        assert!(has(&c, CandidateKind::Method, "DELETE", "/api/v1/pets/7"));
        assert!(!has(&c, CandidateKind::Method, "POST", "/api/v1/pets"));
        assert!(c.iter().any(|x| !x.safe));
        let only = candidates(
            &a,
            "/api/v1",
            &Options {
                kinds: vec![CandidateKind::Suffix],
                ..Default::default()
            },
        );
        assert!(only.iter().all(|x| x.kind == CandidateKind::Suffix));
        assert!(!only.is_empty());
        let capped = candidates(
            &a,
            "/api/v1",
            &Options {
                max: 3,
                ..Default::default()
            },
        );
        assert_eq!(capped.len(), 3);
        assert_eq!(CandidateKind::parse("action"), Some(CandidateKind::Action));
        assert_eq!(CandidateKind::parse("nope"), None);
    }
}
