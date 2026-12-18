//! Build an [`Api`] model from observed traffic, when there is no
//! description to import. Requests are grouped by method and
//! inferred route across every server seen (`/users/42` and `/users/9` become one
//! `GET /users/{id}` operation), so the authorization matrix and the
//! coverage view have operations to work with even for an undocumented API.
//!
//! This is pure: it reads a list of [`ObservedRequest`]s and returns a
//! model. Nothing here sends, stores or reads files. The caller gathers
//! the observations from captured flows and stores the result.

use std::collections::BTreeMap;

use crate::{
    Api, ApiKind, MAX_OPERATIONS, MAX_PARAMS, MODEL_VERSION, OpKind, Operation, Param, ParamLoc,
    Schema, Security, Server, infer_route, is_safe_method,
};

/// One request seen in the captured traffic, reduced to what inference
/// needs. The caller fills it from a flow's request line.
#[derive(Debug, Clone)]
pub struct ObservedRequest {
    /// Upper case. A method that is not a word is dropped.
    pub method: String,
    /// `http` or `https`.
    pub scheme: String,
    /// Lower case host.
    pub host: String,
    pub port: u16,
    /// The request path (no query), e.g. `/users/42`.
    pub path: String,
    /// The query parameter names seen (no values), in any order.
    pub query: Vec<String>,
    /// The response status, `None` when there was no response. A request
    /// that was not answered or was answered "not found" is no evidence of
    /// an operation and is left out (see [`is_evidence`]).
    pub status: Option<u16>,
    /// The flow this came from, so an operation can point back to a real
    /// captured request as its seed.
    pub flow_id: i64,
}

/// Statuses that say the route or method does not exist: not found, gone,
/// method not allowed and not implemented. A request answered with one of
/// them (typically a scanner's or content discovery's guess) is not an
/// operation of the API.
pub const NOT_AN_OPERATION: &[u16] = &[404, 405, 410, 501];

/// Whether a request with this response status shows an operation: it was
/// answered, and not with a [`NOT_AN_OPERATION`] status.
pub fn is_evidence(status: Option<u16>) -> bool {
    status.is_some_and(|s| s >= 100 && !NOT_AN_OPERATION.contains(&s))
}

/// A group's accumulating state: its query names and its newest flow.
struct OpAcc {
    method: String,
    route: String,
    query: BTreeMap<String, ()>,
    /// The highest flow id seen for the group (newest capture).
    seed_flow: i64,
}

/// Build an inferred model from observed requests. Operations are sorted
/// by server then route then method, so the model is stable whatever order
/// the flows arrive in. Each operation keeps the newest flow it was built
/// from as its seed. The returned `Vec<Option<i64>>` gives that seed flow
/// per operation, in operation order, for the caller to store.
pub fn infer_api(title: &str, reqs: &[ObservedRequest]) -> (Api, Vec<Option<i64>>) {
    // Group by method and inferred route only. An operation's key is
    // `METHOD route` and applies to every server of the model, so the same
    // route seen on two servers (`GET /` on port 80 and on 8180) is one
    // operation, not two with the same key.
    let mut groups: BTreeMap<(String, String), OpAcc> = BTreeMap::new();
    let mut servers: Vec<Server> = Vec::new();
    for r in reqs {
        let method = r.method.trim().to_ascii_uppercase();
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
            continue;
        }
        if r.host.is_empty() || !is_evidence(r.status) {
            continue;
        }
        let route = infer_route(&r.path);
        let server = Server {
            scheme: r.scheme.clone(),
            host: r.host.clone(),
            port: r.port,
            base_path: String::new(),
        };
        if !servers.contains(&server) {
            servers.push(server);
        }
        let key = (method.clone(), route.clone());
        let acc = groups.entry(key).or_insert_with(|| OpAcc {
            method: method.clone(),
            route: route.clone(),
            query: BTreeMap::new(),
            seed_flow: r.flow_id,
        });
        for name in &r.query {
            if !name.is_empty() && acc.query.len() < MAX_PARAMS {
                acc.query.insert(name.clone(), ());
            }
        }
        acc.seed_flow = acc.seed_flow.max(r.flow_id);
    }

    // Distinct servers, sorted.
    servers.sort_by(|a, b| {
        (a.host.as_str(), a.port, a.scheme.as_str()).cmp(&(
            b.host.as_str(),
            b.port,
            b.scheme.as_str(),
        ))
    });

    let mut operations = Vec::new();
    let mut seeds = Vec::new();
    for acc in groups.into_values().take(MAX_OPERATIONS) {
        let params: Vec<Param> = acc
            .query
            .into_keys()
            .map(|name| Param {
                name,
                location: ParamLoc::Query,
                required: false,
                deprecated: false,
                schema: Schema::default(),
            })
            .collect();
        operations.push(Operation {
            key: format!("{} {}", acc.method, acc.route),
            kind: OpKind::Http,
            method: acc.method.clone(),
            path: acc.route.clone(),
            operation_id: None,
            summary: None,
            tags: Vec::new(),
            safe: is_safe_method(&acc.method),
            deprecated: false,
            params,
            body: None,
            responses: Vec::new(),
            // Inference cannot tell who may call an operation; the
            // authorization matrix treats this as unspecified and still
            // compares identities against each other.
            security: Security::Unspecified,
            roles: Vec::new(),
        });
        seeds.push(Some(acc.seed_flow));
    }

    let api = Api {
        model_version: MODEL_VERSION,
        kind: ApiKind::Inferred,
        title: title.to_string(),
        version: None,
        servers,
        operations,
        schemas: BTreeMap::new(),
        security_schemes: BTreeMap::new(),
        graphql: None,
        grpc: None,
    };
    (api, seeds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, path: &str, query: &[&str], flow: i64) -> ObservedRequest {
        ObservedRequest {
            method: method.into(),
            scheme: "https".into(),
            host: "api.example".into(),
            port: 443,
            path: path.into(),
            query: query.iter().map(|s| s.to_string()).collect(),
            flow_id: flow,
            status: Some(200),
        }
    }

    #[test]
    fn ids_collapse_into_one_operation_with_its_query() {
        let reqs = vec![
            req("GET", "/users/42", &["expand"], 10),
            req("GET", "/users/9", &[], 20),
            req("GET", "/users/9/orders/3", &[], 30),
            req("POST", "/users", &[], 40),
        ];
        let (api, seeds) = infer_api("inferred", &reqs);
        assert_eq!(api.kind, ApiKind::Inferred);
        let keys: Vec<&str> = api.operations.iter().map(|o| o.key.as_str()).collect();
        assert!(keys.contains(&"GET /users/{id}"), "{keys:?}");
        assert!(keys.contains(&"GET /users/{id}/orders/{id}"), "{keys:?}");
        assert!(keys.contains(&"POST /users"), "{keys:?}");
        assert_eq!(api.operations.len(), 3, "{keys:?}");
        // The collapsed GET /users/{id} keeps its query name and is safe.
        let op = api
            .operations
            .iter()
            .find(|o| o.key == "GET /users/{id}")
            .unwrap();
        assert!(op.safe);
        assert_eq!(op.params.len(), 1);
        assert_eq!(op.params[0].name, "expand");
        assert_eq!(op.params[0].location, ParamLoc::Query);
        // POST is unsafe.
        assert!(
            !api.operations
                .iter()
                .find(|o| o.key == "POST /users")
                .unwrap()
                .safe
        );
        // A seed flow per operation, the newest in each group.
        assert_eq!(seeds.len(), api.operations.len());
        let users = api
            .operations
            .iter()
            .position(|o| o.key == "GET /users/{id}")
            .unwrap();
        assert_eq!(seeds[users], Some(20));
        api.check().unwrap();
    }

    #[test]
    fn one_route_on_several_servers_is_one_operation() {
        // The lab case: `GET /` on port 80 and on 8180, plain and TLS,
        // used to give two operations with the key `GET /` and the model
        // was refused.
        let mut reqs = Vec::new();
        for (i, (scheme, port)) in [("http", 80), ("http", 8180), ("https", 443)]
            .into_iter()
            .enumerate()
        {
            for (j, (path, query)) in [
                ("/", vec!["page"]),
                ("/", vec![]),
                ("/index.php", vec!["x"]),
            ]
            .into_iter()
            .enumerate()
            {
                reqs.push(ObservedRequest {
                    method: "GET".into(),
                    scheme: scheme.into(),
                    host: "192.168.56.102".into(),
                    port,
                    path: path.into(),
                    query: query.into_iter().map(String::from).collect(),
                    flow_id: (i * 10 + j) as i64,
                    status: Some(200),
                });
            }
        }
        let (api, seeds) = infer_api("inferred", &reqs);
        api.check().unwrap();
        let keys: Vec<&str> = api.operations.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(keys, ["GET /", "GET /index.php"]);
        assert_eq!(api.servers.len(), 3);
        // The newest flow of the merged group is the seed, and the query
        // names from every server are kept.
        assert_eq!(seeds, [Some(21), Some(22)]);
        assert_eq!(api.operations[0].params.len(), 1);
        assert_eq!(api.operations[0].params[0].name, "page");
    }

    #[test]
    fn distinct_servers_are_listed_and_junk_methods_dropped() {
        let reqs = vec![
            ObservedRequest {
                method: "GET".into(),
                scheme: "https".into(),
                host: "a.example".into(),
                port: 443,
                path: "/x".into(),
                query: vec![],
                flow_id: 1,
                status: Some(200),
            },
            ObservedRequest {
                method: "GET".into(),
                scheme: "http".into(),
                host: "b.example".into(),
                port: 80,
                path: "/y".into(),
                query: vec![],
                flow_id: 2,
                status: Some(200),
            },
            // A nonsense method is dropped.
            ObservedRequest {
                method: "PRI*".into(),
                scheme: "https".into(),
                host: "a.example".into(),
                port: 443,
                path: "/z".into(),
                query: vec![],
                flow_id: 3,
                status: Some(200),
            },
            // A hostless request is dropped.
            ObservedRequest {
                method: "GET".into(),
                scheme: "https".into(),
                host: "".into(),
                port: 443,
                path: "/w".into(),
                query: vec![],
                flow_id: 4,
                status: Some(200),
            },
        ];
        let (api, _) = infer_api("inferred", &reqs);
        assert_eq!(api.servers.len(), 2);
        assert_eq!(api.operations.len(), 2);
        assert_eq!(api.servers[0].host, "a.example");
        assert_eq!(api.servers[1].host, "b.example");
    }

    #[test]
    fn unanswered_and_not_found_requests_are_no_operations() {
        let mut reqs = vec![
            req("GET", "/users/1", &[], 1),
            // Content discovery's guesses, answered "not found".
            req("GET", "/twiki/bin/attach/Main/e5amvsoz0q8i", &[], 2),
            req("GET", "/backup.zip", &[], 3),
            // A documented-looking route that is gone, a refused method,
            // one not implemented, and one never answered.
            req("GET", "/old", &[], 4),
            req("DELETE", "/users/1", &[], 5),
            req("PATCH", "/users/1", &[], 6),
            req("GET", "/slow", &[], 7),
            // Answered, though not with success: still an operation.
            req("POST", "/login", &[], 8),
            req("GET", "/admin", &[], 9),
            req("GET", "/crash", &[], 10),
        ];
        for (r, s) in reqs.iter_mut().zip([
            Some(200),
            Some(404),
            Some(404),
            Some(410),
            Some(405),
            Some(501),
            None,
            Some(302),
            Some(403),
            Some(500),
        ]) {
            r.status = s;
        }
        let (api, seeds) = infer_api("inferred", &reqs);
        api.check().unwrap();
        let keys: Vec<&str> = api.operations.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(
            keys,
            ["GET /admin", "GET /crash", "GET /users/{id}", "POST /login"]
        );
        assert_eq!(seeds.len(), 4);
        // A route answered once "not found" and once with success keeps
        // the successful flow as its seed.
        let mut more = vec![
            req("GET", "/items/7", &[], 20),
            req("GET", "/items/8", &[], 21),
        ];
        more[1].status = Some(404);
        let (api, seeds) = infer_api("inferred", &more);
        assert_eq!(api.operations.len(), 1);
        assert_eq!(seeds, [Some(20)]);
        // Nothing but guesses: no operation and no server.
        let (api, _) = infer_api("inferred", &reqs[1..3]);
        assert!(api.operations.is_empty());
        assert!(api.servers.is_empty());
        assert!(is_evidence(Some(200)) && !is_evidence(Some(404)) && !is_evidence(None));
    }
}
