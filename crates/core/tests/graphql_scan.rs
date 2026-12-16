//! The API workbench's `graphql_scan` job end to end: a local GraphQL
//! server with no limits (introspection on, also over GET, stack traces in
//! its errors, a mutation that looks objects up before checking who may
//! change them) next to a hardened twin (introspection off, every limit
//! named in its errors, plain errors, "not authorised" first). The job
//! fetches and stores the first one's schema, raises each check's finding
//! there and nothing on the twin, sends mutations only when asked, stays in
//! scope, and an agent's scan waits for approval with nothing sent first.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_apimodel::graphql::checks::to_introspection;
use oxytalon_apimodel::graphql::parse_sdl;
use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::graphql_scan::{GraphqlScanReq, GraphqlScanSpec};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{Finding, FindingFilter, JobRecord, Store};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

const SDL: &str = r#"
type Query { user(id: ID!): User  now: String }
type User { id: ID!  name: String  friend: User }
type Mutation { deleteUser(id: ID!): Boolean  ping: String }
"#;

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 2;
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read one request: method, target, the Authorization header, body.
async fn read_request(c: &mut tokio::net::TcpStream) -> Option<(String, String, bool, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let auth = head.to_ascii_lowercase().contains("\r\nauthorization:");
    let mut first = head.split("\r\n").next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
    Some((method, target, auth, body))
}

/// The answer of the open server (`hardened` false) or its twin.
fn answer(hardened: bool, method: &str, target: &str, auth: bool, body: &str) -> (u16, Value) {
    let schema = parse_sdl(SDL).unwrap();
    if method == "GET" {
        let q = target
            .split_once("query=")
            .map(|(_, q)| url_decode(q))
            .unwrap_or_default();
        if q.contains("__schema") && !hardened {
            return (
                200,
                json!({"data": {"__schema": {"queryType": {"name": "Query"}}}}),
            );
        }
        return (
            405,
            json!({"errors": [{"message": "GET is not supported"}]}),
        );
    }
    let q = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("query").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default();
    let err = |m: &str| json!({"errors": [{"message": m}]});
    if q.contains("IntrospectionQuery") {
        return if hardened {
            (400, err("GraphQL introspection is not allowed"))
        } else {
            (200, json!({ "data": to_introspection(&schema) }))
        };
    }
    if q.contains("__typename(") || q.contains("oxyProbe0") {
        return if hardened {
            (400, err("Syntax Error: Expected Name, found <EOF>."))
        } else {
            (
                400,
                json!({"errors": [{"message": "Syntax Error", "extensions": {"exception": {"stacktrace": ["GraphQLError: Syntax Error", "    at syntaxError (/srv/app/node_modules/graphql/error/syntaxError.js:15:10)"]}}}]}),
            )
        };
    }
    if q.contains("oxyProbeDirective") {
        return if hardened {
            (400, err("Too many directives: at most 5"))
        } else {
            let errors: Vec<Value> = (0..50)
                .map(|_| json!({"message": "Unknown directive \"@oxyProbeDirective\"."}))
                .collect();
            (400, json!({ "errors": errors }))
        };
    }
    if q.contains("OxyDepth") {
        return if hardened {
            (400, err("Query depth 12 exceeds the maximum depth of 5"))
        } else {
            (200, json!({"data": {"user": null}}))
        };
    }
    if q.contains("OxyAliases") {
        return if hardened {
            (400, err("Too many aliases: at most 15"))
        } else {
            (200, json!({"data": {"a0": "2026-12-16"}}))
        };
    }
    if q.contains("OxyDuplicates") {
        return if hardened {
            (400, err("Query is too large"))
        } else {
            (200, json!({"data": {"__typename": "Query"}}))
        };
    }
    if q.contains("deleteUser") {
        // The open server looks the user up first, whoever asks.
        let _ = auth;
        return if hardened {
            (200, err("Not authorized"))
        } else {
            (
                200,
                json!({"data": {"deleteUser": null}, "errors": [{"message": "User 999999999 not found"}]}),
            )
        };
    }
    (200, json!({"data": {"__typename": "Query"}}))
}

async fn origin(hardened: bool) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let Some((method, target, auth, body)) = read_request(&mut c).await else {
                    return;
                };
                seen.lock()
                    .unwrap()
                    .push(format!("{method} {target} {body}"));
                let (status, v) = answer(hardened, &method, &target, auth, &body);
                let body = v.to_string();
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn engine(dir: &Path, ports: &[u16]) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap();
    let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":[{}]}}]}}"#,
        ports.join(",")
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn spec(port: u16) -> GraphqlScanSpec {
    let req = GraphqlScanReq {
        endpoint: format!("http://127.0.0.1:{port}/graphql"),
        rate: 1000.0,
        ..Default::default()
    };
    req.into_spec().unwrap()
}

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "graphql_scan {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn api_findings(engine: &Engine) -> Vec<Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_API.into()),
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_server_raises_each_check_and_a_hardened_twin_is_quiet() {
    let (port, seen) = origin(false).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);

    let p = e.preview_graphql_scan(&me(), &spec(port)).unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));
    assert!(!p.message.as_deref().unwrap().contains("OPT-IN"), "{p:?}");
    assert!(seen.lock().unwrap().is_empty());

    let j = e.start_graphql_scan(&me(), spec(port)).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let summary = done.summary.clone().unwrap();
    assert_eq!(summary["schema"], "introspection", "{summary:#}");
    let stored = summary["stored_api"]
        .as_i64()
        .expect("the schema is stored");
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("deleteUser")),
        "no mutation without mutation_authz"
    );

    let found = api_findings(&e);
    let mut checks: Vec<&str> = found.iter().map(|f| f.check_id.as_str()).collect();
    checks.sort();
    assert_eq!(
        checks,
        [
            "api/graphql/directive-overloading",
            "api/graphql/error-details",
            "api/graphql/introspection-get",
            "api/graphql/no-alias-limit",
            "api/graphql/no-depth-limit",
            "api/graphql/no-duplication-limit",
        ],
        "{summary:#}"
    );
    assert!(found.iter().all(|f| f.path == "/graphql"));
    assert_eq!(summary["new_findings"], 6);

    // Every request is a flow tagged to the job; audited start.
    let flows = e
        .query_flows("component:graphql", 10_000, None, false)
        .unwrap();
    assert_eq!(flows.flows.len() as u64, done.sent, "one flow per request");
    assert!(
        e.audit(50)
            .unwrap()
            .iter()
            .any(|a| a.action == "graphql_scan.start")
    );

    // Again on the stored model, with the mutation probe: the
    // unauthenticated identity gets "not found".
    let mut s = spec(port);
    s.api = stored;
    s.endpoint = String::new();
    s.mutation_authz = true;
    s.checks = vec![oxytalon_apimodel::graphql::checks::Check::Duplication];
    let p = e.preview_graphql_scan(&me(), &s).unwrap();
    let msg = p.message.clone().unwrap();
    assert!(
        msg.contains("OPT-IN") && msg.contains("deleteUser"),
        "{msg}"
    );
    let j = e.start_graphql_scan(&me(), s).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let summary = done.summary.unwrap();
    assert_eq!(summary["schema"], "stored");
    assert_eq!(
        summary["mutations"][0]["outcomes"][0], "unauthenticated: not_found",
        "{summary:#}"
    );
    let authz = api_findings(&e)
        .into_iter()
        .find(|f| f.check_id == "api/graphql/mutation-authz")
        .expect("the mutation finding");
    assert_eq!(authz.confidence, oxytalon_model::Confidence::Low);
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("deleteUser") && r.contains("999999999"))
    );

    // The hardened twin: introspection off, every limit named.
    let (twin, _) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[twin]);
    let mut s = spec(twin);
    s.mutation_authz = true;
    let j = e.start_graphql_scan(&me(), s).unwrap();
    let done = wait_done(&e, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    let summary = done.summary.unwrap();
    assert_eq!(summary["schema"], "none", "{summary:#}");
    assert_eq!(summary["checks"]["depth"], "skipped: no schema");
    let found = api_findings(&e);
    assert!(
        found.is_empty(),
        "the twin raised findings: {found:#?}\n{summary:#}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_scope_bad_specs_agents_and_the_module_switch() {
    let (port, seen) = origin(false).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), &[port]);

    // Another port is out of scope: refused, nothing reaches it.
    let (other, other_seen) = origin(false).await;
    let j = e.start_graphql_scan(&me(), spec(other)).unwrap();
    let done = wait_done(&e, j.id).await;
    assert!(done.refused >= 1, "{done:?}");
    assert!(other_seen.lock().unwrap().is_empty());
    assert!(api_findings(&e).is_empty());

    // Bad specs: no endpoint, an unknown check, an unknown identity.
    assert_eq!(
        e.start_graphql_scan(&me(), GraphqlScanSpec::default())
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    let req: GraphqlScanReq =
        serde_json::from_value(json!({"endpoint": "http://127.0.0.1:1/", "checks": ["nope"]}))
            .unwrap();
    assert_eq!(
        req.into_spec().unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let mut s = spec(port);
    s.mutation_authz = true;
    s.identities = vec!["nobody".into()];
    assert!(e.start_graphql_scan(&me(), s).is_err());

    // An agent waits for approval; nothing is sent before it.
    let agent = Origin::Agent("bot".into());
    e.set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let held = match e
        .perform(&agent, Action::GraphqlScanStart(Box::new(spec(port))))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "graphql_scan.start");
    assert!(held.cost > 5, "cost is the request count: {}", held.cost);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");

    // The workbench off refuses the scan.
    e.set_module_enabled(&me(), "api", false).unwrap();
    assert_eq!(
        e.start_graphql_scan(&me(), spec(port)).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}
