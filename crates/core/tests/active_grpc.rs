//! Protobuf insertion points end to end: an h2c gRPC origin builds a SQL
//! query from a request message's string field and answers a broken one
//! with the database error in `grpc-message`. A captured call is scanned;
//! the SQL injection finding names the field (`protobuf:1`), the error is
//! read from the trailers-only answer, a safe twin is quiet, and with
//! `protobuf: false` nothing is attacked in the body.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_active::{PointOptions, Policy, RuleSetting};
use oxytalon_core::active::{ActiveLimits, ActiveSpec, ActiveTargetSel};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_grpc::raw::{RawValue, decode, put_varint};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{HttpVersion, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// `{1: name, 2: 7}`, framed.
fn request_body(name: &str) -> Vec<u8> {
    let mut m = vec![0x0a];
    put_varint(name.len() as u64, &mut m);
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(&[0x10, 0x07]);
    oxytalon_grpc::frame::frame(0, &m)
}

/// Field 1 of the first message of a framed body.
fn name_of(body: &[u8]) -> Option<String> {
    let frames = oxytalon_grpc::frame::split_frames(body, &Default::default());
    let f = frames.frames.first()?;
    let fields = decode(&f.data, &Default::default()).ok()?;
    fields
        .iter()
        .find(|f| f.number == 1)
        .and_then(|f| match &f.value {
            RawValue::String { value } => Some(value.clone()),
            _ => None,
        })
}

/// An h2c gRPC server for `/lab.Users/Get`. Vulnerable: a name holding an
/// odd number of quotes breaks its "query" and the answer is trailers-only
/// with the MySQL error in `grpc-message` (percent-encoded, as gRPC does).
async fn origin(vulnerable: bool) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(c).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let mut got = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            got.extend_from_slice(&chunk);
                        }
                        let name = name_of(&got).unwrap_or_default();
                        seen.lock().unwrap().push(name.clone());
                        let broken = vulnerable && name.matches('\'').count() % 2 == 1;
                        if broken {
                            let msg = format!(
                                "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near %27{}%27 at line 1",
                                name.replace('%', "%25").replace('\'', "%27")
                            );
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "13")
                                .header("grpc-message", msg)
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(resp, true);
                            return;
                        }
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let Ok(mut send) = respond.send_response(resp, false) else {
                            return;
                        };
                        // `{1: "user"}`: the same answer whatever was asked.
                        let out = oxytalon_grpc::frame::frame(0, b"\x0a\x04user");
                        let _ = send.send_data(out.into(), false);
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        let _ = send.send_trailers(trailers);
                    });
                }
            });
        }
    });
    (port, seen)
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::Static(Default::default()),
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn spec(port: u16, points: PointOptions) -> ActiveSpec {
    let mut policy = Policy {
        enabled: false,
        ..Policy::default()
    };
    policy.rules.insert(
        "active/sql-injection".into(),
        RuleSetting {
            enabled: Some(true),
            ..Default::default()
        },
    );
    let request = [
        format!(
            ":method: POST\r\n:scheme: http\r\n:authority: 127.0.0.1:{port}\r\n:path: /lab.Users/Get\r\ncontent-type: application/grpc\r\nte: trailers\r\n\r\n"
        )
        .into_bytes(),
        request_body("alice"),
    ]
    .concat();
    ActiveSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request,
            sni: None,
            http_version: Some(HttpVersion::Http2),
        },
        policy,
        points,
        limits: ActiveLimits {
            concurrency: 8,
            rate_per_s: 1000.0,
            max_requests: 20_000,
            per_host: 20_000,
            timeout_ms: 10_000,
            max_duration_ms: None,
        },
        record_all: false,
        session: None,
        found_inputs: false,
        scan_forms: false,
        verification: oxytalon_core::active::VerifyLevel::Off,
        pool: None,
    }
}

async fn scan(engine: &Arc<Engine>, s: ActiveSpec) -> JobRecord {
    let job = engine.start_active(&me(), s).unwrap();
    let start = Instant::now();
    loop {
        let j = engine.get_job(job.id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "scan still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn active_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_ACTIVE.into()),
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protobuf_fields_are_attacked_over_grpc_and_the_safe_twin_is_quiet() {
    let (port, seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let done = scan(&e, spec(port, PointOptions::default())).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!(done.refused, 0, "{done:?}");
    // The payloads arrived inside the protobuf field, decodable.
    assert!(
        seen.lock().unwrap().iter().any(|n| n.contains('\'')),
        "{:?}",
        seen.lock().unwrap()
    );
    let finds = active_findings(&e);
    let sql = finds
        .iter()
        .find(|f| f.check_id == "active/sql-injection")
        .unwrap_or_else(|| panic!("no SQLi: {finds:#?}"));
    assert_eq!(sql.param.as_deref(), Some("protobuf:1"), "{sql:?}");
    assert!(
        !finds
            .iter()
            .any(|f| f.param.as_deref() == Some("protobuf:2")),
        "the number field is not injectable here: {finds:#?}"
    );

    // The safe twin answers every call alike.
    let (safe_port, safe_seen) = origin(false).await;
    let dir2 = tempfile::tempdir().unwrap();
    let safe = engine(dir2.path(), safe_port);
    let done = scan(&safe, spec(safe_port, PointOptions::default())).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert!(safe_seen.lock().unwrap().len() > 1);
    let quiet = active_findings(&safe);
    assert!(quiet.is_empty(), "safe twin raised findings: {quiet:#?}");

    // Protobuf points off: the body is not attacked.
    let (port3, seen3) = origin(true).await;
    let dir3 = tempfile::tempdir().unwrap();
    let off = engine(dir3.path(), port3);
    let opts = PointOptions {
        protobuf: false,
        ..Default::default()
    };
    let done = scan(&off, spec(port3, opts)).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert!(
        seen3.lock().unwrap().iter().all(|n| n == "alice"),
        "{:?}",
        seen3.lock().unwrap()
    );
    assert!(active_findings(&off).is_empty());
}
