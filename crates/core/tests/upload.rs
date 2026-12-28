//! The `upload_scan` job end to end. A vulnerable upload server serves an
//! uploaded HTML marker back (served-active, judged from the response) and
//! "executes" a bypass script by making the out-of-band request its body asks
//! for (confirmed only by the OAST callback). A strict twin that rejects and
//! sanitises everything raises nothing. Also: the module switch, the preview
//! that sends nothing, and an agent scan held with nothing sent.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use oxytalon_active::Strength;
use oxytalon_core::active::ActiveTargetSel;
use oxytalon_core::oast::{OastConfig, OastProvider};
use oxytalon_core::upload::UploadSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope, Tier};
use oxytalon_net::Resolver;
use oxytalon_store::{Finding, FindingFilter, JobRecord, SOURCE_UPLOAD, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// The `filename="..."` of the first multipart part, and that part's body bytes.
fn multipart_file(req: &[u8]) -> Option<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(req);
    let boundary = {
        let at = text.find("boundary=")? + "boundary=".len();
        let rest = &text[at..];
        let end = rest.find(['\r', '\n', ';']).unwrap_or(rest.len());
        format!("--{}", &rest[..end])
    };
    let name_at = text.find("filename=\"")? + "filename=\"".len();
    let name_end = text[name_at..].find('"')? + name_at;
    let filename = text[name_at..name_end].to_string();
    // The part body runs from the blank line after its headers to the next
    // boundary.
    let hdr_end = req
        .windows(4)
        .enumerate()
        .skip(name_at)
        .find(|(_, w)| *w == b"\r\n\r\n")
        .map(|(i, _)| i + 4)?;
    let tail = &req[hdr_end..];
    let next = tail
        .windows(boundary.len())
        .position(|w| w == boundary.as_bytes())
        .unwrap_or(tail.len());
    // Drop the CRLF before the boundary.
    let mut end = next;
    if end >= 2 && &tail[end - 2..end] == b"\r\n" {
        end -= 2;
    }
    Some((filename, tail[..end].to_vec()))
}

fn content_type_for(name: &str) -> &'static str {
    if name.ends_with(".html") || name.ends_with(".htm") {
        "text/html"
    } else if name.ends_with(".svg") {
        "image/svg+xml"
    } else {
        "application/octet-stream"
    }
}

/// The `http://HOST/` the bypass body asks the server to fetch, if any.
/// The callback host and path from a `http://host/path` reference in a body.
/// In wildcard mode the id is in the host and the path is `/`; in path mode the
/// authority is plain and the id/token are the path, so a server running the
/// file must send the real path, not just `GET /`.
fn oob_target(body: &[u8]) -> Option<(String, String)> {
    let s = String::from_utf8_lossy(body);
    let at = s.find("http://")? + "http://".len();
    let rest = &s[at..];
    let end = rest.find('/').unwrap_or(rest.len());
    let host = rest[..end].to_string();
    let path = if end < rest.len() { &rest[end..] } else { "/" };
    let path = path.split(['?', '#', '"', ' ', '<']).next().unwrap_or("/");
    Some((host, path.to_string()))
}

/// A vulnerable upload origin. It stores files by basename under `/uploads/`,
/// links them in the upload response, and serves them back rendered. When
/// `oast` is set and a bypass script body asks for an out-of-band request, it
/// makes that request to the OAST HTTP listener (as a server running the file
/// would), which is the only proof of execution.
async fn origin(vulnerable: bool, oast: Option<Arc<OnceLock<SocketAddr>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let store: Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let store = store.clone();
            let oast = oast.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = &buf[..n];
                let line = String::from_utf8_lossy(req);
                let first = line.lines().next().unwrap_or("");
                let reply: Vec<u8> = if first.starts_with("POST /upload") {
                    if !vulnerable {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nrejected"
                            .to_vec()
                    } else if let Some((filename, body)) = multipart_file(req) {
                        let base = filename.rsplit(['/', '\\']).next().unwrap_or(&filename);
                        // A script body that asks for an out-of-band request:
                        // the server "runs" it and makes that request.
                        if let (Some((host, path)), Some(cell)) = (oob_target(&body), oast.as_ref())
                            && let Some(addr) = cell.get()
                            && let Ok(mut up) = tokio::net::TcpStream::connect(addr).await
                        {
                            let get = format!(
                                "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                            );
                            let _ = up.write_all(get.as_bytes()).await;
                            let mut sink = [0u8; 256];
                            let _ =
                                tokio::time::timeout(Duration::from_secs(2), up.read(&mut sink))
                                    .await;
                        }
                        store.lock().unwrap().insert(base.to_string(), body);
                        let link = format!(
                            "<html><body>stored <a href=\"/uploads/{base}\">here</a></body></html>"
                        );
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{link}",
                            link.len()
                        )
                        .into_bytes()
                    } else {
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                } else if let Some(rest) = first
                    .strip_prefix("GET /uploads/")
                    .and_then(|r| r.split(' ').next())
                {
                    let name = rest.split(['?', '#']).next().unwrap_or(rest).to_string();
                    let got = store.lock().unwrap().get(&name).cloned();
                    match got {
                        Some(bytes) => {
                            let ct = content_type_for(&name);
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(&bytes);
                            out
                        }
                        None => {
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                        }
                    }
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
                };
                let _ = sock.write_all(&reply).await;
            });
        }
    });
    port
}

fn engine(dir: &Path, ports: &[u16]) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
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

/// A multipart file-upload POST to the lab's `/upload`.
fn upload_request(port: u16) -> Vec<u8> {
    let boundary = "oxybound";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nJFIForiginal\r\n--{boundary}--\r\n"
    );
    format!(
        "POST /upload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn spec(port: u16, techniques: &[&str]) -> UploadSpec {
    UploadSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: upload_request(port),
            sni: None,
            http_version: None,
        },
        techniques: techniques.iter().map(|t| t.to_string()).collect(),
        strength: Strength::Low,
        rate: 1000.0,
        max_requests: 1000,
        timeout_ms: 10_000,
        ..UploadSpec::default()
    }
}

async fn run(engine: &Arc<Engine>, s: UploadSpec) -> JobRecord {
    let job = engine.start_upload_scan(&me(), s).unwrap();
    let start = Instant::now();
    loop {
        let j = engine.get_job(job.id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "scan still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn upload_findings(engine: &Engine) -> Vec<Finding> {
    engine
        .findings(&FindingFilter {
            source: Some(SOURCE_UPLOAD.into()),
            tiers: vec![
                Tier::Confirmed,
                Tier::Likely,
                Tier::Tentative,
                Tier::Refuted,
            ],
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn served_active_is_confirmed_and_the_strict_twin_is_quiet() {
    let vulnerable = origin(true, None).await;
    let safe = origin(false, None).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[vulnerable, safe]);

    // The strict twin rejects uploads and serves nothing back: no finding.
    let done = run(&engine, spec(safe, &["served-active"])).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(upload_findings(&engine).is_empty());

    // The vulnerable origin serves the HTML marker back rendered.
    let done = run(&engine, spec(vulnerable, &["served-active"])).await;
    assert_eq!(done.state, "done", "{done:?}");
    let found = upload_findings(&engine);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].check_id, "upload/served-active");
    // Judged from the response, so above tentative; never confirmed without OAST.
    assert_eq!(found[0].tier, Tier::Likely, "{:?}", found[0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_bypass_is_tentative_until_an_oast_callback_confirms_it() {
    let http_addr = Arc::new(OnceLock::new());
    let vulnerable = origin(true, Some(http_addr.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[vulnerable]);

    let cfg = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some("http://oast.test:8081".into()),
        listen: Some("127.0.0.1:0".into()),
        dns_domain: Some("oast.test".into()),
        dns_listen: Some("127.0.0.1:0".into()),
        ..OastConfig::default()
    };
    engine.configure_oast(&me(), cfg, None).unwrap();
    let status = engine.oast_status(true).await.unwrap();
    assert!(status.running, "{:?}", status.error);
    let listening: SocketAddr = status
        .listening
        .as_deref()
        .expect("the HTTP listener is bound")
        .parse()
        .unwrap();
    http_addr.set(listening).unwrap();

    let done = run(&engine, spec(vulnerable, &["extension-bypass"])).await;
    assert_eq!(done.state, "done", "{done:?}");
    let found = upload_findings(&engine);
    assert!(!found.is_empty(), "an extension-bypass finding is expected");
    let f = &found[0];
    assert_eq!(f.check_id, "upload/extension-bypass");
    // The vulnerable server made the out-of-band request, so the callback
    // confirms it.
    assert_eq!(f.tier, Tier::Confirmed, "{f:?}");
}

/// The same confirmation works when the self-hosted listener has no wildcard
/// domain: the correlation id is in the URL path, so each variant's token is a
/// path segment and the callback's path names it. This is the common lab setup
/// (a reachable IP, no DNS), where out-of-band upload techniques were skipped
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_bypass_is_confirmed_through_a_path_mode_callback() {
    let http_addr = Arc::new(OnceLock::new());
    let vulnerable = origin(true, Some(http_addr.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[vulnerable]);

    // No dns_domain and no wildcard: the listener runs in path mode, so the id
    // lands in the URL path (`http://oast.test:8081/{id}`), not the host.
    let cfg = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some("http://oast.test:8081".into()),
        listen: Some("127.0.0.1:0".into()),
        ..OastConfig::default()
    };
    engine.configure_oast(&me(), cfg, None).unwrap();
    let status = engine.oast_status(true).await.unwrap();
    assert!(status.running, "{:?}", status.error);
    let listening: SocketAddr = status
        .listening
        .as_deref()
        .expect("the HTTP listener is bound")
        .parse()
        .unwrap();
    http_addr.set(listening).unwrap();

    let done = run(&engine, spec(vulnerable, &["extension-bypass"])).await;
    assert_eq!(done.state, "done", "{done:?}");
    let found = upload_findings(&engine);
    assert!(!found.is_empty(), "an extension-bypass finding is expected");
    let f = &found[0];
    assert_eq!(f.check_id, "upload/extension-bypass");
    assert_eq!(
        f.tier,
        Tier::Confirmed,
        "a path-mode callback must confirm the finding: {f:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_module_switch_and_preview() {
    let vulnerable = origin(true, None).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[vulnerable]);

    // A preview sends nothing and stores no job.
    let preview = engine
        .preview_upload_scan(&me(), &spec(vulnerable, &["served-active"]))
        .unwrap();
    assert_eq!(preview.id, 0);
    assert_eq!(preview.state, "preview");
    assert!(preview.total > 0);
    assert!(upload_findings(&engine).is_empty());

    // With the module off, the scan is refused and nothing runs.
    engine.set_module_enabled(&me(), "upload", false).unwrap();
    let err = engine
        .start_upload_scan(&me(), spec(vulnerable, &["served-active"]))
        .unwrap_err();
    assert!(
        err.message.contains("upload"),
        "module refusal should name the module: {err:?}"
    );
}
