//! The `smuggle_scan` job end to end against a local lab that fakes a CL.TE
//! desync over real sockets: its timing probe hangs (the back-end waits for
//! bytes that never arrive) and, on a connection that has just carried an
//! attack request, a follow-up `GET` draws a different response than the clean
//! baseline. A safe twin answers every request the same way at once. The scan
//! confirms the vulnerable endpoint (a `smuggle/cl.te` finding, source
//! `smuggle`, CWE-444, every probe a `component:smuggle` flow), stays in
//! scope, needs the `smuggler` module, and an agent's scan waits for approval
//! with nothing sent before it.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::active::ActiveTargetSel;
use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::smuggle::SmuggleSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, HttpVersion, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Seen = Arc<Mutex<Vec<String>>>;

async fn read_message(c: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    // Return once we have a full head; the whole request (head + body) arrives
    // in one write, so the body rides along in the same buffer.
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            // Drain anything already buffered past the head too.
            let msg = std::mem::take(buf);
            let _ = i;
            return Some(msg);
        }
        let mut chunk = [0u8; 8192];
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn method_of(msg: &[u8]) -> &str {
    msg.split(|&b| b == b' ')
        .next()
        .and_then(|m| std::str::from_utf8(m).ok())
        .unwrap_or("")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A lab origin. When `vulnerable`, the CL.TE timing probe hangs and a
/// follow-up `GET` after an attack request on the same connection gets a
/// different response; otherwise every request gets the same `200 BASE`.
async fn origin(vulnerable: bool) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let poisoned = AtomicBool::new(false);
                let mut buf = Vec::new();
                while let Some(msg) = read_message(&mut c, &mut buf).await {
                    seen.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&msg[..msg.len().min(40)]).into_owned());
                    // The CL.TE timing payload: the back-end waits for a chunk
                    // that never comes.
                    if vulnerable && contains(&msg, b"1\r\nA\r\nX") {
                        tokio::time::sleep(Duration::from_millis(1200)).await;
                        return;
                    }
                    // The CL.TE attack smuggles a leading `G`: answer it, then
                    // the next request on this connection is corrupted.
                    if vulnerable && contains(&msg, b"0\r\n\r\nG") {
                        poisoned.store(true, Ordering::SeqCst);
                        let _ = c
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                                  Content-Length: 2\r\n\r\nOK",
                            )
                            .await;
                        continue;
                    }
                    let resp = if method_of(&msg) == "GET" && poisoned.load(Ordering::SeqCst) {
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n\
                         Content-Length: 6\r\nConnection: close\r\n\r\nDESYNC"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                         Content-Length: 4\r\nConnection: close\r\n\r\nBASE"
                    };
                    let _ = c.write_all(resp.as_bytes()).await;
                    if resp.contains("Connection: close") {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

// ---- HTTP/2-downgrade lab (cleartext h2c, so the test needs no TLS) ----

fn h2_frame(typ: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, typ, flags];
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Take one frame off the front of `buf` as `(typ, flags, stream, payload)`.
fn h2_take(buf: &mut Vec<u8>) -> Option<(u8, u8, u32, Vec<u8>)> {
    if buf.len() < 9 {
        return None;
    }
    let len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | buf[2] as usize;
    if buf.len() < 9 + len {
        return None;
    }
    let typ = buf[3];
    let flags = buf[4];
    let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
    let payload = buf[9..9 + len].to_vec();
    buf.drain(..9 + len);
    Some((typ, flags, stream, payload))
}

/// An HTTP/2 lab origin speaking cleartext h2c. It recognises the scanner's
/// plaintext HPACK markers in the raw frames (no HPACK decode needed): a
/// request carrying `__oxs=timing` hangs (the downgrade desync stalls the
/// back-end), one carrying `__oxs=attack` poisons the connection, and the next
/// plain GET on a poisoned connection gets `400` instead of `200`.
async fn h2_origin(vulnerable: bool) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut got_preface = false;
                let mut poisoned = false;
                // Per-stream accumulated raw bytes (HEADERS + DATA payloads).
                let mut acc: std::collections::HashMap<u32, Vec<u8>> = Default::default();
                // Our (empty) SETTINGS.
                let _ = c.write_all(&h2_frame(0x4, 0, 0, &[])).await;
                let mut chunk = [0u8; 8192];
                loop {
                    let n = match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if !got_preface {
                        if buf.len() < 24 {
                            continue;
                        }
                        buf.drain(..24);
                        got_preface = true;
                    }
                    while let Some((typ, flags, stream, payload)) = h2_take(&mut buf) {
                        match typ {
                            0x4 if flags & 0x1 == 0 => {
                                // Client SETTINGS: ACK it.
                                let _ = c.write_all(&h2_frame(0x4, 0x1, 0, &[])).await;
                            }
                            0x6 if flags & 0x1 == 0 => {
                                let _ = c.write_all(&h2_frame(0x6, 0x1, 0, &payload)).await;
                            }
                            0x1 | 0x9 | 0x0 if stream % 2 == 1 => {
                                acc.entry(stream).or_default().extend_from_slice(&payload);
                                if flags & 0x1 != 0 {
                                    // END_STREAM: the request is complete.
                                    let blob = acc.remove(&stream).unwrap_or_default();
                                    seen.lock().unwrap().push(
                                        String::from_utf8_lossy(&blob[..blob.len().min(60)])
                                            .into_owned(),
                                    );
                                    if vulnerable && contains(&blob, b"__oxs=timing") {
                                        // Hang: never respond on this stream.
                                        continue;
                                    }
                                    let (status, body): (u8, &[u8]) =
                                        if vulnerable && contains(&blob, b"__oxs=attack") {
                                            poisoned = true;
                                            (0x88, b"OK") // :status 200
                                        } else if vulnerable && poisoned {
                                            (0x8c, b"DESYNC") // :status 400
                                        } else {
                                            (0x88, b"BASE")
                                        };
                                    let _ =
                                        c.write_all(&h2_frame(0x1, 0x4, stream, &[status])).await;
                                    let _ = c.write_all(&h2_frame(0x0, 0x1, stream, body)).await;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            });
        }
    });
    (port, seen)
}

fn h2_spec(port: u16) -> SmuggleSpec {
    let request =
        format!(":method: GET\r\n:path: /\r\n:authority: 127.0.0.1:{port}\r\n\r\n").into_bytes();
    SmuggleSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}/"),
            request,
            sni: None,
            http_version: Some(HttpVersion::Http2),
        },
        techniques: vec!["h2.cl".into()],
        rate: 1000.0,
        timing_timeout_ms: 400,
        diff_timeout_ms: 2000,
        ..SmuggleSpec::default()
    }
}

fn lab_engine(dir: &Path, port: u16) -> Arc<Engine> {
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
    // The smuggler module ships off; turn it on for the lab.
    e.set_module_enabled(&me(), "smuggler", true).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn spec(port: u16) -> SmuggleSpec {
    let request = format!("GET /smuggle HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes();
    SmuggleSpec {
        targets: ActiveTargetSel::Raw {
            url: format!("http://127.0.0.1:{port}/smuggle"),
            request,
            sni: None,
            http_version: Some(HttpVersion::Http11),
        },
        techniques: vec!["cl.te".into()],
        rate: 1000.0,
        timing_timeout_ms: 400,
        diff_timeout_ms: 2000,
        ..SmuggleSpec::default()
    }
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
            "smuggle {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn smuggle_findings(engine: &Engine) -> Vec<String> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_SMUGGLE.into()),
            ..Default::default()
        })
        .unwrap()
        .iter()
        .map(|f| f.check_id.clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_desync_is_confirmed_and_the_safe_twin_is_quiet() {
    let (port, _seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);

    // Preview describes the scan and sends nothing.
    let p = engine.preview_smuggle(&me(), &spec(port)).unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));
    assert!(p.total > 1, "a budget is estimated: {p:?}");

    let j = engine.start_smuggle(&me(), spec(port)).unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(done.sent > 1, "baseline, timing and differential: {done:?}");

    let got = smuggle_findings(&engine);
    assert!(
        got.iter().any(|c| c == "smuggle/cl.te"),
        "CL.TE must be confirmed: {got:?}"
    );

    // Every probe is a flow of the module, tagged to the job.
    let flows = engine
        .query_flows("component:smuggle", 10_000, None, false)
        .unwrap();
    assert!(!flows.flows.is_empty(), "probes are recorded as flows");

    let audit = engine.audit(20).unwrap();
    assert!(
        audit.iter().any(|a| a.action == "smuggle.start"),
        "the scan is audited"
    );

    // The safe twin answers uniformly: no desync.
    let (safe, _s) = origin(false).await;
    let dir2 = tempfile::tempdir().unwrap();
    let engine2 = lab_engine(dir2.path(), safe);
    let j = engine2.start_smuggle(&me(), spec(safe)).unwrap();
    assert_eq!(wait_done(&engine2, j.id).await.state, "done");
    assert!(
        smuggle_findings(&engine2).is_empty(),
        "the safe twin raised a finding: {:?}",
        smuggle_findings(&engine2)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http2_downgrade_desync_is_confirmed() {
    let (port, _seen) = h2_origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);

    let j = engine.start_smuggle(&me(), h2_spec(port)).unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");

    let got = smuggle_findings(&engine);
    assert!(
        got.iter().any(|c| c == "smuggle/h2.cl"),
        "H2.CL downgrade must be confirmed: {got:?}"
    );

    // The probes are stored as HTTP/2 flows of the module.
    let flows = engine
        .query_flows("component:smuggle", 10_000, None, false)
        .unwrap();
    assert!(
        flows.flows.iter().any(|f| f.http_version == "HTTP/2"),
        "h2 probes are recorded as HTTP/2 flows"
    );

    // The safe twin answers uniformly: no desync.
    let (safe, _s) = h2_origin(false).await;
    let dir2 = tempfile::tempdir().unwrap();
    let engine2 = lab_engine(dir2.path(), safe);
    let j = engine2.start_smuggle(&me(), h2_spec(safe)).unwrap();
    assert_eq!(wait_done(&engine2, j.id).await.state, "done");
    assert!(
        smuggle_findings(&engine2).is_empty(),
        "the safe h2 twin raised a finding: {:?}",
        smuggle_findings(&engine2)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_scope_bad_specs_module_off_and_agents() {
    let (port, _seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);

    // Another port is out of scope: every probe refused, nothing sent there.
    let (other, other_seen) = origin(true).await;
    let j = engine.start_smuggle(&me(), spec(other)).unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done");
    assert!(done.refused >= 1, "{done:?}");
    assert!(other_seen.lock().unwrap().is_empty());
    assert!(smuggle_findings(&engine).is_empty());

    // Unknown technique is refused.
    let mut bad = spec(port);
    bad.techniques = vec!["nope".into()];
    assert_eq!(
        engine.start_smuggle(&me(), bad).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // An agent waits for approval; nothing is sent before it.
    let agent = Origin::Agent("smuggler".into());
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let held = match engine
        .perform(&agent, Action::SmuggleScanStart(Box::new(spec(port))))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "smuggle.start");
    assert!(held.cost > 1, "cost is the probe count: {}", held.cost);

    // Auto with too small a budget: refused up front.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(1))
        .unwrap();
    assert_eq!(
        engine
            .perform(&agent, Action::SmuggleScanStart(Box::new(spec(port))))
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // The module off refuses the scan.
    engine.set_module_enabled(&me(), "smuggler", false).unwrap();
    assert_eq!(
        engine.start_smuggle(&me(), spec(port)).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}
