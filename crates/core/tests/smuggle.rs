//! The `smuggle_scan` job end to end over real sockets.
//!
//! The lab is a genuine front-end/back-end pair, not a simulated state
//! machine: a single connection handler parses each client request with the
//! **front-end's** framing (Content-Length), forwards the exact bytes to a
//! **back-end** buffer parsed with the back-end's framing, answers complete
//! back-end requests and keeps whatever bytes are left over as the start of
//! the next back-end request. When the two framings disagree (CL.TE) that
//! leftover is a real smuggled prefix: the CL.TE timing probe leaves the
//! back-end waiting for a chunk that never arrives, and after an attack
//! request a follow-up `GET` is corrupted into an unknown method. A safe twin
//! uses the same framing on both sides, so nothing is ever left over.
//!
//! The tests prove the transport performs a true write-batch/read-batch:
//! `both_requests_reach_the_server_before_any_response_is_read` fails if the
//! scanner reads the attack's response before sending the follow-up, and
//! `a_connection_close_during_the_differential_is_not_confirmed` guards
//! against reading a plain close as a desync.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::active::ActiveTargetSel;
use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::smuggle::SmuggleSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Confidence, ErrorCode, HttpVersion, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Seen = Arc<Mutex<Vec<String>>>;

/// Which framing a server end honours.
#[derive(Clone, Copy, PartialEq)]
enum Fr {
    /// Content-Length.
    Cl,
    /// Transfer-Encoding: chunked.
    Te,
    /// Ignores the body framing entirely: every request is bodiless (the
    /// "0" half of CL.0 / 0.CL).
    Zero,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn first_line(req: &[u8]) -> String {
    let end = req
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(req.len());
    String::from_utf8_lossy(&req[..end]).into_owned()
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn header_value(head: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// Length of a complete chunked body ending in `0\r\n\r\n`, or `None` if more
/// bytes are still needed (the real "back-end is waiting" signal).
fn chunked_len(body: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    loop {
        let rel = body[i..].windows(2).position(|w| w == b"\r\n")?;
        let line_end = i + rel;
        let size_str = std::str::from_utf8(&body[i..line_end]).ok()?;
        let size = usize::from_str_radix(size_str.trim(), 16).ok()?;
        let after = line_end + 2;
        if size == 0 {
            // The terminating CRLF (no trailers).
            if body.len() < after + 2 {
                return None;
            }
            return Some(after + 2);
        }
        let crlf_end = after + size + 2;
        if body.len() < crlf_end {
            return None;
        }
        i = crlf_end;
    }
}

/// Drain one complete request (head + body) from `buf` per `fr`, or `None` if
/// the request is not fully present yet.
fn take_request(buf: &mut Vec<u8>, fr: Fr) -> Option<Vec<u8>> {
    let he = header_end(buf)?;
    let head = buf[..he].to_vec();
    let has_te = header_value(&head, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let body_len = if fr == Fr::Zero {
        0
    } else if fr == Fr::Te && has_te {
        chunked_len(&buf[he..])?
    } else {
        header_value(&head, "content-length")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0)
    };
    let total = he + body_len;
    if buf.len() < total {
        return None;
    }
    Some(buf.drain(..total).collect())
}

fn be_response(line: &str) -> String {
    let method = line.split(' ').next().unwrap_or("");
    let (status, body) = match method {
        "GET" | "POST" => ("200 OK", "BASE"),
        // A corrupted request line (e.g. `GGET …` after a smuggled `G`).
        _ => ("400 Bad Request", "DESYNC"),
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n{body}",
        body.len()
    )
}

/// A front-end (Content-Length) / back-end (`be_fr`) pair. When `be_fr` is
/// `Te` the two disagree and the connection desyncs for real; `Cl` is the safe
/// twin that agrees on framing.
async fn desync_lab(be_fr: Fr) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(serve_pair(c, be_fr, seen));
        }
    });
    (port, seen)
}

async fn serve_pair(mut c: TcpStream, be_fr: Fr, seen: Seen) {
    let mut client_buf: Vec<u8> = Vec::new();
    let mut be_buf: Vec<u8> = Vec::new();
    loop {
        // Front-end: move complete client requests into the back-end buffer,
        // honouring Content-Length. Trailing bytes stay in the client buffer.
        while let Some(req) = take_request(&mut client_buf, Fr::Cl) {
            be_buf.extend_from_slice(&req);
        }
        // Back-end: answer complete requests; leftover bytes (a smuggled
        // prefix) stay buffered for the next one.
        while let Some(req) = take_request(&mut be_buf, be_fr) {
            seen.lock().unwrap().push(first_line(&req));
            if c.write_all(be_response(&first_line(&req)).as_bytes())
                .await
                .is_err()
            {
                return;
            }
        }
        let mut chunk = [0u8; 4096];
        match c.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => client_buf.extend_from_slice(&chunk[..n]),
        }
    }
}

// ---- CL.0 / 0.CL lab ----
//
// A front-end/back-end pair that may disagree on *whether a request has a
// body at all*. CL.0 = the front-end honours `Content-Length` but the
// back-end ignores it (`Fr::Zero`), so a request smuggled in the body is
// parsed as the next request. 0.CL = the front-end drops the body
// (`Fr::Zero`) while the back-end waits for the declared bytes, so it hangs
// and then consumes the start of the follow-up.

fn zero_response(req: &[u8]) -> String {
    let line = first_line(req);
    let mut it = line.split(' ');
    let method = it.next().unwrap_or("");
    let path = it.next().unwrap_or("");
    let (status, body) = match method {
        "POST" => ("200 OK", "BASE"),
        // The clean victim/baseline path.
        "GET" if path == "/smuggle" => ("200 OK", "BASE"),
        // A smuggled `GET /<canary>` reaches a different endpoint.
        "GET" => ("404 Not Found", "NOPE"),
        // A corrupted request line (e.g. `ggle HTTP/1.1` after the back-end
        // ate the follow-up's first bytes as a body).
        _ => ("400 Bad Request", "DESYNC"),
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n{body}",
        body.len()
    )
}

async fn zero_lab(fe_fr: Fr, be_fr: Fr) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(serve_cfg(c, fe_fr, be_fr, seen));
        }
    });
    (port, seen)
}

async fn serve_cfg(mut c: TcpStream, fe_fr: Fr, be_fr: Fr, seen: Seen) {
    let mut client_buf: Vec<u8> = Vec::new();
    let mut be_buf: Vec<u8> = Vec::new();
    loop {
        while let Some(req) = take_request(&mut client_buf, fe_fr) {
            be_buf.extend_from_slice(&req);
        }
        while let Some(req) = take_request(&mut be_buf, be_fr) {
            seen.lock().unwrap().push(first_line(&req));
            if c.write_all(zero_response(&req).as_bytes()).await.is_err() {
                return;
            }
        }
        let mut chunk = [0u8; 4096];
        match c.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => client_buf.extend_from_slice(&chunk[..n]),
        }
    }
}

// ---- Connection-state / first-request routing lab ----
//
// A single server whose answer depends on the *position* of a request on the
// connection, not its content: the first request on a connection is answered
// from one backend (200 BASE), and when `vulnerable` every later request on
// the same connection is routed to a different backend (404 ROUTED) regardless
// of its own target — first-request routing / connection locking. The safe
// twin answers identically whatever the position.

async fn conn_state_lab(vulnerable: bool) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(serve_conn_state(c, vulnerable, seen));
        }
    });
    (port, seen)
}

async fn serve_conn_state(mut c: TcpStream, vulnerable: bool, seen: Seen) {
    let mut buf: Vec<u8> = Vec::new();
    let mut nth = 0usize;
    loop {
        // Bodiless GETs: each request is just its head.
        while let Some(req) = take_request(&mut buf, Fr::Zero) {
            seen.lock().unwrap().push(first_line(&req));
            let (status, body) = if vulnerable && nth > 0 {
                ("404 Not Found", "ROUTED")
            } else {
                ("200 OK", "BASE")
            };
            nth += 1;
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                 Connection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            if c.write_all(resp.as_bytes()).await.is_err() {
                return;
            }
        }
        let mut chunk = [0u8; 4096];
        match c.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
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

fn spec_tech(port: u16, tech: &str) -> SmuggleSpec {
    SmuggleSpec {
        techniques: vec![tech.into()],
        ..spec(port)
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

/// The `extra` of the job's per-finding result rows.
fn finding_rows(engine: &Engine, id: i64) -> Vec<serde_json::Value> {
    engine
        .job_results(
            id,
            oxytalon_store::ResultQuery {
                limit: 1000,
                ..Default::default()
            },
        )
        .unwrap()
        .results
        .into_iter()
        .filter_map(|r| r.extra)
        .filter(|e| e["kind"] == "finding")
        .collect()
}

fn smuggle_findings(engine: &Engine) -> Vec<(String, Confidence)> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_SMUGGLE.into()),
            ..Default::default()
        })
        .unwrap()
        .iter()
        .map(|f| (f.check_id.clone(), f.confidence))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_desync_is_confirmed_and_the_safe_twin_is_quiet() {
    let (port, _seen) = desync_lab(Fr::Te).await;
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
        got.iter()
            .any(|(c, conf)| c == "smuggle/cl.te" && *conf == Confidence::High),
        "CL.TE must be confirmed (High): {got:?}"
    );
    // Every round reproduced it: confirmed, and the history says why.
    let f = engine
        .findings(&oxytalon_store::FindingFilter {
            source: Some("smuggle".into()),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .find(|f| f.check_id == "smuggle/cl.te")
        .unwrap();
    assert_eq!(f.tier, oxytalon_model::Tier::Confirmed, "{f:?}");
    let v = &engine.finding(f.id).unwrap().verifications[0];
    assert_eq!(v.verifier, "smuggle-rounds");
    assert_eq!(v.outcome, oxytalon_store::VerifyOutcome::Confirmed);
    assert!(!v.flows.is_empty());

    // The summary counts results by verdict, and a result row per finding
    // carries it, so confirmed desyncs read apart from candidates.
    let summary = done.summary.clone().expect("a summary");
    assert!(summary["confirmed"].as_u64().unwrap() >= 1, "{summary}");
    assert!(summary["note"].as_str().unwrap().contains("confirmed"));
    assert!(summary.get("findings").is_none(), "{summary}");
    let rows = finding_rows(&engine, j.id);
    assert!(
        rows.iter()
            .any(|e| e["technique"] == "cl.te" && e["verdict"] == "confirmed"),
        "{rows:?}"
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

    // The safe twin agrees on framing: no leftover, no desync.
    let (safe, _s) = desync_lab(Fr::Cl).await;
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

/// CL.0: the front-end honours `Content-Length`, the back-end ignores it, so
/// the request smuggled in the body is answered on its own and the attacker's
/// follow-up draws that response (a 404, not the baseline 200). There is no
/// timing hang, so this is a differential-only detection. The safe twin (both
/// honour the body) reads the smuggled bytes as the POST body and stays quiet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cl_zero_desync_is_confirmed_and_the_safe_twin_is_quiet() {
    // Front-end honours CL, back-end ignores it.
    let (port, _seen) = zero_lab(Fr::Cl, Fr::Zero).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);

    let j = engine
        .start_smuggle(&me(), spec_tech(port, "cl.0"))
        .unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");

    let got = smuggle_findings(&engine);
    assert!(
        got.iter()
            .any(|(c, conf)| c == "smuggle/cl.0" && *conf == Confidence::High),
        "CL.0 must be confirmed (High): {got:?}"
    );

    // Both honour the body: the smuggled request is read as the POST body.
    let (safe, _s) = zero_lab(Fr::Cl, Fr::Cl).await;
    let dir2 = tempfile::tempdir().unwrap();
    let engine2 = lab_engine(dir2.path(), safe);
    let j = engine2
        .start_smuggle(&me(), spec_tech(safe, "cl.0"))
        .unwrap();
    assert_eq!(wait_done(&engine2, j.id).await.state, "done");
    assert!(
        smuggle_findings(&engine2).is_empty(),
        "the safe twin raised a finding: {:?}",
        smuggle_findings(&engine2)
    );
}

/// 0.CL: the front-end drops the body while the back-end waits for the
/// declared `Content-Length`. The timing probe hangs (the back-end waits for
/// bytes that never come) and the differential's follow-up is corrupted, so
/// this is a timing+differential detection. The safe twin (both ignore the
/// body) answers promptly and never desyncs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zero_cl_desync_is_confirmed_and_the_safe_twin_is_quiet() {
    // Front-end drops the body, back-end honours CL.
    let (port, _seen) = zero_lab(Fr::Zero, Fr::Cl).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);

    let j = engine
        .start_smuggle(&me(), spec_tech(port, "0.cl"))
        .unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");

    let got = smuggle_findings(&engine);
    assert!(
        got.iter()
            .any(|(c, conf)| c == "smuggle/0.cl" && *conf == Confidence::High),
        "0.CL must be confirmed (High): {got:?}"
    );

    // Both ignore the body: no hang, no leftover, no desync.
    let (safe, _s) = zero_lab(Fr::Zero, Fr::Zero).await;
    let dir2 = tempfile::tempdir().unwrap();
    let engine2 = lab_engine(dir2.path(), safe);
    let j = engine2
        .start_smuggle(&me(), spec_tech(safe, "0.cl"))
        .unwrap();
    assert_eq!(wait_done(&engine2, j.id).await.state, "done");
    assert!(
        smuggle_findings(&engine2).is_empty(),
        "the safe twin raised a finding: {:?}",
        smuggle_findings(&engine2)
    );
}

/// Client-side desync: a single server treats the request body as the start of
/// a second request on the same keep-alive connection, so the attacker's own
/// follow-up draws the smuggled response (a 404, not the baseline 200). The
/// wire behaviour is the same as CL.0 — one server, the body ignored and
/// re-parsed — so the same `zero_lab(Fr::Cl, Fr::Zero)` shape drives it; it is
/// differential-only (no timing hang) and the agreeing twin stays quiet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_desync_is_confirmed_and_the_safe_twin_is_quiet() {
    let (port, _seen) = zero_lab(Fr::Cl, Fr::Zero).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);

    let j = engine
        .start_smuggle(&me(), spec_tech(port, "client-desync"))
        .unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");

    let got = smuggle_findings(&engine);
    assert!(
        got.iter()
            .any(|(c, conf)| c == "smuggle/client-desync" && *conf == Confidence::High),
        "client-side desync must be confirmed (High): {got:?}"
    );

    // A server that reads the body as the POST body (no desync) stays quiet.
    let (safe, _s) = zero_lab(Fr::Cl, Fr::Cl).await;
    let dir2 = tempfile::tempdir().unwrap();
    let engine2 = lab_engine(dir2.path(), safe);
    let j = engine2
        .start_smuggle(&me(), spec_tech(safe, "client-desync"))
        .unwrap();
    assert_eq!(wait_done(&engine2, j.id).await.state, "done");
    assert!(
        smuggle_findings(&engine2).is_empty(),
        "the safe twin raised a finding: {:?}",
        smuggle_findings(&engine2)
    );
}

/// Connection-state / first-request routing: a server that routes every
/// request after the first on a connection to a different backend. The clean
/// follow-up (second on the connection, after a benign `GET /`) is answered
/// `404 ROUTED` while the same request sent first is `200 BASE`, so the
/// follow-up differs from the baseline. There is no smuggled payload and no
/// timing hang, so this is a differential-only detection. The safe twin
/// answers identically whatever the position and stays quiet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_state_reuse_is_confirmed_and_the_safe_twin_is_quiet() {
    let (port, _seen) = conn_state_lab(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);

    let j = engine
        .start_smuggle(&me(), spec_tech(port, "conn-state"))
        .unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");

    let got = smuggle_findings(&engine);
    assert!(
        got.iter()
            .any(|(c, conf)| c == "smuggle/conn-state" && *conf == Confidence::High),
        "connection-state reuse must be confirmed (High): {got:?}"
    );

    // A server that answers the same whatever the position stays quiet.
    let (safe, _s) = conn_state_lab(false).await;
    let dir2 = tempfile::tempdir().unwrap();
    let engine2 = lab_engine(dir2.path(), safe);
    let j = engine2
        .start_smuggle(&me(), spec_tech(safe, "conn-state"))
        .unwrap();
    assert_eq!(wait_done(&engine2, j.id).await.state, "done");
    assert!(
        smuggle_findings(&engine2).is_empty(),
        "the safe twin raised a finding: {:?}",
        smuggle_findings(&engine2)
    );
}

/// The core of the fix. A server that withholds the attack's response until a
/// second request arrives on the same connection — i.e. the attack has left
/// the back-end waiting and only the follow-up completes the desync. The scan
/// can only detect this if it writes the attack *and* the follow-up before
/// reading any response. If it reads the attack's response first (the old
/// write-then-read transport) it blocks until the timeout and never sends the
/// follow-up, so the server never sees `BOTH`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_requests_reach_the_server_before_any_response_is_read() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let has_post = contains(&buf, b"POST /smuggle");
                    let has_get = contains(&buf, b"GET /smuggle");
                    if has_post && has_get {
                        // The follow-up completed the desync: answer the
                        // attack (200) then the corrupted follow-up (400).
                        seen.lock().unwrap().push("BOTH".into());
                        let _ = c
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\
                                  Connection: keep-alive\r\n\r\nBASE",
                            )
                            .await;
                        let _ = c
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 6\r\n\
                                  Connection: keep-alive\r\n\r\nDESYNC",
                            )
                            .await;
                        return;
                    }
                    if has_post {
                        // Attack alone (timing or a not-yet-followed attack):
                        // withhold — the back-end is waiting for more bytes.
                    } else if has_get {
                        // A lone GET (the baseline): answer it at once.
                        let _ = c
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\
                                  Connection: keep-alive\r\n\r\nBASE",
                            )
                            .await;
                        return;
                    }
                    let mut chunk = [0u8; 4096];
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);
    let j = engine.start_smuggle(&me(), spec(port)).unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");

    // The follow-up reached the server on the same connection as the attack.
    assert!(
        seen.lock().unwrap().iter().any(|l| l == "BOTH"),
        "the scanner must send the follow-up before reading the attack's \
         response; server saw: {:?}",
        seen.lock().unwrap()
    );
    // And the follow-up's differing response was read and compared.
    let got = smuggle_findings(&engine);
    assert!(
        got.iter()
            .any(|(c, conf)| c == "smuggle/cl.te" && *conf == Confidence::High),
        "the differential must confirm CL.TE: {got:?}"
    );
}

/// A server that answers the attack and then closes the connection (no
/// follow-up response) must not be read as a confirmed desync. Its timing
/// probe still hangs, so the technique is reported — but only timing-only
/// (Low), never a High differential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_close_during_the_differential_is_not_confirmed() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    // The timing payload: the back-end waits forever.
                    if contains(&buf, b"1\r\nA\r\nX") {
                        // Hang: never answer.
                    } else if contains(&buf, b"0\r\n\r\nG") {
                        // The differential attack: answer it, then close
                        // without answering the follow-up.
                        let _ = c
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\
                                  Connection: keep-alive\r\n\r\nBASE",
                            )
                            .await;
                        return;
                    } else if contains(&buf, b"GET /smuggle") {
                        let _ = c
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\
                                  Connection: keep-alive\r\n\r\nBASE",
                            )
                            .await;
                        return;
                    }
                    let mut chunk = [0u8; 4096];
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);
    let j = engine.start_smuggle(&me(), spec(port)).unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done");

    let got = smuggle_findings(&engine);
    assert!(
        !got.iter().any(|(_, conf)| *conf == Confidence::High),
        "a plain connection close must not confirm a desync: {got:?}"
    );

    // What it did raise counts as candidates, not confirmed, and its
    // finding titles say so.
    let summary = done.summary.expect("a summary");
    assert_eq!(summary["confirmed"], 0, "{summary}");
    let low = got.iter().filter(|(_, c)| *c == Confidence::Low).count() as u64;
    assert_eq!(summary["candidates"].as_u64().unwrap(), low, "{summary}");
    for f in engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_SMUGGLE.into()),
            ..Default::default()
        })
        .unwrap()
    {
        assert!(
            f.title.contains("candidate") || f.title.contains("Possible"),
            "{}",
            f.title
        );
    }
    let rows = finding_rows(&engine, j.id);
    assert!(rows.iter().all(|e| e["verdict"] != "confirmed"), "{rows:?}");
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
        got.iter().any(|(c, _)| c == "smuggle/h2.cl"),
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
    let (port, _seen) = desync_lab(Fr::Te).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = lab_engine(dir.path(), port);

    // Another port is out of scope: every probe refused, nothing sent there.
    let (other, other_seen) = desync_lab(Fr::Te).await;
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

    // An unknown resource pool is refused at preview and start.
    let mut pooled = spec(port);
    pooled.pool = Some("ghost".into());
    let e = engine.preview_smuggle(&me(), &pooled).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert!(format!("{e}").contains("ghost"), "{e}");
    assert_eq!(
        engine.start_smuggle(&me(), pooled).unwrap_err().code,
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
