//! Transform tags end to end: requests written with tags are expanded just
//! before Replay, the Fuzzer and races send them; the origin sees only the
//! expanded bytes, the flow keeps the tagged request, a tag error sends
//! nothing, scope is judged on the expanded request, and the module switch
//! turns it all off.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::jobs::{
    Attack, FuzzSpec, JobLimits, JobResultQuery, JobSource, Markers, PayloadSet, PointSpec,
    RaceSpec,
};
use oxytalon_core::replay::{ReplaySendOptions, ReplaySource};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

/// Records every request (head and `Content-Length` body), answers 200.
async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head_end, len) = loop {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    let n = c.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                seen.lock().unwrap().push(buf);
                let _ = c
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let resolver = Resolver::Static(
        [
            ("lab.test".to_string(), vec!["127.0.0.1".parse().unwrap()]),
            ("evil.test".to_string(), vec!["127.0.0.1".parse().unwrap()]),
        ]
        .into(),
    );
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}],"deny":[{{"host":"evil.test"}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn opts(transform: bool) -> ReplaySendOptions {
    ReplaySendOptions {
        update_content_length: false,
        timeout: None,
        max_bytes: 0,
        session: None,
        settings: None,
        transform,
    }
}

fn session(e: &Engine, port: u16, name: &str, request: &str) -> String {
    e.create_replay_session(
        &me(),
        Some(name),
        ReplaySource::Raw {
            url: format!("http://127.0.0.1:{port}"),
            request: request.as_bytes().to_vec(),
            sni: None,
            http_version: None,
        },
    )
    .unwrap()
    .name
}

fn raw(port: u16, request: &str) -> JobSource {
    JobSource::Raw {
        url: format!("http://127.0.0.1:{port}"),
        request: request.as_bytes().to_vec(),
        sni: None,
        http_version: None,
    }
}

fn texts(seen: &Seen) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|b| String::from_utf8(b.clone()).unwrap())
        .collect()
}

async fn wait_done(engine: &Engine, id: i64) -> JobRecord {
    let start = Instant::now();
    loop {
        let j = engine.get_job(id).unwrap();
        if !oxytalon_store::job_state_live(&j.state) {
            return j;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

const TAGGED: &str = "POST /login?u=<@urlencode><@base64>admin</@base64></@urlencode> HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 47\r\n\r\npw=<@hex><@d_base64>c2VjcmV0</@d_base64></@hex>";
const SENT: &str = "POST /login?u=YWRtaW4%3D HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 15\r\n\r\npw=736563726574";

#[tokio::test]
async fn replay_sends_the_expanded_request_and_keeps_the_tagged_one() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let name = session(&e, port, "tags", TAGGED);
    let r = e.send_replay(&me(), &name, opts(true)).await.unwrap();
    assert_eq!(texts(&seen), vec![SENT.to_string()]);
    let f = e.get_flow(r.flow.id, 0, 0).unwrap();
    let orig = f.original_request.expect("the tagged request is kept");
    let mut tagged = orig.head.data.clone();
    tagged.extend_from_slice(&orig.body.data);
    assert_eq!(String::from_utf8(tagged).unwrap(), TAGGED);
    let note = f
        .flow
        .hooks
        .iter()
        .find(|h| h.stage == "transform")
        .expect("hook note");
    assert_eq!(note.action, "expanded");
    let detail = note.detail.as_deref().unwrap();
    assert!(detail.starts_with("4 tags"), "{detail}");
    assert!(detail.contains("Content-Length: 47 set to 15"), "{detail}");

    // Without the option the tags go out as written.
    seen.lock().unwrap().clear();
    e.send_replay(&me(), &name, opts(false)).await.unwrap();
    assert_eq!(texts(&seen), vec![TAGGED.to_string()]);
}

#[tokio::test]
async fn a_tag_error_sends_nothing_and_is_audited() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let name = session(
        &e,
        port,
        "bad",
        "GET /?x=<@base46>a</@base46> HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    let err = e.send_replay(&me(), &name, opts(true)).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(
        err.message.contains("<@base46> is not a tag"),
        "{}",
        err.message
    );
    assert!(err.message.contains("at byte 8"), "{}", err.message);
    assert!(seen.lock().unwrap().is_empty());
    let audit = e.audit(5).unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.action == "replay.send" && a.result == "invalid_argument")
    );
}

#[tokio::test]
async fn scope_is_judged_on_the_expanded_request() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    // The Host header only becomes evil.test once the tags run.
    let name = session(
        &e,
        port,
        "host",
        "GET / HTTP/1.1\r\nHost: <@d_base64>ZXZpbC50ZXN0</@d_base64>\r\n\r\n",
    );
    let err = e.send_replay(&me(), &name, opts(true)).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::OutOfScope, "{}", err.message);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn fuzz_payloads_go_inside_the_tags() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let spec = FuzzSpec {
        source: raw(
            port,
            "GET /?q=<@urlencode><@base64>§x§</@base64></@urlencode>&n=<@length>§x§</@length> HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ),
        points: PointSpec::Markers(Markers::default()),
        attack: Attack::BatteringRam,
        copies: Vec::new(),
        recursive: None,
        pool: None,
        sets: vec![PayloadSet::list(
            ["a>b", "<script>"].iter().map(|s| s.as_bytes().to_vec()),
        )],
        limits: JobLimits {
            rate_per_s: 1000.0,
            ..JobLimits::default()
        },
        grep: Vec::new(),
        update_content_length: false,
        baseline: false,
        session: None,
        ws: None,
        payload_workflow: None,
        transform: true,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
    };
    let job = e.start_fuzz(&me(), spec).unwrap();
    let done = wait_done(&e, job.id).await;
    assert_eq!(
        (done.state.as_str(), done.sent, done.errors),
        ("done", 2, 0)
    );
    let mut got = texts(&seen);
    got.sort();
    assert_eq!(
        got,
        vec![
            "GET /?q=PHNjcmlwdD4%3D&n=8 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string(),
            "GET /?q=YT5i&n=3 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string(),
        ]
    );
    let page = e.job_results(job.id, JobResultQuery::default()).unwrap();
    for r in &page.results {
        let f = e.get_flow(r.flow_id.unwrap(), 0, 0).unwrap();
        assert!(f.original_request.is_some());
        assert!(f.flow.hooks.iter().any(|h| h.stage == "transform"));
    }
    assert_eq!(e.get_job(job.id).unwrap().config["transform"], true);
}

#[tokio::test]
async fn a_payload_that_breaks_the_tags_is_not_sent() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let spec = FuzzSpec {
        source: raw(
            port,
            "GET /?q=<@base64>§x§</@base64> HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ),
        points: PointSpec::Markers(Markers::default()),
        attack: Attack::Sniper,
        copies: Vec::new(),
        recursive: None,
        pool: None,
        sets: vec![PayloadSet::list(
            ["ok", "</@base64>"].iter().map(|s| s.as_bytes().to_vec()),
        )],
        limits: JobLimits {
            rate_per_s: 1000.0,
            ..JobLimits::default()
        },
        grep: Vec::new(),
        update_content_length: false,
        baseline: false,
        session: None,
        ws: None,
        payload_workflow: None,
        transform: true,
        flag_reflected: false,
        follow_redirects: oxytalon_core::jobs::FollowRedirects::Never,
        redirect_cookies: false,
    };
    let job = e.start_fuzz(&me(), spec).unwrap();
    let done = wait_done(&e, job.id).await;
    assert_eq!(done.state, "done");
    assert_eq!(
        texts(&seen),
        vec!["GET /?q=b2s= HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string()]
    );
    let page = e.job_results(job.id, JobResultQuery::default()).unwrap();
    let bad = page
        .results
        .iter()
        .find(|r| r.flow_id.is_none())
        .expect("unsent result");
    assert!(
        bad.error.as_deref().unwrap().contains("closes no open tag"),
        "{:?}",
        bad.error
    );
}

#[tokio::test]
async fn race_copies_are_expanded_each() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    let race = RaceSpec {
        source: raw(
            port,
            "POST /redeem HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 34\r\n\r\ncode=<@uppercase>gift</@uppercase>",
        ),
        count: 3,
        markers: Markers::default(),
        payloads: None,
        update_content_length: false,
        timeout_ms: 5000,
        session: None,
        transform: true,
    };
    let job = e.start_race(&me(), race).unwrap();
    let done = wait_done(&e, job.id).await;
    assert_eq!((done.state.as_str(), done.sent), ("done", 3));
    for t in texts(&seen) {
        assert_eq!(
            t,
            "POST /redeem HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9\r\n\r\ncode=GIFT"
        );
    }
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn the_module_switch_turns_tags_off() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    e.set_module_enabled(&me(), "transform", false).unwrap();
    let name = session(&e, port, "off", TAGGED);
    let err = e.send_replay(&me(), &name, opts(true)).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.message.contains("transform"), "{}", err.message);
    assert!(seen.lock().unwrap().is_empty());
    // Sending without tags still works.
    e.send_replay(&me(), &name, opts(false)).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn the_preview_reads_list_tags_and_expand_without_sending() {
    use oxytalon_core::transform::ExpandSpec;
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);

    let all = e.transform_tags(None).unwrap();
    assert!(all.iter().any(|t| t.name == "base64"));
    assert!(all.iter().any(|t| t.name == "d_url"));
    let decode = e.transform_tags(Some("decode")).unwrap();
    assert!(decode.iter().any(|t| t.name == "d_base64"));
    assert!(
        decode
            .iter()
            .all(|t| t.name.starts_with("d_") || t.name == "auto_decode")
    );
    let err = e.transform_tags(Some("crypto")).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    // Nested layers, inside out.
    let x = e
        .transform_expand(ExpandSpec {
            input: b"q=<@urlencode><@base64>a b</@base64></@urlencode>".to_vec(),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(x.bytes, b"q=YSBi");
    assert_eq!(x.tags, 2);

    // A request: Content-Length follows, as sends do.
    let x = e
        .transform_expand(ExpandSpec {
            input: b"POST / HTTP/1.1\r\nContent-Length: 27\r\n\r\n<@base64>hello</@base64>!!"
                .to_vec(),
            request: true,
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert!(
        x.bytes.ends_with(b"Content-Length: 10\r\n\r\naGVsbG8=!!"),
        "{:?}",
        String::from_utf8_lossy(&x.bytes)
    );
    assert!(!x.notes.is_empty());

    // Variables given in and a check that runs nothing.
    let x = e
        .transform_expand(ExpandSpec {
            input: b"<@get(user)/>".to_vec(),
            vars: [("user".to_string(), b"admin".to_vec())].into(),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(x.bytes, b"admin");
    let x = e
        .transform_expand(ExpandSpec {
            input: b"<@hex><@base64>x</@base64></@hex>".to_vec(),
            check_only: true,
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!((x.tags, x.bytes.len()), (2, 0));

    // A tag error is the tags' own, with its position.
    let err = e
        .transform_expand(ExpandSpec {
            input: b"ab<@nope>x</@nope>".to_vec(),
            ..Default::default()
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(err.position, Some(2));

    // Too much input, and the module switch.
    let err = e
        .transform_expand(ExpandSpec {
            input: vec![b'a'; oxytalon_core::transform::MAX_EXPAND_INPUT + 1],
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    e.set_module_enabled(&me(), "transform", false).unwrap();
    assert_eq!(
        e.transform_tags(None).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        e.transform_expand(ExpandSpec::default()).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    assert!(seen.lock().unwrap().is_empty());
}
