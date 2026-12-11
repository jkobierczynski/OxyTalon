//! The Auth workbench's `oauth_redirect` job end to end: a local
//! authorization server that honours any `redirect_uri` (loose matching) next
//! to a strict twin that rejects anything but the registered value. The scan
//! flags the honoured candidates as `auth/redirect-uri/<name>` findings
//! (source `auth`, CWE-601), records every probe as a flow (component
//! `auth`), stays in scope, and an agent's scan waits for approval with
//! nothing sent before it. The attacker host is never contacted (the redirect
//! is never followed).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::agent::{Action, Outcome, Performed, PolicyMode};
use oxytalon_core::oauth_redirect::OauthRedirectSpec;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Seen = Arc<Mutex<Vec<String>>>;

struct Req {
    target: String,
}

impl Req {
    fn query(&self, name: &str) -> Option<String> {
        let q = self.target.split_once('?')?.1;
        q.split('&')
            .find_map(|p| p.strip_prefix(&format!("{name}=")).map(str::to_string))
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && let Ok(x) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(x);
            i += 3;
            continue;
        }
        if b[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const REGISTERED: &str = "https://allowed.example/callback";

/// (status, extra headers, body). `/authorize` honours any `redirect_uri`
/// (vulnerable); `/strict` honours only the registered one.
fn site(r: &Req) -> (u16, String, String) {
    let path = r.target.split('?').next().unwrap_or("/");
    let redirect = r.query("redirect_uri").map(|v| pct_decode(&v));
    match (path, redirect) {
        ("/authorize", Some(uri)) if !uri.is_empty() => {
            (302, format!("Location: {uri}?code=test\r\n"), String::new())
        }
        ("/authorize", _) => (400, String::new(), "missing redirect_uri".into()),
        ("/strict", Some(uri)) if uri == REGISTERED => {
            (302, format!("Location: {uri}?code=test\r\n"), String::new())
        }
        ("/strict", _) => (
            400,
            String::new(),
            "error=invalid_request: redirect_uri mismatch".into(),
        ),
        _ => (404, String::new(), "nope".into()),
    }
}

async fn read_request(c: &mut tokio::net::TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let target = head.split("\r\n").next()?.split(' ').nth(1)?.to_string();
    Some(Req { target })
}

async fn origin() -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let Some(r) = read_request(&mut c).await else {
                    return;
                };
                seen.lock().unwrap().push(r.target.clone());
                let (status, headers, body) = site(&r);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{headers}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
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

fn me() -> Origin {
    Origin::User("tester".into())
}

fn spec(port: u16, path: &str) -> OauthRedirectSpec {
    OauthRedirectSpec {
        authorize_url: format!(
            "http://127.0.0.1:{port}{path}?response_type=code&client_id=abc&redirect_uri=https%3A%2F%2Fallowed.example%2Fcallback&state=xyz"
        ),
        attacker_host: "evil.example".into(),
        rate: 1000.0,
        ..OauthRedirectSpec::default()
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
            "oauth_redirect {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn auth_findings(engine: &Engine) -> Vec<String> {
    engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_AUTH.into()),
            ..Default::default()
        })
        .unwrap()
        .iter()
        .map(|f| f.check_id.clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn honoured_redirect_uris_are_flagged_and_the_strict_twin_is_quiet() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Preview: describes, sends nothing.
    let p = engine
        .preview_oauth_redirect(&me(), &spec(port, "/authorize"))
        .unwrap();
    assert_eq!((p.id, p.state.as_str()), (0, "preview"));
    assert!(
        p.message.as_deref().unwrap().contains("/authorize"),
        "{p:?}"
    );
    assert!(seen.lock().unwrap().is_empty());

    // The vulnerable endpoint: honoured candidates become findings.
    let j = engine
        .start_oauth_redirect(&me(), spec(port, "/authorize"))
        .unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(done.sent > 1, "sent baseline and candidates: {done:?}");

    let got = auth_findings(&engine);
    assert!(
        got.iter().any(|c| c == "auth/redirect-uri/different-host"),
        "a different host must be flagged: {got:?}"
    );
    assert!(
        got.iter()
            .any(|c| c == "auth/redirect-uri/suffix-confusion"),
        "{got:?}"
    );

    // Every probe is a flow of the workbench, tagged to the job.
    let flows = engine
        .query_flows("component:auth", 10_000, None, false)
        .unwrap();
    assert_eq!(flows.flows.len() as u64, done.sent, "one flow per probe");

    let audit = engine.audit(20).unwrap();
    assert!(
        audit.iter().any(|a| a.action == "oauth_redirect.start"),
        "audited"
    );

    // The strict twin honours nothing but the registered value.
    let j = engine
        .start_oauth_redirect(&me(), spec(port, "/strict"))
        .unwrap();
    assert_eq!(wait_done(&engine, j.id).await.state, "done");
    // No new findings beyond the vulnerable endpoint's (dedup is per path, so
    // /strict raises none of its own).
    let strict = engine
        .findings(&FindingFilter {
            source: Some(oxytalon_store::SOURCE_AUTH.into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        strict.iter().all(|f| f.path != "/strict"),
        "the strict twin raised a finding: {strict:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_scope_bad_specs_module_off_and_agents() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), port);

    // Another port is out of scope: the first probe is refused, nothing sent.
    let (other, other_seen) = origin().await;
    let j = engine
        .start_oauth_redirect(&me(), spec(other, "/authorize"))
        .unwrap();
    let done = wait_done(&engine, j.id).await;
    assert_eq!(done.state, "done");
    assert_eq!(done.refused, 1, "{done:?}");
    assert!(other_seen.lock().unwrap().is_empty());
    assert!(auth_findings(&engine).is_empty());

    // Bad specs: no attacker host, no registered redirect_uri.
    let mut s = spec(port, "/authorize");
    s.attacker_host.clear();
    assert_eq!(
        engine.start_oauth_redirect(&me(), s).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let s = OauthRedirectSpec {
        authorize_url: format!("http://127.0.0.1:{port}/authorize?client_id=abc"),
        attacker_host: "evil.example".into(),
        ..OauthRedirectSpec::default()
    };
    assert_eq!(
        engine.start_oauth_redirect(&me(), s).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // An agent waits for approval; nothing is sent before it.
    let agent = Origin::Agent("auth".into());
    let s = spec(port, "/authorize");
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Ask), Some(10_000))
        .unwrap();
    let held = match engine
        .perform(&agent, Action::OAuthRedirectStart(Box::new(s.clone())))
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "oauth_redirect.start");
    assert!(held.cost > 1, "cost is the probe count: {}", held.cost);
    assert!(held.summary.contains("/authorize"), "{}", held.summary);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing before approval");

    // Under auto with a budget too small: refused up front.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(1))
        .unwrap();
    assert_eq!(
        engine
            .perform(&agent, Action::OAuthRedirectStart(Box::new(s.clone())))
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(10_000))
        .unwrap();
    match engine
        .perform(&agent, Action::OAuthRedirectStart(Box::new(s.clone())))
        .await
        .unwrap()
    {
        Performed::Done(Outcome::Job(j)) => {
            assert_eq!(wait_done(&engine, j.id).await.state, "done");
        }
        other => panic!("{other:?}"),
    }

    // The workbench off refuses the scan.
    engine.set_module_enabled(&me(), "auth", false).unwrap();
    assert_eq!(
        engine.start_oauth_redirect(&me(), s).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
}
