//! Template scans end to end: an engine, local origins on random ports (one
//! with planted issues, one clean), real nuclei-templates fixtures (MIT,
//! see crates/checks/tests/fixtures/nuclei-templates/LICENSE.md) and
//! project-local checks. Every request goes through the scope-checked
//! connector: a redirect off scope is refused and nothing reaches it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_core::active::VerifyLevel;
use oxytalon_core::agent::{Action, Performed, PolicyMode};
use oxytalon_core::jobs::JobOp;
use oxytalon_core::session::SessionSel;
use oxytalon_core::templates::{TemplateFilter, TemplateLimits, TemplateScanSpec, TemplateTargets};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{FindingFilter, JobRecord, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// What an origin received: (request line, Host header).
type Seen = Arc<Mutex<Vec<(String, String)>>>;

const GIT_CONFIG: &str = "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://deploy:hunter2secret@git.test/app.git\n";
const SESSION_KEY: &str = "k3y-4bc123";
// base64("sms:1234")
const GOIP_AUTH: &str = "Basic c21zOjEyMzQ=";

/// An HTTP/1.1 origin. `planted` serves a readable `.git/config`, the
/// E-Mobile session key leak (the second request only answers with the
/// leaked key), a GoIP status page for `sms:1234`, an in-scope redirect
/// and a redirect to `evil.test`; `/slow` waits a second. Everything else,
/// and everything on a clean origin, is 404.
async fn origin(planted: bool) -> (u16, Seen) {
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
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let line = head.lines().next().unwrap_or_default().to_string();
                let header = |name: &str| {
                    head.lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                        })
                        .unwrap_or_default()
                };
                seen.lock().unwrap().push((line.clone(), header("host")));
                let mut parts = line.split(' ');
                let method = parts.next().unwrap_or_default().to_string();
                let target = parts.next().unwrap_or("/").to_string();
                let path = target.split('?').next().unwrap_or_default();
                let (status, extra, body): (u16, String, String) = match (planted, path) {
                    (true, "/.git/config") => (200, String::new(), GIT_CONFIG.into()),
                    (true, "/E-mobile/App/System/Login/login_quick.php") if method == "POST" => (
                        200,
                        String::new(),
                        format!("{{\"status\":1,\"sessionkey\":\"{SESSION_KEY}\"}}"),
                    ),
                    (true, "/E-mobile/App/Init.php")
                        if target.contains(&format!("sessionkey={SESSION_KEY}")) =>
                    {
                        (
                            200,
                            String::new(),
                            "<html><title>新建 OA</title></html>".into(),
                        )
                    }
                    (true, "/default/en_US/status.html")
                        if header("authorization") == GOIP_AUTH =>
                    {
                        (
                            200,
                            String::new(),
                            "GoIP Status Summary <a>Logout</a>".into(),
                        )
                    }
                    (true, "/default/en_US/status.html") => (
                        401,
                        "WWW-Authenticate: Basic realm=\"Please Login\"\r\n".into(),
                        String::new(),
                    ),
                    (true, "/redirect") => (
                        302,
                        format!("Location: http://evil.test:{port}/stolen\r\n"),
                        String::new(),
                    ),
                    (true, "/local-redirect") => {
                        (302, "Location: /landed\r\n".into(), String::new())
                    }
                    (true, "/landed") => (200, String::new(), "landed-ok".into()),
                    // The login macro gets a session cookie here.
                    (true, "/auth/login") if method == "POST" => (
                        200,
                        "Set-Cookie: sid=ok; Path=/\r\n".into(),
                        "welcome".into(),
                    ),
                    // The admin config leaks a token, but only to a session
                    // that is logged in; otherwise it is the login page.
                    (true, "/admin/config") if header("cookie").contains("sid=ok") => {
                        (200, String::new(), "ADMIN-ACCESS-TOKEN=s3cr3t".into())
                    }
                    (true, "/admin/config") => {
                        (403, String::new(), "<html>Please sign in</html>".into())
                    }
                    (_, "/slow") => {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        (200, String::new(), "slow".into())
                    }
                    _ => (404, String::new(), "not found".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\n{extra}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn engine(dir: &Path, ports: &[u16]) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let resolver =
        Resolver::Static([("evil.test".to_string(), vec!["127.0.0.1".parse().unwrap()])].into());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        resolver,
        "test",
    )
    .unwrap();
    let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":[{}]}}],"deny":[{{"host":"evil.test"}}]}}"#,
        ports.join(",")
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("tester".into())
}

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../checks/tests/fixtures/nuclei-templates")
        .join(rel)
        .canonicalize()
        .unwrap()
}

/// A project-local check (`<project>/checks/NAME.yaml`).
fn project_check(project: &Path, name: &str, yaml: &str) {
    let dir = project.join("checks");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{name}.yaml")), yaml).unwrap();
}

const REDIRECTS: &str = r#"id: redirect-check
info:
  name: Redirect landing page
  author: oxytalon
  severity: low
  tags: test
http:
  - method: GET
    path:
      - "{{BaseURL}}/redirect"
      - "{{BaseURL}}/local-redirect"
    redirects: true
    max-redirects: 3
    matchers:
      - type: word
        words:
          - landed-ok
"#;

const SLOW: &str = r#"id: slow-check
info:
  name: Slow pages
  author: oxytalon
  severity: info
  tags: test
http:
  - method: GET
    path:
      - "{{BaseURL}}/slow?i={{i}}"
    payloads:
      i:
        - 1
        - 2
        - 3
        - 4
        - 5
        - 6
        - 7
        - 8
        - 9
        - 10
    matchers:
      - type: word
        words:
          - never-there
"#;

/// Matches the admin token, which only a logged-in session is shown.
const ADMIN: &str = r#"id: admin-config
info:
  name: Admin config token
  author: oxytalon
  severity: high
  tags: test
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin/config"
    matchers:
      - type: word
        words:
          - "ADMIN-ACCESS-TOKEN="
"#;

fn fast() -> TemplateLimits {
    TemplateLimits {
        rate_per_s: 1000.0,
        ..TemplateLimits::default()
    }
}

/// A profile that logs in (a `before` macro posting to `/auth/login`, which
/// sets the session cookie), so template requests carry it.
fn login_profile(e: &Engine, port: u16) {
    use oxytalon_core::jobs::JobSource;
    use oxytalon_core::session::{SessionChange, Trigger};
    let src = JobSource::Raw {
        url: format!("http://127.0.0.1:{port}"),
        request: b"POST /auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
        sni: None,
        http_version: None,
    };
    e.change_session(&me(), "auth", SessionChange::Create)
        .unwrap();
    e.change_session(
        &me(),
        "auth",
        SessionChange::AddMacro {
            name: "login".into(),
            trigger: Trigger::Before,
            steps: vec![src],
            extract: Vec::new(),
        },
    )
    .unwrap();
}

fn spec(dirs: Vec<PathBuf>, urls: Vec<String>) -> TemplateScanSpec {
    TemplateScanSpec {
        dirs,
        filter: TemplateFilter::default(),
        targets: TemplateTargets {
            urls,
            ..Default::default()
        },
        limits: fast(),
        resolved: None,
        // Request counts below are exact; verification has its own test.
        verification: VerifyLevel::Off,
        pool: None,
        session: None,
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
            start.elapsed() < Duration::from_secs(30),
            "job {id} still {}",
            j.state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn template_findings(engine: &Engine) -> Vec<oxytalon_store::Finding> {
    engine
        .findings(&FindingFilter {
            source: Some("template".into()),
            ..Default::default()
        })
        .unwrap()
}

#[tokio::test]
async fn templates_match_planted_issues_only_and_stay_in_scope() {
    let (planted, seen) = origin(true).await;
    let (clean, clean_seen) = origin(false).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[planted, clean]);
    project_check(dir.path(), "redirects", REDIRECTS);
    let s = spec(
        vec![
            fixture("http/exposures/configs/git-config.yaml"),
            fixture("http/vulnerabilities/weaver/weaver-login-sessionkey.yaml"),
            fixture("http/default-logins/goip-default-login.yaml"),
        ],
        vec![
            format!("http://127.0.0.1:{planted}/"),
            format!("http://127.0.0.1:{clean}"),
        ],
    );

    // The plan: 4 templates (3 named, 1 project-local), 17 requests a target.
    let preview = engine.preview_template_scan(&me(), &s).await.unwrap();
    assert_eq!(preview.state, "preview");
    assert_eq!(preview.total, 34);
    assert_eq!(preview.config["templates"], 4);
    assert_eq!(preview.config["estimate"], 34);
    assert!(seen.lock().unwrap().is_empty(), "a preview sends nothing");

    let job = engine.start_template_scan(&me(), s).await.unwrap();
    assert_eq!(job.kind, "template_scan");
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    // The off-scope redirect hop is refused; the in-scope one is followed.
    assert_eq!(done.refused, 1, "{done:?}");
    // Planted: 17 and the in-scope redirect hop. Clean: 16, as the
    // session key request needs a value the first response did not give.
    assert_eq!(done.sent, 18 + 16, "{done:?}");
    let summary = done.summary.unwrap();
    assert_eq!(summary["matches"], 4, "{summary}");

    let mut ids: Vec<String> = template_findings(&engine)
        .iter()
        .map(|f| f.check_id.clone())
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        [
            "template:git-config",
            "template:goip-default-login",
            "template:redirect-check",
            "template:weaver-login-sessionkey",
        ]
    );
    let all = template_findings(&engine);
    for f in &all {
        assert_eq!(f.port, planted, "no finding on the clean origin: {f:?}");
        assert_eq!(f.source, "template");
        assert!(f.evidence.flow_id.is_some());
    }
    // Template details are kept, and secrets are redacted everywhere.
    let git = all
        .iter()
        .find(|f| f.check_id == "template:git-config")
        .unwrap();
    let t = git.template.as_ref().unwrap();
    assert_eq!(t["template_id"], "git-config");
    assert_eq!(t["classification"]["cwe_ids"][0], 200);
    assert_eq!(git.taxonomy.cwe, Some(200));
    assert_eq!(git.severity.as_str(), "medium");
    assert_eq!(git.path, "/.git/config");
    let text = serde_json::to_string(&all).unwrap();
    assert!(!text.contains("hunter2secret"), "{text}");
    let goip = all
        .iter()
        .find(|f| f.check_id == "template:goip-default-login")
        .unwrap();
    assert_eq!(goip.severity.as_str(), "high");
    let payloads = &goip.template.as_ref().unwrap()["payloads"];
    assert!(payloads.to_string().contains("sms"), "{payloads}");

    // Nothing reached evil.test or /stolen; both origins saw every template.
    let planted_seen = seen.lock().unwrap().clone();
    assert!(
        planted_seen
            .iter()
            .all(|(line, host)| !line.contains("/stolen") && !host.contains("evil.test")),
        "{planted_seen:?}"
    );
    assert_eq!(planted_seen.len(), 18);
    assert!(
        planted_seen
            .iter()
            .any(|(l, _)| l.starts_with("GET /landed "))
    );
    assert!(
        planted_seen
            .iter()
            .any(|(l, _)| l.contains(&format!("sessionkey={SESSION_KEY}"))),
        "the extracted session key is used by the second request"
    );
    assert_eq!(clean_seen.lock().unwrap().len(), 16);

    // Sent requests are flows of the scan; the refused hop is a result row.
    let results = engine
        .job_results(
            job.id,
            oxytalon_core::jobs::JobResultQuery {
                limit: 100,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(results.results.len(), 35);
    let refused: Vec<_> = results.results.iter().filter(|r| r.refused).collect();
    assert_eq!(refused.len(), 1);
    assert!(refused[0].flow_id.is_none());
    assert_eq!(refused[0].payloads, [Some("redirect-check".to_string())]);

    // A second scan raises nothing new: findings are de-duplicated.
    let again = engine
        .start_template_scan(
            &me(),
            spec(
                vec![fixture("http/exposures/configs/git-config.yaml")],
                vec![format!("http://127.0.0.1:{planted}/")],
            ),
        )
        .await
        .unwrap();
    wait_done(&engine, again.id).await;
    let after = template_findings(&engine);
    assert_eq!(after.len(), 4);
    let git = after
        .iter()
        .find(|f| f.check_id == "template:git-config")
        .unwrap();
    assert_eq!(git.occurrences, 2);
    engine.verify_audit().unwrap();
}

#[tokio::test]
async fn filters_opt_ins_and_bad_targets() {
    let (port, seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[port]);
    let url = format!("http://127.0.0.1:{port}/");
    let lfi = fixture("http/vulnerabilities/weaver/weaver-ebridge-lfi.yaml");

    // Intrusive templates are left out unless opted in.
    let e = engine
        .preview_template_scan(&me(), &spec(vec![lfi.clone()], vec![url.clone()]))
        .await
        .unwrap_err();
    assert!(e.message.contains("no templates to run"), "{}", e.message);
    let mut s = spec(vec![lfi], vec![url.clone()]);
    s.filter.include_tags = vec!["intrusive".into()];
    let p = engine.preview_template_scan(&me(), &s).await.unwrap();
    assert_eq!(p.config["opted_in"][0], "intrusive");
    assert!(
        p.message.as_deref().unwrap().starts_with("OPT-IN"),
        "{:?}",
        p.message
    );

    // Severity and tag filters.
    let both = vec![
        fixture("http/exposures/configs/git-config.yaml"),
        fixture("http/default-logins/goip-default-login.yaml"),
    ];
    let mut s = spec(both.clone(), vec![url.clone()]);
    s.filter.severities = vec![oxytalon_core::templates::TemplateSeverity::High];
    let p = engine.preview_template_scan(&me(), &s).await.unwrap();
    assert_eq!(
        p.config["template_ids"],
        serde_json::json!(["goip-default-login"])
    );
    let mut s = spec(both, vec![url.clone()]);
    s.filter.exclude_tags = vec!["default-login".into()];
    let p = engine.preview_template_scan(&me(), &s).await.unwrap();
    assert_eq!(p.config["template_ids"], serde_json::json!(["git-config"]));

    // Targets must parse, and some must be given.
    let e = engine
        .preview_template_scan(&me(), &spec(vec![], vec!["ftp://x".into()]))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    let e = engine
        .preview_template_scan(
            &me(),
            &spec(
                vec![fixture("http/exposures/configs/git-config.yaml")],
                vec![],
            ),
        )
        .await
        .unwrap_err();
    assert!(e.message.contains("no targets"), "{}", e.message);
    // No template directories at all.
    let e = engine
        .preview_template_scan(&me(), &spec(vec![], vec![url.clone()]))
        .await
        .unwrap_err();
    assert!(
        e.message.contains("no template directories"),
        "{}",
        e.message
    );

    // An out-of-scope target: every request is refused, none is sent.
    let job = engine
        .start_template_scan(
            &me(),
            spec(
                vec![fixture("http/exposures/configs/git-config.yaml")],
                vec![format!("http://evil.test:{port}/")],
            ),
        )
        .await
        .unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!((done.sent, done.refused), (0, 1), "{done:?}");
    assert!(seen.lock().unwrap().is_empty());

    // The request cap ends a scan early.
    let mut s = spec(
        vec![fixture("http/default-logins/goip-default-login.yaml")],
        vec![url],
    );
    s.limits.max_requests = 3;
    let job = engine.start_template_scan(&me(), s).await.unwrap();
    assert_eq!(job.total, 3);
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done");
    assert_eq!(done.sent, 3);
    assert!(
        done.message
            .as_deref()
            .unwrap_or_default()
            .contains("request cap"),
        "{:?}",
        done.message
    );
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn an_unknown_pool_is_refused_before_the_scan_starts() {
    let (port, seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[port]);
    let url = format!("http://127.0.0.1:{port}/");
    let mut s = spec(
        vec![fixture("http/exposures/configs/git-config.yaml")],
        vec![url],
    );
    s.pool = Some("ghost".into());
    let e = engine.preview_template_scan(&me(), &s).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert!(format!("{e}").contains("ghost"), "{e}");
    let e = engine.start_template_scan(&me(), s).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing sent");
    assert!(engine.list_jobs(0).unwrap().is_empty(), "no job created");
}

#[tokio::test]
async fn an_agent_scan_waits_for_approval() {
    let (port, seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[port]);
    let agent = Origin::Agent("scanner".into());
    let url = format!("http://127.0.0.1:{port}/");

    // Agents cannot name template directories per call.
    let e = engine
        .perform(
            &agent,
            Action::TemplateScanStart(Box::new(spec(
                vec![fixture("http/exposures/configs/git-config.yaml")],
                vec![url.clone()],
            ))),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    assert!(e.message.contains("templates_dirs_set"), "{}", e.message);
    let e = engine
        .list_templates(&agent, &[fixture("http")], &TemplateFilter::default(), 0)
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);

    // With none configured, the agent is told so (the engagement test's T-1).
    let e = engine
        .list_templates(&agent, &[], &TemplateFilter::default(), 0)
        .await
        .unwrap_err();
    assert!(
        e.message.contains("no template directories"),
        "{}",
        e.message
    );

    // A path that does not exist is refused before a person is asked.
    let e = engine
        .perform(
            &agent,
            Action::TemplateDirsSet {
                dirs: vec![dir.path().join("no-such-templates")],
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    let e = engine
        .perform(
            &agent,
            Action::TemplateDirsSet {
                dirs: vec![PathBuf::from("relative/templates")],
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert!(engine.approvals(true).is_empty());

    // The agent sets the project's directories: held under `ask`, the
    // approval shows the paths, nothing changes until a person approves.
    let wanted = vec![
        fixture("http/exposures/configs/git-config.yaml"),
        fixture("http/default-logins/goip-default-login.yaml"),
    ];
    let held = match engine
        .perform(
            &agent,
            Action::TemplateDirsSet {
                dirs: wanted.clone(),
            },
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "templates.dirs.set");
    assert_eq!(held.cost, 0);
    assert!(held.summary.contains("git-config.yaml"), "{}", held.summary);
    assert!(held.summary.contains("(was none)"), "{}", held.summary);
    assert_eq!(held.args["dirs"].as_array().unwrap().len(), 2);
    assert!(engine.template_settings().unwrap().dirs.is_empty());
    let decided = engine.approve(&me(), held.id).await.unwrap();
    assert!(decided.outcome.unwrap().ok);
    assert_eq!(engine.template_settings().unwrap().dirs, wanted);
    let audit = engine.audit(50).unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.action == "templates.dirs.set" && a.actor == "agent:scanner"),
        "audited as the agent: {audit:?}"
    );

    let listed = engine
        .list_templates(&agent, &[], &TemplateFilter::default(), 0)
        .await
        .unwrap();
    assert_eq!(listed.total, 2);
    let held = match engine
        .perform(
            &agent,
            Action::TemplateScanStart(Box::new(spec(vec![], vec![url.clone()]))),
        )
        .await
        .unwrap()
    {
        Performed::Pending(a) => a,
        Performed::Done(o) => panic!("ran without approval: {o:?}"),
    };
    assert_eq!(held.action, "template_scan.start");
    assert_eq!(held.cost, 13);
    assert!(held.summary.contains("2 template(s)"), "{}", held.summary);
    assert!(held.summary.contains("13 request(s)"), "{}", held.summary);
    assert_eq!(held.target.as_deref(), Some(url.trim_end_matches('/')));
    assert_eq!(held.args["estimate"], 13);
    assert_eq!(held.args["targets"][0], url.trim_end_matches('/'));
    let listing = String::from_utf8(held.request.clone().unwrap()).unwrap();
    assert!(listing.contains("git-config [medium]"), "{listing}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing is sent before approval"
    );
    assert!(engine.list_jobs(0).unwrap().is_empty());

    let decided = engine.approve(&me(), held.id).await.unwrap();
    let outcome = decided.outcome.unwrap();
    assert!(outcome.ok, "{outcome:?}");
    let id = outcome.result["job"]["id"]
        .as_i64()
        .unwrap_or_else(|| outcome.result["id"].as_i64().unwrap());
    let done = wait_done(&engine, id).await;
    assert_eq!((done.actor.as_str(), done.sent), ("agent:scanner", 13));
    assert_eq!(template_findings(&engine).len(), 2);
    assert_eq!(
        engine.agent_policy().usage,
        [("agent:scanner".to_string(), 13)]
    );
    let flows = engine
        .query_flows("origin:agent:scanner", 0, None, false)
        .unwrap();
    assert_eq!(flows.flows.len(), 13);

    // Over budget: refused up front.
    engine
        .set_agent_policy(&me(), Some(PolicyMode::Auto), Some(20))
        .unwrap();
    let e = engine
        .perform(
            &agent,
            Action::TemplateScanStart(Box::new(spec(vec![], vec![url.clone()]))),
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    assert!(e.message.contains("plans 13 requests"), "{}", e.message);
    engine.verify_audit().unwrap();
}

#[tokio::test]
async fn cancel_stops_a_scan_and_nothing_follows() {
    let (port, seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[port]);
    project_check(dir.path(), "slow", SLOW);
    let mut s = spec(vec![], vec![format!("http://127.0.0.1:{port}/")]);
    s.limits.rate_per_s = 10.0;
    let job = engine.start_template_scan(&me(), s).await.unwrap();
    assert_eq!(job.total, 10);
    let start = Instant::now();
    while seen.lock().unwrap().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    engine.control_job(&me(), job.id, JobOp::Cancel).unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "cancelled");
    let n = seen.lock().unwrap().len();
    assert!(n < 10, "{n}");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        seen.lock().unwrap().len(),
        n,
        "nothing is sent after cancel"
    );
}

/// An origin that answers every path with a Git config: a catch-all.
async fn catch_all() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = c.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{GIT_CONFIG}",
                    GIT_CONFIG.len()
                );
                let _ = c.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn matches_are_verified_with_a_not_found_control() {
    let (planted, seen) = origin(true).await;
    let lookalike = catch_all().await;
    let git = || vec![fixture("http/exposures/configs/git-config.yaml")];
    // Findings are keyed by host, not port: one project per origin.
    let run = |port: u16, level: VerifyLevel| async move {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path(), &[port]);
        let mut s = spec(git(), vec![format!("http://127.0.0.1:{port}/")]);
        s.verification = level;
        let job = engine.start_template_scan(&me(), s).await.unwrap();
        let done = wait_done(&engine, job.id).await;
        assert_eq!(done.state, "done", "{:?}", done.message);
        let f = template_findings(&engine);
        assert_eq!(f.len(), 1, "{f:?}");
        (dir, engine, done, f[0].clone())
    };

    // The real one: the scan's request, the run again and the control.
    let (_d, engine, done, real) = run(planted, VerifyLevel::Standard).await;
    assert_eq!(done.sent, 3, "{done:?}");
    let control: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|(l, _)| l.clone())
        .filter(|l| l.contains("/oxv"))
        .collect();
    assert_eq!(control.len(), 1, "{control:?}");
    assert!(control[0].ends_with("/.git/config HTTP/1.1"), "{control:?}");
    assert_eq!(real.tier, oxytalon_model::Tier::Confirmed, "{real:?}");
    let detail = engine.finding(real.id).unwrap();
    let v = &detail.verifications[0];
    assert_eq!(v.verifier, "template-rerun");
    assert_eq!(v.job_id, Some(done.id));
    assert_eq!(v.flows.len(), 2);
    // The verification flows are tagged `verify`.
    let ids: Vec<i64> = engine
        .query_flows("component:verify", 100, None, false)
        .unwrap()
        .flows
        .iter()
        .map(|f| f.id)
        .collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
    for id in &v.flows {
        assert!(ids.contains(id), "{id} not a verify flow: {ids:?}");
    }

    // A catch-all matches below a path that does not exist too: refuted,
    // and still listed.
    let (_d, _e, done, fake) = run(lookalike, VerifyLevel::Standard).await;
    assert_eq!(done.sent, 3, "{done:?}");
    assert_eq!(fake.tier, oxytalon_model::Tier::Refuted, "{fake:?}");
    assert!(
        fake.tier_note
            .as_deref()
            .unwrap_or("")
            .contains("does not exist"),
        "{fake:?}"
    );

    // Off: nothing more is sent and the tier stays where it started.
    let (_d, _e, done, f) = run(lookalike, VerifyLevel::Off).await;
    assert_eq!(done.sent, 1, "{done:?}");
    assert_eq!(f.tier, oxytalon_model::Tier::Likely, "{f:?}");
}

/// Reads a version the origin reports only on this path, and compares it.
const VERSION_ONLY: &str = r#"
id: git-old-version
info:
  name: Repository Format Old
  author: a
  severity: critical
  description: Old versions have a known vulnerability.
http:
  - method: GET
    path: ["{{BaseURL}}/.git/config"]
    extractors:
      - type: regex
        name: version
        internal: true
        group: 1
        regex: ['repositoryformatversion = ([0-9.]+)']
    matchers:
      - type: dsl
        dsl: ['contains(body, "[core]")', 'compare_versions(version, "< 2")']
        condition: and
"#;

/// Comparing the same version twice proves nothing: the finding is low,
/// says it is the version only, and is never confirmed.
#[tokio::test]
async fn a_version_comparison_is_low_and_never_confirmed() {
    let (port, _seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[port]);
    project_check(dir.path(), "old", VERSION_ONLY);
    let mut s = spec(vec![], vec![format!("http://127.0.0.1:{port}/")]);
    s.verification = VerifyLevel::Thorough;
    let job = engine.start_template_scan(&me(), s).await.unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    assert_eq!(done.sent, 3, "run again and against the control: {done:?}");

    let f = template_findings(&engine);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].severity, oxytalon_model::Severity::Low, "{f:?}");
    assert_eq!(f[0].title, "Repository Format Old (version only)");
    assert!(
        f[0].description
            .contains("rates the vulnerability itself critical"),
        "{}",
        f[0].description
    );
    assert_eq!(f[0].tier, oxytalon_model::Tier::Likely, "{f:?}");
    let detail = engine.finding(f[0].id).unwrap();
    let v = &detail.verifications[0];
    assert_eq!(v.outcome.as_str(), "reproduced", "{v:?}");
    assert!(
        v.note
            .as_deref()
            .unwrap_or("")
            .contains("only compares versions"),
        "{v:?}"
    );
}

#[tokio::test]
async fn a_template_scan_with_a_session_profile_runs_authenticated() {
    let (planted, _seen) = origin(true).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path(), &[planted]);
    project_check(dir.path(), "admin", ADMIN);
    login_profile(&engine, planted);
    let url = format!("http://127.0.0.1:{planted}/");

    // Without the profile the template sees the 403 login page, not the token.
    let job = engine
        .start_template_scan(&me(), spec(vec![], vec![url.clone()]))
        .await
        .unwrap();
    wait_done(&engine, job.id).await;
    assert!(
        template_findings(&engine).is_empty(),
        "an unauthenticated scan reaches only the login page"
    );

    // With the profile the login macro sets the session cookie, so the
    // template request reaches the admin config and the token matches.
    let mut auth = spec(vec![], vec![url]);
    auth.session = Some(SessionSel::named("auth"));
    let job = engine.start_template_scan(&me(), auth).await.unwrap();
    let done = wait_done(&engine, job.id).await;
    assert_eq!(done.state, "done", "{:?}", done.message);
    let f = template_findings(&engine);
    assert!(
        f.iter().any(|f| f.check_id == "template:admin-config"),
        "the authenticated scan found the admin token: {:?}",
        f.iter().map(|f| f.check_id.clone()).collect::<Vec<_>>()
    );
}
