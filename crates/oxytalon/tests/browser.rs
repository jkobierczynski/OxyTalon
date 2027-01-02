//! `oxytalon browser` end to end with a real Chromium-family browser,
//! headless (`--headless=new`), through the proxy, against a local HTTPS
//! origin that is in scope.
//!
//! The tests skip (with a message) when no browser is installed, unless
//! `OXYTALON_REQUIRE_BROWSER` is set, as in CI, where they must run.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};
use oxytalon_proxy::CertificateAuthority;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The browser to test with, or `None` (skip) when there is none.
pub(crate) fn browser() -> Option<oxytalon_browser::Browser> {
    match oxytalon_browser::find(None) {
        Ok(b) => {
            eprintln!("testing with {} ({})", b.name, b.path.display());
            Some(b)
        }
        Err(e) if std::env::var_os("OXYTALON_REQUIRE_BROWSER").is_some() => {
            panic!("OXYTALON_REQUIRE_BROWSER is set but no browser was found: {e}")
        }
        Err(e) => {
            eprintln!("SKIPPED: no Chromium-family browser on this machine ({e})");
            None
        }
    }
}

/// The test's own temporary directory for the CLI (and so for browser
/// profiles): a sweep here never touches anyone else's profiles.
pub(crate) fn tmp_of(project: &Path) -> PathBuf {
    project.parent().unwrap().join("tmp")
}

/// Run the CLI with stdout as a pipe, failing if it does not return within
/// `limit` (a browser holding the pipe would make it hang).
pub(crate) fn oxy(project: &Path, args: &[&str], limit: Duration) -> (i32, serde_json::Value) {
    let (tx, rx) = mpsc::channel();
    let tmp = tmp_of(project);
    std::fs::create_dir_all(&tmp).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxytalon"));
    cmd.env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        // Must not reach an isolated browser (isolated_browser.rs).
        .env("OXYTALON_TEST_SECRET", "s")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let what = format!("{args:?}");
    std::thread::spawn(move || {
        let _ = tx.send(cmd.output());
    });
    let out = rx
        .recv_timeout(limit)
        .unwrap_or_else(|_| panic!("{what} did not return within {limit:?}"))
        .expect("run oxytalon");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{what}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

pub(crate) struct Origin2 {
    pub(crate) port: u16,
    /// Request lines received.
    seen: Arc<Mutex<Vec<String>>>,
    /// Whole request heads received.
    heads: Arc<Mutex<Vec<String>>>,
    /// TLS handshakes started (TCP connections accepted).
    handshakes: Arc<std::sync::atomic::AtomicUsize>,
}

impl Origin2 {
    fn handshakes(&self) -> usize {
        self.handshakes.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn saw(&self, path: &str) -> bool {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.split(' ').nth(1) == Some(path))
    }

    /// The head of the request for `path` (without its query).
    fn head(&self, path: &str) -> Option<String> {
        let heads = self.heads.lock().unwrap();
        heads
            .iter()
            .find(|h| {
                let target = h.split(' ').nth(1).unwrap_or("");
                target.split('?').next() == Some(path)
            })
            .cloned()
    }

    pub(crate) async fn wait_for(&self, path: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(h) = self.head(path) {
                return h;
            }
            assert!(
                Instant::now() < deadline,
                "no request for {path}; got {:?}",
                self.seen.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// An HTTPS origin on 127.0.0.1 serving a small page over HTTP/1.1, with the
/// certificate chain `chain` (made by the caller).
async fn https_origin(key: Arc<rustls::sign::CertifiedKey>) -> Origin2 {
    https_site(key, |_| None).await
}

/// [`https_origin`] with pages of its own: `page` gives the content type and
/// body for a request target (`redirect` and where to), or `None` for the
/// small page.
pub(crate) async fn https_site(
    key: Arc<rustls::sign::CertifiedKey>,
    page: impl Fn(&str) -> Option<(&'static str, String)> + Send + Sync + 'static,
) -> Origin2 {
    let page = Arc::new(page);
    #[derive(Debug)]
    struct Fixed(Arc<rustls::sign::CertifiedKey>);
    impl rustls::server::ResolvesServerCert for Fixed {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(Fixed(key)));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let heads2 = heads.clone();
    let handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let h2 = handshakes.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            h2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let (seen, heads, page) = (s2.clone(), heads2.clone(), page.clone());
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(s).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    buf.drain(..end + 4);
                    let body: usize = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, v)| v.trim().parse().unwrap());
                    while buf.len() < body {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    buf.drain(..body);
                    seen.lock()
                        .unwrap()
                        .push(head.lines().next().unwrap_or("").to_string());
                    let (kind, body) =
                        page(head.split(' ').nth(1).unwrap_or("")).unwrap_or_else(|| {
                            let small = "<html><head><title>OxyTalon managed browser test\
                                         </title></head><body><h1>intercepted</h1></body></html>";
                            ("text/html", small.to_string())
                        });
                    heads.lock().unwrap().push(head);
                    let resp = match kind {
                        "redirect" => format!(
                            "HTTP/1.1 302 Found\r\nLocation: {body}\r\nContent-Length: 0\r\n\r\n"
                        ),
                        _ => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        ),
                    };
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Origin2 {
        port,
        seen,
        heads,
        handshakes,
    }
}

/// A TCP relay to `to` that counts connections.
async fn relay(
    to: std::net::SocketAddr,
) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n2 = n.clone();
    tokio::spawn(async move {
        while let Ok((mut a, _)) = l.accept().await {
            n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut b) = tokio::net::TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        }
    });
    (addr, n)
}

/// A certificate for 127.0.0.1 from a CA that nobody trusts.
pub(crate) fn untrusted_leaf(dir: &Path) -> Arc<rustls::sign::CertifiedKey> {
    CertificateAuthority::load_or_create(dir)
        .unwrap()
        .leaf("127.0.0.1")
        .unwrap()
}

pub(crate) fn tempdir() -> tempfile::TempDir {
    // Short: Unix socket paths are limited to about 100 bytes.
    if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap()
}

/// A project with an engagement allowing 127.0.0.1, served by an in-process
/// engine on the project socket, proxy not started.
pub(crate) async fn serve_project(dir: &Path) -> (PathBuf, Arc<Engine>) {
    let p = oxytalon_core::create_project(&dir.join("p")).unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::default(),
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine
        .new_engagement(&Origin::User("t".into()), "browser", scope)
        .unwrap();
    tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (p, engine)
}

/// Run the browser directly (not through OxyTalon) with the given switches,
/// headless, dumping the DOM of `url`, and wait for it to exit.
fn run_browser_directly(browser: &Path, profile: &Path, switches: &[String], url: &str) {
    let mut cmd = Command::new(browser);
    cmd.arg(format!("--user-data-dir={}", profile.display()))
        .args(switches)
        .args(["--headless=new", "--dump-dom", url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("start the browser");
    let deadline = Instant::now() + Duration::from_secs(120);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the browser did not exit");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_browser_loads_https_through_the_proxy_without_certificate_errors() {
    let Some(browser) = browser() else { return };
    let dir = tempdir();
    let (p, engine) = serve_project(dir.path()).await;
    let origin = https_origin(untrusted_leaf(&dir.path().join("other-ca"))).await;
    assert!(engine.proxy_listen().is_none());

    // The proxy is not running: `oxytalon browser` starts it on a free
    // loopback port, launches the browser, waits for it (--dump-dom makes
    // headless Chromium exit once the page has loaded) and removes the profile.
    let url = format!("https://127.0.0.1:{}/managed", origin.port);
    let pp = p.clone();
    let u = url.clone();
    let (code, v) = blocking(move || {
        oxy(
            &pp,
            &[
                "browser",
                "--wait",
                "--url",
                &u,
                "--browser-arg=--headless=new",
                "--browser-arg=--dump-dom",
            ],
            Duration::from_secs(180),
        )
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let d = &v["data"];
    assert_eq!(d["waited"], true);
    assert_eq!(d["exited"]["profile_removed"], true, "{v}");
    let profile = PathBuf::from(d["launched"]["profile_dir"].as_str().unwrap());
    assert!(!profile.exists(), "profile removed after exit");
    assert!(profile.starts_with(tmp_of(&p)), "profile in the temp dir");

    // The proxy was started for the browser, on loopback, not on 8080, and
    // the address the engine reports is the one actually bound.
    assert_eq!(d["launched"]["proxy_started"], true);
    let listen = engine.proxy_listen().expect("proxy running");
    assert!(listen.ip().is_loopback());
    assert_ne!(listen.port(), 0);
    assert_ne!(listen.port(), 8080);
    assert_eq!(d["launched"]["proxy"], listen.to_string());
    std::net::TcpStream::connect(listen).expect("the reported address accepts connections");

    // The page loaded: TLS between browser and proxy was accepted (with a
    // certificate error the browser would never send the request), and the
    // request reached the origin through the proxy and was recorded.
    assert!(origin.saw("/managed"), "origin saw {:?}", origin.seen);
    let pp = p.clone();
    let (code, v) = blocking(move || {
        oxy(
            &pp,
            &["flows", "query", "path:/managed AND status:200"],
            Duration::from_secs(30),
        )
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let flows = v["data"]["flows"].as_array().unwrap();
    assert_eq!(flows.len(), 1, "{v}");
    assert_eq!(flows[0]["scheme"], "https");
    assert_eq!(flows[0]["host"], "127.0.0.1");

    // Audit: the proxy start and the launch.
    let audit = engine.audit(100).unwrap();
    let launch = audit
        .iter()
        .find(|e| e.action == "browser.launch")
        .expect("browser.launch audited");
    assert_eq!(launch.args["proxy"], listen.to_string(), "{}", launch.args);
    assert_eq!(launch.args["url"], url);
    assert_eq!(launch.args["browser"], browser.path.display().to_string());
    assert!(audit.iter().any(|e| e.action == "proxy.start"));

    // Controls, with the browser run directly through the same proxy.
    let key = engine.ca().unwrap().leaf_spki_sha256();
    // A counting relay in front of the proxy shows that the browser did use it.
    let (relay, relayed) = relay(listen).await;
    let common = vec![
        format!("--proxy-server=http://{relay}"),
        "--proxy-bypass-list=<-loopback>".to_string(),
        "--no-first-run".to_string(),
    ];
    // Without the SPKI switch the proxy's certificate is refused: the page
    // never loads. So nothing else (a trust store) made it pass above.
    let b = browser.path.clone();
    let prof = dir.path().join("control-profile");
    let control_url = format!("https://127.0.0.1:{}/control", origin.port);
    let (c, u) = (common.clone(), control_url.clone());
    blocking(move || run_browser_directly(&b, &prof, &c, &u)).await;
    assert!(
        relayed.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "the browser did connect to the proxy"
    );
    assert!(
        !origin.saw("/control"),
        "without the SPKI switch the certificate must be refused"
    );

    // The SPKI switch trusts OxyTalon's leaf key, not the project CA: a
    // server that sends the project's (public) CA certificate in its chain,
    // with a leaf of its own, is still refused. The browser goes straight
    // to that server here, as it would if something bypassed the proxy.
    let rogue_leaf = untrusted_leaf(&dir.path().join("rogue-ca"));
    let chain = vec![
        rogue_leaf.cert[0].clone(),
        engine.ca().unwrap().cert_der().clone(),
    ];
    let rogue = https_origin(Arc::new(rustls::sign::CertifiedKey::new(
        chain,
        rogue_leaf.key.clone(),
    )))
    .await;
    let b = browser.path.clone();
    let prof = dir.path().join("rogue-profile");
    let rogue_url = format!("https://127.0.0.1:{}/rogue", rogue.port);
    let switches = vec![
        format!(
            "--ignore-certificate-errors-spki-list={}",
            oxytalon_browser::base64(&key)
        ),
        "--no-first-run".to_string(),
        "--no-proxy-server".to_string(),
    ];
    blocking(move || run_browser_directly(&b, &prof, &switches, &rogue_url)).await;
    assert!(
        rogue.handshakes() > 0,
        "the browser did connect to the server"
    );
    assert!(
        !rogue.saw("/rogue"),
        "a chain holding the project CA must not be trusted"
    );
}

/// Without `--wait` and the link, the command returns as soon as the browser runs, even
/// with stdout a pipe (on Windows the browser must not inherit it), and the
/// profile stays until the browser has exited; then a later launch's sweep
/// removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_browser_does_not_hold_the_output_and_its_profile_is_swept() {
    if browser().is_none() {
        return;
    }
    let dir = tempdir();
    let (p, engine) = serve_project(dir.path()).await;

    let pp = p.clone();
    let started = Instant::now();
    let (code, v) = blocking(move || {
        oxy(
            &pp,
            &["browser", "--no-link", "--browser-arg=--headless=new"],
            Duration::from_secs(60),
        )
    })
    .await;
    assert_eq!(code, 0, "{v}");
    eprintln!("returned after {:?}", started.elapsed());
    let d = &v["data"]["launched"];
    assert_eq!(v["data"]["waited"], false);
    assert_eq!(d["url"], "about:blank");
    assert_eq!(d["linked"], false);
    let pid = d["pid"].as_u64().unwrap() as u32;
    let profile = PathBuf::from(d["profile_dir"].as_str().unwrap());
    let root = tmp_of(&p);
    assert!(profile.starts_with(&root), "profile in the temp dir");

    // The browser runs and holds its profile: a sweep keeps it.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !oxytalon_browser::profile::in_use(&profile) {
        assert!(
            Instant::now() < deadline,
            "the browser never locked its profile"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let r = root.clone();
    let swept = blocking(move || oxytalon_browser::profile::sweep(&r, Duration::ZERO)).await;
    assert!(
        !swept.contains(&profile),
        "a running browser's profile is kept"
    );
    assert!(profile.exists());
    assert!(
        engine
            .audit(100)
            .unwrap()
            .iter()
            .any(|e| e.action == "browser.launch" && e.args["pid"] == pid)
    );

    // Kill it, as a crash would: no clean exit. The next sweep removes it.
    stop(pid);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let r = root.clone();
        blocking(move || oxytalon_browser::profile::sweep(&r, Duration::ZERO)).await;
        if !profile.exists() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the profile of a killed browser was not swept"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// Whether the browser was given this request's headers by the link: it then
/// sends them sorted, so `Accept` before `User-Agent`; on its own it sends
/// them the other way round.
fn went_through_the_link(head: &str) -> bool {
    let at = |name: &str| {
        head.lines()
            .position(|l| l.to_ascii_lowercase().starts_with(name))
            .unwrap_or_else(|| panic!("no {name} in {head}"))
    };
    at("accept:") < at("user-agent:")
}

#[cfg(unix)]
pub(crate) fn alive(pid: u32) -> bool {
    let out = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let stat = String::from_utf8_lossy(&out.stdout).trim().to_string();
    !stat.is_empty() && !stat.starts_with('Z')
}

#[cfg(windows)]
pub(crate) fn alive(pid: u32) -> bool {
    let out = Command::new("tasklist")
        .args(["/NH", "/FO", "CSV", "/FI", &format!("PID eq {pid}")])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\""))
}

pub(crate) fn stop(pid: u32) {
    assert!(alive(pid), "the browser {pid} had already gone");
    let out = if cfg!(windows) {
        Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .output()
    } else {
        Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .output()
    };
    // taskkill also fails when one of the browser's own processes ended while
    // it went through them; what counts is the browser itself. taskkill's own
    // word on it comes first, because with many tests side by side another
    // process can have the same id moments later.
    let out = out.unwrap();
    let ended = format!("SUCCESS: The process with PID {pid} ");
    if !out.status.success() && !String::from_utf8_lossy(&out.stdout).contains(&ended) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while alive(pid) {
            assert!(Instant::now() < deadline, "{pid} still runs: {out:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Why a profile may still be there: what is in it and which processes were
/// started with it or hold a browser.
fn what_holds(profile: &Path) -> String {
    let mut out = String::from("left in it:\n");
    let mut dirs = vec![profile.to_path_buf()];
    let mut lines = 0;
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                dirs.push(e.path());
            }
            if lines < 60 {
                out += &format!("  {}\n", e.path().display());
            }
            lines += 1;
        }
    }
    out += &format!("  ({lines} entries)\nremoving it now: ");
    out += &format!("{:?}\n", std::fs::remove_dir_all(profile));
    if cfg!(unix)
        && let Ok(ps) = Command::new("ps")
            .args(["-axww", "-o", "pid=,ppid=,stat=,etime=,command="])
            .output()
    {
        let name = profile.file_name().unwrap().to_string_lossy().to_string();
        out += "processes:\n";
        for l in String::from_utf8_lossy(&ps.stdout).lines() {
            if l.contains(&name) || l.contains("--hold") {
                out += &format!("  {}\n", l.chars().take(300).collect::<String>());
            }
        }
    }
    out
}

#[cfg(unix)]
pub(crate) async fn wait_until(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let deadline = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The browser `oxytalon browser` opens is linked: the command returns, a
/// process of its own holds the link, every kind of request goes through it
/// and works, and **no target ever sees a label**, not even one whose TLS
/// the proxy relays unread. When the browser ends, its profile goes; when
/// the holder ends, the browser does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_browser_works_and_its_labels_stay_inside() {
    const LABEL: &str = "x-oxytalon-page";
    if browser().is_none() {
        return;
    }
    let dir = tempdir();
    let (p, engine) = serve_project(dir.path()).await;
    // Relayed unread, so the browser sees this origin's own certificate: one
    // with the project's leaf key, which it trusts.
    let relayed = https_origin(engine.ca().unwrap().leaf("127.0.0.1").unwrap()).await;
    engine
        .set_tls_passthrough(
            &Origin::User("t".into()),
            vec![format!("127.0.0.1:{}", relayed.port)],
        )
        .unwrap();
    let relayed_url = format!("https://127.0.0.1:{}/relayed", relayed.port);
    let origin = https_site(
        untrusted_leaf(&dir.path().join("other-ca")),
        move |target| {
            let html = |s: String| Some(("text/html", s));
            match target {
                "/start" => html(format!(
                    "<iframe src=/frame></iframe><script>
                 fetch('/post', {{ method: 'POST', body: 'x'.repeat(300000) }});
                 fetch('/forged', {{ headers: {{ 'X-OxyTalon-Page': 'forged' }} }});
                 new Worker('/worker.js');
                 fetch('{relayed_url}', {{ mode: 'no-cors' }});
                 window.open('/popup');
                 fetch('/report?webdriver=' + navigator.webdriver);
                 </script>"
                )),
                "/popup" => html("<script>fetch('/from-popup')</script>".into()),
                "/frame" => html("<script>fetch('/from-frame')</script>".into()),
                "/worker.js" => Some(("text/javascript", "fetch('/from-worker')".into())),
                _ => None,
            }
        },
    )
    .await;

    let open = async |url: String| {
        let pp = p.clone();
        let (code, v) = blocking(move || {
            oxy(
                &pp,
                &[
                    "browser",
                    "--url",
                    &url,
                    "--browser-arg=--headless=new",
                    "--browser-arg=--disable-popup-blocking",
                ],
                Duration::from_secs(90),
            )
        })
        .await;
        assert_eq!(code, 0, "{v}");
        let d = v["data"]["launched"].clone();
        assert_eq!(d["linked"], true, "{v}");
        let profile = PathBuf::from(d["profile_dir"].as_str().unwrap());
        (d["pid"].as_u64().unwrap() as u32, profile)
    };
    let (pid, profile) = open(format!("https://127.0.0.1:{}/start", origin.port)).await;

    for path in [
        "/start",
        "/frame",
        "/from-frame",
        "/forged",
        "/worker.js",
        "/from-worker",
        "/popup",
        "/from-popup",
    ] {
        let head = origin.wait_for(path).await;
        assert!(went_through_the_link(&head), "{path} was missed: {head}");
    }
    let post = origin.wait_for("/post").await.to_ascii_lowercase();
    assert!(post.contains("content-length: 300000"), "{post}");
    let report = origin.wait_for("/report").await;
    assert!(
        report.starts_with("GET /report?webdriver=false "),
        "{report}"
    );

    // Not labelled, so the browser's own order of headers is left alone.
    let head = relayed.wait_for("/relayed").await;
    assert!(!went_through_the_link(&head), "{head}");

    for o in [&origin, &relayed] {
        for h in o.heads.lock().unwrap().iter() {
            assert!(!h.to_ascii_lowercase().contains(LABEL), "{h}");
        }
    }
    let pp = p.clone();
    let (_, v) = blocking(move || {
        oxy(
            &pp,
            &["flows", "query", &format!("req.head~\"{LABEL}\"")],
            Duration::from_secs(30),
        )
    })
    .await;
    assert_eq!(v["data"]["flows"].as_array().map(Vec::len), Some(0), "{v}");
    assert!(
        engine
            .audit(100)
            .unwrap()
            .iter()
            .any(|e| e.action == "browser.launch" && e.args["linked"] == true)
    );

    // The browser ends: whoever held it takes the profile away.
    assert!(profile.exists());
    stop(pid);
    let deadline = Instant::now() + Duration::from_secs(90);
    while profile.exists() {
        assert!(
            Instant::now() < deadline,
            "the profile stayed\n{}",
            what_holds(&profile)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The holder ends: the browser does not run on without its link.
    #[cfg(unix)]
    {
        let (pid, _) = open("about:blank".into()).await;
        let out = Command::new("ps")
            .args(["-o", "ppid=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        let holder: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        assert!(holder > 1);
        stop(holder);
        wait_until("the browser stayed", Duration::from_secs(30), || {
            !alive(pid)
        })
        .await;
    }
}

/// Every flow of a linked browser says what in the page sent it: the
/// function and the calls before it, also from before an `await`, a line of
/// HTML, a worker, a redirect, a preflight and a WebSocket. A `debugger`
/// line does not stop the page although the link uses the debugger.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_browser_says_which_code_sent_each_request() {
    if browser().is_none() {
        return;
    }
    let dir = tempdir();
    let (p, _engine) = serve_project(dir.path()).await;
    let ca = dir.path().join("other-ca");
    let other = https_origin(untrusted_leaf(&ca)).await;
    let elsewhere = format!("https://127.0.0.1:{}/elsewhere", other.port);
    let origin = https_site(untrusted_leaf(&ca), move |target| match target {
        "/start" => Some((
            "text/html",
            "<!doctype html>\n<title>t</title>\n<img src=/picture>\n<script src=/app.js></script>\n\
             <iframe src=/frame></iframe>"
                .into(),
        )),
        "/frame" => Some(("text/html", "<script>fetch('/framed')</script>".into())),
        "/app.js" => Some((
            "text/javascript",
            format!(
                "async function checkout() {{\n  await new Promise(r => setTimeout(r, 20));\n  sign();\n}}\n\
                 function sign() {{\n  debugger;\n  fetch('/signed');\n  fetch('/moved');\n}}\n\
                 function connect() {{ new WebSocket('wss://' + location.host + '/socket') }}\n\
                 function ask() {{ fetch('{elsewhere}', {{ headers: {{ 'X-A': '1' }} }}).catch(() => 0) }}\n\
                 checkout(); connect(); ask(); new Worker('/worker.js');\n"
            ),
        )),
        "/moved" => Some(("redirect", "/landed".into())),
        "/worker.js" => Some((
            "text/javascript",
            "function work() { fetch('/worked') }\nwork()".into(),
        )),
        _ => None,
    })
    .await;
    let base = format!("https://127.0.0.1:{}", origin.port);
    let (pp, url) = (p.clone(), format!("{base}/start"));
    let (code, v) = blocking(move || {
        let args = ["browser", "--url", &url, "--browser-arg=--headless=new"];
        oxy(&pp, &args, Duration::from_secs(90))
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let pid = v["data"]["launched"]["pid"].as_u64().unwrap() as u32;

    let paths = [
        "/start",
        "/picture",
        "/app.js",
        "/signed",
        "/moved",
        "/landed",
        "/socket",
        "/elsewhere",
        "/worked",
        "/framed",
    ];
    let q = async |args: Vec<String>| {
        let pp = p.clone();
        blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let (code, v) = oxy(&pp, &args, Duration::from_secs(30));
            assert_eq!(code, 0, "{v}");
            v["data"].clone()
        })
        .await
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut flows = std::collections::HashMap::new();
    for path in paths {
        let row = loop {
            let found = q(vec![
                "flows".into(),
                "query".into(),
                format!("path:{path} AND sent_by:*"),
            ])
            .await;
            if let Some(f) = found["flows"].get(0) {
                break f.clone();
            }
            if Instant::now() >= deadline {
                // Whether it was not recorded, or its source never told.
                let any = vec!["flows".into(), "query".into(), format!("path:{path}")];
                panic!("nobody sent {path}: {found}; recorded: {}", q(any).await);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let id = row["id"].to_string();
        let shown = q(vec!["flows".into(), "show".into(), id]).await;
        let source = shown["source"].clone();
        assert!(source.is_object(), "{shown}");
        flows.insert(path, (row, source));
    }
    let sent_by = |path: &str| flows[path].0["sent_by"].as_str().unwrap().to_string();
    assert_eq!(sent_by("/start"), "browser");
    assert_eq!(sent_by("/picture"), format!("{base}/start:3"));
    assert_eq!(sent_by("/app.js"), format!("{base}/start:4"));
    assert_eq!(sent_by("/signed"), format!("sign ({base}/app.js:7:3)"));
    // The code itself, from the traffic recorded.
    let id = flows["/signed"].0["id"].to_string();
    let code = q(vec!["flows".into(), "source".into(), id]).await;
    assert_eq!(code["code_flow"], flows["/app.js"].0["id"], "{code}");
    let at = code["mark"]["at"].as_u64().unwrap() as usize;
    let text = code["text"].as_str().unwrap();
    assert!(text[at..].starts_with("fetch('/signed'"), "{code}");
    assert_eq!(sent_by("/moved"), format!("sign ({base}/app.js:8:3)"));
    assert_eq!(sent_by("/landed"), sent_by("/moved"));
    assert_eq!(flows["/landed"].1["redirected"], true);
    assert_eq!(flows["/moved"].1["redirected"], false);
    assert!(sent_by("/socket").starts_with("connect ("));
    // The browser asks first on its own; it names the code it asks for.
    assert_eq!(flows["/elsewhere"].0["method"], "OPTIONS");
    assert_eq!(flows["/elsewhere"].1["kind"], "preflight");
    assert!(sent_by("/elsewhere").starts_with("ask ("));
    assert!(sent_by("/worked").starts_with(&format!("work ({base}/worker.js:1:")));
    // Through the `await`, back to who called it.
    let stack = flows["/signed"].1["stack"].as_array().unwrap();
    let calls: Vec<_> = stack
        .iter()
        .map(|f| f["function"].as_str().unwrap())
        .collect();
    assert_eq!(calls[..2], ["sign", "checkout"], "{stack:?}");
    assert!(stack.iter().any(|f| f["after"] == "await"), "{stack:?}");
    for path in paths {
        assert_eq!(flows[path].0["tab"], 1, "{path}");
    }
    assert_eq!(flows["/signed"].0["page"], format!("{base}/start"));
    assert_eq!(flows["/framed"].0["page"], format!("{base}/frame"));
    stop(pid);
}

/// What the pages of a linked browser do with text from outside them is kept
/// as leads: markup, code made from text (with what the text was cut into),
/// an address, a frame's message and storage. Pages that use the same text
/// safely give none, and the pages cannot see that they are watched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_browser_tells_what_pages_do_with_outside_text() {
    if browser().is_none() {
        return;
    }
    let dir = tempdir();
    let (p, _engine) = serve_project(dir.path()).await;
    let ca = dir.path().join("other-ca");
    let origin = https_site(untrusted_leaf(&ca), |target| {
        let path = target.split('?').next().unwrap_or(target);
        match path {
            "/start" => Some((
                "text/html",
                "<!doctype html>\n<div id=a></div><script src=/app.js></script>\n\
                 <iframe src=/safe?said=friendly></iframe>"
                    .into(),
            )),
            "/app.js" => Some((
                "text/javascript",
                "const q = new URLSearchParams(location.search);\n\
                 function greet() { document.getElementById('a').innerHTML = '<b>' + q.get('name') + '</b>' }\n\
                 function calc() { eval('var sum = \"' + q.get('sum') + '\"') }\n\
                 onmessage = function hear(e) { document.getElementById('a').innerHTML = e.data.say };\n\
                 localStorage.setItem('shown', 'remembered text');\n\
                 function recall() { document.getElementById('a').innerHTML = localStorage.getItem('shown') }\n\
                 greet(); calc(); recall();\n\
                 fetch('/seen?' + ['__oxlive', 'oxytalon'].filter(n => n in window).length);\n\
                 addEventListener('load', () => { postMessage({ say: 'a message text' }, '*');\n\
                 setTimeout(function leave() { location.assign(q.get('next')) }, 700) });\n"
                    .into(),
            )),
            "/safe" => Some((
                "text/html",
                "<p id=a></p><script>document.getElementById('a').textContent = \
                 new URLSearchParams(location.search).get('said')</script>"
                    .into(),
            )),
            "/landed" => Some(("text/html", "<p>here</p>".into())),
            _ => None,
        }
    })
    .await;
    let base = format!("https://127.0.0.1:{}", origin.port);
    let url = format!("{base}/start?name=grace-hopper&sum=forty-two&next=/landed");
    let pp = p.clone();
    let (code, v) = blocking(move || {
        let args = ["browser", "--url", &url, "--browser-arg=--headless=new"];
        oxy(&pp, &args, Duration::from_secs(90))
    })
    .await;
    assert_eq!(code, 0, "{v}");
    let pid = v["data"]["launched"]["pid"].as_u64().unwrap() as u32;
    let q = async |args: &[&str]| {
        let (pp, args) = (p.clone(), args.iter().map(|a| a.to_string()));
        let args: Vec<String> = args.collect();
        blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let (code, v) = oxy(&pp, &args, Duration::from_secs(30));
            assert_eq!(code, 0, "{v}");
            v["data"].clone()
        })
        .await
    };

    let wanted = [
        ("query", "name", "innerHTML", "grace-hopper", "greet"),
        ("query", "sum", "eval", "forty-two", "calc"),
        ("query", "next", "location", "/landed", "leave"),
        ("message", "say", "innerHTML", "a message text", "hear"),
        ("storage", "shown", "innerHTML", "", "recall"),
    ];
    let deadline = Instant::now() + Duration::from_secs(60);
    let leads = loop {
        let v = q(&["dom", "leads"]).await;
        let leads = v["leads"].as_array().unwrap().clone();
        if leads.len() >= wanted.len() {
            break leads;
        }
        assert!(Instant::now() < deadline, "too few: {v}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    // Late ones would show by now: the page after it has loaded.
    origin.wait_for("/landed").await;
    for (source, name, sink, value, by) in wanted {
        let l = leads
            .iter()
            .find(|l| l["source"] == source && l["sink"] == sink && l["name"] == name)
            .unwrap_or_else(|| panic!("no {source} {name} -> {sink}: {leads:?}"));
        assert!(l["value"].as_str().unwrap().contains(value), "{l}");
        assert_eq!(l["stack"][0]["function"], by, "{l}");
        assert_eq!(l["tab"], 1, "{l}");
        assert!(
            l["page"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{base}/start")),
            "{l}"
        );
        // What storage holds may be a login: its text is not kept.
        assert!(!l.to_string().contains("remembered"), "{l}");
        // The code itself, from the traffic recorded.
        let code = q(&["dom", "lead-code", &l["id"].to_string()]).await;
        assert_eq!(code["function"], by, "{code}");
        assert!(code["text"].as_str().unwrap().contains(by), "{code}");
    }
    assert_eq!(leads.len(), wanted.len(), "{leads:?}");
    // The page finds nothing of the watching in its window.
    let seen = origin.wait_for("/seen").await;
    assert!(seen.starts_with("GET /seen?0 "), "{seen}");

    let v = q(&["dom", "leads", "--sink", "eval"]).await;
    assert_eq!(v["total"], 1, "{v}");
    assert_eq!(q(&["dom", "clear-leads"]).await["cleared"], wanted.len());
    assert_eq!(q(&["dom", "leads"]).await["total"], 0);
    stop(pid);
}

/// What an open page holds is asked of the running browser: names of storage
/// and cookies (those scripts cannot read too), a frame of another site
/// included, and the console messages that matter. Values come one by one,
/// secrets in messages not at all, and the project keeps nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_browser_shows_what_an_open_page_holds() {
    if browser().is_none() {
        return;
    }
    let dir = tempdir();
    let (p, _engine) = serve_project(dir.path()).await;
    let ca = dir.path().join("other-ca");
    let origin = https_site(untrusted_leaf(&ca), |target| {
        Some(match target {
            "/start" => (
                "text/html\r\nset-cookie: sid=cookie-value-1; HttpOnly; Secure; SameSite=Lax; Path=/",
                "<!doctype html><title>The shop</title><script src=/app.js></script>\n\
                 <script>document.write('<iframe src=\"https://localhost:' + location.port + '/frame\"></iframe>')\
                 </script>"
                    .into(),
            ),
            "/app.js" => (
                "text/javascript",
                "localStorage.setItem('access_token', 'stored-value-1\\nline two');\n\
                 sessionStorage.setItem('step', '2');\n\
                 for (let i = 0; i < 3; i++) console.log('signed in with token', 'abcdef0123456789');\n\
                 console.log('the cart is ready', { items: 2 });\n\
                 function broken() { undefined.price }\n\
                 broken();\n"
                    .into(),
            ),
            "/frame" => (
                "text/html",
                "<script>localStorage.setItem('of-the-frame', 'x');\
                 console.warn('calling http://10.1.2.3/api')</script>"
                    .into(),
            ),
            "/next" => ("text/html", "<title>Next</title><p>here</p>".into()),
            _ => return None,
        })
    })
    .await;
    let base = format!("https://127.0.0.1:{}", origin.port);
    let q = async |args: &[&str]| {
        let (p, args) = (p.clone(), args.iter().map(|a| a.to_string()));
        let args: Vec<String> = args.collect();
        blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            oxy(&p, &args, Duration::from_secs(90))
        })
        .await
    };

    let (code, v) = q(&["dom", "page-state"]).await;
    assert_eq!(
        (code, &v["data"]["shown"]),
        (0, &serde_json::Value::Null),
        "{v}"
    );
    let url = format!("{base}/start");
    let (code, v) = q(&["browser", "--url", &url, "--browser-arg=--headless=new"]).await;
    assert_eq!(code, 0, "{v}");
    let pid = v["data"]["launched"]["pid"].as_u64().unwrap() as u32;

    let deadline = Instant::now() + Duration::from_secs(60);
    let state = loop {
        let (_, v) = q(&["dom", "page-state"]).await;
        let s = &v["data"]["shown"];
        let n = |k: &str| s[k].as_array().map_or(0, Vec::len);
        if n("entries") >= 4 && n("console") >= 3 {
            break v["data"].clone();
        }
        assert!(Instant::now() < deadline, "too little: {v}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let shown = &state["shown"];
    assert_eq!(state["tabs"][0]["title"], "The shop", "{state}");
    assert_eq!(shown["url"], url.as_str(), "{state}");
    let names: Vec<_> = shown["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let s = |k: &str| e[k].as_str().unwrap().to_string();
            (s("area"), s("of"), s("name"))
        })
        .collect();
    // Chrome keeps it apart for each site the frame is shown in.
    let frame = format!("https://localhost:{} in https://127.0.0.1", origin.port);
    for (area, of, name) in [
        ("local_storage", base.as_str(), "access_token"),
        ("local_storage", &frame, "of-the-frame"),
        ("session_storage", &base, "step"),
        ("cookie", "127.0.0.1", "sid"),
    ] {
        let want = (area.to_string(), of.to_string(), name.to_string());
        assert!(names.contains(&want), "no {want:?} in {names:?}");
    }
    let mut entries = shown["entries"].as_array().unwrap().iter();
    let sid = entries.find(|e| e["name"] == "sid").unwrap();
    let flags = &sid["cookie"];
    assert_eq!(
        (&flags["http_only"], &flags["secure"]),
        (&true.into(), &true.into())
    );
    assert_eq!(flags["same_site"], "Lax");

    // What matters comes first; the rest is one switch away.
    let console = shown["console"].as_array().unwrap();
    let about: Vec<_> = console.iter().map(|c| c["about"][0].clone()).collect();
    assert_eq!(about, ["secret", "internal", "error"], "{console:?}");
    assert_eq!(console[0]["count"], 3, "{console:?}");
    assert_eq!(console[0]["stack"][0]["line"], 3, "{console:?}");
    assert!(console[2]["text"].as_str().unwrap().contains("price"));
    assert_eq!(console[2]["stack"][0]["function"], "broken");
    assert!(shown["quiet_console"].as_u64().unwrap() >= 1, "{state}");
    let (_, all) = q(&["dom", "page-state", "--all-console"]).await;
    let all = all["data"].to_string();
    assert!(all.contains("the cart is ready {items: 2}"), "{all}");
    for hidden in ["cookie-value-1", "stored-value-1", "abcdef0123456789"] {
        assert!(!all.contains(hidden), "{hidden} in {all}");
    }

    let value = async |name: &str| {
        let (code, v) = q(&["dom", "page-value", name]).await;
        assert_eq!(code, 0, "{v}");
        v["data"]["value"].clone()
    };
    assert_eq!(value("access_token").await, "stored-value-1\nline two");
    assert_eq!(value("sid").await, "cookie-value-1");
    assert_eq!(value("of-the-frame").await, "x");
    let (code, v) = q(&["dom", "page-value", "nothing"]).await;
    assert!(code != 0 && v["error"]["code"] == "not_found", "{v}");

    // Asking left no trace of a value in what the project keeps of its own.
    let (_, audit) = q(&["audit"]).await;
    assert!(!audit.to_string().contains("stored-value-1"), "{audit}");
    stop(pid);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (_, v) = q(&["dom", "page-state"]).await;
        if v["data"]["browsers"].as_array().unwrap().is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "still linked: {v}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A real page stops where it was told to: before a request leaves, at a call
/// a recorded request names, and before the request is signed. What it holds
/// there can be read, and it goes on as if nothing happened. The page's own
/// `debugger` lines stop nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_browser_pauses_before_a_request_is_signed() {
    if browser().is_none() {
        return;
    }
    let dir = tempdir();
    let (p, _engine) = serve_project(dir.path()).await;
    let ca = dir.path().join("other-ca");
    let sent = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = sent.clone();
    // The answer to one order has the page load again: only when told to, as
    // a page that leaves takes a frame that stands still with it.
    let again = Arc::new(AtomicBool::new(false));
    let load_again = again.clone();
    let origin = https_site(untrusted_leaf(&ca), move |target| {
        Some(match target.split('?').next().unwrap_or_default() {
            "/start" => (
                "text/html",
                "<!doctype html><title>Orders</title><script src=/app.js></script>\n\
                 <script>document.write('<iframe src=\"https://localhost:' + location.port + '/frame\"></iframe>')\
                 </script>"
                    .into(),
            ),
            "/app.js" => (
                "text/javascript",
                "const SIGNING_KEY = 'key-of-the-shop';\n\
                 function sign(body) { return btoa(SIGNING_KEY + body).slice(0, 8); }\n\
                 async function order(n) {\n\
                 debugger;\n\
                 const body = JSON.stringify({ item: n });\n\
                 const nonce = new Uint8Array([1, 2, 255]);\n\
                 const signature = sign(body);\n\
                 return fetch('/api/orders?n=' + n + '&s=' + signature + '&b=' + nonce.length);\n\
                 }\n\
                 let n = 0;\n\
                 setInterval(() => order(++n).then((r) => r.json()).then((said) => {\n\
                 if (said.again) location.href = '/start?again';\n\
                 }), 300);\n"
                    .into(),
            ),
            "/frame" => (
                "text/html",
                "<script>setInterval(() => fetch('/api/frame'), 300)</script>".into(),
            ),
            "/api/orders" | "/api/frame" => {
                seen.lock().unwrap().push(target.to_string());
                let again = target.contains("/orders") && load_again.swap(false, Ordering::SeqCst);
                ("application/json", format!("{{\"again\":{again}}}"))
            }
            _ => return None,
        })
    })
    .await;
    let base = format!("https://127.0.0.1:{}", origin.port);
    let q = async |args: &[&str]| {
        let (p, args) = (p.clone(), args.iter().map(|a| a.to_string()));
        let args: Vec<String> = args.collect();
        let (code, v) = blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            oxy(&p, &args, Duration::from_secs(90))
        })
        .await;
        assert_eq!(code, 0, "{v}");
        v["data"].clone()
    };
    let url = format!("{base}/start");
    let v = q(&["browser", "--url", &url, "--browser-arg=--headless=new"]).await;
    let pid = v["launched"]["pid"].as_u64().unwrap() as u32;
    let orders = || {
        let sent = sent.lock().unwrap();
        sent.iter().filter(|t| t.contains("/orders")).count()
    };
    let until = async |what: &str, done: &dyn Fn(&serde_json::Value) -> bool, args: &[&str]| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let v = q(args).await;
            if done(&v) {
                return v;
            }
            assert!(Instant::now() < deadline, "never {what}: {v}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let stops = |v: &serde_json::Value| v["stops"].as_array().map_or(0, Vec::len);
    let one_stop = |v: &serde_json::Value| stops(v) == 1;
    let value = |v: &serde_json::Value, name: &str| {
        let all = v["variables"].as_array().unwrap();
        let found = all.iter().find(|x| x["name"] == name);
        found.map(|x| x["value"].as_str().unwrap().to_string())
    };

    // Its `debugger` line did not stop it. Now a request does, once.
    let known = |v: &serde_json::Value| {
        v["flows"].as_array().is_some_and(|f| {
            f.iter()
                .any(|f| f["sent_by"].as_str().is_some_and(|s| s.contains("app.js")))
        })
    };
    let query = ["flows", "query", "path:/api/orders* AND sent_by~app.js"];
    let flows = until("an order with its code", &known, &query).await;
    let v = q(&["dom", "pause", "--request", "/api/orders"]).await;
    assert_eq!(v["added"], 1, "{v}");
    let v = until("stopped", &one_stop, &["dom", "pauses"]).await;
    let stop_1 = &v["stops"][0];
    let asked = stop_1["request"].as_str().unwrap();
    assert!(asked.contains("/api/orders?n="), "{v}");
    assert_eq!(stop_1["calls"][0]["function"], "order", "{v}");
    assert_eq!(v["points"], serde_json::json!([]), "only once: {v}");
    let held = q(&["dom", "paused-values"]).await;
    assert!(value(&held, "body").unwrap().contains("item"), "{held}");
    assert_eq!(value(&held, "SIGNING_KEY").unwrap(), "key-of-the-shop");
    assert!(value(&held, "nonce").unwrap().contains("0102ff"), "{held}");
    // It stands still, and still answers.
    let state = q(&["dom", "page-state"]).await;
    assert_eq!(state["tabs"][0]["title"], "Orders", "{state}");
    // An order sent before the stop may still arrive; then none does, where a
    // page that goes on sends one every 300 ms.
    let deadline = Instant::now() + Duration::from_secs(20);
    let before = loop {
        let n = orders();
        tokio::time::sleep(Duration::from_millis(900)).await;
        if orders() == n {
            break n;
        }
        assert!(Instant::now() < deadline, "the page went on");
    };
    let v = q(&["dom", "continue"]).await;
    assert_eq!(stops(&v), 0, "{v}");
    let sends = |_: &serde_json::Value| orders() > before + 1;
    until("sent again", &sends, &["dom", "pauses"]).await;

    // Before it is signed, each time, also after the page was loaded again.
    let line = format!("{base}/app.js:7");
    q(&["dom", "pause", "--at", &line, "--keep"]).await;
    again.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let v = until("stopped at the line", &one_stop, &["dom", "pauses"]).await;
        let calls = v["stops"][0]["calls"].as_array().unwrap();
        assert!(
            calls[0]["url"].as_str().unwrap().ends_with("/app.js"),
            "{v}"
        );
        let held = q(&["dom", "paused-values"]).await;
        assert!(value(&held, "body").is_some(), "{held}");
        let signed = value(&held, "signature");
        assert!(signed.is_none_or(|s| s == "undefined"), "{held}");
        let state = q(&["dom", "page-state"]).await;
        q(&["dom", "continue", &v["stops"][0]["stop"].to_string()]).await;
        if state["shown"]["url"].as_str().unwrap().ends_with("?again") {
            break;
        }
        assert!(Instant::now() < deadline, "never loaded again: {state}");
    }
    q(&["dom", "unpause", "--all"]).await;
    q(&["dom", "continue"]).await;

    // At a call a recorded request names, and in a frame of another site.
    let id = flows["flows"][0]["id"].to_string();
    q(&["dom", "pause", "--flow", &id, "--frame", "0"]).await;
    let v = until("stopped at the call", &one_stop, &["dom", "pauses"]).await;
    assert_eq!(v["stops"][0]["calls"][0]["line"], 8, "{v}");
    q(&["dom", "continue"]).await;
    q(&["dom", "pause", "--request", "/api/frame"]).await;
    let v = until("stopped in the frame", &one_stop, &["dom", "pauses"]).await;
    let asked = v["stops"][0]["request"].as_str().unwrap();
    assert!(asked.starts_with("https://localhost:"), "{v}");
    q(&["dom", "continue"]).await;

    let audit = q(&["audit"]).await.to_string();
    assert!(audit.contains("browser.pause"), "{audit}");
    assert!(!audit.contains("key-of-the-shop"), "{audit}");
    stop(pid);
}

/// Why a browser cannot be opened comes from the background process in its
/// own words, and nothing is left running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_launch_that_fails_says_why() {
    let dir = tempdir();
    let (p, _engine) = serve_project(dir.path()).await;
    let missing = dir.path().join("no-such-browser").display().to_string();
    let (code, v) = blocking(move || {
        oxy(
            &p,
            &["browser", "--browser", &missing],
            Duration::from_secs(60),
        )
    })
    .await;
    assert_ne!(code, 0);
    let e = v["error"]["message"].as_str().unwrap();
    assert!(e.contains("no-such-browser"), "{e}");
}

/// A recorded request is sent again from the browser that is open, with its
/// own headers and cookies, and a recorded response is shown there without
/// asking the target for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recorded_message_opens_live_in_a_linked_browser() {
    if browser().is_none() {
        return;
    }
    let dir = tempdir();
    let (p, _engine) = serve_project(dir.path()).await;
    let ca = dir.path().join("other-ca");
    let origin = https_site(untrusted_leaf(&ca), |target| {
        Some(match target {
            "/start" => (
                "text/html\r\nset-cookie: sid=first; Secure; Path=/",
                "<title>Start</title><script>document.title += ' ran'</script>".into(),
            ),
            _ => return None,
        })
    })
    .await;
    let q = async |args: &[&str]| {
        let (p, args) = (p.clone(), args.iter().map(|a| a.to_string()));
        let args: Vec<String> = args.collect();
        blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            oxy(&p, &args, Duration::from_secs(90))
        })
        .await
    };
    let url = format!("https://127.0.0.1:{}/start", origin.port);
    let (code, v) = q(&["browser", "--url", &url, "--browser-arg=--headless=new"]).await;
    assert_eq!(code, 0, "{v}");
    let pid = v["data"]["launched"]["pid"].as_u64().unwrap() as u32;
    // How many tabs show the page, its script run.
    let tabs = async |want: usize| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let (_, v) = q(&["dom", "page-state"]).await;
            let tabs = v["data"]["tabs"].as_array().cloned().unwrap_or_default();
            let ran = |t: &&serde_json::Value| t["title"] == "Start ran" && t["url"] == url;
            if tabs.iter().filter(ran).count() == want {
                break;
            }
            assert!(Instant::now() < deadline, "not {want} tabs: {v}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tabs(1).await;
    let starts = || {
        let heads = origin.heads.lock().unwrap();
        let of = heads.iter().filter(|h| h.starts_with("GET /start "));
        of.cloned().collect::<Vec<_>>()
    };
    assert_eq!(starts().len(), 1);
    // The page can show before its flow is stored.
    let deadline = Instant::now() + Duration::from_secs(60);
    let flow = loop {
        let (_, v) = q(&["flows", "query", "path:/start"]).await;
        if let Some(id) = v["data"]["flows"][0]["id"].as_i64() {
            break id.to_string();
        }
        assert!(Instant::now() < deadline, "no flow: {v}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // The request had no cookie, and has none again: the browser's own
    // cookie is not put in.
    let (code, v) = q(&["browser", "--flow", &flow]).await;
    assert_eq!(code, 0, "{v}");
    assert!(v["data"]["opened"]["name"].is_string(), "{v}");
    tabs(2).await;
    let sent = starts();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(!sent[1].to_lowercase().contains("cookie:"), "{}", sent[1]);
    // Unless it is asked for.
    let (code, v) = q(&["browser", "--flow", &flow, "--browser-session"]).await;
    assert_eq!(code, 0, "{v}");
    tabs(3).await;
    let sent = starts();
    assert!(sent[2].contains("sid=first"), "{}", sent[2]);

    // The stored response is a live page too, and the target hears nothing.
    let (code, v) = q(&["browser", "--flow", &flow, "--response"]).await;
    assert_eq!(code, 0, "{v}");
    tabs(4).await;
    assert_eq!(starts().len(), 3);

    // A link for another browser opens nothing here.
    let (code, v) = q(&["browser", "--flow", &flow, "--print-link"]).await;
    assert_eq!(code, 0, "{v}");
    let link = v["data"]["link"].as_str().unwrap();
    assert!(link.starts_with("http://oxytalon/"), "{link}");
    tabs(4).await;
    stop(pid);
}
