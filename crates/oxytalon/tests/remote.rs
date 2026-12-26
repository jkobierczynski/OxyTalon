//! Remote projects over ssh, end to end.
//!
//! A real `sshd` runs on a random loopback port with a throwaway host key
//! and user key (everything in a temporary directory, `UsePAM no`,
//! `StrictModes no`), and the CLI drives a project "on the remote host"
//! (this machine, through sshd) with `--remote ssh://127.0.0.1:PORT/...`:
//! init, daemon start over ssh, status, engagement, flows, replay to a local
//! origin, intercept, the proxy forward with a request through it, MCP, the
//! desktop client layer over `Endpoint::Remote` (including reconnects), the
//! managed browser through the forward, and the errors for a bad host key,
//! failed authentication and a missing remote binary.
//!
//! The ssh client is `ssh` on PATH (or `$OXYTALON_TEST_SSH`), wrapped in a
//! small script that adds `-F <test ssh_config>`. With OpenSSH 9.4 or newer
//! the control channel is `ssh -W`; older clients use the remote bridge, and
//! both modes are checked when the client allows.
//!
//! Skipped with a message where sshd or ssh-keygen is missing, unless
//! `OXYTALON_REQUIRE_SSHD` is set (CI on Linux), where it must run.

use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
#[cfg(unix)]
use {
    serde_json::json,
    std::io::{Read, Write},
    std::net::TcpStream,
    std::path::PathBuf,
    std::process::Child,
    std::sync::{Arc, Mutex},
};

const BIN: &str = env!("CARGO_BIN_EXE_oxytalon");

/// The CLI with an explicit ssh client; output to files (see AGENTS.md).
fn run_cli(dir: &Path, args: &[&str]) -> (i32, Value, String) {
    let n = {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    };
    let out_path = dir.join(format!("cli-{n}.out"));
    let err_path = dir.join(format!("cli-{n}.err"));
    let status = Command::new(BIN)
        .arg("--json")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .env_remove("OXYTALON_PROJECT")
        .env_remove("OXYTALON_REMOTE")
        .env_remove("OXYTALON_SSH")
        .env_remove("OXYTALON_SSH_MODE")
        .env_remove("OXYTALON_REMOTE_BIN")
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out_path).unwrap())
        .stderr(std::fs::File::create(&err_path).unwrap())
        .status()
        .unwrap();
    let out = std::fs::read_to_string(&out_path).unwrap();
    let err = std::fs::read_to_string(&err_path).unwrap_or_default();
    let json = serde_json::from_str(out.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {out}\nstderr: {err}"));
    (status.code().unwrap_or(-1), json, err)
}

/// Connection failures need no sshd: they run on every platform, with the
/// system ssh client where there is one (`ssh.exe` on Windows).
#[test]
fn remote_connection_failures_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let missing = d.join("no-such-ssh");
    let (code, v, _) = run_cli(
        d,
        &[
            "--remote",
            "ssh://127.0.0.1/srv/p",
            "--ssh",
            missing.to_str().unwrap(),
            "status",
        ],
    );
    assert_eq!(code, 1, "{v}");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("was not found") && msg.contains("--ssh"),
        "{msg}"
    );

    // Invalid URLs are refused before ssh runs.
    let (code, v, _) = run_cli(d, &["--remote", "ssh://host/a:b", "status"]);
    assert_eq!(code, 2, "{v}");

    // A closed port: ssh's own error, mapped.
    if Command::new("ssh")
        .arg("-V")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("SKIPPED (part): no ssh client on PATH");
        return;
    }
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("ssh://127.0.0.1:{closed}/srv/p");
    let started = Instant::now();
    let (code, v, err) = run_cli(d, &["--remote", &url, "--no-start", "status"]);
    assert_eq!(code, 1, "{v} {err}");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains("cannot reach the ssh server"), "{msg}");
    assert!(started.elapsed() < Duration::from_secs(30));
}

// ---------------------------------------------------------------------------
// The sshd lab (Unix).

#[cfg(unix)]
struct Lab {
    dir: tempfile::TempDir,
    sshd: Child,
    port: u16,
    /// `ssh -F <config>` as a script.
    ssh: PathBuf,
    /// The test's ssh client.
    real_ssh: String,
}

#[cfg(unix)]
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.sshd.kill();
        let _ = self.sshd.wait();
    }
}

#[cfg(unix)]
fn skip(why: String) -> Option<Lab> {
    if std::env::var_os("OXYTALON_REQUIRE_SSHD").is_some_and(|v| !v.is_empty()) {
        panic!("OXYTALON_REQUIRE_SSHD is set but the sshd lab cannot run: {why}");
    }
    eprintln!("SKIPPED: {why}");
    None
}

#[cfg(unix)]
fn keygen(path: &Path) -> Result<(), String> {
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "oxytalon-test", "-f"])
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("ssh-keygen: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

#[cfg(unix)]
fn public_key(path: &Path) -> String {
    let p = std::fs::read_to_string(path.with_extension("pub")).unwrap();
    p.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

#[cfg(unix)]
impl Lab {
    fn start() -> Option<Lab> {
        use std::os::unix::fs::PermissionsExt;

        let Some(sshd) = [
            "/usr/sbin/sshd",
            "/usr/bin/sshd",
            "/usr/local/sbin/sshd",
            "/opt/homebrew/sbin/sshd",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file()) else {
            return skip("no sshd on this machine (install openssh-server)".into());
        };
        let real_ssh = std::env::var("OXYTALON_TEST_SSH").unwrap_or_else(|_| "ssh".into());
        if Command::new(&real_ssh).arg("-V").output().is_err() {
            return skip(format!("no ssh client ({real_ssh})"));
        }
        // Short: the daemon's Unix socket path is limited.
        let dir = tempfile::Builder::new()
            .prefix("oxr")
            .tempdir_in("/tmp")
            .unwrap();
        let d = dir.path().to_path_buf();
        for k in ["host_key", "user_key", "other_key"] {
            if let Err(e) = keygen(&d.join(k)) {
                return skip(e);
            }
        }
        std::fs::write(
            d.join("authorized_keys"),
            public_key(&d.join("user_key")) + "\n",
        )
        .unwrap();
        std::fs::set_permissions(
            d.join("authorized_keys"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        let mut last = String::new();
        for _ in 0..3 {
            let port = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let cfg = d.join("sshd_config");
            std::fs::write(
                &cfg,
                format!(
                    "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_key\n\
                     AuthorizedKeysFile {d}/authorized_keys\nPidFile {d}/sshd.pid\n\
                     UsePAM no\nStrictModes no\nPubkeyAuthentication yes\n\
                     PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                     AllowTcpForwarding yes\nAllowStreamLocalForwarding yes\n\
                     Subsystem sftp internal-sftp\nLogLevel VERBOSE\n",
                    d = d.display()
                ),
            )
            .unwrap();
            let log = d.join("sshd.log");
            let mut child = match Command::new(&sshd)
                .args(["-D", "-e", "-f"])
                .arg(&cfg)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(&log).unwrap())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => return skip(format!("cannot run {}: {e}", sshd.display())),
            };
            let deadline = Instant::now() + Duration::from_secs(10);
            let up = loop {
                if let Ok(Some(_)) = child.try_wait() {
                    break false;
                }
                if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    break true;
                }
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            if !up {
                last = std::fs::read_to_string(&log).unwrap_or_default();
                continue;
            }
            let host_line = format!("[127.0.0.1]:{port} {}\n", public_key(&d.join("host_key")));
            std::fs::write(d.join("known_hosts"), &host_line).unwrap();
            let mut lab = Lab {
                ssh: PathBuf::new(),
                dir,
                sshd: child,
                port,
                real_ssh,
            };
            lab.ssh = lab.ssh_variant("ssh", "user_key", "known_hosts");
            // One login proves the lab works before the real test starts.
            let out = Command::new(&lab.ssh)
                .args([
                    "-o",
                    "BatchMode=yes",
                    "-p",
                    &port.to_string(),
                    "127.0.0.1",
                    "echo",
                    "ok",
                ])
                .stdin(Stdio::null())
                .output()
                .unwrap();
            if !out.status.success() {
                let log = std::fs::read_to_string(d.join("sshd.log")).unwrap_or_default();
                return skip(format!(
                    "cannot log in to the test sshd: {}\nsshd log:\n{log}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            return Some(lab);
        }
        skip(format!("sshd did not start:\n{last}"))
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// An ssh script with its own config: this identity and known_hosts.
    fn ssh_variant(&self, name: &str, key: &str, known_hosts: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let d = self.path();
        let cfg = d.join(format!("{name}_config"));
        std::fs::write(
            &cfg,
            format!(
                "Host *\n  IdentityFile {d}/{key}\n  IdentitiesOnly yes\n  IdentityAgent none\n  \
                 UserKnownHostsFile {d}/{known_hosts}\n  GlobalKnownHostsFile /dev/null\n  \
                 LogLevel ERROR\n  ControlMaster no\n  ControlPath none\n",
                d = d.display()
            ),
        )
        .unwrap();
        let script = d.join(name);
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nexec '{}' -F '{}' \"$@\"\n",
                self.real_ssh,
                cfg.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    fn url(&self, project: &Path) -> String {
        oxytalon_api::remote::RemoteUrl {
            user: None,
            host: "127.0.0.1".into(),
            port: Some(self.port),
            path: project.to_str().unwrap().into(),
        }
        .to_string()
    }

    /// `oxytalon --remote URL --ssh <lab ssh> --remote-bin <this binary> ARGS`.
    fn oxy(&self, url: &str, args: &[&str]) -> (i32, Value) {
        self.oxy_with(&self.ssh, url, args)
    }

    fn oxy_with(&self, ssh: &Path, url: &str, args: &[&str]) -> (i32, Value) {
        let mut all = vec![
            "--remote",
            url,
            "--ssh",
            ssh.to_str().unwrap(),
            "--remote-bin",
            BIN,
        ];
        all.extend_from_slice(args);
        let (code, v, _) = run_cli(self.path(), &all);
        (code, v)
    }

    fn ssh_version(&self) -> Option<(u32, u32)> {
        let out = Command::new(&self.ssh).arg("-V").output().ok()?;
        oxytalon_api::remote::openssh_version(&String::from_utf8_lossy(
            &[out.stderr, out.stdout].concat(),
        ))
    }
}

/// An origin that records each request line and answers `you sent <line>`.
#[cfg(unix)]
fn origin() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let seen = s2.clone();
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&got).to_string();
                let line = text.lines().next().unwrap_or("").to_string();
                seen.lock().unwrap().push(line.clone());
                let body = format!("you sent {line}");
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    (port, seen)
}

/// GET through an HTTP proxy; the response as text.
#[cfg(unix)]
fn get_via(proxy: &str, origin: u16, path: &str) -> String {
    let mut s = TcpStream::connect(proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(
        s,
        "GET http://127.0.0.1:{origin}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(unix)]
fn message(v: &Value) -> String {
    v["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// Stops the remote daemon at the end, whatever happens.
#[cfg(unix)]
struct StopRemote<'a>(&'a Lab, String);
#[cfg(unix)]
impl Drop for StopRemote<'_> {
    fn drop(&mut self) {
        let _ = self.0.oxy(&self.1, &["stop"]);
    }
}

/// The processes this test started whose command line holds `needle`.
#[cfg(target_os = "linux")]
fn my_children_with(needle: &str) -> Vec<u32> {
    let me = std::process::id();
    let mut pids = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let cmd = String::from_utf8_lossy(&cmd).replace('\0', " ");
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        // pid (comm) state ppid ...
        let ppid = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok());
        if ppid == Some(me) && cmd.contains(needle) {
            pids.push(pid);
        }
    }
    pids
}

#[cfg(unix)]
#[test]
fn remote_project_over_ssh() {
    let Some(lab) = Lab::start() else { return };
    // Canonical (on macOS /tmp is /private/tmp): the daemon reports canonical paths.
    let d = std::fs::canonicalize(lab.path()).unwrap();
    let project = d.join("my proj");
    let url = lab.url(&project);
    assert!(url.contains("my%20proj"), "{url}");
    let version = lab.ssh_version();
    eprintln!("ssh client {:?}, sshd on port {}", version, lab.port);

    // --- Before the project exists.
    let (code, v) = lab.oxy(&url, &["--no-start", "status"]);
    assert_eq!(code, 3, "{v}");
    assert!(message(&v).contains("no daemon is running"), "{v}");
    let (code, v) = lab.oxy(&url, &["status"]);
    assert_eq!(code, 3, "{v}");
    assert!(message(&v).contains("is not an OxyTalon project"), "{v}");

    // --- init creates it on the remote host (over ssh), then status starts the daemon there.
    let (code, v) = lab.oxy(&url, &["init"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["project"], project.to_str().unwrap());
    assert!(project.join("run").is_dir() || project.is_dir());
    let (code, _) = lab.oxy(&url, &["--no-start", "status"]);
    assert_eq!(code, 3);
    let _stop = StopRemote(&lab, url.clone());
    let (code, v) = lab.oxy(&url, &["status"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["project"], project.to_str().unwrap());
    let pid = v["data"]["pid"].as_u64().unwrap();
    // A literal space works too; both reach the same daemon.
    let literal = format!("ssh://127.0.0.1:{}{}", lab.port, project.display());
    let (code, v) = lab.oxy(&literal, &["--no-start", "status"]);
    assert_eq!((code, v["data"]["pid"].as_u64()), (0, Some(pid)), "{v}");

    // Both control-channel modes reach it, as far as this ssh allows.
    let (code, v) = lab.oxy(&url, &["--ssh-mode", "bridge", "--no-start", "status"]);
    assert_eq!(code, 0, "bridge: {v}");
    if version.is_none_or(|v| v >= oxytalon_api::remote::STDIO_FORWARD_MIN_VERSION) {
        let (code, v) = lab.oxy(
            &url,
            &["--ssh-mode", "stdio-forward", "--no-start", "status"],
        );
        assert_eq!(code, 0, "ssh -W: {v}");
    } else {
        eprintln!("ssh {version:?} has no -W to Unix sockets: only the bridge is checked");
    }

    // --- Engagement, recorded as a remote call.
    let (oport, seen) = origin();
    let scope = d.join("scope.json");
    std::fs::write(
        &scope,
        json!({ "allow": [{ "cidr": "127.0.0.1/32", "ports": [oport.to_string()] }] }).to_string(),
    )
    .unwrap();
    let (code, v) = lab.oxy(
        &url,
        &[
            "engagement",
            "new",
            "--name",
            "vps-lab",
            "--scope-file",
            scope.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{v}");
    let me = v["data"]["created_by"].as_str().unwrap().to_string();
    assert!(me.starts_with("user:") && me.ends_with("@remote"), "{me}");
    let (_, v) = lab.oxy(&url, &["audit", "--limit", "1"]);
    assert_eq!(v["data"]["entries"][0]["action"], "engagement.new", "{v}");
    assert_eq!(v["data"]["entries"][0]["actor"], me.as_str());

    // --- Replay to a local origin (local to the "remote" host).
    let raw = d.join("req.txt");
    std::fs::write(
        &raw,
        format!("GET /replayed HTTP/1.1\r\nHost: 127.0.0.1:{oport}\r\nConnection: close\r\n\r\n"),
    )
    .unwrap();
    let target = format!("http://127.0.0.1:{oport}");
    let (code, v) = lab.oxy(
        &url,
        &[
            "replay",
            "new",
            "--target",
            &target,
            "--raw",
            raw.to_str().unwrap(),
            "--name",
            "r1",
        ],
    );
    assert_eq!(code, 0, "{v}");
    let (code, v) = lab.oxy(&url, &["replay", "send", "r1"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["flow"]["status"], 200, "{v}");
    assert_eq!(v["data"]["flow"]["origin"], me.as_str(), "{v}");
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|l| l == "GET /replayed HTTP/1.1"),
        "{:?}",
        seen.lock().unwrap()
    );
    let (code, v) = lab.oxy(&url, &["flows", "query", "path:/replayed"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["flows"].as_array().unwrap().len(), 1, "{v}");

    // --- MCP over the remote connection: an agent's send is attributed
    // to agent:NAME@remote.
    let (code, v) = lab.oxy(&url, &["agent", "policy", "set", "--mode", "auto"]);
    assert_eq!(code, 0, "{v}");
    mcp_send(&lab, &url, &d);
    let (_, v) = lab.oxy(&url, &["flows", "query", "path:/replayed"]);
    let origins: Vec<&str> = v["data"]["flows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["origin"].as_str().unwrap())
        .collect();
    assert!(origins.contains(&"agent:probe@remote"), "{origins:?}");

    // --- Proxy forward, with intercept on: the request waits in the remote
    // queue until a remote `intercept forward`.
    let (code, v) = lab.oxy(&url, &["intercept", "on", "path:/held"]);
    assert_eq!(code, 0, "{v}");
    let fwd_out = d.join("forward.out");
    let mut fwd = Command::new(BIN)
        .args([
            "--json",
            "--remote",
            &url,
            "--ssh",
            lab.ssh.to_str().unwrap(),
        ])
        .args(["--remote-bin", BIN, "proxy", "forward"])
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&fwd_out).unwrap())
        .stderr(std::fs::File::create(d.join("forward.err")).unwrap())
        .spawn()
        .unwrap();
    let info: Value = {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let text = std::fs::read_to_string(&fwd_out).unwrap_or_default();
            if let Some(line) = text.lines().next() {
                break serde_json::from_str(line).unwrap();
            }
            if let Ok(Some(st)) = fwd.try_wait() {
                panic!(
                    "proxy forward exited ({st}): {}",
                    std::fs::read_to_string(d.join("forward.err")).unwrap_or_default()
                );
            }
            assert!(Instant::now() < deadline, "proxy forward printed nothing");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    assert_eq!(info["ok"], true, "{info}");
    let local = info["data"]["listen"].as_str().unwrap().to_string();
    assert!(local.starts_with("127.0.0.1:"), "{info}");
    assert_ne!(local, info["data"]["remote_proxy"].as_str().unwrap());
    let l2 = local.clone();
    let req = std::thread::spawn(move || get_via(&l2, oport, "/held"));
    let id = {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let (_, v) = lab.oxy(&url, &["intercept", "list"]);
            if let Some(item) = v["data"]["items"].as_array().and_then(|a| a.first()) {
                break item["id"].as_u64().unwrap();
            }
            assert!(Instant::now() < deadline, "nothing held: {v}");
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let (code, v) = lab.oxy(&url, &["intercept", "forward", &id.to_string()]);
    assert_eq!(code, 0, "{v}");
    let resp = req.join().unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("you sent GET /held HTTP/1.1"), "{resp}");
    let (code, _) = lab.oxy(&url, &["intercept", "off"]);
    assert_eq!(code, 0);
    let (_, v) = lab.oxy(&url, &["flows", "query", "path:/held"]);
    assert_eq!(v["data"]["flows"][0]["origin"], "proxy", "{v}");
    // SIGTERM ends the forward and its ssh.
    let _ = Command::new("kill").arg(fwd.id().to_string()).status();
    let st = fwd.wait().unwrap();
    assert!(!st.success() || st.code().is_some());
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(&local).is_ok() {
        assert!(
            Instant::now() < deadline,
            "the ssh forward outlived the CLI"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // --- The desktop app's client layer over Endpoint::Remote.
    desktop_over_ssh(&lab, &url, &project);

    // --- The managed browser through its own forward (when there is a browser).
    browser_over_ssh(&lab, &url, oport, &seen);

    // --- Errors that say what failed.
    let bad_key = lab.ssh_variant("ssh-badkey", "other_key", "known_hosts");
    let (code, v) = lab.oxy_with(&bad_key, &url, &["status"]);
    assert_eq!(code, 1, "{v}");
    assert!(message(&v).contains("authentication to 127.0.0.1"), "{v}");
    std::fs::write(d.join("known_hosts_empty"), "").unwrap();
    let unknown = lab.ssh_variant("ssh-unknown", "user_key", "known_hosts_empty");
    let (code, v) = lab.oxy_with(&unknown, &url, &["status"]);
    assert_eq!(code, 1, "{v}");
    assert!(message(&v).contains("not in known_hosts"), "{v}");
    let other_host = public_key(&d.join("other_key"));
    std::fs::write(
        d.join("known_hosts_wrong"),
        format!("[127.0.0.1]:{} {other_host}\n", lab.port),
    )
    .unwrap();
    let wrong = lab.ssh_variant("ssh-wrong", "user_key", "known_hosts_wrong");
    let (code, v) = lab.oxy_with(&wrong, &url, &["status"]);
    assert_eq!(code, 1, "{v}");
    assert!(message(&v).contains("CHANGED"), "{v}");
    let other = lab.url(&d.join("other"));
    let (code, v, _) = run_cli(
        &d,
        &[
            "--remote",
            &other,
            "--ssh",
            lab.ssh.to_str().unwrap(),
            "--remote-bin",
            "/nonexistent/oxytalon",
            "status",
        ],
    );
    assert_eq!(code, 3, "{v}");
    assert!(message(&v).contains("remote binary"), "{v}");
    let (code, v) = lab.oxy(&url, &["daemon"]);
    assert_eq!(code, 2, "{v}");

    // --- stop ends the remote daemon.
    let (code, v) = lab.oxy(&url, &["stop"]);
    assert_eq!((code, &v["data"]["stopped"]), (0, &json!(true)), "{v}");
    let (code, _) = lab.oxy(&url, &["--no-start", "status"]);
    assert_eq!(code, 3);
}

/// An MCP server on the other end of a process's stdin and stdout.
#[cfg(unix)]
struct Mcp {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
    id: i64,
}

#[cfg(unix)]
impl Mcp {
    fn start(cmd: &mut Command, stderr: &Path) -> Mcp {
        use std::io::BufRead;
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(stderr).unwrap())
            .spawn()
            .unwrap();
        let mut m = Mcp {
            stdin: child.stdin.take().unwrap(),
            lines: std::io::BufReader::new(child.stdout.take().unwrap()).lines(),
            child,
            id: 0,
        };
        let r = m.call(
            "initialize",
            json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "probe", "version": "1" } }),
        );
        assert!(r["result"].is_object(), "{r}");
        m
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let msg = json!({ "jsonrpc": "2.0", "id": self.id, "method": method, "params": params });
        self.stdin.write_all(format!("{msg}\n").as_bytes()).unwrap();
        self.stdin.flush().unwrap();
        loop {
            let line = self.lines.next().expect("MCP closed stdout").unwrap();
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == json!(self.id) {
                return v;
            }
        }
    }

    /// A tool call that must succeed; its text.
    fn tool(&mut self, name: &str, arguments: Value) -> String {
        let r = self.call(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        assert_eq!(r["result"]["isError"], false, "{r}");
        r["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }
}

#[cfg(unix)]
impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `oxytalon --remote URL mcp`: one replay send as agent `probe`.
#[cfg(unix)]
fn mcp_send(lab: &Lab, url: &str, d: &Path) {
    let mut m = Mcp::start(
        Command::new(BIN)
            .args(["--remote", url, "--ssh", lab.ssh.to_str().unwrap()])
            .args([
                "--remote-bin",
                BIN,
                "--no-start",
                "mcp",
                "--agent-name",
                "probe",
            ])
            .env("OXYTALON_LOG", "warn"),
        &d.join("mcp.err"),
    );
    let text = m.tool("replay_send", json!({ "session": "r1" }));
    assert!(text.contains("200"), "{text}");
}

/// The setup of docs/agents.html, "An agent that has a shell": the agent runs
/// under another account and holds a key that may only start `oxytalon mcp`.
/// Everything else the key is tried for works with the owner's own key (so
/// the lab would show it) and does nothing with the agent's.
#[cfg(unix)]
#[test]
fn a_key_limited_to_mcp_opens_nothing_else() {
    let Some(lab) = Lab::start() else { return };
    let d = std::fs::canonicalize(lab.path()).unwrap();
    let project = d.join("proj");
    let p = project.to_str().unwrap();
    let local = |args: &[&str]| -> Value {
        let mut all = vec!["--project", p];
        all.extend_from_slice(args);
        let (code, v, err) = run_cli(&d, &all);
        assert_eq!(code, 0, "{args:?}: {v} {err}");
        v
    };
    local(&["init"]);
    let _stop = StopLocal(&d, p);
    local(&["status"]);

    // The line the guide gives, word for word but for the paths.
    let line = format!(
        "restrict,from=\"127.0.0.1,::1\",command=\"{BIN} --project {p} mcp --agent-name sandbox\" {}\n",
        public_key(&d.join("other_key"))
    );
    std::fs::OpenOptions::new()
        .append(true)
        .open(d.join("authorized_keys"))
        .unwrap()
        .write_all(line.as_bytes())
        .unwrap();
    let agent = lab.ssh_variant("agent_ssh", "other_key", "known_hosts");
    let port = lab.port.to_string();
    // stdin is empty, so an MCP server started instead ends at once.
    let ssh = |key: &Path, args: &[&str]| -> std::process::Output {
        Command::new(key)
            .args(["-o", "BatchMode=yes", "-p", &port])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    // MCP works, under the name in authorized_keys whatever is asked for, and
    // what changes something waits for a person.
    let mut m = Mcp::start(
        Command::new(&agent).args([
            "-o",
            "BatchMode=yes",
            "-p",
            &port,
            "127.0.0.1",
            BIN,
            "--project",
            p,
            "mcp",
            "--agent-name",
            "somebody-else",
        ]),
        &d.join("agent.err"),
    );
    m.tool("status", json!({}));
    m.tool("session_create", json!({ "name": "wanted", "wait_s": 0 }));
    let pending = || -> Value { local(&["approvals", "list"])["data"]["approvals"].clone() };
    let held = pending();
    assert_eq!(held.as_array().map(Vec::len), Some(1), "{held}");
    assert_eq!(held[0]["actor"], "agent:sandbox", "{held}");
    let id = held[0]["id"].to_string();

    // A command line of its own.
    let proof = d.join("proof");
    let touch = format!("touch {}", proof.display());
    ssh(&agent, &["127.0.0.1", &touch]);
    ssh(&agent, &["127.0.0.1", "true;", &touch]);
    assert!(!proof.exists(), "the agent's key ran a shell command");
    assert!(ssh(&lab.ssh, &["127.0.0.1", &touch]).status.success());
    assert!(proof.exists());

    // Approving its own action, on the server and with OxyTalon's own client.
    ssh(
        &agent,
        &[
            "127.0.0.1",
            BIN,
            "--project",
            p,
            "approvals",
            "approve",
            &id,
        ],
    );
    let url = lab.url(&project);
    let (code, v) = lab.oxy_with(
        &agent,
        &url,
        &[
            "--ssh-mode",
            "stdio-forward",
            "--no-start",
            "approvals",
            "approve",
            &id,
        ],
    );
    assert_ne!(code, 0, "{v}");
    assert_eq!(pending(), held, "the agent's key decided its own approval");

    // Two more ways in that speak a protocol of their own. Whatever the key
    // asks for, an MCP server answers, here with a JSON error.
    let answer = |key: &Path, args: &[&str], hello: &[u8]| -> [u8; 5] {
        let mut child = Command::new(key)
            .args(["-o", "BatchMode=yes", "-p", &port])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Open until the answer is read: servers leave at the end of input.
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(hello).unwrap();
        let mut first = [0; 5];
        child.stdout.take().unwrap().read_exact(&mut first).unwrap();
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        first
    };
    // The files, by sftp (`-s` asks for the subsystem): SSH_FXP_INIT, and the
    // answer is a length and SSH_FXP_VERSION (2).
    let sftp = ["-s", "127.0.0.1", "sftp"];
    let init = [0, 0, 0, 5, 1, 0, 0, 0, 3, b'\n'];
    assert_eq!(answer(&lab.ssh, &sftp, &init)[4], 2);
    assert_eq!(answer(&agent, &sftp, &init)[0], b'{');
    // The control channel, by `oxytalon bridge`: HTTP/2, whose first frame is
    // SETTINGS (4).
    let bridge = ["127.0.0.1", BIN, "--project", p, "bridge"];
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
    assert_eq!(answer(&lab.ssh, &bridge, preface)[3], 4);
    assert_eq!(answer(&agent, &bridge, preface)[0], b'{');

    // Forwarding to a port, and a port back (the control socket was tried
    // above, by OxyTalon's own client).
    let (oport, seen) = origin();
    let get = |key: &Path| -> String {
        let mut child = Command::new(key)
            .args(["-o", "BatchMode=yes", "-p", &port])
            .args(["-W", &format!("127.0.0.1:{oport}"), "127.0.0.1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(b"GET /through HTTP/1.1\r\nHost: x\r\n\r\n");
        let out = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let through = get(&agent);
    assert!(!through.contains("you sent"), "{through}");
    assert!(seen.lock().unwrap().is_empty());
    assert!(get(&lab.ssh).contains("you sent"));
    let back = ["-o", "ExitOnForwardFailure=yes", "-R", "0:127.0.0.1:9"];
    let back = |key: &Path| ssh(key, &[&back[..], &["127.0.0.1", "true"]].concat());
    assert!(!back(&agent).status.success());
    assert!(back(&lab.ssh).status.success());

    // All of that left the agent's own connection and its request alone.
    m.tool("status", json!({}));
    local(&["approvals", "approve", &id]);
    let text = m.tool("sessions_list", json!({}));
    assert!(text.contains("wanted"), "{text}");
}

/// Stops a local project's daemon at the end, whatever happens.
#[cfg(unix)]
struct StopLocal<'a>(&'a Path, &'a str);
#[cfg(unix)]
impl Drop for StopLocal<'_> {
    fn drop(&mut self) {
        let _ = Command::new(BIN)
            .current_dir(self.0)
            .args(["--project", self.1, "stop"])
            .output();
    }
}

#[cfg(unix)]
fn desktop_over_ssh(lab: &Lab, url: &str, project: &Path) {
    use oxytalon_desktop::client::{Backend, ConnState, Endpoint, Msg, Reply};

    let ssh = lab.ssh.to_str().unwrap().to_string();
    let ep = Endpoint::remote_from(url, Some(BIN), |k| {
        (k == "OXYTALON_SSH").then(|| ssh.clone())
    })
    .unwrap();
    assert!(ep.local_project().is_none() && ep.remote_project().is_some());
    assert_eq!(ep.label(), url);
    let b = Backend::new(|| {}).unwrap();
    let wait_conn = |want: &dyn Fn(&ConnState) -> bool, what: &str| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match b.rx.recv_timeout(left) {
                Ok(Msg::Conn(c)) if want(&c) => return,
                Ok(Msg::Conn(ConnState::Failed(e))) => panic!("{what}: failed: {e}"),
                Ok(_) => {}
                Err(_) => panic!("{what}: timed out"),
            }
        }
    };
    b.open(ep.clone(), true);
    wait_conn(&|c| *c == ConnState::Connected, "connect");
    b.status();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match b
            .rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(Msg::Reply(Reply::Status(s))) => {
                assert_eq!(s.project, project.to_str().unwrap());
                break;
            }
            Ok(Msg::Error { op, err }) => panic!("{op}: {err}"),
            Ok(_) => {}
            Err(_) => panic!("no status reply"),
        }
    }

    // The connection drops (its ssh is killed): the app reconnects.
    #[cfg(target_os = "linux")]
    {
        let pids = my_children_with(project.to_str().unwrap());
        assert!(!pids.is_empty(), "no ssh connection process found");
        for p in pids {
            let _ = Command::new("kill").arg(p.to_string()).status();
        }
        wait_conn(&|c| matches!(c, ConnState::Disconnected(_)), "drop");
        wait_conn(&|c| *c == ConnState::Connected, "reconnect after drop");
    }

    // The daemon stops and comes back: the app reconnects (it does not
    // restart a daemon that was stopped on purpose).
    let (code, v) = lab.oxy(url, &["stop"]);
    assert_eq!(code, 0, "{v}");
    wait_conn(&|c| matches!(c, ConnState::Disconnected(_)), "stop");
    let (code, v) = lab.oxy(url, &["status"]);
    assert_eq!(code, 0, "{v}");
    wait_conn(&|c| *c == ConnState::Connected, "reconnect after restart");
    b.close();
}

#[cfg(unix)]
fn browser_over_ssh(lab: &Lab, url: &str, oport: u16, seen: &Arc<Mutex<Vec<String>>>) {
    let browser = match oxytalon_browser::find(None) {
        Ok(b) => b,
        Err(e) if std::env::var_os("OXYTALON_REQUIRE_BROWSER").is_some() => {
            panic!("OXYTALON_REQUIRE_BROWSER is set but no browser was found: {e}")
        }
        Err(e) => {
            eprintln!("SKIPPED (part): no browser for the remote browser check ({e})");
            return;
        }
    };
    eprintln!("remote browser check with {}", browser.path.display());
    let d = lab.path();
    let tmp = d.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let page = format!("http://127.0.0.1:{oport}/via-browser");
    let out_path = d.join("browser.out");
    let mut child = Command::new(BIN)
        .args([
            "--json",
            "--remote",
            url,
            "--ssh",
            lab.ssh.to_str().unwrap(),
        ])
        .args(["--remote-bin", BIN, "browser", "--url", &page])
        .args(["--browser-arg=--headless=new", "--browser-arg=--dump-dom"])
        .env("OXYTALON_LOG", "warn")
        .env("TMPDIR", &tmp)
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out_path).unwrap())
        .stderr(std::fs::File::create(d.join("browser.err")).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the remote browser did not exit");
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let out = std::fs::read_to_string(&out_path).unwrap();
    let err = std::fs::read_to_string(d.join("browser.err")).unwrap_or_default();
    assert!(status.success(), "{out}\n{err}");
    let v: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    // --remote implies --wait: the forward lives in the CLI.
    assert_eq!(v["data"]["waited"], true, "{v}");
    let proxy = v["data"]["launched"]["proxy"].as_str().unwrap();
    assert!(proxy.starts_with("127.0.0.1:"), "{v}");
    assert!(v["data"]["launched"]["remote_proxy"].is_string(), "{v}");
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("GET /via-browser ")),
        "the page did not go through the forward: {:?}",
        seen.lock().unwrap()
    );
    // Its forward is gone with it.
    assert!(TcpStream::connect(proxy).is_err(), "forward still open");
}
