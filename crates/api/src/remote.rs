//! A daemon on another machine (a VPS), reached over SSH.
//!
//! A remote project is `ssh://[user@]host[:port]/absolute/project/path`. The
//! client runs the system `ssh` binary (`ssh`, `ssh.exe` on Windows, or the
//! one given with `--ssh` / `OXYTALON_SSH`) and never a shell on this machine:
//! every argument is passed as its own argv entry.
//!
//! - **Control channel**: `ssh -W <project>/run/daemon.sock host` carries
//!   gRPC over ssh's standard input and output (`transport::ssh`). OpenSSH
//!   clients older than 9.4 cannot forward stdio to a Unix socket and
//!   silently do nothing, so for them the client runs `oxytalon --project P
//!   bridge` on the remote host instead, which joins its standard input and
//!   output to the same socket ([`SshMode`]).
//! - **Daemon start**: `ssh host oxytalon --json --project P status` (the
//!   remote `oxytalon` must be on the remote PATH, or given with
//!   `--remote-bin`). `init` runs the same way.
//! - **Proxy**: the proxy listens on the remote host; [`Remote::forward`]
//!   runs `ssh -N -L 127.0.0.1:<local port>:<remote proxy> host`.
//!
//! ssh always runs with `BatchMode=yes`: it never asks for a password,
//! passphrase or host key confirmation inside the app. Use keys, loaded into
//! an agent or named in `~/.ssh/config`. Host key checking is left as the
//! user configured it (never weakened here): an unknown host fails until it
//! has been accepted once with a plain `ssh host`.
//!
//! Access control is the remote socket's: it is mode 0600 in a 0700
//! directory, so only the daemon's user (and root) can open it, and anyone
//! who can log in over ssh as that user is the project owner.
//!
//! A person of the team logs in as themselves instead and opens
//! `ssh://person@host/tmp/oxytalon-<owner>/<id>.sock`: the path is their
//! **entrance** ([`RemoteUrl::entrance`]). It is always reached by
//! `oxytalon --entrance ADDRESS bridge` on the host, never with `-W`,
//! because only a program there can see which account serves the address.
//! Who is calling, and with which role, the daemon takes from the system
//! and its own list. Such a client starts no daemon and creates no project.

use std::collections::HashMap;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode};
use tokio::io::AsyncReadExt;

/// The URL scheme of a remote project.
pub const SCHEME: &str = "ssh://";
/// The gRPC user agent of a remote client. The daemon records calls that
/// carry it with an actor ending in `@remote` (attribution, not a security
/// boundary: see the module notes).
pub const REMOTE_USER_AGENT: &str = "oxytalon-ssh";
/// The remote binary when `--remote-bin` is not given.
pub const DEFAULT_REMOTE_BIN: &str = "oxytalon";
/// The ssh client when `--ssh` is not given (found on `PATH`; `ssh.exe` on Windows).
pub const DEFAULT_SSH: &str = "ssh";
/// The first OpenSSH version whose `ssh -W` forwards to a Unix socket.
pub const STDIO_FORWARD_MIN_VERSION: (u32, u32) = (9, 4);

/// What the address of an entrance starts with, before its owner's uid.
const ENTRANCES: &str = "/tmp/oxytalon-";

/// Longest wait for ssh to connect, authenticate and reach the daemon.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(45);
/// Longest wait for a remote `oxytalon` command (start, init).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// Bytes of ssh's standard error kept for error messages.
const STDERR_KEEP: usize = 16 * 1024;

/// `ssh://[user@]host[:port]/absolute/project/path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteUrl {
    pub user: Option<String>,
    /// A host name or IP address (IPv6 without brackets).
    pub host: String,
    pub port: Option<u16>,
    /// The absolute project path on the remote host (decoded).
    pub path: String,
}

impl RemoteUrl {
    /// Parse a remote project URL. The path may be percent-encoded (`%20`
    /// for a space) or written as is.
    pub fn parse(s: &str) -> Result<RemoteUrl, Error> {
        let bad = |why: &str| {
            Error::invalid(format!(
                "invalid remote {s:?}: {why} (expected ssh://[user@]host[:port]/absolute/project/path)"
            ))
        };
        let rest = match s.get(..SCHEME.len()) {
            Some(p) if p.eq_ignore_ascii_case(SCHEME) => &s[SCHEME.len()..],
            _ => return Err(bad("it must start with ssh://")),
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => return Err(bad("the absolute project path is missing")),
        };
        let (user, hostport) = match authority.rfind('@') {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        let user = match user {
            None => None,
            Some(u) => {
                let u = percent_decode(u).map_err(|e| bad(&e))?;
                if u.contains(':') {
                    return Err(bad(
                        "passwords are not supported in the URL; use ssh keys (an agent or ~/.ssh/config)",
                    ));
                }
                if u.is_empty()
                    || u.starts_with('-')
                    || u.chars()
                        .any(|c| c.is_whitespace() || c.is_control() || "@/\\'\"".contains(c))
                {
                    return Err(bad("invalid user name"));
                }
                Some(u)
            }
        };
        let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
            let end = v6.find(']').ok_or_else(|| bad("unclosed [ in the host"))?;
            let host = &v6[..end];
            if host.parse::<Ipv6Addr>().is_err() {
                return Err(bad("invalid IPv6 address"));
            }
            match &v6[end + 1..] {
                "" => (host, None),
                p => (
                    host,
                    Some(p.strip_prefix(':').ok_or_else(|| bad("invalid port"))?),
                ),
            }
        } else {
            match hostport.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (hostport, None),
            }
        };
        let host_ok = !host.is_empty()
            && !host.starts_with('-')
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-_:%".contains(c));
        if !host_ok {
            return Err(bad("invalid host"));
        }
        let port = match port {
            None => None,
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n > 0 => Some(n),
                _ => return Err(bad("invalid port")),
            },
        };
        let mut path = percent_decode(path).map_err(|e| bad(&e))?;
        if path.contains(['\0', '\n', '\r']) {
            return Err(bad("the path holds a control character"));
        }
        if path.contains(':') {
            // `ssh -W` and `-L` split their argument at colons.
            return Err(bad(
                "the project path must not contain ':' (ssh cannot forward to such a socket path)",
            ));
        }
        while path.len() > 1 && path.ends_with('/') {
            path.pop();
        }
        if path == "/" {
            return Err(bad("the project path cannot be /"));
        }
        Ok(RemoteUrl {
            user,
            host: host.to_string(),
            port,
            path,
        })
    }

    /// The address of a person's entrance, when that is what the path is
    /// (`crate::transport::account` makes them).
    pub fn entrance(&self) -> Option<&str> {
        let (owner, socket) = self.path.strip_prefix(ENTRANCES)?.split_once('/')?;
        let id = socket.strip_suffix(".sock")?;
        let is = |s: &str, ok: fn(&u8) -> bool| !s.is_empty() && s.as_bytes().iter().all(ok);
        (is(owner, u8::is_ascii_digit) && is(id, u8::is_ascii_hexdigit)).then_some(&self.path)
    }

    /// What `account` opens to use the entrance at `address`, from another
    /// machine. `server` is how the caller reaches the same host; without it
    /// the host is the word `SERVER`, for a person to replace. `None` where
    /// ssh cannot reach an entrance (Windows).
    pub fn to_entrance(account: &str, address: &str, server: Option<&RemoteUrl>) -> Option<String> {
        let url = RemoteUrl {
            user: None,
            host: server.map_or("SERVER", |s| &s.host).to_string(),
            port: server.and_then(|s| s.port),
            path: address.to_string(),
        };
        url.entrance()?;
        let rest = url.to_string();
        let url = format!(
            "{SCHEME}{}@{}",
            percent_encode(account),
            &rest[SCHEME.len()..]
        );
        RemoteUrl::parse(&url).is_ok().then_some(url)
    }

    /// The daemon's socket on the remote host.
    pub fn socket_path(&self) -> String {
        format!("{}/run/daemon.sock", self.path)
    }

    /// `user@host:port`, for messages.
    pub fn host_label(&self) -> String {
        let mut s = String::new();
        if let Some(u) = &self.user {
            s.push_str(u);
            s.push('@');
        }
        if self.host.contains(':') {
            s.push_str(&format!("[{}]", self.host));
        } else {
            s.push_str(&self.host);
        }
        if let Some(p) = self.port {
            s.push_str(&format!(":{p}"));
        }
        s
    }
}

impl std::fmt::Display for RemoteUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{SCHEME}{}{}",
            self.host_label(),
            percent_encode(&self.path)
        )
    }
}

impl std::str::FromStr for RemoteUrl {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        RemoteUrl::parse(s)
    }
}

fn percent_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| "invalid %-escape".to_string())?;
            out.push(hex);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "the path is not UTF-8".into())
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~+,=@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Quote one word for the remote POSIX shell (sshd runs a remote command
/// through the user's login shell). Words of safe characters stay as they are.
pub fn shell_quote(s: &str) -> String {
    let safe = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./=:@%+,-".contains(&b));
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// How the control channel reaches the remote socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SshMode {
    /// `ssh -W` when the local OpenSSH is 9.4 or newer (or not OpenSSH),
    /// else the remote bridge.
    #[default]
    Auto,
    /// Always `ssh -W <socket>`.
    StdioForward,
    /// Always `ssh host oxytalon --project P bridge`.
    Bridge,
}

impl std::str::FromStr for SshMode {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "auto" => Ok(SshMode::Auto),
            "stdio-forward" => Ok(SshMode::StdioForward),
            "bridge" => Ok(SshMode::Bridge),
            _ => Err(Error::invalid(format!(
                "invalid ssh mode {s:?}: use auto, stdio-forward or bridge"
            ))),
        }
    }
}

/// A remote project and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub url: RemoteUrl,
    /// The ssh client (default [`DEFAULT_SSH`], found on `PATH`).
    pub ssh: PathBuf,
    /// The `oxytalon` binary on the remote host (default [`DEFAULT_REMOTE_BIN`]).
    pub remote_bin: String,
    pub mode: SshMode,
}

/// What an ssh run was doing, for error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// Reaching the daemon's socket (`-W` or the bridge).
    Connect,
    /// Running the remote `oxytalon` (start, init).
    Command,
    /// Forwarding the proxy port (`-L`).
    Forward,
}

impl Remote {
    pub fn new(url: RemoteUrl) -> Remote {
        Remote {
            url,
            ssh: PathBuf::from(DEFAULT_SSH),
            remote_bin: DEFAULT_REMOTE_BIN.into(),
            mode: SshMode::Auto,
        }
    }

    /// Options every ssh run gets, then the user and port from the URL.
    fn common_args(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = Vec::new();
        for o in [
            // Never prompt inside the app: keys from an agent or ssh_config.
            "BatchMode=yes",
            "ConnectTimeout=20",
            // Notice a dead connection, so clients reconnect.
            "ServerAliveInterval=15",
            "ServerAliveCountMax=3",
        ] {
            a.push("-o".into());
            a.push(o.into());
        }
        if let Some(u) = &self.url.user {
            a.push("-l".into());
            a.push(u.into());
        }
        if let Some(p) = self.url.port {
            a.push("-p".into());
            a.push(p.to_string().into());
        }
        a
    }

    /// `ssh ... -W <socket> -- host`: gRPC over ssh's stdin and stdout.
    pub fn stdio_forward_args(&self) -> Vec<OsString> {
        let mut a = self.common_args();
        a.extend(["-o", "ExitOnForwardFailure=yes", "-W"].map(OsString::from));
        a.push(self.url.socket_path().into());
        a.push("--".into());
        a.push(self.url.host.clone().into());
        a
    }

    /// The remote command line `oxytalon --project P <args>` (with
    /// `--entrance` for an entrance), each word quoted for the remote shell.
    pub fn remote_command(&self, json: bool, args: &[&str]) -> String {
        let mut words = vec![self.remote_bin.as_str()];
        if json {
            words.push("--json");
        }
        words.extend(match self.url.entrance() {
            Some(address) => ["--entrance", address],
            None => ["--project", self.url.path.as_str()],
        });
        words.extend_from_slice(args);
        words
            .iter()
            .map(|w| shell_quote(w))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// `ssh ... -T -- host '<oxytalon> --json --project P <args>'`.
    pub fn command_args(&self, args: &[&str]) -> Vec<OsString> {
        self.command_args_with(true, args)
    }

    fn command_args_with(&self, json: bool, args: &[&str]) -> Vec<OsString> {
        let mut a = self.common_args();
        a.push("-T".into());
        a.push("--".into());
        a.push(self.url.host.clone().into());
        a.push(self.remote_command(json, args).into());
        a
    }

    /// `ssh ... -T -- host '<oxytalon> --project P bridge'`: the fallback
    /// control channel for OpenSSH clients older than 9.4, and the only one
    /// for an entrance.
    pub fn bridge_args(&self) -> Vec<OsString> {
        self.command_args_with(false, &["bridge"])
    }

    /// `ssh ... -N -L <listen>:<target> -- host`: forward a local loopback
    /// port to `target` as seen from the remote host.
    pub fn forward_args(&self, listen: SocketAddr, target: SocketAddr) -> Vec<OsString> {
        let mut a = self.common_args();
        a.extend(["-o", "ExitOnForwardFailure=yes", "-N", "-L"].map(OsString::from));
        a.push(format!("{}:{}", fwd_addr(listen), fwd_addr(target)).into());
        a.push("--".into());
        a.push(self.url.host.clone().into());
        a
    }

    /// An ssh command with these arguments: no stdin unless asked, output
    /// piped, killed when dropped, no console window on Windows.
    pub(crate) fn ssh_command(&self, args: Vec<OsString>, stdin: bool) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&self.ssh);
        cmd.args(args)
            .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd
    }

    fn spawn(&self, args: Vec<OsString>, stdin: bool) -> Result<tokio::process::Child, Error> {
        self.ssh_command(args, stdin)
            .spawn()
            .map_err(|e| self.spawn_error(&e))
    }

    pub(crate) fn spawn_error(&self, e: &std::io::Error) -> Error {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::internal(format!(
                "the ssh client {:?} was not found: install OpenSSH (on Windows: Settings > \
                 System > Optional features > OpenSSH Client) or name it with --ssh / OXYTALON_SSH",
                self.ssh.display().to_string()
            ))
        } else {
            Error::internal(format!(
                "cannot run the ssh client {}: {e}",
                self.ssh.display()
            ))
        }
    }

    /// Whether the control channel uses `ssh -W` (else the remote bridge).
    pub(crate) async fn uses_stdio_forward(&self) -> Result<bool, Error> {
        // Whatever the mode says: ssh would connect to whoever listens there.
        if self.url.entrance().is_some() {
            return Ok(false);
        }
        match self.mode {
            SshMode::StdioForward => Ok(true),
            SshMode::Bridge => Ok(false),
            SshMode::Auto => Ok(match self.ssh_version().await? {
                Some(v) => v >= STDIO_FORWARD_MIN_VERSION,
                // Not OpenSSH, or an unknown banner: try -W.
                None => true,
            }),
        }
    }

    /// The OpenSSH version of the ssh client, cached per binary.
    async fn ssh_version(&self) -> Result<Option<(u32, u32)>, Error> {
        type Versions = HashMap<PathBuf, Option<(u32, u32)>>;
        static CACHE: Mutex<Option<Versions>> = Mutex::new(None);
        if let Some(v) = CACHE
            .lock()
            .ok()
            .and_then(|c| c.as_ref().and_then(|m| m.get(&self.ssh).copied()))
        {
            return Ok(v);
        }
        let out = tokio::time::timeout(
            Duration::from_secs(10),
            self.ssh_command(vec!["-V".into()], false).output(),
        )
        .await
        .map_err(|_| Error::internal(format!("{} -V did not answer", self.ssh.display())))?
        .map_err(|e| self.spawn_error(&e))?;
        let text = String::from_utf8_lossy(&[out.stderr, out.stdout].concat()).into_owned();
        let v = openssh_version(&text);
        if let Ok(mut c) = CACHE.lock() {
            c.get_or_insert_with(HashMap::new)
                .insert(self.ssh.clone(), v);
        }
        Ok(v)
    }

    /// Turn a failed ssh run into an error that says what failed.
    pub fn ssh_error(&self, ctx: Context, exit: Option<i32>, stderr: &str) -> Error {
        classify(&self.url, &self.remote_bin, ctx, exit, stderr)
    }

    /// Run `oxytalon --json --project P <args>` on the remote host and
    /// return the `data` of its JSON envelope.
    pub async fn run_cli(&self, args: &[&str]) -> Result<serde_json::Value, Error> {
        let child = self.spawn(self.command_args(args), false)?;
        let out = tokio::time::timeout(COMMAND_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| {
                Error::internal(format!(
                    "`{}` on {} did not finish within {} s",
                    self.remote_command(true, args),
                    self.url.host_label(),
                    COMMAND_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| Error::internal(format!("ssh: {e}")))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let envelope = stdout
            .lines()
            .rev()
            .find(|l| l.trim_start().starts_with('{'))
            .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok());
        if let Some(v) = &envelope {
            if v["ok"] == true && out.status.success() {
                return Ok(v["data"].clone());
            }
            if let Some(e) = v.get("error") {
                let code = e["code"]
                    .as_str()
                    .and_then(|c| serde_json::from_value(serde_json::Value::String(c.into())).ok())
                    .unwrap_or(ErrorCode::Internal);
                let message = e["message"].as_str().unwrap_or_default();
                return Err(Error::new(
                    code,
                    format!("on {}: {message}", self.url.host_label()),
                ));
            }
        }
        Err(self.ssh_error(Context::Command, out.status.code(), &stderr))
    }

    fn not_at_an_entrance(&self, what: &str) -> Result<(), Error> {
        match self.url.entrance() {
            None => Ok(()),
            Some(_) => Err(Error::invalid(format!(
                "{} is your entrance to somebody's project: only the account it belongs to can {what}",
                self.url
            ))),
        }
    }

    /// Start the remote daemon: `oxytalon --project P status` on the remote
    /// host starts one when none is running.
    pub async fn start_daemon(&self) -> Result<(), Error> {
        self.not_at_an_entrance("open the project for you")?;
        match self.run_cli(&["status"]).await {
            Ok(_) => Ok(()),
            Err(mut e) if e.message.contains("is not an OxyTalon project") => {
                e.message = format!(
                    "{} is not an OxyTalon project on {}: create it with `oxytalon --remote {} init`",
                    self.url.path,
                    self.url.host_label(),
                    self.url
                );
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// Create the remote project (`oxytalon --project P init` there), encrypted
    /// as a whole with a key kept on that host when `encrypt` names a cipher,
    /// else not.
    pub async fn init(&self, encrypt: Option<&str>) -> Result<serde_json::Value, Error> {
        self.not_at_an_entrance("create a project")?;
        let made = self.run_cli(&init_args(encrypt)).await;
        match made {
            Err(e) if is_before_encryption(&e.message) => match encrypt {
                None => self.run_cli(&["init"]).await,
                Some(_) => Err(Error::new(e.code, NO_ENCRYPTION_THERE)),
            },
            made => made,
        }
    }

    /// Forward a local loopback port to `target` (the proxy, as the remote
    /// host sees it) with `ssh -N -L`, and wait until the local end accepts
    /// connections. `listen` is the local end; port 0 (or `None`) picks a
    /// free port. The forward stops when the returned value is dropped.
    pub async fn forward(
        &self,
        target: SocketAddr,
        listen: Option<SocketAddr>,
    ) -> Result<Forward, Error> {
        let listen = listen.unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        if !listen.ip().is_loopback() {
            return Err(Error::invalid(format!(
                "the local end of the proxy forward must be a loopback address, not {listen}: \
                 anyone who can reach it can send traffic through the proxy"
            )));
        }
        let mut attempts = 0;
        loop {
            attempts += 1;
            let local = if listen.port() == 0 {
                // A free port now; ssh binds it a moment later. If another
                // program takes it first, ssh exits and we try another.
                std::net::TcpListener::bind(listen)
                    .and_then(|l| l.local_addr())
                    .map_err(|e| Error::internal(format!("no free local port: {e}")))?
            } else {
                listen
            };
            match self.try_forward(local, target).await {
                Err(e)
                    if listen.port() == 0
                        && attempts < 4
                        && e.message.contains("local port is in use") =>
                {
                    continue;
                }
                r => return r,
            }
        }
    }

    async fn try_forward(&self, local: SocketAddr, target: SocketAddr) -> Result<Forward, Error> {
        let mut child = self.spawn(self.forward_args(local, target), false)?;
        let stderr = StderrTail::start(child.stderr.take());
        drop(child.stdout.take());
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                let text = stderr.finish().await;
                return Err(self.ssh_error(Context::Forward, status.code(), &text));
            }
            // ssh listens on the local port once it has authenticated.
            if let Ok(Ok(_probe)) = tokio::time::timeout(
                Duration::from_secs(1),
                tokio::net::TcpStream::connect(local),
            )
            .await
            {
                // Still ssh's (not another program's that took the port)?
                tokio::time::sleep(Duration::from_millis(100)).await;
                if let Ok(Some(status)) = child.try_wait() {
                    let text = stderr.finish().await;
                    return Err(self.ssh_error(Context::Forward, status.code(), &text));
                }
                return Ok(Forward::supervise(child, stderr, local, target, self));
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.start_kill();
                return Err(Error::internal(format!(
                    "the ssh forward to {} did not open within {} s",
                    self.url.host_label(),
                    CONNECT_TIMEOUT.as_secs()
                )));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// A running `ssh -N -L` port forward. Stopped (ssh killed) when dropped,
/// from any thread, and when the runtime it was opened on shuts down.
pub struct Forward {
    local: SocketAddr,
    target: SocketAddr,
    pid: Option<u32>,
    /// Dropping it tells the supervising task to kill ssh.
    _stop: tokio::sync::oneshot::Sender<()>,
    /// Why ssh exited, when it exits on its own.
    exited: Option<tokio::sync::oneshot::Receiver<Error>>,
}

impl std::fmt::Debug for Forward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forward")
            .field("local", &self.local)
            .field("target", &self.target)
            .field("pid", &self.pid)
            .finish()
    }
}

impl Forward {
    /// Hand ssh to a task that kills it when the forward is dropped and
    /// reports why it exited otherwise.
    fn supervise(
        mut child: tokio::process::Child,
        stderr: StderrTail,
        local: SocketAddr,
        target: SocketAddr,
        r: &Remote,
    ) -> Forward {
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (exit_tx, exit_rx) = tokio::sync::oneshot::channel();
        let pid = child.id();
        let (url, bin) = (r.url.clone(), r.remote_bin.clone());
        tokio::spawn(async move {
            tokio::select! {
                status = child.wait() => {
                    let text = stderr.finish().await;
                    let code = status.ok().and_then(|s| s.code());
                    let mut e = classify(&url, &bin, Context::Forward, code, &text);
                    e.message = format!("the proxy forward stopped: {}", e.message);
                    let _ = exit_tx.send(e);
                }
                // Sent or dropped: stop.
                _ = stop_rx => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
            }
        });
        Forward {
            local,
            target,
            pid,
            _stop: stop_tx,
            exited: Some(exit_rx),
        }
    }

    /// The local end (loopback, on this machine).
    pub fn local(&self) -> SocketAddr {
        self.local
    }

    /// Where the remote host connects (the proxy's address there).
    pub fn target(&self) -> SocketAddr {
        self.target
    }

    /// The ssh process id.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Wait until ssh exits on its own (the connection dropped, or it was
    /// killed from outside) and say why. The forward stays up meanwhile.
    pub async fn closed(&mut self) -> Error {
        match self.exited.take() {
            Some(rx) => rx
                .await
                .unwrap_or_else(|_| Error::internal("the proxy forward stopped")),
            None => std::future::pending().await,
        }
    }

    /// Stop the forward now (the same as dropping it).
    pub fn stop(self) {}
}

/// Where to forward the proxy the daemon reports: an unspecified address
/// (`0.0.0.0`, `[::]`) is reached at the remote host's loopback.
pub fn forward_target(reported: &str) -> Result<SocketAddr, Error> {
    let addr: SocketAddr = reported.parse().map_err(|_| {
        Error::internal(format!(
            "the daemon reported an invalid proxy address {reported:?}"
        ))
    })?;
    if addr.port() == 0 {
        return Err(Error::internal(format!(
            "the daemon reported port 0 for the proxy ({reported})"
        )));
    }
    Ok(match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        }
        _ => addr,
    })
}

/// `127.0.0.1:80` or `[::1]:80`, as ssh's `-L` expects.
fn fwd_addr(a: SocketAddr) -> String {
    match a.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", a.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", a.port()),
    }
}

/// `OpenSSH_9.6p1 Ubuntu...` or `OpenSSH_for_Windows_9.5p2, LibreSSL...`.
pub fn openssh_version(banner: &str) -> Option<(u32, u32)> {
    let rest = &banner[banner.find("OpenSSH_")? + "OpenSSH_".len()..];
    let rest = rest.strip_prefix("for_Windows_").unwrap_or(rest);
    let mut nums = rest.split(|c: char| !c.is_ascii_digit());
    let major = nums.next()?.parse().ok()?;
    let minor = nums.next()?.parse().ok()?;
    Some((major, minor))
}

/// Map ssh's exit code and standard error to an error that says what
/// failed. ssh exits with 255 for its own errors; otherwise the code is the
/// remote command's.
pub fn classify(
    url: &RemoteUrl,
    remote_bin: &str,
    ctx: Context,
    exit: Option<i32>,
    stderr: &str,
) -> Error {
    let host = url.host_label();
    let lower = stderr.to_ascii_lowercase();
    let has = |s: &str| lower.contains(s);
    let detail = last_lines(stderr);
    let detail = if detail.is_empty() {
        String::new()
    } else {
        format!(" (ssh said: {detail})")
    };
    // Not ssh's own failure (255): what the program on the host said about
    // the entrance, before its words are taken for ssh's.
    if url.entrance().is_some() && ctx == Context::Connect && exit != Some(255) {
        if exit == Some(3) {
            return Error::new(
                ErrorCode::NotFound,
                format!(
                    "{url} is closed: the project has to be open in OxyTalon on {host}, and your \
                     account there has to be on its list (`oxytalon accounts list` shows its \
                     lead){detail}"
                ),
            );
        }
        if has("refusing to use it") {
            return Error::permission_denied(format!(
                "somebody else than the project's account answers at {url}{detail}"
            ));
        }
    }
    if has("remote host identification has changed") {
        return Error::permission_denied(format!(
            "the host key of {host} has CHANGED since it was recorded in known_hosts: \
             someone may be intercepting the connection, or the server was reinstalled. \
             Check the new key with the server's owner, then update known_hosts \
             (ssh-keygen -R {}){detail}",
            url.host
        ));
    }
    if has("host key verification failed") || has("no matching host key") {
        return Error::permission_denied(format!(
            "ssh could not verify the host key of {host}: it is not in known_hosts yet. \
             Connect once with `ssh {host}` in a terminal, check and accept its key, \
             then try again (OxyTalon never accepts host keys itself){detail}"
        ));
    }
    if has("permission denied (") || has("too many authentication failures") {
        return Error::permission_denied(format!(
            "ssh authentication to {host} failed. OxyTalon runs ssh without prompts \
             (BatchMode): load your key into ssh-agent, or name it with IdentityFile \
             in ~/.ssh/config{detail}"
        ));
    }
    if has("could not resolve hostname") {
        return Error::new(
            ErrorCode::NotFound,
            format!("ssh could not resolve the host {}{detail}", url.host),
        );
    }
    if has("connection refused")
        || has("connection timed out")
        || has("operation timed out")
        || has("no route to host")
        || has("network is unreachable")
        || has("connection closed by")
        || has("connection reset")
    {
        return Error::internal(format!("cannot reach the ssh server at {host}{detail}"));
    }
    match ctx {
        Context::Connect => {
            if has("administratively prohibited") {
                return Error::permission_denied(format!(
                    "the ssh server on {host} does not allow forwarding to a Unix socket \
                     (AllowStreamLocalForwarding or DisableForwarding in its sshd_config){detail}"
                ));
            }
            if has("stdio forwarding failed") || has("open failed") || exit == Some(3) {
                return Error::new(
                    ErrorCode::NotFound,
                    format!(
                        "no daemon is running for {url} (nothing listens on {} on {host}){detail}",
                        url.socket_path()
                    ),
                );
            }
        }
        Context::Forward => {
            if has("administratively prohibited") {
                return Error::permission_denied(format!(
                    "the ssh server on {host} does not allow TCP forwarding \
                     (AllowTcpForwarding in its sshd_config){detail}"
                ));
            }
            if has("address already in use") || has("cannot listen to port") {
                return Error::new(
                    ErrorCode::Conflict,
                    format!("the local port is in use{detail}"),
                );
            }
        }
        Context::Command => {}
    }
    if exit == Some(127) || (exit != Some(255) && has("command not found")) {
        return Error::new(
            ErrorCode::NotFound,
            format!(
                "the remote binary {remote_bin:?} was not found on {host}: install oxytalon there, \
                 and if it is not on the PATH of non-interactive ssh sessions (~/.cargo/bin often \
                 is not), pass its full path with --remote-bin{detail}"
            ),
        );
    }
    if exit == Some(126) {
        return Error::permission_denied(format!(
            "the remote binary {remote_bin:?} on {host} cannot be executed{detail}"
        ));
    }
    let what = match ctx {
        Context::Connect => "connecting to the daemon",
        Context::Command => "running oxytalon on the remote host",
        Context::Forward => "forwarding the proxy port",
    };
    let status = match exit {
        Some(255) => "ssh failed".to_string(),
        Some(c) => format!("exit status {c}"),
        None => "killed".to_string(),
    };
    Error::internal(format!("{what} on {host}: {status}{detail}"))
}

/// The arguments that make a project, encrypted with the cipher named or not
/// at all. An `oxytalon` from before encrypted projects knows none of these
/// switches ([`is_before_encryption`]).
pub fn init_args(encrypt: Option<&str>) -> Vec<&str> {
    match encrypt {
        Some(cipher) => vec!["init", "--encrypt", "--cipher", cipher],
        None => vec!["init", "--no-encrypt"],
    }
}

/// Whether the command line refused a switch of [`init_args`] because it does
/// not know it. It then made nothing.
pub fn is_before_encryption(message: &str) -> bool {
    ["--encrypt", "--no-encrypt"]
        .iter()
        .any(|s| message.contains(&format!("unexpected argument '{s}'")))
}

/// Said instead of making a project that is not encrypted unasked.
pub const NO_ENCRYPTION_THERE: &str = "this `oxytalon` is from before encrypted projects: update \
     it, or choose to make the project without encryption";

/// The last meaningful lines of ssh's standard error, without the banner
/// lines of a changed host key and without warnings.
fn last_lines(stderr: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with('@')
                && !l.starts_with("Warning: Permanently added")
                && !l.starts_with("** ")
        })
        .collect();
    let start = lines.len().saturating_sub(3);
    lines[start..].join("; ")
}

/// Reads a child's standard error in the background, keeping the tail.
#[derive(Default)]
pub(crate) struct StderrTail {
    buf: Arc<Mutex<Vec<u8>>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl StderrTail {
    pub(crate) fn start(stderr: Option<tokio::process::ChildStderr>) -> StderrTail {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let task = stderr.map(|mut s| {
            let buf = buf.clone();
            tokio::spawn(async move {
                let mut chunk = [0u8; 2048];
                while let Ok(n) = s.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut b) = buf.lock() {
                        b.extend_from_slice(&chunk[..n]);
                        if b.len() > STDERR_KEEP {
                            let cut = b.len() - STDERR_KEEP;
                            b.drain(..cut);
                        }
                    }
                }
            })
        });
        StderrTail { buf, task }
    }

    /// The text read so far, after waiting briefly for the end of the stream.
    pub(crate) async fn finish(mut self) -> String {
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), t).await;
        }
        let b = self.buf.lock().map(|b| b.clone()).unwrap_or_default();
        String::from_utf8_lossy(&b).into_owned()
    }
}

impl Drop for StderrTail {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> RemoteUrl {
        RemoteUrl::parse(s).unwrap_or_else(|e| panic!("{s}: {}", e.message))
    }

    #[test]
    fn parses_remote_urls() {
        let u = url("ssh://alice@vps.example.com:2222/home/alice/proj");
        assert_eq!(u.user.as_deref(), Some("alice"));
        assert_eq!(u.host, "vps.example.com");
        assert_eq!(u.port, Some(2222));
        assert_eq!(u.path, "/home/alice/proj");
        assert_eq!(u.socket_path(), "/home/alice/proj/run/daemon.sock");
        assert_eq!(
            u.to_string(),
            "ssh://alice@vps.example.com:2222/home/alice/proj"
        );

        let u = url("ssh://vps/srv/p/");
        assert_eq!((u.user, u.host.as_str(), u.port), (None, "vps", None));
        assert_eq!(u.path, "/srv/p");

        let u = url("SSH://[::1]:22/p");
        assert_eq!((u.host.as_str(), u.port), ("::1", Some(22)));
        assert_eq!(u.to_string(), "ssh://[::1]:22/p");
        assert_eq!(url("ssh://[fe80::1]/p").port, None);

        // Spaces: percent-encoded or as typed; shown encoded.
        let u = url("ssh://h/home/a/my%20project");
        assert_eq!(u.path, "/home/a/my project");
        assert_eq!(u.to_string(), "ssh://h/home/a/my%20project");
        assert_eq!(url("ssh://h/home/a/my project").path, "/home/a/my project");
        assert_eq!(url("ssh://h/caf%C3%A9").path, "/café");
        assert_eq!(url(&url("ssh://h/a%25b'c").to_string()).path, "/a%b'c");
    }

    #[test]
    fn refuses_bad_remote_urls() {
        for bad in [
            "vps/home/p",
            "http://vps/home/p",
            "ssh://vps",
            "ssh://vps/",
            "ssh:///home/p",
            "ssh://-oProxyCommand=x/home/p",
            "ssh://-l/p",
            "ssh://u:secret@vps/p",
            "ssh://@vps/p",
            "ssh://-u@vps/p",
            "ssh://vps:0/p",
            "ssh://vps:99999/p",
            "ssh://vps:x/p",
            "ssh://[::1/p",
            "ssh://[nothost]/p",
            "ssh://vps/a:b",
            "ssh://vps/a%3Ab",
            "ssh://vps/a%0Ab",
            "ssh://vps/a%zz",
            "ssh://vps/a%FF",
            "ssh://v ps/p",
            "ssh://vps;rm/p",
        ] {
            let e = RemoteUrl::parse(bad).expect_err(bad);
            assert_eq!(e.code, ErrorCode::InvalidArgument, "{bad}");
        }
        let e = RemoteUrl::parse("ssh://u:pw@h/p").unwrap_err();
        assert!(e.message.contains("passwords are not supported"));
    }

    #[test]
    fn shell_quoting() {
        assert_eq!(shell_quote("oxytalon"), "oxytalon");
        assert_eq!(shell_quote("/home/a/proj"), "/home/a/proj");
        assert_eq!(shell_quote("--json"), "--json");
        assert_eq!(shell_quote("/home/a/my project"), "'/home/a/my project'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("$(reboot)"), "'$(reboot)'");
        assert_eq!(shell_quote("a;b"), "'a;b'");
        assert_eq!(shell_quote(""), "''");
    }

    fn strings(a: Vec<OsString>) -> Vec<String> {
        a.into_iter().map(|s| s.into_string().unwrap()).collect()
    }

    #[test]
    fn ssh_arguments() {
        let mut r = Remote::new(url("ssh://alice@vps:2222/home/alice/my%20proj"));
        let common = [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=20",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-l",
            "alice",
            "-p",
            "2222",
        ];
        let w = strings(r.stdio_forward_args());
        let mut want: Vec<&str> = common.to_vec();
        want.extend([
            "-o",
            "ExitOnForwardFailure=yes",
            "-W",
            // One argv entry, the space kept: no shell is involved here.
            "/home/alice/my proj/run/daemon.sock",
            "--",
            "vps",
        ]);
        assert_eq!(w, want);
        assert!(!w.iter().any(|a| a.contains("StrictHostKeyChecking")));

        let c = strings(r.command_args(&["status"]));
        let mut want: Vec<&str> = common.to_vec();
        want.extend([
            "-T",
            "--",
            "vps",
            // The remote shell parses this line: each word quoted.
            "oxytalon --json --project '/home/alice/my proj' status",
        ]);
        assert_eq!(c, want);

        r.remote_bin = "/opt/oxy talon/bin/oxytalon".into();
        let b = strings(r.bridge_args());
        assert_eq!(
            b.last().unwrap(),
            "'/opt/oxy talon/bin/oxytalon' --project '/home/alice/my proj' bridge"
        );

        let f = strings(r.forward_args(
            "127.0.0.1:41000".parse().unwrap(),
            "[::1]:42000".parse().unwrap(),
        ));
        let mut want: Vec<&str> = common.to_vec();
        want.extend([
            "-o",
            "ExitOnForwardFailure=yes",
            "-N",
            "-L",
            "127.0.0.1:41000:[::1]:42000",
            "--",
            "vps",
        ]);
        assert_eq!(f, want);

        // No user or port in the URL: ssh_config decides.
        let r = Remote::new(url("ssh://vps/p"));
        let w = strings(r.stdio_forward_args());
        assert!(!w.contains(&"-l".to_string()) && !w.contains(&"-p".to_string()));
        assert_eq!(&w[w.len() - 4..], ["-W", "/p/run/daemon.sock", "--", "vps"]);
    }

    #[test]
    fn openssh_versions() {
        assert_eq!(
            openssh_version("OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.15"),
            Some((9, 2))
        );
        assert_eq!(
            openssh_version("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2"),
            Some((9, 5))
        );
        assert_eq!(openssh_version("OpenSSH_10.0p2 Debian"), Some((10, 0)));
        assert_eq!(
            openssh_version("OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
            Some((8, 9))
        );
        assert_eq!(openssh_version("Dropbear"), None);
        assert!((9, 4) >= STDIO_FORWARD_MIN_VERSION);
        assert!((10, 0) >= STDIO_FORWARD_MIN_VERSION);
        assert!((9, 3) < STDIO_FORWARD_MIN_VERSION);
    }

    #[test]
    fn a_project_is_never_made_unencrypted_unasked() {
        assert!(init_args(Some("aegis-256")).contains(&"--encrypt"));
        assert!(init_args(None).contains(&"--no-encrypt"));
        let old = |s: &str| is_before_encryption(s);
        assert!(old("on host: unexpected argument '--no-encrypt' found"));
        assert!(old("unexpected argument '--encrypt' found"));
        assert!(!old("the keychain does not give the key"));
        assert!(!old("unexpected argument '--cipher' found"));
    }

    #[test]
    fn ssh_errors_say_what_failed() {
        let u = url("ssh://alice@vps:2222/srv/p");
        let c = |ctx, exit, s: &str| classify(&u, "oxytalon", ctx, exit, s);

        let e = c(
            Context::Connect,
            Some(255),
            "alice@vps: Permission denied (publickey).\n",
        );
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        assert!(
            e.message
                .contains("authentication to alice@vps:2222 failed"),
            "{}",
            e.message
        );
        assert!(e.message.contains("ssh-agent"));

        let e = c(
            Context::Connect,
            Some(255),
            "Host key verification failed.\n",
        );
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        assert!(e.message.contains("not in known_hosts"), "{}", e.message);

        let changed = "@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n@@@@@\n\
            Offending ED25519 key in /home/a/.ssh/known_hosts:3\n\
            Host key verification failed.\n";
        let e = c(Context::Command, Some(255), changed);
        assert!(e.message.contains("CHANGED"), "{}", e.message);
        assert!(!e.message.contains("@@"), "{}", e.message);

        let e = c(
            Context::Connect,
            Some(255),
            "channel 0: open failed: connect failed: open failed\nstdio forwarding failed\n",
        );
        assert_eq!(e.code, ErrorCode::NotFound);
        assert!(e.message.contains("no daemon is running"), "{}", e.message);
        assert!(e.message.contains("/srv/p/run/daemon.sock"));

        // The bridge (old ssh clients): exit 3 is the CLI's not-found.
        let e = c(Context::Connect, Some(3), "error: no daemon is running\n");
        assert_eq!(e.code, ErrorCode::NotFound);

        let e = c(
            Context::Connect,
            Some(255),
            "channel 0: open failed: administratively prohibited: open failed\nstdio forwarding failed\n",
        );
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        assert!(e.message.contains("AllowStreamLocalForwarding"));

        let e = c(
            Context::Command,
            Some(127),
            "bash: line 1: oxytalon: command not found\n",
        );
        assert_eq!(e.code, ErrorCode::NotFound);
        assert!(e.message.contains("--remote-bin"), "{}", e.message);
        let e = c(Context::Connect, Some(127), "sh: 1: oxytalon: not found\n");
        assert!(e.message.contains("remote binary"), "{}", e.message);
        let e = c(Context::Command, Some(126), "permission denied\n");
        assert!(e.message.contains("cannot be executed"));

        let e = c(
            Context::Connect,
            Some(255),
            "ssh: Could not resolve hostname vps: Name or service not known\n",
        );
        assert!(e.message.contains("could not resolve"), "{}", e.message);
        let e = c(
            Context::Connect,
            Some(255),
            "ssh: connect to host vps port 2222: Connection refused\n",
        );
        assert!(
            e.message.contains("cannot reach the ssh server"),
            "{}",
            e.message
        );

        let e = c(
            Context::Forward,
            Some(255),
            "bind [127.0.0.1]:41000: Address already in use\nchannel_setup_fwd_listener_tcpip: cannot listen to port: 41000\nCould not request local forwarding.\n",
        );
        assert!(e.message.contains("local port is in use"), "{}", e.message);
        let e = c(
            Context::Forward,
            Some(255),
            "channel 2: open failed: administratively prohibited: open failed\n",
        );
        assert!(e.message.contains("AllowTcpForwarding"));

        let e = c(Context::Command, Some(255), "something new\n");
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(
            e.message.contains("ssh failed (ssh said: something new)"),
            "{}",
            e.message
        );
    }

    const ENTRANCE: &str = "ssh://bob@vps:2222/tmp/oxytalon-1000/0123456789abcdef.sock";

    #[test]
    fn an_entrance_is_told_from_a_project() {
        let u = url(ENTRANCE);
        assert_eq!(
            u.entrance(),
            Some("/tmp/oxytalon-1000/0123456789abcdef.sock")
        );
        for project in [
            "/srv/p",
            "/tmp/oxytalon-1000",
            "/tmp/oxytalon-1000/p",
            "/tmp/oxytalon-/ab.sock",
            "/tmp/oxytalon-me/ab.sock",
            "/tmp/oxytalon-1000/.sock",
            "/tmp/oxytalon-1000/../ab.sock",
            "/tmp/oxytalon-1000/ab/cd.sock",
            "/home/me/tmp/oxytalon-1000/ab.sock",
        ] {
            let u = RemoteUrl {
                user: None,
                host: "vps".into(),
                port: None,
                path: project.into(),
            };
            assert_eq!(u.entrance(), None, "{project}");
        }
    }

    #[test]
    fn a_lead_gets_the_address_to_hand_out() {
        let address = "/tmp/oxytalon-1000/ab.sock";
        let to = |account, server: Option<&str>| {
            let server = server.map(url);
            RemoteUrl::to_entrance(account, address, server.as_ref())
        };
        // Never the lead's own login.
        assert_eq!(
            to("bob", Some("ssh://lead@vps:2222/srv/p")).unwrap(),
            "ssh://bob@vps:2222/tmp/oxytalon-1000/ab.sock"
        );
        assert_eq!(
            to("bob", None).unwrap(),
            "ssh://bob@SERVER/tmp/oxytalon-1000/ab.sock"
        );
        let pipe = r"\\.\pipe\oxytalon-account-S-1-5-21-1-ab";
        assert_eq!(RemoteUrl::to_entrance("bob", pipe, None), None);
        assert_eq!(RemoteUrl::to_entrance("bob", "", None), None);
    }

    /// Only a program on the host sees who serves an entrance, so no mode
    /// has ssh connect to it by itself.
    #[tokio::test]
    async fn an_entrance_is_always_reached_by_the_bridge() {
        let mut r = Remote::new(url(ENTRANCE));
        r.ssh = PathBuf::from("/nonexistent/oxytalon-test/ssh");
        for mode in [SshMode::Auto, SshMode::Bridge, SshMode::StdioForward] {
            r.mode = mode;
            assert!(!r.uses_stdio_forward().await.unwrap());
        }
        let command = r.remote_command(true, &["status"]);
        assert!(
            command.contains("--entrance /tmp/oxytalon-1000/0123456789abcdef.sock"),
            "{command}"
        );
        assert!(!command.contains("--project"), "{command}");
        // Refused before ssh is started, which would fail here.
        for e in [
            r.start_daemon().await.unwrap_err(),
            r.init(None).await.unwrap_err(),
        ] {
            assert_eq!(e.code, ErrorCode::InvalidArgument);
            assert!(e.message.contains("your entrance"), "{}", e.message);
        }
    }

    #[test]
    fn a_closed_entrance_is_not_a_missing_server() {
        let c =
            |exit, s: &str| classify(&url(ENTRANCE), "oxytalon", Context::Connect, Some(exit), s);
        // Words that ssh would use for its own failures.
        let e = c(3, "error: cannot connect to /tmp/x: Connection refused\n");
        assert_eq!(e.code, ErrorCode::NotFound);
        assert!(e.message.contains("on its list"), "{}", e.message);
        let e = c(1, "error: /tmp/x is not OxyTalon's: refusing to use it\n");
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        assert!(e.message.contains("somebody else"), "{}", e.message);
        // And ssh's own stay ssh's.
        let e = c(255, "bob@vps: Permission denied (publickey).\n");
        assert!(e.message.contains("authentication"), "{}", e.message);
    }

    #[test]
    fn forward_targets() {
        assert_eq!(
            forward_target("0.0.0.0:41000").unwrap(),
            "127.0.0.1:41000".parse().unwrap()
        );
        assert_eq!(
            forward_target("[::]:41000").unwrap(),
            "[::1]:41000".parse().unwrap()
        );
        assert_eq!(
            forward_target("127.0.0.1:41000").unwrap(),
            "127.0.0.1:41000".parse().unwrap()
        );
        assert!(forward_target("127.0.0.1:0").is_err());
        assert!(forward_target("x").is_err());
    }

    #[tokio::test]
    async fn a_missing_ssh_client_is_named() {
        let mut r = Remote::new(url("ssh://vps/p"));
        r.ssh = PathBuf::from("/nonexistent/oxytalon-test/ssh");
        let e = r.uses_stdio_forward().await.unwrap_err();
        assert!(e.message.contains("was not found"), "{}", e.message);
        assert!(e.message.contains("--ssh"));
        let e = r.start_daemon().await.unwrap_err();
        assert!(e.message.contains("was not found"), "{}", e.message);
    }

    #[tokio::test]
    async fn the_local_end_of_a_forward_is_loopback() {
        let r = Remote::new(url("ssh://vps/p"));
        let e = r
            .forward(
                "127.0.0.1:1".parse().unwrap(),
                Some("0.0.0.0:0".parse().unwrap()),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
    }
}
