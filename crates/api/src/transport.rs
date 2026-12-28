//! The control channel transport, and the only place it is chosen.
//!
//! `serve`/`serve_engine` and `connect` are the only users. Each transport is
//! a private module with the same listener/connector pair:
//!
//! - `check_endpoint(project)`: fail early (before the engine opens) if the
//!   project cannot have this endpoint;
//! - `bind(project) -> Listener`, then `Listener::incoming()`: a stream of
//!   accepted connections (`AsyncRead + AsyncWrite + tonic Connected`); the
//!   endpoint is cleaned up when the stream is dropped;
//! - `dial(project)`: one client connection.
//!
//! Today that is a Unix socket on Unix and a named pipe on Windows, both
//! reachable only from this machine and only by the project owner (plus
//! root on Unix and SYSTEM on Windows); see the platform notes below. On
//! Windows the client also checks that the pipe is served by its own user.
//!
//! The third pair is client-only: [`ssh::dial`] reaches a remote daemon's
//! Unix socket through the system ssh client (`ssh -W`, see
//! [`crate::remote`]). The daemon side is unchanged: to it, a remote client is
//! a local connection made by the user's own sshd session, which is why the
//! socket's owner-only permission is the access control for remote use too.
//!
//! None of these is for other accounts of the machine. One the owner listed
//! gets an endpoint of its own, which never carries this channel: [`account`].

use std::path::{Path, PathBuf};

use oxytalon_model::Error;
#[cfg(windows)]
use oxytalon_model::ErrorCode;
use sha2::{Digest, Sha256};

/// Where a project's daemon listens on Unix.
pub fn socket_path(project: &Path) -> PathBuf {
    project.join("run").join("daemon.sock")
}

/// The named pipe a project's daemon listens on under Windows:
/// `\\.\pipe\oxytalon-<first 16 hex digits of SHA-256(path)>`. `project` must
/// be canonical (`std::fs::canonicalize`), so every spelling of the same
/// directory gives the same name and two projects never share one.
pub fn pipe_name(project: &Path) -> String {
    let digest = Sha256::digest(project.as_os_str().as_encoded_bytes());
    let hash: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!(r"\\.\pipe\oxytalon-{hash}")
}

/// A human-readable name of the local endpoint, for logs and messages.
pub(crate) fn describe(project: &Path) -> String {
    #[cfg(windows)]
    {
        match std::fs::canonicalize(project) {
            Ok(p) => pipe_name(&p),
            Err(_) => format!("named pipe of {}", project.display()),
        }
    }
    #[cfg(not(windows))]
    {
        socket_path(project).display().to_string()
    }
}

pub(crate) mod account;

#[cfg(unix)]
pub(crate) use unix::*;
#[cfg(windows)]
pub(crate) use windows::*;

#[cfg(unix)]
mod unix {
    use super::*;

    /// Access control: the socket is created mode 0600 in `run/` (0700), so
    /// only its owner (and root) can connect. That is why a local caller is
    /// treated as the project owner.
    pub(crate) struct Listener {
        listener: tokio::net::UnixListener,
        path: PathBuf,
    }

    pub(crate) fn check_endpoint(project: &Path) -> Result<(), Error> {
        let sock = socket_path(project);
        if sock.as_os_str().len() > 100 {
            return Err(Error::invalid(format!(
                "socket path {} is too long for a Unix socket; use a shorter project path",
                sock.display()
            )));
        }
        Ok(())
    }

    /// Bind the project's socket. The caller holds the project lock, so a
    /// socket file left behind by a crash is safe to remove.
    pub(crate) fn bind(project: &Path) -> Result<Listener, Error> {
        use std::os::unix::fs::PermissionsExt;

        check_endpoint(project)?;
        let sock = socket_path(project);
        if sock.exists() {
            std::fs::remove_file(&sock)
                .map_err(|e| Error::internal(format!("stale socket: {e}")))?;
        }
        let listener = tokio::net::UnixListener::bind(&sock)
            .map_err(|e| Error::internal(format!("{}: {e}", sock.display())))?;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Error::internal(format!("{}: {e}", sock.display())))?;
        Ok(Listener {
            listener,
            path: sock,
        })
    }

    impl Listener {
        pub(crate) fn incoming(self) -> Incoming {
            Incoming {
                stream: tokio_stream::wrappers::UnixListenerStream::new(self.listener),
                path: self.path,
            }
        }
    }

    /// The accepted connections; removes the socket file when dropped.
    pub(crate) struct Incoming {
        stream: tokio_stream::wrappers::UnixListenerStream,
        path: PathBuf,
    }

    impl tokio_stream::Stream for Incoming {
        type Item = std::io::Result<tokio::net::UnixStream>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::pin::Pin::new(&mut self.stream).poll_next(cx)
        }
    }

    impl Drop for Incoming {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    pub(crate) async fn dial(project: &Path) -> std::io::Result<tokio::net::UnixStream> {
        tokio::net::UnixStream::connect(socket_path(project)).await
    }
}

/// Access control on Windows (all Win32 calls are in `oxytalon-winsec`).
///
/// - Every instance of the pipe is created with an explicit security
///   descriptor (`oxytalon_winsec::pipe_descriptor`):
///   `O:<user SID>D:P(A;;FA;;;<user SID>)(A;;FA;;;SY)`. Owner is the user
///   who runs the daemon; the protected DACL grants that user and SYSTEM
///   full access and nobody else anything. Windows' default pipe descriptor,
///   measured on a `windows-latest` runner (3 December 2026) as
///   `D:(A;;FR;;;WD)(A;;FR;;;AN)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<owner>)`,
///   let Everyone open the pipe read-only and hold instances open (a local
///   denial of service); that is gone. Administrators are not listed: on
///   Unix root can connect, and on Windows an administrator can still take
///   ownership or debug the daemon, but other accounts get no access by
///   default. The same user, elevated or not, matches the user entry.
/// - `reject_remote_clients(true)`: never reachable over the network (SMB).
/// - `first_pipe_instance(true)`: if another process holds the name, the
///   daemon refuses to start (`Conflict`) instead of joining that pipe.
///   Later instances are created before the previous one is handed to
///   tonic, so the name does not lapse while the daemon runs. Another user
///   cannot add instances to our pipe: that needs `FILE_CREATE_PIPE_INSTANCE`.
/// - Pipe squatting (another local user creates the name before the daemon
///   starts): the client checks every connection (`dial`) with
///   `oxytalon_winsec::verify_pipe_server`. The pipe's owner, and the user of
///   the server process (`GetNamedPipeServerProcessId`, then its token) when
///   Windows lets us read it, must be the current user; otherwise `connect`
///   fails with `PermissionDenied` and the CLI does not start a daemon.
/// - The client asks for `SECURITY_IDENTIFICATION` (tokio's default), so
///   even a squatter cannot impersonate it.
#[cfg(windows)]
mod windows {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use oxytalon_winsec::create_pipe_with_sddl;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use tokio::sync::mpsc;

    /// `ERROR_PIPE_BUSY`: every instance is in use; another will be ready soon.
    const ERROR_PIPE_BUSY: i32 = 231;

    pub(crate) struct Listener {
        name: String,
        /// Every instance's security descriptor.
        sddl: String,
        first: NamedPipeServer,
    }

    pub(crate) fn check_endpoint(_project: &Path) -> Result<(), Error> {
        Ok(())
    }

    fn canonical_pipe_name(project: &Path) -> Result<String, Error> {
        let project = std::fs::canonicalize(project)
            .map_err(|e| Error::new(ErrorCode::NotFound, format!("{}: {e}", project.display())))?;
        Ok(pipe_name(&project))
    }

    fn server_options() -> ServerOptions {
        let mut o = ServerOptions::new();
        o.reject_remote_clients(true);
        o
    }

    /// Create the first instance of the project's pipe. Fails with
    /// `Conflict` if any process already holds the name.
    pub(crate) fn bind(project: &Path) -> Result<Listener, Error> {
        // Owner-only (see the module notes).
        let me = oxytalon_winsec::current_user_sid()
            .map_err(|e| Error::internal(format!("own account: {e}")))?;
        bind_as(
            canonical_pipe_name(project)?,
            oxytalon_winsec::pipe_descriptor(&me),
        )
    }

    /// The same for any pipe, with the security descriptor `sddl`.
    pub(crate) fn bind_as(name: String, sddl: String) -> Result<Listener, Error> {
        let options = server_options().first_pipe_instance(true).clone();
        let first = create_pipe_with_sddl(&options, &name, &sddl).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                Error::new(
                    ErrorCode::Conflict,
                    format!("named pipe {name} is already in use by another process"),
                )
            } else {
                Error::internal(format!("{name}: {e}"))
            }
        })?;
        Ok(Listener { name, sddl, first })
    }

    impl Listener {
        /// Accept clients until the returned stream is dropped. One instance
        /// is always waiting: the next one is created before a connected one
        /// is handed over.
        pub(crate) fn incoming(self) -> Incoming {
            let (tx, rx) = mpsc::channel(4);
            let Listener { name, sddl, first } = self;
            let task = tokio::spawn(async move {
                let mut waiting = Some(first);
                loop {
                    let server = match waiting.take() {
                        Some(server) => server,
                        // Creating the previous one failed (for example all
                        // instances are in use): retry instead of stopping.
                        None => match create_pipe_with_sddl(&server_options(), &name, &sddl) {
                            Ok(server) => server,
                            Err(e) => {
                                tracing::warn!(pipe = %name, error = %e, "cannot create pipe instance");
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                                    _ = tx.closed() => return,
                                }
                            }
                        },
                    };
                    let connected = tokio::select! {
                        r = server.connect() => r,
                        _ = tx.closed() => return,
                    };
                    // The next instance first, so the name does not lapse.
                    match create_pipe_with_sddl(&server_options(), &name, &sddl) {
                        Ok(next) => waiting = Some(next),
                        Err(e) => {
                            tracing::warn!(pipe = %name, error = %e, "cannot create pipe instance")
                        }
                    }
                    match connected {
                        Ok(()) => {
                            if tx.send(Ok(Pipe(server))).await.is_err() {
                                return;
                            }
                        }
                        Err(e) => tracing::debug!(error = %e, "pipe client left before connecting"),
                    }
                }
            });
            Incoming {
                rx: tokio_stream::wrappers::ReceiverStream::new(rx),
                task,
            }
        }
    }

    /// The accepted connections; closes the waiting instance when dropped.
    pub(crate) struct Incoming {
        rx: tokio_stream::wrappers::ReceiverStream<std::io::Result<Pipe>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl tokio_stream::Stream for Incoming {
        type Item = std::io::Result<Pipe>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Pin::new(&mut self.rx).poll_next(cx)
        }
    }

    impl Drop for Incoming {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// A connected server end, with the `Connected` impl tonic needs.
    pub(crate) struct Pipe(NamedPipeServer);

    impl tonic::transport::server::Connected for Pipe {
        type ConnectInfo = ();
        fn connect_info(&self) -> Self::ConnectInfo {}
    }

    impl AsyncRead for Pipe {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Pipe {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[std::io::IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
        }
        fn is_write_vectored(&self) -> bool {
            self.0.is_write_vectored()
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    /// Open a pipe, waiting up to 2 s for a free instance. The caller checks
    /// who serves it.
    pub(crate) async fn open(name: &str) -> std::io::Result<NamedPipeClient> {
        let mut busy = 0;
        loop {
            match ClientOptions::new().open(name) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && busy < 100 => {
                    busy += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                r => return r,
            }
        }
    }

    /// Open the project's pipe and check that this user's process serves it.
    /// Tokio's client defaults ask for `SECURITY_IDENTIFICATION`, so the
    /// server cannot impersonate the caller.
    pub(crate) async fn dial(project: &Path) -> std::io::Result<NamedPipeClient> {
        let name = canonical_pipe_name(project)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::NotFound, e.message))?;
        let client = open(&name).await?;
        // Is this our daemon, or a pipe another user created first?
        oxytalon_winsec::verify_pipe_server(&client).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                std::io::Error::new(e.kind(), format!("{name}: {e}"))
            } else {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{name}: cannot check who serves the pipe, refusing it: {e}"),
                )
            }
        })?;
        Ok(client)
    }
}

/// The remote connector: gRPC over the standard input and output of the
/// system ssh client. No listener: the remote daemon serves its Unix socket
/// as usual.
pub(crate) mod ssh {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use oxytalon_model::Error;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
    use tokio::process::{Child, ChildStdin, ChildStdout};

    use crate::remote::{self, Remote, StderrTail};

    /// One connection: an ssh process. Killed when dropped.
    pub(crate) struct SshStream {
        // Field order: the pipes close before the child is killed.
        stdin: ChildStdin,
        stdout: ChildStdout,
        /// Bytes read while waiting for the daemon to answer, not yet consumed.
        first: Vec<u8>,
        _stderr: StderrTail,
        _child: Child,
    }

    /// Start ssh (`-W` to the remote socket, or the remote bridge for old
    /// OpenSSH clients) and wait until the daemon has sent its first bytes
    /// (the HTTP/2 server preface). Until then every failure is ssh's, and
    /// its standard error says which: authentication, host key, no daemon.
    pub(crate) async fn dial(r: &Remote) -> Result<SshStream, Error> {
        let args = if r.uses_stdio_forward().await? {
            r.stdio_forward_args()
        } else {
            r.bridge_args()
        };
        let mut child = r
            .ssh_command(args, true)
            .spawn()
            .map_err(|e| r.spawn_error(&e))?;
        let stderr = StderrTail::start(child.stderr.take());
        let (Some(stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(Error::internal("ssh: no pipes"));
        };
        let mut first = vec![0u8; 4096];
        let read = tokio::time::timeout(super::SSH_CONNECT_TIMEOUT, stdout.read(&mut first)).await;
        match read {
            Ok(Ok(n)) if n > 0 => {
                first.truncate(n);
                Ok(SshStream {
                    stdin,
                    stdout,
                    first,
                    _stderr: stderr,
                    _child: child,
                })
            }
            Ok(_) => {
                drop(stdin);
                let status =
                    tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await;
                let code = match status {
                    Ok(Ok(s)) => s.code(),
                    _ => {
                        let _ = child.start_kill();
                        None
                    }
                };
                let text = stderr.finish().await;
                Err(r.ssh_error(remote::Context::Connect, code, &text))
            }
            Err(_) => {
                let _ = child.start_kill();
                let text = stderr.finish().await;
                let mut e = r.ssh_error(remote::Context::Connect, None, &text);
                e.message = format!(
                    "no answer from the daemon at {} within {} s: {}",
                    r.url,
                    super::SSH_CONNECT_TIMEOUT.as_secs(),
                    e.message
                );
                Err(e)
            }
        }
    }

    impl AsyncRead for SshStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if !self.first.is_empty() {
                let n = self.first.len().min(buf.remaining());
                buf.put_slice(&self.first[..n]);
                self.first.drain(..n);
                return Poll::Ready(Ok(()));
            }
            Pin::new(&mut self.stdout).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SshStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.stdin).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stdin).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.stdin).poll_shutdown(cx)
        }
    }
}

/// Longest wait for ssh to connect, authenticate and hear from the daemon.
const SSH_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);
