//! The local control channel: a Unix socket on Unix, a named pipe on Windows.
//! Both are reachable only from this machine and only by the project owner
//! (plus the administrators of the machine); see the platform notes below.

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
pub fn describe(project: &Path) -> String {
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

    /// Ctrl-C or SIGTERM.
    pub(crate) async fn stop_signal() {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
}

/// Access control on Windows (checked on `windows-latest`, see the CI log of
/// the `windows-pipe-acl` test): the pipe is created without a security
/// descriptor, so it gets the default one. Microsoft documents it as "full
/// control to the LocalSystem account, administrators, and the creator owner"
/// and "read access to members of the Everyone group and the anonymous
/// account" (CreateNamedPipeW, `lpSecurityAttributes`). So:
///
/// - Only the user who started the daemon, administrators and SYSTEM can
///   open the pipe for writing, and a gRPC call needs to write. Other local
///   users cannot call the API. This matches the Unix socket (owner and root).
/// - Everyone, including anonymous, can open it for *reading*. Each client
///   gets its own pipe instance, so a read-only client only sees what the
///   server writes to that instance: the HTTP/2 connection preface, never
///   another client's traffic. It is not owner-only for read all the same.
/// - `reject_remote_clients(true)`: no access over the network (SMB), ever.
/// - `first_pipe_instance(true)`: if another process already holds the name,
///   the daemon refuses to start rather than join that process's pipe. Later
///   instances are created before the previous one is handed to tonic, so
///   the name never lapses while the daemon runs.
///
/// Not covered (no safe std API, and `unsafe` is denied): a pipe created
/// under this name by another local user *before* the daemon starts. Our
/// daemon then fails to start, but the CLI would connect to that pipe. The
/// fix is an explicit owner-only DACL on the pipe and a server-owner check
/// in the client; see the README.
#[cfg(windows)]
mod windows {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use tokio::sync::mpsc;

    /// `ERROR_PIPE_BUSY`: every instance is in use; another will be ready soon.
    const ERROR_PIPE_BUSY: i32 = 231;

    pub(crate) struct Listener {
        name: String,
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
        let name = canonical_pipe_name(project)?;
        let first = server_options()
            .first_pipe_instance(true)
            .create(&name)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    Error::new(
                        ErrorCode::Conflict,
                        format!("named pipe {name} is already in use by another process"),
                    )
                } else {
                    Error::internal(format!("{name}: {e}"))
                }
            })?;
        Ok(Listener { name, first })
    }

    impl Listener {
        /// Accept clients until the returned stream is dropped. One instance
        /// is always waiting: the next one is created before a connected one
        /// is handed over.
        pub(crate) fn incoming(self) -> Incoming {
            let (tx, rx) = mpsc::channel(4);
            let Listener { name, first } = self;
            let task = tokio::spawn(async move {
                let mut waiting = Some(first);
                loop {
                    let server = match waiting.take() {
                        Some(server) => server,
                        // Creating the previous one failed (for example all
                        // instances are in use): retry instead of stopping.
                        None => match server_options().create(&name) {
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
                    match server_options().create(&name) {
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

    /// Open the project's pipe. Tokio's client defaults ask for
    /// `SECURITY_IDENTIFICATION`, so the server cannot impersonate the caller.
    pub(crate) async fn dial(project: &Path) -> std::io::Result<NamedPipeClient> {
        let name = canonical_pipe_name(project)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::NotFound, e.message))?;
        let mut busy = 0;
        loop {
            match ClientOptions::new().open(&name) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && busy < 100 => {
                    busy += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                r => return r,
            }
        }
    }

    /// Ctrl-C, Ctrl-Break or the console window closing. A daemon started by
    /// the CLI has no console and gets none of these; `oxytalon stop` stops it.
    pub(crate) async fn stop_signal() {
        use tokio::signal::windows;
        let ctrl_c = async {
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        let ctrl_break = async {
            if let Ok(mut s) = windows::ctrl_break()
                && s.recv().await.is_some()
            {
                return;
            }
            std::future::pending::<()>().await
        };
        let ctrl_close = async {
            if let Ok(mut s) = windows::ctrl_close()
                && s.recv().await.is_some()
            {
                return;
            }
            std::future::pending::<()>().await
        };
        tokio::select! {
            _ = ctrl_c => {}
            _ = ctrl_break => {}
            _ = ctrl_close => {}
        }
    }
}
