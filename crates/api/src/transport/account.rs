//! The endpoint of one other account of this machine (see [`crate::doors`]).
//! The owner's own channel is not reachable through it, and it is only ever
//! bound for an account the owner listed.
//!
//! - **Unix**: `/tmp/oxytalon-<owner's uid>/<16 hex>.sock`. Every account
//!   may reach the socket (the project's own directory is closed to them),
//!   so the daemon asks the kernel for the peer's uid on each connection and
//!   drops any other than the listed one. The directory must be the owner's
//!   and closed to writing by others; `/tmp` is sticky, so nobody can
//!   replace it. Somebody else can make it first: then there is no entrance,
//!   and the reason is shown.
//! - **Windows**: `\\.\pipe\oxytalon-account-<owner's SID>-<16 hex>`, whose
//!   descriptor lets in only that account
//!   (`oxytalon_winsec::account_pipe_descriptor`).
//!
//! The address names the owner, and the client checks that the owner is who
//! serves it: a program waiting at a made-up address gets no connection.

use std::path::Path;

use oxytalon_core::accounts::Account;
use oxytalon_model::{Error, ErrorCode};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

/// A connection from or to an account's endpoint.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub(crate) use sys::bind;

/// What tells one project and account from another in an address. A hash,
/// because others may see the name of an endpoint.
fn tag(project: &Path, account: &Account) -> String {
    let mut h = Sha256::new();
    h.update(project.as_os_str().as_encoded_bytes());
    h.update([0]);
    h.update(account.id.as_bytes());
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where `account` reaches the daemon of `project` (canonical), whose
/// account is `owner`.
pub(crate) fn address(project: &Path, owner: &str, account: &Account) -> String {
    sys::address(owner, &tag(project, account))
}

/// Connect to an address, and check who serves it.
pub(crate) async fn dial(address: &str) -> Result<Box<dyn Stream>, Error> {
    sys::dial(address).await
}

fn no_address(address: &str) -> Error {
    Error::invalid(format!(
        "{address:?} is not the address of an entrance; `oxytalon accounts list` shows it to the \
         project's owner"
    ))
}

fn nobody_there(address: &str, e: &std::io::Error) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!(
            "cannot connect to {address}: {e}. Is the project open in OxyTalon, and is this \
             account still on its list?"
        ),
    )
}

#[cfg(unix)]
mod sys {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    use tokio::net::{UnixListener, UnixStream};

    use super::*;

    pub(super) fn address(owner: &str, tag: &str) -> String {
        format!("/tmp/oxytalon-{owner}/{tag}.sock")
    }

    pub(crate) struct Listener {
        listener: UnixListener,
        path: PathBuf,
        /// Which file it made there: another entrance may take the address.
        file: (u64, u64),
        uid: u32,
    }

    fn file(path: &Path) -> std::io::Result<(u64, u64)> {
        let m = std::fs::symlink_metadata(path)?;
        Ok((m.dev(), m.ino()))
    }

    /// The owner's directory below `/tmp`, made if it is not there.
    fn directory(dir: &Path, owner: &str) -> Result<(), Error> {
        let fail = |e: std::io::Error| Error::internal(format!("{}: {e}", dir.display()));
        match std::fs::DirBuilder::new().mode(0o711).create(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(fail(e)),
            _ => {}
        }
        // Not followed: a link here is somebody else's work.
        let m = std::fs::symlink_metadata(dir).map_err(fail)?;
        if !m.is_dir() || m.uid().to_string() != owner {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "{} belongs to another account; remove it, or have it removed",
                    dir.display()
                ),
            ));
        }
        if m.mode() & 0o777 != 0o711 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711)).map_err(fail)?;
        }
        Ok(())
    }

    /// The caller holds the project lock, so a socket left behind by a crash
    /// is safe to remove.
    pub(crate) fn bind(project: &Path, owner: &str, account: &Account) -> Result<Listener, Error> {
        let uid = account
            .id
            .parse()
            .map_err(|_| Error::internal(format!("{} is no user id", account.id)))?;
        let path = PathBuf::from(super::address(project, owner, account));
        let fail = |e: std::io::Error| Error::internal(format!("{}: {e}", path.display()));
        directory(path.parent().unwrap_or(Path::new("/tmp")), owner)?;
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(fail(e)),
            _ => {}
        }
        let listener = UnixListener::bind(&path).map_err(fail)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).map_err(fail)?;
        Ok(Listener {
            listener,
            file: file(&path).map_err(fail)?,
            path,
            uid,
        })
    }

    impl Listener {
        /// The next connection of the listed account.
        pub(crate) async fn accept(&mut self) -> std::io::Result<Box<dyn Stream>> {
            loop {
                let (stream, _) = self.listener.accept().await?;
                match stream.peer_cred() {
                    Ok(c) if c.uid() == self.uid => return Ok(Box::new(stream)),
                    Ok(c) => tracing::warn!(uid = c.uid(), "refused another account's connection"),
                    Err(e) => tracing::warn!(error = %e, "refused a connection of nobody"),
                }
            }
        }

        /// Whether it can still be reached: `/tmp` gets cleaned up.
        pub(crate) fn alive(&self) -> bool {
            file(&self.path).is_ok_and(|f| f == self.file)
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            if self.alive() {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    pub(super) async fn dial(address: &str) -> Result<Box<dyn Stream>, Error> {
        let owner: u32 = Path::new(address)
            .parent()
            .and_then(Path::file_name)
            .and_then(|d| d.to_str()?.strip_prefix("oxytalon-")?.parse().ok())
            .ok_or_else(|| no_address(address))?;
        let stream = UnixStream::connect(address)
            .await
            .map_err(|e| nobody_there(address, &e))?;
        let served_by = stream
            .peer_cred()
            .map_err(|e| Error::internal(format!("{address}: {e}")))?
            .uid();
        if served_by != owner {
            return Err(Error::permission_denied(format!(
                "{address} is served by the account {served_by}, not by {owner}; refusing to use it"
            )));
        }
        Ok(Box::new(stream))
    }
}

#[cfg(windows)]
mod sys {
    use tokio_stream::StreamExt;

    use super::super::windows;
    use super::*;

    const PREFIX: &str = r"\\.\pipe\oxytalon-account-";

    pub(super) fn address(owner: &str, tag: &str) -> String {
        format!("{PREFIX}{owner}-{tag}")
    }

    pub(crate) struct Listener(windows::Incoming);

    pub(crate) fn bind(project: &Path, owner: &str, account: &Account) -> Result<Listener, Error> {
        let sddl = oxytalon_winsec::account_pipe_descriptor(owner, &account.id);
        let l = windows::bind_as(super::address(project, owner, account), sddl)?;
        Ok(Listener(l.incoming()))
    }

    impl Listener {
        /// The next connection; the pipe lets in nobody but the account.
        pub(crate) async fn accept(&mut self) -> std::io::Result<Box<dyn Stream>> {
            match self.0.next().await {
                Some(r) => Ok(Box::new(r?)),
                None => Err(std::io::Error::other("the pipe is closed")),
            }
        }

        pub(crate) fn alive(&self) -> bool {
            true
        }
    }

    pub(super) async fn dial(address: &str) -> Result<Box<dyn Stream>, Error> {
        let owner = address
            .strip_prefix(PREFIX)
            .and_then(|r| r.rsplit_once('-'))
            .map(|(sid, _)| sid)
            .filter(|sid| sid.starts_with("S-1-"))
            .ok_or_else(|| no_address(address))?;
        let pipe = windows::open(address)
            .await
            .map_err(|e| nobody_there(address, &e))?;
        oxytalon_winsec::verify_pipe_owner(&pipe, owner)
            .map_err(|e| Error::permission_denied(format!("{address}: {e}")))?;
        Ok(Box::new(pipe))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A program of another account waits at an address that names the
    /// owner: the client asks the system who it is.
    #[tokio::test]
    async fn a_client_refuses_an_impostor() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("oxytalon-4000000001");
        std::fs::create_dir(&fake).unwrap();
        let path = fake.join("x.sock");
        let _l = tokio::net::UnixListener::bind(&path).unwrap();
        let e = dial(path.to_str().unwrap()).await.err().unwrap();
        assert_eq!(e.code, ErrorCode::PermissionDenied, "{}", e.message);
        for no in [
            "",
            "/",
            "/tmp/x.sock",
            "/tmp/oxytalon-/x",
            "/tmp/oxytalon-a/x",
        ] {
            let e = dial(no).await.err().unwrap();
            assert_eq!(e.code, ErrorCode::InvalidArgument, "{no}");
        }
    }

    /// A changed role makes a new entrance at the address of the old one,
    /// which may end later than the new one begins.
    #[tokio::test]
    async fn an_old_entrance_leaves_the_new_one_open() {
        let own = oxytalon_core::accounts::own_id().unwrap();
        let a = Account {
            account: "x".into(),
            id: own.clone(),
            role: Default::default(),
            name: "x".into(),
            hosts: Vec::new(),
            limits: Default::default(),
            person: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let old = bind(dir.path(), &own, &a).unwrap();
        assert!(old.alive());
        let mut new = bind(dir.path(), &own, &a).unwrap();
        assert!(!old.alive());
        drop(old);
        assert!(new.alive());
        let address = address(dir.path(), &own, &a);
        let (there, here) = tokio::join!(dial(&address), new.accept());
        assert!(there.is_ok() && here.is_ok());
        drop(new);
        assert!(!Path::new(&address).exists());
    }

    /// Somebody else made the directory first, or put a link there.
    #[tokio::test]
    async fn an_entrance_needs_a_directory_of_the_owners() {
        let own: u32 = oxytalon_core::accounts::own_id().unwrap().parse().unwrap();
        let a = Account {
            account: "x".into(),
            id: "4000000003".into(),
            role: Default::default(),
            name: "x".into(),
            hosts: Vec::new(),
            limits: Default::default(),
            person: None,
        };
        let other = (own ^ 0x4000_0000).to_string();
        let dir = std::path::PathBuf::from(format!("/tmp/oxytalon-{other}"));
        std::fs::create_dir(&dir).unwrap();
        let e = bind(Path::new("/p"), &other, &a).err().unwrap();
        assert_eq!(e.code, ErrorCode::Conflict, "{}", e.message);
        std::fs::remove_dir(&dir).unwrap();
        std::os::unix::fs::symlink("/tmp", &dir).unwrap();
        let e = bind(Path::new("/p"), &other, &a).err().unwrap();
        std::fs::remove_file(&dir).unwrap();
        assert_eq!(e.code, ErrorCode::Conflict, "{}", e.message);
    }
}
