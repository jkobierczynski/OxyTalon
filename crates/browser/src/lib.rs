//! The managed browser: a Chromium-family browser started with a throwaway
//! profile, pointed at the project's proxy, and trusting the project's
//! leaf certificates for that profile only.
//!
//! This is client-side code: the browser runs where the client (CLI or
//! desktop app) runs, and everything it needs from the daemon comes over the
//! API (`ProxyStatus`, `StartProxy`, `CaCertificate`, `RecordBrowserLaunch`).
//! Nothing outside the profile directory is changed: not the user's own
//! browser profiles or settings, not the system proxy, not any trust store.
//!
//! **Certificate trust.** The browser gets
//! `--ignore-certificate-errors-spki-list=<SHA-256 of the leaf key>`. Every
//! leaf the proxy mints for this project carries the same key, stored in the
//! project next to the CA key (`ca/leaf.key.pem`). Chromium skips its
//! certificate checks for a connection only when a certificate the server
//! sends has that key, and the TLS handshake proves the server holds it, so
//! only OxyTalon's proxy can present such a certificate. The CA's own key is
//! deliberately not used: Chromium matches the list against every
//! certificate in the chain, and the CA certificate is public, so any
//! server could append it to its chain and pass.
//!
//! **Remote daemon.** With a daemon on another machine (`--remote`), the
//! proxy listens there. [`Options::remote`] makes [`open`] forward a local
//! loopback port to it with `ssh -N -L` ([`oxytalon_api::remote::Forward`]),
//! point the browser at that local end and keep the forward until the
//! browser exits. That forward's local end is the only non-local proxy
//! address accepted; any other address a remote daemon reports is refused.

use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode};

pub mod args;
pub mod discover;
pub mod profile;
pub mod snapshot;
pub mod spawn;

pub use discover::{BROWSER_ENV, Browser, find};
use profile::Profile;
use spawn::Spawned;

/// Where a proxy started for the browser listens: loopback, a port chosen
/// by the OS. Never a fixed port such as 8080, which other local software
/// may already use (or send its own credentials to).
pub const AUTO_LISTEN: &str = "127.0.0.1:0";
/// The page opened when no URL is given.
pub const DEFAULT_URL: &str = "about:blank";

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Browser executable (`--browser`); else `$OXYTALON_BROWSER`, else discovery.
    pub browser: Option<PathBuf>,
    /// Page to open; [`DEFAULT_URL`] when `None`.
    pub url: Option<String>,
    /// Extra browser switches, after OxyTalon's (reserved ones are refused).
    pub extra_args: Vec<OsString>,
    /// Start the browser so that it outlives this process (CLI without
    /// `--wait`). Otherwise it is a child to wait for with [`Running::wait`].
    pub detach: bool,
    /// Whether the daemon runs on this machine (reached over its local
    /// socket or pipe). Only then is a proxy listening on all interfaces
    /// reachable at loopback.
    pub daemon_is_local: bool,
    /// The daemon is remote, reached over ssh: forward the proxy port to
    /// this machine with ssh and use the forward's local end. The browser
    /// is then waited for (`detach` is refused): the forward lives in this
    /// process.
    pub remote: Option<oxytalon_api::remote::Remote>,
}

/// What was launched.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Launched {
    pub browser: Browser,
    pub profile_dir: PathBuf,
    /// The proxy the browser uses (`127.0.0.1:PORT`).
    pub proxy: String,
    /// With a remote daemon: the proxy's address on the remote host, which
    /// `proxy` is forwarded to over ssh.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_proxy: Option<String>,
    /// Whether the proxy was started for this launch.
    pub proxy_started: bool,
    pub url: String,
    pub pid: u32,
    /// Profiles of earlier launches removed before this one.
    pub stale_profiles_removed: usize,
}

/// How a waited-for browser ended.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Exited {
    pub exit_code: Option<i32>,
    pub profile_removed: bool,
    /// Why the profile could not be removed (the next launch retries).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleanup_error: Option<String>,
}

/// A launched browser and its profile.
pub struct Running {
    launched: Launched,
    spawned: Spawned,
    profile: Profile,
    /// The ssh forward to a remote proxy; stopped after the browser exits.
    forward: Option<oxytalon_api::remote::Forward>,
}

impl Running {
    pub fn launched(&self) -> &Launched {
        &self.launched
    }

    /// Wait for the browser to exit, then remove its profile. Blocking.
    pub fn wait(self) -> Result<Exited, Error> {
        let code = self
            .spawned
            .wait()
            .map_err(|e| Error::internal(format!("waiting for the browser: {e}")))?;
        if let Some(f) = self.forward {
            f.stop();
        }
        let removed = self.profile.remove();
        Ok(Exited {
            exit_code: code,
            profile_removed: removed.is_ok(),
            cleanup_error: removed
                .err()
                .map(|e| format!("{}: {e}", self.profile.dir().display())),
        })
    }

    /// Take the ssh forward of a remote proxy out, to hold it elsewhere
    /// (for example next to a signal handler); the browser loses its proxy
    /// when it is dropped.
    pub fn take_forward(&mut self) -> Option<oxytalon_api::remote::Forward> {
        self.forward.take()
    }

    /// Leave the browser running. Its profile is removed by a later launch
    /// once the browser has exited.
    pub fn detach(self) -> Launched {
        self.launched
    }
}

fn st(s: tonic::Status) -> Error {
    oxytalon_api::from_status(&s)
}

/// Launch a managed browser for the project behind `client`: find a
/// browser, make sure the proxy runs (starting it on [`AUTO_LISTEN`] if not),
/// fetch the leaf key hash, create a fresh profile (removing stale ones),
/// start the browser and record the launch in the audit log.
pub async fn open(client: &mut Client, opts: &Options) -> Result<Running, Error> {
    let browser = find(opts.browser.as_deref())?;
    let url = opts.url.clone().unwrap_or_else(|| DEFAULT_URL.into());
    args::check_url(&url)?;
    args::check_extra(&opts.extra_args)?;

    if opts.remote.is_some() && opts.detach {
        return Err(Error::invalid(
            "a browser for a remote project needs the ssh forward to its proxy, which lives \
             in this process: wait for the browser (--wait)",
        ));
    }
    let (reported, proxy_started) = ensure_proxy(client).await?;
    let (proxy, forward) = match &opts.remote {
        Some(r) => {
            let target = oxytalon_api::remote::forward_target(&reported)?;
            let fwd = r.forward(target, None).await?;
            (forwarded_addr(&fwd)?, Some(fwd))
        }
        None => (proxy_addr(&reported, opts.daemon_is_local)?, None),
    };
    let remote_proxy = forward.as_ref().map(|f| f.target().to_string());
    let ca = client
        .ca_certificate(pb::CaCertificateRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let key: [u8; 32] = ca.leaf_spki_sha256.as_slice().try_into().map_err(|_| {
        Error::internal(
            "the daemon did not send its leaf key hash (CaCertificate.leaf_spki_sha256); \
             restart it with this version of OxyTalon",
        )
    })?;

    // File system and process work, off the async workers.
    let detach = opts.detach;
    let extra = opts.extra_args.clone();
    let b = browser.clone();
    let u = url.clone();
    let (profile, mut spawned, swept) = tokio::task::spawn_blocking(move || {
        let root = profile::root_for(&b.path);
        let swept = profile::sweep(&root, profile::SWEEP_MIN_AGE).len();
        let profile = Profile::create(&root).map_err(|e| {
            Error::internal(format!(
                "cannot create a profile in {}: {e}",
                root.display()
            ))
        })?;
        let argv = args::build(&args::Launch {
            profile: profile.dir(),
            proxy,
            leaf_spki_sha256: &key,
            url: &u,
            extra: &extra,
        });
        let spawned = if detach {
            spawn::spawn_detached(&b.path, &argv)
        } else {
            spawn::spawn(&b.path, &argv)
        };
        match spawned {
            Ok(s) => Ok((profile, s, swept)),
            Err(e) => {
                let _ = profile.remove();
                Err(Error::internal(format!(
                    "cannot start {}: {e}",
                    b.path.display()
                )))
            }
        }
    })
    .await
    .map_err(|e| Error::internal(e.to_string()))??;

    let launched = Launched {
        browser,
        profile_dir: profile.dir().to_path_buf(),
        proxy: proxy.to_string(),
        remote_proxy,
        proxy_started,
        url,
        pid: spawned.pid,
        stale_profiles_removed: swept,
    };
    // A launch that cannot be recorded does not stay running.
    let recorded = client
        .record_browser_launch(pb::RecordBrowserLaunchRequest {
            browser: launched.browser.path.display().to_string(),
            proxy: launched.proxy.clone(),
            profile_dir: launched.profile_dir.display().to_string(),
            url: launched.url.clone(),
            pid: launched.pid,
        })
        .await;
    if let Err(s) = recorded {
        tokio::task::spawn_blocking(move || {
            spawned.kill();
            let _ = profile.remove();
        })
        .await
        .ok();
        let e = st(s);
        return Err(Error::new(
            e.code,
            format!(
                "the browser launch could not be recorded in the audit log, so it was closed: {}",
                e.message
            ),
        ));
    }
    Ok(Running {
        launched,
        spawned,
        profile,
        forward,
    })
}

/// The proxy's address, starting the proxy on [`AUTO_LISTEN`] if it is not
/// running. Returns the address the daemon reports and whether it was
/// started here.
pub async fn ensure_proxy(client: &mut Client) -> Result<(String, bool), Error> {
    let s = client
        .proxy_status(pb::ProxyStatusRequest {})
        .await
        .map_err(st)?
        .into_inner();
    if s.running {
        return Ok((s.listen, false));
    }
    match client
        .start_proxy(pb::StartProxyRequest {
            listen: AUTO_LISTEN.into(),
            allow_remote: false,
        })
        .await
    {
        Ok(r) => Ok((r.into_inner().listen, true)),
        Err(e) if st(e.clone()).code == ErrorCode::Conflict => {
            // Started by someone else meanwhile: use theirs.
            let s = client
                .proxy_status(pb::ProxyStatusRequest {})
                .await
                .map_err(st)?
                .into_inner();
            if s.running {
                Ok((s.listen, false))
            } else {
                Err(st(e))
            }
        }
        Err(e) => Err(st(e)),
    }
}

/// The address the browser should use for the proxy the daemon reports.
///
/// The browser runs on this machine, so the proxy must be reachable here at
/// loopback. With a local daemon, a loopback address is used as is and an
/// unspecified one (`0.0.0.0`, `[::]`, the proxy started with
/// `--allow-remote`) is reached at loopback. With a remote daemon and no
/// forward of our own ([`Options::remote`] unset) every address is refused,
/// loopback included: it is the remote host's loopback, reached here only
/// through a forwarded port that this function cannot know, and guessing
/// could send the tester's traffic somewhere unintended.
pub fn proxy_addr(reported: &str, daemon_is_local: bool) -> Result<SocketAddr, Error> {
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
    if !daemon_is_local {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "the proxy listens on {addr} on the daemon's host, not on this machine; \
                 the managed browser runs here and cannot reach it without a forwarded port. \
                 Open the browser with --remote (it forwards the port over ssh), or use `oxytalon --remote URL proxy forward`"
            ),
        ));
    }
    let ip = addr.ip();
    if ip.is_loopback() {
        return Ok(addr);
    }
    if ip.is_unspecified() {
        let lo = match ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        return Ok(SocketAddr::new(lo, addr.port()));
    }
    Err(Error::new(
        ErrorCode::PermissionDenied,
        format!(
            "the proxy listens on {addr}, which is not a loopback address on this machine; \
             the managed browser runs here and only uses a proxy on loopback. \
             Stop the proxy and start it on 127.0.0.1 (or run the browser on the daemon's host)"
        ),
    ))
}

/// The browser's proxy for a remote daemon: the local end of the ssh
/// forward this launch opened. It is loopback by construction; checked
/// again so no other address can slip through.
fn forwarded_addr(f: &oxytalon_api::remote::Forward) -> Result<SocketAddr, Error> {
    let a = f.local();
    if a.ip().is_loopback() && a.port() != 0 {
        Ok(a)
    } else {
        Err(Error::permission_denied(format!(
            "the proxy forward listens on {a}, not on a loopback port"
        )))
    }
}

/// Standard base64 with padding (RFC 4648).
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        for (input, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), want);
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn proxy_address_must_be_loopback_here() {
        assert_eq!(
            proxy_addr("127.0.0.1:41000", true).unwrap(),
            "127.0.0.1:41000".parse().unwrap()
        );
        assert_eq!(
            proxy_addr("[::1]:41000", true).unwrap(),
            "[::1]:41000".parse().unwrap()
        );
        // A remote daemon's loopback is not this machine's: refused.
        for addr in ["127.0.0.1:41000", "[::1]:41000", "0.0.0.0:41000"] {
            let e = proxy_addr(addr, false).unwrap_err();
            assert_eq!(e.code, ErrorCode::PermissionDenied, "{addr}");
            assert!(e.message.contains("daemon's host"), "{}", e.message);
        }
        // All interfaces, local daemon: reached at loopback.
        assert_eq!(
            proxy_addr("0.0.0.0:41000", true).unwrap(),
            "127.0.0.1:41000".parse().unwrap()
        );
        assert_eq!(
            proxy_addr("[::]:41000", true).unwrap(),
            "[::1]:41000".parse().unwrap()
        );
        // Not reachable as loopback here: refused, never guessed.
        for addr in ["10.1.2.3:8081", "192.168.1.5:41000"] {
            let e = proxy_addr(addr, true).unwrap_err();
            assert_eq!(e.code, ErrorCode::PermissionDenied, "{addr}");
            assert!(e.message.contains("not a loopback address"));
        }
        assert!(proxy_addr("127.0.0.1:0", true).is_err());
        assert!(proxy_addr("nonsense", true).is_err());
    }

    #[test]
    fn auto_listen_is_loopback_and_os_chosen() {
        let a: SocketAddr = AUTO_LISTEN.parse().unwrap();
        assert!(a.ip().is_loopback());
        assert_eq!(a.port(), 0);
    }
}
