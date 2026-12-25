//! A headless browser driven over the DevTools pipe, for the daemon's
//! browser crawler.
//!
//! The browser gets a fresh marked profile (removed when it closes, or by a
//! later sweep after a crash) and the same quiet switches as the managed
//! browser. Its traffic goes where [`Network`] says: through an OxyTalon
//! proxy listener (where scope and budgets are enforced) trusting only the
//! project's leaf key, or nowhere at all.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use oxytalon_model::Error;
use serde_json::{Value, json};

use crate::conn::{CdpError, Connection, DEFAULT_TIMEOUT, Events};
use crate::discover::{Browser, find};
use crate::piped::Piped;
use crate::profile::{self, Profile};

/// Where the browser's own requests go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Nowhere: a proxy name that cannot resolve and no name resolution at
    /// all. Pages can still be served with the `Fetch` domain
    /// (`Fetch.fulfillRequest`), which answers before the network.
    Offline,
    /// Through an OxyTalon proxy listener on this machine, loopback
    /// included, accepting only certificates with the project's leaf key.
    Proxy {
        addr: SocketAddr,
        leaf_spki_sha256: [u8; 32],
    },
}

/// How to start a headless browser.
#[derive(Debug, Clone)]
pub struct HeadlessOptions {
    /// Browser executable; else `$OXYTALON_BROWSER`, else discovery.
    pub browser: Option<PathBuf>,
    pub network: Network,
    /// Viewport size in CSS pixels.
    pub window: (u32, u32),
    /// How long the browser may take to answer its first command.
    pub start_timeout: Duration,
}

impl Default for HeadlessOptions {
    fn default() -> Self {
        HeadlessOptions {
            browser: None,
            network: Network::Offline,
            window: (1280, 900),
            start_timeout: Duration::from_secs(30),
        }
    }
}

/// The command line of a headless browser on the DevTools pipe.
pub fn headless_args(profile: &Path, opts: &HeadlessOptions) -> Vec<OsString> {
    let mut user_data_dir = OsString::from("--user-data-dir=");
    user_data_dir.push(profile.as_os_str());
    let (w, h) = opts.window;
    let mut a: Vec<OsString> = vec![
        "--headless".into(),
        user_data_dir,
        "--remote-debugging-pipe".into(),
        format!(
            "--window-size={},{}",
            w.clamp(200, 8000),
            h.clamp(200, 8000)
        )
        .into(),
        "--hide-scrollbars".into(),
        "--mute-audio".into(),
        // Background tabs and timers run at full speed: the crawler waits
        // for pages it does not show.
        "--disable-background-timer-throttling".into(),
        "--disable-renderer-backgrounding".into(),
        "--disable-backgrounding-occluded-windows".into(),
    ];
    // Everything goes to the proxy, loopback included (`<-loopback>`).
    a.push("--proxy-bypass-list=<-loopback>".into());
    match opts.network {
        Network::Offline => {
            a.push("--proxy-server=http://oxytalon-offline.invalid:9".into());
            a.push("--host-resolver-rules=MAP * ~NOTFOUND".into());
        }
        Network::Proxy {
            addr,
            leaf_spki_sha256,
        } => {
            a.push(format!("--proxy-server=http://{addr}").into());
            a.push(
                format!(
                    "--ignore-certificate-errors-spki-list={}",
                    crate::base64(&leaf_spki_sha256)
                )
                .into(),
            );
        }
    }
    a.extend(
        crate::args::QUIET_FLAGS
            .iter()
            .map(|(f, _)| OsString::from(f)),
    );
    if crate::args::running_as_root() {
        // Chromium refuses to start its sandbox as root (containers).
        a.push("--no-sandbox".into());
    }
    a.push("about:blank".into());
    a
}

/// A running headless browser.
pub struct Headless {
    browser: Browser,
    // Before the profile: the browser is gone when its profile is removed.
    piped: Option<Piped>,
    conn: Connection,
    version: Value,
    profile: Option<Profile>,
}

/// How a browser was closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    /// It exited when asked (`Browser.close`), without being killed.
    pub graceful: bool,
    pub profile_removed: bool,
}

impl Headless {
    /// Find a browser, create its profile and start it; returns once it
    /// answers `Browser.getVersion`.
    pub async fn launch(opts: HeadlessOptions) -> Result<Headless, Error> {
        let wanted = opts.browser.clone();
        let (browser, profile) = tokio::task::spawn_blocking(move || {
            let browser = find(wanted.as_deref())?;
            let root = profile::root_for(&browser.path);
            profile::sweep(&root, profile::SWEEP_MIN_AGE);
            let profile = Profile::create(&root).map_err(|e| {
                Error::internal(format!(
                    "cannot create a browser profile in {}: {e}",
                    root.display()
                ))
            })?;
            Ok::<_, Error>((browser, profile))
        })
        .await
        .map_err(|e| Error::internal(e.to_string()))??;
        let args = headless_args(profile.dir(), &opts);
        match Piped::launch(&browser.path, args, opts.start_timeout).await {
            Ok(piped) => Ok(Headless {
                browser,
                version: piped.version().clone(),
                conn: piped.connection().clone(),
                piped: Some(piped),
                profile: Some(profile),
            }),
            Err(e) => {
                let _ = tokio::task::spawn_blocking(move || profile.remove()).await;
                Err(e)
            }
        }
    }

    pub fn browser(&self) -> &Browser {
        &self.browser
    }

    /// `Browser.getVersion` as the browser answered it.
    pub fn version(&self) -> &Value {
        &self.version
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// The event stream (once; there is one reader).
    pub fn take_events(&mut self) -> Option<Events> {
        self.piped.as_mut()?.take_events()
    }

    pub fn pid(&self) -> Option<u32> {
        self.piped.as_ref().map(Piped::pid)
    }

    pub fn profile_dir(&self) -> Option<&Path> {
        self.profile.as_ref().map(Profile::dir)
    }

    /// A new page (tab), attached with a flattened session.
    pub async fn new_page(&self) -> Result<Page, CdpError> {
        let t = self
            .conn
            .call("Target.createTarget", json!({ "url": "about:blank" }))
            .await?;
        let target = t["targetId"].as_str().unwrap_or_default().to_string();
        let s = self
            .conn
            .call(
                "Target.attachToTarget",
                json!({ "targetId": target, "flatten": true }),
            )
            .await?;
        Ok(Page {
            conn: self.conn.clone(),
            session: s["sessionId"].as_str().unwrap_or_default().to_string(),
            target,
        })
    }

    /// Ask the browser to close, wait a little for it, then make sure it is
    /// gone and remove its profile.
    pub async fn close(mut self) -> Closed {
        let asked = self
            .conn
            .call_in(None, "Browser.close", json!({}), Duration::from_secs(3))
            .await;
        // Its reply may be lost as it exits; the pipe closing is the sign.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.conn.is_closed() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let graceful = self.conn.is_closed() && !matches!(asked, Err(CdpError::Timeout { .. }));
        self.conn.shutdown();
        let piped = self.piped.take();
        let profile = self.profile.take();
        tokio::task::spawn_blocking(move || {
            if let Some(mut p) = piped {
                p.reap(Duration::from_secs(2));
            }
            let profile_removed = profile.map(|p| p.remove().is_ok()).unwrap_or(true);
            Closed {
                graceful,
                profile_removed,
            }
        })
        .await
        .unwrap_or(Closed {
            graceful,
            profile_removed: false,
        })
    }
}

impl Drop for Headless {
    /// A browser that was not closed is killed; its profile is removed (or
    /// left to the next sweep if that fails).
    fn drop(&mut self) {
        drop(self.piped.take());
        if let Some(p) = self.profile.take() {
            let _ = std::fs::remove_dir_all(p.dir());
        }
    }
}

/// One page (tab) of a [`Headless`] browser.
#[derive(Clone)]
pub struct Page {
    conn: Connection,
    session: String,
    target: String,
}

impl Page {
    /// The flattened session id its commands and events carry.
    pub fn session_id(&self) -> &str {
        &self.session
    }

    pub fn target_id(&self) -> &str {
        &self.target
    }

    /// A command on this page.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, CdpError> {
        self.conn
            .call_in(Some(&self.session), method, params, DEFAULT_TIMEOUT)
            .await
    }

    /// A command on this page with its own timeout.
    pub async fn call_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CdpError> {
        self.conn
            .call_in(Some(&self.session), method, params, timeout)
            .await
    }

    /// Start loading `url`. Returns once the navigation is committed (not
    /// loaded); a navigation the browser refuses (`errorText`, such as a
    /// proxy refusal) is an error.
    pub async fn navigate(&self, url: &str) -> Result<Value, CdpError> {
        let r = self.call("Page.navigate", json!({ "url": url })).await?;
        if let Some(e) = r.get("errorText").and_then(Value::as_str) {
            return Err(CdpError::Protocol {
                method: "Page.navigate".into(),
                code: 0,
                message: e.to_string(),
            });
        }
        Ok(r)
    }

    /// Run `expression` in the page (awaiting a promise it returns) and
    /// return its value as JSON. A thrown exception is [`CdpError::Script`].
    pub async fn evaluate(&self, expression: &str) -> Result<Value, CdpError> {
        let r = self
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
            )
            .await?;
        if let Some(ex) = r.get("exceptionDetails") {
            let text = ex["exception"]["description"]
                .as_str()
                .or_else(|| ex["text"].as_str())
                .unwrap_or("exception");
            return Err(CdpError::Script(text.to_string()));
        }
        Ok(r["result"].get("value").cloned().unwrap_or(Value::Null))
    }

    /// Close the page.
    pub async fn close(&self) -> Result<(), CdpError> {
        self.conn
            .call("Target.closeTarget", json!({ "targetId": self.target }))
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(a: Vec<OsString>) -> Vec<String> {
        a.into_iter().map(|s| s.into_string().unwrap()).collect()
    }

    #[test]
    fn offline_args_reach_nothing() {
        let a = strings(headless_args(
            Path::new("/tmp/oxytalon-browser-1"),
            &HeadlessOptions::default(),
        ));
        assert_eq!(a[0], "--headless");
        assert!(a.contains(&"--remote-debugging-pipe".to_string()));
        assert!(a.contains(&"--user-data-dir=/tmp/oxytalon-browser-1".to_string()));
        assert!(a.contains(&"--host-resolver-rules=MAP * ~NOTFOUND".to_string()));
        assert!(a.contains(&"--proxy-bypass-list=<-loopback>".to_string()));
        // No DevTools port, ever.
        assert!(!a.iter().any(|s| s.starts_with("--remote-debugging-port")));
        assert!(
            !a.iter()
                .any(|s| s.starts_with("--ignore-certificate-errors-spki"))
        );
        assert_eq!(a.last().unwrap(), "about:blank");
    }

    #[test]
    fn proxied_args_trust_only_the_leaf_key() {
        let a = strings(headless_args(
            Path::new("p"),
            &HeadlessOptions {
                network: Network::Proxy {
                    addr: "127.0.0.1:41000".parse().unwrap(),
                    leaf_spki_sha256: [7; 32],
                },
                ..HeadlessOptions::default()
            },
        ));
        assert!(a.contains(&"--proxy-server=http://127.0.0.1:41000".to_string()));
        assert!(a.contains(&"--proxy-bypass-list=<-loopback>".to_string()));
        assert!(a.contains(
            &"--ignore-certificate-errors-spki-list=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
                .to_string()
        ));
        assert!(!a.iter().any(|s| s == "--ignore-certificate-errors"));
        assert!(!a.iter().any(|s| s.starts_with("--host-resolver-rules")));
        for (flag, _) in crate::args::QUIET_FLAGS {
            assert!(a.contains(&flag.to_string()), "{flag}");
        }
    }
}
