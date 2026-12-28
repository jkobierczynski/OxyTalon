//! History logging: what the proxy records in History. Proxy > Settings.
//!
//! Stored as the project setting `proxy.logging` (absent = the defaults,
//! which record everything as before). Person-only, audited
//! `proxy.logging.set` (pausing and resuming included), event
//! `ProxyLoggingChanged`. These settings apply to traffic through the proxy
//! only: the tools' own flows (replay, scanners, jobs) are always recorded,
//! because their results point at them.
//!
//! - `record_refused`: out-of-scope requests are refused either way (403);
//!   off, they are counted instead of stored.
//! - `hide_refused`: the History default of clients (a display filter,
//!   nothing is deleted).
//! - `static_assets`: `record` (default), `heads` (store the flow without
//!   its bodies) or `skip` (count it, store nothing), for paths with one of
//!   `static_extensions` or responses typed image, font, audio, video or CSS.
//! - `capture_limit`: bytes of each body kept (the rest is forwarded, not
//!   stored); applies to running listeners at their next message.
//! - `paused`: the proxy keeps forwarding, nothing is stored.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use oxytalon_model::{Error, NewFlow, Origin};
use serde::{Deserialize, Serialize};

use crate::{Engine, EventKind};

pub(crate) const SETTING: &str = "proxy.logging";
/// The default capture limit per body (as before this setting).
pub const DEFAULT_CAPTURE_LIMIT: u64 = 10 * 1024 * 1024;
/// The largest capture limit per body.
pub const MAX_CAPTURE_LIMIT: u64 = 64 * 1024 * 1024;
const MAX_EXTENSIONS: usize = 100;

/// What happens to the flows of static assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StaticAssets {
    /// Recorded like any other flow.
    #[default]
    Record,
    /// Recorded without their bodies.
    Heads,
    /// Counted, not recorded.
    Skip,
}

impl StaticAssets {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Heads => "heads",
            Self::Skip => "skip",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "" | "record" => Ok(Self::Record),
            "heads" => Ok(Self::Heads),
            "skip" => Ok(Self::Skip),
            o => Err(Error::invalid(format!(
                "static assets {o:?}: use record, heads or skip"
            ))),
        }
    }
}

/// The history logging settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryLogging {
    #[serde(default = "yes")]
    pub record_refused: bool,
    #[serde(default)]
    pub hide_refused: bool,
    #[serde(default)]
    pub static_assets: StaticAssets,
    /// Lower-case, without the dot.
    #[serde(default = "default_extensions")]
    pub static_extensions: Vec<String>,
    #[serde(default = "default_capture")]
    pub capture_limit: u64,
    #[serde(default)]
    pub paused: bool,
}

fn yes() -> bool {
    true
}

fn default_capture() -> u64 {
    DEFAULT_CAPTURE_LIMIT
}

/// Images, fonts, media and style sheets. Scripts and source maps are left
/// out on purpose: JS Miner reads them.
pub fn default_extensions() -> Vec<String> {
    [
        "gif", "jpg", "jpeg", "png", "bmp", "ico", "svg", "webp", "avif", "css", "woff", "woff2",
        "ttf", "otf", "eot", "mp3", "mp4", "webm",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

impl Default for HistoryLogging {
    fn default() -> Self {
        Self {
            record_refused: true,
            hide_refused: false,
            static_assets: StaticAssets::Record,
            static_extensions: default_extensions(),
            capture_limit: DEFAULT_CAPTURE_LIMIT,
            paused: false,
        }
    }
}

impl HistoryLogging {
    /// Check and normalise (extensions lower-case, without a dot, unique).
    pub fn checked(mut self) -> Result<Self, Error> {
        if self.capture_limit > MAX_CAPTURE_LIMIT {
            return Err(Error::invalid(format!(
                "capture limit {}: at most {MAX_CAPTURE_LIMIT} bytes",
                self.capture_limit
            )));
        }
        let mut exts: Vec<String> = Vec::new();
        for e in &self.static_extensions {
            let e = e.trim().trim_start_matches('.').to_ascii_lowercase();
            if e.is_empty() || e.len() > 16 || !e.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(Error::invalid(format!(
                    "static extension {e:?}: use 1 to 16 letters or digits"
                )));
            }
            if !exts.contains(&e) {
                exts.push(e);
            }
        }
        if exts.len() > MAX_EXTENSIONS {
            return Err(Error::invalid(format!(
                "at most {MAX_EXTENSIONS} static extensions"
            )));
        }
        self.static_extensions = exts;
        Ok(self)
    }

    /// Whether a flow is a static asset: its path's extension or its
    /// response's content type.
    pub fn is_static(&self, f: &NewFlow) -> bool {
        let path = f.target.split(['?', '#']).next().unwrap_or_default();
        let path = path.rsplit('/').next().unwrap_or_default();
        if let Some((_, ext)) = path.rsplit_once('.')
            && self
                .static_extensions
                .iter()
                .any(|e| e.eq_ignore_ascii_case(ext))
        {
            return true;
        }
        f.response
            .as_ref()
            .and_then(|r| content_type(&r.head))
            .is_some_and(|ct| {
                ["image/", "font/", "audio/", "video/", "text/css"]
                    .iter()
                    .any(|p| ct.starts_with(p))
            })
    }
}

/// The response's content type, lower-case, from an HTTP/1.x or a rendered
/// HTTP/2 head.
fn content_type(head: &[u8]) -> Option<String> {
    head.split(|&b| b == b'\n').skip(1).find_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|&b| b == b':')?;
        if !line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(b"content-type")
        {
            return None;
        }
        Some(String::from_utf8_lossy(line[colon + 1..].trim_ascii()).to_ascii_lowercase())
    })
}

/// A flow is refused when scope refused it (403, recorded with the reason).
pub fn is_refused(f: &NewFlow) -> bool {
    f.error
        .as_deref()
        .is_some_and(|e| e.contains("out of scope"))
}

/// Proxied flows not recorded since the daemon started, by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct NotRecorded {
    pub paused: u64,
    pub refused: u64,
    pub static_assets: u64,
}

/// The settings, with what was not recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggingView {
    pub settings: HistoryLogging,
    /// No setting is stored: these are the defaults.
    pub is_default: bool,
    pub not_recorded: NotRecorded,
}

/// The engine's live copy.
pub(crate) struct LoggingState {
    settings: Mutex<Arc<HistoryLogging>>,
    /// Read by the proxy for every message.
    pub(crate) capture_limit: Arc<AtomicUsize>,
    paused: AtomicU64,
    refused: AtomicU64,
    static_assets: AtomicU64,
}

impl Default for LoggingState {
    fn default() -> Self {
        Self {
            settings: Mutex::new(Arc::new(HistoryLogging::default())),
            capture_limit: Arc::new(AtomicUsize::new(DEFAULT_CAPTURE_LIMIT as usize)),
            paused: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            static_assets: AtomicU64::new(0),
        }
    }
}

impl LoggingState {
    fn get(&self) -> Arc<HistoryLogging> {
        self.settings
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn set(&self, s: HistoryLogging) {
        self.capture_limit
            .store(s.capture_limit as usize, Ordering::Relaxed);
        *self.settings.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(s);
    }
}

impl Engine {
    fn stored_logging(&self) -> Result<Option<HistoryLogging>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| Error::internal(format!("{SETTING}: {e}"))),
        }
    }

    /// Read the stored settings into the live copy (at open).
    pub(crate) fn load_logging(&self) -> Result<(), Error> {
        if let Some(s) = self.stored_logging()? {
            if s.paused {
                tracing::warn!("proxy history recording is paused");
            }
            self.logging.set(s);
        }
        Ok(())
    }

    /// The capture limit the proxy reads (see [`HistoryLogging::capture_limit`]).
    pub(crate) fn capture_limit_handle(&self) -> Arc<AtomicUsize> {
        self.logging.capture_limit.clone()
    }

    /// The history logging settings and what was not recorded. A read.
    pub fn proxy_logging(&self) -> Result<LoggingView, Error> {
        let l = &self.logging;
        Ok(LoggingView {
            settings: (*l.get()).clone(),
            is_default: self.stored_logging()?.is_none(),
            not_recorded: NotRecorded {
                paused: l.paused.load(Ordering::Relaxed),
                refused: l.refused.load(Ordering::Relaxed),
                static_assets: l.static_assets.load(Ordering::Relaxed),
            },
        })
    }

    /// Replace the history logging settings (person-only, audited
    /// `proxy.logging.set`; the entry says when recording is paused or
    /// resumed).
    pub fn set_proxy_logging(
        &self,
        actor: &Origin,
        settings: HistoryLogging,
    ) -> Result<LoggingView, Error> {
        crate::agent::human_only(actor, "change history logging")?;
        let settings = settings.checked()?;
        let before = self.logging.get();
        let change = match (before.paused, settings.paused) {
            (false, true) => Some("paused"),
            (true, false) => Some("resumed"),
            _ => None,
        };
        self.store().set_setting(
            actor,
            SETTING,
            &serde_json::to_value(&settings).map_err(|e| Error::internal(e.to_string()))?,
            "proxy.logging.set",
            &serde_json::json!({ "settings": settings, "recording": change }),
        )?;
        if let Some(c) = change {
            tracing::info!("proxy history recording {c}");
        }
        self.logging.set(settings);
        self.publish(actor, EventKind::ProxyLoggingChanged);
        self.proxy_logging()
    }

    /// Apply the settings to a flow the proxy captured: `false` when it is
    /// not to be stored (counted instead); its bodies are dropped for a
    /// static asset under `heads`.
    pub(crate) fn keep_proxy_flow(&self, f: &mut NewFlow, person: Option<&str>) -> bool {
        let s = self.logging.get();
        let l = &self.logging;
        let skip = if s.paused {
            Some(&l.paused)
        } else if !s.record_refused && is_refused(f) {
            Some(&l.refused)
        } else if s.static_assets != StaticAssets::Record && s.is_static(f) {
            if s.static_assets == StaticAssets::Skip {
                Some(&l.static_assets)
            } else {
                drop_bodies(f);
                None
            }
        } else {
            None
        };
        match skip {
            Some(counter) => {
                counter.fetch_add(1, Ordering::Relaxed);
                // Held messages forwarded meanwhile still finish.
                self.after_hooks(None, f, person);
                false
            }
            None => true,
        }
    }
}

fn drop_bodies(f: &mut NewFlow) {
    let mut dropped = false;
    for m in [
        Some(&mut f.request),
        f.response.as_mut(),
        f.original_request.as_mut(),
        f.original_response.as_mut(),
    ]
    .into_iter()
    .flatten()
    {
        if !m.body.is_empty() {
            m.body = Vec::new();
            m.body_truncated = true;
            dropped = true;
        }
    }
    if dropped {
        f.hooks.push(oxytalon_model::HookEvent {
            stage: "history".into(),
            action: "body_not_stored".into(),
            direction: "response".into(),
            actor: None,
            detail: Some("static asset: bodies not stored (history logging)".into()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{CapturedMessage, HttpVersion, Scheme};

    fn flow(target: &str, ct: Option<&str>) -> NewFlow {
        NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Http,
            host: "a.test".into(),
            port: 80,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: target.into(),
            request: CapturedMessage {
                head: format!("GET {target} HTTP/1.1\r\n\r\n").into_bytes(),
                body: Vec::new(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: ct.map(|ct| CapturedMessage {
                head: format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n\r\n").into_bytes(),
                body: b"data".to_vec(),
                body_truncated: false,
                trailers: Vec::new(),
            }),
            status: ct.map(|_| 200),
            started_ms: 0,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        }
    }

    #[test]
    fn static_assets_by_extension_or_content_type() {
        let s = HistoryLogging::default();
        assert!(s.is_static(&flow("/img/logo.PNG?v=2", None)));
        assert!(s.is_static(&flow("http://a.test/x.woff2", None)));
        assert!(s.is_static(&flow("/thumb", Some("image/jpeg"))));
        assert!(s.is_static(&flow("/s", Some("text/css; charset=utf-8"))));
        assert!(!s.is_static(&flow("/app.js", Some("application/javascript"))));
        assert!(!s.is_static(&flow("/api.png/items", Some("application/json"))));
        assert!(!s.is_static(&flow("/", Some("text/html"))));
    }

    #[test]
    fn settings_are_checked_and_normalised() {
        let s = HistoryLogging {
            static_extensions: vec![".PNG".into(), "png".into(), "svg".into()],
            ..Default::default()
        }
        .checked()
        .unwrap();
        assert_eq!(s.static_extensions, ["png", "svg"]);
        for bad in [
            HistoryLogging {
                capture_limit: MAX_CAPTURE_LIMIT + 1,
                ..Default::default()
            },
            HistoryLogging {
                static_extensions: vec!["p/ng".into()],
                ..Default::default()
            },
        ] {
            assert!(bad.checked().is_err());
        }
        let old: HistoryLogging = serde_json::from_str("{}").unwrap();
        assert_eq!(old, HistoryLogging::default());
    }

    #[test]
    fn heads_mode_drops_bodies_and_says_so() {
        let mut f = flow("/a.png", Some("image/png"));
        drop_bodies(&mut f);
        let r = f.response.unwrap();
        assert!(r.body.is_empty() && r.body_truncated);
        assert_eq!(f.hooks[0].action, "body_not_stored");
    }
}
