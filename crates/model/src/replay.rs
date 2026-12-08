//! How a replay session sends: the per-session settings, with project-wide
//! defaults. The built-in defaults are Burp Repeater's: Content-Length is
//! updated, HTTP/1 line endings are normalized, HTTP/2 connections are reused
//! and the HTTP/2 Connection header is stripped. Turn those off for a
//! byte-exact send.

use serde::{Deserialize, Serialize};

/// Which redirects a send follows. Every hop is a send of its own: scope
/// checked, recorded as a flow and audited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FollowRedirects {
    #[default]
    Never,
    /// Only to the same host name (any scheme or port).
    OnSite,
    /// To any host the scope allows.
    InScope,
}

impl FollowRedirects {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::OnSite => "on_site",
            Self::InScope => "in_scope",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "" | "never" | "off" => Some(Self::Never),
            "on_site" | "onsite" => Some(Self::OnSite),
            "in_scope" | "inscope" => Some(Self::InScope),
            _ => None,
        }
    }
}

/// The most redirects one send follows.
pub const MAX_REDIRECTS: usize = 10;

/// The longest streaming response timeout.
pub const MAX_STREAM_TIMEOUT_MS: u32 = 600_000;

/// Request options of a replay session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReplaySettings {
    /// Rewrite the value of each `Content-Length` header to the body length.
    pub update_content_length: bool,
    /// Show and return responses with chunked framing and content codings
    /// undone. The flow keeps the bytes as received.
    pub unpack_compressed: bool,
    pub follow_redirects: FollowRedirects,
    /// While following redirects, send the cookies each response sets.
    pub redirect_cookies: bool,
    /// Keep the session's HTTP version on a redirect to another host;
    /// otherwise such a hop is sent over HTTP/1.1.
    pub enforce_protocol: bool,
    /// HTTP/1: end every line of the request head with CRLF.
    pub normalize_line_endings: bool,
    /// Keep HTTP/1 connections open and send the next request on them.
    pub http1_reuse: bool,
    /// Keep HTTP/2 connections open and send the next request on them.
    pub http2_reuse: bool,
    /// HTTP/2: drop `Connection` and the headers it names, `Keep-Alive`,
    /// `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, and `TE` other
    /// than `trailers`. HTTP/2 forbids them; the client refuses to send them.
    pub strip_http2_connection: bool,
    /// Send HTTP/2 even when TLS did not negotiate `h2`.
    pub http2_alpn_override: bool,
    /// Stop reading a response body this long after its head arrived and
    /// keep what came (0: read until the body ends or the send times out).
    pub stream_timeout_ms: u32,
}

impl Default for ReplaySettings {
    fn default() -> Self {
        Self {
            update_content_length: true,
            unpack_compressed: true,
            follow_redirects: FollowRedirects::Never,
            redirect_cookies: false,
            enforce_protocol: false,
            normalize_line_endings: true,
            http1_reuse: false,
            http2_reuse: true,
            strip_http2_connection: true,
            http2_alpn_override: false,
            stream_timeout_ms: 0,
        }
    }
}

impl ReplaySettings {
    pub fn validate(&self) -> Result<(), crate::Error> {
        if self.stream_timeout_ms > MAX_STREAM_TIMEOUT_MS {
            return Err(crate::Error::invalid(format!(
                "the streaming response timeout is at most {MAX_STREAM_TIMEOUT_MS} ms"
            )));
        }
        Ok(())
    }

    /// Set one option from text: `follow_redirects=on_site`,
    /// `http2_reuse=true`, `stream_timeout_ms=5000`.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), crate::Error> {
        let bad = |why: &str| crate::Error::invalid(format!("{key}={value}: {why}"));
        let flag = || match value.trim().to_ascii_lowercase().as_str() {
            "true" | "on" | "yes" | "1" => Ok(true),
            "false" | "off" | "no" | "0" => Ok(false),
            _ => Err(bad("use true or false")),
        };
        match key.trim().replace('-', "_").as_str() {
            "update_content_length" => self.update_content_length = flag()?,
            "unpack_compressed" => self.unpack_compressed = flag()?,
            "follow_redirects" => {
                self.follow_redirects = FollowRedirects::parse(value)
                    .ok_or_else(|| bad("use never, on_site or in_scope"))?;
            }
            "redirect_cookies" => self.redirect_cookies = flag()?,
            "enforce_protocol" => self.enforce_protocol = flag()?,
            "normalize_line_endings" => self.normalize_line_endings = flag()?,
            "http1_reuse" => self.http1_reuse = flag()?,
            "http2_reuse" => self.http2_reuse = flag()?,
            "strip_http2_connection" => self.strip_http2_connection = flag()?,
            "http2_alpn_override" => self.http2_alpn_override = flag()?,
            "stream_timeout_ms" => {
                self.stream_timeout_ms = value
                    .trim()
                    .parse()
                    .map_err(|_| bad("use a number of milliseconds"))?;
            }
            _ => {
                return Err(crate::Error::invalid(format!(
                    "unknown replay setting {key:?}; known: {}",
                    Self::KEYS.join(", ")
                )));
            }
        }
        self.validate()
    }

    pub const KEYS: [&'static str; 11] = [
        "update_content_length",
        "unpack_compressed",
        "follow_redirects",
        "redirect_cookies",
        "enforce_protocol",
        "normalize_line_endings",
        "http1_reuse",
        "http2_reuse",
        "strip_http2_connection",
        "http2_alpn_override",
        "stream_timeout_ms",
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_burps_and_set_parses() {
        let d = ReplaySettings::default();
        assert!(d.update_content_length && d.normalize_line_endings && d.http2_reuse);
        assert!(!d.http1_reuse && !d.redirect_cookies && !d.http2_alpn_override);
        assert_eq!(d.follow_redirects, FollowRedirects::Never);
        let mut s = d.clone();
        s.set("follow-redirects", "on-site").unwrap();
        s.set("http2_reuse", "on").unwrap();
        s.set("stream_timeout_ms", "5000").unwrap();
        assert_eq!(s.follow_redirects, FollowRedirects::OnSite);
        assert!(s.http2_reuse);
        assert_eq!(s.stream_timeout_ms, 5000);
        assert!(s.set("nope", "1").is_err());
        assert!(s.set("http1_reuse", "maybe").is_err());
        assert!(s.set("stream_timeout_ms", "600001").is_err());
        // Missing fields take the defaults; unknown ones are refused.
        let p: ReplaySettings = serde_json::from_str(r#"{"http1_reuse":true}"#).unwrap();
        assert!(p.http1_reuse && p.unpack_compressed && p.update_content_length);
        assert!(serde_json::from_str::<ReplaySettings>(r#"{"x":1}"#).is_err());
    }
}
