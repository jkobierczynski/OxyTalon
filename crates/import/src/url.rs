//! The small part of URL parsing an import needs: absolute http(s) URLs.

use oxytalon_model::{Error, Scheme};

/// Where imported requests go: an origin and an optional base path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUrl {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// The path without a trailing `/`; empty for none.
    pub path: String,
}

impl BaseUrl {
    /// Parse `http(s)://host[:port][/path]`. A query or fragment is refused.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let u = Url::parse(s)?;
        if u.target.contains('?') {
            return Err(Error::invalid(format!("a base URL has no query: {s:?}")));
        }
        Ok(BaseUrl {
            scheme: u.scheme,
            host: u.host,
            port: u.port,
            path: u.target.trim_end_matches('/').to_string(),
        })
    }

    /// The `Host` header value for this origin.
    pub fn host_header(&self) -> String {
        host_header(self.scheme, &self.host, self.port)
    }
}

/// An absolute http(s) URL, split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`; the fragment is dropped.
    pub target: String,
}

impl Url {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let bad = |why: &str| Error::invalid(format!("{why}: {s:?}"));
        let s = s.trim();
        let (scheme, rest) = match s.split_once("://") {
            Some((sch, rest)) if sch.eq_ignore_ascii_case("http") => (Scheme::Http, rest),
            Some((sch, rest)) if sch.eq_ignore_ascii_case("https") => (Scheme::Https, rest),
            _ => return Err(bad("not an http or https URL")),
        };
        let rest = rest.split('#').next().unwrap_or("");
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(split);
        let authority = authority.rsplit('@').next().unwrap_or("");
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']').ok_or_else(|| bad("bad IPv6 address"))?;
            (h.to_string(), after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), Some(p)),
                None => (authority.to_string(), None),
            }
        };
        if host.is_empty() {
            return Err(bad("no host in URL"));
        }
        let port = match port.filter(|p| !p.is_empty()) {
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| bad("bad port in URL"))?,
            None => default_port(scheme),
        };
        let target = crate::clean_target(&if tail.starts_with('/') {
            tail.to_string()
        } else {
            format!("/{tail}")
        });
        Ok(Url {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            target,
        })
    }
}

pub(crate) fn default_port(scheme: Scheme) -> u16 {
    match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    }
}

/// `host`, `host:port`, or `[v6]:port`, with the port left out when it is
/// the scheme's default.
pub(crate) fn host_header(scheme: Scheme, host: &str, port: u16) -> String {
    let h = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port(scheme) {
        h
    } else {
        format!("{h}:{port}")
    }
}
