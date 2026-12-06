//! URLs the crawler works with: parse an absolute http(s) URL, resolve a
//! link against the page it was found on, and canonicalise so the same
//! resource is visited once.

use std::fmt;

use oxytalon_model::Scheme;

/// An absolute http(s) URL, split into parts, canonicalised.
///
/// Canonical form: scheme and host lower-cased, the default port dropped,
/// an empty path written as `/`, dot segments in the path resolved, and the
/// fragment removed. The query is kept as written (order matters to many
/// apps); only the fragment is dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// Always starts with `/`.
    pub path: String,
    /// Without the leading `?`; empty when there is none.
    pub query: String,
}

impl Url {
    /// Parse an absolute `http(s)://host[:port][/path][?query][#frag]`.
    pub fn parse(s: &str) -> Option<Url> {
        let s = s.trim();
        let (scheme, rest) = match s.split_once("://") {
            Some((sch, rest)) if sch.eq_ignore_ascii_case("http") => (Scheme::Http, rest),
            Some((sch, rest)) if sch.eq_ignore_ascii_case("https") => (Scheme::Https, rest),
            _ => return None,
        };
        // Authority ends at the first '/', '?' or '#'.
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, mut tail) = rest.split_at(end);
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let (host, port) = split_authority(authority, scheme)?;
        if host.is_empty() {
            return None;
        }
        // Drop the fragment.
        if let Some(h) = tail.find('#') {
            tail = &tail[..h];
        }
        let (path, query) = match tail.split_once('?') {
            Some((p, q)) => (p, q),
            None => (tail, ""),
        };
        Some(Url {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            path: normalize_path(path),
            query: query.to_string(),
        })
    }

    /// Resolve a link found on `self` (an href, action or src): absolute
    /// URLs, protocol-relative (`//host/x`), absolute paths (`/x`) and
    /// relative paths (`x`, `../x`) all against this page. Non-http schemes
    /// (`mailto:`, `javascript:`, `tel:`, `data:`) and empty or
    /// fragment-only links give `None`.
    pub fn resolve(&self, link: &str) -> Option<Url> {
        let link = link.trim();
        // A fragment or query-less empty link points at the page itself.
        let link = link.split('#').next().unwrap_or("");
        if link.is_empty() {
            return None;
        }
        if link.contains("://") {
            return Url::parse(link);
        }
        if let Some(rest) = link.strip_prefix("//") {
            // Protocol-relative: keep this page's scheme.
            return Url::parse(&format!("{}://{rest}", self.scheme.as_str()));
        }
        // A bare scheme we do not crawl (mailto:, javascript:, tel:, data:).
        if let Some(colon) = link.find(':') {
            let before = &link[..colon];
            if !before.is_empty()
                && before
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
                && !link[..colon].contains('/')
            {
                return None;
            }
        }
        let (path, query) = match link.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (link, None),
        };
        let new_path = if path.starts_with('/') {
            normalize_path(path)
        } else if path.is_empty() {
            self.path.clone()
        } else {
            // Relative to this page's directory.
            let dir = match self.path.rfind('/') {
                Some(i) => &self.path[..=i],
                None => "/",
            };
            normalize_path(&format!("{dir}{path}"))
        };
        Some(Url {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
            path: new_path,
            query: query.unwrap_or("").to_string(),
        })
    }

    /// `host[:port]`, with brackets around an IPv6 address and the default
    /// port dropped.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match (self.scheme, self.port) {
            (Scheme::Http, 80) | (Scheme::Https, 443) => host,
            _ => format!("{host}:{}", self.port),
        }
    }

    /// The request target: `path` or `path?query`.
    pub fn target(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            self.scheme.as_str(),
            self.authority(),
            self.target()
        )
    }
}

/// Split `host[:port]`, or `[v6]:port`, returning the default port when none.
fn split_authority(authority: &str, scheme: Scheme) -> Option<(String, u16)> {
    let default = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default,
            None => return None,
        };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((authority.to_string(), default)),
    }
}

/// Resolve `.` and `..` segments and collapse `//`. Always returns a path
/// starting with `/`.
fn normalize_path(path: &str) -> String {
    let path = if path.is_empty() { "/" } else { path };
    let trailing = path.ends_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut s = format!("/{}", out.join("/"));
    if trailing && !s.ends_with('/') {
        s.push('/');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_canonicalises() {
        let u = Url::parse("HTTP://Example.COM:80/a/./b/../c?x=1#frag").unwrap();
        assert_eq!(u.to_string(), "http://example.com/a/c?x=1");
        assert_eq!(u.target(), "/a/c?x=1");
        assert_eq!(
            Url::parse("https://h:443/").unwrap().to_string(),
            "https://h/"
        );
        assert_eq!(
            Url::parse("https://[::1]:8443/x").unwrap().authority(),
            "[::1]:8443"
        );
        assert!(Url::parse("ftp://h/").is_none());
        assert!(Url::parse("/just/a/path").is_none());
    }

    #[test]
    fn resolves_links() {
        let page = Url::parse("https://h/dir/page.html?a=1").unwrap();
        let r = |l: &str| page.resolve(l).map(|u| u.to_string());
        assert_eq!(r("item?id=2").as_deref(), Some("https://h/dir/item?id=2"));
        assert_eq!(r("/abs").as_deref(), Some("https://h/abs"));
        assert_eq!(r("../up").as_deref(), Some("https://h/up"));
        assert_eq!(r("//other/x").as_deref(), Some("https://other/x"));
        assert_eq!(r("https://z/y").as_deref(), Some("https://z/y"));
        assert_eq!(r(""), None);
        assert_eq!(r("#section"), None);
        assert_eq!(r("mailto:a@b.com"), None);
        assert_eq!(r("javascript:void(0)"), None);
        assert_eq!(r("tel:+1"), None);
    }
}
