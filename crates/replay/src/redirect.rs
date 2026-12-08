//! Following redirects: the request for the next hop, built from the request
//! that was sent and the response it got. Each hop is sent with
//! [`crate::send`] like any other request, so it is scope-checked, recorded
//! as a flow and audited by the caller.
//!
//! What changes from hop to hop:
//! - 303 (except to `HEAD`), and 301 or 302 to `POST`, become a `GET`
//!   without a body; 307 and 308 keep the method and body.
//! - `Host` (or `:authority`) and the path follow `Location`.
//! - To another host, `Authorization` and `Cookie` are dropped, and the
//!   HTTP version falls back to HTTP/1.1 unless the protocol is enforced.
//! - With `redirect_cookies`, the cookies the responses set are sent on
//!   the hops they apply to (domain, path and `Secure` respected).

use std::time::{SystemTime, UNIX_EPOCH};

use oxytalon_http::head::{Limits, Parsed, RequestHead};
use oxytalon_model::{FollowRedirects, HttpVersion, ReplaySettings, Scheme};

use crate::http2::{split_head, split_line};
use crate::{Target, parse_authority, scope_path};

/// The next request to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub target: Target,
    pub request: Vec<u8>,
    /// Where the hop goes, for messages: `https://host/path`.
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Not a redirect: the chain ends here.
    Done,
    Follow(Hop),
    /// A redirect that is not followed, and why.
    Stop(String),
}

/// Cookies set during one redirect chain.
#[derive(Debug, Clone, Default)]
pub struct Jar {
    cookies: Vec<Cookie>,
}

#[derive(Debug, Clone)]
struct Cookie {
    name: String,
    /// `None`: the server deleted it; it is taken out of the header.
    value: Option<String>,
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
}

/// A request taken apart, whichever HTTP version it was written for.
struct Req {
    method: String,
    path: String,
    /// Regular headers, in order; `Host` and pseudo-headers left out.
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
}

/// What follows the response `status`/`response_head` to `request`, sent to
/// `target`.
pub fn next_hop(
    target: &Target,
    request: &[u8],
    status: u16,
    response_head: &[u8],
    settings: &ReplaySettings,
    jar: &mut Jar,
) -> Next {
    if settings.follow_redirects == FollowRedirects::Never
        || !matches!(status, 301 | 302 | 303 | 307 | 308)
    {
        return Next::Done;
    }
    let req = match parse_request(target, request) {
        Ok(r) => r,
        Err(why) => return Next::Stop(why),
    };
    let headers = response_headers(response_head, target.http_version == HttpVersion::Http2);
    if settings.redirect_cookies {
        for (_, v) in headers.iter().filter(|(n, _)| n == "set-cookie") {
            jar.store(v, &target.host, &req.path);
        }
    }
    let Some(location) = headers
        .iter()
        .find(|(n, _)| n == "location")
        .map(|(_, v)| v.as_str())
    else {
        return Next::Stop(format!("the {status} response has no Location header"));
    };
    let Some((scheme, host, port, path)) = resolve(target, &req.path, location) else {
        return Next::Stop(format!("cannot follow Location {location:?}"));
    };
    let same_host = host.eq_ignore_ascii_case(&target.host);
    let http_version = if same_host || settings.enforce_protocol {
        target.http_version
    } else {
        HttpVersion::Http11
    };
    let next = Target {
        scheme,
        host,
        port,
        sni: if same_host { target.sni.clone() } else { None },
        http_version,
    };
    let url = format!("{}{path}", next.url());
    if settings.follow_redirects == FollowRedirects::OnSite && !same_host {
        return Next::Stop(format!(
            "not following the redirect to {url}: it is off-site"
        ));
    }
    let to_get = (status == 303 && !req.method.eq_ignore_ascii_case("HEAD"))
        || (matches!(status, 301 | 302) && req.method.eq_ignore_ascii_case("POST"));
    let method = if to_get {
        "GET".to_string()
    } else {
        req.method
    };
    let body = if to_get { Vec::new() } else { req.body };
    let mut headers = req.headers;
    let is = |n: &[u8], names: &[&str]| names.iter().any(|x| n.eq_ignore_ascii_case(x.as_bytes()));
    if to_get {
        let body_headers = [
            "content-length",
            "content-type",
            "transfer-encoding",
            "content-encoding",
        ];
        headers.retain(|(n, _)| !is(n, &body_headers));
    }
    if !same_host {
        headers.retain(|(n, _)| !is(n, &["authorization", "cookie"]));
    }
    if settings.redirect_cookies {
        jar.apply(&mut headers, &next, &path);
    }
    let request = match next.http_version {
        HttpVersion::Http2 => render_h2(&method, &next, &path, &headers, &body),
        v => render_h1(&method, &next, v, &path, &headers, &body),
    };
    Next::Follow(Hop {
        target: next,
        request,
        url,
    })
}

fn parse_request(target: &Target, raw: &[u8]) -> Result<Req, String> {
    let unparsable =
        || "the request head does not parse, so its redirect is not followed".to_string();
    if target.http_version == HttpVersion::Http2 {
        let (lines, body) = split_head(raw).ok_or_else(unparsable)?;
        let (mut method, mut path) = (String::from("GET"), String::from("/"));
        let mut headers = Vec::new();
        for line in lines {
            let (n, v) = split_line(line).ok_or_else(unparsable)?;
            match n {
                b":method" => method = String::from_utf8_lossy(v).into_owned(),
                b":path" => path = String::from_utf8_lossy(v).into_owned(),
                n if n.starts_with(b":") || n.eq_ignore_ascii_case(b"host") => {}
                n => headers.push((n.to_vec(), v.to_vec())),
            }
        }
        return Ok(Req {
            method,
            path,
            headers,
            body: body.to_vec(),
        });
    }
    let limits = Limits {
        max_head: raw.len().max(1),
    };
    let Ok(Parsed::Complete(head, n)) = RequestHead::parse(raw, limits) else {
        return Err(unparsable());
    };
    Ok(Req {
        method: String::from_utf8_lossy(head.method()).into_owned(),
        path: scope_path(&String::from_utf8_lossy(head.target())),
        headers: head
            .header_pairs()
            .filter(|(n, _)| !n.eq_ignore_ascii_case(b"host"))
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect(),
        body: raw[n..].to_vec(),
    })
}

/// Header names (lower case) and values of a captured response head.
fn response_headers(head: &[u8], h2: bool) -> Vec<(String, String)> {
    head.split(|b| *b == b'\n')
        .skip(usize::from(!h2))
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .take_while(|l| !l.is_empty())
        .filter_map(split_line)
        .filter(|(n, _)| !n.starts_with(b":"))
        .map(|(n, v)| {
            (
                String::from_utf8_lossy(n).to_ascii_lowercase(),
                String::from_utf8_lossy(v).into_owned(),
            )
        })
        .collect()
}

/// Resolve `location` against the request: scheme, host, port and the
/// path with its query. `None` for other schemes and unusable authorities.
fn resolve(target: &Target, base: &str, location: &str) -> Option<(Scheme, String, u16, String)> {
    let location = location.trim();
    let location = location.split('#').next().unwrap_or_default();
    let lower = location.to_ascii_lowercase();
    let absolute = if let Some(rest) = lower.strip_prefix("http://") {
        Some((Scheme::Http, &location[location.len() - rest.len()..]))
    } else if let Some(rest) = lower.strip_prefix("https://") {
        Some((Scheme::Https, &location[location.len() - rest.len()..]))
    } else {
        location
            .strip_prefix("//")
            .map(|rest| (target.scheme, rest))
    };
    if let Some((scheme, rest)) = absolute {
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let default_port = match scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        };
        let (host, port) = parse_authority(&rest[..end], default_port)?;
        let path = match &rest[end..] {
            "" => "/".to_string(),
            p if p.starts_with('?') => format!("/{p}"),
            p => p.to_string(),
        };
        return Some((scheme, host, port, remove_dots(&path)));
    }
    // Another scheme (`ftp:`, `javascript:`): a colon before any slash.
    if location
        .find(':')
        .is_some_and(|c| !location[..c].contains(['/', '?']))
    {
        return None;
    }
    let base_path = base.split('?').next().unwrap_or("/");
    let path = if location.starts_with('/') {
        location.to_string()
    } else if location.starts_with('?') {
        format!("{base_path}{location}")
    } else if location.is_empty() {
        base.to_string()
    } else {
        let dir = base_path.rfind('/').map_or("/", |i| &base_path[..=i]);
        format!("{dir}{location}")
    };
    Some((
        target.scheme,
        target.host.clone(),
        target.port,
        remove_dots(&path),
    ))
}

/// Remove `.` and `..` segments from the path part (RFC 3986 §5.2.4).
fn remove_dots(path: &str) -> String {
    let (p, query) = match path.find('?') {
        Some(i) => (&path[..i], &path[i..]),
        None => (path, ""),
    };
    if !p.contains("/.") {
        return path.to_string();
    }
    let segs: Vec<&str> = p.split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    for (i, s) in segs.iter().enumerate().skip(1) {
        let last = i == segs.len() - 1;
        match *s {
            "." => {}
            ".." => {
                out.pop();
            }
            s => {
                out.push(s);
                continue;
            }
        }
        if last {
            out.push("");
        }
    }
    format!("/{}{query}", out.join("/"))
}

fn render_h1(
    method: &str,
    target: &Target,
    version: HttpVersion,
    path: &str,
    headers: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
) -> Vec<u8> {
    let v = if version == HttpVersion::Http10 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };
    let mut out = format!("{method} {path} {v}\r\nHost: {}\r\n", target.authority()).into_bytes();
    for (n, val) in headers {
        out.extend_from_slice(n);
        out.extend_from_slice(b": ");
        out.extend_from_slice(val);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn render_h2(
    method: &str,
    target: &Target,
    path: &str,
    headers: &[(Vec<u8>, Vec<u8>)],
    body: &[u8],
) -> Vec<u8> {
    let mut out = format!(
        ":method: {method}\r\n:scheme: {}\r\n:authority: {}\r\n:path: {path}\r\n",
        target.scheme.as_str(),
        target.authority()
    )
    .into_bytes();
    for (n, val) in headers {
        out.extend_from_slice(&n.to_ascii_lowercase());
        out.extend_from_slice(b": ");
        out.extend_from_slice(val);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

impl Jar {
    /// Keep (or, when expired, forget) the cookie a `Set-Cookie` value sets,
    /// as received from `host` for a request to `request_path`.
    pub fn store(&mut self, set_cookie: &str, host: &str, request_path: &str) {
        let mut parts = set_cookie.split(';');
        let Some((name, value)) = parts.next().and_then(|nv| nv.split_once('=')) else {
            return;
        };
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        let host = host.to_ascii_lowercase();
        let (mut domain, mut path, mut secure) = (None, None, false);
        let (mut max_age, mut expired) = (None, false);
        for attr in parts {
            let (k, v) = attr
                .split_once('=')
                .map_or((attr.trim(), ""), |(k, v)| (k.trim(), v.trim()));
            match k.to_ascii_lowercase().as_str() {
                "domain" => {
                    domain = Some(v.trim_start_matches('.').to_ascii_lowercase())
                        .filter(|d| !d.is_empty());
                }
                "path" if v.starts_with('/') => path = Some(v.to_string()),
                "secure" => secure = true,
                "max-age" => max_age = v.parse::<i64>().ok(),
                "expires" => expired = expires_in_past(v),
                _ => {}
            }
        }
        if domain.as_ref().is_some_and(|d| !domain_match(&host, d)) {
            return;
        }
        let (domain, host_only) = match domain {
            Some(d) => (d, false),
            None => (host, true),
        };
        let path = path.unwrap_or_else(|| default_path(request_path));
        self.cookies
            .retain(|c| !(c.name == name && c.domain == domain && c.path == path));
        // Max-Age wins over Expires (RFC 6265 §5.3).
        let deleted = max_age.map_or(expired, |a| a <= 0);
        self.cookies.push(Cookie {
            name: name.to_string(),
            value: (!deleted).then(|| value.trim().to_string()),
            domain,
            host_only,
            path,
            secure,
        });
    }

    /// Put the cookies that apply to `path` on `target` into the request's
    /// `Cookie` header, replacing values of the same name.
    fn apply(&self, headers: &mut Vec<(Vec<u8>, Vec<u8>)>, target: &Target, path: &str) {
        let host = target.host.to_ascii_lowercase();
        let path_only = path.split('?').next().unwrap_or("/");
        let https = target.scheme == Scheme::Https;
        let ours: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| {
                (if c.host_only {
                    host == c.domain
                } else {
                    domain_match(&host, &c.domain)
                }) && path_match(path_only, &c.path)
                    && (https || !c.secure)
            })
            .collect();
        if ours.is_empty() {
            return;
        }
        let at = headers
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(b"cookie"));
        let name = at.map_or(b"Cookie".to_vec(), |i| headers[i].0.clone());
        let mut pairs: Vec<(String, String)> = headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"cookie"))
            .flat_map(|(_, v)| {
                String::from_utf8_lossy(v)
                    .split(';')
                    .filter_map(|p| {
                        let (n, v) = p.split_once('=')?;
                        Some((n.trim().to_string(), v.trim().to_string()))
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        for c in ours {
            match (&c.value, pairs.iter().position(|(n, _)| *n == c.name)) {
                (Some(v), Some(i)) => pairs[i].1 = v.clone(),
                (Some(v), None) => pairs.push((c.name.clone(), v.clone())),
                (None, Some(i)) => {
                    pairs.remove(i);
                }
                (None, None) => {}
            }
        }
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case(b"cookie"));
        if pairs.is_empty() {
            return;
        }
        let value = pairs
            .iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        headers.insert(
            at.unwrap_or(headers.len()).min(headers.len()),
            (name, value.into_bytes()),
        );
    }
}

fn domain_match(host: &str, domain: &str) -> bool {
    host == domain || host.strip_suffix(domain).is_some_and(|h| h.ends_with('.'))
}

fn path_match(path: &str, cookie_path: &str) -> bool {
    path == cookie_path
        || (path.starts_with(cookie_path)
            && (cookie_path.ends_with('/') || path[cookie_path.len()..].starts_with('/')))
}

/// The directory of a request path (RFC 6265 §5.1.4).
fn default_path(request_path: &str) -> String {
    let p = request_path.split('?').next().unwrap_or("/");
    match p.rfind('/') {
        Some(i) if p.starts_with('/') && i > 0 => p[..i].to_string(),
        _ => "/".to_string(),
    }
}

/// An `Expires` date in an earlier year than this one: how servers delete
/// cookies (`Thu, 01 Jan 1970 00:00:00 GMT`). Later dates keep the cookie
/// for the chain, which is all a jar this short-lived needs.
fn expires_in_past(v: &str) -> bool {
    let year = v
        .split(|c: char| !c.is_ascii_digit())
        .find(|t| t.len() == 4)
        .and_then(|t| t.parse::<u64>().ok());
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let this_year = 1970 + secs / 31_556_952;
    year.is_some_and(|y| y < this_year)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(version: HttpVersion) -> Target {
        Target {
            scheme: Scheme::Https,
            host: "a.test".into(),
            port: 443,
            sni: Some("sni.a.test".into()),
            http_version: version,
        }
    }

    fn settings(follow: FollowRedirects) -> ReplaySettings {
        ReplaySettings {
            follow_redirects: follow,
            ..Default::default()
        }
    }

    fn follow(n: Next) -> Hop {
        match n {
            Next::Follow(h) => h,
            other => panic!("expected a hop, got {other:?}"),
        }
    }

    const POST: &[u8] = b"POST /app/login?x=1 HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic eA==\r\nCookie: s=old; t=1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi";

    #[test]
    fn resolves_locations() {
        let t = target(HttpVersion::Http11);
        let r = |loc: &str| {
            resolve(&t, "/a/b/c?q=1", loc).map(|(s, h, p, path)| (s.as_str(), h, p, path))
        };
        assert_eq!(r("/x"), Some(("https", "a.test".into(), 443, "/x".into())));
        assert_eq!(
            r("d"),
            Some(("https", "a.test".into(), 443, "/a/b/d".into()))
        );
        assert_eq!(
            r("../d?z#frag"),
            Some(("https", "a.test".into(), 443, "/a/d?z".into()))
        );
        assert_eq!(
            r("?z=2"),
            Some(("https", "a.test".into(), 443, "/a/b/c?z=2".into()))
        );
        assert_eq!(
            r("//b.test:8443"),
            Some(("https", "b.test".into(), 8443, "/".into()))
        );
        assert_eq!(
            r("HTTP://B.test?x"),
            Some(("http", "B.test".into(), 80, "/?x".into()))
        );
        assert_eq!(
            r("http://[::1]:81/p/./q/"),
            Some(("http", "::1".into(), 81, "/p/q/".into()))
        );
        assert_eq!(r("javascript:alert(1)"), None);
        assert_eq!(r("ftp://x/"), None);
        assert_eq!(r("https://:5/"), None);
        assert_eq!(remove_dots("/a/b/.."), "/a/");
        assert_eq!(remove_dots("/../.."), "/");
    }

    #[test]
    fn a_303_becomes_a_get_and_cross_host_drops_credentials() {
        let mut jar = Jar::default();
        let s = settings(FollowRedirects::InScope);
        let t = target(HttpVersion::Http11);
        let resp = b"HTTP/1.1 303 See Other\r\nLocation: /home\r\n\r\n";
        let hop = follow(next_hop(&t, POST, 303, resp, &s, &mut jar));
        assert_eq!(
            hop.request,
            b"GET /home HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic eA==\r\nCookie: s=old; t=1\r\n\r\n"
        );
        assert_eq!(hop.target.sni.as_deref(), Some("sni.a.test"));
        assert_eq!(hop.url, "https://a.test/home");

        // 307 keeps the method and body; another host loses credentials.
        let resp = b"HTTP/1.1 307 Temporary\r\nlocation: http://b.test:8080/x\r\n\r\n";
        let hop = follow(next_hop(&t, POST, 307, resp, &s, &mut jar));
        assert_eq!(
            hop.request,
            b"POST /x HTTP/1.1\r\nHost: b.test:8080\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"
        );
        assert_eq!(
            (hop.target.scheme, hop.target.port, hop.target.sni),
            (Scheme::Http, 8080, None)
        );

        // On-site only stops there.
        let n = next_hop(
            &t,
            POST,
            307,
            resp,
            &settings(FollowRedirects::OnSite),
            &mut jar,
        );
        assert!(
            matches!(n, Next::Stop(ref m) if m.contains("off-site")),
            "{n:?}"
        );
        // Not a redirect, or redirects off.
        assert_eq!(next_hop(&t, POST, 200, resp, &s, &mut jar), Next::Done);
        assert_eq!(
            next_hop(&t, POST, 307, resp, &ReplaySettings::default(), &mut jar),
            Next::Done
        );
        assert!(matches!(
            next_hop(&t, POST, 302, b"HTTP/1.1 302 Found\r\n\r\n", &s, &mut jar),
            Next::Stop(_)
        ));
        assert!(matches!(
            next_hop(
                &t,
                b"garbage",
                302,
                b"HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n",
                &s,
                &mut jar
            ),
            Next::Stop(_)
        ));
    }

    #[test]
    fn http2_hops_keep_or_drop_the_protocol() {
        let mut jar = Jar::default();
        let t = target(HttpVersion::Http2);
        let req = b":method: GET\r\n:scheme: https\r\n:authority: a.test\r\n:path: /a\r\naccept: */*\r\n\r\n";
        let resp = b":status: 302\r\nlocation: /b\r\n\r\n";
        let mut s = settings(FollowRedirects::InScope);
        let hop = follow(next_hop(&t, req, 302, resp, &s, &mut jar));
        assert_eq!(hop.target.http_version, HttpVersion::Http2);
        assert_eq!(
            hop.request,
            b":method: GET\r\n:scheme: https\r\n:authority: a.test\r\n:path: /b\r\naccept: */*\r\n\r\n"
        );
        // To another host: HTTP/1.1 unless the protocol is enforced.
        let resp = b":status: 302\r\nlocation: https://b.test/c\r\n\r\n";
        let hop = follow(next_hop(&t, req, 302, resp, &s, &mut jar));
        assert_eq!(hop.target.http_version, HttpVersion::Http11);
        assert_eq!(
            hop.request,
            b"GET /c HTTP/1.1\r\nHost: b.test\r\naccept: */*\r\n\r\n"
        );
        s.enforce_protocol = true;
        let hop = follow(next_hop(&t, req, 302, resp, &s, &mut jar));
        assert_eq!(hop.target.http_version, HttpVersion::Http2);
    }

    #[test]
    fn cookies_set_on_the_way_are_sent_where_they_apply() {
        let mut s = settings(FollowRedirects::InScope);
        s.redirect_cookies = true;
        let t = target(HttpVersion::Http11);
        let mut jar = Jar::default();
        let resp = b"HTTP/1.1 302 Found\r\nSet-Cookie: s=new; Path=/\r\nSet-Cookie: t=; Max-Age=0; Path=/\r\nSet-Cookie: wide=1; Domain=.a.test; Path=/\r\nSet-Cookie: here=1\r\nSet-Cookie: deep=1; Path=/other\r\nSet-Cookie: evil=1; Domain=b.test\r\nLocation: /home\r\n\r\n";
        let hop = follow(next_hop(&t, POST, 302, resp, &s, &mut jar));
        let text = String::from_utf8(hop.request).unwrap();
        // `t` was deleted; `here` has the default path /app; `deep` is elsewhere.
        assert!(text.contains("\r\nCookie: s=new; wide=1\r\n"), "{text}");

        // Without the option, the original header is kept as it was.
        s.redirect_cookies = false;
        let hop = follow(next_hop(&t, POST, 302, resp, &s, &mut Jar::default()));
        assert!(
            String::from_utf8(hop.request)
                .unwrap()
                .contains("Cookie: s=old; t=1\r\n")
        );

        // A sub-domain gets the domain cookie only; plain http skips Secure ones.
        let mut jar = Jar::default();
        jar.store("wide=1; Domain=a.test", "a.test", "/");
        jar.store("sec=1; Secure", "x.a.test", "/");
        jar.store(
            "gone=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "x.a.test",
            "/",
        );
        let mut h = Vec::new();
        let x = Target {
            scheme: Scheme::Http,
            host: "x.a.test".into(),
            ..target(HttpVersion::Http11)
        };
        jar.apply(&mut h, &x, "/p");
        assert_eq!(h, vec![(b"Cookie".to_vec(), b"wide=1".to_vec())]);
        assert_eq!(default_path("/a/b?c/d"), "/a");
        assert!(path_match("/a/b", "/a") && !path_match("/ab", "/a"));
    }
}
