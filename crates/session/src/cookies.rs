//! A cookie jar after RFC 6265 (section 5): `Set-Cookie` parsing with the
//! cookie-date algorithm, `Max-Age` before `Expires`, host-only and domain
//! cookies, default paths, path and domain matching, secure-only cookies,
//! and the `Cookie` header order (longest path first, then oldest).
//!
//! Two choices from RFC 6265bis: a `Secure` cookie set over plain HTTP is
//! ignored, and a `Domain` attribute that is an IP address must equal the
//! request host. There is no public-suffix list: a `Domain` without a dot
//! (`Domain=com`) is refused unless it is the request host itself.

use serde::{Deserialize, Serialize};

/// The most cookies a jar keeps (the oldest are dropped first).
pub const MAX_COOKIES: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    /// Lower case, without a leading dot.
    pub domain: String,
    /// Sent only to exactly `domain` (no `Domain` attribute was given).
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    /// Unix ms; `None` for a session cookie (kept as long as the jar).
    pub expires_ms: Option<i64>,
    pub created_ms: i64,
    /// Creation order, for ties in `created_ms`.
    #[serde(default)]
    pub seq: u64,
}

/// Where a cookie comes from or goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieUrl<'a> {
    /// Lower case, no port, IPv6 without brackets.
    pub host: &'a str,
    /// The request path, without the query.
    pub path: &'a str,
    pub https: bool,
}

/// Why a `Set-Cookie` header was not stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ignored {
    NoNameValue,
    DomainMismatch(String),
    SecureOverHttp,
}

impl std::fmt::Display for Ignored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ignored::NoNameValue => f.write_str("no name=value pair"),
            Ignored::DomainMismatch(d) => write!(f, "Domain={d} does not match the request host"),
            Ignored::SecureOverHttp => f.write_str("Secure cookie set over plain HTTP"),
        }
    }
}

/// What storing one `Set-Cookie` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    Set(String),
    /// An expiry in the past removed the cookie (or stored nothing).
    Removed(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieJar {
    pub cookies: Vec<Cookie>,
    #[serde(default)]
    next_seq: u64,
}

fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// RFC 6265 5.1.3.
pub fn domain_match(host: &str, domain: &str) -> bool {
    host == domain
        || (!is_ip(host)
            && !is_ip(domain)
            && host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// RFC 6265 5.1.4: the default path of a request path.
pub fn default_path(path: &str) -> String {
    if !path.starts_with('/') {
        return "/".into();
    }
    match path.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => path[..i].to_string(),
    }
}

/// RFC 6265 5.1.4: path-match.
pub fn path_match(request_path: &str, cookie_path: &str) -> bool {
    request_path == cookie_path
        || (request_path.starts_with(cookie_path)
            && (cookie_path.ends_with('/')
                || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// RFC 6265 5.1.1: parse a cookie date to Unix ms.
pub fn parse_cookie_date(s: &str) -> Option<i64> {
    let delim = |c: char| {
        let b = c as u32;
        b == 0x09
            || (0x20..=0x2f).contains(&b)
            || (0x3b..=0x40).contains(&b)
            || (0x5b..=0x60).contains(&b)
            || (0x7b..=0x7e).contains(&b)
    };
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for tok in s.split(delim).filter(|t| !t.is_empty()) {
        if time.is_none()
            && let Some(t) = parse_time(tok)
        {
            time = Some(t);
            continue;
        }
        if day.is_none()
            && let Some(d) = leading_digits(tok, 1, 2)
        {
            day = Some(d as u32);
            continue;
        }
        if month.is_none() && tok.len() >= 3 && tok.is_char_boundary(3) {
            const MONTHS: [&str; 12] = [
                "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            ];
            let p = tok[..3].to_ascii_lowercase();
            if let Some(i) = MONTHS.iter().position(|m| *m == p) {
                month = Some(i as u32 + 1);
                continue;
            }
        }
        if year.is_none()
            && let Some(y) = leading_digits(tok, 2, 4)
        {
            year = Some(y);
        }
    }
    let (h, mi, sec) = time?;
    let (d, m, mut y) = (day?, month?, year?);
    if (70..=99).contains(&y) {
        y += 1900;
    } else if (0..=69).contains(&y) {
        y += 2000;
    }
    if !(1..=31).contains(&d) || y < 1601 || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(y, m, d);
    Some(((days * 86_400) + i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(sec)) * 1000)
}

/// `min` to `max` digits at the start of `tok`, followed by a non-digit or nothing.
fn leading_digits(tok: &str, min: usize, max: usize) -> Option<i64> {
    let n = tok.bytes().take_while(u8::is_ascii_digit).count();
    (min..=max).contains(&n).then(|| tok[..n].parse().ok())?
}

fn parse_time(tok: &str) -> Option<(u32, u32, u32)> {
    let mut parts = tok.splitn(3, ':');
    let h = leading_digits(parts.next()?, 1, 2)?;
    let m = leading_digits(parts.next()?, 1, 2)?;
    let s = leading_digits(parts.next()?, 1, 2)?;
    Some((h as u32, m as u32, s as u32))
}

fn trim_wsp(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

impl CookieJar {
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Store one `Set-Cookie` header value received for `url` at `now_ms`.
    pub fn store(
        &mut self,
        set_cookie: &str,
        url: &CookieUrl<'_>,
        now_ms: i64,
    ) -> Result<Stored, Ignored> {
        let (pair, attrs) = match set_cookie.split_once(';') {
            Some((p, a)) => (p, a),
            None => (set_cookie, ""),
        };
        let (name, value) = pair.split_once('=').ok_or(Ignored::NoNameValue)?;
        let (name, value) = (trim_wsp(name), trim_wsp(value));
        if name.is_empty() {
            return Err(Ignored::NoNameValue);
        }
        let mut expires = None;
        let mut max_age: Option<i64> = None;
        let mut domain_attr: Option<String> = None;
        let mut path_attr: Option<String> = None;
        let (mut secure, mut http_only) = (false, false);
        for av in attrs.split(';') {
            let (k, v) = match av.split_once('=') {
                Some((k, v)) => (trim_wsp(k), trim_wsp(v)),
                None => (trim_wsp(av), ""),
            };
            match k.to_ascii_lowercase().as_str() {
                "expires" => {
                    if let Some(t) = parse_cookie_date(v) {
                        expires = Some(t);
                    }
                }
                "max-age" => {
                    let ok = v
                        .bytes()
                        .next()
                        .is_some_and(|c| c.is_ascii_digit() || c == b'-')
                        && v.bytes().skip(1).all(|c| c.is_ascii_digit());
                    if ok {
                        // Saturate: a huge value is "far in the future".
                        let n = v.parse::<i64>().unwrap_or(if v.starts_with('-') {
                            i64::MIN
                        } else {
                            i64::MAX
                        });
                        max_age = Some(n);
                    }
                }
                "domain" if !v.is_empty() => {
                    domain_attr = Some(v.trim_start_matches('.').to_ascii_lowercase());
                }
                "path" => {
                    path_attr = Some(v.to_string()).filter(|p| p.starts_with('/'));
                }
                "secure" => secure = true,
                "httponly" => http_only = true,
                _ => {}
            }
        }
        let expires_ms = match max_age {
            Some(n) if n <= 0 => Some(i64::MIN),
            Some(n) => Some(now_ms.saturating_add(n.saturating_mul(1000))),
            None => expires,
        };
        let (domain, host_only) = match domain_attr.filter(|d| !d.is_empty()) {
            Some(d) => {
                let ok = if is_ip(&d) || is_ip(url.host) {
                    d == url.host
                } else {
                    domain_match(url.host, &d) && (d.contains('.') || d == url.host)
                };
                if !ok {
                    return Err(Ignored::DomainMismatch(d));
                }
                (d, false)
            }
            None => (url.host.to_string(), true),
        };
        if secure && !url.https {
            return Err(Ignored::SecureOverHttp);
        }
        let path = path_attr.unwrap_or_else(|| default_path(url.path));
        let existing = self
            .cookies
            .iter()
            .position(|c| c.name == name && c.domain == domain && c.path == path);
        if expires_ms.is_some_and(|e| e <= now_ms) {
            if let Some(i) = existing {
                self.cookies.remove(i);
            }
            return Ok(Stored::Removed(name.to_string()));
        }
        let (created_ms, seq) = match existing {
            Some(i) => {
                let old = self.cookies.remove(i);
                (old.created_ms, old.seq)
            }
            None => {
                self.next_seq += 1;
                (now_ms, self.next_seq)
            }
        };
        self.cookies.push(Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain,
            host_only,
            path,
            secure,
            http_only,
            expires_ms,
            created_ms,
            seq,
        });
        if self.cookies.len() > MAX_COOKIES {
            self.cookies.sort_by_key(|c| (c.created_ms, c.seq));
            let extra = self.cookies.len() - MAX_COOKIES;
            self.cookies.drain(..extra);
        }
        Ok(Stored::Set(name.to_string()))
    }

    /// Add a host-only cookie seen in a request (`Cookie: a=b`), path `/`.
    pub fn seed(&mut self, name: &str, value: &str, host: &str, now_ms: i64) {
        let host = host.to_ascii_lowercase();
        if let Some(c) = self
            .cookies
            .iter_mut()
            .find(|c| c.name == name && c.domain == host && c.path == "/")
        {
            c.value = value.to_string();
            return;
        }
        self.next_seq += 1;
        self.cookies.push(Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain: host,
            host_only: true,
            path: "/".into(),
            secure: false,
            http_only: false,
            expires_ms: None,
            created_ms: now_ms,
            seq: self.next_seq,
        });
    }

    /// Drop expired cookies.
    pub fn expire(&mut self, now_ms: i64) {
        self.cookies
            .retain(|c| c.expires_ms.is_none_or(|e| e > now_ms));
    }

    /// The cookies to send to `url`, in `Cookie` header order.
    pub fn matching(&self, url: &CookieUrl<'_>, now_ms: i64) -> Vec<&Cookie> {
        let mut v: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| {
                let domain_ok = if c.host_only {
                    c.domain == url.host
                } else {
                    domain_match(url.host, &c.domain)
                };
                domain_ok
                    && path_match(url.path, &c.path)
                    && (!c.secure || url.https)
                    && c.expires_ms.is_none_or(|e| e > now_ms)
            })
            .collect();
        v.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then(a.created_ms.cmp(&b.created_ms))
                .then(a.seq.cmp(&b.seq))
        });
        v
    }

    /// `name=value; ...` for `url`, or `None` when nothing matches.
    pub fn header_for(&self, url: &CookieUrl<'_>, now_ms: i64) -> Option<String> {
        let v = self.matching(url, now_ms);
        (!v.is_empty()).then(|| {
            v.iter()
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>()
                .join("; ")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_780_000_000_000;

    fn url<'a>(host: &'a str, path: &'a str, https: bool) -> CookieUrl<'a> {
        CookieUrl { host, path, https }
    }

    #[test]
    fn dates() {
        // IMF-fixdate, RFC 850, asctime, and sloppy forms.
        let t = parse_cookie_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap();
        assert_eq!(t, 784_111_777_000);
        assert_eq!(parse_cookie_date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(t));
        assert_eq!(parse_cookie_date("Sun Nov  6 08:49:37 1994"), Some(t));
        assert_eq!(parse_cookie_date("6 november 1994 8:49:37"), Some(t));
        assert_eq!(parse_cookie_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_cookie_date("Wed, 09 Jun 2021 10:18:14 GMT"),
            Some(1_623_233_894_000)
        );
        assert_eq!(parse_cookie_date("Wed, 32 Jun 2021 10:18:14 GMT"), None);
        assert_eq!(parse_cookie_date("Wed, 09 Jun 2021 25:18:14 GMT"), None);
        assert_eq!(parse_cookie_date("09 Jun 1600 10:18:14"), None);
        assert_eq!(parse_cookie_date("garbage"), None);
    }

    #[test]
    fn host_only_and_domain_cookies() {
        let mut j = CookieJar::default();
        let u = url("www.a.test", "/app/login", true);
        j.store("sid=1; Path=/; HttpOnly", &u, NOW).unwrap();
        j.store("wide=2; Domain=.A.test; Path=/", &u, NOW).unwrap();
        assert_eq!(
            j.store("bad=3; Domain=b.test", &u, NOW),
            Err(Ignored::DomainMismatch("b.test".into()))
        );
        assert_eq!(
            j.store("tld=3; Domain=test", &u, NOW),
            Err(Ignored::DomainMismatch("test".into()))
        );
        assert_eq!(j.store("novalue", &u, NOW), Err(Ignored::NoNameValue));
        assert_eq!(j.store("=x", &u, NOW), Err(Ignored::NoNameValue));
        // Default path of /app/login is /app.
        j.store("p=4", &u, NOW).unwrap();
        assert_eq!(j.cookies[2].path, "/app");
        assert!(j.cookies[0].host_only && !j.cookies[1].host_only);

        assert_eq!(
            j.header_for(&url("www.a.test", "/app/x", true), NOW)
                .unwrap(),
            "p=4; sid=1; wide=2"
        );
        assert_eq!(
            j.header_for(&url("api.a.test", "/app/x", true), NOW)
                .unwrap(),
            "wide=2"
        );
        assert_eq!(
            j.header_for(&url("a.test", "/", true), NOW).unwrap(),
            "wide=2"
        );
        assert_eq!(j.header_for(&url("xa.test", "/", true), NOW), None);
        // /application does not path-match /app.
        assert_eq!(
            j.header_for(&url("www.a.test", "/application", true), NOW)
                .unwrap(),
            "sid=1; wide=2"
        );
    }

    #[test]
    fn ip_hosts() {
        let mut j = CookieJar::default();
        let u = url("127.0.0.1", "/", false);
        j.store("a=1", &u, NOW).unwrap();
        j.store("b=2; Domain=127.0.0.1", &u, NOW).unwrap();
        assert!(j.store("c=3; Domain=0.0.1", &u, NOW).is_err());
        assert_eq!(j.header_for(&u, NOW).unwrap(), "a=1; b=2");
        assert_eq!(j.header_for(&url("127.0.0.2", "/", false), NOW), None);
        assert!(!domain_match("1.127.0.0.1", "127.0.0.1"));
    }

    #[test]
    fn expiry_and_replacement() {
        let mut j = CookieJar::default();
        let u = url("a.test", "/", true);
        j.store("a=1; Max-Age=60", &u, NOW).unwrap();
        // Max-Age wins over Expires, whatever the order.
        j.store(
            "b=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            &u,
            NOW,
        )
        .unwrap();
        j.store("c=1; Expires=Wed, 09 Jun 2100 10:18:14 GMT", &u, NOW)
            .unwrap();
        assert_eq!(j.len(), 3);
        assert_eq!(j.cookies[0].expires_ms, Some(NOW + 60_000));
        assert_eq!(j.header_for(&u, NOW + 59_999).unwrap(), "a=1; b=1; c=1");
        assert_eq!(j.header_for(&u, NOW + 60_000).unwrap(), "c=1");
        // Replacing keeps the creation time (and so the order).
        j.store("a=2; Max-Age=60", &u, NOW + 10).unwrap();
        assert_eq!(
            j.cookies.iter().find(|c| c.name == "a").unwrap().created_ms,
            NOW
        );
        assert_eq!(j.header_for(&u, NOW + 20).unwrap(), "a=2; b=1; c=1");
        // Removal by a past date or Max-Age=0.
        assert_eq!(
            j.store("a=; Max-Age=0", &u, NOW),
            Ok(Stored::Removed("a".into()))
        );
        j.store("b=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT", &u, NOW)
            .unwrap();
        assert_eq!(j.header_for(&u, NOW).unwrap(), "c=1");
        // A different path is a different cookie.
        j.store("c=2; Path=/x", &u, NOW).unwrap();
        assert_eq!(
            j.header_for(&url("a.test", "/x/y", true), NOW).unwrap(),
            "c=2; c=1"
        );
        j.expire(i64::MAX - 1);
        assert_eq!(j.len(), 1);
    }

    #[test]
    fn secure_cookies() {
        let mut j = CookieJar::default();
        assert_eq!(
            j.store("s=1; Secure", &url("a.test", "/", false), NOW),
            Err(Ignored::SecureOverHttp)
        );
        j.store("s=1; Secure", &url("a.test", "/", true), NOW)
            .unwrap();
        assert_eq!(j.header_for(&url("a.test", "/", false), NOW), None);
        assert_eq!(j.header_for(&url("a.test", "/", true), NOW).unwrap(), "s=1");
    }

    #[test]
    fn values_keep_their_bytes() {
        let mut j = CookieJar::default();
        let u = url("a.test", "/", true);
        j.store(" tok = a=b==; path=/", &u, NOW).unwrap();
        j.store("q=\"quoted\"", &u, NOW).unwrap();
        assert_eq!(j.header_for(&u, NOW).unwrap(), "tok=a=b==; q=\"quoted\"");
        j.seed("from_req", "v", "A.test", NOW);
        assert_eq!(j.cookies[2].domain, "a.test");
        assert!(j.header_for(&u, NOW).unwrap().ends_with("; from_req=v"));
        let json = serde_json::to_string(&j).unwrap();
        assert_eq!(serde_json::from_str::<CookieJar>(&json).unwrap(), j);
    }

    #[test]
    fn default_paths() {
        assert_eq!(default_path(""), "/");
        assert_eq!(default_path("/"), "/");
        assert_eq!(default_path("/a"), "/");
        assert_eq!(default_path("/a/b"), "/a");
        assert_eq!(default_path("/a/b/"), "/a/b");
        assert!(path_match("/a/b", "/a/"));
        assert!(path_match("/a", "/a"));
        assert!(!path_match("/ab", "/a"));
    }
}
