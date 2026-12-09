//! Upstream proxies (Burp's "Upstream proxy servers" and "SOCKS proxy"):
//! target connections can be tunnelled through an HTTP proxy (`CONNECT`) or
//! a SOCKS5 proxy, chosen per destination host by the first matching rule.
//!
//! Scope is not affected: the connector resolves the target and checks the
//! resolved address first, then asks the upstream proxy for a tunnel to
//! **that address** (`CONNECT 203.0.113.7:443`, SOCKS5 with an IP address,
//! never a name), so the proxy cannot resolve the name to something else.
//! The upstream proxy itself is infrastructure a person configured; its own
//! address is resolved with the system resolver and not scope-checked.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use oxytalon_model::{Error, ErrorCode, HostPattern};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Longest proxy reply head read for a `CONNECT`.
const MAX_CONNECT_REPLY: usize = 16 * 1024;

/// What kind of upstream proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    /// An HTTP proxy, asked for a tunnel with `CONNECT` (also for plain
    /// HTTP targets).
    Http,
    /// A SOCKS5 proxy (RFC 1928), with username/password (RFC 1929) when set.
    Socks5,
}

impl ProxyKind {
    pub fn scheme(self) -> &'static str {
        match self {
            ProxyKind::Http => "http",
            ProxyKind::Socks5 => "socks5",
        }
    }
}

/// One upstream proxy.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    pub kind: ProxyKind,
    /// Host name or IP address of the proxy.
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    /// Never shown, logged or audited.
    pub password: Option<String>,
}

impl fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("url", &self.url())
            .field("password", &self.password.as_ref().map(|_| "<set>"))
            .finish()
    }
}

impl UpstreamProxy {
    /// `scheme://[user@]host:port`, without the password.
    pub fn url(&self) -> String {
        let user = self
            .username
            .as_deref()
            .map(|u| format!("{}@", percent_encode(u)))
            .unwrap_or_default();
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{user}{host}:{}", self.kind.scheme(), self.port)
    }
}

/// Parse `http://[user[:password]@]host:port` or `socks5://...`. The port
/// is required; user and password are percent-decoded.
impl FromStr for UpstreamProxy {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        let bad = |why: &str| {
            Error::invalid(format!(
                "upstream proxy {:?}: {why} (use http://host:port or socks5://host:port, optionally with user:password@)",
                redact_userinfo(s)
            ))
        };
        let (scheme, rest) = s.trim().split_once("://").ok_or_else(|| bad("no scheme"))?;
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "http" => ProxyKind::Http,
            "socks5" | "socks" => ProxyKind::Socks5,
            _ => return Err(bad("the scheme must be http or socks5")),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains('/') || rest.contains('?') || rest.contains('#') {
            return Err(bad("no path"));
        }
        let (userinfo, hostport) = match rest.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, rest),
        };
        let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
            let (h, p) = v6
                .split_once("]:")
                .ok_or_else(|| bad("a port is required"))?;
            (h.to_string(), p)
        } else {
            let (h, p) = hostport
                .rsplit_once(':')
                .ok_or_else(|| bad("a port is required"))?;
            (h.to_string(), p)
        };
        let port: u16 = port
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| bad("the port must be 1-65535"))?;
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        {
            return Err(bad("not a host name or address"));
        }
        let (username, password) = match userinfo {
            None => (None, None),
            Some(u) => {
                let (user, pass) = match u.split_once(':') {
                    Some((a, b)) => (a, Some(b)),
                    None => (u, None),
                };
                let user = percent_decode(user).ok_or_else(|| bad("bad percent-encoding"))?;
                let pass = pass
                    .map(|p| percent_decode(p).ok_or_else(|| bad("bad percent-encoding")))
                    .transpose()?;
                if user.is_empty() {
                    return Err(bad("empty user name"));
                }
                if kind == ProxyKind::Socks5
                    && (user.len() > 255 || pass.as_ref().is_some_and(|p| p.len() > 255))
                {
                    return Err(bad("SOCKS5 user names and passwords are at most 255 bytes"));
                }
                (Some(user), pass)
            }
        };
        Ok(Self {
            kind,
            host: host.to_ascii_lowercase(),
            port,
            username,
            password,
        })
    }
}

/// Which destinations a rule applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMatch {
    /// `*`: every destination.
    Any,
    /// A name, `*.suffix`, or an IP address as written in the target.
    Pattern(HostPattern),
}

impl HostMatch {
    pub fn matches(&self, host: &str) -> bool {
        match self {
            HostMatch::Any => true,
            HostMatch::Pattern(p) => p.matches(host),
        }
    }
}

impl FromStr for HostMatch {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        match s.trim() {
            "*" => Ok(HostMatch::Any),
            p => Ok(HostMatch::Pattern(p.parse()?)),
        }
    }
}

impl fmt::Display for HostMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostMatch::Any => f.write_str("*"),
            HostMatch::Pattern(p) => p.fmt(f),
        }
    }
}

/// One rule: destinations matching `host` go through `proxy`, or directly
/// when it is `None`. The first matching rule wins; no match is direct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamRule {
    pub host: HostMatch,
    pub proxy: Option<UpstreamProxy>,
}

/// The proxy for a destination host under these rules.
pub fn route<'a>(rules: &'a [UpstreamRule], host: &str) -> Option<&'a UpstreamProxy> {
    rules
        .iter()
        .find(|r| r.host.matches(host))
        .and_then(|r| r.proxy.as_ref())
}

/// Open a tunnel to `target` (an address already allowed by scope)
/// through `proxy`. The caller applies the time limit.
pub(crate) async fn tunnel(proxy: &UpstreamProxy, target: SocketAddr) -> Result<TcpStream, Error> {
    let fail = |why: String| {
        Error::new(
            ErrorCode::Internal,
            format!("upstream proxy {}: {why}", proxy.url()),
        )
    };
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(|e| fail(format!("cannot connect: {e}")))?;
    let _ = stream.set_nodelay(true);
    match proxy.kind {
        ProxyKind::Http => http_connect(&mut stream, proxy, target).await,
        ProxyKind::Socks5 => socks5_connect(&mut stream, proxy, target).await,
    }
    .map_err(fail)?;
    Ok(stream)
}

async fn http_connect(
    s: &mut TcpStream,
    proxy: &UpstreamProxy,
    target: SocketAddr,
) -> Result<(), String> {
    // `SocketAddr`'s Display brackets IPv6, as the authority form needs.
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(user) = &proxy.username {
        let cred = format!("{user}:{}", proxy.password.as_deref().unwrap_or(""));
        req += &format!("Proxy-Authorization: Basic {}\r\n", base64(cred.as_bytes()));
    }
    req += "\r\n";
    s.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    // Read the reply head byte by byte, so no tunnelled byte is consumed.
    let mut head = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_CONNECT_REPLY {
            return Err("reply head too long".into());
        }
        match s.read(&mut b).await {
            Ok(0) => return Err("closed the connection during CONNECT".into()),
            Ok(_) => head.push(b[0]),
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    let line =
        String::from_utf8_lossy(head.split(|c| *c == b'\r').next().unwrap_or(&[])).into_owned();
    let status: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("not an HTTP reply: {line:?}"))?;
    if !(200..300).contains(&status) {
        let hint = if status == 407 {
            " (proxy authentication required or refused)"
        } else {
            ""
        };
        return Err(format!("CONNECT {target} refused: {line}{hint}"));
    }
    Ok(())
}

async fn socks5_connect(
    s: &mut TcpStream,
    proxy: &UpstreamProxy,
    target: SocketAddr,
) -> Result<(), String> {
    let io = |e: std::io::Error| format!("SOCKS5: {e}");
    let auth = proxy.username.is_some();
    // Greeting: offer no-auth, or username/password only when configured.
    let greeting: &[u8] = if auth { &[5, 1, 2] } else { &[5, 1, 0] };
    s.write_all(greeting).await.map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(io)?;
    match (r[0], r[1]) {
        (5, 0) if !auth => {}
        (5, 2) if auth => {
            let user = proxy.username.as_deref().unwrap_or("").as_bytes();
            let pass = proxy.password.as_deref().unwrap_or("").as_bytes();
            let mut m = vec![1, user.len() as u8];
            m.extend_from_slice(user);
            m.push(pass.len() as u8);
            m.extend_from_slice(pass);
            s.write_all(&m).await.map_err(io)?;
            let mut a = [0u8; 2];
            s.read_exact(&mut a).await.map_err(io)?;
            if a[1] != 0 {
                return Err("SOCKS5 authentication refused".into());
            }
        }
        (5, 0xff) => return Err("SOCKS5: no acceptable authentication method".into()),
        (v, m) => return Err(format!("SOCKS5: unexpected method reply {v} {m}")),
    }
    // CONNECT to the address, never a name.
    let mut req = vec![5, 1, 0];
    match target.ip() {
        IpAddr::V4(ip) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
        }
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).await.map_err(io)?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.map_err(io)?;
    if h[1] != 0 {
        let why = match h[1] {
            1 => "general failure",
            2 => "not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        return Err(format!("SOCKS5 CONNECT {target} refused: {why}"));
    }
    // Skip the bound address.
    let skip = match h[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await.map_err(io)?;
            n[0] as usize
        }
        t => return Err(format!("SOCKS5: unknown address type {t}")),
    } + 2;
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await.map_err(io)?;
    Ok(())
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out += &format!("%{b:02X}");
        }
    }
    out
}

/// `s` with the password of a `user:password@` part replaced, for errors.
pub fn redact_userinfo(s: &str) -> String {
    let Some((scheme, rest)) = s.split_once("://") else {
        return s.to_string();
    };
    match rest.rsplit_once('@') {
        Some((u, h)) => match u.split_once(':') {
            Some((user, _)) => format!("{scheme}://{user}:***@{h}"),
            None => s.to_string(),
        },
        None => s.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn proxy_urls_parse_and_print_without_the_password() {
        let p: UpstreamProxy = "http://corp%5Cme:s3cr%40t@Proxy.corp:3128".parse().unwrap();
        assert_eq!(p.kind, ProxyKind::Http);
        assert_eq!((p.host.as_str(), p.port), ("proxy.corp", 3128));
        assert_eq!(p.username.as_deref(), Some("corp\\me"));
        assert_eq!(p.password.as_deref(), Some("s3cr@t"));
        assert_eq!(p.url(), "http://corp%5Cme@proxy.corp:3128");
        assert!(!format!("{p:?}").contains("s3cr"));
        let p: UpstreamProxy = "socks5://[::1]:1080".parse().unwrap();
        assert_eq!((p.kind, p.host.as_str()), (ProxyKind::Socks5, "::1"));
        assert_eq!(p.url(), "socks5://[::1]:1080");
        for bad in [
            "proxy:3128",
            "https://proxy:3128",
            "http://proxy",
            "http://proxy:0",
            "http://proxy:3128/path",
            "http://@proxy:3128",
            "http://pro xy:3128",
        ] {
            let err = bad.parse::<UpstreamProxy>().unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{bad}");
        }
        let err = "http://u:hunter2@proxy"
            .parse::<UpstreamProxy>()
            .unwrap_err();
        assert!(!err.message.contains("hunter2"), "{}", err.message);
    }

    #[test]
    fn the_first_matching_rule_wins() {
        let p: UpstreamProxy = "http://p:1".parse().unwrap();
        let rules = vec![
            UpstreamRule {
                host: "*.direct.test".parse().unwrap(),
                proxy: None,
            },
            UpstreamRule {
                host: "*".parse().unwrap(),
                proxy: Some(p.clone()),
            },
        ];
        assert_eq!(route(&rules, "a.direct.test"), None);
        assert_eq!(route(&rules, "app.acme.test"), Some(&p));
        assert_eq!(route(&rules[..1], "app.acme.test"), None);
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    /// A fake HTTP proxy: records the CONNECT head, answers `status`, then
    /// echoes.
    async fn http_proxy(status: &'static str) -> (u16, tokio::task::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            s.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut buf = [0u8; 5];
            if s.read_exact(&mut buf).await.is_ok() {
                s.write_all(&buf).await.unwrap();
            }
            String::from_utf8(head).unwrap()
        });
        (port, h)
    }

    #[tokio::test]
    async fn http_connect_asks_for_the_checked_address_with_credentials() {
        let (port, h) = http_proxy("200 Connection established").await;
        let proxy: UpstreamProxy = format!("http://me:pw@127.0.0.1:{port}").parse().unwrap();
        let target: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let mut s = tunnel(&proxy, target).await.unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 5];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hello");
        let head = h.await.unwrap();
        assert!(
            head.starts_with("CONNECT 203.0.113.7:443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            head.contains("Proxy-Authorization: Basic bWU6cHc=\r\n"),
            "{head}"
        );

        let (port, h) = http_proxy("407 Proxy Authentication Required").await;
        let proxy: UpstreamProxy = format!("http://127.0.0.1:{port}").parse().unwrap();
        let err = tunnel(&proxy, "[2001:db8::1]:80".parse().unwrap())
            .await
            .unwrap_err();
        assert!(err.message.contains("407"), "{}", err.message);
        assert!(
            h.await
                .unwrap()
                .starts_with("CONNECT [2001:db8::1]:80 HTTP/1.1")
        );
    }

    #[tokio::test]
    async fn socks5_connects_by_address_with_username_and_password() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 1, 2]);
            s.write_all(&[5, 2]).await.unwrap();
            let mut a = [0u8; 2];
            s.read_exact(&mut a).await.unwrap();
            let mut user = vec![0u8; a[1] as usize];
            s.read_exact(&mut user).await.unwrap();
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await.unwrap();
            let mut pass = vec![0u8; n[0] as usize];
            s.read_exact(&mut pass).await.unwrap();
            s.write_all(&[1, 0]).await.unwrap();
            let mut c = [0u8; 10];
            s.read_exact(&mut c).await.unwrap();
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let mut buf = [0u8; 2];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            (user, pass, c)
        });
        let proxy: UpstreamProxy = format!("socks5://me:pw@127.0.0.1:{port}").parse().unwrap();
        let mut s = tunnel(&proxy, "203.0.113.7:443".parse().unwrap())
            .await
            .unwrap();
        s.write_all(b"hi").await.unwrap();
        let mut back = [0u8; 2];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hi");
        let (user, pass, c) = h.await.unwrap();
        assert_eq!((user.as_slice(), pass.as_slice()), (&b"me"[..], &b"pw"[..]));
        // CONNECT, IPv4 address type, the checked address, port 443.
        assert_eq!(c, [5, 1, 0, 1, 203, 0, 113, 7, 1, 187]);
    }

    #[tokio::test]
    async fn socks5_refusals_are_reported() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut c = [0u8; 10];
            s.read_exact(&mut c).await.unwrap();
            s.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let proxy: UpstreamProxy = format!("socks5://127.0.0.1:{port}").parse().unwrap();
        let err = tunnel(&proxy, "203.0.113.7:443".parse().unwrap())
            .await
            .unwrap_err();
        assert!(
            err.message.contains("not allowed by ruleset"),
            "{}",
            err.message
        );
    }
}
