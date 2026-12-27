//! The CA download page on the proxy port (Burp's `http://burp`): a request
//! addressed to the proxy itself, either `http://oxytalon/` through the
//! proxy or the listener's own address, gets a small page with the project
//! CA certificate to download. Served to loopback clients only; anyone else
//! gets a refusal. Nothing is recorded or sent anywhere.

use std::net::{IpAddr, SocketAddr};

use crate::ca::CertificateAuthority;

/// The name that always means "this proxy", like Burp's `burp`.
pub const MAGIC_HOST: &str = "oxytalon";

/// True when a request for `host:port` is addressed to the proxy listening
/// on `local`: the magic name, or the listener's own address and port.
pub fn is_for_proxy(host: &str, port: u16, local: SocketAddr) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case(MAGIC_HOST) {
        return true;
    }
    if port != local.port() {
        return false;
    }
    let lip = local.ip();
    if host.eq_ignore_ascii_case("localhost") {
        return lip.is_loopback() || lip.is_unspecified();
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => ip == lip || (lip.is_unspecified() && is_loopback(ip)),
        Err(_) => false,
    }
}

/// Loopback, also as an IPv4-mapped IPv6 address.
pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(v6.is_loopback(), |v4| v4.is_loopback()),
    }
}

/// The whole response to `method path` on the page.
pub fn respond(method: &str, path: &str, ca: &CertificateAuthority, loopback: bool) -> Vec<u8> {
    if !loopback {
        return plain(
            403,
            "Forbidden",
            "OxyTalon: the CA download page is served to loopback clients only\n",
        );
    }
    let head_only = method.eq_ignore_ascii_case("HEAD");
    if !head_only && !method.eq_ignore_ascii_case("GET") {
        return plain(
            405,
            "Method Not Allowed",
            "OxyTalon: use GET on the CA download page\n",
        );
    }
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let (ctype, extra, body): (&str, &str, Vec<u8>) = match path {
        "/" | "/index.html" => ("text/html; charset=utf-8", "", page(ca).into_bytes()),
        "/cert" | "/cert.der" | "/oxytalon-ca.crt" => (
            "application/x-x509-ca-cert",
            "Content-Disposition: attachment; filename=\"oxytalon-ca.crt\"\r\n",
            ca.cert_der().as_ref().to_vec(),
        ),
        "/cert.pem" => (
            "application/x-pem-file",
            "Content-Disposition: attachment; filename=\"oxytalon-ca.pem\"\r\n",
            ca.cert_pem().as_bytes().to_vec(),
        ),
        _ => return plain(404, "Not Found", "OxyTalon: no such page; try /\n"),
    };
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         X-OxyTalon: ca-page\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if !head_only {
        out.extend_from_slice(&body);
    }
    out
}

pub(crate) fn plain(code: u16, reason: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         X-OxyTalon: ca-page\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn page(ca: &CertificateAuthority) -> String {
    let info = ca.info();
    let sha: Vec<String> = info.sha256.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>OxyTalon CA certificate</title>\
         <style>body{{font-family:sans-serif;max-width:46em;margin:3em auto;line-height:1.5}}\
         code{{word-break:break-all}}</style></head><body>\
         <h1>OxyTalon</h1>\
         <p>This is the CA certificate of the OxyTalon project behind this proxy. \
         Trust it only in a browser or client you use for testing: anyone holding the \
         project's CA key can intercept that client's TLS traffic.</p>\
         <p><a href=\"/cert\">Download the CA certificate (DER, oxytalon-ca.crt)</a><br>\
         <a href=\"/cert.pem\">Download the CA certificate (PEM)</a></p>\
         <p>Subject: {}<br>Valid {} to {}<br>SHA-256: <code>{}</code></p>\
         </body></html>",
        escape(&info.subject),
        escape(&info.not_before),
        escape(&info.not_after),
        sha.join(":"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn requests_for_the_proxy_are_recognised() {
        let local = addr("127.0.0.1:8080");
        assert!(is_for_proxy("oxytalon", 80, local));
        assert!(is_for_proxy("OxyTalon", 443, local));
        assert!(is_for_proxy("127.0.0.1", 8080, local));
        assert!(is_for_proxy("localhost", 8080, local));
        assert!(!is_for_proxy("127.0.0.1", 8081, local));
        assert!(!is_for_proxy("127.0.0.2", 8080, local));
        assert!(!is_for_proxy("example.com", 8080, local));
        assert!(!is_for_proxy("oxytalon.example", 80, local));
        let any = addr("0.0.0.0:8080");
        assert!(is_for_proxy("127.0.0.1", 8080, any));
        assert!(is_for_proxy("localhost", 8080, any));
        assert!(!is_for_proxy("10.0.0.1", 8080, any));
        let v6 = addr("[::1]:8080");
        assert!(is_for_proxy("[::1]", 8080, v6));
        assert!(is_for_proxy("::1", 8080, v6));
    }

    #[test]
    fn loopback_includes_mapped_addresses() {
        assert!(is_loopback("127.0.0.1".parse().unwrap()));
        assert!(is_loopback("::1".parse().unwrap()));
        assert!(is_loopback("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback("10.0.0.1".parse().unwrap()));
        assert!(!is_loopback("::ffff:10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn the_page_serves_the_certificate_to_loopback_clients_only() {
        let dir = tempfile::tempdir().unwrap();
        let ca = CertificateAuthority::load_or_create(dir.path()).unwrap();
        let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();

        let index = text(respond("GET", "/", &ca, true));
        assert!(index.starts_with("HTTP/1.1 200 OK\r\n"), "{index}");
        assert!(index.contains("href=\"/cert\""), "{index}");
        assert!(index.contains(&escape(&ca.info().subject)), "{index}");

        let der = respond("GET", "/cert", &ca, true);
        let split = der.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(&der[split..], ca.cert_der().as_ref());
        assert!(text(der[..split].to_vec()).contains("application/x-x509-ca-cert"));

        let pem = text(respond("GET", "/cert.pem?x=1", &ca, true));
        assert!(pem.ends_with(ca.cert_pem()), "{pem}");

        let head = text(respond("HEAD", "/cert.pem", &ca, true));
        assert!(head.ends_with("\r\n\r\n") && head.contains("Content-Length: "));

        assert!(text(respond("GET", "/", &ca, false)).starts_with("HTTP/1.1 403"));
        assert!(text(respond("POST", "/", &ca, true)).starts_with("HTTP/1.1 405"));
        assert!(text(respond("GET", "/key", &ca, true)).starts_with("HTTP/1.1 404"));
        // Never the key, whatever the path.
        for p in [
            "/",
            "/cert",
            "/cert.pem",
            "/ca.key.pem",
            "/../ca/ca.key.pem",
        ] {
            assert!(
                !text(respond("GET", p, &ca, true)).contains("PRIVATE KEY"),
                "{p}"
            );
        }
    }

    #[test]
    fn markup_in_the_subject_is_escaped() {
        assert_eq!(escape("<b>&\"'"), "&lt;b&gt;&amp;&quot;&#39;");
    }
}
