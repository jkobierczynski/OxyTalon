//! A captured request as a bash `curl` command that sends it again (the
//! desktop's "Copy as curl", `oxytalon findings proof --format curl` and
//! the reports' "How to reproduce").

/// The authority of a URL: the host (bracketed when IPv6) and the port
/// when it is not the scheme's default.
pub fn authority(scheme: &str, host: &str, port: u32) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    if default || port == 0 {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// The URL a request asked for. An absolute-form target (a forward proxy
/// request) is the URL itself.
pub fn url(scheme: &str, host: &str, port: u32, target: &str) -> String {
    if target.contains("://") && !target.starts_with('/') {
        return target.to_string();
    }
    let path = if target.starts_with('/') { target } else { "/" };
    format!("{scheme}://{}{path}", authority(scheme, host, port))
}

/// `bytes` as one bash word: single quotes when that is exact, else
/// `$'...'` with escapes. A NUL cannot be in a bash word; [`command`]
/// pipes such bodies instead.
pub fn sh_quote(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes)
        && !s.contains('\'')
        && !s.chars().any(char::is_control)
    {
        return format!("'{s}'");
    }
    let mut out = String::from("$'");
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => {
                    let mut buf = [0u8; 4];
                    for b in c.encode_utf8(&mut buf).bytes() {
                        out.push_str(&format!("\\x{b:02x}"));
                    }
                }
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out.push('\'');
    out
}

/// A `printf` format that prints exactly `bytes`, NULs included.
pub fn printf_format(bytes: &[u8]) -> String {
    let mut out = String::from("'");
    for &b in bytes {
        match b {
            b'%' => out.push_str("%%"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e if b != b'\'' => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('\'');
    out
}

/// A captured request, as much of it as a command needs.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u32,
    /// `HTTP/1.1`, `HTTP/2`, `HTTP/1.0`.
    pub http_version: &'a str,
    pub method: &'a str,
    pub target: &'a str,
    /// The head as stored: an HTTP/1 request line and headers, or a
    /// rendered HTTP/2 head (pseudo-headers first).
    pub head: &'a [u8],
    /// The body to send.
    pub body: &'a [u8],
    /// `body` is the chunked body already de-chunked: leave out
    /// `Transfer-Encoding`.
    pub dechunked: bool,
}

impl<'a> Request<'a> {
    pub fn url(&self) -> String {
        url(self.scheme, self.host, self.port, self.target)
    }

    /// The headers a client should send to repeat the request, as (name,
    /// value, the whole line). `Content-Length` is left to the client;
    /// `Host` is kept only when it differs from the URL's authority;
    /// `Proxy-Connection` is dropped, and `Transfer-Encoding` when the body
    /// is de-chunked. HTTP/2 pseudo-headers are skipped.
    pub fn headers(&self) -> Vec<(&'a [u8], &'a [u8], &'a [u8])> {
        let host = authority(self.scheme, self.host, self.port);
        let head: &'a [u8] = self.head;
        let mut lines = head.split(|b| *b == b'\n');
        // An HTTP/1 head starts with the request line; an HTTP/2 one with
        // pseudo-headers, skipped below.
        if !head.starts_with(b":") {
            lines.next();
        }
        let mut out = Vec::new();
        for line in lines {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            if line.starts_with(b":") {
                continue;
            }
            let Some(colon) = line.iter().position(|b| *b == b':') else {
                continue;
            };
            let (name, value) = (line[..colon].trim_ascii(), line[colon + 1..].trim_ascii());
            let is = |n: &str| name.eq_ignore_ascii_case(n.as_bytes());
            if is("content-length")
                || is("proxy-connection")
                || (is("host") && value.eq_ignore_ascii_case(host.as_bytes()))
                || (is("transfer-encoding") && self.dechunked)
            {
                continue;
            }
            out.push((name, value, line));
        }
        out
    }
}

/// A bash command that sends the request again with curl: the same
/// method, URL, HTTP version, headers (see [`Request::headers`]) and body.
pub fn command(r: &Request<'_>) -> String {
    let mut args: Vec<String> = vec!["curl --path-as-is -i -s -k".into()];
    match r.http_version {
        "HTTP/2" => args[0].push_str(" --http2"),
        "HTTP/1.0" => args[0].push_str(" --http1.0"),
        _ => {}
    }
    if r.method.eq_ignore_ascii_case("HEAD") {
        args[0].push_str(" --head");
    } else {
        args.push(format!("-X {}", sh_quote(r.method.as_bytes())));
    }
    for (_, _, line) in r.headers() {
        args.push(format!("-H {}", sh_quote(line)));
    }
    let piped = r.body.contains(&0);
    if piped {
        args.push("--data-binary @-".into());
    } else if !r.body.is_empty() {
        // Curl takes data that starts with `@` for a file name, but not here.
        let option = match r.body.starts_with(b"@") {
            true => "--data-raw",
            false => "--data-binary",
        };
        args.push(format!("{option} {}", sh_quote(r.body)));
    }
    args.push(sh_quote(r.url().as_bytes()));
    let cmd = args.join(" \\\n    ");
    if piped {
        format!("printf {} | {cmd}", printf_format(r.body))
    } else {
        cmd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(version: &'a str, head: &'a str, body: &'a [u8], dechunked: bool) -> Request<'a> {
        let method = if head.starts_with(':') {
            "POST"
        } else {
            head.split(' ').next().unwrap()
        };
        let target = if head.starts_with(':') {
            "/"
        } else {
            head.split(' ').nth(1).unwrap()
        };
        Request {
            scheme: "https",
            host: "lab.test",
            port: 8443,
            http_version: version,
            method,
            target,
            head: head.as_bytes(),
            body,
            dechunked,
        }
    }

    #[test]
    fn urls_name_the_port_only_when_needed() {
        assert_eq!(url("https", "a.test", 443, "/x?y"), "https://a.test/x?y");
        assert_eq!(url("https", "a.test", 8443, "/"), "https://a.test:8443/");
        assert_eq!(url("http", "::1", 8080, "/"), "http://[::1]:8080/");
        assert_eq!(
            url("http", "a.test", 80, "http://b.test/z"),
            "http://b.test/z"
        );
        assert_eq!(url("https", "a.test", 443, "a.test:443"), "https://a.test/");
    }

    #[test]
    fn words_are_quoted_for_bash() {
        assert_eq!(sh_quote(b"plain text"), "'plain text'");
        assert_eq!(sh_quote(b"it's"), r"$'it\'s'");
        assert_eq!(sh_quote(b"a\r\nb\\c"), r"$'a\r\nb\\c'");
        assert_eq!(sh_quote(b"\xff\x01x"), r"$'\xff\x01x'");
        assert_eq!(sh_quote("é".as_bytes()), "'é'");
        assert_eq!(printf_format(b"%\x00'a\\"), r"'%%\x00\x27a\\'");
    }

    #[test]
    fn curl_repeats_the_request() {
        let r = req(
            "HTTP/1.1",
            "POST /api/x?a=1&b='2' HTTP/1.1\r\nHost: lab.test:8443\r\n\
             Content-Type: application/json\r\nContent-Length: 9\r\nCookie: s=1\r\n\
             Proxy-Connection: Keep-Alive\r\n\r\n",
            br#"{"a":"b"}"#,
            false,
        );
        assert_eq!(
            command(&r),
            "curl --path-as-is -i -s -k \\\n    -X 'POST' \\\n    \
             -H 'Content-Type: application/json' \\\n    -H 'Cookie: s=1' \\\n    \
             --data-binary '{\"a\":\"b\"}' \\\n    $'https://lab.test:8443/api/x?a=1&b=\\'2\\''"
        );
    }

    #[test]
    fn curl_handles_h2_chunked_other_hosts_and_nul_bytes() {
        let r = req(
            "HTTP/2",
            ":method: POST\r\n:path: /\r\n:authority: lab.test:8443\r\nx-a: 1\r\n\r\n",
            b"",
            false,
        );
        let c = command(&r);
        assert!(c.starts_with("curl --path-as-is -i -s -k --http2"), "{c}");
        assert!(!c.contains(":path") && c.contains("-H 'x-a: 1'"), "{c}");

        let r = req(
            "HTTP/1.1",
            "POST / HTTP/1.1\r\nHost: other.test\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"hi",
            true,
        );
        let c = command(&r);
        assert!(c.contains("-H 'Host: other.test'"), "{c}");
        assert!(!c.contains("Transfer-Encoding"), "{c}");
        assert!(c.contains("--data-binary 'hi'"), "{c}");

        let r = req("HTTP/1.1", "POST / HTTP/1.1\r\n\r\n", b"a\x00b", false);
        let c = command(&r);
        assert!(c.starts_with(r"printf 'a\x00b' | curl"), "{c}");
        assert!(c.contains("--data-binary @-"), "{c}");
    }
}
