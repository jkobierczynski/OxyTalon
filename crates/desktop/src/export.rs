//! A flow as something to paste elsewhere: its URL, or a bash `curl`
//! command that sends the same request (`oxytalon_http::curl`).

use crate::client::WholeFlow;
use oxytalon_http::curl;

/// The URL a flow requested. An absolute-form target (a forward proxy
/// request) is the URL itself.
pub fn flow_url(scheme: &str, host: &str, port: u32, target: &str) -> String {
    curl::url(scheme, host, port, target)
}

/// The flow's request as [`curl::Request`].
fn request(w: &WholeFlow) -> curl::Request<'_> {
    let f = &w.flow;
    curl::Request {
        scheme: &f.scheme,
        host: &f.host,
        port: f.port,
        http_version: &f.http_version,
        method: &f.method,
        target: &f.target,
        head: &w.request.0,
        body: request_body(w),
        dechunked: w.request_dechunked.is_some(),
    }
}

/// The headers a client should send to repeat the flow's request.
fn request_headers(w: &WholeFlow) -> Vec<(&[u8], &[u8], &[u8])> {
    request(w).headers()
}

/// The body to send: de-chunked when chunked framing was all decoding undid.
fn request_body(w: &WholeFlow) -> &[u8] {
    w.request_dechunked.as_deref().unwrap_or(&w.request.1)
}

fn url_of(w: &WholeFlow) -> String {
    request(w).url()
}

/// A bash command that sends the flow's request again with curl.
pub fn curl_command(w: &WholeFlow) -> String {
    curl::command(&request(w))
}

/// A Python string literal (`'...'`) for text.
fn py_str(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// A Python bytes literal (`b'...'`), exact for any bytes.
fn py_bytes(b: &[u8]) -> String {
    let mut out = String::from("b'");
    for &c in b {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(c as char),
            _ => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out.push('\'');
    out
}

/// The request headers with repeated ones joined (cookies with `; `).
fn joined_headers(w: &WholeFlow) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (name, value, _) in request_headers(w) {
        let name = String::from_utf8_lossy(name).into_owned();
        let value = String::from_utf8_lossy(value).into_owned();
        match out.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            Some((n, v)) => {
                v.push_str(if n.eq_ignore_ascii_case("cookie") {
                    "; "
                } else {
                    ", "
                });
                v.push_str(&value);
            }
            None => out.push((name, value)),
        }
    }
    out
}

/// A Python script that sends the flow's request again with `requests`
/// (which speaks HTTP/1.1 only; repeated headers are joined).
pub fn python_requests(w: &WholeFlow) -> String {
    let f = &w.flow;
    let body = request_body(w);
    let mut out = String::from("import requests\n\n");
    if f.http_version == "HTTP/2" {
        out.push_str("# Captured over HTTP/2; requests sends HTTP/1.1.\n");
    }
    out.push_str(&format!("url = {}\n", py_str(&url_of(w))));
    out.push_str("headers = {\n");
    for (name, value) in joined_headers(w) {
        out.push_str(&format!("    {}: {},\n", py_str(&name), py_str(&value)));
    }
    out.push_str("}\n");
    let data = if body.is_empty() {
        ""
    } else {
        out.push_str(&format!("data = {}\n", py_bytes(body)));
        ", data=data"
    };
    out.push_str(&format!(
        "\nr = requests.request({}, url, headers=headers{data}, verify=False, \
         allow_redirects=False)\nprint(r.status_code)\nprint(r.text)\n",
        py_str(&f.method)
    ));
    out
}

/// A PowerShell string literal (`'...'`).
fn ps_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// A PowerShell 7 script that sends the flow's request again with
/// `Invoke-WebRequest`. `User-Agent` and `Content-Type` go in their own
/// parameters; a body that is not plain ASCII text is sent as bytes.
pub fn powershell(w: &WholeFlow) -> String {
    let f = &w.flow;
    let body = request_body(w);
    let mut out = String::new();
    let mut params = vec![
        format!("-Uri {}", ps_str(&url_of(w))),
        format!("-Method {}", ps_str(&f.method)),
    ];
    let mut headers = Vec::new();
    for (name, value) in joined_headers(w) {
        if name.eq_ignore_ascii_case("user-agent") {
            params.push(format!("-UserAgent {}", ps_str(&value)));
        } else if name.eq_ignore_ascii_case("content-type") {
            params.push(format!("-ContentType {}", ps_str(&value)));
        } else {
            headers.push(format!("    {} = {}", ps_str(&name), ps_str(&value)));
        }
    }
    if !headers.is_empty() {
        out.push_str(&format!("$headers = @{{\n{}\n}}\n", headers.join("\n")));
        params.push("-Headers $headers".into());
    }
    if !body.is_empty() {
        let text = body
            .iter()
            .all(|b| (0x20..=0x7e).contains(b) || matches!(b, b'\n' | b'\t'));
        if text {
            let t = String::from_utf8_lossy(body);
            out.push_str(&format!("$body = {}\n", ps_str(&t)));
        } else {
            let bytes: Vec<String> = body.iter().map(|b| format!("0x{b:02x}")).collect();
            out.push_str(&format!("$body = [byte[]]@({})\n", bytes.join(",")));
        }
        params.push("-Body $body".into());
    }
    if f.http_version == "HTTP/2" {
        params.push("-HttpVersion 2.0".into());
    }
    params.extend([
        "-SkipCertificateCheck".to_string(),
        "-SkipHeaderValidation".to_string(),
        "-SkipHttpErrorCheck".to_string(),
        "-MaximumRedirection 0".to_string(),
    ]);
    out.push_str(&format!("Invoke-WebRequest {}", params.join(" `\n    ")));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_api::pb;

    fn whole(version: &str, head: &str, body: &[u8], dechunked: Option<&[u8]>) -> WholeFlow {
        WholeFlow {
            hidden: None,
            flow: pb::Flow {
                scheme: "https".into(),
                host: "lab.test".into(),
                port: 8443,
                method: "POST".into(),
                target: "/api/x?a=1&b='2'".into(),
                http_version: version.into(),
                ..Default::default()
            },
            request: (head.as_bytes().to_vec(), body.to_vec()),
            request_dechunked: dechunked.map(<[u8]>::to_vec),
            response: None,
        }
    }

    #[test]
    fn urls_keep_non_default_ports_and_absolute_targets() {
        assert_eq!(
            flow_url("http", "a.test", 80, "/x?y=1"),
            "http://a.test/x?y=1"
        );
        assert_eq!(
            flow_url("https", "a.test", 8443, "/"),
            "https://a.test:8443/"
        );
        assert_eq!(flow_url("http", "::1", 8080, "/"), "http://[::1]:8080/");
        assert_eq!(
            flow_url("http", "a.test", 80, "http://b.test/z"),
            "http://b.test/z"
        );
        assert_eq!(
            flow_url("https", "a.test", 443, "a.test:443"),
            "https://a.test/"
        );
    }

    #[test]
    fn curl_repeats_the_request() {
        let w = whole(
            "HTTP/1.1",
            "POST /api/x?a=1&b='2' HTTP/1.1\r\nHost: lab.test:8443\r\n\
             Content-Type: application/json\r\nContent-Length: 9\r\nCookie: s=1\r\n\
             Proxy-Connection: Keep-Alive\r\n\r\n",
            br#"{"a":"b"}"#,
            None,
        );
        assert_eq!(
            curl_command(&w),
            "curl --path-as-is -i -s -k \\\n    -X 'POST' \\\n    \
             -H 'Content-Type: application/json' \\\n    -H 'Cookie: s=1' \\\n    \
             --data-binary '{\"a\":\"b\"}' \\\n    $'https://lab.test:8443/api/x?a=1&b=\\'2\\''"
        );
    }

    #[test]
    fn python_and_powershell_repeat_the_request() {
        let w = whole(
            "HTTP/1.1",
            "POST /api/x HTTP/1.1\r\nHost: lab.test:8443\r\nUser-Agent: t/1\r\n\
             Content-Type: application/json\r\nCookie: a=1\r\nCookie: b=2\r\n\
             X-Q: it's\r\n\r\n",
            b"{\"a\":\"\xff\"}",
            None,
        );
        let py = python_requests(&w);
        assert!(
            py.contains(r"url = 'https://lab.test:8443/api/x?a=1&b=\'2\''"),
            "{py}"
        );
        assert!(py.contains("    'Cookie': 'a=1; b=2',"), "{py}");
        assert!(py.contains(r"    'X-Q': 'it\'s',"), "{py}");
        assert!(py.contains(r#"data = b'{"a":"\xff"}'"#), "{py}");
        assert!(
            py.contains("requests.request('POST', url, headers=headers, data=data, verify=False"),
            "{py}"
        );
        assert!(!py.contains("Host"), "{py}");

        let ps = powershell(&w);
        assert!(ps.contains("-UserAgent 't/1'"), "{ps}");
        assert!(ps.contains("-ContentType 'application/json'"), "{ps}");
        assert!(ps.contains("    'X-Q' = 'it''s'"), "{ps}");
        assert!(ps.contains("$body = [byte[]]@(0x7b,"), "{ps}");
        assert!(
            ps.contains("-Uri 'https://lab.test:8443/api/x?a=1&b=''2'''"),
            "{ps}"
        );
        assert!(!ps.contains("'User-Agent'"), "{ps}");

        let w = whole("HTTP/2", ":method: GET\r\n:path: /\r\n\r\n", b"", None);
        let ps = powershell(&w);
        assert!(
            ps.contains("-HttpVersion 2.0") && !ps.contains("$headers"),
            "{ps}"
        );
        assert!(!python_requests(&w).contains("data="));
        let w = whole("HTTP/1.1", "POST / HTTP/1.1\r\n\r\n", b"a=1&b=2", None);
        assert!(powershell(&w).contains("$body = 'a=1&b=2'"));
    }

    #[test]
    fn curl_handles_h2_chunked_other_hosts_and_nul_bytes() {
        let w = whole(
            "HTTP/2",
            ":method: POST\r\n:path: /\r\n:authority: lab.test:8443\r\nx-a: 1\r\n\r\n",
            b"",
            None,
        );
        let c = curl_command(&w);
        assert!(c.starts_with("curl --path-as-is -i -s -k --http2"), "{c}");
        assert!(!c.contains(":path") && c.contains("-H 'x-a: 1'"), "{c}");

        let w = whole(
            "HTTP/1.1",
            "POST / HTTP/1.1\r\nHost: other.test\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"2\r\nhi\r\n0\r\n\r\n",
            Some(b"hi"),
        );
        let c = curl_command(&w);
        assert!(c.contains("-H 'Host: other.test'"), "{c}");
        assert!(!c.contains("Transfer-Encoding"), "{c}");
        assert!(c.contains("--data-binary 'hi'"), "{c}");

        let w = whole("HTTP/1.1", "POST / HTTP/1.1\r\n\r\n", b"a\x00b", None);
        let c = curl_command(&w);
        assert!(c.starts_with(r"printf 'a\x00b' | curl"), "{c}");
        assert!(c.contains("--data-binary @-"), "{c}");
    }
}
