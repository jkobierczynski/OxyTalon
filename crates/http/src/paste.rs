//! A pasted URL or `curl` command as a request to edit and send: the
//! browser's "Copy as cURL" (bash and Windows cmd), a line from API
//! documentation, or an address.
//!
//! The text is only read. Nothing is run, no variable is filled in, and a
//! command that takes data from a file is refused by name.

use base64::Engine as _;

/// Longest text read.
pub const MAX_TEXT: usize = 10 << 20;

/// What a pasted text asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pasted {
    /// `scheme://host[:port]`.
    pub url: String,
    /// Head and body; with `http2`, a rendered head (`:method: GET`...).
    pub request: Vec<u8>,
    pub http2: bool,
    /// What the text asked for that the request does not carry.
    pub notes: Vec<String>,
}

/// Read a URL or a `curl` command. The error is for the person who pasted.
pub fn read(text: &str) -> Result<Pasted, String> {
    if text.len() > MAX_TEXT {
        return Err(format!("the text is over {} MiB", MAX_TEXT >> 20));
    }
    let text = text.trim();
    let text = text.strip_prefix("$ ").unwrap_or(text).trim_start();
    if text.is_empty() {
        return Err("there is no text; give a URL or a curl command".into());
    }
    let first = text.split_whitespace().next().unwrap_or_default();
    if matches!(first.to_ascii_lowercase().as_str(), "curl" | "curl.exe") {
        return Command::read(&text[first.len()..])?.build();
    }
    let lower = first.to_ascii_lowercase();
    if !text.contains(['\n', '\r', '\t'])
        && !text.contains(" http")
        && (lower.starts_with("http://") || lower.starts_with("https://"))
    {
        let url = Url::read(text)?;
        let headers = vec![
            ("User-Agent".to_string(), "Mozilla/5.0".to_string()),
            ("Accept".to_string(), "*/*".to_string()),
        ];
        return Ok(finish(url, "GET", headers, None, false, false, Vec::new()));
    }
    Err("this is neither a URL (http://... or https://...) nor a curl command".into())
}

struct Url {
    https: bool,
    host: String,
    port: Option<u16>,
    /// Path and query, as written.
    target: String,
    user: Option<String>,
}

impl Url {
    /// Without a scheme it is `http`, as curl has it.
    fn read(s: &str) -> Result<Self, String> {
        let (scheme, rest) = s.split_once("://").unwrap_or(("http", s));
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            other => return Err(format!("{other}:// is not HTTP")),
        };
        let rest = rest.split('#').next().unwrap_or_default();
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        let (user, host_port) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(percent_decode(u)), h),
            None => (None, authority),
        };
        // An IPv6 address has colons of its own, inside brackets.
        let split = match host_port.rfind(']') {
            Some(b) => host_port[b..].find(':').map(|i| b + i),
            None => host_port.find(':'),
        };
        let (host, port) = match split {
            Some(i) => (&host_port[..i], &host_port[i + 1..]),
            None => (host_port, ""),
        };
        let port = match port {
            "" => None,
            p => Some(p.parse().map_err(|_| format!("{p:?} is not a port"))?),
        };
        if host.is_empty() {
            return Err("the URL has no host".into());
        }
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._[]:%".contains(&b))
        {
            return Err(format!(
                "{host:?} is not a host name (write an international one as xn--...)"
            ));
        }
        let mut target = String::new();
        if !path.starts_with('/') {
            target.push('/');
        }
        for b in path.bytes() {
            match b {
                0x21..=0x7e => target.push(b as char),
                _ => target.push_str(&format!("%{b:02X}")),
            }
        }
        Ok(Self {
            https,
            host: host.to_ascii_lowercase(),
            port,
            target,
            user,
        })
    }

    fn authority(&self) -> String {
        match self.port {
            Some(p) if p != if self.https { 443 } else { 80 } => format!("{}:{p}", self.host),
            _ => self.host.clone(),
        }
    }

    fn scheme(&self) -> &'static str {
        if self.https { "https" } else { "http" }
    }

    fn add_query(&mut self, more: &str) {
        if !more.is_empty() {
            self.target.push(match self.target.contains('?') {
                true => '&',
                false => '?',
            });
            self.target.push_str(more);
        }
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .filter(|h| b[i] == b'%' && h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match hex {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// As curl's `--data-urlencode` does it.
fn url_encode(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, &b| {
        match b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            true => s.push(b as char),
            false => s.push_str(&format!("%{b:02X}")),
        }
        s
    })
}

/// The words of a command line, as the shell it was written for makes them.
/// Reading stops where the curl command does (`|`, `;`, `&`, `>`).
fn words(s: &str) -> Result<Vec<Vec<u8>>, String> {
    if s.trim_start().starts_with("^\"") || s.contains(" ^\n") || s.contains(" ^\r\n") {
        return cmd_words(s);
    }
    let b = s.as_bytes();
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    let open = "a quote in the command is not closed";
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        i += 1;
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => {
                out.extend(word.take());
                // A line that did not end in a backslash ends the command.
                if c == b'\n' {
                    break;
                }
            }
            b'|' | b';' | b'&' => break,
            b'>' | b'<' => {
                // `2>/dev/null`: the number belongs to the redirection.
                word = word.filter(|w| !w.iter().all(u8::is_ascii_digit));
                break;
            }
            b'#' if word.is_none() => break,
            b'\\' => match b.get(i) {
                Some(b'\n') => i += 1,
                Some(b'\r') if b.get(i + 1) == Some(&b'\n') => i += 2,
                Some(n) => {
                    word.get_or_insert_default().push(*n);
                    i += 1;
                }
                None => {}
            },
            b'\'' => {
                let n = b[i..].iter().position(|c| *c == b'\'').ok_or(open)?;
                word.get_or_insert_default().extend(&b[i..i + n]);
                i += n + 1;
            }
            b'$' if b.get(i) == Some(&b'\'') => {
                i = ansi_c(b, i + 1, word.get_or_insert_default()).ok_or(open)?;
            }
            b'"' => {
                let w = word.get_or_insert_default();
                loop {
                    let c = *b.get(i).ok_or(open)?;
                    i += 1;
                    match (c, b.get(i)) {
                        (b'"', _) => break,
                        (b'\\', Some(b'\n')) => i += 1,
                        (b'\\', Some(n @ (b'"' | b'\\' | b'$' | b'`'))) => {
                            w.push(*n);
                            i += 1;
                        }
                        _ => w.push(c),
                    }
                }
            }
            c => word.get_or_insert_default().push(c),
        }
    }
    out.extend(word);
    Ok(out)
}

/// A `$'...'` word from `i` on; gives where it ends.
fn ansi_c(b: &[u8], mut i: usize, out: &mut Vec<u8>) -> Option<usize> {
    loop {
        let c = *b.get(i)?;
        i += 1;
        if c == b'\'' {
            return Some(i);
        }
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let e = *b.get(i)?;
        i += 1;
        let digits = |i: &mut usize, radix: u32, most: usize| {
            let n = b[*i..]
                .iter()
                .take(most)
                .take_while(|c| (**c as char).is_digit(radix))
                .count();
            let v = std::str::from_utf8(&b[*i..*i + n]).ok();
            *i += n;
            v.and_then(|v| u32::from_str_radix(v, radix).ok())
        };
        match e {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'e' | b'E' => out.push(27),
            b'f' => out.push(12),
            b'v' => out.push(11),
            b'x' => out.push(digits(&mut i, 16, 2)? as u8),
            b'0'..=b'7' => {
                i -= 1;
                out.push(digits(&mut i, 8, 3)? as u8);
            }
            b'u' | b'U' => {
                let mut v = digits(&mut i, 16, if e == b'u' { 4 } else { 8 })?;
                // Chrome writes characters past U+FFFF as two halves.
                if (0xd800..0xdc00).contains(&v) && b.get(i..i + 2) == Some(b"\\u") {
                    i += 2;
                    let low = digits(&mut i, 16, 4)?;
                    v = 0x10000 + ((v - 0xd800) << 10) + (low.wrapping_sub(0xdc00) & 0x3ff);
                }
                let c = char::from_u32(v).unwrap_or(char::REPLACEMENT_CHARACTER);
                out.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            other => out.push(other),
        }
    }
}

/// The words of a Windows cmd line: `^` takes the next character as it is,
/// then quotes and backslashes as the C runtime reads them.
fn cmd_words(s: &str) -> Result<Vec<Vec<u8>>, String> {
    let s = s.replace("\r\n", "\n");
    let mut line = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '^' => match chars.next() {
                Some('\n') => line.extend(chars.next()),
                Some(c) => line.push(c),
                None => {}
            },
            '\n' => break,
            c => line.push(c),
        }
    }
    let b = line.as_bytes();
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    let mut quoted = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                let n = b[i..].iter().take_while(|c| **c == b'\\').count();
                i += n;
                let w = word.get_or_insert_default();
                if b.get(i) == Some(&b'"') {
                    w.extend(std::iter::repeat_n(b'\\', n / 2));
                    if n % 2 == 1 {
                        w.push(b'"');
                        i += 1;
                    }
                } else {
                    w.extend(std::iter::repeat_n(b'\\', n));
                }
                continue;
            }
            b'"' if quoted && b.get(i + 1) == Some(&b'"') => {
                word.get_or_insert_default().push(b'"');
                i += 1;
            }
            b'"' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            b' ' | b'\t' | b'\n' if !quoted => out.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
        i += 1;
    }
    if quoted {
        return Err("a quote in the command is not closed".into());
    }
    out.extend(word);
    Ok(out)
}

/// Options that change how curl works or what it prints, not the request.
const QUIET_FLAGS: &[&str] = &[
    "silent",
    "show-error",
    "verbose",
    "include",
    "location",
    "location-trusted",
    "insecure",
    "fail",
    "fail-with-body",
    "fail-early",
    "no-buffer",
    "remote-name",
    "remote-header-name",
    "remote-name-all",
    "progress-bar",
    "no-progress-meter",
    "globoff",
    "path-as-is",
    "create-dirs",
    "ipv4",
    "ipv6",
    "tcp-nodelay",
    "tcp-fastopen",
    "no-keepalive",
    "no-sessionid",
    "junk-session-cookies",
    "disable",
    "styled-output",
    "raw",
    "basic",
    "ssl-reqd",
    "tlsv1",
    "tlsv1.0",
    "tlsv1.1",
    "tlsv1.2",
    "tlsv1.3",
    "sslv2",
    "sslv3",
    "http0.9",
    "parallel",
    "post301",
    "post302",
    "post303",
    "compressed-ssh",
];

/// The same, with a value.
const QUIET_VALUES: &[&str] = &[
    "output",
    "output-dir",
    "max-time",
    "connect-timeout",
    "retry",
    "retry-delay",
    "retry-max-time",
    "max-redirs",
    "write-out",
    "cookie-jar",
    "dump-header",
    "stderr",
    "trace",
    "trace-ascii",
    "limit-rate",
    "speed-time",
    "speed-limit",
    "keepalive-time",
    "max-filesize",
    "expect100-timeout",
];

/// Options the request cannot carry but a person should know of.
const NOTED_VALUES: &[&str] = &[
    "proxy",
    "proxy-user",
    "proxy-header",
    "preproxy",
    "socks4",
    "socks4a",
    "socks5",
    "socks5-hostname",
    "noproxy",
    "resolve",
    "connect-to",
    "interface",
    "local-port",
    "dns-servers",
    "doh-url",
    "unix-socket",
    "cert",
    "cert-type",
    "key",
    "key-type",
    "pass",
    "cacert",
    "capath",
    "ciphers",
    "tls13-ciphers",
    "tls-max",
    "curves",
    "pinnedpubkey",
    "aws-sigv4",
];

const NOTED_FLAGS: &[&str] = &["digest", "ntlm", "negotiate", "anyauth"];

fn long_name(short: char) -> Option<&'static str> {
    Some(match short {
        'X' => "request",
        'H' => "header",
        'd' => "data",
        'G' => "get",
        'I' => "head",
        'u' => "user",
        'A' => "user-agent",
        'e' => "referer",
        'b' => "cookie",
        'F' => "form",
        'T' => "upload-file",
        'K' => "config",
        'r' => "range",
        '0' => "http1.0",
        's' => "silent",
        'S' => "show-error",
        'v' => "verbose",
        'i' => "include",
        'L' => "location",
        'k' => "insecure",
        'f' => "fail",
        'N' => "no-buffer",
        'O' => "remote-name",
        'J' => "remote-header-name",
        '#' => "progress-bar",
        'g' => "globoff",
        '4' => "ipv4",
        '6' => "ipv6",
        'j' => "junk-session-cookies",
        'q' => "disable",
        '1' => "tlsv1",
        'Z' => "parallel",
        'o' => "output",
        'm' => "max-time",
        'w' => "write-out",
        'c' => "cookie-jar",
        'D' => "dump-header",
        'Y' => "speed-limit",
        'y' => "speed-time",
        'x' => "proxy",
        'U' => "proxy-user",
        'E' => "cert",
        _ => return None,
    })
}

const VALUES: &[&str] = &[
    "url",
    "request",
    "header",
    "data",
    "data-ascii",
    "data-binary",
    "data-raw",
    "data-urlencode",
    "json",
    "url-query",
    "user",
    "oauth2-bearer",
    "user-agent",
    "referer",
    "cookie",
    "form",
    "form-string",
    "range",
    "request-target",
    "upload-file",
    "config",
];

#[derive(Default)]
struct Command {
    urls: Vec<String>,
    method: Option<String>,
    /// `-H` as given, in order.
    headers: Vec<String>,
    data: Option<Vec<u8>>,
    json: bool,
    form: Vec<(String, bool)>,
    query: Vec<String>,
    get: bool,
    head: bool,
    http10: bool,
    http2: bool,
    compressed: bool,
    user: Option<String>,
    bearer: Option<String>,
    agent: Option<String>,
    referer: Option<String>,
    cookies: Vec<String>,
    range: Option<String>,
    target: Option<String>,
    notes: Vec<String>,
}

fn text(b: Vec<u8>) -> Result<String, String> {
    String::from_utf8(b)
        .map_err(|_| "an option outside the body holds bytes that are no text".into())
}

fn from_file(option: &str, file: &str) -> String {
    format!(
        "--{option} reads the file {file:?}, which is not read here: put its contents in the \
         command, or paste the command without it and add the body yourself"
    )
}

impl Command {
    fn read(line: &str) -> Result<Self, String> {
        let mut c = Self::default();
        let mut it = words(line)?.into_iter();
        let mut only_urls = false;
        while let Some(word) = it.next() {
            if only_urls || !word.starts_with(b"-") || word == b"-" {
                c.urls.push(text(word)?);
                continue;
            }
            if word == b"--" {
                only_urls = true;
                continue;
            }
            if let Some(name) = word.strip_prefix(b"--") {
                let name = text(name.to_vec())?;
                if takes_value(&name) {
                    let v = it.next().ok_or(format!("--{name} needs a value"))?;
                    c.option(&name, v)?;
                } else if !c.flag(&name)? {
                    break;
                }
                continue;
            }
            // `-sSX POST`, `-XPOST`: flags, then maybe one with its value.
            let mut rest = &word[1..];
            while let Some((&short, more)) = rest.split_first() {
                rest = more;
                let name = long_name(short as char).ok_or(format!(
                    "the curl option -{} is not known here",
                    short as char
                ))?;
                if takes_value(name) {
                    let v = match rest.is_empty() {
                        true => it
                            .next()
                            .ok_or(format!("-{} needs a value", short as char))?,
                        false => rest.to_vec(),
                    };
                    c.option(name, v)?;
                    break;
                }
                c.flag(name)?;
            }
        }
        Ok(c)
    }

    /// Whether to read on.
    fn flag(&mut self, name: &str) -> Result<bool, String> {
        match name {
            "get" => self.get = true,
            "head" => self.head = true,
            "compressed" => self.compressed = true,
            "http1.0" => (self.http10, self.http2) = (true, false),
            "http1.1" => (self.http10, self.http2) = (false, false),
            "http2" | "http2-prior-knowledge" => (self.http10, self.http2) = (false, true),
            "http3" | "http3-only" => {
                self.http2 = true;
                self.notes
                    .push("HTTP/3 was asked for; this is HTTP/2".into());
            }
            "next" => {
                self.notes
                    .push("only the request before --next was taken".into());
                return Ok(false);
            }
            n if QUIET_FLAGS.contains(&n) => {}
            n if NOTED_FLAGS.contains(&n) => self.notes.push(format!("--{n} was left out")),
            n if n.starts_with("no-") && QUIET_FLAGS.contains(&&n[3..]) => {}
            n => return Err(format!("the curl option --{n} is not known here")),
        }
        Ok(true)
    }

    fn option(&mut self, name: &str, value: Vec<u8>) -> Result<(), String> {
        let add = |data: &mut Option<Vec<u8>>, more: &[u8], sep: &str| match data {
            Some(d) => {
                d.extend(sep.as_bytes());
                d.extend(more);
            }
            None => *data = Some(more.to_vec()),
        };
        if matches!(name, "data" | "data-ascii" | "data-binary" | "json")
            && let Some(f) = value.strip_prefix(b"@")
        {
            return Err(from_file(name, &String::from_utf8_lossy(f)));
        }
        match name {
            "data" | "data-ascii" | "data-binary" | "data-raw" => {
                add(&mut self.data, &value, "&");
                return Ok(());
            }
            "json" => {
                self.json = true;
                add(&mut self.data, &value, "");
                return Ok(());
            }
            n if QUIET_VALUES.contains(&n) => return Ok(()),
            _ => {}
        }
        let v = text(value)?;
        match name {
            "url" => self.urls.push(v),
            "request" => self.method = Some(v),
            "header" => match v.strip_prefix('@') {
                Some(f) => return Err(from_file(name, f)),
                None => self.headers.push(v),
            },
            "data-urlencode" => add(&mut self.data, encoded(name, &v)?.as_bytes(), "&"),
            "url-query" => self.query.push(match v.strip_prefix('+') {
                Some(raw) => raw.to_string(),
                None => encoded(name, &v)?,
            }),
            "user" => self.user = Some(v),
            "oauth2-bearer" => self.bearer = Some(v),
            "user-agent" => self.agent = Some(v),
            "referer" => self.referer = Some(v.trim_end_matches(";auto").to_string()),
            "cookie" if v.contains('=') => self.cookies.push(v),
            "cookie" if v.is_empty() => {}
            "cookie" | "upload-file" | "config" => return Err(from_file(name, &v)),
            "form" => {
                let (_, value) = v
                    .split_once('=')
                    .ok_or(format!("--form {v:?} is not name=value"))?;
                if let Some(f) = value.strip_prefix(['@', '<']) {
                    return Err(from_file(name, f));
                }
                self.form.push((v, false));
            }
            "form-string" if v.contains('=') => self.form.push((v, true)),
            "form-string" => return Err(format!("--form-string {v:?} is not name=value")),
            "range" => self.range = Some(v),
            "request-target" => self.target = Some(v),
            _ => self.notes.push(format!("--{name} was left out")),
        }
        Ok(())
    }

    fn build(mut self) -> Result<Pasted, String> {
        let mut urls = std::mem::take(&mut self.urls).into_iter();
        let mut url = Url::read(&urls.next().ok_or("the curl command has no URL")?)?;
        if urls.next().is_some() {
            self.notes.push("only the first URL was taken".into());
        }
        for q in &self.query {
            url.add_query(q);
        }
        if self.get
            && let Some(d) = self.data.take()
        {
            url.add_query(&String::from_utf8_lossy(&d));
        }
        if self.data.is_some() && !self.form.is_empty() {
            return Err("the command has both --data and --form; curl refuses that too".into());
        }
        let mut body = self.data.take();
        let mut content_type = body.is_some().then(|| {
            match self.json {
                true => "application/json",
                false => "application/x-www-form-urlencoded",
            }
            .to_string()
        });
        if !self.form.is_empty() {
            let (b, t) = multipart(&self.form);
            (body, content_type) = (Some(b), Some(t));
        }

        // What curl sends by itself, unless a -H says otherwise.
        let mut own: Vec<(&str, String)> = Vec::new();
        let user = self.user.or(url.user.take());
        if let Some(u) = user {
            let u = if u.contains(':') { u } else { format!("{u}:") };
            let b64 = base64::engine::general_purpose::STANDARD.encode(u);
            own.push(("Authorization", format!("Basic {b64}")));
        } else if let Some(t) = self.bearer {
            own.push(("Authorization", format!("Bearer {t}")));
        }
        own.extend(self.range.map(|r| ("Range", format!("bytes={r}"))));
        own.push(("User-Agent", self.agent.unwrap_or("curl/8.0".into())));
        let accept = if self.json { "application/json" } else { "*/*" };
        own.push(("Accept", accept.into()));
        if self.compressed {
            own.push(("Accept-Encoding", "gzip, deflate, br, zstd".into()));
        }
        own.extend(self.referer.map(|r| ("Referer", r)));
        if !self.cookies.is_empty() {
            own.push(("Cookie", self.cookies.join("; ")));
        }
        own.extend(content_type.map(|t| ("Content-Type", t)));

        let mut given: Vec<(String, Option<String>)> = Vec::new();
        for h in &self.headers {
            match (h.split_once(':'), h.strip_suffix(';')) {
                (Some((n, v)), _) if v.trim().is_empty() => given.push((n.trim().into(), None)),
                (Some((n, v)), _) => {
                    given.push((n.trim().into(), Some(v.trim_start_matches(' ').into())));
                }
                (None, Some(n)) => given.push((n.trim().into(), Some(String::new()))),
                (None, None) => self.notes.push(format!("the header {h:?} was left out")),
            }
        }
        let is_given = |n: &str| given.iter().any(|(g, _)| g.eq_ignore_ascii_case(n));
        let mut headers: Vec<(String, String)> = own
            .into_iter()
            .filter(|(n, v)| !is_given(n) && !v.is_empty())
            .map(|(n, v)| (n.to_string(), v))
            .collect();
        headers.extend(given.into_iter().filter_map(|(n, v)| Some((n, v?))));

        let method = match (&self.method, self.head, &body) {
            (Some(m), ..) => m.clone(),
            (None, true, _) => "HEAD".into(),
            (None, _, Some(_)) => "POST".into(),
            _ => "GET".into(),
        };
        if method.is_empty() || method.contains(|c: char| c.is_whitespace() || c.is_control()) {
            return Err(format!("{method:?} is not a method"));
        }
        if let Some(t) = self.target {
            url.target = t;
        }
        let (http10, http2) = (self.http10, self.http2);
        Ok(finish(
            url, &method, headers, body, http10, http2, self.notes,
        ))
    }
}

fn takes_value(name: &str) -> bool {
    [VALUES, QUIET_VALUES, NOTED_VALUES]
        .iter()
        .any(|l| l.contains(&name))
}

/// `content`, `=content` or `name=content`, with the content encoded.
fn encoded(option: &str, v: &str) -> Result<String, String> {
    match v.find(['=', '@']) {
        Some(i) if v.as_bytes()[i] == b'@' => Err(from_file(option, &v[i + 1..])),
        Some(0) => Ok(url_encode(&v.as_bytes()[1..])),
        Some(i) => Ok(format!(
            "{}={}",
            &v[..i],
            url_encode(&v.as_bytes()[i + 1..])
        )),
        None => Ok(url_encode(v.as_bytes())),
    }
}

fn multipart(parts: &[(String, bool)]) -> (Vec<u8>, String) {
    let mut n = 0;
    let boundary = loop {
        let b = format!("----OxyTalonBoundary{n:04}");
        if !parts.iter().any(|(p, _)| p.contains(&b)) {
            break b;
        }
        n += 1;
    };
    let mut body = String::new();
    for (part, literal) in parts {
        let (name, mut value) = part.split_once('=').unwrap_or((part, ""));
        let mut extra = String::new();
        if !literal {
            let (mut kind, mut filename) = (None, None);
            // `value;type=text/plain;filename=a.txt`, from the end.
            while let Some((before, last)) = value.rsplit_once(';') {
                match last.trim_start().split_once('=') {
                    Some(("type", t)) => kind = Some(t),
                    Some(("filename", f)) => filename = Some(f.trim_matches('"')),
                    _ => break,
                }
                value = before;
            }
            if let Some(f) = filename {
                extra += &format!("; filename=\"{}\"", f.replace('"', "%22"));
            }
            if let Some(t) = kind {
                extra += &format!("\r\nContent-Type: {t}");
            }
            if value.len() > 1 && value.starts_with('"') && value.ends_with('"') {
                value = &value[1..value.len() - 1];
            }
        }
        let name = name.replace('"', "%22");
        body += &format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"{extra}\r\n\r\n{value}\r\n"
        );
    }
    body += &format!("--{boundary}--\r\n");
    (
        body.into_bytes(),
        format!("multipart/form-data; boundary={boundary}"),
    )
}

/// Put the request together.
fn finish(
    url: Url,
    method: &str,
    mut headers: Vec<(String, String)>,
    mut body: Option<Vec<u8>>,
    http10: bool,
    http2: bool,
    notes: Vec<String>,
) -> Pasted {
    let find =
        |hs: &[(String, String)], n: &str| hs.iter().position(|(h, _)| h.eq_ignore_ascii_case(n));
    let authority = match find(&headers, "host") {
        Some(i) => headers.remove(i).1,
        None => url.authority(),
    };
    let chunked = find(&headers, "transfer-encoding").is_some();
    if let Some(b) = &mut body {
        if chunked && !http2 {
            let mut framed = Vec::new();
            if !b.is_empty() {
                framed.extend(format!("{:x}\r\n", b.len()).as_bytes());
                framed.extend(&*b);
                framed.extend(b"\r\n");
            }
            framed.extend(b"0\r\n\r\n");
            *b = framed;
        } else if find(&headers, "content-length").is_none() {
            headers.push(("Content-Length".into(), b.len().to_string()));
        }
    }
    let mut head = match http2 {
        true => {
            // HTTP/2 has no connection headers and lower-case names only.
            headers.retain(|(n, _)| {
                !["connection", "keep-alive", "transfer-encoding", "upgrade"]
                    .contains(&n.to_ascii_lowercase().as_str())
            });
            format!(
                ":method: {method}\r\n:scheme: {}\r\n:authority: {authority}\r\n:path: {}\r\n",
                url.scheme(),
                url.target
            )
        }
        false => format!(
            "{method} {} HTTP/1.{}\r\nHost: {authority}\r\n",
            url.target,
            if http10 { 0 } else { 1 }
        ),
    };
    for (n, v) in &headers {
        match http2 {
            true => head += &format!("{}: {v}\r\n", n.to_ascii_lowercase()),
            false => head += &format!("{n}: {v}\r\n"),
        }
    }
    head += "\r\n";
    let mut request = head.into_bytes();
    request.extend(body.unwrap_or_default());
    let port = url.port.unwrap_or(if url.https { 443 } else { 80 });
    Pasted {
        url: format!("{}://{}:{port}", url.scheme(), url.host),
        request,
        http2,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> (String, String) {
        let p = read(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        (p.url, String::from_utf8(p.request).unwrap())
    }

    #[test]
    fn a_url_is_a_get() {
        let (url, r) = ok("  https://Shop.test/a b/../c?q=1&x={2}#frag\n");
        assert_eq!(url, "https://shop.test:443");
        assert_eq!(
            r,
            "GET /a%20b/../c?q=1&x={2} HTTP/1.1\r\nHost: shop.test\r\n\
             User-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"
        );
    }

    #[test]
    fn addresses_ports_and_what_is_no_url() {
        let (url, r) = ok("http://[::1]:8080");
        assert_eq!(url, "http://[::1]:8080");
        assert!(
            r.starts_with("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n"),
            "{r}"
        );
        assert!(r.ends_with("\r\n\r\n"));
        let (_, r) = ok("https://a.test:443?x=1");
        assert!(
            r.starts_with("GET /?x=1 HTTP/1.1\r\nHost: a.test\r\n"),
            "{r}"
        );
        for bad in [
            "",
            "hello",
            "a.test/x",
            "ftp://a.test/",
            "https://",
            "https://a.test:99999/",
            "https://a.test/ https://b.test/",
            "https://é.test/",
            "printf x | curl a.test",
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_browsers_bash_command() {
        let (url, r) = ok("curl 'https://api.acme.test/v1/users?id=7' \\\n  \
             -X 'PUT' \\\n  -H 'accept: application/json' \\\n  \
             -H 'content-type: application/json' \\\n  -b 'sid=abc; t=1' \\\n  \
             -H 'user-agent: Mozilla/5.0 (X11)' \\\n  \
             --data-raw $'{\"n\":\"it\\'s \\u00e9 \\ud83d\\ude00\\\\n\"}' \\\n  --compressed --insecure ;");
        assert_eq!(url, "https://api.acme.test:443");
        let body = "{\"n\":\"it's é 😀\\n\"}";
        assert_eq!(
            r,
            format!(
                "PUT /v1/users?id=7 HTTP/1.1\r\nHost: api.acme.test\r\n\
                 Accept-Encoding: gzip, deflate, br, zstd\r\nCookie: sid=abc; t=1\r\n\
                 accept: application/json\r\ncontent-type: application/json\r\n\
                 user-agent: Mozilla/5.0 (X11)\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        );
    }

    #[test]
    fn a_browsers_windows_command() {
        let (url, r) = ok("curl ^\"https://acme.test/a?b=1^&c=%^20d^\" ^\r\n  \
             -H ^\"x-q: say ^\\^\"hi^\\^\"^\" ^\r\n  --data-raw ^\"one^\r\n\r\ntwo^\"");
        assert_eq!(url, "https://acme.test:443");
        assert!(r.starts_with("POST /a?b=1&c=%20d HTTP/1.1\r\n"), "{r}");
        assert!(r.contains("\r\nx-q: say \"hi\"\r\n"), "{r}");
        assert!(r.ends_with("\r\n\r\none\ntwo"), "{r:?}");
    }

    #[test]
    fn options_make_the_request_curl_would_send() {
        let (url, r) = ok("$ curl -sSLXPATCH -u bob:pw -d a=1 -d b=2 a.test/x 2>/dev/null | jq .");
        assert_eq!(url, "http://a.test:80");
        assert_eq!(
            r,
            "PATCH /x HTTP/1.1\r\nHost: a.test\r\nAuthorization: Basic Ym9iOnB3\r\n\
             User-Agent: curl/8.0\r\nAccept: */*\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=1&b=2"
        );
        let (_, r) =
            ok("curl -G a.test/s?x=1 --data-urlencode 'q=a b&c' -A '' -H Accept: -H 'X-E;'");
        assert_eq!(
            r,
            "GET /s?x=1&q=a%20b%26c HTTP/1.1\r\nHost: a.test\r\nX-E: \r\n\r\n"
        );
        let (_, r) = ok("curl -I --http1.0 \"https://u:p%40@a.test\"");
        assert!(
            r.starts_with("HEAD / HTTP/1.0\r\n") && r.contains("Basic dTpwQA=="),
            "{r}"
        );
        let (_, r) = ok("curl a.test --json '{\"a\":1}'");
        assert!(r.contains("Content-Type: application/json\r\n") && r.starts_with("POST"));
        let (_, r) = ok("curl a.test -d hello -H 'Transfer-Encoding: chunked' -H 'Host: b.test'");
        assert!(r.contains("Host: b.test\r\n") && r.ends_with("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"));
        assert!(!r.contains("Content-Length"));
        let (_, r) =
            ok("curl a.test -F 'f=hi;type=text/html;filename=a.txt' --form-string 'g=@x;type=y'");
        assert!(
            r.contains("name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/html\r\n\r\nhi\r\n"),
            "{r}"
        );
        assert!(r.contains("name=\"g\"\r\n\r\n@x;type=y\r\n"), "{r}");
    }

    #[test]
    fn http2_is_a_rendered_head() {
        let p =
            read("curl --http2 -H 'X-A: 1' -H 'Connection: close' https://a.test/x -d z").unwrap();
        assert!(p.http2);
        let r = String::from_utf8(p.request).unwrap();
        assert!(
            r.starts_with(":method: POST\r\n:scheme: https\r\n:authority: a.test\r\n:path: /x\r\n"),
            "{r}"
        );
        assert!(
            r.contains("\r\nx-a: 1\r\n") && !r.contains("connection"),
            "{r}"
        );
    }

    #[test]
    fn files_are_never_read_and_unknown_options_are_named() {
        for (cmd, says) in [
            ("curl a.test -d @/etc/passwd", "/etc/passwd"),
            ("curl a.test --data-binary @body.bin", "body.bin"),
            ("curl a.test --data-urlencode q@f", "\"f\""),
            ("curl a.test -b cookies.txt", "cookies.txt"),
            ("curl a.test -F up=@a.png", "a.png"),
            ("curl a.test -T x", "\"x\""),
            ("curl -K conf", "conf"),
            ("curl a.test -H @h", "\"h\""),
            ("curl a.test --frobnicate", "--frobnicate"),
            ("curl a.test -?", "-?"),
            ("curl a.test -H", "needs a value"),
            ("curl 'a.test", "not closed"),
            ("curl -s", "no URL"),
        ] {
            let e = read(cmd).unwrap_err();
            assert!(e.contains(says), "{cmd}: {e}");
        }
        // Data that only looks like a file, and a variable, are what they are.
        let (_, r) = ok("curl a.test --data-raw @x -H \"A: $HOME `id`\"");
        assert!(
            r.ends_with("\r\n\r\n@x") && r.contains("A: $HOME `id`\r\n"),
            "{r}"
        );
        let p = read("curl -x http://p:1 --digest a.test b.test").unwrap();
        assert_eq!(p.notes.len(), 3, "{:?}", p.notes);
    }

    #[test]
    fn our_own_copy_as_curl_reads_back() {
        let head = b"POST /p?x=1 HTTP/1.1\r\nHost: a.test\r\nX-Q: it's\r\n\
                     Accept: a/b\r\nUser-Agent: z\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\n";
        let cmd = crate::curl::command(&crate::curl::Request {
            scheme: "https",
            host: "a.test",
            port: 443,
            http_version: "HTTP/1.1",
            method: "POST",
            target: "/p?x=1",
            head,
            body: b"@it's\n",
            dechunked: false,
        });
        let (url, r) = ok(&cmd);
        assert_eq!(url, "https://a.test:443");
        for part in ["POST /p?x=1 ", "X-Q: it's\r\n", "\r\n\r\n@it's\n"] {
            assert!(r.contains(part), "{cmd}\n{r}");
        }
    }
}
