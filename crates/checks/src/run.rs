//! Running one template against one target.
//!
//! Adapted from brainproxy's `crates/core/src/checks/rule.rs`
//! (https://github.com/r4nd0mth1ngs/brainproxy, Apache-2.0, Copyright 2026 the
//! brainproxy authors). Changes: requests go through a caller-supplied
//! [`Transport`] instead of brainproxy's scan context, redirects and the
//! cookie jar are handled here (a redirect is just another request through
//! the transport, so the caller's scope checks apply to it), named extractor
//! values carry over to later requests, more parts are supported, and the
//! result is a list of [`Match`]es rather than alerts. The OOB, passive and
//! insertion-point code is not ported.
//!
//! Nothing here does I/O: [`Transport::send`] is the only way out.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use serde::Serialize;

use crate::Template;
use crate::dsl::{self, Value};
use crate::parse::{
    Block, ExtractKind, Extractor, MatchKind, Matcher, NESTED, PLACEHOLDER, Part, RANDSTR, TRegex,
    json_path, numbered,
};

/// The User-Agent of template requests (a template's own header wins).
pub const USER_AGENT: &str = "Mozilla/5.0 (compatible; OxyTalon templates)";
/// Response bodies are matched up to this many bytes.
pub const MATCH_BODY_MAX: usize = 4 << 20;
/// Extracted values kept per extractor and response.
const EXTRACT_MAX: usize = 20;

/// Where a template runs: an origin and a base path. `{{BaseURL}}` is the
/// origin and the path; `{{RootURL}}` is the origin.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Target {
    /// `http` or `https`.
    pub scheme: String,
    /// Lower case; an IPv6 address without brackets.
    pub host: String,
    pub port: u16,
    /// The path of the URL given, without a trailing `/` (empty for the root).
    pub path: String,
}

impl Target {
    /// Parses `http(s)://host[:port][/path]`; the query and fragment are dropped.
    pub fn parse(url: &str) -> Result<Target, String> {
        let (t, _) = split_url(url.trim())?;
        Ok(t)
    }

    fn default_port(&self) -> bool {
        matches!(
            (self.scheme.as_str(), self.port),
            ("http", 80) | ("https", 443)
        )
    }

    fn host_text(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// `Host` header value: the host, with the port when not the default.
    pub fn host_header(&self) -> String {
        if self.default_port() {
            self.host_text()
        } else {
            format!("{}:{}", self.host_text(), self.port)
        }
    }

    /// `scheme://host[:port]`.
    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.host_header())
    }

    /// The origin plus the base path.
    pub fn base_url(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }

    /// The same origin with an empty path.
    pub fn root(&self) -> Target {
        Target {
            path: String::new(),
            ..self.clone()
        }
    }
}

/// Splits an absolute http(s) URL into its target (path without the
/// trailing `/`) and its request target (path and query as written).
fn split_url(url: &str) -> Result<(Target, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("{url:?} is not an absolute URL"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("{url:?}: only http and https URLs"));
    }
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or_else(|| format!("{url:?}: bad IPv6 host"))?;
        (h.to_string(), after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (authority.to_string(), None),
        }
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b))
    {
        return Err(format!("{url:?}: bad host"));
    }
    let port = match port {
        Some("") | None => {
            if scheme == "https" {
                443
            } else {
                80
            }
        }
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("{url:?}: bad port"))?,
    };
    let rt = request_target(tail);
    let path = tail
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    Ok((
        Target {
            scheme,
            host,
            port,
            path,
        },
        rt,
    ))
}

/// The path and query as written, like Nuclei: `..`, `%2e` and `\` segments
/// are sent, not resolved (path-traversal checks depend on them). Only bytes
/// that can't appear in a request line are escaped; the fragment is dropped.
fn request_target(tail: &str) -> String {
    let tail = tail.split('#').next().unwrap_or("");
    let mut out = String::new();
    if !tail.starts_with(['/', '\\']) {
        out.push('/');
    }
    for b in tail.bytes() {
        if b.is_ascii_graphic() {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// One request a template sends: raw HTTP/1.1 bytes for an origin.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Request {
    /// The origin it goes to (`path` empty).
    pub target: Target,
    pub method: String,
    /// The URL, for display.
    pub url: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    /// The template's own timeout for it (`@timeout`).
    #[serde(skip)]
    pub timeout: Option<Duration>,
}

/// A response as the template sees it.
#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    /// Status line and headers, CRLF separated, as text.
    pub head: String,
    pub headers: Vec<(String, String)>,
    /// The body with transfer and content codings undone.
    pub body: Vec<u8>,
    pub duration: Duration,
    /// The caller's id for the recorded exchange (a flow).
    pub flow_id: Option<i64>,
}

impl Response {
    /// Builds a response from an HTTP/1.x head (status line and headers).
    pub fn new(head: &[u8], body: Vec<u8>, duration: Duration, flow_id: Option<i64>) -> Self {
        let head = String::from_utf8_lossy(head)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r'));
        let status = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        let mut body = body;
        body.truncate(MATCH_BODY_MAX);
        Response {
            status,
            head,
            headers,
            body,
            duration,
            flow_id,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn head_text(&self) -> String {
        format!("{}\r\n\r\n", self.head)
    }
}

/// Why a request was not answered.
#[derive(Debug, Clone, PartialEq)]
pub enum SendError {
    /// Scope refused it; nothing was sent.
    Refused(String),
    /// Connection error or timeout.
    Failed(String),
    /// The run must end now (cancelled, request cap reached).
    Stopped,
}

/// Sends a template's requests. The only way a template reaches the network.
pub trait Transport: Sync {
    fn send(&self, req: &Request) -> impl Future<Output = Result<Response, SendError>> + Send;
}

/// What a match points at.
#[derive(Debug, Clone, Serialize)]
pub struct MatchEvidence {
    /// `body`, `header`, `all`, ... (the matcher's part).
    pub part: String,
    pub text: String,
}

/// A template matched a response.
#[derive(Debug, Clone, Serialize)]
pub struct Match {
    /// The request block (0-based).
    pub block: usize,
    /// Names of the matchers that held (named ones only).
    pub matcher_names: Vec<String>,
    pub extracted: Vec<String>,
    pub evidence: Option<MatchEvidence>,
    /// The request whose response matched (the last one with req-condition).
    pub request: Request,
    pub status: u16,
    pub flow_id: Option<i64>,
    /// Payload values of the combination (`name=value`).
    pub payloads: Vec<(String, String)>,
    /// The match would not hold without a version comparison
    /// (`compare_versions`): it shows which version runs, not that the
    /// vulnerability is there.
    pub version_only: bool,
}

/// One run's outcome.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RunReport {
    pub matches: Vec<Match>,
    /// Answered requests (redirects included).
    pub sent: u64,
    pub refused: u64,
    pub failed: u64,
    /// Requests not built because a placeholder had no value.
    pub unbuilt: u64,
    /// The transport stopped the run.
    pub stopped: bool,
}

fn rand_alnum(n: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(n);
    while out.len() < n {
        let v = dsl::rand_u64();
        for b in v.to_le_bytes() {
            if out.len() < n {
                out.push(CHARS[b as usize % CHARS.len()] as char);
            }
        }
    }
    out
}

/// Nuclei's input-derived variables.
fn builtins(t: &Target) -> HashMap<String, String> {
    let file = t.path.rsplit('/').next().unwrap_or("").to_string();
    let labels: Vec<&str> = t.host.split('.').collect();
    let ip = t.host.parse::<std::net::IpAddr>().is_ok();
    let (tld, dn, sd) = if ip || labels.len() < 2 {
        (String::new(), t.host.clone(), String::new())
    } else {
        let n = labels.len();
        (
            labels[n - 1].to_string(),
            labels[n - 2].to_string(),
            labels[..n - 2].join("."),
        )
    };
    let rdn = if tld.is_empty() {
        t.host.clone()
    } else {
        format!("{dn}.{tld}")
    };
    HashMap::from([
        ("BaseURL".into(), t.base_url()),
        ("RootURL".into(), t.origin()),
        ("Hostname".into(), t.host_header()),
        ("Host".into(), t.host.clone()),
        ("Port".into(), t.port.to_string()),
        ("Path".into(), t.path.clone()),
        ("File".into(), file),
        ("Scheme".into(), t.scheme.clone()),
        ("FQDN".into(), t.host.clone()),
        ("RDN".into(), rdn),
        ("DN".into(), dn),
        ("TLD".into(), tld),
        ("SD".into(), sd),
    ])
}

/// Fills `{{name}}` and `{{expression}}` placeholders. None when one needs a
/// value that isn't available (an extractor that matched nothing): like
/// Nuclei, such a request is not sent.
fn subst(text: &str, vars: &HashMap<String, String>) -> Option<String> {
    // Nested placeholders (`{{base64({{rand}})}}`): the inner value goes into
    // the outer expression as a string literal.
    let mut owned;
    let mut text = text;
    for _ in 0..8 {
        let Some(c) = NESTED.captures(text) else {
            break;
        };
        let g = c.get(1)?.range();
        let v = placeholder(&c[2], vars)?;
        let lit = format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""));
        owned = format!("{}{lit}{}", &text[..g.start], &text[g.end..]);
        text = &owned;
    }
    let mut missing = false;
    let out = PLACEHOLDER.replace_all(text, |c: &regex::Captures| {
        placeholder(&c[1], vars).unwrap_or_else(|| {
            missing = true;
            String::new()
        })
    });
    (!missing).then(|| out.into_owned())
}

/// The value of one placeholder: a variable, or a DSL expression over them.
fn placeholder(name: &str, vars: &HashMap<String, String>) -> Option<String> {
    vars.get(name).cloned().or_else(|| {
        let env = |name: &str| vars.get(name).map(|v| Value::Str(v.clone()));
        dsl::parse(name).ok()?.eval(&env).map(Value::into_string)
    })
}

/// A DSL expression with the placeholders in its strings filled
/// (`contains(body, '{{randstr}}')`). One without a value stays as written.
fn fill_dsl<'e>(
    e: &'e dsl::Expr,
    vars: &HashMap<String, String>,
) -> std::borrow::Cow<'e, dsl::Expr> {
    let mut strings = Vec::new();
    e.strings(&mut strings);
    if !strings.iter().any(|s| PLACEHOLDER.is_match(s)) {
        return std::borrow::Cow::Borrowed(e);
    }
    let fill = |s: &str| {
        PLACEHOLDER
            .replace_all(s, |c: &regex::Captures| {
                placeholder(&c[1], vars).unwrap_or_else(|| c[0].to_string())
            })
            .into_owned()
    };
    std::borrow::Cow::Owned(e.filled(&fill))
}

/// Adds a `randstr*` value for every such placeholder in the template.
fn add_randstr(t: &Template, vars: &mut HashMap<String, String>) {
    let mut texts: Vec<&str> = t.variables.iter().map(|(_, v)| v.as_str()).collect();
    for b in &t.blocks {
        texts.extend(b.paths.iter().chain(&b.raws).map(String::as_str));
        texts.extend(b.headers.iter().map(|(_, v)| v.as_str()));
        texts.push(&b.body);
        for m in &b.matchers {
            if let MatchKind::Word(w) = &m.kind {
                texts.extend(w.iter().map(String::as_str));
            }
        }
        texts.extend(crate::parse::dsl_strings(b));
    }
    for text in texts {
        for c in PLACEHOLDER.captures_iter(text) {
            for r in RANDSTR.find_iter(&c[1]) {
                vars.entry(r.as_str().to_string())
                    .or_insert_with(|| rand_alnum(27));
            }
        }
    }
}

/// Cookies seen per host, sent back when the block reuses cookies.
#[derive(Default)]
struct Jar(HashMap<String, Vec<(String, String)>>);

impl Jar {
    fn learn(&mut self, host: &str, resp: &Response) {
        for v in resp.headers_named("set-cookie") {
            let pair = v.split(';').next().unwrap_or("");
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let name = name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            let cookies = self.0.entry(host.to_string()).or_default();
            cookies.retain(|(n, _)| n != &name);
            cookies.push((name, value.trim().to_string()));
        }
    }

    fn header(&self, host: &str) -> Option<String> {
        let c = self.0.get(host).filter(|c| !c.is_empty())?;
        Some(
            c.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

/// Runs `t` against `target`. Every request goes through `transport`.
pub async fn run<T: Transport>(t: &Template, target: &Target, transport: &T) -> RunReport {
    let mut vars = builtins(target);
    add_randstr(t, &mut vars);
    // Variables may refer to builtins and to each other; YAML mappings come
    // in sorted order, so resolve them in passes until nothing changes.
    let mut pending: Vec<&(String, String)> = t.variables.iter().collect();
    for _ in 0..=t.variables.len() {
        let before = pending.len();
        pending.retain(|(k, v)| match subst(v, &vars) {
            Some(x) => {
                vars.insert(k.clone(), x);
                false
            }
            None => true,
        });
        if pending.is_empty() || pending.len() == before {
            break;
        }
    }
    let mut report = RunReport::default();
    let mut jar = Jar::default();
    for (i, block) in t.blocks.iter().enumerate() {
        let r = Box::pin(run_block(
            i,
            block,
            target,
            transport,
            &mut vars,
            &mut jar,
            &mut report,
        ))
        .await;
        if r == Flow::Stop {
            break;
        }
    }
    report
}

#[derive(PartialEq)]
enum Flow {
    Next,
    Stop,
}

#[allow(clippy::too_many_arguments)]
async fn run_block<T: Transport>(
    index: usize,
    block: &Block,
    target: &Target,
    transport: &T,
    vars: &mut HashMap<String, String>,
    jar: &mut Jar,
    report: &mut RunReport,
) -> Flow {
    let count = block.paths.len() + block.raws.len();
    for k in 0..block.combos() {
        let combo = block.combo(k);
        let mut v = vars.clone();
        v.extend(combo.iter().cloned());
        let requests = block
            .paths
            .iter()
            .map(|p| (p, false))
            .chain(block.raws.iter().map(|r| (r, true)));
        let mut history: Vec<(Request, Response)> = Vec::new();
        for (n, (text, raw)) in requests.enumerate() {
            let req = if raw {
                build_raw(block, text, target, &v, jar)
            } else {
                build_path(block, text, &v, jar)
            };
            let Some(req) = req else {
                report.unbuilt += 1;
                continue;
            };
            let (req, resp) = match send_following(block, req, transport, jar, report).await {
                Ok(x) => x,
                Err(SendError::Stopped) => {
                    report.stopped = true;
                    return Flow::Stop;
                }
                Err(_) => continue,
            };
            let matched = if block.req_condition {
                // Internal extractors feed the next request; the matchers wait
                // for the whole sequence (a missing response means no match).
                history.push((req, resp));
                for e in block.extractors.iter().filter(|e| e.internal) {
                    if let (Some(name), Some(first)) =
                        (&e.name, extract(&history, e, &v).into_iter().next())
                    {
                        v.insert(name.clone(), first);
                    }
                }
                n + 1 == count
                    && history.len() == count
                    && evaluate(index, block, &history, &mut v, &combo, report)
            } else {
                let seen = [(req, resp)];
                evaluate(index, block, &seen, &mut v, &combo, report)
            };
            // Named extractor values carry over to later requests and blocks.
            for e in &block.extractors {
                if let Some(name) = &e.name
                    && let Some(x) = v.get(name)
                {
                    vars.insert(name.clone(), x.clone());
                }
            }
            if matched && block.stop_at_first_match {
                return Flow::Stop;
            }
        }
    }
    Flow::Next
}

/// Sends `req`, then follows redirects when the block asks for it. A
/// redirect the transport refuses (out of scope) ends the chain: the
/// redirect response is the one evaluated.
async fn send_following<T: Transport>(
    block: &Block,
    req: Request,
    transport: &T,
    jar: &mut Jar,
    report: &mut RunReport,
) -> Result<(Request, Response), SendError> {
    let resp = match transport.send(&req).await {
        Ok(r) => r,
        Err(e) => {
            count_error(&e, report);
            return Err(e);
        }
    };
    report.sent += 1;
    if block.cookie_reuse {
        jar.learn(&req.target.host, &resp);
    }
    let (mut cur, mut resp) = (req, resp);
    if !block.redirects {
        return Ok((cur, resp));
    }
    for _ in 0..block.max_redirects {
        if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            break;
        }
        let Some(next) = redirect(block, &cur, &resp, jar) else {
            break;
        };
        match transport.send(&next).await {
            Ok(r) => {
                report.sent += 1;
                if block.cookie_reuse {
                    jar.learn(&next.target.host, &r);
                }
                cur = next;
                resp = r;
            }
            Err(SendError::Stopped) => {
                report.stopped = true;
                return Err(SendError::Stopped);
            }
            Err(e) => {
                count_error(&e, report);
                break;
            }
        }
    }
    Ok((cur, resp))
}

fn count_error(e: &SendError, report: &mut RunReport) {
    match e {
        SendError::Refused(_) => report.refused += 1,
        SendError::Failed(_) => report.failed += 1,
        SendError::Stopped => report.stopped = true,
    }
}

/// Resolves a `Location` against the request URL.
fn resolve_location(base: &str, loc: &str) -> Option<String> {
    let loc = loc.trim();
    if loc.is_empty() {
        return None;
    }
    if loc.contains("://") {
        return Some(loc.to_string());
    }
    let (scheme, rest) = base.split_once("://")?;
    if let Some(r) = loc.strip_prefix("//") {
        return Some(format!("{scheme}://{r}"));
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let origin = format!("{scheme}://{}", &rest[..end]);
    if loc.starts_with('/') {
        return Some(format!("{origin}{loc}"));
    }
    let path = rest[end..].split(['?', '#']).next().unwrap_or("/");
    let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
    Some(format!("{origin}{dir}/{loc}"))
}

fn redirect(block: &Block, cur: &Request, resp: &Response, jar: &Jar) -> Option<Request> {
    let url = resolve_location(&cur.url, resp.header("location")?)?;
    let (target, rt) = split_url(&url).ok()?;
    if block.host_redirects && target.host != cur.target.host {
        return None;
    }
    let method = match resp.status {
        307 | 308 => cur.method.clone(),
        _ if cur.method == "HEAD" => "HEAD".into(),
        _ => "GET".into(),
    };
    let body = if matches!(resp.status, 307 | 308) {
        message_body(&cur.bytes).to_vec()
    } else {
        Vec::new()
    };
    let mut headers = default_headers();
    if block.cookie_reuse
        && let Some(c) = jar.header(&target.host)
    {
        headers.push(("Cookie".into(), c));
    }
    let bytes = assemble(&method, &rt, &target, &headers, &body);
    Some(Request {
        url: format!("{}{rt}", target.origin()),
        target: target.root(),
        method,
        bytes,
        timeout: cur.timeout,
    })
}

fn message_body(bytes: &[u8]) -> &[u8] {
    match bytes.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => &bytes[i + 4..],
        None => &[],
    }
}

fn default_headers() -> Vec<(String, String)> {
    vec![
        ("User-Agent".into(), USER_AGENT.into()),
        ("Accept".into(), "*/*".into()),
        ("Connection".into(), "close".into()),
    ]
}

fn assemble(
    method: &str,
    rt: &str,
    target: &Target,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut out = format!(
        "{method} {rt} HTTP/1.1\r\nHost: {}\r\n",
        target.host_header()
    );
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length") {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// An ordinary request for `target`, with the headers template requests have.
pub fn plain_get(target: &Target) -> Vec<u8> {
    let path = if target.path.is_empty() {
        "/"
    } else {
        &target.path
    };
    assemble("GET", path, target, &default_headers(), b"")
}

/// `path:` requests: the template's method, URL, headers and body.
fn build_path(
    block: &Block,
    template: &str,
    vars: &HashMap<String, String>,
    jar: &Jar,
) -> Option<Request> {
    let filled = subst(template, vars)?;
    let (target, rt) = split_url(filled.trim()).ok()?;
    let mut headers = default_headers();
    for (k, v) in &block.headers {
        let v = subst(v, vars)?;
        if v.contains(['\r', '\n']) {
            return None;
        }
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
        headers.push((k.clone(), v));
    }
    if block.cookie_reuse
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        && let Some(c) = jar.header(&target.host)
    {
        headers.push(("Cookie".into(), c));
    }
    let body = subst(&block.body, vars)?;
    let bytes = assemble(&block.method, &rt, &target, &headers, body.as_bytes());
    Some(Request {
        url: format!("{}{rt}", target.origin()),
        target: target.root(),
        method: block.method.clone(),
        bytes,
        timeout: block.timeout,
    })
}

/// `raw:` requests: line endings normalised and `Content-Length` set unless
/// `unsafe: true`. An absolute-form request target picks the origin and is
/// cut to its path; otherwise the request goes to the run's target.
fn build_raw(
    block: &Block,
    template: &str,
    run_target: &Target,
    vars: &HashMap<String, String>,
    jar: &Jar,
) -> Option<Request> {
    let text = subst(template.trim_start(), vars)?;
    let (head, body) = match (text.find("\r\n\r\n"), text.find("\n\n")) {
        (Some(a), Some(b)) if b < a => (&text[..b], &text[b + 2..]),
        (Some(a), _) => (&text[..a], &text[a + 4..]),
        (None, Some(b)) => (&text[..b], &text[b + 2..]),
        (None, None) => (text.trim_end(), ""),
    };
    let body = if block.unsafe_raw {
        body
    } else {
        body.trim_end_matches(['\r', '\n'])
    };
    let mut lines: Vec<String> = head
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();
    let first = lines.first_mut()?;
    let mut parts: Vec<String> = first.splitn(3, ' ').map(str::to_string).collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_ascii_uppercase();
    let (target, rt) = if parts[1].starts_with("http://") || parts[1].starts_with("https://") {
        let (t, rt) = split_url(&parts[1]).ok()?;
        (t.root(), rt)
    } else {
        (run_target.root(), parts[1].clone())
    };
    parts[1] = rt.clone();
    if parts.len() == 2 {
        parts.push("HTTP/1.1".into());
    }
    *first = parts.join(" ");
    if !block.unsafe_raw {
        lines.retain(|l| {
            !l.split(':')
                .next()
                .is_some_and(|n| n.trim().eq_ignore_ascii_case("content-length"))
        });
        if !lines
            .iter()
            .skip(1)
            .any(|l| l.to_ascii_lowercase().starts_with("host:"))
        {
            lines.insert(1, format!("Host: {}", target.host_header()));
        }
        if !body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            lines.push(format!("Content-Length: {}", body.len()));
        }
    }
    if block.cookie_reuse
        && !lines
            .iter()
            .skip(1)
            .any(|l| l.to_ascii_lowercase().starts_with("cookie:"))
        && let Some(c) = jar.header(&target.host)
    {
        lines.push(format!("Cookie: {c}"));
    }
    let mut bytes = format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes();
    bytes.extend_from_slice(body.as_bytes());
    Some(Request {
        url: format!("{}{rt}", target.origin()),
        target,
        method,
        bytes,
        timeout: block.timeout,
    })
}

fn part_name(p: &Part) -> String {
    match p {
        Part::Body => "body".into(),
        Part::Header => "header".into(),
        Part::All => "all".into(),
        Part::Request => "request".into(),
        Part::StatusCode => "status_code".into(),
        Part::ContentLength => "content_length".into(),
        Part::Duration => "duration".into(),
        Part::Host => "host".into(),
        Part::Named(h) => h.clone(),
        Part::Nth(n, p) => format!("{}_{n}", part_name(p)),
    }
}

fn content_length(r: &Response) -> f64 {
    r.header("content-length")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(r.body.len() as f64)
}

/// The text of a part. `seen` holds the block's exchanges so far (the
/// current one unless req-condition); the last one is the current one.
fn part_text(seen: &[(Request, Response)], part: &Part) -> String {
    let Some((req, resp)) = seen.last() else {
        return String::new();
    };
    match part {
        Part::Nth(n, p) => match seen.get(n - 1) {
            Some(x) => part_text(std::slice::from_ref(x), p),
            None => String::new(),
        },
        Part::Body => resp.body_text(),
        Part::Header => resp.head_text(),
        Part::All => format!("{}{}", resp.head_text(), resp.body_text()),
        Part::Request => String::from_utf8_lossy(&req.bytes).into_owned(),
        Part::StatusCode => resp.status.to_string(),
        Part::ContentLength => dsl_num(content_length(resp)),
        Part::Duration => dsl_num(resp.duration.as_secs_f64()),
        Part::Host => req.target.host_header(),
        Part::Named(h) => resp.headers_named(h).collect::<Vec<_>>().join("\n"),
    }
}

fn dsl_num(n: f64) -> String {
    Value::Num(n).into_string()
}

/// A DSL variable: template values (variables, payloads, extractors) first,
/// then the response's parts, then a response header (`set_cookie` is `Set-Cookie`).
fn dsl_value(
    seen: &[(Request, Response)],
    vars: &HashMap<String, String>,
    name: &str,
) -> Option<Value> {
    if let Some(v) = vars.get(name) {
        return Some(Value::Str(v.clone()));
    }
    if let Some((base, n)) = numbered(name)
        && let Some(x) = seen.get(n - 1)
    {
        return dsl_value(std::slice::from_ref(x), vars, base);
    }
    let (req, resp) = seen.last()?;
    Some(match name {
        "status_code" => Value::Num(resp.status as f64),
        "body" => Value::Str(resp.body_text()),
        "header" | "all_headers" => Value::Str(resp.head_text()),
        "response" | "raw" => Value::Str(format!("{}{}", resp.head_text(), resp.body_text())),
        "content_length" => Value::Num(content_length(resp)),
        "duration" => Value::Num(resp.duration.as_secs_f64()),
        "host" => Value::Str(req.target.host_header()),
        "request" => Value::Str(String::from_utf8_lossy(&req.bytes).into_owned()),
        _ => {
            let h = name.replace('_', "-");
            let values: Vec<&str> = resp.headers_named(&h).collect();
            if values.is_empty() {
                return None;
            }
            Value::Str(values.join(", "))
        }
    })
}

/// Whether the matcher matches, with evidence when it does.
fn matches(
    seen: &[(Request, Response)],
    m: &Matcher,
    vars: &HashMap<String, String>,
) -> (bool, Option<MatchEvidence>) {
    let Some((_, resp)) = seen.last() else {
        return (false, None);
    };
    // A pattern that does not build fails the matcher closed, `negative` or not.
    if let MatchKind::Regex(res) = &m.kind
        && regexes(res, vars).is_none()
    {
        return (false, None);
    }
    let part = |text: String| MatchEvidence {
        part: part_name(&m.part),
        text,
    };
    let (hit, evidence) = match &m.kind {
        MatchKind::Dsl(exprs) => {
            let lookup = |name: &str| dsl_value(seen, vars, name);
            let hit = |e: &dsl::Expr| fill_dsl(e, vars).matches(&lookup);
            let h = if m.and {
                exprs.iter().all(hit)
            } else {
                exprs.iter().any(hit)
            };
            (h, None)
        }
        MatchKind::Status(codes) => {
            let status = match &m.part {
                Part::Nth(n, _) => seen.get(n - 1).map_or(0, |(_, r)| r.status),
                _ => resp.status,
            };
            (
                codes.contains(&status),
                Some(MatchEvidence {
                    part: "status_code".into(),
                    text: status.to_string(),
                }),
            )
        }
        MatchKind::Size(sizes) => {
            let len = match &m.part {
                Part::Nth(n, _) => seen.get(n - 1).map_or(0, |(_, r)| r.body.len()),
                _ => resp.body.len(),
            };
            (sizes.contains(&len), None)
        }
        MatchKind::Binary(_) if m.part == Part::Body => text_match_bytes(m, &resp.body),
        _ => {
            let (h, ev) = text_match(m, &part_text(seen, &m.part), vars);
            (h, ev.map(part))
        }
    };
    if m.negative {
        (!hit, None)
    } else {
        (hit, evidence.filter(|_| hit))
    }
}

/// Whether a matcher that held did so because of a version comparison.
fn rests_on_version(
    seen: &[(Request, Response)],
    m: &Matcher,
    vars: &HashMap<String, String>,
) -> bool {
    let MatchKind::Dsl(exprs) = &m.kind else {
        return false;
    };
    if m.and || m.negative {
        return exprs.iter().any(dsl::Expr::compares_versions);
    }
    // Any one expression is enough: one that holds without comparing
    // versions carries the matcher.
    let lookup = |name: &str| dsl_value(seen, vars, name);
    !exprs
        .iter()
        .any(|e| !e.compares_versions() && fill_dsl(e, vars).matches(&lookup))
}

/// A word, regex or binary matcher over `text` (before `negative`), with evidence.
fn text_match(m: &Matcher, text: &str, vars: &HashMap<String, String>) -> (bool, Option<String>) {
    match &m.kind {
        MatchKind::Word(words) => {
            let hay = if m.case_insensitive {
                text.to_lowercase()
            } else {
                text.to_string()
            };
            let mut found = None;
            let mut all = true;
            for w in words {
                let w = subst(w, vars).unwrap_or_else(|| w.clone());
                let w = if m.case_insensitive {
                    w.to_lowercase()
                } else {
                    w
                };
                // A placeholder filled with nothing leaves a word every text contains.
                if !w.is_empty() && hay.contains(&w) {
                    found.get_or_insert(w);
                } else {
                    all = false;
                }
            }
            (if m.and { all } else { found.is_some() }, found)
        }
        MatchKind::Regex(res) => {
            // A pattern that does not build once filled fails the matcher closed.
            let Some(res) = regexes(res, vars) else {
                return (false, None);
            };
            let found: Vec<String> = res
                .iter()
                .filter_map(|r| r.find(text).map(|x| x.as_str().to_string()))
                .collect();
            let hit = if m.and {
                found.len() == res.len()
            } else {
                !found.is_empty()
            };
            (hit, found.into_iter().next())
        }
        MatchKind::Binary(_) => {
            let (h, _) = text_match_bytes(m, text.as_bytes());
            (h, None)
        }
        _ => (false, None),
    }
}

/// The compiled regexes, placeholders filled; None when one cannot be built.
fn regexes<'a>(
    res: &'a [TRegex],
    vars: &HashMap<String, String>,
) -> Option<Vec<std::borrow::Cow<'a, regex::Regex>>> {
    res.iter()
        .map(|r| match r {
            TRegex::Fixed(re) => Some(std::borrow::Cow::Borrowed(&**re)),
            TRegex::Filled(src) => dsl::build_regex(&subst(src, vars)?)
                .ok()
                .map(std::borrow::Cow::Owned),
        })
        .collect()
}

fn text_match_bytes(m: &Matcher, bytes: &[u8]) -> (bool, Option<MatchEvidence>) {
    let MatchKind::Binary(bins) = &m.kind else {
        return (false, None);
    };
    let has = |b: &Vec<u8>| bytes.windows(b.len().max(1)).any(|w| w == b.as_slice());
    let hit = if m.and {
        bins.iter().all(has)
    } else {
        bins.iter().any(has)
    };
    let ev = bins.iter().find(|b| has(b)).map(|b| MatchEvidence {
        part: part_name(&m.part),
        text: b.iter().map(|x| format!("{x:02x}")).collect(),
    });
    (hit, ev)
}

fn extract(
    seen: &[(Request, Response)],
    e: &Extractor,
    vars: &HashMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let Some((_, resp)) = seen.last() else {
        return out;
    };
    match &e.kind {
        ExtractKind::Dsl(exprs) => {
            let lookup = |name: &str| dsl_value(seen, vars, name);
            out.extend(
                exprs
                    .iter()
                    .filter_map(|x| fill_dsl(x, vars).eval(&lookup))
                    .map(Value::into_string)
                    .filter(|v| !v.is_empty()),
            );
        }
        ExtractKind::Json(paths) => {
            if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&part_text(seen, &e.part)) {
                for p in paths {
                    out.extend(json_path(&doc, p).into_iter().take(EXTRACT_MAX));
                }
            }
        }
        ExtractKind::Regex(res, group) => {
            let text = part_text(seen, &e.part);
            for r in regexes(res, vars).unwrap_or_default() {
                for c in r.captures_iter(&text).take(EXTRACT_MAX) {
                    if let Some(g) = c.get(*group) {
                        out.push(g.as_str().to_string());
                    }
                }
            }
        }
        ExtractKind::Kval(keys) => {
            for k in keys {
                out.extend(resp.headers_named(k).map(str::to_string));
                // Cookies by name, as Nuclei's kval also reads them.
                for c in resp.headers_named("set-cookie") {
                    if let Some((n, v)) = c.split(';').next().and_then(|p| p.split_once('='))
                        && n.trim().replace('_', "-").eq_ignore_ascii_case(k)
                    {
                        out.push(v.trim().to_string());
                    }
                }
            }
        }
    }
    let mut seen_values = std::collections::HashSet::new();
    out.retain(|v| seen_values.insert(v.clone()));
    out.truncate(EXTRACT_MAX);
    out
}

/// Runs the block's extractors and matchers over a response and records a
/// match when they hold. Named extractor values go into `vars`.
fn evaluate(
    index: usize,
    block: &Block,
    seen: &[(Request, Response)],
    vars: &mut HashMap<String, String>,
    combo: &[(String, String)],
    report: &mut RunReport,
) -> bool {
    let Some((req, resp)) = seen.last() else {
        return false;
    };
    let mut extracted = Vec::new();
    for e in &block.extractors {
        let values = extract(seen, e, vars);
        if let (Some(name), Some(first)) = (&e.name, values.first()) {
            vars.insert(name.clone(), first.clone());
        }
        if !e.internal {
            extracted.extend(values);
        }
    }
    let mut unique = std::collections::HashSet::new();
    extracted.retain(|v| unique.insert(v.clone()));
    let results: Vec<(bool, Option<MatchEvidence>)> = block
        .matchers
        .iter()
        .map(|m| matches(seen, m, vars))
        .collect();
    let matched = if results.is_empty() {
        !extracted.is_empty()
    } else if block.matchers_and {
        results.iter().all(|r| r.0)
    } else {
        results.iter().any(|r| r.0)
    };
    if !matched {
        return false;
    }
    // Internal matchers count but don't report alone.
    if !block.matchers.is_empty() && block.matchers.iter().all(|m| m.internal) {
        return true;
    }
    let matcher_names: Vec<String> = results
        .iter()
        .zip(&block.matchers)
        .filter(|((hit, _), m)| *hit && !m.internal)
        .filter_map(|(_, m)| m.name.clone())
        .collect();
    // Every matcher had to hold, or any of those that did was enough.
    let mut held = results
        .iter()
        .zip(&block.matchers)
        .filter(|((hit, _), _)| *hit)
        .map(|(_, m)| rests_on_version(seen, m, vars))
        .peekable();
    let version_only = held.peek().is_some()
        && if block.matchers_and {
            held.any(|v| v)
        } else {
            held.all(|v| v)
        };
    let evidence = results
        .into_iter()
        .zip(&block.matchers)
        .filter(|(_, m)| !m.internal)
        .find_map(|((hit, ev), _)| ev.filter(|_| hit))
        .filter(|e| e.part != "status_code")
        .or_else(|| {
            extracted.first().map(|x| MatchEvidence {
                part: "extracted".into(),
                text: x.clone(),
            })
        });
    report.matches.push(Match {
        block: index,
        matcher_names,
        extracted,
        evidence,
        request: req.clone(),
        status: resp.status,
        flow_id: resp.flow_id,
        payloads: combo.to_vec(),
        version_only,
    });
    true
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn urls_split_into_target_and_request_target() {
        let (t, rt) = split_url("http://A.test:8080/js/../.htpasswd?x=1#f").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("a.test", 8080, "/js/../.htpasswd")
        );
        assert_eq!(rt, "/js/../.htpasswd?x=1");
        assert_eq!(split_url("https://a.test").unwrap().1, "/");
        assert_eq!(split_url("http://a.test/é x").unwrap().1, "/%C3%A9%20x");
        assert_eq!(
            split_url(r"http://a.test/static\..\web.config").unwrap().1,
            r"/static\..\web.config"
        );
        let (v6, _) = split_url("http://[::1]:9/").unwrap();
        assert_eq!(
            (v6.host.as_str(), v6.host_header()),
            ("::1", "[::1]:9".to_string())
        );
        assert!(split_url("ftp://a.test/").is_err());
        assert!(split_url("http://a b/").is_err());
        assert!(split_url("http://a.test:0/").is_err());
        let t = Target::parse("https://Example.com/app/").unwrap();
        assert_eq!(t.base_url(), "https://example.com/app");
        assert_eq!(t.origin(), "https://example.com");
    }

    #[test]
    fn builtins_name_the_target() {
        let t = Target::parse("http://www.example.co:8080/app/login.php").unwrap();
        let b = builtins(&t);
        assert_eq!(b["BaseURL"], "http://www.example.co:8080/app/login.php");
        assert_eq!(b["RootURL"], "http://www.example.co:8080");
        assert_eq!(b["Hostname"], "www.example.co:8080");
        assert_eq!(b["Host"], "www.example.co");
        assert_eq!(b["Port"], "8080");
        assert_eq!(b["Path"], "/app/login.php");
        assert_eq!(b["File"], "login.php");
        assert_eq!(b["Scheme"], "http");
        assert_eq!(
            (
                b["RDN"].as_str(),
                b["DN"].as_str(),
                b["TLD"].as_str(),
                b["SD"].as_str()
            ),
            ("example.co", "example", "co", "www")
        );
    }

    #[test]
    fn locations_resolve() {
        let base = "http://a.test:81/x/y?q";
        assert_eq!(resolve_location(base, "/z").unwrap(), "http://a.test:81/z");
        assert_eq!(resolve_location(base, "z").unwrap(), "http://a.test:81/x/z");
        assert_eq!(
            resolve_location(base, "//b.test/").unwrap(),
            "http://b.test/"
        );
        assert_eq!(
            resolve_location(base, "https://c.test/").unwrap(),
            "https://c.test/"
        );
        assert_eq!(resolve_location(base, " "), None);
    }

    #[test]
    fn placeholders_fill_or_fail() {
        let vars: HashMap<String, String> =
            [("a".to_string(), "x y".to_string())].into_iter().collect();
        assert_eq!(
            subst("{{a}}/{{ url_encode(a) }}", &vars).unwrap(),
            "x y/x+y"
        );
        assert_eq!(subst("{{missing}}", &vars), None);
        assert_eq!(subst("plain", &vars).unwrap(), "plain");
        assert_eq!(subst("{{base64({{a}})}}", &vars).unwrap(), "eCB5");
        assert_eq!(subst("{{to_upper({{missing}})}}", &vars), None);
    }
}
