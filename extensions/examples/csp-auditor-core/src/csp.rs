//! Reading a Content-Security-Policy and judging what it still allows.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{Area, Finding, Severity, hosts};

/// Directives a browser knows, or knew.
const KNOWN: &[&str] = &[
    "base-uri",
    "block-all-mixed-content",
    "child-src",
    "connect-src",
    "default-src",
    "fenced-frame-src",
    "font-src",
    "form-action",
    "frame-ancestors",
    "frame-src",
    "img-src",
    "manifest-src",
    "media-src",
    "navigate-to",
    "object-src",
    "plugin-types",
    "prefetch-src",
    "referrer",
    "reflected-xss",
    "report-to",
    "report-uri",
    "require-sri-for",
    "require-trusted-types-for",
    "sandbox",
    "script-src",
    "script-src-attr",
    "script-src-elem",
    "style-src",
    "style-src-attr",
    "style-src-elem",
    "trusted-types",
    "upgrade-insecure-requests",
    "webrtc",
    "worker-src",
];

const KEYWORDS: &[&str] = &[
    "none",
    "self",
    "unsafe-inline",
    "unsafe-eval",
    "strict-dynamic",
    "unsafe-hashes",
    "report-sample",
    "wasm-unsafe-eval",
    "inline-speculation-rules",
];

/// What browsers ignore in a policy that comes from a `<meta>` element.
const META_IGNORED: &[&str] = &["frame-ancestors", "report-uri", "sandbox"];

/// Base64 characters for 128 bits, the size the specification asks for.
const NONCE_CHARS: usize = 22;

/// Most sources and directives read of one policy.
const MAX_DIRECTIVES: usize = 64;
const MAX_SOURCES: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    /// Lower case.
    pub name: String,
    /// As written.
    pub values: Vec<String>,
}

impl Directive {
    pub fn has(&self, keyword: &str) -> bool {
        self.values.iter().any(|v| v.eq_ignore_ascii_case(keyword))
    }

    /// The valid nonces.
    pub fn nonces(&self) -> impl Iterator<Item = &str> {
        self.values.iter().filter_map(|v| nonce(v))
    }

    /// Whether a nonce or hash is given, which makes browsers ignore
    /// `'unsafe-inline'`.
    fn has_nonce_or_hash(&self) -> bool {
        self.values.iter().any(|v| nonce(v).is_some() || is_hash(v))
    }

    fn inline_allowed(&self) -> bool {
        self.has("'unsafe-inline'") && !self.has_nonce_or_hash() && !self.has("'strict-dynamic'")
    }
}

/// A valid base64 value, as the grammar of nonces and hashes takes it.
fn is_base64(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    !body.is_empty()
        && s.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/-_".contains(&b))
}

fn quoted(v: &str) -> Option<&str> {
    v.strip_prefix('\'')?.strip_suffix('\'')
}

/// `s` without `prefix`, whatever its letters' case.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

fn nonce(v: &str) -> Option<&str> {
    strip_prefix_ci(quoted(v)?, "nonce-").filter(|n| is_base64(n))
}

fn is_hash(v: &str) -> bool {
    quoted(v).is_some_and(|q| {
        ["sha256-", "sha384-", "sha512-"]
            .iter()
            .any(|p| strip_prefix_ci(q, p).is_some_and(is_base64))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// As received.
    pub text: String,
    pub directives: Vec<Directive>,
    /// From a `<meta>` element, not a header.
    pub meta: bool,
    /// Names given a second time, which browsers ignore.
    duplicates: Vec<String>,
}

impl Policy {
    pub fn parse(text: &str, meta: bool) -> Policy {
        let mut directives: Vec<Directive> = Vec::new();
        let mut duplicates = Vec::new();
        for part in text.split(';').take(MAX_DIRECTIVES) {
            let mut words = part.split_ascii_whitespace();
            let Some(name) = words.next() else { continue };
            let name = name.to_ascii_lowercase();
            if directives.iter().any(|d| d.name == name) {
                duplicates.push(name);
                continue;
            }
            directives.push(Directive {
                name,
                values: words.take(MAX_SOURCES).map(ToString::to_string).collect(),
            });
        }
        Policy {
            text: text.trim().to_string(),
            directives,
            meta,
            duplicates,
        }
    }

    pub fn get(&self, name: &str) -> Option<&Directive> {
        if self.meta && META_IGNORED.contains(&name) {
            return None;
        }
        self.directives.iter().find(|d| d.name == name)
    }

    /// The first directive given of a fallback chain.
    fn first(&self, chain: &[&str]) -> Option<&Directive> {
        chain.iter().find_map(|n| self.get(n))
    }

    /// What governs `<script>` elements.
    pub fn scripts(&self) -> Option<&Directive> {
        self.first(&["script-src-elem", "script-src", "default-src"])
    }

    /// The nonces scripts may carry.
    pub fn script_nonces(&self) -> Vec<&str> {
        self.scripts()
            .map(|d| d.nonces().collect())
            .unwrap_or_default()
    }

    /// Whether only the page's own site, named sites or nobody may frame it.
    /// `None` when the policy does not say.
    pub fn limits_framing(&self) -> Option<bool> {
        let d = self.get("frame-ancestors")?;
        Some(!d.values.iter().any(|v| broad(v)))
    }
}

/// The policies of one header value: a comma separates policies.
pub fn parse_list(value: &str, meta: bool) -> Vec<Policy> {
    value
        .split(',')
        .map(|p| Policy::parse(p, meta))
        .filter(|p| !p.directives.is_empty())
        .collect()
}

/// Whether text starts like a policy and not like a header block.
pub fn looks_like_policy(text: &str) -> bool {
    let first = text
        .trim_start()
        .split(|c: char| c.is_ascii_whitespace() || c == ';')
        .next()
        .unwrap_or("");
    KNOWN.contains(&first.to_ascii_lowercase().as_str())
}

/// Whether a source lets in any host: `*`, a bare web scheme, or a wildcard
/// over a whole top-level domain.
fn broad(source: &str) -> bool {
    let s = source.to_ascii_lowercase();
    if ["*", "http:", "https:", "http://*", "https://*"].contains(&s.as_str()) {
        return true;
    }
    Host::parse(&s).is_some_and(|h| {
        h.host == "*" || h.host.strip_prefix("*.").is_some_and(|d| !d.contains('.'))
    })
}

/// A host source, lower case.
struct Host<'a> {
    scheme: &'a str,
    host: &'a str,
    path: &'a str,
}

impl<'a> Host<'a> {
    fn parse(s: &'a str) -> Option<Host<'a>> {
        if s.starts_with('\'') || s.ends_with(':') {
            return None;
        }
        let (scheme, rest) = s.split_once("://").unwrap_or(("", s));
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, ""),
        };
        let host = authority.split(':').next().unwrap_or("");
        (!host.is_empty()).then_some(Host { scheme, host, path })
    }

    /// Whether the entry takes (nearly) everything the host serves. A longer
    /// path narrows it to files the site chose.
    fn whole_host(&self) -> bool {
        self.path.is_empty()
            || (self.path.ends_with('/') && !self.path.trim_matches('/').contains('/'))
    }
}

struct Out(Vec<Finding>);

impl Out {
    fn add(&mut self, id: impl Into<String>, severity: Severity, title: &str, detail: String) {
        self.0.push(Finding {
            id: id.into(),
            area: Area::Csp,
            severity,
            title: title.to_string(),
            detail,
            evidence: String::new(),
            param: None,
            report: false,
        });
    }

    /// The last one also becomes a finding of the passive check.
    fn report(&mut self, param: &str, evidence: &str) {
        if let Some(f) = self.0.last_mut() {
            f.report = true;
            f.param = Some(param.to_string());
            f.evidence = evidence.to_string();
        }
    }
}

/// What a policy's text gets wrong, so that browsers read it differently.
pub fn mistakes(p: &Policy) -> Vec<Finding> {
    let mut out = Out(Vec::new());
    syntax(p, &mut out);
    out.0
}

/// What one policy leaves open.
pub fn judge(p: &Policy) -> Vec<Finding> {
    let mut out = Out(Vec::new());
    scripts(p, &mut out);
    others(p, &mut out);
    out.0
}

fn scripts(p: &Policy, out: &mut Out) {
    use Severity::{High, Info, Low, Medium};
    let Some(d) = p.scripts() else {
        out.add(
            "no-script-src",
            High,
            "Scripts are not restricted",
            "The policy has neither script-src nor default-src, so any script runs, injected ones \
             included."
                .to_string(),
        );
        return;
    };
    let name = d.name.as_str();
    let strict = d.has("'strict-dynamic'");

    if d.inline_allowed() {
        out.add(
            "unsafe-inline",
            High,
            "Inline scripts are allowed",
            format!(
                "{name} has 'unsafe-inline' and no nonce or hash, so an injected <script> or event \
                 handler runs. The policy does not stop cross-site scripting."
            ),
        );
    } else if p
        .first(&["script-src-attr", "script-src", "default-src"])
        .is_some_and(Directive::inline_allowed)
    {
        out.add(
            "unsafe-inline-attr",
            High,
            "Inline event handlers are allowed",
            "script-src-attr has 'unsafe-inline', so an injected attribute such as onerror runs."
                .to_string(),
        );
    }

    if strict && !d.has_nonce_or_hash() {
        out.add(
            "strict-dynamic-alone",
            Low,
            "'strict-dynamic' without a nonce or hash",
            format!(
                "'strict-dynamic' makes browsers ignore the hosts in {name}, and there is no nonce \
                 or hash to trust instead, so no script loads at all in a current browser."
            ),
        );
    }

    // With 'strict-dynamic', hosts and schemes are ignored.
    if !strict {
        script_sources(d, out);
    }

    if p.first(&["script-src", "default-src"])
        .is_some_and(|d| d.has("'unsafe-eval'"))
    {
        out.add(
            "unsafe-eval",
            Medium,
            "eval is allowed",
            "'unsafe-eval' lets strings run as code through eval, new Function and string timers. \
             Injected data that reaches one of them runs, and script gadgets in libraries get \
             easier to use."
                .to_string(),
        );
    }
    if d.has("'unsafe-hashes'") {
        out.add(
            "unsafe-hashes",
            Low,
            "Hashed event handlers are allowed",
            format!(
                "{name} has 'unsafe-hashes', so an attacker may reuse the hashed handlers on \
                 elements and events of their choice."
            ),
        );
    }

    for n in d.nonces() {
        let lower = n.to_ascii_lowercase();
        let word = ["nonce", "random", "test", "changeme", "example", "abc123"]
            .iter()
            .any(|w| lower.starts_with(w) && n.len() < NONCE_CHARS);
        let same = n
            .trim_end_matches('=')
            .bytes()
            .all(|b| b == n.as_bytes()[0]);
        if word || same {
            out.add(
                "guessable-nonce",
                Medium,
                "The nonce looks like a fixed word",
                "A nonce must be new and random for every response. This one reads like a \
                 placeholder; if it does not change, anybody can put it on an injected script."
                    .to_string(),
            );
            out.report(name, &format!("'nonce-{n}'"));
        } else if n.len() < NONCE_CHARS {
            out.add(
                "short-nonce",
                Low,
                "The nonce is short",
                format!(
                    "It has {} characters. The specification asks for at least 128 bits of \
                     randomness, {NONCE_CHARS} characters in base64.",
                    n.len()
                ),
            );
        }
    }

    if d.has_nonce_or_hash() && !strict && d.values.iter().any(|v| !v.starts_with('\'')) {
        out.add(
            "nonce-and-hosts",
            Info,
            "The nonce does not replace the host list",
            format!(
                "{name} has a nonce or hash and also hosts. A script from an allowed host runs \
                 without the nonce. 'strict-dynamic' makes browsers ignore the hosts."
            ),
        );
    }
    if p.get("require-trusted-types-for").is_none() {
        out.add(
            "no-trusted-types",
            Info,
            "Trusted Types are not required",
            "require-trusted-types-for 'script' would block DOM-based cross-site scripting at the \
             sink in browsers that support it."
                .to_string(),
        );
    }
}

/// The hosts and schemes scripts may come from.
fn script_sources(d: &Directive, out: &mut Out) {
    use Severity::{High, Low, Medium};
    let name = d.name.as_str();
    for v in &d.values {
        let s = v.to_ascii_lowercase();
        if broad(&s) {
            out.add(
                "script-any-host",
                High,
                "Scripts may come from any host",
                format!(
                    "{v} in {name} lets a page load scripts from a server of the attacker's choice."
                ),
            );
            continue;
        }
        if ["data:", "blob:", "filesystem:"].contains(&s.as_str()) {
            let severity = if s == "data:" { High } else { Low };
            out.add(
                format!("script-scheme:{s}"),
                severity,
                "Scripts may come from a local scheme",
                match severity {
                    High => format!(
                        "data: in {name} lets an injected tag carry its own code, as in \
                         <script src=\"data:,...\">. It allows as much as 'unsafe-inline'."
                    ),
                    _ => format!(
                        "{v} in {name} lets scripts run from URLs the page itself makes. That \
                         helps an attacker who already controls part of a script."
                    ),
                },
            );
            continue;
        }
        let Some(h) = Host::parse(&s) else { continue };
        if hosts::is_local(h.host) {
            out.add(
                format!("dev-host:{}", h.host),
                Low,
                "A development host is allowed",
                format!(
                    "{name} allows {v}. On a visitor's machine that is the visitor's own machine \
                     or network, so whatever listens there may serve scripts to the site."
                ),
            );
            out.report(name, v);
        } else if h.scheme == "http" {
            out.add(
                format!("http-host:{}", h.host),
                Low,
                "Scripts may load without encryption",
                format!("{name} allows {v} over plain HTTP."),
            );
        }
        if !h.whole_host() {
            continue;
        }
        if let Some((weak, reason)) = hosts::weakness(h.host) {
            let which = if weak == h.host {
                weak.to_string()
            } else {
                format!("{v} covers {weak}, which")
            };
            out.add(
                format!("bypass:{}", h.host),
                Medium,
                &format!("{} can be used to get around the policy", h.host),
                format!(
                    "{which} {}. An injected <script> pointing there satisfies {name}. Check that \
                     such an address still answers before you rely on it.",
                    reason.text()
                ),
            );
            out.report(h.host, v);
        }
    }
}

fn others(p: &Policy, out: &mut Out) {
    use Severity::{Info, Low, Medium};
    match p.first(&["object-src", "default-src"]) {
        Some(d) if !d.values.iter().any(|v| broad(v)) => {}
        _ => out.add(
            "object-src",
            Low,
            "Plugins and embedded objects are not restricted",
            "Set object-src 'none'. Current browsers run no plugins, but <object> and <embed> \
             still load documents."
                .to_string(),
        ),
    }
    let base_open = p
        .get("base-uri")
        .is_none_or(|d| d.values.iter().any(|v| broad(v)));
    if base_open {
        // An injected <base> moves the page's own trusted relative scripts.
        let trusts_tags = p.scripts().is_some_and(Directive::has_nonce_or_hash);
        out.add(
            "base-uri",
            if trusts_tags { Medium } else { Low },
            "The base address can be changed",
            if trusts_tags {
                "base-uri is missing or open and does not fall back to default-src. An injected \
                 <base> tag makes the page's own scripts, with their nonce, load from the \
                 attacker's server when they have relative addresses."
            } else {
                "base-uri is missing or open and does not fall back to default-src. An injected \
                 <base> tag changes where relative links and forms go."
            }
            .to_string(),
        );
    }
    if p.get("form-action")
        .is_none_or(|d| d.values.iter().any(|v| broad(v)))
    {
        out.add(
            "form-action",
            Low,
            "Forms may be sent anywhere",
            "form-action is missing or open and does not fall back to default-src. An injected \
             form can send what a visitor or password manager fills in to another site."
                .to_string(),
        );
    }
    if p.first(&["style-src-elem", "style-src", "default-src"])
        .is_none_or(Directive::inline_allowed)
    {
        out.add(
            "style-inline",
            Low,
            "Inline styles are allowed",
            "Injected CSS can restyle the page and read attribute values, such as tokens in \
             forms, when images or fonts may load from another host."
                .to_string(),
        );
    }
    if p.get("report-uri").is_none() && p.get("report-to").is_none() {
        out.add(
            "no-reporting",
            Info,
            "Violations are not reported",
            "With report-to (and report-uri for older browsers) the site would learn about blocked \
             attacks and broken pages."
                .to_string(),
        );
    }
}

fn syntax(p: &Policy, out: &mut Out) {
    use Severity::{Info, Low, Medium};
    for d in &p.directives {
        if p.meta && META_IGNORED.contains(&d.name.as_str()) {
            out.add(
                format!("meta:{}", d.name),
                Low,
                "A directive is ignored in a <meta> policy",
                format!(
                    "Browsers ignore {} in a <meta> element. Send it in the header.",
                    d.name
                ),
            );
        }
        if !KNOWN.contains(&d.name.as_str()) {
            out.add(
                format!("unknown:{}", d.name),
                Low,
                "Unknown directive",
                format!("Browsers ignore {}. Check its spelling.", d.name),
            );
            out.report(&d.name, &d.name);
            continue;
        }
        let takes_sources = d.name.contains("-src")
            || ["base-uri", "form-action", "frame-ancestors"].contains(&d.name.as_str());
        if !takes_sources {
            continue;
        }
        for v in &d.values {
            let l = v.to_ascii_lowercase();
            if KNOWN.contains(&l.as_str()) {
                out.add(
                    format!("swallowed:{l}"),
                    Medium,
                    "A semicolon is missing",
                    format!(
                        "{l} stands among the sources of {}, so it is read as a host name and \
                         the {l} directive is not in force. Put a semicolon before it.",
                        d.name
                    ),
                );
                out.report(&d.name, &l);
            } else if KEYWORDS.contains(&l.as_str()) {
                out.add(
                    format!("unquoted:{}:{l}", d.name),
                    Low,
                    "A keyword lacks its quotes",
                    format!("{v} in {} is read as a host name. Write '{l}'.", d.name),
                );
            } else if l.contains('\'')
                && nonce(v).is_none()
                && !is_hash(v)
                && !quoted(&l).is_some_and(|q| KEYWORDS.contains(&q))
            {
                let kind = if l.starts_with("'nonce-") {
                    "is not a valid nonce, so it does not count: 'unsafe-inline' stays in force \
                     when it is present. A template placeholder that was never filled in looks \
                     like this"
                } else {
                    "is not a source browsers know, so they ignore it"
                };
                out.add(
                    format!("bad-source:{}:{l}", d.name),
                    Low,
                    "A source is not valid",
                    format!("{v} in {} {kind}.", d.name),
                );
                out.report(&d.name, v);
            }
        }
        if d.values.len() > 1 && d.has("'none'") {
            out.add(
                format!("none-and-more:{}", d.name),
                Info,
                "'none' is ignored",
                format!(
                    "{} has 'none' and other sources. 'none' only counts alone.",
                    d.name
                ),
            );
        }
    }
    for n in &p.duplicates {
        out.add(
            format!("duplicate:{n}"),
            Low,
            "A directive is given twice",
            format!("Browsers use the first {n} and ignore the later one."),
        );
    }
}

/// What to put where the nonce goes.
pub const NONCE_PLACEHOLDER: &str = "{RANDOM}";

/// A stricter policy to start from: the one given with its script part
/// replaced by a nonce, and the missing parts added. `framing` is the
/// frame-ancestors value to use when the policy has none.
pub fn suggest(current: Option<&Policy>, framing: &str) -> String {
    let strict =
        format!("script-src 'nonce-{NONCE_PLACEHOLDER}' 'strict-dynamic' https: 'unsafe-inline'");
    let mut parts: Vec<String> = Vec::new();
    let has = |n: &str| current.is_some_and(|p| p.get(n).is_some());
    if !has("default-src") {
        parts.push("default-src 'self'".to_string());
    }
    if !has("script-src") {
        parts.push(strict.clone());
    }
    for d in current.map(|p| p.directives.as_slice()).unwrap_or_default() {
        let open = d.values.iter().any(|v| broad(v));
        let line = match d.name.as_str() {
            "script-src" => strict.clone(),
            // They would take over from the strict script-src.
            "script-src-elem" | "script-src-attr" => continue,
            "object-src" | "base-uri" | "form-action" | "frame-ancestors" => continue,
            "default-src" if open => "default-src 'self'".to_string(),
            n if !KNOWN.contains(&n) => continue,
            n => {
                let sources: Vec<&str> = d
                    .values
                    .iter()
                    .map(String::as_str)
                    .filter(|v| !KNOWN.contains(&v.to_ascii_lowercase().as_str()))
                    .collect();
                if sources.is_empty() {
                    n.to_string()
                } else {
                    format!("{n} {}", sources.join(" "))
                }
            }
        };
        parts.push(line);
    }
    for (name, fallback) in [
        ("object-src", "'none'"),
        ("base-uri", "'none'"),
        ("form-action", "'self'"),
        ("frame-ancestors", framing),
    ] {
        let kept = current
            .and_then(|p| p.get(name))
            .filter(|d| !d.values.is_empty() && !d.values.iter().any(|v| broad(v)))
            .map(|d| d.values.join(" "));
        parts.push(format!("{name} {}", kept.as_deref().unwrap_or(fallback)));
    }
    parts.join("; ")
}
