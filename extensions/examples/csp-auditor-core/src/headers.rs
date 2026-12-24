//! The security headers besides the policy, and cookies.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::csp::{self, Policy};
use crate::message::Head;
use crate::{Area, Finding, Severity};

use Severity::{Info, Low, Medium};

/// Where a new policy goes first: it breaks nothing there.
pub const REPORT_ONLY: &str = "Content-Security-Policy-Report-Only";

const YEAR: u64 = 31_536_000;
/// Half a year, less than which HSTS is called short.
const SHORT_HSTS: u64 = 15_552_000;

pub struct Page<'a> {
    pub head: &'a Head,
    pub request: &'a Head,
    pub url: &'a str,
    pub page: bool,
    /// The policies in force.
    pub policies: &'a [Policy],
}

fn finding(
    id: impl Into<String>,
    area: Area,
    severity: Severity,
    title: &str,
    detail: impl Into<String>,
) -> Finding {
    Finding {
        id: id.into(),
        area,
        severity,
        title: title.to_string(),
        detail: detail.into(),
        evidence: String::new(),
        param: None,
        report: false,
    }
}

fn is_http(url: &str) -> bool {
    url.get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
}

pub fn check(p: &Page<'_>, out: &mut Vec<Finding>) {
    transport(p, out);
    content_type(p, out);
    if p.page {
        framing(p, out);
        referrer(p, out);
        permissions(p, out);
        isolation(p, out);
    }
    cors(p, out);
    cookies(p, out);
    other(p, out);
}

fn transport(p: &Page<'_>, out: &mut Vec<Finding>) {
    let name = "strict-transport-security";
    let mut add = |id: &str, severity, title: &str, detail: &str| {
        out.push(finding(id, Area::Transport, severity, title, detail));
    };
    if is_http(p.url) {
        if p.page {
            add(
                "plain-http",
                Medium,
                "The page came over plain HTTP",
                "Anybody on the network can read and change it, headers included. Browsers ignore \
                 Strict-Transport-Security over HTTP.",
            );
        }
        return;
    }
    let Some(value) = p.head.get(name) else {
        add(
            "hsts-missing",
            Medium,
            "No Strict-Transport-Security",
            "A visitor's first request may go over plain HTTP, where it can be intercepted and \
             kept there.",
        );
        return;
    };
    if p.head.all(name).count() > 1 {
        add(
            "hsts-twice",
            Low,
            "Strict-Transport-Security is sent twice",
            "Browsers use the first header only.",
        );
    }
    let parts: Vec<String> = value
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let age = parts.iter().find_map(|s| {
        let v = s.strip_prefix("max-age")?.trim_start().strip_prefix('=')?;
        v.trim().trim_matches('"').parse::<u64>().ok()
    });
    let subdomains = parts.iter().any(|s| s == "includesubdomains");
    match age {
        None => add(
            "hsts-invalid",
            Medium,
            "Strict-Transport-Security has no valid max-age",
            "Browsers ignore the header without one.",
        ),
        Some(0) => add(
            "hsts-off",
            Medium,
            "Strict-Transport-Security is switched off",
            "max-age=0 makes browsers forget that the site is HTTPS only.",
        ),
        Some(n) if n < SHORT_HSTS => add(
            "hsts-short",
            Low,
            "Strict-Transport-Security is short",
            "Visitors who stay away longer than max-age lose the protection. A year (31536000) is \
             usual.",
        ),
        Some(_) => {}
    }
    if !subdomains && age.is_some_and(|n| n > 0) {
        add(
            "hsts-subdomains",
            Info,
            "Subdomains are not covered",
            "Without includeSubDomains, a subdomain can still be reached over HTTP and set \
             cookies for the whole site.",
        );
    }
    if parts.iter().any(|s| s == "preload") && (!subdomains || age.is_none_or(|n| n < YEAR)) {
        add(
            "hsts-preload",
            Info,
            "The preload flag has no effect",
            "The browsers' preload list asks for includeSubDomains and a max-age of at least a \
             year.",
        );
    }
}

fn content_type(p: &Page<'_>, out: &mut Vec<Finding>) {
    match p.head.get("x-content-type-options") {
        Some(v)
            if v.split(',')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("nosniff") => {}
        Some(v) => out.push(finding(
            "nosniff-invalid",
            Area::ContentType,
            Low,
            "X-Content-Type-Options is not valid",
            format!("Its only value is nosniff; the response has {v:?}."),
        )),
        None => out.push(finding(
            "nosniff-missing",
            Area::ContentType,
            Low,
            "No X-Content-Type-Options",
            "Without nosniff a browser may run a response as another type than it was sent as, \
             such as an uploaded file as a script.",
        )),
    }
}

fn framing(p: &Page<'_>, out: &mut Vec<Finding>) {
    let ancestors: Vec<bool> = p
        .policies
        .iter()
        .filter_map(Policy::limits_framing)
        .collect();
    if ancestors.contains(&true) {
        return;
    }
    let mut add = |id: &str, severity, title: &str, detail: String| {
        out.push(finding(id, Area::Framing, severity, title, detail));
    };
    if !ancestors.is_empty() {
        add(
            "framing-open",
            Medium,
            "Any site may frame the page",
            "frame-ancestors allows any host, and browsers then ignore X-Frame-Options. The page \
             is open to clickjacking."
                .to_string(),
        );
        return;
    }
    let mut values: Vec<String> = p
        .head
        .all("x-frame-options")
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_ascii_uppercase())
        .collect();
    values.dedup();
    match values.as_slice() {
        [] => add(
            "framing-missing",
            Medium,
            "Any site may frame the page",
            "There is neither frame-ancestors nor X-Frame-Options, so the page is open to \
             clickjacking."
                .to_string(),
        ),
        [v] if v == "DENY" || v == "SAMEORIGIN" => add(
            "framing-old",
            Info,
            "Framing is limited by the older header only",
            "X-Frame-Options works. frame-ancestors replaces it and can name several sites."
                .to_string(),
        ),
        [v] => add(
            "framing-invalid",
            Medium,
            "X-Frame-Options is not valid",
            format!(
                "Browsers ignore {v:?}. ALLOW-FROM was dropped; use frame-ancestors to name sites."
            ),
        ),
        _ => add(
            "framing-conflict",
            Low,
            "X-Frame-Options has several values",
            "Browsers have not always agreed on what to do then. Send one value.".to_string(),
        ),
    }
}

const REFERRER_POLICIES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

fn referrer(p: &Page<'_>, out: &mut Vec<Finding>) {
    let name = "referrer-policy";
    let last = p
        .head
        .all(name)
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| REFERRER_POLICIES.contains(&v.as_str()))
        .last();
    let (id, severity, title, detail) = match last.as_deref() {
        Some("unsafe-url") => (
            "referrer-unsafe",
            Medium,
            "Full addresses go to other sites",
            "unsafe-url sends the path and query to every site the page links to or loads from, \
             also over HTTP.",
        ),
        Some("no-referrer-when-downgrade") => (
            "referrer-full",
            Low,
            "Full addresses go to other HTTPS sites",
            "no-referrer-when-downgrade sends the path and query, with any token in it, to other \
             sites.",
        ),
        Some(_) => return,
        None if p.head.get(name).is_some() => (
            "referrer-invalid",
            Low,
            "Referrer-Policy is not valid",
            "Browsers ignore it and use their default.",
        ),
        None => (
            "referrer-missing",
            Info,
            "No Referrer-Policy",
            "Current browsers then send only the origin to other sites \
             (strict-origin-when-cross-origin).",
        ),
    };
    out.push(finding(id, Area::Referrer, severity, title, detail));
}

fn permissions(p: &Page<'_>, out: &mut Vec<Finding>) {
    let Some(value) = p.head.get("permissions-policy") else {
        let detail = if p.head.get("feature-policy").is_some() {
            "Feature-Policy is its old name, and current browsers no longer read it."
        } else {
            "The page does not limit the camera, microphone, location and other features for \
             itself or its frames."
        };
        out.push(finding(
            "permissions-missing",
            Area::Permissions,
            Info,
            "No Permissions-Policy",
            detail,
        ));
        return;
    };
    let open: Vec<&str> = value
        .split(',')
        .filter_map(|d| d.split_once('='))
        .filter(|(_, v)| ["*", "(*)"].contains(&v.trim()))
        .map(|(n, _)| n.trim())
        .filter(|n| {
            [
                "camera",
                "microphone",
                "geolocation",
                "display-capture",
                "payment",
                "usb",
                "serial",
                "hid",
                "clipboard-read",
            ]
            .contains(n)
        })
        .collect();
    if !open.is_empty() {
        out.push(finding(
            "permissions-open",
            Area::Permissions,
            Low,
            "Sensitive features are open to every frame",
            format!("{} may be asked for by any embedded site.", open.join(", ")),
        ));
    }
}

fn isolation(p: &Page<'_>, out: &mut Vec<Finding>) {
    let v = p.head.get("cross-origin-opener-policy").map(|v| {
        v.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    });
    if v.is_none_or(|v| v == "unsafe-none") {
        out.push(finding(
            "coop",
            Area::Isolation,
            Info,
            "No Cross-Origin-Opener-Policy",
            "A site that opens this page in a new window keeps a handle on it. same-origin, or \
             same-origin-allow-popups when the site uses pop-ups to sign in, cuts that.",
        ));
    }
}

/// `https://a.test` of a URL.
fn origin(url: &str) -> &str {
    let from = url.find("://").map_or(0, |i| i + 3);
    let end = url[from..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| from + i);
    &url[..end]
}

fn cors(p: &Page<'_>, out: &mut Vec<Finding>) {
    let Some(allowed) = p.head.get("access-control-allow-origin") else {
        return;
    };
    let credentials = p
        .head
        .get("access-control-allow-credentials")
        .is_some_and(|v| v == "true");
    let asked = p.request.get("origin");
    let found = if allowed == "*" && credentials {
        Some((
            "cors-star-credentials",
            Low,
            "CORS settings contradict each other",
            "Browsers refuse credentials together with an allowed origin of *. The server may \
             echo the origin elsewhere to get around that; look for it."
                .to_string(),
        ))
    } else if allowed.eq_ignore_ascii_case("null") {
        Some((
            "cors-null",
            if credentials { Medium } else { Low },
            "The null origin may read the response",
            "Any site can make a sandboxed frame, whose origin is null.".to_string(),
        ))
    } else if credentials
        && asked == Some(allowed)
        && !p.url.is_empty()
        && !origin(p.url).eq_ignore_ascii_case(allowed)
    {
        Some((
            "cors-echo",
            Info,
            "Another origin may read the response with cookies",
            format!(
                "{allowed} asked and was allowed. Send the request again with an origin of your \
                 own to see whether the server allows any."
            ),
        ))
    } else {
        None
    };
    if let Some((id, severity, title, detail)) = found {
        out.push(finding(id, Area::Cors, severity, title, detail));
    }
}

/// Whether a cookie's name says it holds a session or token.
fn is_session(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    // A CSRF cookie is often read by scripts on purpose.
    !n.contains("csrf")
        && !n.contains("xsrf")
        && ["sess", "sid", "auth", "token", "jwt", "login", "remember"]
            .iter()
            .any(|w| n.contains(w))
}

fn cookies(p: &Page<'_>, out: &mut Vec<Finding>) {
    let http = is_http(p.url);
    for line in p.head.all("set-cookie").take(50) {
        let mut parts = line.split(';');
        let pair = parts.next().unwrap_or("");
        let name = pair.split('=').next().unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        let attrs: Vec<(String, &str)> = parts
            .map(|a| {
                let (k, v) = a.split_once('=').unwrap_or((a, ""));
                (k.trim().to_ascii_lowercase(), v.trim())
            })
            .collect();
        let attr = |n: &str| attrs.iter().rfind(|(k, _)| k == n).map(|(_, v)| *v);
        // One being deleted holds nothing.
        if attr("max-age").is_some_and(|v| v == "0" || v.starts_with('-'))
            || (attr("max-age").is_none() && attr("expires").is_some_and(|v| v.contains("1970")))
        {
            continue;
        }
        let secure = attr("secure").is_some();
        let session = is_session(name);
        let mut add = |id: &str, severity, title: &str, detail: String, report: bool| {
            let mut f = finding(
                format!("{id}:{name}"),
                Area::Cookies,
                severity,
                title,
                detail,
            );
            // The name and attributes only.
            let mut shown = format!("Set-Cookie: {name}=...");
            for (k, v) in &attrs {
                shown.push_str("; ");
                shown.push_str(k);
                if !v.is_empty() {
                    shown.push('=');
                    shown.push_str(v);
                }
            }
            f.evidence = shown;
            f.param = Some(name.to_string());
            f.report = report;
            out.push(f);
        };
        let lower = name.to_ascii_lowercase();
        let host_prefix = lower.starts_with("__host-");
        if (host_prefix || lower.starts_with("__secure-"))
            && (!secure || (host_prefix && (attr("domain").is_some() || attr("path") != Some("/"))))
        {
            let needs = if host_prefix {
                "Secure, Path=/ and no Domain"
            } else {
                "Secure"
            };
            add(
                "cookie-prefix",
                Low,
                "Browsers refuse this cookie",
                format!("The prefix of {name} asks for {needs}."),
                true,
            );
            continue;
        }
        if !secure && !http {
            add(
                "cookie-secure",
                if session { Medium } else { Low },
                "A cookie may go over plain HTTP",
                format!("{name} has no Secure attribute."),
                false,
            );
        }
        if session && attr("httponly").is_none() {
            add(
                "cookie-httponly",
                Medium,
                "Scripts can read a session cookie",
                format!("{name} has no HttpOnly attribute, so an injected script can take it."),
                false,
            );
        }
        match attr("samesite").map(str::to_ascii_lowercase).as_deref() {
            Some("lax" | "strict") => {}
            Some("none") if secure => {
                if session {
                    add(
                        "cookie-samesite-none",
                        Low,
                        "A session cookie goes along with requests from other sites",
                        format!(
                            "{name} has SameSite=None. That is needed only when other sites embed \
                             or call this one; it leaves cross-site request forgery to other \
                             defences."
                        ),
                        false,
                    );
                }
            }
            Some("none") => add(
                "cookie-samesite-insecure",
                Low,
                "Browsers refuse this cookie",
                format!("{name} has SameSite=None without Secure."),
                false,
            ),
            _ => add(
                "cookie-samesite",
                Info,
                "A cookie leaves SameSite to the browser",
                format!(
                    "{name} has no valid SameSite attribute. Chromium-based browsers then use Lax; \
                     others may send it along with requests from other sites."
                ),
                false,
            ),
        }
    }
}

fn other(p: &Page<'_>, out: &mut Vec<Finding>) {
    let mut add = |id: &str, title: &str, detail: String| {
        out.push(finding(id, Area::Other, Info, title, detail));
    };
    if p.head
        .get("x-xss-protection")
        .is_some_and(|v| !v.trim_start().starts_with('0'))
    {
        add(
            "xss-protection",
            "X-XSS-Protection is obsolete",
            "Current browsers have no such filter, and in old ones it could be abused. Leave it \
             out or send 0."
                .to_string(),
        );
    }
    for (name, why) in [
        ("public-key-pins", "Browsers dropped key pinning."),
        (
            "expect-ct",
            "Browsers dropped it: certificate transparency is always required.",
        ),
        (
            "x-content-security-policy",
            "Only browsers of long ago read it. Use Content-Security-Policy.",
        ),
        (
            "x-webkit-csp",
            "Only browsers of long ago read it. Use Content-Security-Policy.",
        ),
    ] {
        if p.head.get(name).is_some() {
            add(
                &format!("obsolete:{name}"),
                "An obsolete header",
                format!("{name}: {why}"),
            );
        }
    }
    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ] {
        if let Some(v) = p.head.get(name)
            && (name != "server" || v.bytes().any(|b| b.is_ascii_digit()))
        {
            add(
                &format!("version:{name}"),
                "The software names itself",
                format!("{name}: {v}"),
            );
        }
    }
}

/// Header lines to start from: the policy, and what `findings` miss.
pub fn suggest(
    head: &Head,
    url: &str,
    findings: &[Finding],
    current: Option<&Policy>,
) -> Vec<(String, String)> {
    let found = |id: &str| findings.iter().any(|f| f.id == id);
    let area = |a: Area| {
        findings
            .iter()
            .any(|f| f.area == a && f.severity > Severity::Info)
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let mut add = |n: &str, v: &str| out.push((n.to_string(), v.to_string()));
    if area(Area::Csp) || area(Area::Framing) {
        let framing = match head.get("x-frame-options") {
            Some(v) if v.eq_ignore_ascii_case("deny") => "'none'",
            _ => "'self'",
        };
        add(REPORT_ONLY, &csp::suggest(current, framing));
    }
    if area(Area::Transport) && !is_http(url) {
        add("Strict-Transport-Security", "max-age=31536000");
    }
    if area(Area::ContentType) {
        add("X-Content-Type-Options", "nosniff");
    }
    if area(Area::Referrer) || found("referrer-missing") {
        add("Referrer-Policy", "strict-origin-when-cross-origin");
    }
    if area(Area::Permissions) || found("permissions-missing") {
        add(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        );
    }
    if found("coop") {
        add("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
    }
    out
}
