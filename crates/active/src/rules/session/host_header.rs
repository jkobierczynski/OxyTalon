//! Host header injection.
//!
//! Ported from brainproxy's `scan/active/rules/host_header.rs` (its own rule,
//! Apache-2.0); the attack ideas follow the WSTG Host-header testing guide.
//! ZAP has no single equivalent scan rule, so this keeps brainproxy's numbering
//! intent but uses an OxyTalon rule id.
//!
//! Page-scoped and non-destructive: the out-of-band parts of brainproxy's rule
//! (routing-based SSRF and password-reset poisoning, which need an OAST
//! listener) are out of scope here. What remains is the reflected part.
//!
//! A made-up `.invalid` host (which never resolves) is put, one request at a
//! time, where an application may read "its own" host: `X-Forwarded-Host`,
//! `X-Host`, `X-Forwarded-Server`, `X-Original-Host`, a `Forwarded: host=`
//! header, an absolute-URI request line keeping the real Host, and a second
//! `Host` header. The connection always goes to the target through the engine's
//! scope-checked connector; only the header text names another host. If the
//! answer then uses that made-up host as the host of a URL it gives the browser
//! (a redirect, a link, a form action, a `<base>`, a script or stylesheet URL),
//! the application builds URLs from a client-controlled host — poisonable in a
//! cache or an emailed link. Every request carries a cache buster.

use oxytalon_model::{Confidence, Severity};

use crate::canary;
use crate::points::{PointOptions, points};
use crate::probe::BoxFuture;
use crate::raw::{header, set_header, split_head_body};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};

static INJECTION: AlertDef = AlertDef {
    alert_ref: "100010-1",
    name: "Host Header Injection",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 644,
    wasc: 0,
    description: "The application builds URLs from a host named in the request (the Host header, a forwarding \
        header such as X-Forwarded-Host, or the request line) instead of a host it knows is its own: a host the \
        scan made up came back in a redirect, a link, a form action, a base URL or a script URL. Where that \
        response is cached, or the host goes into an email such as a password reset link, an attacker sends \
        users, and their tokens, to a host of their choosing.",
    solution: "Build absolute URLs from a configured canonical host, never from request headers. Accept forwarding \
        headers only from your own proxies, and have the front end reject or overwrite Host values it doesn't \
        serve.",
    references: &[
        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection",
        "https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",
        "https://www.rfc-editor.org/rfc/rfc7239",
    ],
};

static ALERTS: [&AlertDef; 1] = [&INJECTION];

/// Where the made-up host goes.
#[derive(Clone, Copy)]
enum Place {
    /// A header set to the host (replacing one the request has).
    Header(&'static str),
    /// `Forwarded: host=...`.
    Forwarded,
    /// The request line's target in absolute form with the host, Host kept.
    AbsoluteUri,
    /// A second Host header after the real one.
    SecondHost,
}

/// In the order tried; the first is the only one a form that may send email gets
/// below strength high.
const PLACES: &[Place] = &[
    Place::Header("X-Forwarded-Host"),
    Place::Header("X-Host"),
    Place::Header("X-Forwarded-Server"),
    Place::Header("X-Original-Host"),
    Place::Forwarded,
    Place::AbsoluteUri,
    Place::SecondHost,
];

impl Place {
    /// What a finding names as its parameter.
    fn param(self) -> &'static str {
        match self {
            Place::Header(h) => h,
            Place::Forwarded => "Forwarded",
            Place::AbsoluteUri => "request line (absolute URI)",
            Place::SecondHost => "Host (a second one)",
        }
    }

    /// `request` with `host` put in this place, and what was put there (the
    /// attack); None when the request can't carry it.
    fn apply(self, request: &[u8], host: &str) -> Option<(Vec<u8>, String)> {
        match self {
            Place::Header(name) => {
                Some((set_header(request, name, host), format!("{name}: {host}")))
            }
            Place::Forwarded => {
                // RFC 7239: a value with a `:` (a port) is a quoted string.
                let value = if host.contains(':') {
                    format!("host=\"{host}\"")
                } else {
                    format!("host={host}")
                };
                Some((
                    set_header(request, "Forwarded", &value),
                    format!("Forwarded: {value}"),
                ))
            }
            Place::AbsoluteUri => {
                let end = request.iter().position(|&b| b == b'\n')?;
                let line = std::str::from_utf8(&request[..end]).ok()?;
                let mut parts = line.splitn(3, ' ');
                let (method, target, rest) = (parts.next()?, parts.next()?, parts.next()?);
                if !target.starts_with('/') {
                    return None;
                }
                let mut out = format!("{method} http://{host}{target} {rest}").into_bytes();
                out.extend_from_slice(&request[end..]);
                Some((out, format!("{method} http://{host}{target}")))
            }
            Place::SecondHost => {
                let (head, body) = split_head_body(request);
                let head = std::str::from_utf8(head).ok()?.trim_end_matches("\r\n");
                let mut lines: Vec<&str> = head.split("\r\n").collect();
                let line = format!("Host: {host}");
                let at = lines
                    .iter()
                    .rposition(|l| l.get(..5).is_some_and(|n| n.eq_ignore_ascii_case("host:")));
                lines.insert(at.map_or(lines.len(), |i| i + 1), &line);
                let mut out = lines.join("\r\n").into_bytes();
                out.extend_from_slice(b"\r\n\r\n");
                out.extend_from_slice(body);
                Some((out, line))
            }
        }
    }
}

/// Words in a path that name a form that sends email to reset or recover an account.
const MAIL_PATHS: &[&str] = &[
    "reset",
    "forgot",
    "recover",
    "lostpassword",
    "lost-password",
    "lost_password",
];
/// Words in a parameter's name that say the request carries an email address or a reset.
const MAIL_PARAMS: &[&str] = &["mail", "reset", "forgot"];

/// Whether the base request looks like a form that sends email (a password
/// reset): a path naming a reset or account recovery, or a parameter naming an
/// email address. Saying yes too often only sends fewer requests.
fn sends_email(path: &str, request: &[u8]) -> bool {
    let path = path.to_ascii_lowercase();
    if MAIL_PATHS.iter().any(|w| path.contains(w)) {
        return true;
    }
    let opts = PointOptions {
        names: false,
        graphql: false,
        ..PointOptions::default()
    };
    points(request, &opts).iter().any(|p| {
        let name = p.name.to_ascii_lowercase();
        MAIL_PARAMS.iter().any(|w| name.contains(w))
    })
}

/// Content types no link is built in.
fn media(content_type: &str) -> bool {
    ["image/", "font/", "audio/", "video/"]
        .iter()
        .any(|t| content_type.starts_with(t))
}

pub struct HostHeaderInjection;

impl ActiveRule for HostHeaderInjection {
    fn id(&self) -> &'static str {
        "active/host-header"
    }
    fn name(&self) -> &'static str {
        "Host Header Injection"
    }
    fn zap_plugin_id(&self) -> u32 {
        100010
    }
    fn cwe(&self) -> u32 {
        644
    }
    fn wasc(&self) -> u32 {
        0
    }
    fn category(&self) -> Category {
        Category::Misconfiguration
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Page
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move { run(cx).await })
    }
}

async fn run(cx: &Cx<'_>) {
    if cx.stopped() {
        return;
    }
    let content_type = header(&cx.base_response().request, "content-type")
        .or_else(|| {
            cx.base_response()
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
        })
        .unwrap_or_default()
        .to_ascii_lowercase();
    if media(&content_type) {
        return;
    }
    let request = cx.base_request().to_vec();
    let path = crate::raw::target(&request);
    let path = path.split('?').next().unwrap_or(&path);
    let mail = sends_email(path, &request);
    let all = !mail || cx.strength() >= crate::policy::Strength::High;
    let note = if mail && !all {
        " The request looks like a form that sends email (a password reset, say), so below strength high only \
          X-Forwarded-Host was tried: each request may email a real user."
    } else if mail {
        " The request looks like a form that sends email (a password reset, say): each request may have emailed a \
          real user."
    } else {
        ""
    };

    let take = if all { PLACES.len() } else { 1 };
    for &place in PLACES.iter().take(take) {
        if cx.stopped() {
            return;
        }
        let host = canary::canary();
        let Some((req, attack)) = place.apply(&request, &host) else {
            continue;
        };
        let req = canary::bust(&req);
        let Ok(resp) = cx.send(req).await else {
            continue;
        };
        if let Some(evidence) = canary::reflected_in_link_context(&resp, &host) {
            let mut info = format!(
                "The host {host} sent as {} came back as a URL's host.",
                place.param()
            );
            if matches!(place, Place::AbsoluteUri) {
                info.push_str(
                    " HTTP/1.1 tells a server to prefer an absolute request target over Host, so this one matters \
                     where a front end routes by Host and passes the request line on as it is.",
                );
            }
            info.push_str(note);
            cx.report(
                INJECTION
                    .raise(Some(place.param().to_string()), evidence)
                    .payload(attack)
                    .other_info(info),
                &resp,
            );
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::policy::Strength;

    const REQ: &[u8] =
        b"POST /forgot?x=1 HTTP/1.1\r\nHost: app.test\r\nContent-Length: 3\r\n\r\na=b";

    #[test]
    fn each_place_carries_the_host() {
        let text = |p: Place| String::from_utf8(p.apply(REQ, "h.invalid").unwrap().0).unwrap();
        assert!(text(Place::Header("X-Host")).contains("\r\nX-Host: h.invalid\r\n"));
        assert!(text(Place::Forwarded).contains("\r\nForwarded: host=h.invalid\r\n"));
        let (fwd, _) = Place::Forwarded.apply(REQ, "o.test:8081").unwrap();
        assert!(
            String::from_utf8(fwd)
                .unwrap()
                .contains("Forwarded: host=\"o.test:8081\"")
        );
        assert_eq!(
            text(Place::AbsoluteUri),
            "POST http://h.invalid/forgot?x=1 HTTP/1.1\r\nHost: app.test\r\nContent-Length: 3\r\n\r\na=b"
        );
        assert_eq!(
            text(Place::SecondHost),
            "POST /forgot?x=1 HTTP/1.1\r\nHost: app.test\r\nHost: h.invalid\r\nContent-Length: 3\r\n\r\na=b"
        );
        assert!(
            Place::AbsoluteUri
                .apply(b"OPTIONS * HTTP/1.1\r\n\r\n", "h")
                .is_none()
        );
    }

    #[test]
    fn forms_that_may_send_email_are_told() {
        assert!(sends_email(
            "/account/forgot-password",
            b"GET /account/forgot-password HTTP/1.1\r\n\r\n"
        ));
        let post = b"POST /api/users HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuserEmail=a";
        assert!(sends_email("/api/users", post));
        assert!(!sends_email(
            "/products",
            b"GET /products?id=1 HTTP/1.1\r\n\r\n"
        ));
    }

    #[tokio::test]
    async fn host_reflected_into_a_link_is_found() {
        // The app builds a password-reset link from X-Forwarded-Host.
        let (f, _) = run_with(
            &HostHeaderInjection,
            get("/reset"),
            html(200, "<a href=\"http://app.test/reset\">reset</a>"),
            Strength::High,
            |r| {
                let host = r
                    .header("x-forwarded-host")
                    .or_else(|| r.header("x-host"))
                    .unwrap_or_else(|| "app.test".into());
                html(
                    200,
                    &format!("<a href=\"http://{host}/reset?t=1\">reset</a>"),
                )
            },
        )
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].alert.alert_ref, "100010-1");
    }

    #[tokio::test]
    async fn host_only_echoed_as_text_is_quiet() {
        // The page lists request headers as text but builds no link from them.
        let (f, _) = run_with(
            &HostHeaderInjection,
            get("/debug"),
            html(200, "<p>headers</p>"),
            Strength::High,
            |r| {
                let host = r.header("x-forwarded-host").unwrap_or_default();
                html(200, &format!("<p>X-Forwarded-Host: {host}</p>"))
            },
        )
        .await;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn canonical_host_app_is_quiet() {
        let (f, _) = run_with(
            &HostHeaderInjection,
            get("/home"),
            html(200, "<a href=\"http://app.test/home\">home</a>"),
            Strength::High,
            |_| html(200, "<a href=\"http://app.test/home\">home</a>"),
        )
        .await;
        assert!(f.is_empty());
    }
}
