//! Insecure HTTP methods.
//!
//! Ported from OWASP ZAP's `InsecureHttpMethodScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 90028, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/insecure_methods.rs` (Apache-2.0).
//!
//! Asks OPTIONS which methods the resource allows; DELETE listed there is a
//! finding on its own. At MEDIUM it then tries the listed methods; at HIGH and
//! above, TRACE/TRACK and every insecure method whether listed or not. TRACE
//! and TRACK are confirmed by a random cookie echoed back. **Intrusive**: PUT,
//! PATCH and the WebDAV write methods (MKCOL, MOVE, COPY, LOCK, …) can change
//! server state, so the rule is off unless intrusive rules are opted in
//! (brainproxy instead asks for a per-method opt-in the engine does not have).

use oxytalon_model::{Confidence, Severity};

use super::common::{NotFound, base_path_query, request_for, with_body};
use crate::policy::Strength;
use crate::probe::Response;
use crate::raw::{header, set_header};
use crate::rule::{AlertDef, Cx};
use crate::util::rand_u64;

const SOLUTION: &str = "Disable insecure methods such as TRACK, TRACE, and CONNECT on the web server, and ensure \
    that the underlying service implementation does not support insecure methods.";
const REFS: &[&str] = &[
    "https://projects.webappsec.org/w/page/13246925/Fingerprinting",
    "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
];
const STACKEXCHANGE: &str = "See the discussion on stackexchange: \
    https://security.stackexchange.com/questions/21413/how-to-exploit-http-methods";
static DELETE: AlertDef = AlertDef {
    alert_ref: "90028-1",
    name: "Insecure HTTP Method - DELETE",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 749,
    wasc: 45,
    description: "The insecure HTTP method [DELETE] is enabled on the web server for this resource. Depending on the \
        web server configuration, and the underlying implementation responsible for serving the resource, this might \
        or might not be exploitable. The TRACK and TRACE methods may be used by an attacker, to gain access to the \
        authorisation token/session cookie of an application user, even if the session cookie is protected using the \
        'HttpOnly' flag. For the attack to be successful, the application user must typically be using an older web \
        browser, or a web browser which has a Same Origin Policy (SOP) bypass vulnerability. The 'CONNECT' method can \
        be used by a web client to create an HTTP tunnel to third party websites or services.",
    solution: SOLUTION,
    references: REFS,
};

static TRACE: AlertDef = AlertDef {
    alert_ref: "90028-3",
    name: "Insecure HTTP Method - TRACE or TRACK",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 749,
    wasc: 45,
    description: "The insecure HTTP method (TRACE or TRACK) is enabled for this resource, and is exploitable. The \
        TRACK and TRACE methods may be used by an attacker, to gain access to the authorisation token/session cookie \
        of an application user, even if the session cookie is protected using the 'HttpOnly' flag. For the attack to \
        be successful, the application user must typically be using an older web browser, or a web browser which has \
        a Same Origin Policy (SOP) bypass vulnerability.",
    solution: SOLUTION,
    references: REFS,
};

static WEBDAV: AlertDef = AlertDef {
    alert_ref: "90028-5",
    name: "Insecure HTTP Method - WebDAV",
    severity: Severity::Info,
    confidence: Confidence::Medium,
    cwe: 749,
    wasc: 45,
    description: "This HTTP method is a WEBDAV method: COPY, LOCK, MKCOL, MOVE, PROPFIND, PROPPATCH or UNLOCK. If \
        this server is not offering any WEBDAV services, these methods should not be available.",
    solution: SOLUTION,
    references: REFS,
};

static PUT_PATCH: AlertDef = AlertDef {
    alert_ref: "90028-6",
    name: "Insecure HTTP Method - PUT or PATCH",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 749,
    wasc: 45,
    description: "This method is now most commonly used in REST services: PUT is most-often utilized for **update** \
        capabilities, PUT-ing to a known resource URI with the request body containing the newly-updated \
        representation of the original resource, and PATCH for **modify** capabilities, the request only needing to \
        contain the changes to the resource. PUT was originally intended for file management operations.",
    solution: SOLUTION,
    references: REFS,
};

static ALERTS: [&AlertDef; 4] = [&DELETE, &TRACE, &WEBDAV, &PUT_PATCH];

const WEBDAV_METHODS: [&str; 7] = [
    "COPY",
    "LOCK",
    "MKCOL",
    "MOVE",
    "PROPFIND",
    "PROPPATCH",
    "UNLOCK",
];
/// ZAP's insecure methods: PATCH, PUT, then the WebDAV ones.
const INSECURE: [&str; 9] = [
    "PATCH",
    "PUT",
    "COPY",
    "LOCK",
    "MKCOL",
    "MOVE",
    "PROPFIND",
    "PROPPATCH",
    "UNLOCK",
];

fn random(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    (0..len)
        .map(|_| CHARS[(rand_u64() % CHARS.len() as u64) as usize] as char)
        .collect()
}

fn listed(resp: &Response) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for h in ["Allow", "Public"] {
        for m in resp.headers_named(h).flat_map(|v| v.split(',')) {
            let m = m.trim().to_ascii_uppercase();
            if !m.is_empty() && !out.contains(&m) {
                out.push(m);
            }
        }
    }
    out
}

fn http10(req: Vec<u8>) -> Vec<u8> {
    let end = req
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(req.len());
    let line = String::from_utf8_lossy(&req[..end]);
    match line.rsplit_once(' ') {
        Some((start, _)) => [format!("{start} HTTP/1.0").as_bytes(), &req[end..]].concat(),
        None => req,
    }
}

async fn trace(cx: &Cx<'_>, method: &str) {
    let path = format!("/{}", random(12).to_ascii_lowercase());
    let (name, value) = (random(15), random(40));
    let cookie = match header(cx.base_request(), "cookie") {
        Some(c) => format!("{c}; {name}={value}"),
        None => format!("{name}={value}"),
    };
    let req = http10(set_header(
        &request_for(cx, method, &path),
        "Cookie",
        &cookie,
    ));
    let Ok(resp) = cx.send(req).await else {
        return;
    };
    if resp.body_str().contains(&value) {
        let info = format!(
            "A {method} request was sent for this request, with a custom cookie value [{value}]. This cookie value \
             was disclosed in the HTTP response, confirming the vulnerability."
        );
        cx.report(
            TRACE
                .raise(Some(method.to_string()), value)
                .payload(method)
                .other_info(info),
            &resp,
        );
    }
}

async fn try_method(cx: &Cx<'_>, method: &str, not_found: &NotFound) {
    let page = base_path_query(cx);
    let req = match method {
        "PUT" | "PATCH" => {
            let sep = if page.ends_with('/') { "" } else { "/" };
            let path = format!(
                "{}{sep}{}",
                page.split('?').next().unwrap_or("/"),
                random(10).to_ascii_lowercase()
            );
            let body = format!("\"{}\":\"{}\"", random(15), random(15));
            with_body(&request_for(cx, method, &path), body.as_bytes())
        }
        "PROPFIND" => set_header(&request_for(cx, method, &page), "Depth", "0"),
        _ => request_for(cx, method, &page),
    };
    let Ok(resp) = cx.send(req).await else {
        return;
    };
    let ct = resp.content_type();
    if matches!(method, "PUT" | "PATCH") && (ct.contains("json") || ct.contains("xml")) {
        return;
    }
    let evidence = if not_found.page_200(&resp) || resp.status == 201 {
        format!("response code {} for insecure HTTP METHOD", resp.status)
    } else if matches!(resp.status, 401..=403) {
        format!(
            "response code {} for potentially insecure HTTP METHOD",
            resp.status
        )
    } else {
        return;
    };
    let (def, info) = if WEBDAV_METHODS.contains(&method) {
        (&WEBDAV, STACKEXCHANGE.to_string())
    } else {
        (
            &PUT_PATCH,
            format!(
                "{STACKEXCHANGE}, for understanding REST operations see \
                 https://www.restapitutorial.com/lessons/httpmethods.html"
            ),
        )
    };
    cx.report(
        def.raise(Some(method.to_string()), evidence)
            .payload(method)
            .other_info(info),
        &resp,
    );
}

async fn run(cx: &Cx<'_>) {
    let page = base_path_query(cx);
    let Ok(options) = cx.send(request_for(cx, "OPTIONS", &page)).await else {
        return;
    };
    let mut enabled = listed(&options);
    if cx.strength() == Strength::Low || (enabled.is_empty() && cx.strength() == Strength::Medium) {
        return;
    }
    if let Some(i) = enabled.iter().position(|m| m == "DELETE") {
        enabled.remove(i);
        let allowed = options.header("Allow").unwrap_or("").to_string();
        let info = format!(
            "The OPTIONS method disclosed the following enabled HTTP methods for this resource: [{allowed}]"
        );
        cx.report(
            DELETE
                .raise(Some("DELETE".to_string()), "DELETE")
                .payload("OPTIONS")
                .other_info(info),
            &options,
        );
    }
    let to_test: Vec<String> = if cx.strength() >= Strength::High {
        ["TRACK", "TRACE"]
            .iter()
            .chain(INSECURE.iter())
            .map(|m| m.to_string())
            .collect()
    } else {
        enabled
    };
    let not_found = NotFound::learn(cx).await;
    for m in to_test {
        if cx.stopped() {
            return;
        }
        match m.as_str() {
            "TRACE" | "TRACK" => trace(cx, &m).await,
            m if INSECURE.contains(&m) => try_method(cx, m, &not_found).await,
            _ => {}
        }
    }
}

probe_rule!(InsecureMethods, "active/insecure-http-methods", "Insecure HTTP Method", zap: 90028, cwe: 749,
    wasc: 45, Misconfiguration, Page, ALERTS, run, intrusive: true);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    fn allow(methods: &str) -> Response {
        resp(200, &[("Allow", methods)], "")
    }

    #[tokio::test]
    async fn listed_delete_and_working_put_are_found() {
        let f = scan_page(&InsecureMethods, "/api/items", |r| {
            match r.method.as_str() {
                "OPTIONS" => allow("GET, PUT, DELETE"),
                "PUT" => resp(201, &[("Content-Type", "text/plain")], "created"),
                _ => not_found(),
            }
        })
        .await;
        let refs: Vec<_> = f.iter().map(|f| f.alert.alert_ref).collect();
        assert_eq!(refs, ["90028-1", "90028-6"]);
    }

    #[tokio::test]
    async fn trace_echo_is_found_at_high() {
        let (f, _) = run_with(
            &InsecureMethods,
            get("/"),
            html(200, "home"),
            Strength::High,
            |r| match r.method.as_str() {
                "OPTIONS" => allow("GET"),
                "TRACE" => resp(200, &[("Content-Type", "message/http")], &r.text()),
                _ => html(405, "no"),
            },
        )
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].alert.alert_ref, "90028-3");
    }

    #[tokio::test]
    async fn get_only_server_is_quiet() {
        let f = scan_page(&InsecureMethods, "/", |r| {
            if r.method == "OPTIONS" {
                allow("GET, HEAD")
            } else {
                html(405, "Method Not Allowed")
            }
        })
        .await;
        assert!(f.is_empty());
    }

    #[test]
    fn rule_is_intrusive() {
        use crate::rule::ActiveRule;
        assert!(InsecureMethods.intrusive());
    }
}
