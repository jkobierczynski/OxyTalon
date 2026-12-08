//! `WEB-INF/web.xml` deployment-descriptor disclosure.
//!
//! A subset of OWASP ZAP's `SourceCodeDisclosureWebInfScanRule` (zap-extensions
//! `ascanrules`, plugin 10045, Apache-2.0): it requests the Java web
//! application's `WEB-INF/web.xml`, which the servlet container is meant to keep
//! private, and reports it when it is served. ZAP additionally reads the servlet
//! classes named in the descriptor and decompiles them; that part is not ported.

use oxytalon_model::{Confidence, Severity};

use super::common::{base_path, request_for, testable_path};
use crate::probe::Response;
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "10045",
    name: "Source Code Disclosure - /WEB-INF folder",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 541,
    wasc: 34,
    description: "The Java web application's deployment descriptor (WEB-INF/web.xml) is served to the client. \
        WEB-INF is meant to be private: web.xml maps the application's servlets, filters, URL patterns and \
        parameters, and may list internal classes and credentials, which helps an attacker understand and target \
        the application.",
    solution: "Configure the server so that the WEB-INF directory cannot be requested over HTTP (it must only be \
        read by the servlet container), and keep secrets out of web.xml.",
    references: &["https://cwe.mitre.org/data/definitions/541.html"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// A served deployment descriptor, not an HTML error page.
fn is_web_xml(resp: &Response) -> bool {
    resp.status == 200 && resp.body_str().contains("<web-app")
}

async fn run(cx: &Cx<'_>) {
    // The page's own directory, then the application/host root.
    let mut paths = vec![testable_path(&base_path(cx), "WEB-INF/web.xml")];
    if !paths.contains(&"/WEB-INF/web.xml".to_string()) {
        paths.push("/WEB-INF/web.xml".to_string());
    }
    for path in paths {
        if cx.stopped() {
            return;
        }
        let Ok(resp) = cx.send(request_for(cx, "GET", &path)).await else {
            continue;
        };
        if is_web_xml(&resp) {
            cx.report(
                ALERT
                    .raise(None::<String>, resp.status_line.clone())
                    .payload(path),
                &resp,
            );
            return;
        }
    }
}

probe_rule!(WebInf, "active/web-inf", "Source Code Disclosure - /WEB-INF folder",
    zap: 10045, cwe: 541, wasc: 34, Disclosure, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    const WEB_XML: &str = "<?xml version=\"1.0\"?><web-app><servlet><servlet-name>x</servlet-name></servlet></web-app>";

    #[tokio::test]
    async fn exposed_web_xml_is_found() {
        let f = scan_page(&WebInf, "/app/index.jsp", |r| {
            if r.path() == "/app/WEB-INF/web.xml" {
                resp(200, &[("Content-Type", "application/xml")], WEB_XML)
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].alert.alert_ref, "10045");
    }

    #[tokio::test]
    async fn web_xml_at_root_is_found() {
        let f = scan_page(&WebInf, "/index.jsp", |r| {
            if r.path() == "/WEB-INF/web.xml" {
                resp(200, &[], WEB_XML)
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
    }

    #[tokio::test]
    async fn protected_web_inf_is_quiet() {
        let f = scan_page(&WebInf, "/app/index.jsp", |_| not_found()).await;
        assert!(f.is_empty());
    }
}
