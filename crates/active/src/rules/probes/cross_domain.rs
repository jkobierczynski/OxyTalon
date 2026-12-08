//! Overly permissive Adobe/Silverlight cross-domain policy files.
//!
//! Ported from OWASP ZAP's `CrossDomainScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 20016, Apache-2.0). A host-scoped rule: it reads
//! `/crossdomain.xml` (Flash) and `/clientaccesspolicy.xml` (Silverlight) at
//! the host root and reports a wildcard that lets any origin make credentialed
//! cross-domain requests to the site.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::common::{host_file_probe, is_text_type};
use crate::probe::Response;
use crate::rule::{AlertDef, Cx};

static FLASH: AlertDef = AlertDef {
    alert_ref: "20016-1",
    name: "Cross-Domain Misconfiguration (Adobe)",
    severity: Severity::Medium,
    confidence: Confidence::High,
    cwe: 264,
    wasc: 14,
    description: "The Adobe cross-domain policy file (crossdomain.xml) allows access from any domain (`domain=\"*\"`). \
        Flash and any client that honours the policy can then make cross-domain requests to this site, with the \
        user's credentials, and read the responses.",
    solution: "Restrict the policy to the specific domains that need cross-domain access, or remove crossdomain.xml \
        if Flash cross-domain access is not required.",
    references: &[
        "https://www.adobe.com/devnet-docs/acrobatetk/tools/AppSec/CrossDomain_PolicyFile_Specification.pdf",
    ],
};

static SILVERLIGHT: AlertDef = AlertDef {
    alert_ref: "20016-2",
    name: "Cross-Domain Misconfiguration (Silverlight)",
    severity: Severity::Medium,
    confidence: Confidence::High,
    cwe: 264,
    wasc: 14,
    description: "The Silverlight cross-domain policy file (clientaccesspolicy.xml) grants access from any domain \
        (`uri=\"*\"`). A Silverlight client from any origin can then make cross-domain requests to this site with \
        the user's credentials and read the responses.",
    solution: "Restrict the grant to the specific domains that need access, or remove clientaccesspolicy.xml if it \
        is not required.",
    references: &[
        "https://learn.microsoft.com/previous-versions/windows/silverlight/dotnet-windows-silverlight/cc197955(v=vs.95)",
    ],
};

static ALERTS: [&AlertDef; 2] = [&FLASH, &SILVERLIGHT];

/// `domain="*"` (any attribute spelling, single or double quotes).
static WILDCARD_DOMAIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)domain\s*=\s*["']\*["']"#).unwrap());
/// `uri="*"` inside a Silverlight grant.
static WILDCARD_URI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)uri\s*=\s*["']\*["']"#).unwrap());

/// An XML policy document (not an HTML 404 served with 200).
fn is_xml(resp: &Response) -> bool {
    let ct = resp.content_type();
    (ct.is_empty() || is_text_type(&ct) && !ct.contains("html"))
        && resp.body_str().trim_start().starts_with('<')
}

async fn run(cx: &Cx<'_>) {
    // crossdomain.xml (Flash).
    if let Some(resp) = host_file_probe(cx, "/crossdomain.xml").await
        && is_xml(&resp)
        && resp.body_str().contains("cross-domain-policy")
        && WILDCARD_DOMAIN.is_match(resp.body_str())
    {
        let ev = WILDCARD_DOMAIN
            .find(resp.body_str())
            .map_or_else(|| resp.status_line.clone(), |m| m.as_str().to_string());
        cx.report(
            FLASH.raise(None::<String>, ev).payload("/crossdomain.xml"),
            &resp,
        );
    }
    if cx.stopped() {
        return;
    }
    // clientaccesspolicy.xml (Silverlight).
    if let Some(resp) = host_file_probe(cx, "/clientaccesspolicy.xml").await
        && is_xml(&resp)
        && resp.body_str().contains("access-policy")
        && WILDCARD_URI.is_match(resp.body_str())
    {
        let ev = WILDCARD_URI
            .find(resp.body_str())
            .map_or_else(|| resp.status_line.clone(), |m| m.as_str().to_string());
        cx.report(
            SILVERLIGHT
                .raise(None::<String>, ev)
                .payload("/clientaccesspolicy.xml"),
            &resp,
        );
    }
}

probe_rule!(CrossDomainPolicy, "active/cross-domain-policy", "Cross-Domain Misconfiguration",
    zap: 20016, cwe: 264, wasc: 14, Misconfiguration, Host, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    const XML: &[(&str, &str)] = &[("Content-Type", "text/xml")];

    #[tokio::test]
    async fn wildcard_flash_policy_is_found() {
        let f = run_with(
            &CrossDomainPolicy,
            get("/"),
            html(200, "home"),
            crate::policy::Strength::Medium,
            |r| match r.path() {
                "/crossdomain.xml" => resp(
                    200,
                    XML,
                    "<cross-domain-policy><allow-access-from domain=\"*\"/></cross-domain-policy>",
                ),
                _ => not_found(),
            },
        )
        .await
        .0;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].alert.alert_ref, "20016-1");
    }

    #[tokio::test]
    async fn wildcard_silverlight_policy_is_found() {
        let f = run_with(
            &CrossDomainPolicy,
            get("/"),
            html(200, "home"),
            crate::policy::Strength::Medium,
            |r| match r.path() {
                "/clientaccesspolicy.xml" => resp(
                    200,
                    XML,
                    "<access-policy><cross-domain-access><policy><allow-from><domain uri=\"*\"/></allow-from></policy></cross-domain-access></access-policy>",
                ),
                _ => not_found(),
            },
        )
        .await
        .0;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].alert.alert_ref, "20016-2");
    }

    #[tokio::test]
    async fn specific_domain_is_quiet() {
        let f = run_with(
            &CrossDomainPolicy,
            get("/"),
            html(200, "home"),
            crate::policy::Strength::Medium,
            |r| match r.path() {
                "/crossdomain.xml" => resp(
                    200,
                    XML,
                    "<cross-domain-policy><allow-access-from domain=\"api.example.test\"/></cross-domain-policy>",
                ),
                _ => not_found(),
            },
        )
        .await
        .0;
        assert!(f.is_empty());
    }

    #[tokio::test]
    async fn html_404_served_as_200_is_quiet() {
        let f = run_with(
            &CrossDomainPolicy,
            get("/"),
            html(200, "home"),
            crate::policy::Strength::Medium,
            |_| html(200, "<html>not found, domain=\"*\" in text</html>"),
        )
        .await
        .0;
        assert!(f.is_empty());
    }
}
