//! Page content: mixed content and directory listings.

use std::sync::OnceLock;

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};
use regex::bytes::Regex;

use super::Def;
use crate::{CheckInfo, Exchange, match_evidence};

/// Kept for what the ZAP port of check `directory-listing` does not cover (see
/// `checks::extra`).
pub(crate) const LISTING: Def = Def {
    id: "directory-listing",
    name: "Directory listing",
    severity: Severity::Medium,
    confidence: Confidence::High,
    dedup: Dedup::Path,
    description: "The server shows a generated listing of a directory's files. It reveals files that were not meant to be linked (backups, configuration, source).",
    remediation: "Turn off automatic indexes (Apache `Options -Indexes`, nginx `autoindex off`, IIS directory browsing off) and remove files that should not be served.",
    docs: "Looks in successful responses for the index pages of Apache and nginx (`Index of /`), Python's http.server (`Directory listing for /`), IIS (`[To Parent Directory]`) and Tomcat/Jetty (`Directory Listing For`). One finding per path.",
    run: listing,
};

pub(crate) const DEFS: &[Def] = &[
    Def {
        id: "content-type-mismatch",
        name: "Response body does not match its Content-Type",
        severity: Severity::Info,
        confidence: Confidence::Low,
        dedup: Dedup::Path,
        description: "The response declares a non-HTML Content-Type but its body is HTML. A browser that sniffs the type (no `X-Content-Type-Options: nosniff`) may render it as a page, so attacker-controlled content returned as JSON, plain text or an image can run as HTML (cross-site scripting).",
        remediation: "Return the correct Content-Type for the body, and send `X-Content-Type-Options: nosniff` so browsers do not override it.",
        docs: "Responses whose declared Content-Type is `application/json` (or `*+json`), `text/plain`, `text/csv`, `application/octet-stream` or an `image/*` type, but whose body begins with an HTML document (`<!doctype html>`, `<html`, `<head`, `<body`). Low confidence, informational; raised whether or not `nosniff` is set (noted in the finding). One finding per path.",
        run: mismatch,
    },
    Def {
        id: "wsdl-file",
        name: "WSDL file disclosed",
        severity: Severity::Info,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        description: "The response is a WSDL document. It describes the web service's operations, parameters and endpoints, which maps the attack surface for anyone who can read it.",
        remediation: "Restrict the WSDL to authorised consumers, or remove it from public endpoints if the service is not meant to be publicly discoverable.",
        docs: "Responses whose body is a WSDL document: the WSDL namespace (`schemas.xmlsoap.org/wsdl/` or `www.w3.org/ns/wsdl`) or a `<wsdl:definitions`/`<definitions` root with SOAP bindings. One finding per path.",
        run: wsdl,
    },
];

fn sniff_html(body: &[u8]) -> bool {
    let start = body.trim_ascii_start();
    let start = &start[..start.len().min(14)].to_ascii_lowercase();
    start.starts_with(b"<!doctype html")
        || start.starts_with(b"<html")
        || start.starts_with(b"<head")
        || start.starts_with(b"<body")
}

fn mismatch(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if !ex.has_content() {
        return;
    }
    let Some(ct) = ex.response.content_type.as_deref() else {
        return;
    };
    let suspect = ct == "application/json"
        || ct.ends_with("+json")
        || ct == "text/plain"
        || ct == "text/csv"
        || ct == "application/octet-stream"
        || ct.starts_with("image/");
    if !suspect || !sniff_html(ex.response.body) {
        return;
    }
    let nosniff = ex
        .response
        .header("x-content-type-options")
        .is_some_and(|h| h.value.eq_ignore_ascii_case("nosniff"));
    let mut i = info.issue(
        format!("HTML body served as {ct}"),
        match_evidence(Location::ResponseBody, ex.response.body, 0, 0),
    );
    if nosniff {
        i.description = format!(
            "{} The response does set `X-Content-Type-Options: nosniff`, so current browsers will not render it as HTML; the mismatch may still indicate a bug.",
            i.description
        );
    }
    out.push(i);
}

fn wsdl(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    static RE: OnceLock<Regex> = OnceLock::new();
    if !(200..300).contains(&ex.status) {
        return;
    }
    let re = RE.get_or_init(|| {
        Regex::new(
            r"(?i-u)schemas\.xmlsoap\.org/wsdl/|www\.w3\.org/ns/wsdl|<wsdl:definitions|<definitions[^>]*xmlns",
        )
        .expect("valid pattern")
    });
    let body = ex.response.body;
    if let Some(m) = re.find(body) {
        // `<definitions xmlns...>` alone is not enough; require a WSDL/SOAP hint.
        let is_definitions_only = body[m.start()..]
            .to_ascii_lowercase()
            .starts_with(b"<definitions");
        if is_definitions_only
            && !body
                .windows(4)
                .any(|w| w.eq_ignore_ascii_case(b"wsdl") || w.eq_ignore_ascii_case(b"soap"))
        {
            return;
        }
        out.push(info.issue(
            "WSDL file disclosed",
            match_evidence(Location::ResponseBody, body, m.start(), m.end()),
        ));
    }
}

fn listing(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    static RE: OnceLock<Regex> = OnceLock::new();
    if !(200..300).contains(&ex.status) {
        return;
    }
    let re = RE.get_or_init(|| {
        Regex::new(
            r"(?i-u)<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /|\[To Parent Directory\]|<title>\s*Directory Listing For",
        )
        .expect("valid pattern")
    });
    let body = ex.response.body;
    if let Some(m) = re.find(body) {
        out.push(info.issue(
            "Directory listing enabled",
            match_evidence(Location::ResponseBody, body, m.start(), m.end()),
        ));
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::https;

    const HTML: &str = "HTTP/1.1 200 OK\nContent-Type: text/html";

    #[test]
    fn listing() {
        // ZAP 10033 (Apache, IIS) and OxyTalon's further listings.
        for (body, zap) in [
            ("<html><head><title>Index of /backup</title>", true),
            ("<pre><A HREF=\"/\">[To Parent Directory]</A><br><br>", true),
            ("<h1>Directory listing for /</h1>", false),
            ("<title>Directory Listing For /docs</title>", false),
        ] {
            let i = https(HTML, body).run("directory-listing");
            assert_eq!(i.len(), 1, "{body}");
            assert_eq!(i[0].taxonomy.zap_alert.is_some(), zap, "{body}");
            assert_eq!(i[0].taxonomy.cwe, Some(548), "{body}");
        }
        assert!(
            https(HTML, "<p>An index of our products</p>")
                .run("directory-listing")
                .is_empty()
        );
        // Ours only judges successful responses; ZAP any (as upstream).
        assert!(
            https(
                "HTTP/1.1 404 Not Found",
                "<h1>Directory listing for /x</h1>"
            )
            .run("directory-listing")
            .is_empty()
        );
    }
}

#[cfg(test)]
mod new_checks_tests {
    use crate::testing::{fixture, https};
    use oxytalon_model::Scheme;

    #[test]
    fn content_type_mismatch() {
        // HTML body declared as JSON: flagged.
        let i = https(
            "HTTP/1.1 200 OK\nContent-Type: application/json",
            "<!DOCTYPE html><html><body>hi</body></html>",
        )
        .run("content-type-mismatch");
        assert_eq!(i.len(), 1);
        assert!(i[0].title.contains("application/json"));
        // nosniff set: still flagged, note added.
        let n = https(
            "HTTP/1.1 200 OK\nContent-Type: text/plain\nX-Content-Type-Options: nosniff",
            "<html>x</html>",
        )
        .run("content-type-mismatch");
        assert_eq!(n.len(), 1);
        assert!(n[0].description.contains("nosniff"));
        // Correct JSON body: not flagged.
        assert!(
            https(
                "HTTP/1.1 200 OK\nContent-Type: application/json",
                "{\"a\":1}"
            )
            .run("content-type-mismatch")
            .is_empty()
        );
        // HTML declared as HTML: not flagged.
        assert!(
            https("HTTP/1.1 200 OK\nContent-Type: text/html", "<html>x</html>")
                .run("content-type-mismatch")
                .is_empty()
        );
    }

    #[test]
    fn wsdl() {
        let xml = "HTTP/1.1 200 OK\nContent-Type: text/xml";
        let body = "<?xml version=\"1.0\"?><wsdl:definitions xmlns:wsdl=\"http://schemas.xmlsoap.org/wsdl/\"></wsdl:definitions>";
        assert_eq!(https(xml, body).run("wsdl-file").len(), 1);
        // Plain XML with no WSDL markers: not flagged.
        assert!(
            https(xml, "<note><to>x</to></note>")
                .run("wsdl-file")
                .is_empty()
        );
        // 404 WSDL-looking body: not flagged.
        assert!(
            fixture(
                Scheme::Https,
                "/svc?wsdl",
                "",
                "HTTP/1.1 404 Not Found\nContent-Type: text/xml",
                body
            )
            .run("wsdl-file")
            .is_empty()
        );
    }
}
