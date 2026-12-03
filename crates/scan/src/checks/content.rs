//! Page content: mixed content and directory listings.

use std::sync::OnceLock;

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};
use regex::bytes::Regex;

use super::Def;
use crate::{CheckInfo, Exchange, match_evidence};

pub(crate) const DEFS: &[Def] = &[
    Def {
        id: "mixed-content",
        name: "Mixed content",
        severity: Severity::Medium,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        description: "An HTTPS page loads resources over plain HTTP. Scripts, frames, stylesheets and form targets over HTTP (active mixed content) let a network attacker change the page; images and media (passive) can be swapped or observed.",
        remediation: "Load every resource over HTTPS (or with relative URLs), and consider `Content-Security-Policy: upgrade-insecure-requests`.",
        docs: "Checks HTML responses of HTTPS requests for `src`, `href`, `data` or `action` attributes pointing to `http://` on script, iframe, frame, object, embed, link and form elements (active: medium) and img, audio, video and source elements (passive: low). Plain links (`<a href>`) are not mixed content. One finding per path and kind.",
        run: mixed,
    },
    Def {
        id: "directory-listing",
        name: "Directory listing",
        severity: Severity::Medium,
        confidence: Confidence::High,
        dedup: Dedup::Path,
        description: "The server shows a generated listing of a directory's files. It reveals files that were not meant to be linked (backups, configuration, source).",
        remediation: "Turn off automatic indexes (Apache `Options -Indexes`, nginx `autoindex off`, IIS directory browsing off) and remove files that should not be served.",
        docs: "Looks in successful responses for the index pages of Apache and nginx (`Index of /`), Python's http.server (`Directory listing for /`), IIS (`[To Parent Directory]`) and Tomcat/Jetty (`Directory Listing For`). One finding per path.",
        run: listing,
    },
];

fn mixed(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    static RE: OnceLock<Regex> = OnceLock::new();
    if !ex.https() || !ex.response.is_html() || !ex.has_content() {
        return;
    }
    let re = RE.get_or_init(|| {
        Regex::new(
            r#"(?i-u)<(script|iframe|frame|object|embed|link|form|img|audio|video|source)\b[^>]{0,2000}?\b(?:src|href|data|action)\s*=\s*["']?\s*http://"#,
        )
        .expect("valid pattern")
    });
    let body = ex.response.body;
    let mut seen = [false, false];
    for c in re.captures_iter(body) {
        let tag = c
            .get(1)
            .map(|m| m.as_bytes().to_ascii_lowercase())
            .unwrap_or_default();
        let active = !matches!(tag.as_slice(), b"img" | b"audio" | b"video" | b"source");
        let slot = usize::from(active);
        if seen[slot] {
            continue;
        }
        seen[slot] = true;
        let m = c.get(0).expect("whole match");
        let mut i = info.issue(
            if active {
                "Active mixed content (HTTP script, frame, stylesheet or form)"
            } else {
                "Passive mixed content (HTTP image or media)"
            },
            match_evidence(Location::ResponseBody, body, m.start(), m.end()),
        );
        if !active {
            i.severity = Severity::Low;
        }
        i.param = Some(if active { "active" } else { "passive" }.into());
        out.push(i);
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
    use oxytalon_model::{Scheme, Severity};

    use crate::testing::{fixture, https};

    const HTML: &str = "HTTP/1.1 200 OK\nContent-Type: text/html";

    #[test]
    fn mixed() {
        let body = r#"<img src="http://cdn.test/a.png"><script SRC='http://cdn.test/x.js'></script><img src=http://cdn.test/b.png>"#;
        let i = https(HTML, body).run("mixed-content");
        assert_eq!(i.len(), 2);
        assert_eq!(
            (i[0].param.as_deref(), i[0].severity),
            (Some("passive"), Severity::Low)
        );
        assert_eq!(
            (i[1].param.as_deref(), i[1].severity),
            (Some("active"), Severity::Medium)
        );
        let form =
            https(HTML, r#"<form method=post action="http://x.test/login">"#).run("mixed-content");
        assert_eq!(form[0].param.as_deref(), Some("active"));
        // Negative: links, HTTPS resources, plain-HTTP pages.
        assert!(
            https(
                HTML,
                r#"<a href="http://x.test/">x</a><script src="https://x.test/a.js"></script>"#
            )
            .run("mixed-content")
            .is_empty()
        );
        assert!(
            fixture(Scheme::Http, "/", "", HTML, body)
                .run("mixed-content")
                .is_empty()
        );
    }

    #[test]
    fn listing() {
        for body in [
            "<html><head><title>Index of /backup</title>",
            "<h1>Directory listing for /</h1>",
            "<a href=\"/\">[To Parent Directory]</a>",
        ] {
            assert_eq!(
                https(HTML, body).run("directory-listing").len(),
                1,
                "{body}"
            );
        }
        assert!(
            https(HTML, "<p>An index of our products</p>")
                .run("directory-listing")
                .is_empty()
        );
        assert!(
            https("HTTP/1.1 404 Not Found", "<title>Index of /x</title>")
                .run("directory-listing")
                .is_empty()
        );
    }
}
