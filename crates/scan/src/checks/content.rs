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
