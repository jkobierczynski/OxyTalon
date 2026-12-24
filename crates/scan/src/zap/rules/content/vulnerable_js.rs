//! Ported from ZAP RetireScanRule (retire, Apache License 2.0), with Retire.js's
//! vulnerability database (`jsrepository.json`, Apache License 2.0) as the retire add-on ships it.
//! Adapted from brainproxy's port, crates/core/src/scan/passive/rules/content/vulnerable_js.rs
//! (Apache License 2.0); see NOTICE.
//!
//! A JavaScript library is recognised by its URL, file name, content (for HTML pages, the
//! `<script>` elements), or SHA-1, and its version checked against the database's
//! vulnerable ranges. Beyond ZAP, a page's `<script src>` URLs are matched by URL and file
//! name too, so a library loaded from an out-of-scope CDN (never fetched) is still found, and
//! every vulnerable library of a file is reported, not only the first. The patterns are read and
//! compiled once by `oxytalon_vuln::fingerprint::retire` (about 25 ms for 1 MB of script; a
//! `RegexSet` over all content patterns was 40 times slower, as it loses the literal prefilters).

use std::sync::LazyLock;

use oxytalon_model::Severity;
#[cfg(test)]
use oxytalon_vuln::fingerprint::retire::parse;
use oxytalon_vuln::fingerprint::retire::{Library, Pattern, good_candidate};
use regex::Regex;

use crate::zap::{AlertDef, Confidence, Finding, Message, PassiveRule, Risk};

static ALERT: AlertDef = AlertDef {
    alert_ref: "10003",
    name: "Vulnerable JS Library",
    // Diverges from ZAP, whose risk is the most severe advisory's: a version match is not a
    // tested vulnerability. The advisories' severity is in the other info.
    risk: Risk::Low,
    confidence: Confidence::Medium,
    cwe: 1395,
    wasc: 0,
    description: "The identified library has known advisories for its version. Only the version was compared: \
        whether the page uses the affected function, with input an attacker controls, was not tested.",
    solution: "Upgrade to the latest version of the affected library.",
    references: &["https://owasp.org/Top10/2021/A06_2021-Vulnerable_and_Outdated_Components/"],
    tags: &["OWASP_2025_A03", "OWASP_2021_A06", "OWASP_2017_A09"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// Number of libraries (data files are validated before use; see `crate::zap::data`).
pub(crate) fn validate(text: &str) -> Result<usize, String> {
    Ok(oxytalon_vuln::fingerprint::retire::parse(text)?.libs.len())
}

/// ZAP's RetireUtil.isAtOrAbove: dot/dash-separated parts, numbers above words.
fn at_or_above(v1: &str, v2: &str) -> bool {
    let a: Vec<&str> = v1.split(['.', '-']).collect();
    let b: Vec<&str> = v2.split(['.', '-']).collect();
    let num = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (
            a.get(i).copied().unwrap_or("0"),
            b.get(i).copied().unwrap_or("0"),
        );
        match (num(x), num(y)) {
            (true, false) => return true,
            (false, true) => return false,
            // Equal words (beta, rc) compare the parts after them, as Retire.js does.
            (false, false) if x != y => return x > y,
            (false, false) => continue,
            _ => {}
        }
        let (x, y) = (
            x.parse::<u128>().unwrap_or(0),
            y.parse::<u128>().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    true
}

struct Hit<'a> {
    lib: &'a Library,
    version: String,
    evidence: String,
    /// The most severe advisory's; `None` when the version has none.
    severity: Option<Severity>,
    cves: Vec<&'a str>,
    info: Vec<&'a str>,
}

fn vulnerable<'a>(lib: &'a Library, version: &str, evidence: &str) -> Option<Hit<'a>> {
    if !good_candidate(version) {
        return None;
    }
    let mut hit = Hit {
        lib,
        version: version.to_string(),
        evidence: evidence.trim().to_string(),
        severity: None,
        cves: vec![],
        info: vec![],
    };
    for v in &lib.vulns {
        let above = v.at_or_above.as_deref().filter(|s| !s.is_empty());
        let below = v.below.as_deref().filter(|s| !s.is_empty());
        let affected = match (above, below) {
            (Some(a), Some(b)) => at_or_above(version, a) && !at_or_above(version, b),
            (None, Some(b)) => !at_or_above(version, b),
            (Some(a), None) => at_or_above(version, a),
            (None, None) => false,
        };
        if affected {
            let severity = match v
                .severity
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("critical") => Severity::Critical,
                Some("high") => Severity::High,
                Some("low") => Severity::Low,
                _ => Severity::Medium,
            };
            hit.severity = hit.severity.max(Some(severity));
            for c in &v.identifiers.cve {
                if !hit.cves.contains(&c.as_str()) {
                    hit.cves.push(c);
                }
            }
            for i in &v.info {
                if !hit.info.contains(&i.as_str()) {
                    hit.info.push(i);
                }
            }
        }
    }
    hit.severity.is_some().then_some(hit)
}

/// `lib` at a vulnerable version, by the first of its `pick` patterns that matches `input`.
fn scan_by<'a>(
    lib: &'a Library,
    input: &str,
    pick: fn(&Library) -> &Vec<Pattern>,
) -> Option<Hit<'a>> {
    pick(lib).iter().find_map(|p| {
        let (version, evidence) = p.version(input)?;
        vulnerable(lib, &version, evidence)
    })
}

/// Whether the response is a script: by its type, or by a `.js` path when the type says
/// nothing more specific (object stores and some CDNs send `text/plain` or `octet-stream`).
fn is_script(msg: &Message) -> bool {
    let ct = msg.content_type();
    let untyped =
        ct.is_empty() || ct.starts_with("text/plain") || ct.starts_with("application/octet-stream");
    msg.is_javascript() || (untyped && msg.path.to_ascii_lowercase().ends_with(".js"))
}

static SRC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<script\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)"#).unwrap());
static SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<script\b.*?(?:</script\s*>|\z)").unwrap());

pub struct VulnerableJs;

impl PassiveRule for VulnerableJs {
    fn id(&self) -> u32 {
        10003
    }

    fn name(&self) -> &'static str {
        "Vulnerable JS Library (Powered by Retire.js)"
    }

    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }

    fn scan(&self, msg: &Message, out: &mut Vec<Finding>) {
        // Before touching the database: its first use compiles it.
        // Diverges from ZAP: a script served as plain text or bytes is read too.
        if msg.status != 200 || !(msg.is_html() || is_script(msg)) {
            return;
        }
        let repo = crate::fingerprints().retire();
        let url = msg.url.split(['?', '#']).next().unwrap_or("");
        let file = url.rsplit('/').next().unwrap_or("");
        // For pages, only the script elements (ZAP: Jericho's SCRIPT elements).
        let content = if msg.is_html() {
            SCRIPT
                .find_iter(msg.body())
                .map(|m| m.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            msg.body().to_string()
        };
        if [&msg.url, file, &content]
            .iter()
            .any(|s| repo.skip.iter().any(|p| p.is_match(s)))
        {
            return;
        }
        // Scripts the page loads, by their src URL and file name.
        let srcs: Vec<&str> = SRC
            .captures_iter(&content)
            .filter_map(|c| c.get(1))
            .map(|m| m.as_str())
            .filter(|src| !repo.skip.iter().any(|p| p.is_match(src)))
            .collect();
        let hash = crate::zap::util::sha1_hex(msg.resp_body);
        // Diverges from ZAP, which reports the first vulnerable library only: a bundle or a
        // page carries several, each its own finding (the library is the parameter).
        for lib in &repo.libs {
            let mut note = String::new();
            let hit = scan_by(lib, &msg.url, |l| &l.uri)
                .or_else(|| {
                    (!file.is_empty())
                        .then(|| scan_by(lib, file, |l| &l.filename))
                        .flatten()
                })
                .or_else(|| scan_by(lib, &content, |l| &l.content))
                .or_else(|| {
                    srcs.iter().find_map(|src| {
                        let name = src
                            .split(['?', '#'])
                            .next()
                            .unwrap_or("")
                            .rsplit('/')
                            .next()
                            .unwrap_or("");
                        let hit = scan_by(lib, src, |l| &l.uri)
                            .or_else(|| scan_by(lib, name, |l| &l.filename))?;
                        note = format!("Loaded by this page from {src}");
                        Some(hit)
                    })
                })
                .or_else(|| {
                    let version = lib.hashes.get(&hash)?;
                    note = format!("The library matched the known vulnerable hash {hash}.");
                    vulnerable(lib, version, "")
                });
            let Some(h) = hit else { continue };
            let mut other = format!(
                "The identified library {}, version {} has known advisories.\n",
                h.lib.name, h.version
            );
            if let Some(s) = h.severity {
                other.push_str(&format!("Most severe advisory: {}.\n", s.as_str()));
            }
            for line in h
                .cves
                .iter()
                .chain([&note.as_str()].iter().copied().filter(|s| !s.is_empty()))
                .chain(&h.info)
            {
                other.push_str(line);
                other.push('\n');
            }
            out.push(
                ALERT
                    .raise(h.lib.name.as_str(), h.evidence)
                    .other_info(other.trim_end()),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zap::util::testing::msg;

    #[test]
    fn embedded_database_compiles() {
        let repo = parse(crate::zap::data::get("jsrepository.json")).unwrap();
        assert!(repo.libs.len() > 50, "{}", repo.libs.len());
        assert!(repo.libs.iter().map(|l| l.content.len()).sum::<usize>() > 150);
        assert!(!repo.skip.is_empty());
    }

    #[test]
    fn versions_compare_like_zap() {
        assert!(at_or_above("1.12.4", "1.12.4"));
        assert!(at_or_above("1.12.10", "1.12.4"));
        assert!(!at_or_above("1.2", "1.12.4"));
        assert!(at_or_above("3.0.0", "3.0.0-rc1"));
        assert!(!at_or_above("3.0.0-beta1", "3.0.0-rc1"));
        assert!(at_or_above("3.0.0-rc.1", "3.0.0-rc.1"));
        assert!(at_or_above("4.9.0-beta.5", "4.9.0-beta.3"));
        assert!(!at_or_above("4.9.0-beta.2", "4.9.0-beta.3"));
        assert!(good_candidate("1.8.3") && !good_candidate("7a06f256") && !good_candidate("0.0.0"));
    }

    #[test]
    fn flags_old_jquery_by_file_name_and_content() {
        let f = msg("https://a.test/js/jquery-1.8.3.min.js")
            .header("Content-Type", "application/javascript")
            .body("/* lib */")
            .scan(&VulnerableJs);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(
            f[0].other_info.contains("jquery, version 1.8.3"),
            "{}",
            f[0].other_info
        );
        assert!(f[0].other_info.contains("CVE-"), "{}", f[0].other_info);
        // The version alone is never more than low; the advisory's own severity is said.
        assert_eq!(f[0].risk, Risk::Low);
        assert!(
            f[0].other_info.contains("Most severe advisory: medium."),
            "{}",
            f[0].other_info
        );

        let page = msg("https://a.test/")
            .html("<html><script>/*! jQuery v1.8.3 jquery.com | jquery.org/license */</script></html>")
            .scan(&VulnerableJs);
        assert_eq!(page.len(), 1, "{page:?}");
        assert!(page[0].evidence.contains("1.8.3"), "{}", page[0].evidence);

        // Loaded from a CDN the scan never fetches.
        let cdn = msg("https://a.test/")
            .html(r#"<script src="https://code.jquery.com/jquery-1.8.3.min.js"></script>"#)
            .scan(&VulnerableJs);
        assert_eq!(cdn.len(), 1, "{cdn:?}");
        assert!(
            cdn[0]
                .other_info
                .contains("Loaded by this page from https://code.jquery.com/"),
            "{}",
            cdn[0].other_info
        );
    }

    fn libraries(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.param.as_str()).collect()
    }

    /// A vendor bundle carries several libraries; each vulnerable one is its own finding.
    #[test]
    fn flags_every_vulnerable_library_in_a_file() {
        let vendor = "/*! jQuery v1.8.0 jquery.com | jquery.org/license */\nvar a=1;\n\
            /**\n * @license\n * Lodash <https://lodash.com/>\n */\n;(function(){var VERSION = '4.17.4';})();\n\
            /*\n AngularJS v1.2.0\n (c) 2010-2014 Google, Inc. http://angularjs.org\n License: MIT\n*/\n";
        let f = msg("https://a.test/vendor.js")
            .header("Content-Type", "application/javascript")
            .body(vendor);
        let f = f.scan(&VulnerableJs);
        let mut libs = libraries(&f);
        libs.sort_unstable();
        assert_eq!(libs, ["angularjs", "jquery", "lodash"], "{f:?}");

        let page = msg("https://a.test/").html(
            "<script src=\"https://code.jquery.com/jquery-1.8.3.min.js\"></script>\
             <script src=\"https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.2.0/angular.min.js\"></script>",
        );
        let mut libs = libraries(&page.scan(&VulnerableJs))
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        libs.sort_unstable();
        assert_eq!(libs, ["angularjs", "jquery"]);
    }

    /// Minified builds without the licence comment: the patterns that need a backreference or
    /// a look-behind, which the regex crate lacks, are rewritten rather than dropped.
    #[test]
    fn flags_minified_jquery_and_lodash() {
        let repo = parse(crate::zap::data::get("jsrepository.json")).unwrap();
        assert!(
            repo.dropped.is_empty(),
            "patterns that don't compile: {:?}",
            repo.dropped
        );
        let js = |body: &str| {
            msg("https://a.test/chunk-1.js")
                .header("Content-Type", "application/javascript")
                .body(body)
                .scan(&VulnerableJs)
        };
        let filler = "x".repeat(60);
        let jquery = format!("var t=\"1.8.3\",{filler}b.fn=b.prototype={{jquery:t,constructor:b}}");
        assert_eq!(libraries(&js(&jquery)), ["jquery"]);
        // Two different variables aren't jQuery's `x.fn = x.prototype`.
        let other = format!("var t=\"1.8.3\",{filler}b.fn=c.prototype={{jquery:t,constructor:b}}");
        assert!(js(&other).is_empty());
        let lodash = "var e=\"4.17.4\",n=200,r=\"Expected a function\",i=\"__lodash_hash_undefined__\",o=500;";
        assert_eq!(libraries(&js(lodash)), ["lodash"]);
    }

    /// Object stores and some CDNs serve scripts as text/plain or octet-stream.
    #[test]
    fn reads_scripts_served_as_plain_text() {
        let body = "/*! jQuery v1.8.3 jquery.com | jquery.org/license */";
        for ct in ["text/plain", "application/octet-stream"] {
            let f = msg("https://s3.a.test/assets/app.js")
                .header("Content-Type", ct)
                .body(body)
                .scan(&VulnerableJs);
            assert_eq!(libraries(&f), ["jquery"], "{ct}");
        }
        let readme = msg("https://a.test/README.txt")
            .header("Content-Type", "text/plain")
            .body(body);
        assert!(readme.scan(&VulnerableJs).is_empty());
    }

    #[test]
    fn current_versions_and_other_content_pass() {
        let js = |url: &str| {
            msg(url)
                .header("Content-Type", "application/javascript")
                .body("x")
                .scan(&VulnerableJs)
        };
        assert!(js("https://a.test/js/jquery-3.7.1.min.js").is_empty());
        assert!(js("https://a.test/js/app-1.8.3.js").is_empty());
        // Script text outside <script> elements of a page isn't looked at.
        assert!(
            msg("https://a.test/")
                .html("<p>jQuery v1.8.3</p>")
                .scan(&VulnerableJs)
                .is_empty()
        );
        let img = msg("https://a.test/jquery-1.8.3.js")
            .header("Content-Type", "image/png")
            .body("x");
        assert!(img.scan(&VulnerableJs).is_empty());
    }
}
