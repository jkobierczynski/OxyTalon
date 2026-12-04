//! Relative path confusion.
//!
//! Ported from OWASP ZAP's `RelativePathConfusionScanRule` (zap-extensions
//! `ascanrulesBeta`, plugin 10051, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/relative_path_confusion.rs` (Apache-2.0).
//!
//! Asks for the page with two made-up folders after its file name
//! (`/page.php/ab12c/de34f`). A server that still serves the page there, with
//! relative links, a single `<base>` missing, and either no Content-Type or a
//! way past it (Quirks Mode, or a page that may be framed), lets a browser load
//! the page's relative resources from the wrong place. As brainproxy: the
//! answer must be a 200, an empty link or one with its own scheme isn't
//! relative, and HTML is read leniently (`<base>`/`<meta>` count anywhere).

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use super::common::{base_path, request_for};
use crate::raw::target;
use crate::rule::{AlertDef, Cx};
use crate::rules::common::{Tag, all_tags};
use crate::util::rand_u64;

static ALERT: AlertDef = AlertDef {
    alert_ref: "10051",
    name: "Relative Path Confusion",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    cwe: 20,
    wasc: 20,
    description: "The web server is configured to serve responses to ambiguous URLs in a manner that is likely to \
        lead to confusion about the correct \"relative path\" for the URL. Resources (CSS, images, etc.) are also \
        specified in the page response using relative, rather than absolute URLs. In an attack, if the web browser \
        parses the \"cross-content\" response in a permissive manner, or can be tricked into permissively parsing the \
        \"cross-content\" response, using techniques such as framing, then the web browser may be fooled into \
        interpreting HTML as CSS (or other content types), leading to an XSS vulnerability.",
    solution: "Web servers and frameworks should be updated to be configured to not serve responses to ambiguous URLs \
        in such a way that the relative path of such URLs could be mis-interpreted by components on either the client \
        side, or server side.\nWithin the application, the correct use of the \"<base>\" HTML tag in the HTTP \
        response will unambiguously specify the base URL for all relative URLs in the document.\nUse the \
        \"Content-Type\" HTTP response header to make it harder for the attacker to force the web browser to \
        mis-interpret the content type of the response.\nUse the \"X-Content-Type-Options: nosniff\" HTTP response \
        header to prevent the web browser from \"sniffing\" the content type of the response.\nUse a modern DOCTYPE \
        such as \"<!doctype html>\" to prevent the page from being rendered in the web browser using \"Quirks \
        Mode\", since this results in the content type being ignored by the web browser.\nSpecify the \
        \"X-Frame-Options\" HTTP response header to prevent Quirks Mode from being enabled in the web browser using \
        framing attacks.",
    references: &[
        "https://arxiv.org/abs/1811.00917",
        "https://hsivonen.fi/doctype/",
        "https://www.w3schools.com/tags/tag_base.asp",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

/// ZAP's attributes that load a URL, with the elements that carry them. An empty element
/// name is any element; an empty attribute is the element's content (a `<style>`).
const LOADING: &[(&str, &[&str])] = &[
    ("href", &["link", "a", "area"]),
    (
        "src",
        &[
            "img", "iframe", "frame", "embed", "script", "input", "audio", "video", "source",
        ],
    ),
    (
        "lowersrc",
        &[
            "img", "iframe", "frame", "embed", "script", "input", "audio", "video", "source",
        ],
    ),
    (
        "dynsrc",
        &[
            "img", "iframe", "frame", "embed", "script", "input", "audio", "video", "source",
        ],
    ),
    ("action", &["form"]),
    ("data", &["object"]),
    ("codebase", &["applet", "object"]),
    ("cite", &["blockquote", "del", "ins", "q"]),
    ("background", &["body"]),
    ("longdesc", &["frame", "iframe", "img"]),
    ("profile", &["head"]),
    ("usemap", &["img", "input", "object"]),
    ("classid", &["object"]),
    ("formaction", &["button"]),
    ("icon", &["command", "input"]),
    ("manifest", &["html"]),
    ("poster", &["video"]),
    ("archive", &["object", "applet"]),
    ("style", &[""]),
    ("", &["style"]),
];

/// Doctype public ids that put browsers in Quirks Mode.
const QUIRKS_DOCTYPES: &[&str] = &[
    "-//W3C//DTD HTML 3.2 Final//EN",
    "-//W3C//DTD HTML 4.01//EN",
    "-//W3C//DTD HTML 4.0 Transitional//EN",
    "-//W3C//DTD HTML 4.01 Transitional//EN",
    "-//W3C//DTD XHTML 1.0 Transitional//EN",
    "-//W3C//DTD XHTML 1.1//EN",
    "-//W3C//DTD XHTML Basic 1.0//EN",
    "-//W3C//DTD XHTML 1.0 Strict//EN",
    "ISO/IEC 15445:2000//DTD HTML//EN",
    "ISO/IEC 15445:2000//DTD HyperText Markup Language//EN",
    "ISO/IEC 15445:1999//DTD HTML//EN",
    "ISO/IEC 15445:1999//DTD HyperText Markup Language//EN",
];

/// A CSS property loading a URL (`background: url(img.png)`).
static STYLE_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)[a-zA-Z_-]*\s*:\s*url\s*\(([^)]*)\)").unwrap());

/// A relative `url(...)` in CSS (not from the root, not http or https), quotes taken out as
/// ZAP does.
fn style_url(css: &str) -> Option<String> {
    let css = css.replace(['\'', '"'], "");
    STYLE_URL
        .captures_iter(&css)
        .find(|c| {
            let url = c[1].to_ascii_lowercase();
            !url.is_empty()
                && !url.starts_with('/')
                && !url.starts_with("http:")
                && !url.starts_with("https:")
        })
        .map(|c| c[0].to_string())
}

/// The doctype at the start of the page: Some(public id, "" without one), None when absent.
static DOCTYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\A(?:\s|<!--.*?-->|<\?.*?\?>)*<!doctype\s+[^\s>]+(?:\s+public\s+["']([^"']*)["'])?"#)
        .unwrap()
});

/// Whether a URL is relative to the page's path: not absolute, not from the root, not a
/// fragment, not empty and without a scheme of its own.
fn relative(url: &str) -> bool {
    let u = url.trim();
    let scheme = u.split_once(':').is_some_and(|(s, _)| {
        s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    !u.is_empty() && !u.starts_with('/') && !u.starts_with('#') && !scheme
}

/// The text inside an element (a `<style>`'s CSS).
fn element_content<'a>(html: &'a str, t: &Tag) -> &'a str {
    let rest = &html[t.end.min(html.len())..];
    let close = format!("</{}", t.name);
    let end = rest.to_ascii_lowercase().find(&close).unwrap_or(rest.len());
    &rest[..end]
}

/// The first relative reference in `html`, in ZAP's order of attributes.
fn relative_reference(html: &str, all: &[Tag]) -> Option<String> {
    for (attr, names) in LOADING {
        for name in names.iter() {
            for t in all.iter().filter(|t| name.is_empty() || t.name == *name) {
                if attr.is_empty() {
                    if let Some(m) = style_url(element_content(html, t)) {
                        return Some(m);
                    }
                    continue;
                }
                let Some(value) = t.attr(attr) else {
                    continue;
                };
                if *attr == "style" {
                    if style_url(&value).is_some() {
                        return Some(value);
                    }
                } else if relative(&value) {
                    return Some(t.raw.clone());
                }
            }
        }
    }
    None
}

fn random(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..len)
        .map(|_| CHARS[(rand_u64() % CHARS.len() as u64) as usize] as char)
        .collect()
}

/// ZAP's Quirks-Mode and framing reasoning: the notes to report, or None when
/// strict parsing and a frame ban rule the attack out.
fn exploitable(
    resp: &crate::probe::Response,
    html: &str,
    all: &[Tag],
    mut info: Vec<String>,
) -> Option<Vec<String>> {
    let Some(ct) = resp.header("content-type") else {
        info.push(
            "No Content Type was specified, so Quirks Mode is not required to exploit the vulnerability in the web \
             browser."
                .into(),
        );
        return Some(info);
    };
    info.push(format!(
        "A Content Type of \"{ct}\" was specified. If the web browser is employing strict parsing rules, this will \
         prevent cross-content attacks from succeeding. Quirks Mode in the web browser would disable strict parsing."
    ));
    let mut quirks = false;
    for m in all.iter().filter(|t| t.name == "meta") {
        let equiv = m.attr("http-equiv").unwrap_or_default();
        let content = m.attr("content").unwrap_or_default();
        if equiv.trim().eq_ignore_ascii_case("x-ua-compatible")
            && !content.trim().eq_ignore_ascii_case("ie=edge")
        {
            quirks = true;
            info.push(format!(
                "Quirks Mode is explicitly enabled via <meta http-equiv=\"{equiv}\", allowing the specified Content \
                 Type to be bypassed."
            ));
        }
    }
    if !quirks {
        match DOCTYPE.captures(html) {
            None => {
                quirks = true;
                info.push(
                    "Quirks Mode is implicitly enabled via the absence of a DOCTYPE, allowing the specified Content \
                     Type to be bypassed."
                        .into(),
                );
            }
            Some(c) => {
                let id = c.get(1).map_or("", |m| m.as_str());
                if QUIRKS_DOCTYPES.iter().any(|q| q.eq_ignore_ascii_case(id)) {
                    quirks = true;
                    info.push(format!(
                        "Quirks Mode is implicitly enabled via the use of an old DOCTYPE with PUBLIC id \"{id}\", \
                         allowing the specified Content Type to be bypassed in some web browsers."
                    ));
                }
            }
        }
    }
    if !quirks {
        match resp.header("x-frame-options") {
            Some(v) => {
                let v = v.trim().to_ascii_uppercase();
                if v == "DENY" || v == "SAMEORIGIN" || v.starts_with("ALLOW-FROM") {
                    return None;
                }
            }
            None => info.push(
                "No X-Frame-Options header was specified, so the page can be framed, and this can be used to enable \
                 Quirks Mode, allowing the specified Content Type to be bypassed."
                    .into(),
            ),
        }
    }
    Some(info)
}

async fn run(cx: &Cx<'_>) {
    let path = base_path(cx);
    let name = path.rsplit('/').next().unwrap_or("");
    if cx.stopped()
        || !name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| !ext.is_empty())
    {
        return;
    }
    let t = target(cx.base_request());
    let query = t.split_once('?').map(|(_, q)| q).unwrap_or("");
    let attack = format!("{path}/{}/{}?{query}", random(5), random(5));
    let Ok(resp) = cx.send(request_for(cx, "GET", &attack)).await else {
        return;
    };
    if resp.status != 200 {
        return;
    }
    let html = resp.body_str();
    let all = all_tags(html);
    let info = match all.iter().filter(|t| t.name == "base" && t.attr("href").is_some()).count() {
        1 => return,
        0 => vec!["No <base> tag was specified in the HTML <head> tag to define the location for relative URLs.".into()],
        _ => vec![
            "More than one <base> tag was specified in the HTML <head> tag to define the location for relative URLs, \
             which is not valid."
                .into(),
        ],
    };
    let Some(evidence) = relative_reference(html, &all) else {
        return;
    };
    let Some(info) = exploitable(&resp, html, &all, info) else {
        return;
    };
    cx.report(
        ALERT
            .raise(None::<String>, evidence)
            .payload(attack)
            .other_info(info.join("\n")),
        &resp,
    );
}

probe_rule!(RelativePathConfusion, "active/relative-path-confusion", "Relative Path Confusion", zap: 10051,
    cwe: 20, wasc: 20, Misconfiguration, Page, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    const PAGE: &str =
        "<html><head><link rel=\"stylesheet\" href=\"style.css\"></head><body>x</body></html>";

    #[test]
    fn relative_urls() {
        assert!(relative("style.css"));
        assert!(!relative("/style.css"));
        assert!(!relative("https://x/style.css"));
        assert!(!relative("javascript:void(0)"));
        assert!(!relative("#top"));
        assert_eq!(
            style_url("background: url('img/a.png')").unwrap(),
            "background: url(img/a.png)"
        );
    }

    #[tokio::test]
    async fn page_served_under_extra_folders_is_found() {
        let f = scan_page(&RelativePathConfusion, "/app/page.php", |r| {
            if r.path().starts_with("/app/page.php") {
                html(200, PAGE)
            } else {
                not_found()
            }
        })
        .await;
        assert_eq!(f.len(), 1);
        assert!(f[0].evidence.contains("style.css"));
    }

    #[tokio::test]
    async fn strict_page_is_quiet() {
        let f = scan_page(&RelativePathConfusion, "/app/page.php", |r| {
            if r.path() == "/app/page.php" {
                html(200, PAGE)
            } else {
                not_found()
            }
        })
        .await;
        assert!(f.is_empty());
        // Served everywhere but with a <base>, a doctype and a frame ban: quiet too.
        let safe = format!(
            "<!doctype html><html><head><base href=\"/app/\">{}",
            &PAGE[12..]
        );
        let f = scan_page(&RelativePathConfusion, "/app/page.php", move |_| {
            resp(
                200,
                &[("Content-Type", "text/html"), ("X-Frame-Options", "DENY")],
                &safe,
            )
        })
        .await;
        assert!(f.is_empty());
    }
}
