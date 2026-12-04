//! Unrestricted file upload.
//!
//! Not a zap-extensions port: plugin 40041 is SasanLabs'
//! owasp-zap-fileupload-addon (Apache-2.0), whose attack list informed
//! brainproxy's `scan/active/rules/session/file_upload.rs` (Apache-2.0); this
//! is adapted from that.
//!
//! On a recorded multipart request with a file part, uploads harmless marker
//! files in its place (an HTML page, an SVG image, a plain text file, and at
//! high strength a double-extension `.jpg.html`), none holding script. It then
//! looks for each file where the site serves it (a link or `Location` in the
//! upload response, then the upload's folder and common upload folders). An
//! HTML or SVG file served back as `text/html` or `image/svg+xml`, inline, is
//! active content an attacker could plant (stored XSS): high risk.
//!
//! **Intrusive**: every file it uploads stays on the server. Off unless
//! intrusive rules are opted in. Each alert lists the files it left.

use oxytalon_model::{Confidence, Severity};

use crate::points::{MultipartPart, multipart_parts, replace_file_part};
use crate::probe::Response;
use crate::raw::{method, target};
use crate::rule::{AlertDef, Cx};
use crate::util::rand_u64;

static SERVED: AlertDef = AlertDef {
    alert_ref: "40041-1",
    name: "File Upload: Active Content Served Back",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 434,
    wasc: 42,
    description: "The application accepted an uploaded HTML or SVG file and serves it back from its own origin as a \
        type the browser renders. An attacker can upload a page with script in it and send victims a link to it: the \
        script runs as the site (stored cross-site scripting), with the victim's session.",
    solution: "Accept only the file types the feature needs, checked by content as well as by name. Store uploads \
        outside the web root or on a separate domain, give them random names, serve them with a fixed safe \
        Content-Type and `Content-Disposition: attachment`, and send `X-Content-Type-Options: nosniff`.",
    references: &[
        "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload",
        "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
    ],
};

static LEFT: AlertDef = AlertDef {
    alert_ref: "40041-2",
    name: "File Upload: Test Files Left on the Server",
    severity: Severity::Info,
    confidence: Confidence::Medium,
    cwe: 434,
    wasc: 42,
    description: "The scan uploaded harmless marker files and the upload was accepted. They may still be on the \
        server: other info lists each file and, where it was found, the URL it is served from.",
    solution: "Remove the files listed once testing is done.",
    references: &["https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"],
};

static ALERTS: [&AlertDef; 2] = [&SERVED, &LEFT];

struct Marker {
    ext: &'static str,
    content_type: &'static str,
    active: bool,
}

const MARKERS: [Marker; 4] = [
    Marker {
        ext: "html",
        content_type: "text/html",
        active: true,
    },
    Marker {
        ext: "svg",
        content_type: "image/svg+xml",
        active: true,
    },
    Marker {
        ext: "txt",
        content_type: "text/plain",
        active: false,
    },
    Marker {
        ext: "jpg.html",
        content_type: "image/jpeg",
        active: true,
    },
];

const FOLDERS: [&str; 6] = [
    "/uploads/",
    "/upload/",
    "/files/",
    "/images/",
    "/media/",
    "/static/uploads/",
];

fn content(m: &Marker, marker: &str) -> String {
    match m.ext {
        "svg" => format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"300\" height=\"20\"><text x=\"0\" y=\"15\">{marker}</text></svg>"
        ),
        "txt" => format!("{marker}\n"),
        _ => format!(
            "<!DOCTYPE html><html><head><title>{marker}</title></head><body><p>{marker}</p></body></html>"
        ),
    }
}

/// The directory of the base request's path (with trailing slash).
fn base_dir(cx: &Cx) -> String {
    let t = target(cx.base_request());
    let path = t.split(['?', '#']).next().unwrap_or("/");
    match path.rfind('/') {
        Some(i) => path[..=i].to_string(),
        None => "/".into(),
    }
}

/// Whether a browser shows `resp` as a page or SVG of the site's own.
fn renders_active(resp: &Response) -> bool {
    let ct = resp.content_type();
    let active = ct.starts_with("text/html")
        || ct.starts_with("image/svg+xml")
        || ct.starts_with("application/xhtml");
    let download = resp
        .header("content-disposition")
        .is_some_and(|d| d.trim().to_ascii_lowercase().starts_with("attachment"));
    active && !download
}

/// Candidate paths where `name` might be served, from the upload response and
/// the common folders, each resolved against the base directory.
fn candidates(cx: &Cx, upload: &Response, name: &str) -> Vec<String> {
    let dir = base_dir(cx);
    let mut out: Vec<String> = Vec::new();
    let mut add = |p: String| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    for text in upload.headers_named("location").chain([upload.body_str()]) {
        for (at, _) in text.match_indices(name) {
            let start = text[..at]
                .rfind(['"', '\'', '(', '=', ' ', '>', '\n'])
                .map_or(0, |i| i + 1);
            let href = &text[start..at + name.len()];
            if let Some(path) = resolve(&dir, href) {
                add(path);
            }
        }
    }
    add(format!("{dir}{name}"));
    for folder in FOLDERS {
        add(format!("{folder}{name}"));
    }
    out.truncate(7);
    out
}

/// A served reference resolved to a same-origin absolute path, or None if it
/// points off-site.
fn resolve(dir: &str, href: &str) -> Option<String> {
    let href = href.split(['?', '#']).next().unwrap_or(href);
    if href.contains("://") || href.starts_with("//") {
        return None;
    }
    if let Some(rest) = href.strip_prefix('/') {
        Some(format!("/{rest}"))
    } else {
        Some(format!("{dir}{href}"))
    }
}

async fn find_served(
    cx: &Cx<'_>,
    upload: &Response,
    name: &str,
    marker: &str,
) -> Option<(String, Response)> {
    for path in candidates(cx, upload, name) {
        if cx.stopped() {
            return None;
        }
        let Ok(resp) = cx
            .send(crate::rules::probes::common::request_for(cx, "GET", &path))
            .await
        else {
            continue;
        };
        if resp.status == 200 && resp.body_str().contains(marker) {
            return Some((path, resp));
        }
    }
    None
}

fn upload(cx: &Cx, part: &MultipartPart, name: &str, m: &Marker, marker: &str) -> Vec<u8> {
    replace_file_part(
        cx.base_request(),
        part,
        name,
        m.content_type,
        content(m, marker).as_bytes(),
    )
}

async fn run(cx: &Cx<'_>) {
    let request = cx.base_request().to_vec();
    let Some(part) = multipart_parts(&request)
        .into_iter()
        .find(|p| p.filename.is_some())
    else {
        return;
    };
    if cx.stopped() || !method(&request).eq_ignore_ascii_case("POST") {
        return;
    }
    let count = match cx.strength() {
        crate::policy::Strength::Low => 1,
        crate::policy::Strength::Medium => 3,
        _ => MARKERS.len(),
    };
    let mut left: Vec<String> = Vec::new();
    let mut proof: Option<(String, Response)> = None;
    let mut accepted: Option<Response> = None;
    for m in &MARKERS[..count] {
        if cx.stopped() {
            break;
        }
        let marker = format!("oxytalon-upload-{:016x}", rand_u64());
        let name = format!("{marker}.{}", m.ext);
        let Ok(resp) = cx.send(upload(cx, &part, &name, m, &marker)).await else {
            continue;
        };
        if !(200..400).contains(&resp.status) {
            continue;
        }
        accepted.get_or_insert_with(|| resp.clone());
        match find_served(cx, &resp, &name, &marker).await {
            Some((url, served)) => {
                left.push(format!(
                    "{name} (served at {url} as {})",
                    served.content_type()
                ));
                if m.active && proof.is_none() && renders_active(&served) {
                    proof = Some((url, served));
                }
            }
            None => left.push(format!("{name} (not found where it would be served)")),
        }
    }
    let Some(accepted) = accepted else {
        return;
    };
    let listed = format!(
        "Files this rule uploaded, which may still be on the server:\n{}",
        left.join("\n")
    );
    if let Some((url, served)) = proof {
        let info = format!(
            "The uploaded file is served at {url} as {}.\n\n{listed}",
            served.content_type()
        );
        let f = SERVED
            .raise(Some(part.name.clone()), served.content_type())
            .payload(format!(
                "an HTML or SVG marker file uploaded as [{}]",
                part.name
            ))
            .other_info(info);
        cx.report(f, &served);
    }
    cx.report(
        LEFT.raise(Some(part.name.clone()), "").other_info(listed),
        &accepted,
    );
}

probe_rule!(FileUpload, "active/file-upload", "File Upload", zap: 40041, cwe: 434, wasc: 42, Misconfiguration,
    Page, ALERTS, run, intrusive: true);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    fn multipart() -> Vec<u8> {
        let body = "--B\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--B--\r\n";
        format!(
            "POST /profile/upload HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn served_html_is_high() {
        use std::sync::{Arc, Mutex};
        let stored: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let s2 = stored.clone();
        let (f, _) = run_with(
            &FileUpload,
            multipart(),
            html(200, "ok"),
            crate::policy::Strength::Low,
            move |r| {
                if r.method == "POST" {
                    // Remember the uploaded file so the GET serves it from /uploads/.
                    let body = r.text();
                    if let Some(i) = body.find("oxytalon-upload-") {
                        let name: String = body[i..]
                            .chars()
                            .take_while(|c| !c.is_whitespace() && *c != '"')
                            .collect();
                        let marker = name.split('.').next().unwrap_or("").to_string();
                        s2.lock()
                            .unwrap()
                            .push((format!("/uploads/{name}"), marker));
                    }
                    return html(200, "uploaded");
                }
                let served = s2.lock().unwrap();
                if let Some((_, marker)) = served.iter().find(|(p, _)| *p == r.path()) {
                    return html(200, &format!("<html><body>{marker}</body></html>"));
                }
                not_found()
            },
        )
        .await;
        let refs: Vec<_> = f.iter().map(|f| f.alert.alert_ref).collect();
        assert!(refs.contains(&"40041-1"), "{refs:?}");
        assert!(refs.contains(&"40041-2"));
    }

    #[tokio::test]
    async fn rejected_upload_is_quiet() {
        let (f, _) = run_with(
            &FileUpload,
            multipart(),
            html(200, "ok"),
            crate::policy::Strength::Low,
            |_| html(403, "nope"),
        )
        .await;
        assert!(f.is_empty());
    }
}
