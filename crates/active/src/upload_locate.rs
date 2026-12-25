//! Finding where an uploaded file is served, and whether a browser would treat
//! it as active content. Shared by the `active/file-upload` rule and the Upload
//! Scanner module so both locate files the same way. Pure: no I/O; the caller
//! does the sending.

use crate::probe::Response;
use crate::raw::target;

/// Common upload folders tried when the response does not reveal the file's
/// location, each resolved against the base request's directory.
pub const FOLDERS: [&str; 6] = [
    "/uploads/",
    "/upload/",
    "/files/",
    "/images/",
    "/media/",
    "/static/uploads/",
];

/// The directory of the base request's path (with a trailing slash).
pub fn base_dir(request: &[u8]) -> String {
    let t = target(request);
    let path = t.split(['?', '#']).next().unwrap_or("/");
    match path.rfind('/') {
        Some(i) => path[..=i].to_string(),
        None => "/".into(),
    }
}

/// Whether a browser would show `resp` as a page or SVG of the site's own
/// origin (active content an attacker could plant), rather than download it.
pub fn renders_active(resp: &Response) -> bool {
    let ct = resp.content_type();
    let active = ct.starts_with("text/html")
        || ct.starts_with("image/svg+xml")
        || ct.starts_with("application/xhtml");
    let download = resp
        .header("content-disposition")
        .is_some_and(|d| d.trim().to_ascii_lowercase().starts_with("attachment"));
    active && !download
}

/// A served reference resolved to a same-origin absolute path, or `None` if it
/// points off-site.
pub fn resolve(dir: &str, href: &str) -> Option<String> {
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

/// Candidate paths where `name` might be served, from the upload response (a
/// link or `Location` naming the file) and the common folders, each resolved
/// against the base request's directory. At most seven.
pub fn candidates(request: &[u8], upload: &Response, name: &str) -> Vec<String> {
    let dir = base_dir(request);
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
