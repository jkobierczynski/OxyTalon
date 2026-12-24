//! The few things done with URLs.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// An `http(s)` URL as scheme, authority (without a login) and the path with
/// its query.
pub fn split(url: &str) -> Option<(&'static str, &str, String)> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://")?;
    let scheme = if scheme.eq_ignore_ascii_case("https") {
        "https"
    } else if scheme.eq_ignore_ascii_case("http") {
        "http"
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest[..end].rsplit('@').next().unwrap_or("");
    if authority.is_empty() || url.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    let target = rest[end..].split('#').next().unwrap_or("");
    let target = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    };
    Some((scheme, authority, target))
}

/// `scheme://authority`, to compare where two URLs lead.
pub fn origin(url: &str) -> Option<String> {
    let (scheme, authority, _) = split(url)?;
    let authority = authority.to_ascii_lowercase();
    let port = if scheme == "https" { ":443" } else { ":80" };
    let host = authority.strip_suffix(port).unwrap_or(&authority);
    Some(format!("{scheme}://{host}"))
}

/// Where `reference` leads from the document at `base`.
pub fn join(base: &str, reference: &str) -> String {
    let reference = reference.trim().split('#').next().unwrap_or("");
    if reference.contains("://") {
        return reference.to_string();
    }
    let Some((scheme, authority, target)) = split(base) else {
        return reference.to_string();
    };
    if reference.is_empty() {
        return format!("{scheme}://{authority}{target}");
    }
    if let Some(rest) = reference.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    let path = target.split('?').next().unwrap_or("/");
    if reference.starts_with('?') {
        return format!("{scheme}://{authority}{path}{reference}");
    }
    let (to, query) = match reference.find('?') {
        Some(i) => reference.split_at(i),
        None => (reference, ""),
    };
    let full = if to.starts_with('/') {
        to.to_string()
    } else {
        format!("{}/{to}", path.rsplit_once('/').map_or("", |p| p.0))
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in full.split('/').skip(1) {
        match part {
            "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("{scheme}://{authority}/{}{query}", parts.join("/"))
}
