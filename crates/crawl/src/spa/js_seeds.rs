//! Extra seeds from what JS Miner found in the crawled scripts: routes and
//! endpoints the app's code names but no link or click led to. Only plain
//! GET targets on the crawl's own hosts are taken; a path with a
//! placeholder (`{id}`), another method, a WebSocket or a static file is
//! left out (a query with one is dropped, the path kept), so a seed never
//! guesses a value or changes state.

use std::collections::BTreeSet;

use crate::Url;

/// One endpoint JS Miner found: its value (an absolute URL, a
/// scheme-relative one or a path) and the method the code used, if known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsEndpoint {
    pub value: String,
    pub method: Option<String>,
    /// The host of the script it was found in (lower case).
    pub host: String,
}

/// Static files a seed would only load, not exercise.
const STATIC: &[&str] = &[
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wav", ".pdf", ".zip",
];

/// The seed URLs `found` gives for a crawl of `origins` (`scheme://host[:port]`
/// of its seeds), at most `limit`, in a stable order. A path is joined to
/// the origin of the host its script came from; an absolute URL is kept
/// when its host is one of the origins' hosts.
pub fn seed_urls(found: &[JsEndpoint], origins: &[String], limit: usize) -> Vec<String> {
    let origin_of = |host: &str| {
        origins.iter().find(|o| {
            Url::parse(&format!("{o}/")).is_some_and(|u| u.host.eq_ignore_ascii_case(host))
        })
    };
    let mut out = BTreeSet::new();
    for e in found {
        if e.method
            .as_deref()
            .is_some_and(|m| !m.eq_ignore_ascii_case("GET"))
        {
            continue;
        }
        let v = e.value.trim();
        let guessed = |t: &str| t.contains('{') || t.contains('}') || t.contains('*');
        let base = v.split(['?', '#']).next().unwrap_or("");
        if base.is_empty() || guessed(base) {
            continue;
        }
        // A placeholder in the query only: the path without it.
        let v = if guessed(v) { base } else { v };
        let url = if v.starts_with("http://") || v.starts_with("https://") {
            let Some(u) = Url::parse(v) else { continue };
            if origin_of(&u.host).is_none() {
                continue;
            }
            v.to_string()
        } else if let Some(rest) = v.strip_prefix("//") {
            let host = rest.split(['/', '?', '#', ':']).next().unwrap_or("");
            let Some(o) = origin_of(host) else { continue };
            let scheme = o.split("://").next().unwrap_or("https");
            format!("{scheme}:{v}")
        } else if v.starts_with('/') {
            let Some(o) = origin_of(&e.host) else {
                continue;
            };
            format!("{o}{v}")
        } else {
            continue;
        };
        let path = url
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if STATIC.iter().any(|x| path.ends_with(x)) {
            continue;
        }
        if Url::parse(&url).is_none() {
            continue;
        }
        out.insert(url);
        if out.len() >= limit {
            break;
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(value: &str, method: Option<&str>, host: &str) -> JsEndpoint {
        JsEndpoint {
            value: value.into(),
            method: method.map(Into::into),
            host: host.into(),
        }
    }

    #[test]
    fn only_plain_get_targets_on_the_crawl_hosts() {
        let origins = ["http://app.test:8080".to_string()];
        let found = [
            e("/api/reports", None, "app.test"),
            e("/api/reports/{id}", None, "app.test"),
            e("/api/users", Some("POST"), "app.test"),
            e("/settings?tab=a", Some("get"), "app.test"),
            e("http://app.test:8080/admin", None, "app.test"),
            e("https://other.test/x", None, "app.test"),
            e("//app.test:8080/help", None, "app.test"),
            e("/static/main.js", None, "app.test"),
            e("/x", None, "cdn.test"),
            e("ws://app.test:8080/live", None, "app.test"),
            e("relative/path", None, "app.test"),
            e("/api/search?q={q}", None, "app.test"),
        ];
        assert_eq!(
            seed_urls(&found, &origins, 100),
            [
                "http://app.test:8080/admin",
                "http://app.test:8080/api/reports",
                "http://app.test:8080/api/search",
                "http://app.test:8080/help",
                "http://app.test:8080/settings?tab=a",
            ]
        );
        assert_eq!(seed_urls(&found, &origins, 2).len(), 2);
    }
}
