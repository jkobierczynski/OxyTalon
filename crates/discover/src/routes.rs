//! Routes named in responses: paths in quoted strings of JavaScript, JSON
//! and HTML (`"/api/v2/users"`, `'admin/export'`, `` `/internal/${x}` ``),
//! for endpoints no link points to.

use oxytalon_crawl::Url;

/// Most routes taken from one response.
pub const MAX_PER_BODY: usize = 200;

/// Extensions of files that are not endpoints.
const STATIC: [&str; 20] = [
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "css", "woff", "woff2", "ttf", "eot",
    "otf", "map", "mp4", "mp3", "webm", "avif", "pdf",
];

/// Same-host URLs of the routes quoted in `body`, fetched from `from`.
pub fn extract(from: &Url, body: &[u8]) -> Vec<Url> {
    let text = String::from_utf8_lossy(body);
    let mut out: Vec<Url> = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() && out.len() < MAX_PER_BODY {
        let q = bytes[i];
        if !matches!(q, b'"' | b'\'' | b'`') {
            i += 1;
            continue;
        }
        // The quoted string, up to the same quote on the same line.
        let start = i + 1;
        let Some(len) = bytes[start..]
            .iter()
            .take(300)
            .position(|b| *b == q || *b == b'\n')
        else {
            i += 1;
            continue;
        };
        let s = &text[start..start + len];
        i = start + len + 1;
        if let Some(url) = route(from, s)
            && !out.contains(&url)
        {
            out.push(url);
        }
    }
    out
}

/// A quoted string as a route on `from`'s host, if it looks like one.
fn route(from: &Url, s: &str) -> Option<Url> {
    if s.len() < 2 || s.contains(char::is_whitespace) {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let candidate = if lower.starts_with("http://") || lower.starts_with("https://") {
        let u = Url::parse(s)?;
        if u.host != from.host || u.port != from.port {
            return None;
        }
        s.to_string()
    } else if s.starts_with("//") {
        return None;
    } else if s.starts_with('/') || s.starts_with("./") || s.starts_with("../") {
        s.to_string()
    } else if lower.starts_with("api/")
        || lower.starts_with("rest/")
        || lower.starts_with("v1/")
        || lower.starts_with("v2/")
        || lower.starts_with("graphql")
    {
        format!("/{s}")
    } else {
        return None;
    };
    // Path characters only, template parts filled in.
    let path_end = candidate.find(['?', '#']).unwrap_or(candidate.len());
    let path = fill_templates(&candidate[..path_end])?;
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/-_.~%:@!$&'()*+,;=".contains(&b))
    {
        return None;
    }
    let last = path.rsplit('/').next().unwrap_or("");
    if let Some((_, ext)) = last.rsplit_once('.')
        && STATIC.contains(&ext.to_ascii_lowercase().as_str())
    {
        return None;
    }
    // A lone "/" or a path of slashes and dots says nothing.
    if path.trim_matches(['/', '.']).is_empty() {
        return None;
    }
    from.resolve(&path)
}

/// Replace `{id}`, `${id}` and `:id` segments with `1`. `None` when a
/// template part is left open.
fn fill_templates(path: &str) -> Option<String> {
    let mut out = Vec::new();
    for seg in path.split('/') {
        let filled = if seg.starts_with(':') && seg.len() > 1 {
            "1".to_string()
        } else if seg.contains('{') || seg.contains('}') {
            let mut s = String::new();
            let mut rest = seg;
            while let Some(open) = rest.find('{') {
                let before = rest[..open].trim_end_matches('$');
                s.push_str(before);
                let close = rest[open..].find('}')? + open;
                s.push('1');
                rest = &rest[close + 1..];
            }
            if rest.contains('}') {
                return None;
            }
            s.push_str(rest);
            s
        } else {
            seg.to_string()
        };
        out.push(filled);
    }
    Some(out.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_quoted_routes_on_the_same_host() {
        let from = Url::parse("https://a.test/app/main.js").unwrap();
        let js = br#"
            fetch("/api/v2/users/" + id); const r = '/internal/export?fmt=csv';
            axios.get(`/orders/${orderId}/items`); route("api/admin/stats");
            var logo = "/img/logo.png"; var other = "https://b.test/x"; var same = "https://a.test/hidden/";
            const tpl = "/users/:id/edit"; const notpath = "hello world"; x = "//cdn.test/lib.js";
            rel = "./sub/page"; "/"; "a/b"
        "#;
        let got: Vec<String> = extract(&from, js).iter().map(|u| u.target()).collect();
        assert_eq!(
            got,
            [
                "/api/v2/users/",
                "/internal/export",
                "/orders/1/items",
                "/api/admin/stats",
                "/hidden/",
                "/users/1/edit",
                "/app/sub/page",
            ]
        );
    }
}
