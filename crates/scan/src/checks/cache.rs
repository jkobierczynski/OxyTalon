//! Cacheable responses to authenticated requests.

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};

use super::{Def, directive};
use crate::{CheckInfo, Exchange, header_evidence, missing_evidence};

pub(crate) const DEFS: &[Def] = &[Def {
    id: "cacheable-credentials",
    name: "Authenticated response may be cached",
    severity: Severity::Low,
    confidence: Confidence::Medium,
    dedup: Dedup::Path,
    description: "A response to a request that carried credentials (Cookie or Authorization) can be stored by caches. A shared cache (CDN, corporate proxy) may then serve one user's data to another, and a browser cache keeps it on disk after logout.",
    remediation: "Send `Cache-Control: no-store` (or at least `private`) on responses that depend on the user's credentials.",
    docs: "Checks 200 responses to requests with a Cookie or Authorization header, except static types (images, fonts, CSS, JavaScript, audio, video). Low when the response is explicitly cacheable by shared caches: Cache-Control `public` or `s-maxage` > 0, or, for cookie-authenticated requests, `max-age` > 0 or an Expires header, without `private`, `no-store` or `no-cache`. Info when a text-like response (HTML, JSON, XML, text) has no Cache-Control and no `Pragma: no-cache`, so caches may store it heuristically. One finding per path and kind.",
    run: cacheable,
}];

fn static_type(ct: Option<&str>) -> bool {
    ct.is_some_and(|ct| {
        ct.starts_with("image/")
            || ct.starts_with("font/")
            || ct.starts_with("audio/")
            || ct.starts_with("video/")
            || matches!(
                ct,
                "text/css" | "application/javascript" | "text/javascript" | "application/font-woff"
            )
    })
}

fn text_like(ct: Option<&str>) -> bool {
    ct.is_some_and(|ct| {
        ct.starts_with("text/")
            || ct.ends_with("json")
            || ct.ends_with("xml")
            || ct == "application/xhtml+xml"
    })
}

fn positive(v: Option<&str>) -> bool {
    v.and_then(|v| v.parse::<i64>().ok()).is_some_and(|n| n > 0)
}

fn cacheable(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let auth = ex.request.has("authorization");
    let cookie = ex.request.has("cookie");
    if ex.status != 200 || !(auth || cookie) {
        return;
    }
    let r = &ex.response;
    let ct = r.content_type.as_deref();
    if static_type(ct) {
        return;
    }
    match r.header("cache-control") {
        Some(cc) => {
            let v = &cc.value;
            let has = |d: &str| directive(v, d).is_some();
            if has("no-store") || has("private") || has("no-cache") {
                return;
            }
            let shared = has("public") || positive(directive(v, "s-maxage"));
            let browser = cookie && (positive(directive(v, "max-age")) || r.has("expires"));
            if shared || browser {
                let mut i = info.issue(
                    "Response to an authenticated request is cacheable",
                    header_evidence(Location::ResponseHead, cc),
                );
                i.param = Some("cacheable".into());
                out.push(i);
            }
        }
        None => {
            let pragma = r
                .header("pragma")
                .is_some_and(|p| p.value.to_ascii_lowercase().contains("no-cache"));
            if let (false, Some(exp)) = (pragma, r.header("expires"))
                && cookie
            {
                let mut i = info.issue(
                    "Response to an authenticated request is cacheable (Expires)",
                    header_evidence(Location::ResponseHead, exp),
                );
                i.param = Some("cacheable".into());
                out.push(i);
            } else if !pragma && text_like(ct) {
                let mut i = info.issue(
                    "Response to an authenticated request has no Cache-Control",
                    missing_evidence(Location::ResponseHead, r),
                );
                i.severity = Severity::Info;
                i.param = Some("no-directives".into());
                out.push(i);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use oxytalon_model::{Scheme, Severity};

    use crate::testing::fixture;

    fn run(req: &str, resp: &str) -> Vec<oxytalon_model::Issue> {
        fixture(
            Scheme::Https,
            "/account",
            req,
            &format!("HTTP/1.1 200 OK\nContent-Type: application/json\n{resp}"),
            "{}",
        )
        .run("cacheable-credentials")
    }

    #[test]
    fn cacheable() {
        let public = run(
            "Authorization: Bearer x",
            "Cache-Control: public, max-age=600",
        );
        assert_eq!(
            (public[0].param.as_deref(), public[0].severity),
            (Some("cacheable"), Severity::Low)
        );
        assert_eq!(
            run("Cookie: sid=1", "Cache-Control: max-age=600")[0]
                .param
                .as_deref(),
            Some("cacheable")
        );
        let none = run("Cookie: sid=1", "X: y");
        assert_eq!(
            (none[0].param.as_deref(), none[0].severity),
            (Some("no-directives"), Severity::Info)
        );
        // Negative: private/no-store, no credentials, max-age with Authorization only, static content.
        assert!(run("Cookie: sid=1", "Cache-Control: private, max-age=600").is_empty());
        assert!(run("Cookie: sid=1", "Cache-Control: no-store").is_empty());
        assert!(run("", "Cache-Control: public, max-age=600").is_empty());
        assert!(run("Authorization: Bearer x", "Cache-Control: max-age=600").is_empty());
        assert!(run("Cookie: sid=1", "Pragma: no-cache").is_empty());
        let css = fixture(
            Scheme::Https,
            "/a.css",
            "Cookie: a=1",
            "HTTP/1.1 200 OK\nContent-Type: text/css\nCache-Control: public, max-age=9",
            "a{}",
        );
        assert!(css.run("cacheable-credentials").is_empty());
    }
}
