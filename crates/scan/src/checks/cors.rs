//! Cross-origin resource sharing misconfiguration.

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};

use super::Def;
use crate::{CheckInfo, Exchange, header_evidence};

pub(crate) const DEFS: &[Def] = &[Def {
    id: "cors",
    name: "CORS misconfiguration",
    severity: Severity::Medium,
    confidence: Confidence::Low,
    dedup: Dedup::Path,
    description: "The response's CORS headers let other origins read it. With `Access-Control-Allow-Credentials: true` and an origin that is reflected from the request (or `null`), any site the user visits can read the user's data from this endpoint.",
    remediation: "Allow only a fixed list of trusted origins; never reflect the Origin header or allow `null` together with credentials. Serve `Vary: Origin` when the header depends on the request.",
    docs: "Passive: judges the response to the Origin the client actually sent. Raised when Access-Control-Allow-Origin equals a cross-site request Origin and credentials are allowed (medium, low confidence: it may be an allow-listed origin; confirm with a replay that sends `Origin: https://attacker.example`), when it is `null` with credentials (medium), when it is `*` with credentials (low: browsers refuse it, but it shows intent to share with everyone) and when it is `*` on a response to a request that carried cookies or Authorization (info). One finding per path and kind.",
    run: cors,
}];

fn cors(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let Some(acao) = ex.response.header("access-control-allow-origin") else {
        return;
    };
    let allow = acao.value.trim();
    let credentials = ex
        .response
        .header("access-control-allow-credentials")
        .is_some_and(|h| h.value.trim().eq_ignore_ascii_case("true"));
    let origin = ex.request.header("origin").map(|h| h.value.trim());
    let cross_site = origin.is_some_and(|o| !o.eq_ignore_ascii_case(&ex.origin()) && o != "null");
    let (title, severity, param) = if allow == "*" && credentials {
        (
            "CORS allows any origin (*) with credentials",
            Severity::Low,
            "wildcard-credentials",
        )
    } else if allow == "*" {
        let authenticated = ex.request.has("cookie") || ex.request.has("authorization");
        if !authenticated {
            return;
        }
        (
            "CORS allows any origin (*) on an authenticated response",
            Severity::Info,
            "wildcard",
        )
    } else if allow.eq_ignore_ascii_case("null") && credentials {
        (
            "CORS allows the null origin with credentials",
            Severity::Medium,
            "null-credentials",
        )
    } else if credentials && cross_site && origin.is_some_and(|o| o == allow) {
        (
            "CORS reflects the request origin with credentials",
            Severity::Medium,
            "reflected-credentials",
        )
    } else {
        return;
    };
    let mut i = info.issue(title, header_evidence(Location::ResponseHead, acao));
    i.severity = severity;
    i.param = Some(param.into());
    out.push(i);
}

#[cfg(test)]
mod tests {
    use oxytalon_model::{Scheme, Severity};

    use crate::testing::fixture;

    fn run(req: &str, resp: &str) -> Vec<oxytalon_model::Issue> {
        fixture(
            Scheme::Https,
            "/api",
            req,
            &format!("HTTP/1.1 200 OK\n{resp}"),
            "{}",
        )
        .run("cors")
    }

    #[test]
    fn cors() {
        let r = run(
            "Origin: https://evil.test",
            "Access-Control-Allow-Origin: https://evil.test\nAccess-Control-Allow-Credentials: true",
        );
        assert_eq!(
            (r[0].param.as_deref(), r[0].severity),
            (Some("reflected-credentials"), Severity::Medium)
        );
        let null = run(
            "Origin: null",
            "Access-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: true",
        );
        assert_eq!(null[0].param.as_deref(), Some("null-credentials"));
        let star = run(
            "",
            "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
        );
        assert_eq!(star[0].param.as_deref(), Some("wildcard-credentials"));
        let authed = run("Cookie: sid=1", "Access-Control-Allow-Origin: *");
        assert_eq!(authed[0].severity, Severity::Info);
        // Negatives: same origin, no credentials, public wildcard, no CORS.
        assert!(run("Origin: https://www.acme.test", "Access-Control-Allow-Origin: https://www.acme.test\nAccess-Control-Allow-Credentials: true").is_empty());
        assert!(
            run(
                "Origin: https://evil.test",
                "Access-Control-Allow-Origin: https://evil.test"
            )
            .is_empty()
        );
        assert!(run("", "Access-Control-Allow-Origin: *").is_empty());
        assert!(run("Origin: https://evil.test", "").is_empty());
        assert!(run("Origin: https://evil.test", "Access-Control-Allow-Origin: https://app.acme.test\nAccess-Control-Allow-Credentials: true").is_empty());
    }
}
