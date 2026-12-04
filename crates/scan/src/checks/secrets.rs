//! Secrets in responses. Evidence shows a redacted prefix only.

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};

use super::Def;
use crate::redact::{JWT_KIND, find_jwts, find_secrets};
use crate::{CheckInfo, Exchange, match_evidence};

pub(crate) const DEFS: &[Def] = &[
    Def {
        id: "secret-in-response",
        name: "Secret or API key in response",
        severity: Severity::High,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        description: "The response contains what looks like a private key or a provider credential (AWS, GitHub, GitLab, Slack, Stripe, Google, Anthropic, OpenAI). Anyone who can load this response can use it.",
        remediation: "Remove the secret from the response, revoke it at the provider, and issue a new one kept on the server side only.",
        docs: "Looks in response headers and the decoded body (first 1 MiB) for PEM private key blocks and key formats with a fixed prefix: AWS access key ids (AKIA/ASIA), GitHub (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_), GitLab (glpat-), Slack (xox?-), Stripe live keys (sk_live_, rk_live_), Google API keys (AIza), Anthropic (sk-ant-) and OpenAI keys. Severity follows the kind (private keys and tokens high, key ids medium). The evidence shows only a short prefix and the length. One finding per path and kind.",
        run: secrets,
    },
    Def {
        id: "jwt-in-response",
        name: "JSON Web Token in response",
        severity: Severity::Info,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        description: "The response contains a JSON Web Token. That is expected from a login endpoint, but a token in a page body or a cacheable response can be read by scripts or stored by caches, and its claims are readable by anyone who sees it.",
        remediation: "Return tokens only from authentication endpoints, in an HttpOnly cookie where possible, with `Cache-Control: no-store`; keep sensitive data out of claims.",
        docs: "Looks in response headers and the decoded body for `eyJ...` tokens with a JSON header and payload. Informational: review where tokens appear. The evidence shows only a prefix. One finding per path.",
        run: jwts,
    },
];

fn secrets(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let r = &ex.response;
    let mut seen: Vec<&str> = Vec::new();
    for (loc, bytes) in [
        (Location::ResponseHead, r.head),
        (Location::ResponseBody, r.body),
    ] {
        for m in find_secrets(bytes) {
            if seen.contains(&m.kind.kind) {
                continue;
            }
            seen.push(m.kind.kind);
            let mut i = info.issue(
                format!("{} in response", capitalise(m.kind.label)),
                match_evidence(loc, bytes, m.start, m.end),
            );
            i.severity = m.kind.severity;
            i.param = Some(m.kind.kind.into());
            out.push(i);
        }
    }
}

fn jwts(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let r = &ex.response;
    for (loc, bytes) in [
        (Location::ResponseHead, r.head),
        (Location::ResponseBody, r.body),
    ] {
        if let Some((start, end)) = find_jwts(bytes).into_iter().next() {
            let mut i = info.issue(
                format!("{} in response", JWT_KIND.label),
                match_evidence(loc, bytes, start, end),
            );
            i.param = Some(JWT_KIND.kind.into());
            out.push(i);
            return;
        }
    }
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use oxytalon_model::Severity;

    use crate::testing::https;

    #[test]
    fn secrets_are_found_and_redacted() {
        let key = "AKIAIOSFODNN7EXAMPLE";
        let gh = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let body = format!(
            "{{\"aws\":\"{key}\",\"gh\":\"{gh}\",\"pem\":\"-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA\\n-----END RSA PRIVATE KEY-----\"}}"
        );
        let i = https("HTTP/1.1 200 OK\nContent-Type: application/json", &body)
            .run("secret-in-response");
        let kinds: Vec<_> = i.iter().map(|i| i.param.as_deref().unwrap()).collect();
        assert_eq!(kinds, ["private-key", "aws-access-key-id", "github-token"]);
        assert_eq!(i[0].severity, Severity::High);
        assert_eq!(i[1].severity, Severity::Medium);
        for issue in &i {
            let e = &issue.evidence.excerpt;
            assert!(
                !e.contains(key) && !e.contains(gh) && !e.contains("MIIEow"),
                "{e}"
            );
            assert!(
                e.contains("[redacted") || e.contains("[key material redacted]"),
                "{e}"
            );
        }
        // In a header too.
        let h =
            https(&format!("HTTP/1.1 200 OK\nX-Debug-Key: {key}"), "").run("secret-in-response");
        assert_eq!(
            h[0].evidence.location,
            oxytalon_model::Location::ResponseHead
        );
        assert!(
            https("HTTP/1.1 200 OK", "AKIA and ghp_ and sk_test_123")
                .run("secret-in-response")
                .is_empty()
        );
    }

    #[test]
    fn jwts() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let i =
            https("HTTP/1.1 200 OK", &format!("{{\"token\":\"{jwt}\"}}")).run("jwt-in-response");
        assert_eq!(i.len(), 1);
        assert!(
            !i[0].evidence.excerpt.contains("dozjg"),
            "{}",
            i[0].evidence.excerpt
        );
        assert!(
            i[0].evidence.excerpt.contains("eyJhbG...[redacted"),
            "{}",
            i[0].evidence.excerpt
        );
        assert!(
            https("HTTP/1.1 200 OK", "eyJ not a token")
                .run("jwt-in-response")
                .is_empty()
        );
    }
}
