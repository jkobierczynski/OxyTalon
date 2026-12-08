//! Secrets in responses. Evidence shows a redacted prefix only.

use std::sync::OnceLock;

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};
use regex::bytes::Regex;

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
    Def {
        id: "db-connection-string",
        name: "Database connection string in response",
        severity: Severity::High,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        description: "The response contains a database connection string, with the host and often a password. Anyone who can load this response learns how to reach the database, and may obtain credentials for it.",
        remediation: "Keep connection strings on the server side only (configuration or a secrets manager); never return them to the client, and rotate any that leaked.",
        docs: "Looks in response headers and the decoded body (first 1 MiB) for database connection strings: a URI with embedded credentials for a database scheme (`mongodb://`, `postgres(ql)://`, `mysql://`, `mariadb://`, `redis(s)://`, `amqp(s)://`, `mssql://`, `sqlserver://`, `jdbc:...://user:pass@`), and ADO.NET/ODBC key-value strings that pair a source keyword (`Server`, `Data Source`, `Host`, `Initial Catalog`) with a `Password`/`Pwd` keyword. The password is redacted in the evidence. One finding per path.",
        run: conn_strings,
    },
];

/// First database connection string in `bytes`, as a byte range.
fn find_conn_string(bytes: &[u8]) -> Option<(usize, usize)> {
    static URI: OnceLock<Regex> = OnceLock::new();
    static ADO: OnceLock<Regex> = OnceLock::new();
    // A URI with user:password@ for a database (or JDBC) scheme.
    let uri = URI.get_or_init(|| {
        Regex::new(
            r"(?i)(?:jdbc:[a-z0-9]+:)?(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|rediss?|amqps?|mssql|sqlserver)://[^\s:@/]+:[^\s:@/]+@[^\s/]+",
        )
        .expect("valid pattern")
    });
    // ADO.NET/ODBC key-value pairs: a source keyword and a password keyword
    // within the same `;`-separated string (either order, short window).
    let ado = ADO.get_or_init(|| {
        Regex::new(
            r"(?i)(?:(?:data source|server|host|initial catalog|database)\s*=[^;]{1,200};[^\n]{0,200}?(?:password|pwd)\s*=[^;\s]+|(?:password|pwd)\s*=[^;]{1,200};[^\n]{0,200}?(?:data source|server|host|initial catalog|database)\s*=[^;\s]+)",
        )
        .expect("valid pattern")
    });
    let first = |re: &Regex| re.find(bytes).map(|m| (m.start(), m.end()));
    match (first(uri), first(ado)) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

fn conn_strings(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let r = &ex.response;
    for (loc, bytes) in [
        (Location::ResponseHead, r.head),
        (Location::ResponseBody, r.body),
    ] {
        if let Some((start, end)) = find_conn_string(bytes) {
            out.push(info.issue(
                "Database connection string in response",
                match_evidence(loc, bytes, start, end),
            ));
            return;
        }
    }
}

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
    fn connection_strings() {
        // URI with embedded credentials: flagged, password redacted.
        let i = https(
            "HTTP/1.1 200 OK",
            "db: mongodb://admin:s3cr3tpw@db.internal:27017/app",
        )
        .run("db-connection-string");
        assert_eq!(i.len(), 1);
        assert!(
            !i[0].evidence.excerpt.contains("s3cr3tpw"),
            "{}",
            i[0].evidence.excerpt
        );
        assert_eq!(i[0].severity, Severity::High);
        // ADO.NET key-value with a password.
        let ado = https(
            "HTTP/1.1 200 OK",
            "Server=db;Initial Catalog=App;User Id=sa;Password=hunter2secret;",
        )
        .run("db-connection-string");
        assert_eq!(ado.len(), 1);
        assert!(
            !ado[0].evidence.excerpt.contains("hunter2secret"),
            "{}",
            ado[0].evidence.excerpt
        );
        // A bare URL without credentials is not flagged.
        assert!(
            https("HTTP/1.1 200 OK", "see http://example.test/api")
                .run("db-connection-string")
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
