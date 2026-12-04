//! Sensitive data in URLs.

use oxytalon_model::{Confidence, Dedup, Issue, Location, Severity};

use super::Def;
use crate::redact::{find_jwts, find_secrets, redact_value};
use crate::{CheckInfo, Exchange, evidence};

pub(crate) const DEFS: &[Def] = &[Def {
    id: "sensitive-url",
    name: "Credential or token in the URL",
    severity: Severity::Low,
    confidence: Confidence::Medium,
    dedup: Dedup::Path,
    description: "The request URL carries a credential, session id or token in its query string (or a `;jsessionid=` path parameter). URLs end up in browser history, server and proxy logs and Referer headers sent to other sites.",
    remediation: "Send credentials and tokens in headers (Authorization) or the request body, and session ids in cookies; keep URLs free of secrets.",
    docs: "Checks the request target of every scanned flow. Raised for query parameters with a non-empty value whose name is a credential or token name (`token`, `access_token`, `id_token`, `refresh_token`, `auth_token`, `api_key`, `apikey`, `access_key`, `private_key`, `secret`, `client_secret`, `password`, `passwd`, `pwd`, `session_id`, `sessionid`, `session_token`, `sid`, `jsessionid`, `phpsessid`, `auth`, `jwt`; case and `-`/`_` ignored), for any parameter whose value is a JWT or a known key format, and for `;jsessionid=` in the path. The evidence shows the name and a redacted value. One finding per path and parameter name.",
    run: sensitive_url,
}];

const NAMES: &[&str] = &[
    "token",
    "accesstoken",
    "idtoken",
    "refreshtoken",
    "authtoken",
    "apikey",
    "accesskey",
    "privatekey",
    "secret",
    "clientsecret",
    "password",
    "passwd",
    "pwd",
    "sessionid",
    "sessiontoken",
    "sid",
    "jsessionid",
    "phpsessid",
    "auth",
    "jwt",
];

fn normalise(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_' && *c != '-')
        .collect::<String>()
        .to_ascii_lowercase()
}

/// `%XX` decoding, lossy, for names.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sensitive_url(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let mut found: Vec<(String, String)> = Vec::new();
    if let Some(query) = ex.query {
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let name = percent_decode(name);
            let value = percent_decode(value);
            if value.trim().is_empty() {
                continue;
            }
            let by_name = NAMES.contains(&normalise(&name).as_str());
            let by_value = !find_jwts(value.as_bytes()).is_empty()
                || !find_secrets(value.as_bytes()).is_empty();
            if by_name || by_value {
                found.push((name, value));
            }
        }
    }
    let lower = ex.target.to_ascii_lowercase();
    if let Some(at) = lower.find(";jsessionid=") {
        let rest = &ex.target[at + 12..];
        let end = rest.find(['?', '#', ';', '/']).unwrap_or(rest.len());
        found.push(("jsessionid".into(), rest[..end].to_string()));
    }
    let mut seen: Vec<String> = Vec::new();
    for (name, value) in found {
        let param = name.to_ascii_lowercase();
        if seen.contains(&param) {
            continue;
        }
        seen.push(param.clone());
        // The path without `;` parameters, which may hold the session id.
        let path = ex.path.split(';').next().unwrap_or("");
        let excerpt = format!("{} {path} ... {name}={}", ex.method, redact_value(&value));
        let mut i = info.issue(
            format!("Sensitive parameter {name} in the URL"),
            evidence(Location::Url, None, &excerpt),
        );
        i.param = Some(param);
        out.push(i);
    }
}

#[cfg(test)]
mod tests {
    use oxytalon_model::Scheme;

    use crate::testing::fixture;

    fn run(target: &str) -> Vec<oxytalon_model::Issue> {
        fixture(Scheme::Https, target, "", "HTTP/1.1 200 OK", "").run("sensitive-url")
    }

    #[test]
    fn sensitive_url() {
        let secret = "s3cr3t-value-0123456789";
        let i = run(&format!("/cb?state=1&access_token={secret}&Api-Key=abc"));
        let params: Vec<_> = i.iter().map(|i| i.param.as_deref().unwrap()).collect();
        assert_eq!(params, ["access_token", "api-key"]);
        assert!(
            !i[0].evidence.excerpt.contains(secret),
            "{}",
            i[0].evidence.excerpt
        );
        assert!(
            i[0].evidence
                .excerpt
                .contains("access_token=s3...[redacted, 23 chars]"),
            "{}",
            i[0].evidence.excerpt
        );
        let jwt = run("/x?next=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc");
        assert_eq!(jwt[0].param.as_deref(), Some("next"));
        let path = run("/app;jsessionid=ABCDEF0123456789?x=1");
        assert_eq!(path[0].param.as_deref(), Some("jsessionid"));
        let session = run("/account?session_token=abc123def456&AccessKey=k");
        let params: Vec<_> = session
            .iter()
            .map(|i| i.param.as_deref().unwrap())
            .collect();
        assert_eq!(params, ["session_token", "accesskey"]);
        assert!(!path[0].evidence.excerpt.contains("ABCDEF0123456789"));
        // Negative: empty values, harmless names, no query.
        assert!(run("/search?q=token&page=2&token=").is_empty());
        assert!(run("/").is_empty());
    }
}
