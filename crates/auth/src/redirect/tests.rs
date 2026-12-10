//! Tests for the redirect-URI module.

use super::*;
use crate::oauth::AuthRequest;

const REGISTERED: &str = "https://sp.example.test/callback";
const ATTACKER: &str = "evil.example";

fn base_request() -> AuthRequest {
    AuthRequest::from_url(
        "https://idp.example.test/authorize?response_type=code&client_id=abc\
         &redirect_uri=https%3A%2F%2Fsp.example.test%2Fcallback&scope=openid&state=xyz",
    )
}

#[test]
fn parse_url_splits_the_parts() {
    let u = parse_url("https://user:pw@host.test:8443/a/b?x=1#frag");
    assert_eq!(u.scheme.as_deref(), Some("https"));
    assert_eq!(u.userinfo.as_deref(), Some("user:pw"));
    assert_eq!(u.host.as_deref(), Some("host.test"));
    assert_eq!(u.port.as_deref(), Some("8443"));
    assert_eq!(u.path, "/a/b");
    assert_eq!(u.query.as_deref(), Some("x=1"));
    assert_eq!(u.fragment.as_deref(), Some("frag"));
}

#[test]
fn parse_url_handles_userinfo_host_trick() {
    // The real host is the attacker; the registered host is only userinfo.
    let u = parse_url("https://sp.example.test@evil.example/callback");
    assert_eq!(u.userinfo.as_deref(), Some("sp.example.test"));
    assert_eq!(u.host.as_deref(), Some("evil.example"));
}

#[test]
fn parse_url_scheme_relative_has_a_host() {
    let u = parse_url("//evil.example/callback");
    assert_eq!(u.scheme, None);
    assert_eq!(u.host.as_deref(), Some("evil.example"));
    assert_eq!(u.path, "/callback");
}

#[test]
fn mutations_cover_the_bypass_classes() {
    let m = mutations(REGISTERED, ATTACKER);
    let names: Vec<&str> = m.iter().map(|x| x.name.as_str()).collect();
    for want in [
        "different-host",
        "suffix-confusion",
        "userinfo-host",
        "backslash-host",
        "scheme-relative",
        "scheme-downgrade",
        "encoded-slash",
    ] {
        assert!(
            names.contains(&want),
            "missing mutation {want}; have {names:?}"
        );
    }
    // None equals the registered value, and all are distinct.
    assert!(m.iter().all(|x| x.redirect_uri != REGISTERED));
    let mut uris: Vec<&str> = m.iter().map(|x| x.redirect_uri.as_str()).collect();
    let n = uris.len();
    uris.sort_unstable();
    uris.dedup();
    assert_eq!(uris.len(), n, "duplicate candidate values");

    // The userinfo trick really does point at the attacker host.
    let ui = m.iter().find(|x| x.name == "userinfo-host").unwrap();
    assert_eq!(
        parse_url(&ui.redirect_uri).host_lc().as_deref(),
        Some(ATTACKER)
    );
    // The suffix-confusion candidate's host ends in the attacker domain.
    let sc = m.iter().find(|x| x.name == "suffix-confusion").unwrap();
    assert!(
        parse_url(&sc.redirect_uri)
            .host_lc()
            .unwrap()
            .ends_with(ATTACKER)
    );
}

#[test]
fn mutations_need_a_host() {
    assert!(mutations("not a url", ATTACKER).is_empty());
}

#[test]
fn authorize_url_replaces_the_redirect_uri_and_encodes() {
    let req = base_request();
    let url = authorize_url(
        "https://idp.example.test/authorize",
        &req,
        Some("https://evil.example/callback"),
    );
    assert!(url.starts_with("https://idp.example.test/authorize?"));
    assert!(url.contains("redirect_uri=https%3A%2F%2Fevil.example%2Fcallback"));
    // The other parameters survive, once each.
    assert_eq!(url.matches("client_id=abc").count(), 1);
    assert!(url.contains("state=xyz"));
    assert_eq!(url.matches("redirect_uri=").count(), 1);
}

#[test]
fn a_server_that_honours_a_mutation_is_flagged() {
    let mut scan = RedirectScan::new(
        "https://idp.example.test/authorize",
        base_request(),
        ATTACKER,
    );
    // Baseline first.
    let Step::Probe { id, .. } = scan.step() else {
        panic!("expected baseline probe")
    };
    assert_eq!(id, 0);
    scan.record(
        0,
        &Observation {
            status: 302,
            location: Some("https://sp.example.test/callback?code=good".into()),
            body: String::new(),
        },
    );

    // Drive every mutation; an open server redirects to whatever it is given.
    while let Step::Probe { id, url } = scan.step() {
        let redirect = extract_redirect(&url);
        let loc = match &redirect {
            Some(r) => Some(format!("{r}?code=leaked")),
            None => Some("https://sp.example.test/callback?code=good".into()),
        };
        scan.record(
            id,
            &Observation {
                status: 302,
                location: loc,
                body: String::new(),
            },
        );
    }

    let report = scan.report();
    // An open server accepts the off-host candidates.
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.mutation.name == "different-host" && o.verdict == Verdict::Accepted)
    );
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.mutation.name == "userinfo-host" && o.verdict == Verdict::Accepted)
    );
    assert!(!report.findings.is_empty());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.id.starts_with("oauth/redirect-uri/"))
    );
}

#[test]
fn a_strict_server_clears_every_mutation() {
    let mut scan = RedirectScan::new(
        "https://idp.example.test/authorize",
        base_request(),
        ATTACKER,
    );
    while let Step::Probe { id, url } = scan.step() {
        let _ = url;
        let obs = if id == 0 {
            Observation {
                status: 302,
                location: Some("https://sp.example.test/callback?code=good".into()),
                body: String::new(),
            }
        } else {
            // A strict server rejects every bad redirect_uri.
            Observation {
                status: 400,
                location: None,
                body: "error=invalid_request: redirect_uri mismatch".into(),
            }
        };
        scan.record(id, &obs);
    }
    let report = scan.report();
    assert!(
        report.findings.is_empty(),
        "strict server should raise nothing"
    );
    assert!(
        report
            .outcomes
            .iter()
            .all(|o| o.verdict == Verdict::Rejected)
    );
}

/// Pull the (decoded) redirect_uri value out of an authorization URL, for the
/// fake open server in the test above.
fn extract_redirect(url: &str) -> Option<String> {
    let (query, _) = crate::oauth::split_url(url);
    crate::oauth::parse_form(query)
        .into_iter()
        .find(|(k, _)| k == "redirect_uri")
        .map(|(_, v)| v)
}
