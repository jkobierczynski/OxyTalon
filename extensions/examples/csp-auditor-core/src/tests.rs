use super::*;

const URL: &str = "https://shop.test/account";

fn page(headers: &str) -> Report {
    page_with(headers, "")
}

fn page_with(headers: &str, body: &str) -> Report {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{headers}\r\n");
    audit(&Input {
        url: URL,
        response_head: &head,
        body,
        ..Input::default()
    })
}

fn csp(policy: &str) -> Report {
    page(&format!("Content-Security-Policy: {policy}\r\n"))
}

fn ids(r: &Report) -> Vec<&str> {
    r.findings.iter().map(|f| f.id.as_str()).collect()
}

fn has(r: &Report, id: &str) -> bool {
    ids(r).contains(&id)
}

fn severity(r: &Report, id: &str) -> Severity {
    r.findings.iter().find(|f| f.id == id).unwrap().severity
}

fn reported(r: &Report) -> Vec<&str> {
    r.to_report().map(|f| f.id.as_str()).collect()
}

const STRICT: &str = "default-src 'self'; script-src 'nonce-bm9uY2Utd2l0aC0xMjgtYml0cw==' \
    'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; \
    form-action 'self'; frame-ancestors 'self'; require-trusted-types-for 'script'; report-to csp";

#[test]
fn a_strict_page_gets_the_best_grade_and_nothing_to_report() {
    let r = page(&format!(
        "Content-Security-Policy: {STRICT}\r\n\
         Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: strict-origin-when-cross-origin\r\n\
         Permissions-Policy: camera=(), geolocation=(self)\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Set-Cookie: __Host-session=x; Secure; HttpOnly; SameSite=Lax; Path=/\r\n"
    ));
    assert_eq!(ids(&r), Vec::<&str>::new());
    assert_eq!((r.score, r.grade()), (100, "A+"));
    assert_eq!(r.csp_verdict(), "good");
    assert!(r.suggested.is_empty());
}

#[test]
fn a_page_without_headers_fails() {
    let r = page("");
    for id in [
        "no-csp",
        "hsts-missing",
        "framing-missing",
        "nosniff-missing",
        "referrer-missing",
        "permissions-missing",
        "coop",
    ] {
        assert!(has(&r, id), "{id}: {:?}", ids(&r));
    }
    assert_eq!(r.grade(), "F");
    assert_eq!(r.csp_verdict(), "none");
    // The built-in checks report all of this.
    assert!(reported(&r).is_empty());
    let names: Vec<&str> = r.suggested.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "Content-Security-Policy-Report-Only",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "Cross-Origin-Opener-Policy",
        ]
    );
}

#[test]
fn without_a_defence_against_scripts_the_grade_stays_low() {
    let rest = "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n\
                X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n";
    let r = page(rest);
    assert_eq!(r.grade(), "C");
    let r = page(&format!(
        "{rest}Content-Security-Policy-Report-Only: {STRICT}\r\n"
    ));
    assert!(has(&r, "report-only"));
    assert_eq!((r.grade(), r.csp_verdict()), ("C", "report-only"));
}

#[test]
fn unsafe_inline_counts_only_when_browsers_honour_it() {
    let r = csp("script-src 'self' 'unsafe-inline'");
    assert_eq!(severity(&r, "unsafe-inline"), Severity::High);
    assert_eq!(r.csp_verdict(), "ineffective");
    for ignored in [
        "script-src 'unsafe-inline' 'nonce-bm9uY2Utd2l0aC0xMjgtYml0cw=='",
        "script-src 'unsafe-inline' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='",
        "script-src 'UNSAFE-INLINE' 'STRICT-DYNAMIC'",
        "script-src 'self'; style-src 'unsafe-inline'",
    ] {
        assert!(!has(&csp(ignored), "unsafe-inline"), "{ignored}");
    }
    // An unfilled template is no nonce, so inline scripts do run.
    let r = csp("script-src 'unsafe-inline' 'nonce-{{nonce}}'");
    assert!(has(&r, "unsafe-inline"));
    assert_eq!(reported(&r), ["bad-source:script-src:'nonce-{{nonce}}'"]);
    // default-src governs scripts when script-src is missing.
    assert!(has(&csp("default-src 'unsafe-inline'"), "unsafe-inline"));
    assert!(has(&csp("img-src 'self'"), "no-script-src"));
}

#[test]
fn any_host_and_data_are_open() {
    for v in ["*", "https:", "http://*", "*.com", "https://*:443"] {
        assert!(
            has(&csp(&format!("script-src {v}")), "script-any-host"),
            "{v}"
        );
    }
    assert!(has(&csp("script-src data:"), "script-scheme:data:"));
    for v in ["'self'", "cdn.shop.test", "https://*.shop.test"] {
        assert!(
            !has(&csp(&format!("script-src {v}")), "script-any-host"),
            "{v}"
        );
    }
    // Ignored next to 'strict-dynamic'.
    assert!(!has(&csp(STRICT), "script-any-host"));
}

#[test]
fn hosts_that_get_around_the_policy_are_reported() {
    let r = csp("script-src 'self' https://ajax.googleapis.com cdn.shop.test");
    assert_eq!(reported(&r), ["bypass:ajax.googleapis.com"]);
    let f = r.to_report().next().unwrap();
    assert_eq!(f.param.as_deref(), Some("ajax.googleapis.com"));
    assert_eq!(f.evidence, "https://ajax.googleapis.com");
    for quiet in [
        // One file, no choice for an attacker.
        "script-src https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
        // Ignored by the browser.
        "script-src 'nonce-bm9uY2Utd2l0aC0xMjgtYml0cw==' 'strict-dynamic' ajax.googleapis.com",
        // Not where scripts come from.
        "script-src 'self'; img-src ajax.googleapis.com",
        "script-src ajax.googleapis.com.shop.test",
    ] {
        assert!(reported(&csp(quiet)).is_empty(), "{quiet}");
    }
    // A wildcard that covers one.
    let r = csp("script-src https://*.googleapis.com");
    assert_eq!(reported(&r), ["bypass:*.googleapis.com"]);
}

#[test]
fn development_hosts_are_reported() {
    let r = csp("script-src 'self' http://localhost:3000");
    assert_eq!(reported(&r), ["dev-host:localhost"]);
    assert!(reported(&csp("script-src localhost.shop.test")).is_empty());
}

#[test]
fn mistakes_in_the_text_are_reported() {
    let r = csp("default-src 'self' script-src 'none'");
    assert_eq!(reported(&r), ["swallowed:script-src"]);
    assert!(!has(&r, "none-and-more:script-src"));
    let r = csp("defualt-src 'self'");
    assert_eq!(reported(&r), ["unknown:defualt-src"]);
    let r = csp("script-src self 'slef'");
    assert_eq!(reported(&r), ["bad-source:script-src:'slef'"]);
    assert!(has(&r, "unquoted:script-src:self"));
    let r = csp("script-src 'none'; script-src *");
    assert!(has(&r, "duplicate:script-src"));
    assert!(!has(&r, "script-any-host"), "the first one counts");
}

#[test]
fn nonces_are_judged() {
    assert_eq!(
        reported(&csp("script-src 'nonce-random123'")),
        ["guessable-nonce"]
    );
    assert_eq!(
        reported(&csp("script-src 'nonce-AAAAAAAAAAAAAAAAAAAAAA=='")),
        ["guessable-nonce"]
    );
    let r = csp("script-src 'nonce-k3Jd9x'");
    assert!(has(&r, "short-nonce") && reported(&r).is_empty());
    let r = csp(STRICT);
    assert_eq!(r.nonces(), ["bm9uY2Utd2l0aC0xMjgtYml0cw=="]);
    // The nonce of styles is not the scripts'.
    let r = csp("script-src 'self'; style-src 'nonce-bm9uY2Utd2l0aC0xMjgtYml0cw=='");
    assert!(r.nonces().is_empty());
    // A missing base-uri weighs more when tags are trusted by nonce.
    let r = csp("script-src 'nonce-bm9uY2Utd2l0aC0xMjgtYml0cw=='");
    assert_eq!(severity(&r, "base-uri"), Severity::Medium);
    assert_eq!(
        severity(&csp("script-src 'self'"), "base-uri"),
        Severity::Low
    );
}

#[test]
fn several_policies_allow_only_what_all_allow() {
    let loose = "script-src 'unsafe-inline' 'self'";
    let r = csp(&format!("{loose}, script-src 'self'"));
    assert_eq!(r.enforced.len(), 2);
    assert!(!has(&r, "unsafe-inline"));
    let r = page(&format!(
        "Content-Security-Policy: {loose}\r\nContent-Security-Policy: {loose}\r\n"
    ));
    assert!(has(&r, "unsafe-inline"));
    // A report-only policy forbids nothing.
    let r = page(&format!(
        "Content-Security-Policy: {loose}\r\n\
         Content-Security-Policy-Report-Only: script-src 'self'\r\n"
    ));
    assert!(has(&r, "unsafe-inline"));
    // A mistake counts in either.
    let r = csp(&format!("{STRICT}, scirpt-src 'self'"));
    assert_eq!(reported(&r), ["unknown:scirpt-src"]);
}

#[test]
fn meta_policies_count_where_browsers_read_them() {
    let meta = |c: &str| format!("<META content=\"{c}\" http-equiv='Content-Security-Policy' />");
    let r = page_with(
        "",
        &format!(
            "<!doctype html><html><head><title>x</title>{}",
            meta("script-src &#39;self&#39;; frame-ancestors 'none'")
        ),
    );
    assert_eq!(r.enforced.len(), 1);
    assert_eq!(r.enforced[0].scripts().unwrap().values, ["'self'"]);
    assert!(has(&r, "meta:frame-ancestors"));
    assert!(has(&r, "framing-missing"), "ignored in <meta>");
    let policy = meta("script-src 'self'");
    for elsewhere in [
        format!("<!-- {policy} -->"),
        format!("<script>var a = `{policy}`</script>"),
        format!("</head><body>{policy}"),
        "<meta name=description content=\"script-src 'self'\">".into(),
        "<meta http-equiv=content-security-policy".into(),
        "<meta ===\"".into(),
        "<".into(),
    ] {
        assert!(has(&page_with("", &elsewhere), "no-csp"), "{elsewhere}");
    }
}

#[test]
fn hsts_is_judged() {
    let hsts = |v: &str| page(&format!("Strict-Transport-Security: {v}\r\n"));
    for (value, id) in [
        ("max-age=0", "hsts-off"),
        ("includeSubDomains", "hsts-invalid"),
        ("max-age=abc", "hsts-invalid"),
        ("max-age=86400", "hsts-short"),
        ("max-age=31536000", "hsts-subdomains"),
        ("max-age=31536000; preload", "hsts-preload"),
    ] {
        assert!(has(&hsts(value), id), "{value}");
    }
    let r = hsts("max-age=\"63072000\" ; INCLUDESUBDOMAINS; preload");
    assert_eq!(r.area(Area::Transport).count(), 0);
    let r = audit(&Input {
        url: "http://shop.test/",
        response_head: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
        ..Input::default()
    });
    assert!(has(&r, "plain-http") && !has(&r, "hsts-missing"));
    assert!(
        r.suggested
            .iter()
            .all(|(n, _)| n != "Strict-Transport-Security")
    );
}

#[test]
fn framing_is_judged() {
    let xfo = |v: &str| page(&format!("X-Frame-Options: {v}\r\n"));
    assert!(has(&xfo("deny"), "framing-old"));
    assert!(has(&xfo("SAMEORIGIN, SAMEORIGIN"), "framing-old"));
    assert!(has(&xfo("ALLOW-FROM https://a.test"), "framing-invalid"));
    assert!(has(&xfo("DENY, SAMEORIGIN"), "framing-conflict"));
    // frame-ancestors overrules the older header.
    let r = page("X-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors *\r\n");
    assert!(has(&r, "framing-open"));
    let r = csp("frame-ancestors 'self' https://partner.test");
    assert_eq!(r.area(Area::Framing).count(), 0);
}

#[test]
fn other_headers_are_judged() {
    for (header, id) in [
        ("X-Content-Type-Options: sniff", "nosniff-invalid"),
        (
            "Referrer-Policy: no-referrer, unsafe-url",
            "referrer-unsafe",
        ),
        ("Referrer-Policy: nope", "referrer-invalid"),
        (
            "Permissions-Policy: camera=*, usb=(self)",
            "permissions-open",
        ),
        ("Cross-Origin-Opener-Policy: unsafe-none", "coop"),
        ("X-XSS-Protection: 1; mode=block", "xss-protection"),
        ("Public-Key-Pins: x", "obsolete:public-key-pins"),
        ("Server: Apache/2.4.1", "version:server"),
        ("X-Powered-By: PHP/8", "version:x-powered-by"),
    ] {
        assert!(has(&page(&format!("{header}\r\n")), id), "{header}");
    }
    let r =
        page("Referrer-Policy: origin, future-value\r\nX-XSS-Protection: 0\r\nServer: nginx\r\n");
    assert_eq!(
        r.area(Area::Referrer).count() + r.area(Area::Other).count(),
        0
    );
}

#[test]
fn cors_is_judged() {
    let cors = |origin: &str, headers: &str| {
        audit(&Input {
            url: "https://api.shop.test/me",
            request_head: &format!("GET /me HTTP/1.1\r\nOrigin: {origin}\r\n\r\n"),
            response_head: &format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{headers}\r\n"
            ),
            ..Input::default()
        })
    };
    let cred = "Access-Control-Allow-Credentials: true\r\n";
    let allow = |o: &str| format!("Access-Control-Allow-Origin: {o}\r\n{cred}");
    let other = "https://shop.test";
    assert!(has(&cors(other, &allow(other)), "cors-echo"));
    assert!(has(&cors("null", &allow("null")), "cors-null"));
    assert!(has(&cors(other, &allow("*")), "cors-star-credentials"));
    let own = "https://api.shop.test";
    assert_eq!(cors(own, &allow(own)).area(Area::Cors).count(), 0);
    let r = cors(other, "Access-Control-Allow-Origin: *\r\n");
    assert_eq!(r.area(Area::Cors).count(), 0);
}

#[test]
fn only_pages_need_page_headers() {
    let r = audit(&Input {
        url: URL,
        response_head: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Content-Security-Policy: script-src ajax.googleapis.com\r\n\r\n",
        ..Input::default()
    });
    assert!(!r.page);
    assert_eq!(ids(&r), ["hsts-missing", "nosniff-missing"]);
    assert!(r.suggested.is_empty());
}

#[test]
fn cookies_are_judged_without_their_values() {
    let cookie = |c: &str| page(&format!("Set-Cookie: {c}\r\n"));
    let found = |c: &str| -> Vec<String> {
        let r = cookie(c);
        r.area(Area::Cookies)
            .map(|f| {
                assert!(!f.evidence.contains("s3cret") && !f.detail.contains("s3cret"));
                f.id.clone()
            })
            .collect()
    };
    assert_eq!(
        found("PHPSESSID=s3cret"),
        [
            "cookie-secure:PHPSESSID",
            "cookie-httponly:PHPSESSID",
            "cookie-samesite:PHPSESSID"
        ]
    );
    assert_eq!(
        severity(&cookie("sid=1"), "cookie-secure:sid"),
        Severity::Medium
    );
    assert_eq!(
        severity(&cookie("lang=1"), "cookie-secure:lang"),
        Severity::Low
    );
    assert_eq!(
        found("lang=s3cret; secure; samesite=none"),
        Vec::<String>::new()
    );
    assert_eq!(
        found("lang=s3cret; SameSite=None"),
        ["cookie-secure:lang", "cookie-samesite-insecure:lang"]
    );
    // Scripts read a CSRF cookie on purpose.
    assert!(found("XSRF-TOKEN=s3cret; Secure; SameSite=Lax").is_empty());
    // Deleted ones hold nothing.
    assert!(found("sid=; Max-Age=0").is_empty());
    assert!(found("sid=; expires=Thu, 01 Jan 1970 00:00:00 GMT").is_empty());
    for bad in [
        "__Host-sid=s3cret; Secure; Path=/; Domain=shop.test",
        "__Host-sid=s3cret; Secure",
        "__Host-sid=s3cret; Path=/",
    ] {
        assert_eq!(found(bad), ["cookie-prefix:__Host-sid"], "{bad}");
        assert_eq!(reported(&cookie(bad)), ["cookie-prefix:__Host-sid"]);
    }
    assert!(found("__Host-sid=1; Secure; Path=/; HttpOnly; SameSite=Strict").is_empty());
}

#[test]
fn the_suggested_policy_passes_its_own_audit() {
    for current in [
        "",
        "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval' ajax.googleapis.com; \
         style-src 'self'; img-src 'self' data:; base-uri *; frame-ancestors 'none'",
        "script-src-elem *; script-src-attr 'unsafe-inline'; defualt-src x; upgrade-insecure-requests",
    ] {
        let r = csp(current);
        let (name, policy) = &r.suggested[0];
        assert_eq!(name, "Content-Security-Policy-Report-Only");
        // With the placeholder filled in, as the server would.
        let filled = policy.replace(csp::NONCE_PLACEHOLDER, "bm9uY2Utd2l0aC0xMjgtYml0cw==");
        let again = csp(&filled);
        assert!(
            again
                .findings
                .iter()
                .filter(|f| [Area::Csp, Area::Framing].contains(&f.area))
                .all(|f| f.severity == Severity::Info),
            "{filled}: {:?}",
            ids(&again)
        );
        if current.contains("img-src") {
            assert!(filled.contains("img-src 'self' data:"), "{filled}");
            assert!(filled.contains("frame-ancestors 'none'"), "{filled}");
        }
    }
}

#[test]
fn http2_and_folded_heads_are_read() {
    let r = audit(&Input {
        url: URL,
        response_head: ":status: 200\r\ncontent-type: text/html\r\n\
            content-security-policy: script-src 'self'\r\n\r\n",
        ..Input::default()
    });
    assert_eq!(r.enforced.len(), 1);
    let r = page("Content-Security-Policy: default-src 'self';\r\n  script-src 'none'\r\n");
    assert_eq!(r.enforced[0].directives.len(), 2);
}

#[test]
fn pasted_text_is_audited() {
    assert!(audit_text("  ", "").is_err());
    assert!(audit_text("hello there", "").is_err());
    let policy = "default-src 'self';\n  script-src 'self' 'unsafe-inline'";
    let r = audit_text(policy, "").unwrap();
    assert!(has(&r, "unsafe-inline"));
    assert!(r.findings.iter().all(|f| f.area == Area::Csp));
    assert_eq!(r.suggested.len(), 1);
    let one = audit_text(&format!("Content-Security-Policy: {STRICT}"), "").unwrap();
    assert_eq!(one.grade(), "A+");
    let r = audit_text(&format!("Content-Security-Policy: {STRICT}\nServer: x"), "").unwrap();
    assert!(has(&r, "hsts-missing"));
}

#[test]
fn hostile_input_is_bounded() {
    let many = "a ".repeat(100_000) + &";b".repeat(100_000);
    let r = csp(&many);
    assert!(r.enforced[0].directives.len() <= 64);
    page_with("", &"<meta ".repeat(20_000));
    page_with("", &"<!--".repeat(20_000));
    csp("script-src é:// ''' 'nonce- 'nonce-é' :: https:// é");
    page("Set-Cookie: \r\nSet-Cookie: =;\r\n: x\r\né: é\r\n");
}
