use super::*;
use alloc::string::ToString;

/// A tiny fake target: `decide` maps a sent request (as text) to a status
/// and a body length. Counts sends and hands out flow ids.
struct Lab<F> {
    decide: F,
    sends: u32,
}

impl<F: FnMut(&str) -> (u16, usize)> Lab<F> {
    fn new(decide: F) -> Self {
        Lab { decide, sends: 0 }
    }
    fn send(&mut self) -> impl FnMut(&[u8]) -> Result<Response, String> + '_ {
        move |raw: &[u8]| {
            self.sends += 1;
            let text = core::str::from_utf8(raw).unwrap();
            let (status, body_len) = (self.decide)(text);
            Ok(Response {
                status,
                body_len,
                flow_id: i64::from(self.sends),
            })
        }
    }
}

fn opts() -> Options {
    Options {
        include_unsafe: false,
        ip: "127.0.0.1".to_string(),
        max_requests: 200,
    }
}

const FORBIDDEN: &str = "GET /admin HTTP/1.1\r\nHost: shop.test\r\nAccept: */*\r\n\r\n";

#[test]
fn parses_the_pieces_of_a_request() {
    let req =
        Request::parse("GET /admin/users?x=1 HTTP/1.1\r\nHost: shop.test:8443\r\n\r\n").unwrap();
    assert_eq!(req.method(), "GET");
    assert_eq!(req.target(), "/admin/users?x=1");
    assert_eq!(req.path(), "/admin/users");
    assert_eq!(req.query(), "?x=1");
    assert_eq!(req.host(), "shop.test:8443");
    assert_eq!(
        req.base_url().as_deref(),
        Some("https://shop.test:8443/admin/users")
    );
    assert!(req.is_safe());
}

#[test]
fn an_http2_capture_becomes_http1() {
    let raw = ":method: GET\r\n:path: /admin\r\n:authority: shop.test\r\naccept: */*\r\n\r\n";
    let req = Request::parse(raw).unwrap();
    assert_eq!(req.method(), "GET");
    assert_eq!(req.path(), "/admin");
    assert_eq!(req.host(), "shop.test");
    let raw = req.render("GET", "/admin", &[]);
    let text = core::str::from_utf8(&raw).unwrap();
    assert!(text.starts_with("GET /admin HTTP/1.1\r\n"));
    assert!(text.contains("Host: shop.test\r\n"));
    // The HTTP/2 pseudo-header lines are gone.
    assert!(!text.contains(":method:") && !text.contains(":authority:"));
}

#[test]
fn render_changes_the_line_and_replaces_same_name_headers() {
    let req =
        Request::parse("GET /a HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 10.0.0.9\r\n\r\n")
            .unwrap();
    let raw = req.render(
        "HEAD",
        "/a/",
        &[("X-Forwarded-For".to_string(), "127.0.0.1".to_string())],
    );
    let text = core::str::from_utf8(&raw).unwrap();
    assert!(text.starts_with("HEAD /a/ HTTP/1.1\r\n"));
    assert!(text.contains("Host: shop.test\r\n"));
    // The original X-Forwarded-For is replaced, not duplicated.
    assert_eq!(text.matches("X-Forwarded-For:").count(), 1);
    assert!(text.contains("X-Forwarded-For: 127.0.0.1\r\n"));
}

#[test]
fn the_catalogue_has_the_expected_variations() {
    let req = Request::parse(FORBIDDEN).unwrap();
    let vs = variations(&req, &opts());
    let has = |id: &str| vs.iter().find(|v| v.id == id);

    // A path spelling: the trailing slash, keeping the method.
    let slash = has("slash-suffix").unwrap();
    assert_eq!(slash.category, Category::Path);
    assert_eq!(slash.target, "/admin/");
    assert_eq!(slash.method, "GET");
    assert!(slash.headers.is_empty());

    // A rewrite header: request / and name the path in the header.
    let orig = has("x-original-url").unwrap();
    assert_eq!(orig.category, Category::Header);
    assert_eq!(orig.target, "/");
    assert_eq!(
        orig.headers,
        [("X-Original-URL".to_string(), "/admin".to_string())]
    );

    // A forwarding header keeps the target.
    let xff = has("x-forwarded-for").unwrap();
    assert_eq!(xff.target, "/admin");
    assert_eq!(
        xff.headers,
        [("X-Forwarded-For".to_string(), "127.0.0.1".to_string())]
    );

    // Read-only method swaps are present; data-changing ones are not.
    assert!(has("method-head").is_some());
    assert!(has("method-options").is_some());
    assert!(has("method-post").is_none());
    assert!(
        has("method-get").is_none(),
        "no swap to the method it already is"
    );
}

#[test]
fn data_changing_methods_need_the_opt_in() {
    let req = Request::parse(FORBIDDEN).unwrap();
    let mut o = opts();
    o.include_unsafe = true;
    let vs = variations(&req, &o);
    assert!(
        vs.iter()
            .any(|v| v.id == "method-post" && v.method == "POST")
    );
    assert!(vs.iter().any(|v| v.id == "method-delete"));
}

#[test]
fn judge_reads_the_status_against_the_baseline() {
    assert_eq!(judge(403, 200), Verdict::Opened);
    assert_eq!(judge(401, 204), Verdict::Opened);
    assert_eq!(judge(403, 302), Verdict::Redirect);
    assert_eq!(judge(403, 403), Verdict::Same);
    assert_eq!(judge(403, 500), Verdict::StatusChanged);
    // A 2xx is only "opened" when the original was a 4xx.
    assert_eq!(judge(200, 200), Verdict::Same);
    assert_eq!(judge(200, 201), Verdict::StatusChanged);
}

#[test]
fn a_trailing_slash_that_opens_the_path_is_reported() {
    let req = Request::parse(FORBIDDEN).unwrap();
    // The front-end forbids exactly /admin; /admin/ slips past it.
    let mut lab = Lab::new(|r: &str| {
        let line = r.lines().next().unwrap_or("");
        if line.starts_with("GET /admin/ ") {
            (200, 1280)
        } else {
            (403, 20)
        }
    });
    let report = run(&req, &opts(), &mut lab.send()).unwrap();
    assert_eq!(report.baseline_status, 403);
    assert_eq!(report.opened, 1);
    let opened: Vec<&str> = report
        .trials
        .iter()
        .filter(|t| t.verdict == Verdict::Opened)
        .map(|t| t.id.as_str())
        .collect();
    assert_eq!(opened, ["slash-suffix"]);
    // Every trial's flow id is recorded so the result can link to History.
    assert!(
        report
            .trials
            .iter()
            .all(|t| t.flow_id > 0 || !t.error.is_empty())
    );
    assert_eq!(report.requests_sent, lab.sends);
}

#[test]
fn a_trusted_forwarding_header_that_opens_the_path_is_reported() {
    let req = Request::parse(FORBIDDEN).unwrap();
    let mut lab = Lab::new(|r: &str| {
        if r.contains("X-Forwarded-For: 127.0.0.1\r\n") {
            (200, 900)
        } else {
            (403, 20)
        }
    });
    let report = run(&req, &opts(), &mut lab.send()).unwrap();
    assert!(
        report
            .trials
            .iter()
            .any(|t| t.id == "x-forwarded-for" && t.verdict == Verdict::Opened),
        "the X-Forwarded-For trial should be flagged as opened"
    );
    assert!(report.opened >= 1 && report.interesting >= 1);
}

#[test]
fn a_well_protected_path_reports_nothing_opened() {
    let req = Request::parse(FORBIDDEN).unwrap();
    // Forbidden no matter how the request is spelled.
    let mut lab = Lab::new(|_r: &str| (403, 20));
    let report = run(&req, &opts(), &mut lab.send()).unwrap();
    assert_eq!(report.opened, 0);
    assert_eq!(report.interesting, 0);
    assert!(report.trials.iter().all(|t| t.verdict == Verdict::Same));
}

#[test]
fn an_unsafe_base_request_is_refused_without_the_opt_in() {
    let req = Request::parse("POST /admin HTTP/1.1\r\nHost: shop.test\r\n\r\nx=1").unwrap();
    let mut lab = Lab::new(|_r: &str| (403, 20));
    let err = run(&req, &opts(), &mut lab.send()).unwrap_err();
    assert!(err.contains("allow_unsafe"), "{err}");
    assert_eq!(lab.sends, 0, "nothing is sent when it is refused");

    let mut o = opts();
    o.include_unsafe = true;
    let mut lab = Lab::new(|_r: &str| (403, 20));
    assert!(run(&req, &o, &mut lab.send()).is_ok());
    assert!(lab.sends > 0);
}

#[test]
fn the_request_limit_stops_the_run() {
    let req = Request::parse(FORBIDDEN).unwrap();
    let mut o = opts();
    o.max_requests = 4; // baseline plus three trials
    let mut lab = Lab::new(|_r: &str| (403, 20));
    let report = run(&req, &o, &mut lab.send()).unwrap();
    assert_eq!(lab.sends, 4);
    assert_eq!(report.trials.len(), 3);
    assert!(
        report
            .stopped
            .as_deref()
            .unwrap_or("")
            .contains("request limit")
    );
}

#[test]
fn no_baseline_is_an_error() {
    let req = Request::parse(FORBIDDEN).unwrap();
    let mut sent = 0u32;
    let err = run(&req, &opts(), &mut |_raw| {
        sent += 1;
        Err("connection refused".to_string())
    })
    .unwrap_err();
    assert!(err.contains("the original request got no answer"), "{err}");
    assert_eq!(sent, 1);
}

#[test]
fn rate_limiting_stops_the_run() {
    let req = Request::parse(FORBIDDEN).unwrap();
    let mut first = true;
    let report = run(&req, &opts(), &mut |_raw| {
        let status = if core::mem::replace(&mut first, false) {
            403
        } else {
            429
        };
        Ok(Response {
            status,
            body_len: 10,
            flow_id: 1,
        })
    })
    .unwrap();
    assert!(report.stopped.as_deref().unwrap_or("").contains("429"));
}
