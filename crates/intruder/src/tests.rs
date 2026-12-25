//! Tests for the pure runtime. They drive it the way the engine will — a
//! `start` → `next` → `handle` loop — with fake responses, no I/O.

use super::*;

fn markers() -> Markers {
    Markers::default()
}

/// Start a runtime on `code` with the given base request and defaults.
fn start(code: &str, base: &[u8]) -> Runtime {
    Runtime::start(code, base, &markers(), Settings::default()).expect("start")
}

fn text(p: &Probe) -> String {
    String::from_utf8_lossy(&p.request).into_owned()
}

/// Drain every pending probe (no handler re-queues in these helpers).
fn drain(rt: &mut Runtime) -> Vec<Probe> {
    let mut out = Vec::new();
    while let Some(p) = rt.next() {
        out.push(p);
    }
    out
}

const BASE_ONE: &[u8] = b"GET /?q=\xc2\xa7FUZZ\xc2\xa7 HTTP/1.1\r\nHost: t\r\n\r\n";
const BASE_TWO: &[u8] =
    b"POST /\xc2\xa7A\xc2\xa7 HTTP/1.1\r\nHost: t\r\nX: \xc2\xa7B\xc2\xa7\r\n\r\n";

fn ok(status: u16, body: &'static str) -> Response<'static> {
    Response {
        status,
        headers: "HTTP/1.1 200 OK",
        body: body.as_bytes(),
        time_ms: 1,
        error: None,
    }
}

#[test]
fn check_accepts_valid_and_rejects_bad() {
    assert!(check("queue('a');").is_ok());
    assert!(check("").is_err());
    assert!(check("   \n  ").is_err());
    assert!(check("queue(").is_err());
    let big = "a".repeat(SCRIPT_MAX + 1);
    assert!(check(&big).is_err());
}

#[test]
fn top_level_queue_fills_the_point() {
    let mut rt = start("queue('x'); queue('y');", BASE_ONE);
    assert!(!rt.has_handler());
    assert_eq!(rt.queued_total(), 2);
    let probes = drain(&mut rt);
    assert_eq!(probes.len(), 2);
    assert_eq!(probes[0].index, 0);
    assert_eq!(probes[1].index, 1);
    assert!(text(&probes[0]).starts_with("GET /?q=x "));
    assert!(text(&probes[1]).starts_with("GET /?q=y "));
    assert_eq!(probes[0].payloads, vec!["x".to_string()]);
}

#[test]
fn one_payload_fills_every_point() {
    let mut rt = start("queue('Z');", BASE_TWO);
    let p = rt.next().expect("probe");
    let t = text(&p);
    assert!(t.starts_with("POST /Z "), "{t}");
    assert!(t.contains("X: Z\r\n"), "{t}");
}

#[test]
fn several_payloads_fill_points_in_order() {
    let mut rt = start("queue('one', 'two');", BASE_TWO);
    let p = rt.next().expect("probe");
    let t = text(&p);
    assert!(t.starts_with("POST /one "), "{t}");
    assert!(t.contains("X: two\r\n"), "{t}");
    assert_eq!(p.payloads, vec!["one".to_string(), "two".to_string()]);
}

#[test]
fn raw_request_is_sent_as_given() {
    let code = r#"queue({ raw: "GET /raw HTTP/1.1\r\nHost: t\r\n\r\n", label: "r" });"#;
    let mut rt = start(code, BASE_ONE);
    let p = rt.next().expect("probe");
    assert_eq!(text(&p), "GET /raw HTTP/1.1\r\nHost: t\r\n\r\n");
    assert!(p.payloads.is_empty());
    assert_eq!(p.label.as_deref(), Some("r"));
}

#[test]
fn engine_settings_are_read_and_clamped() {
    let code = r#"
        engine({
            concurrency: 1000,
            requestsPerConnection: 4,
            pool: " pool-a ",
            mode: "single-packet",
            rate: 2.5,
            fixContentLength: false,
            maxRequests: 7
        });
    "#;
    let rt = start(code, BASE_ONE);
    let s = rt.settings();
    assert_eq!(s.concurrency, MAX_CONCURRENCY); // clamped from 1000
    assert_eq!(s.requests_per_connection, 4);
    assert_eq!(s.pool.as_deref(), Some("pool-a")); // trimmed
    assert_eq!(s.mode, Mode::RaceSinglePacket);
    assert_eq!(s.rate, 2.5);
    assert!(!s.fix_content_length);
    assert_eq!(s.max_requests, 7);
}

#[test]
fn the_budget_caps_the_queue() {
    let code = r#"
        engine({ maxRequests: 3 });
        for (var i = 0; i < 100; i++) { queue("p" + i); }
    "#;
    let mut rt = start(code, BASE_ONE);
    assert!(rt.capped());
    assert_eq!(rt.queued_total(), 3);
    assert_eq!(drain(&mut rt).len(), 3);
}

#[test]
fn no_handler_keeps_every_response() {
    let mut rt = start("queue('a');", BASE_ONE);
    let p = rt.next().unwrap();
    let out = rt.handle(&p, &ok(200, "hi")).unwrap();
    assert!(out.interesting);
    assert!(out.mark.is_none());
}

#[test]
fn handler_bool_string_and_object() {
    let code = r#"
        function handleResponse(req, resp) {
            if (resp.status === 500) return false;
            if (resp.status === 301) return "redirect";
            return { interesting: resp.status === 200, mark: "s" + resp.status };
        }
        queue('a'); queue('b'); queue('c');
    "#;
    let mut rt = start(code, BASE_ONE);
    assert!(rt.has_handler());
    let probes = drain(&mut rt);

    let o500 = rt.handle(&probes[0], &ok(500, "x")).unwrap();
    assert!(!o500.interesting);

    let o301 = rt.handle(&probes[1], &ok(301, "x")).unwrap();
    assert!(o301.interesting);
    assert_eq!(o301.mark.as_deref(), Some("redirect"));

    let o200 = rt.handle(&probes[2], &ok(200, "x")).unwrap();
    assert!(o200.interesting);
    assert_eq!(o200.mark.as_deref(), Some("s200"));
}

#[test]
fn handler_can_queue_follow_ups() {
    let code = r#"
        function handleResponse(req, resp) {
            if (req.index === 0) { queue("second"); }
            return true;
        }
        queue("first");
    "#;
    let mut rt = start(code, BASE_ONE);
    let first = rt.next().unwrap();
    assert!(rt.next().is_none()); // nothing else yet
    rt.handle(&first, &ok(200, "x")).unwrap();
    let second = rt.next().expect("follow-up");
    assert!(text(&second).starts_with("GET /?q=second "));
    assert_eq!(rt.queued_total(), 2);
}

#[test]
fn script_keeps_state_across_handler_calls() {
    let code = r#"
        var seen = 0;
        function handleResponse(req, resp) {
            seen += 1;
            return { interesting: true, mark: "n" + seen };
        }
        queue('a'); queue('b');
    "#;
    let mut rt = start(code, BASE_ONE);
    let probes = drain(&mut rt);
    let a = rt.handle(&probes[0], &ok(200, "x")).unwrap();
    let b = rt.handle(&probes[1], &ok(200, "x")).unwrap();
    assert_eq!(a.mark.as_deref(), Some("n1"));
    assert_eq!(b.mark.as_deref(), Some("n2"));
}

#[test]
fn log_lines_are_collected() {
    let code = r#"
        log("starting");
        function handleResponse(req, resp) { log("got " + resp.status); return true; }
        queue('a');
    "#;
    let mut rt = start(code, BASE_ONE);
    let start_logs = rt.take_logs();
    assert_eq!(start_logs, vec!["starting".to_string()]);
    let p = rt.next().unwrap();
    rt.handle(&p, &ok(404, "x")).unwrap();
    assert_eq!(rt.take_logs(), vec!["got 404".to_string()]);
}

#[test]
fn response_fields_reach_the_script() {
    let code = r#"
        function handleResponse(req, resp) {
            return { interesting: true, mark: resp.words + "/" + resp.lines + "/" + resp.length };
        }
        queue('a');
    "#;
    let mut rt = start(code, BASE_ONE);
    let p = rt.next().unwrap();
    let out = rt.handle(&p, &ok(200, "one two\nthree")).unwrap();
    // "one two\nthree" = 3 words, 2 lines, 13 bytes.
    assert_eq!(out.mark.as_deref(), Some("3/2/13"));
}

#[test]
fn an_endless_loop_is_stopped() {
    // The loop-iteration limit stops it; start() returns an error, not a hang.
    let err = match Runtime::start("while (true) {}", BASE_ONE, &markers(), Settings::default()) {
        Ok(_) => panic!("should fail"),
        Err(e) => e,
    };
    assert!(!err.is_empty());
}

#[test]
fn a_bad_base_request_is_reported() {
    // An unterminated marker in the base.
    let bad = b"GET /?q=\xc2\xa7FUZZ HTTP/1.1\r\n\r\n";
    let err = match Runtime::start("queue('a');", bad, &markers(), Settings::default()) {
        Ok(_) => panic!("should fail"),
        Err(e) => e,
    };
    assert!(err.contains("base request"), "{err}");
}

#[test]
fn queue_object_without_payloads_sends_the_base() {
    let mut rt = start(r#"queue({ label: "bare" });"#, BASE_ONE);
    let p = rt.next().unwrap();
    assert!(text(&p).starts_with("GET /?q=FUZZ ")); // default, no payload
    assert_eq!(p.label.as_deref(), Some("bare"));
}
