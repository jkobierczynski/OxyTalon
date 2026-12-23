use super::*;
use std::cell::Cell;

const BROWSER: &str = "GET /account?id=7&utm_source=mail&utm_medium=x&lang=en HTTP/1.1\r\n\
Host: shop.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\nAccept-Language: en\r\n\
Accept-Encoding: gzip\r\nReferer: https://shop.test/\r\nCookie: theme=dark; sid=abc; _ga=1\r\n\
X-Api: 1\r\nSec-Fetch-Mode: navigate\r\nConnection: keep-alive\r\n\r\n";

fn ok(body: &str) -> Response {
    answer(200, body)
}

fn answer(status: u16, body: &str) -> Response {
    Response {
        status,
        head: format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n\r\n").into_bytes(),
        body: body.as_bytes().to_vec(),
    }
}

fn run_with(
    raw: &str,
    matching: Match,
    max_sends: u32,
    mut target: impl FnMut(&str) -> Result<Response, String>,
) -> Result<Outcome, String> {
    minimize(
        &Request::parse(raw)?,
        &Options {
            matching,
            max_sends,
        },
        &mut |r| target(core::str::from_utf8(r).unwrap()),
    )
}

fn run(raw: &str, mut target: impl FnMut(&str) -> Response) -> Outcome {
    run_with(raw, Match::Auto, 150, |r| Ok(target(r))).unwrap()
}

fn names(parts: &[Part]) -> Vec<&str> {
    parts.iter().map(|p| p.name.as_str()).collect()
}

/// Needs the session cookie, the id and one header.
fn shop(r: &str) -> Response {
    if !r.contains("sid=abc") {
        return answer(302, "");
    }
    if !r.contains("X-Api: 1") {
        return answer(400, "missing header");
    }
    if r.contains("id=7") {
        ok("<h1>Account 7</h1><p>Alice</p>")
    } else {
        ok("<h1>Account</h1><p>nobody</p>")
    }
}

#[test]
fn only_what_the_response_needs_is_left() {
    let out = run(BROWSER, shop);
    assert_eq!(
        out.request,
        "GET /account?id=7 HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=abc\r\nX-Api: 1\r\n\r\n"
    );
    assert_eq!(names(&out.kept), ["sid", "X-Api", "id"]);
    assert_eq!(out.removed.len(), 12);
    assert_eq!(out.kept[0].why, "status 200 became 302");
    assert!(out.kept[2].why.contains("response changed"), "{out:?}");
    assert!(out.confirmed && out.stopped.is_none(), "{out:?}");
    assert!(out.sends < 40, "{} sends", out.sends);
}

#[test]
fn a_request_nothing_depends_on_takes_four_sends() {
    let out = run(BROWSER, |_| ok("static"));
    assert_eq!(
        out.request,
        "GET /account HTTP/1.1\r\nHost: shop.test\r\n\r\n"
    );
    assert_eq!(out.sends, 4, "two baselines, one try, one check");
}

#[test]
fn values_that_change_by_themselves_are_not_a_difference() {
    let n = Cell::new(0u32);
    let out = run(BROWSER, |r| {
        n.set(n.get() + 1);
        let who = if r.contains("sid=abc") {
            "Alice"
        } else {
            "guest"
        };
        ok(&format!(
            "<p>Welcome {who}</p><input name=csrf value=\"t0k-{}+/=\"> served in 0.{}ms",
            n.get() * 7919,
            n.get()
        ))
    });
    // One changed word on a noisy page still counts.
    assert_eq!(names(&out.kept), ["sid"]);
    assert!(out.confirmed);
}

#[test]
fn a_clock_that_moves_on_is_checked_with_the_original() {
    let n = Cell::new(0u32);
    let out = run(BROWSER, |r| {
        n.set(n.get() + 1);
        // The minute changes after the baseline, and again later.
        let minute = n.get() / 6;
        if r.contains("sid=abc") {
            ok(&format!("hello Alice, it is 12:{minute}"))
        } else {
            answer(403, "no")
        }
    });
    assert_eq!(names(&out.kept), ["sid"]);
    assert!(out.confirmed, "{out:?}");
}

#[test]
fn an_ended_session_stops_the_run() {
    let n = Cell::new(0u32);
    let out = run(BROWSER, |r| {
        n.set(n.get() + 1);
        if n.get() > 8 {
            answer(302, "")
        } else {
            shop(r)
        }
    });
    assert!(!out.confirmed);
    assert!(out.notes.iter().any(|n| n.contains("session ended")));
}

#[test]
fn rate_limiting_and_silence_stop_with_what_was_tested() {
    let n = Cell::new(0u32);
    let out = run(BROWSER, |r| {
        n.set(n.get() + 1);
        if n.get() == 9 {
            answer(429, "slow down")
        } else {
            shop(r)
        }
    });
    assert!(out.stopped.as_deref().unwrap().contains("429"), "{out:?}");
    assert!(out.confirmed);
    assert!(out.kept.iter().any(|p| p.why == "not tried"));
    assert!(out.request.contains("sid=abc") && out.request.contains("X-Api: 1"));

    let n = Cell::new(0u32);
    let out = run_with(BROWSER, Match::Auto, 150, |r| {
        n.set(n.get() + 1);
        if n.get() > 6 {
            Err("reset".into())
        } else {
            Ok(shop(r))
        }
    })
    .unwrap();
    assert!(out.stopped.unwrap().contains("in a row failed"));
    assert!(n.get() < 12);
}

#[test]
fn the_send_limit_holds() {
    for max in MIN_SENDS..40 {
        let n = Cell::new(0u32);
        let out = run_with(BROWSER, Match::Auto, max, |r| {
            n.set(n.get() + 1);
            Ok(shop(r))
        })
        .unwrap();
        assert!(n.get() <= max && out.sends == n.get());
        // Cut short or not, the result still works.
        assert_eq!(shop(&out.request).body, shop(BROWSER).body);
    }
    assert!(run_with(BROWSER, Match::Auto, 4, |r| Ok(shop(r))).is_err());
}

#[test]
fn an_original_without_a_steady_answer_is_an_error() {
    let n = Cell::new(0u16);
    let e = run_with(BROWSER, Match::Auto, 150, |_| {
        n.set(n.get() + 1);
        Ok(answer(200 + n.get(), ""))
    })
    .unwrap_err();
    assert!(e.contains("nothing stable"), "{e}");
    let e = run_with(BROWSER, Match::Auto, 150, |_| Err("out of scope".into())).unwrap_err();
    assert!(e.contains("out of scope"), "{e}");
}

#[test]
fn status_and_text_matching() {
    let out = run_with(BROWSER, Match::Status, 150, |r| Ok(shop(r))).unwrap();
    assert_eq!(names(&out.kept), ["sid", "X-Api"]);
    let out = run_with(BROWSER, Match::Text("Alice".into()), 150, |r| Ok(shop(r))).unwrap();
    assert_eq!(names(&out.kept), ["sid", "X-Api", "id"]);
    let e = run_with(BROWSER, Match::Text("Bob".into()), 150, |r| Ok(shop(r))).unwrap_err();
    assert!(e.contains("Bob"), "{e}");
}

#[test]
fn redirects_are_told_apart_by_their_target() {
    let out = run(BROWSER, |r| Response {
        status: 302,
        head: format!(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\n\r\n",
            if r.contains("sid=abc") {
                "/home"
            } else {
                "/login"
            }
        )
        .into_bytes(),
        body: Vec::new(),
    });
    assert_eq!(names(&out.kept), ["sid"]);
}

#[test]
fn a_part_that_became_redundant_goes_too() {
    // Either header will do, but the second only without the first cookie.
    let raw = "GET / HTTP/1.1\r\nHost: h\r\nA: 1\r\nB: 1\r\nCookie: c=1\r\n\r\n";
    let out = run(raw, |r| {
        let good = if r.contains("c=1") {
            r.contains("A: 1")
        } else {
            r.contains("B: 1") || r.contains("A: 1")
        };
        if good { ok("yes") } else { answer(403, "no") }
    });
    assert_eq!(out.kept.len(), 1, "{out:?}");
}

#[test]
fn form_bodies_keep_their_length_right() {
    let raw = "POST /f HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\n\
Content-Length: 20\r\n\r\na=1&b=%20x&a=2&csrf=\r\n";
    let out = run(raw, |r| {
        let body = r.split("\r\n\r\n").nth(1).unwrap();
        assert!(r.contains(&format!("Content-Length: {}\r\n", body.len())));
        if body.contains("b=%20x") && r.contains("Content-Type") {
            ok("done")
        } else {
            answer(422, "b?")
        }
    });
    assert!(out.request.ends_with("Content-Length: 6\r\n\r\nb=%20x"));
    assert_eq!(names(&out.kept), ["Content-Type", "b"]);
}

#[test]
fn json_members_go_one_by_one_and_values_stay_as_written() {
    let raw = "POST /j HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n\
{ \"trace\": \"}\\\"\", \"user\": {\"id\": 12345678901234567890, \"nick\": [1, {\"a\": 2}], \"x\": {}}, \"n\": null }";
    let out = run(raw, |r| {
        if r.contains("12345678901234567890") && r.contains("\"user\"") {
            ok("found")
        } else {
            answer(400, "")
        }
    });
    assert!(
        out.request
            .ends_with("{\"user\":{\"id\":12345678901234567890}}"),
        "{}",
        out.request
    );
    assert_eq!(names(&out.kept), ["user", "user.id"]);
    assert_eq!(
        names(&out.removed),
        ["Content-Type", "trace", "user.nick", "user.x", "n"]
    );
    // Nothing removed: the body is sent as it came.
    let req = Request::parse(raw).unwrap();
    assert!(
        req.render(&vec![false; req.parts().len()])
            .ends_with("\"n\": null }")
    );
}

#[test]
fn bodies_that_do_not_parse_go_as_a_whole() {
    for body in [
        "{\"a\": 1",
        "{\"a\" 1}",
        "[1,2]",
        "{\"a\":\"\\",
        "{\"a\":1}}",
        "{,}",
    ] {
        let raw =
            format!("POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{body}");
        let req = Request::parse(&raw).unwrap();
        assert_eq!(req.parts().len(), 2, "{body}");
        assert!(req.render(&[false, false]).ends_with(body));
    }
}

#[test]
fn multipart_parts_go_one_by_one() {
    let raw = "POST /u HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=\"XX\"\r\n\r\n\
--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n\
--XX\r\nContent-Disposition: form-data; filename=\"f.txt\"; name=\"file\"\r\n\r\nx --XX y\r\n--XX--\r\n";
    let out = run(raw, |r| {
        if r.contains("f.txt") && r.contains("boundary") {
            ok("saved")
        } else {
            answer(400, "")
        }
    });
    assert!(out.request.ends_with(
        "\r\n\r\n--XX\r\nContent-Disposition: form-data; filename=\"f.txt\"; name=\"file\"\r\n\r\nx --XX y\r\n--XX--\r\n"
    ));
    assert_eq!(names(&out.removed), ["a"]);
}

#[test]
fn http2_heads_absolute_targets_chunks_and_folds() {
    let req = Request::parse(
        ":method: GET\r\n:scheme: https\r\n:authority: h.test\r\n:path: /a?b=1\r\nx-a: 1\r\n\r\n",
    )
    .unwrap();
    assert_eq!(
        req.render(&[false, false]),
        "GET /a?b=1 HTTP/1.1\r\nHost: h.test\r\nx-a: 1\r\n\r\n"
    );
    assert_eq!(req.url().unwrap(), "https://h.test/");

    let req =
        Request::parse("GET http://h.test:81/a?u=http://x/ HTTP/1.1\nHost: h.test:81\n\n").unwrap();
    assert_eq!(req.url().unwrap(), "http://h.test:81/");
    assert!(
        req.render(&[false])
            .starts_with("GET /a?u=http://x/ HTTP/1.1\r\n")
    );

    let req = Request::parse(
        "POST / HTTP/1.1\r\nHost: h\r\nX: 1\r\n  2\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    )
    .unwrap();
    assert_eq!(
        req.render(&[false, false]),
        "POST / HTTP/1.1\r\nHost: h\r\nX: 1\r\n  2\r\nContent-Length: 3\r\n\r\nabc"
    );
    assert_eq!(
        req.render(&[true, true]),
        "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n"
    );
    assert_eq!(
        from_capture(
            "PUT / HTTP/1.1\r\nHost: h\r\nContent-Encoding: gzip\r\n\r\n",
            "b"
        ),
        "PUT / HTTP/1.1\r\nHost: h\r\n\r\nb"
    );
}

#[test]
fn requests_that_cannot_be_minimized_are_refused() {
    for raw in [
        "",
        "\r\n",
        "CONNECT h:443 HTTP/1.1\r\n\r\n",
        "Host: h\r\n\r\n",
        "POST / HTTP/1.1\r\n\r\n\u{fffd}",
    ] {
        assert!(Request::parse(raw).is_err(), "{raw:?}");
    }
    let e = run_with(BROWSER, Match::Auto, 150, |_| Ok(answer(101, ""))).unwrap_err();
    assert!(e.contains("WebSocket"));
    let cached = BROWSER.replace("Referer: https://shop.test/", "If-None-Match: \"x\"");
    assert!(
        !run(&cached, |r| {
            assert!(!r.contains("If-None"));
            shop(r)
        })
        .notes
        .is_empty()
    );
}
