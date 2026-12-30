//! Verifiers against fake servers: a vulnerable one, and the lookalikes that
//! fool scanners (escaped output, echoing pages, unstable pages, slow pages,
//! catch-alls).

use crate::*;

#[derive(Default)]
struct Resp {
    status: u16,
    body: String,
    ms: u64,
    timed_out: bool,
    error: Option<&'static str>,
    callback: Option<bool>,
}

fn ok(body: impl Into<String>) -> Resp {
    Resp {
        status: 200,
        body: body.into(),
        ms: 40,
        ..Resp::default()
    }
}

/// What a fake server sees: the value at the point (`Original` is "1",
/// `Resend` the proof's payload) or the sibling name.
#[derive(Debug, Clone, Copy)]
enum Got<'a> {
    Value(&'a str),
    Sibling(&'a str),
}

fn run(proof: &Proof, opts: &Options, mut server: impl FnMut(&Probe, Got<'_>) -> Resp) -> Outcome {
    let mut v = Verifier::new(proof, opts).unwrap();
    let mut n = 0;
    loop {
        match v.step() {
            Next::Send(p) => {
                n += 1;
                assert!(n <= MAX_REQUESTS, "runaway verifier");
                let got = match &p.send {
                    Send::Inject { value } => Got::Value(value),
                    Send::Original => Got::Value("1"),
                    Send::Resend => Got::Value(proof.payload.as_deref().unwrap_or("")),
                    Send::Sibling { name } => Got::Sibling(name),
                };
                let r = server(&p, got);
                let obs = Obs {
                    status: (r.error.is_none() && !r.timed_out).then_some(r.status),
                    head: b"HTTP/1.1 200 OK\r\n\r\n",
                    body: r.body.as_bytes(),
                    elapsed_ms: r.ms,
                    timed_out: r.timed_out,
                    error: r.error,
                    callback: r.callback,
                };
                v.record(p.id, &obs);
            }
            Next::Wait => panic!("recorded but still waiting"),
            Next::Done => break,
        }
    }
    let out = v.outcome().unwrap().clone();
    assert_eq!(out.requests, n);
    assert!(n <= Verifier::planned(proof, opts), "{n} > planned");
    out
}

fn value(g: Got<'_>) -> &str {
    match g {
        Got::Value(v) => v,
        Got::Sibling(s) => s,
    }
}

fn thorough() -> Options {
    Options {
        level: Level::Thorough,
        ..Options::default()
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ---- reflection

fn reflection() -> Proof {
    Proof {
        payload: Some("<oxyabc>".into()),
        point: Some("query:q".into()),
        ..Proof::new(ProofKind::Reflection {
            template: "\"><{canary}>".into(),
            marker: "<{canary}>".into(),
            stored: false,
        })
    }
}

#[test]
fn reflection_is_confirmed_on_raw_output() {
    for opts in [Options::default(), thorough()] {
        let out = run(&reflection(), &opts, |_, g| {
            ok(format!("<p>You searched {}</p>", value(g)))
        });
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
        assert_eq!(out.verifier, "reflection");
    }
}

#[test]
fn escaped_reflection_is_refuted() {
    let out = run(&reflection(), &Options::default(), |_, g| {
        ok(format!("<p>You searched {}</p>", escape(value(g))))
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
}

#[test]
fn a_failed_request_is_inconclusive_not_refuted() {
    let out = run(&reflection(), &Options::default(), |_, _| Resp {
        error: Some("connection reset [reset]"),
        ..Resp::default()
    });
    assert_eq!(out.verdict, Verdict::Inconclusive);
    assert!(out.note.contains("reset"), "{}", out.note);
}

fn stored() -> Proof {
    let mut p = reflection();
    p.kind = ProofKind::Reflection {
        template: "\"><{canary}>".into(),
        marker: "<{canary}>".into(),
        stored: true,
    };
    p
}

#[test]
fn a_stored_value_is_confirmed_from_the_page_asked_for_again() {
    for opts in [Options::default(), thorough()] {
        // A guestbook: every value is kept and the page lists them all,
        // unescaped. The original value stays listed too, which is what
        // made a generic proof refute stored XSS.
        let mut kept: Vec<String> = Vec::new();
        let out = run(&stored(), &opts, |_, g| {
            kept.push(value(g).to_string());
            ok(format!("<ul><li>{}</li></ul>", kept.join("</li><li>")))
        });
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
    }
}

#[test]
fn a_stored_proof_needs_the_value_on_the_page_asked_for_again() {
    // Reflected only: the injection's own answer shows it, the page asked
    // for again does not.
    let out = run(&stored(), &Options::default(), |_, g| {
        ok(format!("<p>Thanks for: {}</p>", value(g)))
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
    // Kept but escaped.
    let mut kept: Vec<String> = Vec::new();
    let out = run(&stored(), &Options::default(), |_, g| {
        kept.push(escape(value(g)));
        ok(kept.join("<br>"))
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
    assert!(stored().look_for().contains("request the page again"));
}

#[test]
fn canaries_are_fresh_every_round() {
    let mut seen = Vec::new();
    run(&reflection(), &thorough(), |_, g| {
        seen.push(value(g).to_string());
        ok("")
    });
    assert_eq!(seen.len(), 2);
    assert_ne!(seen[0], seen[1]);
    assert!(seen.iter().all(|s| s.starts_with("\"><oxv")));
}

// ---- error

const SQL_ERR: &str = "You have an error in your SQL syntax; check the manual";

fn error_proof() -> Proof {
    Proof {
        payload: Some("1'\"".into()),
        ..Proof::new(ProofKind::Error {
            signatures: vec!["error in your SQL syntax".into()],
        })
    }
}

#[test]
fn an_error_for_the_payload_only_is_confirmed() {
    for opts in [Options::default(), thorough()] {
        let out = run(&error_proof(), &opts, |_, g| {
            if value(g).contains('\'') {
                ok(SQL_ERR)
            } else {
                ok("<h1>Item 1</h1>")
            }
        });
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
    }
}

#[test]
fn a_page_that_always_says_sql_is_refuted() {
    let out = run(&error_proof(), &Options::default(), |_, _| {
        ok(format!("<footer>{SQL_ERR} (support page)</footer>"))
    });
    assert_eq!(out.verdict, Verdict::Refuted);
    assert!(out.note.contains("baseline"), "{}", out.note);
}

#[test]
fn an_error_for_any_new_value_is_refuted() {
    // Errors for anything but the original value: the payload is not why.
    let out = run(&error_proof(), &Options::default(), |_, g| {
        if value(g) == "1" {
            ok("item")
        } else {
            ok(SQL_ERR)
        }
    });
    assert_eq!(out.verdict, Verdict::Refuted);
    assert!(out.note.contains("benign"), "{}", out.note);
}

#[test]
fn a_blocked_payload_is_not_confirmed() {
    // A filter's 403 page that names the attack looks like the error.
    let out = run(&error_proof(), &Options::default(), |_, g| {
        if value(g).contains('\'') {
            Resp {
                status: 403,
                ..ok("Request blocked: error in your SQL syntax is not permitted")
            }
        } else {
            ok("<h1>Item 1</h1>")
        }
    });
    assert_eq!(out.verdict, Verdict::Inconclusive, "{}", out.note);
    assert!(out.note.contains("blocked"), "{}", out.note);
}

#[test]
fn an_error_that_does_not_come_back_is_refuted() {
    let out = run(&error_proof(), &Options::default(), |_, _| ok("item"));
    assert_eq!(out.verdict, Verdict::Refuted);
}

#[test]
fn benign_values_keep_the_payload_length() {
    let mut lens = Vec::new();
    run(&error_proof(), &Options::default(), |p, g| {
        if p.role == Role::Control {
            lens.push(value(g).chars().count());
        }
        ok("x")
    });
    assert_eq!(lens, vec![3]);
}

// ---- boolean

fn boolean() -> Proof {
    Proof::new(ProofKind::Boolean {
        true_template: "1 AND {a}={b}".into(),
        false_template: "1 AND {a}={b}".into(),
    })
}

const PAGE: &str = "<html><h1>Product 1</h1><p>A fine widget with many words describing \
it at length so the page has some body.</p><ul><li>red</li><li>blue</li></ul></html>";

/// `1 AND a=b` is evaluated like a vulnerable query would.
fn blind(v: &str) -> Resp {
    if v == "1" {
        return ok(PAGE);
    }
    let cond = v.trim_start_matches("1 AND ");
    match cond.split_once('=') {
        Some((a, b)) if a == b => ok(PAGE),
        Some(_) => ok("<html><p>No product found.</p></html>"),
        None => ok(PAGE),
    }
}

#[test]
fn a_blind_condition_is_confirmed() {
    for opts in [Options::default(), thorough()] {
        let out = run(&boolean(), &opts, |_, g| blind(value(g)));
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
    }
}

#[test]
fn true_and_false_numbers_are_fresh() {
    let mut vals = Vec::new();
    run(&boolean(), &Options::default(), |p, g| {
        if p.role == Role::Confirm {
            vals.push(value(g).to_string());
        }
        blind(value(g))
    });
    assert_eq!(vals.len(), 6);
    for pair in vals.chunks(2) {
        let (t, f) = (&pair[0], &pair[1]);
        let (ta, tb) = t.trim_start_matches("1 AND ").split_once('=').unwrap();
        let (fa, fb) = f.trim_start_matches("1 AND ").split_once('=').unwrap();
        assert_eq!(ta, tb);
        assert_eq!(ta, fa);
        assert_ne!(fa, fb);
    }
    assert_ne!(vals[0], vals[2]);
}

#[test]
fn a_page_that_ignores_the_condition_is_refuted() {
    let out = run(&boolean(), &Options::default(), |_, _| ok(PAGE));
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
}

#[test]
fn a_page_that_echoes_the_input_is_refuted() {
    let out = run(&boolean(), &Options::default(), |_, g| {
        ok(format!("{PAGE}<p>You asked for {}</p>", value(g)))
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
}

#[test]
fn an_unstable_page_is_never_judged() {
    let mut n = 0u32;
    let out = run(&boolean(), &Options::default(), |_, g| {
        n += 1;
        // A different article every time.
        let mut r = blind(value(g));
        r.body = format!(
            "<p>{}</p>{}",
            ["sun moon stars rain", "cats dogs fish birds trees"][n as usize % 2],
            r.body.len()
        );
        r
    });
    assert_eq!(out.verdict, Verdict::Inconclusive, "{}", out.note);
    assert_eq!(out.requests, 2, "only the baselines are sent");
}

// ---- timing

fn timing() -> Proof {
    Proof::new(ProofKind::Timing {
        template: "1; SELECT SLEEP({delay})".into(),
    })
}

fn sleeps(v: &str) -> Resp {
    let delay: u64 = v
        .rsplit_once("SLEEP(")
        .and_then(|(_, r)| r.trim_end_matches(')').parse().ok())
        .unwrap_or(0);
    Resp {
        ms: delay * 1000 + 60,
        ..ok("ok")
    }
}

#[test]
fn a_delay_that_scales_is_confirmed() {
    for opts in [Options::default(), thorough()] {
        let out = run(&timing(), &opts, |_, g| sleeps(value(g)));
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
    }
}

#[test]
fn timing_probes_wait_longer_than_their_delay() {
    run(&timing(), &Options::default(), |p, g| {
        if p.role == Role::Confirm {
            assert!(p.timeout_ms.unwrap() > 6_000 || value(g).contains("SLEEP(3)"));
            assert!(p.timeout_ms.unwrap() > 3_000);
        }
        sleeps(value(g))
    });
}

#[test]
fn a_read_timeout_counts_as_the_delay() {
    let out = run(&timing(), &Options::default(), |p, g| {
        if p.role == Role::Confirm {
            Resp {
                timed_out: true,
                ms: p.timeout_ms.unwrap(),
                ..Resp::default()
            }
        } else {
            sleeps(value(g))
        }
    });
    // Both delays time out at their own timeouts, which scale.
    assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
}

#[test]
fn an_always_slow_endpoint_is_refuted() {
    let out = run(&timing(), &Options::default(), |_, _| Resp {
        ms: 7000,
        ..ok("ok")
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
    assert_eq!(out.requests, 1, "the slow control stops it");
}

#[test]
fn a_blocked_delay_is_inconclusive() {
    let blocked = |p: &Probe| Resp {
        status: if p.role == Role::Confirm { 403 } else { 200 },
        ..ok("ok")
    };
    let out = run(&timing(), &Options::default(), |p, _| blocked(p));
    assert_eq!(out.verdict, Verdict::Inconclusive, "{}", out.note);
    // A page that answers 403 to everything still shows a delay.
    let out = run(&timing(), &Options::default(), |_, g| Resp {
        status: 403,
        ..sleeps(value(g))
    });
    assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
    let out = run(&timing(), &Options::default(), |_, _| Resp {
        status: 403,
        ..ok("ok")
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
}

#[test]
fn a_delay_is_written_as_the_target_reads_it() {
    let at = |t: &str| proof::delayed(t, 65);
    assert_eq!(at("sleep({delay}) {delay}"), "sleep(65) 65");
    assert_eq!(at("sleep({delay*1000})"), "sleep(65000)");
    assert_eq!(at("ping -n {delay+1} x"), "ping -n 66 x");
    assert_eq!(at("'{delay:hms}'"), "'0:1:5'");
    for same in [
        "{delay",
        "{delay/2}",
        "{delay*}",
        "{delay*x}",
        "{delays}",
        "{a} {é",
    ] {
        assert_eq!(at(same), same);
    }
    assert_eq!(at("{delay{delay}"), "{delay65");
    let p = Proof::new(ProofKind::Timing {
        template: "sleep({delay*1000})".into(),
    });
    assert!(p.check().is_ok());
    assert!(p.look_for().contains("sleep(3000)"), "{}", p.look_for());
}

#[test]
fn no_delay_is_refuted() {
    let out = run(&timing(), &Options::default(), |_, _| ok("ok"));
    assert_eq!(out.verdict, Verdict::Refuted);
}

#[test]
fn slow_on_odd_input_but_not_scaling_is_not_confirmed() {
    // Any odd input takes 6.5 s, whatever the delay asked.
    let out = run(&timing(), &Options::default(), |_, g| {
        if value(g) == "1" {
            ok("ok")
        } else {
            Resp {
                ms: 6500,
                ..ok("ok")
            }
        }
    });
    assert_eq!(out.verdict, Verdict::Inconclusive, "{}", out.note);
}

// ---- out of band

fn oob(seen: bool) -> Proof {
    Proof {
        oob_seen: seen,
        ..Proof::new(ProofKind::Oob {
            template: "${jndi:dns://{oob}/a}".into(),
        })
    }
}

#[test]
fn a_callback_is_proof() {
    let out = run(&oob(true), &Options::default(), |_, _| {
        panic!("nothing to send")
    });
    assert_eq!(out.verdict, Verdict::Confirmed);
    assert_eq!(out.requests, 0);
}

#[test]
fn thorough_asks_a_fresh_payload_to_call_back() {
    let out = run(&oob(true), &thorough(), |p, g| {
        assert!(p.oob);
        assert!(value(g).contains("{oob}"));
        Resp {
            callback: Some(true),
            ..ok("")
        }
    });
    assert_eq!(out.verdict, Verdict::Confirmed);
    let out = run(&oob(true), &thorough(), |_, _| Resp {
        callback: Some(false),
        ..ok("")
    });
    assert_eq!(out.verdict, Verdict::Reproduced);
    let out = run(&oob(false), &Options::default(), |_, _| Resp {
        callback: Some(false),
        ..ok("")
    });
    assert_eq!(out.verdict, Verdict::Inconclusive);
}

// ---- content

fn content(signature: &str) -> Proof {
    Proof {
        target: Some("/backup/site.zip".into()),
        ..Proof::new(ProofKind::Content {
            signature: signature.into(),
        })
    }
}

#[test]
fn a_real_file_is_confirmed() {
    for opts in [Options::default(), thorough()] {
        let out = run(&content(r"^PK\x03\x04"), &opts, |p, g| match (p.role, g) {
            (Role::Confirm, _) => ok("PK\u{3}\u{4}zipdata"),
            (_, Got::Sibling(name)) => {
                assert!(name.ends_with(".zip"), "{name}");
                Resp {
                    status: 404,
                    ..ok("<h1>Not Found</h1>")
                }
            }
            _ => unreachable!(),
        });
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
    }
}

#[test]
fn a_catch_all_is_refuted() {
    // The same page for any name, naming it.
    let page = |name: &str| {
        ok(format!(
            "<html><title>Shop</title><p>Sorry, we could not find {name}. \
             Browse our catalogue instead, with many fine products and offers.</p></html>"
        ))
    };
    let out = run(
        &content(r"could not find site\.zip"),
        &Options::default(),
        |p, g| match g {
            Got::Sibling(name) => page(name),
            _ if p.role == Role::Confirm => page("site.zip"),
            _ => unreachable!(),
        },
    );
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
    assert!(out.note.contains("catch-all"), "{}", out.note);
}

#[test]
fn a_signature_on_every_page_is_refuted() {
    let out = run(&content("<title>Index"), &Options::default(), |_, _| {
        ok("<title>Index of /</title>")
    });
    assert_eq!(out.verdict, Verdict::Refuted);
}

#[test]
fn content_that_is_gone_is_refuted() {
    let out = run(&content("PK"), &Options::default(), |_, _| Resp {
        status: 404,
        ..ok("gone")
    });
    assert_eq!(out.verdict, Verdict::Refuted);
}

// ---- disclosure

fn disclosure() -> Proof {
    Proof {
        target: Some("/app/page.php.bak".into()),
        ..Proof::new(ProofKind::Disclosure)
    }
}

#[test]
fn a_served_file_with_quiet_siblings_is_confirmed() {
    for opts in [Options::default(), thorough()] {
        let out = run(&disclosure(), &opts, |p, g| match (p.role, g) {
            (Role::Confirm, _) => ok("<?php $password = 'hunter2'; ?>"),
            (_, Got::Sibling(name)) => {
                assert!(name.ends_with(".bak"), "{name}");
                Resp {
                    status: 404,
                    ..ok("<h1>Not Found</h1>")
                }
            }
            _ => unreachable!(),
        });
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
        assert_eq!(out.verifier, "disclosure");
    }
}

#[test]
fn a_catch_all_disclosure_is_refuted() {
    // The same page for any name, naming it: masking must see through it.
    let page = |name: &str| {
        ok(format!(
            "<html><title>Shop</title><p>Sorry, we could not find {name}. \
             Browse our catalogue instead, with many fine products and offers.</p></html>"
        ))
    };
    let out = run(&disclosure(), &Options::default(), |p, g| match g {
        Got::Sibling(name) => page(name),
        _ if p.role == Role::Confirm => page("page.php.bak"),
        _ => unreachable!(),
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
    assert!(out.note.contains("catch-all"), "{}", out.note);
}

#[test]
fn a_disclosure_that_is_gone_is_refuted() {
    let out = run(&disclosure(), &Options::default(), |_, _| Resp {
        status: 404,
        ..ok("gone")
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
}

// ---- generic

#[test]
fn generic_evidence_is_at_best_reproduced() {
    let proof = Proof::generic(Some("query:x"), Some("attack"), "leaked-token");
    let out = run(&proof, &Options::default(), |_, g| {
        if value(g) == "attack" {
            ok("<p>leaked-token</p>")
        } else {
            ok("<p>fine</p>")
        }
    });
    assert_eq!(out.verdict, Verdict::Reproduced, "{}", out.note);

    let out = run(&proof, &Options::default(), |_, _| {
        ok("<p>leaked-token</p>")
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);

    let out = run(&proof, &Options::default(), |_, _| ok("fine"));
    assert_eq!(out.verdict, Verdict::Refuted);
}

#[test]
fn generic_without_evidence_sends_nothing() {
    let proof = Proof::new(ProofKind::Generic);
    let out = run(&proof, &Options::default(), |_, _| {
        panic!("nothing to send")
    });
    assert_eq!(out.verdict, Verdict::Inconclusive);
    assert_eq!(out.requests, 0);
}

#[test]
fn generic_evidence_can_be_a_pattern() {
    let mut proof = Proof::generic(None, Some("attack"), r"token=[a-f0-9]{8}");
    proof.evidence_regex = true;
    let out = run(&proof, &Options::default(), |_, g| {
        if value(g) == "attack" {
            ok("token=deadbeef")
        } else {
            ok("token=none")
        }
    });
    assert_eq!(out.verdict, Verdict::Reproduced);
}

// ---- the stepper

#[test]
fn the_budget_runs_out_inconclusive() {
    let opts = Options {
        max_requests: 3,
        ..Options::default()
    };
    let out = run(&boolean(), &opts, |_, g| blind(value(g)));
    assert_eq!(out.verdict, Verdict::Inconclusive);
    assert!(out.note.contains("budget"), "{}", out.note);
    assert_eq!(out.requests, 3);
    assert_eq!(Verifier::planned(&boolean(), &opts), 3);
}

#[test]
fn off_sends_nothing() {
    let opts = Options {
        level: Level::Off,
        ..Options::default()
    };
    let out = run(&boolean(), &opts, |_, _| panic!("nothing to send"));
    assert_eq!(out.verdict, Verdict::Inconclusive);
    assert_eq!(Verifier::planned(&boolean(), &opts), 0);
}

#[test]
fn one_probe_at_a_time_and_abort() {
    let mut v = Verifier::new(&boolean(), &Options::default()).unwrap();
    let Next::Send(p) = v.step() else { panic!() };
    assert_eq!(v.step(), Next::Wait);
    v.record(p.id + 100, &Obs::default());
    assert_eq!(v.step(), Next::Wait, "another id is ignored");
    v.abort("out of scope");
    assert_eq!(v.step(), Next::Done);
    let out = v.outcome().unwrap();
    assert_eq!(out.verdict, Verdict::Inconclusive);
    assert_eq!(out.note, "out of scope");
}

#[test]
fn the_same_seed_gives_the_same_probes() {
    let probes = || {
        let mut v = Verifier::new(&reflection(), &thorough()).unwrap();
        let mut out = Vec::new();
        while let Next::Send(p) = v.step() {
            out.push(p.clone());
            v.record(p.id, &Obs::default());
        }
        out
    };
    assert_eq!(probes(), probes());
}

#[test]
fn proofs_are_checked() {
    let bad = [
        Proof::new(ProofKind::Reflection {
            template: "<x>".into(),
            marker: "<{canary}>".into(),
            stored: false,
        }),
        Proof::new(ProofKind::Error {
            signatures: vec!["sql".into()],
        }),
        Proof {
            payload: Some("'".into()),
            ..Proof::new(ProofKind::Error {
                signatures: vec!["(unclosed".into()],
            })
        },
        Proof::new(ProofKind::Boolean {
            true_template: "{a}={a}".into(),
            false_template: "{a}=0".into(),
        }),
        Proof::new(ProofKind::Timing {
            template: "sleep(5)".into(),
        }),
        Proof::new(ProofKind::Timing {
            template: "sleep({delay/2})".into(),
        }),
        Proof::new(ProofKind::Oob {
            template: "x".into(),
        }),
        Proof::new(ProofKind::Content {
            signature: "x".repeat(proof::MAX_TEMPLATE + 1),
        }),
    ];
    for p in bad {
        assert!(Verifier::new(&p, &Options::default()).is_err(), "{p:?}");
    }
    let opts = Options {
        delays: vec![],
        ..Options::default()
    };
    assert!(Verifier::new(&timing(), &opts).is_err());
    assert!(Level::parse("thorough").is_ok());
    assert!(Level::parse("max").is_err());
}

#[test]
fn proofs_round_trip_as_json() {
    let mut p = reflection();
    p.steps = vec![
        ProofStep {
            role: Role::Baseline,
            flow_id: Some(4),
            oracle: Some(Oracle::StatusIn {
                statuses: vec![200],
            }),
            note: String::new(),
        },
        ProofStep {
            role: Role::Attack,
            flow_id: Some(5),
            oracle: Some(Oracle::Contains {
                marker: "<oxyabc>".into(),
            }),
            note: "attack".into(),
        },
    ];
    let json = serde_json::to_string(&p).unwrap();
    assert!(json.contains(r#""kind":"reflection""#), "{json}");
    assert!(json.contains(r#""type":"contains""#), "{json}");
    let back: Proof = serde_json::from_str(&json).unwrap();
    assert_eq!(back, p);
    assert_eq!(
        p.steps[1].oracle.as_ref().unwrap().describe(),
        "the body contains \"<oxyabc>\" unescaped"
    );
    let g: Proof = serde_json::from_str(r#"{"kind":{"kind":"generic"},"evidence":"x"}"#).unwrap();
    assert_eq!(g.kind, ProofKind::Generic);
}

#[test]
fn the_differential_masks_injected_values() {
    let d = Differential::new();
    let a = Seen {
        status: Some(200),
        body: format!("{PAGE} you searched 1 AND 1234=1234"),
        ..Seen::default()
    };
    let b = Seen {
        status: Some(200),
        body: format!("{PAGE} you searched 1 AND 5678=5679"),
        ..Seen::default()
    };
    assert!(d.same(&a, &b, &["1 AND 1234=1234", "1 AND 5678=5679"]));
    let c = Seen {
        status: Some(500),
        ..a.clone()
    };
    assert!(d.differs(&a, &c, &[] as &[&str]));
    assert!(d.stable(&[&a, &a], &[] as &[&str]));
    assert!(!d.stable(&[], &[] as &[&str]));
}

#[test]
fn proofs_say_what_to_look_for_and_the_control() {
    let mut p = Proof::new(ProofKind::Error {
        signatures: vec!["SQL syntax".into()],
    });
    p.point = Some("query:id".into());
    p.payload = Some("1'".into());
    p.original = Some("7".into());
    assert_eq!(
        p.look_for(),
        "Send the payload `1'` at `query:id`: the response shows an error matching /SQL syntax/."
    );
    assert_eq!(
        p.control().unwrap(),
        "With the original value `7`, or a harmless value of the same length, no such error appears."
    );
    let r = Proof::new(ProofKind::Reflection {
        template: "<b>{canary}</b>".into(),
        marker: "<b>{canary}</b>".into(),
        stored: false,
    });
    assert!(
        r.look_for().contains("`<b>{canary}</b>`"),
        "{}",
        r.look_for()
    );
    let o = Proof::new(ProofKind::Oob {
        template: "${jndi:ldap://{oob}/a}".into(),
    });
    assert!(o.control().is_none());
    let g = Proof::generic(None, None, "root:x:0:0");
    assert_eq!(
        g.look_for(),
        "Send the request: the response shows `root:x:0:0`."
    );
    assert_eq!(g.control().unwrap(), "With the original value it does not.");
}

// ---- computed (fresh arithmetic the detector never sent)

/// Evaluate the first `a op b` the injected value carries, as a vulnerable
/// template/EL/ASP engine would: pull the first two digit runs and the operator.
fn evaluate(value: &str, op: char) -> Option<u64> {
    let mut nums = Vec::new();
    let mut cur = String::new();
    for c in value.chars() {
        if c.is_ascii_digit() {
            cur.push(c);
        } else if !cur.is_empty() {
            nums.push(cur.parse::<u64>().ok()?);
            cur.clear();
        }
    }
    if !cur.is_empty() {
        nums.push(cur.parse().ok()?);
    }
    let (a, b) = (*nums.first()?, *nums.get(1)?);
    Some(if op == '*' { a * b } else { a + b })
}

fn computed_multiply() -> Proof {
    Proof {
        point: Some("query:q".into()),
        ..Proof::new(ProofKind::Computed {
            template: "zj{{{a}*{b}}}zj".into(),
            op: ComputeOp::Multiply,
            delimiter: "zj".into(),
        })
    }
}

fn computed_add() -> Proof {
    Proof {
        point: Some("query:q".into()),
        ..Proof::new(ProofKind::Computed {
            template: "${{a}+{b}}".into(),
            op: ComputeOp::Add,
            delimiter: String::new(),
        })
    }
}

#[test]
fn a_fresh_product_between_delimiters_is_confirmed() {
    for opts in [Options::default(), thorough()] {
        let out = run(&computed_multiply(), &opts, |_, g| {
            let r = evaluate(value(g), '*').unwrap();
            ok(format!("<p>zj{r}zj</p>"))
        });
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
    }
}

#[test]
fn an_engine_that_groups_thousands_still_confirms() {
    // 1234 * 5678 style products are seven digits; a locale that prints them
    // as `1.234.567` must still confirm.
    let out = run(&computed_multiply(), &Options::default(), |_, g| {
        let r = evaluate(value(g), '*').unwrap();
        let mut grouped = String::new();
        let digits = r.to_string();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                grouped.push('.');
            }
            grouped.push(c);
        }
        ok(format!("<p>zj{grouped}zj</p>"))
    });
    assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
}

#[test]
fn a_page_that_only_reflects_the_expression_is_refuted() {
    // The payload comes back verbatim (operands shown, never their product).
    let out = run(&computed_multiply(), &Options::default(), |_, g| {
        ok(format!("<p>{}</p>", value(g)))
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
}

#[test]
fn a_fresh_sum_is_confirmed_without_a_delimiter() {
    for opts in [Options::default(), thorough()] {
        let out = run(&computed_add(), &opts, |_, g| {
            let r = evaluate(value(g), '+').unwrap();
            ok(format!("<p>total {r}</p>"))
        });
        assert_eq!(out.verdict, Verdict::Confirmed, "{}", out.note);
    }
}

#[test]
fn a_page_that_never_evaluates_the_sum_is_refuted() {
    let out = run(&computed_add(), &Options::default(), |_, _| {
        ok("<p>no maths here</p>")
    });
    assert_eq!(out.verdict, Verdict::Refuted, "{}", out.note);
}

#[test]
fn a_computed_check_that_fails_is_inconclusive() {
    let out = run(&computed_multiply(), &Options::default(), |_, _| Resp {
        error: Some("reset"),
        ..Resp::default()
    });
    assert_eq!(out.verdict, Verdict::Inconclusive, "{}", out.note);
}

#[test]
fn the_computed_result_must_match_every_round() {
    // The engine evaluates only the first round; later fresh numbers do not
    // come back, so the finding is not confirmed.
    let mut seen = false;
    let out = run(&computed_multiply(), &Options::default(), |_, g| {
        if seen {
            return ok("<p>zj0zj</p>");
        }
        seen = true;
        let r = evaluate(value(g), '*').unwrap();
        ok(format!("<p>zj{r}zj</p>"))
    });
    assert_ne!(out.verdict, Verdict::Confirmed, "{}", out.note);
}
