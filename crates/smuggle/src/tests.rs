//! Tests drive the stepper against a fake lab that simulates a vulnerable
//! front-end/back-end pair, so no sockets are needed.

use crate::detect::{Limits, Smuggle, SmuggleObs, SmuggleProbe, SmuggleStep, StepObs};
use crate::request::BaseRequest;
use crate::technique::{Technique, catalogue};
use oxytalon_model::{Confidence, Severity};

const HOST: &str = "lab.example";
const TARGET: &str = "/";

fn ok(status: u16, body: &[u8], ms: u64) -> StepObs {
    StepObs {
        status: Some(status),
        head: format!("HTTP/1.1 {status} OK\r\nContent-Type: text/html\r\n").into_bytes(),
        body: body.to_vec(),
        elapsed_ms: ms,
        timed_out: false,
    }
}

fn hang(ms: u64) -> StepObs {
    StepObs {
        timed_out: true,
        elapsed_ms: ms,
        ..Default::default()
    }
}

/// How the fake lab answers the differential victim for a vulnerable
/// technique, per round.
#[derive(Clone, Copy)]
enum DiffBehaviour {
    /// Victim always corrupted (confirmed).
    AlwaysDiffer,
    /// Victim corrupted only on the first round (flaky → possible).
    OnlyFirst,
    /// Victim never corrupted, only timing delayed (timing-only).
    Never,
}

struct Lab {
    /// The technique id that is "vulnerable", if any.
    vuln: Option<String>,
    behaviour: DiffBehaviour,
    /// A technique whose timing is delayed by elapsed time, not a hang.
    slow_not_hang: bool,
}

impl Lab {
    fn handle(&self, probe: &SmuggleProbe) -> SmuggleObs {
        let note = &probe.note;
        if note == "baseline" || note == "control" {
            return SmuggleObs {
                steps: vec![ok(200, b"<html>home</html>", 10)],
                ..Default::default()
            };
        }
        // note = "<id> timing" or "<id> differential round N"
        let id = note.split(' ').next().unwrap_or("");
        let vuln = self.vuln.as_deref() == Some(id);
        if note.ends_with("timing") {
            let step = if vuln {
                if self.slow_not_hang {
                    ok(200, b"<html>home</html>", 4_100)
                } else {
                    hang(5_000)
                }
            } else {
                ok(200, b"<html>home</html>", 12)
            };
            return SmuggleObs {
                steps: vec![step],
                ..Default::default()
            };
        }
        // differential: step 0 = attack response, step 1 = victim response.
        let round: usize = note
            .rsplit(' ')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let attack = ok(200, b"<html>home</html>", 11);
        let victim = if vuln
            && match self.behaviour {
                DiffBehaviour::AlwaysDiffer => true,
                DiffBehaviour::OnlyFirst => round == 0,
                DiffBehaviour::Never => false,
            } {
            ok(403, b"<html>forbidden</html>", 11)
        } else {
            ok(200, b"<html>home</html>", 11)
        };
        SmuggleObs {
            steps: vec![attack, victim],
            ..Default::default()
        }
    }
}

/// Run a scan to completion against the lab and return the report.
fn run(lab: &Lab, techniques: Vec<Technique>, limits: Limits) -> crate::SmuggleReport {
    let mut s = Smuggle::new(HOST, TARGET, "http", techniques, limits, 42);
    let mut guard = 0;
    loop {
        guard += 1;
        assert!(guard < 10_000, "stepper did not terminate");
        match s.step() {
            SmuggleStep::Send(probe) => {
                let obs = lab.handle(&probe);
                s.record(probe.id, &obs);
            }
            SmuggleStep::Wait => panic!("Wait with no outstanding probe"),
            SmuggleStep::Done => break,
        }
    }
    s.report()
}

#[test]
fn cl_te_confirmed() {
    let lab = Lab {
        vuln: Some("cl.te".into()),
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let report = run(
        &lab,
        vec![Technique::ClTe, Technique::TeCl],
        Limits::default(),
    );
    assert_eq!(report.findings.len(), 1, "only CL.TE should fire");
    let f = &report.findings[0];
    assert_eq!(f.technique, "cl.te");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::High);
    assert_eq!(f.signal, "timing+differential");
    assert_eq!(f.verified_rounds, 3); // first + 2 verify rounds
    assert!(!f.proof_request.is_empty());
    assert!(report.baseline_ms.is_some());
}

#[test]
fn te_cl_confirmed() {
    let lab = Lab {
        vuln: Some("te.cl".into()),
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let report = run(
        &lab,
        vec![Technique::ClTe, Technique::TeCl],
        Limits::default(),
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].technique, "te.cl");
    assert_eq!(report.findings[0].confidence, Confidence::High);
}

#[test]
fn clean_server_raises_nothing() {
    let lab = Lab {
        vuln: None,
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let report = run(&lab, catalogue(), Limits::default());
    assert!(report.findings.is_empty(), "no desync on a clean server");
    assert_eq!(report.tested, catalogue().len());
}

/// A page that echoes a per-request value (a source port, a timestamp, a
/// nonce) answers every clean request with a different body but the same
/// `200` status. Each probe runs on a fresh connection, so the follow-up's
/// body always differs from the baseline's. This used to be read as a
/// reproduced desync and raise confirmed-High findings on an ordinary,
/// non-vulnerable page. The control request now exposes the variation, so a
/// same-status body difference no longer counts.
///
/// `flip_status`: when `Some(code)`, the differential follow-up also changes
/// status (a genuine desync) — that must still be caught even on a dynamic
/// page.
fn run_dynamic_echo(flip_status: Option<u16>) -> crate::SmuggleReport {
    use std::cell::Cell;
    let counter = Cell::new(0u32);
    // Each clean response body carries a fresh "port", so no two are equal.
    let dynamic = |status: u16| -> StepObs {
        let n = counter.get();
        counter.set(n + 1);
        ok(
            status,
            format!("<html>REMOTE_PORT={}</html>", 40000 + n).as_bytes(),
            11,
        )
    };

    let mut s = Smuggle::new(
        HOST,
        TARGET,
        "http",
        vec![Technique::ClTe],
        Limits::default(),
        42,
    );
    let mut guard = 0;
    loop {
        guard += 1;
        assert!(guard < 10_000, "stepper did not terminate");
        match s.step() {
            SmuggleStep::Send(probe) => {
                let note = &probe.note;
                let obs = if note == "baseline" || note == "control" {
                    SmuggleObs {
                        steps: vec![dynamic(200)],
                        ..Default::default()
                    }
                } else if note.ends_with("timing") {
                    // Delayed, so the differential rounds run (the point is to
                    // prove the differential itself no longer false-positives).
                    SmuggleObs {
                        steps: vec![hang(5_000)],
                        ..Default::default()
                    }
                } else {
                    // differential: attack response, then the follow-up.
                    let victim = match flip_status {
                        Some(code) => dynamic(code),
                        None => dynamic(200),
                    };
                    SmuggleObs {
                        steps: vec![dynamic(200), victim],
                        ..Default::default()
                    }
                };
                s.record(probe.id, &obs);
            }
            SmuggleStep::Wait => panic!("Wait with no outstanding probe"),
            SmuggleStep::Done => break,
        }
    }
    s.report()
}

#[test]
fn a_dynamic_echo_page_is_not_a_confirmed_desync() {
    // Same status every time, only the echoed value varies: not a desync.
    let report = run_dynamic_echo(None);
    assert!(
        report.findings.iter().all(|f| f.signal == "timing"),
        "a page that only echoes a per-request value must not raise a \
         differential finding; got {:?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.confidence == Confidence::High),
        "no confirmed-High desync on a page that merely echoes a dynamic value"
    );
}

#[test]
fn a_real_desync_is_still_caught_on_a_dynamic_echo_page() {
    // The follow-up's status flips (200 -> 404): a genuine desync, caught even
    // though the page also echoes a per-request value.
    let report = run_dynamic_echo(Some(404));
    let f = report
        .findings
        .iter()
        .find(|f| f.technique == "cl.te")
        .expect("the status-changing desync is reported");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::High);
    assert!(f.signal.contains("differential"));
}

/// Drive a `ClTe` scan whose timing probe hangs (so the differential rounds
/// run) and whose differential answers `attack` then `victim` every round.
fn run_custom_differential(attack: StepObs, victim: StepObs) -> crate::SmuggleReport {
    let mut s = Smuggle::new(
        HOST,
        TARGET,
        "http",
        vec![Technique::ClTe],
        Limits::default(),
        42,
    );
    let mut guard = 0;
    loop {
        guard += 1;
        assert!(guard < 10_000, "stepper did not terminate");
        match s.step() {
            SmuggleStep::Send(probe) => {
                let note = &probe.note;
                let obs = if note == "baseline" || note == "control" {
                    SmuggleObs {
                        steps: vec![ok(200, b"<html>home</html>", 10)],
                        ..Default::default()
                    }
                } else if note.ends_with("timing") {
                    SmuggleObs {
                        steps: vec![hang(5_000)],
                        ..Default::default()
                    }
                } else {
                    SmuggleObs {
                        steps: vec![attack.clone(), victim.clone()],
                        ..Default::default()
                    }
                };
                s.record(probe.id, &obs);
            }
            SmuggleStep::Wait => panic!("Wait with no outstanding probe"),
            SmuggleStep::Done => break,
        }
    }
    s.report()
}

#[test]
fn a_hang_only_follow_up_does_not_confirm() {
    // The attack is accepted, but the follow-up only ever hangs — no answered,
    // attributable response. A hang leaves the connection waiting; it is a
    // candidate, not a confirmed desync (an ordinary origin erroring on the
    // malformed request looks like this).
    let report = run_custom_differential(ok(200, b"<html>home</html>", 11), hang(10_000));
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(
        f.confidence,
        Confidence::Medium,
        "a hang-only follow-up must not confirm: {f:?}"
    );
    assert_eq!(f.severity, Severity::Medium);
    assert!(f.detail.contains("possible"));
}

#[test]
fn a_rejected_attack_does_not_confirm() {
    // The follow-up's status changes (200 -> 404) every round, but the attack
    // request itself is rejected with 400: the malformed request never passed
    // a front-end, so the difference is a single-origin artifact. Possible,
    // not confirmed.
    let report = run_custom_differential(
        ok(400, b"<html>bad</html>", 11),
        ok(404, b"<html>nope</html>", 11),
    );
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(
        f.confidence,
        Confidence::Medium,
        "a rejected attack must not confirm: {f:?}"
    );
}

#[test]
fn an_accepted_attack_with_an_answered_difference_confirms() {
    // The control case for the two above: attack accepted (200), follow-up
    // answered with a changed status (403). This is the real desync signal and
    // must still confirm.
    let report = run_custom_differential(
        ok(200, b"<html>home</html>", 11),
        ok(403, b"<html>forbidden</html>", 11),
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].confidence, Confidence::High);
}

#[test]
fn a_framing_header_only_difference_does_not_confirm() {
    // The attack is accepted (200), and the follow-up comes back with the same
    // status and body as the clean baseline, differing only by a framing /
    // hop-by-hop header: `Transfer-Encoding: chunked` where the baseline sent
    // none. On a stable single origin that is not a desync — but because
    // `transfer-encoding` is not in the comparer's default dynamic-header set,
    // the header diff alone used to score Verdict::Different, confirm High, and
    // produce a false positive (the phpinfo-style reports). The differential
    // now ignores framing headers, so this is no longer an attributable
    // difference: only the (unavoidable) hanging timing probe remains, a Low
    // timing-only candidate, never a confirmed High.
    let mut victim = ok(200, b"<html>home</html>", 11);
    victim.head =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n".to_vec();
    let report = run_custom_differential(ok(200, b"<html>home</html>", 11), victim);
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_ne!(
        f.confidence,
        Confidence::High,
        "a framing-header-only difference must not confirm: {f:?}"
    );
    assert_eq!(f.signal, "timing");
    assert_eq!(f.confidence, Confidence::Low);
    assert_eq!(f.verified_rounds, 0);
}

#[test]
fn timing_only_is_low_confidence() {
    let lab = Lab {
        vuln: Some("cl.te".into()),
        behaviour: DiffBehaviour::Never,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ClTe], Limits::default());
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.signal, "timing");
    assert_eq!(f.severity, Severity::Low);
    assert_eq!(f.confidence, Confidence::Low);
    assert_eq!(f.verified_rounds, 0);
}

#[test]
fn flaky_differential_is_medium() {
    let lab = Lab {
        vuln: Some("cl.te".into()),
        behaviour: DiffBehaviour::OnlyFirst,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ClTe], Limits::default());
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.confidence, Confidence::Medium);
    assert_eq!(f.verified_rounds, 1);
}

#[test]
fn a_slow_response_counts_as_delayed_without_a_hang() {
    let lab = Lab {
        vuln: Some("cl.te".into()),
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: true,
    };
    let report = run(&lab, vec![Technique::ClTe], Limits::default());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].confidence, Confidence::High);
}

#[test]
fn request_cap_stops_the_scan() {
    let lab = Lab {
        vuln: None,
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let limits = Limits {
        max_requests: 3,
        ..Limits::default()
    };
    let report = run(&lab, catalogue(), limits);
    assert!(report.stopped.as_deref() == Some("request cap reached"));
    assert!(report.tested < catalogue().len());
}

#[test]
fn no_baseline_stops_the_scan() {
    struct Dead;
    let mut s = Smuggle::new(
        HOST,
        TARGET,
        "http",
        vec![Technique::ClTe],
        Limits::default(),
        1,
    );
    let _ = Dead;
    loop {
        match s.step() {
            SmuggleStep::Send(probe) => {
                // Every response hangs: no baseline.
                let obs = SmuggleObs {
                    steps: vec![hang(5_000)],
                    ..Default::default()
                };
                s.record(probe.id, &obs);
            }
            SmuggleStep::Wait => unreachable!(),
            SmuggleStep::Done => break,
        }
    }
    let report = s.report();
    assert!(report.findings.is_empty());
    assert_eq!(
        report.stopped.as_deref(),
        Some("no baseline response; cannot test")
    );
}

#[test]
fn a_scope_refusal_is_not_a_positive() {
    // A refused differential must never be read as a desync.
    let mut s = Smuggle::new(
        HOST,
        TARGET,
        "http",
        vec![Technique::ClTe],
        Limits::default(),
        1,
    );
    loop {
        match s.step() {
            SmuggleStep::Send(probe) => {
                let obs = if probe.note == "baseline" {
                    SmuggleObs {
                        steps: vec![ok(200, b"home", 10)],
                        ..Default::default()
                    }
                } else if probe.note.ends_with("timing") {
                    SmuggleObs {
                        steps: vec![hang(5_000)],
                        ..Default::default()
                    }
                } else {
                    SmuggleObs {
                        refused: true,
                        ..Default::default()
                    }
                };
                s.record(probe.id, &obs);
            }
            SmuggleStep::Wait => unreachable!(),
            SmuggleStep::Done => break,
        }
    }
    let report = s.report();
    // Timing delayed but every differential refused: timing-only, never High.
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].confidence, Confidence::Low);
}

#[test]
fn catalogue_ids_are_unique_and_nonempty() {
    let ids: Vec<String> = catalogue().iter().map(|t| t.id()).collect();
    assert!(!ids.is_empty());
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "technique ids must be unique");
    for info in crate::technique_catalogue() {
        assert!(!info.description.is_empty());
        assert_eq!(info.cwe, 444);
    }
}

#[test]
fn cl_te_timing_request_is_byte_exact() {
    let bytes = Technique::ClTe.timing_request("h.example", "/x");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("POST /x HTTP/1.1\r\n"));
    assert!(text.contains("Transfer-Encoding: chunked\r\n"));
    assert!(text.contains("Content-Length: 4\r\n"));
    assert!(text.ends_with("\r\n\r\n1\r\nA\r\nX"));
}

#[test]
fn te_cl_timing_request_is_byte_exact() {
    let bytes = Technique::TeCl.timing_request("h.example", "/");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("Content-Length: 6\r\n"));
    assert!(text.ends_with("\r\n\r\n0\r\n\r\nX"));
}

#[test]
fn obfuscated_te_lands_in_the_timing_request() {
    let bytes = Technique::TeTe("space-before-colon").timing_request("h", "/");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("Transfer-Encoding : chunked\r\n"));
}

#[test]
fn the_te_te_catalogue_covers_the_broader_obfuscation_set() {
    use crate::technique::TE_OBFUSCATIONS;
    // Every obfuscation becomes a TE.TE technique in the catalogue.
    let ids: std::collections::HashSet<String> = catalogue().iter().map(|t| t.id()).collect();
    for o in TE_OBFUSCATIONS {
        assert!(
            ids.contains(&format!("te.te/{}", o.name)),
            "obfuscation {:?} is missing from the catalogue",
            o.name
        );
    }
    // The S8 additions are present and distinct from the original eight.
    for name in [
        "form-feed-before-value",
        "cr-before-value",
        "cr-after-name",
        "fold-after-name",
        "reversed-duplicate",
        "comma-chunked-identity",
        "comma-identity-chunked",
        "null-in-value",
    ] {
        assert!(
            ids.contains(&format!("te.te/{name}")),
            "new obfuscation {name:?} is missing"
        );
    }
}

#[test]
fn new_obfuscations_land_their_raw_lines_in_the_probe() {
    // A list-value form the front- and back-end can split differently.
    let bytes = Technique::TeTe("comma-chunked-identity").timing_request("h", "/");
    assert!(String::from_utf8_lossy(&bytes).contains("Transfer-Encoding: chunked, identity\r\n"));
    // A reversed duplicate writes both header lines, in order.
    let bytes = Technique::TeTe("reversed-duplicate").timing_request("h", "/");
    let text = String::from_utf8_lossy(&bytes);
    let a = text
        .find("Transfer-Encoding: identity\r\n")
        .expect("identity line");
    let b = text
        .find("Transfer-Encoding: chunked\r\n")
        .expect("chunked line");
    assert!(a < b, "the identity line comes before the chunked line");
    // A raw byte obfuscation survives verbatim (a NUL in the value).
    let bytes = Technique::TeTe("null-in-value").timing_request("h", "/");
    assert!(
        bytes.windows(2).any(|w| w == [b'd', 0]),
        "the NUL byte follows the value"
    );
}

#[test]
fn base_request_parses_method_target_and_host() {
    let raw = b"POST /login?x=1 HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\n\r\nabc";
    let r = BaseRequest::parse(raw).unwrap();
    assert_eq!(r.method, "POST");
    assert_eq!(r.target, "/login?x=1");
    assert_eq!(r.host(), "a.example");
    assert_eq!(r.body, b"abc");
    assert!(!r.is_h2);
}

#[test]
fn rendered_h2_head_is_recognised() {
    let raw = b":method: GET\r\n:path: /\r\n:authority: a.example\r\n\r\n";
    let r = BaseRequest::parse(raw).unwrap();
    assert!(r.is_h2);
    assert_eq!(r.method, "GET");
    assert_eq!(r.target, "/");
}

// ---- CL.0 / 0.CL ----

#[test]
fn cl_0_is_differential_only_and_confirms() {
    // CL.0 has no timing hang; the stepper must go straight to the differential
    // rounds and confirm from them alone.
    let lab = Lab {
        vuln: Some("cl.0".into()),
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ClZero], Limits::default());
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.technique, "cl.0");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::High);
    assert_eq!(f.signal, "differential", "CL.0 has no timing signal");
    assert_eq!(f.verified_rounds, 3);
}

#[test]
fn cl_0_without_a_differential_raises_nothing() {
    // No timing fallback for a differential-only technique: if no difference
    // reproduces, there is nothing to report.
    let lab = Lab {
        vuln: Some("cl.0".into()),
        behaviour: DiffBehaviour::Never,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ClZero], Limits::default());
    assert!(
        report.findings.is_empty(),
        "CL.0 with no differential must stay quiet: {:?}",
        report.findings
    );
}

#[test]
fn zero_cl_confirms_from_timing_and_differential() {
    let lab = Lab {
        vuln: Some("0.cl".into()),
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ZeroCl], Limits::default());
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.technique, "0.cl");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.signal, "timing+differential");
}

#[test]
fn cl_0_differential_smuggles_a_request_in_the_body() {
    let (attack, _victim) = Technique::ClZero.differential("h.example", "/x", "oxstest");
    let text = String::from_utf8(attack).unwrap();
    assert!(text.starts_with("POST /x HTTP/1.1\r\n"));
    assert!(text.contains("Content-Length: "));
    assert!(
        text.contains("\r\n\r\nGET /oxstest HTTP/1.1\r\n"),
        "the body is a smuggled request: {text:?}"
    );
}

#[test]
fn zero_cl_timing_withholds_the_body() {
    let bytes = Technique::ZeroCl.timing_request("h.example", "/");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("POST / HTTP/1.1\r\n"));
    assert!(text.contains("Content-Length: 8\r\n"));
    // No body is sent, so the Content-Length back-end waits.
    assert!(text.ends_with("\r\n\r\n"));
}

#[test]
fn client_desync_is_differential_only_and_confirms() {
    // Client-side desync has no timing hang (the server answers the first
    // request promptly); detection is from the follow-up differential alone.
    let lab = Lab {
        vuln: Some("client-desync".into()),
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ClientDesync], Limits::default());
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.technique, "client-desync");
    assert_eq!(f.label, "Client-side desync");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::High);
    assert_eq!(
        f.signal, "differential",
        "client-side desync has no timing signal"
    );
    assert_eq!(f.cwe, 444);
    assert_eq!(f.verified_rounds, 3);
}

#[test]
fn client_desync_without_a_differential_raises_nothing() {
    // Differential-only: no timing fallback, so a server that never corrupts
    // the follow-up is reported quiet.
    let lab = Lab {
        vuln: Some("client-desync".into()),
        behaviour: DiffBehaviour::Never,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ClientDesync], Limits::default());
    assert!(
        report.findings.is_empty(),
        "client-side desync with no differential must stay quiet: {:?}",
        report.findings
    );
}

#[test]
fn client_desync_smuggles_a_request_in_the_body() {
    let (attack, _victim) = Technique::ClientDesync.differential("h.example", "/x", "oxstest");
    let text = String::from_utf8(attack).unwrap();
    assert!(text.starts_with("POST /x HTTP/1.1\r\n"));
    assert!(text.contains("Content-Length: "));
    assert!(
        text.contains("\r\n\r\nGET /oxstest HTTP/1.1\r\n"),
        "the body is a benign smuggled request: {text:?}"
    );
}

// ---- Connection-state / first-request routing ----

#[test]
fn conn_state_is_differential_only_and_confirms() {
    // Connection-state reuse has no timing hang (the server answers the first
    // request promptly); the follow-up differs only because an earlier request
    // was seen on the connection, so detection is differential-only.
    let lab = Lab {
        vuln: Some("conn-state".into()),
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ConnState], Limits::default());
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.technique, "conn-state");
    assert_eq!(f.label, "Connection-state reuse");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::High);
    assert_eq!(
        f.signal, "differential",
        "connection-state reuse has no timing signal"
    );
    assert_eq!(f.cwe, 444);
    assert_eq!(f.verified_rounds, 3);
}

#[test]
fn conn_state_without_a_difference_raises_nothing() {
    // Differential-only: a server that answers the follow-up the same whether
    // or not a request preceded it is quiet (no timing fallback).
    let lab = Lab {
        vuln: Some("conn-state".into()),
        behaviour: DiffBehaviour::Never,
        slow_not_hang: false,
    };
    let report = run(&lab, vec![Technique::ConnState], Limits::default());
    assert!(
        report.findings.is_empty(),
        "connection-state reuse with no difference must stay quiet: {:?}",
        report.findings
    );
}

#[test]
fn conn_state_probes_with_a_benign_first_request() {
    // No payload is smuggled: the probe is a plain GET to the site root (which
    // only reuses the connection), and the follow-up is the clean request to
    // the real target.
    let (attack, victim) = Technique::ConnState.differential("h.example", "/account", "oxstest");
    let attack = String::from_utf8(attack).unwrap();
    assert!(attack.starts_with("GET / HTTP/1.1\r\n"), "{attack:?}");
    assert!(attack.contains("X-Oxs-Probe: oxstest\r\n"));
    assert!(
        !attack.contains("Content-Length"),
        "no body is smuggled: {attack:?}"
    );
    assert!(attack.ends_with("\r\n\r\n"), "{attack:?}");
    let victim = String::from_utf8(victim).unwrap();
    assert!(
        victim.starts_with("GET /account HTTP/1.1\r\n"),
        "the follow-up is the clean target request: {victim:?}"
    );
}

// ---- HTTP/2-downgrade ----

#[test]
fn h2_cl_confirmed_through_the_stepper() {
    // The lab keys off the probe note, so it works for h2 techniques too.
    let lab = Lab {
        vuln: Some("h2.cl".into()),
        behaviour: DiffBehaviour::AlwaysDiffer,
        slow_not_hang: false,
    };
    let mut s = Smuggle::new(
        HOST,
        TARGET,
        "https",
        vec![Technique::H2Cl, Technique::H2Te, Technique::H2Crlf],
        Limits::default(),
        7,
    );
    let mut guard = 0;
    loop {
        guard += 1;
        assert!(guard < 10_000);
        match s.step() {
            SmuggleStep::Send(probe) => {
                // Every h2 technique send carries an H2Request, not raw bytes.
                for send in &probe.sends {
                    assert!(send.h2.is_some(), "h2 send must carry an H2Request");
                    assert!(send.raw.is_empty());
                }
                let obs = lab.handle(&probe);
                s.record(probe.id, &obs);
            }
            SmuggleStep::Wait => unreachable!(),
            SmuggleStep::Done => break,
        }
    }
    let report = s.report();
    let f = report
        .findings
        .iter()
        .find(|f| f.technique == "h2.cl")
        .expect("H2.CL confirmed");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.cwe, 444);
    assert!(
        String::from_utf8_lossy(&f.proof_request).contains(":method"),
        "proof renders the h2 head"
    );
}

#[test]
fn h2_techniques_build_malformed_requests() {
    let cl = Technique::H2Cl.h2_timing("https", "h.example", "/a", "oxsdead");
    assert!(
        cl.headers
            .iter()
            .any(|(n, v)| n == b":method" && v == b"POST")
    );
    assert!(
        cl.headers
            .iter()
            .any(|(n, v)| n == b"content-length" && v == b"0")
    );
    assert!(String::from_utf8_lossy(&cl.body).contains("__oxs=timing"));

    let te = Technique::H2Te.h2_timing("https", "h.example", "/a", "oxsdead");
    assert!(
        te.headers
            .iter()
            .any(|(n, v)| n == b"transfer-encoding" && v == b"chunked")
    );

    // CRLF injection lives in a header value.
    let (crlf, _) = Technique::H2Crlf.h2_differential("https", "h.example", "/a", "oxsdead");
    let v = crlf
        .headers
        .iter()
        .find(|(n, _)| n == b"x-oxs")
        .map(|(_, v)| v.clone())
        .unwrap();
    assert!(v.windows(2).any(|w| w == b"\r\n"), "value carries a CRLF");
    assert!(String::from_utf8_lossy(&v).contains("__oxs=attack"));
}

#[test]
fn hpack_round_trips_arbitrary_octets() {
    use crate::h2::{HpackDecoder, hpack_encode_raw};
    let headers = vec![
        (b":method".to_vec(), b"POST".to_vec()),
        (b":path".to_vec(), b"/x".to_vec()),
        // Uppercase, CRLF and a forbidden name must all survive.
        (b"X-Oxs".to_vec(), b"a\r\nContent-Length: 5".to_vec()),
        (b"transfer-encoding".to_vec(), b"chunked".to_vec()),
    ];
    let block = hpack_encode_raw(&headers);
    let decoded = HpackDecoder::default().decode(&block);
    assert_eq!(decoded, headers);
}

#[test]
fn hpack_decodes_a_huffman_string() {
    // RFC 7541 C.4.1: the Huffman coding of "www.example.com" as a literal
    // header value with the static name index for :authority (index 1).
    // 0x41 = literal with incremental indexing, index 1 (:authority).
    // Then 0x8c = Huffman flag + length 12, then the coded bytes.
    let block: &[u8] = &[
        0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ];
    let decoded = crate::h2::HpackDecoder::default().decode(block);
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].0, b":authority");
    assert_eq!(decoded[0].1, b"www.example.com");
}

#[test]
fn frames_round_trip_through_take_frame() {
    use crate::h2::{FRAME_DATA, FRAME_HEADERS, H2Request, take_frame};
    let req = H2Request {
        headers: vec![
            (b":method".to_vec(), b"POST".to_vec()),
            (b":path".to_vec(), b"/".to_vec()),
        ],
        body: b"hello".to_vec(),
    };
    let mut bytes = req.frames(1);
    let f1 = take_frame(&mut bytes).unwrap();
    assert_eq!(f1.typ, FRAME_HEADERS);
    assert_eq!(f1.stream, 1);
    let f2 = take_frame(&mut bytes).unwrap();
    assert_eq!(f2.typ, FRAME_DATA);
    assert_eq!(f2.payload, b"hello");
    assert!(take_frame(&mut bytes).is_none());
    assert!(bytes.is_empty());
}
