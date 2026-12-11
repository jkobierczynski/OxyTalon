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
        if note == "baseline" {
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
    let mut s = Smuggle::new(HOST, TARGET, techniques, limits, 42);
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
    let mut s = Smuggle::new(HOST, TARGET, vec![Technique::ClTe], Limits::default(), 1);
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
    let mut s = Smuggle::new(HOST, TARGET, vec![Technique::ClTe], Limits::default(), 1);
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
