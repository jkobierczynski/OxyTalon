//! Backslash-powered differential logic (pure, no I/O).
//!
//! This finds server-side injection without known payloads or error messages,
//! following the technique James Kettle published in 2016 as "Backslash
//! Powered Scanning" (<https://portswigger.net/research/backslash-powered-scanning-hunting-unknown-vulnerability-classes>).
//! OxyTalon's own code; nothing is copied.
//!
//! The idea is to send **pairs** of inputs that differ only in whether they
//! break the syntax of a surrounding context. One input ends a quoted string
//! (a lone trailing backslash), the other is the same but syntactically inert
//! (a doubled, i.e. escaped, backslash). A server that merely stores or echoes
//! the value answers both the same way as the untouched baseline. A server
//! that *parses* the value answers the syntax-breaking one differently from
//! the baseline while the inert one still matches it, and does so
//! consistently. That consistent asymmetry is the signal.
//!
//! This module is a stepper, like [`oxytalon_verify::Verifier`] and the miner's
//! `Cache`: it hands out the probes to send and judges the answers, but does no
//! I/O. The engine (a later PR) drives it through the active scanner's probe,
//! so scope, the request budget and the rate limit all apply. It is judged with
//! the same [`Differential`] the verifier uses (stability check, masking of
//! dynamic and injected values, the [`SAME`](oxytalon_verify::SAME) /
//! [`DIFFERS`](oxytalon_verify::DIFFERS) thresholds), so a borderline answer is
//! never taken as proof.

use oxytalon_verify::{Differential, Seen};

use crate::util::rand_u64;

/// Baseline samples taken before any pair (the stability gate).
pub const DEFAULT_BASELINE_SAMPLES: usize = 2;
/// How many times the core pair is sent. The asymmetry must show in every
/// round (with a fresh marker each time) before it counts, so a one-off
/// difference is treated as noise.
pub const DEFAULT_ROUNDS: usize = 2;

/// What a probe is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The point's original value, sent to establish and stability-check the
    /// baseline.
    Baseline,
    /// A value that breaks a surrounding quoted-string syntax.
    Break,
    /// The same value made syntactically inert (the control).
    Control,
}

/// One probe the stepper wants sent.
#[derive(Debug, Clone)]
pub struct Probe {
    /// Identifies the probe so [`Backslash::record`] can match the answer.
    pub id: usize,
    /// The value to inject at the point.
    pub value: String,
    pub role: Role,
    /// Which round of the pair this belongs to (0 for the baseline).
    pub round: usize,
}

/// What the stepper wants next.
#[derive(Debug)]
pub enum Step {
    /// Send this probe, then call [`Backslash::record`] with its answer.
    Send(Probe),
    /// No more probes.
    Done,
}

/// A pair of inputs that differ only in whether they break a syntax. Built
/// from the point's original value and a fresh marker, so both carry the same
/// marker and the only difference between them is the syntax-breaking
/// character. A later PR adds more families (string concatenation, arithmetic,
/// markup); the core pair here uses a trailing backslash, inert in plain text
/// but special in almost every quoted-string parser.
#[derive(Debug, Clone)]
pub struct Pair {
    /// Stable id of the family, recorded in the finding's detail.
    pub id: &'static str,
    /// One line on what a difference here means, for the finding's detail.
    pub note: &'static str,
    /// The value that breaks the surrounding syntax.
    pub break_value: String,
    /// The same value, syntactically inert: the control.
    pub control_value: String,
}

/// A fresh random marker, inserted into both halves of a pair so the two
/// rounds differ and a cache cannot collide them. Plain alphanumerics, so it
/// is never itself syntactically special.
fn marker() -> String {
    format!("ot{:08x}", rand_u64() as u32)
}

/// The core pair for an original value and a marker: the break value ends in a
/// lone backslash (an odd count breaks a quoted string); the control ends in a
/// doubled backslash (an even count is a literal backslash, inert). The marker
/// sits between the original and the backslashes so both halves are equal up to
/// the backslash parity.
pub fn core_pair(original: &str, marker: &str) -> Pair {
    Pair {
        id: "backslash",
        note: "a trailing backslash changed the answer while an escaped backslash did not, \
               so the input is parsed inside a quoted string (SQL, a template, code or a shell)",
        break_value: format!("{original}{marker}\\"),
        control_value: format!("{original}{marker}\\\\"),
    }
}

/// Settings for a run.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub baseline_samples: usize,
    pub rounds: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            baseline_samples: DEFAULT_BASELINE_SAMPLES,
            rounds: DEFAULT_ROUNDS,
        }
    }
}

/// The stepper phase.
#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Baseline,
    Pairs,
    Done,
}

/// One sent-and-answered pair.
#[derive(Debug, Clone)]
struct Round {
    pair: Pair,
    broke: Option<Seen>,
    controlled: Option<Seen>,
}

/// The differential stepper.
pub struct Backslash {
    original: String,
    opts: Options,
    diff: Differential,
    phase: Phase,
    next_id: usize,
    /// (id, value) of the probe handed out and not yet recorded.
    pending: Option<(usize, String, Role, usize)>,
    baseline: Vec<Seen>,
    rounds: Vec<Round>,
    aborted: Option<String>,
}

impl Backslash {
    pub fn new(original: &str, opts: Options) -> Backslash {
        Backslash {
            original: original.to_string(),
            opts,
            diff: Differential::new(),
            phase: Phase::Baseline,
            next_id: 0,
            pending: None,
            baseline: Vec::new(),
            rounds: Vec::new(),
            aborted: None,
        }
    }

    /// The most probes a run sends (for a request-budget estimate): the
    /// baseline samples plus two per round.
    pub fn planned(opts: Options) -> usize {
        opts.baseline_samples + opts.rounds * 2
    }

    /// Stop the run early (the scan was cancelled, or a probe failed).
    pub fn abort(&mut self, why: &str) {
        if self.aborted.is_none() {
            self.aborted = Some(why.to_string());
        }
        self.phase = Phase::Done;
        self.pending = None;
    }

    /// The next probe to send, or [`Step::Done`].
    pub fn step(&mut self) -> Step {
        if self.pending.is_some() {
            // The caller must record the outstanding probe before stepping on.
            return Step::Done;
        }
        match self.phase {
            Phase::Baseline => {
                if self.baseline.len() < self.opts.baseline_samples {
                    return self.hand_out(self.original.clone(), Role::Baseline, 0);
                }
                // The baseline must be stable, or the endpoint is too noisy.
                if !self.baseline_stable() {
                    self.phase = Phase::Done;
                    return Step::Done;
                }
                self.phase = Phase::Pairs;
                self.step()
            }
            Phase::Pairs => {
                let round = self.rounds.len();
                match self.rounds.last() {
                    // Hand out the break half of a new round.
                    None
                    | Some(Round {
                        broke: Some(_),
                        controlled: Some(_),
                        ..
                    }) => {
                        if round >= self.opts.rounds {
                            self.phase = Phase::Done;
                            return Step::Done;
                        }
                        // Stop early once a previous round failed to fire: the
                        // signal must hold in every round.
                        if round > 0 && !self.round_fires(round - 1) {
                            self.phase = Phase::Done;
                            return Step::Done;
                        }
                        let pair = core_pair(&self.original, &marker());
                        let value = pair.break_value.clone();
                        self.rounds.push(Round {
                            pair,
                            broke: None,
                            controlled: None,
                        });
                        self.hand_out(value, Role::Break, round)
                    }
                    // The break half is answered; hand out the control half.
                    Some(Round {
                        broke: Some(_),
                        controlled: None,
                        pair,
                        ..
                    }) => {
                        let value = pair.control_value.clone();
                        self.hand_out(value, Role::Control, round - 1)
                    }
                    // A control without a break cannot happen.
                    Some(_) => {
                        self.phase = Phase::Done;
                        Step::Done
                    }
                }
            }
            Phase::Done => Step::Done,
        }
    }

    fn hand_out(&mut self, value: String, role: Role, round: usize) -> Step {
        let id = self.next_id;
        self.next_id += 1;
        self.pending = Some((id, value.clone(), role, round));
        Step::Send(Probe {
            id,
            value,
            role,
            round,
        })
    }

    /// Record the answer to the probe [`Backslash::step`] handed out.
    pub fn record(&mut self, id: usize, seen: Seen) {
        let Some((pending_id, _, role, _)) = self.pending.take() else {
            return;
        };
        if pending_id != id {
            self.abort("probe answered out of order");
            return;
        }
        match role {
            Role::Baseline => self.baseline.push(seen),
            Role::Break => {
                if let Some(r) = self.rounds.last_mut() {
                    r.broke = Some(seen);
                }
            }
            Role::Control => {
                if let Some(r) = self.rounds.last_mut() {
                    r.controlled = Some(seen);
                }
            }
        }
    }

    /// Every baseline sample answered, and they are the same page.
    fn baseline_stable(&self) -> bool {
        if self.baseline.iter().any(|s| !s.answered()) {
            return false;
        }
        let refs: Vec<&Seen> = self.baseline.iter().collect();
        self.diff.stable(&refs, &[&self.original])
    }

    /// A round fires when the break half differs from the baseline and the
    /// control half answers like it, both halves answered.
    fn round_fires(&self, i: usize) -> bool {
        let Some(round) = self.rounds.get(i) else {
            return false;
        };
        let (Some(broke), Some(controlled)) = (&round.broke, &round.controlled) else {
            return false;
        };
        if !broke.answered() || !controlled.answered() {
            return false;
        }
        let Some(base) = self.baseline.first() else {
            return false;
        };
        let names = [
            self.original.as_str(),
            round.pair.break_value.as_str(),
            round.pair.control_value.as_str(),
        ];
        self.diff.differs(base, broke, &names) && self.diff.same(base, controlled, &names)
    }

    /// The verdict after the run.
    pub fn report(&self) -> Report {
        let stable = !self.baseline.is_empty() && self.baseline_stable();
        let completed = self.rounds.len();
        // The signal holds only when every planned round was sent and fired.
        let signal = self.aborted.is_none()
            && stable
            && completed == self.opts.rounds
            && (0..completed).all(|i| self.round_fires(i));

        let note = if let Some(why) = &self.aborted {
            format!("stopped: {why}")
        } else if !stable {
            "the endpoint's answer was not stable, so it was skipped".to_string()
        } else if signal {
            let pair = &self.rounds[0].pair;
            pair.note.to_string()
        } else {
            "no consistent difference between the syntax-breaking and inert inputs".to_string()
        };

        let last = signal.then(|| self.rounds.last()).flatten();
        Report {
            signal,
            stable,
            note,
            families: if signal { vec!["backslash"] } else { vec![] },
            break_value: last.map(|r| r.pair.break_value.clone()),
            control_value: last.map(|r| r.pair.control_value.clone()),
            evidence_break: last.and_then(|r| r.broke.clone()),
            evidence_control: last.and_then(|r| r.controlled.clone()),
            probes_sent: self.next_id,
        }
    }
}

/// What a run concluded.
#[derive(Debug, Clone)]
pub struct Report {
    /// The server parses the input: the asymmetry held in every round.
    pub signal: bool,
    /// The baseline was stable (so the endpoint could be judged at all).
    pub stable: bool,
    /// One line for the finding's detail.
    pub note: String,
    /// Family ids that fired (`backslash` for now; more in a later PR).
    pub families: Vec<&'static str>,
    /// The syntax-breaking value of the strongest pair (the finding's payload).
    pub break_value: Option<String>,
    /// Its inert control.
    pub control_value: Option<String>,
    /// The answer to the break half (an evidence exchange).
    pub evidence_break: Option<Seen>,
    /// The answer to the control half (an evidence exchange).
    pub evidence_control: Option<Seen>,
    pub probes_sent: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake server the stepper is driven against. It answers each value with
    /// a body and status decided by the closure, so a test can model a page
    /// that parses the input, one that only echoes it, and the lookalikes.
    fn run(original: &str, opts: Options, mut answer: impl FnMut(&str) -> Seen) -> Report {
        let mut bp = Backslash::new(original, opts);
        while let Step::Send(p) = bp.step() {
            let seen = answer(&p.value);
            bp.record(p.id, seen);
        }
        bp.report()
    }

    fn ok(body: &str) -> Seen {
        Seen {
            status: Some(200),
            head: "HTTP/1.1 200 OK".to_string(),
            body: body.to_string(),
            ..Seen::default()
        }
    }

    fn status(code: u16, body: &str) -> Seen {
        Seen {
            status: Some(code),
            head: format!("HTTP/1.1 {code}"),
            body: body.to_string(),
            ..Seen::default()
        }
    }

    /// A server that parses the value inside a quoted string: an odd number of
    /// trailing backslashes breaks the query and it errors; an even number is a
    /// literal backslash and it answers normally. The answer never echoes the
    /// value, so only the parsing can be the difference.
    fn parsing_server(value: &str) -> Seen {
        let trailing = value.bytes().rev().take_while(|&b| b == b'\\').count();
        if trailing % 2 == 1 {
            status(500, "Internal Server Error: unexpected end of input")
        } else {
            ok("Results: apple, pear, plum")
        }
    }

    #[test]
    fn a_parsing_server_is_found() {
        let r = run("widget", Options::default(), parsing_server);
        assert!(r.signal, "{}", r.note);
        assert!(r.stable);
        assert_eq!(r.families, vec!["backslash"]);
        assert!(r.break_value.unwrap().ends_with('\\'));
        assert_eq!(r.evidence_break.unwrap().status, Some(500));
    }

    #[test]
    fn a_server_that_only_echoes_the_value_is_quiet() {
        // The value is reflected verbatim, so break and control differ in the
        // body, but both differ from the baseline the same way: not a parse.
        let r = run("widget", Options::default(), |v| {
            ok(&format!("You searched for {v}. 12 results."))
        });
        assert!(!r.signal, "{}", r.note);
        assert!(r.stable);
    }

    #[test]
    fn a_catch_all_that_always_answers_the_same_is_quiet() {
        let r = run("widget", Options::default(), |_| ok("Welcome to the shop"));
        assert!(!r.signal, "{}", r.note);
    }

    #[test]
    fn an_unstable_endpoint_is_skipped_not_reported() {
        // The answer changes on its own every request.
        let mut n = 0;
        let r = run("widget", Options::default(), |_| {
            n += 1;
            ok(&format!("Random banner number {n}: {}", "x".repeat(n * 40)))
        });
        assert!(!r.signal);
        assert!(!r.stable, "an unstable baseline must be reported as such");
        assert!(r.note.contains("not stable"), "{}", r.note);
    }

    #[test]
    fn a_one_off_difference_is_not_taken_as_proof() {
        // Only the very first break probe errors; every later one is normal.
        // The signal must hold in every round, so this does not fire.
        let mut seen_break = 0;
        let r = run("widget", Options::default(), |v| {
            let trailing = v.bytes().rev().take_while(|&b| b == b'\\').count();
            if trailing % 2 == 1 {
                seen_break += 1;
                if seen_break == 1 {
                    return status(500, "Internal Server Error: unexpected end of input");
                }
            }
            ok("Results: apple, pear, plum")
        });
        assert!(
            !r.signal,
            "a difference seen once must not count: {}",
            r.note
        );
    }

    #[test]
    fn a_dropped_probe_aborts_without_a_signal() {
        let mut bp = Backslash::new("widget", Options::default());
        if let Step::Send(p) = bp.step() {
            // A failed send: record an error answer, then abort as the engine would.
            let _ = p;
            bp.abort("send failed");
        }
        let r = bp.report();
        assert!(!r.signal);
        assert!(r.note.contains("stopped"), "{}", r.note);
    }

    #[test]
    fn the_estimate_matches_what_is_sent() {
        let opts = Options::default();
        let r = run("widget", opts, parsing_server);
        assert!(
            r.probes_sent <= Backslash::planned(opts),
            "{} sent, {} planned",
            r.probes_sent,
            Backslash::planned(opts)
        );
    }

    #[test]
    fn a_difference_by_status_only_still_fires() {
        // The parse breaks into a 403 (a WAF or framework guard) rather than a
        // 500, with an otherwise identical body. A status change is a difference.
        let r = run("widget", Options::default(), |v| {
            let trailing = v.bytes().rev().take_while(|&b| b == b'\\').count();
            if trailing % 2 == 1 {
                status(403, "Results: apple, pear, plum")
            } else {
                ok("Results: apple, pear, plum")
            }
        });
        assert!(r.signal, "{}", r.note);
    }
}
