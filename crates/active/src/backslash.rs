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
//! One family — the trailing backslash — is enough to say the value is parsed.
//! **Context-narrowing families** then say *which* context: a single quote
//! (`'` vs `''`) points at a single-quoted string (SQL, a shell, a template), a
//! double quote at a double-quoted string (JSON, SQL, a config), and a bare
//! angle bracket (`<` vs `&lt;`) at a markup context (HTML or XML). Each family
//! is the same kind of break/inert pair; the one that fires narrows the class,
//! so the finding can name it and the confidence can rise. The core backslash
//! family runs at every strength; the narrowing families are added from Medium
//! up (the caller chooses the family set, see [`CORE`] and [`NARROWING`]).
//!
//! This module is a stepper, like [`oxytalon_verify::Verifier`] and the miner's
//! `Cache`: it hands out the probes to send and judges the answers, but does no
//! I/O. The engine drives it through the active scanner's probe, so scope, the
//! request budget and the rate limit all apply. It is judged with the same
//! [`Differential`] the verifier uses (stability check, masking of dynamic and
//! injected values, the [`SAME`](oxytalon_verify::SAME) /
//! [`DIFFERS`](oxytalon_verify::DIFFERS) thresholds), so a borderline answer is
//! never taken as proof.

use oxytalon_verify::{Differential, Seen};

use crate::util::rand_u64;

/// Baseline samples taken before any pair (the stability gate).
pub const DEFAULT_BASELINE_SAMPLES: usize = 2;
/// How many times each family's pair is sent. The asymmetry must show in every
/// round (with a fresh marker each time) before it counts, so a one-off
/// difference is treated as noise.
pub const DEFAULT_ROUNDS: usize = 2;

/// A context-narrowing family: a break/inert pair whose difference is special
/// to one kind of parser. Both halves are `{original}{marker}{suffix}`, so they
/// are equal up to the suffix and the only variable is whether the suffix
/// breaks the surrounding syntax.
#[derive(Debug, Clone, Copy)]
pub struct Family {
    /// Stable id, recorded in the finding's detail (the finding's parameter is
    /// the insertion point, not this).
    pub id: &'static str,
    /// The context this family points at when it fires, for the finding's
    /// detail.
    pub class: &'static str,
    /// One line on what a difference here means.
    pub note: &'static str,
    /// Whether firing this narrows the class (false for the core backslash
    /// family, which only says *that* the value is parsed).
    pub narrowing: bool,
    /// The suffix that breaks the surrounding syntax.
    pub break_suffix: &'static str,
    /// The suffix that is syntactically inert (the control).
    pub control_suffix: &'static str,
}

/// The core family: a lone trailing backslash breaks a quoted string; a doubled
/// one is an inert literal. Near-universal, so it runs at every strength and is
/// the one whose pair backs the boolean proof.
pub const BACKSLASH: Family = Family {
    id: "backslash",
    class: "a quoted string or escape context",
    note: "a trailing backslash changed the answer while an escaped backslash did not, so the \
           input is parsed inside a quoted string (SQL, a template, code or a shell)",
    narrowing: false,
    break_suffix: "\\",
    control_suffix: "\\\\",
};

/// A single quote (odd) breaks a single-quoted string; a doubled quote is the
/// standard escape, so inert.
pub const SINGLE_QUOTE: Family = Family {
    id: "single-quote",
    class: "a single-quoted string (SQL, a shell or a template)",
    note: "a single quote changed the answer while a doubled, escaped quote did not",
    narrowing: true,
    break_suffix: "'",
    control_suffix: "''",
};

/// A double quote (odd) breaks a double-quoted string; a doubled quote is inert.
pub const DOUBLE_QUOTE: Family = Family {
    id: "double-quote",
    class: "a double-quoted string (JSON, a config or SQL)",
    note: "a double quote changed the answer while a doubled quote did not",
    narrowing: true,
    break_suffix: "\"",
    control_suffix: "\"\"",
};

/// A bare angle bracket starts markup; its entity form renders as a literal, so
/// inert. Points at an HTML or XML parser (reflected markup, XML/SOAP).
pub const MARKUP: Family = Family {
    id: "markup",
    class: "an HTML or XML markup context",
    note: "a bare angle bracket changed the answer while its entity (&lt;) did not, so the input \
           is parsed as markup",
    narrowing: true,
    break_suffix: "<",
    control_suffix: "&lt;",
};

/// Just the core family: the default, and what Low strength uses.
pub const CORE: &[Family] = &[BACKSLASH];
/// The core family plus the context-narrowing ones, used from Medium up.
pub const NARROWING: &[Family] = &[BACKSLASH, SINGLE_QUOTE, DOUBLE_QUOTE, MARKUP];

/// What a probe is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The point's original value, sent to establish and stability-check the
    /// baseline.
    Baseline,
    /// A value that breaks a surrounding syntax.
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
    /// The family id this probe belongs to (`""` for the baseline).
    pub family: &'static str,
}

/// What the stepper wants next.
#[derive(Debug)]
pub enum Step {
    /// Send this probe, then call [`Backslash::record`] with its answer.
    Send(Probe),
    /// No more probes.
    Done,
}

/// A pair of inputs built from a family, the point's original value and a fresh
/// marker, so both carry the same marker and differ only in the family's
/// break-vs-inert suffix.
#[derive(Debug, Clone)]
pub struct Pair {
    /// The family this pair belongs to.
    pub id: &'static str,
    /// One line on what a difference here means, for the finding's detail.
    pub note: &'static str,
    /// The value that breaks the surrounding syntax.
    pub break_value: String,
    /// The same value, syntactically inert: the control.
    pub control_value: String,
}

/// A fresh random marker, inserted into both halves of a pair so the two rounds
/// differ and a cache cannot collide them. Plain alphanumerics, so it is never
/// itself syntactically special.
fn marker() -> String {
    format!("ot{:08x}", rand_u64() as u32)
}

/// The pair for a family, an original value and a marker.
pub fn pair_for(family: &Family, original: &str, marker: &str) -> Pair {
    Pair {
        id: family.id,
        note: family.note,
        break_value: format!("{original}{marker}{}", family.break_suffix),
        control_value: format!("{original}{marker}{}", family.control_suffix),
    }
}

/// Settings for a run.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub baseline_samples: usize,
    pub rounds: usize,
    /// The families to try, in order. The first must be the core family: it is
    /// the generic injection proof, and the narrowing families are only tried
    /// once it fires.
    pub families: &'static [Family],
}

impl Default for Options {
    fn default() -> Self {
        Options {
            baseline_samples: DEFAULT_BASELINE_SAMPLES,
            rounds: DEFAULT_ROUNDS,
            families: CORE,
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

/// One family's rounds.
#[derive(Debug, Clone)]
struct FamilyRun {
    family: Family,
    rounds: Vec<Round>,
}

/// The differential stepper.
pub struct Backslash {
    original: String,
    opts: Options,
    diff: Differential,
    phase: Phase,
    next_id: usize,
    /// (id, role) of the probe handed out and not yet recorded.
    pending: Option<(usize, Role)>,
    baseline: Vec<Seen>,
    runs: Vec<FamilyRun>,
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
            runs: Vec::new(),
            aborted: None,
        }
    }

    /// The most probes a run sends (for a request-budget estimate): the baseline
    /// samples plus two per round per family.
    pub fn planned(opts: Options) -> usize {
        opts.baseline_samples + opts.families.len() * opts.rounds * 2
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
                    return self.hand_out(self.original.clone(), Role::Baseline, "");
                }
                // The baseline must be stable, or the endpoint is too noisy.
                if !self.baseline_stable() {
                    self.phase = Phase::Done;
                    return Step::Done;
                }
                self.phase = Phase::Pairs;
                self.step()
            }
            Phase::Pairs => self.step_pairs(),
            Phase::Done => Step::Done,
        }
    }

    fn step_pairs(&mut self) -> Step {
        match self.runs.last() {
            // The current family has a round waiting for its control half.
            Some(run)
                if run
                    .rounds
                    .last()
                    .is_some_and(|r| r.broke.is_some() && r.controlled.is_none()) =>
            {
                let value = run.rounds.last().unwrap().pair.control_value.clone();
                self.hand_out(value, Role::Control, run.family.id)
            }
            // No family started yet: start the first (the core).
            None => self.start_family(0),
            // The current family's last round is complete: another round, the
            // next family, or done.
            Some(_) => {
                let cur = self.runs.len() - 1;
                let done_rounds = self.runs[cur].rounds.len();
                let last_fired = done_rounds > 0 && self.round_fires(cur, done_rounds - 1);
                if done_rounds < self.opts.rounds && last_fired {
                    // Another round of the current family (the last one fired);
                    // a family must hold in every round before it counts.
                    return self.start_round(cur);
                }
                // The current family is finished (all rounds fired, or a round
                // did not, which stops it after one wasted pair). Each family
                // tests a context the others cannot — the backslash does not
                // break markup, markup does not break a bare numeric field — so
                // every family is tried, independent of the others.
                let next = self.runs.len();
                if next < self.opts.families.len() {
                    self.start_family(next)
                } else {
                    self.phase = Phase::Done;
                    Step::Done
                }
            }
        }
    }

    /// Start family `i`: push its run and hand out the break half of round 0.
    fn start_family(&mut self, i: usize) -> Step {
        let family = self.opts.families[i];
        self.runs.push(FamilyRun {
            family,
            rounds: Vec::new(),
        });
        self.start_round(i)
    }

    /// Push a new round to family `i` and hand out its break half.
    fn start_round(&mut self, i: usize) -> Step {
        let pair = pair_for(&self.runs[i].family, &self.original, &marker());
        let value = pair.break_value.clone();
        let id = self.runs[i].family.id;
        self.runs[i].rounds.push(Round {
            pair,
            broke: None,
            controlled: None,
        });
        self.hand_out(value, Role::Break, id)
    }

    fn hand_out(&mut self, value: String, role: Role, family: &'static str) -> Step {
        let id = self.next_id;
        self.next_id += 1;
        self.pending = Some((id, role));
        Step::Send(Probe {
            id,
            value,
            role,
            family,
        })
    }

    /// Record the answer to the probe [`Backslash::step`] handed out.
    pub fn record(&mut self, id: usize, seen: Seen) {
        let Some((pending_id, role)) = self.pending.take() else {
            return;
        };
        if pending_id != id {
            self.abort("probe answered out of order");
            return;
        }
        match role {
            Role::Baseline => self.baseline.push(seen),
            Role::Break => {
                if let Some(r) = self.runs.last_mut().and_then(|f| f.rounds.last_mut()) {
                    r.broke = Some(seen);
                }
            }
            Role::Control => {
                if let Some(r) = self.runs.last_mut().and_then(|f| f.rounds.last_mut()) {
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

    /// A round of family `fam` fires when the break half differs from the
    /// baseline and the control half answers like it, both halves answered.
    fn round_fires(&self, fam: usize, i: usize) -> bool {
        let Some(round) = self.runs.get(fam).and_then(|f| f.rounds.get(i)) else {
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

    /// A family fires when it ran every planned round and all of them fired.
    fn family_fires(&self, fam: usize) -> bool {
        let Some(run) = self.runs.get(fam) else {
            return false;
        };
        run.rounds.len() == self.opts.rounds
            && (0..run.rounds.len()).all(|i| self.round_fires(fam, i))
    }

    /// The verdict after the run.
    pub fn report(&self) -> Report {
        let stable = !self.baseline.is_empty() && self.baseline_stable();

        // Which families fired, and whether any narrowed the class. A family of
        // any kind firing is enough: the value is parsed in that context.
        let mut fired: Vec<usize> = Vec::new();
        let mut families: Vec<&'static str> = Vec::new();
        let mut classes: Vec<&'static str> = Vec::new();
        if stable && self.aborted.is_none() {
            for (i, run) in self.runs.iter().enumerate() {
                if self.family_fires(i) {
                    fired.push(i);
                    families.push(run.family.id);
                    if run.family.narrowing {
                        classes.push(run.family.class);
                    }
                }
            }
        }
        let signal = !fired.is_empty();
        let confident = !classes.is_empty();

        // The proof is backed by the backslash family when it fired, else the
        // first family that did; the engine re-runs that pair as a boolean
        // proof, so the finding's payload is that family's break value.
        let proof_idx = fired
            .iter()
            .copied()
            .find(|&i| !self.runs[i].family.narrowing)
            .or_else(|| fired.first().copied());
        let proof = proof_idx.and_then(|i| self.runs.get(i));
        let proof_round = proof.and_then(|f| f.rounds.last());

        let note = if let Some(why) = &self.aborted {
            format!("stopped: {why}")
        } else if !stable {
            "the endpoint's answer was not stable, so it was skipped".to_string()
        } else if let Some(i) = proof_idx {
            let base = self.runs[i].rounds[0].pair.note.to_string();
            if confident {
                format!("{base} — narrowed to {}", classes.join("; "))
            } else {
                base
            }
        } else {
            "no consistent difference between the syntax-breaking and inert inputs".to_string()
        };

        Report {
            signal,
            stable,
            confident,
            note,
            class: classes.first().copied(),
            families,
            break_value: proof_round.map(|r| r.pair.break_value.clone()),
            control_value: proof_round.map(|r| r.pair.control_value.clone()),
            proof_break_suffix: proof.map(|f| f.family.break_suffix),
            proof_control_suffix: proof.map(|f| f.family.control_suffix),
            evidence_break: proof_round.and_then(|r| r.broke.clone()),
            evidence_control: proof_round.and_then(|r| r.controlled.clone()),
            probes_sent: self.next_id,
        }
    }
}

/// What a run concluded.
#[derive(Debug, Clone)]
pub struct Report {
    /// The server parses the input: the core family's asymmetry held every round.
    pub signal: bool,
    /// The baseline was stable (so the endpoint could be judged at all).
    pub stable: bool,
    /// A narrowing family fired, so the class is pinned (raise confidence).
    pub confident: bool,
    /// One line for the finding's detail.
    pub note: String,
    /// The pinned context, when a narrowing family fired.
    pub class: Option<&'static str>,
    /// Family ids that fired (the core first, then any narrowing ones).
    pub families: Vec<&'static str>,
    /// The syntax-breaking value of the proof family's pair (the finding's
    /// payload). The proof family is the backslash one when it fired, else the
    /// first family that did.
    pub break_value: Option<String>,
    /// Its inert control.
    pub control_value: Option<String>,
    /// The proof family's break suffix, so the rule can build a boolean proof
    /// matching the family that fired.
    pub proof_break_suffix: Option<&'static str>,
    /// The proof family's inert suffix.
    pub proof_control_suffix: Option<&'static str>,
    /// The answer to the proof break half (an evidence exchange).
    pub evidence_break: Option<Seen>,
    /// The answer to the proof control half (an evidence exchange).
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

    /// The count of trailing bytes equal to `b` at the end of `value`.
    fn trailing(value: &str, b: u8) -> usize {
        value.bytes().rev().take_while(|&c| c == b).count()
    }

    /// A server that parses the value inside a quoted string: an odd number of
    /// trailing backslashes breaks the query and it errors; an even number is a
    /// literal backslash and it answers normally. The answer never echoes the
    /// value, so only the parsing can be the difference.
    fn parsing_server(value: &str) -> Seen {
        if trailing(value, b'\\') % 2 == 1 {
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
            if trailing(v, b'\\') % 2 == 1 {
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
        for opts in [
            Options::default(),
            Options {
                families: NARROWING,
                ..Options::default()
            },
        ] {
            let r = run("widget", opts, parsing_server);
            assert!(
                r.probes_sent <= Backslash::planned(opts),
                "{} sent, {} planned",
                r.probes_sent,
                Backslash::planned(opts)
            );
        }
    }

    #[test]
    fn a_difference_by_status_only_still_fires() {
        // The parse breaks into a 403 (a WAF or framework guard) rather than a
        // 500, with an otherwise identical body. A status change is a difference.
        let r = run("widget", Options::default(), |v| {
            if trailing(v, b'\\') % 2 == 1 {
                status(403, "Results: apple, pear, plum")
            } else {
                ok("Results: apple, pear, plum")
            }
        });
        assert!(r.signal, "{}", r.note);
    }

    // --- Context-narrowing families (BP3) -------------------------------------

    /// A single-quoted string parser: an odd number of trailing single quotes
    /// breaks it; a doubled (escaped) quote is inert. Backslashes still break
    /// it too (a backslash before the closing quote). It never echoes.
    fn single_quote_server(value: &str) -> Seen {
        let breaks = trailing(value, b'\\') % 2 == 1 || trailing(value, b'\'') % 2 == 1;
        if breaks {
            status(500, "SQL error: unterminated quoted string")
        } else {
            ok("Results: apple, pear, plum")
        }
    }

    #[test]
    fn a_narrowing_family_pins_the_class_and_raises_confidence() {
        let opts = Options {
            families: NARROWING,
            ..Options::default()
        };
        let r = run("widget", opts, single_quote_server);
        assert!(r.signal, "{}", r.note);
        assert!(r.confident, "a narrowing family must pin the class");
        assert!(r.families.contains(&"backslash"));
        assert!(r.families.contains(&"single-quote"));
        assert!(
            !r.families.contains(&"markup"),
            "a markup bracket must not break a quote parser"
        );
        assert!(r.note.contains("single-quoted"), "{}", r.note);
        // The payload is still the backslash pair, for the boolean proof.
        assert!(r.break_value.unwrap().ends_with('\\'));
    }

    #[test]
    fn the_core_alone_fires_without_narrowing_at_low() {
        // The same single-quote server, but only the core family is run (Low
        // strength): it still finds the injection, just without pinning it.
        let r = run("widget", Options::default(), single_quote_server);
        assert!(r.signal, "{}", r.note);
        assert!(!r.confident, "no narrowing family was run");
        assert_eq!(r.families, vec!["backslash"]);
    }

    /// A markup parser: a bare, unbalanced angle bracket breaks it; the entity
    /// form is inert. A backslash is just a literal here, so the backslash
    /// family does not fire — the markup family is what catches it, which is why
    /// every family runs independently.
    fn markup_server(value: &str) -> Seen {
        // The value lands inside markup; a raw `<` makes it malformed.
        if value.contains('<') {
            status(400, "Bad Request: malformed markup")
        } else {
            ok("<x y=\"stored\">ok</x>")
        }
    }

    #[test]
    fn the_markup_family_catches_a_context_the_backslash_misses() {
        let opts = Options {
            families: NARROWING,
            ..Options::default()
        };
        let r = run("widget", opts, markup_server);
        assert!(r.signal, "{}", r.note);
        assert!(r.families.contains(&"markup"));
        assert!(
            !r.families.contains(&"backslash"),
            "a backslash does not break markup"
        );
        assert!(r.confident, "markup narrows the class");
        assert!(r.note.contains("markup"), "{}", r.note);
        // With no backslash fire, the proof falls back to the markup family.
        assert_eq!(r.proof_break_suffix, Some("<"));
        assert!(r.break_value.unwrap().ends_with('<'));
    }

    #[test]
    fn a_quiet_endpoint_runs_every_family_once_and_fires_none() {
        // A pure echo: no family fires. Each family is still tried, but stops
        // after one non-firing round, so the cost is one pair per family.
        let opts = Options {
            families: NARROWING,
            ..Options::default()
        };
        let r = run("widget", opts, |v| {
            ok(&format!("You searched for {v}. 12 results."))
        });
        assert!(!r.signal, "{}", r.note);
        assert!(r.families.is_empty());
        // Baseline (2) + one pair (2) per family, no second round.
        assert_eq!(r.probes_sent, opts.baseline_samples + NARROWING.len() * 2);
    }
}
