//! The detection state machine.
//!
//! [`Smuggle`] is a stepper, like the miner's `Cache`: [`Smuggle::step`] hands
//! out a [`SmuggleProbe`] for the engine to run on a fresh connection,
//! [`Smuggle::record`] takes the answer, and [`Smuggle::report`] gives the
//! findings. It does no I/O and holds no sockets.
//!
//! For each technique it runs a **timing** probe first (safe, poisons
//! nothing). A delayed or absent response is a candidate; the machine then
//! runs a **differential** probe — an attack request and the attacker's own
//! follow-up — and compares the follow-up to the clean baseline. A difference
//! is re-checked `verify_rounds` more times; a technique is only reported
//! `confirmed` (high confidence) when every round reproduces it.

use oxytalon_compare::{Comparer, Options, Response, Verdict};
use oxytalon_model::{Confidence, Severity};
use serde::{Deserialize, Serialize};

use crate::h2::H2Request;
use crate::technique::Technique;

const MARK: &str = "oxs";

/// Framing and hop-by-hop headers the differential comparison must ignore.
///
/// A smuggling follow-up often differs from the clean baseline only in how the
/// connection was framed — `Transfer-Encoding: chunked` where the baseline sent
/// `Content-Length`, or a hop-by-hop header a proxy rewrote. With an identical
/// status and body that is not a desync, but `oxytalon_compare`'s default
/// `DYNAMIC_HEADERS` set does not list these (it lists `content-length`), so
/// the header diff alone would score [`Verdict::Different`] and, on a stable
/// single origin, confirm a false positive. The differential test judges a
/// desync from the status and body, so these headers are excluded. Names are
/// matched case-insensitively.
const IGNORED_DIFF_HEADERS: &[&str] = &[
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "proxy-connection",
    "te",
    "trailer",
];

/// The [`Comparer`] options for the differential follow-up comparison:
/// defaults plus [`IGNORED_DIFF_HEADERS`].
fn diff_options() -> Options {
    Options {
        ignore_headers: IGNORED_DIFF_HEADERS.iter().map(|h| h.to_string()).collect(),
        ..Options::default()
    }
}

/// A request for the engine to run. Every [`send`](Self::sends) is written to
/// one fresh connection, in order, **before any response is read** (a
/// write-batch/read-batch); then one response is read per send that asked for
/// one, in the same order. Writing the whole batch first is what makes a
/// differential test work: the attack can leave the back-end waiting for bytes
/// that only the follow-up supplies, so both must reach the server before the
/// scanner blocks on a response. No connection is reused across probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmuggleProbe {
    /// Pass it back to [`Smuggle::record`].
    pub id: u64,
    pub sends: Vec<Send>,
    /// A short note for the flow label.
    pub note: String,
    /// How long to wait for each awaited response, in milliseconds. A timing
    /// probe sets this short and treats a hang as the signal.
    pub read_timeout_ms: u64,
}

/// One request written to the connection. All of a probe's sends are written
/// first; afterwards one response is read for each send whose
/// [`read_response`](Self::read_response) is set, in send order.
///
/// An HTTP/1 send carries raw bytes in [`raw`](Self::raw). An HTTP/2-downgrade
/// send carries an [`H2Request`](Self::h2) instead; the engine runs it on a
/// fresh stream of the shared HTTP/2 connection and `raw` is unused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Send {
    pub raw: Vec<u8>,
    /// Read one response for this send (after the whole batch is written),
    /// within the probe timeout.
    pub read_response: bool,
    /// When set, this is an HTTP/2 request to run on its own stream.
    pub h2: Option<H2Request>,
}

impl Send {
    fn h1(raw: Vec<u8>, read_response: bool) -> Send {
        Send {
            raw,
            read_response,
            h2: None,
        }
    }

    fn h2(req: H2Request, read_response: bool) -> Send {
        Send {
            raw: Vec::new(),
            read_response,
            h2: Some(req),
        }
    }
}

/// The answer to a [`SmuggleProbe`]: one [`StepObs`] per send that asked for a
/// response, in order.
#[derive(Debug, Clone, Default)]
pub struct SmuggleObs {
    pub steps: Vec<StepObs>,
    /// A connection-level failure (connect, reset). Not a positive on its own.
    pub error: Option<String>,
    /// Scope refused the connection or a request; nothing reached the target.
    pub refused: bool,
}

/// What came back for one awaited response.
#[derive(Debug, Clone, Default)]
pub struct StepObs {
    pub status: Option<u16>,
    /// The response head (status line and headers) as HTTP/1 text.
    pub head: Vec<u8>,
    /// The decoded response body.
    pub body: Vec<u8>,
    pub elapsed_ms: u64,
    /// No response arrived within the timeout — the desync hang.
    pub timed_out: bool,
}

/// What to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmuggleStep {
    Send(SmuggleProbe),
    /// Waiting for the answer to the probe already handed out.
    Wait,
    Done,
}

/// A confirmed or possible desync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// The technique id (`cl.te`, `te.cl`, `te.te/space-before-colon`).
    pub technique: String,
    /// The human label (`CL.TE`).
    pub label: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// `timing`, `differential` or `timing+differential`.
    pub signal: String,
    pub detail: String,
    pub cwe: u32,
    /// Probe ids whose flows back the finding; the engine maps them to flows.
    pub evidence_probes: Vec<u64>,
    /// The attack request that proves it, for the report and re-sending.
    pub proof_request: Vec<u8>,
    /// How many differential rounds reproduced the result.
    pub verified_rounds: usize,
}

/// The scan result for one endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmuggleReport {
    pub findings: Vec<Finding>,
    pub requests: usize,
    pub baseline_ms: Option<u64>,
    /// Techniques actually tested before a stop/cap.
    pub tested: usize,
    /// Why the scan stopped early, if it did.
    pub stopped: Option<String>,
}

/// Tuning knobs. Defaults are conservative, to avoid false positives.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Timeout for a timing probe; a hang here is the signal.
    pub timing_timeout_ms: u64,
    /// Timeout for the differential probes' reads.
    pub diff_timeout_ms: u64,
    /// A response this many ms slower than the baseline counts as delayed.
    pub delay_margin_ms: u64,
    /// ...but never below this absolute delay (network jitter floor).
    pub min_delay_ms: u64,
    /// Extra differential rounds required after the first to confirm.
    pub verify_rounds: usize,
    /// Stop after this many requests.
    pub max_requests: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            timing_timeout_ms: 5_000,
            diff_timeout_ms: 10_000,
            delay_margin_ms: 3_000,
            min_delay_ms: 2_000,
            verify_rounds: 2,
            max_requests: 200,
        }
    }
}

struct Baseline {
    ms: u64,
    head: Vec<u8>,
    body: Vec<u8>,
}

/// What probe is outstanding.
enum Pending {
    Baseline,
    Control,
    Timing,
    Diff,
}

/// Per-technique progress carried between `step` and `record`.
#[derive(Default)]
struct Cur {
    delayed: bool,
    rounds_done: usize,
    /// Rounds that showed any trustworthy difference (strong or weak).
    rounds_positive: usize,
    /// Rounds whose difference was a *strong*, attributable desync signal: the
    /// attack request was accepted and the follow-up came back with a
    /// different, answered response. Only an all-strong result confirms.
    rounds_strong: usize,
    evidence: Vec<u64>,
    proof: Vec<u8>,
}

/// Why a differential round counted, if it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffSignal {
    /// No trustworthy difference.
    None,
    /// A difference consistent with a desync but not, on its own, proof that a
    /// smuggled request was processed: the follow-up merely hung, or the attack
    /// request was itself rejected (a direct framing error). Against a single
    /// origin these happen without any exploitable front-end/back-end desync,
    /// so they stay a candidate and never confirm.
    Weak,
    /// The attack request was accepted and the follow-up came back with a
    /// different, answered response — the smuggled bytes affected the next
    /// request. This is the signal a real desync reproduces.
    Strong,
}

pub struct Smuggle {
    host: String,
    target: String,
    scheme: String,
    canary: String,
    techniques: Vec<Technique>,
    limits: Limits,
    cmp: Comparer,

    next_id: u64,
    requests: usize,
    baseline: Option<Baseline>,
    /// A second clean request, on its own fresh connection, used to tell
    /// apart genuine desync from ordinary per-request variation (an echoed
    /// source port, timestamp, nonce or the like). If two clean responses
    /// already differ, a content difference in the follow-up cannot be
    /// trusted as a smuggling signal.
    control: Option<Baseline>,
    pending: Option<Pending>,
    ti: usize,
    cur: Cur,
    findings: Vec<Finding>,
    stopped: Option<String>,
    started_baseline: bool,
    started_control: bool,
    cur_timing_ran: bool,
}

impl Smuggle {
    /// A scan of one endpoint. `host` is the authority to send, `target` the
    /// request-target, `scheme` the URL scheme (used for the HTTP/2
    /// `:scheme` pseudo-header). `seed` fixes the canary so a run is
    /// reproducible. Every technique must share one protocol (all HTTP/1 or
    /// all HTTP/2-downgrade); the engine groups them that way.
    pub fn new(
        host: &str,
        target: &str,
        scheme: &str,
        techniques: Vec<Technique>,
        limits: Limits,
        seed: u64,
    ) -> Self {
        let canary = format!("{MARK}{:08x}", mix(seed));
        Smuggle {
            host: host.to_string(),
            target: target.to_string(),
            scheme: scheme.to_string(),
            canary,
            techniques,
            limits,
            cmp: Comparer::new(diff_options()).expect("default masks compile"),
            next_id: 1,
            requests: 0,
            baseline: None,
            control: None,
            pending: None,
            ti: 0,
            cur: Cur::default(),
            findings: Vec::new(),
            stopped: None,
            started_baseline: false,
            started_control: false,
            cur_timing_ran: false,
        }
    }

    pub fn report(&self) -> SmuggleReport {
        SmuggleReport {
            findings: self.findings.clone(),
            requests: self.requests,
            baseline_ms: self.baseline.as_ref().map(|b| b.ms),
            tested: self.ti.min(self.techniques.len()),
            stopped: self.stopped.clone(),
        }
    }

    fn id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn over_budget(&self) -> bool {
        self.requests >= self.limits.max_requests
    }

    /// The clean baseline/follow-up send, in the scan's protocol.
    fn clean_send(&self) -> Send {
        if self.techniques.first().is_some_and(|t| t.is_h2()) {
            let t = &self.techniques[0];
            Send::h2(t.h2_clean(&self.scheme, &self.host, &self.target), true)
        } else {
            Send::h1(
                crate::technique::clean_victim(&self.host, &self.target),
                true,
            )
        }
    }

    pub fn step(&mut self) -> SmuggleStep {
        if self.pending.is_some() {
            return SmuggleStep::Wait;
        }
        if self.stopped.is_some() {
            return SmuggleStep::Done;
        }

        // Baseline first.
        if !self.started_baseline {
            self.started_baseline = true;
            self.pending = Some(Pending::Baseline);
            let id = self.id();
            self.requests += 1;
            return SmuggleStep::Send(SmuggleProbe {
                id,
                sends: vec![self.clean_send()],
                note: "baseline".into(),
                read_timeout_ms: self.limits.diff_timeout_ms,
            });
        }
        // Can't test without a baseline response.
        if self.baseline.is_none() {
            self.stopped
                .get_or_insert_with(|| "no baseline response; cannot test".into());
            return SmuggleStep::Done;
        }

        // A second clean request, to learn this endpoint's ordinary
        // per-request variation before any attack. Two clean responses that
        // already differ (an echoed source port, timestamp or nonce) mean a
        // content difference in a follow-up is not, on its own, a desync.
        if !self.started_control {
            self.started_control = true;
            self.pending = Some(Pending::Control);
            let id = self.id();
            self.requests += 1;
            return SmuggleStep::Send(SmuggleProbe {
                id,
                sends: vec![self.clean_send()],
                note: "control".into(),
                read_timeout_ms: self.limits.diff_timeout_ms,
            });
        }

        loop {
            if self.ti >= self.techniques.len() {
                return SmuggleStep::Done;
            }
            if self.over_budget() {
                self.stopped
                    .get_or_insert_with(|| "request cap reached".into());
                return SmuggleStep::Done;
            }
            let technique = self.techniques[self.ti].clone();

            // Timing probe first, once per technique. A differential-only
            // technique (CL.0) has no timing hang, so skip straight to the
            // differential rounds without sending or counting a timing probe.
            if !self.cur_timing_ran {
                if !technique.probes_timing() {
                    self.cur_timing_ran = true;
                    self.cur.delayed = true;
                } else {
                    let id = self.id();
                    self.requests += 1;
                    self.cur.evidence.push(id);
                    self.pending = Some(Pending::Timing);
                    let send = if technique.is_h2() {
                        Send::h2(
                            technique.h2_timing(
                                &self.scheme,
                                &self.host,
                                &self.target,
                                &self.canary,
                            ),
                            true,
                        )
                    } else {
                        Send::h1(technique.timing_request(&self.host, &self.target), true)
                    };
                    return SmuggleStep::Send(SmuggleProbe {
                        id,
                        sends: vec![send],
                        note: format!("{} timing", technique.id()),
                        read_timeout_ms: self.limits.timing_timeout_ms,
                    });
                }
            }

            // Not delayed: nothing more to do for this technique.
            if !self.cur.delayed {
                self.advance();
                continue;
            }

            // Differential rounds.
            if self.cur.rounds_done <= self.limits.verify_rounds {
                let id = self.id();
                self.requests += 2;
                self.cur.evidence.push(id);
                self.pending = Some(Pending::Diff);
                let sends = if technique.is_h2() {
                    let (attack, victim) = technique.h2_differential(
                        &self.scheme,
                        &self.host,
                        &self.target,
                        &self.canary,
                    );
                    self.cur.proof = h2_proof(&attack);
                    vec![Send::h2(attack, true), Send::h2(victim, true)]
                } else {
                    let (attack, victim) =
                        technique.differential(&self.host, &self.target, &self.canary);
                    self.cur.proof = attack.clone();
                    vec![Send::h1(attack, true), Send::h1(victim, true)]
                };
                return SmuggleStep::Send(SmuggleProbe {
                    id,
                    sends,
                    note: format!(
                        "{} differential round {}",
                        technique.id(),
                        self.cur.rounds_done
                    ),
                    read_timeout_ms: self.limits.diff_timeout_ms,
                });
            }

            // All rounds done: decide and move on.
            self.finish_technique(&technique);
            self.advance();
        }
    }

    pub fn record(&mut self, id: u64, obs: &SmuggleObs) {
        match self.pending.take() {
            Some(Pending::Baseline) => {
                let _ = id;
                if let Some(s) = obs.steps.first()
                    && !s.timed_out
                    && s.status.is_some()
                {
                    self.baseline = Some(Baseline {
                        ms: s.elapsed_ms,
                        head: s.head.clone(),
                        body: s.body.clone(),
                    });
                }
            }
            Some(Pending::Control) => {
                let _ = id;
                if let Some(s) = obs.steps.first()
                    && !s.timed_out
                    && s.status.is_some()
                {
                    self.control = Some(Baseline {
                        ms: s.elapsed_ms,
                        head: s.head.clone(),
                        body: s.body.clone(),
                    });
                }
            }
            Some(Pending::Timing) => {
                self.cur_timing_ran = true;
                self.cur.delayed = self.is_delayed(obs);
            }
            Some(Pending::Diff) => {
                self.cur.rounds_done += 1;
                match self.diff_signal(obs) {
                    DiffSignal::Strong => {
                        self.cur.rounds_positive += 1;
                        self.cur.rounds_strong += 1;
                    }
                    DiffSignal::Weak => self.cur.rounds_positive += 1,
                    DiffSignal::None => {}
                }
            }
            None => {}
        }
    }

    /// A timing probe is delayed when it hung, or came back far slower than
    /// the baseline.
    fn is_delayed(&self, obs: &SmuggleObs) -> bool {
        if obs.refused || obs.error.is_some() {
            return false;
        }
        let Some(s) = obs.steps.first() else {
            return false;
        };
        if s.timed_out {
            return true;
        }
        let base = self.baseline.as_ref().map(|b| b.ms).unwrap_or(0);
        let threshold = base
            .saturating_add(self.limits.delay_margin_ms)
            .max(self.limits.min_delay_ms);
        s.elapsed_ms >= threshold
    }

    /// The two clean responses (baseline and control) agree, so this
    /// endpoint does not vary its content from one request to the next. Only
    /// then can a content difference in a follow-up be trusted as a desync
    /// signal rather than ordinary per-request variation (an echoed source
    /// port, timestamp or nonce). Missing control (its request failed) is
    /// treated as unstable, which is the conservative choice.
    fn endpoint_stable(&self) -> bool {
        let (Some(base), Some(ctrl)) = (self.baseline.as_ref(), self.control.as_ref()) else {
            return false;
        };
        let a = Response {
            status: status_of(&base.head),
            head: &base.head,
            body: &base.body,
            time_ms: None,
        };
        let b = Response {
            status: status_of(&ctrl.head),
            head: &ctrl.head,
            body: &ctrl.body,
            time_ms: None,
        };
        self.cmp.compare(&a, &b).verdict != Verdict::Different
    }

    /// Classify a differential round. A follow-up that shows a *trustworthy*
    /// sign of a smuggled request (a status change when the clean responses
    /// agree on status, or a content difference on an endpoint whose two clean
    /// responses did not) is a difference; it is **strong** — the signal a
    /// real desync reproduces — only when the attack request was itself
    /// accepted and the follow-up came back with an answered response. A hung
    /// follow-up, or one that differs only because the attack request was
    /// rejected outright, is a **weak** candidate: against a single origin
    /// (`phpinfo.php` echoing `REMOTE_PORT`, a server that errors on or hangs
    /// over the malformed request) these happen with no exploitable
    /// front-end/back-end desync, so they must not confirm — that was the
    /// source of the confirmed-High false positives on ordinary servers.
    fn diff_signal(&self, obs: &SmuggleObs) -> DiffSignal {
        if obs.refused || obs.error.is_some() {
            return DiffSignal::None;
        }
        let Some(victim) = obs.steps.last() else {
            return DiffSignal::None;
        };
        // A hang on the follow-up is consistent with a desync, but also with
        // the attack simply leaving the connection waiting for more of its own
        // body. Without an answered, attributable response it is only a
        // candidate, never a confirmation.
        if victim.timed_out {
            return DiffSignal::Weak;
        }
        // No response at all for the follow-up (the connection closed before
        // answering it) is not a desync differential — only a hung or a
        // genuinely different response is. Treating an empty step as
        // "different from the baseline" would be a false positive on a server
        // that simply closes the connection.
        if victim.status.is_none() {
            return DiffSignal::None;
        }
        let Some(base) = self.baseline.as_ref() else {
            return DiffSignal::None;
        };
        let base_status = status_of(&base.head);
        // A status-code change is a reliable signal, but only when the two
        // clean responses themselves agree on status: a server that returns
        // varying statuses clean-to-clean gives us no fixed point to compare
        // against.
        let clean_status_agree = self
            .control
            .as_ref()
            .is_some_and(|c| status_of(&c.head) == base_status);
        let answered_different = if clean_status_agree && victim.status != base_status {
            true
        } else if !self.endpoint_stable() {
            // A content difference counts only when the endpoint is stable
            // clean-to-clean; otherwise the difference is ordinary variation.
            false
        } else {
            let a = Response {
                status: base_status,
                head: &base.head,
                body: &base.body,
                time_ms: None,
            };
            let b = Response {
                status: victim.status,
                head: &victim.head,
                body: &victim.body,
                time_ms: None,
            };
            self.cmp.compare(&a, &b).verdict == Verdict::Different
        };
        if !answered_different {
            return DiffSignal::None;
        }
        // The follow-up came back different. A genuine front-end/back-end
        // desync accepts the attack (the front-end forwards a complete, valid
        // request) and corrupts only the follow-up. If the attack request was
        // itself rejected — a direct framing error, no response, or a hang —
        // the malformed request never passed a front-end, so its body cannot
        // have poisoned a later request: a single-origin artifact, not a
        // confirmed desync.
        if self.attack_accepted(obs) {
            DiffSignal::Strong
        } else {
            DiffSignal::Weak
        }
    }

    /// Whether the attack request (the first awaited response of a
    /// differential probe) was accepted rather than rejected outright. A real
    /// desync's front-end answers it normally; a direct framing rejection, a
    /// hang or no response means the malformed request got no further than the
    /// first hop.
    fn attack_accepted(&self, obs: &SmuggleObs) -> bool {
        // The attack is the first awaited response, the follow-up the last;
        // both are read, so a differential probe has at least two steps.
        if obs.steps.len() < 2 {
            return false;
        }
        let attack = &obs.steps[0];
        if attack.timed_out {
            return false;
        }
        let Some(status) = attack.status else {
            return false;
        };
        // Framing / bad-request rejections: the attack did not pass a hop that
        // would forward its body to a back-end.
        !matches!(status, 400 | 411 | 413 | 414 | 421 | 431 | 501 | 505)
    }

    fn finish_technique(&mut self, technique: &Technique) {
        let strong = self.cur.rounds_strong;
        let positive = self.cur.rounds_positive;
        let done = self.cur.rounds_done;
        if done > 0 && strong == done {
            // Every round reproduced an attributable, attack-accepted desync:
            // confirmed.
            let detail = format!(
                "{} confirmed: {} in all {done} verification rounds",
                technique.label(),
                technique.mechanism(),
            );
            self.findings.push(Finding {
                technique: technique.id(),
                label: technique.label().into(),
                severity: Severity::High,
                confidence: Confidence::High,
                signal: technique.signal().into(),
                detail,
                cwe: technique.cwe(),
                evidence_probes: self.cur.evidence.clone(),
                proof_request: self.cur.proof.clone(),
                verified_rounds: done,
            });
        } else if positive > 0 {
            // A difference appeared, but not an attributable desync in every
            // round: it did not reproduce every time, or the signal was only a
            // hang or a rejected attack (a single-origin artifact). Possible,
            // not confirmed — it needs manual review.
            let detail = if positive == done {
                format!(
                    "{} possible: a differential response reproduced in all {done} rounds but \
                     was not an attributable desync (the follow-up hung, or the attack request \
                     was rejected rather than forwarded); confirm by hand before reporting",
                    technique.label()
                )
            } else {
                format!(
                    "{} possible: a differential response appeared in {positive} of {done} \
                     rounds but did not reproduce every time",
                    technique.label()
                )
            };
            self.findings.push(Finding {
                technique: technique.id(),
                label: technique.label().into(),
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                signal: technique.signal().into(),
                detail,
                cwe: technique.cwe(),
                evidence_probes: self.cur.evidence.clone(),
                proof_request: self.cur.proof.clone(),
                verified_rounds: positive,
            });
        } else if !technique.probes_timing() {
            // Differential-only technique with no reproduced difference: there
            // is no timing signal to fall back on, so raise nothing.
        } else {
            // Delayed, but no differential reproduced: timing only.
            self.findings.push(Finding {
                technique: technique.id(),
                label: technique.label().into(),
                severity: Severity::Low,
                confidence: Confidence::Low,
                signal: "timing".into(),
                detail: format!(
                    "{} timing anomaly: the probe was delayed but no differential response \
                     could be reproduced; confirm manually",
                    technique.label()
                ),
                cwe: technique.cwe(),
                evidence_probes: self.cur.evidence.clone(),
                proof_request: self.cur.proof.clone(),
                verified_rounds: 0,
            });
        }
    }

    fn advance(&mut self) {
        self.ti += 1;
        self.cur = Cur::default();
        self.cur_timing_ran = false;
    }
}

/// A readable proof of an HTTP/2 attack request: its rendered head and body.
fn h2_proof(req: &H2Request) -> Vec<u8> {
    let mut out = req.render_head();
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.body);
    out
}

/// splitmix64 step, for a deterministic canary.
fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Parse the status code from a response head.
fn status_of(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    line.split(' ').nth(1)?.parse().ok()
}
