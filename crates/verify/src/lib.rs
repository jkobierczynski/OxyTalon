//! Scanner verification: re-test a finding with fresh payloads against
//! controls before calling it real. No I/O.
//!
//! A [`Proof`] says what a finding rests on and how to re-test it. A
//! [`Verifier`] is a stepper like the miner's and the smuggler's: `step()`
//! hands out a [`Probe`] (what to send), the engine sends it through the
//! scope-checked connector and gives the answer back with `record()`, and
//! `outcome()` says what the re-test showed:
//!
//! - `confirmed`: an independent check reproduced it (a fresh payload
//!   behaved the same and the control did not);
//! - `reproduced`: the signal came back, but nothing independent checked it;
//! - `inconclusive`: the endpoint did not answer itself the same way, a
//!   request failed or the budget ran out (the finding keeps its tier);
//! - `refuted`: the control showed it too, or it did not come back.
//!
//! Verifiers only resend what the rule sent, with fresh canaries or
//! harmless variants. A probe names what to send ([`Send`]); building the
//! request (injecting at the insertion point, replacing a path segment) is
//! the engine's job, so this crate knows nothing of HTTP framing.

mod diff;
pub mod proof;
mod verifiers;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

pub use diff::{DIFFERS, Differential, KEEP_BODY, SAME, Seen};
pub use proof::{ComputeOp, Oracle, Proof, ProofKind, ProofStep, Role};

/// Requests a verifier may send by default.
pub const DEFAULT_MAX_REQUESTS: usize = 16;
/// Hard cap on a verifier's requests.
pub const MAX_REQUESTS: usize = 200;
/// Timing delays (seconds), shortest first.
pub const DEFAULT_DELAYS: [u64; 2] = [3, 6];

/// How hard a scan verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Nothing is verified.
    Off,
    /// One verification each.
    #[default]
    Standard,
    /// More rounds, both timing delays repeated, a fresh out-of-band payload.
    Thorough,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Off => "off",
            Level::Standard => "standard",
            Level::Thorough => "thorough",
        }
    }

    pub fn parse(s: &str) -> Result<Level, String> {
        match s {
            "off" => Ok(Level::Off),
            "standard" => Ok(Level::Standard),
            "thorough" => Ok(Level::Thorough),
            _ => Err(format!(
                "unknown verification level {s:?}; use off, standard or thorough"
            )),
        }
    }

    /// `standard` or `thorough` count.
    pub(crate) fn pick(self, standard: usize, thorough: usize) -> usize {
        if self == Level::Thorough {
            thorough
        } else {
            standard
        }
    }
}

/// What a re-test showed. The names match the store's verification outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Confirmed,
    Reproduced,
    Inconclusive,
    Refuted,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Confirmed => "confirmed",
            Verdict::Reproduced => "reproduced",
            Verdict::Inconclusive => "inconclusive",
            Verdict::Refuted => "refuted",
        }
    }
}

/// What to send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "send", rename_all = "snake_case")]
pub enum Send {
    /// The base request with `value` at the proof's insertion point. An
    /// `{oob}` in it is for the engine to replace with a fresh out-of-band
    /// payload (the probe's `oob` is set).
    Inject { value: String },
    /// The base request with the point's original value (or as captured,
    /// without a point).
    Original,
    /// The rule's attack request again, unchanged.
    Resend,
    /// The attack request with the last path segment replaced by `name`.
    Sibling { name: String },
}

/// One request to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub id: u32,
    pub role: Role,
    pub send: Send,
    /// The engine mints an out-of-band id for `{oob}` and reports whether a
    /// callback arrived (`Obs::callback`).
    pub oob: bool,
    /// Wait at least this long for the answer (timing probes).
    pub timeout_ms: Option<u64>,
    /// For flows and people: `timing 3s round 1`.
    pub note: String,
}

/// The answer to a probe.
#[derive(Debug, Clone, Copy, Default)]
pub struct Obs<'a> {
    /// `None`: no response.
    pub status: Option<u16>,
    pub head: &'a [u8],
    /// Decoded.
    pub body: &'a [u8],
    pub elapsed_ms: u64,
    /// The read timed out (for timing probes that is the delay, not a failure).
    pub timed_out: bool,
    /// Refused, failed to connect, connection lost.
    pub error: Option<&'a str>,
    /// For `oob` probes: whether a callback arrived.
    pub callback: Option<bool>,
}

/// The next thing to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    Send(Probe),
    /// Record the probe handed out before asking for another.
    Wait,
    Done,
}

/// What a verifier found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub verdict: Verdict,
    /// The proof kind that judged it (`reflection`, `generic`, ...).
    pub verifier: String,
    /// Why, in a line.
    pub note: String,
    /// Requests sent.
    pub requests: usize,
}

/// How a verifier runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    pub level: Level,
    /// At most [`MAX_REQUESTS`]; running out is `inconclusive`.
    pub max_requests: usize,
    /// Timing delays in seconds, at least one.
    pub delays: Vec<u64>,
    /// Seeds the canaries and numbers.
    pub seed: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            level: Level::Standard,
            max_requests: DEFAULT_MAX_REQUESTS,
            delays: DEFAULT_DELAYS.to_vec(),
            seed: 0x6f78_7665_7269_6679,
        }
    }
}

/// Re-tests one proof.
pub struct Verifier {
    machine: Box<dyn verifiers::Machine + std::marker::Send>,
    queue: VecDeque<Probe>,
    out: Option<u32>,
    seen: BTreeMap<u32, Seen>,
    next_id: u32,
    sent: usize,
    max: usize,
    rng: Rng,
    diff: Differential,
    done: Option<Outcome>,
}

impl Verifier {
    pub fn new(proof: &Proof, opts: &Options) -> Result<Verifier, String> {
        proof.check()?;
        if opts.delays.is_empty() || opts.delays.iter().any(|d| *d == 0 || *d > 60) {
            return Err("timing delays must be 1 to 60 seconds".into());
        }
        let machine = verifiers::machine(proof, opts)?;
        let done = (opts.level == Level::Off).then(|| Outcome {
            verdict: Verdict::Inconclusive,
            verifier: proof.kind.name().into(),
            note: "verification is off".into(),
            requests: 0,
        });
        Ok(Verifier {
            machine,
            queue: VecDeque::new(),
            out: None,
            seen: BTreeMap::new(),
            next_id: 1,
            sent: 0,
            max: opts.max_requests.clamp(1, MAX_REQUESTS),
            rng: Rng(opts.seed),
            diff: Differential::new(),
            done,
        })
    }

    /// Requests a verification of `proof` will send at most (for budgets and
    /// approvals).
    pub fn planned(proof: &Proof, opts: &Options) -> usize {
        if opts.level == Level::Off {
            return 0;
        }
        verifiers::planned(proof, opts).min(opts.max_requests.clamp(1, MAX_REQUESTS))
    }

    pub fn step(&mut self) -> Next {
        loop {
            if self.done.is_some() {
                return Next::Done;
            }
            if self.out.is_some() {
                return Next::Wait;
            }
            if let Some(p) = self.queue.pop_front() {
                if self.sent >= self.max {
                    self.finish(
                        Verdict::Inconclusive,
                        format!("the verification budget of {} requests ran out", self.max),
                    );
                    return Next::Done;
                }
                self.sent += 1;
                self.out = Some(p.id);
                return Next::Send(p);
            }
            let mut cx = verifiers::Cx {
                seen: &self.seen,
                queue: &mut self.queue,
                next_id: &mut self.next_id,
                rng: &mut self.rng,
                diff: &self.diff,
            };
            if let Some((verdict, note)) = self.machine.advance(&mut cx) {
                self.finish(verdict, note);
            } else if self.queue.is_empty() {
                // A machine that neither judges nor asks would loop forever.
                self.finish(Verdict::Inconclusive, "nothing left to check".into());
            }
        }
    }

    /// The answer to the probe last handed out. Other ids are ignored.
    pub fn record(&mut self, id: u32, obs: &Obs<'_>) {
        if self.out == Some(id) {
            self.out = None;
            self.seen.insert(id, Seen::from_obs(obs));
        }
    }

    /// The probe handed out was not sent (the engine refused it): stop.
    pub fn abort(&mut self, why: &str) {
        self.out = None;
        if self.done.is_none() {
            self.finish(Verdict::Inconclusive, why.to_string());
        }
    }

    /// The outcome once `step()` says `Done`.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.done.as_ref()
    }

    fn finish(&mut self, verdict: Verdict, note: String) {
        self.queue.clear();
        self.done = Some(Outcome {
            verdict,
            verifier: self.machine.name().into(),
            note,
            requests: self.sent,
        });
    }
}

/// splitmix64.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// `lo..=hi`.
    pub(crate) fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }

    /// Lower-case letters and digits, starting with a letter.
    pub(crate) fn word(&mut self, len: usize) -> String {
        const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        (0..len.max(1))
            .map(|i| {
                let n = if i == 0 { 26 } else { ALNUM.len() as u64 };
                ALNUM[(self.next() % n) as usize] as char
            })
            .collect()
    }

    /// A fresh canary: `oxv` and 8 letters and digits.
    pub(crate) fn canary(&mut self) -> String {
        format!("oxv{}", self.word(8))
    }
}
