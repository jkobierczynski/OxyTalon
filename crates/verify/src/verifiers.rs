//! One verifier per proof kind. Each is a small state machine: `advance`
//! queues the next batch of probes, or judges what was recorded.

use std::collections::{BTreeMap, VecDeque};

use regex::Regex;

use crate::proof::{ComputeOp, Proof, ProofKind, Role, delayed, regex, render};
use crate::{Differential, Options, Probe, Rng, Seen, Send, Verdict};

/// Extra wait for a timing probe, above its delay.
const TIMING_SLACK_MS: u64 = 10_000;

pub(crate) struct Cx<'a> {
    pub seen: &'a BTreeMap<u32, Seen>,
    pub queue: &'a mut VecDeque<Probe>,
    pub next_id: &'a mut u32,
    pub rng: &'a mut Rng,
    pub diff: &'a Differential,
}

impl Cx<'_> {
    fn push(&mut self, role: Role, send: Send, note: String) -> u32 {
        self.push_with(role, send, note, false, None)
    }

    fn push_with(
        &mut self,
        role: Role,
        send: Send,
        note: String,
        oob: bool,
        timeout_ms: Option<u64>,
    ) -> u32 {
        let id = *self.next_id;
        *self.next_id += 1;
        self.queue.push_back(Probe {
            id,
            role,
            send,
            oob,
            timeout_ms,
            note,
        });
        id
    }

    fn get(&self, id: u32) -> &Seen {
        static NONE: Seen = Seen {
            status: None,
            head: String::new(),
            body: String::new(),
            elapsed_ms: 0,
            timed_out: false,
            error: None,
            callback: None,
        };
        self.seen.get(&id).unwrap_or(&NONE)
    }

    /// The first of `ids` that did not answer, with why.
    fn failed(&self, ids: &[u32]) -> Option<String> {
        ids.iter().map(|id| self.get(*id)).find_map(|s| {
            if s.answered() {
                None
            } else if let Some(e) = &s.error {
                Some(format!("a request failed: {e}"))
            } else if s.timed_out {
                Some("a request timed out".into())
            } else {
                Some("a request got no response".into())
            }
        })
    }
}

type Judged = Option<(Verdict, String)>;

pub(crate) trait Machine {
    fn name(&self) -> &'static str;
    /// Queue probes (return `None`) or judge.
    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged;
}

pub(crate) fn machine(
    proof: &Proof,
    opts: &Options,
) -> Result<Box<dyn Machine + std::marker::Send>, String> {
    let level = opts.level;
    Ok(match &proof.kind {
        ProofKind::Reflection {
            template,
            marker,
            stored,
        } => Box::new(Reflection {
            template: template.clone(),
            marker: marker.clone(),
            stored: *stored,
            rounds: level.pick(1, 2),
            sent: Vec::new(),
            probes: Vec::new(),
        }),
        ProofKind::Error { signatures } => Box::new(ErrorSig {
            payload: proof.payload.clone().unwrap_or_default(),
            signatures: signatures
                .iter()
                .map(|s| regex(s))
                .collect::<Result<_, _>>()?,
            attacks: level.pick(2, 3),
            benign: level.pick(1, 2),
            probes: None,
        }),
        ProofKind::Boolean {
            true_template,
            false_template,
        } => Box::new(Boolean {
            t: true_template.clone(),
            f: false_template.clone(),
            rounds: level.pick(3, 5),
            baselines: Vec::new(),
            pairs: Vec::new(),
        }),
        ProofKind::Timing { template } => Box::new(Timing {
            template: template.clone(),
            delays: opts.delays.clone(),
            repeats: level.pick(1, 2),
            control: None,
            pairs: Vec::new(),
        }),
        ProofKind::Oob { template } => Box::new(Oob {
            template: template.clone(),
            seen: proof.oob_seen,
            fresh: level == crate::Level::Thorough || !proof.oob_seen,
            probe: None,
        }),
        ProofKind::Content { signature } => {
            let target = proof.target.clone().unwrap_or_default();
            Box::new(Content {
                signature: regex(signature)?,
                names: oxytalon_compare::notfound::target_names(&target),
                last: target
                    .split(['?', '#'])
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_string(),
                resends: level.pick(1, 2),
                siblings: level.pick(2, 3),
                probes: None,
            })
        }
        ProofKind::Disclosure => {
            let target = proof.target.clone().unwrap_or_default();
            Box::new(Disclosure {
                names: oxytalon_compare::notfound::target_names(&target),
                last: target
                    .split(['?', '#'])
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_string(),
                resends: level.pick(1, 2),
                siblings: level.pick(2, 3),
                probes: None,
            })
        }
        ProofKind::Computed {
            template,
            op,
            delimiter,
        } => Box::new(Computed {
            template: template.clone(),
            op: *op,
            delimiter: delimiter.clone(),
            rounds: level.pick(2, 3),
            probes: Vec::new(),
        }),
        ProofKind::Generic => Box::new(Generic {
            evidence: proof.evidence_pattern(),
            resends: level.pick(2, 3),
            controls: level.pick(1, 2),
            probes: None,
        }),
    })
}

/// The most requests a verification sends.
pub(crate) fn planned(proof: &Proof, opts: &Options) -> usize {
    let l = opts.level;
    match &proof.kind {
        ProofKind::Reflection { stored, .. } => l.pick(1, 2) * if *stored { 2 } else { 1 },
        ProofKind::Error { .. } => 1 + l.pick(2, 3) + l.pick(1, 2),
        ProofKind::Boolean { .. } => 2 + 2 * l.pick(3, 5),
        ProofKind::Timing { .. } => 1 + 2 * opts.delays.len() * l.pick(1, 2),
        ProofKind::Oob { .. } => usize::from(l == crate::Level::Thorough || !proof.oob_seen),
        ProofKind::Content { .. } => l.pick(1, 2) + l.pick(2, 3),
        ProofKind::Disclosure => l.pick(1, 2) + l.pick(2, 3),
        ProofKind::Computed { .. } => l.pick(2, 3),
        ProofKind::Generic => {
            if proof.evidence_pattern().is_some() {
                l.pick(2, 3) + l.pick(1, 2)
            } else {
                0
            }
        }
    }
}

/// A fresh canary in the payload's shape must come back unescaped: in the
/// answer to the injection (head or body, so a value reflected into a
/// response header confirms too), or for a stored value in the page
/// requested again with the original value right after it.
struct Reflection {
    template: String,
    marker: String,
    stored: bool,
    rounds: usize,
    /// Every request sent (injections and the pages asked for again).
    sent: Vec<u32>,
    /// (probe, the marker it must bring back)
    probes: Vec<(u32, String)>,
}

impl Machine for Reflection {
    fn name(&self) -> &'static str {
        "reflection"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        if self.probes.is_empty() {
            for r in 0..self.rounds {
                let c = cx.rng.canary();
                let value = render(&self.template, &[("canary", &c)]);
                let marker = render(&self.marker, &[("canary", &c)]);
                let id = cx.push(
                    Role::Confirm,
                    Send::Inject { value },
                    format!("reflection round {}", r + 1),
                );
                self.sent.push(id);
                // The page asked for again: where a stored value shows.
                let id = if self.stored {
                    cx.push(
                        Role::Confirm,
                        Send::Original,
                        format!("stored round {}: page again", r + 1),
                    )
                } else {
                    id
                };
                if self.stored {
                    self.sent.push(id);
                }
                self.probes.push((id, marker));
            }
            return None;
        }
        let ids = self.sent.clone();
        let back = self
            .probes
            .iter()
            .filter(|(id, m)| {
                let s = cx.get(*id);
                s.body.contains(m.as_str()) || s.head.contains(m.as_str())
            })
            .count();
        if back == self.probes.len() {
            return Some((
                Verdict::Confirmed,
                format!("a fresh canary came back unescaped in {back} of {back} rounds",),
            ));
        }
        if let Some(why) = cx.failed(&ids) {
            return Some((Verdict::Inconclusive, why));
        }
        if back == 0 {
            Some((
                Verdict::Refuted,
                "a fresh payload of the same shape did not come back unescaped".into(),
            ))
        } else {
            Some((
                Verdict::Inconclusive,
                format!(
                    "a fresh canary came back in {back} of {} rounds",
                    self.probes.len()
                ),
            ))
        }
    }
}

/// The error shows for the payload every time and never for a benign value
/// of the same length or the baseline.
struct ErrorSig {
    payload: String,
    signatures: Vec<Regex>,
    attacks: usize,
    benign: usize,
    /// (baseline, attacks, benign)
    probes: Option<(u32, Vec<u32>, Vec<u32>)>,
}

impl ErrorSig {
    fn hit(&self, s: &Seen) -> bool {
        self.signatures.iter().any(|re| s.matches(re))
    }
}

impl Machine for ErrorSig {
    fn name(&self) -> &'static str {
        "error"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        let Some((base, attacks, benign)) = &self.probes else {
            let base = cx.push(Role::Baseline, Send::Original, "error baseline".into());
            let attacks = (0..self.attacks)
                .map(|r| {
                    cx.push(
                        Role::Confirm,
                        Send::Inject {
                            value: self.payload.clone(),
                        },
                        format!("error attack {}", r + 1),
                    )
                })
                .collect();
            let len = self.payload.chars().count();
            let benign = (0..self.benign)
                .map(|r| {
                    let value = cx.rng.word(len);
                    cx.push(
                        Role::Control,
                        Send::Inject { value },
                        format!("error benign value {}", r + 1),
                    )
                })
                .collect();
            self.probes = Some((base, attacks, benign));
            return None;
        };
        let mut all = vec![*base];
        all.extend(attacks);
        all.extend(benign);
        if let Some(why) = cx.failed(&all) {
            return Some((Verdict::Inconclusive, why));
        }
        if self.hit(cx.get(*base)) {
            return Some((
                Verdict::Refuted,
                "the error shows without the payload (baseline)".into(),
            ));
        }
        if benign.iter().any(|id| self.hit(cx.get(*id))) {
            return Some((
                Verdict::Refuted,
                "a benign value of the same length shows the error too".into(),
            ));
        }
        let hits = attacks.iter().filter(|id| self.hit(cx.get(**id))).count();
        // A filter that blocks the payload with an error page naming the
        // attack ("SQL syntax is not permitted") is not the error itself.
        if hits > 0
            && attacks
                .iter()
                .all(|id| matches!(cx.get(*id).status, Some(403 | 406 | 418 | 429)))
        {
            return Some((
                Verdict::Inconclusive,
                format!(
                    "the payload was blocked ({}): the page may be a filter's, not the error itself",
                    cx.get(attacks[0]).status.unwrap_or(0)
                ),
            ));
        }
        Some(if hits == attacks.len() {
            (
                Verdict::Confirmed,
                format!("the error came back {hits} of {hits} times and never without the payload"),
            )
        } else if hits == 0 {
            (
                Verdict::Refuted,
                "the error did not come back for the payload".into(),
            )
        } else {
            (
                Verdict::Inconclusive,
                format!("the error came back {hits} of {} times", attacks.len()),
            )
        })
    }
}

/// True conditions answer like the baseline, false ones do not, every round.
struct Boolean {
    t: String,
    f: String,
    rounds: usize,
    baselines: Vec<u32>,
    /// (true probe, false probe, the values injected)
    pairs: Vec<(u32, u32, Vec<String>)>,
}

impl Machine for Boolean {
    fn name(&self) -> &'static str {
        "boolean"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        if self.baselines.is_empty() {
            for r in 0..2 {
                let id = cx.push(
                    Role::Baseline,
                    Send::Original,
                    format!("boolean baseline {}", r + 1),
                );
                self.baselines.push(id);
            }
            return None;
        }
        if self.pairs.is_empty() {
            if let Some(why) = cx.failed(&self.baselines) {
                return Some((Verdict::Inconclusive, why));
            }
            let b: Vec<&Seen> = self.baselines.iter().map(|id| cx.get(*id)).collect();
            if !cx.diff.stable(&b, &[] as &[&str]) {
                return Some((
                    Verdict::Inconclusive,
                    "the endpoint does not answer the same request the same way twice".into(),
                ));
            }
            for r in 0..self.rounds {
                let a = cx.rng.range(10, 9999);
                let b = a + cx.rng.range(1, 9);
                let (sa, sb) = (a.to_string(), b.to_string());
                let tv = render(&self.t, &[("a", &sa), ("b", &sa)]);
                let fv = render(&self.f, &[("a", &sa), ("b", &sb)]);
                let names = vec![tv.clone(), fv.clone()];
                let ti = cx.push(
                    Role::Confirm,
                    Send::Inject { value: tv },
                    format!("boolean round {} true", r + 1),
                );
                let fi = cx.push(
                    Role::Confirm,
                    Send::Inject { value: fv },
                    format!("boolean round {} false", r + 1),
                );
                self.pairs.push((ti, fi, names));
            }
            return None;
        }
        let ids: Vec<u32> = self.pairs.iter().flat_map(|p| [p.0, p.1]).collect();
        if let Some(why) = cx.failed(&ids) {
            return Some((Verdict::Inconclusive, why));
        }
        let base = cx.get(self.baselines[0]);
        let good = self
            .pairs
            .iter()
            .filter(|(t, f, names)| {
                let (t, f) = (cx.get(*t), cx.get(*f));
                cx.diff.same(t, base, names)
                    && cx.diff.differs(f, base, names)
                    && cx.diff.differs(f, t, names)
            })
            .count();
        let n = self.pairs.len();
        Some(if good == n {
            (
                Verdict::Confirmed,
                format!(
                    "true conditions matched the baseline and false ones differed in {n} of {n} rounds"
                ),
            )
        } else if good == 0 {
            (
                Verdict::Refuted,
                "true and false conditions did not answer differently".into(),
            )
        } else {
            (
                Verdict::Inconclusive,
                format!("the conditions answered as expected in {good} of {n} rounds"),
            )
        })
    }
}

/// Each delay slows the answer by about that long; the control stays fast.
struct Timing {
    template: String,
    delays: Vec<u64>,
    repeats: usize,
    control: Option<u32>,
    /// (delay in seconds, slow probe, control probe)
    pairs: Vec<(u64, u32, u32)>,
}

impl Machine for Timing {
    fn name(&self) -> &'static str {
        "timing"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        let min_ms = self.delays.iter().min().copied().unwrap_or(1) * 1000;
        let Some(control) = self.control else {
            self.control = Some(cx.push(Role::Control, Send::Original, "timing control".into()));
            return None;
        };
        if self.pairs.is_empty() {
            let c = cx.get(control);
            if c.timed_out || c.elapsed_ms >= min_ms {
                return Some((
                    Verdict::Refuted,
                    format!(
                        "the endpoint takes {} ms without the payload, as long as the delay",
                        c.elapsed_ms
                    ),
                ));
            }
            if let Some(why) = cx.failed(&[control]) {
                return Some((Verdict::Inconclusive, why));
            }
            let mut delays = self.delays.clone();
            delays.sort_unstable();
            for r in 0..self.repeats {
                for d in &delays {
                    let value = delayed(&self.template, *d);
                    let slow = cx.push_with(
                        Role::Confirm,
                        Send::Inject { value },
                        format!("timing {d}s round {}", r + 1),
                        false,
                        Some(d * 1000 + TIMING_SLACK_MS),
                    );
                    let ctl = cx.push(
                        Role::Control,
                        Send::Original,
                        format!("timing control after {d}s round {}", r + 1),
                    );
                    self.pairs.push((*d, slow, ctl));
                }
            }
            return None;
        }
        // A timeout is the delay working, not a failure; other errors are.
        for (_, s, c) in &self.pairs {
            for id in [s, c] {
                if let Some(e) = &cx.get(*id).error {
                    return Some((Verdict::Inconclusive, format!("a request failed: {e}")));
                }
            }
        }
        let ms = |s: &Seen, d: u64| {
            if s.timed_out {
                s.elapsed_ms.max(d * 1000)
            } else {
                s.elapsed_ms
            }
        };
        let mut good = 0;
        let mut slow_controls = 0;
        let mut never_slow = true;
        let mut avg: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        for (d, s, c) in &self.pairs {
            let dm = d * 1000;
            let (sm, cm) = (ms(cx.get(*s), *d), ms(cx.get(*c), *d));
            if cm >= dm {
                slow_controls += 1;
            }
            if sm >= dm * 9 / 10 {
                never_slow = false;
            }
            if cm < dm && sm >= dm * 9 / 10 && sm.saturating_sub(cm) >= dm / 2 {
                good += 1;
            }
            let e = avg.entry(*d).or_default();
            e.0 += sm;
            e.1 += 1;
        }
        let n = self.pairs.len();
        if slow_controls == n {
            return Some((
                Verdict::Refuted,
                "the control was as slow as the delayed request".into(),
            ));
        }
        // A filter that turned a payload away says nothing about the delay.
        let blocked = |s: &Seen| matches!(s.status, Some(403 | 406 | 418 | 429));
        if self.pairs.iter().any(|(d, s, c)| {
            let (slow, control) = (cx.get(*s), cx.get(*c));
            blocked(slow) && !blocked(control) && ms(slow, *d) < d * 900
        }) {
            return Some((
                Verdict::Inconclusive,
                "a delayed request was blocked, so the delay could not be measured".into(),
            ));
        }
        if never_slow {
            return Some((
                Verdict::Refuted,
                "the requested delay did not slow the answer".into(),
            ));
        }
        // The longest delay must be slower than the shortest by about the
        // difference, so a server that is merely slow on odd input is not
        // taken for one that sleeps.
        let scales = match (avg.first_key_value(), avg.last_key_value()) {
            (Some((lo, (ls, ln))), Some((hi, (hs, hn)))) if hi > lo => {
                (hs / hn).saturating_sub(ls / ln) >= (hi - lo) * 1000 / 2
            }
            _ => true,
        };
        Some(if good == n && scales {
            (
                Verdict::Confirmed,
                format!(
                    "each delay ({}) slowed the answer by about that long and the control stayed fast",
                    avg.keys()
                        .map(|d| format!("{d}s"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        } else if good == n {
            (
                Verdict::Inconclusive,
                "the answer was slow, but a longer delay did not make it slower".into(),
            )
        } else {
            (
                Verdict::Inconclusive,
                format!("the delay showed in {good} of {n} requests"),
            )
        })
    }
}

/// A callback is proof; `thorough` asks a fresh payload to call back too.
struct Oob {
    template: String,
    seen: bool,
    fresh: bool,
    probe: Option<u32>,
}

impl Machine for Oob {
    fn name(&self) -> &'static str {
        "oob"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        if !self.fresh {
            return Some((
                Verdict::Confirmed,
                "an out-of-band callback arrived for the payload".into(),
            ));
        }
        let Some(id) = self.probe else {
            self.probe = Some(cx.push_with(
                Role::Confirm,
                Send::Inject {
                    value: self.template.clone(),
                },
                "out-of-band payload".into(),
                true,
                None,
            ));
            return None;
        };
        let s = cx.get(id);
        Some(match (s.callback, self.seen) {
            (Some(true), _) => (
                Verdict::Confirmed,
                "a fresh out-of-band payload called back".into(),
            ),
            (_, true) => (
                Verdict::Reproduced,
                "the original callback stands; the fresh payload's has not arrived".into(),
            ),
            (_, false) => (
                Verdict::Inconclusive,
                "no callback arrived (callbacks can be late)".into(),
            ),
        })
    }
}

/// Re-fetches, and random sibling names with their probes.
type ContentProbes = (Vec<u32>, Vec<(u32, String)>);

/// The content is still there, and random sibling names answer otherwise.
struct Content {
    signature: Regex,
    names: Vec<String>,
    last: String,
    resends: usize,
    siblings: usize,
    probes: Option<ContentProbes>,
}

impl Content {
    /// A random name with the target's extension.
    fn sibling(&self, rng: &mut Rng) -> String {
        let ext = self.last.rsplit_once('.').map(|(_, e)| e).filter(|e| {
            !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        match ext {
            Some(e) => format!("{}.{e}", rng.canary()),
            None => rng.canary(),
        }
    }
}

impl Machine for Content {
    fn name(&self) -> &'static str {
        "content"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        let Some((resends, siblings)) = &self.probes else {
            let resends = (0..self.resends)
                .map(|r| {
                    cx.push(
                        Role::Confirm,
                        Send::Resend,
                        format!("content re-fetch {}", r + 1),
                    )
                })
                .collect();
            let siblings = (0..self.siblings)
                .map(|r| {
                    let name = self.sibling(cx.rng);
                    let id = cx.push(
                        Role::Control,
                        Send::Sibling { name: name.clone() },
                        format!("content random sibling {}", r + 1),
                    );
                    (id, name)
                })
                .collect();
            self.probes = Some((resends, siblings));
            return None;
        };
        let mut all = resends.clone();
        all.extend(siblings.iter().map(|s| s.0));
        if let Some(why) = cx.failed(&all) {
            return Some((Verdict::Inconclusive, why));
        }
        let hits = resends
            .iter()
            .filter(|id| cx.get(**id).matches(&self.signature))
            .count();
        if hits == 0 {
            return Some((
                Verdict::Refuted,
                "a re-fetch does not show the signature".into(),
            ));
        }
        if hits < resends.len() {
            return Some((
                Verdict::Inconclusive,
                format!("the signature came back {hits} of {} times", resends.len()),
            ));
        }
        let first = cx.get(resends[0]);
        for (id, name) in siblings {
            let s = cx.get(*id);
            if s.matches(&self.signature) {
                return Some((
                    Verdict::Refuted,
                    format!("a random name ({name}) shows the signature too"),
                ));
            }
            if cx
                .diff
                .alike(first, &self.names, s, std::slice::from_ref(name))
            {
                return Some((
                    Verdict::Refuted,
                    format!("a random name ({name}) gets the same page (a catch-all)"),
                ));
            }
        }
        Some((
            Verdict::Confirmed,
            "the content came back and random names answer otherwise".into(),
        ))
    }
}

/// The file is still served and random sibling names answer otherwise. No
/// fixed signature: the disclosed body is binary or arbitrary, so the
/// differential alone (the content is specific to the target, not a
/// catch-all) is what confirms it.
struct Disclosure {
    names: Vec<String>,
    last: String,
    resends: usize,
    siblings: usize,
    probes: Option<ContentProbes>,
}

impl Disclosure {
    /// A random name with the target's extension.
    fn sibling(&self, rng: &mut Rng) -> String {
        let ext = self.last.rsplit_once('.').map(|(_, e)| e).filter(|e| {
            !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        match ext {
            Some(e) => format!("{}.{e}", rng.canary()),
            None => rng.canary(),
        }
    }
}

impl Machine for Disclosure {
    fn name(&self) -> &'static str {
        "disclosure"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        let Some((resends, siblings)) = &self.probes else {
            let resends = (0..self.resends)
                .map(|r| {
                    cx.push(
                        Role::Confirm,
                        Send::Resend,
                        format!("disclosure re-fetch {}", r + 1),
                    )
                })
                .collect();
            let siblings = (0..self.siblings)
                .map(|r| {
                    let name = self.sibling(cx.rng);
                    let id = cx.push(
                        Role::Control,
                        Send::Sibling { name: name.clone() },
                        format!("disclosure random sibling {}", r + 1),
                    );
                    (id, name)
                })
                .collect();
            self.probes = Some((resends, siblings));
            return None;
        };
        let mut all = resends.clone();
        all.extend(siblings.iter().map(|s| s.0));
        if let Some(why) = cx.failed(&all) {
            return Some((Verdict::Inconclusive, why));
        }
        let served = |s: &Seen| matches!(s.status, Some(200..=299)) && !s.body.is_empty();
        let hits = resends.iter().filter(|id| served(cx.get(**id))).count();
        if hits == 0 {
            return Some((
                Verdict::Refuted,
                "the target no longer serves the file".into(),
            ));
        }
        if hits < resends.len() {
            return Some((
                Verdict::Inconclusive,
                format!("the file came back {hits} of {} times", resends.len()),
            ));
        }
        let first = cx.get(resends[0]);
        for (id, name) in siblings {
            let s = cx.get(*id);
            if served(s)
                && cx
                    .diff
                    .alike(first, &self.names, s, std::slice::from_ref(name))
            {
                return Some((
                    Verdict::Refuted,
                    format!("a random name ({name}) serves the same file (a catch-all)"),
                ));
            }
        }
        Some((
            Verdict::Confirmed,
            "the file came back and random names answer otherwise".into(),
        ))
    }
}

/// The evidence comes back on re-sends and not with the original value.
struct Generic {
    evidence: Option<Regex>,
    resends: usize,
    controls: usize,
    probes: Option<(Vec<u32>, Vec<u32>)>,
}

impl Machine for Generic {
    fn name(&self) -> &'static str {
        "generic"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        let Some(evidence) = &self.evidence else {
            return Some((Verdict::Inconclusive, "no evidence to look for".into()));
        };
        let Some((resends, controls)) = &self.probes else {
            let resends = (0..self.resends)
                .map(|r| cx.push(Role::Confirm, Send::Resend, format!("re-send {}", r + 1)))
                .collect();
            let controls = (0..self.controls)
                .map(|r| cx.push(Role::Control, Send::Original, format!("control {}", r + 1)))
                .collect();
            self.probes = Some((resends, controls));
            return None;
        };
        let mut all = resends.clone();
        all.extend(controls);
        if let Some(why) = cx.failed(&all) {
            return Some((Verdict::Inconclusive, why));
        }
        if controls.iter().any(|id| cx.get(*id).matches(evidence)) {
            return Some((
                Verdict::Refuted,
                "the evidence shows without the payload too".into(),
            ));
        }
        let hits = resends
            .iter()
            .filter(|id| cx.get(**id).matches(evidence))
            .count();
        Some(if hits == resends.len() {
            (
                Verdict::Reproduced,
                format!(
                    "the evidence came back {hits} of {hits} times and not without the payload"
                ),
            )
        } else if hits == 0 {
            (Verdict::Refuted, "the evidence did not come back".into())
        } else {
            (
                Verdict::Inconclusive,
                format!("the evidence came back {hits} of {} times", resends.len()),
            )
        })
    }
}

/// The server evaluates a fresh expression the detector never sent, so a mere
/// reflection (which shows the operands, not their result) does not match:
/// only genuine evaluation produces the fresh result.
struct Computed {
    template: String,
    op: ComputeOp,
    delimiter: String,
    rounds: usize,
    /// (probe id, the result string it must show)
    probes: Vec<(u32, String)>,
}

impl Computed {
    fn shows(&self, s: &Seen, result: &str) -> bool {
        number_forms(result).iter().any(|form| {
            if self.delimiter.is_empty() {
                s.body.contains(form.as_str())
            } else {
                between_delimiters(&s.body, form, &self.delimiter)
            }
        })
    }
}

impl Machine for Computed {
    fn name(&self) -> &'static str {
        "computed"
    }

    fn advance(&mut self, cx: &mut Cx<'_>) -> Judged {
        if self.probes.is_empty() {
            let (lo, hi) = self.op.range();
            for r in 0..self.rounds {
                let a = cx.rng.range(lo, hi);
                let b = cx.rng.range(lo, hi);
                let value = render(
                    &self.template,
                    &[("a", &a.to_string()), ("b", &b.to_string())],
                );
                let result = self.op.apply(a, b).to_string();
                let id = cx.push(
                    Role::Confirm,
                    Send::Inject { value },
                    format!("computed round {}", r + 1),
                );
                self.probes.push((id, result));
            }
            return None;
        }
        let ids: Vec<u32> = self.probes.iter().map(|(id, _)| *id).collect();
        if let Some(why) = cx.failed(&ids) {
            return Some((Verdict::Inconclusive, why));
        }
        let hits = self
            .probes
            .iter()
            .filter(|(id, result)| self.shows(cx.get(*id), result))
            .count();
        let total = self.probes.len();
        Some(if hits == total {
            (
                Verdict::Confirmed,
                format!(
                    "a fresh {} came back computed in {hits} of {hits} rounds",
                    self.op.what()
                ),
            )
        } else if hits == 0 {
            (
                Verdict::Refuted,
                "a fresh expression was not evaluated (the result did not come back)".into(),
            )
        } else {
            (
                Verdict::Inconclusive,
                format!("the fresh result came back in {hits} of {total} rounds"),
            )
        })
    }
}

/// A number's plain form and the usual grouped forms, so an engine that prints
/// `1,234,567` (or `1.234.567`) for the same result is still matched.
fn number_forms(result: &str) -> Vec<String> {
    let mut forms = vec![result.to_string()];
    if result.len() > 3 && result.bytes().all(|b| b.is_ascii_digit()) {
        for sep in [',', '.', ' ', '\''] {
            forms.push(group_thousands(result, sep));
        }
    }
    forms
}

/// `digits` with `sep` every three from the right.
fn group_thousands(digits: &str, sep: char) -> String {
    let n = digits.len();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (n - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

/// The result between two `delimiter`s on one line.
fn between_delimiters(body: &str, result: &str, delimiter: &str) -> bool {
    body.split(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
        .any(|line| {
            line.match_indices(result).any(|(p, _)| {
                line[..p].contains(delimiter) && line[p + result.len()..].contains(delimiter)
            })
        })
}
