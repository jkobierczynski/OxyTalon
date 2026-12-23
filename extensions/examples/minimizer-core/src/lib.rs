//! Request minimizing for OxyTalon, pure and `no_std`.
//!
//! Given a request, [`minimize`] finds the headers, cookies and parameters
//! the response does not depend on and gives back the request without them.
//! It never touches the network itself: every request goes out through the
//! function the caller passes in.
//!
//! How it decides:
//!
//! * The original request is sent two or three times first. What differs
//!   between those answers (a token, a clock) is noise; what they share must
//!   be in every later answer ([`Match::Auto`]). A caller can also compare
//!   the status alone, or look for a text.
//! * Parts are left out in groups, and a group that matters is halved until
//!   the single parts that matter are found, so most requests take far fewer
//!   sends than they have parts.
//! * A small difference is checked against the original request once more,
//!   so a clock that moved on is not taken for a needed header.
//! * The result is sent once more at the end.
//!
//! Whenever it has to stop early (too many requests, rate limiting, a target
//! that stopped answering) the request so far is still a valid one: every
//! part it left out was tested.

#![cfg_attr(not(test), no_std)]

extern crate alloc;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

mod judge;
mod request;

pub use judge::Match;
use judge::{Judge, Verdict};
pub use request::{Kind, Request, from_capture};

/// The work one run may do, counted in response bytes looked at. The host
/// gives a call a fixed amount of it and stops the call when it is used up,
/// so a run on large pages ends itself first.
pub const MAX_WORK: usize = 4 << 20;
/// What building a request costs for each of its parts, in the same unit.
const WORK_PER_PART: usize = 8;
/// Kept back for checking the result.
const WORK_RESERVED: usize = 1 << 20;
/// Response bytes looked at per answer.
pub const WINDOW: usize = 256 << 10;
/// Fewest sends a run can do anything useful with.
pub const MIN_SENDS: u32 = 5;
/// Sends kept back for checking the result.
const RESERVED: u32 = 2;
/// Requests in a row without an answer before the run stops.
const MAX_FAILURES: u32 = 3;

/// An answer, its body decoded.
pub struct Response {
    pub status: u16,
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

/// Sends one raw request.
pub type Send<'a> = dyn FnMut(&[u8]) -> Result<Response, String> + 'a;

pub struct Options {
    pub matching: Match,
    /// Most requests the run may send.
    pub max_sends: u32,
}

/// A part of the request and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub kind: Kind,
    pub name: String,
    /// Why it stayed; empty for a part that was left out.
    pub why: String,
}

#[derive(Debug)]
pub struct Outcome {
    /// The request without the parts that do not matter.
    pub request: String,
    pub original_len: usize,
    pub status: u16,
    pub removed: Vec<Part>,
    pub kept: Vec<Part>,
    pub sends: u32,
    /// The result was sent again at the end and matched.
    pub confirmed: bool,
    /// Why the run ended before every part was tried.
    pub stopped: Option<String>,
    pub notes: Vec<String>,
}

/// Minimize `req`. An error means nothing was learned (no answer to the
/// original request, or answers too different from each other to compare).
pub fn minimize(req: &Request, opts: &Options, send: &mut Send) -> Result<Outcome, String> {
    if opts.max_sends < MIN_SENDS {
        return Err(format!("at least {MIN_SENDS} requests are needed"));
    }
    let n = req.parts().len();
    let mut run = Run {
        req,
        send,
        judge: Judge::new(opts.matching.clone()),
        gone: vec![false; n],
        why: vec![String::new(); n],
        decided_at: vec![0; n],
        removals: 0,
        sends: 0,
        limit: opts.max_sends - RESERVED,
        failures: 0,
        work: 0,
        max_work: MAX_WORK,
        raw: String::with_capacity(2 * req.original_len() + 256),
        body: String::with_capacity(req.original_len()),
    };
    let status = run.baseline()?;
    let stopped = run.search().err();

    // The answers so far may stem from a state the run itself changed, so
    // the result has to stand on its own at the end.
    run.limit = opts.max_sends;
    run.max_work += WORK_RESERVED;
    let mut notes = req.notes().to_vec();
    let confirmed = if run.removals == 0 {
        true
    } else {
        match run.attempt(&[]) {
            Ok(None) => true,
            Ok(Some(why)) | Err(why) => {
                notes.push(format!(
                    "The shortened request was sent again at the end and did not match: {why}. The \
                     target may have changed, for example because the session ended; run it again \
                     with a fresh request."
                ));
                false
            }
        }
    };
    notes.extend(run.judge.notes());

    let mut removed = Vec::new();
    let mut kept = Vec::new();
    for (i, p) in req.parts().iter().enumerate() {
        // A part inside a removed one went with it.
        if p.parent.is_some_and(|x| run.is_gone(x)) {
            continue;
        }
        let gone = run.gone[i];
        let why = match (gone, run.why[i].is_empty()) {
            (true, _) => String::new(),
            (false, true) => "not tried".to_string(),
            (false, false) => run.why[i].clone(),
        };
        let part = Part {
            kind: p.kind,
            name: p.name.clone(),
            why,
        };
        if gone { &mut removed } else { &mut kept }.push(part);
    }
    Ok(Outcome {
        request: req.render(&run.gone),
        original_len: req.original_len(),
        status,
        removed,
        kept,
        sends: run.sends,
        confirmed,
        stopped,
        notes,
    })
}

struct Run<'a, 'b> {
    req: &'a Request,
    send: &'a mut Send<'b>,
    judge: Judge,
    gone: Vec<bool>,
    why: Vec<String>,
    /// How many removals there had been when a part was last kept.
    decided_at: Vec<u32>,
    removals: u32,
    sends: u32,
    limit: u32,
    failures: u32,
    /// Work done on building requests, in the unit of [`MAX_WORK`].
    work: usize,
    max_work: usize,
    // Used again for every request.
    raw: String,
    body: String,
}

impl Run<'_, '_> {
    fn is_gone(&self, mut i: usize) -> bool {
        loop {
            if self.gone[i] {
                return true;
            }
            match self.req.parts()[i].parent {
                Some(p) => i = p,
                None => return false,
            }
        }
    }

    /// Send the request without the parts in `gone`.
    fn exchange(&mut self, gone: &[bool]) -> Result<Response, String> {
        self.req.render_into(gone, &mut self.raw, &mut self.body);
        self.work += self.raw.len() + gone.len() * WORK_PER_PART;
        self.sends += 1;
        (self.send)(self.raw.as_bytes())
    }

    /// Learn what the original request's answers have in common.
    fn baseline(&mut self) -> Result<u16, String> {
        let all = vec![false; self.gone.len()];
        for i in 0..3 {
            // The third answer only matters when the first two differ.
            if i == 2 && !self.judge.is_noisy() {
                break;
            }
            let r = self
                .exchange(&all)
                .map_err(|e| format!("the original request got no answer: {e}"))?;
            if r.status == 101 {
                return Err("this request opens a WebSocket; it cannot be minimized".to_string());
            }
            self.judge.learn(&r)?;
            release(r);
        }
        Ok(self.judge.status())
    }

    /// Send the request without `extra` as well: why its answer is not the
    /// same, or nothing when it is. `Err` ends the run.
    fn attempt(&mut self, extra: &[usize]) -> Result<Option<String>, String> {
        if self.sends >= self.limit {
            return Err(format!("the limit of {} requests was reached", self.limit));
        }
        if self.work + self.judge.compared() >= self.max_work {
            return Err(
                "the request or its responses are large and the work one run may do is used up; \
                 run it again on the shortened request to go on"
                    .to_string(),
            );
        }
        let mut gone = self.gone.clone();
        for &i in extra {
            gone[i] = true;
        }
        let r = match self.exchange(&gone) {
            Ok(r) => r,
            Err(e) => {
                self.failures += 1;
                if self.failures >= MAX_FAILURES {
                    return Err(format!("{MAX_FAILURES} requests in a row failed: {e}"));
                }
                return Ok(Some(format!("no answer without it ({e})")));
            }
        };
        self.failures = 0;
        if r.status == 429 && self.judge.status() != 429 {
            return Err("the target is limiting the rate (status 429)".to_string());
        }
        let v = self.judge.judge(&r);
        if !self.judge.is_close(v) || self.sends >= self.limit {
            release(r);
            return Ok(self.judge.explain(v));
        }
        // Nearly the same: did the page itself move on?
        gone.fill(false);
        let control = self
            .exchange(&gone)
            .map_err(|e| format!("the original request got no answer any more: {e}"))?;
        let c = self.judge.judge(&control);
        let moved = c != Verdict::Same;
        if moved {
            if !self.judge.is_close(c) {
                let why = self.judge.explain(c).unwrap_or_default();
                return Err(format!(
                    "the original request is answered differently now: {why}"
                ));
            }
            self.judge.learn(&control)?;
        }
        release(control);
        let v = if moved { self.judge.judge(&r) } else { v };
        release(r);
        Ok(self.judge.explain(v))
    }

    fn remove(&mut self, ids: &[usize]) {
        for &i in ids {
            self.gone[i] = true;
        }
        self.removals += 1;
    }

    fn keep(&mut self, i: usize, why: &str) {
        self.why[i] = why.to_string();
        self.decided_at[i] = self.removals;
    }

    fn search(&mut self) -> Result<(), String> {
        let top = self.req.groups(None);
        let all: Vec<usize> = top.iter().flatten().copied().collect();
        if all.is_empty() {
            return Ok(());
        }
        // Often nothing matters at all.
        if top.len() > 1 && self.attempt(&all)?.is_none() {
            self.remove(&all);
            return Ok(());
        }
        let mut queue = top;
        while !queue.is_empty() {
            let ids = queue.remove(0);
            self.reduce(&ids, None)?;
            for &i in &ids {
                if !self.gone[i] {
                    queue.extend(self.req.groups(Some(i)));
                }
            }
        }
        // A part kept early may have become redundant through a later
        // removal; go on until nothing more can go.
        loop {
            let before = self.removals;
            for i in 0..self.gone.len() {
                if self.is_gone(i) || self.decided_at[i] == self.removals {
                    continue;
                }
                match self.attempt(&[i])? {
                    None => self.remove(&[i]),
                    Some(why) => self.keep(i, &why),
                }
            }
            if self.removals == before {
                return Ok(());
            }
        }
    }

    /// Remove what can go from `ids`; true when all of it went. `known` is
    /// why they cannot all go, when that is already clear.
    fn reduce(&mut self, ids: &[usize], known: Option<&str>) -> Result<bool, String> {
        let why = match known {
            Some(w) => w.to_string(),
            None => match self.attempt(ids)? {
                None => {
                    self.remove(ids);
                    return Ok(true);
                }
                Some(why) => why,
            },
        };
        if let [one] = ids {
            self.keep(*one, &why);
            return Ok(false);
        }
        let (a, b) = ids.split_at(ids.len() / 2);
        let first = self.reduce(a, None)?;
        // With the first half gone, leaving out the second too is exactly
        // the request that just failed: no need to send it again.
        self.reduce(b, first.then_some(why.as_str()))?;
        Ok(false)
    }
}

/// Free an answer in the reverse order the host allocated it, which is what
/// lets the SDK's allocator reuse the memory at once.
fn release(r: Response) {
    let Response { head, body, .. } = r;
    drop(body);
    drop(head);
}

#[cfg(test)]
mod tests;
