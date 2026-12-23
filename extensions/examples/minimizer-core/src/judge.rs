//! Is this answer the same as the original one?
//!
//! Answers are compared as counts of words, hashed into a fixed table: that
//! needs no memory per answer and one pass over the bytes. `lo` and `hi` are
//! the fewest and the most of each word seen in the original's answers, so a
//! word whose count varies is noise and one that is always there is not.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::{Response, WINDOW};

/// What makes two answers the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Match {
    /// The status, the redirect target and content type, and every word of
    /// the body that does not change by itself.
    Auto,
    /// The status only.
    Status,
    /// This text is somewhere in the response, whatever the status.
    Text(String),
}

/// Holds no text of its own: something allocated while an answer is still in
/// memory would keep that memory from being used again (see `release`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Same,
    Status(u16),
    TextGone(u16),
    Words { missing: u32, extra: u32 },
}

const BUCKETS: usize = 4096;
/// Differences up to here are worth a second look.
const CLOSE: u32 = 8;

pub struct Judge {
    matching: Match,
    status: u16,
    answers: u32,
    lo: Vec<u16>,
    hi: Vec<u16>,
    now: Vec<u16>,
    compared: usize,
    cut: bool,
}

impl Judge {
    pub fn new(matching: Match) -> Judge {
        Judge {
            matching,
            status: 0,
            answers: 0,
            lo: vec![0; BUCKETS],
            hi: vec![0; BUCKETS],
            now: vec![0; BUCKETS],
            compared: 0,
            cut: false,
        }
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    /// Response bytes looked at so far.
    pub fn compared(&self) -> usize {
        self.compared
    }

    /// How many words change from one answer to the next.
    fn noise(&self) -> u32 {
        let spread: u32 = self
            .lo
            .iter()
            .zip(&self.hi)
            .map(|(l, h)| u32::from(h - l))
            .sum();
        // Each changing word was seen with another value in every answer.
        spread.div_ceil(self.answers.max(1))
    }

    pub fn is_noisy(&self) -> bool {
        self.noise() > 0
    }

    /// Take an answer to the original request into account.
    pub fn learn(&mut self, r: &Response) -> Result<(), String> {
        if self.answers == 0 {
            self.status = r.status;
        } else if self.status != r.status && !matches!(self.matching, Match::Text(_)) {
            return Err(format!(
                "the original request is answered with status {} and then {}; there is nothing \
                 stable to compare with",
                self.status, r.status
            ));
        }
        match &self.matching {
            Match::Status => {}
            Match::Text(t) => {
                let t = t.clone();
                if !self.has_text(r) {
                    return Err(format!(
                        "the response to the original request does not contain {t:?}{}",
                        if self.cut {
                            " in the part that is looked at"
                        } else {
                            ""
                        }
                    ));
                }
            }
            Match::Auto => {
                self.count(r);
                if self.answers == 0 {
                    self.lo.copy_from_slice(&self.now);
                }
                for ((now, lo), hi) in self.now.iter().zip(&mut self.lo).zip(&mut self.hi) {
                    *lo = (*lo).min(*now);
                    *hi = (*hi).max(*now);
                }
            }
        }
        self.answers += 1;
        Ok(())
    }

    pub fn judge(&mut self, r: &Response) -> Verdict {
        if matches!(self.matching, Match::Text(_)) {
            return if self.has_text(r) {
                Verdict::Same
            } else {
                Verdict::TextGone(r.status)
            };
        }
        if r.status != self.status {
            return Verdict::Status(r.status);
        }
        if self.matching == Match::Status {
            return Verdict::Same;
        }
        self.count(r);
        let (mut missing, mut extra) = (0u32, 0u32);
        for ((now, lo), hi) in self.now.iter().zip(&self.lo).zip(&self.hi) {
            missing += u32::from(lo.saturating_sub(*now));
            extra += u32::from(now.saturating_sub(*hi));
        }
        if missing == 0 && extra <= self.noise() {
            Verdict::Same
        } else {
            Verdict::Words { missing, extra }
        }
    }

    /// So nearly the same that the page itself may have changed.
    pub fn is_close(&self, v: Verdict) -> bool {
        matches!(v, Verdict::Words { missing, extra } if missing + extra <= CLOSE + self.noise())
    }

    /// Why `v` is not the same answer; nothing when it is.
    pub fn explain(&self, v: Verdict) -> Option<String> {
        Some(match v {
            Verdict::Same => return None,
            Verdict::Status(s) => format!("status {} became {s}", self.status),
            Verdict::TextGone(s) => format!("the text is gone (status {s})"),
            Verdict::Words { missing, extra } => {
                format!("the response changed ({missing} words gone, {extra} new)")
            }
        })
    }

    pub fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.matching == Match::Auto {
            let stable: u32 = self.lo.iter().map(|n| u32::from(*n)).sum();
            if self.noise() > stable {
                out.push(
                    "Most of this response changes from one request to the next, so the comparison \
                     is weak. Give a text that must be in the response instead."
                        .to_string(),
                );
            }
        }
        if self.cut && self.matching != Match::Status {
            out.push(format!(
                "Only the first {} KB of each response were compared.",
                WINDOW >> 10
            ));
        }
        out
    }

    /// The part of a body that is looked at; counts it as work done.
    fn window<'a>(&mut self, body: &'a [u8]) -> &'a [u8] {
        self.cut |= body.len() > WINDOW;
        let body = &body[..body.len().min(WINDOW)];
        self.compared += body.len();
        body
    }

    fn has_text(&mut self, r: &Response) -> bool {
        let body = self.window(&r.body);
        let Match::Text(t) = &self.matching else {
            return false;
        };
        find(body, t.as_bytes()) || find(&r.head, t.as_bytes())
    }

    fn count(&mut self, r: &Response) {
        self.now.fill(0);
        let body = self.window(&r.body);
        words(body, 0, &mut self.now);
        for line in r.head.split(|b| *b == b'\n') {
            let Some(colon) = line.iter().position(|b| *b == b':') else {
                continue;
            };
            let name = &line[..colon];
            // Seeded, so a header's word is not mistaken for the body's.
            if name.eq_ignore_ascii_case(b"location") {
                words(&line[colon + 1..], 1, &mut self.now);
            } else if name.eq_ignore_ascii_case(b"content-type") {
                words(&line[colon + 1..], 2, &mut self.now);
            }
        }
    }
}

/// Bytes that belong to a word: letters, digits, everything above ASCII, and
/// what ids, paths, times and base64 are made of, so that a changing token
/// is one word however it happens to look.
const WORD: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        t[i] = b.is_ascii_alphanumeric()
            || b >= 0x80
            || matches!(b, b'_' | b'-' | b'+' | b'/' | b'=' | b'%' | b'.' | b':');
        i += 1;
    }
    t
};

fn words(bytes: &[u8], seed: u32, table: &mut [u16]) {
    let start = 0x811c_9dc5 ^ seed;
    let mut h = start;
    for &b in bytes {
        if WORD[usize::from(b)] {
            h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        } else if h != start {
            add(table, h);
            h = start;
        }
    }
    if h != start {
        add(table, h);
    }
}

fn add(table: &mut [u16], h: u32) {
    let i = ((h ^ (h >> 15)) as usize) % BUCKETS;
    table[i] = table[i].saturating_add(1);
}

/// Whether `needle` is in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    let mut hay = hay.iter();
    while hay.any(|b| *b == first) {
        if hay.as_slice().starts_with(rest) {
            return true;
        }
    }
    false
}
