//! The differential primitive: responses compared with dynamic values and
//! the values the verifier injected masked, after checking that the endpoint
//! answers itself the same way.

use oxytalon_compare::{Masker, notfound, words};

use crate::Obs;

/// Body bytes kept per response.
pub const KEEP_BODY: usize = 256 << 10;
/// Word similarity at or above which two answers are the same.
pub const SAME: f64 = 0.95;
/// Word similarity below which two answers differ. Between the two is
/// neither, so a borderline answer is never taken as proof.
pub const DIFFERS: f64 = 0.85;

/// A response, as a verifier keeps it.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    pub status: Option<u16>,
    pub head: String,
    pub body: String,
    pub elapsed_ms: u64,
    pub timed_out: bool,
    pub error: Option<String>,
    pub callback: Option<bool>,
}

impl Seen {
    pub fn from_obs(o: &Obs<'_>) -> Seen {
        let body = &o.body[..o.body.len().min(KEEP_BODY)];
        Seen {
            status: o.status,
            head: String::from_utf8_lossy(o.head).into_owned(),
            body: String::from_utf8_lossy(body).into_owned(),
            elapsed_ms: o.elapsed_ms,
            timed_out: o.timed_out,
            error: o.error.map(str::to_string),
            callback: o.callback,
        }
    }

    /// A response arrived in time.
    pub fn answered(&self) -> bool {
        self.error.is_none() && !self.timed_out && self.status.is_some()
    }

    /// Head or body matches.
    pub fn matches(&self, re: &regex::Regex) -> bool {
        re.is_match(&self.body) || re.is_match(&self.head)
    }
}

/// Compares responses.
pub struct Differential {
    masker: Masker,
}

impl Default for Differential {
    fn default() -> Self {
        Differential::new()
    }
}

impl Differential {
    pub fn new() -> Differential {
        Differential {
            masker: Masker::new(true, &[], &[]).expect("the built-in masks compile"),
        }
    }

    /// The body with dynamic values and `names` (injected values) masked.
    pub fn text<S: AsRef<str>>(&self, s: &Seen, names: &[S]) -> String {
        notfound::mask_body(&self.masker, s.body.as_bytes(), names)
    }

    /// Word similarity of the masked bodies, 0 to 1.
    pub fn similarity<S: AsRef<str>>(&self, a: &Seen, b: &Seen, names: &[S]) -> f64 {
        let (ta, tb) = (self.text(a, names), self.text(b, names));
        if ta == tb {
            1.0
        } else {
            words::diff(&ta, &tb).similarity
        }
    }

    /// Same status and at least [`SAME`] alike.
    pub fn same<S: AsRef<str>>(&self, a: &Seen, b: &Seen, names: &[S]) -> bool {
        a.status == b.status && self.similarity(a, b, names) >= SAME
    }

    /// Another status, or less than [`DIFFERS`] alike.
    pub fn differs<S: AsRef<str>>(&self, a: &Seen, b: &Seen, names: &[S]) -> bool {
        a.status != b.status || self.similarity(a, b, names) < DIFFERS
    }

    /// Every response is the same as the first: the endpoint can be judged
    /// by comparing bodies.
    pub fn stable<S: AsRef<str>>(&self, seen: &[&Seen], names: &[S]) -> bool {
        match seen.split_first() {
            Some((first, rest)) => rest.iter().all(|s| self.same(first, s, names)),
            None => false,
        }
    }

    /// Whether two answers look alike the way not-found pages do (with
    /// each side's own names masked).
    pub fn alike<S: AsRef<str>>(&self, a: &Seen, a_names: &[S], b: &Seen, b_names: &[S]) -> bool {
        a.status == b.status
            && notfound::alike(
                &notfound::mask_body(&self.masker, a.body.as_bytes(), a_names),
                &notfound::mask_body(&self.masker, b.body.as_bytes(), b_names),
            )
    }
}
