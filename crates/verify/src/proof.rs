//! Proofs: what a finding rests on, stored with it so it can be re-tested and
//! reproduced by hand.
//!
//! A proof names its **kind** (which verifier re-tests it, with the templates
//! that verifier needs), the insertion point and payload the rule used, the
//! evidence it saw, and the **steps** of the original exchange (each a role,
//! the flow that holds it and an oracle: what its response showed).
//!
//! Templates hold placeholders the verifier fills with fresh values:
//! `{canary}` (a random marker), `{a}` and `{b}` (numbers for boolean pairs),
//! `{delay}` (seconds for timing; [`delayed`] has the other ways to write one)
//! and `{oob}` (left for the engine, which puts an out-of-band payload id
//! there).

use serde::{Deserialize, Serialize};

/// Template and pattern lengths, in bytes.
pub const MAX_TEMPLATE: usize = 4096;
/// Error signatures per proof.
pub const MAX_SIGNATURES: usize = 32;
/// Steps per proof.
pub const MAX_STEPS: usize = 64;
/// Compiled regex size.
pub const REGEX_SIZE: usize = 1 << 20;

/// What a step was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The request as captured, with the point's original value.
    Baseline,
    /// A harmless value of the same shape, or the original value again.
    Control,
    /// The payload.
    Attack,
    /// A fresh payload re-testing the attack.
    Confirm,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Baseline => "baseline",
            Role::Control => "control",
            Role::Attack => "attack",
            Role::Confirm => "confirm",
        }
    }
}

/// What a step's response must (or must not) show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Oracle {
    /// The body holds this text as it is (unescaped).
    Contains { marker: String },
    /// The head or body matches this regex.
    Matches { pattern: String },
    /// The status is one of these.
    StatusIn { statuses: Vec<u16> },
    /// The response is the same as another step's (masked comparison).
    SameAs { step: usize },
    /// The response differs from another step's.
    DiffersFrom { step: usize },
    /// The response took at least `ms` longer than another step's.
    SlowerThan { step: usize, ms: u64 },
    /// An out-of-band callback arrived for this payload id.
    OobCallback { id: String },
}

impl Oracle {
    /// One line for people.
    pub fn describe(&self) -> String {
        match self {
            Oracle::Contains { marker } => format!("the body contains {marker:?} unescaped"),
            Oracle::Matches { pattern } => format!("the response matches /{pattern}/"),
            Oracle::StatusIn { statuses } => {
                let s: Vec<String> = statuses.iter().map(u16::to_string).collect();
                format!("the status is {}", s.join(" or "))
            }
            Oracle::SameAs { step } => format!("the response is the same as step {}", step + 1),
            Oracle::DiffersFrom { step } => format!("the response differs from step {}", step + 1),
            Oracle::SlowerThan { step, ms } => {
                format!(
                    "the response is at least {ms} ms slower than step {}",
                    step + 1
                )
            }
            Oracle::OobCallback { id } => format!("an out-of-band callback arrives for {id}"),
        }
    }
}

/// One step of the original exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStep {
    pub role: Role,
    /// The stored flow holding the request and response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle: Option<Oracle>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// How a [`ProofKind::Computed`] forms its expected result from the two
/// numbers `{a}` and `{b}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeOp {
    /// `a * b`.
    Multiply,
    /// `a + b`.
    Add,
}

impl ComputeOp {
    /// The inclusive range the verifier picks the two numbers from. Multiply
    /// keeps them small so the product fits a 32-bit integer (template engines
    /// often use one) and never turns into scientific notation; add uses
    /// larger numbers so the sum is distinctive enough without a delimiter.
    pub(crate) fn range(self) -> (u64, u64) {
        match self {
            ComputeOp::Multiply => (1_000, 9_999),
            ComputeOp::Add => (100_000, 999_999),
        }
    }

    /// The result of the operation on two numbers.
    pub(crate) fn apply(self, a: u64, b: u64) -> u64 {
        match self {
            ComputeOp::Multiply => a.saturating_mul(b),
            ComputeOp::Add => a.saturating_add(b),
        }
    }

    /// The operator as written in the expression, for a person reproducing it.
    pub(crate) fn symbol(self) -> &'static str {
        match self {
            ComputeOp::Multiply => "*",
            ComputeOp::Add => "+",
        }
    }

    /// A word for the result, for a person reproducing the finding.
    pub(crate) fn what(self) -> &'static str {
        match self {
            ComputeOp::Multiply => "product",
            ComputeOp::Add => "sum",
        }
    }
}

/// How a proof is re-tested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProofKind {
    /// The payload came back unescaped. `template` is the payload with
    /// `{canary}` where its marker goes; `marker` what must come back
    /// (also with `{canary}`). `stored`: the value persists, so the marker
    /// must come back when the page is requested again with the original
    /// value (stored XSS), not in the answer to the injection itself.
    Reflection {
        template: String,
        marker: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stored: bool,
    },
    /// An error signature appeared. Re-sent with the proof's payload; a
    /// benign value of the same length and the baseline must not show it.
    Error { signatures: Vec<String> },
    /// A true condition answers like the baseline and a false one does not.
    /// Templates use `{a}` and `{b}` (equal for true, unequal for false).
    Boolean {
        true_template: String,
        false_template: String,
    },
    /// The payload makes the server wait `{delay}` seconds, written as the
    /// target reads it (see [`delayed`]).
    Timing { template: String },
    /// The payload makes the server call back to `{oob}`.
    Oob { template: String },
    /// A file or page with this signature (regex) exists at the target.
    Content { signature: String },
    /// A file served at the target that random sibling names next to it do
    /// not serve: a differential with no fixed signature, for a disclosed
    /// body that is binary or arbitrary (a backup archive, a `.git` object,
    /// an `.svn` pristine copy). Re-fetched, the target still answers; made-up
    /// names with its extension answer otherwise (a catch-all would serve them
    /// the same file).
    Disclosure,
    /// The server evaluates arithmetic on two numbers the verifier picks fresh
    /// each round, so a mere reflection of the expression (which shows the
    /// operands, not their result) does not match: only genuine evaluation
    /// produces the fresh result (template, expression-language and code
    /// injection). `template` holds `{a}` and `{b}` for the two numbers; `op`
    /// forms the expected result; it must appear in the response, between
    /// `delimiter` on one line when one is set.
    Computed {
        template: String,
        op: ComputeOp,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        delimiter: String,
    },
    /// No kind of its own: the evidence must come back on a re-send and not
    /// with the original value.
    Generic,
}

impl ProofKind {
    pub fn name(&self) -> &'static str {
        match self {
            ProofKind::Reflection { .. } => "reflection",
            ProofKind::Error { .. } => "error",
            ProofKind::Boolean { .. } => "boolean",
            ProofKind::Timing { .. } => "timing",
            ProofKind::Oob { .. } => "oob",
            ProofKind::Content { .. } => "content",
            ProofKind::Disclosure => "disclosure",
            ProofKind::Computed { .. } => "computed",
            ProofKind::Generic => "generic",
        }
    }
}

/// What a finding rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    pub kind: ProofKind,
    /// The insertion point label (`query:id`), when the rule attacked one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<String>,
    /// The payload the rule sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// The request target (`/files/backup.zip?x=1`), for content proofs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// What the rule saw (text, or a regex when `evidence_regex`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub evidence_regex: bool,
    /// An out-of-band callback already arrived for the rule's payload.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub oob_seen: bool,
    /// The insertion point's value before the attack, for the baseline and
    /// control requests of a later retest (which starts from the attack's
    /// request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original: Option<String>,
    /// Values go in as written, not encoded for the location.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raw: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<ProofStep>,
}

impl Proof {
    /// A proof of `kind` with nothing else set.
    pub fn new(kind: ProofKind) -> Proof {
        Proof {
            kind,
            point: None,
            payload: None,
            target: None,
            evidence: None,
            evidence_regex: false,
            oob_seen: false,
            original: None,
            raw: false,
            steps: Vec::new(),
        }
    }

    /// A generic proof: the evidence must come back for `payload` at `point`.
    pub fn generic(point: Option<&str>, payload: Option<&str>, evidence: &str) -> Proof {
        Proof {
            point: point.map(str::to_string),
            payload: payload.map(str::to_string),
            evidence: Some(evidence.to_string()),
            ..Proof::new(ProofKind::Generic)
        }
    }

    /// What the response must show, in one sentence for a person
    /// reproducing the finding by hand.
    pub fn look_for(&self) -> String {
        let at = self.point_phrase();
        match &self.kind {
            ProofKind::Reflection {
                template,
                marker,
                stored: false,
            } => format!(
                "Send `{template}`{at} with `{{canary}}` replaced by a random word: the response \
                 body contains `{marker}` with that word, unescaped."
            ),
            ProofKind::Reflection {
                template,
                marker,
                stored: true,
            } => format!(
                "Send `{template}`{at} with `{{canary}}` replaced by a random word, then request \
                 the page again with the original value: its body contains `{marker}` with that \
                 word, unescaped."
            ),
            ProofKind::Error { signatures } => {
                let sigs: Vec<String> = signatures.iter().map(|s| format!("/{s}/")).collect();
                format!(
                    "Send {}{at}: the response shows an error matching {}.",
                    self.payload_phrase(),
                    sigs.join(" or ")
                )
            }
            ProofKind::Boolean {
                true_template,
                false_template,
            } => format!(
                "Send `{true_template}`{at} with `{{a}}` and `{{b}}` the same number: the response is \
                 the same as the original request's. Send `{false_template}` with two different \
                 numbers: it differs."
            ),
            ProofKind::Timing { template } => format!(
                "Send `{}`{at}, then `{}`: the response comes 3 seconds later, then 6.",
                delayed(template, 3),
                delayed(template, 6)
            ),
            ProofKind::Oob { template } => format!(
                "Send `{template}`{at} with `{{oob}}` replaced by a host you watch (an OAST \
                 payload): the target calls it back."
            ),
            ProofKind::Content { signature } => format!(
                "Request {}: the response matches /{signature}/.",
                self.target
                    .as_deref()
                    .map(|t| format!("`{t}`"))
                    .unwrap_or_else(|| "the URL".into())
            ),
            ProofKind::Disclosure => format!(
                "Request {}: the file is served. A made-up name with the same extension next \
                 to it is not.",
                self.target
                    .as_deref()
                    .map(|t| format!("`{t}`"))
                    .unwrap_or_else(|| "the URL".into())
            ),
            ProofKind::Computed {
                template,
                op,
                delimiter,
            } => {
                let between = if delimiter.is_empty() {
                    String::new()
                } else {
                    format!(" between `{delimiter}` on one line")
                };
                format!(
                    "Send `{template}`{at} with `{{a}}` and `{{b}}` replaced by two random \
                     numbers: the response contains their {} result ({{a}} {} {{b}}){between}, so \
                     the expression was evaluated, not reflected.",
                    op.what(),
                    op.symbol(),
                )
            }
            ProofKind::Generic => match &self.evidence {
                Some(e) => format!(
                    "Send {}{at}: the response shows {}.",
                    self.payload_phrase(),
                    if self.evidence_regex {
                        format!("a match for /{e}/")
                    } else {
                        format!("`{e}`")
                    }
                ),
                None => format!(
                    "Send {}{at} and compare the response.",
                    self.payload_phrase()
                ),
            },
        }
    }

    /// The request that must not show it, when the kind has one.
    pub fn control(&self) -> Option<String> {
        let original = match &self.original {
            Some(o) => format!("the original value `{o}`"),
            None => "the original value".to_string(),
        };
        match &self.kind {
            ProofKind::Reflection { .. } => {
                Some("Escaped output (`&lt;` for `<`) does not count.".into())
            }
            ProofKind::Error { .. } => Some(format!(
                "With {original}, or a harmless value of the same length, no such error appears."
            )),
            ProofKind::Boolean { .. } => Some(
                "Repeat with other numbers: true stays the same and false differs every time."
                    .into(),
            ),
            ProofKind::Timing { .. } => Some(format!("With {original} the response is fast.")),
            ProofKind::Oob { .. } => None,
            ProofKind::Content { .. } => Some(
                "A made-up name with the same extension next to it does not match, and does not \
                 look like this page."
                    .into(),
            ),
            ProofKind::Disclosure => Some(
                "A made-up name with the same extension next to it does not serve the same file."
                    .into(),
            ),
            ProofKind::Computed { .. } => Some(
                "Fresh numbers every round: a server that only reflects the payload shows the \
                 expression, not the result."
                    .into(),
            ),
            ProofKind::Generic => self
                .evidence
                .as_ref()
                .map(|_| format!("With {original} it does not.")),
        }
    }

    /// ` at query:id` when the proof names a point.
    fn point_phrase(&self) -> String {
        self.point
            .as_deref()
            .map(|p| format!(" at `{p}`"))
            .unwrap_or_default()
    }

    /// `` the payload `x` `` or `the request`.
    fn payload_phrase(&self) -> String {
        match &self.payload {
            Some(p) => format!("the payload `{p}`"),
            None => "the request".to_string(),
        }
    }

    /// Checks templates, patterns and limits. Every verifier needs a proof
    /// that passes.
    pub fn check(&self) -> Result<(), String> {
        let len = |what: &str, s: &str| {
            if s.is_empty() {
                Err(format!("{what} is empty"))
            } else if s.len() > MAX_TEMPLATE {
                Err(format!("{what} is longer than {MAX_TEMPLATE} bytes"))
            } else {
                Ok(())
            }
        };
        let needs = |what: &str, s: &str, ph: &str| {
            len(what, s)?;
            if s.contains(ph) {
                Ok(())
            } else {
                Err(format!("{what} has no {ph}"))
            }
        };
        match &self.kind {
            ProofKind::Reflection {
                template, marker, ..
            } => {
                needs("the reflection template", template, "{canary}")?;
                needs("the reflection marker", marker, "{canary}")?;
            }
            ProofKind::Error { signatures } => {
                if signatures.is_empty() {
                    return Err("an error proof needs at least one signature".into());
                }
                if signatures.len() > MAX_SIGNATURES {
                    return Err(format!("more than {MAX_SIGNATURES} error signatures"));
                }
                for s in signatures {
                    len("an error signature", s)?;
                    regex(s)?;
                }
                match &self.payload {
                    Some(p) => len("the payload", p)?,
                    None => return Err("an error proof needs its payload".into()),
                }
            }
            ProofKind::Boolean {
                true_template,
                false_template,
            } => {
                needs("the true template", true_template, "{a}")?;
                needs("the false template", false_template, "{a}")?;
                needs("the false template", false_template, "{b}")?;
            }
            ProofKind::Timing { template } => {
                len("the timing template", template)?;
                if delayed(template, 3) == delayed(template, 6) {
                    return Err("the timing template has no {delay}".into());
                }
            }
            ProofKind::Oob { template } => needs("the out-of-band template", template, "{oob}")?,
            ProofKind::Content { signature } => {
                len("the content signature", signature)?;
                regex(signature)?;
            }
            ProofKind::Disclosure => {}
            ProofKind::Computed {
                template,
                delimiter,
                ..
            } => {
                needs("the computed template", template, "{a}")?;
                needs("the computed template", template, "{b}")?;
                if !delimiter.is_empty() {
                    len("the computed delimiter", delimiter)?;
                }
            }
            ProofKind::Generic => {}
        }
        if let Some(e) = &self.evidence {
            len("the evidence", e)?;
            if self.evidence_regex {
                regex(e)?;
            }
        }
        if self.steps.len() > MAX_STEPS {
            return Err(format!("more than {MAX_STEPS} proof steps"));
        }
        Ok(())
    }

    /// The evidence as a regex (escaped when it is text).
    pub(crate) fn evidence_pattern(&self) -> Option<regex::Regex> {
        let e = self.evidence.as_deref().filter(|e| !e.is_empty())?;
        if self.evidence_regex {
            regex(e).ok()
        } else {
            regex(&regex::escape(e)).ok()
        }
    }
}

pub(crate) fn regex(pattern: &str) -> Result<regex::Regex, String> {
    regex::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE)
        .dfa_size_limit(REGEX_SIZE)
        .build()
        .map_err(|e| format!("bad pattern {pattern:?}: {e}"))
}

/// Fills a timing template for a delay of `secs` seconds: `{delay}` is the
/// seconds, `{delay*N}` that times N (1000 for milliseconds), `{delay+N}` that
/// plus N, and `{delay:hms}` hours, minutes and seconds as `0:0:3`. Anything
/// else in braces stays as it is.
pub fn delayed(template: &str, secs: u64) -> String {
    const OPEN: &str = "{delay";
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find(OPEN) {
        let (before, tail) = rest.split_at(at);
        out.push_str(before);
        let inner = &tail[OPEN.len()..];
        let written = inner
            .split_once('}')
            .and_then(|(how, after)| Some((written_delay(how, secs)?, after)));
        match written {
            Some((text, after)) => {
                out.push_str(&text);
                rest = after;
            }
            None => {
                out.push_str(OPEN);
                rest = inner;
            }
        }
    }
    out.push_str(rest);
    out
}

fn written_delay(how: &str, secs: u64) -> Option<String> {
    if how.is_empty() {
        return Some(secs.to_string());
    }
    if how == ":hms" {
        let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
        return Some(format!("{h}:{m}:{s}"));
    }
    let n: u64 = how.get(1..)?.parse().ok()?;
    match how.as_bytes()[0] {
        b'*' => Some(secs.saturating_mul(n).to_string()),
        b'+' => Some(secs.saturating_add(n).to_string()),
        _ => None,
    }
}

/// Fills `{name}` placeholders.
pub(crate) fn render(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}
