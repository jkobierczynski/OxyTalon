//! Pure IIS 8.3 short-name calibration and enumeration logic for OxyTalon.
//!
//! Windows keeps a legacy 8.3 alias for many long file and directory names
//! (`backup_2019.aspx` also answers to `BACKUP~1.ASP`). IIS can be probed with
//! a tilde and a wildcard in the path: it answers differently when a prefix
//! matches an existing 8.3 name than when it does not. This crate is a
//! deterministic stepper around that oracle: it decides which request to send
//! next and interprets the [`Observed`] response, but never opens a socket.
//! The WebAssembly component owns the `http-send` calls.
//!
//! It is recon/information disclosure only: it reads no file contents and
//! changes nothing on the target. Every request goes through the host's
//! scope-checked connector, and the caller bounds the run with
//! [`Options::max_probes`].
//!
//! The public algorithm is the standard one:
//!
//! 1. [`Calibrator`] compares a probe that must match a generic short name
//!    (`*~1*` under the directory) with one whose prefix cannot match
//!    (`Q7Z9X2K4*~1*`), twice each for stability. It tries `GET` first and
//!    `OPTIONS` if `GET` leaks nothing.
//! 2. [`Enumerator`] walks the base name one character at a time (up to six),
//!    confirming a complete base with an exact `~1` probe, then walks
//!    `~1`, `~2`, … and the up-to-three-character extension. An empty
//!    extension is a directory.
//!
//! Probe paths have the form `<dir>/<pattern>/a.aspx`, where the fixed
//! `/a.aspx` suffix makes a matching wildcard resolve to a path beneath the
//! short name the server found. For example `/app/B*~1*/a.aspx` asks whether
//! any short name under `/app` starts with `B`, and `/app/BACKUP~1.A*/a.aspx`
//! asks whether `BACKUP~1` has an extension starting with `A`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

/// Longest part of an 8.3 base before `~N` (the 8.3 stem is at most 8 bytes).
pub const MAX_BASE: usize = 6;
/// Longest 8.3 extension code.
pub const MAX_EXT: usize = 3;
/// The fixed, normally absent suffix appended to every probe.
pub const INVALID_SUFFIX: &str = "/a.aspx";
/// Prefix that cannot match a normal short name, used as the calibration
/// control. Kept deterministic so the probe sequence is reproducible.
pub const CONTROL_PREFIX: &str = "Q7Z9X2K4";
/// Default characters for a DOS-safe 8.3 name (uppercase, digits and common
/// punctuation; characters illegal in a DOS name and `~` are excluded).
pub const DEFAULT_CHARSET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-$!#%&'()@^";
/// Default hard ceiling on probes sent by one [`Enumerator`].
pub const DEFAULT_MAX_PROBES: usize = 900;
/// Default highest `~N` discriminator tried.
pub const DEFAULT_MAX_DISCRIMINATORS: u8 = 9;

/// HTTP method used for probes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Method {
    /// GET (the default).
    #[default]
    Get,
    /// OPTIONS, for IIS setups that only leak on that method.
    Options,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Options => "OPTIONS",
        }
    }

    pub fn parse(s: &str) -> Option<Method> {
        match s.trim().to_ascii_uppercase().as_str() {
            "" | "GET" => Some(Method::Get),
            "OPTIONS" => Some(Method::Options),
            _ => None,
        }
    }
}

/// A character set for guessing base and extension characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Charset {
    chars: Vec<char>,
}

impl Default for Charset {
    fn default() -> Self {
        Self::parse(DEFAULT_CHARSET).expect("the default charset is valid")
    }
}

impl Charset {
    /// Parse a charset, upper-casing ASCII letters and dropping duplicates.
    /// Only characters legal in an 8.3 name are accepted; `~` is reserved for
    /// the discriminator and is refused.
    pub fn parse(s: &str) -> Result<Charset, String> {
        let mut chars = Vec::new();
        for raw in s.chars() {
            if raw.is_ascii_whitespace() {
                continue;
            }
            let c = raw.to_ascii_uppercase();
            if !legal_name_char(c) {
                return Err(format!(
                    "charset character {raw:?} is not allowed in a DOS 8.3 name"
                ));
            }
            if !chars.contains(&c) {
                chars.push(c);
            }
        }
        if chars.is_empty() {
            return Err("charset is empty".into());
        }
        if chars.len() > 64 {
            return Err("charset is longer than 64 characters".into());
        }
        Ok(Charset { chars })
    }

    pub fn from_chars(chars: impl IntoIterator<Item = char>) -> Result<Charset, String> {
        let s: String = chars.into_iter().collect();
        Charset::parse(&s)
    }

    pub fn chars(&self) -> &[char] {
        &self.chars
    }

    pub fn len(&self) -> usize {
        self.chars.len()
    }

    pub fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }
}

fn legal_name_char(c: char) -> bool {
    if c.is_ascii_alphanumeric() {
        return true;
    }
    matches!(
        c,
        '_' | '-' | '$' | '!' | '#' | '%' | '&' | '\'' | '(' | ')' | '@' | '^' | '{' | '}' | '`'
    )
}

/// Why a probe was sent; carried for the report and evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A generic probe that should match an existing 8.3 name.
    CalibrationExists,
    /// A probe whose prefix cannot match, to learn the not-found signature.
    CalibrationMissing,
    /// Test whether a candidate character extends a base prefix.
    BaseChar { prefix: String, candidate: char },
    /// Exact-base probe: does `<prefix>~1*` exist?
    BaseExact { prefix: String },
    /// Test whether discriminator `~n` exists for a base.
    Discriminator { base: String, n: u8 },
    /// Test whether an extension character extends an extension prefix.
    ExtensionChar {
        base: String,
        n: u8,
        extension: String,
        candidate: char,
    },
}

/// One request the stepper wants sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// The request-target path+query to request, e.g. `/app/a*~1*/a.aspx`.
    pub path: String,
    /// GET by default; OPTIONS when calibration chose it.
    pub method: Method,
    /// Why this probe is sent, for the result and evidence.
    pub reason: Reason,
}

/// A recognised IIS error-page class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyMarker {
    IisNotFound,
    IisBadRequest,
    IisForbidden,
    IisServerError,
    Other,
}

/// What the caller observed for a probe. The core never sees raw sockets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub status: u16,
    /// IIS sub-status from the body or headers, when present (e.g. `404.11`).
    pub sub_status: Option<u16>,
    pub content_length: Option<u64>,
    pub body_marker: Option<BodyMarker>,
}

/// The stable response fingerprint used to tell "exists" from "not found".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub status: u16,
    pub sub_status: Option<u16>,
    pub content_length: Option<u64>,
    pub body_marker: Option<BodyMarker>,
}

impl Signature {
    pub fn of(observed: &Observed) -> Self {
        Self {
            status: observed.status,
            sub_status: observed.sub_status,
            content_length: observed.content_length,
            body_marker: observed.body_marker,
        }
    }

    pub fn matches(&self, observed: &Observed) -> bool {
        self.status == observed.status
            && self.sub_status == observed.sub_status
            && self.content_length == observed.content_length
            && self.body_marker == observed.body_marker
    }
}

/// One request to make, or the end of the current phase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Send(Probe),
    Done,
}

/// Phase 1 result: whether enumeration is possible and the signatures to use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalibrationReport {
    pub base_url: String,
    pub dir: String,
    pub enumerable: bool,
    pub method: Method,
    /// The response signature a matching probe gives, when enumerable.
    pub exists: Option<Signature>,
    /// The response signature a non-matching probe gives, when enumerable.
    pub missing: Option<Signature>,
    pub requests: usize,
}

impl CalibrationReport {
    pub fn hit(&self, observed: &Observed) -> bool {
        self.exists
            .as_ref()
            .is_some_and(|signature| signature.matches(observed))
    }
}

/// Phase 1: decide whether the target is enumerable and learn the signatures.
pub struct Calibrator {
    base_url: String,
    dir: String,
    methods: Vec<Method>,
    method_idx: usize,
    next_idx: usize,
    pending: Option<usize>,
    sigs: [Option<Signature>; 4],
    requests: usize,
    done: bool,
    report: Option<CalibrationReport>,
}

impl Calibrator {
    /// Calibrate with GET first, then OPTIONS if GET does not leak.
    pub fn new(base_url: &str, dir: &str) -> Self {
        Self::with_methods(base_url, dir, vec![Method::Get, Method::Options])
    }

    /// Calibrate using one chosen method only.
    pub fn with_method(base_url: &str, dir: &str, method: Method) -> Self {
        Self::with_methods(base_url, dir, vec![method])
    }

    fn with_methods(base_url: &str, dir: &str, methods: Vec<Method>) -> Self {
        Self {
            base_url: base_url.to_string(),
            dir: normalize_dir(dir),
            methods,
            method_idx: 0,
            next_idx: 0,
            pending: None,
            sigs: [None, None, None, None],
            requests: 0,
            done: false,
            report: None,
        }
    }

    /// The directory normalized the way probe paths use it.
    pub fn dir(&self) -> &str {
        &self.dir
    }

    /// Return the next calibration probe, or `Done` once a verdict is reached.
    pub fn step(&mut self) -> Step {
        if self.done || self.pending.is_some() {
            return Step::Done;
        }
        loop {
            if self.method_idx >= self.methods.len() {
                self.finish(false, Method::Get, None, None);
                return Step::Done;
            }
            if self.next_idx >= 4 {
                let (g0, c0, g1, c1) = (&self.sigs[0], &self.sigs[1], &self.sigs[2], &self.sigs[3]);
                if let (Some(g0), Some(c0), Some(g1), Some(c1)) = (g0, c0, g1, c1)
                    && g0 != c0
                    && g0 == g1
                    && c0 == c1
                {
                    let method = self.methods[self.method_idx];
                    self.finish(true, method, Some(g0.clone()), Some(c0.clone()));
                    return Step::Done;
                }
                self.method_idx += 1;
                self.next_idx = 0;
                self.sigs = [None, None, None, None];
                continue;
            }

            let method = self.methods[self.method_idx];
            let idx = self.next_idx;
            self.next_idx += 1;
            self.pending = Some(idx);
            self.requests += 1;
            let generic = idx == 0 || idx == 2;
            let pattern = if generic {
                "*~1*".to_string()
            } else {
                format!("{CONTROL_PREFIX}*~1*")
            };
            let reason = if generic {
                Reason::CalibrationExists
            } else {
                Reason::CalibrationMissing
            };
            return Step::Send(Probe {
                path: probe_path(&self.dir, &pattern),
                method,
                reason,
            });
        }
    }

    /// Record the response to the probe just returned by [`Self::step`].
    pub fn record(&mut self, observed: &Observed) {
        if let Some(idx) = self.pending.take()
            && idx < 4
        {
            self.sigs[idx] = Some(Signature::of(observed));
        }
    }

    /// `None` until finished; then whether enumeration is possible and the
    /// signatures to reuse.
    pub fn report(&self) -> Option<CalibrationReport> {
        self.report.clone()
    }

    fn finish(
        &mut self,
        enumerable: bool,
        method: Method,
        exists: Option<Signature>,
        missing: Option<Signature>,
    ) {
        self.report = Some(CalibrationReport {
            base_url: self.base_url.clone(),
            dir: self.dir.clone(),
            enumerable,
            method,
            exists,
            missing,
            requests: self.requests,
        });
        self.done = true;
    }
}

/// Options for phase 2.
#[derive(Clone, Debug)]
pub struct Options {
    /// Characters tried for bases and extensions.
    pub charset: Charset,
    /// Hard ceiling on probes this enumerator sends.
    pub max_probes: usize,
    /// Highest `~N` discriminator checked (at most 9).
    pub max_discriminators: u8,
    /// Whether to walk extensions at all.
    pub try_extensions: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            charset: Charset::default(),
            max_probes: DEFAULT_MAX_PROBES,
            max_discriminators: DEFAULT_MAX_DISCRIMINATORS,
            try_extensions: true,
        }
    }
}

/// A recovered 8.3 name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortName {
    /// Up to six base characters.
    pub base: String,
    /// The N in `~N`.
    pub discriminator: u8,
    /// Up to three extension characters; empty for a directory.
    pub extension: String,
    /// Empty extension is a directory; otherwise a file alias.
    pub is_dir: bool,
    /// Index into the enumerator's probes (see [`Report::probes`]) that
    /// proved the name.
    pub evidence_probe: usize,
}

impl ShortName {
    /// The recovered alias as it appears in an 8.3 path (`BACKUP~1.ASP`, or
    /// `SECRET~1` for a directory).
    pub fn alias(&self) -> String {
        if self.extension.is_empty() {
            format!("{}~{}", self.base, self.discriminator)
        } else {
            format!("{}~{}.{}", self.base, self.discriminator, self.extension)
        }
    }
}

/// Phase 2 result: recovered names and how the run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub enumerable: bool,
    pub names: Vec<ShortName>,
    pub probes_sent: usize,
    /// True when [`Options::max_probes`] stopped the walk before it finished.
    pub capped: bool,
    /// The probes sent in order; [`ShortName::evidence_probe`] indexes this.
    pub probes: Vec<Probe>,
}

#[derive(Clone, Debug)]
struct BaseFrame {
    prefix: String,
    exact_done: bool,
    char_idx: usize,
}

#[derive(Clone, Debug)]
struct ExtSearch {
    n: u8,
    extension: String,
    char_idx: usize,
    evidence: usize,
}

#[derive(Clone, Debug)]
enum State {
    Base {
        stack: Vec<BaseFrame>,
        bases: Vec<String>,
    },
    Names {
        bases: Vec<String>,
        base_idx: usize,
        disc_n: u8,
        ext: Option<ExtSearch>,
    },
    Done,
}

#[derive(Clone, Debug)]
enum Pending {
    BaseExact { prefix: String },
    BaseChar { prefix: String, ch: char },
    Discriminator { n: u8 },
    Extension { ch: char },
}

/// Phase 2: recover the 8.3 names under `dir`, using the calibration.
pub struct Enumerator {
    base_url: String,
    dir: String,
    cal: CalibrationReport,
    opts: Options,
    state: State,
    pending: Option<Pending>,
    probes: Vec<Probe>,
    names: Vec<ShortName>,
    requests: usize,
    capped: bool,
}

impl Enumerator {
    pub fn new(base_url: &str, dir: &str, cal: &CalibrationReport, opts: &Options) -> Self {
        let dir = normalize_dir(dir);
        let state = if cal.enumerable {
            State::Base {
                stack: vec![BaseFrame {
                    prefix: String::new(),
                    exact_done: true,
                    char_idx: 0,
                }],
                bases: Vec::new(),
            }
        } else {
            State::Done
        };
        Self {
            base_url: base_url.to_string(),
            dir,
            cal: cal.clone(),
            opts: opts.clone(),
            state,
            pending: None,
            probes: Vec::new(),
            names: Vec::new(),
            requests: 0,
            capped: false,
        }
    }

    /// The base URL this enumerator was created for.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn step(&mut self) -> Step {
        if self.pending.is_some() || matches!(self.state, State::Done) {
            return Step::Done;
        }
        if !self.cal.enumerable {
            self.state = State::Done;
            return Step::Done;
        }

        let dir = self.dir.clone();
        let charset = self.opts.charset.chars();
        let max_discriminators = self.opts.max_discriminators;
        let try_extensions = self.opts.try_extensions;

        loop {
            if matches!(&self.state, State::Base { stack, .. } if stack.is_empty()) {
                let State::Base { mut bases, .. } =
                    core::mem::replace(&mut self.state, State::Done)
                else {
                    unreachable!()
                };
                bases.sort();
                bases.dedup();
                self.state = if bases.is_empty() {
                    State::Done
                } else {
                    State::Names {
                        bases,
                        base_idx: 0,
                        disc_n: 1,
                        ext: None,
                    }
                };
                if matches!(self.state, State::Done) {
                    return Step::Done;
                }
                continue;
            }

            enum Action {
                Exact(String),
                Child(String, char),
                Disc(String, u8),
                Ext(String, u8, String, char, usize),
                FinishName {
                    base: String,
                    n: u8,
                    extension: String,
                    is_dir: bool,
                    evidence: usize,
                },
                Continue,
            }

            let action = match &mut self.state {
                State::Base { stack, bases: _ } => {
                    let Some(frame) = stack.last_mut() else {
                        continue;
                    };
                    if !frame.exact_done {
                        frame.exact_done = true;
                        Action::Exact(frame.prefix.clone())
                    } else if frame.prefix.len() >= MAX_BASE || frame.char_idx >= charset.len() {
                        stack.pop();
                        Action::Continue
                    } else {
                        let ch = charset[frame.char_idx];
                        frame.char_idx += 1;
                        Action::Child(frame.prefix.clone(), ch)
                    }
                }
                State::Names {
                    bases,
                    base_idx,
                    disc_n,
                    ext,
                } => {
                    let Some(base) = bases.get(*base_idx).cloned() else {
                        self.state = State::Done;
                        return Step::Done;
                    };
                    if let Some(e) = ext.clone() {
                        if !try_extensions
                            || e.extension.len() >= MAX_EXT
                            || e.char_idx >= charset.len()
                        {
                            let is_dir = e.extension.is_empty();
                            *ext = None;
                            *disc_n = e.n.saturating_add(1);
                            Action::FinishName {
                                base,
                                n: e.n,
                                extension: e.extension,
                                is_dir,
                                evidence: e.evidence,
                            }
                        } else {
                            let ch = charset[e.char_idx];
                            if let Some(ExtSearch { char_idx, .. }) = ext.as_mut() {
                                *char_idx += 1;
                            }
                            Action::Ext(base, e.n, e.extension, ch, e.evidence)
                        }
                    } else if *disc_n > max_discriminators || *disc_n == 0 {
                        *base_idx += 1;
                        *disc_n = 1;
                        Action::Continue
                    } else {
                        Action::Disc(base, *disc_n)
                    }
                }
                State::Done => return Step::Done,
            };

            let probe = match action {
                Action::Exact(prefix) => {
                    let pattern = format!("{prefix}~1*");
                    let p = Probe {
                        path: probe_path(&dir, &pattern),
                        method: self.cal.method,
                        reason: Reason::BaseExact {
                            prefix: prefix.clone(),
                        },
                    };
                    self.pending = Some(Pending::BaseExact { prefix });
                    p
                }
                Action::Child(prefix, ch) => {
                    let pattern = format!("{prefix}{ch}*~1*");
                    let p = Probe {
                        path: probe_path(&dir, &pattern),
                        method: self.cal.method,
                        reason: Reason::BaseChar {
                            prefix: prefix.clone(),
                            candidate: ch,
                        },
                    };
                    self.pending = Some(Pending::BaseChar { prefix, ch });
                    p
                }
                Action::Disc(base, n) => {
                    let pattern = format!("{base}~{n}*");
                    let p = Probe {
                        path: probe_path(&dir, &pattern),
                        method: self.cal.method,
                        reason: Reason::Discriminator {
                            base: base.clone(),
                            n,
                        },
                    };
                    self.pending = Some(Pending::Discriminator { n });
                    p
                }
                Action::Ext(base, n, extension, ch, _evidence) => {
                    let pattern = format!("{base}~{n}.{extension}{ch}*");
                    let p = Probe {
                        path: probe_path(&dir, &pattern),
                        method: self.cal.method,
                        reason: Reason::ExtensionChar {
                            base,
                            n,
                            extension,
                            candidate: ch,
                        },
                    };
                    self.pending = Some(Pending::Extension { ch });
                    p
                }
                Action::FinishName {
                    base,
                    n,
                    extension,
                    is_dir,
                    evidence,
                } => {
                    self.names.push(ShortName {
                        base,
                        discriminator: n,
                        extension,
                        is_dir,
                        evidence_probe: evidence,
                    });
                    continue;
                }
                Action::Continue => continue,
            };

            if self.requests >= self.opts.max_probes {
                self.pending = None;
                self.capped = true;
                self.state = State::Done;
                return Step::Done;
            }
            self.requests += 1;
            self.probes.push(probe.clone());
            return Step::Send(probe);
        }
    }

    /// Record the response to the probe just returned by [`Self::step`].
    pub fn record(&mut self, observed: &Observed) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let hit = self.cal.hit(observed);
        let probe_idx = self.probes.len().saturating_sub(1);
        match pending {
            Pending::BaseExact { prefix } => {
                if hit && let State::Base { bases, .. } = &mut self.state {
                    bases.push(prefix);
                }
            }
            Pending::BaseChar { prefix, ch } => {
                if hit && let State::Base { stack, .. } = &mut self.state {
                    stack.push(BaseFrame {
                        prefix: format!("{prefix}{ch}"),
                        exact_done: false,
                        char_idx: 0,
                    });
                }
            }
            Pending::Discriminator { n } => {
                if let State::Names {
                    base_idx,
                    disc_n,
                    ext,
                    ..
                } = &mut self.state
                {
                    if hit {
                        *ext = Some(ExtSearch {
                            n,
                            extension: String::new(),
                            char_idx: 0,
                            evidence: probe_idx,
                        });
                    } else {
                        *base_idx += 1;
                        *disc_n = 1;
                        *ext = None;
                    }
                }
            }
            Pending::Extension { ch } => {
                if hit && let State::Names { ext: Some(e), .. } = &mut self.state {
                    e.extension.push(ch);
                    e.char_idx = 0;
                    e.evidence = probe_idx;
                }
            }
        }
    }

    /// Recovered names + stats + whether it hit the cap.
    pub fn report(&self) -> Report {
        Report {
            enumerable: self.cal.enumerable,
            names: self.names.clone(),
            probes_sent: self.requests,
            capped: self.capped,
            probes: self.probes.clone(),
        }
    }
}

/// Normalize a directory as a request-target prefix: leading slash, no
/// trailing slash; the root is the empty string.
pub fn normalize_dir(dir: &str) -> String {
    let d = dir.trim();
    if d.is_empty() || d == "/" {
        return String::new();
    }
    let mut normalized = String::new();
    if !d.starts_with('/') {
        normalized.push('/');
    }
    normalized.push_str(d.trim_end_matches('/'));
    normalized
}

/// Build a probe path from the normalized directory and a short-name pattern.
pub fn probe_path(dir: &str, pattern: &str) -> String {
    if dir.is_empty() {
        format!("/{pattern}{INVALID_SUFFIX}")
    } else {
        format!("{dir}/{pattern}{INVALID_SUFFIX}")
    }
}

#[cfg(test)]
mod tests;
