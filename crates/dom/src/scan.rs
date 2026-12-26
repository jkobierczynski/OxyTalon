//! Driving a DOM XSS scan of one page as a sequence of browser probes.
//!
//! [`DomScan`] is a stepper, like the ones in `crates/smuggle`,
//! `crates/miner` and the Backslash scanner: it decides what to plant and
//! where, hands the driver a [`Probe`] (one page load), takes the
//! instrumentation's [`Signal`]s back, and after enough rounds reports the
//! [`DomFinding`]s. It is pure — no browser, no I/O, nothing sent — so the
//! engine (`crates/core`) owns the browser and this logic is unit-tested
//! with a fake one.
//!
//! The scan runs in three phases per page:
//!   1. **Reach** — seed a distinct opaque tracer into every source and load
//!      the page (once, and once more for a segment added to its path, which
//!      most servers answer with another page); a tracer that arrives at a sink is a *reach* (the
//!      source flows into that sink, unescaped enough to carry the tracer).
//!      Markup, code and library sinks are DOM XSS; a navigation sink
//!      ([`Class::OpenRedirect`]) is a client-side open redirect.
//!   2. **Survive** — for each DOM XSS reach, plant the tracer followed by a
//!      run of the characters a break-out would need and read back which of
//!      them reached the sink intact ([`surviving`]). The surviving set is
//!      what the sink's context would allow; it is raw characters, never a
//!      payload. Open-redirect reaches skip this phase: a navigation sink has
//!      no markup context to break out of, it is confirmed by steering the
//!      destination off-origin.
//!   3. **Confirm** — plant a confirmation marker (supplied by the caller's
//!      operator table — this crate hard-codes none) and watch for a
//!      [`Signal::Proof`]. A marker's only effect is to be observed: for DOM
//!      XSS a benign element that parses into the DOM, for open redirect an
//!      off-origin URL the navigation is steered to (never contacted). A
//!      confirmed finding is a demonstration, not a guess.
//!
//! The markers are passed in through [`Options::markers`]; with none, the
//! scan does reach and survive only (the default until the engine supplies
//! its safe-default table).
//!
//! A fourth, independent phase tests **prototype pollution**: for each payload
//! template in [`Options::pollution`] and each source in
//! [`Options::pollution_sources`], plant a payload that carries a fresh tracer
//! as both the poison key and value (e.g. `__proto__[{k}]={v}`) and watch for a
//! [`Signal::Pollution`] — the instrumentation reporting that `Object.prototype`
//! gained a property named with the tracer. A hit confirms the source pollutes
//! the prototype. The payload templates are the engine's operator table; this
//! crate ships none, and the instrumentation only reads `Object.prototype`.
//!
//! **Web messages (postMessage)** are tested by adding [`Source::Message`] to
//! the seeded sources: the driver posts a web message carrying that source's
//! tracer, so a handler that feeds the message into a sink is a reach like any
//! other (DOM XSS or open redirect, source `message`) and runs through the same
//! survive and confirm phases. Independently, if a `message` listener handled
//! the posted message without validating the origin (the instrumentation
//! reports a [`Signal::Message`] with `origin_checked` false), that is a
//! [`Class::PostMessage`] finding — the page acts on messages from any origin,
//! including an attacker's.

use std::collections::HashMap;

use serde::Serialize;

use crate::record::{Class, Signal, Sink, Source, interpret, surviving};

/// A value the driver should seed into a page source before loading it. The
/// driver turns a plant into something the page reads: a value in the URL
/// (the fragment, a query parameter, a path segment) or `window.name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plant {
    pub source: Source,
    /// The source instance (a query parameter name, …); empty where the
    /// source has no name (the fragment, `window.name`).
    pub name: String,
    /// The bytes to seed there.
    pub value: String,
    /// Seed the value as a raw URL part (do not percent-encode it), and for a
    /// query seed it as a whole raw `key=value` segment rather than one named
    /// parameter. Used by the prototype-pollution phase, whose payload keeps
    /// its `[`, `]` and `.` structure; every other plant is not raw.
    pub raw: bool,
}

/// A source to seed, with the distinct tracer that names it. The driver
/// (which knows the target URL) builds this list; each tracer must carry
/// [`crate::TRACER_PREFIX`] and be unique, so a sink hit names its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedSource {
    pub source: Source,
    pub name: String,
    pub tracer: String,
}

/// A confirmation marker, supplied by the caller's operator table. Its value
/// is planted in the confirm phase; a [`Signal::Proof`] whose marker matches
/// confirms the candidate. The value is benign — its only effect is to be
/// observed by the instrumentation — and this crate ships none of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    /// The sink class this marker can confirm.
    pub class: Class,
    /// The benign value to plant.
    pub value: String,
}

/// Which phase a [`Probe`] belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Seed a tracer into every source; see which reach a sink.
    Reach,
    /// Plant a delimiter run; read back which characters survive.
    Survive,
    /// Plant a confirmation marker; watch for a proof.
    Confirm,
    /// Plant a prototype-pollution payload; watch for a polluted property.
    Pollute,
}

/// One page load for the driver: plant each [`Plant`], load the page with the
/// instrumentation, and feed the reported signals back with [`DomScan::record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub id: u32,
    pub phase: Phase,
    pub plants: Vec<Plant>,
    /// A short human note for the job result.
    pub note: String,
}

/// What [`DomScan::step`] hands back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Load this page and call [`DomScan::record`] with the signals.
    Probe(Probe),
    /// No more probes; read [`DomScan::report`].
    Done,
}

/// How a scan is set up.
#[derive(Debug, Clone)]
pub struct Options {
    /// The sources to seed, each with its distinct tracer.
    pub sources: Vec<SeedSource>,
    /// The characters the survive phase plants after the tracer (raw
    /// characters a break-out needs, never a payload).
    pub delimiters: String,
    /// Confirmation markers from the operator table (empty: no confirm phase).
    pub markers: Vec<Marker>,
    /// Prototype-pollution payload templates from the operator table, each with
    /// a `{k}` (poison key) and `{v}` (poison value) placeholder the scan fills
    /// with a fresh tracer. Empty: no pollution phase. This crate ships none —
    /// the `__proto__`/`constructor` payloads live in the engine's table.
    pub pollution: Vec<String>,
    /// The sources to plant pollution payloads in (the URL-structured ones:
    /// the query and the fragment). Empty: no pollution phase.
    pub pollution_sources: Vec<Source>,
    /// Probes a scan of one page makes at most (after the reach probe).
    pub max_probes: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            sources: Vec::new(),
            delimiters: DEFAULT_DELIMITERS.to_string(),
            markers: Vec::new(),
            pollution: Vec::new(),
            pollution_sources: Vec::new(),
            max_probes: 64,
        }
    }
}

/// The characters a DOM XSS break-out would need: the markup delimiters, the
/// quote and comment characters a reflected-in-script or attribute context
/// needs. Raw characters planted as data — the scan only observes which
/// arrive, it never sends a working payload.
pub const DEFAULT_DELIMITERS: &str = "<>\"'`(); =/";

/// An alphanumeric sentinel planted right after the delimiter run, so the
/// survive phase reads back only the characters it planted and not the
/// template markup the app may wrap around them. It survives any escaping
/// (it has no special characters) and is not a tracer.
const SENTINEL: &str = "oxdomend";

/// A DOM XSS finding from a page: a source that reached a sink, with how far
/// the scan got (which break-out characters survive, whether a marker fired).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DomFinding {
    pub class: Class,
    pub source: Source,
    pub source_name: String,
    pub sink: Sink,
    pub sink_name: String,
    pub url: String,
    /// A confirmation marker executed for this source → sink.
    pub confirmed: bool,
    /// The break-out characters that survived to the sink (empty when the
    /// survive phase did not run or none did).
    pub survived: String,
    /// The sink argument from the first reaching hit.
    pub value: String,
    pub offset: u32,
    pub stack: Vec<String>,
    /// Sink hits that backed the reach.
    pub hits: u32,
}

/// A candidate the reach phase found, tracked through the survive and confirm
/// phases.
#[derive(Debug, Clone)]
struct Cand {
    source: Source,
    source_name: String,
    tracer: String,
    sink: Sink,
    sink_name: String,
    url: String,
    value: String,
    offset: u32,
    stack: Vec<String>,
    hits: u32,
    survived: Option<String>,
    confirmed: bool,
    survive_sent: bool,
    confirm_sent: bool,
}

/// A prototype-pollution probe: one payload template planted in one source,
/// with the tracer it carries as the poison key and value.
#[derive(Debug, Clone)]
struct Poison {
    source: Source,
    template: String,
    tracer: String,
    sent: bool,
    confirmed: bool,
}

/// What a probe id was for, so [`DomScan::record`] knows how to read it.
#[derive(Debug, Clone, Copy)]
enum Job {
    Reach,
    Survive(usize),
    Confirm(usize),
    Pollute(usize),
}

/// A DOM XSS scan of one page.
pub struct DomScan {
    url: String,
    opts: Options,
    next_id: u32,
    /// Reach loads not sent yet, each a set of sources to seed together.
    reach: Vec<Vec<SeedSource>>,
    cands: Vec<Cand>,
    poisons: Vec<Poison>,
    poisons_built: bool,
    jobs: HashMap<u32, Job>,
    probes: usize,
    /// A message listener handled a posted web message without checking the
    /// origin (a postMessage-origin weakness). Set from any [`Signal::Message`].
    msg_unchecked: bool,
}

/// The sources of each reach load, the last first. A segment added to the
/// path gives another page, or none, on most servers: it gets a load of its
/// own, after the page as it is.
fn reach_loads(sources: &[SeedSource]) -> Vec<Vec<SeedSource>> {
    let (path, page): (Vec<_>, Vec<_>) = sources
        .iter()
        .cloned()
        .partition(|s| s.source == Source::Path);
    [path, page].into_iter().filter(|l| !l.is_empty()).collect()
}

impl DomScan {
    /// A scan of the page at `url` with `opts`.
    pub fn new(url: impl Into<String>, opts: Options) -> Self {
        DomScan {
            url: url.into(),
            reach: reach_loads(&opts.sources),
            opts,
            next_id: 1,
            cands: Vec::new(),
            poisons: Vec::new(),
            poisons_built: false,
            jobs: HashMap::new(),
            probes: 0,
            msg_unchecked: false,
        }
    }

    /// The most probes a scan with these options could make (for budgets and
    /// approval costs): the reach probes, plus one survive and one confirm per
    /// source and one per prototype-pollution (source, template), capped at
    /// `max_probes`.
    pub fn planned(opts: &Options) -> usize {
        let per = if opts.markers.is_empty() { 1 } else { 2 };
        let pollute = opts.pollution_sources.len() * opts.pollution.len();
        reach_loads(&opts.sources).len().max(1)
            + (opts.sources.len() * per + pollute).min(opts.max_probes)
    }

    fn id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// The next thing to do.
    pub fn step(&mut self) -> Step {
        if self.opts.sources.is_empty() {
            return Step::Done;
        }
        // 1. Reach: every source seeded, in as few loads as can be.
        if let Some(sources) = self.reach.pop() {
            let id = self.id();
            self.jobs.insert(id, Job::Reach);
            let note = format!("reach, {} source(s)", sources.len());
            let plants = sources
                .iter()
                .map(|s| Plant {
                    source: s.source,
                    name: s.name.clone(),
                    value: s.tracer.clone(),
                    raw: false,
                })
                .collect();
            return Step::Probe(Probe {
                id,
                phase: Phase::Reach,
                plants,
                note,
            });
        }
        // 2. Survive: one load per reached candidate.
        if self.probes < self.opts.max_probes
            && let Some(i) = self.cands.iter().position(|c| !c.survive_sent)
        {
            self.cands[i].survive_sent = true;
            self.probes += 1;
            let id = self.id();
            self.jobs.insert(id, Job::Survive(i));
            let c = &self.cands[i];
            let value = format!("{}{}{}", c.tracer, self.opts.delimiters, SENTINEL);
            return Step::Probe(Probe {
                id,
                phase: Phase::Survive,
                plants: vec![Plant {
                    source: c.source,
                    name: c.source_name.clone(),
                    value,
                    raw: false,
                }],
                note: format!(
                    "survive, {} -> {}",
                    source_label(c.source, &c.source_name),
                    c.sink_name
                ),
            });
        }
        // 3. Confirm: one load per candidate a marker can confirm.
        if !self.opts.markers.is_empty()
            && self.probes < self.opts.max_probes
            && let Some(i) = self.cands.iter().position(|c| self.wants_confirm(c))
        {
            self.cands[i].confirm_sent = true;
            self.probes += 1;
            let id = self.id();
            self.jobs.insert(id, Job::Confirm(i));
            let c = &self.cands[i];
            let marker = self.marker_for(c.sink.class()).unwrap().clone();
            return Step::Probe(Probe {
                id,
                phase: Phase::Confirm,
                plants: vec![Plant {
                    source: c.source,
                    name: c.source_name.clone(),
                    value: marker.value,
                    raw: false,
                }],
                note: format!(
                    "confirm, {} -> {}",
                    source_label(c.source, &c.source_name),
                    c.sink_name
                ),
            });
        }
        // 4. Pollute: one load per (source, payload template), independent of
        //    the reach phase — prototype pollution needs no prior reach.
        if !self.poisons_built {
            self.build_poisons();
        }
        if self.probes < self.opts.max_probes
            && let Some(i) = self.poisons.iter().position(|p| !p.sent)
        {
            self.poisons[i].sent = true;
            self.probes += 1;
            let id = self.id();
            self.jobs.insert(id, Job::Pollute(i));
            let p = &self.poisons[i];
            let value = p
                .template
                .replace("{k}", &p.tracer)
                .replace("{v}", &p.tracer);
            return Step::Probe(Probe {
                id,
                phase: Phase::Pollute,
                plants: vec![Plant {
                    source: p.source,
                    name: String::new(),
                    value,
                    raw: true,
                }],
                note: format!("pollute, {:?}", p.source),
            });
        }
        Step::Done
    }

    /// Build the prototype-pollution probes: one per (source, template), each
    /// with a fresh tracer used as both the poison key and value.
    fn build_poisons(&mut self) {
        self.poisons_built = true;
        if self.opts.pollution.is_empty() || self.opts.pollution_sources.is_empty() {
            return;
        }
        let mut n = 0u32;
        for &source in &self.opts.pollution_sources {
            for template in &self.opts.pollution {
                n += 1;
                self.poisons.push(Poison {
                    source,
                    template: template.clone(),
                    tracer: format!("{}p{n:x}", crate::TRACER_PREFIX),
                    sent: false,
                    confirmed: false,
                });
            }
        }
    }

    /// Whether candidate `c` should get a confirm probe: a marker exists for
    /// its class, it is not confirmed and has not been tried, and — for DOM
    /// XSS — its break-out characters survived. A navigation sink (open
    /// redirect) has no break-out to gate on: a reach is enough to be worth
    /// steering the destination off-origin.
    fn wants_confirm(&self, c: &Cand) -> bool {
        if c.confirmed || c.confirm_sent {
            return false;
        }
        let class = c.sink.class();
        if self.marker_for(class).is_none() {
            return false;
        }
        match class {
            Class::OpenRedirect => true,
            _ => c.survived.as_deref().is_some_and(breaks_out),
        }
    }

    fn marker_for(&self, class: Class) -> Option<&Marker> {
        self.opts.markers.iter().find(|m| m.class == class)
    }

    /// Take the signals a probe's page load reported.
    pub fn record(&mut self, id: u32, signals: &[Signal]) {
        // A message listener that handled the posted web message without
        // reading the origin is a postMessage-origin weakness, whichever probe
        // posted the message (the driver posts the Message source's tracer).
        if signals
            .iter()
            .any(|s| matches!(s, Signal::Message(m) if !m.origin_checked))
        {
            self.msg_unchecked = true;
        }
        let Some(job) = self.jobs.get(&id).copied() else {
            return;
        };
        match job {
            Job::Reach => self.record_reach(signals),
            Job::Survive(i) => self.record_survive(i, signals),
            Job::Confirm(i) => self.record_confirm(i, signals),
            Job::Pollute(i) => self.record_pollute(i, signals),
        }
    }

    fn record_reach(&mut self, signals: &[Signal]) {
        for cand in interpret(signals) {
            // DOM XSS (markup, code and library sinks) and client-side open
            // redirect (navigation sinks). Prototype pollution and postMessage
            // are later rules.
            if !matches!(cand.class, Class::Xss | Class::OpenRedirect) {
                continue;
            }
            // The tracer that reached names the source; match it to a seed so
            // the survive and confirm phases can plant in the same place.
            let tracer = self
                .tracer_at(&cand.value, cand.offset)
                .or_else(|| self.tracer_of(cand.source, &cand.source_name))
                .unwrap_or_default();
            if self.cands.iter().any(|c| {
                c.source == cand.source && c.source_name == cand.source_name && c.sink == cand.sink
            }) {
                continue;
            }
            // A navigation sink has no markup break-out to probe, so an open
            // redirect skips the survive phase and goes straight to confirm.
            let skip_survive = cand.sink.class() == Class::OpenRedirect;
            self.cands.push(Cand {
                source: cand.source,
                source_name: cand.source_name,
                tracer,
                sink: cand.sink,
                sink_name: cand.sink_name,
                url: cand.url,
                value: cand.value,
                offset: cand.offset,
                stack: cand.stack,
                hits: cand.hits,
                survived: None,
                confirmed: false,
                survive_sent: skip_survive,
                confirm_sent: false,
            });
        }
    }

    /// The seeded tracer at `offset` in `value`, if the value carries one.
    fn tracer_at(&self, value: &str, offset: u32) -> Option<String> {
        let rest = value.get(offset as usize..)?;
        self.opts
            .sources
            .iter()
            .find(|s| rest.starts_with(&s.tracer))
            .map(|s| s.tracer.clone())
    }

    fn tracer_of(&self, source: Source, name: &str) -> Option<String> {
        self.opts
            .sources
            .iter()
            .find(|s| s.source == source && s.name == name)
            .map(|s| s.tracer.clone())
    }

    fn record_survive(&mut self, i: usize, signals: &[Signal]) {
        let Some(c) = self.cands.get_mut(i) else {
            return;
        };
        let mut survived = String::new();
        for sig in signals {
            // Read only the region the probe planted — between the tracer and
            // the sentinel — so the app's own template markup around the
            // reflected value is never counted.
            if let Signal::Sink(h) = sig
                && h.sink == c.sink
                && let Some(pos) = h.value.find(&c.tracer)
            {
                let after = &h.value[pos + c.tracer.len()..];
                let region = match after.find(SENTINEL) {
                    Some(end) => &after[..end],
                    None => continue,
                };
                let got = surviving(&self.opts.delimiters, region);
                for ch in got.chars() {
                    if !survived.contains(ch) {
                        survived.push(ch);
                    }
                }
            }
        }
        c.survived = Some(survived);
    }

    fn record_confirm(&mut self, i: usize, signals: &[Signal]) {
        let Some(c) = self.cands.get_mut(i) else {
            return;
        };
        let confirmed = signals.iter().any(|sig| {
            matches!(sig, Signal::Proof(p)
                if p.sink.class() == c.sink.class()
                    && (p.source == c.source || p.source == Source::Other))
        });
        if confirmed {
            c.confirmed = true;
        }
    }

    /// Take a pollution probe's signals: a reported property named with this
    /// poison's tracer means `Object.prototype` was polluted from its source.
    fn record_pollute(&mut self, i: usize, signals: &[Signal]) {
        let Some(p) = self.poisons.get_mut(i) else {
            return;
        };
        let hit = signals
            .iter()
            .any(|sig| matches!(sig, Signal::Pollution(h) if h.property.starts_with(&p.tracer)));
        if hit {
            p.confirmed = true;
        }
    }

    /// The findings so far: one per reached source → sink, and one per
    /// confirmed prototype pollution.
    pub fn report(&self) -> Vec<DomFinding> {
        let mut out: Vec<DomFinding> = self
            .cands
            .iter()
            .map(|c| DomFinding {
                class: c.sink.class(),
                source: c.source,
                source_name: c.source_name.clone(),
                sink: c.sink,
                sink_name: c.sink_name.clone(),
                url: c.url.clone(),
                confirmed: c.confirmed,
                survived: c.survived.clone().unwrap_or_default(),
                value: c.value.clone(),
                offset: c.offset,
                stack: c.stack.clone(),
                hits: c.hits,
            })
            .collect();
        // Prototype pollution: only confirmed poisons are findings (a payload
        // that changed nothing is not a vulnerability, unlike a bare reach),
        // one per source (several payload notations can confirm the same one).
        let mut polluted: Vec<Source> = Vec::new();
        for p in self.poisons.iter().filter(|p| p.confirmed) {
            if polluted.contains(&p.source) {
                continue;
            }
            polluted.push(p.source);
            out.push(DomFinding {
                class: Class::PrototypePollution,
                source: p.source,
                source_name: String::new(),
                sink: Sink::Other,
                sink_name: "Object.prototype".into(),
                url: self.url.clone(),
                confirmed: true,
                survived: String::new(),
                value: p.template.clone(),
                offset: 0,
                stack: Vec::new(),
                hits: 1,
            });
        }
        // postMessage origin: a message listener handled our posted web message
        // without validating the origin. It is confirmed when the message's
        // data also reached a dangerous sink (there is a Message-sourced reach),
        // which demonstrates the unchecked message flows somewhere it matters.
        if self.msg_unchecked {
            let reached = self.cands.iter().any(|c| c.source == Source::Message);
            out.push(DomFinding {
                class: Class::PostMessage,
                source: Source::Message,
                source_name: String::new(),
                sink: Sink::Other,
                sink_name: "message listener".into(),
                url: self.url.clone(),
                confirmed: reached,
                survived: String::new(),
                value: String::new(),
                offset: 0,
                stack: Vec::new(),
                hits: 1,
            });
        }
        out
    }

    /// The page being scanned.
    pub fn url(&self) -> &str {
        &self.url
    }
}

/// Whether the surviving characters are enough to introduce new markup: both
/// angle brackets reached the sink unescaped. The clearest DOM XSS signal,
/// used to decide whether a confirm probe is worth a page load.
pub fn breaks_out(survived: &str) -> bool {
    survived.contains('<') && survived.contains('>')
}

fn source_label(source: Source, name: &str) -> String {
    if name.is_empty() {
        format!("{source:?}")
    } else {
        format!("{source:?}:{name}")
    }
}

#[cfg(test)]
mod tests;
