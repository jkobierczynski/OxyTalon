//! What the DOM instrumentation reports, and how a run's reports become
//! finding candidates.
//!
//! These types deserialize the JSON the in-page binding sends (see
//! `INSTRUMENT_JS`), and [`interpret`] turns a run's [`Signal`]s into
//! deduplicated [`Candidate`]s. Everything here is pure: no browser, no I/O.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Where a page reads input an attacker can influence. A tracer is planted in
/// each one, so a sink hit names the source its value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case", from = "String")]
pub enum Source {
    /// The URL fragment (`#…`).
    Fragment,
    /// The query string (`?…`).
    Query,
    /// A path segment.
    Path,
    /// `document.referrer`.
    Referrer,
    /// `window.name`.
    WindowName,
    /// `localStorage` or `sessionStorage`.
    Storage,
    /// `document.cookie`.
    Cookie,
    /// The `data` of a `postMessage`.
    Message,
    /// A source the script could not place.
    #[default]
    Other,
}

impl From<String> for Source {
    fn from(s: String) -> Self {
        match s.as_str() {
            "fragment" => Source::Fragment,
            "query" => Source::Query,
            "path" => Source::Path,
            "referrer" => Source::Referrer,
            "window_name" => Source::WindowName,
            "storage" => Source::Storage,
            "cookie" => Source::Cookie,
            "message" => Source::Message,
            _ => Source::Other,
        }
    }
}

/// What a tracer flows into: an API that turns a string into markup, code or
/// navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case", from = "String")]
pub enum Sink {
    /// `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`.
    Html,
    /// `eval`, the `Function` constructor, string `setTimeout`/`setInterval`.
    Code,
    /// `location`/`assign`/`replace`, an anchor `href`, a script or iframe `src`.
    Navigation,
    /// A library sink (jQuery, a framework).
    Library,
    /// A sink the script could not place.
    #[default]
    Other,
}

impl From<String> for Sink {
    fn from(s: String) -> Self {
        match s.as_str() {
            "html" => Sink::Html,
            "code" => Sink::Code,
            "navigation" => Sink::Navigation,
            "library" => Sink::Library,
            _ => Sink::Other,
        }
    }
}

impl Sink {
    /// The vulnerability class a reached sink belongs to: markup, code and
    /// library sinks are DOM XSS; a navigation sink is a client-side open
    /// redirect.
    pub fn class(self) -> Class {
        match self {
            Sink::Navigation => Class::OpenRedirect,
            Sink::Html | Sink::Code | Sink::Library | Sink::Other => Class::Xss,
        }
    }
}

/// The vulnerability class a finding belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// A source reached a markup or code sink: DOM XSS.
    Xss,
    /// A source reached a navigation sink: client-side open redirect.
    OpenRedirect,
    /// `Object.prototype` was polluted from a source.
    PrototypePollution,
    /// A `postMessage` handler acted on an untrusted origin.
    PostMessage,
}

impl Class {
    /// The finding check id for this class (`dom/xss`, `dom/open-redirect`, …).
    pub fn check_id(self) -> &'static str {
        match self {
            Class::Xss => "dom/xss",
            Class::OpenRedirect => "dom/open-redirect",
            Class::PrototypePollution => "dom/prototype-pollution",
            Class::PostMessage => "dom/postmessage-origin",
        }
    }
}

/// One thing the instrumentation reported, tagged by `kind`.
///
/// The script in this PR emits [`Signal::Sink`]; the other variants are part of
/// the stable record format for later PRs (postMessage, prototype pollution and
/// the confirmation-marker proof) so the format does not change under them.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Signal {
    /// A tracer reached a sink.
    Sink(SinkHit),
    /// A `postMessage` was sent or received.
    Message(MessageHit),
    /// `Object.prototype` gained a property from a source.
    Pollution(PollutionHit),
    /// A confirmation marker executed — the proof fired.
    Proof(ProofHit),
}

/// A tracer that reached a sink: the backbone of a DOM XSS or open-redirect
/// finding. It is a reach, not yet a demonstration — [`ProofHit`] confirms.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct SinkHit {
    pub source: Source,
    /// The source instance: a parameter name, a storage key, a cookie name.
    pub source_name: String,
    /// The opaque tracer that arrived.
    pub tracer: String,
    pub sink: Sink,
    /// The sink API as named in the page (`Element.innerHTML`, `document.write`).
    pub sink_name: String,
    /// The whole argument the sink received (cut by the script).
    pub value: String,
    /// Byte offset of the tracer inside `value`.
    pub offset: u32,
    /// The call stack at the sink, newest frame first.
    pub stack: Vec<String>,
    /// The page URL when the sink fired.
    pub url: String,
}

/// A `postMessage` the page sent or received, and whether its handler checked
/// the origin. Emitted by a later PR.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct MessageHit {
    /// `received` or `sent`.
    pub direction: String,
    /// The origin as the page saw it.
    pub origin: String,
    /// Whether the handler read `event.origin` before acting.
    pub origin_checked: bool,
    /// A short preview of the message data.
    pub data: String,
    pub url: String,
}

/// A property that appeared on `Object.prototype` after a source was merged in.
/// Emitted by a later PR.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct PollutionHit {
    /// The property that appeared on `Object.prototype`.
    pub property: String,
    pub source: Source,
    pub source_name: String,
    pub url: String,
}

/// A confirmation marker that executed: the driver's binding was called from a
/// place the marker reached, so the finding is confirmed. Emitted by a later PR.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct ProofHit {
    pub sink: Sink,
    pub sink_name: String,
    pub source: Source,
    pub source_name: String,
    /// The marker that executed (from the operator table or the safe defaults).
    pub marker: String,
    pub url: String,
}

/// A finding candidate: a source that reached a sink on a page, with whether a
/// confirmation marker ran for it and the evidence from the first reaching hit.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Candidate {
    pub class: Class,
    pub source: Source,
    pub source_name: String,
    pub sink: Sink,
    pub sink_name: String,
    pub url: String,
    /// True once a confirmation marker executed for this source → sink.
    pub confirmed: bool,
    /// The argument the first reaching hit's sink received.
    pub value: String,
    /// Byte offset of the tracer inside `value`.
    pub offset: u32,
    /// The call stack of the first reaching hit.
    pub stack: Vec<String>,
    /// How many sink hits backed this candidate.
    pub hits: u32,
}

/// Group a run's signals into deduplicated candidates.
///
/// Sink hits are grouped by page, source and sink category, counting the hits
/// and keeping the first one's evidence. A proof for the same page, source and
/// sink marks its candidate confirmed, or stands up a confirmed candidate on
/// its own when no sink hit preceded it. Candidates keep first-seen order.
pub fn interpret(signals: &[Signal]) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    let mut idx: HashMap<String, usize> = HashMap::new();
    let key = |url: &str, s: Source, n: &str, k: Sink| format!("{url}\u{1}{s:?}\u{1}{n}\u{1}{k:?}");
    for sig in signals {
        match sig {
            Signal::Sink(h) => {
                let k = key(&h.url, h.source, &h.source_name, h.sink);
                if let Some(&i) = idx.get(&k) {
                    out[i].hits += 1;
                } else {
                    idx.insert(k, out.len());
                    out.push(Candidate {
                        class: h.sink.class(),
                        source: h.source,
                        source_name: h.source_name.clone(),
                        sink: h.sink,
                        sink_name: h.sink_name.clone(),
                        url: h.url.clone(),
                        confirmed: false,
                        value: h.value.clone(),
                        offset: h.offset,
                        stack: h.stack.clone(),
                        hits: 1,
                    });
                }
            }
            Signal::Proof(p) => {
                let k = key(&p.url, p.source, &p.source_name, p.sink);
                if let Some(&i) = idx.get(&k) {
                    out[i].confirmed = true;
                } else {
                    idx.insert(k, out.len());
                    out.push(Candidate {
                        class: p.sink.class(),
                        source: p.source,
                        source_name: p.source_name.clone(),
                        sink: p.sink,
                        sink_name: p.sink_name.clone(),
                        url: p.url.clone(),
                        confirmed: true,
                        value: p.marker.clone(),
                        offset: 0,
                        stack: Vec::new(),
                        hits: 0,
                    });
                }
            }
            Signal::Message(_) | Signal::Pollution(_) => {}
        }
    }
    out
}

/// Of the delimiter characters planted as a tracer's value, the ones that
/// arrived at the sink intact.
///
/// The confirmation step plants a short run of the delimiters that matter for a
/// sink's context and reads back what reached the sink; the characters that
/// survive define what the context allows. Duplicates in `planted` are
/// reported once, in the order they first appear.
pub fn surviving(planted: &str, arrived: &str) -> String {
    let mut out = String::new();
    for c in planted.chars() {
        if !out.contains(c) && arrived.contains(c) {
            out.push(c);
        }
    }
    out
}
