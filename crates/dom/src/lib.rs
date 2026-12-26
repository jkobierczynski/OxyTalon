//! DOM security testing (DOM Invader-style): the in-page instrumentation and
//! the records it reports.
//!
//! Pure: no I/O and no browser. The engine (`crates/core`) drives a headless
//! browser (`crates/cdp`) with [`INSTRUMENT_JS`], and feeds the [`Signal`]s it
//! reports to [`interpret`]. Nothing in this crate touches a target.
//!
//! The script seeds a unique, opaque tracer into every place a page reads
//! input an attacker can influence (the URL, `referrer`, `window.name`,
//! storage, cookies, messages), wraps the dangerous sinks, and reports when a
//! tracer reaches one. A tracer carries no markup and no code, so planting it
//! sets off no bug; it is only a label that names which source reached which
//! sink. The break-out strings that actually test execution — the confirmation
//! markers — are **not** here: the driver plants those from the operator's
//! table in a later step, so this crate carries no weaponised strings.
//!
//! [`live`] is for pages a person browses: it plants nothing and only watches.

pub mod live;
mod record;
mod redirect;
pub mod scan;
mod snapshot;

pub use record::{
    Candidate, Class, MessageHit, PollutionHit, ProofHit, Signal, Sink, SinkHit, Source, interpret,
    surviving,
};
pub use redirect::{Navigation, redirects};
pub use scan::{
    DEFAULT_DELIMITERS, DomFinding, DomScan, Marker, Options, Phase, Plant, Probe, SeedSource,
    Step, breaks_out,
};
pub use snapshot::{SNAPSHOT_JS, ShapeNode, parse_shape};

/// The instrumentation script, injected before any page script with
/// `Page.addScriptToEvaluateOnNewDocument`, so it runs first on every document
/// and frame. It registers the tracer values the driver seeded into the page's
/// sources, wraps the dangerous sinks, and calls the native binding [`BINDING`]
/// with a [`Signal`] whenever a tracer reaches a sink. It only observes; it
/// calls through to the real APIs, so the page behaves as it would unhooked.
pub const INSTRUMENT_JS: &str = include_str!("instrument.js");

/// The native binding the script calls to report (`Runtime.addBinding`). The
/// driver listens for `Runtime.bindingCalled` with this name and parses each
/// payload as a JSON [`Signal`].
pub const BINDING: &str = "__oxdom";

/// The prefix every tracer the driver seeds carries, so the script can find a
/// tracer in any source value and any sink argument without being handed a map.
pub const TRACER_PREFIX: &str = "oxsrc";

/// The host an open redirect is confirmed with: a page that goes there went
/// where the driver said. Nobody can register it (`.invalid`), so nothing is
/// ever contacted.
pub const REDIRECT_HOST: &str = "oxy-redirect.invalid";

#[cfg(test)]
mod tests;
