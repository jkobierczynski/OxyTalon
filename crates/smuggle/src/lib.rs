//! HTTP request smuggling detection — pure, no I/O.
//!
//! Finds front-end/back-end desync (CL.TE, TE.CL and TE.TE header
//! obfuscation) by sending crafted requests and judging timing and
//! differential responses. The crate decides *what* to send and *what the
//! answers mean*; the engine runs the sends on a fresh, scope-checked
//! connection and feeds the answers back.
//!
//! See [`detect::Smuggle`] for the stepper and [`technique`] for the payloads.
//!
//! # Safety
//!
//! Timing probes stall only the attacker's own connection — they poison
//! nothing. The differential test smuggles a benign prefix and reads it back
//! on the attacker's *own* follow-up request, so it does not depend on
//! corrupting another user's traffic, and it never smuggles a state-changing
//! request. It is still intrusive: the module ships off by default and an
//! agent needs approval to run a scan.

pub mod detect;
pub mod h2;
pub mod request;
pub mod technique;

#[cfg(test)]
mod tests;

pub use detect::{
    Finding, Limits, Send, Smuggle, SmuggleObs, SmuggleProbe, SmuggleReport, SmuggleStep, StepObs,
};
pub use h2::H2Request;
pub use request::BaseRequest;
pub use technique::{Technique, catalogue, describe};

/// One entry of the technique catalogue, for listing over the API.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TechniqueInfo {
    pub id: String,
    pub label: String,
    pub description: String,
    pub cwe: u32,
}

/// The techniques a scan can run, described for a client.
pub fn technique_catalogue() -> Vec<TechniqueInfo> {
    catalogue()
        .into_iter()
        .map(|t| TechniqueInfo {
            id: t.id(),
            label: t.label().to_string(),
            description: describe(&t),
            cwe: t.cwe(),
        })
        .collect()
}
