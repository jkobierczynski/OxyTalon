//! OxyTalon active scanner engine (pure, no I/O).
//!
//! The active scanner sends attack variants of a chosen request and reports
//! what they reveal, as ZAP's active scanner does. This crate holds everything
//! that can be decided without touching the network:
//!
//! - [`points`]: the insertion points of a raw request and how to inject into them;
//! - [`rule::ActiveRule`]: the rule interface, run over a [`probe::Probe`];
//! - [`policy`]: strength, threshold and which rules and categories run;
//! - [`diff`], [`timing`], [`canary`]: comparison and confirmation helpers;
//! - [`rules`]: the built-in rules, ported from OWASP ZAP (Apache-2.0).
//!
//! Every request a rule makes goes through its [`probe::Probe`]. The engine's
//! probe sends through `oxytalon_replay::send` with the scope-checked
//! connector, so scope is enforced after DNS and nothing leaves that path;
//! tests use a fake probe and the rules never do I/O themselves.

pub mod backslash;
pub mod canary;
#[cfg(test)]
mod catalog;
pub mod diff;
pub mod encode;
pub mod html;
pub mod oast;
pub mod points;
pub mod policy;
pub mod probe;
pub mod raw;
pub mod rule;
pub mod rules;
pub mod timing;
pub mod upload_locate;
pub mod util;

/// Proofs and verifiers (`Finding::proof`).
pub use oxytalon_verify as verify;
pub use points::{InsertionPoint, PointKind, PointOptions, points};
pub use policy::{Effective, Policy, RuleSetting, Strength, Threshold};
pub use probe::{BoxFuture, Probe, ProbeError, Response};
pub use rule::{ActiveRule, AlertDef, Category, Cx, Finding, RuleScope};
pub use rules::all as all_rules;
