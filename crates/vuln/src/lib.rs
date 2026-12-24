//! Vulnerability intelligence: from a product and a version to the
//! advisories that name it, and what may be said about each. No I/O.
//!
//! - [`Package`] and [`Cpe`] name a product; [`Ecosystem`] picks the rules
//!   its versions are ordered by ([`Version`]).
//! - [`Observed`] is a version as seen on a target, exact or partial.
//!   [`Database::lookup`] compares it with the affected ranges and gives a
//!   [`Verdict`] per vulnerability.
//! - [`data`] reads the data files; [`data::baseline`] is the one shipped.
//! - [`fingerprint`] recognises products and their versions in captured
//!   responses.
//! - [`conditions`] says what a CVE needs besides the version, and what of it a
//!   response shows.
//! - [`cvss`] scores vectors. A [`cvss::Rating`] says what could be at
//!   stake; it is a type of its own so that it cannot become a finding's
//!   severity by accident.
//! - [`state`] holds the rule everything here follows: **a vulnerable
//!   version is not a confirmed vulnerability.** Only a check that
//!   demonstrated it on the target confirms one.
//!
//! Whatever cannot be read (a version, an event of a range) makes the answer
//! [`Verdict::Undecided`], never a match.

mod advisory;
pub mod conditions;
mod cpe;
pub mod cvss;
pub mod data;
pub mod fingerprint;
mod package;
mod range;
mod sha1;
pub mod state;
pub mod version;

#[cfg(test)]
mod tests;

pub use advisory::{
    Advisory, Affected, Database, MAX_ADVISORIES, Match, ScoreSource, SourcedScore,
};
pub use cpe::Cpe;
pub use package::{Ecosystem, Package};
pub use range::{Event, Observed, Precision, Range, Verdict};
pub use sha1::sha1_hex;
pub use version::Version;
