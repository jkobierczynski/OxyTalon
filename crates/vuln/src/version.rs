//! Version order, each ecosystem by its own rules.
//!
//! The orders were compared (2026-12-24) with the ecosystems' own implementations
//! (node-semver, Python's packaging, Composer, Maven's ComparableVersion,
//! RubyGems) over the versions in OSV's exports; `tests.rs` keeps a sample.

mod composer;
mod gem;
mod maven;
mod pep440;
mod semver;
mod server;

use std::cmp::Ordering;

use crate::Ecosystem;

/// Longest version read.
const MAX_VERSION: usize = 128;

/// A version, ordered by its ecosystem's rules. Two versions written
/// differently can be equal (`1.0` and `1.0.0` in Maven).
#[derive(Debug, Clone)]
pub struct Version {
    order: Order,
    /// The leading numbers as written.
    numbers: Vec<u128>,
}

#[derive(Debug, Clone)]
enum Order {
    Semver(semver::Semver),
    Pep440(pep440::Pep440),
    Composer(composer::Composer),
    Maven(maven::Maven),
    Gem(gem::Gem),
    Server(server::Server),
}

impl Version {
    /// `None` when the ecosystem's rules cannot read it.
    pub fn parse(ecosystem: Ecosystem, s: &str) -> Option<Version> {
        let s = s.trim();
        if s.is_empty() || s.len() > MAX_VERSION || !s.is_ascii() {
            return None;
        }
        let order = match ecosystem {
            Ecosystem::Npm => Order::Semver(semver::npm(s)?),
            Ecosystem::Go => Order::Semver(semver::go(s)?),
            Ecosystem::NuGet => Order::Semver(semver::nuget(s)?),
            Ecosystem::PyPi => Order::Pep440(pep440::parse(s)?),
            Ecosystem::Packagist => Order::Composer(composer::parse(s)?),
            Ecosystem::Maven => Order::Maven(maven::parse(s)?),
            Ecosystem::RubyGems => Order::Gem(gem::parse(s)?),
            Ecosystem::Bitnami => Order::Server(server::parse(s)?),
        };
        Some(Version {
            order,
            numbers: leading_numbers(s),
        })
    }

    /// `None` when the two come from ecosystems with different rules.
    pub fn compare(&self, other: &Version) -> Option<Ordering> {
        Some(match (&self.order, &other.order) {
            (Order::Semver(a), Order::Semver(b)) => a.cmp(b),
            (Order::Pep440(a), Order::Pep440(b)) => a.cmp(b),
            (Order::Composer(a), Order::Composer(b)) => a.cmp(b),
            (Order::Maven(a), Order::Maven(b)) => a.cmp(b),
            (Order::Gem(a), Order::Gem(b)) => a.cmp(b),
            (Order::Server(a), Order::Server(b)) => a.cmp(b),
            _ => return None,
        })
    }

    /// The leading numbers: 2, 4 and 49 of `2.4.49-rc1`.
    pub fn numbers(&self) -> &[u128] {
        &self.numbers
    }
}

/// Reads `N.N.N...` from the start, after an optional `v`, `=` or `go`.
fn leading_numbers(s: &str) -> Vec<u128> {
    let s = strip_prefix(s);
    let mut out = Vec::new();
    for part in s.split('.') {
        let digits = part.len() - part.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        match number(&part[..digits]) {
            Some(n) => out.push(n),
            None => break,
        }
        if digits < part.len() {
            break;
        }
    }
    out
}

fn strip_prefix(s: &str) -> &str {
    let s = s.strip_prefix("go").unwrap_or(s);
    s.trim_start_matches(['v', 'V', '=', ' '])
}

/// Digits only, up to 38 of them.
fn number(s: &str) -> Option<u128> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Splits `s` where digits and letters meet, leaving out everything else:
/// `rc-2.x1` gives `rc`, `2`, `x`, `1`.
fn runs(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for word in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        let mut rest = word;
        while let Some(first) = rest.chars().next() {
            let digit = first.is_ascii_digit();
            let end = rest
                .find(|c: char| c.is_ascii_digit() != digit)
                .unwrap_or(rest.len());
            out.push(&rest[..end]);
            rest = &rest[end..];
        }
    }
    out
}
