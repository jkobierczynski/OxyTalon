//! CVSS vectors and their scores: 2.0, 3.0, 3.1 and 4.0.
//!
//! The score is the base score. In version 4 the exploit maturity (`E`)
//! counts too, because the vectors of advisories carry it and it is part of
//! the one score that version has. Environmental, temporal and supplemental
//! metrics are read over: they are about somebody's own network, or change
//! by the day.

mod v3;
mod v4;

use std::fmt;

/// Which CVSS a vector is written in, oldest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CvssVersion {
    V2,
    V30,
    V31,
    V4,
}

impl CvssVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            CvssVersion::V2 => "2.0",
            CvssVersion::V30 => "3.0",
            CvssVersion::V31 => "3.1",
            CvssVersion::V4 => "4.0",
        }
    }
}

/// CVSS's own word for a score. Not a `Severity`, on purpose: what a
/// vulnerability could do is not what was found on a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rating {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl Rating {
    pub fn as_str(self) -> &'static str {
        match self {
            Rating::None => "none",
            Rating::Low => "low",
            Rating::Medium => "medium",
            Rating::High => "high",
            Rating::Critical => "critical",
        }
    }
}

/// A vector that could be read, with its score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vector {
    version: CvssVersion,
    tenths: u8,
}

impl Vector {
    /// `None` when a base metric is missing, given twice or has a value that
    /// version does not know.
    pub fn parse(s: &str) -> Option<Vector> {
        let s = s.trim().trim_matches(['(', ')']);
        if s.len() > 1000 {
            return None;
        }
        let (version, rest) = match s.split_once('/') {
            Some(("CVSS:4.0", r)) => (CvssVersion::V4, r),
            Some(("CVSS:3.1", r)) => (CvssVersion::V31, r),
            Some(("CVSS:3.0", r)) => (CvssVersion::V30, r),
            // Version 2 vectors have no prefix.
            Some((p, _)) if !p.starts_with("CVSS") => (CvssVersion::V2, s),
            _ => return None,
        };
        let metrics = Metrics::read(rest)?;
        let tenths = match version {
            CvssVersion::V2 => v3::score_v2(&metrics)?,
            CvssVersion::V30 | CvssVersion::V31 => v3::score(&metrics)?,
            CvssVersion::V4 => v4::score(&metrics)?,
        };
        Some(Vector { version, tenths })
    }

    pub fn version(self) -> CvssVersion {
        self.version
    }

    /// The score times ten, 0 to 100.
    pub fn tenths(self) -> u8 {
        self.tenths
    }

    pub fn rating(self) -> Rating {
        match (self.version, self.tenths) {
            // Version 2 has three ratings.
            (CvssVersion::V2, 0..=39) | (_, 1..=39) => Rating::Low,
            (_, 0) => Rating::None,
            (_, 40..=69) => Rating::Medium,
            (CvssVersion::V2, _) | (_, 70..=89) => Rating::High,
            _ => Rating::Critical,
        }
    }
}

/// `9.8 (critical, CVSS 3.1)`.
impl fmt::Display for Vector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{} ({}, CVSS {})",
            self.tenths / 10,
            self.tenths % 10,
            self.rating().as_str(),
            self.version.as_str()
        )
    }
}

/// The `NAME:VALUE` pairs of a vector.
struct Metrics<'a>(Vec<(&'a str, &'a str)>);

impl<'a> Metrics<'a> {
    fn read(s: &'a str) -> Option<Metrics<'a>> {
        let mut out: Vec<(&str, &str)> = Vec::new();
        for part in s.trim_end_matches('/').split('/') {
            let (k, v) = part.split_once(':')?;
            if k.is_empty() || v.is_empty() || out.iter().any(|(o, _)| *o == k) {
                return None;
            }
            out.push((k, v));
        }
        Some(Metrics(out))
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        self.0.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)
    }

    /// The place of a metric's value among `values`.
    fn level(&self, name: &str, values: &[&str]) -> Option<u8> {
        let v = self.get(name)?;
        let i = values.iter().position(|x| *x == v)?;
        u8::try_from(i).ok()
    }

    /// The weight of a metric's value.
    fn weight(&self, name: &str, weights: &[(&str, f64)]) -> Option<f64> {
        let v = self.get(name)?;
        weights.iter().find(|(x, _)| *x == v).map(|(_, w)| *w)
    }
}

/// A score from 0 to 10 in tenths.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn tenths(score: f64) -> u8 {
    score.clamp(0.0, 100.0) as u8
}
