//! Version order: Semantic Versioning 2.0.0, `MAJOR.MINOR.PATCH` with an
//! optional `-prerelease` and `+build`.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use oxytalon_model::Error;

/// A parsed version. Build metadata is kept for display only: it does not
/// take part in the order, so two versions can be [`Ordering::Equal`]
/// without being written the same.
#[derive(Debug, Clone)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// Dot-separated identifiers after `-`; empty for a release.
    pub pre: Vec<String>,
    pub build: String,
}

impl Version {
    /// Whether this version will do where `min` is asked for: not older,
    /// and compatible as Semantic Versioning promises it, so with the same
    /// major version (before 1.0, the same minor version).
    pub fn serves(&self, min: &Version) -> bool {
        self >= min && self.major == min.major && (self.major > 0 || self.minor == min.minor)
    }
}

impl FromStr for Version {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        parse(s).ok_or_else(|| {
            Error::invalid(format!(
                "version {s:?}: use MAJOR.MINOR.PATCH, such as 1.4.0 or 2.0.0-beta.1"
            ))
        })
    }
}

fn parse(s: &str) -> Option<Version> {
    if s.len() > 64 {
        return None;
    }
    let (rest, build) = match s.split_once('+') {
        Some((r, b)) => (r, Some(b)),
        None => (s, None),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    let ident =
        |i: &str| !i.is_empty() && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let digits = |i: &str| !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit());
    let padded = |i: &str| i.len() > 1 && i.starts_with('0');
    let mut n = core.split('.');
    let mut num = || -> Option<u64> {
        let i = n.next()?;
        (digits(i) && !padded(i)).then(|| i.parse().ok())?
    };
    let (major, minor, patch) = (num()?, num()?, num()?);
    if n.next().is_some() {
        return None;
    }
    let pre: Vec<String> = match pre {
        None => Vec::new(),
        Some(p) => p.split('.').map(str::to_owned).collect(),
    };
    if pre.iter().any(|i| !ident(i) || (digits(i) && padded(i))) {
        return None;
    }
    if build.is_some_and(|b| b.split('.').any(|i| !ident(i))) {
        return None;
    }
    Some(Version {
        major,
        minor,
        patch,
        pre,
        build: build.unwrap_or_default().to_owned(),
    })
}

/// Numeric identifiers compare as numbers and come before words.
fn cmp_ident(a: &str, b: &str) -> Ordering {
    let num = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    match (num(a), num(b)) {
        // No leading zeros, so the longer number is the larger.
        (true, true) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.cmp(b),
    }
}

impl Ord for Version {
    fn cmp(&self, o: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(o.major, o.minor, o.patch))
            .then_with(|| match (self.pre.is_empty(), o.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self
                    .pre
                    .iter()
                    .zip(&o.pre)
                    .map(|(a, b)| cmp_ident(a, b))
                    .find(|c| c.is_ne())
                    .unwrap_or_else(|| self.pre.len().cmp(&o.pre.len())),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl PartialEq for Version {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o).is_eq()
    }
}

impl Eq for Version {}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        if !self.build.is_empty() {
            write!(f, "+{}", self.build)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        s.parse().unwrap()
    }

    #[test]
    fn versions_order_as_semver_says() {
        let order = [
            "0.9.10",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.2.0",
            "1.10.0",
            "2.0.0",
        ];
        for w in order.windows(2) {
            assert!(v(w[0]) < v(w[1]), "{} < {}", w[0], w[1]);
        }
        assert_eq!(v("1.0.0+a"), v("1.0.0+b"));
        assert_eq!(v("1.0.0-x-y.1+b.7").to_string(), "1.0.0-x-y.1+b.7");
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "v1.2.3",
            "1.2.3-",
            "1.2.3-01",
            "1.2.3-a..b",
            "1.2.3+",
            "1.2.3 ",
            "1.-2.3",
            "1.2.3-é",
            "99999999999999999999.0.0",
        ] {
            assert!(bad.parse::<Version>().is_err(), "{bad:?}");
        }
    }
}
