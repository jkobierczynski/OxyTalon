//! Semantic Versioning as npm, Go and NuGet use it. Unlike
//! `oxytalon_market::Version` this reads what is found in the wild: a
//! leading `v`, missing numbers, a fourth number (NuGet), `1.0.0rc1`.

use std::cmp::Ordering;

use super::{number, strip_prefix};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Semver {
    numbers: [u128; 4],
    /// Identifiers after `-`; empty for a release.
    pre: Vec<Ident>,
}

/// Numbers sort before words.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Ident {
    Number(u128),
    Word(String),
}

pub(super) fn npm(s: &str) -> Option<Semver> {
    read(strip_prefix(s), 3, false)
}

/// Also Go's own releases: `go1.21rc2`.
pub(super) fn go(s: &str) -> Option<Semver> {
    let toolchain = s.starts_with("go");
    let s = strip_prefix(s);
    if toolchain && let Some(i) = s.find(|c: char| c.is_ascii_alphabetic()) {
        let (numbers, pre) = s.split_at(i);
        let word = pre.trim_end_matches(|c: char| c.is_ascii_digit());
        return read(
            &format!("{numbers}-{word}.{}", &pre[word.len()..]),
            3,
            false,
        );
    }
    read(s, 3, false)
}

/// Four numbers, and identifiers in any case are the same.
pub(super) fn nuget(s: &str) -> Option<Semver> {
    read(strip_prefix(s), 4, true)
}

fn read(s: &str, most: usize, fold_case: bool) -> Option<Semver> {
    let s = s.split('+').next()?;
    let end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (core, pre) = s.split_at(end);
    let mut numbers = [0; 4];
    let mut count = 0;
    for part in core.split('.') {
        if count == most {
            return None;
        }
        numbers[count] = number(part)?;
        count += 1;
    }
    let pre = match pre.strip_prefix('-') {
        Some(p) => p,
        // `1.0.0rc1`, as node-semver's loose mode reads it.
        None if pre.is_empty()
            || (count >= 3 && pre.starts_with(|c: char| c.is_ascii_alphabetic())) =>
        {
            pre
        }
        None => return None,
    };
    let mut idents = Vec::new();
    if s.len() > end {
        for i in pre.split('.') {
            if i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            idents.push(match number(i) {
                Some(n) => Ident::Number(n),
                None if fold_case => Ident::Word(i.to_ascii_lowercase()),
                None => Ident::Word(i.to_owned()),
            });
        }
    }
    Some(Semver {
        numbers,
        pre: idents,
    })
}

impl Ord for Semver {
    fn cmp(&self, o: &Self) -> Ordering {
        self.numbers
            .cmp(&o.numbers)
            // A release comes after its pre-releases.
            .then_with(|| self.pre.is_empty().cmp(&o.pre.is_empty()))
            .then_with(|| self.pre.cmp(&o.pre))
    }
}

impl PartialOrd for Semver {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
