//! Ruby versions, as `Gem::Version` orders them.

use std::cmp::Ordering;

use super::{number, runs};

#[derive(Debug, Clone)]
pub(super) struct Gem {
    /// Without the zeros that end the release and the pre-release.
    segments: Vec<Segment>,
}

/// Words sort before numbers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Segment {
    Word(String),
    Number(u128),
}

pub(super) fn parse(s: &str) -> Option<Gem> {
    let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
    if !s.starts_with(|c: char| c.is_ascii_digit())
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || s.split(['.', '-']).any(str::is_empty)
    {
        return None;
    }
    let mut segments = Vec::new();
    for r in runs(&s.replace('-', ".pre.")) {
        segments.push(if r.starts_with(|c: char| c.is_ascii_digit()) {
            Segment::Number(number(r)?)
        } else {
            Segment::Word(r.to_owned())
        });
    }
    let split = segments
        .iter()
        .position(|s| matches!(s, Segment::Word(_)))
        .unwrap_or(segments.len());
    let mut pre = segments.split_off(split);
    for part in [&mut segments, &mut pre] {
        while part.last() == Some(&Segment::Number(0)) {
            part.pop();
        }
    }
    segments.append(&mut pre);
    Some(Gem { segments })
}

impl Gem {
    pub(super) fn cmp(&self, o: &Gem) -> Ordering {
        let (a, b) = (&self.segments, &o.segments);
        a.iter()
            .zip(b)
            .map(|(x, y)| x.cmp(y))
            .find(|c| c.is_ne())
            .unwrap_or_else(|| {
                // A word after the shared part makes a pre-release.
                let tail = |s: &[Segment], n: usize| match s.get(n) {
                    None => 1,
                    Some(Segment::Word(_)) => 0,
                    Some(Segment::Number(_)) => 2,
                };
                tail(a, b.len()).cmp(&tail(b, a.len()))
            })
    }
}
