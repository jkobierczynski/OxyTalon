//! Python versions, PEP 440.

use super::number;

/// The fields are in the order they are compared in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Pep440 {
    epoch: u128,
    /// Without trailing zeros.
    release: Vec<u128>,
    pre: Pre,
    /// `None` (no post-release) sorts first.
    post: Option<u128>,
    dev: Dev,
    local: Vec<Local>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Pre {
    /// `1.0.dev1` comes before `1.0a1`.
    DevOnly,
    /// 0 alpha, 1 beta, 2 release candidate.
    Stage(u8, u128),
    Final,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Dev {
    Number(u128),
    Not,
}

/// Words sort before numbers, and no local part before any.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Local {
    Word(String),
    Number(u128),
}

pub(super) fn parse(s: &str) -> Option<Pep440> {
    let s = s.to_ascii_lowercase();
    let s = s.strip_prefix('v').unwrap_or(&s);
    let (s, local) = match s.split_once('+') {
        Some((s, l)) => (s, Some(l)),
        None => (s, None),
    };
    let (epoch, s) = match s.split_once('!') {
        Some((e, s)) => (number(e)?, s),
        None => (0, s),
    };
    let mut r = Reader { rest: s };
    let mut release = vec![r.number()?];
    while let Some(after) = r.rest.strip_prefix('.')
        && after.starts_with(|c: char| c.is_ascii_digit())
    {
        r.rest = after;
        release.push(r.number()?);
    }
    while release.len() > 1 && release.last() == Some(&0) {
        release.pop();
    }
    let stage = r.tagged(&[
        ("alpha", 0),
        ("beta", 1),
        ("preview", 2),
        ("pre", 2),
        ("rc", 2),
        ("a", 0),
        ("b", 1),
        ("c", 2),
    ])?;
    // `1.0-1` is a post-release too.
    let post = match r
        .rest
        .strip_prefix('-')
        .filter(|a| a.starts_with(|c: char| c.is_ascii_digit()))
    {
        Some(after) => {
            r.rest = after;
            Some(r.number()?)
        }
        None => r
            .tagged(&[("post", 0), ("rev", 0), ("r", 0)])?
            .map(|(_, n)| n),
    };
    let dev = r.tagged(&[("dev", 0)])?.map(|(_, n)| n);
    if !r.rest.is_empty() {
        return None;
    }
    let pre = match stage {
        Some((s, n)) => Pre::Stage(s, n),
        None if post.is_none() && dev.is_some() => Pre::DevOnly,
        None => Pre::Final,
    };
    let local = match local {
        None => Vec::new(),
        Some(l) => l
            .split(['.', '-', '_'])
            .map(|p| match number(p) {
                Some(n) => Some(Local::Number(n)),
                None if !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric()) => {
                    Some(Local::Word(p.to_owned()))
                }
                None => None,
            })
            .collect::<Option<_>>()?,
    };
    Some(Pep440 {
        epoch,
        release,
        pre,
        post,
        dev: dev.map_or(Dev::Not, Dev::Number),
        local,
    })
}

struct Reader<'a> {
    rest: &'a str,
}

impl Reader<'_> {
    fn number(&mut self) -> Option<u128> {
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(self.rest.len());
        let n = number(&self.rest[..end])?;
        self.rest = &self.rest[end..];
        Some(n)
    }

    /// `[sep]word[sep][number]`, the number 0 when left out. The outer
    /// `None` is a number too long to read.
    fn tagged(&mut self, words: &[(&str, u8)]) -> Option<Option<(u8, u128)>> {
        let sep = ['.', '-', '_'];
        let body = self.rest.strip_prefix(sep).unwrap_or(self.rest);
        let Some((after, tag)) = words
            .iter()
            .find_map(|(w, t)| body.strip_prefix(w).map(|a| (a, *t)))
        else {
            return Some(None);
        };
        self.rest = after;
        let digits = after.strip_prefix(sep).unwrap_or(after);
        if !digits.starts_with(|c: char| c.is_ascii_digit()) {
            return Some(Some((tag, 0)));
        }
        self.rest = digits;
        Some(Some((tag, self.number()?)))
    }
}
