//! Versions of server products as they announce them and as Bitnami's
//! records write them. There is no shared standard, so only forms whose
//! meaning is clear are read:
//!
//! - `2.4.49`, up to six numbers;
//! - `8.1.0RC1`, `9.0.0-M3`, `4.0-beta1`: before the release;
//! - `1.0.2k` (OpenSSL), `2.4.7-p3` (Magento), `5.3.2-pl1`: after it;
//! - `17.0.21-1`, `9.0.35-3.57.3`: a packager's revision of the same
//!   software, so equal to it. Semantic Versioning would read these as
//!   pre-releases.

use super::{number, runs, strip_prefix};

/// The fields are in the order they are compared in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Server {
    /// Without trailing zeros.
    numbers: Vec<u128>,
    stage: Stage,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    /// Which stage, then its numbers.
    Before(u8, Vec<u128>),
    Release,
    Letter(String),
    Patch(Vec<u128>),
}

pub(super) fn parse(s: &str) -> Option<Server> {
    let s = strip_prefix(s).to_ascii_lowercase();
    let s = s.split(['+', '~']).next()?;
    let end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (core, tail) = s.split_at(end);
    // `9.0.0.M1`: the dot belongs to what follows.
    let core = if tail.is_empty() {
        core
    } else {
        core.strip_suffix('.').unwrap_or(core)
    };
    let mut numbers: Vec<u128> = core.split('.').map(number).collect::<Option<_>>()?;
    if numbers.len() > 6 {
        return None;
    }
    while numbers.len() > 1 && numbers.last() == Some(&0) {
        numbers.pop();
    }
    Some(Server {
        numbers,
        stage: stage(tail)?,
    })
}

fn stage(tail: &str) -> Option<Stage> {
    let body = tail.trim_start_matches(['-', '_', '.']);
    if body.is_empty() {
        return tail.is_empty().then_some(Stage::Release);
    }
    if body.starts_with(|c: char| c.is_ascii_digit()) {
        return Some(Stage::Release);
    }
    let parts = runs(body);
    let word = *parts.first()?;
    let glued = body.len() == tail.len();
    if glued && parts.len() == 1 && word.len() <= 2 {
        // 1.0.2k, 1.0.2zb. The longer one is the later.
        return Some(Stage::Letter(format!("{}{word}", word.len())));
    }
    let numbers = || {
        parts[1..]
            .iter()
            .map(|p| number(p))
            .collect::<Option<Vec<_>>>()
    };
    let before = match word {
        "dev" | "snapshot" | "nightly" => 0,
        "alpha" | "a" => 1,
        "beta" | "b" => 2,
        "m" | "milestone" | "preview" | "pre" => 3,
        "rc" | "cr" => 4,
        "p" | "pl" | "patch" => return Some(Stage::Patch(numbers()?)),
        "final" | "ga" | "release" | "stable" | "lts" if parts.len() == 1 => {
            return Some(Stage::Release);
        }
        _ => return None,
    };
    Some(Stage::Before(before, numbers()?))
}
