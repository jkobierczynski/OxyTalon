//! PHP versions: Composer's normal form, ordered by PHP's
//! `version_compare`.

use super::number;

/// The fields are in the order they are compared in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Composer {
    numbers: Vec<u128>,
    stage: Stage,
    stage_numbers: Vec<u128>,
    /// `-dev` after a stage comes before the stage.
    not_dev: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Dev,
    Alpha,
    Beta,
    Rc,
    Stable,
    Patch,
}

pub(super) fn parse(s: &str) -> Option<Composer> {
    let s = s.to_ascii_lowercase();
    let s = s.split('+').next()?;
    let s = s.split('@').next()?;
    let s = s.strip_prefix('v').unwrap_or(s);
    let end = s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len());
    let (core, tail) = s.split_at(end);
    let core = core.trim_end_matches(['.', '-', '_']);

    let mut numbers: Vec<u128> = core
        .split(['.', '-', ':'])
        .map(number)
        .collect::<Option<_>>()?;
    let first = core.split(['.', '-', ':']).next()?.len();
    if first <= 5 && numbers.len() <= 4 && !core.contains(['-', ':']) {
        numbers.resize(4, 0);
    } else if first < 4 {
        // Only dates (2020-01-02, 20200102) may be written another way.
        return None;
    }

    let mut rest = tail;
    let mut not_dev = true;
    if let Some(r) = rest.strip_suffix("dev") {
        rest = r.trim_end_matches(['.', '-']);
        not_dev = false;
    }
    let digits = rest
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(rest.len());
    let stage = match &rest[..digits] {
        "" if not_dev => Stage::Stable,
        "" => Stage::Dev,
        "stable" => Stage::Stable,
        "alpha" | "a" => Stage::Alpha,
        "beta" | "b" => Stage::Beta,
        "rc" => Stage::Rc,
        "patch" | "pl" | "p" => Stage::Patch,
        _ => return None,
    };
    let after = rest[digits..].trim_start_matches(['.', '-']);
    let stage_numbers = if after.is_empty() || stage == Stage::Stable {
        Vec::new()
    } else {
        after.split(['.', '-']).map(number).collect::<Option<_>>()?
    };
    Some(Composer {
        numbers,
        stage,
        stage_numbers,
        not_dev,
    })
}
