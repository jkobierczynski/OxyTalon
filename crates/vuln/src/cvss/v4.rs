//! Scores of CVSS 4.0.
//!
//! The tables (`SCORES`, `HIGHEST`, `DEPTHS`) and the steps of `score` are
//! ported from FIRST's calculator,
//! <https://github.com/FIRSTdotorg/cvss-v4-calculator> at commit
//! c5b0d409ae9f57c44264c6ce5f27d89298e1d32a (`cvss_lookup.js`,
//! `max_composed.js`, `max_severity.js`, `cvss_score.js`):
//!
//! Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors,
//! SPDX-License-Identifier: BSD-2-Clause. The licence is in full in the
//! top-level `NOTICE`.
//!
//! One difference: a value that is exactly halfway (5.65) is rounded up. The
//! JavaScript rounds some of those down because of how it holds the number.

use super::{Metrics, tenths};

/// Every metric's values, worst first: a value's place is its distance, in
/// tenths, from the worst one.
const AV: &[&str] = &["N", "A", "L", "P"];
const PR: &[&str] = &["N", "L", "H"];
const UI: &[&str] = &["N", "P", "A"];
const AC: &[&str] = &["L", "H"];
const AT: &[&str] = &["N", "P"];
const VULNERABLE: &[&str] = &["H", "L", "N"];
/// Place 0 is `S` (safety), which only an environmental metric can give.
const SUBSEQUENT: &[&str] = &["S", "H", "L", "N"];

/// The highest vectors of each equivalence class: AV PR UI.
const HIGHEST_1: [&[[u8; 3]]; 3] = [
    &[[0, 0, 0]],
    &[[1, 0, 0], [0, 1, 0], [0, 0, 1]],
    &[[3, 0, 0], [1, 1, 1]],
];
/// AC AT.
const HIGHEST_2: [&[[u8; 2]]; 2] = [&[[0, 0]], &[[1, 0], [0, 1]]];
/// VC VI VA CR IR AR, by [`Class::three_six`].
const HIGHEST_36: [&[[u8; 6]]; 5] = [
    &[[0, 0, 0, 0, 0, 0]],
    &[[0, 0, 1, 1, 1, 0], [0, 0, 0, 1, 1, 1]],
    &[[1, 0, 0, 0, 0, 0], [0, 1, 0, 0, 0, 0]],
    &[
        [1, 0, 1, 0, 1, 0],
        [1, 0, 0, 0, 1, 1],
        [0, 1, 0, 1, 0, 1],
        [0, 1, 1, 1, 0, 0],
        [1, 1, 0, 0, 0, 1],
    ],
    &[[1, 1, 1, 0, 0, 0]],
];
/// SC SI SA.
const HIGHEST_4: [[u8; 3]; 3] = [[1, 0, 0], [1, 1, 1], [2, 2, 2]];

/// How many steps each class is deep.
const DEPTH_1: [u8; 3] = [1, 4, 5];
const DEPTH_2: [u8; 2] = [1, 2];
const DEPTH_36: [u8; 5] = [7, 6, 8, 8, 10];
const DEPTH_4: [u8; 3] = [6, 5, 4];

/// The equivalence classes of a vector ("macro vector").
#[derive(Clone, Copy)]
struct Class {
    one: usize,
    two: usize,
    /// EQ3 and EQ6 together: 00, 01, 10, 11, 21. There is no 20.
    three_six: usize,
    four: usize,
    five: usize,
}

impl Class {
    /// In tenths; `None` past the lowest class.
    fn score(self) -> Option<u8> {
        if self.two > 1 || self.three_six > 4 || self.five > 2 {
            return None;
        }
        SCORES
            .get(self.one * 10 + self.two * 5 + self.three_six)?
            .get(self.four * 3 + self.five)
            .copied()
    }
}

pub(super) fn score(m: &Metrics<'_>) -> Option<u8> {
    let one = [m.level("AV", AV)?, m.level("PR", PR)?, m.level("UI", UI)?];
    let two = [m.level("AC", AC)?, m.level("AT", AT)?];
    let vulnerable = [
        m.level("VC", VULNERABLE)?,
        m.level("VI", VULNERABLE)?,
        m.level("VA", VULNERABLE)?,
    ];
    let mut four = [0; 3];
    for (slot, name) in four.iter_mut().zip(["SC", "SI", "SA"]) {
        *slot = m.level(name, SUBSEQUENT).filter(|v| *v > 0)?;
    }
    let maturity = match m.get("E") {
        // Nobody said: taken as attacked.
        None | Some("X" | "A") => 0,
        Some("P") => 1,
        Some("U") => 2,
        Some(_) => return None,
    };
    if vulnerable == [2; 3] && four == [3; 3] {
        return Some(0);
    }

    let [vc, vi, va] = vulnerable;
    let class = Class {
        one: match one {
            [0, 0, 0] => 0,
            [av, ..] if av != 3 && one.contains(&0) => 1,
            _ => 2,
        },
        two: usize::from(two != [0, 0]),
        // The requirements are environmental, so they count as high, and any
        // high impact is in EQ6's first class.
        three_six: match (vc, vi, va) {
            (0, 0, _) => 0,
            _ if vulnerable.contains(&0) => 2,
            _ => 4,
        },
        four: if four.contains(&1) { 1 } else { 2 },
        five: maturity,
    };
    let value = f64::from(class.score()?);

    // For each class: the drop to the class below it, times how far this
    // vector is from the highest one of its own.
    let lower = |c: Class| c.score().map(|s| value - f64::from(s));
    let three_six = [vc, vi, va, 0, 0, 0];
    let below_36 = match class.three_six {
        // The higher of 01 and 10.
        0 => [1, 2]
            .into_iter()
            .filter_map(|n| {
                lower(Class {
                    three_six: n,
                    ..class
                })
            })
            .reduce(f64::min),
        2 => lower(Class {
            three_six: 3,
            ..class
        }),
        _ => None,
    };
    let drops = [
        lower(Class {
            one: class.one + 1,
            ..class
        })
        .map(|d| d * part(&one, HIGHEST_1[class.one], DEPTH_1[class.one])),
        lower(Class {
            two: class.two + 1,
            ..class
        })
        .map(|d| d * part(&two, HIGHEST_2[class.two], DEPTH_2[class.two])),
        below_36.map(|d| {
            d * part(
                &three_six,
                HIGHEST_36[class.three_six],
                DEPTH_36[class.three_six],
            )
        }),
        // Guarded here, because the scores of one class follow each other.
        (class.four < 2)
            .then(|| {
                lower(Class {
                    four: class.four + 1,
                    ..class
                })
            })
            .flatten()
            .map(|d| d * part(&four, &[HIGHEST_4[class.four]], DEPTH_4[class.four])),
        // The fifth class has one vector, so the distance is nothing, but it
        // counts in the mean.
        lower(Class {
            five: class.five + 1,
            ..class
        })
        .map(|_| 0.0),
    ];
    let existing: Vec<f64> = drops.into_iter().flatten().collect();
    let mean = if existing.is_empty() {
        0.0
    } else {
        existing.iter().sum::<f64>() / f64::from(u32::try_from(existing.len()).ok()?)
    };
    Some(tenths((value - mean + 1e-5).round()))
}

/// How far `values` is below the first highest vector that is not under it,
/// as a part of the class's depth.
fn part<const N: usize>(values: &[u8; N], highest: &[[u8; N]], depth: u8) -> f64 {
    let distance = highest
        .iter()
        .find_map(|h| {
            values
                .iter()
                .zip(h)
                .map(|(v, h)| v.checked_sub(*h))
                .sum::<Option<u8>>()
        })
        .unwrap_or(0);
    f64::from(distance) / f64::from(depth)
}

/// The score of each class in tenths. A row per EQ1, EQ2 and EQ3 with EQ6;
/// its columns are EQ4 and EQ5.
#[rustfmt::skip]
const SCORES: [[u8; 9]; 30] = [
    [100,  98,  95, 100,  93,  91,  93,  89,  81], // 000..0
    [ 99,  95,  92,  96,  87,  81,  90,  80,  68], // 000..1
    [ 98,  95,  90,  93,  89,  81,  88,  78,  69], // 001..0
    [ 95,  92,  84,  92,  81,  65,  80,  70,  48], // 001..1
    [ 92,  82,  72,  79,  69,  50,  69,  55,  27], // 002..1
    [ 99,  95,  92,  95,  90,  84,  92,  82,  72], // 010..0
    [ 97,  92,  85,  91,  83,  71,  81,  71,  53], // 010..1
    [ 95,  92,  85,  92,  80,  70,  84,  71,  50], // 011..0
    [ 93,  85,  73,  82,  72,  59,  70,  52,  30], // 011..1
    [ 86,  75,  52,  71,  52,  29,  63,  29,  17], // 012..1
    [ 98,  94,  91,  94,  86,  77,  87,  74,  63], // 100..0
    [ 95,  87,  81,  89,  74,  64,  75,  63,  49], // 100..1
    [ 94,  88,  76,  86,  74,  59,  72,  57,  52], // 101..0
    [ 89,  77,  67,  76,  58,  50,  57,  52,  25], // 101..1
    [ 83,  70,  54,  65,  58,  26,  53,  21,  13], // 102..1
    [ 95,  88,  76,  90,  75,  61,  77,  68,  52], // 110..0
    [ 90,  76,  70,  77,  62,  53,  66,  59,  30], // 110..1
    [ 89,  76,  62,  74,  57,  47,  61,  57,  24], // 111..0
    [ 78,  67,  58,  59,  57,  23,  52,  29,  16], // 111..1
    [ 71,  59,  30,  58,  26,  15,  23,  13,   6], // 112..1
    [ 93,  86,  75,  86,  74,  56,  70,  52,  40], // 200..0
    [ 87,  72,  58,  74,  61,  34,  54,  40,  22], // 200..1
    [ 85,  74,  62,  72,  55,  46,  53,  34,  19], // 201..0
    [ 75,  55,  51,  57,  41,  19,  36,  19,   8], // 201..1
    [ 64,  51,  20,  47,  21,  11,  24,   9,   4], // 202..1
    [ 88,  73,  60,  73,  59,  41,  54,  45,  20], // 210..0
    [ 75,  53,  50,  55,  40,  20,  43,  22,  11], // 210..1
    [ 75,  58,  40,  61,  48,  20,  46,  17,   8], // 211..0
    [ 55,  45,  21,  51,  18,   9,  18,   7,   2], // 211..1
    [ 53,  24,  14,  24,  12,   5,  10,   3,   1], // 212..1
];
