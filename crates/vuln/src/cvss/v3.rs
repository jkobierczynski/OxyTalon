//! Base scores of CVSS 3.0, 3.1 and 2.0, from their specifications
//! (<https://www.first.org/cvss/>).

use super::{Metrics, tenths};

/// 3.0 and 3.1 have the same base formula. Both are rounded as 3.1 says,
/// which is what 3.0 meant without the errors of floating point.
pub(super) fn score(m: &Metrics<'_>) -> Option<u8> {
    let changed = m.level("S", &["U", "C"])? == 1;
    let av = m.weight("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?;
    let ac = m.weight("AC", &[("L", 0.77), ("H", 0.44)])?;
    let pr = if changed {
        m.weight("PR", &[("N", 0.85), ("L", 0.68), ("H", 0.5)])?
    } else {
        m.weight("PR", &[("N", 0.85), ("L", 0.62), ("H", 0.27)])?
    };
    let ui = m.weight("UI", &[("N", 0.85), ("R", 0.62)])?;
    let cia = [("H", 0.56), ("L", 0.22), ("N", 0.0)];
    let c = m.weight("C", &cia)?;
    let i = m.weight("I", &cia)?;
    let a = m.weight("A", &cia)?;

    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0);
    }
    let sum = impact + 8.22 * av * ac * pr * ui;
    let score = if changed { 1.08 * sum } else { sum }.min(10.0);
    // Up to the next tenth, blind to what is under a hundred-thousandth.
    Some(tenths(((score * 100_000.0).round() / 10_000.0).ceil()))
}

pub(super) fn score_v2(m: &Metrics<'_>) -> Option<u8> {
    let av = m.weight("AV", &[("L", 0.395), ("A", 0.646), ("N", 1.0)])?;
    let ac = m.weight("AC", &[("H", 0.35), ("M", 0.61), ("L", 0.71)])?;
    let au = m.weight("Au", &[("M", 0.45), ("S", 0.56), ("N", 0.704)])?;
    let cia = [("N", 0.0), ("P", 0.275), ("C", 0.660)];
    let c = m.weight("C", &cia)?;
    let i = m.weight("I", &cia)?;
    let a = m.weight("A", &cia)?;

    let impact = 10.41 * (1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a));
    let exploitability = 20.0 * av * ac * au;
    let factor = if impact == 0.0 { 0.0 } else { 1.176 };
    let score = (0.6 * impact + 0.4 * exploitability - 1.5) * factor;
    Some(tenths((score * 10.0 + 1e-6).round()))
}
