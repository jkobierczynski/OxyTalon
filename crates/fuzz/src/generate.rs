//! Generated payloads: dates, brute force, and variants of base items
//! (character substitution, case, bit flips, usernames).
//!
//! Every generator is random access, like number ranges: payload `i` is
//! computed from `i`, so a set's length is known before anything is sent.
//! Variant sources keep only the per-item counts ([`Index`]), built once.

use std::sync::OnceLock;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

/// Most bytes of a brute-force character set (distinct bytes).
pub const MAX_CHARSET: usize = 256;
/// Longest brute-force payload.
pub const MAX_BRUTE_LEN: u32 = 32;
/// Most substitutable positions per item: an item gives at most
/// `2^MAX_SUBST_POSITIONS` variants; later positions are left as they are.
pub const MAX_SUBST_POSITIONS: usize = 12;
/// Most substitution rules in one source.
pub const MAX_SUBST_RULES: usize = 64;

// ---- dates -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DateUnit {
    #[default]
    Day,
    Week,
    Month,
    Year,
}

impl DateUnit {
    pub fn parse(s: &str) -> Result<Self, Error> {
        Ok(match s.trim().to_ascii_lowercase().trim_end_matches('s') {
            "d" | "day" => DateUnit::Day,
            "w" | "week" => DateUnit::Week,
            "m" | "month" => DateUnit::Month,
            "y" | "year" => DateUnit::Year,
            _ => {
                return Err(Error::invalid(format!(
                    "unknown date step unit {s:?}; use day, week, month or year"
                )));
            }
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DateUnit::Day => "day",
            DateUnit::Week => "week",
            DateUnit::Month => "month",
            DateUnit::Year => "year",
        }
    }
}

/// The default date format.
pub const DEFAULT_DATE_FORMAT: &str = "%Y-%m-%d";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Date {
    y: i64,
    m: u32,
    d: u32,
}

fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn month_len(y: i64, m: u32) -> u32 {
    match m {
        2 if leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
fn days(d: Date) -> i64 {
    let y = if d.m <= 2 { d.y - 1 } else { d.y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(d.m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d.d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil(z: i64) -> Date {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    Date { y, m, d }
}

fn parse_date(s: &str) -> Result<Date, Error> {
    let bad = || Error::invalid(format!("bad date {s:?}: use YYYY-MM-DD"));
    let mut it = s.trim().splitn(3, '-');
    let (Some(y), Some(m), Some(d)) = (it.next(), it.next(), it.next()) else {
        return Err(bad());
    };
    let (y, m, d): (i64, u32, u32) = (
        y.parse().map_err(|_| bad())?,
        m.parse().map_err(|_| bad())?,
        d.parse().map_err(|_| bad())?,
    );
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || d == 0 || d > month_len(y, m) {
        return Err(bad());
    }
    Ok(Date { y, m, d })
}

/// `from` moved on by `n` months, the day clamped to the month's length.
fn add_months(from: Date, n: i64) -> Date {
    let total = from.y * 12 + i64::from(from.m) - 1 + n;
    let y = total.div_euclid(12);
    let m = (total.rem_euclid(12) + 1) as u32;
    Date {
        y,
        m,
        d: from.d.min(month_len(y, m)),
    }
}

/// A date range, as stored: `from` to `to` (inclusive, `YYYY-MM-DD`) every
/// `step` units, written with `format`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dates<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub step: u32,
    pub unit: DateUnit,
    pub format: &'a str,
}

impl Dates<'_> {
    fn bounds(&self) -> Result<(Date, Date), Error> {
        let (a, b) = (parse_date(self.from)?, parse_date(self.to)?);
        if b < a {
            return Err(Error::invalid(format!(
                "a date range ends ({}) before it starts ({})",
                self.to, self.from
            )));
        }
        Ok((a, b))
    }

    fn at(&self, from: Date, i: u64) -> Date {
        let n = i64::try_from(i).unwrap_or(i64::MAX / 4) * i64::from(self.step.max(1));
        match self.unit {
            DateUnit::Day => civil(days(from) + n),
            DateUnit::Week => civil(days(from) + n * 7),
            DateUnit::Month => add_months(from, n),
            DateUnit::Year => add_months(from, n * 12),
        }
    }

    pub fn len(&self) -> u64 {
        let Ok((a, b)) = self.bounds() else { return 0 };
        let step = i64::from(self.step.max(1));
        let n = match self.unit {
            DateUnit::Day => (days(b) - days(a)) / step,
            DateUnit::Week => (days(b) - days(a)) / (step * 7),
            DateUnit::Month | DateUnit::Year => {
                let months = (b.y * 12 + i64::from(b.m)) - (a.y * 12 + i64::from(a.m));
                let per = if self.unit == DateUnit::Year { 12 } else { 1 };
                let mut n = months / (step * per);
                while n > 0 && self.at(a, n as u64) > b {
                    n -= 1;
                }
                n
            }
        };
        n as u64 + 1
    }

    pub fn get(&self, i: u64) -> Vec<u8> {
        let Ok((a, _)) = self.bounds() else {
            return Vec::new();
        };
        format_date(self.at(a, i), self.format).into_bytes()
    }

    pub fn validate(&self) -> Result<(), Error> {
        self.bounds()?;
        if self.step == 0 {
            return Err(Error::invalid("a date range needs a step of at least 1"));
        }
        check_format(self.format)
    }
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

fn check_format(format: &str) -> Result<(), Error> {
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        let mut d = chars.next();
        if d == Some('-') {
            d = chars.next();
        }
        match d {
            Some('Y' | 'y' | 'm' | 'd' | 'b' | 'B' | 'a' | 'A' | 'j' | '%') => {}
            _ => {
                return Err(Error::invalid(format!(
                    "bad date format {format:?}: use %Y %y %m %d %b %B %a %A %j %% (%-m and %-d without zeros)"
                )));
            }
        }
    }
    Ok(())
}

/// Writes a date with strftime-like directives: `%Y` (2024), `%y` (24),
/// `%m` (03), `%d` (07), `%-m` and `%-d` (no zero), `%b` (Mar), `%B`
/// (March), `%a` (Thu), `%A` (Thursday), `%j` (day of the year, 067),
/// `%%`. An empty format is [`DEFAULT_DATE_FORMAT`].
fn format_date(d: Date, format: &str) -> String {
    let format = if format.is_empty() {
        DEFAULT_DATE_FORMAT
    } else {
        format
    };
    let mut out = String::new();
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let mut pad = true;
        let mut k = chars.next();
        if k == Some('-') {
            pad = false;
            k = chars.next();
        }
        let two = |n: u32| {
            if pad {
                format!("{n:02}")
            } else {
                n.to_string()
            }
        };
        match k {
            Some('Y') => out.push_str(&format!("{:04}", d.y)),
            Some('y') => out.push_str(&format!("{:02}", d.y.rem_euclid(100))),
            Some('m') => out.push_str(&two(d.m)),
            Some('d') => out.push_str(&two(d.d)),
            Some('b') => out.push_str(&MONTHS[d.m as usize - 1][..3]),
            Some('B') => out.push_str(MONTHS[d.m as usize - 1]),
            Some(w @ ('a' | 'A')) => {
                let name = WEEKDAYS[(days(d) + 4).rem_euclid(7) as usize];
                out.push_str(if w == 'a' { &name[..3] } else { name });
            }
            Some('j') => {
                let n = days(d) - days(Date { y: d.y, m: 1, d: 1 }) + 1;
                out.push_str(&if pad {
                    format!("{n:03}")
                } else {
                    n.to_string()
                });
            }
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

// ---- brute force -------------------------------------------------------

/// Every string of `min..=max` bytes from `charset`, shortest first, the
/// last byte changing fastest.
pub(crate) struct Brute<'a> {
    pub charset: &'a [u8],
    pub min: u32,
    pub max: u32,
}

impl Brute<'_> {
    fn chars(&self) -> Vec<u8> {
        let mut seen = [false; 256];
        self.charset
            .iter()
            .copied()
            .filter(|b| !std::mem::replace(&mut seen[usize::from(*b)], true))
            .collect()
    }

    pub fn len(&self) -> u64 {
        let c = self.chars().len() as u64;
        (self.min..=self.max).fold(0u64, |n, l| n.saturating_add(c.saturating_pow(l)))
    }

    pub fn get(&self, mut i: u64) -> Vec<u8> {
        let chars = self.chars();
        let c = chars.len() as u64;
        for l in self.min..=self.max {
            let n = c.saturating_pow(l);
            if i < n {
                let mut out = vec![0u8; l as usize];
                for slot in out.iter_mut().rev() {
                    *slot = chars[(i % c) as usize];
                    i /= c;
                }
                return out;
            }
            i -= n;
        }
        Vec::new()
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.chars().is_empty() {
            return Err(Error::invalid("brute force needs a character set"));
        }
        if self.min == 0 || self.min > self.max || self.max > MAX_BRUTE_LEN {
            return Err(Error::invalid(format!(
                "brute force lengths must be 1 <= min <= max <= {MAX_BRUTE_LEN}"
            )));
        }
        Ok(())
    }
}

// ---- variants of base items --------------------------------------------

/// How a case-variant source writes each base item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseMode {
    /// As given.
    AsIs,
    Lower,
    Upper,
    /// First letter upper, the rest lower (`Admin`).
    Capitalize,
    /// First letter upper, the rest as given.
    FirstUpper,
    /// First letter lower, the rest as given.
    FirstLower,
    /// Every word's first letter upper, the rest lower (`John Smith`).
    Title,
    /// Upper and lower swapped.
    Swap,
}

impl CaseMode {
    pub const ALL: [CaseMode; 8] = [
        CaseMode::AsIs,
        CaseMode::Lower,
        CaseMode::Upper,
        CaseMode::Capitalize,
        CaseMode::FirstUpper,
        CaseMode::FirstLower,
        CaseMode::Title,
        CaseMode::Swap,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CaseMode::AsIs => "as_is",
            CaseMode::Lower => "lower",
            CaseMode::Upper => "upper",
            CaseMode::Capitalize => "capitalize",
            CaseMode::FirstUpper => "first_upper",
            CaseMode::FirstLower => "first_lower",
            CaseMode::Title => "title",
            CaseMode::Swap => "swap",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.trim().to_ascii_lowercase().replace('-', "_");
        CaseMode::ALL
            .into_iter()
            .find(|m| m.as_str() == s)
            .ok_or_else(|| {
                Error::invalid(format!(
                    "unknown case mode {s:?}; use as_is, lower, upper, capitalize, first_upper, first_lower, title or swap"
                ))
            })
    }

    pub fn apply(self, p: &[u8]) -> Vec<u8> {
        let first = |p: &[u8], up: bool, rest_lower: bool| {
            let mut out: Vec<u8> = if rest_lower {
                p.to_ascii_lowercase()
            } else {
                p.to_vec()
            };
            if let Some(b) = out.first_mut() {
                *b = if up {
                    b.to_ascii_uppercase()
                } else {
                    b.to_ascii_lowercase()
                };
            }
            out
        };
        match self {
            CaseMode::AsIs => p.to_vec(),
            CaseMode::Lower => p.to_ascii_lowercase(),
            CaseMode::Upper => p.to_ascii_uppercase(),
            CaseMode::Capitalize => first(p, true, true),
            CaseMode::FirstUpper => first(p, true, false),
            CaseMode::FirstLower => first(p, false, false),
            CaseMode::Title => {
                let mut start = true;
                p.iter()
                    .map(|&b| {
                        let out = if start {
                            b.to_ascii_uppercase()
                        } else {
                            b.to_ascii_lowercase()
                        };
                        start = !b.is_ascii_alphanumeric();
                        out
                    })
                    .collect()
            }
            CaseMode::Swap => p
                .iter()
                .map(|&b| {
                    if b.is_ascii_lowercase() {
                        b.to_ascii_uppercase()
                    } else {
                        b.to_ascii_lowercase()
                    }
                })
                .collect(),
        }
    }
}

/// The default character substitutions (letters to look-alike digits).
pub const DEFAULT_SUBSTITUTIONS: [(&str, &str); 10] = [
    ("a", "4"),
    ("b", "8"),
    ("e", "3"),
    ("g", "6"),
    ("i", "1"),
    ("l", "1"),
    ("o", "0"),
    ("s", "5"),
    ("t", "7"),
    ("z", "2"),
];

/// What a variant source makes of each base item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VariantKind {
    /// Every combination of substitutions (`from` matched ignoring ASCII
    /// case), the item as given first. Empty rules: [`DEFAULT_SUBSTITUTIONS`].
    CharSubstitution {
        #[serde(default)]
        rules: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// The item in each case mode, duplicates dropped. Empty: every mode.
    Case {
        #[serde(default)]
        modes: Vec<CaseMode>,
    },
    /// The item with one bit flipped, for each byte and each bit listed
    /// (0 is the lowest; empty: all eight).
    BitFlip {
        #[serde(default)]
        bits: Vec<u8>,
    },
    /// Usernames from full names (`John Smith`: `john`, `smith`,
    /// `john.smith`, `jsmith`, `smithj`, ...), duplicates dropped.
    Usernames,
}

impl VariantKind {
    pub fn name(&self) -> &'static str {
        match self {
            VariantKind::CharSubstitution { .. } => "char_substitution",
            VariantKind::Case { .. } => "case",
            VariantKind::BitFlip { .. } => "bit_flip",
            VariantKind::Usernames => "usernames",
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        match self {
            VariantKind::CharSubstitution { rules } => {
                if rules.len() > MAX_SUBST_RULES {
                    return Err(Error::invalid(format!(
                        "at most {MAX_SUBST_RULES} substitution rules"
                    )));
                }
                if rules.iter().any(|(f, _)| f.is_empty()) {
                    return Err(Error::invalid(
                        "a substitution rule needs something to replace",
                    ));
                }
            }
            VariantKind::BitFlip { bits } => {
                if bits.iter().any(|b| *b > 7) {
                    return Err(Error::invalid("bits to flip are 0 to 7"));
                }
            }
            VariantKind::Case { .. } | VariantKind::Usernames => {}
        }
        Ok(())
    }

    /// The number of variants of `item`.
    fn count(&self, item: &[u8]) -> u64 {
        match self {
            VariantKind::CharSubstitution { rules } => 1u64 << subst_slots(rules, item).len(),
            VariantKind::BitFlip { bits } => {
                item.len() as u64
                    * if bits.is_empty() {
                        8
                    } else {
                        distinct(bits).len() as u64
                    }
            }
            _ => self.all(item).len() as u64,
        }
    }

    /// Variant `j` of `item` (`j < count(item)`).
    fn nth(&self, item: &[u8], j: u64) -> Vec<u8> {
        match self {
            VariantKind::CharSubstitution { rules } => {
                let slots = subst_slots(rules, item);
                let mut out = Vec::with_capacity(item.len());
                let mut at = 0;
                for (k, (pos, len, to)) in slots.iter().enumerate() {
                    out.extend_from_slice(&item[at..*pos]);
                    if j >> k & 1 == 1 {
                        out.extend_from_slice(to);
                    } else {
                        out.extend_from_slice(&item[*pos..pos + len]);
                    }
                    at = pos + len;
                }
                out.extend_from_slice(&item[at..]);
                out
            }
            VariantKind::BitFlip { bits } => {
                let bits = if bits.is_empty() {
                    (0..8).collect()
                } else {
                    distinct(bits)
                };
                let n = bits.len() as u64;
                let mut out = item.to_vec();
                out[(j / n) as usize] ^= 1 << bits[(j % n) as usize];
                out
            }
            _ => self.all(item).swap_remove(j as usize),
        }
    }

    /// Every variant of `item`, for the kinds that drop duplicates.
    fn all(&self, item: &[u8]) -> Vec<Vec<u8>> {
        let raw: Vec<Vec<u8>> = match self {
            VariantKind::Case { modes } => {
                let modes: &[CaseMode] = if modes.is_empty() {
                    &CaseMode::ALL
                } else {
                    modes
                };
                modes.iter().map(|m| m.apply(item)).collect()
            }
            VariantKind::Usernames => usernames(item),
            _ => unreachable!("counted directly"),
        };
        let mut out: Vec<Vec<u8>> = Vec::with_capacity(raw.len());
        for v in raw {
            if !out.contains(&v) {
                out.push(v);
            }
        }
        out
    }
}

fn distinct(bits: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for b in bits {
        if !out.contains(b) {
            out.push(*b);
        }
    }
    out
}

/// Where substitutions apply in `item`: `(position, length, replacement)`,
/// left to right, the first matching rule at each position, at most
/// [`MAX_SUBST_POSITIONS`].
fn subst_slots<'a>(rules: &'a [(Vec<u8>, Vec<u8>)], item: &[u8]) -> Vec<(usize, usize, &'a [u8])> {
    let defaults: Vec<(&[u8], &[u8])> = DEFAULT_SUBSTITUTIONS
        .iter()
        .map(|(f, t)| (f.as_bytes(), t.as_bytes()))
        .collect();
    let rules: Vec<(&[u8], &'a [u8])> = if rules.is_empty() {
        defaults
    } else {
        rules
            .iter()
            .map(|(f, t)| (f.as_slice(), t.as_slice()))
            .collect()
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < item.len() && out.len() < MAX_SUBST_POSITIONS {
        match rules.iter().find(|(f, _)| {
            item[i..].len() >= f.len() && item[i..i + f.len()].eq_ignore_ascii_case(f)
        }) {
            Some((f, t)) => {
                out.push((i, f.len(), *t));
                i += f.len();
            }
            None => i += 1,
        }
    }
    out
}

fn usernames(name: &[u8]) -> Vec<Vec<u8>> {
    let lower = name.to_ascii_lowercase();
    let parts: Vec<&[u8]> = lower
        .split(|b| b.is_ascii_whitespace())
        .filter(|p| !p.is_empty())
        .collect();
    let cat = |xs: &[&[u8]]| xs.concat();
    match parts.as_slice() {
        [] => Vec::new(),
        [one] => vec![one.to_vec()],
        [f, .., l] => {
            let (fi, li) = (&f[..1], &l[..1]);
            let mut out = vec![
                f.to_vec(),
                l.to_vec(),
                cat(&[f, b".", l]),
                cat(&[f, l]),
                cat(&[f, b"_", l]),
                cat(&[f, b"-", l]),
                cat(&[fi, l]),
                cat(&[fi, b".", l]),
                cat(&[fi, b"_", l]),
                cat(&[l, fi]),
                cat(&[l, b".", fi]),
                cat(&[l, b".", f]),
                cat(&[l, f]),
                cat(&[l, b"_", f]),
                cat(&[f, li]),
                cat(&[f, b".", li]),
                cat(&[fi, li]),
            ];
            if parts.len() > 2 {
                let initials: Vec<u8> = parts.iter().map(|p| p[0]).collect();
                out.push(cat(&[&initials[..initials.len() - 1], l]));
                out.push(initials);
            }
            out
        }
    }
}

/// Cumulative variant counts per base item, built on first use.
#[derive(Debug, Clone, Default)]
pub struct Index(OnceLock<Vec<u64>>);

impl PartialEq for Index {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for Index {}

pub(crate) struct Variants<'a> {
    pub kind: &'a VariantKind,
    pub base: &'a [Vec<u8>],
    pub index: &'a Index,
}

impl Variants<'_> {
    fn ends(&self) -> &[u64] {
        self.index.0.get_or_init(|| {
            let mut n = 0u64;
            self.base
                .iter()
                .map(|item| {
                    n = n.saturating_add(self.kind.count(item));
                    n
                })
                .collect()
        })
    }

    pub fn len(&self) -> u64 {
        self.ends().last().copied().unwrap_or(0)
    }

    pub fn get(&self, i: u64) -> Vec<u8> {
        let ends = self.ends();
        let item = ends.partition_point(|&e| e <= i);
        let start = if item == 0 { 0 } else { ends[item - 1] };
        self.kind.nth(&self.base[item], i - start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_dates(from: &str, to: &str, step: u32, unit: DateUnit, format: &str) -> Vec<String> {
        let d = Dates {
            from,
            to,
            step,
            unit,
            format,
        };
        d.validate().unwrap();
        (0..d.len())
            .map(|i| String::from_utf8(d.get(i)).unwrap())
            .collect()
    }

    #[test]
    fn dates() {
        assert_eq!(
            all_dates("2024-02-27", "2024-03-02", 1, DateUnit::Day, ""),
            [
                "2024-02-27",
                "2024-02-28",
                "2024-02-29",
                "2024-03-01",
                "2024-03-02"
            ]
        );
        assert_eq!(
            all_dates("2023-01-31", "2023-05-30", 1, DateUnit::Month, "%d/%m/%y"),
            ["31/01/23", "28/02/23", "31/03/23", "30/04/23"]
        );
        assert_eq!(
            all_dates("2020-02-29", "2023-03-01", 1, DateUnit::Year, "%-d %b %Y"),
            ["29 Feb 2020", "28 Feb 2021", "28 Feb 2022", "28 Feb 2023"]
        );
        assert_eq!(
            all_dates("1970-01-01", "1970-01-15", 1, DateUnit::Week, "%A %j %B %%"),
            [
                "Thursday 001 January %",
                "Thursday 008 January %",
                "Thursday 015 January %"
            ]
        );
        assert_eq!(
            all_dates("2000-01-01", "2000-12-31", 1, DateUnit::Day, "").len(),
            366
        );
        assert_eq!(
            all_dates("2024-01-01", "2024-01-10", 4, DateUnit::Day, "%a"),
            ["Mon", "Fri", "Tue"]
        );
        for bad in [
            ("2024-02-30", "2024-03-01"),
            ("2024-03-02", "2024-03-01"),
            ("x", "2024-01-01"),
        ] {
            assert!(
                Dates {
                    from: bad.0,
                    to: bad.1,
                    step: 1,
                    unit: DateUnit::Day,
                    format: ""
                }
                .validate()
                .is_err()
            );
        }
        assert!(check_format("%Q").is_err());
        for z in [-1_000_000, -1, 0, 1, 19_000, 2_000_000] {
            assert_eq!(days(civil(z)), z);
        }
    }

    #[test]
    fn brute() {
        let b = Brute {
            charset: b"abb",
            min: 1,
            max: 2,
        };
        b.validate().unwrap();
        let all: Vec<String> = (0..b.len())
            .map(|i| String::from_utf8(b.get(i)).unwrap())
            .collect();
        assert_eq!(all, ["a", "b", "aa", "ab", "ba", "bb"]);
        let big = Brute {
            charset: b"0123456789",
            min: 4,
            max: 4,
        };
        assert_eq!(big.len(), 10_000);
        assert_eq!(big.get(1234), b"1234");
        assert!(
            Brute {
                charset: b"",
                min: 1,
                max: 1
            }
            .validate()
            .is_err()
        );
        assert!(
            Brute {
                charset: b"a",
                min: 3,
                max: 2
            }
            .validate()
            .is_err()
        );
        assert!(
            Brute {
                charset: b"a",
                min: 0,
                max: 2
            }
            .validate()
            .is_err()
        );
    }

    fn variants(kind: VariantKind, base: &[&str]) -> Vec<String> {
        let base: Vec<Vec<u8>> = base.iter().map(|s| s.as_bytes().to_vec()).collect();
        let index = Index::default();
        let v = Variants {
            kind: &kind,
            base: &base,
            index: &index,
        };
        (0..v.len())
            .map(|i| String::from_utf8_lossy(&v.get(i)).into_owned())
            .collect()
    }

    #[test]
    fn substitutions() {
        assert_eq!(
            variants(
                VariantKind::CharSubstitution { rules: vec![] },
                &["Pass", "xyz"]
            ),
            [
                "Pass", "P4ss", "Pa5s", "P45s", "Pas5", "P4s5", "Pa55", "P455", "xyz", "xy2"
            ]
        );
        let custom = VariantKind::CharSubstitution {
            rules: vec![(b"ss".to_vec(), b"$$".to_vec())],
        };
        assert_eq!(variants(custom, &["pass"]), ["pass", "pa$$"]);
        let long = "s".repeat(40);
        assert_eq!(
            variants(VariantKind::CharSubstitution { rules: vec![] }, &[&long]).len(),
            1 << MAX_SUBST_POSITIONS
        );
    }

    #[test]
    fn cases() {
        assert_eq!(
            variants(VariantKind::Case { modes: vec![] }, &["aDmin user"]),
            [
                "aDmin user",
                "admin user",
                "ADMIN USER",
                "Admin user",
                "ADmin user",
                "Admin User",
                "AdMIN USER"
            ]
        );
        assert_eq!(
            variants(
                VariantKind::Case {
                    modes: vec![CaseMode::Upper, CaseMode::Lower]
                },
                &["a1", "B"]
            ),
            ["A1", "a1", "B", "b"]
        );
        assert!(CaseMode::parse("first-upper").is_ok());
        assert!(CaseMode::parse("camel").is_err());
    }

    #[test]
    fn bit_flips() {
        let kind = VariantKind::BitFlip { bits: vec![] };
        let base = vec![b"@".to_vec()];
        let index = Index::default();
        let v = Variants {
            kind: &kind,
            base: &base,
            index: &index,
        };
        let bytes: Vec<u8> = (0..v.len()).map(|i| v.get(i)[0]).collect();
        assert_eq!(bytes, (0..8).map(|b| b'@' ^ (1 << b)).collect::<Vec<u8>>());
        assert_eq!(
            variants(VariantKind::BitFlip { bits: vec![5, 5] }, &["ab", "Z"]),
            ["Ab", "aB", "z"]
        );
        assert!(VariantKind::BitFlip { bits: vec![8] }.validate().is_err());
    }

    #[test]
    fn username_generator() {
        let v = variants(VariantKind::Usernames, &["John  Smith", "root"]);
        for want in [
            "john",
            "smith",
            "john.smith",
            "jsmith",
            "smithj",
            "j.smith",
            "johns",
            "js",
            "root",
        ] {
            assert!(v.contains(&want.to_string()), "{want} missing from {v:?}");
        }
        let mut sorted = v.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), v.len());
        let three = variants(VariantKind::Usernames, &["Mary Ann Lee"]);
        assert!(three.contains(&"malee".to_string()) && three.contains(&"mal".to_string()));
    }
}
