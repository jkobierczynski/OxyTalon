//! The built-in name lists.

use std::collections::BTreeSet;

const PARAMS: &str = include_str!("../lists/params.txt");
const HEADERS: &str = include_str!("../lists/headers.txt");
const COOKIES: &str = include_str!("../lists/cookies.txt");

/// The entries of a list: one per line, `#` comments and blank lines left
/// out, surrounding white space trimmed, first occurrence kept.
pub fn lines(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| seen.insert(l.to_string()))
        .map(str::to_string)
        .collect()
}

/// Query, form and JSON parameter names.
pub fn params() -> Vec<String> {
    lines(PARAMS)
}

/// Request header names.
pub fn headers() -> Vec<String> {
    lines(HEADERS)
}

/// Cookie names.
pub fn cookies() -> Vec<String> {
    lines(COOKIES)
}
