//! ZAP data files the ported rules read, embedded at build time.
//!
//! The files under `crates/scan/data/` are copies of files in
//! zaproxy/zap-extensions (Apache License 2.0; `jsrepository.json` is
//! Retire.js's database, Apache License 2.0), unchanged. `zap-sync.json` at
//! the repository root lists each with its upstream path, and
//! `scripts/zap_drift.py --update-data` refreshes them.

use super::rules::{content, headers, params};

/// Parses a data file the way its rule does; the number of entries.
pub type Validate = fn(&str) -> Result<usize, String>;

/// A data file: its name under `crates/scan/data/`, its contents, and how
/// its rule reads it.
pub struct DataFile {
    pub name: &'static str,
    pub text: &'static str,
    pub validate: Validate,
}

macro_rules! data {
    ($($name:literal => $validate:path),* $(,)?) => {
        &[$(DataFile {
            name: $name,
            text: include_str!(concat!("../../data/", $name)),
            validate: $validate,
        }),*]
    };
}

/// Every embedded data file.
pub const FILES: &[DataFile] = data![
    "application_errors.xml" => content::application_error::validate,
    "debug-error-messages.txt" => content::debug_errors::validate,
    "URL-information-disclosure-messages.txt" => params::common::validate_sensitive,
    "js-function-list.txt" => content::js_function::validate,
    "jsrepository.json" => content::vulnerable_js::validate,
    "php-known-vulnerabilities.json" => headers::server_side_version::validate,
    "apache-known-vulnerabilities.json" => headers::server_side_version::validate,
    "nginx-known-vulnerabilities.json" => headers::server_side_version::validate,
];

/// The text of data file `name`.
///
/// # Panics
/// When `name` is not embedded: a programming error, caught by tests.
pub fn get(name: &str) -> &'static str {
    FILES
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.text)
        .unwrap_or_else(|| panic!("no embedded ZAP data file {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every embedded file parses the way its rule reads it. After
    /// `scripts/zap_drift.py --update-data`, this is the test to run.
    #[test]
    fn every_data_file_is_valid() {
        for f in FILES {
            let n = (f.validate)(f.text).unwrap_or_else(|e| panic!("{}: {e}", f.name));
            assert!(n > 0, "{} has no entries", f.name);
            assert_eq!(get(f.name), f.text);
        }
    }
}
