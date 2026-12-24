//! The vulnerability data as a file, and the one that ships with OxyTalon.
//!
//! A data file is JSON: `format` (1), the `date` it was built, the `sources`
//! with their licences, and the `advisories`. The baseline is built by
//! `scripts/vuln_baseline.py`, and so are the files of the signed feed, one
//! per ecosystem ([`Data::join`]).

use std::io::Read;
use std::sync::LazyLock;

use flate2::read::GzDecoder;
use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

use crate::{Advisory, Database};

/// The format read here.
pub const FORMAT: u32 = 1;
/// Longest data file read, unpacked.
pub const MAX_FILE: usize = 128 << 20;

pub(crate) static BASELINE: &[u8] = include_bytes!("../data/baseline.json.gz");

/// The data, and where it is from.
#[derive(Debug)]
pub struct Data {
    /// The day it was built (`2026-12-24`).
    pub date: String,
    /// Whose advisories it holds and under which licence, to be shown.
    pub sources: Vec<String>,
    pub database: Database,
}

/// What [`Data`] says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataInfo {
    pub date: String,
    pub sources: Vec<String>,
    pub advisories: usize,
}

#[derive(Deserialize)]
struct File {
    format: u32,
    date: String,
    sources: Vec<String>,
    advisories: Vec<Advisory>,
}

impl Data {
    /// Reads an unpacked data file. One bad advisory refuses all of it.
    pub fn read(json: &[u8]) -> Result<Data, Error> {
        if json.len() > MAX_FILE {
            return Err(Error::invalid(format!(
                "vulnerability data: more than {MAX_FILE} bytes"
            )));
        }
        let bad = |why: String| Error::invalid(format!("vulnerability data: {why}"));
        let file: File = serde_json::from_slice(json).map_err(|e| bad(e.to_string()))?;
        if file.format != FORMAT {
            return Err(bad(format!(
                "format {} is not one this OxyTalon reads ({FORMAT})",
                file.format
            )));
        }
        let plain = |s: &str, max| s.len() <= max && !s.chars().any(char::is_control);
        if !plain(&file.date, 32)
            || file.sources.len() > 64
            || !file.sources.iter().all(|s| plain(s, 500))
        {
            return Err(bad("the date or the sources cannot be read".into()));
        }
        Ok(Data {
            date: file.date,
            sources: file.sources,
            database: Database::new(file.advisories)?,
        })
    }

    /// One set of data from several files. An advisory for packages of two
    /// ecosystems is in both files, each time with that one's packages.
    pub fn join(date: String, files: Vec<Data>) -> Result<Data, Error> {
        let mut sources: Vec<String> = Vec::new();
        let mut advisories = Vec::new();
        for f in files {
            for s in f.sources {
                if !sources.contains(&s) {
                    sources.push(s);
                }
            }
            advisories.append(&mut f.database.into_advisories());
        }
        Ok(Data {
            date,
            sources,
            database: Database::new(advisories)?,
        })
    }

    pub fn info(&self) -> DataInfo {
        DataInfo {
            date: self.date.clone(),
            sources: self.sources.clone(),
            advisories: self.database.len(),
        }
    }
}

/// Unpacks a gzip file; one that holds more than `max` bytes is refused
/// before it takes more memory than that.
pub fn unpack(gz: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    GzDecoder::new(gz)
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| Error::invalid(format!("not a gzip file: {e}")))?;
    if out.len() > max {
        return Err(Error::invalid(format!("it unpacks to over {max} bytes")));
    }
    Ok(out)
}

/// The data that ships with OxyTalon, read on first use.
///
/// # Panics
/// If the embedded file is broken; a test loads it.
pub fn baseline() -> &'static Data {
    static DATA: LazyLock<Data> = LazyLock::new(|| {
        let json = unpack(BASELINE, MAX_FILE).expect("the embedded vulnerability data unpacks");
        Data::read(&json).expect("the embedded vulnerability data loads")
    });
    &DATA
}
