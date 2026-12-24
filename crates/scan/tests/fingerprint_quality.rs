//! How well products and their versions are recognised, measured on excerpts
//! of published library files (`fingerprints/libraries.json`), on what real
//! servers answered (`servers.json`) and on answers that only look like one
//! (`lookalikes.json`). `docs/FINGERPRINT_QUALITY.md` is the result and the
//! gate: this test fails when it changes. Accept a change on purpose with
//! `OXYTALON_BLESS=1 cargo test -p oxytalon-scan --test fingerprint_quality`.
//!
//! `scripts/fingerprint_corpus.py` makes the library excerpts; with its
//! `--full DIR`, the ignored test below reads the whole files.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use oxytalon_vuln::fingerprint::{Found, Page};
use serde::Deserialize;

const LIBRARIES: &str = include_str!("fingerprints/libraries.json");
const SERVERS: &str = include_str!("fingerprints/servers.json");
const LOOKALIKES: &str = include_str!("fingerprints/lookalikes.json");

#[derive(Deserialize)]
struct Library {
    package: String,
    version: String,
    file: String,
    version_in_file: bool,
    text: String,
}

impl Library {
    /// The package a file of this one shows.
    fn product(&self) -> &str {
        match self.package.as_str() {
            "jquery-ui-dist" => "jquery-ui",
            "@highlightjs/cdn-assets" => "highlight.js",
            "swagger-ui-dist" => "swagger-ui",
            "next" => "Next.js",
            other => other,
        }
    }
}

#[derive(Deserialize)]
struct Answer {
    name: String,
    how: String,
    url: String,
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    expect: Vec<(String, Option<String>)>,
}

impl Answer {
    fn found(&self) -> Vec<Found> {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        oxytalon_scan::fingerprints().identify(&Page {
            url: &self.url,
            status: self.status,
            headers: &headers,
            body: self.body.as_bytes(),
        })
    }
}

/// A script under a name that says nothing.
fn script(body: &[u8]) -> Vec<Found> {
    oxytalon_scan::fingerprints().identify(&Page {
        url: "https://shop.example/static/a.js",
        status: 200,
        headers: &[("Content-Type", "text/javascript")],
        body,
    })
}

fn shown(f: &Found) -> String {
    match &f.version {
        Some(v) => format!("{} {v}", f.name),
        None => f.name.clone(),
    }
}

#[derive(Default)]
struct Row {
    files: usize,
    right: usize,
    without: usize,
    missed: Vec<String>,
    wrong: Vec<String>,
    misnamed: Vec<String>,
    others: BTreeSet<String>,
}

/// One row per package; `body` gives a file's text.
fn libraries(body: impl Fn(usize, &Library) -> Option<Vec<u8>>) -> BTreeMap<String, Row> {
    let all: Vec<Library> = serde_json::from_str(LIBRARIES).unwrap();
    let mut rows: BTreeMap<String, Row> = BTreeMap::new();
    for (i, lib) in all.iter().enumerate() {
        let Some(body) = body(i, lib) else { continue };
        let row = rows.entry(lib.package.clone()).or_default();
        row.files += 1;
        let found = script(&body);
        let (own, others): (Vec<&Found>, Vec<&Found>) = found
            .iter()
            .partition(|f| f.name.eq_ignore_ascii_case(lib.product()));
        let right = own.iter().any(|f| f.version.as_ref() == Some(&lib.version));
        let wrong: Vec<&&Found> = own
            .iter()
            .filter(|f| f.version.as_ref().is_some_and(|v| *v != lib.version))
            .collect();
        for f in &wrong {
            // Published with another version's number in it.
            let list = if lib.version_in_file {
                &mut row.wrong
            } else {
                &mut row.misnamed
            };
            list.push(format!("{} as {}", lib.version, shown(f)));
        }
        if right {
            row.right += 1;
        } else if wrong.is_empty() {
            if lib.version_in_file {
                row.missed.push(format!("{} `{}`", lib.version, lib.file));
            } else {
                row.without += 1;
            }
        }
        row.others.extend(others.iter().map(|f| f.name.clone()));
    }
    rows
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        String::from("-")
    } else {
        items.join(", ")
    }
}

fn library_table(rows: &BTreeMap<String, Row>) -> String {
    let mut out = String::from(
        "| Library | Files | Right version | Version not in the file | Missed | Wrong | The file names another | Also recognised |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for (name, r) in rows {
        let others: Vec<String> = r.others.iter().cloned().collect();
        writeln!(
            out,
            "| {name} | {} | {} | {} | {} | {} | {} | {} |",
            r.files,
            r.right,
            r.without,
            list(&r.missed),
            list(&r.wrong),
            list(&r.misnamed),
            list(&others),
        )
        .unwrap();
    }
    out
}

fn page() -> String {
    let rows = libraries(|_, l| Some(l.text.clone().into_bytes()));
    let sum = |f: fn(&Row) -> usize| rows.values().map(f).sum::<usize>();
    let servers: Vec<Answer> = serde_json::from_str(SERVERS).unwrap();
    let lookalikes: Vec<Answer> = serde_json::from_str(LOOKALIKES).unwrap();

    let (mut right, mut expected, mut extra) = (0, 0, 0);
    let mut table = String::from(
        "| Answer | From | Recognised | Missed | Wrong |\n| --- | --- | --- | --- | --- |\n",
    );
    for a in &servers {
        let found = a.found();
        let want = |f: &Found| {
            a.expect
                .iter()
                .any(|(n, v)| *n == f.name && *v == f.version)
        };
        let (good, bad): (Vec<&Found>, Vec<&Found>) = found.iter().partition(|f| want(f));
        let missed: Vec<String> = a
            .expect
            .iter()
            .filter(|(n, v)| !good.iter().any(|f| f.name == *n && f.version == *v))
            .map(|(n, v)| {
                format!("{n} {}", v.as_deref().unwrap_or(""))
                    .trim()
                    .to_owned()
            })
            .collect();
        right += good.len();
        expected += a.expect.len();
        extra += bad.len();
        let names = |f: &[&Found]| list(&f.iter().map(|f| shown(f)).collect::<Vec<_>>());
        writeln!(
            table,
            "| {} | {} | {} | {} | {} |",
            a.name,
            a.how,
            names(&good),
            list(&missed),
            names(&bad)
        )
        .unwrap();
    }

    let mut quiet = 0;
    let mut looks = String::from("| Answer | Taken for |\n| --- | --- |\n");
    for a in &lookalikes {
        let found: Vec<String> = a.found().iter().map(shown).collect();
        quiet += usize::from(found.is_empty());
        writeln!(looks, "| {} | {} |", a.name, list(&found)).unwrap();
    }

    let captured = servers
        .iter()
        .filter(|a| a.how != "written by hand")
        .count();
    format!(
        "# Fingerprint quality

Generated by `crates/scan/tests/fingerprint_quality.rs`. Do not edit by hand: the test fails when
the results differ from this page. To accept a change:
`OXYTALON_BLESS=1 cargo test -p oxytalon-scan --test fingerprint_quality`.

A product's version is only ever read, never guessed. A version here says nothing about a
vulnerability.

## Summary

| | |
| --- | --- |
| Library files | {files}, of {packages} packages |
| Right version | {lib_right} |
| Version not in the file, and none given | {without} |
| Missed | {missed} |
| Wrong version | {wrong} |
| Published with another version written in the file, and read as that | {misnamed} |
| Server answers | {answers}: {captured} from servers run for this test, {hand} written by hand |
| Products recognised as expected | {right} of {expected} |
| Products named that should not be | {extra} |
| Lookalikes that stay quiet | {quiet} of {look} |

## Library files

Published files of npm packages: the newest version and two older ones, up to two files each, under
a file name that says nothing. \"Also recognised\" names other libraries found in the same file,
which many files bundle.

{libs}
## Servers and frameworks

{table}
## Lookalikes

Text that mentions a product or looks like one.

{looks}",
        files = sum(|r| r.files),
        packages = rows.len(),
        lib_right = sum(|r| r.right),
        without = sum(|r| r.without),
        missed = sum(|r| r.missed.len()),
        wrong = sum(|r| r.wrong.len()),
        misnamed = sum(|r| r.misnamed.len()),
        answers = servers.len(),
        hand = servers.len() - captured,
        look = lookalikes.len(),
        libs = library_table(&rows),
    )
}

#[test]
fn the_quality_page_is_current() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/FINGERPRINT_QUALITY.md");
    let now = page();
    if std::env::var_os("OXYTALON_BLESS").is_some() {
        std::fs::write(&path, &now).unwrap();
        return;
    }
    let before = std::fs::read_to_string(&path).unwrap_or_default();
    if before != now {
        let changed: Vec<&str> = now
            .lines()
            .filter(|l| !before.lines().any(|b| b == *l))
            .collect();
        panic!(
            "fingerprint quality changed; now:\n{}\nto accept: OXYTALON_BLESS=1 cargo test -p oxytalon-scan --test fingerprint_quality",
            changed.join("\n")
        );
    }
}

/// `python3 -I scripts/fingerprint_corpus.py CACHE --full DIR`, then
/// `OXYTALON_FINGERPRINT_FILES=DIR cargo test -p oxytalon-scan --test
/// fingerprint_quality -- --ignored --nocapture`.
#[test]
#[ignore = "needs the whole files"]
fn whole_files() {
    let dir = PathBuf::from(std::env::var_os("OXYTALON_FINGERPRINT_FILES").unwrap());
    oxytalon_scan::fingerprints();
    let start = std::time::Instant::now();
    let bytes = std::cell::Cell::new(0);
    let rows = libraries(|i, _| {
        let body = std::fs::read(dir.join(format!("{i:04}.js"))).ok()?;
        bytes.set(bytes.get() + body.len());
        Some(body)
    });
    println!("{}", library_table(&rows));
    println!("{} bytes in {:?}", bytes.get(), start.elapsed());
    assert!(!rows.is_empty(), "no files in {}", dir.display());
    // MathJax 4.1.3's accessibility part says it was made for 4.1.2, and
    // Retire.js reads that too, beside the right one.
    let known = ["4.1.3 as mathjax 4.1.2"];
    let wrong: Vec<&String> = rows
        .values()
        .flat_map(|r| &r.wrong)
        .filter(|w| !known.contains(&w.as_str()))
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
}
