use super::*;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

/// One planted 8.3 alias.
#[derive(Clone, Copy, Debug)]
struct Alias {
    base: &'static str,
    disc: u8,
    ext: &'static str,
}

impl Alias {
    fn text(self) -> String {
        if self.ext.is_empty() {
            format!("{}~{}", self.base, self.disc)
        } else {
            format!("{}~{}.{}", self.base, self.disc, self.ext)
        }
    }
}

/// An in-memory IIS that answers `exists` only when the wildcard pattern
/// matches one of its planted aliases; the safe twin answers uniformly.
struct FakeIis {
    dir: &'static str,
    aliases: Vec<Alias>,
    vulnerable: bool,
    /// Leak only on OPTIONS (newer IIS configurations).
    options_only: bool,
}

impl FakeIis {
    fn observe(&self, probe: &Probe) -> Observed {
        let missing = missing_obs();
        if !self.vulnerable {
            return missing;
        }
        if self.options_only && probe.method != Method::Options {
            return missing;
        }
        let Some(pattern) = self.pattern(&probe.path) else {
            return missing;
        };
        if self
            .aliases
            .iter()
            .any(|a| wildcard_match(&pattern, &a.text()))
        {
            exists_obs()
        } else {
            missing
        }
    }

    fn pattern(&self, path: &str) -> Option<String> {
        let prefix = if self.dir == "/" || self.dir.is_empty() {
            "/".to_string()
        } else {
            format!("{}/", self.dir.trim_end_matches('/'))
        };
        let rest = path.strip_prefix(&prefix)?;
        let pattern = rest.strip_suffix(INVALID_SUFFIX)?;
        if pattern.contains('/') {
            return None;
        }
        Some(pattern.to_string())
    }
}

fn exists_obs() -> Observed {
    Observed {
        status: 404,
        sub_status: Some(11),
        content_length: Some(311),
        body_marker: Some(BodyMarker::IisNotFound),
    }
}

fn missing_obs() -> Observed {
    Observed {
        status: 404,
        sub_status: Some(0),
        content_length: Some(27),
        body_marker: Some(BodyMarker::IisNotFound),
    }
}

/// Classic `*` wildcard match (any sequence, including empty).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn calibrate(fake: &FakeIis, dir: &str) -> (CalibrationReport, Vec<Probe>) {
    let mut c = Calibrator::new("https://iis.test", dir);
    let mut probes = Vec::new();
    while let Step::Send(p) = c.step() {
        probes.push(p.clone());
        let obs = fake.observe(&p);
        c.record(&obs);
    }
    (c.report().expect("report after Done"), probes)
}

fn enumerate(
    fake: &FakeIis,
    dir: &str,
    cal: &CalibrationReport,
    opts: &Options,
) -> (Report, Vec<Probe>) {
    let mut e = Enumerator::new("https://iis.test", dir, cal, opts);
    let mut probes = Vec::new();
    while let Step::Send(p) = e.step() {
        probes.push(p.clone());
        let obs = fake.observe(&p);
        e.record(&obs);
    }
    (e.report(), probes)
}

fn planted() -> FakeIis {
    FakeIis {
        dir: "/app",
        aliases: vec![
            Alias {
                base: "BACKUP",
                disc: 1,
                ext: "ASP",
            },
            Alias {
                base: "BACKUP",
                disc: 2,
                ext: "TXT",
            },
            Alias {
                base: "SECRET",
                disc: 1,
                ext: "",
            },
        ],
        vulnerable: true,
        options_only: false,
    }
}

#[test]
fn calibration_distinguishes_vulnerable_iis_from_uniform_twin() {
    let fake = planted();
    let (report, probes) = calibrate(&fake, "/app");
    assert!(report.enumerable);
    assert_eq!(report.method, Method::Get);
    assert_eq!(report.requests, 4);
    assert_eq!(probes.len(), 4);
    let exists = report.exists.expect("exists signature");
    let missing = report.missing.expect("missing signature");
    assert_ne!(exists, missing);
    assert_eq!(report.dir, "/app");
    assert_eq!(report.base_url, "https://iis.test");

    // The safe twin answers the control and the generic probe alike.
    let twin = FakeIis {
        vulnerable: false,
        ..planted()
    };
    let (report, probes) = calibrate(&twin, "/app");
    assert!(!report.enumerable);
    assert_eq!(probes.len(), 8, "tried GET then OPTIONS");
    assert!(report.exists.is_none() && report.missing.is_none());

    // OPTIONS-only IIS: GET pair is uniform, OPTIONS pair differs.
    let options = FakeIis {
        options_only: true,
        ..planted()
    };
    let (report, probes) = calibrate(&options, "/app");
    assert!(report.enumerable);
    assert_eq!(report.method, Method::Options);
    assert_eq!(report.requests, 8);
    assert_eq!(
        probes[..4]
            .iter()
            .filter(|p| p.method == Method::Get)
            .count(),
        4
    );
    assert_eq!(
        probes[4..]
            .iter()
            .filter(|p| p.method == Method::Options)
            .count(),
        4
    );
}

#[test]
fn enumeration_recovers_planted_short_names() {
    let fake = planted();
    let (cal, _) = calibrate(&fake, "/app");
    let (report, _) = enumerate(
        &fake,
        "/app",
        &cal,
        &Options {
            max_probes: 5_000,
            ..Options::default()
        },
    );
    assert!(report.enumerable);
    assert!(!report.capped);
    let aliases: Vec<String> = report.names.iter().map(ShortName::alias).collect();
    assert_eq!(
        aliases,
        vec![
            "BACKUP~1.ASP".to_string(),
            "BACKUP~2.TXT".to_string(),
            "SECRET~1".to_string()
        ]
    );

    let file = report
        .names
        .iter()
        .find(|n| n.alias() == "BACKUP~1.ASP")
        .unwrap();
    assert_eq!(file.base, "BACKUP");
    assert_eq!(file.discriminator, 1);
    assert_eq!(file.extension, "ASP");
    assert!(!file.is_dir);
    assert!(file.evidence_probe < report.probes.len());
    assert!(
        report.probes[file.evidence_probe]
            .path
            .contains("BACKUP~1.ASP")
    );

    let dir = report
        .names
        .iter()
        .find(|n| n.alias() == "SECRET~1")
        .unwrap();
    assert_eq!(dir.extension, "");
    assert!(dir.is_dir);
    assert_eq!(report.probes_sent, report.probes.len());

    // A safe twin calibrates as not enumerable and enumerates nothing.
    let twin = FakeIis {
        vulnerable: false,
        ..planted()
    };
    let (twin_cal, _) = calibrate(&twin, "/app");
    assert!(!twin_cal.enumerable);
    let (twin_report, twin_probes) = enumerate(&twin, "/app", &twin_cal, &Options::default());
    assert!(!twin_report.enumerable);
    assert!(twin_report.names.is_empty());
    assert!(twin_report.probes.is_empty() && twin_probes.is_empty());
}

#[test]
fn shared_six_character_prefix_is_found_at_discriminator_two() {
    let fake = FakeIis {
        dir: "/",
        aliases: vec![
            Alias {
                base: "SHARED",
                disc: 1,
                ext: "DOC",
            },
            Alias {
                base: "SHARED",
                disc: 2,
                ext: "PDF",
            },
        ],
        vulnerable: true,
        options_only: false,
    };
    let (cal, _) = calibrate(&fake, "/");
    let (report, probes) = enumerate(
        &fake,
        "/",
        &cal,
        &Options {
            max_probes: 5_000,
            ..Options::default()
        },
    );
    let aliases: Vec<String> = report.names.iter().map(ShortName::alias).collect();
    assert_eq!(
        aliases,
        vec!["SHARED~1.DOC".to_string(), "SHARED~2.PDF".to_string()]
    );
    assert!(probes.iter().any(|p| p.reason
        == Reason::Discriminator {
            base: "SHARED".into(),
            n: 2
        }));
}

#[test]
fn options_only_target_uses_options_for_every_probe() {
    let fake = FakeIis {
        options_only: true,
        ..planted()
    };
    let (cal, _) = calibrate(&fake, "/app");
    assert_eq!(cal.method, Method::Options);
    let (report, probes) = enumerate(
        &fake,
        "/app",
        &cal,
        &Options {
            max_probes: 5_000,
            ..Options::default()
        },
    );
    assert_eq!(probes.len(), report.probes_sent);
    assert!(probes.iter().all(|p| p.method == Method::Options));
    assert!(report.names.iter().any(|n| n.alias() == "SECRET~1"));
}

#[test]
fn charset_and_max_probes_bounds_hold() {
    assert!(Charset::parse("A*").is_err());
    assert!(Charset::parse("A~").is_err());
    assert!(Charset::parse("  ").is_err());
    let cs = Charset::parse("ab").unwrap();
    assert_eq!(cs.chars(), &['A', 'B']);
    assert_eq!(Charset::parse("baB").unwrap().chars(), &['B', 'A']);

    // Custom charset: only A and B can be guessed.
    let fake = FakeIis {
        dir: "/",
        aliases: vec![Alias {
            base: "AB",
            disc: 1,
            ext: "",
        }],
        vulnerable: true,
        options_only: false,
    };
    let (cal, _) = calibrate(&fake, "/");
    let opts = Options {
        charset: Charset::parse("ab").unwrap(),
        max_probes: 5_000,
        ..Options::default()
    };
    let (report, probes) = enumerate(&fake, "/", &cal, &opts);
    assert_eq!(report.probes.len(), probes.len());
    assert_eq!(
        report
            .names
            .iter()
            .map(ShortName::alias)
            .collect::<Vec<_>>(),
        vec!["AB~1".to_string()]
    );
    assert!(
        report
            .names
            .iter()
            .all(|n| n.base.chars().all(|c| "AB".contains(c)))
    );

    // A tiny cap stops cleanly and says it was capped.
    let (cal, _) = calibrate(&planted(), "/app");
    let mut e = Enumerator::new(
        "https://iis.test",
        "/app",
        &cal,
        &Options {
            max_probes: 5,
            ..Options::default()
        },
    );
    let mut sent = 0;
    while let Step::Send(p) = e.step() {
        sent += 1;
        assert!(sent <= 5);
        let obs = planted().observe(&p);
        e.record(&obs);
    }
    let report = e.report();
    assert!(report.capped);
    assert!(report.probes_sent <= 5);
    assert_eq!(report.probes_sent, sent);
    assert_eq!(e.step(), Step::Done, "stays done after the cap");

    // Zero budget sends nothing and is capped.
    let mut e = Enumerator::new(
        "https://iis.test",
        "/app",
        &cal,
        &Options {
            max_probes: 0,
            ..Options::default()
        },
    );
    assert_eq!(e.step(), Step::Done);
    let report = e.report();
    assert!(report.capped && report.probes_sent == 0);
}

#[test]
fn determinism_same_planted_tree_gives_same_probe_sequence() {
    let run = || {
        let fake = planted();
        let (cal, cal_probes) = calibrate(&fake, "/app");
        let opts = Options {
            max_probes: 5_000,
            ..Options::default()
        };
        let (report, enum_probes) = enumerate(&fake, "/app", &cal, &opts);
        let mut all: Vec<String> = cal_probes.iter().map(|p| p.path.clone()).collect();
        all.extend(enum_probes.iter().map(|p| p.path.clone()));
        (all, report)
    };
    let (paths_a, report_a) = run();
    let (paths_b, report_b) = run();
    assert_eq!(paths_a, paths_b);
    assert_eq!(report_a, report_b);
}

#[test]
fn normalize_dir_and_probe_paths() {
    assert_eq!(normalize_dir("/"), "");
    assert_eq!(normalize_dir(""), "");
    assert_eq!(normalize_dir(" /app/ "), "/app");
    assert_eq!(normalize_dir("app"), "/app");
    assert_eq!(probe_path("", "A*~1*"), "/A*~1*/a.aspx");
    assert_eq!(probe_path("/app", "A*~1*"), "/app/A*~1*/a.aspx");
}
