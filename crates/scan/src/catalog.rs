//! Repository files that describe the built-in checks and must match the
//! code: `zap-sync.json` (upstream ZAP sources of every port) and
//! `docs/CHECKS.md` (the check list). Tests only.
//!
//! After changing a check, regenerate the list with
//! `OXYTALON_BLESS=1 cargo test -p oxytalon-scan catalog`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::zap::{PORTS, Risk, data, rules};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n")
}

/// The passive add-ons. `zap-sync.json` also tracks the active add-ons
/// (`ascanrules`, `ascanrulesBeta`, `ascanrulesAlpha`, `soap`), validated by
/// `crates/active`; this passive catalog ignores those.
const PASSIVE_ADDONS: &[&str] = &["pscanrules", "pscanrulesBeta", "retire"];

fn in_passive_addon(r: &Value) -> bool {
    r["addon"]
        .as_str()
        .is_some_and(|a| PASSIVE_ADDONS.contains(&a))
}

fn sync() -> Value {
    serde_json::from_str(&read("zap-sync.json")).expect("zap-sync.json is JSON")
}

#[test]
fn zap_sync_lists_every_port_and_nothing_else() {
    let sync = sync();
    let all_rules = sync["rules"].as_array().expect("rules");
    let rules: Vec<&Value> = all_rules.iter().filter(|r| in_passive_addon(r)).collect();
    let addons = sync["addons"].as_object().expect("addons");

    // plugin id -> check id, from the ports table and from zap-sync.json.
    let ported: BTreeMap<u64, &str> = PORTS
        .iter()
        .flat_map(|p| p.zap.iter().map(|z| (u64::from(*z), p.id)))
        .collect();
    let listed: BTreeMap<u64, &str> = rules
        .iter()
        .copied()
        .map(|r| {
            (
                r["plugin_id"].as_u64().expect("plugin_id"),
                r["check"].as_str().expect("check"),
            )
        })
        .collect();
    assert_eq!(listed.len(), rules.len(), "a plugin id is listed twice");
    assert_eq!(ported, listed, "zap-sync.json rules vs PORTS");
    let built: BTreeSet<u64> = rules::all().iter().map(|r| u64::from(r.id())).collect();
    assert_eq!(
        built,
        listed.keys().copied().collect(),
        "rules::all() vs zap-sync.json"
    );

    for r in rules.iter().copied() {
        let class = r["class"].as_str().expect("class");
        let addon = r["addon"].as_str().expect("addon");
        let java = addons[addon]["java"].as_str().expect("addon java dir");
        let upstream: Vec<&str> = r["upstream"]
            .as_array()
            .expect("upstream")
            .iter()
            .map(|v| v.as_str().expect("path"))
            .collect();
        assert_eq!(
            upstream.first().copied(),
            Some(format!("{java}/{class}.java").as_str()),
            "{class}: the rule's own file comes first"
        );
        assert!(
            !r["messages"].as_array().expect("messages").is_empty(),
            "{class}: no Messages.properties prefixes"
        );
        let ours = r["ours"].as_array().expect("ours");
        assert!(!ours.is_empty(), "{class}: no port listed");
        for f in ours {
            let f = f.as_str().expect("path");
            let head: String = read(f).lines().take(5).collect::<Vec<_>>().join(" ");
            assert!(
                head.contains(&format!("Ported from ZAP {class}")) && head.contains(addon),
                "{f} does not name {class} ({addon}) in its header"
            );
        }
    }

    let skipped = sync["skipped"].as_object().expect("skipped");
    for (class, s) in skipped.iter().filter(|(_, s)| in_passive_addon(s)) {
        assert!(
            s["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "{class}: skipped without a reason"
        );
        assert!(
            !rules.iter().any(|r| r["class"] == class.as_str()),
            "{class} is both ported and skipped"
        );
    }

    let files: BTreeSet<String> = sync["data_files"]
        .as_array()
        .expect("data_files")
        .iter()
        .map(|d| {
            let ours = d["ours"].as_str().expect("ours");
            assert!(d["upstream"].as_str().is_some(), "{ours}: no upstream path");
            ours.strip_prefix("crates/scan/data/")
                .unwrap_or_else(|| panic!("{ours} is not under crates/scan/data/"))
                .to_string()
        })
        .collect();
    let embedded: BTreeSet<String> = data::FILES.iter().map(|f| f.name.to_string()).collect();
    assert_eq!(files, embedded, "zap-sync.json data_files vs data::FILES");
    for pin in ["commit", "data_commit"] {
        let c = sync[pin].as_str().unwrap_or_default();
        assert!(
            c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit()),
            "{pin} is not a full commit id"
        );
    }
}

/// The severities a check's issues can have: every alert of its rules.
fn severities(zap: &[u32], all: &[Box<dyn crate::zap::PassiveRule>]) -> String {
    let risks: BTreeSet<Risk> = all
        .iter()
        .filter(|r| zap.contains(&r.id()))
        .flat_map(|r| r.alerts().iter().map(|a| a.risk))
        .collect();
    let (lo, hi) = (
        risks.first().expect("alerts"),
        risks.last().expect("alerts"),
    );
    if lo == hi {
        lo.severity().as_str().to_string()
    } else {
        format!("{} to {}", lo.severity().as_str(), hi.severity().as_str())
    }
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// docs/CHECKS.md as it should be.
fn checks_md() -> String {
    let all = rules::all();
    let sync = sync();
    let mut md = String::from(
        "# Built-in passive checks\n\n\
         <!-- Generated from the code: OXYTALON_BLESS=1 cargo test -p oxytalon-scan catalog -->\n\n\
         The passive scanner runs these checks on every in-scope flow, off the proxy's hot path, \
         on decoded bodies. `oxytalon checks list` shows the same list and `oxytalon checks show ID` \
         one check in full.\n\n\
         Most checks are ports of ZAP's passive scan rules (the `pscanrules`, `pscanrulesBeta` and \
         `retire` add-ons of [zap-extensions](https://github.com/zaproxy/zap-extensions), Apache \
         License 2.0). Their findings keep ZAP's alert id (`10035-1`), CWE, WASC and references. \
         `zap-sync.json` lists the upstream sources of each, and \
         [RULE_UPDATES.md](RULE_UPDATES.md) explains how upstream changes are tracked.\n\n\
         **Severity** is the range over the check's alerts at ZAP's default threshold (some \
         rules set it per finding, such as a library's CVEs). **Dedup** is what makes two issues \
         the same finding: `host` or `path`, plus the parameter and, for a further alert of a \
         ZAP rule, its alert id.\n\n\
         | Check | ZAP rule | Severity | Dedup | What it looks for |\n\
         |---|---|---|---|---|\n",
    );
    for c in crate::checks::builtin() {
        let i = c.info();
        let (zap, severity) = if i.zap_ids.is_empty() {
            ("—".to_string(), i.severity.as_str().to_string())
        } else {
            let ids: Vec<String> = i.zap_ids.iter().map(u32::to_string).collect();
            (ids.join(", "), severities(&i.zap_ids, &all))
        };
        let dedup = match i.dedup {
            oxytalon_model::Dedup::Host => "host",
            oxytalon_model::Dedup::Path => "path",
        };
        writeln!(
            md,
            "| `{}` | {zap} | {severity} | {dedup} | {} |",
            i.id,
            cell(&i.docs)
        )
        .unwrap();
    }
    md.push_str(
        "\nChecks without a ZAP rule (—) are OxyTalon's own. Where an OxyTalon check \
         existed for the same thing before the port (HSTS, CSP, cookie flags, banners, internal \
         addresses, directory listings, sensitive URL parameters, mixed content, CORS) it became \
         the ZAP port, keeping its id, and what only OxyTalon looked for is part of it.\n\n\
         ## ZAP rules not ported\n\n\
         | ZAP rule | Add-on | Why |\n|---|---|---|\n",
    );
    for (class, s) in sync["skipped"]
        .as_object()
        .expect("skipped")
        .iter()
        .filter(|(_, s)| in_passive_addon(s))
    {
        writeln!(
            md,
            "| {} ({class}) | {} | {} |",
            s["plugin_id"],
            s["addon"].as_str().unwrap_or_default(),
            cell(s["reason"].as_str().unwrap_or_default())
        )
        .unwrap();
    }
    md
}

/// Where the active rules' section starts; it is generated by
/// `crates/active` (`cargo test -p oxytalon-active catalog`), not here.
const ACTIVE_MARKER: &str = "\n<!-- active rules -->\n";

#[test]
fn checks_md_lists_every_check() {
    let want = checks_md();
    let path = repo_root().join("docs/CHECKS.md");
    let current = read("docs/CHECKS.md");
    let (passive, active) = match current.find(ACTIVE_MARKER) {
        Some(i) => (&current[..i], &current[i..]),
        None => (current.as_str(), ""),
    };
    if std::env::var_os("OXYTALON_BLESS").is_some() {
        std::fs::write(&path, format!("{want}{active}")).unwrap();
        return;
    }
    assert!(
        passive == want,
        "docs/CHECKS.md is out of date: run OXYTALON_BLESS=1 cargo test -p oxytalon-scan catalog"
    );
}
