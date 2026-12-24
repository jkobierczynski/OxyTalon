//! Ported from ZAP ServerSideVersionScanRule (pscanrules, Apache License 2.0).
//! Upstream: addOns/pscanrules/src/main/java/org/zaproxy/zap/extension/pscanrules/ServerSideVersionScanRule.java,
//! with its `KnownVulnerabilities` record (same directory) and the advisory data it ships,
//! `php-known-vulnerabilities.json`, `apache-known-vulnerabilities.json` and
//! `nginx-known-vulnerabilities.json` (`crates/scan/data/`, unchanged).
//!
//! Finds `PHP/<version>`, `Apache/<version>` and `nginx/<version>` tokens in any response
//! header and raises one alert per technology and version that has known vulnerabilities,
//! naming the product, version, header and CVEs (other info). `ApacheHttpdAdvisories`,
//! `NginxAdvisories`, `PhpAdvisories` and `AdvisoryUtils` only turn upstream advisories into
//! those JSON files for ZAP's updater, so they are not needed here. Differences from ZAP:
//! there is no context technology set (every technology is on); the "once per site,
//! technology and version" memory is the check's host de-duplication, with the technology
//! and version as the parameter; ZAP's per-CVE help links and CVE tags have no place in a
//! static [`AlertDef`], so the references hold the help page itself (the CVEs are in the
//! other info). The data is parsed once, with versions pre-split into numbers.

use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Deserializer};

use crate::zap::{AlertDef, Confidence, Finding, Message, PassiveRule, Risk};

const DESC: &str = "The server disclosed the version of a server side technology it is running via an HTTP \
    response header, and that version is affected by known vulnerabilities. The version, header and \
    vulnerabilities, listed by severity, are given in the other info. See the references for the details of \
    each.\nOnly the version was compared: none of the vulnerabilities was tested, and many need a certain \
    module or setting.\nNote that some distributions backport security fixes without changing the version number, so check \
    whether the fixes have actually been applied before reporting these as confirmed.";

const DESC_INCOMPLETE: &str = "The server disclosed the version of a server side technology it is running via \
    an HTTP response header, but only partially, e.g. the major and minor version without the patch level. Some \
    releases with that partial version are affected by known vulnerabilities, but the version does not include \
    enough information to be certain that the server is running one of them, so this alert is raised as \
    informational with low confidence. The version, header and the vulnerabilities which affect any release with that \
    version, listed by severity, are given in the other info. See the references for the details of each.\nNote \
    that some distributions backport security fixes without changing the version number, so check whether the \
    fixes have actually been applied before reporting these as confirmed.";

const TAGS: &[&str] = &[
    "OWASP_2025_A03",
    "OWASP_2021_A06",
    "OWASP_2017_A09",
    "WSTG-v42-INFO-08",
];

const PHP_SOLN: &str = "Upgrade PHP to a supported version which includes fixes for the listed vulnerabilities. \
    Also configure the server not to disclose the PHP version, e.g. by setting \"expose_php = Off\" in php.ini and \
    suppressing version details in the \"Server\" header.";
const PHP_REFS: &[&str] = &[
    "https://www.php.net/supported-versions.php",
    "https://github.com/php/php-src/security/advisories",
    "https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules/php-known-vulnerabilities/",
];

const APACHE_SOLN: &str = "Upgrade Apache HTTP Server to a supported version which includes fixes for the \
    listed vulnerabilities. Also configure the server not to disclose its version, e.g. by setting \
    \"ServerTokens Prod\" and \"ServerSignature Off\".";
const APACHE_REFS: &[&str] = &[
    "https://httpd.apache.org/security/vulnerabilities_24.html",
    "https://httpd.apache.org/security/",
    "https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules/apache-known-vulnerabilities/",
];

const NGINX_SOLN: &str = "Upgrade nginx to a supported version which includes fixes for the listed \
    vulnerabilities. Also configure the server not to disclose its version, e.g. by setting \
    \"server_tokens off;\".";
const NGINX_REFS: &[&str] = &[
    "https://nginx.org/en/security_advisories.html",
    "https://nginx.org/en/CHANGES",
    "https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules/nginx-known-vulnerabilities/",
];

macro_rules! alert {
    ($ref:literal, $name:literal, $risk:ident, $conf:ident, $desc:expr, $soln:expr, $refs:expr) => {
        AlertDef {
            alert_ref: $ref,
            name: $name,
            risk: Risk::$risk,
            confidence: Confidence::$conf,
            cwe: 1395,
            wasc: 13,
            description: $desc,
            solution: $soln,
            references: $refs,
            tags: TAGS,
        }
    };
}

static PHP: AlertDef = alert!(
    "20020-1",
    "PHP Version with Known Vulnerabilities",
    Low,
    Medium,
    DESC,
    PHP_SOLN,
    PHP_REFS
);
static PHP_INCOMPLETE: AlertDef = alert!(
    "20020-2",
    "PHP Version with Possible Known Vulnerabilities",
    Info,
    Low,
    DESC_INCOMPLETE,
    PHP_SOLN,
    PHP_REFS
);
static APACHE: AlertDef = alert!(
    "20020-3",
    "Apache HTTP Server Version with Known Vulnerabilities",
    Low,
    Medium,
    DESC,
    APACHE_SOLN,
    APACHE_REFS
);
static APACHE_INCOMPLETE: AlertDef = alert!(
    "20020-4",
    "Apache HTTP Server Version with Possible Known Vulnerabilities",
    Info,
    Low,
    DESC_INCOMPLETE,
    APACHE_SOLN,
    APACHE_REFS
);
static NGINX: AlertDef = alert!(
    "20020-5",
    "nginx Version with Known Vulnerabilities",
    Low,
    Medium,
    DESC,
    NGINX_SOLN,
    NGINX_REFS
);
static NGINX_INCOMPLETE: AlertDef = alert!(
    "20020-6",
    "nginx Version with Possible Known Vulnerabilities",
    Info,
    Low,
    DESC_INCOMPLETE,
    NGINX_SOLN,
    NGINX_REFS
);

static ALERTS: [&AlertDef; 6] = [
    &PHP,
    &PHP_INCOMPLETE,
    &APACHE,
    &APACHE_INCOMPLETE,
    &NGINX,
    &NGINX_INCOMPLETE,
];

/// A server side technology (ZAP's `Technology`), in ZAP's order.
struct Tech {
    display: &'static str,
    data: &'static str,
    alert: &'static AlertDef,
    incomplete: &'static AlertDef,
    assumed_note: &'static str,
}

static TECHS: [Tech; 3] = [
    Tech {
        display: "PHP",
        data: "php-known-vulnerabilities.json",
        alert: &PHP,
        incomplete: &PHP_INCOMPLETE,
        assumed_note: "The version disclosed is older than any version listed in the advisories, so it is \
            assumed to be affected because older, end-of-life release branches rarely receive fixes.",
    },
    Tech {
        display: "Apache HTTP Server",
        data: "apache-known-vulnerabilities.json",
        alert: &APACHE,
        incomplete: &APACHE_INCOMPLETE,
        assumed_note: "The Apache HTTP Server project lists the version disclosed as only possibly affected by \
            the vulnerabilities listed, so they are not confirmed.",
    },
    Tech {
        display: "nginx",
        data: "nginx-known-vulnerabilities.json",
        alert: &NGINX,
        incomplete: &NGINX_INCOMPLETE,
        assumed_note: "The vulnerabilities listed only affect nginx on Windows, which the version disclosed does \
            not rule out, so they are not confirmed.",
    },
];

// --- Known vulnerabilities (ZAP's KnownVulnerabilities) ---

/// Jackson's `ACCEPT_SINGLE_VALUE_AS_ARRAY`: a list or one value.
fn one_or_many<'de, D, T>(d: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        Many(Vec<T>),
        One(T),
    }
    Ok(Option::<OneOrMany<T>>::deserialize(d)?.map(|v| match v {
        OneOrMany::Many(v) => v,
        OneOrMany::One(v) => vec![v],
    }))
}

#[derive(Deserialize)]
struct RawFile {
    #[serde(default, deserialize_with = "one_or_many")]
    vulnerabilities: Option<Vec<RawVuln>>,
}

#[derive(Deserialize)]
struct RawVuln {
    cve: Option<String>,
    severity: Option<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    affected: Option<Vec<RawRange>>,
}

#[derive(Deserialize)]
struct RawRange {
    introduced: Option<String>,
    fixed: Option<String>,
    #[serde(default)]
    assumed: bool,
}

/// ZAP's severities, most severe first, as listed in the other info.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

const SEVERITIES: [Severity; 4] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
];

impl Severity {
    /// Low when missing or not recognised.
    fn of(value: Option<&str>) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("critical") => Severity::Critical,
            Some("high") => Severity::High,
            Some("medium") => Severity::Medium,
            _ => Severity::Low,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
        }
    }
}

/// `introduced <= version < fixed`; no `fixed`: every version from `introduced` on.
#[derive(Debug)]
struct Range {
    introduced: Vec<u64>,
    fixed: Option<Vec<u64>>,
    assumed: bool,
}

impl Range {
    fn contains(&self, v: &[u64]) -> bool {
        cmp(v, &self.introduced).is_ge() && self.fixed.as_ref().is_none_or(|f| cmp(v, f).is_lt())
    }

    /// Whether it includes any version `from <= version < to`.
    fn intersects(&self, from: &[u64], to: &[u64]) -> bool {
        cmp(&self.introduced, to).is_lt()
            && self.fixed.as_ref().is_none_or(|f| cmp(f, from).is_gt())
    }
}

#[derive(Debug)]
struct Vuln {
    cve: String,
    severity: Severity,
    affected: Vec<Range>,
}

impl Vuln {
    /// The range including `version`; for an incomplete version one including any version
    /// starting with it, a confirmed one if possible.
    fn matching_range(&self, version: &[u64]) -> Option<&Range> {
        if complete(version) {
            return self.affected.iter().find(|r| r.contains(version));
        }
        let next = next_after(version);
        let mut hits = self
            .affected
            .iter()
            .filter(|r| r.intersects(version, &next));
        let first = hits.next()?;
        if !first.assumed {
            return Some(first);
        }
        Some(hits.find(|r| !r.assumed).unwrap_or(first))
    }
}

/// A dotted numeric version whose components fit in a `long` (`\d{1,18}(?:\.\d{1,18})*`).
fn parse_version(s: &str) -> Option<Vec<u64>> {
    s.split('.')
        .map(|p| {
            (!p.is_empty() && p.len() <= 18 && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse().ok())
                .flatten()
        })
        .collect()
}

/// Missing trailing components count as zero, so `8.1` equals `8.1.0`.
fn cmp(a: &[u64], b: &[u64]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let o = a.get(i).unwrap_or(&0).cmp(b.get(i).unwrap_or(&0));
        if o.is_ne() {
            return o;
        }
    }
    Ordering::Equal
}

/// Whether the version has all three components, `8.1.2` rather than `8.1`.
fn complete(v: &[u64]) -> bool {
    v.len() >= 3
}

/// The first version after all those starting with `v`: `8.2` for `8.1`, `9` for `8`.
fn next_after(v: &[u64]) -> Vec<u64> {
    let mut n = v.to_vec();
    if let Some(last) = n.last_mut() {
        *last = last.saturating_add(1);
    }
    n
}

/// A vulnerability as the rule uses it, `Err` with the reason when ZAP would ignore it
/// (no CVE id, no ranges, or a range that is not `introduced < fixed` dotted numbers).
fn compile(raw: RawVuln) -> Result<Vuln, String> {
    let cve = raw.cve.ok_or("a vulnerability without \"cve\"")?;
    let ranges = raw
        .affected
        .ok_or_else(|| format!("{cve}: no \"affected\" ranges"))?;
    let mut affected = Vec::with_capacity(ranges.len());
    for r in ranges {
        let bad = || format!("{cve}: invalid version range");
        let introduced = r
            .introduced
            .as_deref()
            .and_then(parse_version)
            .ok_or_else(bad)?;
        let fixed = match r.fixed.as_deref() {
            None => None,
            Some(f) => {
                let f = parse_version(f).ok_or_else(bad)?;
                if cmp(&introduced, &f).is_ge() {
                    return Err(bad());
                }
                Some(f)
            }
        };
        affected.push(Range {
            introduced,
            fixed,
            assumed: r.assumed,
        });
    }
    Ok(Vuln {
        severity: Severity::of(raw.severity.as_deref()),
        cve,
        affected,
    })
}

fn parse(text: &str) -> Result<Vec<RawVuln>, String> {
    serde_json::from_str::<RawFile>(text)
        .map_err(|e| e.to_string())?
        .vulnerabilities
        .ok_or_else(|| "no \"vulnerabilities\"".to_string())
}

/// Loads a known vulnerabilities file as ZAP does: none when it cannot be parsed, and
/// invalid entries skipped.
fn load(text: &str) -> Vec<Vuln> {
    parse(text)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| compile(v).ok())
        .collect()
}

/// Parses a known vulnerabilities file the way the rule reads it: the number of
/// vulnerabilities, `Err` for a file or an entry the rule cannot use.
pub(crate) fn validate(text: &str) -> Result<usize, String> {
    let all = parse(text)?;
    let n = all.len();
    for v in all {
        compile(v)?;
    }
    Ok(n)
}

/// Every technology's known vulnerabilities, in [`TECHS`] order.
type Known = [Vec<Vuln>; 3];

static KNOWN: LazyLock<Known> = LazyLock::new(|| {
    TECHS
        .each_ref()
        .map(|t| load(crate::zap::data::get(t.data)))
});

/// The vulnerabilities affecting `version` (any release starting with it when incomplete),
/// most severe first, then by CVE id.
fn vulnerabilities<'k>(known: &'k [Vuln], version: &[u64]) -> Vec<&'k Vuln> {
    let mut v: Vec<&Vuln> = known
        .iter()
        .filter(|v| v.matching_range(version).is_some())
        .collect();
    v.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.cve.cmp(&b.cve)));
    v
}

// --- Detection ---

/// `PHP/`, `Apache/` or `nginx/` and a version of up to three components, each of up to six
/// digits (the header values are attacker controlled). ZAP's lookbehind `(?<![\w-])` is
/// checked on the byte before the match.
static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(php|apache|nginx)/([0-9]{1,6}(?:\.[0-9]{1,6}){0,2})").expect("valid regex")
});

/// A parenthesised comment right after the version, e.g. `(Ubuntu)`.
static VERSION_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ \t\n\x0B\f\r]*\(([^()]{1,60})\)").expect("valid regex"));

/// A parenthesised comment anywhere in the header value.
static HEADER_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\(([^()]{1,60})\)").expect("valid regex"));

/// A package suffix right after the version, e.g. `-4ubuntu2.19`.
static VERSION_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^-[A-Za-z0-9_.+~]{1,40}").expect("valid regex"));

static DISTRIBUTION_SUFFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)ubuntu|deb|el[0-9]|fc[0-9]|mga|suse|alpine").expect("valid regex")
});

/// Distributions that backport security fixes without changing the version.
static DISTRIBUTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:Debian|Ubuntu|Raspbian|Red ?Hat|RHEL|CentOS|Fedora|Rocky|Alma(?:Linux)?|Oracle|SUSE|openSUSE|SLES|Amazon|Gentoo|Mageia|Mint|FreeBSD|OpenBSD|NetBSD)\b",
    )
    .expect("valid regex")
});

/// A version found in a response header (ZAP's `DetectedVersion`).
#[derive(Debug, PartialEq, Eq)]
struct Detected<'m> {
    /// Index into [`TECHS`].
    tech: usize,
    header: &'m str,
    version: &'m str,
    evidence: &'m str,
    distribution: Option<&'m str>,
}

/// Every version disclosed in the response headers, in technology then header order.
fn detect<'m>(msg: &'m Message<'_>) -> Vec<Detected<'m>> {
    let mut found = Vec::new();
    for (name, value) in &msg.resp_headers {
        let value = value.trim();
        if !value.contains('/') {
            continue;
        }
        for c in VERSION.captures_iter(value) {
            let all = c.get(0).expect("whole match");
            let before = value.as_bytes()[..all.start()].last();
            if before.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-') {
                continue;
            }
            let tech = match c[1].as_bytes()[0].to_ascii_lowercase() {
                b'p' => 0,
                b'a' => 1,
                _ => 2,
            };
            found.push(Detected {
                tech,
                header: name,
                version: c.get(2).expect("version group").as_str(),
                evidence: all.as_str(),
                distribution: distribution(&value[all.end()..], value),
            });
        }
    }
    // Stable: header order is kept within each technology.
    found.sort_by_key(|d| d.tech);
    found
}

/// The distribution packaging the version: named in a comment right after it, else a package
/// suffix, else named in a comment elsewhere in the header (one installation).
fn distribution<'v>(after: &'v str, header: &'v str) -> Option<&'v str> {
    if let Some(c) = VERSION_COMMENT.captures(after)
        && let Some(d) = DISTRIBUTION.find(c.get(1).expect("group").as_str())
    {
        return Some(d.as_str());
    }
    if let Some(s) = VERSION_SUFFIX.find(after)
        && DISTRIBUTION_SUFFIX.is_match(s.as_str())
    {
        return Some(s.as_str());
    }
    HEADER_COMMENT
        .captures_iter(header)
        .find_map(|c| DISTRIBUTION.find(c.get(1).expect("group").as_str()))
        .map(|d| d.as_str())
}

// --- The rule ---

pub struct ServerSideVersion;

impl PassiveRule for ServerSideVersion {
    fn id(&self) -> u32 {
        20020
    }

    fn name(&self) -> &'static str {
        "Server Side Technology Version with Known Vulnerabilities"
    }

    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }

    fn scan(&self, msg: &Message<'_>, out: &mut Vec<Finding>) {
        scan_with(&KNOWN, msg, out);
    }
}

fn scan_with(known: &Known, msg: &Message<'_>, out: &mut Vec<Finding>) {
    let found = detect(msg);
    // ZAP alerts once per site, technology and version; within a message here, across
    // messages by the check's de-duplication on the parameter.
    let mut seen: Vec<(usize, &str)> = Vec::new();
    for d in found {
        if seen.contains(&(d.tech, d.version)) {
            continue;
        }
        let Some(version) = parse_version(d.version) else {
            continue;
        };
        let vulns = vulnerabilities(&known[d.tech], &version);
        if vulns.is_empty() {
            continue;
        }
        seen.push((d.tech, d.version));
        out.push(finding(&d, &version, &vulns));
    }
}

fn finding(d: &Detected<'_>, version: &[u64], vulns: &[&Vuln]) -> Finding {
    let tech = &TECHS[d.tech];
    let assumed_only = vulns
        .iter()
        .all(|v| v.matching_range(version).is_some_and(|r| r.assumed));
    let incomplete = !complete(version);
    let def = if incomplete {
        tech.incomplete
    } else {
        tech.alert
    };
    // Diverges from ZAP, whose risk is the most severe vulnerability's: a version match is
    // not a tested vulnerability, so it is low at most, and informational when even the
    // match is uncertain. The severities stay in the other info.
    let (risk, confidence) = if incomplete || assumed_only || d.distribution.is_some() {
        (Risk::Info, Confidence::Low)
    } else {
        (Risk::Low, Confidence::Medium)
    };
    def.raise(format!("{} {}", tech.display, d.version), d.evidence)
        .risk(risk)
        .confidence(confidence)
        .other_info(other_info(d, vulns, assumed_only))
}

/// The disclosed version and header, the counts per severity, a note when the version is
/// only assumed to be affected, then the CVEs per severity, most severe first.
fn other_info(d: &Detected<'_>, vulns: &[&Vuln], assumed_only: bool) -> String {
    let tech = &TECHS[d.tech];
    let mut s = format!(
        "The server disclosed that it is running {} version {} via the \"{}\" HTTP response header.",
        tech.display, d.version, d.header
    );
    if let Some(dist) = d.distribution {
        s.push_str(&format!(
            "\n\nThe version is followed by \"{dist}\", so this is probably a distribution package. \
             Distributions usually backport security fixes without changing the version, so some or all of \
             the vulnerabilities listed may already be fixed."
        ));
    }
    let count = |sev| vulns.iter().filter(|v| v.severity == sev).count();
    s.push_str(&format!(
        "\n\n{} known vulnerabilities: {} critical, {} high, {} medium, {} low.",
        vulns.len(),
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low)
    ));
    if assumed_only {
        s.push_str("\n\n");
        s.push_str(tech.assumed_note);
    }
    for sev in SEVERITIES {
        let cves: Vec<&str> = vulns
            .iter()
            .filter(|v| v.severity == sev)
            .map(|v| v.cve.as_str())
            .collect();
        if !cves.is_empty() {
            s.push_str(&format!("\n\n{}: {}", sev.label(), cves.join(", ")));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zap::util::testing::msg;

    const PROBLEMS: &str = r#"
        { "vulnerabilities": [
          { "cve": "CVE-2024-0001", "name": "Medium one", "severity": "medium",
            "links": [ "https://example.com/1" ],
            "affected": [ { "introduced": "8.1.0", "fixed": "8.1.5" } ] },
          { "cve": "CVE-2024-0002", "name": "Critical one", "severity": "critical",
            "links": [ "https://example.com/2" ],
            "affected": [ { "introduced": "0", "fixed": "8.1.3", "assumed": true },
                          { "introduced": "8.2.0", "fixed": "8.2.9" } ] },
          { "cve": "CVE-2024-0003", "name": "Low one", "severity": "low",
            "links": [ "https://example.com/3" ],
            "affected": [ { "introduced": "0", "fixed": "8.0.30", "assumed": true } ] }
        ] }"#;

    const APACHE_PROBLEMS: &str = r#"
        { "vulnerabilities": [
          { "cve": "CVE-2021-0001", "name": "Apache critical", "severity": "critical",
            "affected": [ { "introduced": "2.4.49", "fixed": "2.4.50" } ] },
          { "cve": "CVE-2021-0002", "name": "Apache low", "severity": "low",
            "affected": [ { "introduced": "2.4.0", "fixed": "2.4.52" } ] },
          { "cve": "CVE-2021-0003", "name": "Apache possibly", "severity": "medium",
            "affected": [ { "introduced": "2.2.0", "fixed": "2.2.35", "assumed": true } ] }
        ] }"#;

    const NGINX_PROBLEMS: &str = r#"
        { "vulnerabilities": [
          { "cve": "CVE-2022-0001", "name": "nginx high", "severity": "high",
            "affected": [ { "introduced": "1.1.3", "fixed": "1.22.1" },
                          { "introduced": "1.23.0", "fixed": "1.23.2" } ] },
          { "cve": "CORE-2010-0121", "name": "nginx Windows only", "severity": "high",
            "affected": [ { "introduced": "0.7.52", "fixed": "0.8.33", "assumed": true } ] }
        ] }"#;

    static FIXTURES: LazyLock<Known> =
        LazyLock::new(|| [load(PROBLEMS), load(APACHE_PROBLEMS), load(NGINX_PROBLEMS)]);

    fn scan_headers(headers: &[(&str, &str)], known: &Known) -> Vec<Finding> {
        let mut m = msg("http://www.example.com/");
        for (k, v) in headers {
            m = m.header(k, v);
        }
        m = m.header("Content-Type", "text/html");
        let mut out = Vec::new();
        scan_with(known, &m.build(), &mut out);
        out
    }

    fn scan(name: &str, value: &str) -> Vec<Finding> {
        scan_headers(&[(name, value)], &FIXTURES)
    }

    /// (technology, header, version, evidence, distribution) of every detected version.
    fn versions(name: &str, value: &str) -> Vec<(usize, String, String, String, Option<String>)> {
        let m = msg("http://www.example.com/").header(name, value);
        let m = m.build();
        detect(&m)
            .into_iter()
            .map(|d| {
                (
                    d.tech,
                    d.header.to_string(),
                    d.version.to_string(),
                    d.evidence.to_string(),
                    d.distribution.map(str::to_string),
                )
            })
            .collect()
    }

    fn cves(known: &[Vuln], version: &str) -> Vec<String> {
        vulnerabilities(known, &parse_version(version).unwrap())
            .iter()
            .map(|v| v.cve.clone())
            .collect()
    }

    #[test]
    fn extracts_php_versions() {
        for (header, version, evidence, dist) in [
            ("X-Powered-By: PHP/8.2.12", "8.2.12", "PHP/8.2.12", None),
            ("X-Powered-By: PHP/7.4", "7.4", "PHP/7.4", None),
            ("X-Powered-By: PHP/8", "8", "PHP/8", None),
            ("X-Powered-By: php/5.6.40", "5.6.40", "php/5.6.40", None),
            (
                "X-Powered-By: PHP/7.4.3-4ubuntu2.19",
                "7.4.3",
                "PHP/7.4.3",
                Some("-4ubuntu2.19"),
            ),
            (
                "X-Powered-By: PHP/5.4.45-0+deb7u14",
                "5.4.45",
                "PHP/5.4.45",
                Some("-0+deb7u14"),
            ),
            (
                "X-Powered-By: PHP/8.1.2-1~bookworm",
                "8.1.2",
                "PHP/8.1.2",
                None,
            ),
            (
                "Server: Apache/2.4.41 (Ubuntu) PHP/7.4.3",
                "7.4.3",
                "PHP/7.4.3",
                Some("Ubuntu"),
            ),
            (
                "Server: Apache/2.2.15 (CentOS) PHP/5.3.3 mod_ssl/2.2.15 OpenSSL/1.0.1e",
                "5.3.3",
                "PHP/5.3.3",
                Some("CentOS"),
            ),
            (
                "X-Powered-By: PHP/8.1.2 ZendServer/2021.0",
                "8.1.2",
                "PHP/8.1.2",
                None,
            ),
            (
                "X-Powered-By: PHP/8.0.30 PleskLin",
                "8.0.30",
                "PHP/8.0.30",
                None,
            ),
            (
                "X-Powered-By: PHP/8.3.0, ASP.NET",
                "8.3.0",
                "PHP/8.3.0",
                None,
            ),
        ] {
            let (name, value) = header.split_once(": ").unwrap();
            let php: Vec<_> = versions(name, value)
                .into_iter()
                .filter(|v| v.0 == 0)
                .collect();
            assert_eq!(
                php,
                [(
                    0,
                    name.to_string(),
                    version.to_string(),
                    evidence.to_string(),
                    dist.map(str::to_string)
                )],
                "{header}"
            );
        }
    }

    #[test]
    fn extracts_apache_and_nginx_versions() {
        for (header, tech, version, evidence, dist) in [
            (
                "Apache/2.4.58 (Ubuntu)",
                1,
                "2.4.58",
                "Apache/2.4.58",
                Some("Ubuntu"),
            ),
            (
                "Apache/2.4.41 (Unix) OpenSSL/1.1.1f",
                1,
                "2.4.41",
                "Apache/2.4.41",
                None,
            ),
            (
                "Apache/2.4.6 (Red Hat Enterprise Linux) OpenSSL/1.0.2k-fips",
                1,
                "2.4.6",
                "Apache/2.4.6",
                Some("Red Hat"),
            ),
            (
                "Apache/2.4.57 (Debian)",
                1,
                "2.4.57",
                "Apache/2.4.57",
                Some("Debian"),
            ),
            (
                "Apache/2.4.52 (Win64) OpenSSL/1.1.1m",
                1,
                "2.4.52",
                "Apache/2.4.52",
                None,
            ),
            (
                "Apache/2.4.33 (Linux/SUSE)",
                1,
                "2.4.33",
                "Apache/2.4.33",
                Some("SUSE"),
            ),
            ("Apache/2.4", 1, "2.4", "Apache/2.4", None),
            ("Apache/2", 1, "2", "Apache/2", None),
            ("apache/2.4.1", 1, "2.4.1", "apache/2.4.1", None),
            ("nginx/1.24.0", 2, "1.24.0", "nginx/1.24.0", None),
            (
                "nginx/1.18.0 (Ubuntu)",
                2,
                "1.18.0",
                "nginx/1.18.0",
                Some("Ubuntu"),
            ),
            ("NGINX/1.25.3", 2, "1.25.3", "NGINX/1.25.3", None),
            ("nginx/1.25", 2, "1.25", "nginx/1.25", None),
            ("nginx/1", 2, "1", "nginx/1", None),
        ] {
            assert_eq!(
                versions("Server", header),
                [(
                    tech,
                    "Server".to_string(),
                    version.to_string(),
                    evidence.to_string(),
                    dist.map(str::to_string)
                )],
                "{header}"
            );
        }
    }

    #[test]
    fn extracts_nothing_when_no_version_disclosed() {
        for header in [
            "X-Powered-By: ASP.NET",
            "X-Powered-By: Express",
            "X-Powered-By: PHP",
            "X-Powered-By: PHP/",
            "X-Powered-By: PHP/dev",
            "X-Powered-By: Some-PHP/1.0",
            "X-Powered-By: PHPUnit/9.5",
            "Set-Cookie: PHPSESSID=abc123; path=/",
            "X-Powered-By: Zend Framework/3.0 Smarty/4.3.0",
            "Server: Apache",
            "Server: Apache-Coyote/1.1",
            "Server: Apache Tomcat/9.0.1",
            "Server: mod_apache/2.4.1",
            "Server: nginx",
            "Server: openresty/1.21.4.1",
            "Server: nginx-ingress/1.0.0",
            "Server: mod_nginx/1.0.0",
        ] {
            let (name, value) = header.split_once(": ").unwrap();
            assert!(versions(name, value).is_empty(), "{header}");
        }
    }

    #[test]
    fn extracts_versions_in_technology_then_header_order() {
        let m = msg("http://www.example.com/")
            .header("Server", "Apache/2.4.41 PHP/7.4.3")
            .header("X-Powered-By", "PHP/7.4.3")
            .header("X-Powered-By", "PHP/8.1.0");
        let m = m.build();
        let found: Vec<String> = detect(&m)
            .iter()
            .map(|d| format!("{} {}", d.header, d.version))
            .collect();
        assert_eq!(
            found,
            [
                "Server 7.4.3",
                "X-Powered-By 7.4.3",
                "X-Powered-By 8.1.0",
                "Server 2.4.41"
            ]
        );
    }

    #[test]
    fn raises_nginx_alert_for_vulnerable_version() {
        let f = scan("Server", "nginx/1.20.0");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].def.alert_ref, "20020-5");
        assert_eq!(f[0].def.name, "nginx Version with Known Vulnerabilities");
        assert_eq!(f[0].risk, Risk::Low);
        assert_eq!(f[0].evidence, "nginx/1.20.0");
        assert_eq!(f[0].param, "nginx 1.20.0");
        assert!(f[0].other_info.ends_with("High: CVE-2022-0001"));
        for v in ["1.22.1", "1.22.9", "1.23.2", "1.24.0"] {
            assert!(scan("Server", &format!("nginx/{v}")).is_empty(), "{v}");
        }
    }

    #[test]
    fn nginx_advisory_without_cve_is_assumed() {
        let f = scan("Server", "nginx/0.8.10");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].def.alert_ref, "20020-5");
        assert_eq!(f[0].confidence, Confidence::Low);
        assert!(f[0].other_info.contains("only affect nginx on Windows"));
        assert!(f[0].other_info.ends_with("High: CORE-2010-0121"));
        let f = scan("Server", "nginx/1.23");
        assert_eq!((f[0].def.alert_ref, f[0].risk), ("20020-6", Risk::Info));
    }

    #[test]
    fn raises_apache_alert_with_medium_confidence() {
        let f = scan("Server", "Apache/2.4.49 (Unix) OpenSSL/3.0");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].def.alert_ref, "20020-3");
        assert_eq!(
            f[0].def.name,
            "Apache HTTP Server Version with Known Vulnerabilities"
        );
        assert_eq!(
            (f[0].risk, f[0].confidence),
            (Risk::Low, Confidence::Medium)
        );
        assert_eq!(f[0].evidence, "Apache/2.4.49");
        assert_eq!(
            f[0].other_info,
            "The server disclosed that it is running Apache HTTP Server version 2.4.49 via the \"Server\" HTTP response header.\n\n\
             2 known vulnerabilities: 1 critical, 0 high, 0 medium, 1 low.\n\n\
             Critical: CVE-2021-0001\n\n\
             Low: CVE-2021-0002"
        );
        assert!(f[0].def.solution.contains("ServerTokens Prod"));
        assert_eq!(f[0].def.cwe, 1395);
        assert_eq!(f[0].def.wasc, 13);
    }

    #[test]
    fn lowers_confidence_for_distribution_packages() {
        let f = scan("Server", "Apache/2.4.49 (Ubuntu)");
        assert_eq!(f[0].confidence, Confidence::Low);
        assert!(f[0].other_info.contains(
            "HTTP response header.\n\nThe version is followed by \"Ubuntu\", so this is probably a distribution package."
        ));
        assert!(f[0].other_info.contains("\n\n2 known vulnerabilities:"));
        let f = scan("X-Powered-By", "PHP/8.1.2-4ubuntu2.19");
        assert_eq!(f[0].confidence, Confidence::Low);
        assert!(
            f[0].other_info
                .contains("The version is followed by \"-4ubuntu2.19\"")
        );
    }

    #[test]
    fn explains_assumed_ranges_per_technology() {
        let f = scan("Server", "Apache/2.2.34");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::Low);
        assert!(f[0].other_info.contains(
            "\n\nThe Apache HTTP Server project lists the version disclosed as only possibly affected"
        ));
        assert!(!f[0].other_info.contains("end-of-life"));
        assert!(f[0].other_info.contains("Medium: CVE-2021-0003"));
    }

    #[test]
    fn raises_for_each_technology_in_one_header_once_per_version() {
        let f = scan("Server", "Apache/2.4.49 PHP/8.1.2");
        let refs: Vec<_> = f.iter().map(|f| f.def.alert_ref).collect();
        assert_eq!(refs, ["20020-1", "20020-3"]);
        // The same version in two headers: one alert, from the first.
        let f = scan_headers(
            &[
                ("Server", "Apache/2.4.58 PHP/8.1.2"),
                ("X-Powered-By", "php/8.1.2"),
                ("X-Powered-By", "PHP/5.6.40"),
            ],
            &FIXTURES,
        );
        let found: Vec<_> = f.iter().map(|f| f.param.as_str()).collect();
        assert_eq!(found, ["PHP 8.1.2", "PHP 5.6.40"]);
    }

    #[test]
    fn a_version_match_is_low_whatever_the_cves_are_rated() {
        let f = scan("X-Powered-By", "PHP/8.1.2");
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].risk, f[0].confidence),
            (Risk::Low, Confidence::Medium)
        );
        assert_eq!(f[0].def.alert_ref, "20020-1");
        assert_eq!(f[0].def.name, "PHP Version with Known Vulnerabilities");
        assert_eq!(f[0].evidence, "PHP/8.1.2");
        assert!(f[0].def.description.contains("backport security fixes"));
        assert!(!f[0].def.description.contains("CVE-"));
        assert_eq!(
            f[0].other_info,
            "The server disclosed that it is running PHP version 8.1.2 via the \"X-Powered-By\" HTTP response header.\n\n\
             2 known vulnerabilities: 1 critical, 0 high, 1 medium, 0 low.\n\n\
             Critical: CVE-2024-0002\n\n\
             Medium: CVE-2024-0001"
        );
    }

    #[test]
    fn lists_cves_of_same_severity_on_one_line() {
        let php = load(
            r#"{ "vulnerabilities": [
              { "cve": "CVE-2024-0010", "severity": "high",
                "affected": [ { "introduced": "8.1.0", "fixed": "8.1.5" } ] },
              { "cve": "CVE-2024-0011", "severity": "high",
                "affected": [ { "introduced": "8.1.0", "fixed": "8.1.5" } ] },
              { "cve": "CVE-2024-0012", "severity": "low",
                "affected": [ { "introduced": "8.1.0", "fixed": "8.1.5" } ] }
            ] }"#,
        );
        let f = scan_headers(&[("X-Powered-By", "PHP/8.1.2")], &[php, vec![], vec![]]);
        assert_eq!(
            f[0].other_info,
            "The server disclosed that it is running PHP version 8.1.2 via the \"X-Powered-By\" HTTP response header.\n\n\
             3 known vulnerabilities: 0 critical, 2 high, 0 medium, 1 low.\n\n\
             High: CVE-2024-0010, CVE-2024-0011\n\n\
             Low: CVE-2024-0012"
        );
    }

    #[test]
    fn an_assumed_match_is_informational_with_low_confidence() {
        let f = scan("X-Powered-By", "PHP/8.1.4");
        assert_eq!(f[0].risk, Risk::Low);
        assert!(f[0].other_info.ends_with("\n\nMedium: CVE-2024-0001"));
        assert!(!f[0].other_info.contains("CVE-2024-0002"));

        let f = scan("X-Powered-By", "PHP/5.6.40");
        assert_eq!((f[0].risk, f[0].confidence), (Risk::Info, Confidence::Low));
        assert!(f[0].other_info.ends_with(
            "assumed to be affected because older, end-of-life release branches rarely receive fixes.\n\n\
             Critical: CVE-2024-0002\n\n\
             Low: CVE-2024-0003"
        ));
    }

    #[test]
    fn incomplete_version_raises_an_informational_alert_type() {
        let f = scan("X-Powered-By", "PHP/8.1");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].def.alert_ref, "20020-2");
        assert_eq!(
            f[0].def.name,
            "PHP Version with Possible Known Vulnerabilities"
        );
        assert_eq!((f[0].risk, f[0].confidence), (Risk::Info, Confidence::Low));
        assert!(
            f[0].def
                .description
                .contains("does not include enough information to be certain")
        );
        assert_eq!(
            f[0].other_info,
            "The server disclosed that it is running PHP version 8.1 via the \"X-Powered-By\" HTTP response header.\n\n\
             2 known vulnerabilities: 1 critical, 0 high, 1 medium, 0 low.\n\n\
             Critical: CVE-2024-0002\n\n\
             Medium: CVE-2024-0001"
        );
    }

    #[test]
    fn lists_vulnerabilities_of_any_release_with_incomplete_version() {
        for (header, alert, expected) in [
            ("Apache/2.4", "20020-4", "CVE-2021-0001, CVE-2021-0002"),
            (
                "Apache/2",
                "20020-4",
                "CVE-2021-0001, CVE-2021-0002, CVE-2021-0003",
            ),
            ("Apache/2.4.51", "20020-3", "CVE-2021-0002"),
            ("Apache/2.4.49", "20020-3", "CVE-2021-0001, CVE-2021-0002"),
        ] {
            let f = scan("Server", header);
            assert_eq!(f.len(), 1, "{header}");
            assert_eq!(f[0].def.alert_ref, alert, "{header}");
            let mut found = cves(&FIXTURES[1], f[0].param.rsplit(' ').next().unwrap());
            found.sort();
            assert_eq!(found.join(", "), expected, "{header}");
        }
        for header in ["Apache/3", "Apache/2.5", "Apache/2.4.52"] {
            assert!(scan("Server", header).is_empty(), "{header}");
        }
    }

    #[test]
    fn ignores_huge_unknown_and_absent_versions() {
        assert!(
            scan(
                "X-Powered-By",
                "PHP/99999999999999999999.1.1 PHP/999999.999999.999999"
            )
            .is_empty()
        );
        assert!(scan("X-Powered-By", "PHP/8.3.0").is_empty());
        assert!(scan("X-Powered-By", "ASP.NET").is_empty());
        let none = [vec![], vec![], vec![]];
        assert!(scan_headers(&[("X-Powered-By", "PHP/5.3.3")], &none).is_empty());
    }

    #[test]
    fn orders_most_severe_first_and_matches_any_release_of_incomplete() {
        assert_eq!(
            cves(&FIXTURES[0], "8.1.2"),
            ["CVE-2024-0002", "CVE-2024-0001"]
        );
        assert_eq!(
            cves(&FIXTURES[0], "8"),
            ["CVE-2024-0002", "CVE-2024-0001", "CVE-2024-0003"]
        );
    }

    #[test]
    fn loading_skips_invalid_entries_and_validate_rejects_them() {
        let text = r#"{ "vulnerabilities": [
            { "cve": "CVE-1", "affected": { "introduced": "1.0.0" } },
            { "cve": "CVE-2", "affected": [ { "introduced": "2.0", "fixed": "1.0" } ] },
            { "cve": "CVE-3", "affected": [ { "introduced": "x" } ] },
            { "affected": [ { "introduced": "1.0" } ] },
            { "cve": "CVE-5" }
        ] }"#;
        let v = load(text);
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].cve.as_str(), v[0].severity), ("CVE-1", Severity::Low));
        assert!(validate(text).unwrap_err().contains("CVE-2"));
        assert!(load("not json").is_empty());
        assert!(validate("not json").is_err());
        assert!(validate("{}").is_err());
        assert_eq!(validate(PROBLEMS), Ok(3));
    }

    #[test]
    fn bundled_data_matches_known_cases() {
        for (i, t) in TECHS.iter().enumerate() {
            let n = validate(crate::zap::data::get(t.data)).unwrap();
            assert_eq!(KNOWN[i].len(), n, "{}", t.data);
        }
        assert!(cves(&KNOWN[0], "8.1.2").contains(&"CVE-2024-4577".to_string()));
        assert!(cves(&KNOWN[1], "2.4.49").contains(&"CVE-2021-41773".to_string()));
        assert!(cves(&KNOWN[2], "1.20.0").contains(&"CVE-2021-23017".to_string()));
        let f = msg("https://a.test/")
            .header("Server", "Apache/2.4.49 (Unix)")
            .scan(&ServerSideVersion);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].def.alert_ref, f[0].risk, f[0].param.as_str()),
            ("20020-3", Risk::Low, "Apache HTTP Server 2.4.49")
        );
        assert!(f[0].other_info.contains("CVE-2021-41773"));
        assert!(
            msg("https://a.test/")
                .header("Server", "nginx")
                .header("X-Powered-By", "Express")
                .scan(&ServerSideVersion)
                .is_empty()
        );
    }
}
