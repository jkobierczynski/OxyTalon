//! `oxytalon vuln`: the libraries and server software captured traffic
//! shows, and the published advisories for their versions. Nothing is sent
//! to a target. A match is by version, not a confirmed vulnerability, and
//! every listing says so. The feed of newer data is in `vuln_feed.rs`.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::vuln_feed::FeedCmd;
use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum VulnCmd {
    /// The components seen, by host, with how many published advisories
    /// list their version.
    Components {
        #[arg(long)]
        host: Option<String>,
        /// Part of the name, package URL or CPE.
        #[arg(long)]
        contains: Option<String>,
        /// Only components whose version has known advisories.
        #[arg(long)]
        affected: bool,
        /// Only components with this vulnerability (CVE-2020-11023).
        #[arg(long)]
        cve: Option<String>,
        /// Components after this id (paging).
        #[arg(long, default_value_t = 0)]
        after: i64,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// One component: where it was seen, what showed its version, and the
    /// advisories for it.
    Show { id: i64 },
    /// The advisories for a product and version, on a target or not.
    Lookup {
        /// A product OxyTalon knows (nginx, jQuery) or a package URL
        /// (pkg:pypi/django@3.2.0).
        product: String,
        /// Not needed when the package URL has it.
        version: Option<String>,
    },
    /// Confirm chosen CVEs by running the checks linked to them against the
    /// target (active rules the feed names, templates in your folders whose
    /// classification names the CVE). A CVE with no check stays version-level.
    Confirm {
        /// One component (its id) to confirm. Or use --host.
        #[arg(long)]
        component: Option<i64>,
        /// The host to confirm every component of.
        #[arg(long)]
        host: Option<String>,
        /// The port (default: the busiest one seen on the host).
        #[arg(long)]
        port: Option<u16>,
        /// Only these CVEs (repeatable); default every advisory of the target.
        #[arg(long = "cve")]
        cve: Vec<String>,
        /// Extra template folders to look in (repeatable).
        #[arg(long = "dir")]
        dir: Vec<String>,
        /// Verification level: off, standard (default) or thorough.
        #[arg(long)]
        verify: Option<String>,
        #[arg(long)]
        rate: Option<f64>,
        #[arg(long)]
        max_requests: Option<u64>,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        max_duration_ms: Option<u64>,
        /// Send through this session profile.
        #[arg(long)]
        session_profile: Option<String>,
        /// Show the plan without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start the job and return without waiting for it.
        #[arg(long)]
        no_wait: bool,
    },
    /// Probe a host for files that reveal a product version (such as
    /// `/CHANGELOG.txt` or a lock file in the web root) and fingerprint
    /// them. A version match is Low at most, never confirmed.
    Probe {
        /// The host to probe (a bare host, or a URL whose scheme and port
        /// are taken).
        host: String,
        /// The port (default: the busiest one seen on the host, else 443).
        #[arg(long)]
        port: Option<u16>,
        /// `https` or `http` (default: last seen on the host, else https).
        #[arg(long)]
        scheme: Option<String>,
        /// Extra paths to probe besides the built-in list (repeatable).
        #[arg(long = "path")]
        path: Vec<String>,
        /// Probe only the given paths, skipping the built-in list.
        #[arg(long)]
        only_given: bool,
        #[arg(long)]
        rate: Option<f64>,
        #[arg(long)]
        max_requests: Option<u64>,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        max_duration_ms: Option<u64>,
        /// Send through this session profile (logged in).
        #[arg(long)]
        session_profile: Option<String>,
        /// Show the plan without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start the job and return without waiting for it.
        #[arg(long)]
        no_wait: bool,
    },
    /// The signed feed that brings newer vulnerability data.
    #[command(subcommand)]
    Feed(FeedCmd),
}

impl VulnCmd {
    /// Commands that need no project.
    pub(crate) fn is_local(&self) -> bool {
        matches!(self, VulnCmd::Feed(c) if c.is_local())
    }
}

pub(crate) async fn vuln(cmd: VulnCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let body = |v: Value| pb::VulnJsonRequest {
        json: v.to_string(),
    };
    match cmd {
        VulnCmd::Components {
            host,
            contains,
            affected,
            cve,
            after,
            limit,
        } => {
            let req = json!({
                "host": host, "contains": contains, "with_advisories": affected,
                "vulnerability": cve, "after": after, "limit": limit,
            });
            let v = read(c.list_components(body(req)).await)?;
            out.ok(&v, || components_text(&v));
        }
        VulnCmd::Show { id } => {
            let v = read(c.get_component(body(json!({ "id": id }))).await)?;
            out.ok(&v, || component_text(&v));
        }
        VulnCmd::Lookup { product, version } => {
            let req = json!({ "product": product, "version": version.unwrap_or_default() });
            let v = read(c.lookup_vulnerabilities(body(req)).await)?;
            out.ok(&v, || lookup_text(&v));
        }
        VulnCmd::Confirm {
            component,
            host,
            port,
            cve,
            dir,
            verify,
            rate,
            max_requests,
            timeout_ms,
            max_duration_ms,
            session_profile,
            dry_run,
            no_wait,
        } => {
            let req = json!({
                "component": component,
                "host": host,
                "port": port,
                "vulnerabilities": cve,
                "dirs": dir,
                "verification": verify,
                "rate": rate,
                "max_requests": max_requests,
                "timeout_ms": timeout_ms,
                "max_duration_ms": max_duration_ms,
                "session_profile": session_profile,
                "dry_run": dry_run,
            });
            let v = read(c.start_vuln_confirm(body(req)).await)?;
            if dry_run || no_wait {
                out.ok(&v, || super::api::job_value_text(&v));
                return Ok(());
            }
            let id = v["id"]
                .as_i64()
                .ok_or_else(|| Error::internal("start reply has no job id"))?;
            let job = super::api::wait_job(c, id).await?;
            out.ok(&job, || super::api::job_text(&job));
        }
        VulnCmd::Probe {
            host,
            port,
            scheme,
            path,
            only_given,
            rate,
            max_requests,
            timeout_ms,
            max_duration_ms,
            session_profile,
            dry_run,
            no_wait,
        } => {
            let req = json!({
                "host": host,
                "port": port,
                "scheme": scheme,
                "paths": path,
                "only_given": only_given,
                "rate": rate,
                "max_requests": max_requests,
                "timeout_ms": timeout_ms,
                "max_duration_ms": max_duration_ms,
                "session_profile": session_profile,
                "dry_run": dry_run,
            });
            let v = read(c.start_version_probe(body(req)).await)?;
            if dry_run || no_wait {
                out.ok(&v, || super::api::job_value_text(&v));
                return Ok(());
            }
            let id = v["id"]
                .as_i64()
                .ok_or_else(|| Error::internal("start reply has no job id"))?;
            let job = super::api::wait_job(c, id).await?;
            out.ok(&job, || super::api::job_text(&job));
        }
        VulnCmd::Feed(cmd) => super::vuln_feed::run(cmd, c, out).await?,
    }
    Ok(())
}

pub(super) fn read(
    r: Result<tonic::Response<pb::OrganizerJsonReply>, tonic::Status>,
) -> Result<Value, Error> {
    serde_json::from_str(&r.map_err(st)?.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

// --- human-readable renderings ---------------------------------------------

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn component_line(c: &Value) -> String {
    let version = c["version"].as_str().unwrap_or("(no version)");
    let known = match c["advisories"].as_u64().unwrap_or(0) {
        0 => "no known advisories".to_owned(),
        1 => "1 advisory".to_owned(),
        n => format!("{n} advisories"),
    };
    let finding = match c["finding_id"].as_i64() {
        Some(id) => format!("  finding {id}"),
        None => String::new(),
    };
    format!(
        "{:>4}  {}:{}  {} {version}  {known}{finding}",
        c["id"],
        text(&c["host"]),
        c["port"],
        text(&c["name"]),
    )
}

fn components_text(v: &Value) -> String {
    let mut t: Vec<String> = list(&v["components"]).map(component_line).collect();
    if t.is_empty() {
        t.push("no components".into());
    }
    t.push(format!(
        "\n{} components, {} with known advisories. {}\n{}",
        v["total"],
        v["total_with_advisories"],
        text(&v["note"]),
        data_line(&v["data"])
    ));
    if let Some(n) = v["next_after"].as_i64() {
        t.push(format!("more: --after {n}"));
    }
    t.join("\n")
}

fn data_line(d: &Value) -> String {
    format!(
        "Vulnerability data: {}, {} advisories.",
        text(&d["name"]),
        d["advisories"]
    )
}

fn component_text(v: &Value) -> String {
    let c = &v["component"];
    let mut t = vec![component_line(c)];
    for (label, key) in [("package", "package"), ("cpe", "cpe")] {
        if let Some(x) = c[key].as_str() {
            t.push(format!("  {label}: {x}"));
        }
    }
    t.push(format!(
        "  shown by ({}, {}): {}",
        text(&c["source"]),
        text(&c["strength"]),
        text(&c["evidence"])
    ));
    if c["backportable"] == true {
        t.push("  a distribution's build: it may carry fixes its version does not show".into());
    }
    for u in list(&c["urls"]) {
        t.push(format!("  {}", text(u)));
    }
    advisory_lines(&v["advisories"], &mut t);
    if let Some(n) = c["undecided"].as_u64().filter(|n| *n > 0) {
        t.push(format!(
            "  {n} more could not be compared with this version"
        ));
    }
    t.push(format!("\n{}", text(&v["note"])));
    t.join("\n")
}

fn advisory_lines(v: &Value, t: &mut Vec<String>) {
    for a in list(v) {
        let mut line = format!("  {}", text(&a["id"]));
        if let Some(s) = a["cvss_score"].as_f64() {
            line.push_str(&format!("  CVSS {s:.1}"));
        }
        if a["exploited"].is_string() {
            line.push_str("  known exploited");
        }
        if a["partial"] == true {
            line.push_str("  possibly");
        }
        if a["disputed"] == true {
            line.push_str("  disputed");
        }
        if let Some(f) = a["fixed"].as_str() {
            line.push_str(&format!("  fixed in {f}"));
        }
        if a["state"] == "conditions_seen" {
            line.push_str("  conditions seen");
        }
        line.push_str(&format!("  {}", text(&a["title"])));
        t.push(line);
        for n in list(&a["needs"]) {
            let because: Vec<&str> = list(&n["because"]).map(text).collect();
            let because = if because.is_empty() {
                String::new()
            } else {
                format!(" ({})", because.join(", "))
            };
            t.push(format!(
                "    needs: {}: {}{because}",
                text(&n["what"]),
                text(&n["answer"]).replace('_', " ")
            ));
        }
        if let Some(note) = a["note"].as_str() {
            t.push(format!("    note: {note}"));
        }
    }
}

fn lookup_text(v: &Value) -> String {
    let mut t = Vec::new();
    for r in list(&v["results"]) {
        t.push(format!(
            "{} {} ({}): {} known advisories",
            text(&r["name"]),
            text(&r["version"]),
            text(&r["ecosystem"]),
            list(&r["advisories"]).count()
        ));
        advisory_lines(&r["advisories"], &mut t);
    }
    t.push(format!("\n{}\n{}", text(&v["note"]), data_line(&v["data"])));
    t.join("\n")
}
