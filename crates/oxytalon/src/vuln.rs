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
