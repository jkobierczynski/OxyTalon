//! `oxytalon findings add` and `findings edit`: a finding written by hand,
//! from what a flow shows. Nothing is sent.

use clap::Args;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Map, Value, json};

use super::{Output, auth::value_or_file, st};

const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];
const TIERS: [&str; 3] = ["confirmed", "likely", "tentative"];
const PARTS: [&str; 5] = [
    "url",
    "request-head",
    "request-body",
    "response-head",
    "response-body",
];

/// The parts of a finding that `add` and `edit` share.
#[derive(Args)]
pub(crate) struct Texts {
    /// What is wrong and why it matters (text, @FILE, or - for stdin).
    #[arg(long, value_name = "TEXT|@FILE|-")]
    description: Option<String>,
    /// How to fix it (text, @FILE, or - for stdin).
    #[arg(long, value_name = "TEXT|@FILE|-")]
    remediation: Option<String>,
    /// The CWE number (edit: 0 takes it away).
    #[arg(long)]
    cwe: Option<u32>,
    /// A link with more about it; may be repeated.
    #[arg(long = "reference", value_name = "URL")]
    references: Vec<String>,
    /// Text of the flow that shows it, exactly as the message has it
    /// (text, @FILE, or - for stdin). Secrets in it are cut.
    #[arg(long, value_name = "TEXT|@FILE|-")]
    evidence: Option<String>,
    /// Which part the evidence is in (default: found by itself).
    #[arg(long, value_name = "PART", value_parser = PARTS, requires = "evidence")]
    evidence_in: Option<String>,
    /// One step to reproduce it; may be repeated, in order.
    #[arg(long = "step", value_name = "TEXT")]
    steps: Vec<String>,
    /// Another flow that shows it; may be repeated.
    #[arg(long = "also", value_name = "FLOW")]
    flows: Vec<i64>,
    /// How sure you are.
    #[arg(long, value_parser = TIERS)]
    tier: Option<String>,
}

impl Texts {
    /// Only what was given, so that an edit leaves the rest.
    fn to_json(&self) -> Result<Map<String, Value>, Error> {
        let mut m = Map::new();
        for (k, v) in [
            ("description", &self.description),
            ("remediation", &self.remediation),
            ("evidence", &self.evidence),
        ] {
            if let Some(v) = v {
                m.insert(k.into(), json!(value_or_file(v)?));
            }
        }
        if let Some(p) = &self.evidence_in {
            m.insert("evidence_in".into(), json!(p.replace('-', "_")));
        }
        if let Some(c) = self.cwe {
            m.insert("cwe".into(), json!(c));
        }
        if let Some(t) = &self.tier {
            m.insert("tier".into(), json!(t));
        }
        for (k, v) in [("references", &self.references), ("steps", &self.steps)] {
            if !v.is_empty() {
                m.insert(k.into(), json!(v));
            }
        }
        if !self.flows.is_empty() {
            m.insert("flows".into(), json!(self.flows));
        }
        Ok(m)
    }
}

#[derive(Args)]
pub(crate) struct AddArgs {
    /// The flow that shows it.
    #[arg(long)]
    flow: i64,
    #[arg(long)]
    title: String,
    #[arg(long, value_parser = SEVERITIES)]
    severity: String,
    /// The parameter, header or cookie it is in.
    #[arg(long)]
    param: Option<String>,
    #[command(flatten)]
    texts: Texts,
}

#[derive(Args)]
pub(crate) struct EditArgs {
    /// The finding, one that was recorded by hand.
    id: i64,
    #[arg(long)]
    title: Option<String>,
    #[arg(long, value_parser = SEVERITIES)]
    severity: Option<String>,
    #[command(flatten)]
    texts: Texts,
}

fn line(what: &str, f: &pb::Finding) -> String {
    format!(
        "{what} finding {}: [{}] {} ({}) on {}",
        f.id, f.severity, f.title, f.tier, f.url
    )
}

pub(crate) async fn add(c: &mut Client, out: &Output, a: AddArgs) -> Result<(), Error> {
    let mut m = a.texts.to_json()?;
    m.insert("flow".into(), json!(a.flow));
    m.insert("title".into(), json!(a.title));
    m.insert("severity".into(), json!(a.severity));
    m.insert("param".into(), json!(a.param));
    let f = c
        .record_finding(pb::FindingsJsonRequest {
            json: Value::Object(m).to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    out.ok(&f, || line("recorded", &f));
    Ok(())
}

pub(crate) async fn edit(c: &mut Client, out: &Output, a: EditArgs) -> Result<(), Error> {
    let mut m = a.texts.to_json()?;
    if let Some(t) = a.title {
        m.insert("title".into(), json!(t));
    }
    if let Some(s) = a.severity {
        m.insert("severity".into(), json!(s));
    }
    if m.is_empty() {
        return Err(Error::invalid("name what to change, such as --severity"));
    }
    m.insert("id".into(), json!(a.id));
    let f = c
        .edit_finding(pb::FindingsJsonRequest {
            json: Value::Object(m).to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    out.ok(&f, || line("changed", &f));
    Ok(())
}
