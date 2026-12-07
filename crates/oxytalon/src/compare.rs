//! `oxytalon compare`: the Comparer. Compare responses at byte, word and
//! structure (JSON, XML, HTML) level, with dynamic values (timestamps,
//! request ids, CSRF tokens) ignored: stored flows, one request replayed
//! under several identities, or two raw responses from files (here, with
//! no project or daemon).

use std::path::PathBuf;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_core::compare::CompareReport;
use oxytalon_model::Error;

use super::fuzz::SourceArgs;
use super::{Output, clip, read_raw, st};

/// What to ignore, and when timing counts.
#[derive(Args, Clone, Default)]
pub(crate) struct OptionArgs {
    /// Also ignore matches of this regex (its first group if it has one).
    /// Repeatable.
    #[arg(long = "ignore", value_name = "REGEX")]
    ignore_patterns: Vec<String>,
    /// Also ignore the values under this key: a JSON key, element,
    /// attribute or form field name, or a JSON path like `$.meta.version`.
    /// Repeatable.
    #[arg(long = "ignore-key", value_name = "KEY")]
    ignore_keys: Vec<String>,
    /// Also ignore this header. Repeatable.
    #[arg(long = "ignore-header", value_name = "NAME")]
    ignore_headers: Vec<String>,
    /// Ignore nothing by default: no built-in dynamic values (timestamps,
    /// ids, tokens) or headers (Date, X-Request-Id, ...).
    #[arg(long)]
    strict: bool,
    /// A timing difference is notable from this many milliseconds (and
    /// 1.5 times).
    #[arg(long, default_value_t = 1000)]
    timing_ms: u64,
    /// Also print each difference: headers, structure paths, the word diff
    /// and the first differing bytes.
    #[arg(long)]
    pub(crate) detail: bool,
}

impl OptionArgs {
    pub(crate) fn to_pb(&self) -> pb::CompareOptions {
        pb::CompareOptions {
            strict: self.strict,
            ignore_patterns: self.ignore_patterns.clone(),
            ignore_keys: self.ignore_keys.clone(),
            ignore_headers: self.ignore_headers.clone(),
            timing_ms: self.timing_ms,
        }
    }

    fn to_options(&self) -> oxytalon_compare::Options {
        oxytalon_compare::Options {
            defaults: !self.strict,
            ignore_patterns: self.ignore_patterns.clone(),
            ignore_keys: self.ignore_keys.clone(),
            ignore_headers: self.ignore_headers.clone(),
            timing_ms: self.timing_ms,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum CompareCmd {
    /// Compare stored flows' responses, each with the first. Sends nothing.
    /// (`oxytalon diff A B` is the plain line diff.)
    Flows {
        /// The baseline flow, then the flows to compare with it.
        #[arg(required = true, num_args = 2..)]
        flows: Vec<i64>,
        #[command(flatten)]
        options: OptionArgs,
    },
    /// Send one request as captured (or under --baseline-profile) and under
    /// each identity, and compare each response with the baseline:
    /// IDOR, BOLA, privilege escalation. Records every exchange.
    Identities {
        #[command(flatten)]
        source: SourceArgs,
        /// A session profile to send as (`oxytalon session`). Repeatable.
        #[arg(long = "identity", value_name = "PROFILE")]
        identities: Vec<String>,
        /// Also send with no session and no Cookie or Authorization header.
        #[arg(long)]
        unauthenticated: bool,
        /// The baseline's session profile (default: the request as captured).
        #[arg(long)]
        baseline_profile: Option<String>,
        /// Sends per identity, for timing (the median is compared).
        #[arg(long, default_value_t = 1)]
        repeat: u32,
        #[command(flatten)]
        options: OptionArgs,
    },
    /// Compare two raw HTTP responses (status line, headers, body) from
    /// files, here: no project or daemon. Bodies are compared as they are
    /// in the files (not de-chunked or decompressed).
    Files {
        a: PathBuf,
        b: PathBuf,
        #[command(flatten)]
        options: OptionArgs,
    },
}

impl CompareCmd {
    /// Comparing files needs no project or daemon.
    pub(crate) fn is_local(&self) -> bool {
        matches!(self, CompareCmd::Files { .. })
    }
}

/// A raw response split into status, head and body.
fn split_response(raw: &[u8]) -> (Option<u16>, &[u8], &[u8]) {
    let (head, body) = match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (&raw[..i + 2], &raw[i + 4..]),
        None => match raw.windows(2).position(|w| w == b"\n\n") {
            Some(i) => (&raw[..i + 1], &raw[i + 2..]),
            None => (raw, &raw[raw.len()..]),
        },
    };
    let status = String::from_utf8_lossy(head)
        .lines()
        .next()
        .filter(|l| l.starts_with("HTTP/"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok());
    (status, head, body)
}

/// `compare files A B`, here.
pub(crate) fn compare_local(cmd: CompareCmd, out: &Output) -> Result<(), Error> {
    let CompareCmd::Files { a, b, options } = cmd else {
        return Err(Error::invalid("give two response files"));
    };
    let comparer = oxytalon_compare::Comparer::new(options.to_options()).map_err(Error::invalid)?;
    let (ra, rb) = (read_raw(&a)?, read_raw(&b)?);
    let (sa, ha, ba) = split_response(&ra);
    let (sb, hb, bb) = split_response(&rb);
    let c = comparer.compare(
        &oxytalon_compare::Response {
            status: sa,
            head: ha,
            body: ba,
            time_ms: None,
        },
        &oxytalon_compare::Response {
            status: sb,
            head: hb,
            body: bb,
            time_ms: None,
        },
    );
    let report = CompareReport {
        mode: "files".into(),
        target: format!("{} vs {}", a.display(), b.display()),
        rows: vec![
            row(&a.display().to_string(), sa, ba.len(), None),
            oxytalon_core::compare::CompareRow {
                comparison: Some(c),
                ..row(&b.display().to_string(), sb, bb.len(), None)
            },
        ],
        options: options.to_options(),
    };
    out.ok(&report, || human_report(&report, options.detail));
    Ok(())
}

fn row(
    label: &str,
    status: Option<u16>,
    length: usize,
    median_ms: Option<i64>,
) -> oxytalon_core::compare::CompareRow {
    oxytalon_core::compare::CompareRow {
        label: label.to_string(),
        flow_ids: Vec::new(),
        status,
        length: Some(length),
        times_ms: median_ms.into_iter().collect(),
        median_ms,
        error: None,
        comparison: None,
    }
}

/// The report: a table, each comparison's summary, and with `detail`
/// every difference.
pub(crate) fn human_report(r: &CompareReport, detail: bool) -> String {
    let width = r
        .rows
        .iter()
        .map(|x| x.label.chars().count())
        .max()
        .unwrap_or(5)
        .clamp(5, 40);
    let mut out = vec![
        format!("compare  {}  ({})", r.target, r.mode),
        String::new(),
        format!(
            "{:<width$}  {:>6} {:>8} {:>7}  {:<10} {:>7}  DIFFERS",
            "LABEL", "STATUS", "LENGTH", "TIME", "VERDICT", "SIMILAR"
        ),
    ];
    for (i, x) in r.rows.iter().enumerate() {
        let verdict = match (&x.comparison, i) {
            (Some(c), _) => c.verdict.as_str().to_string(),
            (None, 0) => "baseline".into(),
            (None, _) => "-".into(),
        };
        out.push(format!(
            "{:<width$}  {:>6} {:>8} {:>7}  {:<10} {:>7}  {}",
            clip(&x.label, width),
            x.status.map_or("-".into(), |s| s.to_string()),
            x.length.map_or("-".into(), |l| l.to_string()),
            x.median_ms.map_or("-".into(), |m| format!("{m}ms")),
            verdict,
            x.comparison
                .as_ref()
                .map_or(String::new(), |c| format!("{:.0}%", c.similarity * 100.0)),
            x.comparison.as_ref().map_or(String::new(), |c| c
                .differs
                .iter()
                .map(|d| d.as_str())
                .collect::<Vec<_>>()
                .join(", ")),
        ));
    }
    for x in &r.rows {
        if let Some(e) = &x.error {
            out.push(format!("\n{}: {e}", x.label));
        }
        let Some(c) = &x.comparison else { continue };
        out.push(format!("\n{}: {}", x.label, c.summary));
        if detail {
            out.extend(detail_lines(c));
        }
    }
    out.join("\n")
}

fn detail_lines(c: &oxytalon_compare::Comparison) -> Vec<String> {
    let mut out = Vec::new();
    let shown = |v: &Option<String>| v.as_deref().map_or("-".into(), |s| clip(s, 70));
    if !c.headers.is_empty() {
        out.push("  headers".into());
        for h in &c.headers {
            out.push(format!(
                "    {:<8} {:<24} {} → {}{}",
                format!("{:?}", h.kind).to_lowercase(),
                h.name,
                shown(&h.a),
                shown(&h.b),
                if h.ignored { "  (ignored)" } else { "" }
            ));
        }
    }
    if let Some(s) = &c.structure {
        let real: Vec<_> = s.changes.iter().filter(|p| !p.ignored).collect();
        out.push(format!(
            "  {} structure: {} vs {} nodes, {} shape and {} value change(s), {} ignored{}",
            s.format.as_str().to_uppercase(),
            s.a_nodes,
            s.b_nodes,
            s.shape_changes,
            s.value_changes,
            s.ignored,
            if s.truncated { " (truncated)" } else { "" }
        ));
        for p in real.iter().take(40) {
            out.push(format!(
                "    {:<8} {}  {} → {}",
                format!("{:?}", p.kind).to_lowercase(),
                clip(&p.path, 80),
                shown(&p.a),
                shown(&p.b)
            ));
        }
        if real.len() > 40 {
            out.push(format!("    … {} more", real.len() - 40));
        }
    }
    let w = &c.words;
    if w.removed + w.added > 0 {
        out.push(format!(
            "  words: {} vs {}, {} removed, {} added{}  ([-removed-] {{+added+}})",
            w.a_words,
            w.b_words,
            w.removed,
            w.added,
            if w.approximate { ", approximate" } else { "" }
        ));
        out.push(format!("    {}", word_diff_text(w, 2000)));
    }
    let b = &c.bytes;
    if let Some(off) = b.first_difference {
        out.push(format!(
            "  bytes: {} vs {}, first difference at {off} (common prefix {}, suffix {})",
            b.a_len, b.b_len, b.common_prefix, b.common_suffix
        ));
        out.push(format!("    a: {}", b.a_around));
        out.push(format!("    b: {}", b.b_around));
    }
    if let Some(t) = &c.timing {
        out.push(format!(
            "  timing: {}ms → {}ms ({:+}ms, {:.1}×){}",
            t.a_ms,
            t.b_ms,
            t.delta_ms,
            t.ratio,
            if t.notable { ", notable" } else { "" }
        ));
    }
    out
}

/// The word diff inline, long unchanged runs shortened, cut at `max` chars.
fn word_diff_text(w: &oxytalon_compare::WordDiff, max: usize) -> String {
    use oxytalon_compare::Op;
    let mut s = String::new();
    for seg in &w.segments {
        let text = seg.text.replace(['\r', '\n'], " ");
        match seg.op {
            Op::Keep => {
                let n = text.chars().count();
                if n > 60 {
                    let head: String = text.chars().take(25).collect();
                    let tail: String = text.chars().skip(n - 25).collect();
                    s += &format!("{head} … {tail}");
                } else {
                    s += &text;
                }
            }
            Op::Remove => s += &format!("[-{text}-]"),
            Op::Add => s += &format!("{{+{text}+}}"),
        }
        if s.chars().count() > max {
            return format!("{} …", clip(&s, max));
        }
    }
    if w.truncated {
        s += " …";
    }
    s
}

/// One example result: `#5 ?s=500` (payloads joined with `, `).
fn example(e: &serde_json::Value) -> String {
    let payloads: Vec<String> = e["payloads"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|p| p.as_str().map_or("(default)".into(), |s| clip(s, 30)))
        .collect();
    format!("#{} {}", e["seq"], payloads.join(", "))
}

/// A job's clusters: a table of kinds, how each differs from the
/// reference, and the slow results.
pub(crate) fn human_clusters(c: &serde_json::Value, detail: bool) -> String {
    let clusters = c["clusters"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut out = vec![format!(
        "clusters  {} job {}: {} response(s) in {} kind(s) (similarity {}){}{}",
        c["kind"].as_str().unwrap_or("?"),
        c["job_id"],
        c["analyzed"],
        clusters.len(),
        c["similarity"],
        c["reference"]
            .as_u64()
            .map_or(String::new(), |r| format!(", compared with result #{r}")),
        if c["truncated"].as_bool() == Some(true) {
            " (only the first results)"
        } else {
            ""
        }
    )];
    if c["skipped"].as_u64().unwrap_or(0) > 0 {
        out.push(format!(
            "          {} result(s) without a response skipped",
            c["skipped"]
        ));
    }
    out.push(String::new());
    out.push(format!(
        "{:>4} {:>6} {:>7} {:>6} {:>13}  {:<10} {:<24} EXAMPLES",
        "KIND", "STATUS", "RESULTS", "SHARE", "LENGTH", "VERDICT", "DIFFERS"
    ));
    for k in clusters {
        let v = &k["vs_reference"];
        let verdict = if k["reference"].as_bool() == Some(true) {
            "reference".to_string()
        } else {
            v["verdict"].as_str().unwrap_or("-").to_string()
        };
        let differs: Vec<&str> = v["differs"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|d| d.as_str())
            .collect();
        let (lo, hi) = (
            k["length_min"].as_u64().unwrap_or(0),
            k["length_max"].as_u64().unwrap_or(0),
        );
        let n = k["members"].as_array().map_or(0, Vec::len);
        let examples: Vec<String> = k["examples"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .take(3)
            .map(example)
            .collect();
        out.push(format!(
            "{:>4} {:>6} {:>7} {:>5.0}% {:>13}  {:<10} {:<24} {}{}",
            k["id"].to_string(),
            k["status"].as_u64().map_or("-".into(), |s| s.to_string()),
            n,
            k["share"].as_f64().unwrap_or(0.0) * 100.0,
            if lo == hi {
                lo.to_string()
            } else {
                format!("{lo}-{hi}")
            },
            verdict,
            clip(&differs.join(", "), 24),
            examples.join("; "),
            if n > examples.len() { " …" } else { "" }
        ));
    }
    for k in clusters {
        if let Some(sum) = k["vs_reference"]["summary"].as_str() {
            out.push(format!("\nkind {}: {sum}", k["id"]));
        }
        if detail {
            let members: Vec<String> = k["members"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|m| format!("#{m}"))
                .collect();
            out.push(format!("  kind {} results: {}", k["id"], members.join(" ")));
        }
    }
    if let Some(u) = c["unclustered"].as_array().filter(|u| !u.is_empty()) {
        out.push(format!(
            "\n{} result(s) fit no kind (too many kinds)",
            u.len()
        ));
    }
    let slow = c["slow"].as_array().map(Vec::as_slice).unwrap_or_default();
    out.push(String::new());
    out.push(match (c["median_ms"].as_i64(), slow.is_empty()) {
        (None, _) => "slow     too few timed responses".into(),
        (Some(m), true) => format!("slow     none (median {m} ms)"),
        (Some(m), false) => format!(
            "slow     {} (median {m} ms): {}",
            slow.len(),
            slow.iter()
                .map(|e| format!("{} ({} ms)", example(e), e["time_ms"]))
                .collect::<Vec<_>>()
                .join("; ")
        ),
    });
    out.join("\n")
}

pub(crate) async fn clusters(
    id: i64,
    similarity: f64,
    reference: Option<u64>,
    options: OptionArgs,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let r = c
        .cluster_job_results(pb::ClusterJobResultsRequest {
            job_id: id,
            similarity,
            reference,
            options: Some(options.to_pb()),
        })
        .await
        .map_err(st)?
        .into_inner();
    let v: serde_json::Value = serde_json::from_str(&r.clusters_json)
        .map_err(|e| Error::internal(format!("clusters: {e}")))?;
    out.ok(&v, || human_clusters(&v, options.detail));
    Ok(())
}

pub(crate) fn report_from(r: pb::CompareReply) -> Result<CompareReport, Error> {
    serde_json::from_str(&r.report_json).map_err(|e| Error::internal(format!("report: {e}")))
}

pub(crate) async fn compare(cmd: CompareCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let (report, detail) = match cmd {
        CompareCmd::Flows { flows, options } => {
            let r = c
                .compare_flows(pb::CompareFlowsRequest {
                    flows,
                    options: Some(options.to_pb()),
                })
                .await
                .map_err(st)?
                .into_inner();
            (report_from(r)?, options.detail)
        }
        CompareCmd::Identities {
            source,
            mut identities,
            unauthenticated,
            baseline_profile,
            repeat,
            options,
        } => {
            if unauthenticated {
                identities.push(oxytalon_core::access::UNAUTHENTICATED.into());
            }
            let r = c
                .compare_identities(pb::CompareIdentitiesRequest {
                    source: Some(source.to_pb()?),
                    identities,
                    baseline_profile: baseline_profile.or(source.session_profile.clone()),
                    repeat,
                    options: Some(options.to_pb()),
                })
                .await
                .map_err(st)?
                .into_inner();
            (report_from(r)?, options.detail)
        }
        CompareCmd::Files { .. } => return compare_local(cmd, out),
    };
    out.ok(&report, || human_report(&report, detail));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_split_and_report() {
        let a = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":17,\"owner\":\"alice\"}";
        let (s, h, b) = split_response(a);
        assert_eq!(s, Some(200));
        assert!(h.ends_with(b"json\r\n"));
        assert_eq!(b, b"{\"id\":17,\"owner\":\"alice\"}");
        assert_eq!(split_response(b"HTTP/1.0 404 x\n\nno").0, Some(404));
        assert_eq!(split_response(b"junk").2, b"");

        let comparer = oxytalon_compare::Comparer::new(Default::default()).unwrap();
        let b2 = b"{\"id\":17,\"owner\":\"bob\"}";
        let resp = |body: &'static [u8]| oxytalon_compare::Response {
            status: Some(200),
            head: h,
            body,
            time_ms: None,
        };
        let c = comparer.compare(&resp(b), &resp(b2));
        let report = CompareReport {
            mode: "files".into(),
            target: "a vs b".into(),
            rows: vec![
                row("a", Some(200), b.len(), None),
                oxytalon_core::compare::CompareRow {
                    comparison: Some(c),
                    ..row("b", Some(200), b2.len(), None)
                },
            ],
            options: Default::default(),
        };
        let text = human_report(&report, true);
        assert!(text.contains("baseline"), "{text}");
        assert!(text.contains("different"), "{text}");
        assert!(text.contains("$.owner"), "{text}");
        assert!(text.contains("[-alice-]{+bob+}"), "{text}");
    }
}
