//! `oxytalon sequencer`: capture tokens (session cookies, reset tokens, CSRF
//! tokens) by sending one request many times, and analyse how random they
//! are. `analyze FILE` runs here, with no project or daemon.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use oxytalon_sequencer::Analysis;

use super::fuzz::SourceArgs;
use super::{Output, clip, read_raw, st};

#[derive(Args, Clone)]
pub(crate) struct CaptureArgs {
    #[command(flatten)]
    source: SourceArgs,
    /// Read the token from this cookie (its Set-Cookie value).
    #[arg(long, conflicts_with_all = ["header", "body"])]
    cookie: Option<String>,
    /// Read the token from this response header.
    #[arg(long, conflicts_with_all = ["cookie", "body"])]
    header: Option<String>,
    /// Read the token from the response body, through --regex.
    #[arg(long, requires = "regex", conflicts_with_all = ["cookie", "header"])]
    body: bool,
    /// Narrow the value: the first capture group, else the whole match.
    #[arg(long)]
    regex: Option<String>,
    /// Samples to collect (20 to 20,000).
    #[arg(long, default_value_t = 200)]
    samples: u32,
    /// Requests per second.
    #[arg(long, default_value_t = 10.0)]
    rate: f64,
    /// Requests in flight (1 to 8).
    #[arg(long, default_value_t = 1)]
    concurrency: u32,
    /// Keep the request's Cookie header (by default it is removed, so each
    /// response issues a new session).
    #[arg(long)]
    keep_cookies: bool,
    /// Keep every exchange as a flow.
    #[arg(long)]
    record_all: bool,
    /// Stop after this long, ms (0: no limit).
    #[arg(long, default_value_t = 0)]
    max_duration: u64,
}

impl CaptureArgs {
    fn to_pb(&self, dry_run: bool) -> Result<pb::StartSequencerCaptureRequest, Error> {
        let (location, name) = match (&self.cookie, &self.header, self.body) {
            (Some(c), None, false) => ("cookie", c.clone()),
            (None, Some(h), false) => ("header", h.clone()),
            (None, None, true) => ("body", String::new()),
            _ => {
                return Err(Error::invalid(
                    "say where the token is: --cookie NAME, --header NAME, or --body --regex RE",
                ));
            }
        };
        Ok(pb::StartSequencerCaptureRequest {
            source: Some(self.source.to_pb()?),
            location: location.into(),
            name,
            regex: self.regex.clone(),
            samples: self.samples,
            rate_per_s: self.rate,
            concurrency: self.concurrency,
            keep_cookies: self.keep_cookies,
            record_all: self.record_all,
            max_duration_ms: self.max_duration,
            session_profile: self.source.session_profile.clone(),
            dry_run,
        })
    }
}

#[derive(Subcommand)]
pub(crate) enum SequencerCmd {
    /// Send a request many times and collect the token each response
    /// issues; analyse them when done.
    Capture {
        #[command(flatten)]
        args: Box<CaptureArgs>,
        /// Check and describe the capture without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Start and return without waiting for the capture to finish.
        #[arg(long)]
        no_wait: bool,
    },
    /// Analyse tokens: one per line from FILE (`-` for stdin), or a
    /// capture's with --job. A file is analysed here, with no daemon.
    Analyze {
        #[arg(required_unless_present = "job", conflicts_with = "job")]
        file: Option<PathBuf>,
        /// A sequencer job's tokens.
        #[arg(long)]
        job: Option<i64>,
        /// Also print every character position and bit.
        #[arg(long)]
        detail: bool,
    },
    /// A capture's progress.
    Status {
        id: i64,
        /// Poll until it finishes.
        #[arg(long)]
        wait: bool,
    },
    /// The tokens a capture collected, one per line, in order.
    Tokens { id: i64 },
    /// Cancel a running capture.
    Cancel { id: i64 },
}

impl SequencerCmd {
    /// A file analysis needs no project or daemon.
    pub(crate) fn is_local(&self) -> bool {
        matches!(self, SequencerCmd::Analyze { job: None, .. })
    }
}

/// In one-shot mode the engine ends with the process: wait for the capture.
pub(crate) fn wait_in_oneshot(cmd: &mut SequencerCmd) {
    if let SequencerCmd::Capture { no_wait, .. } = cmd {
        *no_wait = false;
    }
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "sequencer {} {}  by {}\ntarget   {}\nprogress {} of {} sent, {} refused, {} errors",
        j.id, j.state, j.actor, j.target, j.sent, j.total, j.refused, j.errors
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    if let Some(s) = j
        .summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
    {
        text += &format!(
            "\ncaptured {} token(s) from {}, {} response(s) without one",
            s["captured"],
            s["token"].as_str().unwrap_or("?"),
            s["missing"]
        );
        if let Some(bits) = s["effective_bits"].as_u64() {
            text += &format!(
                "\nresult   {bits} effective bits: {}",
                s["rating"].as_str().unwrap_or("?")
            );
        }
        if let Some(e) = s["analysis_error"].as_str() {
            text += &format!("\nresult   not analysed: {e}");
        }
        if s["finding"].as_bool() == Some(true) {
            text +=
                "\nfinding  raised: weak token randomness (oxytalon findings --source sequencer)";
        }
    }
    text
}

async fn wait(c: &mut Client, id: i64) -> Result<pb::Job, Error> {
    use std::io::IsTerminal;
    let tty = std::io::stderr().is_terminal();
    loop {
        let j = c
            .get_job(pb::GetJobRequest { id })
            .await
            .map_err(st)?
            .into_inner();
        if !matches!(j.state.as_str(), "queued" | "running" | "paused") {
            if tty {
                eprintln!();
            }
            return Ok(j);
        }
        if tty {
            eprint!(
                "\rsequencer {id} {}: {} of {} sent   ",
                j.state, j.sent, j.total
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn pct(x: f64) -> String {
    format!("{:.1}%", x * 100.0)
}

/// The analysis as a report.
pub(crate) fn human_analysis(a: &Analysis, detail: bool) -> String {
    let mut out = vec![
        format!(
            "RESULT   {} effective bits: {}",
            a.effective_bits,
            a.rating.label().to_uppercase()
        ),
        format!("         {}", a.summary),
        String::new(),
        format!(
            "samples  {} ({} distinct, {} duplicate)",
            a.samples, a.distinct, a.duplicates
        ),
        format!(
            "length   {}{} characters",
            a.min_len,
            if a.max_len != a.min_len {
                format!(" to {} (mean {:.1})", a.max_len, a.mean_len)
            } else {
                String::new()
            }
        ),
        format!(
            "alphabet {} ({} symbols{}{})",
            a.charset.kind,
            a.charset.alphabet.chars().count(),
            if a.charset.as_number {
                ", read as one number"
            } else {
                ""
            },
            if a.charset.padding_removed {
                ", padding removed"
            } else {
                ""
            }
        ),
        format!(
            "entropy  characters {:.1} of {:.1} bits; bits {} of {} pass",
            a.char_entropy_bits,
            a.max_entropy_bits,
            a.effective_bits,
            a.bits.len()
        ),
    ];
    if !a.common_prefix.is_empty() {
        out.push(format!(
            "prefix   {:?} (the same in every token)",
            a.common_prefix
        ));
    }
    if !a.common_suffix.is_empty() {
        out.push(format!(
            "suffix   {:?} (the same in every token)",
            a.common_suffix
        ));
    }
    if let Some(f) = &a.fips {
        let mark = |ok: bool| if ok { "pass" } else { "FAIL" };
        out.push(format!(
            "FIPS     monobit {} ({} ones), poker {} ({:.2}), runs {}, long run {} ({})",
            mark(f.monobit_pass),
            f.monobit_ones,
            mark(f.poker_pass),
            f.poker,
            mark(f.runs_pass),
            mark(f.long_run_pass),
            f.longest_run
        ));
    } else {
        out.push("FIPS     not run: fewer than 20,000 bits".into());
    }
    if let Some(c) = &a.compression {
        out.push(format!(
            "compress {} to {} bytes ({})",
            c.input_bytes,
            c.compressed_bytes,
            pct(c.ratio)
        ));
    }
    if let Some(s) = &a.sequence {
        let mut line = format!(
            "order    {} of {} consecutive pairs increase",
            pct(s.increasing),
            s.pairs
        );
        if let Some(d) = &s.constant_delta {
            line += &format!(", always by {d}");
        } else if let Some(d) = s
            .median_delta
            .as_ref()
            // With random bits after a counter, the step is noise.
            .filter(|_| !(0.1..=0.9).contains(&s.increasing) && a.effective_bits < 32)
        {
            line += &format!(", median step {d}");
        }
        if let Some(t) = &s.timestamp {
            line += &format!("; timestamp {t}");
        }
        out.push(line);
    }
    if let Some(r) = &a.most_repeated {
        out.push(format!(
            "repeated {} ({} times)",
            clip(&r.token, 60),
            r.count
        ));
    }
    if !a.issues.is_empty() {
        out.push(String::new());
        for i in &a.issues {
            out.push(format!(
                "{:<6}   {}: {}",
                format!("{:?}", i.severity).to_uppercase(),
                i.title,
                i.detail
            ));
        }
    }
    if detail {
        out.push(String::new());
        out.push(format!(
            "{:>4} {:>7} {:>8} {:>9} {:>9}  PASS",
            "POS", "DISTINCT", "BITS", "OF", "CHI2 P"
        ));
        for p in &a.positions {
            out.push(format!(
                "{:>4} {:>7} {:>8.2} {:>9.2} {:>9}  {}",
                p.index,
                p.distinct,
                p.entropy_bits,
                p.max_bits,
                p.chi2_p.map_or("-".into(), |x| format!("{x:.4}")),
                if p.pass { "yes" } else { "no" }
            ));
        }
        out.push(String::new());
        out.push(format!(
            "{:>4} {:>5} {:>7} {:>9} {:>7} {:>9} {:>5}  PASS",
            "BIT", "CHAR", "ONES", "MONO P", "FLIPS", "TRANS P", "CORR"
        ));
        for b in &a.bits {
            out.push(format!(
                "{:>4} {:>5} {:>7} {:>9.4} {:>7} {:>9} {:>5}  {}",
                b.index,
                b.char_index,
                pct(b.ones),
                b.monobit_p,
                b.flips.map_or("-".into(), pct),
                b.transition_p.map_or("-".into(), |x| format!("{x:.4}")),
                if b.correlated { "yes" } else { "no" },
                if b.pass { "yes" } else { "no" }
            ));
        }
    }
    out.push(String::new());
    out.push(oxytalon_sequencer::CAVEAT.to_string());
    out.join("\n")
}

/// Tokens from text: one per line, blank lines skipped.
fn token_lines(text: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(text)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// `analyze FILE`, here: no daemon.
pub(crate) fn analyze_local(cmd: SequencerCmd, out: &Output) -> Result<(), Error> {
    let SequencerCmd::Analyze {
        file: Some(file),
        detail,
        ..
    } = cmd
    else {
        return Err(Error::invalid("give a file of tokens, or --job"));
    };
    let tokens = token_lines(&read_raw(&file)?);
    let a = oxytalon_sequencer::analyze(&tokens).map_err(|e| Error::invalid(e.to_string()))?;
    out.ok(&a, || human_analysis(&a, detail));
    Ok(())
}

pub(crate) async fn sequencer(
    cmd: SequencerCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    match cmd {
        SequencerCmd::Capture {
            args,
            dry_run,
            no_wait,
        } => {
            let job = c
                .start_sequencer_capture(args.to_pb(dry_run)?)
                .await
                .map_err(st)?
                .into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nfull report: oxytalon sequencer analyze --job {}",
                    human_job(&job),
                    job.id
                )
            });
        }
        SequencerCmd::Analyze { file, job, detail } => {
            let r = c
                .analyze_tokens(pb::AnalyzeTokensRequest {
                    tokens: match &file {
                        Some(f) => token_lines(&read_raw(f)?),
                        None => Vec::new(),
                    },
                    job_id: job,
                })
                .await
                .map_err(st)?
                .into_inner();
            let a: Analysis = serde_json::from_str(&r.analysis_json)
                .map_err(|e| Error::internal(format!("analysis: {e}")))?;
            out.ok(&a, || human_analysis(&a, detail));
        }
        SequencerCmd::Status { id, wait: wait_for } => {
            let j = if wait_for {
                wait(c, id).await?
            } else {
                c.get_job(pb::GetJobRequest { id })
                    .await
                    .map_err(st)?
                    .into_inner()
            };
            out.ok(&j, || human_job(&j));
        }
        SequencerCmd::Tokens { id } => {
            let mut tokens: Vec<String> = Vec::new();
            let mut offset = 0u64;
            loop {
                let r = c
                    .list_job_results(pb::ListJobResultsRequest {
                        outcomes: Vec::new(),
                        job_id: id,
                        filter: String::new(),
                        sort: String::new(),
                        descending: false,
                        offset,
                        limit: 1000,
                        anomalies_only: false,
                        matched_only: false,
                    })
                    .await
                    .map_err(st)?
                    .into_inner();
                let n = r.results.len();
                tokens.extend(
                    r.results
                        .into_iter()
                        .filter_map(|x| x.payloads.into_iter().next().and_then(|p| p.value)),
                );
                if n < 1000 {
                    break;
                }
                offset += n as u64;
            }
            out.ok(&tokens, || tokens.join("\n"));
        }
        SequencerCmd::Cancel { id } => {
            let j = c
                .control_job(pb::ControlJobRequest {
                    id,
                    op: "cancel".into(),
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&j, || format!("cancel: sequencer {} is {}", j.id, j.state));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_reads() {
        let tokens: Vec<String> = (0..200)
            .map(|i| format!("sess{:06}", 1000 + i * 7))
            .collect();
        let a = oxytalon_sequencer::analyze(&tokens).unwrap();
        let text = human_analysis(&a, true);
        assert!(text.starts_with("RESULT   "), "{text}");
        assert!(text.contains("PREDICTABLE"), "{text}");
        assert!(text.contains("prefix   \"sess"), "{text}");
        assert!(text.contains("always by 7"), "{text}");
        assert_eq!(token_lines(b"a\r\n\n b \n"), ["a", "b"]);
    }
}
