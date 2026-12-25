//! `oxytalon fuzz` and `oxytalon race`: start, watch and read jobs.
//!
//! Payload files are read here, on the client, and sent as inline lists: the
//! daemon never opens a file a caller names.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, read_raw, st};

/// Where the base request comes from.
#[derive(Args, Clone)]
pub(crate) struct SourceArgs {
    /// A replay session (name or id).
    #[arg(long, conflicts_with_all = ["from_flow", "target"])]
    session: Option<String>,
    /// A captured flow.
    #[arg(long, conflicts_with_all = ["session", "target"])]
    from_flow: Option<i64>,
    /// `http://host[:port]` or `https://host[:port]`, with `--raw`.
    #[arg(long, requires = "raw")]
    target: Option<String>,
    /// The raw request, from a file or `-` for stdin.
    #[arg(long, requires = "target")]
    raw: Option<PathBuf>,
    /// TLS server name to send instead of the host (with `--target`).
    #[arg(long, requires = "target")]
    sni: Option<String>,
    /// `1.1` (default) or `2` (with `--target`).
    #[arg(long, requires = "target")]
    http_version: Option<String>,
    /// Send with this session profile (`oxytalon session`): its macros run
    /// as configured (fresh CSRF token, login), its cookie jar and variables
    /// go into each request after the payloads are placed. (`--session`
    /// names the replay session to take the request from.)
    #[arg(long = "session-profile", visible_alias = "profile")]
    pub(crate) session_profile: Option<String>,
}

impl SourceArgs {
    pub(crate) fn to_pb(&self) -> Result<pb::JobSource, Error> {
        use pb::job_source::Source;
        let source = match (&self.session, self.from_flow, &self.target, &self.raw) {
            (Some(s), None, None, _) => Source::Session(s.clone()),
            (None, Some(id), None, _) => Source::FlowId(id),
            (None, None, Some(url), Some(path)) => Source::Raw(pb::RawReplaySource {
                url: url.clone(),
                request: read_raw(path)?,
                sni: self.sni.clone(),
                http_version: self.http_version.clone(),
            }),
            _ => {
                return Err(Error::invalid(
                    "give --session NAME, --from-flow ID, or --target URL with --raw FILE",
                ));
            }
        };
        Ok(pb::JobSource {
            source: Some(source),
        })
    }
}

/// Insertion point markers.
#[derive(Args, Clone)]
pub(crate) struct MarkerArgs {
    /// The marker around each insertion point (default `§`). Give two,
    /// comma-separated, for different opening and closing markers: `{{,}}`.
    #[arg(long)]
    marker: Option<String>,
}

impl MarkerArgs {
    fn pair(&self) -> (Vec<u8>, Vec<u8>) {
        match self.marker.as_deref() {
            None => (Vec::new(), Vec::new()),
            Some(m) => match m.split_once(',') {
                Some((a, b)) if !a.is_empty() && !b.is_empty() => {
                    (a.as_bytes().to_vec(), b.as_bytes().to_vec())
                }
                _ => (m.as_bytes().to_vec(), m.as_bytes().to_vec()),
            },
        }
    }
}

// Parsed once per run; the size difference does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
pub(crate) enum FuzzCmd {
    /// Start a fuzz job.
    Start {
        #[command(flatten)]
        source: SourceArgs,
        #[command(flatten)]
        markers: MarkerArgs,
        /// Find insertion points instead of reading markers. Optionally the
        /// kinds, comma-separated: query, form, json, cookie, header
        /// (default: all but header).
        #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "KINDS")]
        auto: Option<String>,
        /// sniper, battering_ram, pitchfork or cluster_bomb.
        #[arg(long, default_value = "sniper")]
        attack: String,
        /// A payload set (repeat for one set per insertion point):
        /// `file:PATH` (one payload per line), `list:a,b,c`,
        /// `range:FROM:TO[:STEP[:WIDTH]]`, `hex:FROM:TO[:STEP[:WIDTH]]`, `-`
        /// (lines from stdin), `dates:FROM:TO[:STEP[d|w|m|y]][:FORMAT]`
        /// (YYYY-MM-DD; format %Y %y %m %d %-m %-d %b %B %a %A %j),
        /// `brute:CHARSET:MIN:MAX`, `null:COUNT[:VALUE]`, or variants of a
        /// base list (`file:`, `list:` or `-`): `subst[a=4,s=$]:BASE`
        /// (character substitution; no brackets: the usual look-alikes),
        /// `case[upper,lower,...]:BASE`, `flip[0,7]:BASE` (bit flipper),
        /// `users:BASE` (usernames from full names), or `copy:POINT` (reuse
        /// the payload placed at the 0-based POINT; pitchfork or cluster
        /// bomb, one set per point). Several sources for one set: join with
        /// `+`.
        #[arg(
            long = "payloads",
            required_unless_present_any = ["recursive_grep", "recursive_literal"],
            value_name = "SPEC"
        )]
        payloads: Vec<String>,
        /// Processors applied to every set's payloads, in order (repeatable
        /// or comma-separated): url, url_all, url_chars:CHARS, url_decode,
        /// base64, base64url, base64_decode, hex, html, html_decode, upper,
        /// lower, capitalize, first_upper, title, swap_case, reverse,
        /// hash:sha256 (sha224, sha384, sha512), prefix:TEXT, suffix:TEXT,
        /// replace:/REGEX/REPLACEMENT/, skip:REGEX (that payload is not
        /// sent).
        #[arg(long = "process", value_name = "PROC")]
        process: Vec<String>,
        /// Processors for one set only, after the --process ones: `N:PROC`
        /// (N counts the --payloads sets from 1; repeatable).
        #[arg(long = "set-process", value_name = "N:PROC")]
        set_process: Vec<String>,
        /// Requests in flight at once.
        #[arg(long, default_value_t = 4)]
        concurrency: u32,
        /// Requests per second.
        #[arg(long, default_value_t = 10.0)]
        rate: f64,
        /// The most requests the job may send.
        #[arg(long, default_value_t = 10_000)]
        max_requests: u64,
        /// Seconds per request.
        #[arg(long, default_value_t = 15.0)]
        timeout: f64,
        /// Stop when a response has one of these status codes (comma-separated).
        #[arg(long, value_delimiter = ',')]
        stop_on_status: Vec<u32>,
        /// Stop when this share (0 to 1) of requests failed, after 20.
        #[arg(long)]
        stop_error_rate: Option<f64>,
        /// Stop when a response takes at least this many milliseconds.
        #[arg(long)]
        stop_time_ms: Option<u64>,
        /// Times a throttled (429, a WAF's rate limit) or unreachable
        /// request is sent again, after Retry-After or exponential backoff
        /// with jitter (0 to 10). A throttled answer is never a result.
        #[arg(long, default_value_t = 4)]
        retries: u32,
        /// Requests per second to one endpoint (method and route) at most;
        /// --rate is the host's.
        #[arg(long, value_name = "PER_S")]
        endpoint_rate: Option<f64>,
        /// Keep concurrency and rate fixed (by default they halve on
        /// throttling and grow back while answers are good).
        #[arg(long)]
        no_adaptive: bool,
        /// Stop when this many requests in a row end throttled (default 50,
        /// 0 never); `fuzz continue` sends them later.
        #[arg(long, value_name = "N")]
        stop_throttled: Option<u64>,
        /// Case-insensitive text to look for in each response (repeatable).
        #[arg(long)]
        grep: Vec<String>,
        /// Regular expression to look for; its first group is extracted (repeatable).
        #[arg(long)]
        grep_regex: Vec<String>,
        /// Flag a result "reflected" when the payload (3+ bytes) shows up in
        /// the response (Burp's grep payloads).
        #[arg(long)]
        grep_payloads: bool,
        /// Recursive grep (payload chaining): a regex whose first capture
        /// group (or whole match) is extracted from each response and placed
        /// in the next request's single insertion point. Runs one request at
        /// a time; --max-requests caps the chain. One point, no --payloads.
        #[arg(long, value_name = "REGEX")]
        recursive_grep: Option<String>,
        /// Like --recursive-grep but a case-insensitive literal (the matched
        /// text is the extract).
        #[arg(long, value_name = "TEXT", conflicts_with = "recursive_grep")]
        recursive_literal: Option<String>,
        /// The first request's payload for recursive grep (default empty).
        #[arg(long, value_name = "SEED")]
        recursive_seed: Option<String>,
        /// Draw concurrency and rate from this named resource pool, shared
        /// with every other job on it, instead of --concurrency/--rate
        /// (oxytalon pools). Omit to keep the job's own budget.
        #[arg(long, value_name = "NAME")]
        pool: Option<String>,
        /// Rewrite Content-Length values to each request's body length.
        #[arg(long)]
        update_content_length: bool,
        /// Follow redirects in each response: never (default), on-site (same
        /// host) or in-scope (any host the scope allows). Each hop is a send
        /// of its own; the final response is graded (HTTP only).
        #[arg(long, value_name = "WHEN", default_value = "never")]
        follow_redirects: String,
        /// While following redirects, send the cookies each response sets.
        #[arg(long)]
        redirect_cookies: bool,
        /// Expand transform tags in every request after its payloads are
        /// placed, so payloads can sit inside tags (HTTP only).
        #[arg(long)]
        transform: bool,
        /// Send the base request first; results flag status and length that differ from it.
        #[arg(long)]
        baseline: bool,
        /// Run every payload through this saved workflow after --process:
        /// its `payload` variable is the payload and its `output` is sent.
        /// It must not send (`oxytalon workflow check`).
        #[arg(long, value_name = "NAME")]
        payload_workflow: Option<String>,
        /// Fuzz a WebSocket message instead of an HTTP request: --from-flow
        /// is a captured WebSocket handshake flow, the template is its last
        /// client message (marked), and every payload goes out on a new
        /// connection after the client's earlier messages.
        #[arg(long, requires = "from_flow")]
        ws: bool,
        /// Seconds of quiet to wait for the server's replies after the
        /// payload message (with --ws; default 1, at most 30).
        #[arg(long, default_value_t = 1.0)]
        ws_settle: f64,
        /// Send this message instead of the connection's last client
        /// message (with --ws); mark the insertion points in it. A file or
        /// `-` for stdin.
        #[arg(long, value_name = "FILE")]
        ws_message: Option<PathBuf>,
        /// Show what would be sent (points, counts, limits); send nothing.
        #[arg(long)]
        dry_run: bool,
        /// Wait for the job to end, then print its summary.
        #[arg(long)]
        wait: bool,
    },
    /// A job's state and progress.
    Status {
        id: i64,
        /// Wait for the job to end.
        #[arg(long)]
        wait: bool,
    },
    /// A job's results.
    Results {
        id: i64,
        /// A flow query on the results' flows (`status>=500`, `resp.body~error`).
        #[arg(long)]
        filter: Option<String>,
        /// seq, status, length, time, words or lines.
        #[arg(long, default_value = "seq")]
        sort: String,
        #[arg(long)]
        desc: bool,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        /// Only results whose status or length differs from the baseline.
        #[arg(long)]
        anomalies: bool,
        /// Only results where a grep rule matched.
        #[arg(long)]
        matched: bool,
        /// Only results with these outcomes (comma-separated): tested,
        /// failed, throttled, unreachable, not_sent, refused.
        #[arg(long, value_delimiter = ',')]
        outcome: Vec<String>,
        /// Only requests never tested (throttled, unreachable, not sent,
        /// refused).
        #[arg(long, conflicts_with = "outcome")]
        untested: bool,
    },
    /// Group a job's responses by kind (status and word similarity,
    /// timestamps, ids and tokens ignored), compare each kind with the
    /// baseline, and list the slow responses: the odd ones out are what to
    /// look at. Reads stored flows; sends nothing.
    Clusters {
        id: i64,
        /// Word similarity for the same kind (0 to 1); lower merges pages
        /// that reflect long payloads.
        #[arg(long, default_value_t = 0.9)]
        similarity: f64,
        /// Compare the kinds with this result (default: the baseline,
        /// result 0, else the most common kind).
        #[arg(long)]
        reference: Option<u64>,
        #[command(flatten)]
        options: super::compare::OptionArgs,
    },
    /// Pause a running job.
    Pause { id: i64 },
    /// Resume a paused job.
    Resume { id: i64 },
    /// Continue a fuzz job that ended (interrupted, cancelled, stopped on
    /// throttling): send the requests it has not tested (no result yet, or
    /// throttled or unreachable) with its own settings. Requests already
    /// tested are not sent again.
    Continue {
        id: i64,
        /// Wait for the job to end, then print its summary.
        #[arg(long)]
        wait: bool,
    },
    /// Cancel a job; requests in flight are abandoned.
    Cancel { id: i64 },
    /// Remove finished jobs and their results (the flows stay).
    #[command(alias = "remove")]
    Rm {
        /// Job ids.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        ids: Vec<i64>,
        /// Every finished job; live ones are left (cancel them first).
        #[arg(long)]
        all: bool,
    },
    /// Jobs of every tool, newest first.
    List {
        #[arg(long, default_value_t = 20)]
        limit: u32,
        /// Only jobs older than this id (the next page back).
        #[arg(long)]
        before: Option<i64>,
    },
}

#[derive(Args)]
pub(crate) struct RaceArgs {
    #[command(flatten)]
    source: SourceArgs,
    #[command(flatten)]
    markers: MarkerArgs,
    /// Copies to send (2 to 100).
    #[arg(short = 'n', long, default_value_t = 10)]
    count: u32,
    /// Send one variant per payload instead of copies, each payload in every
    /// marked point (same specs as `fuzz start --payloads`).
    #[arg(long, value_name = "SPEC")]
    payloads: Option<String>,
    #[arg(long = "process", value_name = "PROC")]
    process: Vec<String>,
    /// Seconds per request.
    #[arg(long, default_value_t = 15.0)]
    timeout: f64,
    #[arg(long)]
    update_content_length: bool,
    /// Expand transform tags in every copy before the race.
    #[arg(long)]
    transform: bool,
    /// Show what would be sent; send nothing.
    #[arg(long)]
    dry_run: bool,
    /// Return once the race has started instead of waiting for its timing.
    #[arg(long)]
    no_wait: bool,
}

/// `oxytalon script`: a Turbo Intruder-style scripted attack. Concurrency,
/// rate and the request cap come from the script's `engine({...})` call;
/// status, results and cancel are the shared `oxytalon fuzz` job commands.
#[derive(Args, Clone)]
pub(crate) struct ScriptArgs {
    #[command(flatten)]
    source: SourceArgs,
    /// The script, from a file or `-` for stdin. Top-level code calls
    /// `engine(...)` and `queue(...)`; an optional `handleResponse(req, resp)`
    /// judges each answer (return true/"mark"/{interesting, mark}).
    #[arg(long, value_name = "FILE")]
    script: PathBuf,
    /// Draw concurrency and rate from this named resource pool when the
    /// script's `engine(...)` does not name one.
    #[arg(long)]
    pool: Option<String>,
    /// Seconds per request.
    #[arg(long, default_value_t = 15.0)]
    timeout: f64,
    /// Stop the whole job after this many milliseconds (0 means no limit).
    #[arg(long, default_value_t = 0)]
    max_duration_ms: u64,
    /// Check and describe the attack; send nothing.
    #[arg(long)]
    dry_run: bool,
    /// Return once the attack has started instead of waiting for it to end.
    #[arg(long)]
    no_wait: bool,
}

/// With `--oneshot` the engine stops when the command returns, which
/// would interrupt a job: make job commands wait for the end.
pub(crate) fn wait_in_oneshot(cmd: &mut super::Command) {
    match cmd {
        super::Command::Fuzz(FuzzCmd::Start { wait, .. }) => *wait = true,
        super::Command::Race(a) => a.no_wait = false,
        super::Command::Script(a) => a.no_wait = false,
        _ => {}
    }
}

fn lines(text: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = text
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec())
        .collect();
    if out.last().is_some_and(Vec::is_empty) {
        out.pop();
    }
    out
}

fn range(spec: &str, hex: bool) -> Result<pb::PayloadSource, Error> {
    let bad = || Error::invalid(format!("bad range {spec:?}: use FROM:TO[:STEP[:WIDTH]]"));
    let parts: Vec<&str> = spec.split(':').collect();
    let num = |s: &str| -> Result<i64, Error> {
        if hex {
            i64::from_str_radix(s, 16).map_err(|_| bad())
        } else {
            s.parse().map_err(|_| bad())
        }
    };
    if !(2..=4).contains(&parts.len()) {
        return Err(bad());
    }
    Ok(pb::PayloadSource {
        source: Some(pb::payload_source::Source::Numbers(pb::NumberRange {
            from: num(parts[0])?,
            to: num(parts[1])?,
            step: parts
                .get(2)
                .map_or(Ok(1), |s| s.parse().map_err(|_| bad()))?,
            width: parts
                .get(3)
                .map_or(Ok(0), |s| s.parse().map_err(|_| bad()))?,
            hex,
        })),
    })
}

/// The items of a base list: `file:PATH`, `list:a,b,c` or `-`.
fn base_items(spec: &str) -> Result<Option<Vec<Vec<u8>>>, Error> {
    Ok(Some(if spec == "-" {
        lines(&read_raw(std::path::Path::new("-"))?)
    } else if let Some(p) = spec.strip_prefix("file:") {
        let bytes =
            std::fs::read(p).map_err(|e| Error::invalid(format!("payload file {p}: {e}")))?;
        lines(&bytes)
    } else if let Some(l) = spec.strip_prefix("list:") {
        l.split(',').map(|s| s.as_bytes().to_vec()).collect()
    } else {
        return Ok(None);
    }))
}

fn dates(spec: &str) -> Result<pb::DateRange, Error> {
    let bad = || {
        Error::invalid(format!(
            "bad dates {spec:?}: use dates:FROM:TO[:STEP[d|w|m|y]][:FORMAT] with YYYY-MM-DD"
        ))
    };
    let parts: Vec<&str> = spec.splitn(4, ':').collect();
    if parts.len() < 2 {
        return Err(bad());
    }
    let (step, unit) = match parts.get(2).copied().filter(|s| !s.is_empty()) {
        None => (1, String::new()),
        Some(st) => {
            let digits = st.trim_end_matches(|c: char| c.is_ascii_alphabetic());
            let unit = &st[digits.len()..];
            let step = if digits.is_empty() {
                1
            } else {
                digits.parse().map_err(|_| bad())?
            };
            (step, unit.to_string())
        }
    };
    Ok(pb::DateRange {
        from: parts[0].into(),
        to: parts[1].into(),
        step,
        unit,
        format: parts.get(3).copied().unwrap_or_default().into(),
    })
}

/// A variant spec: `KIND[OPTIONS]:BASE`, or `None` when `part` is not one.
fn variants(part: &str) -> Result<Option<pb::PayloadVariants>, Error> {
    let Some((head, base)) = part.split_once(':') else {
        return Ok(None);
    };
    let (name, opts) = match head.split_once('[') {
        Some((n, rest)) => (
            n,
            Some(rest.strip_suffix(']').ok_or_else(|| {
                Error::invalid(format!(
                    "bad payload spec {part:?}: close the options with ]"
                ))
            })?),
        ),
        None => (head, None),
    };
    let kind = match name {
        "subst" => "char_substitution",
        "case" => "case",
        "flip" => "bit_flip",
        "users" => "usernames",
        _ => return Ok(None),
    };
    let base = base_items(base)?.ok_or_else(|| {
        Error::invalid(format!(
            "bad payload spec {part:?}: {name} takes a base list: file:PATH, list:a,b,c or -"
        ))
    })?;
    let opts: Vec<&str> = opts
        .map(|o| o.split(',').filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    let mut v = pb::PayloadVariants {
        kind: kind.into(),
        base,
        ..Default::default()
    };
    match kind {
        "char_substitution" => {
            for o in opts {
                let (from, to) = o.split_once('=').ok_or_else(|| {
                    Error::invalid(format!("bad substitution {o:?}: use FROM=TO"))
                })?;
                v.substitutions.push(pb::Substitution {
                    from: from.as_bytes().to_vec(),
                    to: to.as_bytes().to_vec(),
                });
            }
        }
        "case" => v.case_modes = opts.into_iter().map(str::to_string).collect(),
        "bit_flip" => {
            v.bits = opts
                .into_iter()
                .map(|b| {
                    b.parse()
                        .map_err(|_| Error::invalid(format!("bad bit {b:?}: use 0 to 7")))
                })
                .collect::<Result<_, _>>()?;
        }
        _ if !opts.is_empty() => {
            return Err(Error::invalid(format!("{name} takes no options")));
        }
        _ => {}
    }
    Ok(Some(v))
}

/// Parse a payload set spec (see `fuzz start --payloads`).
pub(crate) fn payload_set(spec: &str, process: &[String]) -> Result<pb::PayloadSet, Error> {
    use pb::payload_source::Source as S;
    // "copy:N": this set places the payload put at insertion point N
    // (0-based) in the same request; it draws no payloads of its own.
    if let Some(n) = spec.strip_prefix("copy:") {
        let point: u32 = n.parse().map_err(|_| {
            Error::invalid(format!(
                "bad copy {spec:?}: use copy:POINT (the 0-based point to copy)"
            ))
        })?;
        return Ok(pb::PayloadSet {
            sources: Vec::new(),
            processors: processors(process),
            copy_point: Some(point),
        });
    }
    let src = |s: S| pb::PayloadSource { source: Some(s) };
    let mut sources = Vec::new();
    for part in spec.split('+') {
        let source = if let Some(g) = part.strip_prefix("lib:") {
            // A built-in library group: lib:xss, lib:sqli, ...
            src(S::Library(pb::LibraryPayloads {
                group: g.to_string(),
                params: String::new(),
            }))
        } else if let Some(rest) = part.strip_prefix("ext:") {
            // An extension group: ext:<id>[/<name>][:JSON].
            let (group, params) = match rest.split_once(':') {
                Some((g, json)) => (format!("ext:{g}"), json.to_string()),
                None => (part.to_string(), String::new()),
            };
            src(S::Library(pb::LibraryPayloads { group, params }))
        } else if let Some(items) = base_items(part)? {
            src(S::List(pb::PayloadList { items }))
        } else if let Some(r) = part.strip_prefix("range:") {
            range(r, false)?
        } else if let Some(r) = part.strip_prefix("hex:") {
            range(r, true)?
        } else if let Some(d) = part.strip_prefix("dates:") {
            src(S::Dates(dates(d)?))
        } else if let Some(b) = part.strip_prefix("brute:") {
            // The character set may hold `:`; the lengths are the last two.
            let mut it = b.rsplitn(3, ':');
            let bad = || Error::invalid(format!("bad brute {b:?}: use brute:CHARSET:MIN:MAX"));
            let (max, min, charset) = (
                it.next().ok_or_else(bad)?,
                it.next().ok_or_else(bad)?,
                it.next().ok_or_else(bad)?,
            );
            src(S::BruteForce(pb::BruteForce {
                charset: charset.as_bytes().to_vec(),
                min_len: min.parse().map_err(|_| bad())?,
                max_len: max.parse().map_err(|_| bad())?,
            }))
        } else if let Some(n) = part.strip_prefix("null:") {
            let (count, value) = n.split_once(':').unwrap_or((n, ""));
            src(S::Null(pb::NullPayloads {
                count: count.parse().map_err(|_| {
                    Error::invalid(format!("bad null {n:?}: use null:COUNT[:VALUE]"))
                })?,
                value: value.as_bytes().to_vec(),
            }))
        } else if let Some(v) = variants(part)? {
            src(S::Variants(v))
        } else {
            return Err(Error::invalid(format!(
                "bad payload spec {part:?}: use lib:GROUP, ext:ID[/NAME][:JSON], file:PATH, list:a,b,c, -, range:FROM:TO[:STEP[:WIDTH]], hex:FROM:TO, dates:FROM:TO[:STEP], brute:CHARSET:MIN:MAX, null:COUNT, subst:BASE, case:BASE, flip:BASE, users:BASE or copy:POINT"
            )));
        };
        sources.push(source);
    }
    Ok(pb::PayloadSet {
        sources,
        processors: processors(process),
        copy_point: None,
    })
}

/// Processor arguments split on commas, except the ones whose text may
/// hold commas.
fn processors(process: &[String]) -> Vec<String> {
    const WHOLE: [&str; 5] = ["prefix:", "suffix:", "replace:", "skip:", "url_chars:"];
    process
        .iter()
        .flat_map(|p| {
            if WHOLE.iter().any(|w| p.starts_with(w)) {
                vec![p.clone()]
            } else {
                p.split(',').map(str::to_string).collect()
            }
        })
        .filter(|p| !p.is_empty())
        .collect()
}

/// `--set-process N:PROC`: processors for set N (from 1) only.
fn add_set_processors(sets: &mut [pb::PayloadSet], specs: &[String]) -> Result<(), Error> {
    for spec in specs {
        let bad = || Error::invalid(format!("bad --set-process {spec:?}: use N:PROC"));
        let (n, proc_) = spec.split_once(':').ok_or_else(bad)?;
        let n: usize = n.parse().map_err(|_| bad())?;
        let n_sets = sets.len();
        let set = n
            .checked_sub(1)
            .and_then(|i| sets.get_mut(i))
            .ok_or_else(|| {
                Error::invalid(format!(
                    "--set-process {n}: there are {n_sets} payload sets"
                ))
            })?;
        set.processors.extend(processors(&[proc_.to_string()]));
    }
    Ok(())
}

fn timeout_ms(seconds: f64) -> Result<u32, Error> {
    if !(seconds > 0.0 && seconds <= 600.0) {
        return Err(Error::invalid(
            "--timeout must be more than 0 and at most 600 seconds",
        ));
    }
    Ok(((seconds * 1000.0).ceil() as u32).max(1))
}

fn config(j: &pb::Job) -> serde_json::Value {
    serde_json::from_str(&j.config_json).unwrap_or_default()
}

fn summary(j: &pb::Job) -> serde_json::Value {
    j.summary_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

fn human_job(j: &pb::Job) -> String {
    let mut text = format!(
        "job {} ({}) {}  by {}\ntarget   {}\nprogress {} sent, {} refused, {} errors of {}",
        j.id, j.kind, j.state, j.actor, j.target, j.sent, j.refused, j.errors, j.total
    );
    if let Some(m) = &j.message {
        text += &format!("\nmessage  {m}");
    }
    let c = config(j);
    if j.kind == "fuzz" {
        let points: Vec<String> = c["points"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|p| {
                        format!(
                            "{}={:?}",
                            p["name"].as_str().unwrap_or("?"),
                            p["default"].as_str().unwrap_or("")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        text += &format!(
            "\nattack   {}  points: {}\nlimits   {}",
            c["attack"].as_str().unwrap_or("?"),
            points.join(", "),
            c["limits"]
        );
    }
    let s = summary(j);
    if j.kind == "race" && !s.is_null() {
        text += &format!(
            "\nrace     mode {}  release spread {} us  final writes {}  final bytes {}",
            s["mode"].as_str().unwrap_or("?"),
            s["release_spread_us"],
            s["final_writes"],
            s["final_bytes"]
        );
    } else if j.kind == "fuzz" && s.get("outcomes").is_some() {
        let outcomes = s["outcomes"]
            .as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, v)| format!("{v} {k}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        text += &format!(
            "\noutcomes {}",
            if outcomes.is_empty() {
                "-".into()
            } else {
                outcomes
            }
        );
        if s["untested"].as_u64().unwrap_or(0) > 0 {
            text += &format!(
                "\n         {} not tested: `oxytalon fuzz results {} --untested`, `oxytalon fuzz continue {}` sends them",
                s["untested"], j.id, j.id
            );
        }
        if s["throttled_answers"].as_u64().unwrap_or(0) > 0
            || s["retries"].as_u64().unwrap_or(0) > 0
        {
            text += &format!(
                "\nthrottle {} throttled answers, {} retries, {} endpoint and {} host pauses, waited {} ms; now {} in flight at {}/s{}{}",
                s["throttled_answers"],
                s["retries"],
                s["endpoint_pauses"],
                s["host_pauses"],
                s["waited_ms"],
                s["concurrency"],
                s["rate_per_s"],
                s["waf"]
                    .as_str()
                    .map(|w| format!("; WAF: {w}"))
                    .unwrap_or_default(),
                s["last_throttle"]
                    .as_str()
                    .map(|r| format!("; last: {r}"))
                    .unwrap_or_default(),
            );
        }
        if let Some(b) = s.get("baseline") {
            text += &format!("\nbaseline status {} length {}", b["status"], b["length"]);
        }
    } else if !s.is_null() {
        text += &format!("\nsummary  {s}");
    }
    text
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or("-".into(), |v| v.to_string())
}

fn human_results(r: &pb::ListJobResultsReply, race: bool) -> String {
    if r.results.is_empty() {
        return "no results".into();
    }
    let mut lines = vec![if race {
        format!(
            "{:>5} {:>7} {:>6} {:>8} {:>11} {:>10} {:>10}  {}",
            "SEQ", "FLOW", "STATUS", "LENGTH", "RELEASE_US", "TTFB_US", "DONE_US", "PAYLOAD"
        )
    } else {
        format!(
            "{:>5} {:>7} {:>6} {:>8} {:>7} {:>6} {:>6}  {:<14} {}",
            "SEQ", "FLOW", "STATUS", "LENGTH", "TIME", "WORDS", "LINES", "HINTS", "PAYLOADS"
        )
    }];
    for x in &r.results {
        let payloads: Vec<String> = x
            .payloads
            .iter()
            .map(|p| p.value.as_deref().map_or("-".into(), |v| format!("{v:?}")))
            .collect();
        let mut hints = x.anomalies.join(",");
        if x.matches.iter().any(|m| m.value.is_some()) {
            if !hints.is_empty() {
                hints.push(',');
            }
            hints.push_str("grep");
        }
        if x.refused {
            hints = "refused".into();
        } else if !x.outcome.is_empty() && x.outcome != "tested" {
            hints = x.outcome.clone();
        }
        let line = if race {
            let e: serde_json::Value = x
                .extra_json
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_default();
            format!(
                "{:>5} {:>7} {:>6} {:>8} {:>11} {:>10} {:>10}  {}",
                x.seq,
                opt(x.flow_id),
                opt(x.status),
                opt(x.length),
                e["release_offset_us"],
                e["ttfb_us"],
                e["done_us"],
                clip(&payloads.join(" "), 40)
            )
        } else {
            format!(
                "{:>5} {:>7} {:>6} {:>8} {:>7} {:>6} {:>6}  {:<14} {}",
                x.seq,
                opt(x.flow_id),
                opt(x.status),
                opt(x.length),
                x.time_ms.map_or("-".into(), |t| format!("{t}ms")),
                opt(x.words),
                opt(x.lines),
                hints,
                clip(&payloads.join(" "), 60)
            )
        };
        lines.push(line);
        if let Some(e) = &x.error {
            lines.push(format!("      error: {}", clip(e, 120)));
        }
        for m in x.matches.iter().filter_map(|m| m.value.as_deref()) {
            lines.push(format!("      grep: {}", clip(m, 120)));
        }
    }
    if let Some(n) = r.total_matching {
        lines.push(format!("({} of {n} shown)", r.results.len()));
    }
    lines.join("\n")
}

/// Poll a job until it is no longer live, printing progress to stderr on a terminal.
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
                "\rjob {id} {}: {} sent, {} refused, {} errors of {}   ",
                j.state, j.sent, j.refused, j.errors, j.total
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

pub(crate) async fn fuzz(cmd: FuzzCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        FuzzCmd::Start {
            source,
            markers,
            auto,
            attack,
            payloads,
            process,
            set_process,
            concurrency,
            rate,
            max_requests,
            timeout,
            stop_on_status,
            stop_error_rate,
            stop_time_ms,
            retries,
            endpoint_rate,
            no_adaptive,
            stop_throttled,
            grep,
            grep_regex,
            grep_payloads,
            recursive_grep,
            recursive_literal,
            recursive_seed,
            pool,
            update_content_length,
            follow_redirects,
            redirect_cookies,
            transform,
            baseline,
            payload_workflow,
            ws,
            ws_settle,
            ws_message,
            dry_run,
            wait: wait_for,
        } => {
            let (marker_start, marker_end) = markers.pair();
            let mut sets = payloads
                .iter()
                .map(|p| payload_set(p, &process))
                .collect::<Result<Vec<_>, _>>()?;
            add_set_processors(&mut sets, &set_process)?;
            let grep = grep
                .into_iter()
                .map(|pattern| pb::GrepRule {
                    pattern,
                    regex: false,
                })
                .chain(grep_regex.into_iter().map(|pattern| pb::GrepRule {
                    pattern,
                    regex: true,
                }))
                .collect();
            let ws_message = match &ws_message {
                Some(p) => read_raw(p)?,
                None => Vec::new(),
            };
            let recursive_grep = match (recursive_grep, recursive_literal) {
                (Some(pattern), None) => Some(pb::GrepRule {
                    pattern,
                    regex: true,
                }),
                (None, Some(pattern)) => Some(pb::GrepRule {
                    pattern,
                    regex: false,
                }),
                (None, None) => None,
                // clap's conflicts_with already rules this out.
                (Some(_), Some(_)) => unreachable!(),
            };
            let recursive_seed = recursive_seed.unwrap_or_default().into_bytes();
            let req = pb::StartFuzzRequest {
                source: Some(source.to_pb()?),
                marker_start,
                marker_end,
                auto_points: auto.is_some(),
                auto_kinds: auto
                    .as_deref()
                    .unwrap_or_default()
                    .split(',')
                    .map(str::trim)
                    .filter(|k| !k.is_empty())
                    .map(str::to_string)
                    .collect(),
                attack,
                sets,
                limits: Some(pb::JobLimits {
                    concurrency,
                    rate_per_s: rate,
                    max_requests,
                    timeout_ms: timeout_ms(timeout)?,
                    stop_on_status,
                    stop_error_rate,
                    stop_time_ms,
                    max_retries: Some(retries),
                    endpoint_rate,
                    adaptive: Some(!no_adaptive),
                    stop_throttled,
                }),
                grep,
                flag_reflected: grep_payloads,
                recursive_grep,
                recursive_seed,
                pool: pool.unwrap_or_default(),
                follow_redirects,
                redirect_cookies,
                update_content_length,
                transform,
                baseline,
                dry_run,
                session_profile: source.session_profile.clone(),
                payload_workflow: payload_workflow.clone().unwrap_or_default(),
                ws: ws.then(|| {
                    let ms = (ws_settle.clamp(0.0, 30.0) * 1000.0).round();
                    pb::WsFuzz {
                        settle_ms: u32::try_from(ms as u64).unwrap_or(u32::MAX),
                        message: ws_message.clone(),
                    }
                }),
            };
            let mut j = c.start_fuzz(req).await.map_err(st)?.into_inner();
            if wait_for && !dry_run {
                j = wait(c, j.id).await?;
            }
            out.ok(&j, || {
                let mut t = human_job(&j);
                if dry_run {
                    t = format!(
                        "dry run: nothing sent\n{t}\n--- base request (points marked) ---\n{}",
                        String::from_utf8_lossy(&j.request)
                    );
                } else if !wait_for {
                    t += &format!(
                        "\nwatch with `oxytalon fuzz status {} --wait`, read with `oxytalon fuzz results {}`",
                        j.id, j.id
                    );
                }
                t
            });
        }
        FuzzCmd::Clusters {
            id,
            similarity,
            reference,
            options,
        } => super::compare::clusters(id, similarity, reference, options, c, out).await?,
        FuzzCmd::Status { id, wait: wait_for } => {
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
        FuzzCmd::Results {
            id,
            filter,
            sort,
            desc,
            limit,
            offset,
            anomalies,
            matched,
            outcome,
            untested,
        } => {
            let job = c
                .get_job(pb::GetJobRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            let r = c
                .list_job_results(pb::ListJobResultsRequest {
                    job_id: id,
                    filter: filter.unwrap_or_default(),
                    sort,
                    descending: desc,
                    offset,
                    limit,
                    anomalies_only: anomalies,
                    matched_only: matched,
                    outcomes: if untested {
                        ["throttled", "unreachable", "not_sent"]
                            .map(String::from)
                            .to_vec()
                    } else {
                        outcome
                    },
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_results(&r, job.kind == "race"));
        }
        FuzzCmd::Pause { id } => control(c, out, id, "pause").await?,
        FuzzCmd::Resume { id } => control(c, out, id, "resume").await?,
        FuzzCmd::Continue { id, wait: wait_for } => {
            let mut j = c
                .continue_fuzz(pb::ContinueFuzzRequest { id })
                .await
                .map_err(st)?
                .into_inner();
            if wait_for {
                j = wait(c, j.id).await?;
            }
            out.ok(&j, || {
                let mut t = human_job(&j);
                if !wait_for {
                    t += &format!(
                        "\ncontinuing: watch with `oxytalon fuzz status {} --wait`",
                        j.id
                    );
                }
                t
            });
        }
        FuzzCmd::Cancel { id } => control(c, out, id, "cancel").await?,
        FuzzCmd::Rm { ids, all } => {
            let r = c
                .delete_jobs(pb::DeleteJobsRequest { ids, all })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let list = |v: &[i64]| v.iter().map(i64::to_string).collect::<Vec<_>>().join(", ");
                let mut s = match r.deleted.len() {
                    0 => "no jobs removed".to_string(),
                    1 => format!("removed job {}", list(&r.deleted)),
                    n => format!("removed {n} jobs: {}", list(&r.deleted)),
                };
                if !r.skipped_live.is_empty() {
                    s.push_str(&format!(
                        "\nleft live jobs {} (cancel them first)",
                        list(&r.skipped_live)
                    ));
                }
                s
            });
        }
        FuzzCmd::List { limit, before } => {
            let r = c
                .list_jobs(pb::ListJobsRequest {
                    limit,
                    before_id: before,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                if r.jobs.is_empty() {
                    return "no jobs".into();
                }
                let mut lines = vec![format!(
                    "{:>5}  {:<5} {:<11} {:>8} {:>8} {:>7} {:>7}  {:<16} {}",
                    "ID", "KIND", "STATE", "SENT", "TOTAL", "REFUSED", "ERRORS", "ACTOR", "TARGET"
                )];
                for j in &r.jobs {
                    lines.push(format!(
                        "{:>5}  {:<5} {:<11} {:>8} {:>8} {:>7} {:>7}  {:<16} {}",
                        j.id,
                        j.kind,
                        j.state,
                        j.sent,
                        j.total,
                        j.refused,
                        j.errors,
                        clip(&j.actor, 16),
                        j.target
                    ));
                }
                lines.join("\n")
            });
        }
    }
    Ok(())
}

async fn control(c: &mut Client, out: &Output, id: i64, op: &str) -> Result<(), Error> {
    let j = c
        .control_job(pb::ControlJobRequest {
            id,
            op: op.to_string(),
        })
        .await
        .map_err(st)?
        .into_inner();
    out.ok(&j, || format!("{op}: job {} is {}", j.id, j.state));
    Ok(())
}

pub(crate) async fn race(a: RaceArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    let (marker_start, marker_end) = a.markers.pair();
    let req = pb::StartRaceRequest {
        source: Some(a.source.to_pb()?),
        count: a.count,
        marker_start,
        marker_end,
        variants: a
            .payloads
            .as_deref()
            .map(|p| payload_set(p, &a.process))
            .transpose()?,
        update_content_length: a.update_content_length,
        timeout_ms: timeout_ms(a.timeout)?,
        dry_run: a.dry_run,
        session_profile: a.source.session_profile.clone(),
        transform: a.transform,
    };
    let job = c.start_race(req).await.map_err(st)?.into_inner();
    if a.dry_run || a.no_wait {
        out.ok(&job, || human_job(&job));
        return Ok(());
    }
    let job = wait(c, job.id).await?;
    let results = c
        .list_job_results(pb::ListJobResultsRequest {
            job_id: job.id,
            limit: 1000,
            ..Default::default()
        })
        .await
        .map_err(st)?
        .into_inner();
    let data = serde_json::json!({ "job": job, "results": results });
    out.ok(&data, || {
        format!("{}\n{}", human_job(&job), human_results(&results, true))
    });
    Ok(())
}

pub(crate) async fn script(a: ScriptArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    let code = String::from_utf8(read_raw(&a.script)?)
        .map_err(|_| Error::invalid("the script must be UTF-8 text"))?;
    let req = pb::StartScriptAttackRequest {
        source: Some(a.source.to_pb()?),
        code,
        pool: a.pool.clone(),
        session_profile: a.source.session_profile.clone(),
        timeout_ms: timeout_ms(a.timeout)?,
        max_duration_ms: a.max_duration_ms,
        dry_run: a.dry_run,
    };
    let job = c.start_script_attack(req).await.map_err(st)?.into_inner();
    if a.dry_run || a.no_wait {
        out.ok(&job, || human_job(&job));
        return Ok(());
    }
    let job = wait(c, job.id).await?;
    let results = c
        .list_job_results(pb::ListJobResultsRequest {
            job_id: job.id,
            limit: 1000,
            ..Default::default()
        })
        .await
        .map_err(st)?
        .into_inner();
    let data = serde_json::json!({ "job": job, "results": results });
    out.ok(&data, || {
        format!("{}\n{}", human_job(&job), human_results(&results, false))
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_specs() {
        let s = payload_set(
            "list:a,b+range:1:3+hex:9:b:1:2",
            &["url,base64".into(), "prefix:x,y".into()],
        )
        .unwrap();
        assert_eq!(s.sources.len(), 3);
        assert_eq!(s.processors, ["url", "base64", "prefix:x,y"]);
        match &s.sources[2].source {
            Some(pb::payload_source::Source::Numbers(n)) => {
                assert_eq!((n.from, n.to, n.step, n.width, n.hex), (9, 11, 1, 2, true));
            }
            other => panic!("{other:?}"),
        }
        assert!(payload_set("words.txt", &[]).is_err());
        assert!(payload_set("range:1", &[]).is_err());
        use pb::payload_source::Source as S;
        let s = payload_set(
            "dates:2024-01-01:2024-03-01:2w:%d/%m+brute:a:b:1:3+null:5:x+subst[a=@,s=$]:list:pass+case[upper]:list:a+flip[0,7]:list:z+users:list:John Smith",
            &["replace:/a,b/c/".into(), "skip:x,y".into()],
        )
        .unwrap();
        assert_eq!(s.processors, ["replace:/a,b/c/", "skip:x,y"]);
        let kinds: Vec<_> = s
            .sources
            .iter()
            .map(|s| s.source.clone().unwrap())
            .collect();
        assert!(
            matches!(&kinds[0], S::Dates(d) if d.step == 2 && d.unit == "w" && d.format == "%d/%m")
        );
        assert!(
            matches!(&kinds[1], S::BruteForce(b) if b.charset == b"a:b" && (b.min_len, b.max_len) == (1, 3))
        );
        assert!(matches!(&kinds[2], S::Null(n) if n.count == 5 && n.value == b"x"));
        assert!(
            matches!(&kinds[3], S::Variants(v) if v.kind == "char_substitution" && v.substitutions.len() == 2)
        );
        assert!(matches!(&kinds[4], S::Variants(v) if v.case_modes == ["upper"]));
        assert!(matches!(&kinds[5], S::Variants(v) if v.bits == [0, 7]));
        assert!(
            matches!(&kinds[6], S::Variants(v) if v.kind == "usernames" && v.base == [b"John Smith".to_vec()])
        );
        assert!(payload_set("subst:words.txt", &[]).is_err());
        assert!(payload_set("users[x]:list:a", &[]).is_err());
        // "copy:N" draws from no source; it keeps its processors.
        let c = payload_set("copy:0", &["upper".into()]).unwrap();
        assert!(c.sources.is_empty());
        assert_eq!(c.copy_point, Some(0));
        assert_eq!(c.processors, ["upper"]);
        assert!(payload_set("copy:x", &[]).is_err());
        let mut sets = vec![
            payload_set("list:a", &[]).unwrap(),
            payload_set("list:b", &[]).unwrap(),
        ];
        add_set_processors(&mut sets, &["2:prefix:x,y".into(), "1:upper,hex".into()]).unwrap();
        assert_eq!(sets[0].processors, ["upper", "hex"]);
        assert_eq!(sets[1].processors, ["prefix:x,y"]);
        assert!(add_set_processors(&mut sets, &["3:url".into()]).is_err());
        assert_eq!(
            lines(b"a\r\nb\n\nc\n"),
            [b"a".to_vec(), b"b".to_vec(), vec![], b"c".to_vec()]
        );
        let m = MarkerArgs {
            marker: Some("{{,}}".into()),
        };
        assert_eq!(m.pair(), (b"{{".to_vec(), b"}}".to_vec()));
        let m = MarkerArgs {
            marker: Some("$".into()),
        };
        assert_eq!(m.pair(), (b"$".to_vec(), b"$".to_vec()));
    }
}
