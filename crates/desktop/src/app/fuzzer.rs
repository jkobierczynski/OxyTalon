//! The Fuzzer view: load a base request from a replay session or a flow,
//! mark insertion points in the exact-bytes editor (or let the daemon find
//! them), pick payloads, an attack type and limits, then preview or start a
//! fuzz job or a race. Jobs update live from `JobUpdated` events; results
//! are paged from the daemon (sorted and filtered there) into a virtualised
//! table, and selecting a row shows its flow. The daemon does all the work:
//! this view only builds requests and shows replies.

use egui::{Align2, Color32, Rect, RichText, Sense, Vec2};
use oxytalon_api::pb;

use super::{AMBER, App, BLUE, GREEN, RED, View, row_h, status_color};
use crate::client::{ApiError, FlowPurpose, FuzzBase, Reply, ResultsRequest};
use crate::editor::ByteEditor;
use crate::state::{self, VIEW_BYTES};

/// Results fetched per page while scrolling.
const PAGE: u32 = 500;
/// At most this many rows are re-read when a running job refreshes.
const REFRESH_MAX: u32 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Fuzz,
    Race,
    /// Turbo Intruder-style: a sandboxed JavaScript script drives the engine.
    Script,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Positions,
    Payloads,
    Settings,
    /// The script code (script mode only).
    Script,
    Results,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetKind {
    List,
    Range,
    File,
    /// A named payload group: the built-in starter library or an
    /// extension's payloads.
    Library,
    /// Copy the payload placed at another insertion point.
    Copy,
}

/// One payload set as typed.
#[derive(Debug, Clone)]
pub struct SetForm {
    pub kind: SetKind,
    /// One payload per line.
    pub list: String,
    pub from: String,
    pub to: String,
    pub step: String,
    pub width: String,
    pub hex: bool,
    /// A file read here, one payload per line.
    pub file: String,
    /// The 0-based point this set copies (SetKind::Copy).
    pub copy_point: String,
    /// The payload group id (SetKind::Library): a built-in group ("xss",
    /// ...) or an extension group ("ext:ID" / "ext:ID/NAME").
    pub group: String,
    /// Comma-separated: url, url_all, base64, hex, upper, lower, prefix:X, suffix:X.
    pub processors: String,
}

impl Default for SetForm {
    fn default() -> Self {
        Self {
            kind: SetKind::List,
            list: String::new(),
            from: "1".into(),
            to: "10".into(),
            step: "1".into(),
            width: "0".into(),
            hex: false,
            file: String::new(),
            copy_point: "0".into(),
            group: String::new(),
            processors: String::new(),
        }
    }
}

/// Outcomes of requests that were never tested.
pub const UNTESTED: [&str; 3] = ["throttled", "unreachable", "not_sent"];

pub const AUTO_KINDS: [&str; 5] = ["query", "form", "json", "cookie", "header"];
pub const ATTACKS: [&str; 4] = ["sniper", "battering_ram", "pitchfork", "cluster_bomb"];

/// The job form, as typed. Empty numbers mean the daemon's defaults.
#[derive(Debug, Clone)]
pub struct Form {
    pub url: String,
    pub sni: String,
    pub http_version: String,
    pub marker_start: String,
    pub marker_end: String,
    pub auto: bool,
    pub auto_kinds: [bool; 5],
    pub attack: String,
    pub sets: Vec<SetForm>,
    pub concurrency: String,
    pub rate: String,
    pub max_requests: String,
    pub timeout_s: String,
    /// Comma-separated status codes.
    pub stop_status: String,
    /// Percent of failed requests.
    pub stop_error_pct: String,
    pub stop_time_ms: String,
    /// Retries of a throttled or unreachable request (empty: 4).
    pub retries: String,
    /// Requests per second per endpoint (empty: none).
    pub endpoint_rate: String,
    /// Slow down when throttled, speed up again while answers are good.
    pub adaptive: bool,
    /// Throttled answers in a row that end the job (empty: 50).
    pub stop_throttled: String,
    /// One rule per line.
    pub grep: String,
    pub grep_regex: bool,
    /// Flag a result "reflected" when the payload shows up in the response.
    pub grep_payloads: bool,
    /// Recursive grep (payload chaining): chain the extract of each response
    /// into the next request's one insertion point.
    pub recursive: bool,
    /// The recursive-grep rule's pattern.
    pub recursive_grep: String,
    /// The recursive-grep rule is a regex (else a case-insensitive literal).
    pub recursive_regex: bool,
    /// The recursive chain's first payload.
    pub recursive_seed: String,
    /// Draw concurrency and rate from this named resource pool (empty = the
    /// job's own budget).
    pub pool: String,
    /// Follow redirects: "never", "on_site" or "in_scope".
    pub follow_redirects: String,
    /// While following redirects, send the cookies each response sets.
    pub redirect_cookies: bool,
    pub update_cl: bool,
    /// Expand transform tags in every request (after the payloads).
    pub transform: bool,
    pub baseline: bool,
    /// Fuzz a WebSocket message instead of an HTTP request.
    pub ws: bool,
    /// Settle time in seconds (with `ws`).
    pub ws_settle_s: String,
    /// When set, the job fuzzes the WebSocket connection whose handshake is
    /// this flow (with `ws`): the template is its last client message.
    pub from_flow: Option<i64>,
    pub race_count: String,
    /// Race one request per payload of the first set instead of copies.
    pub race_variants: bool,
    /// Session profile for every request (empty: none).
    pub session_profile: String,
    /// Saved workflow every payload goes through (empty: none).
    pub payload_workflow: String,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            url: String::new(),
            sni: String::new(),
            http_version: "HTTP/1.1".into(),
            marker_start: "§".into(),
            marker_end: "§".into(),
            auto: false,
            auto_kinds: [true, true, true, true, false],
            attack: "sniper".into(),
            sets: vec![SetForm::default()],
            concurrency: "4".into(),
            rate: "10".into(),
            max_requests: "10000".into(),
            timeout_s: "15".into(),
            stop_status: String::new(),
            stop_error_pct: String::new(),
            stop_time_ms: String::new(),
            retries: "4".into(),
            endpoint_rate: String::new(),
            adaptive: true,
            stop_throttled: String::new(),
            grep: String::new(),
            grep_regex: false,
            grep_payloads: false,
            recursive: false,
            recursive_grep: String::new(),
            recursive_regex: true,
            recursive_seed: String::new(),
            pool: String::new(),
            follow_redirects: "never".into(),
            redirect_cookies: false,
            update_cl: false,
            transform: false,
            baseline: true,
            ws: false,
            ws_settle_s: "1".into(),
            from_flow: None,
            race_count: "10".into(),
            race_variants: false,
            session_profile: String::new(),
            payload_workflow: String::new(),
        }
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

fn num<T: std::str::FromStr>(s: &str, what: &str) -> Result<Option<T>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    s.parse()
        .map(Some)
        .map_err(|_| format!("{what}: {s:?} is not a number"))
}

impl SetForm {
    /// The set to send. `read` reads a payload file.
    pub fn to_pb(
        &self,
        read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
    ) -> Result<pb::PayloadSet, String> {
        let processors = self
            .processors
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect();
        if self.kind == SetKind::Copy {
            return Ok(pb::PayloadSet {
                sources: Vec::new(),
                processors,
                copy_point: Some(
                    num(&self.copy_point, "copied point")?.ok_or("give the point to copy")?,
                ),
            });
        }
        let list = |items| pb::payload_source::Source::List(pb::PayloadList { items });
        let source = match self.kind {
            SetKind::List => list(lines(self.list.as_bytes())),
            SetKind::File => {
                let path = self.file.trim();
                if path.is_empty() {
                    return Err("choose a payload file".into());
                }
                let bytes = read(path).map_err(|e| format!("payload file {path}: {e}"))?;
                list(lines(&bytes))
            }
            SetKind::Range => pb::payload_source::Source::Numbers(pb::NumberRange {
                from: num(&self.from, "from")?.ok_or("give the first number")?,
                to: num(&self.to, "to")?.ok_or("give the last number")?,
                step: num(&self.step, "step")?.unwrap_or(1),
                width: num(&self.width, "width")?.unwrap_or(0),
                hex: self.hex,
            }),
            SetKind::Library => {
                let group = self.group.trim();
                if group.is_empty() {
                    return Err("choose a payload group".into());
                }
                pb::payload_source::Source::Library(pb::LibraryPayloads {
                    group: group.to_string(),
                    params: String::new(),
                })
            }
            SetKind::Copy => unreachable!("copy handled above"),
        };
        Ok(pb::PayloadSet {
            sources: vec![pb::PayloadSource {
                source: Some(source),
            }],
            processors,
            copy_point: None,
        })
    }
}

impl Form {
    fn source(&self, request: Vec<u8>) -> Result<pb::JobSource, String> {
        if self.ws
            && let Some(id) = self.from_flow
        {
            return Ok(pb::JobSource {
                source: Some(pb::job_source::Source::FlowId(id)),
            });
        }
        if self.url.trim().is_empty() {
            return Err(
                "load a base request (replay session or flow), or type the target URL".into(),
            );
        }
        if request.is_empty() {
            return Err("the request is empty".into());
        }
        Ok(pb::JobSource {
            source: Some(pb::job_source::Source::Raw(pb::RawReplaySource {
                url: self.url.trim().to_string(),
                request,
                sni: Some(self.sni.trim().to_string()).filter(|s| !s.is_empty()),
                http_version: Some(self.http_version.clone()),
            })),
        })
    }

    fn markers(&self) -> (Vec<u8>, Vec<u8>) {
        (
            self.marker_start.as_bytes().to_vec(),
            self.marker_end.as_bytes().to_vec(),
        )
    }

    fn timeout_ms(&self) -> Result<u32, String> {
        Ok(num::<f64>(&self.timeout_s, "timeout")?
            .map(|s| (s * 1000.0).round().clamp(0.0, f64::from(u32::MAX)) as u32)
            .unwrap_or(0))
    }

    /// The `StartFuzz` request for `request` (the editor's bytes).
    pub fn fuzz_request(
        &self,
        request: Vec<u8>,
        dry_run: bool,
        read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
    ) -> Result<pb::StartFuzzRequest, String> {
        let (marker_start, marker_end) = self.markers();
        let sets = self
            .sets
            .iter()
            .enumerate()
            .map(|(i, s)| s.to_pb(read).map_err(|e| format!("set {}: {e}", i + 1)))
            .collect::<Result<Vec<_>, _>>()?;
        let stop_on_status = self
            .stop_status
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().map_err(|_| format!("stop on status: {s:?}")))
            .collect::<Result<Vec<u32>, _>>()?;
        let recursive_grep =
            (self.recursive && !self.recursive_grep.trim().is_empty()).then(|| pb::GrepRule {
                pattern: self.recursive_grep.clone(),
                regex: self.recursive_regex,
            });
        Ok(pb::StartFuzzRequest {
            transform: self.transform,
            flag_reflected: self.grep_payloads,
            recursive_grep,
            recursive_seed: self.recursive_seed.clone().into_bytes(),
            pool: self.pool.trim().to_string(),
            follow_redirects: self.follow_redirects.clone(),
            redirect_cookies: self.redirect_cookies,
            source: Some(self.source(request.clone())?),
            marker_start,
            marker_end,
            auto_points: self.auto,
            auto_kinds: if self.auto {
                AUTO_KINDS
                    .iter()
                    .zip(self.auto_kinds)
                    .filter(|(_, on)| *on)
                    .map(|(k, _)| k.to_string())
                    .collect()
            } else {
                Vec::new()
            },
            attack: self.attack.clone(),
            sets,
            limits: Some(pb::JobLimits {
                concurrency: num(&self.concurrency, "concurrency")?.unwrap_or(0),
                rate_per_s: num(&self.rate, "rate")?.unwrap_or(0.0),
                max_requests: num(&self.max_requests, "max requests")?.unwrap_or(0),
                timeout_ms: self.timeout_ms()?,
                stop_on_status,
                stop_error_rate: num::<f64>(&self.stop_error_pct, "stop error rate")?
                    .map(|p| p / 100.0),
                stop_time_ms: num(&self.stop_time_ms, "stop time")?,
                max_retries: num(&self.retries, "retries")?,
                endpoint_rate: num(&self.endpoint_rate, "endpoint rate")?,
                adaptive: Some(self.adaptive),
                stop_throttled: num(&self.stop_throttled, "stop when throttled")?,
            }),
            grep: self
                .grep
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| pb::GrepRule {
                    pattern: l.to_string(),
                    regex: self.grep_regex,
                })
                .collect(),
            update_content_length: self.update_cl,
            baseline: self.baseline,
            dry_run,
            session_profile: Some(self.session_profile.clone()).filter(|p| !p.is_empty()),
            payload_workflow: self.payload_workflow.trim().to_string(),
            ws: self.ws.then(|| pb::WsFuzz {
                settle_ms: self
                    .ws_settle_s
                    .parse::<f64>()
                    .map(|s| (s * 1000.0).round().clamp(0.0, 30_000.0) as u32)
                    .unwrap_or(0),
                // The editor's bytes are the message to fuzz (its insertion
                // points marked); empty means the captured last message.
                message: request,
            }),
        })
    }

    /// The `StartRace` request for `request`.
    pub fn race_request(
        &self,
        request: Vec<u8>,
        dry_run: bool,
        read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
    ) -> Result<pb::StartRaceRequest, String> {
        let (marker_start, marker_end) = self.markers();
        let variants = if self.race_variants {
            let set = self
                .sets
                .first()
                .ok_or("add a payload set for the variants")?;
            Some(set.to_pb(read)?)
        } else {
            None
        };
        Ok(pb::StartRaceRequest {
            transform: self.transform,
            source: Some(self.source(request)?),
            count: num(&self.race_count, "copies")?.unwrap_or(0),
            marker_start,
            marker_end,
            variants,
            update_content_length: self.update_cl,
            timeout_ms: self.timeout_ms()?,
            dry_run,
            session_profile: Some(self.session_profile.clone()).filter(|p| !p.is_empty()),
        })
    }
}

/// Live jobs; the others are finished.
impl FuzzerUi {
    /// Every job loaded, newest first: the live page, then older pages.
    pub fn all_jobs(&self) -> impl Iterator<Item = &pb::Job> {
        self.jobs.iter().chain(self.older_jobs.iter())
    }
}

/// After a new newest page replaced `previous`: keep in `older` the jobs the
/// new page pushed out (older than everything in it), so no job drops out
/// of reach while new ones start. A page shorter than [`JOBS_PAGE`] holds
/// every job: `older` is emptied. Returns whether no older job is left to
/// load.
fn keep_pushed_out(older: &mut Vec<pb::Job>, previous: Vec<pb::Job>, page: &[pb::Job]) -> bool {
    if page.len() < crate::client::JOBS_PAGE as usize {
        older.clear();
        return true;
    }
    let min = page.iter().map(|j| j.id).min().unwrap_or(i64::MAX);
    let pushed: Vec<pb::Job> = previous.into_iter().filter(|j| j.id < min).collect();
    merge_older(older, page, pushed);
    false
}

/// Add a page of older jobs; returns whether it was the last page.
fn add_older(older: &mut Vec<pb::Job>, newest: &[pb::Job], page: Vec<pb::Job>) -> bool {
    let end = page.len() < crate::client::JOBS_PAGE as usize;
    merge_older(older, newest, page);
    end
}

/// Merge `jobs` into `older`: newest first, each id once, none that the
/// newest page holds; a job already in `older` takes the copy given.
fn merge_older(older: &mut Vec<pb::Job>, newest: &[pb::Job], jobs: Vec<pb::Job>) {
    for j in jobs {
        if newest.iter().any(|n| n.id == j.id) {
            continue;
        }
        match older.iter_mut().find(|o| o.id == j.id) {
            Some(o) => *o = j,
            None => older.push(j),
        }
    }
    older.retain(|o| !newest.iter().any(|n| n.id == o.id));
    older.sort_by_key(|j| std::cmp::Reverse(j.id));
}

pub fn is_live(state: &str) -> bool {
    matches!(state, "queued" | "running" | "paused")
}

/// Race timing of a result, from its `extra_json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timing {
    pub release_offset_us: Option<i64>,
    pub ttfb_us: Option<i64>,
    pub done_us: Option<i64>,
}

pub fn timing(r: &pb::JobResult) -> Timing {
    let v: serde_json::Value = r
        .extra_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    Timing {
        release_offset_us: v["release_offset_us"].as_i64(),
        ttfb_us: v["ttfb_us"].as_i64(),
        done_us: v["done_us"].as_i64(),
    }
}

/// The paged, sorted, filtered results of the selected job.
#[derive(Debug, Default)]
pub struct Results {
    pub job: Option<i64>,
    pub generation: u64,
    pub rows: Vec<pb::JobResult>,
    pub total_matching: Option<u64>,
    /// A page is on its way.
    pub loading: bool,
    /// The last page was short: nothing more to fetch.
    pub complete: bool,
    /// The job changed while a page was loading: refresh when it lands.
    pub stale: bool,
    pub sort: String,
    pub descending: bool,
    pub filter: String,
    pub filter_error: Option<String>,
    pub anomalies_only: bool,
    pub matched_only: bool,
    /// Only requests never tested (throttled, unreachable, not sent).
    pub untested_only: bool,
}

impl Results {
    fn request(&self, offset: u64, limit: u32) -> (ResultsRequest, pb::ListJobResultsRequest) {
        let job = self.job.unwrap_or_default();
        (
            ResultsRequest {
                generation: self.generation,
                job,
                offset,
            },
            pb::ListJobResultsRequest {
                job_id: job,
                filter: self.filter.trim().to_string(),
                sort: self.sort.clone(),
                descending: self.descending,
                offset,
                limit,
                anomalies_only: self.anomalies_only,
                matched_only: self.matched_only,
                outcomes: if self.untested_only {
                    UNTESTED.iter().map(|o| o.to_string()).collect()
                } else {
                    Vec::new()
                },
            },
        )
    }

    /// Start again from the first page (a new job, sort or filter).
    pub fn reset(
        &mut self,
        job: Option<i64>,
    ) -> Option<(ResultsRequest, pb::ListJobResultsRequest)> {
        self.job = job;
        self.generation += 1;
        self.rows.clear();
        self.total_matching = None;
        self.complete = false;
        self.stale = false;
        self.filter_error = None;
        job?;
        self.loading = true;
        Some(self.request(0, PAGE))
    }

    /// Re-read what is shown (a running job got new results).
    pub fn refresh(&mut self) -> Option<(ResultsRequest, pb::ListJobResultsRequest)> {
        self.job?;
        if self.loading {
            self.stale = true;
            return None;
        }
        self.generation += 1;
        self.loading = true;
        self.stale = false;
        let limit = (self.rows.len() as u32).clamp(PAGE, REFRESH_MAX);
        Some(self.request(0, limit))
    }

    /// The next page, when scrolling reaches the end.
    pub fn more(&mut self) -> Option<(ResultsRequest, pb::ListJobResultsRequest)> {
        if self.job.is_none() || self.loading || self.complete {
            return None;
        }
        self.loading = true;
        Some(self.request(self.rows.len() as u64, PAGE))
    }

    /// A page arrived; false when it answers an older question.
    pub fn on_page(
        &mut self,
        at: ResultsRequest,
        limit: u32,
        reply: pb::ListJobResultsReply,
    ) -> bool {
        if at.generation != self.generation || Some(at.job) != self.job {
            return false;
        }
        self.loading = false;
        self.complete = (reply.results.len() as u32) < limit;
        if at.offset == 0 {
            self.rows = reply.results;
        } else if at.offset == self.rows.len() as u64 {
            self.rows.extend(reply.results);
        }
        self.total_matching = reply.total_matching;
        true
    }

    pub fn on_error(&mut self, err: &ApiError) {
        self.loading = false;
        self.complete = true;
        if err.code == "invalid_argument" {
            self.filter_error = Some(err.message.clone());
        }
    }
}

/// One attack: its base request, payloads, settings and preview. The
/// Intruder view keeps a tab per attack (Burp-style), each with its own
/// `Attack`; the jobs and the Results sub-tab are shared on `FuzzerUi`.
pub struct Attack {
    /// Stable id for egui and the tab bar.
    pub(super) id: u64,
    /// The tab label, editable (double-click to rename).
    pub(super) name: String,
    pub(crate) mode: Mode,
    pub(crate) form: Form,
    pub(crate) editor: ByteEditor,
    /// The Turbo Intruder-style script (script mode only).
    script_code: String,
    /// Repeater-style versions of the base request (client-side, this window).
    versions: crate::versions::Versions,
    base_label: String,
    session_pick: Option<i64>,
    /// Flow id typed to load.
    flow_input: String,
    /// The last preview (dry run), or why the form is not valid.
    pub(super) preview: Option<Result<pb::Job, String>>,
    starting: bool,
    /// The in-progress rename of this attack's tab: the draft label and
    /// whether focus still needs to be grabbed.
    renaming: Option<(String, bool)>,
}

/// The script a fresh Script attack starts with.
fn default_script() -> &'static str {
    STARTERS[0].1
}

/// Starter scripts offered from the Script tab's menu: (title, code).
const STARTERS: &[(&str, &str)] = &[
    (
        "Number range",
        "// A sandboxed JavaScript engine drives the attack.\n\
         // engine(...)       sets concurrency, rate and the request cap.\n\
         // queue(payload)    sends the base request with the payload at its\n\
         //                   \u{a7}\u{2026}\u{a7} marker (mark bytes in the request first).\n\
         // handleResponse(req, resp)  judges each answer: return true to flag it,\n\
         //                   a string to tag it, or nothing to ignore.\n\n\
         engine({ concurrency: 5, rate: 20, maxRequests: 1000 });\n\n\
         for (let i = 0; i < 100; i++) {\n    \
         queue(i.toString());\n\
         }\n\n\
         function handleResponse(req, resp) {\n    \
         return resp.status !== 404;\n\
         }\n",
    ),
    (
        "Word list",
        "engine({ concurrency: 10, rate: 50, maxRequests: 5000 });\n\n\
         const words = [\"admin\", \"login\", \"config\", \"backup\", \"test\"];\n\
         for (const w of words) {\n    \
         queue(w);\n\
         }\n\n\
         function handleResponse(req, resp) {\n    \
         // Flag anything that is not a 404, and tag redirects.\n    \
         if (resp.status >= 300 && resp.status < 400) return \"redirect\";\n    \
         return resp.status !== 404;\n\
         }\n",
    ),
    (
        "Flag by content",
        "engine({ concurrency: 5, rate: 20, maxRequests: 1000 });\n\n\
         for (let i = 0; i < 50; i++) {\n    \
         queue(i.toString());\n\
         }\n\n\
         function handleResponse(req, resp) {\n    \
         if (resp.body.indexOf(\"error\") !== -1) return { interesting: true, mark: \"error\" };\n    \
         log(\"tried \" + req.label + \" -> \" + resp.status);\n    \
         return false;\n\
         }\n",
    ),
];

impl Attack {
    fn new(id: u64) -> Self {
        Self {
            id,
            name: format!("{id}"),
            mode: Mode::Fuzz,
            form: Form::default(),
            editor: ByteEditor::new("fuzz-base", false)
                .with_section_signs()
                .with_tags_button()
                .with_url_typing(),
            script_code: default_script().to_string(),
            versions: Default::default(),
            base_label: String::new(),
            session_pick: None,
            flow_input: String::new(),
            preview: None,
            starting: false,
            renaming: None,
        }
    }

    /// The `StartScriptAttack` request for `request` (the editor's bytes, the
    /// base the script's `queue(...)` substitutes payloads into).
    fn script_request(
        &self,
        request: Vec<u8>,
        dry_run: bool,
    ) -> Result<pb::StartScriptAttackRequest, String> {
        if self.script_code.trim().is_empty() {
            return Err("the script is empty".into());
        }
        Ok(pb::StartScriptAttackRequest {
            source: Some(self.form.source(request)?),
            code: self.script_code.clone(),
            pool: Some(self.form.pool.trim().to_string()).filter(|p| !p.is_empty()),
            session_profile: Some(self.form.session_profile.clone()).filter(|p| !p.is_empty()),
            timeout_ms: self.form.timeout_ms()?,
            max_duration_ms: 0,
            dry_run,
        })
    }
}

pub struct FuzzerUi {
    /// One per attack tab; always at least one.
    attacks: Vec<Attack>,
    /// Index of the attack tab on screen.
    active: usize,
    /// Next attack id to hand out.
    next_id: u64,
    tab: Tab,
    /// The newest page of jobs of every kind, kept live.
    pub jobs: Vec<pb::Job>,
    /// Jobs older than that page, newest first: loaded on demand from the
    /// Dashboard, and jobs pushed out of the newest page as new ones start.
    pub older_jobs: Vec<pb::Job>,
    /// No job is older than the ones loaded.
    pub older_end: bool,
    /// A page of older jobs was asked for and has not come back.
    pub older_loading: bool,
    pub selected_job: Option<i64>,
    /// The selected job with its request and summary.
    job: Option<pb::Job>,
    pub results: Results,
    /// Limits of the pages asked for, by generation and offset.
    asked: Vec<(ResultsRequest, u32)>,
    selected_row: Option<u64>,
    pub(super) flow: Option<pb::Flow>,
    /// The selected result's request and response.
    pub(super) flow_view: super::flow_view::FlowView,
    /// The "Group by kind" panel is open.
    show_clusters: bool,
    cluster_similarity: f64,
    /// The selected job's clusters (oxytalon-core's JobClusters), once read.
    clusters: Option<(i64, serde_json::Value)>,
    clustering: bool,
    cluster_error: Option<String>,
    /// A result opened from the panel that the table has not loaded.
    cluster_pick: Option<pb::JobResult>,
    /// Result columns the user resized, with their width.
    col_widths: Vec<(Col, f32)>,
    /// Width of the column being resized when the drag started.
    resize_from: f32,
    /// The "Define extract grep item" dialog.
    pub(super) extract: super::extract::ExtractDialog,
}

impl FuzzerUi {
    /// The result selected, by job and number, when it has a flow.
    pub(crate) fn selected_result(&self) -> Option<(i64, u64)> {
        let (job, seq) = (self.selected_job?, self.selected_row?);
        let mut rows = self.results.rows.iter().chain(self.cluster_pick.as_ref());
        rows.find(|r| r.seq == seq)?.flow_id?;
        Some((job, seq))
    }

    /// The attack tab on screen.
    pub(crate) fn cur(&self) -> &Attack {
        &self.attacks[self.active]
    }

    pub(crate) fn cur_mut(&mut self) -> &mut Attack {
        &mut self.attacks[self.active]
    }

    /// The base request of the attack tab `id`, if it is still there.
    pub(super) fn editor_of(&mut self, id: u64) -> Option<&mut ByteEditor> {
        let a = self.attacks.iter_mut().find(|a| a.id == id)?;
        Some(&mut a.editor)
    }

    /// Add a fresh attack tab and make it active.
    pub(super) fn add_attack(&mut self) {
        let id = self.next_id;
        self.next_id += 1;
        self.attacks.push(Attack::new(id));
        self.active = self.attacks.len() - 1;
    }

    /// Close the attack tab at `i` (never the last one).
    fn close_attack(&mut self, i: usize) {
        if self.attacks.len() <= 1 || i >= self.attacks.len() {
            return;
        }
        self.attacks.remove(i);
        if self.active >= self.attacks.len() {
            self.active = self.attacks.len() - 1;
        } else if self.active > i {
            self.active -= 1;
        }
    }

    fn col_width(&self, c: Col) -> f32 {
        self.col_widths
            .iter()
            .find(|(k, _)| *k == c)
            .map_or_else(|| c.width(), |(_, w)| *w)
    }

    fn set_col_width(&mut self, c: Col, w: f32) {
        let w = w.max(MIN_COL_WIDTH);
        match self.col_widths.iter_mut().find(|(k, _)| *k == c) {
            Some(slot) => slot.1 = w,
            None => self.col_widths.push((c, w)),
        }
    }

    fn reset_col_width(&mut self, c: Col) {
        self.col_widths.retain(|(k, _)| *k != c);
    }
}

/// Narrowest a result column can be dragged to.
const MIN_COL_WIDTH: f32 = 30.0;

impl Default for FuzzerUi {
    fn default() -> Self {
        let results = Results {
            sort: "seq".into(),
            ..Default::default()
        };
        Self {
            attacks: vec![Attack::new(1)],
            active: 0,
            next_id: 2,
            tab: Tab::Positions,
            jobs: Vec::new(),
            older_jobs: Vec::new(),
            older_end: false,
            older_loading: false,
            selected_job: None,
            job: None,
            results,
            asked: Vec::new(),
            selected_row: None,
            flow: None,
            flow_view: super::flow_view::FlowView::new("fuzz-flow-request", "fuzz-flow-response"),
            show_clusters: false,
            cluster_similarity: 0.9,
            clusters: None,
            clustering: false,
            cluster_error: None,
            cluster_pick: None,
            col_widths: Vec::new(),
            resize_from: 0.0,
            extract: super::extract::ExtractDialog::default(),
        }
    }
}

fn read_file(path: &str) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

fn job_color(state: &str) -> Color32 {
    match state {
        "running" | "queued" => BLUE,
        "paused" => AMBER,
        "done" => GREEN,
        "failed" | "interrupted" => RED,
        _ => Color32::GRAY,
    }
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map(|v| v.to_string()).unwrap_or_default()
}

/// What a WAF or rate limit did to a scan, as the daemon says it, and the
/// checks it kept from being tested.
pub(super) fn waf_report(ui: &mut egui::Ui, waf: &serde_json::Value) {
    let Some(note) = waf["note"].as_str() else {
        return;
    };
    ui.label(RichText::new(note).color(AMBER));
    let rows = untested_rows(waf);
    if rows.is_empty() {
        return;
    }
    egui::CollapsingHeader::new("Not really tested")
        .id_salt("waf-untested")
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("waf-untested-rows")
                .max_height(crate::panes::z(160.0))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (what, reason) in rows {
                        ui.label(what).on_hover_text(reason);
                    }
                });
        });
}

/// One line and its reason per check that was not, or only partly, tested.
fn untested_rows(waf: &serde_json::Value) -> Vec<(String, String)> {
    let rows = waf["untested"].as_array().map_or(&[][..], Vec::as_slice);
    rows.iter()
        .map(|u| {
            let s = |k: &str| u[k].as_str().unwrap_or("-");
            let how = if s("tested") == "no" {
                "not tested"
            } else {
                "partly tested"
            };
            (
                format!("{how}: {} on {} ({})", s("rule"), s("target"), s("point")),
                s("reason").to_string(),
            )
        })
        .collect()
}

/// A result row for a request that was never tested (throttled,
/// unreachable or not sent): it says nothing about the payload.
fn untested(r: &pb::JobResult) -> bool {
    UNTESTED.contains(&r.outcome.as_str())
}

fn payload_text(r: &pb::JobResult) -> String {
    r.payloads
        .iter()
        .map(|p| p.value.clone().unwrap_or_else(|| "·".into()))
        .collect::<Vec<_>>()
        .join(" | ")
}

fn matches_text(r: &pb::JobResult) -> String {
    r.matches
        .iter()
        .filter_map(|m| m.value.clone())
        .collect::<Vec<_>>()
        .join(" | ")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    Seq,
    Payloads,
    Status,
    Length,
    Time,
    Words,
    Lines,
    Matches,
    Hints,
    Release,
    Ttfb,
    Done,
    Error,
}

impl Col {
    fn title(self) -> &'static str {
        match self {
            Col::Seq => "#",
            Col::Payloads => "Payloads",
            Col::Status => "Status",
            Col::Length => "Length",
            Col::Time => "Time ms",
            Col::Words => "Words",
            Col::Lines => "Lines",
            Col::Matches => "Grep",
            Col::Hints => "Anomalies",
            Col::Release => "Release µs",
            Col::Ttfb => "TTFB µs",
            Col::Done => "Done µs",
            Col::Error => "Error",
        }
    }

    /// The API sort key, for sortable columns.
    fn sort(self) -> Option<&'static str> {
        Some(match self {
            Col::Seq => "seq",
            Col::Status => "status",
            Col::Length => "length",
            Col::Time => "time",
            Col::Words => "words",
            Col::Lines => "lines",
            _ => return None,
        })
    }

    fn width(self) -> f32 {
        match self {
            Col::Seq => 60.0,
            Col::Payloads => 220.0,
            Col::Matches => 160.0,
            Col::Hints => 140.0,
            Col::Error => 240.0,
            Col::Release | Col::Ttfb | Col::Done => 90.0,
            _ => 70.0,
        }
    }

    fn cell(self, r: &pb::JobResult, t: Timing) -> String {
        match self {
            Col::Seq => r.seq.to_string(),
            Col::Payloads => payload_text(r),
            Col::Status if r.refused => "refused".into(),
            Col::Status if untested(r) => r.outcome.replace('_', " "),
            Col::Status => opt(r.status),
            Col::Length => opt(r.length),
            Col::Time => opt(r.time_ms),
            Col::Words => opt(r.words),
            Col::Lines => opt(r.lines),
            Col::Matches => matches_text(r),
            Col::Hints => r.anomalies.join(", "),
            Col::Release => opt(t.release_offset_us),
            Col::Ttfb => opt(t.ttfb_us),
            Col::Done => opt(t.done_us),
            Col::Error => r.error.clone().unwrap_or_default(),
        }
    }
}

const FUZZ_COLS: &[Col] = &[
    Col::Seq,
    Col::Payloads,
    Col::Status,
    Col::Length,
    Col::Time,
    Col::Words,
    Col::Lines,
    Col::Matches,
    Col::Hints,
    Col::Error,
];
const RACE_COLS: &[Col] = &[
    Col::Seq,
    Col::Payloads,
    Col::Status,
    Col::Length,
    Col::Release,
    Col::Ttfb,
    Col::Done,
    Col::Time,
    Col::Error,
];

impl App {
    pub(super) fn fuzzer_reload(&mut self) {
        self.backend.list_jobs();
    }

    /// Load a flow as the base request and show the Fuzzer.
    pub(super) fn fuzz_flow(&mut self, id: i64) {
        self.backend.fuzz_base_from_flow(id);
        self.fuzzer.tab = Tab::Positions;
        self.view = View::Fuzzer;
    }

    /// Load the newest flow a query selects (a site map node) as the base
    /// request and show the Fuzzer.
    pub(super) fn fuzz_query(&mut self, query: String) {
        self.backend.fuzz_base_from_query(query);
        self.fuzzer.tab = Tab::Positions;
        self.view = View::Fuzzer;
    }

    /// Fuzz the WebSocket connection whose handshake is flow `id`.
    pub(super) fn fuzz_ws_connection(&mut self, id: i64) {
        let a = self.fuzzer.cur_mut();
        a.form.ws = true;
        a.form.from_flow = Some(id);
        a.form.url.clear();
        a.flow_input = id.to_string();
        self.fuzzer.tab = Tab::Positions;
        self.view = View::Fuzzer;
        // The editor starts from the connection's last client message.
        self.backend.fuzz_ws_base_from_flow(id);
    }

    /// Use these bytes and target as the base request and show the Fuzzer.
    pub(super) fn fuzz_bytes(&mut self, label: String, mut base: FuzzBase) {
        base.label = label;
        self.fuzzer_reply(Reply::FuzzBase(Box::new(base)));
        self.fuzzer.tab = Tab::Positions;
        self.view = View::Fuzzer;
    }

    pub(super) fn fuzzer_event(&mut self, u: &pb::JobUpdated) {
        let f = &mut self.fuzzer;
        let known = match f
            .jobs
            .iter_mut()
            .chain(f.older_jobs.iter_mut())
            .find(|j| j.id == u.id)
        {
            Some(j) => {
                j.state = u.state.clone();
                j.total = u.total;
                j.sent = u.sent;
                j.refused = u.refused;
                j.errors = u.errors;
                j.message = u.message.clone();
                true
            }
            None => false,
        };
        if !known {
            self.backend.list_jobs();
        }
        if self.fuzzer.selected_job == Some(u.id) {
            if let Some(j) = &mut self.fuzzer.job {
                j.state = u.state.clone();
                j.total = u.total;
                j.sent = u.sent;
                j.refused = u.refused;
                j.errors = u.errors;
                j.message = u.message.clone();
            }
            if !is_live(&u.state) {
                // The summary (baseline, race timing) is written at the end.
                self.backend.get_job(u.id);
            }
            if let Some((at, req)) = self.fuzzer.results.refresh() {
                self.ask_results(at, req);
            }
        }
    }

    fn ask_results(&mut self, at: ResultsRequest, req: pb::ListJobResultsRequest) {
        self.fuzzer
            .asked
            .retain(|(a, _)| a.generation + 4 > at.generation);
        self.fuzzer.asked.push((at, req.limit));
        self.backend.list_job_results(at, req);
    }

    pub(super) fn select_job(&mut self, id: i64) {
        let f = &mut self.fuzzer;
        if f.selected_job != Some(id) {
            f.selected_job = Some(id);
            let found = f.all_jobs().find(|j| j.id == id).cloned();
            f.job = found;
            f.selected_row = None;
            f.flow = None;
            f.clusters = None;
            f.cluster_error = None;
            f.cluster_pick = None;
            if f.show_clusters {
                f.clustering = true;
                self.backend.cluster_job(id, f.cluster_similarity);
            }
            if let Some((at, req)) = f.results.reset(Some(id)) {
                self.ask_results(at, req);
            }
        }
        self.fuzzer.tab = Tab::Results;
        self.backend.get_job(id);
    }

    fn requery(&mut self) {
        let job = self.fuzzer.selected_job;
        if let Some((at, req)) = self.fuzzer.results.reset(job) {
            self.ask_results(at, req);
        }
    }

    pub(super) fn fuzzer_reply(&mut self, r: Reply) {
        let f = &mut self.fuzzer;
        match r {
            Reply::FuzzBase(b) => {
                let FuzzBase {
                    label,
                    url,
                    sni,
                    http_version,
                    request,
                } = *b;
                self.log.info(format!("fuzzer: loaded {label}"));
                let a = f.cur_mut();
                a.base_label = label;
                a.form.url = url;
                a.form.sni = sni.unwrap_or_default();
                a.form.http_version = http_version;
                a.editor.set(request.clone());
                a.versions.clear();
                a.versions.ensure(&request);
                a.preview = None;
            }
            Reply::JobStarted(j) => {
                f.cur_mut().starting = false;
                if j.state == "preview" {
                    f.cur_mut().preview = Some(Ok(*j));
                } else {
                    self.log.info(format!("started {} job #{}", j.kind, j.id));
                    let id = j.id;
                    f.jobs.retain(|x| x.id != id);
                    f.jobs.insert(0, (*j).clone());
                    f.cur_mut().preview = None;
                    self.select_job(id);
                }
            }
            Reply::Jobs(jobs) => {
                let previous = std::mem::replace(&mut f.jobs, jobs);
                f.older_end = keep_pushed_out(&mut f.older_jobs, previous, &f.jobs);
                if let Some(id) = f.selected_job
                    && f.job.is_none()
                {
                    let found = f.all_jobs().find(|j| j.id == id).cloned();
                    f.job = found;
                }
            }
            Reply::OlderJobs(page) => {
                f.older_loading = false;
                f.older_end = add_older(&mut f.older_jobs, &f.jobs, page);
            }
            Reply::JobsDeleted(r) => {
                f.jobs.retain(|j| !r.deleted.contains(&j.id));
                f.older_jobs.retain(|j| !r.deleted.contains(&j.id));
                if f.selected_job.is_some_and(|id| r.deleted.contains(&id)) {
                    f.selected_job = None;
                    f.job = None;
                    f.selected_row = None;
                    f.flow = None;
                    f.clusters = None;
                    f.cluster_pick = None;
                    let _ = f.results.reset(None);
                }
                let mut msg = match r.deleted.len() {
                    0 => "no jobs removed".to_string(),
                    1 => format!("removed job #{}", r.deleted[0]),
                    n => format!("removed {n} jobs"),
                };
                if !r.skipped_live.is_empty() {
                    msg.push_str(&format!(
                        "; {} live left (cancel them first)",
                        r.skipped_live.len()
                    ));
                }
                self.log.info(msg);
                self.backend.list_jobs();
            }
            Reply::Job(j) => {
                if let Some(x) = f.jobs.iter_mut().find(|x| x.id == j.id) {
                    let mut listed = (*j).clone();
                    listed.request = Vec::new();
                    *x = listed;
                }
                if f.selected_job == Some(j.id) {
                    f.job = Some(*j);
                }
            }
            Reply::JobResults(at, reply) => {
                let limit = f
                    .asked
                    .iter()
                    .find(|(a, _)| *a == at)
                    .map(|(_, l)| *l)
                    .unwrap_or(PAGE);
                if f.results.on_page(at, limit, reply) && f.results.stale {
                    f.results.stale = false;
                    if let Some((at, req)) = f.results.refresh() {
                        self.ask_results(at, req);
                    }
                }
            }
            Reply::FuzzClusters(job, v) => {
                if f.selected_job == Some(job) {
                    f.clustering = false;
                    f.cluster_error = None;
                    f.clusters = Some((job, *v));
                }
            }
            Reply::Flow(FlowPurpose::JobResult, fl) => {
                let shown = f
                    .results
                    .rows
                    .iter()
                    .chain(f.cluster_pick.as_ref())
                    .find(|r| Some(r.seq) == f.selected_row)
                    .and_then(|r| r.flow_id);
                if shown == Some(fl.id) {
                    f.flow = Some(*fl);
                }
            }
            _ => {}
        }
    }

    pub(super) fn fuzzer_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        match op {
            "StartFuzz" | "StartRace" => {
                let a = self.fuzzer.cur_mut();
                a.starting = false;
                a.preview = Some(Err(format!("[{}] {}", err.code, err.message)));
                // Shown by the form; other failures go to the log too.
                err.code == "invalid_argument"
            }
            "ClusterJobResults" => {
                self.fuzzer.clustering = false;
                self.fuzzer.cluster_error = Some(format!("[{}] {}", err.code, err.message));
                true
            }
            "ListJobResults" => {
                self.fuzzer.results.on_error(err);
                // A filter syntax error is shown by the filter field.
                err.code == "invalid_argument"
            }
            _ => false,
        }
    }

    pub(super) fn fuzzer_tab_label(&self, title: &str) -> RichText {
        let live = self
            .fuzzer
            .jobs
            .iter()
            .filter(|j| is_live(&j.state))
            .count();
        if live > 0 {
            RichText::new(format!("{title} ({live})")).color(BLUE)
        } else {
            RichText::new(title)
        }
    }

    pub(super) fn fuzzer_view(&mut self, ui: &mut egui::Ui) {
        // One tab per attack (Burp-style); the jobs list lives on the
        // Dashboard now. The versions bar is per attack, inside the tab.
        self.attack_bar(ui);
        // The Define-extract window floats, so draw it regardless of sub-tab.
        self.extract_dialog(ui.ctx());
        ui.separator();
        // Attack-level header: fuzz/race, where the base comes from, the target.
        self.base_bar(ui);
        // The attack's stages, Burp-Intruder style. The request pane on the
        // left stays put; the right pane follows the sub-tab. Script mode has
        // its own Script tab in place of Positions/Payloads/Settings.
        let script = self.fuzzer.cur().mode == Mode::Script;
        // Keep the selected sub-tab valid for the current mode.
        let tab = self.fuzzer.tab;
        if script && !matches!(tab, Tab::Script | Tab::Results) {
            self.fuzzer.tab = Tab::Script;
        } else if !script && tab == Tab::Script {
            self.fuzzer.tab = Tab::Positions;
        }
        let results_badge = self.results_badge();
        ui.horizontal(|ui| {
            let f = &mut self.fuzzer;
            if script {
                ui.selectable_value(&mut f.tab, Tab::Script, RichText::new("Script").strong());
            } else {
                ui.selectable_value(
                    &mut f.tab,
                    Tab::Positions,
                    RichText::new("Positions").strong(),
                );
                ui.selectable_value(
                    &mut f.tab,
                    Tab::Payloads,
                    RichText::new("Payloads").strong(),
                );
                ui.selectable_value(
                    &mut f.tab,
                    Tab::Settings,
                    RichText::new("Settings").strong(),
                );
            }
            ui.selectable_value(&mut f.tab, Tab::Results, RichText::new("Results").strong());
            if let Some(badge) = results_badge {
                ui.label(RichText::new(badge).weak());
            }
        });
        ui.separator();
        if self.fuzzer.tab == Tab::Results {
            self.job_results(ui);
            return;
        }
        self.request_versions(ui);
        let tab = self.fuzzer.tab;
        crate::panes::Pane::right("intruder-config")
            .resizable(true)
            .default_size(400.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("intruder-config-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| match tab {
                        Tab::Positions => self.positions_config(ui),
                        Tab::Payloads => self.payloads_config(ui),
                        Tab::Settings => self.settings_config(ui),
                        Tab::Script => self.script_config(ui),
                        Tab::Results => {}
                    });
            });
        self.request_pane(ui);
    }

    /// The attack tab bar: one tab per attack, renamable (double-click or
    /// the context menu), closable (the × or the menu), and a **+** that
    /// opens a fresh attack.
    fn attack_bar(&mut self, ui: &mut egui::Ui) {
        let active = self.fuzzer.active;
        let n = self.fuzzer.attacks.len();
        let mut select = None;
        let mut close = None;
        let mut rename_start = None;
        let mut commit: Option<(usize, String)> = None;
        let mut cancel = None;
        let mut add = false;
        ui.horizontal_wrapped(|ui| {
            for i in 0..n {
                let a = &mut self.fuzzer.attacks[i];
                if let Some((draft, focus)) = a.renaming.as_mut() {
                    let edit = ui.add(
                        egui::TextEdit::singleline(draft)
                            .desired_width(crate::panes::z(70.0))
                            .id_salt(("attack-rename", a.id)),
                    );
                    if *focus {
                        edit.request_focus();
                        *focus = false;
                    }
                    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        cancel = Some(i);
                    } else if edit.lost_focus() {
                        if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            commit = Some((i, draft.clone()));
                        } else {
                            cancel = Some(i);
                        }
                    }
                    continue;
                }
                let tab = ui
                    .selectable_label(i == active, &a.name)
                    .on_hover_text("Double-click to rename; the × closes it");
                if tab.clicked() {
                    select = Some(i);
                }
                if tab.double_clicked() {
                    rename_start = Some(i);
                }
                tab.context_menu(|ui| {
                    if ui.button("Rename").clicked() {
                        rename_start = Some(i);
                        ui.close();
                    }
                    if ui
                        .add_enabled(n > 1, egui::Button::new("Close attack"))
                        .on_disabled_hover_text("The only attack cannot be closed")
                        .clicked()
                    {
                        close = Some(i);
                        ui.close();
                    }
                });
                if n > 1 && ui.small_button("×").on_hover_text("Close attack").clicked() {
                    close = Some(i);
                }
            }
            if ui.button("+").on_hover_text("New attack").clicked() {
                add = true;
            }
        });
        if let Some((i, draft)) = commit {
            let name = draft.trim();
            if !name.is_empty() {
                self.fuzzer.attacks[i].name = name.to_string();
            }
            self.fuzzer.attacks[i].renaming = None;
        } else if let Some(i) = cancel {
            self.fuzzer.attacks[i].renaming = None;
        }
        if let Some(i) = rename_start {
            let name = self.fuzzer.attacks[i].name.clone();
            self.fuzzer.attacks[i].renaming = Some((name, true));
        }
        if let Some(i) = select {
            self.fuzzer.active = i;
        }
        if let Some(i) = close {
            self.fuzzer.close_attack(i);
        }
        if add {
            self.fuzzer.add_attack();
        }
    }

    /// A short "running N / M" (or final count) for the Results sub-tab, or
    /// nothing when no job is selected.
    fn results_badge(&self) -> Option<String> {
        let id = self.fuzzer.selected_job?;
        let job = self.fuzzer.job.as_ref().filter(|j| j.id == id)?;
        Some(if is_live(&job.state) {
            format!("{} {} / {}", job.state, job.sent, job.total)
        } else {
            format!("{} {}", job.state, job.sent)
        })
    }

    /// The Repeater-style request-version bar (shown once a base is loaded).
    fn request_versions(&mut self, ui: &mut egui::Ui) {
        let f = self.fuzzer.cur_mut();
        if f.editor.bytes().is_empty() {
            return;
        }
        f.versions.ensure(f.editor.bytes());
        let modified = f.editor.is_modified();
        let cur = f.editor.bytes().to_vec();
        let mut load = None;
        match f.versions.show(ui, modified, "fuzz") {
            crate::versions::Act::None => {}
            crate::versions::Act::Switch(k) => load = f.versions.switch(&cur, k),
            crate::versions::Act::New => load = f.versions.new_version(&cur),
            crate::versions::Act::Delete(k) => {
                load = f.versions.delete(k).and_then(|d| d.restore);
            }
            crate::versions::Act::Back => load = f.versions.navigate(&cur, true),
            crate::versions::Act::Forward => load = f.versions.navigate(&cur, false),
            crate::versions::Act::Snapshot => f.versions.snapshot(&cur),
        }
        if let Some(b) = load {
            f.editor.set(b);
            f.preview = None;
        }
    }

    // ---- Setup ----------------------------------------------------------

    /// The left column of the setup sub-tabs: the request, its attack type,
    /// the insertion-point count, the markers, and Start / Preview.
    fn request_pane(&mut self, ui: &mut egui::Ui) {
        let positions = self.position_summary();
        let mode = self.fuzzer.cur().mode;
        let mut changed = false;

        // Row 1: request header, attack type, position count and the marker
        // buttons. Scoped so its `&mut` on the current attack is released
        // before the Start row (which borrows `self`).
        {
            let f = self.fuzzer.cur_mut();
            ui.horizontal_wrapped(|ui| {
                ui.strong("Request");
                match mode {
                    Mode::Fuzz => {
                        ui.label("· attack type");
                        egui::ComboBox::from_id_salt("fuzz-attack")
                            .selected_text(f.form.attack.replace('_', " "))
                            .show_ui(ui, |ui| {
                                for a in ATTACKS {
                                    changed |= ui
                                        .selectable_value(
                                            &mut f.form.attack,
                                            a.to_string(),
                                            a.replace('_', " "),
                                        )
                                        .changed();
                                }
                            })
                            .response
                            .on_hover_text(
                                "sniper: each point in turn, one set\nbattering ram: the same payload everywhere\npitchfork: sets in step, one per point\ncluster bomb: every combination",
                            );
                    }
                    Mode::Race => {
                        ui.label("· copies");
                        changed |= ui
                            .add_enabled(
                                !f.form.race_variants,
                                egui::TextEdit::singleline(&mut f.form.race_count)
                                    .desired_width(crate::panes::z(40.0)),
                            )
                            .changed();
                    }
                    Mode::Script => {
                        ui.label(RichText::new("· script drives the sending").weak());
                    }
                }
                ui.label(RichText::new(format!("· {positions}")).weak());

                // Marker buttons live on the attack-type line, in reach of the
                // selection being marked (Jurgen, 2026-12-19).
                ui.separator();
                let (start, end) = (f.form.marker_start.clone(), f.form.marker_end.clone());
                if ui
                    .add_enabled(
                        !start.is_empty()
                            && !end.is_empty()
                            && !(f.form.auto && mode == Mode::Fuzz),
                        egui::Button::new(format!("Mark {start}…{end}")),
                    )
                    .on_hover_text(
                        "Wrap the selection in insertion-point markers (its bytes become the default)",
                    )
                    .clicked()
                {
                    f.editor.wrap_selection(start.as_bytes(), end.as_bytes());
                    changed = true;
                }
                if ui
                    .button("Clear markers")
                    .on_hover_text("Remove every marker from the request")
                    .clicked()
                {
                    f.editor.remove_all(start.as_bytes());
                    if end != start {
                        f.editor.remove_all(end.as_bytes());
                    }
                    changed = true;
                }
                if f.form.auto && mode == Mode::Fuzz {
                    ui.label(RichText::new("· automatic points: markers are ignored").weak());
                }
            });
        }
        if changed {
            self.fuzzer.cur_mut().preview = None;
        }

        // Row 2: Start / Preview. Drawn *above* the request editor so it is
        // always visible — the editor below fills the rest of the pane, so
        // anything after it would be pushed off the bottom of the window.
        ui.horizontal(|ui| {
            let busy = self.fuzzer.cur().starting;
            if ui
                .add_enabled(
                    !busy,
                    egui::Button::new(
                        RichText::new(match mode {
                            Mode::Fuzz => "Start attack",
                            Mode::Race => "Race",
                            Mode::Script => "Run script",
                        })
                        .strong()
                        .color(GREEN),
                    ),
                )
                .on_hover_text(
                    "Every request goes through scope; out-of-scope ones are refused and counted",
                )
                .clicked()
            {
                self.start_job(false);
            }
            if ui
                .add_enabled(!busy, egui::Button::new("Preview (dry run)"))
                .on_hover_text("Check the job and count its requests; nothing is sent")
                .clicked()
            {
                self.start_job(true);
            }
            if busy {
                ui.spinner();
            }
        });
        if let Some(p) = &self.fuzzer.cur().preview {
            match p {
                Ok(j) => preview_text(ui, j),
                Err(e) => {
                    ui.label(RichText::new(e).color(RED));
                }
            }
        }
        ui.separator();

        // The request editor fills the remaining height.
        let f = self.fuzzer.cur_mut();
        if f.editor.show(ui) {
            f.preview = None;
        }
    }

    /// How the insertion points read in the Request header, e.g. "2 positions"
    /// or "automatic points".
    fn position_summary(&self) -> String {
        let f = self.fuzzer.cur();
        if f.form.auto && f.mode == Mode::Fuzz {
            return "automatic points".into();
        }
        let start = f.form.marker_start.as_bytes();
        let n = if start.is_empty() {
            0
        } else {
            f.editor
                .bytes()
                .windows(start.len())
                .filter(|w| *w == start)
                .count()
        };
        // In matched markers (start != end) each point opens and closes with
        // the start byte only when start == end; otherwise count openings.
        let n = if f.form.marker_start == f.form.marker_end {
            n / 2
        } else {
            n
        };
        format!("{n} position{}", if n == 1 { "" } else { "s" })
    }

    fn base_bar(&mut self, ui: &mut egui::Ui) {
        let mut load_session = None;
        let mut load_flow = None;
        ui.horizontal_wrapped(|ui| {
            let f = self.fuzzer.cur_mut();
            ui.radio_value(&mut f.mode, Mode::Fuzz, RichText::new("Fuzz").strong());
            ui.radio_value(&mut f.mode, Mode::Race, RichText::new("Race").strong())
                .on_hover_text("Send copies (or variants) so they arrive together: HTTP/1.1 last-byte sync, HTTP/2 single packet");
            ui.radio_value(&mut f.mode, Mode::Script, RichText::new("Script").strong())
                .on_hover_text("Turbo Intruder-style: a sandboxed JavaScript script drives the engine (queue, handleResponse)");
            ui.separator();
            ui.label("Base:");
            let current = f
                .session_pick
                .and_then(|id| self.sessions.iter().find(|s| s.id == id))
                .map(|s| s.name.clone())
                .unwrap_or_else(|| "replay session…".into());
            egui::ComboBox::from_id_salt("fuzz-session")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    for s in &self.sessions {
                        ui.selectable_value(&mut f.session_pick, Some(s.id), &s.name);
                    }
                });
            if ui
                .add_enabled(f.session_pick.is_some(), egui::Button::new("Load"))
                .clicked()
            {
                load_session = f.session_pick;
            }
            ui.label("or flow #");
            if f.flow_input.is_empty()
                && let Some(id) = self.selected_flow
            {
                f.flow_input = id.to_string();
            }
            ui.add(
                egui::TextEdit::singleline(&mut f.flow_input)
                    .id_salt("fuzz-flow")
                    .desired_width(crate::panes::z(60.0)),
            );
            let id = f.flow_input.trim().parse::<i64>().ok();
            if ui
                .add_enabled(id.is_some(), egui::Button::new("Load"))
                .clicked()
            {
                load_flow = id;
            }
            if !f.base_label.is_empty() {
                ui.label(RichText::new(format!("loaded: {}", f.base_label)).weak());
            }
        });
        ui.horizontal(|ui| {
            let f = &mut self.fuzzer.cur_mut().form;
            ui.label("Target");
            ui.add(
                egui::TextEdit::singleline(&mut f.url)
                    .id_salt("fuzz-url")
                    .desired_width(crate::panes::z(260.0))
                    .hint_text("https://host:port"),
            );
            ui.label("SNI");
            ui.add(
                egui::TextEdit::singleline(&mut f.sni)
                    .id_salt("fuzz-sni")
                    .desired_width(crate::panes::z(140.0))
                    .hint_text("the host"),
            );
            egui::ComboBox::from_id_salt("fuzz-version")
                .selected_text(f.http_version.clone())
                .show_ui(ui, |ui| {
                    for v in ["HTTP/1.1", "HTTP/1.0", "HTTP/2"] {
                        ui.selectable_value(&mut f.http_version, v.to_string(), v);
                    }
                });
        });
        if let Some(id) = load_session {
            self.backend.fuzz_base_from_session(id);
        }
        if let Some(id) = load_flow {
            self.backend.fuzz_base_from_flow(id);
        }
    }

    /// Positions sub-tab: how insertion points are chosen.
    fn positions_config(&mut self, ui: &mut egui::Ui) {
        let f = self.fuzzer.cur_mut();
        let mode = f.mode;
        let form = &mut f.form;
        let mut changed = false;
        ui.strong("Insertion points");
        ui.horizontal(|ui| {
            changed |= ui.radio_value(&mut form.auto, false, "Marked").changed();
            ui.add_enabled_ui(mode == Mode::Fuzz, |ui| {
                changed |= ui
                    .radio_value(&mut form.auto, true, "Automatic")
                    .on_hover_text("Query, form and JSON values, cookies, and optionally headers")
                    .changed();
            });
        });
        if form.auto && mode == Mode::Fuzz {
            ui.horizontal_wrapped(|ui| {
                for (k, on) in AUTO_KINDS.iter().zip(form.auto_kinds.iter_mut()) {
                    changed |= ui.checkbox(on, *k).changed();
                }
            });
        } else {
            ui.horizontal(|ui| {
                ui.label("Markers");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut form.marker_start)
                            .desired_width(crate::panes::z(40.0)),
                    )
                    .changed();
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut form.marker_end)
                            .desired_width(crate::panes::z(40.0)),
                    )
                    .changed();
            });
        }
        if mode == Mode::Race {
            ui.separator();
            ui.label(RichText::new("Set the number of copies in the Request header.").weak());
            changed |= ui
                .checkbox(
                    &mut form.race_variants,
                    "One request per payload of set 1 (in every marked point)",
                )
                .changed();
        }
        if changed {
            f.preview = None;
        }
    }

    /// Payloads sub-tab: the payload sets and their processing.
    fn payloads_config(&mut self, ui: &mut egui::Ui) {
        self.ensure_payload_library();
        let groups: Vec<(String, String)> = self
            .payload_library
            .groups
            .iter()
            .map(|g| (g.id.clone(), g.title.clone()))
            .collect();
        let f = self.fuzzer.cur_mut();
        let mode = f.mode;
        let form = &mut f.form;
        let mut changed = false;
        let show_sets = mode == Mode::Fuzz || form.race_variants;
        if !show_sets {
            ui.label(
                RichText::new(
                    "This race sends identical copies. Turn on \"One request per payload of \
                     set 1\" in Positions to vary them.",
                )
                .weak(),
            );
            return;
        }
        ui.strong("Payloads");
        let mut remove = None;
        let n = form.sets.len();
        for (i, s) in form.sets.iter_mut().enumerate() {
            ui.push_id(("set", i), |ui| {
                changed |= set_editor(ui, i, n, s, &mut remove, &groups);
            });
        }
        if let Some(i) = remove {
            form.sets.remove(i);
            changed = true;
        }
        if mode == Mode::Fuzz
            && ui
                .button("Add a payload set")
                .on_hover_text("Pitchfork and cluster bomb take one set per point (or one for all)")
                .clicked()
        {
            form.sets.push(SetForm::default());
            changed = true;
        }
        if changed {
            f.preview = None;
        }
    }

    /// Settings sub-tab: limits, grep, redirects and the rest of the knobs.
    fn settings_config(&mut self, ui: &mut egui::Ui) {
        let names = self.profiles.names();
        let pool_names = self.pools.names();
        let f = self.fuzzer.cur_mut();
        let mode = f.mode;
        let form = &mut f.form;
        let mut changed = false;
        let mut open_extract = false;
        ui.strong("Limits");
        egui::Grid::new("fuzz-limits")
            .num_columns(2)
            .show(ui, |ui| {
                let mut field = |ui: &mut egui::Ui, label: &str, v: &mut String, hint: &str| {
                    ui.label(label);
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(v)
                                .desired_width(crate::panes::z(80.0))
                                .hint_text(hint),
                        )
                        .changed();
                    ui.end_row();
                };
                if mode == Mode::Fuzz {
                    field(ui, "Concurrent", &mut form.concurrency, "4");
                    field(ui, "Requests / s", &mut form.rate, "10");
                    field(ui, "Max requests", &mut form.max_requests, "10000");
                }
                field(ui, "Timeout s", &mut form.timeout_s, "15");
                if mode == Mode::Fuzz {
                    field(ui, "Stop on status", &mut form.stop_status, "429, 503");
                    field(ui, "Stop at error %", &mut form.stop_error_pct, "");
                    field(ui, "Stop at time ms", &mut form.stop_time_ms, "");
                    field(ui, "Retries when throttled", &mut form.retries, "4");
                    field(ui, "Requests / s per endpoint", &mut form.endpoint_rate, "");
                    field(ui, "Stop after N throttled", &mut form.stop_throttled, "50");
                    ui.label("Adaptive speed");
                    changed |= ui
                        .checkbox(&mut form.adaptive, "")
                        .on_hover_text(
                            "Halve concurrency and rate when the server throttles, grow them \
                             back slowly while answers are good",
                        )
                        .changed();
                    ui.end_row();
                }
            });
        if mode == Mode::Fuzz {
            ui.separator();
            ui.strong("Grep (one per line)");
            changed |= ui
                .add(
                    egui::TextEdit::multiline(&mut form.grep)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .hint_text("error\nversion ([0-9.]+)"),
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut form.grep_regex,
                    "Regular expressions (group 1 is extracted)",
                )
                .changed();
            changed |= ui
                .checkbox(&mut form.grep_payloads, "Grep payloads (flag reflected)")
                .on_hover_text(
                    "Flag a result \"reflected\" when the payload (3+ bytes) shows up in its response",
                )
                .changed();
            if ui
                .button("Define extract…")
                .on_hover_text(
                    "Build a grep-extract regex by selecting the value in a sample response",
                )
                .clicked()
            {
                open_extract = true;
            }
            changed |= ui
                .checkbox(&mut form.recursive, "Recursive grep (payload chaining)")
                .on_hover_text(
                    "Run one request at a time: the first uses the seed, each next uses the \
                     extract of the previous response. Needs exactly one insertion point and no \
                     payload sets; max requests caps the chain.",
                )
                .changed();
            if form.recursive {
                ui.indent("recursive-grep", |ui| {
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut form.recursive_grep)
                                .desired_width(f32::INFINITY)
                                .hint_text(r#"next=([^"&]+)"#),
                        )
                        .on_hover_text("The rule whose extract feeds the next request")
                        .changed();
                    ui.horizontal(|ui| {
                        changed |= ui
                            .radio_value(&mut form.recursive_regex, true, "Regex (group 1)")
                            .changed();
                        changed |= ui
                            .radio_value(&mut form.recursive_regex, false, "Literal")
                            .changed();
                    });
                    ui.horizontal(|ui| {
                        ui.label("Seed");
                        changed |= ui
                            .add(
                                egui::TextEdit::singleline(&mut form.recursive_seed)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("first request's payload"),
                            )
                            .changed();
                    });
                });
            }
            ui.horizontal(|ui| {
                ui.label("Resource pool");
                let before = form.pool.clone();
                super::pools::pool_picker(ui, "fuzzer-pool", &mut form.pool, &pool_names);
                changed |= form.pool != before;
            });
            ui.horizontal(|ui| {
                ui.label("Follow redirects");
                for (value, label) in [
                    ("never", "Never"),
                    ("on_site", "Same host"),
                    ("in_scope", "In scope"),
                ] {
                    changed |= ui
                        .radio_value(&mut form.follow_redirects, value.to_string(), label)
                        .changed();
                }
            });
            ui.add_enabled_ui(form.follow_redirects != "never", |ui| {
                changed |= ui
                    .checkbox(&mut form.redirect_cookies, "Send cookies set on the way")
                    .on_hover_text(
                        "While following redirects, send the cookies each response sets on the \
                         later hops they apply to",
                    )
                    .changed();
            });
            changed |= ui
                .checkbox(
                    &mut form.baseline,
                    "Send the base request first (anomaly baseline)",
                )
                .changed();
        }
        changed |= ui
            .checkbox(&mut form.update_cl, "Update Content-Length (HTTP/1.x)")
            .changed();
        changed |= ui
            .checkbox(&mut form.transform, "Expand transform tags")
            .on_hover_text(
                "Expand <@tag>..</@tag> transform tags in every request after its payloads are placed, \
                 so a payload can sit inside tags, e.g. <@urlencode><@base64>§x§</@base64></@urlencode> \
                 (HTTP only; see the Transform view)",
            )
            .changed();
        if mode == Mode::Fuzz {
            changed |= ui
                .checkbox(
                    &mut form.ws,
                    "Fuzz a WebSocket message (the source flow is the captured handshake; the template is its last client message)",
                )
                .changed();
            if form.ws {
                ui.horizontal(|ui| {
                    ui.label("Reply settle (s)").on_hover_text(
                        "Quiet time to wait for the server's replies after the payload message",
                    );
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut form.ws_settle_s)
                                .desired_width(crate::panes::z(80.0))
                                .hint_text("1"),
                        )
                        .changed();
                });
            }
        }
        ui.horizontal(|ui| {
            ui.label("Session profile").on_hover_text(
                "Every request gets the profile's cookies and variables (after the payloads are placed); its macros run as configured (Sessions view)",
            );
            changed |= super::sessions::picker(ui, "fuzz-session-profile", &mut form.session_profile, &names);
        });
        ui.horizontal(|ui| {
            ui.label("Payload workflow").on_hover_text(
                "A saved workflow every payload goes through after the set's processors: `payload` in, its `output` is sent (it must not send; `oxytalon workflow list`)",
            );
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut form.payload_workflow)
                        .desired_width(crate::panes::z(160.0))
                        .hint_text("none"),
                )
                .changed();
        });
        if changed {
            f.preview = None;
        }
        if open_extract {
            self.fuzzer.extract.open = true;
        }
    }

    /// The Script tab: a starter menu, the code editor, and the few settings a
    /// script run honours (pool, timeout, session profile). The script itself
    /// sets concurrency, rate and the request cap through `engine({...})`.
    fn script_config(&mut self, ui: &mut egui::Ui) {
        let names = self.profiles.names();
        let pool_names = self.pools.names();
        let f = self.fuzzer.cur_mut();
        let mut changed = false;
        ui.horizontal(|ui| {
            ui.strong("Script");
            ui.menu_button("Starters ▾", |ui| {
                for (title, code) in STARTERS {
                    if ui.button(*title).clicked() {
                        f.script_code = (*code).to_string();
                        changed = true;
                        ui.close();
                    }
                }
            });
            ui.label(
                RichText::new("engine({concurrency, rate, maxRequests}) · queue(payload) · handleResponse(req, resp)")
                    .weak(),
            );
        });
        changed |= ui
            .add(
                egui::TextEdit::multiline(&mut f.script_code)
                    .code_editor()
                    .desired_rows(18)
                    .desired_width(f32::INFINITY)
                    .id_salt("script-code"),
            )
            .changed();
        ui.separator();
        ui.strong("Settings");
        ui.horizontal(|ui| {
            ui.label("Timeout s").on_hover_text("Per-request timeout");
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut f.form.timeout_s)
                        .desired_width(crate::panes::z(80.0))
                        .hint_text("15"),
                )
                .changed();
        });
        ui.horizontal(|ui| {
            ui.label("Resource pool");
            let before = f.form.pool.clone();
            super::pools::pool_picker(ui, "script-pool", &mut f.form.pool, &pool_names);
            changed |= f.form.pool != before;
        });
        ui.horizontal(|ui| {
            ui.label("Session profile").on_hover_text(
                "Every request the script sends gets the profile's cookies and variables; its macros run as configured (Sessions view)",
            );
            changed |= super::sessions::picker(
                ui,
                "script-session-profile",
                &mut f.form.session_profile,
                &names,
            );
        });
        if changed {
            f.preview = None;
        }
    }

    fn start_job(&mut self, dry_run: bool) {
        let f = self.fuzzer.cur_mut();
        let request = f.editor.bytes().to_vec();
        let built = match f.mode {
            Mode::Fuzz => f
                .form
                .fuzz_request(request, dry_run, &read_file)
                .map(|r| self.backend.start_fuzz(r)),
            Mode::Race => f
                .form
                .race_request(request, dry_run, &read_file)
                .map(|r| self.backend.start_race(r)),
            Mode::Script => f
                .script_request(request, dry_run)
                .map(|r| self.backend.start_script_attack(r)),
        };
        match built {
            Ok(()) => f.starting = true,
            Err(e) => f.preview = Some(Err(e)),
        }
    }

    // ---- Results --------------------------------------------------------

    fn job_results(&mut self, ui: &mut egui::Ui) {
        let Some(id) = self.fuzzer.selected_job else {
            ui.label(RichText::new("Start an attack, or open a job from the Dashboard.").weak());
            return;
        };
        let Some(job) = self.fuzzer.job.clone() else {
            ui.spinner();
            return;
        };
        self.job_header(ui, id, &job);
        ui.separator();
        self.results_filter(ui);
        let race = job.kind == "race";
        if self.fuzzer.show_clusters {
            self.kinds_panel(ui, id, &job);
            ui.separator();
        }
        let has_flow = self.fuzzer.selected_row.is_some();
        if has_flow {
            crate::panes::Pane::bottom("fuzz-flow")
                .resizable(true)
                .default_size(ui.available_height() * 0.45)
                .show(ui, |ui| {
                    // Fill the panel, so it keeps its size while the next
                    // result's flow loads (a smaller panel is stored as
                    // its new size).
                    ui.set_min_size(ui.available_size());
                    self.result_flow(ui)
                });
        }
        let cols = if race { RACE_COLS } else { FUZZ_COLS };
        if has_flow {
            crate::panes::rest(ui, "fuzz-flow", true, |ui| self.results_table(ui, cols));
        } else {
            self.results_table(ui, cols);
        }
    }

    fn job_header(&mut self, ui: &mut egui::Ui, id: i64, job: &pb::Job) {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("#{id} {} {}", job.kind, job.state))
                    .strong()
                    .monospace()
                    .color(job_color(&job.state)),
            );
            ui.label(RichText::new(format!("→ {}", job.target)).monospace());
            ui.label(
                RichText::new(format!(
                    "by {} · created {} UTC",
                    job.actor,
                    state::clock(job.created_ms)
                ))
                .weak(),
            );
            let live = is_live(&job.state);
            if job.state == "paused" {
                if ui.button("Resume").clicked() {
                    self.backend.control_job(id, "resume");
                }
            } else if ui
                .add_enabled(live && job.kind == "fuzz", egui::Button::new("Pause"))
                .clicked()
            {
                self.backend.control_job(id, "pause");
            }
            if ui
                .add_enabled(live, egui::Button::new(RichText::new("Cancel").color(RED)))
                .clicked()
            {
                self.backend.control_job(id, "cancel");
            }
            if job.kind == "fuzz"
                && !live
                && job.state != "done"
                && ui
                    .button("Continue")
                    .on_hover_text(
                        "Send the requests this job never tested (no result, throttled or \
                         unreachable); tested ones are not sent again",
                    )
                    .clicked()
            {
                self.backend.continue_fuzz(id);
            }
            if ui
                .button("Findings")
                .on_hover_text("Show only the findings this job found")
                .clicked()
            {
                self.findings_of_job(id);
            }
            if ui
                .add_enabled(!live, egui::Button::new("Remove"))
                .on_hover_text("Remove this job and its results; its flows stay in History")
                .on_disabled_hover_text("Cancel the job before removing it")
                .clicked()
            {
                self.backend.delete_jobs(vec![id], false);
            }
            if !job.request.is_empty()
                && ui
                    .button("Edit as new")
                    .on_hover_text("Load this job's request (points marked) into the setup")
                    .clicked()
            {
                let a = self.fuzzer.cur_mut();
                a.editor.set(job.request.clone());
                a.versions.clear();
                a.versions.ensure(&job.request);
                a.base_label = format!("job #{id}");
                if let Some((scheme_host, version)) = job.target.rsplit_once(' ') {
                    a.form.url = scheme_host.to_string();
                    a.form.http_version = version.to_string();
                }
                a.mode = match job.kind.as_str() {
                    "race" => Mode::Race,
                    "script_attack" => Mode::Script,
                    _ => Mode::Fuzz,
                };
                self.fuzzer.tab = if a.mode == Mode::Script {
                    Tab::Script
                } else {
                    Tab::Positions
                };
            }
        });
        let frac = if job.total > 0 {
            (job.sent + job.refused) as f32 / job.total as f32
        } else {
            0.0
        };
        ui.add(egui::ProgressBar::new(frac.min(1.0)).text(format!(
            "{} sent · {} refused by scope · {} errors · {} planned",
            job.sent, job.refused, job.errors, job.total
        )));
        if let Some(m) = &job.message {
            ui.label(RichText::new(m).color(if job.state == "done" {
                Color32::GRAY
            } else {
                AMBER
            }));
        }
        if let Some(s) = &job.summary_json {
            let v: serde_json::Value = serde_json::from_str(s).unwrap_or_default();
            let text = if job.kind == "race" {
                race_summary(&v, &self.fuzzer.results.rows)
            } else if let Some(b) = v.get("baseline") {
                format!("baseline: status {} · length {}", b["status"], b["length"])
            } else {
                String::new()
            };
            if !text.is_empty() {
                ui.label(RichText::new(text).monospace());
            }
            waf_report(ui, &v["waf"]);
        }
    }

    fn results_filter(&mut self, ui: &mut egui::Ui) {
        let mut apply = false;
        ui.horizontal(|ui| {
            let r = &mut self.fuzzer.results;
            ui.label("Filter");
            let t = ui.add(
                egui::TextEdit::singleline(&mut r.filter)
                    .id_salt("fuzz-filter")
                    .desired_width(crate::panes::z(320.0))
                    .hint_text("status>=500 AND resp.body~error"),
            );
            if t.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                apply = true;
            }
            apply |= ui.checkbox(&mut r.anomalies_only, "anomalies").changed();
            apply |= ui.checkbox(&mut r.matched_only, "grep matched").changed();
            apply |= ui
                .checkbox(&mut r.untested_only, "untested")
                .on_hover_text(
                    "Only requests that were never tested: throttled, unreachable or not sent \
                     (Continue sends the throttled and unreachable ones again)",
                )
                .changed();
            let f = &mut self.fuzzer;
            if ui
                .selectable_label(f.show_clusters, "Group by kind")
                .on_hover_text(
                    "Group the responses by kind (status and similar text, timestamps and \
                     tokens ignored) and compare each kind with the baseline: the rare kinds \
                     and slow responses are the ones to read",
                )
                .clicked()
            {
                f.show_clusters = !f.show_clusters;
                if f.show_clusters
                    && f.clusters.is_none()
                    && let Some(id) = f.selected_job
                {
                    f.clustering = true;
                    self.backend.cluster_job(id, f.cluster_similarity);
                }
            }
            let r = &mut self.fuzzer.results;
            apply |= ui.button("Apply").clicked();
            let shown = r.rows.len();
            ui.label(
                RichText::new(match r.total_matching {
                    Some(t) => format!("{shown} of {t}"),
                    None => format!("{shown} shown"),
                })
                .weak(),
            );
            if r.loading {
                ui.spinner();
            }
        });
        if let Some(e) = &self.fuzzer.results.filter_error {
            ui.label(RichText::new(e).color(RED));
        }
        if apply {
            self.requery();
        }
    }

    /// The job's responses grouped by kind: one row per kind, how it differs
    /// from the reference, examples to open, and the slow responses.
    fn kinds_panel(&mut self, ui: &mut egui::Ui, id: i64, job: &pb::Job) {
        let mut regroup = false;
        let mut pick: Option<serde_json::Value> = None;
        let f = &mut self.fuzzer;
        ui.horizontal(|ui| {
            ui.strong("Kinds of response");
            ui.label("similarity");
            ui.add(
                egui::DragValue::new(&mut f.cluster_similarity)
                    .range(0.3..=1.0)
                    .speed(0.01)
                    .fixed_decimals(2),
            )
            .on_hover_text(
                "Word similarity for the same kind: lower merges pages that reflect long \
                 payloads, 1 splits every different text",
            );
            regroup = ui
                .add_enabled(!f.clustering, egui::Button::new("Regroup"))
                .on_hover_text("Group again (also after the job sent more)")
                .clicked();
            if f.clustering {
                ui.spinner();
            }
            if let Some((_, c)) = &f.clusters {
                ui.label(
                    RichText::new(format!(
                        "{} response(s) in {} kind(s){}{}",
                        c["analyzed"],
                        c["clusters"].as_array().map_or(0, Vec::len),
                        c["reference"]
                            .as_u64()
                            .map_or(String::new(), |r| format!(", compared with result {r}")),
                        if is_live(&job.state) {
                            " · the job is still running"
                        } else {
                            ""
                        }
                    ))
                    .weak(),
                );
            }
        });
        if let Some(e) = &f.cluster_error {
            ui.label(RichText::new(e).color(RED));
        }
        let Some((_, c)) = f.clusters.as_ref().filter(|(j, _)| *j == id) else {
            if regroup {
                f.clustering = true;
                self.backend.cluster_job(id, f.cluster_similarity);
            }
            return;
        };
        let example_text = |e: &serde_json::Value| {
            let p: Vec<String> = e["payloads"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|p| {
                    p.as_str()
                        .map_or("·".into(), |s| s.chars().take(24).collect())
                })
                .collect();
            format!("#{} {}", e["seq"], p.join(" | "))
        };
        egui::ScrollArea::vertical()
            .id_salt("fuzz-kinds-scroll")
            .max_height(crate::panes::z(240.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("fuzz-kinds-grid")
                    .num_columns(8)
                    .striped(true)
                    .spacing([12.0, 3.0])
                    .show(ui, |ui| {
                        for h in [
                            "", "Kind", "Status", "Results", "Length", "Verdict", "Differs",
                            "Examples",
                        ] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for k in c["clusters"]
                            .as_array()
                            .map(Vec::as_slice)
                            .unwrap_or_default()
                        {
                            let v = &k["vs_reference"];
                            let reference = k["reference"].as_bool() == Some(true);
                            let verdict = if reference {
                                "reference"
                            } else {
                                v["verdict"].as_str().unwrap_or("-")
                            };
                            let color = match verdict {
                                "reference" => Color32::GRAY,
                                "different" => AMBER,
                                _ => BLUE,
                            };
                            ui.label(RichText::new("●").color(color));
                            let kind = ui.label(format!("{}", k["id"]));
                            if let Some(sum) = v["summary"].as_str() {
                                kind.on_hover_text(sum);
                            }
                            ui.label(
                                RichText::new(
                                    k["status"].as_u64().map_or("-".into(), |s| s.to_string()),
                                )
                                .monospace(),
                            );
                            ui.label(format!(
                                "{} ({:.0}%)",
                                k["members"].as_array().map_or(0, Vec::len),
                                k["share"].as_f64().unwrap_or(0.0) * 100.0
                            ));
                            let (lo, hi) = (k["length_min"].as_u64(), k["length_max"].as_u64());
                            ui.label(
                                RichText::new(if lo == hi {
                                    format!("{}", lo.unwrap_or(0))
                                } else {
                                    format!("{}-{}", lo.unwrap_or(0), hi.unwrap_or(0))
                                })
                                .monospace(),
                            );
                            ui.label(verdict);
                            ui.label(
                                v["differs"]
                                    .as_array()
                                    .map(Vec::as_slice)
                                    .unwrap_or_default()
                                    .iter()
                                    .filter_map(|d| d.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", "),
                            );
                            ui.horizontal(|ui| {
                                for e in k["examples"]
                                    .as_array()
                                    .map(Vec::as_slice)
                                    .unwrap_or_default()
                                {
                                    if ui
                                        .link(RichText::new(example_text(e)).monospace())
                                        .on_hover_text("Show this result's request and response")
                                        .clicked()
                                    {
                                        pick = Some(e.clone());
                                    }
                                }
                            });
                            ui.end_row();
                        }
                    });
                let slow = c["slow"].as_array().map(Vec::as_slice).unwrap_or_default();
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Slow").strong());
                    match (c["median_ms"].as_i64(), slow.is_empty()) {
                        (None, _) => {
                            ui.label(RichText::new("too few timed responses").weak());
                        }
                        (Some(m), true) => {
                            ui.label(RichText::new(format!("none (median {m} ms)")).weak());
                        }
                        (Some(m), false) => {
                            ui.label(format!("median {m} ms;"));
                            for e in slow {
                                ui.label(RichText::new("●").color(AMBER));
                                if ui
                                    .link(
                                        RichText::new(format!(
                                            "{} ({} ms)",
                                            example_text(e),
                                            e["time_ms"]
                                        ))
                                        .monospace(),
                                    )
                                    .clicked()
                                {
                                    pick = Some(e.clone());
                                }
                            }
                        }
                    }
                });
            });
        if regroup {
            f.clustering = true;
            self.backend.cluster_job(id, f.cluster_similarity);
        }
        if let Some(e) = pick {
            let row = pb::JobResult {
                seq: e["seq"].as_u64().unwrap_or(0),
                flow_id: e["flow_id"].as_i64(),
                payloads: e["payloads"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                    .iter()
                    .map(|p| pb::OptionalText {
                        value: p.as_str().map(str::to_string),
                    })
                    .collect(),
                time_ms: e["time_ms"].as_i64(),
                ..Default::default()
            };
            let f = &mut self.fuzzer;
            f.selected_row = Some(row.seq);
            f.flow = None;
            f.flow_view.select();
            if let Some(fid) = row.flow_id {
                self.backend
                    .get_flow(fid, 0, VIEW_BYTES, FlowPurpose::JobResult);
            }
            self.fuzzer.cluster_pick = Some(row);
        }
    }

    fn results_table(&mut self, ui: &mut egui::Ui, cols: &[Col]) {
        // Header: sortable columns re-query the daemon.
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), row_h()), Sense::hover());
        let widths: Vec<f32> = cols
            .iter()
            .map(|c| crate::panes::z(self.fuzzer.col_width(*c)))
            .collect();
        // The rows scroll sideways under the header: follow them (last
        // frame's offset).
        let offset_key = ui.scope_id().with("fuzz-results-x");
        let offset_x = ui
            .ctx()
            .data(|d| d.get_temp::<f32>(offset_key))
            .unwrap_or(0.0);
        let mut x = rect.left() - offset_x;
        let mut sort = None;
        for (n, c) in cols.iter().enumerate() {
            let full =
                Rect::from_min_size(egui::pos2(x, rect.top()), Vec2::new(widths[n], row_h()));
            x += widths[n];
            // The part of the cell in view.
            let cellr = full.intersect(rect);
            if full.right() + 3.0 < rect.left() || full.left() > rect.right() {
                continue;
            }
            let r = &self.fuzzer.results;
            let arrow = match c.sort() {
                Some(k) if k == r.sort => {
                    if r.descending {
                        " ▼"
                    } else {
                        " ▲"
                    }
                }
                _ => "",
            };
            let resp = ui.interact(
                cellr,
                ui.scope_id().with(("fuzz-col", c.title())),
                Sense::click(),
            );
            ui.painter().with_clip_rect(cellr).text(
                full.left_center() + Vec2::new(6.0, 0.0),
                Align2::LEFT_CENTER,
                format!("{}{arrow}", c.title()),
                crate::fonts::body(13.0),
                ui.visuals().strong_text_color(),
            );
            if let Some(k) = c.sort()
                && resp
                    .on_hover_text("Sort (the daemon sorts; click again to reverse)")
                    .clicked()
            {
                sort = Some(k);
            }
            // Drag the right edge to resize; double-click it for the default.
            let handle =
                Rect::from_x_y_ranges(full.right() - 3.0..=full.right() + 3.0, full.y_range())
                    .intersect(rect);
            if !handle.is_positive() {
                continue;
            }
            let h = ui
                .interact(
                    handle,
                    ui.scope_id().with(("fuzz-col-resize", c.title())),
                    Sense::click_and_drag(),
                )
                .on_hover_cursor(egui::CursorIcon::ResizeColumn)
                .on_hover_text("Drag to resize, double-click for the default width");
            if h.drag_started() {
                self.fuzzer.resize_from = self.fuzzer.col_width(*c);
            }
            if h.dragged()
                && let (Some(origin), Some(pos)) = (
                    ui.input(|inp| inp.pointer.press_origin()),
                    h.interact_pointer_pos(),
                )
            {
                let from = self.fuzzer.resize_from;
                // Stored at 100%: the drag is divided by the pane's zoom.
                let by = (pos.x - origin.x) / crate::panes::scale();
                self.fuzzer.set_col_width(*c, from + by);
            }
            if h.double_clicked() {
                self.fuzzer.reset_col_width(*c);
            }
            ui.painter().with_clip_rect(rect).vline(
                full.right(),
                full.y_range(),
                ui.visuals().widgets.noninteractive.bg_stroke,
            );
        }
        if let Some(k) = sort {
            let r = &mut self.fuzzer.results;
            if r.sort == k {
                r.descending = !r.descending;
            } else {
                r.sort = k.to_string();
                r.descending = k != "seq";
            }
            self.requery();
        }
        let total = self.fuzzer.results.rows.len();
        if total == 0 {
            ui.add_space(crate::panes::z(8.0));
            ui.label(
                RichText::new(if self.fuzzer.results.loading {
                    "Loading…"
                } else {
                    "No results (yet)."
                })
                .weak(),
            );
            return;
        }
        let keys = crate::nav::ListNav::begin(
            ui,
            0..self.fuzzer.results.rows.len(),
            self.fuzzer
                .selected_row
                .and_then(|s| self.fuzzer.results.rows.iter().position(|r| r.seq == s)),
        );
        let mut clicked = keys.pick.map(|i| {
            let r = &self.fuzzer.results.rows[i];
            (r.seq, r.flow_id)
        });
        let mut want_more = false;
        let rows_keep = crate::panes::rows(ui, "results", row_h());
        let mut area = rows_keep.area(
            egui::ScrollArea::both()
                .id_salt("fuzz-results")
                .auto_shrink(false),
        );
        if let Some(y) = keys.index.and_then(|i| {
            let total = row_h() + ui.spacing().item_spacing.y;
            crate::nav::reveal(rows_keep.offset, ui.available_height(), i, total)
        }) {
            area = area.vertical_scroll_offset(y);
        }
        let out = area.show_rows(ui, row_h(), total, |ui, range| {
            want_more = range.end + 50 >= total;
            let text_color = ui.visuals().text_color();
            let width: f32 = widths.iter().sum();
            for i in range {
                let row = &self.fuzzer.results.rows[i];
                let (rect, resp) = ui.allocate_exact_size(
                    Vec2::new(width.max(ui.available_width()), row_h()),
                    Sense::click(),
                );
                let painter = ui.painter();
                if Some(row.seq) == self.fuzzer.selected_row {
                    painter.rect_filled(rect, 0.0, ui.visuals().selection.bg_fill);
                } else if resp.hovered() {
                    painter.rect_filled(rect, 0.0, ui.visuals().widgets.hovered.weak_bg_fill);
                } else if !row.anomalies.is_empty() {
                    painter.rect_filled(
                        rect,
                        0.0,
                        Color32::from_rgba_unmultiplied(230, 170, 60, 30),
                    );
                } else if i % 2 == 1 {
                    painter.rect_filled(rect, 0.0, ui.visuals().faint_bg_color);
                }
                if resp.clicked() {
                    clicked = Some((row.seq, row.flow_id));
                }
                let t = timing(row);
                let mut x = rect.left();
                for (c, w) in cols.iter().zip(&widths) {
                    let cellr =
                        Rect::from_min_size(egui::pos2(x, rect.top()), Vec2::new(w - 4.0, row_h()));
                    let color = match c {
                        Col::Status if row.refused => RED,
                        Col::Status if untested(row) => AMBER,
                        Col::Status => status_color(row.status, row.error.is_some(), text_color),
                        Col::Hints => AMBER,
                        Col::Error => RED,
                        Col::Matches => BLUE,
                        _ => text_color,
                    };
                    painter.with_clip_rect(cellr).text(
                        cellr.left_center() + Vec2::new(6.0, 0.0),
                        Align2::LEFT_CENTER,
                        c.cell(row, t),
                        crate::fonts::code(12.5),
                        color,
                    );
                    x += w;
                }
            }
        });
        rows_keep.shown(ui, out.state.clamped_offset().y);
        let scrolled = out.state.clamped_offset().x;
        if (scrolled - offset_x).abs() > 0.1 {
            ui.ctx().data_mut(|d| d.insert_temp(offset_key, scrolled));
            ui.ctx().request_repaint();
        }
        if want_more && let Some((at, req)) = self.fuzzer.results.more() {
            self.ask_results(at, req);
        }
        if let Some((seq, flow)) = clicked {
            let f = &mut self.fuzzer;
            f.selected_row = Some(seq);
            f.flow = None;
            f.flow_view.select();
            if let Some(id) = flow {
                self.backend
                    .get_flow(id, 0, VIEW_BYTES, FlowPurpose::JobResult);
            }
        }
    }

    fn result_flow(&mut self, ui: &mut egui::Ui) {
        let Some(seq) = self.fuzzer.selected_row else {
            return;
        };
        let row = self
            .fuzzer
            .results
            .rows
            .iter()
            .chain(self.fuzzer.cluster_pick.as_ref())
            .find(|r| r.seq == seq)
            .cloned();
        let Some(row) = row else { return };
        let mut open = None;
        let mut save = None;
        ui.horizontal(|ui| {
            ui.strong(format!("Result {seq}"));
            ui.label(RichText::new(payload_text(&row)).monospace());
            match row.flow_id {
                Some(fid) => {
                    if ui
                        .link(format!("flow #{fid}"))
                        .on_hover_text("Open in History")
                        .clicked()
                    {
                        open = Some(fid);
                    }
                }
                None if row.refused => {
                    ui.label(RichText::new("refused by scope: never sent, no flow").color(RED));
                }
                None => {
                    ui.label(
                        RichText::new(row.error.clone().unwrap_or_else(|| "no flow".into()))
                            .color(RED),
                    );
                }
            }
            if let Some(job) = self.fuzzer.selected_job
                && ui
                    .small_button("Save to Organizer…")
                    .on_hover_text("File this result as evidence: a collection, tags, a note")
                    .clicked()
            {
                save = Some(super::organizer::SaveTarget::Result { job, seq });
            }
            if let Some(job) = self.fuzzer.selected_job
                && row.flow_id.is_some()
            {
                self.workflow_run_submenu(ui, super::workflow_menu::Target::Result { job, seq });
            }
            if ui.small_button("Close").clicked() {
                self.fuzzer.selected_row = None;
            }
        });
        if row.flow_id.is_some() {
            match self.fuzzer.flow.clone() {
                None => {
                    ui.spinner();
                }
                Some(fl) => {
                    let browser = self.render_browser();
                    let actions = self.flow_message_actions();
                    self.fuzzer.flow_view.set_actions(actions);
                    let shown = self.fuzzer.flow_view.show(
                        ui,
                        &fl,
                        &mut self.config.message_layout,
                        &mut self.config.inspector_hidden,
                        super::render_view::RenderEnv {
                            backend: &self.backend,
                            browser: browser.as_deref(),
                            daemon_is_local: self
                                .project
                                .as_ref()
                                .is_some_and(|e| e.local_project().is_some()),
                            scripts: &mut self.config.render_scripts,
                            resources: &mut self.config.render_resources,
                            grpc: self.modules.shows("api"),
                            location: "fuzzer",
                            panes_gen: self.panes_gen,
                            offers: super::sent_by::Offers::of(&self.modules),
                        },
                    );
                    if shown.settings_changed {
                        self.save_config();
                    }
                    if let Some(a) = shown.action {
                        self.flow_message_action(&fl, a);
                    }
                    self.open_code(shown.code);
                    if let Some(off) = shown.nav {
                        self.fuzzer.flow_view.offset = off;
                        self.backend
                            .get_flow(fl.id, off, VIEW_BYTES, FlowPurpose::JobResult);
                    }
                }
            }
        }
        if let Some(t) = save {
            self.organizer_save_form(t);
        }
        if let Some(id) = open {
            self.open_in_history(id);
        }
    }
}

/// One payload set's editor; true when something changed.
fn set_editor(
    ui: &mut egui::Ui,
    i: usize,
    n: usize,
    s: &mut SetForm,
    remove: &mut Option<usize>,
    groups: &[(String, String)],
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("Set {}", i + 1)).strong());
        changed |= ui.radio_value(&mut s.kind, SetKind::List, "List").changed();
        changed |= ui
            .radio_value(&mut s.kind, SetKind::Range, "Numbers")
            .changed();
        changed |= ui.radio_value(&mut s.kind, SetKind::File, "File").changed();
        changed |= ui
            .radio_value(&mut s.kind, SetKind::Library, "Library")
            .on_hover_text("A built-in payload group (xss, sqli, ...) or an extension's payloads")
            .changed();
        changed |= ui
            .radio_value(&mut s.kind, SetKind::Copy, "Copy")
            .on_hover_text("Reuse the payload placed at another insertion point")
            .changed();
        if n > 1 && ui.small_button("Remove").clicked() {
            *remove = Some(i);
        }
    });
    match s.kind {
        SetKind::List => {
            changed |= ui
                .add(
                    egui::TextEdit::multiline(&mut s.list)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text("one payload per line"),
                )
                .changed();
            ui.label(RichText::new(format!("{} payloads", lines(s.list.as_bytes()).len())).weak());
        }
        SetKind::Range => {
            ui.horizontal(|ui| {
                for (label, v) in [
                    ("from", &mut s.from),
                    ("to", &mut s.to),
                    ("step", &mut s.step),
                    ("width", &mut s.width),
                ] {
                    ui.label(label);
                    changed |= ui
                        .add(egui::TextEdit::singleline(v).desired_width(crate::panes::z(56.0)))
                        .changed();
                }
                changed |= ui
                    .checkbox(&mut s.hex, "hex")
                    .on_hover_text("Write the numbers in lower-case hex")
                    .changed();
            });
        }
        SetKind::File => {
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut s.file)
                        .desired_width(f32::INFINITY)
                        .hint_text(
                            "/path/to/wordlist.txt (read by this app, one payload per line)",
                        ),
                )
                .changed();
        }
        SetKind::Library => {
            ui.horizontal(|ui| {
                ui.label("Group");
                let current = groups
                    .iter()
                    .find(|(id, _)| id == &s.group)
                    .map(|(_, t)| t.as_str())
                    .unwrap_or(if s.group.is_empty() {
                        "choose…"
                    } else {
                        &s.group
                    });
                egui::ComboBox::from_id_salt(("payload-group", i))
                    .selected_text(current)
                    .show_ui(ui, |ui| {
                        for (id, title) in groups {
                            if ui
                                .selectable_label(&s.group == id, title)
                                .on_hover_text(id.as_str())
                                .clicked()
                            {
                                s.group = id.clone();
                                changed = true;
                            }
                        }
                    });
            });
            if groups.is_empty() {
                ui.label(
                    RichText::new("No payload groups loaded yet (connect to the daemon).").weak(),
                );
            }
        }
        SetKind::Copy => {
            ui.horizontal(|ui| {
                ui.label("Copy point");
                changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut s.copy_point)
                            .desired_width(crate::panes::z(56.0)),
                    )
                    .changed();
                ui.label(
                    RichText::new("0-based; needs pitchfork or cluster bomb, one set per point")
                        .weak(),
                );
            });
        }
    }
    ui.horizontal(|ui| {
        ui.label("Process");
        changed |= ui
            .add(
                egui::TextEdit::singleline(&mut s.processors)
                    .desired_width(f32::INFINITY)
                    .hint_text("url, base64, hex, upper, lower, prefix:X, suffix:X"),
            )
            .on_hover_text("Applied in order, separated by commas")
            .changed();
    });
    changed
}

fn preview_text(ui: &mut egui::Ui, j: &pb::Job) {
    let v: serde_json::Value = serde_json::from_str(&j.config_json).unwrap_or_default();
    let points: Vec<String> = v["points"]
        .as_array()
        .map(|ps| {
            ps.iter()
                .map(|p| {
                    format!(
                        "{}={}",
                        p["name"].as_str().unwrap_or("?"),
                        p["default"].as_str().unwrap_or("")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mut text = format!("Preview: {} request(s) to {}", j.total, j.target);
    if v["capped"].as_bool() == Some(true) {
        text.push_str(&format!(
            " (capped from {})",
            v["attack_requests"].as_u64().unwrap_or_default()
        ));
    }
    ui.label(RichText::new(text).strong().color(GREEN));
    if !points.is_empty() {
        ui.label(RichText::new(format!("points: {}", points.join(", "))).monospace());
    }
}

/// The race's timing: how the final bytes left, and how the responses came back.
fn race_summary(v: &serde_json::Value, rows: &[pb::JobResult]) -> String {
    let mut text = format!(
        "{} · release spread {} µs",
        match v["mode"].as_str() {
            Some("single_packet") => "HTTP/2 single packet",
            Some("last_byte") => "HTTP/1.1 last-byte sync",
            Some(m) => m,
            None => "?",
        },
        v["release_spread_us"],
    );
    // HTTP/2 only: how the final frames left.
    if let Some(w) = v["final_writes"].as_u64() {
        text.push_str(&format!(
            " · final frames in {w} write(s) ({} bytes)",
            v["final_bytes"]
        ));
    }
    if v["presend_complete"].as_bool() == Some(false) {
        text.push_str(" · pre-send incomplete");
    }
    let ttfb: Vec<i64> = rows.iter().filter_map(|r| timing(r).ttfb_us).collect();
    if let (Some(min), Some(max)) = (ttfb.iter().min(), ttfb.iter().max()) {
        text.push_str(&format!(" · first response bytes within {} µs", max - min));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untested_checks_of_a_scan_are_listed() {
        assert!(untested_rows(&serde_json::Value::Null).is_empty());
        let rows = untested_rows(&serde_json::json!({ "untested": [
            { "rule": "active/x", "target": "GET /a", "point": "query:id", "tested": "no", "reason": "403" },
            { "rule": "active/y", "target": "GET /a", "point": null, "tested": "partly", "reason": "429" },
        ]}));
        assert_eq!(rows[0].0, "not tested: active/x on GET /a (query:id)");
        assert_eq!(
            rows[1],
            ("partly tested: active/y on GET /a (-)".into(), "429".into())
        );
    }

    fn no_files(_: &str) -> std::io::Result<Vec<u8>> {
        Err(std::io::Error::other("no files here"))
    }

    fn form() -> Form {
        Form {
            url: "https://example.test:8443".into(),
            ..Form::default()
        }
    }

    #[test]
    fn a_fuzz_form_becomes_one_request() {
        let mut f = form();
        f.attack = "cluster_bomb".into();
        f.sets[0].list = "a\r\nb\n\nc\n".into();
        f.sets[0].processors = "url, prefix:x ".into();
        f.sets.push(SetForm {
            kind: SetKind::Range,
            from: "1".into(),
            to: "9".into(),
            step: "2".into(),
            width: "3".into(),
            ..SetForm::default()
        });
        f.stop_status = "429, 503".into();
        f.stop_error_pct = "50".into();
        f.timeout_s = "2.5".into();
        f.grep = "error\n\nversion ([0-9]+)\n".into();
        f.grep_regex = true;
        let r = f
            .fuzz_request(b"GET /\xc2\xa7a\xc2\xa7".to_vec(), true, &no_files)
            .unwrap();
        let Some(pb::job_source::Source::Raw(raw)) = r.source.unwrap().source else {
            panic!("raw source")
        };
        assert_eq!(raw.url, "https://example.test:8443");
        assert_eq!(raw.request, b"GET /\xc2\xa7a\xc2\xa7");
        assert_eq!(raw.sni, None);
        assert_eq!(r.marker_start, "§".as_bytes());
        assert!(!r.auto_points && r.auto_kinds.is_empty());
        assert_eq!(r.attack, "cluster_bomb");
        let Some(pb::payload_source::Source::List(l)) = &r.sets[0].sources[0].source else {
            panic!("list")
        };
        // Lines keep empty ones in the middle, lose CR and the final newline.
        assert_eq!(
            l.items,
            [b"a".to_vec(), b"b".to_vec(), vec![], b"c".to_vec()]
        );
        assert_eq!(r.sets[0].processors, ["url", "prefix:x"]);
        assert_eq!(
            r.sets[1].sources[0].source,
            Some(pb::payload_source::Source::Numbers(pb::NumberRange {
                from: 1,
                to: 9,
                step: 2,
                width: 3,
                hex: false
            }))
        );
        let l = r.limits.unwrap();
        assert_eq!(
            (l.concurrency, l.rate_per_s, l.max_requests),
            (4, 10.0, 10_000)
        );
        assert_eq!(l.timeout_ms, 2500);
        assert_eq!(l.stop_on_status, [429, 503]);
        assert_eq!(l.stop_error_rate, Some(0.5));
        assert_eq!(l.stop_time_ms, None);
        assert_eq!(r.grep.len(), 2);
        assert!(r.grep.iter().all(|g| g.regex));
        // Content-Length updates are opt-in, as in the CLI.
        assert!(r.dry_run && r.baseline && !r.update_content_length);
    }

    #[test]
    fn a_copy_set_becomes_a_copy_point() {
        let mut f = form();
        f.attack = "pitchfork".into();
        f.sets[0].list = "a\nb".into();
        f.sets.push(SetForm {
            kind: SetKind::Copy,
            copy_point: "0".into(),
            processors: "upper".into(),
            ..SetForm::default()
        });
        let r = f
            .fuzz_request(
                b"GET /?a=\xc2\xa7a\xc2\xa7&b=\xc2\xa7b\xc2\xa7".to_vec(),
                false,
                &no_files,
            )
            .unwrap();
        assert!(r.sets[1].sources.is_empty());
        assert_eq!(r.sets[1].copy_point, Some(0));
        assert_eq!(r.sets[1].processors, ["upper"]);
        // A copy set without a point is rejected.
        f.sets[1].copy_point = " ".into();
        assert!(
            f.fuzz_request(
                b"GET /?a=\xc2\xa7a\xc2\xa7&b=\xc2\xa7b\xc2\xa7".to_vec(),
                false,
                &no_files
            )
            .is_err()
        );
    }

    #[test]
    fn recursive_grep_rides_the_request() {
        let mut f = form();
        // Off: no rule travels even with a pattern typed.
        f.recursive_grep = "next=([0-9]+)".into();
        f.recursive_seed = "0".into();
        let off = f
            .fuzz_request(b"GET /?p=\xc2\xa7x\xc2\xa7".to_vec(), false, &no_files)
            .unwrap();
        assert!(off.recursive_grep.is_none());
        // On: the rule and seed ride along.
        f.recursive = true;
        f.recursive_regex = true;
        let on = f
            .fuzz_request(b"GET /?p=\xc2\xa7x\xc2\xa7".to_vec(), false, &no_files)
            .unwrap();
        let rg = on.recursive_grep.unwrap();
        assert_eq!(rg.pattern, "next=([0-9]+)");
        assert!(rg.regex);
        assert_eq!(on.recursive_seed, b"0");
    }

    #[test]
    fn automatic_points_send_the_chosen_kinds() {
        let mut f = form();
        f.auto = true;
        f.auto_kinds = [true, false, true, false, true];
        f.sets[0].list = "x".into();
        let r = f
            .fuzz_request(b"GET /?a=1".to_vec(), false, &no_files)
            .unwrap();
        assert!(r.auto_points);
        assert_eq!(r.auto_kinds, ["query", "json", "header"]);
    }

    #[test]
    fn bad_forms_say_why() {
        let mut f = Form::default();
        assert!(
            f.fuzz_request(b"GET /".to_vec(), true, &no_files)
                .unwrap_err()
                .contains("target")
        );
        f.url = "http://h".into();
        f.concurrency = "four".into();
        assert!(
            f.fuzz_request(b"GET /".to_vec(), true, &no_files)
                .unwrap_err()
                .contains("concurrency")
        );
        f.concurrency.clear();
        f.sets[0].kind = SetKind::File;
        f.sets[0].file = "/nowhere".into();
        let e = f
            .fuzz_request(b"GET /".to_vec(), true, &no_files)
            .unwrap_err();
        assert!(e.contains("set 1") && e.contains("/nowhere"), "{e}");
        let read = |p: &str| {
            assert_eq!(p, "/nowhere");
            Ok(b"one\ntwo\n".to_vec())
        };
        let r = f.fuzz_request(b"GET /".to_vec(), true, &read).unwrap();
        // Empty limits mean the daemon's defaults.
        assert_eq!(r.limits.unwrap().concurrency, 0);
        let Some(pb::payload_source::Source::List(l)) = &r.sets[0].sources[0].source else {
            panic!("list")
        };
        assert_eq!(l.items.len(), 2);
    }

    #[test]
    fn race_forms() {
        let mut f = form();
        f.race_count = "20".into();
        let r = f
            .race_request(b"POST /redeem".to_vec(), false, &no_files)
            .unwrap();
        assert_eq!(
            (r.count, r.variants.is_none(), r.timeout_ms),
            (20, true, 15_000)
        );
        f.race_variants = true;
        f.sets[0].list = "A\nB".into();
        let r = f
            .race_request(b"POST /redeem".to_vec(), false, &no_files)
            .unwrap();
        assert_eq!(r.variants.unwrap().sources.len(), 1);
    }

    #[test]
    fn script_forms() {
        let mut a = Attack::new(0);
        a.form.url = "https://example.test:8443".into();
        a.form.pool = "  ".into();
        // A fresh attack carries a starter script and a 15 s default timeout.
        let r = a.script_request(b"GET /x".to_vec(), true).unwrap();
        assert!(r.dry_run);
        assert!(r.code.contains("engine("));
        assert_eq!(r.timeout_ms, 15_000);
        assert!(r.pool.is_none(), "blank pool is dropped");
        assert!(r.session_profile.is_none());
        assert!(matches!(
            r.source.unwrap().source,
            Some(pb::job_source::Source::Raw(_))
        ));
        // An empty script is refused before anything is sent.
        a.script_code = "   \n".into();
        assert!(a.script_request(b"GET /x".to_vec(), false).is_err());
    }

    fn page(seqs: &[u64]) -> pb::ListJobResultsReply {
        pb::ListJobResultsReply {
            results: seqs
                .iter()
                .map(|s| pb::JobResult {
                    seq: *s,
                    ..Default::default()
                })
                .collect(),
            total_matching: Some(1200),
        }
    }

    #[test]
    fn results_page_refresh_and_drop_stale_replies() {
        let mut r = Results {
            sort: "seq".into(),
            ..Default::default()
        };
        let (a, req) = r.reset(Some(7)).unwrap();
        assert_eq!((req.job_id, req.offset, req.limit), (7, 0, PAGE));
        // Nothing more is asked while a page is loading.
        assert!(r.more().is_none());
        assert!(r.refresh().is_none());
        assert!(r.stale);
        let full: Vec<u64> = (0..u64::from(PAGE)).collect();
        assert!(r.on_page(a, PAGE, page(&full)));
        assert!(!r.complete);
        let (b, req) = r.more().unwrap();
        assert_eq!(req.offset, u64::from(PAGE));
        // A new sort makes the pending page stale: it is dropped.
        r.sort = "status".into();
        let (c, req) = r.reset(Some(7)).unwrap();
        assert_eq!(req.sort, "status");
        assert!(!r.on_page(b, PAGE, page(&[999])));
        assert!(r.rows.is_empty());
        assert!(r.on_page(c, PAGE, page(&[1, 2])));
        assert!(r.complete);
        assert!(r.more().is_none());
        // A refresh re-reads what is shown, from the start.
        let (d, req) = r.refresh().unwrap();
        assert_eq!((req.offset, req.limit), (0, PAGE));
        assert!(r.on_page(d, PAGE, page(&[1, 2, 3])));
        assert_eq!(r.rows.len(), 3);
        assert_eq!(r.total_matching, Some(1200));
        // Another job's page is ignored.
        let other = ResultsRequest { job: 8, ..d };
        assert!(!r.on_page(other, PAGE, page(&[5])));
    }

    #[test]
    fn race_timing_is_read_from_results() {
        let r = pb::JobResult {
            extra_json: Some(r#"{"release_offset_us":3,"ttfb_us":250,"done_us":400}"#.into()),
            ..Default::default()
        };
        assert_eq!(
            timing(&r),
            Timing {
                release_offset_us: Some(3),
                ttfb_us: Some(250),
                done_us: Some(400)
            }
        );
        let s = race_summary(
            &serde_json::json!({"mode":"single_packet","release_spread_us":0,"final_writes":1,"final_bytes":90,"presend_complete":true}),
            &[
                r.clone(),
                pb::JobResult {
                    extra_json: Some(r#"{"ttfb_us":290}"#.into()),
                    ..r
                },
            ],
        );
        assert!(
            s.contains("single packet")
                && s.contains("in 1 write(s)")
                && s.contains("within 40 µs"),
            "{s}"
        );
    }

    #[test]
    fn older_jobs_keep_every_job_in_reach() {
        let page = crate::client::JOBS_PAGE as i64;
        let ids = |r: std::ops::RangeInclusive<i64>| -> Vec<pb::Job> {
            r.rev()
                .map(|id| pb::Job {
                    id,
                    ..Default::default()
                })
                .collect()
        };
        let of = |v: &[pb::Job]| v.iter().map(|j| j.id).collect::<Vec<_>>();
        let mut older = Vec::new();
        // A full newest page: there may be older jobs.
        let first = ids(101..=100 + page);
        assert!(!keep_pushed_out(&mut older, Vec::new(), &first));
        assert!(older.is_empty());
        // Load older pages until a short one ends it.
        // A full older page may have more behind it; a short one ends it.
        assert!(!add_older(&mut Vec::new(), &[], ids(1..=page)));
        assert!(add_older(&mut older, &first, ids(1..=100)));
        assert_eq!(older.len(), 100);
        assert_eq!(older[0].id, 100);
        // Ten new jobs push ten out of the newest page: they move to older.
        let second = ids(111..=110 + page);
        assert!(!keep_pushed_out(&mut older, first, &second));
        assert_eq!(older.len(), 110);
        assert_eq!(
            of(&older)[..11],
            [110, 109, 108, 107, 106, 105, 104, 103, 102, 101, 100]
        );
        assert!(older.iter().all(|o| !second.iter().any(|n| n.id == o.id)));
        // A short newest page holds every job: nothing older is kept.
        assert!(keep_pushed_out(&mut older, second, &ids(1..=5)));
        assert!(older.is_empty());
    }

    #[test]
    fn attacks_add_and_close_with_unique_ids() {
        let mut ui = FuzzerUi::default();
        assert_eq!(ui.attacks.len(), 1);
        assert_eq!(ui.active, 0);
        assert_eq!(ui.cur().id, 1);

        ui.add_attack();
        ui.add_attack();
        assert_eq!(ui.attacks.len(), 3);
        // The new tab is active and ids are unique and increasing.
        assert_eq!(ui.active, 2);
        let ids: Vec<u64> = ui.attacks.iter().map(|a| a.id).collect();
        assert_eq!(ids, vec![1, 2, 3]);

        // Closing a tab before the active one shifts the active index down.
        ui.close_attack(0);
        assert_eq!(
            ui.attacks.iter().map(|a| a.id).collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(ui.active, 1);
        assert_eq!(ui.cur().id, 3);

        // Closing the active (last) tab moves the active back onto the list.
        ui.close_attack(1);
        assert_eq!(ui.active, 0);
        assert_eq!(ui.cur().id, 2);

        // The only remaining attack cannot be closed.
        ui.close_attack(0);
        assert_eq!(ui.attacks.len(), 1);
        assert_eq!(ui.cur().id, 2);
    }

    #[test]
    fn per_attack_state_is_independent() {
        let mut ui = FuzzerUi::default();
        ui.cur_mut().form.url = "https://one.test".into();
        ui.add_attack();
        ui.cur_mut().form.url = "https://two.test".into();
        assert_eq!(ui.cur().form.url, "https://two.test");
        ui.active = 0;
        assert_eq!(ui.cur().form.url, "https://one.test");
    }
}
