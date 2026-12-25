//! A scriptable, high-speed attack engine in the spirit of Burp's Turbo
//! Intruder: a short JavaScript program drives the attack.
//!
//! Nothing here does I/O. This crate is the **pure runtime**: it compiles and
//! runs the script in a sandboxed interpreter ([`boa_engine`], the same one
//! the workflow JavaScript step uses — no console, timers, network, files or
//! modules), turns `queue(...)` calls into [`Probe`]s (requests to send), and
//! re-enters the script's `handleResponse` for each [`Response`]. The engine
//! (`oxytalon-core`) owns a [`Runtime`] on one thread and sends every probe
//! through `oxytalon-replay`, so scope is checked on the resolved address for
//! each request and the whole run is capped by a request budget.
//!
//! The script sees three host functions and may define one callback:
//!
//! - `engine({ concurrency, requestsPerConnection, pool, gate, rate,
//!   fixContentLength, maxRequests })` — set how the engine runs. Read once,
//!   after the top-level code.
//! - `queue(p1, p2, …)` or `queue({ payloads: […], raw: "…", label: "…",
//!   gate: "…" })` — add a request. With payload strings, they fill the base
//!   request's `§…§` insertion points (one payload fills every point; several
//!   fill point 1, 2, …). `raw` is a full request sent as given. Call it in a
//!   loop for programmatic payloads, and from `handleResponse` for follow-ups.
//! - `log(message)` — record a line, shown with the results.
//! - `handleResponse(req, resp)` — if defined, called per response. Return a
//!   boolean (interesting?), a string (interesting, used as the mark/colour),
//!   or an object `{ interesting, mark }`; returning nothing drops the result.
//!   It may call `queue(…)` to send follow-ups and keep its own state in
//!   top-level variables (the interpreter lives for the whole run).
//!
//! `req` carries `index`, `payloads` (array), `request` (the bytes sent, as
//! text) and `label`/`gate`. `resp` carries `status`, `body`, `headers`,
//! `time` (ms), `length`, `words`, `lines` and `error`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use boa_engine::object::ObjectInitializer;
use boa_engine::object::builtins::JsArray;
use boa_engine::property::Attribute;
use boa_engine::{Context, JsObject, JsString, JsValue, NativeFunction, Script, Source, js_string};
use oxytalon_fuzz::{Markers, Template, count_lines, count_words};
use serde::Serialize;

/// Longest script, in bytes.
pub const SCRIPT_MAX: usize = 64 * 1024;
/// Default time the top-level code may run.
pub const SCRIPT_TIME: Duration = Duration::from_secs(2);
/// Default request budget (the cap on how many requests a run may send).
pub const DEFAULT_MAX_REQUESTS: u64 = 10_000;
/// Hard ceiling on the request budget.
pub const MAX_REQUESTS: u64 = 1_000_000;
/// Default concurrent requests in flight.
pub const DEFAULT_CONCURRENCY: usize = 10;
/// Most concurrent requests in flight the script may ask for.
pub const MAX_CONCURRENCY: usize = 256;
/// Most log lines kept.
pub const MAX_LOGS: usize = 10_000;
/// Longest `label`/`mark`/`gate` string kept, in bytes.
const MAX_LABEL: usize = 256;

/// Loop iterations one script call may make.
const LOOP_LIMIT: u64 = 10_000_000;
/// Nested calls a script may make.
const RECURSION_LIMIT: usize = 512;
/// VM "cycles" between two checks of the clock.
const BUDGET: u32 = 20_000;

/// How requests are put on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// One request at a time through the pool; the ordinary attack.
    #[default]
    Normal,
    /// HTTP/2 single-packet race: gated requests released in one write.
    RaceSinglePacket,
    /// HTTP/1.x last-byte-sync race: last bytes written back to back.
    RaceLastByte,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Normal => "normal",
            Mode::RaceSinglePacket => "single_packet",
            Mode::RaceLastByte => "last_byte",
        }
    }

    /// Read a `gate`/`mode` string the script gave `engine(...)`.
    fn parse(s: &str) -> Option<Mode> {
        match s
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "normal" | "" => Some(Mode::Normal),
            "single_packet" | "singlepacket" | "race" => Some(Mode::RaceSinglePacket),
            "last_byte" | "lastbyte" => Some(Mode::RaceLastByte),
            _ => None,
        }
    }

    pub fn is_race(self) -> bool {
        !matches!(self, Mode::Normal)
    }
}

/// How the engine runs, settled from the defaults and the script's
/// `engine(...)` call.
#[derive(Debug, Clone, Serialize)]
pub struct Settings {
    /// Requests in flight at once (1..=[`MAX_CONCURRENCY`]).
    pub concurrency: usize,
    /// A hint: requests sent down one kept-alive connection before it is
    /// closed (the driver uses it; 0 = the driver's own default).
    pub requests_per_connection: usize,
    /// A named resource pool to draw the concurrency and rate budget from.
    pub pool: Option<String>,
    /// How requests are put on the wire.
    pub mode: Mode,
    /// The request budget: the most requests a run may send.
    pub max_requests: u64,
    /// Requests per second, shared across the run (0 = as fast as the pool
    /// allows).
    pub rate: f64,
    /// Set `Content-Length` to the body's length before sending.
    pub fix_content_length: bool,
    /// How long the top-level script may run.
    pub script_time: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_CONCURRENCY,
            requests_per_connection: 0,
            pool: None,
            mode: Mode::Normal,
            max_requests: DEFAULT_MAX_REQUESTS,
            rate: 0.0,
            fix_content_length: true,
            script_time: SCRIPT_TIME,
        }
    }
}

/// One request the script queued, as the engine should send it.
#[derive(Debug, Clone)]
pub struct Probe {
    /// 0-based position in the order the requests were handed out.
    pub index: u64,
    /// The request bytes to send.
    pub request: Vec<u8>,
    /// The payloads that filled the insertion points (empty for a `raw`
    /// request).
    pub payloads: Vec<String>,
    /// The script's own label for this request, if any.
    pub label: Option<String>,
    /// The race gate this request belongs to, if any.
    pub gate: Option<String>,
}

/// A response handed back to the script.
#[derive(Debug, Clone, Default)]
pub struct Response<'a> {
    pub status: u16,
    /// The response head (status line and headers), as text.
    pub headers: &'a str,
    /// The decoded response body.
    pub body: &'a [u8],
    /// Round-trip time, in milliseconds.
    pub time_ms: u64,
    /// Set when the request could not be sent or answered.
    pub error: Option<&'a str>,
}

/// What the script decided about a response.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// Keep this response as a result.
    pub interesting: bool,
    /// A short mark/colour the script set.
    pub mark: Option<String>,
}

/// One queued request, before its index is assigned.
#[derive(Debug, Clone)]
struct Queued {
    payloads: Vec<String>,
    raw: Option<Vec<u8>>,
    label: Option<String>,
    gate: Option<String>,
}

/// Check a script's syntax and size without running it.
pub fn check(code: &str) -> Result<(), String> {
    if code.len() > SCRIPT_MAX {
        return Err(format!(
            "the script is {} bytes; at most {SCRIPT_MAX}",
            code.len()
        ));
    }
    if code.trim().is_empty() {
        return Err("give the script some code".into());
    }
    let mut ctx = Context::default();
    Script::parse(Source::from_bytes(code), None, &mut ctx)
        .map(|_| ())
        .map_err(|e| first_line(&e.to_string()))
}

/// A running script: an interpreter that lives for the whole attack, the
/// base request and the queue of requests the script has asked for.
pub struct Runtime {
    ctx: Context,
    template: Template,
    config: JsObject,
    queue_sink: JsArray,
    log_sink: JsArray,
    handler: Option<JsObject>,
    settings: Settings,
    pending: VecDeque<Queued>,
    next_index: u64,
    queued_total: u64,
    capped: bool,
    logs: Vec<String>,
}

impl Runtime {
    /// Compile `code`, parse `base` at its insertion-point markers, run the
    /// top-level code (which calls `engine(...)` and `queue(...)`) and read
    /// the settings. `base` is a raw request with `markers` around each
    /// insertion point.
    pub fn start(
        code: &str,
        base: &[u8],
        markers: &Markers,
        defaults: Settings,
    ) -> Result<Self, String> {
        if code.len() > SCRIPT_MAX {
            return Err(format!(
                "the script is {} bytes; at most {SCRIPT_MAX}",
                code.len()
            ));
        }
        if code.trim().is_empty() {
            return Err("give the script some code".into());
        }
        let template =
            Template::parse(base, markers).map_err(|e| format!("base request: {}", e.message))?;

        let mut ctx = Context::default();
        {
            let limits = ctx.runtime_limits_mut();
            limits.set_loop_iteration_limit(LOOP_LIMIT);
            limits.set_recursion_limit(RECURSION_LIMIT);
        }

        let config = JsObject::with_null_proto();
        let queue_sink = JsArray::new(&mut ctx).map_err(js_err)?;
        let log_sink = JsArray::new(&mut ctx).map_err(js_err)?;

        register_natives(&mut ctx, &config, &queue_sink, &log_sink)?;

        let script = Script::parse(Source::from_bytes(code), None, &mut ctx)
            .map_err(|e| first_line(&e.to_string()))?;
        run_bounded(&mut ctx, &script, defaults.script_time)?;

        let handler = ctx
            .global_object()
            .get(js_string!("handleResponse"), &mut ctx)
            .ok()
            .and_then(|v| v.as_callable());

        let mut rt = Self {
            template,
            config,
            queue_sink,
            log_sink,
            handler,
            settings: defaults,
            pending: VecDeque::new(),
            next_index: 0,
            queued_total: 0,
            capped: false,
            logs: Vec::new(),
            ctx,
        };
        rt.read_settings();
        rt.drain_logs();
        rt.drain_queue();
        Ok(rt)
    }

    /// The settled settings.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Whether the script defines a `handleResponse` callback.
    pub fn has_handler(&self) -> bool {
        self.handler.is_some()
    }

    /// Whether `queue(...)` calls were dropped for hitting the budget cap.
    pub fn capped(&self) -> bool {
        self.capped
    }

    /// Total requests queued so far (across top-level and follow-ups).
    pub fn queued_total(&self) -> u64 {
        self.queued_total
    }

    /// Requests waiting to be sent right now.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// The next request to send, or `None` when nothing is waiting (a
    /// follow-up from `handle` may add more).
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Probe> {
        let q = self.pending.pop_front()?;
        let index = self.next_index;
        self.next_index += 1;
        let request = match &q.raw {
            Some(raw) => raw.clone(),
            None => self.render(&q.payloads),
        };
        Some(Probe {
            index,
            request,
            payloads: q.payloads,
            label: q.label,
            gate: q.gate,
        })
    }

    /// Hand a response back to the script. Calls `handleResponse` (if any),
    /// which may queue follow-ups, and returns what it decided.
    pub fn handle(&mut self, probe: &Probe, resp: &Response) -> Result<Outcome, String> {
        let Some(handler) = self.handler.clone() else {
            return Ok(Outcome {
                interesting: true,
                mark: None,
            });
        };
        let req_obj = self.build_request(probe);
        let resp_obj = self.build_response(resp);
        let out = handler
            .call(&JsValue::undefined(), &[req_obj, resp_obj], &mut self.ctx)
            .map_err(|e| first_line(&e.to_string()))?;
        let outcome = self.read_outcome(&out);
        self.drain_logs();
        self.drain_queue();
        Ok(outcome)
    }

    /// Take the log lines recorded since the last call.
    pub fn take_logs(&mut self) -> Vec<String> {
        std::mem::take(&mut self.logs)
    }

    // --- internals ---

    /// Render the base request with the payloads in its insertion points.
    /// One payload fills every point; several fill point 1, 2, … in order.
    fn render(&self, payloads: &[String]) -> Vec<u8> {
        let points = self.template.points.len();
        if points == 0 || payloads.is_empty() {
            return self.template.base();
        }
        let owned: Vec<Option<Vec<u8>>> = if payloads.len() == 1 {
            vec![Some(payloads[0].as_bytes().to_vec()); points]
        } else {
            (0..points)
                .map(|i| payloads.get(i).map(|p| p.as_bytes().to_vec()))
                .collect()
        };
        let values: Vec<Option<&[u8]>> = owned.iter().map(|o| o.as_deref()).collect();
        self.template.render(&values)
    }

    fn read_settings(&mut self) {
        if let Some(n) = self.cfg_u32("concurrency") {
            self.settings.concurrency = (n as usize).clamp(1, MAX_CONCURRENCY);
        }
        // `pipeline` is Turbo Intruder's name for the same idea.
        if let Some(n) = self
            .cfg_u32("requestsPerConnection")
            .or_else(|| self.cfg_u32("pipeline"))
        {
            self.settings.requests_per_connection = n as usize;
        }
        if let Some(s) = self.cfg_string("pool") {
            let s = s.trim();
            self.settings.pool = (!s.is_empty()).then(|| s.to_string());
        }
        if let Some(s) = self.cfg_string("gate").or_else(|| self.cfg_string("mode"))
            && let Some(m) = Mode::parse(&s)
        {
            self.settings.mode = m;
        }
        if let Some(r) = self.cfg_f64("rate")
            && r.is_finite()
            && r >= 0.0
        {
            self.settings.rate = r;
        }
        if let Some(b) = self.cfg_bool("fixContentLength") {
            self.settings.fix_content_length = b;
        }
        if let Some(n) = self.cfg_f64("maxRequests")
            && n.is_finite()
            && n >= 1.0
        {
            self.settings.max_requests = (n as u64).min(MAX_REQUESTS);
        }
        self.settings.max_requests = self.settings.max_requests.clamp(1, MAX_REQUESTS);
    }

    fn cfg_u32(&mut self, key: &str) -> Option<u32> {
        let v = self.config.get(js_string!(key), &mut self.ctx).ok()?;
        if v.is_undefined() || v.is_null() {
            return None;
        }
        v.to_u32(&mut self.ctx).ok()
    }

    fn cfg_f64(&mut self, key: &str) -> Option<f64> {
        let v = self.config.get(js_string!(key), &mut self.ctx).ok()?;
        if v.is_undefined() || v.is_null() {
            return None;
        }
        v.to_number(&mut self.ctx).ok()
    }

    fn cfg_bool(&mut self, key: &str) -> Option<bool> {
        let v = self.config.get(js_string!(key), &mut self.ctx).ok()?;
        if v.is_undefined() || v.is_null() {
            return None;
        }
        Some(v.to_boolean())
    }

    fn cfg_string(&mut self, key: &str) -> Option<String> {
        let v = self.config.get(js_string!(key), &mut self.ctx).ok()?;
        v.as_string().map(|s| s.to_std_string_escaped())
    }

    /// Move everything the script pushed onto the queue sink into `pending`,
    /// up to the budget cap, and clear the sink.
    fn drain_queue(&mut self) {
        let len = self.queue_sink.length(&mut self.ctx).unwrap_or(0);
        for i in 0..len {
            let entry = match self.queue_sink.get(i, &mut self.ctx) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if self.queued_total >= self.settings.max_requests {
                self.capped = true;
                break;
            }
            if let Some(q) = self.read_queued(&entry) {
                self.pending.push_back(q);
                self.queued_total += 1;
            }
        }
        // Empty the sink (set length 0) so later calls only see new entries.
        let _ = self
            .queue_sink
            .set(js_string!("length"), 0, false, &mut self.ctx);
    }

    fn drain_logs(&mut self) {
        let len = self.log_sink.length(&mut self.ctx).unwrap_or(0);
        for i in 0..len {
            if self.logs.len() >= MAX_LOGS {
                break;
            }
            if let Ok(v) = self.log_sink.get(i, &mut self.ctx) {
                let s = v
                    .to_string(&mut self.ctx)
                    .map(|s| s.to_std_string_escaped())
                    .unwrap_or_default();
                self.logs.push(clip(&s, 4096));
            }
        }
        let _ = self
            .log_sink
            .set(js_string!("length"), 0, false, &mut self.ctx);
    }

    /// Read one queue-sink entry: an object `{ payloads, raw, label, gate }`.
    fn read_queued(&mut self, entry: &JsValue) -> Option<Queued> {
        let obj = entry.as_object()?;
        let payloads = match obj.get(js_string!("payloads"), &mut self.ctx).ok() {
            Some(v) if !v.is_undefined() && !v.is_null() => self.read_string_array(&v),
            _ => Vec::new(),
        };
        let raw = match obj.get(js_string!("raw"), &mut self.ctx).ok() {
            Some(v) if v.is_string() => v
                .as_string()
                .map(|s| s.to_std_string_escaped().into_bytes()),
            _ => None,
        };
        let label = self.obj_label(&obj, "label");
        let gate = self.obj_label(&obj, "gate");
        Some(Queued {
            payloads,
            raw,
            label,
            gate,
        })
    }

    fn obj_label(&mut self, obj: &JsObject, key: &str) -> Option<String> {
        let v = obj.get(js_string!(key), &mut self.ctx).ok()?;
        let s = v.as_string()?.to_std_string_escaped();
        (!s.is_empty()).then(|| clip(&s, MAX_LABEL))
    }

    fn read_string_array(&mut self, v: &JsValue) -> Vec<String> {
        let Some(obj) = v.as_object() else {
            return Vec::new();
        };
        let Ok(arr) = JsArray::from_object(obj.clone()) else {
            return Vec::new();
        };
        let len = arr.length(&mut self.ctx).unwrap_or(0);
        let mut out = Vec::new();
        for i in 0..len {
            if let Ok(item) = arr.get(i, &mut self.ctx) {
                let s = item
                    .to_string(&mut self.ctx)
                    .map(|s| s.to_std_string_escaped())
                    .unwrap_or_default();
                out.push(s);
            }
        }
        out
    }

    fn build_request(&mut self, probe: &Probe) -> JsValue {
        let payloads: Vec<JsValue> = probe
            .payloads
            .iter()
            .map(|p| JsValue::from(JsString::from(p.as_str())))
            .collect();
        let payloads = JsArray::from_iter(payloads, &mut self.ctx);
        let request = String::from_utf8_lossy(&probe.request).into_owned();
        let mut obj = ObjectInitializer::new(&mut self.ctx);
        obj.property(js_string!("index"), probe.index, Attribute::all())
            .property(
                js_string!("request"),
                JsString::from(request.as_str()),
                Attribute::all(),
            )
            .property(js_string!("payloads"), payloads, Attribute::all());
        if let Some(l) = &probe.label {
            obj.property(
                js_string!("label"),
                JsString::from(l.as_str()),
                Attribute::all(),
            );
        }
        if let Some(g) = &probe.gate {
            obj.property(
                js_string!("gate"),
                JsString::from(g.as_str()),
                Attribute::all(),
            );
        }
        obj.build().into()
    }

    fn build_response(&mut self, resp: &Response) -> JsValue {
        let body = String::from_utf8_lossy(resp.body).into_owned();
        let words = count_words(resp.body) as u32;
        let lines = count_lines(resp.body) as u32;
        let length = resp.body.len() as u32;
        let mut obj = ObjectInitializer::new(&mut self.ctx);
        obj.property(js_string!("status"), resp.status, Attribute::all())
            .property(
                js_string!("headers"),
                JsString::from(resp.headers),
                Attribute::all(),
            )
            .property(
                js_string!("body"),
                JsString::from(body.as_str()),
                Attribute::all(),
            )
            .property(js_string!("time"), resp.time_ms, Attribute::all())
            .property(js_string!("length"), length, Attribute::all())
            .property(js_string!("words"), words, Attribute::all())
            .property(js_string!("lines"), lines, Attribute::all());
        if let Some(e) = resp.error {
            obj.property(js_string!("error"), JsString::from(e), Attribute::all());
        }
        obj.build().into()
    }

    fn read_outcome(&mut self, v: &JsValue) -> Outcome {
        if v.is_undefined() || v.is_null() {
            return Outcome::default();
        }
        if let Some(b) = v.as_boolean() {
            return Outcome {
                interesting: b,
                mark: None,
            };
        }
        if let Some(s) = v.as_string() {
            return Outcome {
                interesting: true,
                mark: Some(clip(&s.to_std_string_escaped(), MAX_LABEL)),
            };
        }
        if let Some(obj) = v.as_object() {
            let interesting = match obj.get(js_string!("interesting"), &mut self.ctx).ok() {
                Some(iv) if !iv.is_undefined() => iv.to_boolean(),
                _ => true,
            };
            let mark = self.obj_label(&obj, "mark");
            return Outcome { interesting, mark };
        }
        Outcome {
            interesting: v.to_boolean(),
            mark: None,
        }
    }
}

/// Register `engine`, `queue` and `log`.
fn register_natives(
    ctx: &mut Context,
    config: &JsObject,
    queue_sink: &JsArray,
    log_sink: &JsArray,
) -> Result<(), String> {
    ctx.register_global_builtin_callable(
        js_string!("engine"),
        1,
        NativeFunction::from_copy_closure_with_captures(
            |_this, args, config: &JsObject, ctx| {
                if let Some(opts) = args.first().and_then(|v| v.as_object()) {
                    for key in ENGINE_KEYS {
                        let v = opts.get(js_string!(key), ctx)?;
                        if !v.is_undefined() {
                            config.set(js_string!(key), v, false, ctx)?;
                        }
                    }
                }
                Ok(JsValue::undefined())
            },
            config.clone(),
        ),
    )
    .map_err(js_err)?;

    ctx.register_global_builtin_callable(
        js_string!("queue"),
        1,
        NativeFunction::from_copy_closure_with_captures(
            |_this, args, sink: &JsArray, ctx| {
                let entry = JsObject::with_null_proto();
                match args.first() {
                    // queue({ payloads, raw, label, gate })
                    Some(first) if first.is_object() && !first.is_string() => {
                        let opts = first.as_object().expect("object");
                        for key in ["payloads", "raw", "label", "gate"] {
                            let v = opts.get(js_string!(key), ctx)?;
                            if !v.is_undefined() {
                                entry.set(js_string!(key), v, false, ctx)?;
                            }
                        }
                    }
                    // queue(p1, p2, …)
                    _ => {
                        let payloads = JsArray::from_iter(args.iter().cloned(), ctx);
                        entry.set(js_string!("payloads"), payloads, false, ctx)?;
                    }
                }
                sink.push(JsValue::from(entry), ctx)?;
                Ok(JsValue::undefined())
            },
            queue_sink.clone(),
        ),
    )
    .map_err(js_err)?;

    ctx.register_global_builtin_callable(
        js_string!("log"),
        1,
        NativeFunction::from_copy_closure_with_captures(
            |_this, args, sink: &JsArray, ctx| {
                let msg = match args.first() {
                    Some(v) => v.to_string(ctx)?,
                    None => JsString::from(""),
                };
                sink.push(JsValue::from(msg), ctx)?;
                Ok(JsValue::undefined())
            },
            log_sink.clone(),
        ),
    )
    .map_err(js_err)?;
    Ok(())
}

/// Keys `engine(...)` copies into the config object.
const ENGINE_KEYS: [&str; 9] = [
    "concurrency",
    "requestsPerConnection",
    "pipeline",
    "pool",
    "gate",
    "mode",
    "rate",
    "fixContentLength",
    "maxRequests",
];

/// Run the top-level script, bounded in time (loops and recursion are bounded
/// by the context's limits).
fn run_bounded(ctx: &mut Context, script: &Script, time: Duration) -> Result<(), String> {
    let started = Instant::now();
    let value = {
        let mut fut = std::pin::pin!(script.evaluate_async_with_budget(ctx, BUDGET));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(r) => break r,
                std::task::Poll::Pending => {
                    if started.elapsed() >= time {
                        return Err(format!(
                            "the script ran longer than {} ms; it was stopped",
                            time.as_millis()
                        ));
                    }
                }
            }
        }
    };
    value.map(|_| ()).map_err(|e| first_line(&e.to_string()))
}

fn js_err(e: boa_engine::JsError) -> String {
    first_line(&e.to_string())
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or(s).trim().to_string()
}

/// Cut a string to `max` bytes on a char boundary.
fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests;
