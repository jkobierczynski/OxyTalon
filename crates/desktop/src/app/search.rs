//! The Search view: one search over everything the project holds. The
//! query at the top; on the left what was found per kind, the saved
//! searches and their alerts; the results in the middle, each with its
//! first match; every match of the selected one below. Opening a result
//! goes to its own view, with the text already in the message's Find bar.
//! Several searches are open side by side, each in a tab, and one that
//! watches goes on with what is stored after it.
//!
//! The daemon searches in short calls that hand back a cursor: results
//! appear as they are found, the search goes on while another view is
//! shown, and stopping it is not asking for more. Titles and matches carry
//! target text: shown as plain text.

use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, RichText};
use serde::Deserialize;
use serde_json::{Value, json};

use super::collaborator::clock;
use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::SearchCall;
use crate::panes::z;

/// The daemon's kinds of result, in the order they are listed.
const KINDS: [(&str, &str); 21] = [
    ("url", "URLs and endpoints"),
    ("header", "Headers"),
    ("parameter", "Parameters"),
    ("cookie", "Cookies and tokens"),
    ("request", "Request bodies"),
    ("response", "Response bodies"),
    ("websocket", "WebSocket messages"),
    ("js", "JavaScript"),
    ("secret", "Extracted secrets"),
    ("component", "Components and CVEs"),
    ("lead", "Live DOM leads"),
    ("finding", "Findings"),
    ("comment", "Comments"),
    ("note", "Notes"),
    ("workflow", "Workflows"),
    ("job", "Jobs and results"),
    ("organizer", "Organizer"),
    ("replay", "Replay"),
    ("code_comment", "Comments in code"),
    ("script", "Scripts"),
    ("link", "Links"),
];
/// Kinds read out of responses, only when they are named.
const NAMED_ONLY: [&str; 3] = ["code_comment", "script", "link"];
const MODES: [(&str, &str, &str); 4] = [
    ("text", "Text", "The text as it is"),
    ("regex", "Regex", "A regular expression over bytes"),
    ("hex", "Hex", "Bytes in hexadecimal, ?? for any byte"),
    (
        "url",
        "Links to",
        "What links to a host, a folder or a page: the beginning of a URL",
    ),
];
/// The parts of a message a search without the text looks at.
const MESSAGE: [&str; 4] = ["url", "header", "request", "response"];
/// Results per kind, first and after "Show more".
const PER_KIND: u64 = 200;
const PER_KIND_MORE: u64 = 5000;
/// How long one call may take: short, so results keep coming in.
const BUDGET_MS: u64 = 250;
/// Alerts listed at once.
const ALERTS: u64 = 500;
/// Past searches in the History menu.
const RECENT: usize = 30;
/// Searches open at once.
const TABS: usize = 20;
/// How often a search that watches looks for what came in.
const WATCH_EVERY: Duration = Duration::from_secs(2);
/// Places of one value kept over the calls of a search.
const PLACES: usize = 1000;

fn row_h() -> f32 {
    z(40.0)
}

fn kind_title(id: &str) -> &str {
    KINDS
        .iter()
        .find(|(k, _)| *k == id)
        .map_or(id, |(_, title)| title)
}

fn kind_order(id: &str) -> usize {
    KINDS
        .iter()
        .position(|(k, _)| *k == id)
        .unwrap_or(KINDS.len())
}

fn kind_color(id: &str) -> Color32 {
    match id {
        "secret" | "finding" => RED,
        "cookie" | "header" | "parameter" => AMBER,
        "url" | "request" | "response" | "websocket" | "link" => BLUE,
        _ => GREEN,
    }
}

/// What to look for, as the daemon takes it.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
struct Spec {
    text: String,
    mode: String,
    case_sensitive: bool,
    kinds: Vec<String>,
    host: String,
    filter: String,
    in_scope: bool,
    invert: bool,
    group: bool,
}

impl Spec {
    fn mode(&self) -> &str {
        if self.mode.is_empty() {
            "text"
        } else {
            &self.mode
        }
    }

    fn json(&self) -> Value {
        json!({
            "text": self.text,
            "mode": self.mode(),
            "case_sensitive": self.case_sensitive,
            "kinds": self.kinds,
            "host": self.host.trim(),
            "filter": self.filter.trim(),
            "in_scope": self.in_scope,
            "invert": self.invert,
            "group": self.group,
        })
    }

    /// Without a text everything of the kinds named is listed.
    fn ready(&self) -> bool {
        !self.text.is_empty() || !self.kinds.is_empty()
    }

    /// One line for the history and the saved searches.
    fn describe(&self) -> String {
        let mut d = match self.mode() {
            _ if self.text.is_empty() => "all".into(),
            "url" => format!("links to {}", self.text),
            "text" => self.text.clone(),
            "regex" => format!("/{}/", self.text),
            m => format!("{m} {}", self.text),
        };
        if self.invert {
            d = format!("without {d}");
        }
        if self.case_sensitive {
            d.push_str(", match case");
        }
        if !self.kinds.is_empty() {
            let k: Vec<&str> = self.kinds.iter().map(|k| kind_title(k)).collect();
            d.push_str(&format!(", in {}", k.join(", ")));
        }
        for (name, v) in [("host", &self.host), ("filter", &self.filter)] {
            if !v.trim().is_empty() {
                d.push_str(&format!(", {name} {}", v.trim()));
            }
        }
        for (on, what) in [(self.in_scope, "in scope"), (self.group, "grouped")] {
            if on {
                d.push_str(&format!(", {what}"));
            }
        }
        d
    }

    /// The same search for a message's Find bar, where `item` was found.
    fn find(&self, target: &Value, first: Option<&Hit>) -> crate::find::Search {
        let plain = |text: &str| crate::find::Search {
            text: text.into(),
            regex: false,
            case: true,
        };
        if let Some(t) = target["find"].as_str() {
            return plain(t);
        }
        if self.invert {
            return plain("");
        }
        if self.text.is_empty() {
            return plain(first.map_or("", |m| m.text.trim_end_matches('…')));
        }
        match self.mode() {
            "regex" => crate::find::Search {
                text: self.text.clone(),
                regex: true,
                case: self.case_sensitive,
            },
            "hex" => crate::find::Search {
                text: hex_regex(&self.text),
                regex: true,
                case: true,
            },
            _ => crate::find::Search {
                text: self.text.clone(),
                regex: false,
                case: self.case_sensitive,
            },
        }
    }
}

/// `de ad ??` as a regular expression over bytes.
fn hex_regex(text: &str) -> String {
    let digits: Vec<char> = text.chars().filter(|c| !c.is_whitespace()).collect();
    let mut re = String::from("(?s-u)");
    for pair in digits.chunks(2) {
        match pair {
            ['?', '?'] => re.push('.'),
            _ => {
                re.push_str("\\x");
                re.extend(pair);
            }
        }
    }
    re
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
struct Hit {
    field: String,
    offset: u64,
    line: u64,
    before: String,
    #[serde(rename = "match")]
    text: String,
    after: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
struct Item {
    kind: String,
    key: String,
    target: Value,
    title: String,
    detail: String,
    ts_ms: i64,
    count: u64,
    hits: u64,
    matches: Vec<Hit>,
    /// Where a grouped value was seen, the newest first.
    places: Vec<Place>,
    more_places: bool,
}

/// One place of a grouped value.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
struct Place {
    key: String,
    target: Value,
    detail: String,
    ts_ms: i64,
    count: u64,
    #[serde(rename = "match")]
    hit: Option<Hit>,
}

/// Where a result is opened.
#[derive(Debug, Clone, PartialEq)]
enum Goto {
    Flow {
        id: i64,
        /// The side the match is on, when it is known.
        response: Option<bool>,
        /// Where in the body the first match is.
        offset: u64,
    },
    Finding(i64),
    Workflow(String),
    Api(i64, String),
    Replay(i64),
    Js(String),
    Job(i64),
    WebSocket(i64, i64),
    Organizer(i64),
    Note(i64),
    /// A live DOM lead.
    Lead(i64),
}

impl Goto {
    fn button(&self) -> &'static str {
        match self {
            Goto::Flow { .. } => "Open in History",
            Goto::Finding(_) => "Open in Findings",
            Goto::Workflow(_) => "Open in Workflows",
            Goto::Api(..) => "Open in API",
            Goto::Replay(_) => "Open in Replay",
            Goto::Js(_) => "Open in JS Miner",
            Goto::Job(_) => "Open the job",
            Goto::WebSocket(..) => "Open in WebSockets",
            Goto::Organizer(_) => "Open in Organizer",
            Goto::Note(_) => "Open in Notes",
            Goto::Lead(_) => "Open in Browser",
        }
    }
}

impl Item {
    /// Where it is opened, the best view first.
    fn opens(&self) -> Vec<Goto> {
        opens(&self.target, self.matches.first())
    }

    /// The same result of a later call: counted, with the places it adds.
    fn merge(&mut self, i: Item) {
        self.count += i.count;
        self.more_places |= i.more_places;
        for p in i.places {
            let room = self.places.len() < PLACES;
            match self.places.iter_mut().find(|q| q.key == p.key) {
                Some(q) => q.count += p.count,
                None if room => self.places.push(p),
                None => self.more_places = true,
            }
        }
    }
}

/// Where a target is opened, the best view first.
fn opens(t: &Value, first: Option<&Hit>) -> Vec<Goto> {
    let num = |k: &str| t[k].as_i64();
    let text = |k: &str| t[k].as_str().map(str::to_string);
    let own = match t["type"].as_str().unwrap_or_default() {
        "finding" => num("id").map(Goto::Finding),
        // A component without advisories has only its flow.
        "component" => num("finding").map(Goto::Finding),
        "workflow" => text("name").map(Goto::Workflow),
        "api_operation" => num("api")
            .zip(text("operation"))
            .map(|(a, o)| Goto::Api(a, o)),
        "replay" => num("id").map(Goto::Replay),
        "js_asset" => text("hash").map(Goto::Js),
        "job" => num("id").map(Goto::Job),
        "websocket" => num("flow")
            .zip(num("seq"))
            .map(|(f, s)| Goto::WebSocket(f, s)),
        "organizer" => num("id").map(Goto::Organizer),
        "note" => num("id").map(Goto::Note),
        "lead" => num("id").map(Goto::Lead),
        _ => None,
    };
    let part = t["part"].as_str().unwrap_or_default();
    let script = matches!(own, Some(Goto::Js(_)));
    let id = if t["type"] == "flow" { "id" } else { "flow" };
    let flow = num(id).map(|id| Goto::Flow {
        id,
        response: match part.split('.').next() {
            Some("request") => Some(false),
            Some("response") => Some(true),
            _ => script.then_some(true),
        },
        offset: match first {
            Some(m) if part.ends_with(".body") => m.offset,
            _ => 0,
        },
    });
    let mut places: Vec<Goto> = own.into_iter().chain(flow).collect();
    // A script's code is read in its response; JS Miner lists what was
    // found in it.
    if script && t["item"].is_null() {
        places.reverse();
    }
    places
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Reply {
    items: Vec<Item>,
    limited: Vec<String>,
    scanned: u64,
    total: u64,
    done: bool,
    next: Option<Value>,
    marks: Option<Value>,
    notes: Vec<String>,
}

/// A search that runs or ran.
#[derive(Default)]
struct Run {
    spec: Spec,
    per_kind: u64,
    items: Vec<Item>,
    /// The look that found each of `items`: 0 the search itself, then one
    /// for every look at what came in since.
    looks: Vec<u32>,
    look: u32,
    index: HashMap<String, usize>,
    /// Rows of `items` in the order shown.
    shown: Vec<usize>,
    counts: BTreeMap<String, usize>,
    limited: Vec<String>,
    scanned: u64,
    total: u64,
    done: bool,
    next: Option<Value>,
    /// How far the search read, once it is done.
    marks: Option<Value>,
    notes: Vec<String>,
    error: Option<String>,
}

impl Run {
    fn request(&self, no_history: bool) -> Value {
        let mut r = json!({
            "search": self.spec.json(),
            "per_kind": self.per_kind,
            "budget_ms": BUDGET_MS,
            "no_history": no_history,
        });
        if let Some(c) = &self.next {
            r["cursor"] = c.clone();
        }
        if let Some(m) = self.marks.as_ref().filter(|_| self.look > 0) {
            r["since"] = m.clone();
        }
        r
    }

    /// Look at what was stored after the search and its looks so far.
    fn look_again(&mut self) -> Value {
        self.look += 1;
        (self.done, self.next) = (false, None);
        self.request(true)
    }

    /// Results of the looks after the search itself.
    fn came_in(&self) -> usize {
        self.looks.iter().filter(|l| **l > 0).count()
    }

    /// Take a call's results: a repeat only counts up.
    fn add(&mut self, r: Reply, only: Option<&str>) {
        for i in r.items {
            match self.index.get(&i.key) {
                Some(at) => self.items[*at].merge(i),
                None => {
                    self.index.insert(i.key.clone(), self.items.len());
                    *self.counts.entry(i.kind.clone()).or_default() += 1;
                    self.items.push(i);
                    self.looks.push(self.look);
                }
            }
        }
        for n in r.notes {
            if !self.notes.contains(&n) {
                self.notes.push(n);
            }
        }
        if self.look == 0 {
            self.limited = r.limited;
            (self.scanned, self.total) = (r.scanned, r.total);
        }
        (self.done, self.next) = (r.done, r.next);
        // The calls of one look all start from the marks before it.
        if self.done {
            self.marks = r.marks;
        }
        self.order(only);
    }

    /// By kind, what came in last first, each in the order found.
    fn order(&mut self, only: Option<&str>) {
        self.shown = (0..self.items.len())
            .filter(|i| only.is_none_or(|k| self.items[*i].kind == k))
            .collect();
        self.shown.sort_by_key(|i| {
            let look = std::cmp::Reverse(self.looks[*i]);
            (kind_order(&self.items[*i].kind), look)
        });
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Saved {
    id: i64,
    name: String,
    spec: Spec,
    alert: bool,
    error: Option<String>,
    unseen: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Alert {
    id: i64,
    search_id: i64,
    search: String,
    item: Item,
    last_ms: i64,
    count: u64,
    seen: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Past {
    spec: Spec,
    results: Option<i64>,
}

/// The form that saves the search in the query field.
struct SaveForm {
    name: String,
    alert: bool,
}

/// What the list in the middle shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Show {
    #[default]
    Results,
    /// The alerts of one saved search, or of all.
    Alerts(Option<i64>),
}

type Call = (SearchCall, Receiver<Result<Value, String>>);

/// One of the searches open side by side.
#[derive(Default)]
struct Tab {
    /// The query as typed.
    spec: Spec,
    /// The saved search it was filled from.
    saved_id: Option<i64>,
    run: Option<Run>,
    pending: Option<Receiver<Result<Value, String>>>,
    /// Go on with what is stored after the search.
    watch: bool,
    looked: Option<Instant>,
    only: Option<String>,
    selected: Option<String>,
}

impl Tab {
    fn title(&self) -> String {
        match &self.run {
            Some(r) => super::organizer::clip(&r.spec.describe(), 28),
            None => "New search".into(),
        }
    }

    fn start(&mut self, spec: Spec, per_kind: u64, backend: &crate::client::Backend) {
        let run = Run {
            spec,
            per_kind,
            ..Default::default()
        };
        self.pending = Some(backend.search_json(SearchCall::Find, run.request(false)));
        self.run = Some(run);
        self.only = None;
        self.selected = None;
    }

    /// Take the running search's answer and ask for the rest. Whether the
    /// search came to its end.
    fn poll(&mut self, backend: &crate::client::Backend) -> bool {
        let Some(run) = &mut self.run else {
            return false;
        };
        let Some(rx) = &self.pending else {
            let due = self.looked.is_none_or(|t| t.elapsed() >= WATCH_EVERY);
            if self.watch && run.done && run.error.is_none() && due {
                self.looked = Some(Instant::now());
                let req = run.look_again();
                self.pending = Some(backend.search_json(SearchCall::Find, req));
            }
            return false;
        };
        let r = match rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => Err("the search was cut off".into()),
        };
        self.pending = None;
        match r.and_then(|v| serde_json::from_value::<Reply>(v).map_err(|e| e.to_string())) {
            Ok(r) => {
                run.add(r, self.only.as_deref());
                if run.done {
                    return run.look == 0;
                }
                let req = run.request(run.look > 0);
                self.pending = Some(backend.search_json(SearchCall::Find, req));
            }
            Err(e) => run.error = Some(e),
        }
        false
    }
}

/// The form that writes a search to a file.
struct ExportForm {
    spec: Spec,
    path: String,
    messages: bool,
    credentials: bool,
}

pub(super) struct SearchUi {
    loaded: bool,
    /// Never empty.
    tabs: Vec<Tab>,
    active: usize,
    more_fields: bool,
    pub(super) focus: bool,
    calls: Vec<Call>,
    show: Show,
    export: Option<ExportForm>,
    selected_alert: Option<i64>,
    saved: Vec<Saved>,
    alerts: Vec<Alert>,
    past: Vec<Past>,
    form: Option<SaveForm>,
    confirm_delete: Option<i64>,
    /// What the last change came to: ok and text.
    status: Option<(bool, String)>,
}

impl Default for SearchUi {
    fn default() -> Self {
        Self {
            loaded: false,
            tabs: vec![Tab::default()],
            active: 0,
            more_fields: false,
            focus: false,
            calls: Vec::new(),
            show: Show::default(),
            export: None,
            selected_alert: None,
            saved: Vec::new(),
            alerts: Vec::new(),
            past: Vec::new(),
            form: None,
            confirm_delete: None,
            status: None,
        }
    }
}

impl SearchUi {
    fn tab(&self) -> &Tab {
        &self.tabs[self.active]
    }

    fn tab_mut(&mut self) -> &mut Tab {
        &mut self.tabs[self.active]
    }

    fn activate(&mut self, i: usize) {
        self.active = i.min(self.tabs.len() - 1);
        self.show = Show::Results;
        self.form = None;
        self.status = None;
    }

    /// A tab for another search: the one shown while it is unused.
    fn open_tab(&mut self) {
        if self.tab().run.is_some() && self.tabs.len() < TABS {
            self.tabs.push(Tab::default());
            self.activate(self.tabs.len() - 1);
        }
    }

    fn close_tab(&mut self, i: usize) {
        self.tabs.remove(i);
        if self.tabs.is_empty() {
            self.tabs.push(Tab::default());
        }
        let shown = self.active - usize::from(i < self.active);
        self.activate(shown);
    }

    /// Alerts nobody has looked at, over every saved search.
    pub(super) fn unseen(&self) -> usize {
        self.saved
            .iter()
            .map(|s| usize::try_from(s.unseen).unwrap_or(0))
            .sum()
    }
}

/// What a click asked for, done once the view is drawn.
enum Act {
    Start(Spec, u64),
    Stop,
    Continue,
    Only(Option<String>),
    Load(Saved),
    Show(Show),
    Call(SearchCall, Value),
    Open(Goto, crate::find::Search),
    NewTab,
    Tab(usize),
    CloseTab(usize),
}

/// A match in its surroundings on one line, the match marked.
fn context(ui: &egui::Ui, h: &Hit, lead: usize, one_line: bool) -> LayoutJob {
    let v = ui.visuals();
    let font = crate::fonts::code(12.5);
    let weak = TextFormat::simple(font.clone(), v.weak_text_color());
    let mark = TextFormat {
        background: AMBER.gamma_multiply(0.3),
        ..TextFormat::simple(font.clone(), v.strong_text_color())
    };
    let clean = |s: &str| -> String {
        if one_line {
            s.split(['\r', '\n', '\t'])
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            s.to_string()
        }
    };
    let mut job = LayoutJob::default();
    if one_line {
        job.append(
            &format!("{}  ", h.field),
            0.0,
            TextFormat::simple(font, v.text_color()),
        );
        job.wrap.max_rows = 1;
        job.wrap.break_anywhere = true;
    }
    let before = clean(&h.before);
    let skip = before.chars().count().saturating_sub(lead);
    if skip > 0 {
        job.append("…", 0.0, weak.clone());
    }
    job.append(
        &before.chars().skip(skip).collect::<String>(),
        0.0,
        weak.clone(),
    );
    job.append(&clean(&h.text), 0.0, mark);
    job.append(&clean(&h.after), 0.0, weak);
    job
}

impl App {
    pub(super) fn search_reset(&mut self) {
        self.search = SearchUi::default();
    }

    /// Its shortcut and the palette: the view with the query field focused.
    pub(super) fn search_open(&mut self) {
        self.view = View::Search;
        self.search.focus = true;
    }

    /// Search the project for `text`.
    pub(super) fn search_for(&mut self, text: String) {
        self.search_new(Spec {
            text,
            ..Default::default()
        });
    }

    /// Everything captured that links to a URL or to what is below it,
    /// over http or https.
    pub(super) fn search_references(&mut self, url: &str) {
        self.search_new(Spec {
            text: link_target(url),
            mode: "url".into(),
            group: true,
            ..Default::default()
        });
    }

    /// Search in a tab of its own.
    fn search_new(&mut self, spec: Spec) {
        self.view = View::Search;
        self.search.open_tab();
        let tab = self.search.tab_mut();
        tab.saved_id = None;
        tab.spec = spec.clone();
        self.search_act(Act::Start(spec, PER_KIND));
    }

    /// Saved searches or their alerts changed, here or in another client.
    pub(super) fn search_changed(&mut self) {
        self.search_call(SearchCall::Saved, json!({}));
        if let Show::Alerts(id) = self.search.show {
            self.search_load_alerts(id);
        }
    }

    fn search_load_alerts(&mut self, id: Option<i64>) {
        self.search_call(
            SearchCall::Alerts,
            json!({ "search_id": id, "limit": ALERTS }),
        );
    }

    fn search_call(&mut self, call: SearchCall, req: Value) {
        let rx = self.backend.search_json(call, req);
        self.search.calls.push((call, rx));
    }

    pub(super) fn search_tick(&mut self, ctx: &egui::Context) {
        if !self.search.loaded && self.backend.is_connected() {
            self.search.loaded = true;
            self.search_call(SearchCall::Saved, json!({}));
            self.search_call(SearchCall::History, json!({}));
        }
        let mut answers = Vec::new();
        self.search.calls.retain(|(call, rx)| match rx.try_recv() {
            Ok(r) => {
                answers.push((*call, r));
                false
            }
            Err(e) => e == TryRecvError::Empty,
        });
        for (call, r) in answers {
            self.search_answer(call, r);
        }
        let mut finished = false;
        for t in &mut self.search.tabs {
            finished |= t.poll(&self.backend);
        }
        if finished {
            self.search_call(SearchCall::History, json!({}));
        }
        if self.search.tabs.iter().any(|t| t.watch) {
            ctx.request_repaint_after(WATCH_EVERY);
        }
    }

    fn search_answer(&mut self, call: SearchCall, r: Result<Value, String>) {
        let v = match r {
            Ok(v) => v,
            Err(e) => {
                self.search.status = Some((false, e));
                return;
            }
        };
        let s = &mut self.search;
        match call {
            SearchCall::Saved => {
                s.saved = serde_json::from_value(v["saved"].clone()).unwrap_or_default();
            }
            SearchCall::Alerts => {
                s.alerts = serde_json::from_value(v["alerts"].clone()).unwrap_or_default();
            }
            SearchCall::History => {
                s.past = serde_json::from_value(v["history"].clone()).unwrap_or_default();
            }
            SearchCall::Save => {
                s.tab_mut().saved_id = v["id"].as_i64();
                s.form = None;
                let name = v["name"].as_str().unwrap_or_default();
                s.status = Some((true, format!("Saved “{name}”")));
            }
            SearchCall::ClearHistory => {
                s.past.clear();
            }
            SearchCall::Export => {
                let Some(form) = s.export.take() else {
                    return;
                };
                let path = form.path.trim();
                s.status = Some(
                    match std::fs::write(path, v["content"].as_str().unwrap_or_default()) {
                        Ok(()) => {
                            let more = if v["complete"] == true {
                                ""
                            } else {
                                " (more match than an export holds)"
                            };
                            let hidden = super::hidden::said_json(&v);
                            (
                                true,
                                format!("Wrote {} rows to {path}{more}{hidden}", v["rows"]),
                            )
                        }
                        Err(e) => {
                            let why = format!("{path}: {e}");
                            s.export = Some(form);
                            (false, why)
                        }
                    },
                );
            }
            // Their event reloads what is listed.
            SearchCall::Delete | SearchCall::ResolveAlerts | SearchCall::Find => {}
        }
    }

    fn search_act(&mut self, act: Act) {
        let s = &mut self.search;
        match act {
            Act::Start(spec, per_kind) => {
                if !spec.ready() {
                    return;
                }
                s.show = Show::Results;
                s.status = None;
                s.tab_mut().start(spec, per_kind, &self.backend);
            }
            Act::Stop => {
                let t = s.tab_mut();
                (t.pending, t.watch) = (None, false);
            }
            Act::Continue => {
                let t = s.tab_mut();
                if let Some(run) = &mut t.run {
                    run.error = None;
                    let req = run.request(run.look > 0);
                    t.pending = Some(self.backend.search_json(SearchCall::Find, req));
                }
            }
            Act::Only(k) => {
                s.show = Show::Results;
                let t = s.tab_mut();
                t.only = k;
                if let Some(run) = &mut t.run {
                    run.order(t.only.as_deref());
                }
            }
            Act::NewTab => {
                s.open_tab();
                s.focus = true;
            }
            Act::Tab(i) => s.activate(i),
            Act::CloseTab(i) => s.close_tab(i),
            Act::Load(saved) => {
                let t = s.tab_mut();
                t.spec = saved.spec.clone();
                t.saved_id = Some(saved.id);
                self.search_act(Act::Start(saved.spec, PER_KIND));
            }
            Act::Show(show) => {
                s.show = show;
                s.selected_alert = None;
                if let Show::Alerts(id) = show {
                    s.alerts.clear();
                    self.search_load_alerts(id);
                }
            }
            Act::Call(call, req) => self.search_call(call, req),
            Act::Open(to, find) => self.search_go(to, &find),
        }
    }

    /// Open a result in its view, with the search in the Find bars.
    fn search_go(&mut self, to: Goto, find: &crate::find::Search) {
        match to {
            Goto::Flow {
                id,
                response,
                offset,
            } => {
                let window = u64::from(super::VIEW_BYTES);
                // First, so the flow is fetched once, at the match.
                self.select_flow_at(id, offset / window * window);
                self.open_in_history(id);
                self.flow_view.find(response, find);
            }
            Goto::Finding(id) => {
                self.view = View::Findings;
                self.findings_select(id);
            }
            Goto::Workflow(name) => self.open_workflow(&name),
            Goto::Api(api, op) => self.open_api_operation(api, op),
            Goto::Replay(id) => {
                self.view = View::Replay;
                self.select_session(id);
                // The search looked in the saved request.
                self.replay_to_draft();
                self.replay_editor.set_search(find);
            }
            Goto::Js(hash) => {
                self.view = View::JsMiner;
                self.select_js_asset(Some(hash));
            }
            Goto::Job(id) => self.open_job(id),
            Goto::WebSocket(flow, seq) => {
                self.view = View::WebSockets;
                self.ws.open(flow, seq);
            }
            Goto::Organizer(id) => self.open_organizer_item(id),
            Goto::Note(id) => self.open_note(id),
            Goto::Lead(id) => self.open_lead(id),
        }
    }

    pub(super) fn search_view(&mut self, ui: &mut egui::Ui) {
        let mut act: Option<Act> = None;
        crate::panes::Pane::top("search-bar").show(ui, |ui| self.search_bar(ui, &mut act));
        crate::panes::Pane::left("search-nav")
            .resizable(true)
            .default_size(230.0)
            .min_size(150.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("search-nav-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.search_nav(ui, &mut act));
            });
        if self.search_selected().is_some() {
            crate::panes::Pane::bottom("search-detail")
                .resizable(true)
                .default_size(220.0)
                .min_size(80.0)
                .show(ui, |ui| self.search_detail(ui, &mut act));
        }
        crate::panes::rest(ui, "search-detail", true, |ui| {
            self.search_rows(ui, &mut act);
        });
        self.search_export_form(ui.ctx());
        if let Some(a) = act {
            self.search_act(a);
        }
    }

    /// The query, its options and what the search is doing.
    fn search_bar(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let s = &mut self.search;
        ui.add_space(z(4.0));
        tabs_row(ui, s, act);
        let t = &mut s.tabs[s.active];
        // Looks at what came in are not worth a flicker.
        let running = t.pending.is_some() && t.run.as_ref().is_none_or(|r| r.look == 0);
        ui.horizontal_wrapped(|ui| {
            let hint = match t.spec.mode() {
                "hex" => "bytes, for example de ad ?? ef",
                "regex" => "regular expression, for example eyJ[\\w-]+\\.",
                "url" => "host or beginning of a URL, for example *.a.test/api/",
                _ if t.spec.kinds.is_empty() => "search the whole project",
                _ => "search, or leave empty to list everything",
            };
            let field = ui.add(
                egui::TextEdit::singleline(&mut t.spec.text)
                    .hint_text(hint)
                    .font(crate::fonts::code(12.5))
                    .desired_width(z(420.0).min(ui.available_width() - z(20.0))),
            );
            if std::mem::take(&mut s.focus) {
                field.request_focus();
            }
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let ready = t.spec.ready();
            if enter || ui.add_enabled(ready, egui::Button::new("Search")).clicked() {
                *act = Some(Act::Start(t.spec.clone(), PER_KIND));
            }
            if running && ui.button("Stop").clicked() {
                *act = Some(Act::Stop);
            }
            ui.toggle_value(&mut t.watch, "Watch").on_hover_text(
                "Go on after the search: what comes in and matches is added as it is stored",
            );
            ui.separator();
            for (id, title, hover) in MODES {
                if ui
                    .selectable_label(t.spec.mode() == id, title)
                    .on_hover_text(hover)
                    .clicked()
                {
                    t.spec.mode = id.into();
                    if id == "url" {
                        t.spec.kinds.retain(|k| k == "url" || k == "link");
                        t.spec.invert = false;
                    }
                }
            }
            ui.add_enabled(
                t.spec.mode() != "hex",
                egui::Checkbox::new(&mut t.spec.case_sensitive, "Match case"),
            );
            ui.separator();
            let url = t.spec.mode() == "url";
            kinds_menu(ui, &mut t.spec.kinds, url);
            let group = ui
                .checkbox(&mut t.spec.group, "Group")
                .on_hover_text("One result per different value, with the places it was seen in");
            // The same results shown another way: no need to press Search.
            if group.changed()
                && ready
                && t.run.as_ref().is_some_and(|r| {
                    let group = t.spec.group;
                    let shown = r.spec.clone();
                    Spec { group, ..shown } == t.spec
                })
            {
                *act = Some(Act::Start(t.spec.clone(), PER_KIND));
            }
            let narrowed = t.spec.in_scope
                || t.spec.invert
                || !(t.spec.host.trim().is_empty() && t.spec.filter.trim().is_empty());
            ui.toggle_value(
                &mut s.more_fields,
                if narrowed { "Narrow •" } else { "Narrow" },
            )
            .on_hover_text(
                "Only what is in scope, some hosts, the traffic a flow query selects, or the messages without the text",
            );
            ui.menu_button("History ▾", |ui| {
                ui.set_min_width(z(320.0));
                if s.past.is_empty() {
                    ui.weak("No searches yet");
                    return;
                }
                egui::ScrollArea::vertical()
                    .max_height(z(420.0))
                    .show(ui, |ui| {
                        for p in s.past.iter().take(RECENT) {
                            let n = p.results.map_or("not finished".into(), |n| {
                                format!("{n} result{}", if n == 1 { "" } else { "s" })
                            });
                            let label = super::organizer::clip(&p.spec.describe(), 70);
                            if ui
                                .add(egui::Button::new(label).right_text(RichText::new(n).weak()))
                                .clicked()
                            {
                                t.spec = p.spec.clone();
                                t.saved_id = None;
                                *act = Some(Act::Start(p.spec.clone(), PER_KIND));
                                ui.close();
                            }
                        }
                    });
                ui.separator();
                if ui.button("Clear history").clicked() {
                    *act = Some(Act::Call(SearchCall::ClearHistory, json!({})));
                    ui.close();
                }
            });
            if ui
                .add_enabled(ready, egui::Button::new("Save…"))
                .on_hover_text("Keep this search under a name, and be told of new matches")
                .clicked()
            {
                let old = s.saved.iter().find(|x| Some(x.id) == t.saved_id);
                s.form = Some(SaveForm {
                    name: old.map_or_else(|| t.spec.describe(), |o| o.name.clone()),
                    alert: old.is_some_and(|o| o.alert),
                });
            }
            let ran = t.run.as_ref().filter(|r| r.error.is_none());
            if ui
                .add_enabled(ran.is_some(), egui::Button::new("Export…"))
                .on_hover_text("Write everything this search finds to a CSV file")
                .clicked()
                && let Some(run) = ran
            {
                let path = crate::config::default_export_path("oxytalon-search.csv");
                s.export = Some(ExportForm {
                    spec: run.spec.clone(),
                    path: path.display().to_string(),
                    messages: false,
                    credentials: false,
                });
            }
        });
        if s.more_fields {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut t.spec.in_scope, "In scope only")
                    .on_hover_text("Only what was captured from targets that are in scope now");
                let url = t.spec.mode() == "url";
                let without = egui::Checkbox::new(&mut t.spec.invert, "Without the text");
                if ui
                    .add_enabled(!url, without)
                    .on_hover_text(
                        "The messages that do not have the text in the parts chosen: URL, headers, request or response body",
                    )
                    .changed()
                    && t.spec.invert
                {
                    t.spec.group = false;
                    t.spec.kinds.retain(|k| MESSAGE.contains(&k.as_str()));
                    if t.spec.kinds.is_empty() {
                        t.spec.kinds.push("response".into());
                    }
                }
                ui.separator();
                ui.label("Host contains");
                ui.add(
                    egui::TextEdit::singleline(&mut t.spec.host)
                        .hint_text("any")
                        .desired_width(z(180.0)),
                );
                ui.label("Flow query");
                ui.add(
                    egui::TextEdit::singleline(&mut t.spec.filter)
                        .hint_text("for example status:500 AND method:POST")
                        .desired_width(z(320.0)),
                )
                .on_hover_text(
                    "Narrows the captured traffic and what was found on it; findings, workflows, jobs and the like are not narrowed",
                );
            });
        }
        save_form(ui, s, act);
        let t = &s.tabs[s.active];
        ui.horizontal_wrapped(|ui| {
            if let Some((ok, text)) = &s.status {
                ui.colored_label(if *ok { GREEN } else { RED }, text);
            }
            let Some(run) = &t.run else {
                if s.status.is_none() {
                    ui.weak(
                        "URLs, messages, headers, parameters, cookies, scripts, secrets, findings, comments, workflows, jobs, the Organizer and Replay",
                    );
                }
                return;
            };
            if let Some(e) = &run.error {
                ui.colored_label(RED, e);
            } else if running {
                ui.spinner();
                ui.weak(format!(
                    "{} found, {} of {} looked at",
                    run.items.len(),
                    run.scanned,
                    run.total
                ));
            } else if run.done || run.look > 0 {
                ui.weak(match run.items.len() {
                    0 => format!("Nothing found for {}", run.spec.describe()),
                    1 => format!("1 result for {}", run.spec.describe()),
                    n => format!("{n} results for {}", run.spec.describe()),
                });
            } else {
                ui.weak(format!(
                    "Stopped at {} of {}, {} found",
                    run.scanned,
                    run.total,
                    run.items.len()
                ));
            }
            if t.watch && run.error.is_none() && !running {
                ui.colored_label(
                    GREEN,
                    match run.came_in() {
                        0 => "watching".to_string(),
                        n => format!("watching, {n} came in"),
                    },
                );
            }
            let stopped = t.pending.is_none() && !run.done;
            if stopped && ui.small_button("Continue").clicked() {
                *act = Some(Act::Continue);
            }
            if !running && !run.limited.is_empty() && run.per_kind < PER_KIND_MORE {
                let kinds: Vec<&str> = run.limited.iter().map(|k| kind_title(k)).collect();
                if ui
                    .small_button("Show more")
                    .on_hover_text(format!(
                        "Only the first {} were kept for: {}",
                        run.per_kind,
                        kinds.join(", ")
                    ))
                    .clicked()
                {
                    *act = Some(Act::Start(run.spec.clone(), PER_KIND_MORE));
                }
            }
            for n in &run.notes {
                ui.colored_label(AMBER, n);
            }
        });
        ui.add_space(z(2.0));
    }

    /// Results per kind, saved searches and alerts.
    fn search_nav(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let s = &mut self.search;
        let t = &s.tabs[s.active];
        ui.strong("Results");
        if let Some(run) = &t.run {
            let results = s.show == Show::Results;
            let all = results && t.only.is_none();
            if count_row(ui, all, "Everything", &run.items.len().to_string()).clicked() {
                *act = Some(Act::Only(None));
            }
            for (id, title) in KINDS {
                let Some(n) = run.counts.get(id) else {
                    continue;
                };
                let more = if run.limited.iter().any(|l| l == id) {
                    "+"
                } else {
                    ""
                };
                let on = results && t.only.as_deref() == Some(id);
                if count_row(ui, on, title, &format!("{n}{more}")).clicked() {
                    *act = Some(Act::Only(Some(id.into())));
                }
            }
        } else {
            ui.weak("Nothing searched yet");
        }

        ui.add_space(z(10.0));
        ui.strong("Saved searches");
        if s.saved.is_empty() {
            ui.weak("None. Save… keeps the search in the field above.");
        }
        let mut confirm = s.confirm_delete;
        for x in &s.saved {
            let count = match (x.alert, x.unseen) {
                (_, n) if n > 0 => format!("{n} new"),
                (true, _) => "watching".into(),
                _ => String::new(),
            };
            let mut hover = x.spec.describe();
            if let Some(e) = &x.error {
                hover.push_str(&format!("\nThe last check failed: {e}"));
            }
            let r = count_row(ui, t.saved_id == Some(x.id), &x.name, &count).on_hover_text(hover);
            if r.clicked() {
                *act = Some(Act::Load(x.clone()));
            }
            r.context_menu(|ui| {
                if ui.button("Search").clicked() {
                    *act = Some(Act::Load(x.clone()));
                    ui.close();
                }
                if ui.button("Show its alerts").clicked() {
                    *act = Some(Act::Show(Show::Alerts(Some(x.id))));
                    ui.close();
                }
                let toggle = if x.alert {
                    "Stop watching"
                } else {
                    "Watch for new matches"
                };
                if ui.button(toggle).clicked() {
                    *act = Some(Act::Call(
                        SearchCall::Save,
                        json!({ "id": x.id, "name": x.name, "search": x.spec.json(), "alert": !x.alert }),
                    ));
                    ui.close();
                }
                ui.separator();
                if ui.button("Delete").clicked() {
                    confirm = Some(x.id);
                    ui.close();
                }
            });
            if confirm == Some(x.id) {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Delete it with its alerts?");
                    if ui.button("Delete").clicked() {
                        *act = Some(Act::Call(SearchCall::Delete, json!({ "id": x.id })));
                        confirm = None;
                    }
                    if ui.button("Keep").clicked() {
                        confirm = None;
                    }
                });
            }
        }
        s.confirm_delete = confirm;

        ui.add_space(z(10.0));
        ui.strong("Alerts");
        let unseen = s.unseen();
        let n = if unseen > 0 {
            format!("{unseen} new")
        } else {
            String::new()
        };
        let on = s.show == Show::Alerts(None);
        if count_row(ui, on, "All alerts", &n)
            .on_hover_text("What saved searches that watch found in newly stored data")
            .clicked()
        {
            *act = Some(Act::Show(Show::Alerts(None)));
        }
        if let Show::Alerts(id) = s.show {
            ui.horizontal_wrapped(|ui| {
                let some = !s.alerts.is_empty();
                for (label, delete) in [("Mark all seen", false), ("Clear", true)] {
                    if ui.add_enabled(some, egui::Button::new(label)).clicked() {
                        *act = Some(Act::Call(
                            SearchCall::ResolveAlerts,
                            json!({ "search_id": id, "delete": delete }),
                        ));
                    }
                }
            });
        }
    }

    /// The selected result or alert.
    fn search_selected(&self) -> Option<(&Item, Spec)> {
        let s = &self.search;
        let t = s.tab();
        match s.show {
            Show::Results => {
                let run = t.run.as_ref()?;
                let at = run.index.get(t.selected.as_ref()?)?;
                Some((&run.items[*at], run.spec.clone()))
            }
            Show::Alerts(_) => {
                let a = s.alerts.iter().find(|a| Some(a.id) == s.selected_alert)?;
                let of = s.saved.iter().find(|x| x.id == a.search_id);
                Some((&a.item, of.map(|x| x.spec.clone()).unwrap_or_default()))
            }
        }
    }

    fn search_rows(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let s = &self.search;
        let alerts = s.show != Show::Results;
        let t = s.tab();
        let shown: &[usize] = t.run.as_ref().map_or(&[], |r| &r.shown);
        let n = if alerts { s.alerts.len() } else { shown.len() };
        if n == 0 {
            ui.add_space(z(8.0));
            ui.horizontal(|ui| {
                ui.add_space(z(8.0));
                if alerts {
                    ui.weak(
                        "No alerts. Save a search with “Tell me about new matches” to be told of what comes in.",
                    );
                } else if t.run.is_none() {
                    ui.weak(
                        "Type what to look for and press Enter, or choose kinds and leave the field empty to list all of them.",
                    );
                }
            });
            return;
        }
        let run = t.run.as_ref();
        let item = |i: usize| -> &Item {
            match run {
                Some(r) if !alerts => &r.items[shown[i]],
                _ => &s.alerts[i].item,
            }
        };
        let selected = (0..n).find(|i| {
            if alerts {
                Some(s.alerts[*i].id) == s.selected_alert
            } else {
                Some(&item(*i).key) == t.selected.as_ref()
            }
        });
        let keys = crate::nav::ListNav::begin(ui, 0..n, selected);
        let mut pick = keys.pick;
        let mut open = selected.filter(|_| {
            ui.memory(|m| m.focused().is_none()) && ui.input(|i| i.key_pressed(egui::Key::Enter))
        });
        let keep = crate::panes::rows(ui, "search", row_h());
        let mut area = keep.area(
            egui::ScrollArea::vertical()
                .id_salt("search-rows")
                .auto_shrink(false),
        );
        if let Some(y) = keys.index.and_then(|i| {
            let total = row_h() + ui.spacing().item_spacing.y;
            crate::nav::reveal(keep.offset, ui.available_height(), i, total)
        }) {
            area = area.vertical_scroll_offset(y);
        }
        let sel_bg = ui.visuals().selection.bg_fill;
        let hover_bg = ui.visuals().widgets.hovered.weak_bg_fill;
        let out = area.show_rows(ui, row_h(), n, |ui, range| {
            for i in range {
                let it = item(i);
                let (rect, resp) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), row_h()),
                    egui::Sense::click(),
                );
                if selected == Some(i) {
                    ui.painter().rect_filled(rect, 2.0, sel_bg);
                } else if resp.hovered() {
                    ui.painter().rect_filled(rect, 2.0, hover_bg);
                }
                let note = if alerts {
                    let a = &s.alerts[i];
                    let new = if a.seen { "" } else { "new, " };
                    let times = if a.count > 1 {
                        format!(", {} times", a.count)
                    } else {
                        String::new()
                    };
                    format!("{new}{} at {}{times}", a.search, clock(a.last_ms))
                } else {
                    seen(it)
                };
                let new = match run {
                    Some(r) if !alerts => r.looks[shown[i]] > 0,
                    _ => !s.alerts[i].seen,
                };
                result_row(ui, rect, it, &note, new);
                if resp.clicked() {
                    pick = Some(i);
                }
                if resp.double_clicked() {
                    open = Some(i);
                }
                resp.context_menu(|ui| {
                    pick = Some(i);
                    for p in it.opens() {
                        if ui.button(p.button()).clicked() {
                            let find = self.search_spec_of(i).find(&it.target, it.matches.first());
                            *act = Some(Act::Open(p, find));
                            ui.close();
                        }
                    }
                    if ui.button("Copy the match").clicked() {
                        if let Some(m) = it.matches.first() {
                            ui.ctx().copy_text(m.text.clone());
                        }
                        ui.close();
                    }
                });
            }
        });
        keep.shown(ui, out.state.clamped_offset().y);
        if let Some(i) = open
            && let it = item(i)
            && let Some(p) = it.opens().into_iter().next()
        {
            let find = self.search_spec_of(i).find(&it.target, it.matches.first());
            *act = Some(Act::Open(p, find));
        }
        let picked = pick.or(open).map(|i| {
            if alerts {
                (None, Some((s.alerts[i].id, s.alerts[i].seen)))
            } else {
                (Some(item(i).key.clone()), None)
            }
        });
        match picked {
            Some((Some(key), _)) => self.search.tab_mut().selected = Some(key),
            Some((_, Some((id, seen)))) => {
                self.search.selected_alert = Some(id);
                if !seen {
                    if let Some(a) = self.search.alerts.iter_mut().find(|a| a.id == id) {
                        a.seen = true;
                    }
                    self.search_call(
                        SearchCall::ResolveAlerts,
                        json!({ "ids": [id], "delete": false }),
                    );
                }
            }
            _ => {}
        }
    }

    /// The search that found row `i` of the list.
    fn search_spec_of(&self, i: usize) -> Spec {
        let s = &self.search;
        match s.show {
            Show::Results => s.tab().run.as_ref().map(|r| r.spec.clone()),
            Show::Alerts(_) => s
                .alerts
                .get(i)
                .and_then(|a| s.saved.iter().find(|x| x.id == a.search_id))
                .map(|x| x.spec.clone()),
        }
        .unwrap_or_default()
    }

    /// The selected result: where to open it and every match kept.
    fn search_detail(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let Some((item, spec)) = self.search_selected() else {
            return;
        };
        ui.horizontal_wrapped(|ui| {
            for p in item.opens() {
                if ui.button(p.button()).clicked() {
                    let find = spec.find(&item.target, item.matches.first());
                    *act = Some(Act::Open(p, find));
                }
            }
            if ui
                .button("Copy match")
                .on_hover_text("The first match, as text")
                .clicked()
                && let Some(m) = item.matches.first()
            {
                ui.ctx().copy_text(m.text.clone());
            }
            ui.weak(format!(
                "{}, {}",
                kind_title(&item.kind),
                if item.ts_ms > 0 {
                    clock(item.ts_ms)
                } else {
                    "no time".into()
                }
            ));
        });
        egui::ScrollArea::vertical()
            .id_salt("search-detail-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(&item.title).strong()).wrap());
                if !item.detail.is_empty() {
                    ui.weak(&item.detail);
                }
                for m in &item.matches {
                    ui.add_space(z(6.0));
                    let at = if m.line > 1 {
                        format!("{}, line {}, byte {}", m.field, m.line, m.offset)
                    } else {
                        format!("{}, byte {}", m.field, m.offset)
                    };
                    ui.label(RichText::new(at).small());
                    let job = context(ui, m, usize::MAX, false);
                    ui.add(egui::Label::new(job).wrap());
                }
                let more = item.hits.saturating_sub(item.matches.len() as u64);
                if more > 0 {
                    ui.add_space(z(4.0));
                    ui.weak(format!("{more} more in the same place"));
                }
                if item.places.is_empty() {
                    return;
                }
                ui.add_space(z(6.0));
                ui.label(RichText::new(places_text(item)).small());
                for p in &item.places {
                    let Some(to) = opens(&p.target, p.hit.as_ref()).into_iter().next() else {
                        ui.weak(&p.detail);
                        continue;
                    };
                    let hover = format!("{}, {}", to.button(), clock(p.ts_ms));
                    let label = if p.count > 1 {
                        format!("{} ({} times)", p.detail, p.count)
                    } else {
                        p.detail.clone()
                    };
                    if ui.link(label).on_hover_text(hover).clicked() {
                        let find = spec.find(&p.target, p.hit.as_ref());
                        *act = Some(Act::Open(to, find));
                    }
                }
            });
    }

    fn search_export_form(&mut self, ctx: &egui::Context) {
        let s = &mut self.search;
        let busy = s.calls.iter().any(|(c, _)| *c == SearchCall::Export);
        let Some(form) = &mut s.export else { return };
        let mut done = None;
        let r = egui::Modal::new(egui::Id::unique("search-export")).show(ctx, |ui| {
            ui.set_width(z(460.0));
            ui.heading("Export the results");
            ui.label(
                RichText::new(format!(
                    "Everything found for {}, as CSV.",
                    form.spec.describe()
                ))
                .weak(),
            );
            ui.horizontal(|ui| {
                ui.label("File");
                ui.add(egui::TextEdit::singleline(&mut form.path).desired_width(z(360.0)));
            });
            ui.checkbox(
                &mut form.messages,
                "With the whole request and response, in Base64",
            );
            super::hidden::switch(ui, &mut form.credentials);
            ui.label(RichText::new("On this machine; an existing file is replaced.").weak());
            if let Some((false, e)) = &s.status {
                ui.colored_label(RED, e);
            }
            ui.horizontal(|ui| {
                let ready = !busy && !form.path.trim().is_empty();
                if ui.add_enabled(ready, egui::Button::new("Export")).clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
                if busy {
                    ui.spinner();
                }
            });
        });
        if r.should_close() {
            done.get_or_insert(false);
        }
        match done {
            None => {}
            Some(false) => {
                s.export = None;
                s.status = None;
                s.calls.retain(|(c, _)| *c != SearchCall::Export);
            }
            Some(true) => {
                let req = json!({
                    "search": form.spec.json(),
                    "messages": form.messages,
                    "include_credentials": form.credentials,
                });
                s.status = None;
                self.search_call(SearchCall::Export, req);
            }
        }
    }
}

/// A URL as a "links to" search takes it: http and https alike, and the
/// folder itself as well as what is below it.
fn link_target(url: &str) -> String {
    let url = url.split_once("://").map_or(url, |(_, rest)| rest);
    let url = url.split(['?', '#']).next().unwrap_or(url);
    url.trim_end_matches('/').to_string()
}

/// How often a result was seen, or in how many places.
fn seen(it: &Item) -> String {
    match (it.places.len(), it.count) {
        (0 | 1, 0 | 1) => String::new(),
        (0 | 1, n) => format!("seen {n} times"),
        _ => places_text(it),
    }
}

fn places_text(it: &Item) -> String {
    let more = if it.more_places { "+" } else { "" };
    let s = if it.places.len() == 1 { "" } else { "s" };
    format!("{}{more} place{s}", it.places.len())
}

/// The searches open, and one more.
fn tabs_row(ui: &mut egui::Ui, s: &SearchUi, act: &mut Option<Act>) {
    ui.horizontal_wrapped(|ui| {
        for (i, t) in s.tabs.iter().enumerate() {
            let mut label = t.title();
            if t.watch {
                label.push_str(" •");
            }
            let hover = match &t.run {
                Some(r) => r.spec.describe(),
                None => "Not searched yet".into(),
            };
            let tab = ui
                .selectable_label(i == s.active, label)
                .on_hover_text(hover);
            if tab.clicked() {
                *act = Some(Act::Tab(i));
            }
            if tab.middle_clicked() {
                *act = Some(Act::CloseTab(i));
            }
            let spare = s.tabs.len() > 1 || t.run.is_some();
            if spare
                && ui
                    .small_button("✖")
                    .on_hover_text("Close this search")
                    .clicked()
            {
                *act = Some(Act::CloseTab(i));
            }
            ui.separator();
        }
        let room = s.tab().run.is_some() && s.tabs.len() < TABS;
        if ui
            .add_enabled(room, egui::Button::new("+").small())
            .on_hover_text("Another search, next to this one")
            .clicked()
        {
            *act = Some(Act::NewTab);
        }
    });
}

fn kinds_menu(ui: &mut egui::Ui, kinds: &mut Vec<String>, url: bool) {
    let label = match kinds.as_slice() {
        [] if url => "Links ▾".to_string(),
        [] => "Everywhere ▾".to_string(),
        [one] => format!("{} ▾", kind_title(one)),
        many => format!("{} kinds ▾", many.len()),
    };
    let config = egui::containers::menu::MenuConfig::new()
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
    egui::containers::menu::MenuButton::new(label)
        .config(config)
        .ui(ui, |ui| {
            let mut all = kinds.is_empty();
            let everywhere = if url { "Links (default)" } else { "Everywhere" };
            let r = ui.checkbox(&mut all, everywhere);
            let r = if url {
                r
            } else {
                r.on_hover_text(
                    "All but the last three, which are read out of responses only when chosen",
                )
            };
            if r.clicked() {
                kinds.clear();
            }
            ui.separator();
            for (id, title) in KINDS {
                if id == NAMED_ONLY[0] {
                    ui.separator();
                }
                let mut on = kinds.iter().any(|k| k == id);
                let fits = !url || id == "url" || id == "link";
                if ui
                    .add_enabled(fits, egui::Checkbox::new(&mut on, title))
                    .clicked()
                {
                    kinds.retain(|k| k != id);
                    if on {
                        kinds.push(id.into());
                        kinds.sort_by_key(|k| kind_order(k));
                    }
                }
            }
        });
}

fn save_form(ui: &mut egui::Ui, s: &mut SearchUi, act: &mut Option<Act>) {
    let Some(form) = &mut s.form else {
        return;
    };
    let t = &s.tabs[s.active];
    let mut close = false;
    let old = t.saved_id.filter(|id| s.saved.iter().any(|x| x.id == *id));
    ui.horizontal_wrapped(|ui| {
        ui.label("Name");
        ui.add(egui::TextEdit::singleline(&mut form.name).desired_width(z(220.0)));
        ui.checkbox(&mut form.alert, "Tell me about new matches")
            .on_hover_text("From now on, what is stored and matches is listed under Alerts");
        let ready = !form.name.trim().is_empty() && t.spec.ready();
        let mut save = |ui: &mut egui::Ui, label: &str, id: Option<i64>| {
            if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                let mut r = json!({
                    "name": form.name.trim(),
                    "search": t.spec.json(),
                    "alert": form.alert,
                });
                if let Some(id) = id {
                    r["id"] = json!(id);
                }
                *act = Some(Act::Call(SearchCall::Save, r));
            }
        };
        if old.is_some() {
            save(ui, "Save changes", old);
            save(ui, "Save as new", None);
        } else {
            save(ui, "Save", None);
        }
        close = ui.button("Cancel").clicked();
    });
    if close {
        s.form = None;
    }
}

/// A row of the left pane: a name and a count at its right.
fn count_row(ui: &mut egui::Ui, on: bool, title: &str, count: &str) -> egui::Response {
    let w = ui.available_width();
    ui.add(
        egui::Button::selectable(on, title)
            .right_text(RichText::new(count).weak())
            .truncate()
            .min_size(egui::vec2(w, 0.0)),
    )
}

/// One result: its kind, title and note, and the first match below.
fn result_row(ui: &egui::Ui, rect: egui::Rect, it: &Item, note: &str, strong: bool) {
    let v = ui.visuals();
    let body = crate::fonts::body(13.0);
    let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    let (left, right) = (rect.left() + z(6.0), rect.right() - z(6.0));
    let tag_w = z(130.0);
    let half = rect.height() / 2.0;
    let line = |job: LayoutJob, x: f32, width: f32, y: f32| {
        let mut job = job;
        job.wrap.max_width = width.max(1.0);
        job.wrap.max_rows = 1;
        job.wrap.break_anywhere = true;
        let g = ui.fonts_mut(|f| f.layout_job(job));
        let w = g.size().x;
        let h = g.size().y;
        painter.galley(
            egui::pos2(x, y + (half - h) / 2.0),
            g,
            ui.visuals().text_color(),
        );
        w
    };
    let simple = |t: &str, c: Color32| {
        LayoutJob::single_section(t.to_string(), TextFormat::simple(body.clone(), c))
    };
    line(
        simple(kind_title(&it.kind), kind_color(&it.kind)),
        left,
        tag_w - z(8.0),
        rect.top(),
    );
    let mut end = right;
    if !note.is_empty() {
        let job = simple(note, if strong { AMBER } else { v.weak_text_color() });
        let g = ui.fonts_mut(|f| f.layout_job(job.clone()));
        let w = g.size().x.min((right - left) / 2.0);
        end = right - w - z(10.0);
        line(job, right - w, w + 1.0, rect.top());
    }
    let x = left + tag_w;
    line(
        simple(&it.title, v.strong_text_color()),
        x,
        end - x,
        rect.top(),
    );
    if let Some(m) = it.matches.first() {
        line(
            context(ui, m, 40, true),
            x,
            right - x,
            rect.top() + half - z(1.0),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: &str, key: &str, target: Value) -> Item {
        serde_json::from_value(json!({
            "kind": kind, "key": key, "target": target, "count": 1, "hits": 1,
            "matches": [{"field": "body", "offset": 300_000, "match": "x"}],
        }))
        .unwrap()
    }

    #[test]
    fn the_kinds_are_the_daemons() {
        let daemon: Vec<(&str, &str)> = oxytalon_core::search::Kind::ALL
            .iter()
            .map(|k| (k.id(), k.title()))
            .collect();
        assert_eq!(KINDS.to_vec(), daemon);
        let parts: Vec<&str> = oxytalon_core::search::Kind::ALL
            .iter()
            .filter(|k| k.is_part())
            .map(|k| k.id())
            .collect();
        assert_eq!(NAMED_ONLY.to_vec(), parts);
    }

    #[test]
    fn a_spec_is_taken_by_the_daemon_and_read_back() {
        let s = Spec {
            text: "de ad".into(),
            mode: "hex".into(),
            kinds: vec!["url".into()],
            host: " a.test ".into(),
            ..Default::default()
        };
        let sent: oxytalon_core::search::SearchFor = serde_json::from_value(s.json()).unwrap();
        assert_eq!(sent.host, "a.test");
        let back: Spec = serde_json::from_value(serde_json::to_value(sent).unwrap()).unwrap();
        assert_eq!(back.describe(), s.describe());
        assert_eq!(
            s.describe(),
            "hex de ad, in URLs and endpoints, host a.test"
        );
    }

    #[test]
    fn pages_merge_and_keep_the_kinds_together() {
        let mut run = Run::default();
        let page = |items: Vec<Item>, done| Reply {
            items,
            done,
            next: (!done).then(|| json!({"group": "flows"})),
            ..Default::default()
        };
        let flow = json!({"type": "flow", "id": 1});
        run.add(
            page(
                vec![
                    item("finding", "f1", json!({"type": "finding", "id": 4})),
                    item("url", "u1", flow.clone()),
                ],
                false,
            ),
            None,
        );
        assert_eq!(run.request(true)["cursor"]["group"], "flows");
        run.add(
            page(
                vec![
                    item("url", "u1", flow.clone()),
                    item("url", "u2", flow.clone()),
                ],
                true,
            ),
            None,
        );
        let keys: Vec<&str> = run
            .shown
            .iter()
            .map(|i| run.items[*i].key.as_str())
            .collect();
        assert_eq!(keys, ["u1", "u2", "f1"]);
        assert_eq!((run.items[1].count, run.counts["url"]), (2, 2));
        run.order(Some("finding"));
        assert_eq!(run.shown.len(), 1);
    }

    #[test]
    fn a_result_opens_where_it_lives() {
        let at = |t: Value| item("url", "k", t).opens();
        assert_eq!(
            at(json!({"type": "flow", "id": 7, "part": "response.body"})),
            [Goto::Flow {
                id: 7,
                response: Some(true),
                offset: 300_000
            }]
        );
        let head = Goto::Flow {
            id: 7,
            response: Some(false),
            offset: 0,
        };
        assert_eq!(
            at(json!({"type": "flow", "id": 7, "part": "request.head"})),
            [head]
        );
        let p = at(json!({"type": "finding", "id": 3, "flow": 9}));
        assert_eq!(p[0], Goto::Finding(3));
        assert!(matches!(p[1], Goto::Flow { id: 9, .. }));
        assert_eq!(at(json!({"type": "lead", "id": 4})), [Goto::Lead(4)]);
        let p = at(json!({"type": "component", "id": 1, "finding": 3, "flow": 9}));
        assert_eq!(p[0], Goto::Finding(3));
        let p = at(json!({"type": "component", "id": 1, "finding": null, "flow": 9}));
        assert!(matches!(p[..], [Goto::Flow { id: 9, .. }]));
        // Code is read in the response, an item in JS Miner.
        let code = at(json!({"type": "js_asset", "hash": "ab", "flow": 9}));
        assert!(matches!(
            code[0],
            Goto::Flow {
                id: 9,
                response: Some(true),
                ..
            }
        ));
        let found = at(json!({"type": "js_asset", "hash": "ab", "flow": 9, "item": 1}));
        assert_eq!(found[0], Goto::Js("ab".into()));
        assert_eq!(
            at(json!({"type": "websocket", "flow": 2, "seq": 5}))[0],
            Goto::WebSocket(2, 5)
        );
        assert!(at(json!({"type": "tomorrow"})).is_empty());
    }

    #[test]
    fn the_find_bar_gets_the_same_search() {
        let s = Spec {
            text: "DE ad ?? 0a".into(),
            mode: "hex".into(),
            ..Default::default()
        };
        let hits =
            |hay: &[u8], s: &Spec| crate::find::hits(hay, &s.find(&Value::Null, None)).unwrap();
        assert_eq!(hits(b"x\xde\xad\xff\n", &s)[0], 1..5);
        let s = Spec {
            text: "a+".into(),
            ..Default::default()
        };
        let found = hits(b"aa A+", &s);
        assert_eq!((found.len(), &found[0]), (1, &(3..5)));

        // What was read out of the response is looked for as it stands
        // there; a list has only what it found.
        let first = Hit {
            text: "Server: a…".into(),
            ..Default::default()
        };
        let part = json!({"type": "flow", "id": 1, "find": "/a?b=1&amp;c"});
        assert_eq!(s.find(&part, Some(&first)).text, "/a?b=1&amp;c");
        let list = Spec::default();
        assert_eq!(list.find(&Value::Null, Some(&first)).text, "Server: a");
        let without = Spec { invert: true, ..s };
        assert_eq!(without.find(&Value::Null, Some(&first)).text, "");
    }

    #[test]
    fn a_watch_puts_what_came_in_first() {
        let flow = json!({"type": "flow", "id": 1});
        let page = |keys: &[&str], mark: i64| Reply {
            items: keys.iter().map(|k| item("url", k, flow.clone())).collect(),
            done: true,
            marks: Some(json!({ "flows": mark })),
            scanned: 1,
            ..Default::default()
        };
        let mut run = Run::default();
        run.add(page(&["a", "b"], 5), None);
        assert!(run.request(false).get("since").is_none());
        let r = run.look_again();
        assert_eq!(
            (&r["since"]["flows"], &r["no_history"]),
            (&json!(5), &json!(true))
        );
        run.add(page(&["b", "c"], 9), None);
        assert_eq!(run.look_again()["since"]["flows"], 9);
        let keys: Vec<&str> = run
            .shown
            .iter()
            .map(|i| run.items[*i].key.as_str())
            .collect();
        assert_eq!(keys, ["c", "a", "b"]);
        assert_eq!((run.came_in(), run.items[1].count), (1, 2));
    }

    #[test]
    fn grouped_values_gather_their_places() {
        let grouped = |places: Value| -> Item {
            serde_json::from_value(json!({
                "kind": "parameter", "key": "k", "count": 1, "places": places,
            }))
            .unwrap()
        };
        let mut run = Run::default();
        for places in [
            json!([{"key": "p", "count": 1}, {"key": "q", "count": 1}]),
            json!([{"key": "q", "count": 2}, {"key": "r", "count": 1}]),
        ] {
            let items = vec![grouped(places)];
            run.add(
                Reply {
                    items,
                    ..Default::default()
                },
                None,
            );
        }
        let counts: Vec<u64> = run.items[0].places.iter().map(|p| p.count).collect();
        assert_eq!(counts, [1, 3, 1]);
        assert_eq!(seen(&run.items[0]), "3 places");
    }

    #[test]
    fn tabs_open_and_close_around_the_one_shown() {
        let mut s = SearchUi::default();
        s.open_tab();
        assert_eq!(s.tabs.len(), 1, "an unused tab is used first");
        for n in 0..3 {
            s.open_tab();
            s.tab_mut().run = Some(Run::default());
            s.tab_mut().spec.text = n.to_string();
        }
        s.activate(1);
        s.close_tab(0);
        assert_eq!((s.active, s.tab().spec.text.as_str()), (0, "1"));
        s.close_tab(1);
        s.close_tab(0);
        assert_eq!((s.tabs.len(), s.tab().run.is_none()), (1, true));
    }

    #[test]
    fn references_are_looked_for_whatever_the_scheme() {
        assert_eq!(link_target("https://a.test:8443/x/?q=1#f"), "a.test:8443/x");
        assert_eq!(link_target("http://a.test/"), "a.test");
    }
}
