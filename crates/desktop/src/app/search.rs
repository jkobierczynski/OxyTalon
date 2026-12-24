//! The Search view: one search over everything the project holds. The
//! query at the top; on the left what was found per kind, the saved
//! searches and their alerts; the results in the middle, each with its
//! first match; every match of the selected one below. Opening a result
//! goes to its own view, with the text already in the message's Find bar.
//!
//! The daemon searches in short calls that hand back a cursor: results
//! appear as they are found, the search goes on while another view is
//! shown, and stopping it is not asking for more. Titles and matches carry
//! target text: shown as plain text.

use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{Receiver, TryRecvError};

use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, RichText};
use serde::Deserialize;
use serde_json::{Value, json};

use super::collaborator::clock;
use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::SearchCall;
use crate::panes::z;

/// The daemon's kinds of result, in the order they are listed.
const KINDS: [(&str, &str); 17] = [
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
    ("finding", "Findings"),
    ("comment", "Comments"),
    ("note", "Notes"),
    ("workflow", "Workflows"),
    ("job", "Jobs and results"),
    ("organizer", "Organizer"),
    ("replay", "Replay"),
];
const MODES: [(&str, &str, &str); 3] = [
    ("text", "Text", "The text as it is"),
    ("regex", "Regex", "A regular expression over bytes"),
    ("hex", "Hex", "Bytes in hexadecimal, ?? for any byte"),
];
/// Results per kind, first and after "Show more".
const PER_KIND: u64 = 200;
const PER_KIND_MORE: u64 = 5000;
/// How long one call may take: short, so results keep coming in.
const BUDGET_MS: u64 = 250;
/// Alerts listed at once.
const ALERTS: u64 = 500;
/// Past searches in the History menu.
const RECENT: usize = 30;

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
        "url" | "request" | "response" | "websocket" => BLUE,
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
        })
    }

    /// One line for the history and the saved searches.
    fn describe(&self) -> String {
        let mut d = match self.mode() {
            "text" => self.text.clone(),
            "regex" => format!("/{}/", self.text),
            m => format!("{m} {}", self.text),
        };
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
        d
    }

    /// The same search for a message's Find bar.
    fn find(&self) -> crate::find::Search {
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
        }
    }
}

impl Item {
    /// Where it is opened, the best place first.
    fn places(&self) -> Vec<Goto> {
        let t = &self.target;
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
            offset: match self.matches.first() {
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
    notes: Vec<String>,
}

/// A search that runs or ran.
#[derive(Default)]
struct Run {
    spec: Spec,
    per_kind: u64,
    items: Vec<Item>,
    index: HashMap<String, usize>,
    /// Rows of `items` in the order shown.
    shown: Vec<usize>,
    counts: BTreeMap<String, usize>,
    limited: Vec<String>,
    scanned: u64,
    total: u64,
    done: bool,
    next: Option<Value>,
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
        r
    }

    /// Take a call's results: a repeat only counts up, the first seen is
    /// the newest.
    fn add(&mut self, r: Reply, only: Option<&str>) {
        for i in r.items {
            match self.index.get(&i.key) {
                Some(at) => self.items[*at].count += i.count,
                None => {
                    self.index.insert(i.key.clone(), self.items.len());
                    *self.counts.entry(i.kind.clone()).or_default() += 1;
                    self.items.push(i);
                }
            }
        }
        for n in r.notes {
            if !self.notes.contains(&n) {
                self.notes.push(n);
            }
        }
        self.limited = r.limited;
        (self.scanned, self.total) = (r.scanned, r.total);
        (self.done, self.next) = (r.done, r.next);
        self.order(only);
    }

    /// By kind, each in the order found.
    fn order(&mut self, only: Option<&str>) {
        self.shown = (0..self.items.len())
            .filter(|i| only.is_none_or(|k| self.items[*i].kind == k))
            .collect();
        self.shown.sort_by_key(|i| kind_order(&self.items[*i].kind));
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

#[derive(Default)]
pub(super) struct SearchUi {
    loaded: bool,
    spec: Spec,
    /// The saved search the query field was filled from.
    saved_id: Option<i64>,
    more_fields: bool,
    pub(super) focus: bool,
    run: Option<Run>,
    pending: Option<Receiver<Result<Value, String>>>,
    calls: Vec<Call>,
    only: Option<String>,
    show: Show,
    selected: Option<String>,
    selected_alert: Option<i64>,
    saved: Vec<Saved>,
    alerts: Vec<Alert>,
    past: Vec<Past>,
    form: Option<SaveForm>,
    confirm_delete: Option<i64>,
    /// What the last change came to: ok and text.
    status: Option<(bool, String)>,
}

impl SearchUi {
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
    Open(Goto, Spec),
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
        self.view = View::Search;
        self.search.saved_id = None;
        self.search.spec = Spec {
            text,
            ..Default::default()
        };
        self.search_act(Act::Start(self.search.spec.clone(), PER_KIND));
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

    pub(super) fn search_tick(&mut self) {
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
        self.search_poll();
    }

    /// The running search's answer: keep it and ask for the rest.
    fn search_poll(&mut self) {
        let s = &mut self.search;
        let (Some(rx), Some(run)) = (&s.pending, &mut s.run) else {
            return;
        };
        let r = match rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("the search was cut off".into()),
        };
        s.pending = None;
        match r.and_then(|v| serde_json::from_value::<Reply>(v).map_err(|e| e.to_string())) {
            Ok(r) => {
                run.add(r, s.only.as_deref());
                if run.done {
                    self.search_call(SearchCall::History, json!({}));
                } else {
                    let req = run.request(false);
                    s.pending = Some(self.backend.search_json(SearchCall::Find, req));
                }
            }
            Err(e) => run.error = Some(e),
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
                s.saved_id = v["id"].as_i64();
                s.form = None;
                let name = v["name"].as_str().unwrap_or_default();
                s.status = Some((true, format!("Saved “{name}”")));
            }
            SearchCall::ClearHistory => {
                s.past.clear();
            }
            // Their event reloads what is listed.
            SearchCall::Delete | SearchCall::ResolveAlerts | SearchCall::Find => {}
        }
    }

    fn search_act(&mut self, act: Act) {
        let s = &mut self.search;
        match act {
            Act::Start(spec, per_kind) => {
                if spec.text.is_empty() {
                    return;
                }
                let run = Run {
                    spec,
                    per_kind,
                    ..Default::default()
                };
                let req = run.request(false);
                s.run = Some(run);
                s.show = Show::Results;
                s.only = None;
                s.selected = None;
                s.status = None;
                s.pending = Some(self.backend.search_json(SearchCall::Find, req));
            }
            Act::Stop => s.pending = None,
            Act::Continue => {
                if let Some(run) = &mut s.run {
                    run.error = None;
                    let req = run.request(false);
                    s.pending = Some(self.backend.search_json(SearchCall::Find, req));
                }
            }
            Act::Only(k) => {
                s.show = Show::Results;
                s.only = k;
                if let Some(run) = &mut s.run {
                    run.order(s.only.as_deref());
                }
            }
            Act::Load(saved) => {
                s.spec = saved.spec.clone();
                s.saved_id = Some(saved.id);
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
            Act::Open(to, spec) => self.search_go(to, &spec),
        }
    }

    /// Open a result in its view, with the search in the Find bars.
    fn search_go(&mut self, to: Goto, spec: &Spec) {
        let find = spec.find();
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
                self.flow_view.find(response, &find);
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
                self.replay_editor.set_search(&find);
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
        if let Some(a) = act {
            self.search_act(a);
        }
    }

    /// The query, its options and what the search is doing.
    fn search_bar(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let s = &mut self.search;
        let running = s.pending.is_some();
        ui.add_space(z(4.0));
        ui.horizontal_wrapped(|ui| {
            let hint = match s.spec.mode() {
                "hex" => "bytes, for example de ad ?? ef",
                "regex" => "regular expression, for example eyJ[\\w-]+\\.",
                _ => "search the whole project",
            };
            let field = ui.add(
                egui::TextEdit::singleline(&mut s.spec.text)
                    .hint_text(hint)
                    .font(crate::fonts::code(12.5))
                    .desired_width(z(420.0).min(ui.available_width() - z(20.0))),
            );
            if std::mem::take(&mut s.focus) {
                field.request_focus();
            }
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let ready = !s.spec.text.is_empty();
            if enter || ui.add_enabled(ready, egui::Button::new("Search")).clicked() {
                *act = Some(Act::Start(s.spec.clone(), PER_KIND));
            }
            if running && ui.button("Stop").clicked() {
                *act = Some(Act::Stop);
            }
            ui.separator();
            for (id, title, hover) in MODES {
                if ui
                    .selectable_label(s.spec.mode() == id, title)
                    .on_hover_text(hover)
                    .clicked()
                {
                    s.spec.mode = id.into();
                }
            }
            ui.add_enabled(
                s.spec.mode() != "hex",
                egui::Checkbox::new(&mut s.spec.case_sensitive, "Match case"),
            );
            ui.separator();
            kinds_menu(ui, &mut s.spec.kinds);
            let narrowed = !(s.spec.host.trim().is_empty() && s.spec.filter.trim().is_empty());
            ui.toggle_value(
                &mut s.more_fields,
                if narrowed { "Narrow •" } else { "Narrow" },
            )
            .on_hover_text("Only some hosts, or only the traffic a flow query selects");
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
                                s.spec = p.spec.clone();
                                s.saved_id = None;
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
                let old = s.saved.iter().find(|x| Some(x.id) == s.saved_id);
                s.form = Some(SaveForm {
                    name: old.map_or_else(|| s.spec.text.clone(), |o| o.name.clone()),
                    alert: old.is_some_and(|o| o.alert),
                });
            }
        });
        if s.more_fields {
            ui.horizontal_wrapped(|ui| {
                ui.label("Host contains");
                ui.add(
                    egui::TextEdit::singleline(&mut s.spec.host)
                        .hint_text("any")
                        .desired_width(z(180.0)),
                );
                ui.label("Flow query");
                ui.add(
                    egui::TextEdit::singleline(&mut s.spec.filter)
                        .hint_text("for example status:500 AND method:POST")
                        .desired_width(z(320.0)),
                )
                .on_hover_text(
                    "Narrows the captured traffic and what was found on it; findings, workflows, jobs and the like are not narrowed",
                );
            });
        }
        save_form(ui, s, act);
        ui.horizontal_wrapped(|ui| {
            if let Some((ok, text)) = &s.status {
                ui.colored_label(if *ok { GREEN } else { RED }, text);
            }
            let Some(run) = &s.run else {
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
            } else if run.done {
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
            if !running && !run.done && ui.small_button("Continue").clicked() {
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
        ui.strong("Results");
        if let Some(run) = &s.run {
            let results = s.show == Show::Results;
            let all = results && s.only.is_none();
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
                let on = results && s.only.as_deref() == Some(id);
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
            let r = count_row(ui, s.saved_id == Some(x.id), &x.name, &count).on_hover_text(hover);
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
        match s.show {
            Show::Results => {
                let run = s.run.as_ref()?;
                let at = run.index.get(s.selected.as_ref()?)?;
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
        let shown: &[usize] = s.run.as_ref().map_or(&[], |r| &r.shown);
        let n = if alerts { s.alerts.len() } else { shown.len() };
        if n == 0 {
            ui.add_space(z(8.0));
            ui.horizontal(|ui| {
                ui.add_space(z(8.0));
                if alerts {
                    ui.weak(
                        "No alerts. Save a search with “Tell me about new matches” to be told of what comes in.",
                    );
                } else if s.run.is_none() {
                    ui.weak("Type what to look for and press Enter.");
                }
            });
            return;
        }
        let run = s.run.as_ref();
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
                Some(&item(*i).key) == s.selected.as_ref()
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
                } else if it.count > 1 {
                    format!("seen {} times", it.count)
                } else {
                    String::new()
                };
                result_row(ui, rect, it, &note, alerts && !s.alerts[i].seen);
                if resp.clicked() {
                    pick = Some(i);
                }
                if resp.double_clicked() {
                    open = Some(i);
                }
                resp.context_menu(|ui| {
                    pick = Some(i);
                    for p in it.places() {
                        if ui.button(p.button()).clicked() {
                            let spec = self.search_spec_of(i);
                            *act = Some(Act::Open(p, spec));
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
            && let Some(p) = item(i).places().into_iter().next()
        {
            *act = Some(Act::Open(p, self.search_spec_of(i)));
        }
        let picked = pick.or(open).map(|i| {
            if alerts {
                (None, Some((s.alerts[i].id, s.alerts[i].seen)))
            } else {
                (Some(item(i).key.clone()), None)
            }
        });
        match picked {
            Some((Some(key), _)) => self.search.selected = Some(key),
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
            Show::Results => s.run.as_ref().map(|r| r.spec.clone()),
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
            for p in item.places() {
                if ui.button(p.button()).clicked() {
                    *act = Some(Act::Open(p, spec.clone()));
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
            });
    }
}

fn kinds_menu(ui: &mut egui::Ui, kinds: &mut Vec<String>) {
    let label = match kinds.as_slice() {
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
            if ui.checkbox(&mut all, "Everywhere").clicked() {
                kinds.clear();
            }
            ui.separator();
            for (id, title) in KINDS {
                let mut on = kinds.iter().any(|k| k == id);
                if ui.checkbox(&mut on, title).clicked() {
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
    let mut close = false;
    let old = s.saved_id.filter(|id| s.saved.iter().any(|x| x.id == *id));
    ui.horizontal_wrapped(|ui| {
        ui.label("Name");
        ui.add(egui::TextEdit::singleline(&mut form.name).desired_width(z(220.0)));
        ui.checkbox(&mut form.alert, "Tell me about new matches")
            .on_hover_text("From now on, what is stored and matches is listed under Alerts");
        let ready = !form.name.trim().is_empty() && !s.spec.text.is_empty();
        let mut save = |ui: &mut egui::Ui, label: &str, id: Option<i64>| {
            if ui.add_enabled(ready, egui::Button::new(label)).clicked() {
                let mut r = json!({
                    "name": form.name.trim(),
                    "search": s.spec.json(),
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
        let at = |t: Value| item("url", "k", t).places();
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
        let hits = |hay: &[u8], s: &Spec| crate::find::hits(hay, &s.find()).unwrap();
        assert_eq!(hits(b"x\xde\xad\xff\n", &s)[0], 1..5);
        let s = Spec {
            text: "a+".into(),
            ..Default::default()
        };
        let found = hits(b"aa A+", &s);
        assert_eq!((found.len(), &found[0]), (1, &(3..5)));
    }
}
