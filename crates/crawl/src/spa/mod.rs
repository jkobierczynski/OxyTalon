//! The browser (SPA) crawler's logic: which page states exist, which action
//! to try next, and how each state was reached. Pure: the engine drives a
//! real browser and reports back what it saw.
//!
//! The engine runs it as a loop, one action at a time:
//! ```text
//! while let Next::Run(task) = spa.step() {
//!     // Reach task.parent (or replay task.path from its first step), do
//!     // task.action, wait for the network to go quiet, run COLLECTOR_JS.
//!     spa.record(&task, Outcome::Seen(snapshot));
//!     // Requests seen meanwhile: spa.request(method, url, kind, state, initiator)
//! }
//! let report = spa.report();
//! ```
//!
//! A **state** is a screen: the URL's route (path with ids collapsed,
//! query parameter names, a `#/` client route) plus the page's structure
//! (tags, forms, clickable elements; not their text). A list with other rows
//! is the same state; another screen is a new one. Each state keeps the
//! **path** that reached it: a `navigate` to a URL and the clicks and form
//! submits after it, so it can be reproduced.
//!
//! Links and client routes become navigations (reproducible from the URL
//! alone); buttons, menu items and other clickable elements become clicks
//! from the state they were seen on; forms become fill-and-submit actions
//! (GET forms always, POST forms only with `submit_posts`). The
//! [`DoNotClick`] list (a project setting) keeps the crawler off logout,
//! delete, checkout and the like; what it skipped is in the report.

mod endpoints;
mod forms;
mod js_seeds;
mod safety;
mod snapshot;

use std::collections::{HashMap, HashSet, VecDeque};

use serde::Serialize;

pub use endpoints::{Endpoint, Endpoints, Kind, route_of};
pub use forms::{FormValue, Unfillable, fills, text_value};
pub use js_seeds::{JsEndpoint, seed_urls};
pub use safety::{DEFAULT_WORDS, DoNotClick};
pub use snapshot::{Action, Element, ElementKind, Field, Fill, FillValue, FormInfo, Snapshot};

use crate::Url;

/// The script that reads a page (run in an isolated world; it changes
/// nothing). Its result deserializes into a [`Snapshot`].
pub const COLLECTOR_JS: &str = include_str!("collector.js");

/// Hard caps, whatever the options ask.
pub const MAX_STATES: usize = 5_000;
pub const MAX_TASKS: usize = 50_000;
/// Skipped elements kept for the report.
const MAX_SKIPPED: usize = 1_000;
/// Failed actions kept for the report.
const MAX_FAILED: usize = 1_000;

pub type StateId = u32;
pub type TaskId = u64;

/// How to crawl.
#[derive(Debug, Clone)]
pub struct Options {
    /// Stop after this many distinct states.
    pub max_states: usize,
    /// Actions from a seed at most (a seed's page is depth 0).
    pub max_depth: u32,
    /// Actions queued from one state at most.
    pub max_actions_per_state: usize,
    /// Actions run at most.
    pub max_tasks: usize,
    /// Only the seeds' hosts (and `extra_hosts`). The proxy's scope check
    /// applies either way; this keeps the crawl from wandering.
    pub same_host: bool,
    pub extra_hosts: Vec<String>,
    /// Fill and submit forms (GET forms).
    pub fill_forms: bool,
    /// Also submit POST forms. Off by default: a POST can change state.
    pub submit_posts: bool,
    /// Values for fields by name.
    pub form_values: Vec<FormValue>,
    /// What never to click (the project's list).
    pub do_not_click: DoNotClick,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            max_states: 300,
            max_depth: 5,
            max_actions_per_state: 40,
            max_tasks: 5_000,
            same_host: true,
            extra_hosts: Vec::new(),
            fill_forms: true,
            submit_posts: false,
            form_values: Vec::new(),
            do_not_click: DoNotClick::default(),
        }
    }
}

/// One action to run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Task {
    pub id: TaskId,
    /// The state the action is taken on (`None` for a navigation, which
    /// works from anywhere).
    pub parent: Option<StateId>,
    pub action: Action,
    /// The whole path from a navigation, ending with `action`: replaying it
    /// in a fresh page reaches the same place.
    pub path: Vec<Action>,
    pub depth: u32,
}

/// What [`Spa::next`] hands out.
#[derive(Debug, Clone, PartialEq)]
pub enum Next {
    Run(Task),
    Done,
}

/// What came of a task.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// The action ran; the page as it is now.
    Seen(Snapshot),
    /// The action could not run (element gone, navigation refused, timeout).
    Failed(String),
}

/// A state the crawl found.
#[derive(Debug, Clone, Serialize)]
pub struct State {
    pub id: StateId,
    pub url: String,
    pub title: String,
    pub depth: u32,
    pub parent: Option<StateId>,
    /// How to reach it from a fresh page.
    pub path: Vec<Action>,
    /// Actions queued from it.
    pub actions: usize,
    /// Its fingerprint ([`state_key`]): a replay of `path` that lands on
    /// the same key reached the same screen.
    pub key: String,
}

/// An element or form the crawl did not use, and why.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Skipped {
    pub state: StateId,
    pub what: String,
    pub reason: String,
}

/// A task that could not run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Failed {
    pub task: TaskId,
    pub action: String,
    pub reason: String,
}

/// The crawl's result.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub states: Vec<State>,
    pub endpoints: Vec<Endpoint>,
    pub skipped: Vec<Skipped>,
    pub skipped_total: u64,
    pub failed: Vec<Failed>,
    pub failed_total: u64,
    /// Links and actions leading off the crawl's hosts.
    pub off_host: u64,
    /// Actions not queued because a state had `max_actions_per_state`.
    pub capped: u64,
    pub tasks_run: usize,
    /// Tasks still queued when the crawl ended.
    pub left: usize,
    pub stopped: Option<String>,
}

/// What [`Spa::record`] made of a task's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    /// The state the page is in, if one was kept.
    pub state: Option<StateId>,
    /// It is a state not seen before.
    pub new: bool,
}

/// The crawl.
#[derive(Debug)]
pub struct Spa {
    opts: Options,
    hosts: HashSet<String>,
    queue: VecDeque<Task>,
    next_id: TaskId,
    states: Vec<State>,
    by_key: HashMap<String, StateId>,
    navigations: HashSet<String>,
    clicks: HashSet<(String, String)>,
    forms: HashSet<String>,
    skipped: Vec<Skipped>,
    skipped_total: u64,
    failed: Vec<Failed>,
    failed_total: u64,
    off_host: u64,
    capped: u64,
    tasks_run: usize,
    stopped: Option<String>,
    endpoints: Endpoints,
}

impl Spa {
    /// A crawl from `seeds` (absolute http(s) URLs; others are ignored).
    pub fn new(seeds: &[String], mut opts: Options) -> Spa {
        opts.max_states = opts.max_states.clamp(1, MAX_STATES);
        opts.max_tasks = opts.max_tasks.clamp(1, MAX_TASKS);
        opts.max_actions_per_state = opts.max_actions_per_state.max(1);
        let mut spa = Spa {
            hosts: HashSet::new(),
            queue: VecDeque::new(),
            next_id: 0,
            states: Vec::new(),
            by_key: HashMap::new(),
            navigations: HashSet::new(),
            clicks: HashSet::new(),
            forms: HashSet::new(),
            skipped: Vec::new(),
            skipped_total: 0,
            failed: Vec::new(),
            failed_total: 0,
            off_host: 0,
            capped: 0,
            tasks_run: 0,
            stopped: None,
            endpoints: Endpoints::default(),
            opts,
        };
        for h in &spa.opts.extra_hosts {
            spa.hosts.insert(h.to_ascii_lowercase());
        }
        for s in seeds {
            if let Some(u) = Url::parse(s) {
                spa.hosts.insert(u.host.clone());
                spa.queue_navigation(s, None, 0);
            }
        }
        spa
    }

    /// The hosts the crawl stays on (with `same_host`).
    pub fn hosts(&self) -> Vec<String> {
        let mut h: Vec<String> = self.hosts.iter().cloned().collect();
        h.sort();
        h
    }

    /// The next action to run, or `Done`.
    pub fn step(&mut self) -> Next {
        if self.stopped.is_some() {
            return Next::Done;
        }
        if self.states.len() >= self.opts.max_states {
            self.stopped = Some(format!("{} states found (max_states)", self.states.len()));
            return Next::Done;
        }
        if self.tasks_run >= self.opts.max_tasks {
            self.stopped = Some(format!("{} actions run (max_tasks)", self.tasks_run));
            return Next::Done;
        }
        match self.queue.pop_front() {
            Some(t) => {
                self.tasks_run += 1;
                Next::Run(t)
            }
            None => Next::Done,
        }
    }

    /// Queue `url` as one more seed (from JS Miner, say): a navigation at
    /// depth 0, unless its route was queued already or it leaves the crawl's
    /// hosts. Whether it was queued.
    pub fn add_seed(&mut self, url: &str) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        let Some(u) = Url::parse(url) else {
            return false;
        };
        if self.opts.same_host && !self.hosts.contains(&u.host) {
            self.off_host += 1;
            return false;
        }
        self.queue_navigation(url, None, 0)
    }

    /// Stop handing out tasks (cancel, budget, time limit).
    pub fn stop(&mut self, why: impl Into<String>) {
        if self.stopped.is_none() {
            self.stopped = Some(why.into());
        }
    }

    pub fn state(&self, id: StateId) -> Option<&State> {
        self.states.get(id as usize)
    }

    pub fn states(&self) -> &[State] {
        &self.states
    }

    /// A request the browser made while a task ran.
    pub fn request(
        &mut self,
        method: &str,
        url: &str,
        kind: Kind,
        state: Option<StateId>,
        initiator: Option<&str>,
    ) {
        self.endpoints.add(method, url, kind, state, initiator);
    }

    /// Record what came of `task`.
    pub fn record(&mut self, task: &Task, outcome: Outcome) -> Recorded {
        let snap = match outcome {
            Outcome::Seen(s) => s,
            Outcome::Failed(reason) => {
                self.failed_total += 1;
                if self.failed.len() < MAX_FAILED {
                    self.failed.push(Failed {
                        task: task.id,
                        action: task.action.label(),
                        reason,
                    });
                }
                return Recorded {
                    state: None,
                    new: false,
                };
            }
        };
        let key = state_key(&snap);
        if let Some(&id) = self.by_key.get(&key) {
            return Recorded {
                state: Some(id),
                new: false,
            };
        }
        if self.states.len() >= self.opts.max_states {
            return Recorded {
                state: None,
                new: false,
            };
        }
        let id = self.states.len() as StateId;
        self.by_key.insert(key.clone(), id);
        self.states.push(State {
            id,
            url: snap.url.clone(),
            title: snap.title.clone(),
            depth: task.depth,
            parent: task.parent,
            path: task.path.clone(),
            actions: 0,
            key,
        });
        self.harvest(id, &snap, task);
        Recorded {
            state: Some(id),
            new: true,
        }
    }

    fn on_host(&self, url: &str) -> bool {
        if !self.opts.same_host {
            return true;
        }
        Url::parse(url).is_some_and(|u| self.hosts.contains(&u.host))
    }

    fn skip(&mut self, state: StateId, what: String, reason: String) {
        self.skipped_total += 1;
        if self.skipped.len() < MAX_SKIPPED {
            self.skipped.push(Skipped {
                state,
                what,
                reason,
            });
        }
    }

    fn queue_navigation(&mut self, url: &str, parent: Option<StateId>, depth: u32) -> bool {
        let Some(key) = nav_key(url) else {
            return false;
        };
        if !self.navigations.insert(key) {
            return false;
        }
        let action = Action::Navigate {
            url: url.to_string(),
        };
        self.push(parent, action.clone(), vec![action], depth);
        true
    }

    fn push(&mut self, parent: Option<StateId>, action: Action, path: Vec<Action>, depth: u32) {
        self.next_id += 1;
        self.queue.push_back(Task {
            id: self.next_id,
            parent,
            action,
            path,
            depth,
        });
    }

    /// Queue the actions a new state offers.
    fn harvest(&mut self, id: StateId, snap: &Snapshot, task: &Task) {
        let base = Url::parse(&snap.url);
        for e in &snap.elements {
            if let Some(h) = &e.href
                && e.kind == ElementKind::Link
                && let Some(u) = resolve_href(base.as_ref(), &snap.url, h)
            {
                self.endpoints.linked(&u);
            }
        }
        for f in &snap.forms {
            self.endpoints.linked(&f.action);
        }
        if task.depth >= self.opts.max_depth {
            return;
        }
        let depth = task.depth + 1;
        let route = nav_key(&snap.url).unwrap_or_else(|| snap.url.clone());
        let mut queued = 0usize;

        for e in &snap.elements {
            if queued >= self.opts.max_actions_per_state {
                self.capped += 1;
                continue;
            }
            if e.disabled || !e.visible {
                continue;
            }
            let what = describe(e);
            // Links and client routes with a target: navigations.
            let target = match (e.kind, &e.href) {
                (ElementKind::Link | ElementKind::Route, Some(h)) => {
                    resolve_href(base.as_ref(), &snap.url, h)
                }
                _ => None,
            };
            if let Some(reason) = self.opts.do_not_click.element(e) {
                self.skip(id, what, reason);
                continue;
            }
            if let Some(url) = target {
                if !self.on_host(&url) {
                    self.off_host += 1;
                    continue;
                }
                if self.queue_navigation(&url, Some(id), depth) {
                    queued += 1;
                }
                continue;
            }
            if e.kind == ElementKind::Link {
                // mailto:, javascript: without a handler we can see, ...
                if e.href.as_deref().is_some_and(|h| {
                    let l = h.trim().to_ascii_lowercase();
                    l.starts_with("mailto:") || l.starts_with("tel:") || l.starts_with("data:")
                }) {
                    continue;
                }
            }
            let sig = if e.text.is_empty() && e.id.is_empty() && e.name.is_empty() {
                format!("{}|{}", e.tag, e.selector)
            } else {
                format!("{}|{}|{}|{}", e.tag, e.text, e.id, e.name)
            };
            if !self.clicks.insert((route.clone(), sig)) {
                continue;
            }
            let action = Action::Click {
                selector: e.selector.clone(),
                text: e.text.clone(),
            };
            let mut path = self.states[id as usize].path.clone();
            path.push(action.clone());
            self.push(Some(id), action, path, depth);
            queued += 1;
        }

        if self.opts.fill_forms {
            for f in &snap.forms {
                if queued >= self.opts.max_actions_per_state {
                    self.capped += 1;
                    continue;
                }
                let what = format!("form {} ({} {})", f.selector, f.method, f.action);
                if f.method == "post" && !self.opts.submit_posts {
                    self.skip(id, what, "POST form (submit_posts is off)".into());
                    continue;
                }
                if f.method == "dialog" {
                    continue;
                }
                if let Some(reason) = self.opts.do_not_click.form(f) {
                    self.skip(id, what, reason);
                    continue;
                }
                if !self.on_host(&f.action) {
                    self.off_host += 1;
                    continue;
                }
                let fills = match forms::fills(f, &self.opts.form_values) {
                    Ok(fl) => fl,
                    Err(Unfillable::Password(n)) => {
                        self.skip(
                            id,
                            what,
                            format!("password field {n:?} has no configured value"),
                        );
                        continue;
                    }
                    Err(Unfillable::File(n)) => {
                        self.skip(id, what, format!("required file upload {n:?}"));
                        continue;
                    }
                };
                let mut names: Vec<&str> = f.fields.iter().map(|x| x.name.as_str()).collect();
                names.sort_unstable();
                let sig = format!(
                    "{}|{}|{}",
                    f.method,
                    nav_key(&f.action).unwrap_or_default(),
                    names.join(",")
                );
                if !self.forms.insert(sig) {
                    continue;
                }
                let action = Action::Submit {
                    form: f.selector.clone(),
                    fills,
                    button: f.submit.clone(),
                };
                let mut path = self.states[id as usize].path.clone();
                path.push(action.clone());
                self.push(Some(id), action, path, depth);
                queued += 1;
            }
        }
        self.states[id as usize].actions = queued;
    }

    /// Tasks still queued.
    pub fn left(&self) -> usize {
        self.queue.len()
    }

    pub fn tasks_run(&self) -> usize {
        self.tasks_run
    }

    pub fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    pub fn report(&self) -> Report {
        Report {
            states: self.states.clone(),
            endpoints: self.endpoints.list(),
            skipped: self.skipped.clone(),
            skipped_total: self.skipped_total,
            failed: self.failed.clone(),
            failed_total: self.failed_total,
            off_host: self.off_host,
            capped: self.capped,
            tasks_run: self.tasks_run,
            left: self.queue.len(),
            stopped: self.stopped.clone(),
        }
    }
}

fn describe(e: &Element) -> String {
    let label = if e.text.is_empty() {
        e.selector.clone()
    } else {
        format!("\"{}\"", snapshot::cut(&e.text, 60))
    };
    format!("{} {label}", e.tag)
}

/// The fragment when it is a client route (`#/x`, `#!/x`).
fn hash_route(url: &str) -> Option<&str> {
    let (_, frag) = url.split_once('#')?;
    (frag.starts_with('/') || frag.starts_with("!/")).then_some(frag)
}

/// Where a navigation goes, for de-duplication: the canonical URL with ids
/// collapsed and the query reduced to its parameter names, plus a client
/// route (also with ids collapsed).
pub fn nav_key(url: &str) -> Option<String> {
    let u = Url::parse(url)?;
    let mut names: Vec<&str> = u
        .query
        .split('&')
        .map(|p| p.split('=').next().unwrap_or(""))
        .filter(|n| !n.is_empty())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut key = format!(
        "{}://{}{}",
        u.scheme.as_str(),
        u.authority(),
        route_of(&u.path)
    );
    if !names.is_empty() {
        key.push('?');
        key.push_str(&names.join("&"));
    }
    if let Some(r) = hash_route(url) {
        key.push('#');
        key.push_str(&route_of(r.split('?').next().unwrap_or(r)));
    }
    Some(key)
}

/// An element's target as an absolute URL to navigate to, keeping a client
/// route. `None` for `javascript:`, `mailto:` and other non-http targets.
fn resolve_href(base: Option<&Url>, page: &str, href: &str) -> Option<String> {
    let h = href.trim();
    if h.starts_with('#') {
        // A client route on this page.
        hash_route(&format!("x{h}"))?;
        let without = page.split('#').next().unwrap_or(page);
        return Some(format!("{without}{h}"));
    }
    if let Some(u) = Url::parse(h) {
        let mut s = u.to_string();
        if let Some(r) = hash_route(h) {
            s.push('#');
            s.push_str(r);
        }
        return Some(s);
    }
    let u = base?.resolve(h)?;
    let mut s = u.to_string();
    if let Some(r) = hash_route(h) {
        s.push('#');
        s.push_str(r);
    }
    Some(s)
}

/// A state's identity: where it is plus its structure.
pub fn state_key(s: &Snapshot) -> String {
    let mut h = Fnv::default();
    h.write(s.shape.as_bytes());
    for e in &s.elements {
        h.write(e.tag.as_bytes());
        h.write(&[e.kind as u8, u8::from(e.visible)]);
    }
    for f in &s.forms {
        h.write(f.method.as_bytes());
        for x in &f.fields {
            h.write(x.name.as_bytes());
            h.write(x.input_type.as_bytes());
        }
    }
    format!(
        "{}|{:016x}",
        nav_key(&s.url).unwrap_or_else(|| s.url.clone()),
        h.0
    )
}

/// FNV-1a, 64 bit: a fingerprint, not a security hash.
struct Fnv(u64);

impl Default for Fnv {
    fn default() -> Self {
        Fnv(0xcbf2_9ce4_8422_2325)
    }
}

impl Fnv {
    fn write(&mut self, b: &[u8]) {
        for x in b {
            self.0 ^= u64::from(*x);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
        // Separate fields.
        self.0 ^= 0xff;
        self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
    }
}

#[cfg(test)]
mod tests;
