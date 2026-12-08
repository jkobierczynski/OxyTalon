//! Content discovery: find files, directories, backups, configuration
//! files, API descriptions, routes and parameters that nothing links to.
//!
//! [`Discovery`] decides *what* to request and judges *what came back*; the
//! caller sends each request (through the scope-checked connector) and
//! records it. No I/O happens here.
//!
//! How it avoids false positives:
//! - **Not-found fingerprints.** Before the first candidate of a kind in a
//!   directory (a name, `name/`, `name.php`, `.name`, `a/b`), a random name
//!   of the same kind is requested there. Many applications answer unknown
//!   paths with 200, a redirect or a custom page; a candidate whose answer
//!   looks like that one (same status, same redirect, a body at least 90%
//!   alike once dynamic values and the requested name are masked) is not
//!   reported.
//! - **Lookalike groups.** At the end, [`Discovery::lookalikes`] clusters
//!   what was found by status and body. A large group of identical 2xx
//!   answers is usually a catch-all the fingerprints missed and is flagged.
//!
//! Directories found are searched in turn, up to `max_depth`. Each file
//! found gets its backup variants tried; responses are searched for quoted
//! routes (JavaScript, JSON, HTML); endpoints found are probed for
//! parameters in batches, bisecting a batch that changes the response.

use std::collections::{HashMap, HashSet, VecDeque};

use oxytalon_compare::{Comparer, Masker};
use oxytalon_crawl::Url;
use serde::{Deserialize, Serialize};

pub mod lists;
pub mod routes;

pub use lists::{List, Observed, backup_names, lines, param_names};

/// The most requests one discovery may make.
pub const MAX_REQUESTS: usize = 100_000;
/// Default request budget.
pub const DEFAULT_MAX_REQUESTS: usize = 5_000;
/// Default recursion depth (the start directories are depth 0).
pub const DEFAULT_MAX_DEPTH: u32 = 3;
/// The deepest recursion allowed.
pub const MAX_DEPTH: u32 = 16;
/// Extensions tried with each file name by default.
pub const DEFAULT_EXTENSIONS: [&str; 8] =
    ["php", "asp", "aspx", "jsp", "html", "js", "json", "txt"];
/// Most custom words.
pub const MAX_WORDS: usize = 100_000;
/// Body bytes kept per hit for the lookalike groups.
pub const HIT_BODY: usize = 8 << 10;
/// Most hits kept.
pub const MAX_HITS: usize = 10_000;
/// Body bytes compared against a fingerprint.
const COMPARE_BODY: usize = 64 << 10;
/// Word similarity at or above which an answer looks like "not found".
pub const SIMILARITY: f64 = 0.9;
/// Endpoints probed for parameters.
pub const MAX_PARAM_ENDPOINTS: usize = 20;
/// Parameter names per request.
pub const PARAM_BATCH: usize = 40;
/// Requests spent on one endpoint's parameters.
const PARAM_REQUESTS: usize = 80;
/// Routes taken from responses, in all.
pub const MAX_ROUTES: usize = 1_000;
/// Not-found lookalikes in a directory, with nothing found there, after
/// which the directory is taken for a catch-all and left.
pub const CATCH_ALL: usize = 200;
/// Times a throttled (429/503) request is tried again.
const RETRIES: u8 = 3;

/// What a discovery tries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Options {
    /// Built-in wordlists to use.
    pub lists: Vec<List>,
    /// Custom words: tried as directories and as files (bare and with each
    /// extension; a word with an extension as it is).
    pub words: Vec<String>,
    /// Extensions tried with file names (without the dot).
    pub extensions: Vec<String>,
    /// Names seen on the target, tried like the built-in ones.
    pub observed: Observed,
    /// How deep to search directories found (0: the start directories only).
    pub max_depth: u32,
    pub max_requests: usize,
    /// Probe endpoints found for parameters.
    pub params: bool,
    /// Take routes from the responses.
    pub routes: bool,
    /// Paths never requested: a request whose path starts with one is skipped.
    pub exclude: Vec<String>,
    /// Seeds the random names (fingerprints, canaries).
    pub seed: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            lists: List::ALL.to_vec(),
            words: Vec::new(),
            extensions: DEFAULT_EXTENSIONS.iter().map(|s| s.to_string()).collect(),
            observed: Observed::default(),
            max_depth: DEFAULT_MAX_DEPTH,
            max_requests: DEFAULT_MAX_REQUESTS,
            params: true,
            routes: true,
            exclude: Vec::new(),
            seed: 0x5eed,
        }
    }
}

/// What a request looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A start URL.
    Base,
    /// A random name, to learn what "not found" looks like.
    Fingerprint,
    Dir,
    File,
    Config,
    Api,
    Backup,
    Route,
    /// A custom wordlist entry.
    Word,
    Param,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Base => "base",
            Kind::Fingerprint => "fingerprint",
            Kind::Dir => "dir",
            Kind::File => "file",
            Kind::Config => "config",
            Kind::Api => "api",
            Kind::Backup => "backup",
            Kind::Route => "route",
            Kind::Word => "word",
            Kind::Param => "param",
        }
    }
}

/// A request to send: always a GET with no body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Pass it back to [`Discovery::record`].
    pub id: u64,
    pub url: Url,
    pub kind: Kind,
    /// The word, file or parameter names it tries.
    pub label: String,
    pub depth: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Fetch(Request),
    Done,
}

/// What came back. `status: None`: no response (refused, failed).
#[derive(Debug, Clone, Copy)]
pub struct Response<'a> {
    pub status: Option<u16>,
    /// The `Location` header, if any.
    pub location: Option<&'a str>,
    /// Lower-case media type without parameters.
    pub content_type: &'a str,
    /// Decoded body.
    pub body: &'a [u8],
    /// `Retry-After`, in seconds, if given.
    pub retry_after: Option<u64>,
}

/// Something found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hit {
    /// 1-based, in the order found.
    pub seq: u64,
    pub url: String,
    pub kind: Kind,
    pub label: String,
    pub depth: u32,
    pub status: u16,
    pub length: usize,
    /// `found`, `directory`, `redirect`, `auth`, `forbidden`, `method`,
    /// `server_error`, `status`, `reflected` or `changes_response`.
    pub class: String,
    pub reason: String,
    pub location: Option<String>,
    pub content_type: String,
}

/// What [`Discovery::record`] made of a response.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Outcome {
    pub hit: Option<Hit>,
    /// Throttled (429 or 503): wait this long, slow down, the request is
    /// tried again.
    pub backoff_s: Option<u64>,
    /// The answer looked like "not found" for its kind.
    pub soft_404: bool,
}

/// A group of hits that answered alike.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Lookalikes {
    pub id: usize,
    pub status: Option<u16>,
    /// Hit sequence numbers.
    pub members: Vec<u64>,
    pub sample: String,
    /// Many identical successful answers: probably a catch-all.
    pub likely_false_positive: bool,
}

/// Counts for the job's summary.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub requests: usize,
    pub hits: usize,
    pub directories: usize,
    pub soft_404: usize,
    pub fingerprints: usize,
    pub routes: usize,
    pub params: usize,
    pub throttled: usize,
    pub excluded: usize,
    /// Directories left after [`CATCH_ALL`] not-found lookalikes and no hit.
    pub catch_all: Vec<String>,
    pub queued: usize,
    /// Why it stopped early, if it did.
    pub stopped: Option<String>,
}

/// What "not found" looks like for one kind of name in one directory.
#[derive(Debug, Clone)]
struct Fingerprint {
    status: Option<u16>,
    location: Option<String>,
    /// Masked body, the random name replaced.
    body: String,
}

#[derive(Debug, Clone)]
enum Purpose {
    Base,
    /// A candidate in directory `dir` of name class `class`.
    Probe {
        dir: String,
        class: String,
        name: String,
    },
    Fingerprint {
        dir: String,
        class: String,
        name: String,
    },
    ParamControl {
        job: usize,
    },
    ParamBatch {
        job: usize,
        names: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone)]
struct Queued {
    req: Request,
    purpose: Purpose,
    retries: u8,
}

/// One endpoint's parameter search.
#[derive(Debug)]
struct ParamJob {
    url: Url,
    depth: u32,
    controls: Vec<(Option<u16>, String)>,
    names: Vec<String>,
    batches: VecDeque<Vec<String>>,
    started: bool,
    unstable: bool,
    spent: usize,
    found: HashSet<String>,
}

/// A content discovery in progress.
pub struct Discovery {
    opts: Options,
    masker: Masker,
    /// Wordlist requests, in order.
    queue: VecDeque<Queued>,
    /// Follow-ups of what was found (backups, routes): before the queue.
    urgent: VecDeque<Queued>,
    /// Requests to send next: throttled ones again, a candidate held for
    /// its fingerprint.
    retry: VecDeque<Queued>,
    /// While set, [`Self::push`] queues as urgent.
    urgent_mode: bool,
    /// Parameter requests and the queue take turns.
    param_turn: bool,
    in_flight: HashMap<u64, Queued>,
    next_id: u64,
    rng: u64,
    seen: HashSet<String>,
    dirs: HashSet<String>,
    fingerprints: HashMap<(String, String), Option<Fingerprint>>,
    fingerprinting: HashSet<(String, String)>,
    /// Per directory: not-found lookalikes and hits.
    dir_stats: HashMap<String, (usize, usize)>,
    /// Directories left as catch-alls.
    abandoned: HashSet<String>,
    params: Vec<ParamJob>,
    param_urls: HashSet<String>,
    hits: Vec<Hit>,
    bodies: Vec<Vec<u8>>,
    report: Report,
    stopped: bool,
}

/// Extensions of static files: not probed for parameters or backups of
/// interest.
const STATIC: [&str; 14] = [
    "js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "map", "webp",
    "pdf",
];

fn is_redirect(s: u16) -> bool {
    matches!(s, 301 | 302 | 303 | 307 | 308)
}

/// The directory part of a path: up to and including the last `/`.
fn dir_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    }
}

/// A `Location` with the requested path and name masked, so redirects of
/// unknown names (`/login?next=/xyz`) compare equal.
fn norm_location(loc: &str, path: &str, name: &str) -> String {
    let mut l = loc.to_string();
    let rel = path.trim_start_matches('/');
    for p in [
        rel.replace('/', "%2F"),
        rel.replace('/', "%2f"),
        rel.to_string(),
    ] {
        if p.len() >= 2 {
            l = l.replace(&p, "⟪path⟫");
        }
    }
    let name = name.trim_end_matches('/');
    if name.len() >= 2 {
        l = l.replace(name, "⟪name⟫");
    }
    l
}

/// The class of a name: which fingerprint judges it.
fn class_of(name: &str) -> String {
    if let Some(inner) = name.strip_suffix('/') {
        return if inner.contains('/') {
            "n/".into()
        } else {
            "/".into()
        };
    }
    let nested = name.contains('/');
    let last = name.rsplit('/').next().unwrap_or(name);
    let c = if last.ends_with('~') {
        "~".to_string()
    } else if last.starts_with('.') && !last[1..].contains('.') {
        ".".to_string()
    } else {
        match last.rsplit_once('.') {
            Some((b, e)) if !b.is_empty() && !e.is_empty() && e.len() <= 10 => {
                format!(".{}", e.to_ascii_lowercase())
            }
            _ => String::new(),
        }
    };
    if nested { format!("n{c}") } else { c }
}

/// A random name of `class`.
fn name_of_class(class: &str, word: &str, word2: &str) -> String {
    let (nested, c) = match class.strip_prefix('n') {
        Some(c) => (true, c),
        None => (false, class),
    };
    let leaf = match c {
        "/" => format!("{word}/"),
        "~" => format!("{word}~"),
        "." => format!(".{word}"),
        "" => word.to_string(),
        ext => format!("{word}{ext}"),
    };
    if nested {
        format!("{word2}/{leaf}")
    } else {
        leaf
    }
}

impl Discovery {
    /// Start at `bases` (absolute URLs; a URL's directory is searched).
    pub fn new(bases: &[Url], opts: Options) -> Discovery {
        let mut opts = opts;
        opts.max_depth = opts.max_depth.min(MAX_DEPTH);
        opts.max_requests = opts.max_requests.clamp(1, MAX_REQUESTS);
        opts.words.truncate(MAX_WORDS);
        opts.extensions = opts
            .extensions
            .iter()
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty() && e.len() <= 10)
            .collect();
        let rng = opts.seed | 1;
        let mut d = Discovery {
            masker: Masker::new(true, &[], &[]).expect("the built-in masks compile"),
            opts,
            queue: VecDeque::new(),
            urgent: VecDeque::new(),
            retry: VecDeque::new(),
            urgent_mode: false,
            param_turn: false,
            in_flight: HashMap::new(),
            next_id: 1,
            rng,
            seen: HashSet::new(),
            dirs: HashSet::new(),
            fingerprints: HashMap::new(),
            fingerprinting: HashSet::new(),
            dir_stats: HashMap::new(),
            abandoned: HashSet::new(),
            params: Vec::new(),
            param_urls: HashSet::new(),
            hits: Vec::new(),
            bodies: Vec::new(),
            report: Report::default(),
            stopped: false,
        };
        for b in bases {
            d.push(b.clone(), Kind::Base, "start".into(), 0, Purpose::Base);
        }
        for b in bases {
            let mut dir = b.clone();
            dir.path = dir_of(&b.path).to_string();
            dir.query.clear();
            d.add_dir(&dir, 0);
            // Backups of the files already seen in this directory.
            if d.opts.lists.contains(&List::Backups) {
                let seen: Vec<String> = d
                    .opts
                    .observed
                    .file_paths
                    .iter()
                    .filter(|p| dir_of(p) == dir.path)
                    .cloned()
                    .collect();
                for p in seen {
                    d.add_backups(&dir, &p[dir.path.len()..], 0);
                }
            }
        }
        d
    }

    fn random(&mut self, len: usize) -> String {
        const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        (0..len)
            .map(|_| {
                // xorshift64
                self.rng ^= self.rng << 13;
                self.rng ^= self.rng >> 7;
                self.rng ^= self.rng << 17;
                ALPHA[(self.rng % ALPHA.len() as u64) as usize] as char
            })
            .collect()
    }

    fn key(url: &Url) -> String {
        url.to_string()
    }

    fn excluded(&self, url: &Url) -> bool {
        self.opts
            .exclude
            .iter()
            .any(|e| !e.is_empty() && url.path.starts_with(e.as_str()))
    }

    /// Queue a request once; `false` when it was seen or is excluded.
    fn push(&mut self, url: Url, kind: Kind, label: String, depth: u32, purpose: Purpose) -> bool {
        if self.excluded(&url) {
            self.report.excluded += 1;
            return false;
        }
        if !self.seen.insert(Self::key(&url)) {
            return false;
        }
        let id = self.next_id;
        self.next_id += 1;
        let q = Queued {
            req: Request {
                id,
                url,
                kind,
                label,
                depth,
            },
            purpose,
            retries: 0,
        };
        if self.urgent_mode {
            self.urgent.push_back(q);
        } else {
            self.queue.push_back(q);
        }
        true
    }

    /// Queue `name` resolved against `dir`. It is judged against the
    /// fingerprint of its own directory: `a/b.php` from `/` is a `.php`
    /// name in `/a/`.
    fn probe(&mut self, dir: &Url, name: &str, kind: Kind, depth: u32) {
        if name.starts_with(['?', '#']) {
            return;
        }
        let Some(url) = dir.resolve(&name.replace(' ', "%20")) else {
            return;
        };
        if url.host != dir.host || url.port != dir.port {
            return;
        }
        let trimmed = url.path.trim_end_matches('/');
        let parent = dir_of(trimmed).to_string();
        let leaf = url.path[parent.len().min(url.path.len())..].to_string();
        if leaf.is_empty() || leaf == "/" {
            return;
        }
        let mut d = url.clone();
        d.path = parent;
        d.query.clear();
        let purpose = Purpose::Probe {
            dir: Self::key(&d),
            class: class_of(&leaf),
            name: leaf,
        };
        self.push(url, kind, name.to_string(), depth, purpose);
    }

    /// Search directory `dir` (its path ends with `/`).
    fn add_dir(&mut self, dir: &Url, depth: u32) {
        if !self.dirs.insert(Self::key(dir)) {
            return;
        }
        let lists = self.opts.lists.clone();
        let exts = self.opts.extensions.clone();
        if lists.contains(&List::Config) {
            for w in List::Config.words() {
                self.probe(dir, &w, Kind::Config, depth);
            }
        }
        if lists.contains(&List::Api) && depth <= 1 {
            for w in List::Api.words() {
                self.probe(dir, &w, Kind::Api, depth);
            }
        }
        let mut dir_words: Vec<(String, Kind)> = Vec::new();
        if lists.contains(&List::Dirs) {
            dir_words.extend(List::Dirs.words().into_iter().map(|w| (w, Kind::Dir)));
        }
        dir_words.extend(
            self.opts
                .observed
                .dirs
                .iter()
                .map(|w| (w.clone(), Kind::Dir)),
        );
        dir_words.extend(self.opts.words.iter().map(|w| (w.clone(), Kind::Word)));
        for (w, k) in dir_words {
            if !w.contains('.') || k == Kind::Word {
                let name = format!("{}/", w.trim_matches('/'));
                if name.len() > 1 {
                    self.probe(dir, &name, k, depth);
                }
            }
        }
        let mut file_words: Vec<(String, Kind)> = Vec::new();
        if lists.contains(&List::Files) {
            file_words.extend(List::Files.words().into_iter().map(|w| (w, Kind::File)));
        }
        file_words.extend(
            self.opts
                .observed
                .files
                .iter()
                .map(|w| (w.clone(), Kind::File)),
        );
        file_words.extend(self.opts.words.iter().map(|w| (w.clone(), Kind::Word)));
        for (w, k) in file_words {
            let w = w.trim_matches('/');
            if w.is_empty() {
                continue;
            }
            if w.contains('.') {
                self.probe(dir, w, k, depth);
            } else {
                self.probe(dir, w, k, depth);
                for e in &exts {
                    self.probe(dir, &format!("{w}.{e}"), k, depth);
                }
            }
        }
    }

    fn add_backups(&mut self, dir: &Url, file: &str, depth: u32) {
        if file.is_empty() || file.contains('/') {
            return;
        }
        for b in backup_names(file) {
            self.probe(dir, &b, Kind::Backup, depth);
        }
    }

    /// The next request, or `Done`.
    pub fn step(&mut self) -> Step {
        loop {
            if self.stopped {
                return Step::Done;
            }
            if self.report.requests >= self.opts.max_requests {
                self.report.stopped = Some(format!(
                    "request budget reached ({})",
                    self.opts.max_requests
                ));
                self.stopped = true;
                return Step::Done;
            }
            let next = match self.retry.pop_front().or_else(|| self.urgent.pop_front()) {
                Some(q) => Some(q),
                None => {
                    self.param_turn = !self.param_turn;
                    if self.param_turn {
                        self.next_param().or_else(|| self.queue.pop_front())
                    } else {
                        self.queue.pop_front().or_else(|| self.next_param())
                    }
                }
            };
            let Some(q) = next else {
                return Step::Done;
            };
            if let Purpose::Probe { dir, .. } = &q.purpose
                && self.abandoned.contains(dir)
            {
                continue;
            }
            // Learn what "not found" looks like before the first candidate
            // of a kind in a directory.
            if let Purpose::Probe { dir, class, .. } = &q.purpose {
                let k = (dir.clone(), class.clone());
                if !self.fingerprints.contains_key(&k) {
                    if self.fingerprinting.contains(&k) {
                        // Its fingerprint request was lost: judge without one.
                        self.fingerprints.insert(k, None);
                    } else {
                        let Some(dir_url) = Url::parse(dir) else {
                            self.fingerprints.insert(k, None);
                            continue;
                        };
                        self.fingerprinting.insert(k.clone());
                        let (w1, w2) = (self.random(12), self.random(8));
                        let name = name_of_class(class, &w1, &w2);
                        let depth = q.req.depth;
                        self.retry.push_front(q);
                        if let Some(url) = dir_url.resolve(&name) {
                            let id = self.next_id;
                            self.next_id += 1;
                            let fp = Queued {
                                req: Request {
                                    id,
                                    url,
                                    kind: Kind::Fingerprint,
                                    label: name.clone(),
                                    depth,
                                },
                                purpose: Purpose::Fingerprint {
                                    dir: k.0,
                                    class: k.1,
                                    name,
                                },
                                retries: 0,
                            };
                            return self.send(fp);
                        }
                        self.fingerprints.insert(k, None);
                        continue;
                    }
                }
            }
            return self.send(q);
        }
    }

    fn send(&mut self, q: Queued) -> Step {
        self.report.requests += 1;
        let req = q.req.clone();
        self.in_flight.insert(req.id, q);
        Step::Fetch(req)
    }

    /// Stop: [`Self::step`] returns `Done` from now on.
    pub fn stop(&mut self, why: &str) {
        self.stopped = true;
        self.report.stopped.get_or_insert_with(|| why.to_string());
    }

    fn masked(&self, body: &[u8], names: &[&str]) -> String {
        let mut text = String::from_utf8_lossy(&body[..body.len().min(COMPARE_BODY)]).into_owned();
        for n in names {
            if n.len() >= 4 {
                text = text.replace(n, "⟪name⟫");
            }
        }
        self.masker.mask(&text).text
    }

    fn alike(a: &str, b: &str) -> bool {
        if a == b {
            return true;
        }
        let (la, lb) = (a.len().max(1) as f64, b.len().max(1) as f64);
        if la / lb > 2.0 || lb / la > 2.0 {
            return false;
        }
        oxytalon_compare::words::diff(a, b).similarity >= SIMILARITY
    }

    /// Record the response to request `id`.
    pub fn record(&mut self, id: u64, resp: &Response<'_>) -> Outcome {
        let Some(mut q) = self.in_flight.remove(&id) else {
            return Outcome::default();
        };
        if let Some(s @ (429 | 503)) = resp.status
            && q.retries < RETRIES
        {
            q.retries += 1;
            self.report.throttled += 1;
            self.retry.push_front(q);
            let wait = resp.retry_after.unwrap_or(if s == 429 { 5 } else { 2 });
            return Outcome {
                backoff_s: Some(wait.min(60)),
                ..Default::default()
            };
        }
        match q.purpose.clone() {
            Purpose::Fingerprint { dir, class, name } => {
                self.report.fingerprints += 1;
                let fp = resp.status.map(|status| Fingerprint {
                    status: Some(status),
                    location: resp
                        .location
                        .map(|l| norm_location(l, &q.req.url.path, &name)),
                    body: self.masked(resp.body, &[&q.req.url.path, &name]),
                });
                self.fingerprints.insert((dir, class), fp);
                Outcome::default()
            }
            Purpose::Base => {
                if resp.status.is_some() {
                    self.after_hit(&q.req, resp);
                }
                Outcome::default()
            }
            Purpose::Probe { dir, class, name } => self.judge(&q.req, resp, &dir, &class, &name),
            Purpose::ParamControl { job } => {
                let masked = self.masked(resp.body, &[]);
                self.params[job].controls.push((resp.status, masked));
                Outcome::default()
            }
            Purpose::ParamBatch { job, names } => self.judge_params(&q.req, resp, job, names),
        }
    }

    fn judge(
        &mut self,
        req: &Request,
        resp: &Response<'_>,
        dir: &str,
        class: &str,
        name: &str,
    ) -> Outcome {
        let Some(status) = resp.status else {
            return Outcome::default();
        };
        if matches!(status, 400 | 404 | 410 | 414 | 421) {
            return Outcome::default();
        }
        let fp = self
            .fingerprints
            .get(&(dir.to_string(), class.to_string()))
            .cloned()
            .flatten();
        if let Some(fp) = &fp
            && fp.status == Some(status)
        {
            let same = if is_redirect(status) {
                let loc = resp.location.map(|l| norm_location(l, &req.url.path, name));
                loc == fp.location
            } else {
                let body = self.masked(resp.body, &[&req.url.path, name]);
                Self::alike(&body, &fp.body)
            };
            if same {
                self.report.soft_404 += 1;
                let st = self.dir_stats.entry(dir.to_string()).or_default();
                st.0 += 1;
                if st.0 >= CATCH_ALL && st.1 == 0 && self.abandoned.insert(dir.to_string()) {
                    self.report.catch_all.push(dir.to_string());
                }
                return Outcome {
                    soft_404: true,
                    ..Default::default()
                };
            }
        }
        // Without a fingerprint, only answers that say "it is here".
        if fp.is_none()
            && !(matches!(status, 200..=299 | 401 | 403 | 405 | 500..=599) || is_redirect(status))
        {
            return Outcome::default();
        }
        let (class_name, reason) = self.classify(req, resp, status, fp.as_ref());
        let is_dir = class_name == "directory"
            || (req.url.path.ends_with('/') && matches!(status, 200..=299 | 401 | 403));
        if is_dir {
            let mut d = req.url.clone();
            if !d.path.ends_with('/') {
                d.path.push('/');
            }
            d.query.clear();
            if class_name == "directory" && self.seen.contains(&Self::key(&d)) {
                // `name/` is tried on its own and reported as it answers.
                return Outcome::default();
            }
            if req.depth < self.opts.max_depth && !self.dirs.contains(&Self::key(&d)) {
                self.report.directories += 1;
                self.add_dir(&d, req.depth + 1);
            }
        }
        self.dir_stats.entry(dir.to_string()).or_default().1 += 1;
        let hit = self.add_hit(req, resp, status, class_name, reason);
        if (200..300).contains(&status) {
            self.after_hit(req, resp);
        }
        Outcome {
            hit,
            ..Default::default()
        }
    }

    fn classify(
        &self,
        req: &Request,
        resp: &Response<'_>,
        status: u16,
        fp: Option<&Fingerprint>,
    ) -> (&'static str, String) {
        let vs = match fp.and_then(|f| f.status) {
            Some(s) if s != status => format!(" (unknown names answer {s})"),
            Some(_) => " (unlike the answer to an unknown name)".to_string(),
            None => String::new(),
        };
        if is_redirect(status) {
            let to_slash = resp
                .location
                .and_then(|l| req.url.resolve(l))
                .is_some_and(|u| {
                    u.path == format!("{}/", req.url.path.trim_end_matches('/'))
                        && u.host == req.url.host
                });
            if to_slash {
                return (
                    "directory",
                    format!("{status} to the same path with a slash{vs}"),
                );
            }
            return (
                "redirect",
                format!("{status} to {}{vs}", resp.location.unwrap_or("?")),
            );
        }
        match status {
            200..=299 => ("found", format!("{status}{vs}")),
            401 => ("auth", format!("401: asks for credentials{vs}")),
            403 => ("forbidden", format!("403: exists but forbidden{vs}")),
            405 => ("method", format!("405: exists, GET not allowed{vs}")),
            500..=599 => (
                "server_error",
                format!("{status}: the server failed on it{vs}"),
            ),
            s => ("status", format!("{s}{vs}")),
        }
    }

    fn add_hit(
        &mut self,
        req: &Request,
        resp: &Response<'_>,
        status: u16,
        class: &str,
        reason: String,
    ) -> Option<Hit> {
        if self.hits.len() >= MAX_HITS {
            return None;
        }
        let hit = Hit {
            seq: self.hits.len() as u64 + 1,
            url: req.url.to_string(),
            kind: req.kind,
            label: req.label.clone(),
            depth: req.depth,
            status,
            length: resp.body.len(),
            class: class.to_string(),
            reason,
            location: resp.location.map(str::to_string),
            content_type: resp.content_type.to_string(),
        };
        self.hits.push(hit.clone());
        self.bodies
            .push(resp.body[..resp.body.len().min(HIT_BODY)].to_vec());
        self.report.hits = self.hits.len();
        Some(hit)
    }

    /// Follow up a successful answer: routes in it, backups of it, its
    /// parameters.
    fn after_hit(&mut self, req: &Request, resp: &Response<'_>) {
        self.urgent_mode = true;
        self.follow_up(req, resp);
        self.urgent_mode = false;
    }

    fn follow_up(&mut self, req: &Request, resp: &Response<'_>) {
        let url = &req.url;
        let last = url.path.rsplit('/').next().unwrap_or("");
        let ext = last.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
        let is_static = ext.as_deref().is_some_and(|e| STATIC.contains(&e));
        if self.opts.routes
            && (resp.content_type.contains("javascript")
                || resp.content_type.contains("json")
                || resp.content_type.contains("html")
                || resp.content_type.starts_with("text/"))
        {
            for r in routes::extract(url, resp.body) {
                if self.report.routes >= MAX_ROUTES {
                    break;
                }
                let before = self.seen.len();
                self.probe(url, &r.path, Kind::Route, req.depth);
                if self.seen.len() > before {
                    self.report.routes += 1;
                }
            }
        }
        if !last.is_empty()
            && last.contains('.')
            && !is_static
            && req.kind != Kind::Backup
            && self.opts.lists.contains(&List::Backups)
        {
            let mut dir = url.clone();
            dir.path = dir_of(&url.path).to_string();
            dir.query.clear();
            self.add_backups(&dir, last, req.depth);
        }
        if self.opts.params
            && !is_static
            && req.kind != Kind::Param
            && self.params.len() < MAX_PARAM_ENDPOINTS
            && (resp.content_type.contains("html")
                || resp.content_type.contains("json")
                || resp.content_type.contains("xml")
                || resp.content_type.starts_with("text/plain"))
        {
            let mut u = url.clone();
            u.query.clear();
            if self.param_urls.insert(Self::key(&u)) {
                let present: HashSet<String> = url
                    .query
                    .split('&')
                    .filter_map(|p| p.split('=').next())
                    .map(str::to_string)
                    .collect();
                let mut names = param_names();
                for p in &self.opts.observed.params {
                    if !names.contains(p) {
                        names.push(p.clone());
                    }
                }
                names.retain(|n| !present.contains(n));
                self.params.push(ParamJob {
                    url: url.clone(),
                    depth: req.depth,
                    controls: Vec::new(),
                    names,
                    batches: VecDeque::new(),
                    started: false,
                    unstable: false,
                    spent: 0,
                    found: HashSet::new(),
                });
            }
        }
    }

    fn with_params(url: &Url, pairs: &[(String, String)]) -> Url {
        let mut u = url.clone();
        let extra: Vec<String> = pairs.iter().map(|(n, v)| format!("{n}={v}")).collect();
        u.query = if u.query.is_empty() {
            extra.join("&")
        } else {
            format!("{}&{}", u.query, extra.join("&"))
        };
        u
    }

    /// The next parameter-discovery request, once nothing else is queued.
    fn next_param(&mut self) -> Option<Queued> {
        for job in 0..self.params.len() {
            let j = &self.params[job];
            if j.unstable || j.spent >= PARAM_REQUESTS {
                continue;
            }
            if j.controls.len() < 2 {
                if j.spent >= 2 {
                    // A control was lost; give up on this endpoint.
                    self.params[job].unstable = true;
                    continue;
                }
                let (n, v) = (self.random(8), self.random(8));
                let url = Self::with_params(&self.params[job].url, &[(n.clone(), v)]);
                let depth = self.params[job].depth;
                self.params[job].spent += 1;
                return Some(self.param_request(url, n, depth, Purpose::ParamControl { job }));
            }
            if !j.started {
                let alike = Self::alike(&j.controls[0].1, &j.controls[1].1)
                    && j.controls[0].0 == j.controls[1].0;
                let jm = &mut self.params[job];
                jm.started = true;
                if !alike || jm.controls[0].0.is_none() {
                    jm.unstable = true;
                    continue;
                }
                let names = std::mem::take(&mut jm.names);
                for chunk in names.chunks(PARAM_BATCH) {
                    jm.batches.push_back(chunk.to_vec());
                }
            }
            let Some(batch) = self.params[job].batches.pop_front() else {
                continue;
            };
            let pairs: Vec<(String, String)> = batch
                .iter()
                .map(|n| (n.clone(), format!("oxt{}", self.random(8))))
                .collect();
            let url = Self::with_params(&self.params[job].url, &pairs);
            let label = if batch.len() == 1 {
                batch[0].clone()
            } else {
                format!("{} names ({}…)", batch.len(), batch[0])
            };
            let depth = self.params[job].depth;
            self.params[job].spent += 1;
            return Some(self.param_request(
                url,
                label,
                depth,
                Purpose::ParamBatch { job, names: pairs },
            ));
        }
        None
    }

    fn param_request(&mut self, url: Url, label: String, depth: u32, purpose: Purpose) -> Queued {
        let id = self.next_id;
        self.next_id += 1;
        Queued {
            req: Request {
                id,
                url,
                kind: Kind::Param,
                label,
                depth,
            },
            purpose,
            retries: 0,
        }
    }

    fn judge_params(
        &mut self,
        req: &Request,
        resp: &Response<'_>,
        job: usize,
        names: Vec<(String, String)>,
    ) -> Outcome {
        let Some(status) = resp.status else {
            return Outcome::default();
        };
        let body = String::from_utf8_lossy(resp.body).into_owned();
        let mut outcome = Outcome::default();
        // Reflected values name their parameter directly.
        for (n, v) in &names {
            if body.contains(v.as_str()) && self.params[job].found.insert(n.clone()) {
                let mut u = self.params[job].url.clone();
                u = Self::with_params(&u, &[(n.clone(), v.clone())]);
                let r = Request {
                    url: u,
                    label: n.clone(),
                    ..req.clone()
                };
                self.report.params += 1;
                if let Some(h) = self.add_hit(
                    &r,
                    resp,
                    status,
                    "reflected",
                    format!("the value of {n} is reflected in the response"),
                ) {
                    outcome.hit.get_or_insert(h);
                }
            }
        }
        let values: Vec<&str> = names.iter().map(|(_, v)| v.as_str()).collect();
        let masked = self.masked(resp.body, &values);
        let (c_status, c_body) = self.params[job].controls[0].clone();
        let changed = c_status != Some(status) || !Self::alike(&masked, &c_body);
        if changed {
            if names.len() == 1 {
                let n = &names[0].0;
                if self.params[job].found.insert(n.clone()) {
                    self.report.params += 1;
                    let why = if c_status != Some(status) {
                        format!(
                            "{n} changes the status from {} to {status}",
                            c_status.unwrap_or(0)
                        )
                    } else {
                        format!("{n} changes the response body")
                    };
                    let r = Request {
                        label: n.clone(),
                        ..req.clone()
                    };
                    if let Some(h) = self.add_hit(&r, resp, status, "changes_response", why) {
                        outcome.hit.get_or_insert(h);
                    }
                }
            } else {
                // Bisect: try each half on its own.
                let unresolved: Vec<String> = names
                    .iter()
                    .map(|(n, _)| n.clone())
                    .filter(|n| !self.params[job].found.contains(n))
                    .collect();
                if !unresolved.is_empty() {
                    let mid = unresolved.len().div_ceil(2);
                    let (a, b) = unresolved.split_at(mid);
                    let j = &mut self.params[job];
                    if !b.is_empty() {
                        j.batches.push_front(b.to_vec());
                    }
                    j.batches.push_front(a.to_vec());
                }
            }
        }
        outcome
    }

    pub fn hits(&self) -> &[Hit] {
        &self.hits
    }

    pub fn report(&self) -> Report {
        let mut r = self.report.clone();
        r.queued = self.queue.len() + self.urgent.len() + self.retry.len();
        r
    }

    /// Group the hits that answered alike; flag large groups of identical
    /// successful answers.
    pub fn lookalikes(&self) -> Vec<Lookalikes> {
        if self.hits.len() < 2 {
            return Vec::new();
        }
        let comparer =
            Comparer::new(oxytalon_compare::Options::default()).expect("default options");
        let items: Vec<oxytalon_compare::ClusterItem<'_>> = self
            .hits
            .iter()
            .zip(&self.bodies)
            .map(|(h, b)| oxytalon_compare::ClusterItem {
                key: h.seq,
                response: oxytalon_compare::Response {
                    status: Some(h.status),
                    head: &[],
                    body: b,
                    time_ms: None,
                },
            })
            .collect();
        let c = oxytalon_compare::cluster::cluster(&comparer, &items, None, SIMILARITY);
        let total = self.hits.len();
        c.clusters
            .into_iter()
            .filter(|c| c.members.len() > 1)
            .map(|c| {
                let n = c.members.len();
                let ok = c.status.is_some_and(|s| (200..300).contains(&s));
                Lookalikes {
                    id: c.id,
                    status: c.status,
                    sample: self.hits[(c.representative - 1) as usize].url.clone(),
                    likely_false_positive: ok && n >= 5 && (n >= 10 || n * 2 >= total),
                    members: c.members,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
