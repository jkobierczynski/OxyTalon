//! A static crawler: start from seed URLs, fetch each page, pull out links
//! and forms, and follow the ones in scope — breadth first, to a depth and
//! request budget. It reads `robots.txt` and `sitemap.xml`.
//!
//! This crate is pure: it never opens a socket. It decides *what* to fetch
//! next and parses *what came back*; the engine does the fetching through
//! its scope-checked connector and records each exchange as a flow. So the
//! same scope, session profiles and audit apply as everywhere else, and the
//! output is seed flows like an API import.
//!
//! The engine drives it as a loop:
//! ```text
//! loop {
//!     match crawl.step() {
//!         Step::Robots(url) => { fetch url; crawl.set_robots(host, text) }
//!         Step::Fetch(req)  => { send req; crawl.record(&req, status, ct, body) }
//!         Step::Done        => break,
//!     }
//! }
//! let report = crawl.report();
//! ```

mod html;
mod robots;
pub mod spa;
mod url;

use std::collections::{HashMap, HashSet, VecDeque};

use serde::Serialize;

pub use html::{Form, Page, scan};
pub use robots::Robots;
pub use url::Url;

/// Default user-agent sent while crawling and matched against `robots.txt`.
pub const USER_AGENT: &str = "OxyTalon";
/// Hard cap on pages fetched, whatever the options ask.
pub const MAX_PAGES: usize = 100_000;
/// Links or forms read from one page.
pub const MAX_PER_PAGE: usize = 2_000;
/// Excluded URLs kept for the report.
const MAX_EXCLUDED: usize = 5_000;
/// Bytes of a page body scanned for links.
pub const MAX_BODY_SCAN: usize = 8 << 20;

/// How to crawl.
#[derive(Debug, Clone)]
pub struct Options {
    /// Deepest link distance from a seed that is followed (seeds are 0).
    pub max_depth: u32,
    /// Stop after this many pages are fetched.
    pub max_pages: usize,
    /// Per-host page cap (0: no extra cap).
    pub per_host: usize,
    /// Only follow links whose host is a seed host (or an `extra_host`).
    pub same_host: bool,
    /// Extra hostnames to allow besides the seeds' (lower-cased).
    pub extra_hosts: Vec<String>,
    /// Turn GET forms into requests (their default field values).
    pub include_forms: bool,
    /// Also submit POST forms. Off by default: a POST can change state.
    pub submit_forms: bool,
    /// Obey `robots.txt` (and read its `Sitemap:` lines).
    pub follow_robots: bool,
    /// User-agent for `robots.txt` matching.
    pub user_agent: String,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            max_depth: 3,
            max_pages: 500,
            per_host: 0,
            same_host: true,
            extra_hosts: Vec::new(),
            include_forms: true,
            submit_forms: false,
            follow_robots: true,
            user_agent: USER_AGENT.to_string(),
        }
    }
}

/// A request the engine should send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub url: Url,
    /// `GET` or `POST`.
    pub method: String,
    /// Link distance from a seed.
    pub depth: u32,
    /// Empty for GET.
    pub body: Vec<u8>,
    /// `Content-Type` for a POST body; empty for GET.
    pub content_type: String,
    /// How it was found: `seed`, `sitemap`, `link` or `form`.
    pub via: &'static str,
}

/// What the engine should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Fetch `robots.txt` for a host, then call [`Crawl::set_robots`].
    Robots(Url),
    /// Send this request, then call [`Crawl::record`] with the response.
    Fetch(Request),
    /// Nothing left to do.
    Done,
}

/// A URL that was discovered but not fetched, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Excluded {
    pub url: String,
    pub reason: String,
}

/// A page that was fetched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Visited {
    pub url: String,
    pub method: String,
    pub depth: u32,
    pub status: u16,
    pub via: &'static str,
}

/// The result of a crawl.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub visited: Vec<Visited>,
    pub excluded: Vec<Excluded>,
    /// Hosts whose `robots.txt` was read.
    pub robots_hosts: Vec<String>,
}

struct Queued {
    request: Request,
}

/// The crawl frontier and everything learned so far.
pub struct Crawl {
    opts: Options,
    /// Hostnames that may be crawled; empty means any.
    allowed: HashSet<String>,
    queue: VecDeque<Queued>,
    /// Canonical URL+method keys already queued, so nothing is queued twice.
    seen: HashSet<String>,
    visited: Vec<Visited>,
    excluded: Vec<Excluded>,
    excluded_keys: HashSet<String>,
    robots: HashMap<String, Robots>,
    pages: usize,
    host_pages: HashMap<String, usize>,
    stopped: bool,
}

impl Crawl {
    /// Start a crawl from `seeds` (absolute http(s) URLs). Invalid seeds are
    /// recorded as excluded.
    pub fn new(seeds: &[String], opts: Options) -> Crawl {
        let mut allowed: HashSet<String> = opts.extra_hosts.iter().cloned().collect();
        let mut crawl = Crawl {
            allowed: HashSet::new(),
            queue: VecDeque::new(),
            seen: HashSet::new(),
            visited: Vec::new(),
            excluded: Vec::new(),
            excluded_keys: HashSet::new(),
            robots: HashMap::new(),
            pages: 0,
            host_pages: HashMap::new(),
            stopped: false,
            opts,
        };
        let mut parsed = Vec::new();
        for s in seeds {
            match Url::parse(s) {
                Some(u) => {
                    if crawl.opts.same_host {
                        allowed.insert(u.host.clone());
                    }
                    parsed.push(u);
                }
                None => crawl.exclude(s, "not an absolute http(s) URL"),
            }
        }
        crawl.allowed = allowed;
        for u in parsed {
            crawl.enqueue(u, "GET", 0, Vec::new(), String::new(), "seed");
        }
        crawl
    }

    /// The hostnames that may be crawled (seeds plus `extra_hosts`); empty
    /// when any host is allowed.
    pub fn allowed_hosts(&self) -> Vec<String> {
        let mut v: Vec<String> = self.allowed.iter().cloned().collect();
        v.sort();
        v
    }

    /// Whether a host is in scope for the crawl (host policy only; the
    /// engine still applies network scope).
    fn host_allowed(&self, host: &str) -> bool {
        self.allowed.is_empty() || self.allowed.contains(host)
    }

    /// The next thing to do. Pops work until it finds a request to send, a
    /// `robots.txt` to fetch first, or runs out.
    pub fn step(&mut self) -> Step {
        loop {
            if self.stopped || self.pages >= self.opts.max_pages.min(MAX_PAGES) {
                return Step::Done;
            }
            let Some(front) = self.queue.front() else {
                return Step::Done;
            };
            let host = front.request.url.host.clone();
            if self.opts.follow_robots && !self.robots.contains_key(&host) {
                // Fetch robots.txt for this host first (same scheme/port).
                let u = &front.request.url;
                let robots_url = Url {
                    scheme: u.scheme,
                    host: u.host.clone(),
                    port: u.port,
                    path: "/robots.txt".into(),
                    query: String::new(),
                };
                return Step::Robots(robots_url);
            }
            let q = self.queue.pop_front().expect("front exists");
            let req = q.request;
            let target = req.url.target();
            if !self.host_allowed(&req.url.host) {
                self.exclude(&req.url.to_string(), "host not in crawl scope");
                continue;
            }
            if let Some(r) = self.robots.get(&req.url.host)
                && self.opts.follow_robots
                && !r.allows(&target)
            {
                self.exclude(&req.url.to_string(), "robots.txt");
                continue;
            }
            if self.opts.per_host > 0
                && self.host_pages.get(&req.url.host).copied().unwrap_or(0) >= self.opts.per_host
            {
                self.exclude(&req.url.to_string(), "per-host limit");
                continue;
            }
            self.pages += 1;
            *self.host_pages.entry(req.url.host.clone()).or_default() += 1;
            return Step::Fetch(req);
        }
    }

    /// Give the parsed `robots.txt` for a host (empty text when it was
    /// missing or not 200, so the host is marked done). Its `Sitemap:` URLs
    /// are queued when they are in scope.
    pub fn set_robots(&mut self, host: &str, text: &str) {
        let robots = Robots::parse(text, &self.opts.user_agent);
        for loc in &robots.sitemaps {
            if let Some(u) = Url::parse(loc) {
                self.enqueue(u, "GET", 0, Vec::new(), String::new(), "sitemap");
            }
        }
        self.robots.insert(host.to_ascii_lowercase(), robots);
    }

    /// Feed back a fetched page. On an HTML 2xx response below the depth
    /// limit, its links and forms are followed. `sitemap.xml` responses add
    /// their `<loc>` URLs. Records the page in the report.
    pub fn record(&mut self, req: &Request, status: u16, content_type: &str, body: &[u8]) {
        if self.visited.len() < MAX_PAGES {
            self.visited.push(Visited {
                url: req.url.to_string(),
                method: req.method.clone(),
                depth: req.depth,
                status,
                via: req.via,
            });
        }
        let ok = (200..300).contains(&status);
        if !ok {
            return;
        }
        let ct = content_type.to_ascii_lowercase();
        let body = &body[..body.len().min(MAX_BODY_SCAN)];
        // A sitemap: add its locations (at the seed depth).
        if req.via == "sitemap" || ct.contains("xml") && looks_like_sitemap(body) {
            for loc in robots::sitemap_locs(&String::from_utf8_lossy(body), MAX_PER_PAGE) {
                if let Some(u) = Url::parse(&loc) {
                    self.enqueue(u, "GET", req.depth, Vec::new(), String::new(), "sitemap");
                }
            }
            return;
        }
        let is_html = ct.contains("html") || (ct.is_empty() && looks_like_html(body));
        if !is_html || req.depth >= self.opts.max_depth {
            return;
        }
        let page = html::scan(body, MAX_PER_PAGE);
        for link in &page.links {
            if let Some(u) = req.url.resolve(link) {
                self.enqueue(u, "GET", req.depth + 1, Vec::new(), String::new(), "link");
            }
        }
        for form in &page.forms {
            self.enqueue_form(&req.url, form, req.depth + 1);
        }
    }

    /// Turn a form into a request and queue it, honouring `include_forms`
    /// and `submit_forms`.
    fn enqueue_form(&mut self, page: &Url, form: &Form, depth: u32) {
        let post = form.method == "POST";
        if post && !self.opts.submit_forms {
            return;
        }
        if !post && !self.opts.include_forms {
            return;
        }
        let action_str = if form.action.is_empty() {
            page.target()
        } else {
            form.action.clone()
        };
        let Some(action) = page.resolve(&action_str) else {
            return;
        };
        let encoded = encode_fields(&form.fields);
        if post {
            // Only urlencoded POSTs are built; multipart and text/plain are
            // skipped (rarer, and a scan can target them from a seed flow).
            if !form.enctype.is_empty() {
                self.exclude(&action.to_string(), "form enctype not supported");
                return;
            }
            self.enqueue(
                action,
                "POST",
                depth,
                encoded.into_bytes(),
                "application/x-www-form-urlencoded".into(),
                "form",
            );
        } else {
            let mut u = action;
            u.query = encoded;
            self.enqueue(u, "GET", depth, Vec::new(), String::new(), "form");
        }
    }

    fn enqueue(
        &mut self,
        url: Url,
        method: &str,
        depth: u32,
        body: Vec<u8>,
        content_type: String,
        via: &'static str,
    ) {
        if depth > self.opts.max_depth {
            return;
        }
        if !self.host_allowed(&url.host) {
            self.exclude(&url.to_string(), "host not in crawl scope");
            return;
        }
        let key = format!("{method} {url}");
        if !self.seen.insert(key) {
            return;
        }
        self.queue.push_back(Queued {
            request: Request {
                url,
                method: method.to_string(),
                depth,
                body,
                content_type,
                via,
            },
        });
    }

    fn exclude(&mut self, url: &str, reason: &str) {
        if self.excluded.len() >= MAX_EXCLUDED {
            return;
        }
        let key = format!("{reason}\u{0}{url}");
        if self.excluded_keys.insert(key) {
            self.excluded.push(Excluded {
                url: url.to_string(),
                reason: reason.to_string(),
            });
        }
    }

    /// Stop the crawl: `step` returns `Done` next.
    pub fn stop(&mut self) {
        self.stopped = true;
    }

    /// Pages fetched so far.
    pub fn pages(&self) -> usize {
        self.pages
    }

    /// The crawl so far, as a report.
    pub fn report(&self) -> Report {
        let mut robots_hosts: Vec<String> = self.robots.keys().cloned().collect();
        robots_hosts.sort();
        Report {
            visited: self.visited.clone(),
            excluded: self.excluded.clone(),
            robots_hosts,
        }
    }
}

/// `name=value&...`, each part percent-encoded.
fn encode_fields(fields: &[(String, String)]) -> String {
    fields
        .iter()
        .map(|(n, v)| format!("{}={}", percent(n), percent(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encode everything but the URL-safe unreserved set.
fn percent(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn looks_like_html(body: &[u8]) -> bool {
    let head = &body[..body.len().min(1024)];
    let lower = head.to_ascii_lowercase();
    lower
        .windows(5)
        .any(|w| w == b"<html" || w == b"<!doc" || w == b"<body" || w == b"<head")
        || lower.windows(2).any(|w| w == b"<a")
}

fn looks_like_sitemap(body: &[u8]) -> bool {
    let head = &body[..body.len().min(2048)];
    let lower = head.to_ascii_lowercase();
    lower
        .windows(8)
        .any(|w| w == b"<urlset " || w == b"<urlset>")
        || lower.windows(13).any(|w| w == b"<sitemapindex")
}

#[cfg(test)]
mod tests;
