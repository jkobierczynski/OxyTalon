//! Synthetic flow history behind a paged source, the way the desktop app will
//! page from the daemon over gRPC.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Column {
    Id,
    Method,
    Host,
    Path,
    Status,
    Length,
    Time,
    Origin,
}

impl Column {
    pub const ALL: [Column; 8] = [
        Column::Id,
        Column::Method,
        Column::Host,
        Column::Path,
        Column::Status,
        Column::Length,
        Column::Time,
        Column::Origin,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Column::Id => "id",
            Column::Method => "method",
            Column::Host => "host",
            Column::Path => "path",
            Column::Status => "status",
            Column::Length => "length",
            Column::Time => "time",
            Column::Origin => "origin",
        }
    }

    /// Default width in logical pixels.
    pub fn width(self) -> f32 {
        match self {
            Column::Id => 70.0,
            Column::Method => 70.0,
            Column::Host => 170.0,
            Column::Path => 330.0,
            Column::Status => 72.0,
            Column::Length => 80.0,
            Column::Time => 110.0,
            Column::Origin => 110.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Row {
    pub id: u64,
    pub method: &'static str,
    pub host: &'static str,
    pub path: String,
    pub status: u16,
    pub length: u32,
    /// Milliseconds since the start of the capture day (UTC).
    pub time_ms: u64,
    pub origin: &'static str,
}

impl Row {
    pub fn cell(&self, column: Column) -> String {
        match column {
            Column::Id => self.id.to_string(),
            Column::Method => self.method.to_string(),
            Column::Host => self.host.to_string(),
            Column::Path => self.path.clone(),
            Column::Status => self.status.to_string(),
            Column::Length => self.length.to_string(),
            Column::Time => {
                let t = self.time_ms;
                format!(
                    "{:02}:{:02}:{:02}.{:03}",
                    t / 3_600_000 % 24,
                    t / 60_000 % 60,
                    t / 1000 % 60,
                    t % 1000
                )
            }
            Column::Origin => self.origin.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Query {
    pub filter: String,
    pub sort: Column,
    pub descending: bool,
}

impl Default for Query {
    fn default() -> Self {
        Query {
            filter: String::new(),
            sort: Column::Id,
            descending: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Page {
    pub offset: u64,
    /// Rows matching the query (not just this page).
    pub total: u64,
    pub rows: Vec<Row>,
}

/// What the desktop app asks of the daemon: one page of a sorted, filtered
/// view by offset. Blocking; callers run it off the UI thread.
pub trait RowSource: Send + Sync {
    fn fetch(&self, query: &Query, offset: u64, limit: usize) -> Page;
}

const METHODS: &[(&str, u32)] = &[
    ("GET", 60),
    ("POST", 20),
    ("OPTIONS", 5),
    ("PUT", 5),
    ("PATCH", 4),
    ("DELETE", 3),
    ("HEAD", 3),
];
const STATUSES: &[(u16, u32)] = &[
    (200, 55),
    (304, 8),
    (302, 6),
    (404, 6),
    (204, 5),
    (301, 4),
    (400, 4),
    (401, 4),
    (403, 4),
    (500, 3),
    (502, 1),
];
const ORIGINS: &[(&str, u32)] = &[
    ("browser", 60),
    ("scanner#12", 10),
    ("agent:recon", 10),
    ("cli", 10),
    ("agent:authz", 5),
    ("replay", 5),
];
const HOSTS: &[&str] = &[
    "api.example.com",
    "www.example.com",
    "auth.example.com",
    "cdn.example.net",
    "shop.example.org",
    "admin.example.com",
    "static.example.com",
    "graphql.example.com",
    "legacy.example.co.uk",
    "10.20.4.17:8443",
    "telemetry.example.io",
    "uploads.example.com",
];
const SEGMENTS: &[&str] = &[
    "api", "v1", "v2", "users", "orders", "login", "search", "static", "js", "img", "account",
    "admin", "graphql", "items", "cart", "checkout", "reports", "export", "settings", "health",
];
const EXTS: &[&str] = &["", "", "", ".json", ".js", ".css", ".png", ".php"];

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn weighted<T: Copy>(table: &[(T, u32)], r: u64) -> T {
    let sum: u32 = table.iter().map(|(_, w)| w).sum();
    let mut pick = (r % sum as u64) as u32;
    for &(v, w) in table {
        if pick < w {
            return v;
        }
        pick -= w;
    }
    table[0].0
}

/// Deterministic row for an id: the same id always yields the same row.
pub fn generate(id: u64) -> Row {
    let h = splitmix(id);
    let h2 = splitmix(h);
    let method = weighted(METHODS, h & 0xffff);
    let status = weighted(STATUSES, (h >> 16) & 0xffff);
    let origin = weighted(ORIGINS, (h >> 32) & 0xffff);
    let host = HOSTS[((h >> 48) % HOSTS.len() as u64) as usize];
    let depth = 1 + (h2 % 4) as usize;
    let mut path = String::with_capacity(48);
    for i in 0..depth {
        path.push('/');
        path.push_str(SEGMENTS[((h2 >> (8 + i * 6)) % SEGMENTS.len() as u64) as usize]);
    }
    if (h2 >> 40).is_multiple_of(3) {
        path.push('/');
        path.push_str(&((h2 >> 42) % 100_000).to_string());
    }
    path.push_str(EXTS[((h2 >> 34) % EXTS.len() as u64) as usize]);
    if (h2 >> 50).is_multiple_of(4) {
        path.push_str("?q=");
        path.push_str(&((h2 >> 52) % 9999).to_string());
    }
    let length = match status {
        204 | 304 => 0,
        301 | 302 => 150 + (h2 % 200) as u32,
        _ => {
            let magnitude = 1 + (h2 >> 20) % 5; // 10..100k bytes
            (h2 >> 24) as u32 % 10u32.pow(magnitude as u32)
        }
    };
    // 09:00 plus ~37 ms per flow.
    let time_ms = 9 * 3_600_000 + id * 37 + (h2 >> 56) % 30;
    Row {
        id,
        method,
        host,
        path,
        status,
        length,
        time_ms,
        origin,
    }
}

fn matches(row: &Row, needle: &str) -> bool {
    row.host.contains(needle)
        || row.path.contains(needle)
        || row.origin.contains(needle)
        || row.method.eq_ignore_ascii_case(needle)
        || row.status.to_string().starts_with(needle)
}

/// A daemon stand-in: `count` flows with ids `1..=count`, a simulated
/// round trip per fetch, and sort/filter done "server side".
pub struct SyntheticSource {
    count: u64,
    latency: Duration,
    /// Row ids for the last non-trivial query, like a server-side cursor.
    cache: Mutex<Option<(Query, Arc<Vec<u32>>)>>,
}

impl SyntheticSource {
    pub fn new(count: u64, latency: Duration) -> Self {
        SyntheticSource {
            count,
            latency,
            cache: Mutex::new(None),
        }
    }

    fn index_for(&self, query: &Query) -> Arc<Vec<u32>> {
        let mut cache = self.cache.lock().unwrap();
        if let Some((q, ids)) = cache.as_ref()
            && q == query
        {
            return ids.clone();
        }
        let needle = query.filter.trim().to_ascii_lowercase();
        let mut ids: Vec<u32> = if needle.is_empty() {
            (1..=self.count as u32).collect()
        } else {
            (1..=self.count as u32)
                .filter(|&id| matches(&generate(id as u64), &needle))
                .collect()
        };
        let rank = |names: &[&str], s: &str| {
            let mut sorted: Vec<&str> = names.to_vec();
            sorted.sort_unstable();
            sorted.iter().position(|n| *n == s).unwrap_or(0) as u64
        };
        let methods: Vec<&str> = METHODS.iter().map(|m| m.0).collect();
        let origins: Vec<&str> = ORIGINS.iter().map(|m| m.0).collect();
        match query.sort {
            Column::Id | Column::Time => {}
            Column::Path => ids.sort_by_cached_key(|&id| generate(id as u64).path),
            col => ids.sort_by_cached_key(|&id| {
                let r = generate(id as u64);
                match col {
                    Column::Method => rank(&methods, r.method),
                    Column::Host => rank(HOSTS, r.host),
                    Column::Status => r.status as u64,
                    Column::Length => r.length as u64,
                    _ => rank(&origins, r.origin),
                }
            }),
        }
        if query.descending {
            ids.reverse();
        }
        let ids = Arc::new(ids);
        *cache = Some((query.clone(), ids.clone()));
        ids
    }
}

impl RowSource for SyntheticSource {
    fn fetch(&self, query: &Query, offset: u64, limit: usize) -> Page {
        std::thread::sleep(self.latency);
        let natural =
            query.filter.trim().is_empty() && matches!(query.sort, Column::Id | Column::Time);
        if natural {
            // Ids and times are already in order: no index needed.
            let end = (offset + limit as u64).min(self.count);
            let rows = (offset..end)
                .map(|i| {
                    let id = if query.descending {
                        self.count - i
                    } else {
                        i + 1
                    };
                    generate(id)
                })
                .collect();
            return Page {
                offset,
                total: self.count,
                rows,
            };
        }
        let ids = self.index_for(query);
        let start = (offset as usize).min(ids.len());
        let end = (start + limit).min(ids.len());
        Page {
            offset,
            total: ids.len() as u64,
            rows: ids[start..end]
                .iter()
                .map(|&id| generate(id as u64))
                .collect(),
        }
    }
}

/// Client-side page cache: which pages are loaded, which are in flight, and
/// what to request next. The UI decides how to run the requests.
pub struct PageCache {
    pub page_size: usize,
    pub generation: u64,
    pub query: Query,
    pub total: Option<u64>,
    pages: HashMap<u64, Vec<Row>>,
    in_flight: HashSet<u64>,
    order: VecDeque<u64>,
    max_pages: usize,
    max_in_flight: usize,
}

impl PageCache {
    pub fn new(page_size: usize, max_pages: usize) -> Self {
        PageCache {
            page_size,
            generation: 0,
            query: Query::default(),
            total: None,
            pages: HashMap::new(),
            in_flight: HashSet::new(),
            order: VecDeque::new(),
            max_pages,
            max_in_flight: 6,
        }
    }

    /// Start a new query; responses for older generations are dropped.
    pub fn set_query(&mut self, query: Query) {
        self.query = query;
        self.generation += 1;
        self.total = None;
        self.pages.clear();
        self.in_flight.clear();
        self.order.clear();
    }

    pub fn row(&self, index: u64) -> Option<&Row> {
        let page = index / self.page_size as u64;
        self.pages
            .get(&page)
            .and_then(|rows| rows.get((index % self.page_size as u64) as usize))
    }

    /// Pages to request for the visible `rows` (plus one page either side),
    /// marked as in flight. Returns `(page_index, offset)` pairs.
    pub fn wanted(&mut self, rows: Range<u64>) -> Vec<(u64, u64)> {
        let ps = self.page_size as u64;
        let vis_first = rows.start / ps;
        let vis_last = (rows.end.saturating_sub(1) / ps).max(vis_first);
        let (lo, hi) = match self.total {
            None => (vis_first, vis_first), // learn the total first
            Some(total) => (
                vis_first.saturating_sub(1),
                (vis_last + 1).min(total.saturating_sub(1) / ps),
            ),
        };
        // Visible pages first, then the prefetch neighbours.
        let order = (vis_first..=vis_last)
            .chain([lo, hi])
            .filter(|p| (lo..=hi).contains(p));
        let mut out = Vec::new();
        for p in order {
            if self.in_flight.len() >= self.max_in_flight {
                break;
            }
            if !self.pages.contains_key(&p) && self.in_flight.insert(p) {
                out.push((p, p * ps));
            }
        }
        out
    }

    pub fn insert(&mut self, generation: u64, page_index: u64, page: Page) {
        if generation != self.generation {
            return;
        }
        self.in_flight.remove(&page_index);
        self.total = Some(page.total);
        self.pages.insert(page_index, page.rows);
        self.order.push_back(page_index);
        while self.order.len() > self.max_pages {
            if let Some(old) = self.order.pop_front() {
                self.pages.remove(&old);
            }
        }
    }

    /// Whether every row in `rows` (clamped to the total) has data.
    pub fn complete(&self, rows: Range<u64>) -> bool {
        let total = self.total.unwrap_or(0);
        self.total.is_some()
            && (rows.start.min(total)..rows.end.min(total)).all(|i| self.row(i).is_some())
    }

    pub fn loaded_pages(&self) -> usize {
        self.pages.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_and_filter() {
        let src = SyntheticSource::new(20_000, Duration::ZERO);
        let q = Query {
            filter: "admin".into(),
            sort: Column::Status,
            descending: true,
        };
        let page = src.fetch(&q, 0, 50);
        assert!(page.total > 0 && page.total < 20_000);
        assert!(page.rows.windows(2).all(|w| w[0].status >= w[1].status));
        let all = src.fetch(&Query::default(), 19_990, 50);
        assert_eq!(all.rows.len(), 10);
        assert_eq!(all.rows[9].id, 20_000);
    }
}

#[cfg(test)]
mod timing {
    use super::*;

    /// `cargo test --release -- --ignored --nocapture timing`
    #[test]
    #[ignore]
    fn timing() {
        let src = SyntheticSource::new(1_000_000, Duration::ZERO);
        for (filter, sort) in [
            ("", Column::Status),
            ("admin", Column::Id),
            ("admin", Column::Path),
        ] {
            let q = Query {
                filter: filter.into(),
                sort,
                descending: true,
            };
            let t = std::time::Instant::now();
            let p = src.fetch(&q, 0, 100);
            println!(
                "filter {filter:?} sort {sort:?}: {} rows in {:?}",
                p.total,
                t.elapsed()
            );
        }
    }
}
