//! Parameter mining: find the inputs an endpoint acts on that normal
//! traffic never shows (hidden query, form and JSON parameters, headers
//! and cookies).
//!
//! A [`Miner`] works on one endpoint: one stored request. For each place a
//! name can go ([`Location`]) it runs a [`Search`] over a list of names,
//! many names per request, and cuts a request whose answer differs from
//! the controls in halves until one name is left (see [`search`]). It
//! decides what to send and judges what came back; the caller sends each
//! request through the scope-checked connector. No I/O happens here.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

pub mod cache;
pub mod harvest;
pub mod lists;
pub mod request;
pub mod search;
pub mod wordlists;

pub use request::{Location, LocationKind, Request};
pub use search::{Ask, AskKind, Hit, Limits, Next, Observation, Search, Signal, Stats};

/// Default requests for one endpoint.
pub const DEFAULT_MAX_REQUESTS: usize = 300;
/// The most requests one endpoint may take.
pub const MAX_REQUESTS: usize = 20_000;
/// Most names tried at one location.
pub const MAX_NAMES: usize = 50_000;
/// Fixed values tried after the random pass, by default.
pub const DEFAULT_VALUES: [&str; 1] = ["1"];

/// How many names one request carries at a location.
pub fn limits(kind: LocationKind, max_requests: usize) -> Limits {
    let (max_names, max_bytes) = match kind {
        // Most servers take 8 KiB of request line.
        LocationKind::Query => (100, 4_000),
        LocationKind::Form | LocationKind::Json => (200, 16 << 10),
        // Servers commonly allow about 100 header lines and 8 KiB of head.
        LocationKind::Header => (30, 2_500),
        // Cookie headers past about 4 KiB are often refused.
        LocationKind::Cookie => (50, 2_000),
    };
    Limits {
        max_names,
        max_bytes,
        max_requests,
    }
}

/// What a miner tries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Kinds of place to mine.
    pub locations: Vec<LocationKind>,
    /// Names for query, form and JSON (built-in list when empty and
    /// `builtin` is set).
    pub params: Vec<String>,
    pub headers: Vec<String>,
    pub cookies: Vec<String>,
    /// Add the built-in lists after the names given.
    pub builtin: bool,
    /// Fixed values tried, after random ones, for names not yet found.
    pub values: Vec<String>,
    /// Requests for this endpoint, all locations together.
    pub max_requests: usize,
    pub seed: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            locations: LocationKind::ALL.to_vec(),
            params: Vec::new(),
            headers: Vec::new(),
            cookies: Vec::new(),
            builtin: true,
            values: DEFAULT_VALUES.iter().map(|v| v.to_string()).collect(),
            max_requests: DEFAULT_MAX_REQUESTS,
            seed: 0x5eed,
        }
    }
}

/// A request to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// Pass it back to [`Miner::record`].
    pub id: u64,
    /// The whole request, in the base request's format.
    pub raw: Vec<u8>,
    /// [`Location::label`].
    pub location: String,
    pub kind: AskKind,
    /// The name, or the batch's size and first name.
    pub label: String,
}

/// What to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Send(Probe),
    /// Nothing to send until an answer comes back.
    Wait,
    Done,
}

/// An input found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Find {
    pub location: Location,
    pub name: String,
    pub value: String,
    pub signal: Signal,
    pub reason: String,
    /// The probe whose answer shows it.
    pub probe: u64,
}

/// One location's part of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationReport {
    pub location: String,
    pub stats: Stats,
}

/// Counts for the job's summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub requests: usize,
    pub found: usize,
    pub locations: Vec<LocationReport>,
    /// Locations not mined, and why.
    pub skipped: Vec<(String, String)>,
    pub stopped: Option<String>,
}

struct Slot {
    location: Location,
    search: Search,
}

/// The mining of one endpoint.
pub struct Miner {
    request: Request,
    slots: Vec<Slot>,
    skipped: Vec<(String, String)>,
    /// Probe id to (slot, ask id).
    flights: HashMap<u64, (usize, u64)>,
    /// (slot, ask id) to probe id, for every probe sent.
    probes: HashMap<(usize, u64), u64>,
    next_id: u64,
    requests: usize,
    max_requests: usize,
    turn: usize,
    finds: Vec<Find>,
    stopped: Option<String>,
}

fn names_for(given: &[String], builtin: bool, list: fn() -> Vec<String>) -> Vec<String> {
    let mut v = given.to_vec();
    if builtin {
        v.extend(list());
    }
    v
}

impl Miner {
    /// Mine the endpoint of `raw` (a stored request).
    pub fn new(raw: &[u8], opts: &Options) -> Result<Miner, String> {
        let request = Request::parse(raw)?;
        let max_requests = opts.max_requests.clamp(1, MAX_REQUESTS);
        let mut kinds = opts.locations.clone();
        kinds.sort();
        kinds.dedup();
        let (locations, skipped) = request.locations(&kinds);
        let params = names_for(&opts.params, opts.builtin, lists::params);
        let headers = names_for(&opts.headers, opts.builtin, lists::headers);
        let cookies = names_for(&opts.cookies, opts.builtin, lists::cookies);
        let mut slots = Vec::new();
        for (i, loc) in locations.into_iter().enumerate() {
            let present = request.present(&loc);
            let source = match loc.kind() {
                LocationKind::Header => &headers,
                LocationKind::Cookie => &cookies,
                _ => &params,
            };
            let mut seen = HashSet::new();
            let names: Vec<String> = source
                .iter()
                .filter(|n| loc.accepts(n))
                .filter(|n| {
                    let key = if loc.kind() == LocationKind::Header {
                        n.to_ascii_lowercase()
                    } else {
                        n.to_string()
                    };
                    !present.contains(&key) && seen.insert(key)
                })
                .take(MAX_NAMES)
                .cloned()
                .collect();
            let search = Search::new(
                names,
                limits(loc.kind(), max_requests),
                opts.values.clone(),
                opts.seed.wrapping_add(0x9e37_79b9 * (i as u64 + 1)),
            );
            slots.push(Slot {
                location: loc,
                search,
            });
        }
        Ok(Miner {
            request,
            slots,
            skipped,
            flights: HashMap::new(),
            probes: HashMap::new(),
            next_id: 1,
            requests: 0,
            max_requests,
            turn: 0,
            finds: Vec::new(),
            stopped: None,
        })
    }

    /// The parsed base request.
    pub fn request(&self) -> &Request {
        &self.request
    }

    pub fn finds(&self) -> &[Find] {
        &self.finds
    }

    /// Stop: [`Self::step`] sends nothing more.
    pub fn stop(&mut self, why: &str) {
        self.stopped.get_or_insert_with(|| why.to_string());
        for s in &mut self.slots {
            s.search.stop(why);
        }
    }

    /// The next request, [`Step::Wait`] while answers are needed first,
    /// or [`Step::Done`]. Locations take turns.
    pub fn step(&mut self) -> Step {
        if self.stopped.is_none() && self.requests >= self.max_requests {
            let why = format!("request budget reached ({})", self.max_requests);
            self.stop(&why);
        }
        let n = self.slots.len();
        let mut waiting = false;
        for k in 0..n {
            let i = (self.turn + k) % n;
            match self.slots[i].search.step() {
                Next::Ask(ask) => {
                    self.turn = (i + 1) % n.max(1);
                    let id = self.next_id;
                    self.next_id += 1;
                    self.requests += 1;
                    self.flights.insert(id, (i, ask.id));
                    self.probes.insert((i, ask.id), id);
                    let slot = &self.slots[i];
                    return Step::Send(Probe {
                        id,
                        raw: self.request.with(&slot.location, &ask.pairs),
                        location: slot.location.label(),
                        kind: ask.kind,
                        label: ask.label(),
                    });
                }
                Next::Wait => waiting = true,
                Next::Done => {}
            }
        }
        if waiting { Step::Wait } else { Step::Done }
    }

    /// Record the answer to probe `id`; returns what it found.
    pub fn record(&mut self, id: u64, obs: &Observation<'_>) -> Vec<Find> {
        let Some((slot, ask)) = self.flights.remove(&id) else {
            return Vec::new();
        };
        let hits = self.slots[slot].search.record(ask, obs);
        let found: Vec<Find> = hits
            .into_iter()
            .map(|h| Find {
                location: self.slots[slot].location.clone(),
                // A hit names the ask that shows it.
                probe: self.probes.get(&(slot, h.ask)).copied().unwrap_or(id),
                name: h.name,
                value: h.value,
                signal: h.signal,
                reason: h.reason,
            })
            .collect();
        self.finds.extend(found.iter().cloned());
        found
    }

    /// Probe `id` was refused by something in front of the endpoint: see
    /// [`Search::blocked`].
    pub fn blocked(&mut self, id: u64) {
        if let Some((slot, ask)) = self.flights.remove(&id) {
            self.slots[slot].search.blocked(ask);
        }
    }

    pub fn report(&self) -> Report {
        Report {
            requests: self.requests,
            found: self.finds.len(),
            locations: self
                .slots
                .iter()
                .map(|s| LocationReport {
                    location: s.location.label(),
                    stats: s.search.stats(),
                })
                .collect(),
            skipped: self.skipped.clone(),
            stopped: self.stopped.clone(),
        }
    }
}

/// Names that changed the answer at one place, at or above which a shared
/// effect is taken for one that is not about the names at all.
pub const SAME_EFFECT: usize = 5;

/// For each of `finds`, why it is a weak signal, if it is: it was found at a
/// place where many names that changed a batch did not reproduce (flaky, at
/// least two and a third of the names that changed the answer), or where at
/// least [`SAME_EFFECT`] names had exactly the same effect (not reflected),
/// which points at the request growing rather than at a name. Reflected
/// values are never weak: the value itself came back.
pub fn weak_finds(finds: &[Find], report: &Report) -> Vec<Option<String>> {
    let flaky: HashMap<String, (usize, usize)> = report
        .locations
        .iter()
        .map(|l| (l.location.clone(), (l.stats.flaky, l.stats.found)))
        .collect();
    let mut same: HashMap<(String, &Signal), usize> = HashMap::new();
    for f in finds {
        if !matches!(f.signal, Signal::Reflected { .. }) {
            *same.entry((f.location.label(), &f.signal)).or_default() += 1;
        }
    }
    finds
        .iter()
        .map(|f| {
            if matches!(f.signal, Signal::Reflected { .. }) {
                return None;
            }
            let label = f.location.label();
            let mut why = Vec::new();
            if let Some(&(flaky, found)) = flaky.get(&label)
                && flaky >= 2
                && flaky * 3 >= flaky + found
            {
                why.push(format!(
                    "{flaky} of {} names that changed the answer at {label} did not reproduce (flaky)",
                    flaky + found
                ));
            }
            let n = same.get(&(label.clone(), &f.signal)).copied().unwrap_or(0);
            if n >= SAME_EFFECT {
                why.push(format!(
                    "{n} names at {label} had the same effect ({}), so it is likely not about the name",
                    f.signal.as_str()
                ));
            }
            (!why.is_empty()).then(|| why.join("; "))
        })
        .collect()
}

#[cfg(test)]
mod tests;
