//! The endpoints a browser crawl saw its pages call.
//!
//! Every request the browser makes (from the DevTools `Network` events) is
//! added with its resource type. An endpoint is a method and a route: the
//! path with numeric, hex and UUID segments written as `{id}`. **Dynamic**
//! endpoints are those only scripts asked for (XHR, fetch, WebSocket,
//! EventSource, beacons) and that no link or form on any page pointed to:
//! the ones a static crawler cannot find.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::Serialize;

use crate::Url;

/// Endpoints kept at most.
pub const MAX_ENDPOINTS: usize = 20_000;
/// Parameter names kept per endpoint.
const MAX_PARAMS: usize = 200;

/// How a request was made, from DevTools' `Network.ResourceType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Document,
    Xhr,
    Fetch,
    WebSocket,
    EventSource,
    /// `navigator.sendBeacon` and `<a ping>`.
    Ping,
    Script,
    Stylesheet,
    Image,
    Font,
    Media,
    Other,
}

impl Kind {
    /// From the DevTools resource type name.
    pub fn from_cdp(t: &str) -> Kind {
        match t {
            "Document" => Kind::Document,
            "XHR" => Kind::Xhr,
            "Fetch" => Kind::Fetch,
            "WebSocket" => Kind::WebSocket,
            "EventSource" => Kind::EventSource,
            "Ping" => Kind::Ping,
            "Script" => Kind::Script,
            "Stylesheet" => Kind::Stylesheet,
            "Image" => Kind::Image,
            "Font" => Kind::Font,
            "Media" => Kind::Media,
            _ => Kind::Other,
        }
    }

    /// Made by a script as an API call.
    pub fn is_api(self) -> bool {
        matches!(
            self,
            Kind::Xhr | Kind::Fetch | Kind::WebSocket | Kind::EventSource | Kind::Ping
        )
    }
}

/// One endpoint.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Endpoint {
    pub method: String,
    /// `scheme://host[:port]`.
    pub origin: String,
    /// The path with variable segments as `{id}`.
    pub route: String,
    /// One URL it was seen with.
    pub example: String,
    pub kinds: BTreeSet<Kind>,
    /// Query parameter names seen.
    pub params: BTreeSet<String>,
    /// Requests seen.
    pub count: u64,
    /// Only scripts asked for it; no link or form points to it.
    pub dynamic: bool,
    /// The state (screen) it was first seen on.
    pub first_state: Option<u32>,
    /// The script that made the first request, when DevTools said.
    pub initiator: Option<String>,
}

/// Endpoints seen so far.
#[derive(Debug, Default)]
pub struct Endpoints {
    map: BTreeMap<(String, String, String), Endpoint>,
    /// Routes some link or form pointed to: `(origin, route)`.
    linked: HashSet<(String, String)>,
    pub dropped: u64,
}

impl Endpoints {
    /// A request the browser made.
    pub fn add(
        &mut self,
        method: &str,
        url: &str,
        kind: Kind,
        state: Option<u32>,
        initiator: Option<&str>,
    ) {
        let Some(u) = Url::parse(url) else {
            return;
        };
        let origin = format!("{}://{}", u.scheme.as_str(), u.authority());
        let route = route_of(&u.path);
        let key = (method.to_ascii_uppercase(), origin.clone(), route.clone());
        if !self.map.contains_key(&key) && self.map.len() >= MAX_ENDPOINTS {
            self.dropped += 1;
            return;
        }
        let e = self.map.entry(key).or_insert_with(|| Endpoint {
            method: method.to_ascii_uppercase(),
            origin,
            route,
            example: u.to_string(),
            kinds: BTreeSet::new(),
            params: BTreeSet::new(),
            count: 0,
            dynamic: false,
            first_state: state,
            initiator: initiator.map(str::to_string),
        });
        e.count += 1;
        e.kinds.insert(kind);
        for pair in u.query.split('&') {
            let name = pair.split('=').next().unwrap_or("");
            if !name.is_empty() && e.params.len() < MAX_PARAMS {
                e.params.insert(name.to_string());
            }
        }
    }

    /// A URL a link or form on some page points to.
    pub fn linked(&mut self, url: &str) {
        if let Some(u) = Url::parse(url) {
            self.linked.insert((
                format!("{}://{}", u.scheme.as_str(), u.authority()),
                route_of(&u.path),
            ));
        }
    }

    /// Every endpoint, with `dynamic` worked out.
    pub fn list(&self) -> Vec<Endpoint> {
        self.map
            .values()
            .map(|e| {
                let mut e = e.clone();
                e.dynamic = e.kinds.iter().all(|k| k.is_api())
                    && !self.linked.contains(&(e.origin.clone(), e.route.clone()));
                e
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// A path with variable segments written as `{id}`: all digits, a UUID, or
/// 16 or more hex digits.
pub fn route_of(path: &str) -> String {
    path.split('/')
        .map(|s| if variable(s) { "{id}" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

fn variable(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let hex = |t: &str| t.bytes().all(|b| b.is_ascii_hexdigit());
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(n, p)| p.len() == *n && hex(p))
    {
        return true;
    }
    s.len() >= 16 && hex(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_collapse_ids() {
        assert_eq!(route_of("/api/users/42/orders"), "/api/users/{id}/orders");
        assert_eq!(
            route_of("/o/0b9f6c2e-3d4a-4f6b-9a8e-112233445566"),
            "/o/{id}"
        );
        assert_eq!(route_of("/blob/deadbeefdeadbeef00"), "/blob/{id}");
        assert_eq!(route_of("/v2/items"), "/v2/items");
        assert_eq!(route_of("/"), "/");
    }

    #[test]
    fn dynamic_means_only_scripts_asked_and_nothing_links_to_it() {
        let mut e = Endpoints::default();
        e.add("GET", "https://a.test/", Kind::Document, Some(0), None);
        e.add(
            "post",
            "https://a.test/api/items?page=1&q=x",
            Kind::Fetch,
            Some(0),
            Some("https://a.test/app.js:10"),
        );
        e.add(
            "GET",
            "https://a.test/api/user/42",
            Kind::Xhr,
            Some(1),
            None,
        );
        e.add("GET", "https://a.test/api/user/7", Kind::Xhr, Some(1), None);
        e.add("GET", "https://a.test/report", Kind::Xhr, None, None);
        e.linked("https://a.test/report");
        let list = e.list();
        assert_eq!(list.len(), 4);
        let get = |m: &str, r: &str| list.iter().find(|x| x.method == m && x.route == r).unwrap();
        let items = get("POST", "/api/items");
        assert!(items.dynamic);
        assert_eq!(items.params.iter().collect::<Vec<_>>(), ["page", "q"]);
        assert_eq!(items.initiator.as_deref(), Some("https://a.test/app.js:10"));
        let user = get("GET", "/api/user/{id}");
        assert_eq!(user.count, 2);
        assert!(user.dynamic);
        assert!(!get("GET", "/report").dynamic, "a link points to it");
        assert!(!get("GET", "/").dynamic, "a page load");
    }
}
