//! What the connected daemon offers (the module registry, `GetModules`):
//! which views get a tab, in which order, and which context actions are
//! shown. Window-free, so it is tested without a window.
//!
//! Until the daemon has answered (or when it is too old to know
//! `GetModules`), every view and action the app knows is shown, as before
//! the registry existed. Ids the app does not know are ignored; views the
//! app knows but the daemon does not list are hidden.

use oxytalon_api::pb;

/// A tab: the view id, its title and tooltip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tab {
    pub id: String,
    pub title: String,
    pub hint: String,
}

/// The views the app has code for, in the order used when the daemon has
/// not said (id, title, hint).
pub const KNOWN_VIEWS: [(&str, &str, &str); 20] = [
    ("history", "History", "Every request and response, live"),
    (
        "proxy",
        "Proxy",
        "Intercept queue and match-and-replace rules",
    ),
    ("replay", "Replay", "Edit and resend requests"),
    (
        "project",
        "Project",
        "Engagement, scope, proxy, CA and browser",
    ),
    (
        "agent",
        "Agent",
        "Agent approvals, policy and kill switch (Ctrl+5)",
    ),
    ("findings", "Findings", "Findings and triage (Ctrl+6)"),
    ("fuzzer", "Fuzzer", "Fuzz and race jobs (Ctrl+7)"),
    (
        "sitemap",
        "Site map",
        "Hosts and paths seen in the traffic (Ctrl+8)",
    ),
    (
        "decoder",
        "Decoder",
        "Decode, encode and hash bytes, step by step (Ctrl+9)",
    ),
    (
        "sessions",
        "Sessions",
        "Session profiles: cookie jar, CSRF tokens, macros (Ctrl+0)",
    ),
    (
        "websockets",
        "WebSockets",
        "WebSocket connections and their messages",
    ),
    (
        "imports",
        "Imports",
        "Import OpenAPI, Swagger, HAR or Postman files as requests",
    ),
    (
        "crawler",
        "Crawler",
        "Crawl a site from seed URLs; each page becomes a flow",
    ),
    (
        "sequencer",
        "Sequencer",
        "Token randomness: session ids, reset and CSRF tokens",
    ),
    (
        "comparer",
        "Comparer",
        "Compare responses across flows and identities: IDOR, enumeration",
    ),
    (
        "collaborator",
        "Collaborator",
        "Out-of-band payloads and their DNS, HTTP and SMTP callbacks (OAST)",
    ),
    (
        "discovery",
        "Discovery",
        "Content discovery: files, directories, backups, routes and parameters nothing links to",
    ),
    (
        "organizer",
        "Organizer",
        "Saved evidence: collections, tags, statuses, notes and links",
    ),
    (
        "workflows",
        "Workflows",
        "Workflows: read, transform, send and raise findings; on demand, as passive hooks or payload processors",
    ),
    (
        "logger",
        "Logger",
        "One timeline of requests, findings, callbacks, jobs and actions; trace a request to its findings",
    ),
];

/// The registry as the daemon reported it, or not yet known.
#[derive(Debug, Clone, Default)]
pub struct Modules {
    known: Option<Vec<pb::ModuleInfo>>,
    /// The project's loadable list, once read.
    pub loadable: Option<pb::ModuleLoadable>,
}

impl Modules {
    /// Forget what the daemon said (another project, or a reconnect).
    pub fn reset(&mut self) {
        self.known = None;
        self.loadable = None;
    }

    pub fn set(&mut self, modules: Vec<pb::ModuleInfo>) {
        self.known = Some(modules);
    }

    pub fn is_known(&self) -> bool {
        self.known.is_some()
    }

    pub fn list(&self) -> &[pb::ModuleInfo] {
        self.known.as_deref().unwrap_or(&[])
    }

    /// The tabs to draw, in order: the known views the daemon's enabled
    /// modules register (by their `order`), or every known view when the
    /// daemon has not said. The app's own titles and hints are kept for
    /// views it knows (they carry its shortcuts).
    pub fn tabs(&self) -> Vec<Tab> {
        let known = |id: &str| KNOWN_VIEWS.iter().find(|(v, _, _)| *v == id);
        match &self.known {
            None => KNOWN_VIEWS
                .iter()
                .map(|(id, title, hint)| Tab {
                    id: (*id).into(),
                    title: (*title).into(),
                    hint: (*hint).into(),
                })
                .collect(),
            Some(modules) => {
                let mut views: Vec<(u32, Tab)> = modules
                    .iter()
                    .filter(|m| m.enabled)
                    .flat_map(|m| m.views.iter())
                    .filter_map(|v| {
                        if v.id.starts_with("ext:") {
                            // An extension's tool view: the daemon's title.
                            return Some((
                                v.order,
                                Tab {
                                    id: v.id.clone(),
                                    title: v.title.clone(),
                                    hint: v.hint.clone(),
                                },
                            ));
                        }
                        known(&v.id).map(|(id, title, hint)| {
                            (
                                v.order,
                                Tab {
                                    id: (*id).into(),
                                    title: (*title).into(),
                                    hint: (*hint).into(),
                                },
                            )
                        })
                    })
                    .collect();
                views.sort_by_key(|(order, _)| *order);
                views.into_iter().map(|(_, t)| t).collect()
            }
        }
    }

    /// Whether view `id` has a tab.
    pub fn shows(&self, id: &str) -> bool {
        self.tabs().iter().any(|t| t.id == id)
    }

    /// Whether an enabled module offers action `id` (always, until the
    /// daemon has said).
    pub fn has_action(&self, id: &str) -> bool {
        match &self.known {
            None => true,
            Some(modules) => modules
                .iter()
                .filter(|m| m.enabled)
                .any(|m| m.actions.iter().any(|a| a.id == id)),
        }
    }

    /// The context actions of enabled extensions for `target` ("flows",
    /// "finding" or "site_node"): an extension action carries the command
    /// it runs. Empty until the daemon has said what is installed.
    pub fn ext_actions(&self, target: &str) -> Vec<pb::ModuleAction> {
        match &self.known {
            None => Vec::new(),
            Some(modules) => modules
                .iter()
                .filter(|m| m.enabled && m.id.starts_with("ext:"))
                .flat_map(|m| m.actions.iter())
                .filter(|a| a.target == target && !a.command.is_empty())
                .cloned()
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(id: &str, enabled: bool, views: &[(&str, u32)], actions: &[&str]) -> pb::ModuleInfo {
        pb::ModuleInfo {
            id: id.into(),
            enabled,
            views: views
                .iter()
                .map(|(v, order)| pb::ModuleView {
                    id: (*v).into(),
                    title: format!("daemon {v}"),
                    order: *order,
                    ..Default::default()
                })
                .collect(),
            actions: actions
                .iter()
                .map(|a| pb::ModuleAction {
                    id: (*a).into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn everything_shows_until_the_daemon_says() {
        let m = Modules::default();
        assert_eq!(m.tabs().len(), KNOWN_VIEWS.len());
        assert!(m.shows("comparer") && m.has_action("active.scan_flows"));
    }

    #[test]
    fn tabs_follow_the_daemon_in_its_order() {
        let mut m = Modules::default();
        m.set(vec![
            module("compare", true, &[("comparer", 30)], &["compare.send_to"]),
            module("proxy", true, &[("history", 10), ("future-view", 5)], &[]),
            module("scanner.active", false, &[], &["active.scan_flows"]),
            module("crawl", false, &[("crawler", 20)], &[]),
        ]);
        let ids: Vec<String> = m.tabs().into_iter().map(|t| t.id).collect();
        // Unknown views are ignored, disabled modules' views hidden, and
        // the app's own titles kept.
        assert_eq!(ids, vec!["history", "comparer"]);
        // Extension views get a tab with the daemon's title, after the
        // built-ins; an unloaded extension's do not.
        let mut with_ext = m.list().to_vec();
        with_ext.push(module("ext:jwt", true, &[("ext:jwt/editor", 10_000)], &[]));
        with_ext.push(module("ext:off", false, &[("ext:off/x", 10_001)], &[]));
        m.set(with_ext);
        let ids: Vec<String> = m.tabs().into_iter().map(|t| t.id).collect();
        assert_eq!(ids, vec!["history", "comparer", "ext:jwt/editor"]);
        assert_eq!(m.tabs()[2].title, "daemon ext:jwt/editor");
        m.set(m.list()[..4].to_vec());
        assert_eq!(m.tabs()[1].title, "Comparer");
        assert!(!m.shows("crawler") && !m.shows("logger"));
        assert!(m.has_action("compare.send_to"));
        assert!(!m.has_action("active.scan_flows"));
        m.reset();
        assert!(m.shows("crawler"));
    }

    #[test]
    fn every_known_view_has_a_parseable_id() {
        for (id, _, _) in KNOWN_VIEWS {
            assert!(crate::app::View::parse(id).is_some(), "{id}");
        }
    }
}
