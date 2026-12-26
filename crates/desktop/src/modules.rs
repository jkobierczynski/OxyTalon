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
pub const KNOWN_VIEWS: &[(&str, &str, &str)] = &[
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
    ("agent", "Agent", "Agent approvals, policy and kill switch"),
    ("findings", "Findings", "Findings and triage"),
    (
        "search",
        "Search",
        "Find text, patterns or bytes anywhere in the project",
    ),
    (
        "marketplace",
        "Marketplace",
        "Find, review, install and update extensions",
    ),
    ("fuzzer", "Intruder", "Fuzz and race attacks"),
    (
        "dashboard",
        "Dashboard",
        "Running jobs across every tool, with summary cards",
    ),
    ("sitemap", "Site map", "Hosts and paths seen in the traffic"),
    (
        "decoder",
        "Decoder",
        "Decode, encode and hash bytes, step by step",
    ),
    (
        "transform",
        "Transform",
        "Transform tags: nested URL, base64, HTML, hex and more, previewed",
    ),
    (
        "sessions",
        "Sessions",
        "Session profiles: cookie jar, CSRF tokens, macros",
    ),
    (
        "access",
        "Access control",
        "Identity replay, horizontal IDOR and vertical privilege checks, with their matrix and findings",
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
        "notes",
        "Notes",
        "The project's notebook: notes in folders that link to requests, Replay sessions and findings",
    ),
    (
        "highlighter",
        "Highlighter",
        "Regex rules that colour flows and the values they extracted",
    ),
    (
        "workflows",
        "Workflows",
        "Workflows: read, transform, send and raise findings; as active or passive workflows or payload processors",
    ),
    (
        "playbooks",
        "Playbooks",
        "Start a chain of jobs (new-target sweep, API assessment, multi-role access, infrastructure sweep) and follow each step",
    ),
    (
        "console",
        "Console",
        "Run a shell command on the daemon's host and watch its output live (person-only, off by default)",
    ),
    (
        "stepper",
        "Stepper",
        "Send requests one after the other, using a value from one answer in the next (a token, an id)",
    ),
    (
        "logger",
        "Logger",
        "One timeline of requests, findings, callbacks, jobs and actions; trace a request to its findings",
    ),
    (
        "attack-surface",
        "Attack surface",
        "Hidden inputs Param Miner found, and the auto-mine queue",
    ),
    (
        "auth",
        "Auth",
        "Auth workbench: JWT, OAuth2/OIDC, PKCE, SAML and redirect-URI testing",
    ),
    (
        "js-miner",
        "JS Miner",
        "Endpoints, parameters, secrets, source maps and weaknesses found in captured JavaScript",
    ),
    (
        "smuggler",
        "Smuggler",
        "HTTP request smuggling scans and the detection techniques (intrusive)",
    ),
    (
        "dom",
        "DOM",
        "DOM security scans: DOM XSS and client-side open redirection, run in a headless browser",
    ),
    (
        "browser",
        "Browser",
        "What pages did with outside text while you browsed in the managed browser, what an open page holds, and pauses before a request",
    ),
    (
        "upload",
        "Upload",
        "File-upload scans: filter bypasses, filename traversal and OAST-confirmed execution (intrusive)",
    ),
    (
        "api",
        "API",
        "API workbench: coverage of imported API models, undocumented routes and schemas",
    ),
    (
        "components",
        "Components",
        "Software found in traffic and the published vulnerabilities of its versions",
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

    /// Whether module `id` is on (always, until the daemon has said).
    pub fn enabled(&self, id: &str) -> bool {
        match &self.known {
            None => true,
            Some(modules) => modules.iter().any(|m| m.id == id && m.enabled),
        }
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

/// Where a tab moves in the top bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Move {
    Left,
    Right,
    First,
    Last,
}

/// `tabs` (in the daemon's order) arranged by the user's `order` (view
/// ids, saved in `desktop.json`). The tabs it names take the places the
/// named tabs had, in the user's order; tabs it does not name (a module
/// switched on or an extension installed later) keep their own place.
/// Ids of views that are gone are ignored.
pub fn arrange(tabs: Vec<Tab>, order: &[String]) -> Vec<Tab> {
    let rank = |id: &str| order.iter().position(|o| o == id);
    let mut named: Vec<Tab> = tabs
        .iter()
        .filter(|t| rank(&t.id).is_some())
        .cloned()
        .collect();
    named.sort_by_key(|t| rank(&t.id));
    let mut named = named.into_iter();
    tabs.into_iter()
        .map(|t| {
            if rank(&t.id).is_some() {
                named.next().unwrap_or(t)
            } else {
                t
            }
        })
        .collect()
}

/// The order to save after moving tab `id` within `shown` (the tabs as
/// drawn): every shown id, then the saved ids that are not shown now
/// (an off module's tab keeps its place for when it comes back), or
/// `None` when `id` cannot move that way.
pub fn moved(shown: &[Tab], saved: &[String], id: &str, how: Move) -> Option<Vec<String>> {
    let mut ids: Vec<String> = shown.iter().map(|t| t.id.clone()).collect();
    let i = ids.iter().position(|t| t == id)?;
    let to = match how {
        Move::Left => i.checked_sub(1)?,
        Move::Right if i + 1 < ids.len() => i + 1,
        Move::Right => return None,
        Move::First => 0,
        Move::Last => ids.len() - 1,
    };
    if to == i {
        return None;
    }
    let t = ids.remove(i);
    ids.insert(to, t);
    for s in saved {
        if !ids.contains(s) {
            ids.push(s.clone());
        }
    }
    Some(ids)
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

    fn tab(id: &str) -> Tab {
        Tab {
            id: id.into(),
            title: id.into(),
            hint: String::new(),
        }
    }

    fn ids(tabs: &[Tab]) -> Vec<&str> {
        tabs.iter().map(|t| t.id.as_str()).collect()
    }

    #[test]
    fn the_users_tab_order_wins_and_new_tabs_keep_their_place() {
        let tabs = || ["history", "proxy", "replay", "comparer"].map(tab).to_vec();
        assert_eq!(
            ids(&arrange(tabs(), &[])),
            ["history", "proxy", "replay", "comparer"]
        );
        let order: Vec<String> = ["comparer", "history", "replay", "proxy", "gone"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            ids(&arrange(tabs(), &order)),
            ["comparer", "history", "replay", "proxy"]
        );
        // A tab the order does not name stays where the daemon put it.
        let mut more = tabs();
        more.insert(2, tab("crawler"));
        let partial: Vec<String> = ["replay", "history"].map(String::from).to_vec();
        assert_eq!(
            ids(&arrange(more, &partial)),
            ["replay", "proxy", "crawler", "history", "comparer"]
        );
    }

    #[test]
    fn moving_a_tab_saves_the_whole_order() {
        let shown = ["history", "proxy", "replay"].map(tab).to_vec();
        let saved: Vec<String> = ["crawler", "history"].map(String::from).to_vec();
        assert_eq!(
            moved(&shown, &saved, "replay", Move::Left).unwrap(),
            ["history", "replay", "proxy", "crawler"]
        );
        assert_eq!(
            moved(&shown, &[], "history", Move::Last).unwrap(),
            ["proxy", "replay", "history"]
        );
        assert_eq!(
            moved(&shown, &[], "replay", Move::First).unwrap(),
            ["replay", "history", "proxy"]
        );
        assert_eq!(
            moved(&shown, &[], "proxy", Move::Right).unwrap(),
            ["history", "replay", "proxy"]
        );
        assert!(moved(&shown, &[], "history", Move::Left).is_none());
        assert!(moved(&shown, &[], "replay", Move::Right).is_none());
        assert!(moved(&shown, &[], "history", Move::First).is_none());
        assert!(moved(&shown, &[], "nope", Move::Left).is_none());
    }

    #[test]
    fn every_known_view_has_a_parseable_id() {
        for (id, _, _) in KNOWN_VIEWS {
            assert!(crate::app::View::parse(id).is_some(), "{id}");
        }
    }
}
