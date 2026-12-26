//! The module registry (phase 7, M1; see the plugin system design).
//!
//! Every capability the engine offers belongs to a module. A module
//! implements [`Module`] and, at engine start, registers what it brings
//! into a [`Registry`]: its views and the context actions other views can
//! offer. Clients (the desktop app first) build their tab bar and menus
//! from [`Engine::modules`] instead of hard-coding them, so a daemon built
//! or configured without a module simply does not show it.
//!
//! Two kinds of module exist today: `core` (always on: the proxy, history,
//! replay, findings and the other parts every engagement uses) and
//! `builtin` (the tool suites the design lists as optional: active
//! scanner, passive scanner, templates, OAST, crawler, discovery,
//! sequencer, comparer, importers, managed browser).
//!
//! M2: built-in modules are switched on and off per project
//! ([`Engine::set_module_enabled`], setting `modules.enabled`, audited
//! `modules.set`). A new project starts with every module on except
//! [`DEFAULT_OFF`]; a project made before M2 has no setting and keeps
//! everything on. Whether a module may be loaded at all is the protected
//! loadable list ([`Engine::set_module_loadable`], setting
//! `modules.loadable`, audited `modules.loadable`): only a person can
//! change it (an admin-role token once tokens have roles), never an agent.
//! A disabled module's calls are refused with `permission_denied`
//! ([`Engine::require_module`]); its stored data stays.
//!
//! Ids are stable: clients match views and actions by id and ignore ids
//! they do not know.

use std::collections::{BTreeMap, BTreeSet};

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::Store;
use serde::{Deserialize, Serialize};

use crate::Engine;

/// What a module registers into.
pub trait Module: Send + Sync {
    /// Stable id, such as `scanner.active`.
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn version(&self) -> &str {
        crate::VERSION
    }
    /// `core` or `builtin`.
    fn kind(&self) -> ModuleKind;
    fn description(&self) -> &'static str;
    /// Other modules this one needs: enabling it enables (loads) them too,
    /// and it is effectively off whenever any of them is off. Must name
    /// registered modules; cycles are refused.
    fn requires(&self) -> &'static [&'static str] {
        &[]
    }
    /// Add the module's views and actions.
    fn register(&self, r: &mut Registrar<'_>);
    /// Called when the module is switched off (M2).
    fn shutdown(&self) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    /// Part of every engagement; cannot be switched off.
    Core,
    /// Compiled in, optional per project (from M2).
    Builtin,
    /// A WebAssembly extension installed in the project (M3); switched
    /// with `oxytalon ext enable|disable`, not `modules`.
    Extension,
}

impl ModuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ModuleKind::Core => "core",
            ModuleKind::Builtin => "builtin",
            ModuleKind::Extension => "extension",
        }
    }
}

/// A view a module contributes: a tab in a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ViewInfo {
    /// Stable id, such as `comparer`.
    pub id: String,
    pub title: String,
    /// One line for a tooltip.
    pub hint: String,
    /// Order in the tab bar (lower first).
    pub order: u32,
}

/// What a context action applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionTarget {
    /// One or more flows (History, Logger, ...).
    Flows,
    /// A site map node (a host or path prefix).
    SiteNode,
    /// A finding.
    Finding,
    /// The project as a whole (Project view).
    Project,
}

impl ActionTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionTarget::Flows => "flows",
            ActionTarget::SiteNode => "site_node",
            ActionTarget::Finding => "finding",
            ActionTarget::Project => "project",
        }
    }
}

/// A context action a module offers to other views, such as "Active
/// scan…" on flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionInfo {
    /// Stable id, such as `active.scan`.
    pub id: String,
    pub title: String,
    pub target: ActionTarget,
    /// The view that handles it, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    /// For an extension action: the extension command it runs. Built-in
    /// actions leave this empty (they are handled by a view or a dialog).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// A registered module, as clients see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: ModuleKind,
    pub description: String,
    /// Modules this one needs (enabling it loads them; off when any is off).
    pub requires: Vec<String>,
    /// On in this project (always for core modules).
    pub enabled: bool,
    /// May be loaded in this project (the protected loadable list).
    pub loadable: bool,
    pub views: Vec<ViewInfo>,
    pub actions: Vec<ActionInfo>,
}

/// One module's registration handle.
pub struct Registrar<'a> {
    info: &'a mut ModuleInfo,
}

impl Registrar<'_> {
    pub fn view(&mut self, id: &str, title: &str, order: u32, hint: &str) -> &mut Self {
        self.info.views.push(ViewInfo {
            id: id.into(),
            title: title.into(),
            hint: hint.into(),
            order,
        });
        self
    }

    pub fn action(
        &mut self,
        id: &str,
        title: &str,
        target: ActionTarget,
        view: Option<&str>,
    ) -> &mut Self {
        self.info.actions.push(ActionInfo {
            id: id.into(),
            title: title.into(),
            target,
            view: view.map(str::to_string),
            command: None,
        });
        self
    }
}

/// The modules the engine runs with, in registration order.
pub struct Registry {
    modules: Vec<Box<dyn Module>>,
    infos: Vec<ModuleInfo>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field(
                "modules",
                &self.infos.iter().map(|m| &m.id).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Registry {
    /// Register `modules`. Ids of modules, views and actions must be
    /// unique across the registry.
    pub fn new(modules: Vec<Box<dyn Module>>) -> Result<Self, Error> {
        let mut infos = Vec::with_capacity(modules.len());
        let (mut ids, mut views, mut actions) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for m in &modules {
            if !ids.insert(m.id()) {
                return Err(Error::internal(format!(
                    "module {:?} registered twice",
                    m.id()
                )));
            }
            let mut info = ModuleInfo {
                id: m.id().into(),
                name: m.name().into(),
                version: m.version().into(),
                kind: m.kind(),
                description: m.description().into(),
                requires: m.requires().iter().map(|s| s.to_string()).collect(),
                enabled: true,
                loadable: true,
                views: Vec::new(),
                actions: Vec::new(),
            };
            m.register(&mut Registrar { info: &mut info });
            for v in &info.views {
                if !views.insert(v.id.clone()) {
                    return Err(Error::internal(format!(
                        "view {:?} of module {:?} is already registered",
                        v.id, info.id
                    )));
                }
            }
            for a in &info.actions {
                if !actions.insert(a.id.clone()) {
                    return Err(Error::internal(format!(
                        "action {:?} of module {:?} is already registered",
                        a.id, info.id
                    )));
                }
            }
            infos.push(info);
        }
        // An action that names a view must name a registered one.
        for info in &infos {
            for a in &info.actions {
                if let Some(v) = &a.view
                    && !views.contains(v)
                {
                    return Err(Error::internal(format!(
                        "action {:?} names view {v:?}, which no module registers",
                        a.id
                    )));
                }
            }
        }
        // A `requires` entry must name another registered module (not itself).
        for info in &infos {
            for r in &info.requires {
                if r == &info.id || !ids.contains(r.as_str()) {
                    return Err(Error::internal(format!(
                        "module {:?} requires {r:?}, which no other module registers",
                        info.id
                    )));
                }
            }
        }
        Ok(Self { modules, infos })
    }

    /// The registry of the built-in modules.
    pub fn builtin() -> Self {
        Self::new(builtin_modules()).expect("the built-in modules register consistently")
    }

    pub fn modules(&self) -> &[ModuleInfo] {
        &self.infos
    }

    pub fn module(&self, id: &str) -> Option<&ModuleInfo> {
        self.infos.iter().find(|m| m.id == id)
    }

    /// Whether an enabled module registers action `id`.
    pub fn has_action(&self, id: &str) -> bool {
        self.infos
            .iter()
            .filter(|m| m.enabled)
            .any(|m| m.actions.iter().any(|a| a.id == id))
    }

    /// The registered modules themselves (from M2, to shut one down when
    /// it is disabled).
    pub fn module_impls(&self) -> impl Iterator<Item = &dyn Module> {
        self.modules.iter().map(|m| &**m)
    }
}

/// A module described by a table row: what every built-in module is in
/// M1. Its views and actions are fixed lists.
struct Builtin {
    id: &'static str,
    name: &'static str,
    kind: ModuleKind,
    description: &'static str,
    /// id, title, order, hint
    views: &'static [(&'static str, &'static str, u32, &'static str)],
    /// id, title, target, view
    actions: &'static [(
        &'static str,
        &'static str,
        ActionTarget,
        Option<&'static str>,
    )],
}

impl Module for Builtin {
    fn id(&self) -> &'static str {
        self.id
    }
    fn name(&self) -> &'static str {
        self.name
    }
    fn kind(&self) -> ModuleKind {
        self.kind
    }
    fn description(&self) -> &'static str {
        self.description
    }
    fn requires(&self) -> &'static [&'static str] {
        builtin_requires(self.id)
    }
    fn register(&self, r: &mut Registrar<'_>) {
        for (id, title, order, hint) in self.views {
            r.view(id, title, *order, hint);
        }
        for (id, title, target, view) in self.actions {
            r.action(id, title, *target, *view);
        }
    }
}

use ActionTarget::{Flows, Project, SiteNode};
use ModuleKind::{Builtin as B, Core as C};

/// Dependencies of the built-in modules (see [`Module::requires`]). Param
/// Miner's Attack surface needs Discovery's harvesting and settings, so
/// the two load together.
fn builtin_requires(id: &str) -> &'static [&'static str] {
    match id {
        "attack-surface" => &["discover"],
        "api" => &["import"],
        "crawl.browser" => &["crawl"],
        "dom" => &["crawl.browser"],
        "collaborator-everywhere" => &["oast"],
        _ => &[],
    }
}

/// The built-in modules: the core of every engagement, then the optional
/// tool suites of the design's table.
const BUILTINS: &[Builtin] = &[
    Builtin {
        id: "proxy",
        name: "Proxy and history",
        kind: C,
        description: "Intercepting proxy, flow history, WebSocket capture, site map and project settings",
        views: &[
            ("history", "History", 10, "Every request and response, live"),
            (
                "proxy",
                "Proxy",
                20,
                "Intercept queue and match-and-replace rules",
            ),
            (
                "project",
                "Project",
                40,
                "Engagement, scope, proxy, CA and browser",
            ),
            ("sitemap", "Site map", 80, "Hosts and paths seen, as a tree"),
            (
                "websockets",
                "WebSockets",
                110,
                "WebSocket connections and their messages",
            ),
        ],
        actions: &[],
    },
    Builtin {
        id: "replay",
        name: "Replay",
        kind: C,
        description: "Edit and resend requests, compare responses",
        views: &[("replay", "Replay", 30, "Edit and resend requests")],
        actions: &[("replay.send_to", "Send to Replay", Flows, Some("replay"))],
    },
    Builtin {
        id: "agents",
        name: "Agents",
        kind: C,
        description: "Agent policy, approvals and the kill switch",
        views: &[(
            "agent",
            "Agent",
            50,
            "Agent policy, approvals and the kill switch",
        )],
        actions: &[],
    },
    Builtin {
        id: "findings",
        name: "Findings",
        kind: C,
        description: "Findings from every source, triage and reports",
        views: &[("findings", "Findings", 60, "Findings, triage and reports")],
        actions: &[],
    },
    Builtin {
        id: "search",
        name: "Search",
        kind: C,
        description: "Search everything in the project: traffic, JavaScript, secrets, findings, comments, notes, workflows, jobs and the Organizer",
        views: &[(
            "search",
            "Search",
            85,
            "Search everything in the project, saved searches and alerts",
        )],
        actions: &[],
    },
    Builtin {
        id: "fuzzer",
        name: "Fuzzer and race",
        kind: C,
        description: "Payload attacks and race-condition sends, and the jobs dashboard",
        views: &[
            ("fuzzer", "Fuzzer", 70, "Payload attacks and races"),
            (
                "dashboard",
                "Dashboard",
                75,
                "Running jobs across every tool, with summary cards",
            ),
        ],
        actions: &[],
    },
    Builtin {
        id: "decoder",
        name: "Decoder",
        kind: C,
        description: "Encode, decode and hash",
        views: &[("decoder", "Decoder", 90, "Encode, decode and hash")],
        actions: &[],
    },
    Builtin {
        id: "sessions",
        name: "Session handling",
        kind: C,
        description: "Session profiles: cookie jars, macros and token injection",
        views: &[
            (
                "sessions",
                "Sessions",
                100,
                "Session profiles, macros and cookie jars",
            ),
            (
                "access",
                "Access control",
                105,
                "Identity replay, IDOR and vertical privilege checks, and their findings",
            ),
        ],
        actions: &[],
    },
    Builtin {
        id: "organizer",
        name: "Organizer",
        kind: C,
        description: "Saved evidence: collections, tags, notes, export",
        views: &[
            (
                "organizer",
                "Organizer",
                200,
                "Saved evidence: collections, tags, notes",
            ),
            (
                "notes",
                "Notes",
                201,
                "The project's notebook, linked to requests, Replay sessions and findings",
            ),
        ],
        actions: &[(
            "organizer.save",
            "Save to Organizer",
            Flows,
            Some("organizer"),
        )],
    },
    Builtin {
        id: "workflows",
        name: "Workflows",
        kind: C,
        description: "No-code step graphs: run on demand, as passive hooks or payload processors",
        views: &[
            (
                "workflows",
                "Workflows",
                210,
                "Workflows: read, transform, send, raise findings",
            ),
            (
                "playbooks",
                "Playbooks",
                215,
                "Chains of jobs (sweeps, API assessment, roles) and their runs",
            ),
            (
                "console",
                "Console",
                216,
                "Streaming shell consoles on the daemon's host (person-only, off by default)",
            ),
            (
                "stepper",
                "Stepper",
                217,
                "Chains of requests that use values from earlier answers",
            ),
        ],
        actions: &[("stepper.send_to", "Send to Stepper", Flows, Some("stepper"))],
    },
    Builtin {
        id: "logger",
        name: "Logger",
        kind: C,
        description: "One timeline of requests, findings, callbacks, jobs and actions",
        views: &[(
            "logger",
            "Logger",
            220,
            "One timeline of everything, with traces",
        )],
        actions: &[("logger.trace", "Trace in Logger", Flows, Some("logger"))],
    },
    Builtin {
        id: "marketplace",
        name: "Extension marketplace",
        kind: C,
        description: "Find, review, install and update extensions from the registries a person added",
        views: &[(
            "marketplace",
            "Marketplace",
            230,
            "Find, review, install and update extensions",
        )],
        actions: &[],
    },
    Builtin {
        id: "scanner.passive",
        name: "Passive scanner",
        kind: B,
        description: "ZAP passive rules and OxyTalon's checks on every flow",
        views: &[],
        actions: &[],
    },
    Builtin {
        id: "highlighter",
        name: "Highlighter & Extractor",
        kind: B,
        description: "Regex rules that colour flows in History and extract values (secrets, emails, endpoints) from every flow",
        views: &[(
            "highlighter",
            "Highlighter",
            205,
            "Highlight rules and the values they extracted",
        )],
        actions: &[],
    },
    Builtin {
        id: "jsminer",
        name: "JS Miner",
        kind: B,
        description: "Analyses captured JavaScript, inline scripts and source maps: endpoints, parameters, hosts, secrets and client-side weaknesses",
        views: &[(
            "js-miner",
            "JS Miner",
            180,
            "What JS Miner found in the scripts the browser loaded",
        )],
        actions: &[
            (
                "jsminer.analyze_flow",
                "Show in JS Miner",
                Flows,
                Some("js-miner"),
            ),
            ("jsminer.node", "JS Miner…", SiteNode, Some("js-miner")),
        ],
    },
    Builtin {
        id: "vuln",
        name: "Components and CVEs",
        kind: B,
        description: "Names the libraries, frameworks and server software in captured traffic and lists the published vulnerabilities of their versions; a version match is never a confirmed vulnerability",
        views: &[(
            "components",
            "Components",
            127,
            "Software found in traffic and the published vulnerabilities of its versions",
        )],
        actions: &[],
    },
    Builtin {
        id: "scanner.active",
        name: "Active scanner",
        kind: B,
        description: "Active rules (ZAP ports) against chosen flows and site map nodes",
        views: &[],
        actions: &[
            ("active.scan_flows", "Active scan…", Flows, None),
            ("active.scan_node", "Active scan…", SiteNode, None),
        ],
    },
    Builtin {
        id: "checks",
        name: "Templates",
        kind: B,
        description: "Nuclei-format template scans",
        views: &[],
        actions: &[("templates.run", "Run templates…", SiteNode, None)],
    },
    Builtin {
        id: "oast",
        name: "Collaborator (OAST)",
        kind: B,
        description: "Out-of-band payloads and their callbacks",
        views: &[(
            "collaborator",
            "Collaborator",
            160,
            "Out-of-band payloads and callbacks",
        )],
        actions: &[],
    },
    Builtin {
        id: "collaborator-everywhere",
        name: "Collaborator Everywhere",
        kind: B,
        description: "Inject a unique OAST payload into trust headers (X-Forwarded-Host, Referer, X-Forwarded-For, ...) of in-scope proxied traffic and correlate any callback back to the flow and header (requires Collaborator)",
        views: &[],
        actions: &[],
    },
    Builtin {
        id: "crawl",
        name: "Crawler",
        kind: B,
        description: "Crawl a site from seed URLs",
        views: &[("crawler", "Crawler", 130, "Crawl a site from seed URLs")],
        actions: &[],
    },
    Builtin {
        id: "crawl.browser",
        name: "Browser crawler",
        kind: B,
        description: "Crawl single-page apps in a headless browser: clicks, forms, client routes and the API calls scripts make (requires Crawler)",
        views: &[],
        actions: &[],
    },
    Builtin {
        id: "discover",
        name: "Discovery",
        kind: B,
        description: "Content discovery: files, directories, backups, routes and parameters",
        views: &[(
            "discovery",
            "Discovery",
            170,
            "Content discovery: what nothing links to",
        )],
        actions: &[],
    },
    Builtin {
        id: "attack-surface",
        name: "Attack surface",
        kind: B,
        description: "Param Miner: hidden parameters, headers and cookies, the auto-mine queue and cache-key analysis (requires Discovery)",
        views: &[(
            "attack-surface",
            "Attack surface",
            175,
            "Hidden inputs Param Miner found, and the auto-mine queue",
        )],
        actions: &[
            ("mine.flows", "Mine params…", Flows, Some("attack-surface")),
            (
                "mine.node",
                "Mine params…",
                SiteNode,
                Some("attack-surface"),
            ),
        ],
    },
    Builtin {
        id: "auth",
        name: "Auth workbench",
        kind: B,
        description: "JWT/OAuth2/OIDC and SAML: token manipulation, flow and PKCE checks, SAML signature inspection, verification and replay, and redirect-URI testing",
        views: &[(
            "auth",
            "Auth",
            155,
            "JWT, OAuth/OIDC and SAML security workbench",
        )],
        actions: &[
            (
                "auth.send_to",
                "Send to Auth workbench",
                Flows,
                Some("auth"),
            ),
            (
                "auth.send_node",
                "Send to Auth workbench",
                SiteNode,
                Some("auth"),
            ),
        ],
    },
    Builtin {
        id: "sequencer",
        name: "Sequencer",
        kind: B,
        description: "Token randomness analysis",
        views: &[("sequencer", "Sequencer", 140, "Token randomness analysis")],
        actions: &[],
    },
    Builtin {
        id: "compare",
        name: "Comparer",
        kind: B,
        description: "Compare responses across flows and identities",
        views: &[(
            "comparer",
            "Comparer",
            150,
            "Compare responses: IDOR, enumeration",
        )],
        actions: &[("compare.send_to", "Compare…", Flows, Some("comparer"))],
    },
    Builtin {
        id: "import",
        name: "Importers",
        kind: B,
        description: "OpenAPI, Swagger, HAR, Postman and GraphQL imports",
        views: &[(
            "imports",
            "Imports",
            120,
            "Import API definitions and archives",
        )],
        actions: &[],
    },
    Builtin {
        id: "api",
        name: "API workbench",
        kind: B,
        description: "The API models imports describe: operations, schemas and security, as scan targets (coverage, authorization, GraphQL and gRPC follow)",
        views: &[(
            "api",
            "API",
            125,
            "API workbench: coverage of the imported API models, undocumented routes, schemas",
        )],
        actions: &[
            ("api.show_flow", "Show operation", Flows, Some("api")),
            ("api.graphql_scan", "GraphQL scan…", Flows, None),
        ],
    },
    Builtin {
        id: "browser",
        name: "Managed browser",
        kind: B,
        description: "A Chromium-family browser set up for the proxy",
        views: &[(
            "browser",
            "Browser",
            213,
            "What pages did with outside text while you browsed in the managed browser, what an open page holds, and pauses before a request",
        )],
        actions: &[("browser.open", "Open browser", Project, None)],
    },
    Builtin {
        id: "transform",
        name: "Transform tags",
        kind: B,
        description: "Hackvertor-style tags (<@base64>..</@base64>) expanded in requests Replay, the Fuzzer and races send: nested URL, base64, HTML, hex and more",
        views: &[(
            "transform",
            "Transform",
            95,
            "Write requests with transform tags and preview what they become",
        )],
        actions: &[],
    },
    Builtin {
        id: "smuggler",
        name: "Request smuggling",
        kind: B,
        description: "HTTP request smuggling: CL.TE, TE.CL and TE.TE desync detection, differential testing and reproducible verification (intrusive)",
        views: &[(
            "smuggler",
            "Smuggler",
            210,
            "HTTP request smuggling scans and techniques",
        )],
        actions: &[
            ("smuggle.scan_flows", "Smuggle scan…", Flows, None),
            ("smuggle.scan_node", "Smuggle scan…", SiteNode, None),
        ],
    },
    Builtin {
        id: "dom",
        name: "DOM security",
        kind: B,
        description: "DOM security testing in a headless browser: DOM XSS and the other client-side classes, confirmed by a benign marker (requires Browser crawler)",
        views: &[(
            "dom",
            "DOM",
            212,
            "DOM security scans (DOM XSS, open redirect)",
        )],
        actions: &[
            ("dom.scan_flow", "DOM scan…", Flows, None),
            ("dom.scan_node", "DOM scan…", SiteNode, None),
        ],
    },
    Builtin {
        id: "upload",
        name: "Upload scanner",
        kind: B,
        description: "File-upload testing: filter bypasses, filename traversal and execution/XXE/SSRF confirmed only by an out-of-band callback keyed to the uploaded file (intrusive, needs OAST to confirm)",
        views: &[(
            "upload",
            "Upload",
            214,
            "File-upload scans (filter bypass, traversal, OAST-confirmed execution)",
        )],
        actions: &[
            ("upload.scan_flow", "Upload scan…", Flows, None),
            ("upload.scan_node", "Upload scan…", SiteNode, None),
        ],
    },
];

fn builtin_modules() -> Vec<Box<dyn Module>> {
    BUILTINS
        .iter()
        .map(|b| {
            Box::new(Builtin {
                id: b.id,
                name: b.name,
                kind: b.kind,
                description: b.description,
                views: b.views,
                actions: b.actions,
            }) as Box<dyn Module>
        })
        .collect()
}

/// Built-in modules a new project starts with switched off: a person
/// enables them during setup or later (decided 2026-12-08).
pub const DEFAULT_OFF: [&str; 9] = [
    "scanner.active",
    "oast",
    "discover",
    "attack-surface",
    "smuggler",
    "crawl.browser",
    "dom",
    "collaborator-everywhere",
    "upload",
];

const SETTING_ENABLED: &str = "modules.enabled";
const SETTING_LOADABLE: &str = "modules.loadable";

/// The modules chosen when a project is created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleChoice {
    /// Everything except [`DEFAULT_OFF`].
    Defaults,
    /// Every built-in module on.
    All,
    /// The defaults, then these switched on or off.
    Custom(BTreeMap<String, bool>),
}

/// The protected loadable list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loadable {
    /// Modules that may not be loaded (absent: may be).
    #[serde(default)]
    pub denied: BTreeSet<String>,
    /// Whether unsigned extension bundles may be loaded (stored now, used
    /// by the extension host from M3; off by default).
    #[serde(default)]
    pub allow_unsigned: bool,
}

/// A project's module switches, cached by the engine.
#[derive(Debug, Clone, Default)]
pub struct ModuleState {
    /// `None` for a project made before M2: everything on.
    enabled: Option<BTreeMap<String, bool>>,
    loadable: Loadable,
}

impl ModuleState {
    pub(crate) fn load(store: &Store) -> Result<Self, Error> {
        let enabled = match store.setting(SETTING_ENABLED)? {
            None => None,
            Some(v) => Some(serde_json::from_value(v).map_err(|e| {
                Error::internal(format!("setting {SETTING_ENABLED} is corrupt: {e}"))
            })?),
        };
        let loadable = match store.setting(SETTING_LOADABLE)? {
            None => Loadable::default(),
            Some(v) => serde_json::from_value(v).map_err(|e| {
                Error::internal(format!("setting {SETTING_LOADABLE} is corrupt: {e}"))
            })?,
        };
        Ok(Self { enabled, loadable })
    }

    /// Whether builtin module `id` is switched on (before the loadable
    /// list).
    fn switched_on(&self, id: &str) -> bool {
        match &self.enabled {
            None => true,
            Some(m) => m.get(id).copied().unwrap_or(!DEFAULT_OFF.contains(&id)),
        }
    }

    fn is_loadable(&self, id: &str) -> bool {
        !self.loadable.denied.contains(id)
    }

    /// Whether module `info` is on by its own switch and the loadable
    /// list, before its requirements: core always, builtin when switched
    /// on and loadable. [`Engine`] combines this with `requires`.
    fn self_on(&self, info: &ModuleInfo) -> bool {
        info.kind == ModuleKind::Core || (self.is_loadable(&info.id) && self.switched_on(&info.id))
    }
}

/// The switches a new project starts with.
fn initial_switches(choice: &ModuleChoice) -> Result<BTreeMap<String, bool>, Error> {
    let registry = Registry::builtin();
    let mut out: BTreeMap<String, bool> = registry
        .modules()
        .iter()
        .filter(|m| m.kind == ModuleKind::Builtin)
        .map(|m| {
            let on = match choice {
                ModuleChoice::All => true,
                _ => !DEFAULT_OFF.contains(&m.id.as_str()),
            };
            (m.id.clone(), on)
        })
        .collect();
    if let ModuleChoice::Custom(changes) = choice {
        for (id, on) in changes {
            check_builtin(&registry, id)?;
            out.insert(id.clone(), *on);
        }
    }
    Ok(out)
}

/// Write the module choice of a project being created.
pub(crate) fn write_initial_choice(store: &mut Store, choice: &ModuleChoice) -> Result<(), Error> {
    let switches = initial_switches(choice)?;
    let v = serde_json::to_value(&switches).map_err(|e| Error::internal(e.to_string()))?;
    store.set_setting(
        &Origin::System,
        SETTING_ENABLED,
        &v,
        "modules.set",
        &serde_json::json!({ "setup": true, "modules": switches }),
    )
}

/// `id` must be a registered builtin module.
fn check_builtin<'a>(registry: &'a Registry, id: &str) -> Result<&'a ModuleInfo, Error> {
    match registry.module(id) {
        None => Err(Error::new(
            ErrorCode::NotFound,
            format!("no module {id:?} (oxytalon modules list)"),
        )),
        Some(m) if m.kind == ModuleKind::Core => Err(Error::invalid(format!(
            "{id} is a core module: it is always on"
        ))),
        Some(m) => Ok(m),
    }
}

impl Engine {
    fn module_state(&self) -> std::sync::MutexGuard<'_, ModuleState> {
        self.module_state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The modules this engine runs with, their views and actions, and
    /// whether each is on in this project.
    pub fn modules(&self) -> Vec<ModuleInfo> {
        let state = self.module_state().clone();
        let mut out: Vec<ModuleInfo> = self
            .registry
            .modules()
            .iter()
            .map(|m| {
                let mut m = m.clone();
                m.enabled = self.effective_on(&state, &m.id);
                m.loadable = m.kind == ModuleKind::Core || state.is_loadable(&m.id);
                m
            })
            .collect();
        out.extend(self.extension_modules());
        out
    }

    pub fn module_info(&self, id: &str) -> Result<ModuleInfo, Error> {
        self.modules()
            .into_iter()
            .find(|m| m.id == id)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no module {id:?} (oxytalon modules list)"),
                )
            })
    }

    /// Whether module `id` is on in this project (unknown ids: off): its
    /// own switch and loadable state, and every module it requires on too.
    pub fn module_enabled(&self, id: &str) -> bool {
        let state = self.module_state().clone();
        self.effective_on(&state, id)
    }

    /// `module_enabled` against a snapshot of the switches.
    fn effective_on(&self, state: &ModuleState, id: &str) -> bool {
        self.effective_rec(state, id, &mut Vec::new())
    }

    fn effective_rec<'a>(
        &'a self,
        state: &ModuleState,
        id: &'a str,
        stack: &mut Vec<&'a str>,
    ) -> bool {
        let Some(info) = self.registry.module(id) else {
            return false;
        };
        if !state.self_on(info) {
            return false;
        }
        if stack.contains(&id) {
            // A cycle (refused at registration) would loop; treat as met.
            return true;
        }
        stack.push(id);
        let ok = info
            .requires
            .iter()
            .all(|r| self.effective_rec(state, r, stack));
        stack.pop();
        ok
    }

    /// The modules `id` needs, directly and transitively (not `id` itself).
    fn required_closure(&self, id: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut queue = vec![id.to_string()];
        while let Some(cur) = queue.pop() {
            if let Some(info) = self.registry.module(&cur) {
                for r in &info.requires {
                    if r != id && !out.contains(r) {
                        out.push(r.clone());
                        queue.push(r.clone());
                    }
                }
            }
        }
        out
    }

    /// Refuse a call of module `id` while it is off.
    pub fn require_module(&self, id: &str) -> Result<(), Error> {
        if self.module_enabled(id) {
            return Ok(());
        }
        let name = self
            .registry
            .module(id)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| id.into());
        Err(Error::permission_denied(format!(
            "the {name} module ({id}) is off in this project; a person can enable it \
             (oxytalon modules enable {id})"
        )))
    }

    /// Switch builtin module `id` on or off in this project (audited
    /// `modules.set`). Its stored data is kept either way. Agents come
    /// through [`Engine::perform`].
    pub fn set_module_enabled(
        &self,
        actor: &Origin,
        id: &str,
        enabled: bool,
    ) -> Result<ModuleInfo, Error> {
        check_builtin(&self.registry, id)?;
        // The store lock is never taken while the module state is locked
        // (other code checks modules while holding the store).
        let state = self.module_state().clone();
        // Enabling a module also loads what it requires, so refuse if the
        // module itself or any requirement is off the loadable list.
        let mut to_enable = vec![id.to_string()];
        if enabled {
            to_enable.extend(self.required_closure(id));
            for m in &to_enable {
                if !state.is_loadable(m) {
                    let because = if m == id {
                        format!("{id} is not loadable")
                    } else {
                        format!("{id} requires {m}, which is not loadable")
                    };
                    return Err(Error::permission_denied(format!(
                        "{because} in this project; the project administrator \
                         decides that (oxytalon modules loadable)"
                    )));
                }
            }
        }
        let mut switches = match &state.enabled {
            Some(m) => m.clone(),
            // A project from before M2: write down what it runs now.
            None => self
                .registry
                .modules()
                .iter()
                .filter(|m| m.kind == ModuleKind::Builtin)
                .map(|m| (m.id.clone(), true))
                .collect(),
        };
        let was = state.switched_on(id);
        for m in &to_enable {
            switches.insert(m.clone(), enabled);
        }
        // Requirements are only ever switched on, never off, by a cascade.
        let also: Vec<&String> = to_enable.iter().filter(|m| *m != id).collect();
        let v = serde_json::to_value(&switches).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SETTING_ENABLED,
            &v,
            "modules.set",
            &serde_json::json!({ "module": id, "enabled": enabled, "was": was, "also_enabled": also }),
        )?;
        self.module_state().enabled = Some(switches);
        if !enabled && let Some(m) = self.registry.module_impls().find(|m| m.id() == id) {
            m.shutdown();
        }
        // Extensions that need the module stop or start with it.
        self.sync_extensions();
        self.publish(actor, crate::EventKind::ModulesChanged);
        self.module_info(id)
    }

    /// The protected loadable list.
    pub fn module_loadable(&self) -> Loadable {
        self.module_state().loadable.clone()
    }

    /// Replace the loadable list (audited `modules.loadable`). Person only:
    /// agents can never change it. A module taken off the list is off
    /// until it is put back and enabled again.
    pub fn set_module_loadable(&self, actor: &Origin, next: Loadable) -> Result<Loadable, Error> {
        crate::agent::human_only(actor, "change which modules may be loaded")?;
        for id in &next.denied {
            check_builtin(&self.registry, id)?;
        }
        let v = serde_json::to_value(&next).map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SETTING_LOADABLE,
            &v,
            "modules.loadable",
            &serde_json::json!({ "denied": next.denied, "allow_unsigned": next.allow_unsigned }),
        )?;
        self.module_state().loadable = next.clone();
        // Extensions no trusted publisher signed load or unload to match.
        self.sync_extensions();
        for m in self.registry.module_impls() {
            if next.denied.contains(m.id()) {
                m.shutdown();
            }
        }
        self.publish(actor, crate::EventKind::ModulesChanged);
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_builtin_registry_is_consistent() {
        let r = Registry::builtin();
        let ids: Vec<&str> = r.modules().iter().map(|m| m.id.as_str()).collect();
        // The optional tool suites of the design are builtin modules.
        for id in [
            "scanner.active",
            "scanner.passive",
            "checks",
            "oast",
            "crawl",
            "discover",
            "sequencer",
            "compare",
            "import",
            "browser",
            "attack-surface",
            "highlighter",
            "auth",
            "jsminer",
            "vuln",
            "smuggler",
            "api",
        ] {
            assert_eq!(r.module(id).unwrap().kind, ModuleKind::Builtin, "{id}");
        }
        assert!(ids.contains(&"proxy"));
        assert!(r.modules().iter().all(|m| m.enabled));
        assert!(r.has_action("active.scan_flows"));
        assert!(!r.has_action("nope"));
        // Param Miner's Attack surface is its own module and needs Discovery.
        assert_eq!(r.module("attack-surface").unwrap().requires, ["discover"]);
        assert!(r.module("discover").unwrap().requires.is_empty());
        // The API workbench reads the models imports store.
        assert_eq!(r.module("api").unwrap().requires, ["import"]);
        assert!(!DEFAULT_OFF.contains(&"api"));
        assert!(DEFAULT_OFF.contains(&"attack-surface"));
        // DOM security runs pages in the browser crawler, so it needs it.
        assert_eq!(r.module("dom").unwrap().requires, ["crawl.browser"]);
        assert!(DEFAULT_OFF.contains(&"dom"));
        // Collaborator Everywhere rides proxied traffic and needs OAST.
        assert_eq!(
            r.module("collaborator-everywhere").unwrap().requires,
            ["oast"]
        );
        assert!(DEFAULT_OFF.contains(&"collaborator-everywhere"));
        // The attack-surface view moved to the new module, so the Mine
        // actions and the view no longer belong to Discovery.
        assert!(r.has_action("mine.flows"));
        let views: Vec<&str> = r
            .modules()
            .iter()
            .flat_map(|m| m.views.iter().map(|v| v.id.as_str()))
            .collect();
        // No fixed count: two branches each adding a view would both pass
        // with their own number and break `main` once merged together.
        for id in ["attack-surface", "dom", "dashboard", "smuggler", "api"] {
            assert!(views.contains(&id), "{id} missing from {views:?}");
        }
        let unique: std::collections::BTreeSet<&str> = views.iter().copied().collect();
        assert_eq!(unique.len(), views.len(), "{views:?}");
    }

    #[test]
    fn a_requires_entry_must_name_another_module() {
        struct R(&'static str, &'static [&'static str]);
        impl Module for R {
            fn id(&self) -> &'static str {
                self.0
            }
            fn name(&self) -> &'static str {
                self.0
            }
            fn kind(&self) -> ModuleKind {
                ModuleKind::Builtin
            }
            fn description(&self) -> &'static str {
                ""
            }
            fn requires(&self) -> &'static [&'static str] {
                self.1
            }
            fn register(&self, _: &mut Registrar<'_>) {}
        }
        // A requirement that names nothing registered is refused.
        let missing = Registry::new(vec![Box::new(R("a", &["b"]))]);
        assert!(missing.unwrap_err().message.contains("requires"));
        // Self-reference is refused.
        let itself = Registry::new(vec![Box::new(R("a", &["a"]))]);
        assert!(itself.unwrap_err().message.contains("requires"));
        // A requirement on another registered module is accepted.
        assert!(Registry::new(vec![Box::new(R("a", &["b"])), Box::new(R("b", &[]))]).is_ok());
    }

    struct M(&'static str, &'static str, Option<&'static str>);
    impl Module for M {
        fn id(&self) -> &'static str {
            self.0
        }
        fn name(&self) -> &'static str {
            self.0
        }
        fn kind(&self) -> ModuleKind {
            ModuleKind::Builtin
        }
        fn description(&self) -> &'static str {
            ""
        }
        fn register(&self, r: &mut Registrar<'_>) {
            r.view(self.1, "V", 1, "");
            if let Some(v) = self.2 {
                r.action("a", "A", ActionTarget::Flows, Some(v));
            }
        }
    }

    #[test]
    fn duplicate_ids_and_dangling_views_are_refused() {
        let twice = Registry::new(vec![
            Box::new(M("a", "v1", None)),
            Box::new(M("a", "v2", None)),
        ]);
        assert!(twice.unwrap_err().message.contains("twice"));
        let view = Registry::new(vec![
            Box::new(M("a", "v", None)),
            Box::new(M("b", "v", None)),
        ]);
        assert!(view.unwrap_err().message.contains("view \"v\""));
        let dangling = Registry::new(vec![Box::new(M("a", "v", Some("missing")))]);
        assert!(
            dangling
                .unwrap_err()
                .message
                .contains("no module registers")
        );
        assert!(Registry::new(vec![Box::new(M("a", "v", Some("v")))]).is_ok());
    }
}
