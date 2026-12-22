//! The OxyTalon extension host (phase 7, M3).
//!
//! An extension is a WebAssembly component (`wit/extension.wit`,
//! `oxytalon:extension@0.1.0`). The host:
//!
//! - links only the imports the project granted ([`Grants`]); a component
//!   that imports anything else (an ungranted interface, WASI, anything
//!   this host does not offer) is refused before it runs, with the import
//!   named;
//! - gives it no files, network, clock or randomness: there is no WASI, and
//!   the only way to reach a target is the `http-send` import, which works
//!   only inside a command of risk `send` and goes to a [`Sender`] the
//!   engine supplies for that one call (its scope-checked path);
//! - meters every call with fuel ([`Limits::fuel`]) and caps its memory
//!   ([`Limits::memory`]), so a loop or a bomb ends that call with an error
//!   instead of hanging or exhausting the daemon;
//! - treats a trapped instance as faulted: it is not called again until it
//!   is loaded afresh.
//!
//! This crate does no I/O: logging and storage go to [`Services`] and
//! sends to a [`Sender`], which the engine implements.

use std::collections::BTreeSet;

use oxytalon_model::{Error, ErrorCode};
use wasmtime::component::{HasSelf, Linker};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};

pub mod manifest;
pub mod samples;
pub mod setting;
pub use manifest::{MANIFEST_FILE, Manifest};
pub use oxytalon_model::ui;
/// A compiled component, as [`Host::compile`] returns it (cheap to clone).
pub use wasmtime::component::Component;

mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "extension",
    });
}

pub use bindings::exports::oxytalon::extension::active_rule;
pub use bindings::exports::oxytalon::extension::command;
pub use bindings::exports::oxytalon::extension::passive_check;
pub use bindings::exports::oxytalon::extension::payload_generator;
pub use bindings::exports::oxytalon::extension::traffic_hook;
pub use bindings::exports::oxytalon::extension::ui as ui_export;
pub use bindings::oxytalon::extension::http_send::HttpResponse;
pub use bindings::oxytalon::extension::log::Level;
pub use bindings::oxytalon::extension::probe::ProbeResponse;
pub use bindings::oxytalon::extension::types::{Exchange, Issue, Severity};
use bindings::oxytalon::extension::{http_send, log, probe, settings, storage};

/// The interface version this host implements.
pub const API_VERSION: &str = "0.1.0";
/// The WIT package the host offers.
pub const PACKAGE: &str = "oxytalon:extension";

/// The import an extension reads its settings through. It is no
/// [`Capability`]: it gives nothing but the values a person typed for this
/// extension.
pub(crate) fn settings_import() -> String {
    format!("{PACKAGE}/settings@{API_VERSION}")
}

/// What a component may import, by capability name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// `oxytalon:extension/log`.
    Log,
    /// `oxytalon:extension/storage`: the extension's own key-value store.
    Storage,
    /// `oxytalon:extension/http-send`: requests to targets, in commands of
    /// risk `send` only.
    HttpSend,
    /// Not an import: the right to see and change proxied traffic through
    /// the `traffic-hook` export.
    Traffic,
    /// `oxytalon:extension/probe`: requests to an active scan's target,
    /// inside an active rule's scan only.
    Probe,
}

impl Capability {
    pub const ALL: [Capability; 5] = [
        Capability::Log,
        Capability::Storage,
        Capability::HttpSend,
        Capability::Traffic,
        Capability::Probe,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Capability::Log => "log",
            Capability::Storage => "storage",
            Capability::HttpSend => "http-send",
            Capability::Traffic => "traffic",
            Capability::Probe => "probe",
        }
    }

    /// What granting it allows, for the person deciding.
    pub fn describe(self) -> &'static str {
        match self {
            Capability::Log => "Write lines to its own log in this project.",
            Capability::Storage => {
                "Keep its own data in this project. It cannot read another extension's data."
            }
            Capability::HttpSend => {
                "Send requests to targets inside this project's scope, only while one of its send \
                 commands runs."
            }
            Capability::Traffic => {
                "Read, change and drop the requests and responses that pass through the proxy."
            }
            Capability::Probe => {
                "Send requests to an active scan's target while a scan runs one of its rules."
            }
        }
    }

    /// Whether the capability is an interface the component imports
    /// (`traffic` is a right over an export instead).
    pub fn is_import(self) -> bool {
        self != Capability::Traffic
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// The import name a component uses for it.
    pub fn import_name(self) -> String {
        format!("{PACKAGE}/{}@{API_VERSION}", self.as_str())
    }
}

/// What an extension implements, by export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Export {
    PassiveCheck,
    PayloadGenerator,
    Command,
    TrafficHook,
    ActiveRule,
    Ui,
}

impl Export {
    pub const ALL: [Export; 6] = [
        Export::PassiveCheck,
        Export::PayloadGenerator,
        Export::Command,
        Export::TrafficHook,
        Export::ActiveRule,
        Export::Ui,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Export::PassiveCheck => "passive-check",
            Export::PayloadGenerator => "payload-generator",
            Export::Command => "command",
            Export::TrafficHook => "traffic-hook",
            Export::ActiveRule => "active-rule",
            Export::Ui => "ui",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// What an extension that provides it is shown or does, for the person
    /// deciding: these need no capability of their own.
    pub fn describe(self) -> &'static str {
        match self {
            Export::PassiveCheck => {
                "Reads every request and response the passive scanner checks, and raises findings."
            }
            Export::PayloadGenerator => "Makes payloads for the fuzzer.",
            Export::Command => "Adds commands you and your agents can run.",
            Export::TrafficHook => "Handles messages passing through the proxy.",
            Export::ActiveRule => "Adds rules to active scans.",
            Export::Ui => {
                "Draws views in the app. A view on a message or finding is shown that message or \
                 finding."
            }
        }
    }

    pub fn export_name(self) -> String {
        format!("{PACKAGE}/{}@{API_VERSION}", self.as_str())
    }
}

/// The capabilities a project granted an extension.
pub type Grants = BTreeSet<Capability>;

/// Bounds on one extension.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Fuel per call (about one unit per wasm instruction).
    pub fuel: u64,
    /// Linear memory, in bytes, across the instance.
    pub memory: usize,
    /// Payloads one `generate` call may return.
    pub max_payloads: usize,
    /// Issues one `check` call may return (more are dropped and counted).
    pub max_issues: usize,
    /// Longest output one command may return, in bytes.
    pub max_output: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fuel: 200_000_000,
            memory: 64 << 20,
            max_payloads: 100_000,
            max_issues: 100,
            max_output: 1 << 20,
        }
    }
}

impl Limits {
    /// Limits for a traffic hook, which runs while a proxied message
    /// waits: a tenth of the fuel (about 20 ms of work).
    pub fn hook() -> Self {
        Self {
            fuel: 20_000_000,
            ..Self::default()
        }
    }
}

/// Longest head a traffic hook may return.
pub const MAX_HOOK_HEAD: usize = 1 << 20;
/// Longest body a traffic hook may return.
pub const MAX_HOOK_BODY: usize = 10 << 20;

/// What the host does for an extension. The engine implements it: log
/// lines go to the project's extension log, storage to the extension's own
/// table.
pub trait Services: Send {
    fn log(&mut self, level: Level, message: &str);
    fn storage_get(&mut self, key: &str) -> Option<Vec<u8>>;
    fn storage_set(&mut self, key: &str, value: &[u8]) -> Result<(), String>;
    fn storage_delete(&mut self, key: &str);
    /// The extension's setting `name`, as JSON text.
    fn setting(&mut self, _name: &str) -> Option<String> {
        None
    }
}

/// Where a command's sends go: the engine's scope-checked path, set up for
/// one command run. `send` blocks until the response is in (the call runs
/// on a thread of its own).
pub trait Sender: Send {
    fn send(&mut self, url: &str, raw: &[u8]) -> Result<HttpResponse, String>;
}

/// Where an active rule's probes go: the active scanner's probe for one
/// unit (scope, budget, rate limit). Calls block until answered.
pub trait Prober: Send {
    fn send(&mut self, raw: &[u8]) -> Result<ProbeResponse, String>;
    fn inject(&mut self, payload: &str) -> Result<Vec<u8>, String>;
    fn stopped(&mut self) -> bool;
}

/// Services that keep nothing (tests, offline checks of a bundle).
#[derive(Debug, Default)]
pub struct NoServices {
    pub lines: Vec<(Level, String)>,
}

impl Services for NoServices {
    fn log(&mut self, level: Level, message: &str) {
        self.lines.push((level, message.to_string()));
    }
    fn storage_get(&mut self, _key: &str) -> Option<Vec<u8>> {
        None
    }
    fn storage_set(&mut self, _key: &str, _value: &[u8]) -> Result<(), String> {
        Err("no storage here".into())
    }
    fn storage_delete(&mut self, _key: &str) {}
}

/// Longest log line and storage key/value an extension may pass.
const MAX_LOG: usize = 4096;
const MAX_KEY: usize = 256;
const MAX_VALUE: usize = 1 << 20;

struct State {
    services: Box<dyn Services>,
    limits: StoreLimits,
    /// Set for the run of a command of risk `send`, with the sends left.
    sender: Option<(Box<dyn Sender>, u32)>,
    /// Sends made in the current call (refused ones included).
    sends: u32,
    /// Set for an active rule's scan call.
    prober: Option<Box<dyn Prober>>,
}

const NO_PROBER: &str = "probes are only allowed inside an active rule's scan";

impl probe::Host for State {
    fn send(&mut self, raw: Vec<u8>) -> Result<ProbeResponse, String> {
        self.sends += 1;
        match self.prober.as_mut() {
            Some(p) => p.send(&raw),
            None => Err(NO_PROBER.into()),
        }
    }
    fn inject(&mut self, payload: String) -> Result<Vec<u8>, String> {
        match self.prober.as_mut() {
            Some(p) => p.inject(&payload),
            None => Err(NO_PROBER.into()),
        }
    }
    fn stopped(&mut self) -> bool {
        self.prober.as_mut().is_none_or(|p| p.stopped())
    }
}

impl http_send::Host for State {
    fn send(&mut self, url: String, raw: Vec<u8>) -> Result<HttpResponse, String> {
        self.sends += 1;
        let Some((sender, left)) = self.sender.as_mut() else {
            return Err(
                "sending is only allowed in a command whose manifest risk is \"send\"".into(),
            );
        };
        if *left == 0 {
            return Err("this command used up its max_sends".into());
        }
        *left -= 1;
        sender.send(&url, &raw)
    }
}

impl log::Host for State {
    fn log(&mut self, level: Level, message: String) {
        let mut m = message;
        if m.len() > MAX_LOG {
            let mut end = MAX_LOG;
            while !m.is_char_boundary(end) {
                end -= 1;
            }
            m.truncate(end);
            m.push('…');
        }
        self.services.log(level, &m);
    }
}

impl storage::Host for State {
    fn get(&mut self, key: String) -> Option<Vec<u8>> {
        if key.len() > MAX_KEY {
            return None;
        }
        self.services.storage_get(&key)
    }
    fn set(&mut self, key: String, value: Vec<u8>) -> Result<(), String> {
        if key.is_empty() || key.len() > MAX_KEY {
            return Err(format!("keys are 1 to {MAX_KEY} bytes"));
        }
        if value.len() > MAX_VALUE {
            return Err(format!("values are at most {MAX_VALUE} bytes"));
        }
        self.services.storage_set(&key, &value)
    }
    fn delete(&mut self, key: String) {
        if key.len() <= MAX_KEY {
            self.services.storage_delete(&key);
        }
    }
}

impl settings::Host for State {
    fn get(&mut self, name: String) -> Option<String> {
        if name.len() > MAX_KEY {
            return None;
        }
        self.services.setting(&name)
    }
}

impl bindings::oxytalon::extension::types::Host for State {}

/// The compiler and runtime shared by every extension of a daemon.
#[derive(Clone)]
pub struct Host {
    engine: Engine,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host").finish_non_exhaustive()
    }
}

/// What a component asks for and offers, read before it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    /// Capabilities it imports.
    pub imports: Grants,
    /// What it exports.
    pub exports: BTreeSet<Export>,
    /// It reads settings (the `settings` import).
    pub settings: bool,
}

fn ext_err(code: ErrorCode, msg: impl Into<String>) -> Error {
    Error::new(code, msg)
}

/// A wasmtime error as text, its cause chain included.
fn describe(e: &wasmtime::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        s.push_str(": ");
        s.push_str(&c.to_string());
        src = c.source();
    }
    s
}

impl Host {
    pub fn new() -> Result<Self, Error> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        // Deep recursion ends as a trap well before the daemon's own stack.
        config.max_wasm_stack(512 << 10);
        let engine = Engine::new(&config)
            .map_err(|e| Error::internal(format!("wasm engine: {}", describe(&e))))?;
        Ok(Self { engine })
    }

    /// Compile a component (binary, or the text format) without running it.
    pub fn compile(&self, bytes: &[u8]) -> Result<Component, Error> {
        Component::new(&self.engine, bytes).map_err(|e| {
            ext_err(
                ErrorCode::InvalidArgument,
                format!("not a valid WebAssembly component: {}", describe(&e)),
            )
        })
    }

    /// What `component` imports and exports. An import this host does not
    /// offer is an error naming it.
    pub fn shape(&self, component: &Component) -> Result<Shape, Error> {
        let ty = component.component_type();
        let mut imports = Grants::new();
        let mut settings = false;
        for (name, _) in ty.imports(&self.engine) {
            if name == format!("{PACKAGE}/types@{API_VERSION}") {
                continue;
            }
            if name == settings_import() {
                settings = true;
                continue;
            }
            match Capability::ALL
                .into_iter()
                .find(|c| c.is_import() && c.import_name() == name)
            {
                Some(c) => {
                    imports.insert(c);
                }
                None => {
                    return Err(ext_err(
                        ErrorCode::PermissionDenied,
                        format!(
                            "the component imports {name:?}, which this host does not offer \
                             (only {PACKAGE}/{{log,storage,settings,http-send,probe}}@{API_VERSION}; no WASI, files or sockets)"
                        ),
                    ));
                }
            }
        }
        let mut exports = BTreeSet::new();
        for (name, _) in ty.exports(&self.engine) {
            if let Some(x) = Export::ALL.into_iter().find(|x| x.export_name() == name) {
                exports.insert(x);
            }
        }
        Ok(Shape {
            imports,
            exports,
            settings,
        })
    }

    /// Instantiate `component` with the `granted` capabilities. Refused
    /// when it imports one that is not granted.
    pub fn load(
        &self,
        component: &Component,
        granted: &Grants,
        limits: Limits,
        services: Box<dyn Services>,
    ) -> Result<Loaded, Error> {
        let shape = self.shape(component)?;
        if let Some(missing) = shape.imports.difference(granted).next() {
            return Err(ext_err(
                ErrorCode::PermissionDenied,
                format!(
                    "the component imports {}, which is not granted",
                    missing.import_name()
                ),
            ));
        }
        if shape.exports.contains(&Export::TrafficHook) && !granted.contains(&Capability::Traffic) {
            return Err(ext_err(
                ErrorCode::PermissionDenied,
                "the component exports a traffic hook, and the traffic capability is not granted",
            ));
        }
        let mut linker: Linker<State> = Linker::new(&self.engine);
        bindings::oxytalon::extension::types::add_to_linker::<State, HasSelf<State>>(
            &mut linker,
            |s| s,
        )
        .map_err(|e| Error::internal(describe(&e)))?;
        if shape.settings {
            settings::add_to_linker::<State, HasSelf<State>>(&mut linker, |s| s)
                .map_err(|e| Error::internal(describe(&e)))?;
        }
        for c in &shape.imports {
            let r = match c {
                Capability::Log => log::add_to_linker::<State, HasSelf<State>>(&mut linker, |s| s),
                Capability::Storage => {
                    storage::add_to_linker::<State, HasSelf<State>>(&mut linker, |s| s)
                }
                Capability::HttpSend => {
                    http_send::add_to_linker::<State, HasSelf<State>>(&mut linker, |s| s)
                }
                Capability::Probe => {
                    probe::add_to_linker::<State, HasSelf<State>>(&mut linker, |s| s)
                }
                Capability::Traffic => continue,
            };
            r.map_err(|e| Error::internal(describe(&e)))?;
        }
        let state = State {
            services,
            limits: StoreLimitsBuilder::new()
                .memory_size(limits.memory)
                .instances(16)
                .tables(16)
                .memories(4)
                .trap_on_grow_failure(true)
                .build(),
            sender: None,
            sends: 0,
            prober: None,
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(limits.fuel)
            .map_err(|e| Error::internal(describe(&e)))?;
        let bad_exports = |e: wasmtime::Error| {
            ext_err(
                ErrorCode::InvalidArgument,
                format!(
                    "the component does not fit {PACKAGE}@{API_VERSION}: {}",
                    describe(&e)
                ),
            )
        };
        let pre = linker.instantiate_pre(component).map_err(bad_exports)?;
        let passive_idx = shape
            .exports
            .contains(&Export::PassiveCheck)
            .then(|| passive_check::GuestIndices::new(&pre))
            .transpose()
            .map_err(bad_exports)?;
        let payload_idx = shape
            .exports
            .contains(&Export::PayloadGenerator)
            .then(|| payload_generator::GuestIndices::new(&pre))
            .transpose()
            .map_err(bad_exports)?;
        let command_idx = shape
            .exports
            .contains(&Export::Command)
            .then(|| command::GuestIndices::new(&pre))
            .transpose()
            .map_err(bad_exports)?;
        let hook_idx = shape
            .exports
            .contains(&Export::TrafficHook)
            .then(|| traffic_hook::GuestIndices::new(&pre))
            .transpose()
            .map_err(bad_exports)?;
        let rule_idx = shape
            .exports
            .contains(&Export::ActiveRule)
            .then(|| active_rule::GuestIndices::new(&pre))
            .transpose()
            .map_err(bad_exports)?;
        let ui_idx = shape
            .exports
            .contains(&Export::Ui)
            .then(|| ui_export::GuestIndices::new(&pre))
            .transpose()
            .map_err(bad_exports)?;
        let instance = pre.instantiate(&mut store).map_err(|e| {
            ext_err(
                ErrorCode::InvalidArgument,
                format!("cannot start the extension: {}", describe(&e)),
            )
        })?;
        let passive = passive_idx
            .map(|i| i.load(&mut store, &instance))
            .transpose()
            .map_err(bad_exports)?;
        let payloads = payload_idx
            .map(|i| i.load(&mut store, &instance))
            .transpose()
            .map_err(bad_exports)?;
        let commands = command_idx
            .map(|i| i.load(&mut store, &instance))
            .transpose()
            .map_err(bad_exports)?;
        let hook = hook_idx
            .map(|i| i.load(&mut store, &instance))
            .transpose()
            .map_err(bad_exports)?;
        let rules = rule_idx
            .map(|i| i.load(&mut store, &instance))
            .transpose()
            .map_err(bad_exports)?;
        let ui = ui_idx
            .map(|i| i.load(&mut store, &instance))
            .transpose()
            .map_err(bad_exports)?;
        Ok(Loaded {
            store,
            ui,
            passive,
            payloads,
            commands,
            hook,
            rules,
            limits,
            faulted: None,
            shape,
        })
    }
}

/// A running extension instance.
pub struct Loaded {
    store: Store<State>,
    passive: Option<passive_check::Guest>,
    payloads: Option<payload_generator::Guest>,
    commands: Option<command::Guest>,
    hook: Option<traffic_hook::Guest>,
    rules: Option<active_rule::Guest>,
    ui: Option<ui_export::Guest>,
    limits: Limits,
    /// Why the instance stopped being callable.
    faulted: Option<String>,
    shape: Shape,
}

impl std::fmt::Debug for Loaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Loaded")
            .field("shape", &self.shape)
            .field("faulted", &self.faulted)
            .finish_non_exhaustive()
    }
}

impl Loaded {
    pub fn shape(&self) -> &Shape {
        &self.shape
    }

    /// Why the instance cannot be called any more, if it cannot.
    pub fn faulted(&self) -> Option<&str> {
        self.faulted.as_deref()
    }

    fn prepare(&mut self) -> Result<(), Error> {
        if let Some(why) = &self.faulted {
            return Err(ext_err(
                ErrorCode::Conflict,
                format!("the extension faulted earlier ({why}); load it again"),
            ));
        }
        self.store
            .set_fuel(self.limits.fuel)
            .map_err(|e| Error::internal(describe(&e)))
    }

    fn fault(&mut self, e: wasmtime::Error) -> Error {
        let why = match e.downcast_ref::<wasmtime::Trap>() {
            Some(wasmtime::Trap::OutOfFuel) => {
                "it ran out of fuel (too much work for one call)".to_string()
            }
            Some(t) => format!("trap: {t}"),
            None => describe(&e),
        };
        self.faulted = Some(why.clone());
        ext_err(ErrorCode::Internal, format!("the extension failed: {why}"))
    }

    /// Run the passive check on one exchange.
    pub fn check(&mut self, ex: &Exchange) -> Result<Checked, Error> {
        let Some(g) = self.passive.clone() else {
            return Err(Error::invalid("the extension has no passive check"));
        };
        self.prepare()?;
        match g.call_check(&mut self.store, ex) {
            Ok(mut issues) => {
                let dropped = issues.len().saturating_sub(self.limits.max_issues);
                issues.truncate(self.limits.max_issues);
                Ok(Checked { issues, dropped })
            }
            Err(e) => Err(self.fault(e)),
        }
    }

    /// Generate payloads from `params` (JSON text).
    pub fn generate(&mut self, params: &str) -> Result<Vec<Vec<u8>>, Error> {
        let Some(g) = self.payloads.clone() else {
            return Err(Error::invalid("the extension has no payload generator"));
        };
        self.prepare()?;
        match g.call_generate(&mut self.store, params) {
            Ok(Ok(p)) if p.len() > self.limits.max_payloads => Err(Error::invalid(format!(
                "the generator returned {} payloads; at most {} are taken",
                p.len(),
                self.limits.max_payloads
            ))),
            Ok(Ok(p)) => Ok(p),
            Ok(Err(msg)) => Err(Error::invalid(format!("the generator refused: {msg}"))),
            Err(e) => Err(self.fault(e)),
        }
    }

    /// Run command `name` with `params` (JSON text). `sender` is given for
    /// a command of risk `send`, with the most sends it may make; without
    /// it every send is refused.
    pub fn run_command(
        &mut self,
        name: &str,
        params: &str,
        sender: Option<(Box<dyn Sender>, u32)>,
    ) -> Result<CommandOutput, Error> {
        let Some(g) = self.commands.clone() else {
            return Err(Error::invalid("the extension has no commands"));
        };
        self.prepare()?;
        let st = self.store.data_mut();
        st.sender = sender;
        st.sends = 0;
        let r = g.call_run(&mut self.store, name, params);
        let st = self.store.data_mut();
        st.sender = None;
        let sends = std::mem::take(&mut st.sends);
        match r {
            Ok(Ok(out)) if out.len() > self.limits.max_output => Ok(CommandOutput {
                result: Err(format!(
                    "the command returned {} bytes; at most {} are taken",
                    out.len(),
                    self.limits.max_output
                )),
                sends,
            }),
            Ok(result) => Ok(CommandOutput { result, sends }),
            Err(e) => Err(self.fault(e)),
        }
    }

    /// Render view `view` with `context` (JSON text). The outer error is
    /// the host's (a fault, no `ui` export); the inner one is what the
    /// extension reported. The tree is returned unchecked: see
    /// [`ui::check`].
    pub fn render(&mut self, view: &str, context: &str) -> Result<Result<String, String>, Error> {
        let Some(g) = self.ui.clone() else {
            return Err(Error::invalid("the extension has no views"));
        };
        self.prepare()?;
        match g.call_render(&mut self.store, view, context) {
            Ok(Ok(out)) if out.len() > self.limits.max_output => Ok(Err(format!(
                "the view returned {} bytes; at most {} are taken",
                out.len(),
                self.limits.max_output
            ))),
            Ok(r) => Ok(r),
            Err(e) => Err(self.fault(e)),
        }
    }

    /// Run the traffic hook on one proxied message. A replacement over
    /// [`MAX_HOOK_HEAD`] or [`MAX_HOOK_BODY`] is an error (the message
    /// passes unchanged), not a fault.
    pub fn on_message(
        &mut self,
        msg: &traffic_hook::Message,
    ) -> Result<traffic_hook::Verdict, Error> {
        let Some(g) = self.hook.clone() else {
            return Err(Error::invalid("the extension has no traffic hook"));
        };
        self.prepare()?;
        match g.call_on_message(&mut self.store, msg) {
            Ok(traffic_hook::Verdict::Replace(r))
                if r.head.len() > MAX_HOOK_HEAD
                    || r.body.as_ref().is_some_and(|b| b.len() > MAX_HOOK_BODY) =>
            {
                Err(Error::invalid(format!(
                    "the hook returned a head of {} bytes or a body over {MAX_HOOK_BODY} bytes",
                    r.head.len()
                )))
            }
            Ok(v) => Ok(v),
            Err(e) => Err(self.fault(e)),
        }
    }

    /// Run an active rule on one unit. Its probes go to `prober`, for this
    /// call only; reports over [`Limits::max_issues`] are dropped.
    pub fn scan(
        &mut self,
        target: &active_rule::Target,
        prober: Box<dyn Prober>,
    ) -> Result<Scanned, Error> {
        let Some(g) = self.rules.clone() else {
            return Err(Error::invalid("the extension has no active rules"));
        };
        self.prepare()?;
        let st = self.store.data_mut();
        st.prober = Some(prober);
        st.sends = 0;
        let r = g.call_scan(&mut self.store, target);
        let st = self.store.data_mut();
        st.prober = None;
        let probes = std::mem::take(&mut st.sends);
        match r {
            Ok(mut reports) => {
                let dropped = reports.len().saturating_sub(self.limits.max_issues);
                reports.truncate(self.limits.max_issues);
                Ok(Scanned {
                    reports,
                    dropped,
                    probes,
                })
            }
            Err(e) => Err(self.fault(e)),
        }
    }

    /// Fuel the last call left over.
    pub fn fuel_left(&self) -> u64 {
        self.store.get_fuel().unwrap_or(0)
    }
}

/// What a command returned.
#[derive(Debug, Clone)]
pub struct CommandOutput {
    /// Its output (JSON text), or the error it reported.
    pub result: Result<String, String>,
    /// Sends it tried (refused ones included).
    pub sends: u32,
}

/// What an active rule's scan returned.
#[derive(Debug, Clone)]
pub struct Scanned {
    pub reports: Vec<active_rule::Report>,
    /// Reports over [`Limits::max_issues`], dropped.
    pub dropped: usize,
    /// Probes it tried (refused ones included).
    pub probes: u32,
}

/// What a check returned.
#[derive(Debug, Clone)]
pub struct Checked {
    pub issues: Vec<Issue>,
    /// Issues over [`Limits::max_issues`], dropped.
    pub dropped: usize,
}

#[cfg(test)]
mod tests;
