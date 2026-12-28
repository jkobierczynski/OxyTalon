//! The Marketplace view: extensions the project's registries list, what is
//! installed, and the registries themselves.
//!
//! Browsing contacts nobody: the daemon answers from the indexes it stored.
//! It contacts a registry only for the buttons that say so (add, check,
//! review, install), and once a day when the person ticked that. The app
//! starts none of it: it asks the daemon for the news it has, for the count
//! on the tab.
//!
//! Installing is the daemon's two steps ([`MarketCall::Review`], then
//! [`MarketCall::Install`] naming the hash the review gave). The review
//! shows every extension that would come, who signed it and what it may do;
//! the install button sends that hash, so another answer from the registry
//! in between installs nothing. Permissions are granted, and extensions
//! switched on, only when the person ticks the box.
//!
//! Names, descriptions and publishers' names come from the registry: shown
//! as plain text, and a publisher this project does not trust is marked.

use std::sync::mpsc::Receiver;

use egui::RichText;
use oxytalon_api::pb;
use serde_json::{Value, json};

use super::extensions::{
    Pending, ReviewItem, answer, review_ui, rows, short_fingerprint, signer_label, state_label,
    text,
};
use super::organizer::clip;
use super::{AMBER, App, GREEN, RED};
use crate::client::{ConnState, MarketCall, PublisherCall};
use crate::panes::z;

/// Results on a page.
const PAGE: usize = 50;
/// Installed extensions looked up at once: the daemon's most.
const LOOKUP: usize = 200;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Browse,
    Installed,
    Registries,
}

#[derive(Debug, Default)]
pub struct MarketUi {
    tab: Tab,
    query: String,
    category: Option<String>,
    registry: Option<String>,
    page: usize,
    /// The last search answered, and the request last sent.
    found: Value,
    asked: Option<Value>,
    searching: Pending<Value>,
    /// The installed extensions as the registries list them.
    mine: Value,
    asked_mine: bool,
    looking: Pending<Value>,
    /// (registry, extension id).
    selected: Option<(String, String)>,
    /// The selected one with every version.
    detail: Option<Value>,
    asked_detail: bool,
    detailing: Pending<Value>,
    /// The version to review; the one offered when none is picked.
    version: Option<String>,
    plan: Option<Plan>,
    planning: Option<(Value, Receiver<Result<Value, String>>)>,
    installing: Pending<Value>,
    trusting: Pending<Vec<pb::ExtensionPublisher>>,
    /// What the last install did or left to do.
    notes: Vec<String>,
    error: Option<String>,
    add: AddForm,
    adding: Pending<Value>,
    /// Updates and withdrawals (`GetExtensionUpdates`), kept while the view
    /// is not shown too.
    news: Value,
    asked_news: bool,
    telling: Pending<Value>,
    /// The daily check or a withdrawn version is being switched.
    switching: Pending<Value>,
    /// A registry is being checked or removed.
    changing: Pending<Value>,
    /// A pin or a rollback.
    moving: Pending<pb::ExtensionInfo>,
    /// The action clicked once that wants a second click: (what, on which).
    sure: Option<(&'static str, String)>,
    /// Going back may bring back another publisher.
    accept_publisher: bool,
}

/// A registry being added.
#[derive(Debug, Default)]
struct AddForm {
    name: String,
    location: String,
    /// The registry as it showed itself, for the name and location asked:
    /// its key is not accepted yet.
    shown: Option<(Value, Value)>,
}

impl AddForm {
    fn request(&self) -> Value {
        json!({ "name": self.name.trim(), "location": self.location.trim() })
    }

    /// The key shown, while the form still says what it was shown for.
    fn key(&self) -> Option<&str> {
        let (asked, answer) = self.shown.as_ref()?;
        (*asked == self.request())
            .then(|| answer["registry"]["key"].as_str())
            .flatten()
    }
}

/// A reviewed install, waiting for the person.
#[derive(Debug)]
struct Plan {
    /// What was asked: `id`, `registry`, `version`.
    request: Value,
    answer: Value,
    items: Vec<ReviewItem>,
    grant: bool,
    enable: bool,
}

impl Plan {
    fn new(request: Value, answer: Value) -> Self {
        let items = rows(&answer["items"])
            .iter()
            .cloned()
            .map(ReviewItem::new)
            .collect();
        Plan {
            request,
            answer,
            items,
            grant: false,
            enable: false,
        }
    }

    /// Every extension of the plan is allowed, or refused only for
    /// something the person has confirmed.
    fn may_install(&self) -> bool {
        !self.items.is_empty() && self.items.iter().all(ReviewItem::may_install)
    }

    fn new_permissions(&self) -> usize {
        self.items.iter().map(ReviewItem::new_permissions).sum()
    }

    /// Something in it would be off after the install unless switched on.
    fn may_enable(&self) -> bool {
        self.new_permissions() == 0 || self.grant
    }

    /// The install of exactly what this review showed.
    fn install(&self) -> Value {
        let confirmed = |what: &str| {
            self.items
                .iter()
                .any(|i| i.confirmed && i.confirm().as_deref() == Some(what))
        };
        let mut r = self.request.clone();
        r["confirm"] = self.answer["confirm"].clone();
        r["grant"] = self.grant.into();
        r["enable"] = (self.enable && self.may_enable()).into();
        r["accept_publisher_change"] = confirmed("publisher_change").into();
        r["allow_downgrade"] = confirmed("downgrade").into();
        r
    }
}

/// What an extension's row says about it here, from its `installed` part.
fn here(x: &Value) -> Option<(String, egui::Color32)> {
    let i = x.get("installed")?;
    let v = text(&i["version"]);
    Some(if i["same_publisher"] != true {
        (format!("another publisher's {v} is installed"), RED)
    } else if i["withdrawn"].is_string() {
        (format!("{v} installed, withdrawn"), RED)
    } else if i["update"] == true {
        (
            format!("update from {v}"),
            if i["pinned"] == true { GREEN } else { AMBER },
        )
    } else {
        (format!("{v} installed"), GREEN)
    })
}

/// The registry's row for an installed extension: from where it came, else
/// from a registry that lists the same publisher's.
fn listing<'a>(mine: &'a Value, e: &pb::ExtensionInfo) -> Option<&'a Value> {
    let mut l: Vec<&Value> = rows(&mine["extensions"])
        .iter()
        .filter(|x| x["id"] == e.id.as_str() && x["installed"]["same_publisher"] == true)
        .collect();
    l.sort_by_key(|x| x["registry"] != e.source.as_str());
    l.first().copied()
}

/// What the button that starts a review of `version` says.
fn change_label(x: &Value, version: &str) -> String {
    let older = || {
        let versions = rows(&x["versions"]);
        let at = |v: &str| versions.iter().position(|r| r["version"] == v);
        // Newest first.
        let have = at(x["installed"]["version"].as_str()?)?;
        Some(at(version)? > have)
    };
    match x["installed"]["version"].as_str() {
        None => format!("Review {version}…"),
        Some(_) if x["installed"]["same_publisher"] != true => {
            format!("Review replacing it with {version}…")
        }
        Some(_) if older() == Some(true) => format!("Review going back to {version}…"),
        Some(_) => format!("Review update to {version}…"),
    }
}

/// `2026-12-22` (UTC) of a time in ms.
pub(super) fn day(ms: &Value) -> String {
    let Some(ms) = ms.as_i64().filter(|m| *m > 0) else {
        return "-".into();
    };
    // Days to a civil date (H. Hinnant's algorithm), from 0000-03-01.
    let days = ms.div_euclid(86_400_000) + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{:02}", doy - (153 * mp + 2) / 5 + 1)
}

/// `[requires]` in words.
fn requires_lines(r: &Value) -> Vec<String> {
    let mut l = Vec::new();
    if let Some(v) = r["oxytalon"].as_str() {
        l.push(format!("OxyTalon {v} or later"));
    }
    for m in rows(&r["modules"]) {
        l.push(format!("the module {}", text(m)));
    }
    for (id, v) in r["extensions"].as_object().into_iter().flatten() {
        l.push(format!(
            "the extension {id}, {} or a later compatible version",
            text(v)
        ));
    }
    l
}

impl MarketUi {
    /// The installed extensions or the trusted publishers changed: ask
    /// again what this view shows, when it is shown.
    pub fn changed(&mut self) {
        self.asked = None;
        self.asked_mine = false;
        self.asked_detail = false;
        self.asked_news = false;
    }

    /// Extensions that wait for a person: an update, or a withdrawal.
    fn attention(&self) -> u64 {
        self.news["attention"].as_u64().unwrap_or(0)
    }

    fn search(&self) -> Value {
        json!({
            "query": self.query.trim(), "category": self.category, "registry": self.registry,
            "offset": self.page * PAGE, "limit": PAGE,
        })
    }

    fn select(&mut self, x: &Value) {
        let key = (text(&x["registry"]), text(&x["id"]));
        if self.selected.as_ref() == Some(&key) {
            return;
        }
        self.selected = Some(key);
        self.detail = None;
        self.asked_detail = false;
        self.version = None;
        // A review belongs to the extension it was asked for.
        self.plan = None;
        self.planning = None;
    }

    /// The version a review would be asked for.
    fn wanted(&self) -> Option<String> {
        self.version.clone().or_else(|| {
            self.detail.as_ref()?["latest"]["version"]
                .as_str()
                .map(str::to_owned)
        })
    }

    fn updates(&self, list: &[pb::ExtensionInfo]) -> usize {
        list.iter()
            .filter(|e| listing(&self.mine, e).is_some_and(|x| x["installed"]["update"] == true))
            .count()
    }

    /// Take a second click on `what` for `id`: true on that second one.
    fn twice(&mut self, what: &'static str, id: &str) -> bool {
        let this = (what, id.to_owned());
        if self.sure.as_ref() == Some(&this) {
            self.sure = None;
            return true;
        }
        self.sure = Some(this);
        self.accept_publisher = false;
        false
    }

    fn is_sure(&self, what: &'static str, id: &str) -> bool {
        self.sure
            .as_ref()
            .is_some_and(|(w, i)| *w == what && i == id)
    }

    /// Something that changes the project or contacts a registry is on its
    /// way.
    fn busy(&self) -> bool {
        self.planning.is_some()
            || self.installing.is_some()
            || self.trusting.is_some()
            || self.adding.is_some()
            || self.changing.is_some()
            || self.moving.is_some()
            || self.switching.is_some()
    }
}

enum Act {
    Review(Value),
    Install,
    Trust(String, String),
    ShowKey,
    AddRegistry,
    Refresh(Option<String>),
    RemoveRegistry(String),
    /// Open the registry's page of an installed extension.
    Open(Value),
    Pin(String, bool),
    Back(String, String),
    Enable(String, bool),
    Grant(String, Vec<String>),
    Uninstall(String),
    /// Open its settings form.
    Settings(String),
    CheckDaily(bool),
    /// Let a withdrawn version run, or stop it again.
    AllowWithdrawn(String, String, bool),
}

impl App {
    /// The tab label: how many extensions wait for the person, red when one
    /// was withdrawn.
    pub(super) fn market_tab_label(&self, title: &str) -> RichText {
        let m = &self.market;
        let stopped = |w: &Value| w["allowed"] != true;
        match m.attention() {
            0 => RichText::new(title),
            n => RichText::new(format!("{title} ({n})")).color(
                if rows(&m.news["withdrawn"]).iter().any(stopped) {
                    RED
                } else {
                    AMBER
                },
            ),
        }
    }

    /// Keep the news behind the tab label, whichever view is shown.
    pub(super) fn market_news(&mut self) {
        let m = &mut self.market;
        // An older daemon has none; the label then says nothing.
        if let Some(Ok(v)) = answer(&mut m.telling) {
            m.news = v;
        }
        if self.conn == ConnState::Connected && m.telling.is_none() && !m.asked_news {
            m.asked_news = true;
            m.telling = Some(self.backend.market_json(MarketCall::Updates, json!({})));
        }
    }

    pub(super) fn marketplace_view(&mut self, ui: &mut egui::Ui) {
        self.market_answers();
        self.market_ask();
        let mut act = None;
        crate::panes::Pane::top("market-bar").show(ui, |ui| self.market_bar(ui, &mut act));
        match self.market.tab {
            Tab::Browse => {
                crate::panes::Pane::left("market-list")
                    .resizable(true)
                    .default_size(340.0)
                    .min_size(200.0)
                    .show(ui, |ui| self.market_results(ui, &mut act));
                egui::ScrollArea::vertical()
                    .id_salt("market-detail")
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(8, 4))
                            .show(ui, |ui| self.market_detail(ui, &mut act));
                    });
            }
            Tab::Installed => {
                egui::ScrollArea::both()
                    .id_salt("market-installed")
                    .auto_shrink(false)
                    .show(ui, |ui| self.market_installed(ui, &mut act));
            }
            Tab::Registries => {
                egui::ScrollArea::both()
                    .id_salt("market-registries")
                    .auto_shrink(false)
                    .show(ui, |ui| self.market_registries(ui, &mut act));
            }
        }
        if let Some(a) = act {
            self.market_act(a);
        }
    }

    /// Take the answers that arrived since the last frame.
    fn market_answers(&mut self) {
        let m = &mut self.market;
        let mut error = None;
        match answer(&mut m.searching) {
            Some(Ok(v)) => m.found = v,
            Some(Err(e)) => error = Some(e),
            None => {}
        }
        match answer(&mut m.looking) {
            Some(Ok(v)) => m.mine = v,
            Some(Err(e)) => error = Some(e),
            None => {}
        }
        match answer(&mut m.detailing) {
            // The answer to the selection before may arrive after a new one.
            Some(Ok(v)) => {
                m.detail = rows(&v["extensions"])
                    .iter()
                    .find(|x| {
                        m.selected.as_ref().is_some_and(|(r, id)| {
                            x["registry"] == r.as_str() && x["id"] == id.as_str()
                        })
                    })
                    .cloned();
                if m.detail.is_none() {
                    m.asked_detail = false;
                }
            }
            Some(Err(e)) => {
                m.detail = None;
                error = Some(e);
            }
            None => {}
        }
        if let Some((request, rx)) = m.planning.take() {
            let mut rx = Some(rx);
            match answer(&mut rx) {
                Some(Ok(v)) => m.plan = Some(Plan::new(request, v)),
                Some(Err(e)) => error = Some(e),
                None => m.planning = rx.map(|rx| (request, rx)),
            }
        }
        match answer(&mut m.installing) {
            Some(Ok(v)) => {
                m.plan = None;
                m.version = None;
                m.notes = rows(&v["installed"])
                    .iter()
                    .map(|x| format!("Installed {} {}", text(&x["id"]), text(&x["version"])))
                    .chain(rows(&v["notes"]).iter().map(text))
                    .collect();
                self.backend.list_extensions();
            }
            Some(Err(e)) => {
                // Whatever changed, the review on screen is not it.
                m.plan = None;
                error = Some(e);
            }
            None => {}
        }
        match answer(&mut m.trusting) {
            Some(Ok(_)) => {
                self.backend.list_extensions();
                if let Some(p) = m.plan.take() {
                    let rx = self
                        .backend
                        .market_json(MarketCall::Review, p.request.clone());
                    m.planning = Some((p.request, rx));
                }
            }
            Some(Err(e)) => error = Some(e),
            None => {}
        }
        match answer(&mut m.adding) {
            Some(Ok(v)) if v["added"] == true => {
                m.add = AddForm::default();
                m.changed();
            }
            Some(Ok(v)) => m.add.shown = Some((m.add.request(), v)),
            Some(Err(e)) => error = Some(e),
            None => {}
        }
        match answer(&mut m.changing) {
            Some(Ok(v)) => {
                let failed: Vec<String> = rows(&v["results"])
                    .iter()
                    .filter(|r| r["state"] == "failed")
                    .map(|r| format!("{}: {}", text(&r["name"]), text(&r["error"])))
                    .collect();
                if !failed.is_empty() {
                    error = Some(failed.join("\n"));
                }
                m.changed();
            }
            Some(Err(e)) => error = Some(e),
            None => {}
        }
        match answer(&mut m.switching) {
            Some(Ok(v)) => m.news = v,
            Some(Err(e)) => error = Some(e),
            None => {}
        }
        match answer(&mut m.moving) {
            Some(Ok(_)) => self.backend.list_extensions(),
            Some(Err(e)) => error = Some(e),
            None => {}
        }
        if error.is_some() {
            m.error = error;
        }
    }

    /// Ask for what the view shows and does not have. Each is asked once,
    /// so a failure is not asked again every frame.
    fn market_ask(&mut self) {
        if self.conn != ConnState::Connected {
            return;
        }
        let m = &mut self.market;
        let want = m.search();
        if m.searching.is_none() && m.asked.as_ref() != Some(&want) {
            m.searching = Some(self.backend.market_json(MarketCall::Search, want.clone()));
            m.asked = Some(want);
        }
        if m.looking.is_none() && !m.asked_mine {
            m.asked_mine = true;
            let r = json!({ "installed": true, "limit": LOOKUP });
            m.looking = Some(self.backend.market_json(MarketCall::Search, r));
        }
        if m.detailing.is_none()
            && !m.asked_detail
            && let Some((registry, id)) = &m.selected
        {
            m.asked_detail = true;
            let r = json!({ "id": id, "registry": registry });
            m.detailing = Some(self.backend.market_json(MarketCall::Get, r));
        }
    }

    fn market_act(&mut self, a: Act) {
        let m = &mut self.market;
        m.error = None;
        m.notes.clear();
        match a {
            Act::Review(r) => {
                m.plan = None;
                let rx = self.backend.market_json(MarketCall::Review, r.clone());
                m.planning = Some((r, rx));
            }
            Act::Install => {
                if let Some(p) = m.plan.as_ref().filter(|p| p.may_install()) {
                    m.installing = Some(self.backend.market_json(MarketCall::Install, p.install()));
                }
            }
            Act::Trust(name, key) => {
                m.trusting = Some(
                    self.backend
                        .extension_publishers(PublisherCall::Trust { name, key }),
                );
            }
            Act::Settings(id) => self.open_ext_settings(id),
            Act::ShowKey => {
                m.add.shown = None;
                let r = m.add.request();
                m.adding = Some(self.backend.market_json(MarketCall::AddRegistry, r));
            }
            Act::AddRegistry => {
                if let Some(key) = m.add.key() {
                    let mut r = m.add.request();
                    r["key"] = key.into();
                    m.adding = Some(self.backend.market_json(MarketCall::AddRegistry, r));
                }
            }
            Act::Refresh(name) => {
                let r = json!({ "name": name });
                m.changing = Some(self.backend.market_json(MarketCall::Refresh, r));
            }
            Act::RemoveRegistry(name) => {
                if m.registry.as_ref() == Some(&name) {
                    m.registry = None;
                }
                if m.selected.as_ref().is_some_and(|(r, _)| *r == name) {
                    m.selected = None;
                    m.detail = None;
                    m.plan = None;
                }
                let r = json!({ "name": name });
                m.changing = Some(self.backend.market_json(MarketCall::RemoveRegistry, r));
            }
            Act::Open(x) => {
                m.tab = Tab::Browse;
                m.select(&x);
            }
            Act::Pin(id, on) => m.moving = Some(self.backend.pin_extension(id, on)),
            Act::Back(id, version) => {
                m.moving = Some(
                    self.backend
                        .roll_back_extension(id, version, m.accept_publisher),
                );
            }
            Act::Enable(id, on) => self.backend.set_extension_enabled(id, on),
            Act::Grant(id, caps) => self.backend.grant_extension(id, caps),
            Act::Uninstall(id) => self.backend.uninstall_extension(id, false),
            Act::CheckDaily(on) => {
                let r = json!({ "daily": on });
                m.switching = Some(self.backend.market_json(MarketCall::CheckDaily, r));
            }
            Act::AllowWithdrawn(id, version, on) => {
                let r = json!({ "id": id, "version": version, "allow": on });
                m.switching = Some(self.backend.market_json(MarketCall::AllowWithdrawn, r));
            }
        }
    }

    fn market_bar(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let installed = self.extensions.list().unwrap_or_default();
        let updates = self.market.updates(installed);
        let mine = match updates {
            0 => format!("Installed ({})", installed.len()),
            1 => format!("Installed ({}, 1 update)", installed.len()),
            n => format!("Installed ({}, {n} updates)", installed.len()),
        };
        let m = &mut self.market;
        let registries = rows(&m.found["registries"]).to_vec();
        ui.add_space(z(4.0));
        ui.horizontal_wrapped(|ui| {
            for (tab, label) in [
                (Tab::Browse, "Browse".to_owned()),
                (Tab::Installed, mine),
                (
                    Tab::Registries,
                    format!("Registries ({})", registries.len()),
                ),
            ] {
                if ui.selectable_label(m.tab == tab, label).clicked() {
                    m.tab = tab;
                    m.sure = None;
                }
            }
            ui.separator();
            if m.tab == Tab::Browse {
                let field = ui.add(
                    egui::TextEdit::singleline(&mut m.query)
                        .hint_text("search names, descriptions, publishers")
                        .desired_width(z(280.0)),
                );
                let mut narrowed = field.changed();
                let all = "All categories";
                egui::ComboBox::from_id_salt("market-category")
                    .selected_text(m.category.as_deref().unwrap_or(all))
                    .show_ui(ui, |ui| {
                        narrowed |= ui.selectable_value(&mut m.category, None, all).changed();
                        for c in rows(&m.found["categories"]) {
                            let name = text(&c["name"]);
                            let label = format!("{name} ({})", c["count"]);
                            narrowed |= ui
                                .selectable_value(&mut m.category, Some(name), label)
                                .changed();
                        }
                    });
                if registries.len() > 1 {
                    let all = "All registries";
                    egui::ComboBox::from_id_salt("market-registry")
                        .selected_text(m.registry.as_deref().unwrap_or(all))
                        .show_ui(ui, |ui| {
                            narrowed |= ui.selectable_value(&mut m.registry, None, all).changed();
                            for r in &registries {
                                let name = text(&r["name"]);
                                narrowed |= ui
                                    .selectable_value(&mut m.registry, Some(name.clone()), name)
                                    .changed();
                            }
                        });
                }
                if narrowed {
                    m.page = 0;
                }
            }
            if !registries.is_empty() {
                if ui
                    .add_enabled(!m.busy(), egui::Button::new("Check for updates"))
                    .on_hover_text(
                        "Reads the index of every registry again: the daemon contacts them now. \
                         Installs nothing.",
                    )
                    .clicked()
                {
                    *act = Some(Act::Refresh(None));
                }
                let mut daily = m.news["daily"] == true;
                if ui
                    .add_enabled(!m.busy(), egui::Checkbox::new(&mut daily, "Check daily"))
                    .on_hover_text(
                        "The daemon reads every registry's index again once a day, and the tab \
                         shows how many extensions have an update or were withdrawn. A registry \
                         sees that its index was read, not what is installed. Installs nothing. \
                         Off, a registry is contacted only when you ask.",
                    )
                    .changed()
                {
                    *act = Some(Act::CheckDaily(daily));
                }
            }
            if m.busy() {
                ui.spinner();
            }
        });
        if let Some(e) = &m.error {
            ui.label(RichText::new(e).color(RED));
        }
        for n in &m.notes {
            ui.label(RichText::new(n).color(GREEN));
        }
        for f in rows(&m.news["failed"]) {
            let (name, why) = (text(&f["registry"]), text(&f["error"]));
            ui.label(
                RichText::new(format!("Registry {name} could not be checked: {why}")).color(AMBER),
            );
        }
        for r in &registries {
            let name = text(&r["name"]);
            if let Some(e) = r["error"].as_str() {
                ui.label(RichText::new(format!("Registry {name}: {e}")).color(RED));
            } else if r["expired"] == true {
                ui.label(
                    RichText::new(format!(
                        "The index of registry {name} expired on {}: nothing can be installed from \
                         it until it is checked again.",
                        day(&r["expires_ms"])
                    ))
                    .color(AMBER),
                );
            }
        }
        ui.add_space(z(4.0));
    }

    /// What the search found.
    fn market_results(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let m = &mut self.market;
        let found = std::mem::take(&mut m.found);
        let list = rows(&found["extensions"]);
        if list.is_empty() {
            if rows(&found["registries"]).is_empty() {
                ui.label("No registry yet.");
                ui.label(
                    RichText::new(
                        "A registry lists extensions and signs that list. OxyTalon uses only the \
                         ones you add.",
                    )
                    .weak(),
                );
                if ui.button("Add a registry…").clicked() {
                    m.tab = Tab::Registries;
                }
            } else if m.searching.is_none() {
                ui.label(RichText::new("Nothing matches.").weak());
            }
        }
        let at = |x: &Value| {
            m.selected
                .as_ref()
                .is_some_and(|(r, id)| x["registry"] == r.as_str() && x["id"] == id.as_str())
        };
        let selected = list.iter().position(at);
        let keys = crate::nav::ListNav::begin(ui, 0..list.len(), selected);
        let mut pick = keys.pick;
        egui::ScrollArea::vertical()
            .id_salt("market-rows")
            .auto_shrink(false)
            .show(ui, |ui| {
                for (i, x) in list.iter().enumerate() {
                    let r = result_row(ui, x, selected == Some(i));
                    keys.row(i, &r);
                    if r.clicked() {
                        pick = Some(i);
                    }
                }
                let total = found["total"].as_u64().unwrap_or(0) as usize;
                if total > PAGE {
                    ui.horizontal(|ui| {
                        if ui.add_enabled(m.page > 0, egui::Button::new("◀")).clicked() {
                            m.page -= 1;
                        }
                        ui.label(format!("{} of {total}", m.page * PAGE + list.len()));
                        let more = (m.page + 1) * PAGE < total;
                        if ui.add_enabled(more, egui::Button::new("▶")).clicked() {
                            m.page += 1;
                        }
                    });
                }
            });
        if let Some(i) = pick {
            *act = Some(Act::Open(list[i].clone()));
        }
        m.found = found;
    }

    /// The selected extension, and the review of installing it.
    fn market_detail(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let m = &mut self.market;
        let busy = m.busy();
        if let Some(p) = &mut m.plan {
            let (install, close) = plan_ui(ui, p, busy, act);
            if install {
                *act = Some(Act::Install);
            }
            if close {
                m.plan = None;
            }
            return;
        }
        let Some(x) = m.detail.clone() else {
            if m.selected.is_none() {
                ui.label(RichText::new("Select an extension to see what it is.").weak());
            }
            return;
        };
        ui.heading(text(&x["name"]));
        ui.label(
            RichText::new(format!(
                "{}  ·  registry {}",
                text(&x["id"]),
                text(&x["registry"])
            ))
            .weak(),
        );
        ui.label(text(&x["description"]));
        let categories: Vec<String> = rows(&x["categories"]).iter().map(text).collect();
        if !categories.is_empty() {
            ui.label(RichText::new(categories.join(", ")).weak());
        }
        rating_ui(ui, &x["rating"]);
        let p = &x["publisher"];
        let (by, color) = if p["trusted"] == true {
            (format!("By {}, trusted here", text(&p["name"])), GREEN)
        } else {
            (
                format!(
                    "By {}, as the registry says; this project does not trust its key",
                    text(&p["name"])
                ),
                AMBER,
            )
        };
        ui.label(RichText::new(by).color(color))
            .on_hover_text(format!(
                "{}\nfingerprint {}",
                text(&p["key"]),
                text(&p["fingerprint"])
            ));
        if let Some((s, color)) = here(&x) {
            ui.label(RichText::new(s).color(color));
        }
        if let Some(why) = x["installed"]["withdrawn"].as_str() {
            ui.label(RichText::new(format!("Why it was withdrawn: {why}")).color(RED));
        }
        if x["installed"]["pinned"] == true {
            ui.label("Pinned: unpin it under Installed to change its version.");
        }
        let versions = rows(&x["versions"]);
        let wanted = m.wanted();
        ui.add_space(z(6.0));
        ui.horizontal(|ui| {
            ui.label("Version");
            egui::ComboBox::from_id_salt("market-version")
                .selected_text(wanted.as_deref().unwrap_or("none"))
                .show_ui(ui, |ui| {
                    for r in versions {
                        let v = text(&r["version"]);
                        let gone = r["withdrawn"].is_string();
                        let label = if gone {
                            format!("{v} (withdrawn)")
                        } else {
                            v.clone()
                        };
                        let now = wanted.as_ref() == Some(&v);
                        if ui.selectable_label(now, label).clicked() {
                            m.version = Some(v);
                        }
                    }
                });
            match versions
                .iter()
                .find(|r| wanted.as_deref() == r["version"].as_str())
            {
                None => {
                    ui.label(RichText::new("Every version was withdrawn.").color(RED));
                }
                Some(r) if r["withdrawn"].is_string() => {}
                Some(r) => {
                    let v = text(&r["version"]);
                    let i = &x["installed"];
                    if i["same_publisher"] == true && i["version"] == v.as_str() {
                        ui.label("This version is installed.");
                    } else if ui
                        .add_enabled(!busy, egui::Button::new(change_label(&x, &v)))
                        .on_hover_text(
                            "Downloads it from the registry, checks its signature and shows what \
                             it may do. Installs nothing.",
                        )
                        .clicked()
                    {
                        *act = Some(Act::Review(json!({
                            "id": x["id"], "registry": x["registry"], "version": v,
                        })));
                    }
                }
            }
        });
        if let Some(r) = versions
            .iter()
            .find(|r| wanted.as_deref() == r["version"].as_str())
        {
            release_ui(ui, r);
        }
    }

    /// What is installed, with where its updates come from.
    fn market_installed(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        let list = self.extensions.list().unwrap_or_default().to_vec();
        if list.is_empty() {
            ui.label(RichText::new("No extensions installed.").weak());
            return;
        }
        let m = &mut self.market;
        let busy = m.busy();
        withdrawn_ui(ui, m, busy, act);
        egui::Grid::new("market_installed")
            .striped(true)
            .num_columns(7)
            .show(ui, |ui| {
                for h in [
                    "Extension",
                    "On",
                    "State",
                    "Publisher",
                    "From",
                    "Update",
                    "",
                ] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for e in &list {
                    ui.label(format!("{} {}", clip(&e.name, 40), e.version))
                        .on_hover_text(format!("{}\n{}", e.id, e.description));
                    let mut on = e.enabled;
                    if ui.checkbox(&mut on, "").changed() {
                        *act = Some(Act::Enable(e.id.clone(), on));
                    }
                    ui.horizontal(|ui| {
                        let (label, color) = state_label(e);
                        let r = ui.label(RichText::new(label).color(color));
                        let why = if e.blocked.is_empty() {
                            &e.fault
                        } else {
                            &e.blocked
                        };
                        if !why.is_empty() {
                            r.on_hover_text(why);
                        }
                        if !e.missing_grants.is_empty()
                            && ui
                                .button("Grant")
                                .on_hover_text(format!("Grant {}", e.missing_grants.join(", ")))
                                .clicked()
                        {
                            *act = Some(Act::Grant(e.id.clone(), e.requested.clone()));
                        }
                    });
                    let (by, color) = signer_label(e.signature.as_ref());
                    ui.label(RichText::new(clip(&by, 40)).color(color));
                    ui.label(if e.source.is_empty() {
                        "files"
                    } else {
                        &e.source
                    });
                    let listed = listing(&m.mine, e).cloned();
                    ui.horizontal(|ui| update_cell(ui, e, listed.as_ref(), act));
                    ui.horizontal(|ui| installed_actions(ui, m, e, busy, act));
                    ui.end_row();
                }
            });
        ui.add_space(z(6.0));
        ui.label(
            RichText::new(
                "Removing keeps an extension's stored data. Its log and commands, and the \
                 trusted publishers, are in Project > Extensions.",
            )
            .weak(),
        );
    }

    fn market_registries(&mut self, ui: &mut egui::Ui, act: &mut Option<Act>) {
        ui.label(
            RichText::new(
                "The daemon reads a registry only when you add or check it, or review or install \
                 something from it, and once a day while Check daily is ticked. Being listed gives an extension nothing: its publisher must be \
                 trusted here, and you grant its permissions.",
            )
            .weak(),
        );
        let m = &mut self.market;
        let busy = m.busy();
        let list = rows(&m.found["registries"]).to_vec();
        if !list.is_empty() {
            egui::Grid::new("market_registries")
                .striped(true)
                .num_columns(7)
                .show(ui, |ui| {
                    for h in [
                        "Name",
                        "Location",
                        "Key",
                        "Lists",
                        "Read",
                        "Valid until",
                        "",
                    ] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for r in &list {
                        let name = text(&r["name"]);
                        ui.label(&name).on_hover_text(text(&r["title"]));
                        ui.label(text(&r["location"]));
                        ui.monospace(short_fingerprint(&text(&r["fingerprint"])))
                            .on_hover_text(format!(
                                "{}\nfingerprint {}",
                                text(&r["key"]),
                                text(&r["fingerprint"])
                            ));
                        ui.label(r["extensions"].to_string().replace("null", "-"));
                        ui.label(day(&r["fetched_ms"]));
                        let color = (r["expired"] == true).then_some(AMBER);
                        let until = RichText::new(day(&r["expires_ms"]));
                        ui.label(match color {
                            Some(c) => until.color(c),
                            None => until,
                        });
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!busy, egui::Button::new("Check"))
                                .on_hover_text("Contacts this registry and reads its index again")
                                .clicked()
                            {
                                *act = Some(Act::Refresh(Some(name.clone())));
                            }
                            let label = if m.is_sure("registry", &name) {
                                "Really remove?"
                            } else {
                                "Remove"
                            };
                            if ui
                                .add_enabled(!busy, egui::Button::new(label))
                                .on_hover_text("What was installed from it stays installed.")
                                .clicked()
                                && m.twice("registry", &name)
                            {
                                *act = Some(Act::RemoveRegistry(name.clone()));
                            }
                        });
                        ui.end_row();
                    }
                });
            ui.add_space(z(8.0));
        }
        ui.label(RichText::new("Add a registry").strong());
        egui::Grid::new("market_add").num_columns(2).show(ui, |ui| {
            ui.label("Location");
            ui.add(
                egui::TextEdit::singleline(&mut m.add.location)
                    .hint_text("https://… or a full path on the daemon's machine")
                    .desired_width(z(420.0)),
            );
            ui.end_row();
            ui.label("Name here");
            ui.add(
                egui::TextEdit::singleline(&mut m.add.name)
                    .hint_text("lowercase letters, digits and -")
                    .desired_width(z(200.0)),
            );
            ui.end_row();
        });
        let ready = !m.add.name.trim().is_empty() && !m.add.location.trim().is_empty();
        if ui
            .add_enabled(ready && !busy, egui::Button::new("Show its key…"))
            .on_hover_text("Contacts the registry and shows the key it signs with. Adds nothing.")
            .clicked()
        {
            *act = Some(Act::ShowKey);
        }
        if m.add.key().is_some()
            && let Some((_, v)) = &m.add.shown
        {
            let r = &v["registry"];
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(format!(
                    "It calls itself {:?} and lists {} extension(s).",
                    text(&r["title"]),
                    r["extensions"]
                ));
                ui.label("It signs with this key:");
                ui.monospace(text(&r["key"]));
                ui.monospace(format!("fingerprint {}", text(&r["fingerprint"])));
                ui.label(
                    RichText::new(
                        "Compare it with the key its keeper gives somewhere you already trust. From \
                         then on only an index signed with this key is accepted.",
                    )
                    .color(AMBER),
                );
                if ui
                    .add_enabled(!busy, egui::Button::new("The key is right, add it"))
                    .clicked()
                {
                    *act = Some(Act::AddRegistry);
                }
            });
        }
    }
}

fn result_row(ui: &mut egui::Ui, x: &Value, selected: bool) -> egui::Response {
    use egui::text::{LayoutJob, TextFormat};
    let v = ui.visuals();
    let format = |size: f32, color| TextFormat::simple(crate::fonts::body(size), color);
    let mut job = LayoutJob::default();
    let version = x["latest"]["version"].as_str().unwrap_or("withdrawn");
    job.append(
        &clip(&text(&x["name"]), 60),
        0.0,
        format(14.0, v.strong_text_color()),
    );
    job.append(
        &format!("  {version}\n"),
        0.0,
        format(12.0, v.weak_text_color()),
    );
    let p = &x["publisher"];
    let (mark, color) = if p["trusted"] == true {
        ("trusted", GREEN)
    } else {
        ("not trusted", AMBER)
    };
    job.append(
        &format!("{}, ", clip(&text(&p["name"]), 40)),
        0.0,
        format(12.0, v.text_color()),
    );
    job.append(mark, 0.0, format(12.0, color));
    if let Some((s, color)) = here(x) {
        job.append(&format!("  ·  {s}"), 0.0, format(12.0, color));
    }
    if let Some(r) = rating_line(&x["rating"]) {
        job.append(&format!("  ·  {r}"), 0.0, format(12.0, v.weak_text_color()));
    }
    job.append(
        &format!("\n{}", clip(&text(&x["description"]), 110)),
        0.0,
        format(12.0, v.weak_text_color()),
    );
    ui.add(
        egui::Button::selectable(selected, job)
            .wrap()
            .min_size(egui::vec2(ui.available_width(), 0.0)),
    )
}

/// The rating in a few words. It is weak text everywhere: an opinion, which
/// must not look like the publisher or permission lines.
fn rating_line(r: &Value) -> Option<String> {
    let n = |k: &str| r[k].as_u64();
    let (up, down) = (n("up")?, n("down")?);
    Some(if up + down == 0 {
        "no ratings yet".into()
    } else {
        format!("👍 {up}  👎 {down}")
    })
}

fn rating_ui(ui: &mut egui::Ui, r: &Value) {
    let Some(line) = rating_line(r) else { return };
    ui.horizontal(|ui| {
        ui.label(RichText::new(line).weak()).on_hover_text(format!(
            "Opinions, counted by the registry on {}. OxyTalon checks nothing by them.",
            day(&r["as_of_ms"])
        ));
        // The daemon passes on https addresses only.
        let url = text(&r["url"]);
        let n = r["reviews"].as_u64().unwrap_or(0);
        ui.hyperlink_to(format!("Reviews ({n}) in the browser"), &url)
            .on_hover_text(url);
    });
}

/// One version as the registry lists it.
fn release_ui(ui: &mut egui::Ui, r: &Value) {
    if let Some(why) = r["withdrawn"].as_str() {
        ui.label(RichText::new(format!("Withdrawn: {why}")).color(RED));
    }
    ui.label(
        RichText::new(format!(
            "released {}, {}",
            day(&r["released_ms"]),
            crate::state::size(r["size"].as_u64().unwrap_or(0))
        ))
        .weak(),
    )
    .on_hover_text(format!("sha256 {}", text(&r["sha256"])));
    let list = |ui: &mut egui::Ui, title: &str, l: &[Value]| {
        ui.add_space(z(6.0));
        ui.label(RichText::new(title).strong());
        if l.is_empty() {
            ui.label("None.");
        }
        for p in l {
            ui.label(format!(
                "• {}: {}",
                text(&p["name"]),
                text(&p["description"])
            ));
        }
    };
    list(ui, "Permissions it asks for", rows(&r["permissions"]));
    list(ui, "What it adds", rows(&r["provides"]));
    let needs = requires_lines(&r["requires"]);
    if !needs.is_empty() {
        ui.add_space(z(6.0));
        ui.label(RichText::new("What it needs").strong());
        for n in needs {
            ui.label(format!("• {n}"));
        }
    }
}

/// The review of an install: gives whether to install and to close it.
fn plan_ui(ui: &mut egui::Ui, p: &mut Plan, busy: bool, act: &mut Option<Act>) -> (bool, bool) {
    let a = p.answer.clone();
    ui.heading(format!(
        "Install {} {}",
        text(&a["id"]),
        text(&a["version"])
    ));
    ui.label(RichText::new(format!("From registry {}.", text(&a["registry"]))).weak());
    let others = p.items.len().saturating_sub(1);
    if others > 0 {
        ui.label(
            RichText::new(format!(
                "It needs {others} other extension(s), installed with it. Each has its own \
                 publisher and permissions."
            ))
            .color(AMBER),
        );
    }
    let mut trust = None;
    // The one asked for is last in the order they are installed; a person
    // reads it first.
    for (i, item) in p.items.iter_mut().enumerate().rev() {
        ui.push_id(i, |ui| {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let by: Vec<String> = rows(&item.answer["needed_by"]).iter().map(text).collect();
                if !by.is_empty() {
                    ui.label(RichText::new(format!("Needed by {}", by.join(", "))).weak());
                }
                review_ui(ui, item, &mut trust);
            });
        });
    }
    if let Some((name, key)) = trust {
        *act = Some(Act::Trust(name, key));
    }
    let stops = rows(&a["stops"]);
    if !stops.is_empty() {
        ui.label(RichText::new("These stop running").strong());
        for s in stops {
            ui.label(
                RichText::new(format!("• {}: {}", text(&s["id"]), text(&s["why"]))).color(RED),
            );
        }
    }
    let modules: Vec<String> = rows(&a["modules_off"]).iter().map(text).collect();
    if !modules.is_empty() {
        ui.label(
            RichText::new(format!(
                "It runs only once these modules are on (Project > Modules): {}",
                modules.join(", ")
            ))
            .color(AMBER),
        );
    }
    let new = p.new_permissions();
    if new > 0 {
        ui.checkbox(
            &mut p.grant,
            format!("Grant the {new} new permission(s) shown above"),
        )
        .on_hover_text("Otherwise it is installed switched off until you grant them.");
    }
    let off: Vec<String> = rows(&a["off"]).iter().map(text).collect();
    let mut label = "Switch on after installing".to_owned();
    if !off.is_empty() {
        label += &format!(", with {} which it needs", off.join(", "));
    }
    ui.add_enabled(p.may_enable(), egui::Checkbox::new(&mut p.enable, label))
        .on_disabled_hover_text("It cannot run without the permissions it asks for.");
    let mut close = false;
    let mut install = false;
    ui.horizontal(|ui| {
        install = ui
            .add_enabled(!busy && p.may_install(), egui::Button::new("Install"))
            .on_hover_text("Installs exactly what is shown here, or nothing.")
            .clicked();
        close = ui.add_enabled(!busy, egui::Button::new("Cancel")).clicked();
    });
    (install, close)
}

/// The installed versions a registry withdrew, and the way around it.
fn withdrawn_ui(ui: &mut egui::Ui, m: &mut MarketUi, busy: bool, act: &mut Option<Act>) {
    let list = rows(&m.news["withdrawn"]).to_vec();
    for w in &list {
        let (id, version) = (text(&w["id"]), text(&w["version"]));
        let allowed = w["allowed"] == true;
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(
                RichText::new(format!(
                    "{} {version} was withdrawn by registry {}: {}",
                    text(&w["name"]),
                    text(&w["registry"]),
                    text(&w["reason"])
                ))
                .color(if allowed { AMBER } else { RED }),
            );
            ui.horizontal(|ui| {
                ui.label(if allowed {
                    "It may run anyway: you allowed this version."
                } else {
                    "It is stopped."
                });
                let sure = m.is_sure("withdrawn", &id);
                let label = match (allowed, sure) {
                    (true, _) => "Stop it",
                    (false, false) => "Run anyway",
                    (false, true) => "Really run a withdrawn version?",
                };
                if ui.add_enabled(!busy, egui::Button::new(label)).clicked()
                    && (allowed || m.twice("withdrawn", &id))
                {
                    *act = Some(Act::AllowWithdrawn(id.clone(), version.clone(), !allowed));
                }
            });
        });
        ui.add_space(z(6.0));
    }
}

/// The Update column: what the registries say about an installed one.
fn update_cell(
    ui: &mut egui::Ui,
    e: &pb::ExtensionInfo,
    listed: Option<&Value>,
    act: &mut Option<Act>,
) {
    let Some(x) = listed else {
        ui.label(RichText::new("not listed").weak())
            .on_hover_text("No registry of this project lists it from the same publisher.");
        return;
    };
    let i = &x["installed"];
    if let Some(why) = i["withdrawn"].as_str() {
        ui.label(RichText::new("withdrawn").color(RED))
            .on_hover_text(why);
    }
    if i["update"] == true {
        let v = text(&x["latest"]["version"]);
        if e.pinned {
            ui.label(format!("{v} (pinned)"));
        } else if ui
            .button(format!("{v}…"))
            .on_hover_text("Shows the new version. Installs nothing.")
            .clicked()
        {
            *act = Some(Act::Open(x.clone()));
        }
    } else if ui.link("up to date").clicked() {
        *act = Some(Act::Open(x.clone()));
    }
}

fn installed_actions(
    ui: &mut egui::Ui,
    m: &mut MarketUi,
    e: &pb::ExtensionInfo,
    busy: bool,
    act: &mut Option<Act>,
) {
    if super::ext_settings::button(ui, e) {
        *act = Some(Act::Settings(e.id.clone()));
    }
    let mut pin = e.pinned;
    if ui
        .add_enabled(!busy, egui::Checkbox::new(&mut pin, "Pin"))
        .on_hover_text("Keep it at this version: no other can be installed until it is unpinned.")
        .changed()
    {
        *act = Some(Act::Pin(e.id.clone(), pin));
    }
    if !e.previous_version.is_empty() {
        let sure = m.is_sure("back", &e.id);
        let label = if sure {
            format!("Really go back to {}?", e.previous_version)
        } else {
            format!("Go back to {}", e.previous_version)
        };
        if ui
            .add_enabled(!busy, egui::Button::new(label))
            .on_hover_text(
                "It gets the permissions granted now. Its stored data stays as this version left \
                 it.",
            )
            .clicked()
            && m.twice("back", &e.id)
        {
            *act = Some(Act::Back(e.id.clone(), e.previous_version.clone()));
        }
        if sure {
            ui.checkbox(&mut m.accept_publisher, "even from another publisher");
        }
    }
    let label = if m.is_sure("remove", &e.id) {
        "Really remove?"
    } else {
        "Remove"
    };
    if ui.add_enabled(!busy, egui::Button::new(label)).clicked() && m.twice("remove", &e.id) {
        *act = Some(Act::Uninstall(e.id.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(items: Value) -> Plan {
        let request = json!({ "id": "a", "registry": "lab", "version": "1.0.0" });
        Plan::new(request, json!({ "confirm": "c0ffee", "items": items }))
    }

    #[test]
    fn a_rating_reads_in_a_few_words() {
        assert_eq!(rating_line(&Value::Null), None);
        let r = |up, down| json!({ "up": up, "down": down, "reviews": 0 });
        assert_eq!(rating_line(&r(0, 0)).unwrap(), "no ratings yet");
        assert_eq!(rating_line(&r(3, 1)).unwrap(), "👍 3  👎 1");
    }

    #[test]
    fn an_install_names_the_review_and_grants_only_what_was_ticked() {
        let mut p = plan(json!([
            { "id": "dep", "permissions": [] },
            { "id": "a", "permissions": [{ "capability": "log", "granted": false }] },
        ]));
        assert!(p.may_install() && p.new_permissions() == 1);
        assert_eq!(
            p.install(),
            json!({
                "id": "a", "registry": "lab", "version": "1.0.0", "confirm": "c0ffee",
                "grant": false, "enable": false,
                "accept_publisher_change": false, "allow_downgrade": false,
            })
        );
        // Ticked, then the grant taken back: it stays off.
        p.enable = true;
        assert_eq!(p.install()["enable"], false);
        p.grant = true;
        assert_eq!(p.install()["enable"], true);
        assert!(!plan(json!([])).may_install());
    }

    #[test]
    fn every_refusal_in_a_plan_needs_its_own_confirmation() {
        let mut p = plan(json!([
            { "id": "dep", "refused": "older", "confirm": "downgrade" },
            { "id": "a", "refused": "other", "confirm": "publisher_change" },
        ]));
        p.items[0].confirmed = true;
        assert!(!p.may_install());
        assert_eq!(p.install()["accept_publisher_change"], false);
        p.items[1].confirmed = true;
        assert!(p.may_install());
        assert_eq!(p.install()["allow_downgrade"], true);
        // An untrusted publisher cannot be confirmed away.
        let mut p = plan(json!([{ "id": "a", "refused": "not trusted" }]));
        p.items[0].confirmed = true;
        assert!(!p.may_install());
    }

    #[test]
    fn a_registry_key_counts_only_for_what_was_asked() {
        let mut f = AddForm {
            name: "lab".into(),
            location: "/srv/lab".into(),
            shown: None,
        };
        assert_eq!(f.key(), None);
        f.shown = Some((f.request(), json!({ "registry": { "key": "ed25519:x" } })));
        assert_eq!(f.key(), Some("ed25519:x"));
        f.location = "/srv/other".into();
        assert_eq!(f.key(), None);
    }

    #[test]
    fn a_new_selection_drops_the_review() {
        let mut m = MarketUi::default();
        m.select(&json!({ "registry": "lab", "id": "a" }));
        m.plan = Some(plan(json!([{ "id": "a" }])));
        m.version = Some("1.0.0".into());
        m.select(&json!({ "registry": "lab", "id": "a" }));
        assert!(m.plan.is_some());
        m.select(&json!({ "registry": "other", "id": "a" }));
        assert!(m.plan.is_none() && m.version.is_none());
    }

    #[test]
    fn removing_takes_two_clicks_on_the_same_thing() {
        let mut m = MarketUi::default();
        assert!(!m.twice("remove", "a"));
        assert!(!m.twice("remove", "b"));
        assert!(!m.twice("back", "b"));
        assert!(m.twice("back", "b"));
        assert!(!m.twice("back", "b"));
    }

    #[test]
    fn updates_come_from_the_same_publisher_only() {
        let e = pb::ExtensionInfo {
            id: "a".into(),
            source: "lab".into(),
            ..Default::default()
        };
        let row = |registry: &str, same: bool, update: bool| {
            json!({ "registry": registry, "id": "a",
                "installed": { "version": "1.0.0", "same_publisher": same, "update": update } })
        };
        let mut m = MarketUi {
            mine: json!({ "extensions": [row("evil", false, true)] }),
            ..Default::default()
        };
        assert!(listing(&m.mine, &e).is_none());
        assert_eq!(m.updates(std::slice::from_ref(&e)), 0);
        assert_eq!(here(&row("evil", false, true)).unwrap().1, RED);
        // Where it came from goes first.
        m.mine = json!({ "extensions": [row("copy", true, false), row("lab", true, true)] });
        assert_eq!(listing(&m.mine, &e).unwrap()["registry"], "lab");
        assert_eq!(m.updates(&[e]), 1);
    }

    #[test]
    fn labels_say_what_changes() {
        let mut x = json!({ "versions": [{ "version": "2.0.0" }, { "version": "1.0.0" }] });
        assert_eq!(change_label(&x, "2.0.0"), "Review 2.0.0…");
        x["installed"] = json!({ "version": "1.0.0", "same_publisher": true });
        assert_eq!(change_label(&x, "2.0.0"), "Review update to 2.0.0…");
        x["installed"]["version"] = "2.0.0".into();
        assert_eq!(change_label(&x, "1.0.0"), "Review going back to 1.0.0…");
        x["installed"]["same_publisher"] = false.into();
        assert!(change_label(&x, "1.0.0").contains("replacing"));
        assert_eq!(day(&json!(0)), "-");
        assert_eq!(day(&json!(951_782_400_000_i64)), "2000-02-29");
        assert_eq!(day(&json!(1_798_675_200_000_i64)), "2026-12-31");
        assert_eq!(
            requires_lines(&json!({ "oxytalon": "0.8.0", "extensions": { "b": "1.0.0" } })),
            [
                "OxyTalon 0.8.0 or later",
                "the extension b, 1.0.0 or a later compatible version"
            ]
        );
    }
}
