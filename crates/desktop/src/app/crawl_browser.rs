//! The Crawler view's browser mode: crawl a single-page app in a headless
//! browser on the daemon's host (module `crawl.browser`). The form adds the
//! browser crawl's own limits and form values; a browser crawl's detail
//! shows its screens with the action path that reaches each one, the
//! endpoints found (those only scripts asked for marked dynamic) and what
//! the crawl left alone. The project's do-not-click list is edited here too.
//!
//! The daemon runs the browser behind a proxy listener of the job, so every
//! request it makes is scope-checked, counted against the request budget and
//! recorded as a flow (component `crawler`).

use egui::{Color32, RichText};
use oxytalon_api::pb;
use serde_json::Value;

use super::{AMBER, App, BLUE, RED};

/// What the detail of a browser crawl shows below its summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Tab {
    #[default]
    Requests,
    States,
    Endpoints,
    Skipped,
}

/// The browser crawl's own form fields (the shared ones, seeds, depth,
/// hosts, forms, rate, time and session, are the Crawler's).
pub(super) struct BrowserForm {
    pub(super) max_states: u64,
    pub(super) max_actions: u64,
    pub(super) max_requests: u64,
    /// `name=value` per line: values for fields whose name or id contains `name`.
    pub(super) form_values: String,
    pub(super) action_timeout_s: u64,
    pub(super) quiet_ms: u64,
    /// When out of actions, visit the GET endpoints JS Miner found.
    pub(super) js_seeds: bool,
    /// Let images, fonts and media load.
    pub(super) load_assets: bool,
    /// The do-not-click list as the daemon has it, once read.
    pub(super) settings: Option<pb::BrowserCrawlSettings>,
    /// The list being edited (one word or phrase per line).
    pub(super) dnc_text: String,
    pub(super) dnc_asked: bool,
    pub(super) tab: Tab,
    pub(super) dynamic_only: bool,
}

impl Default for BrowserForm {
    fn default() -> Self {
        BrowserForm {
            max_states: 300,
            max_actions: 40,
            max_requests: 2000,
            form_values: String::new(),
            action_timeout_s: 15,
            quiet_ms: 500,
            js_seeds: false,
            load_assets: false,
            settings: None,
            dnc_text: String::new(),
            dnc_asked: false,
            tab: Tab::Requests,
            dynamic_only: false,
        }
    }
}

/// `name=value` lines into form values (lines without `=` or a name dropped).
pub(super) fn form_values(text: &str) -> Vec<pb::CrawlFormValue> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(n, v)| (n.trim(), v.trim()))
        .filter(|(n, _)| !n.is_empty())
        .map(|(n, v)| pb::CrawlFormValue {
            name: n.to_lowercase(),
            value: v.to_string(),
        })
        .collect()
}

/// The words of the do-not-click editor: one per line, trimmed, lower case,
/// empty lines dropped.
pub(super) fn dnc_words(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty())
        .collect()
}

/// One step of an action path, as a line.
pub(super) fn step_text(a: &Value) -> String {
    let s = |k: &str| a[k].as_str().unwrap_or("").to_string();
    match a["op"].as_str().unwrap_or("") {
        "navigate" => format!("open {}", s("url")),
        "click" => {
            let text = s("text");
            if text.is_empty() {
                format!("click {}", s("selector"))
            } else {
                format!("click \"{}\"  ({})", clip(&text, 48), s("selector"))
            }
        }
        "submit" => {
            let fields: Vec<String> = a["fills"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| f["name"].as_str().or(f["selector"].as_str()))
                .map(str::to_string)
                .collect();
            format!(
                "submit {}{}",
                s("form"),
                if fields.is_empty() {
                    String::new()
                } else {
                    format!(" with {}", fields.join(", "))
                }
            )
        }
        other => other.to_string(),
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// An endpoint row of a browser crawl's summary.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct EndpointRow {
    pub method: String,
    pub url: String,
    pub kinds: String,
    pub params: String,
    pub count: u64,
    pub dynamic: bool,
    pub example: String,
}

pub(super) fn endpoint_rows(summary: &Value, dynamic_only: bool) -> Vec<EndpointRow> {
    let join = |v: &Value| {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    summary["endpoint_list"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| EndpointRow {
            method: e["method"].as_str().unwrap_or("").to_string(),
            url: format!(
                "{}{}",
                e["origin"].as_str().unwrap_or(""),
                e["route"].as_str().unwrap_or("")
            ),
            kinds: join(&e["kinds"]),
            params: join(&e["params"]),
            count: e["count"].as_u64().unwrap_or(0),
            dynamic: e["dynamic"].as_bool().unwrap_or(false),
            example: e["example"].as_str().unwrap_or("").to_string(),
        })
        .filter(|r| !dynamic_only || r.dynamic)
        .collect()
}

/// The summary line of a browser crawl.
pub(super) fn summary_line(s: &Value) -> String {
    let n = |k: &str| s[k].as_u64().unwrap_or(0);
    format!(
        "{} screen(s) · {} endpoint(s), {} dynamic · {} of {} request(s) · {} refused by scope · {} action(s) run, {} failed, {} left · {} element(s) left alone",
        n("states"),
        n("endpoints"),
        n("dynamic_endpoints"),
        n("requests"),
        n("budget"),
        n("refused"),
        n("actions_run"),
        n("actions_failed"),
        n("actions_left"),
        n("skipped"),
    )
}

/// How often a browser crawl logged its session profile in again
/// (`None`: never, and nothing failed).
pub(super) fn relogin_line(s: &Value) -> Option<String> {
    let n = |k: &str| s[k].as_u64().unwrap_or(0);
    let (ok, failed) = (n("relogins"), n("relogin_failures"));
    if ok == 0 && failed == 0 && n("relogin_requests") == 0 {
        return None;
    }
    let mut line = format!(
        "logged in again {ok} time(s) ({} request(s))",
        n("relogin_requests")
    );
    if failed > 0 {
        line.push_str(&format!(", {failed} attempt(s) failed"));
    }
    Some(line)
}

impl BrowserForm {
    /// The do-not-click list. A changed text stays, unless it was saved.
    fn take(&mut self, s: pb::BrowserCrawlSettings) {
        let keep = self.list_unsaved() && dnc_words(&self.dnc_text) != s.do_not_click;
        if !keep {
            self.dnc_text = s.do_not_click.join("\n");
        }
        self.settings = Some(s);
    }

    pub(super) fn list_unsaved(&self) -> bool {
        self.settings
            .as_ref()
            .is_some_and(|s| dnc_words(&self.dnc_text) != s.do_not_click)
    }

    pub(super) fn drop_edits(&mut self) {
        if let Some(s) = &self.settings {
            self.dnc_text = s.do_not_click.join("\n");
        }
    }
}

impl App {
    /// The browser crawl's part of the form.
    pub(super) fn crawl_browser_form(&mut self, ui: &mut egui::Ui) {
        if !self.crawl.b.dnc_asked && self.backend.is_connected() {
            self.crawl.b.dnc_asked = true;
            self.backend.browser_crawl_settings();
        }
        let b = &mut self.crawl.b;
        egui::Grid::new("crawl-browser-grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Max screens").on_hover_text(
                    "Distinct screens (states) to find at most; a screen is a route plus the page's structure",
                );
                ui.add(egui::DragValue::new(&mut b.max_states).range(1..=5000));
                ui.end_row();
                ui.label("Actions per screen")
                    .on_hover_text("Clicks, links and forms queued per screen at most");
                ui.add(egui::DragValue::new(&mut b.max_actions).range(1..=1000));
                ui.end_row();
                ui.label("Max requests").on_hover_text(
                    "Requests the browser may make, all actions together; the crawl stops when it is used",
                );
                ui.add(egui::DragValue::new(&mut b.max_requests).range(1..=100_000));
                ui.end_row();
                ui.label("Action timeout")
                    .on_hover_text("Longest one action may take");
                ui.add(
                    egui::DragValue::new(&mut b.action_timeout_s)
                        .range(1..=600)
                        .suffix(" s"),
                );
                ui.end_row();
                ui.label("Quiet time").on_hover_text(
                    "How long the network must be quiet after an action before the page is read",
                );
                ui.add(
                    egui::DragValue::new(&mut b.quiet_ms)
                        .range(50..=30_000)
                        .suffix(" ms"),
                );
                ui.end_row();
            });
        ui.checkbox(&mut b.js_seeds, "Also visit endpoints JS Miner found")
            .on_hover_text(
                "When the crawl runs out of actions, visit the GET endpoints JS Miner found in \
                 the scripts this crawl captured (needs the JS Miner module)",
            );
        ui.checkbox(&mut b.load_assets, "Load images, fonts and media")
            .on_hover_text("Off: they are blocked in the browser, sparing the request budget");
        ui.label("Form values, name=value per line").on_hover_text(
            "Used for fields whose name or id contains the name, before the built-in guesses. \
             Only the names are audited.",
        );
        ui.add(
            egui::TextEdit::multiline(&mut b.form_values)
                .hint_text("email=tester@example.test")
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        let mut save = None;
        egui::CollapsingHeader::new("Do-not-click list")
            .id_salt("crawl-dnc")
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "Elements, links and forms whose text, id, name or link holds one of \
                         these as a whole word are never clicked or submitted, in every browser \
                         crawl of this project.",
                    )
                    .weak(),
                );
                let Some(now) = &b.settings else {
                    ui.spinner();
                    return;
                };
                ui.add(
                    egui::TextEdit::multiline(&mut b.dnc_text)
                        .id_salt("crawl-dnc-text")
                        .desired_rows(6)
                        .desired_width(f32::INFINITY),
                );
                let words = dnc_words(&b.dnc_text);
                let changed = words != now.do_not_click;
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(changed, egui::Button::new("Save list"))
                        .clicked()
                    {
                        save = Some(Some(words));
                    }
                    if ui
                        .add_enabled(changed, egui::Button::new("Revert"))
                        .clicked()
                    {
                        b.dnc_text = now.do_not_click.join("\n");
                    }
                    if ui
                        .button("Defaults")
                        .on_hover_text("Go back to the built-in list")
                        .clicked()
                    {
                        b.dnc_text = now.default_do_not_click.join("\n");
                        save = Some(None);
                    }
                    ui.label(RichText::new(format!("{} word(s)", now.do_not_click.len())).weak());
                });
            });
        if let Some(words) = save {
            self.backend.set_browser_crawl_settings(words);
        }
    }

    pub(super) fn browser_crawl_settings_reply(&mut self, s: pb::BrowserCrawlSettings) {
        self.crawl.b.take(s);
    }

    /// The summary and tabs of a browser crawl; returns whether the request
    /// rows are to be drawn below.
    pub(super) fn crawl_browser_detail(&mut self, ui: &mut egui::Ui, summary: &Value) -> bool {
        if summary.is_null() {
            ui.label(RichText::new("Starting the browser…").weak());
        } else {
            ui.label(summary_line(summary));
            if let Some(b) = summary["browser"].as_str() {
                ui.label(RichText::new(format!("browser: {b}")).weak());
            }
            if let Some(why) = summary["stopped"].as_str() {
                ui.label(RichText::new(format!("stopped: {why}")).color(AMBER));
            }
            if let Some(line) = relogin_line(summary) {
                let notes: Vec<&str> = summary["relogin_notes"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let r = ui.label(RichText::new(line).weak());
                if !notes.is_empty() {
                    r.on_hover_text(notes.join("\n"));
                }
            }
        }
        let b = &mut self.crawl.b;
        ui.horizontal(|ui| {
            ui.selectable_value(&mut b.tab, Tab::Requests, "Requests");
            ui.selectable_value(&mut b.tab, Tab::States, "Screens");
            ui.selectable_value(&mut b.tab, Tab::Endpoints, "Endpoints");
            ui.selectable_value(&mut b.tab, Tab::Skipped, "Left alone");
        });
        ui.separator();
        match b.tab {
            Tab::Requests => true,
            Tab::States => {
                states_ui(ui, summary);
                false
            }
            Tab::Endpoints => {
                ui.checkbox(&mut b.dynamic_only, "Only dynamic endpoints")
                    .on_hover_text("Only scripts asked for them: no link or form points to them");
                endpoints_ui(ui, summary, b.dynamic_only);
                false
            }
            Tab::Skipped => {
                skipped_ui(ui, summary);
                false
            }
        }
    }
}

fn states_ui(ui: &mut egui::Ui, summary: &Value) {
    let states = summary["state_list"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if states.is_empty() {
        ui.label(RichText::new("No screens yet.").weak());
        return;
    }
    ui.label(
        RichText::new(
            "Each screen with the actions that reach it from a fresh page: replaying them \
             reproduces it.",
        )
        .weak(),
    );
    egui::ScrollArea::vertical()
        .id_salt("crawl-states")
        .auto_shrink(false)
        .show(ui, |ui| {
            for st in &states {
                let title = st["title"].as_str().unwrap_or("");
                let head = format!(
                    "#{}  depth {}  {}  {}",
                    st["id"],
                    st["depth"],
                    clip(title, 40),
                    st["url"].as_str().unwrap_or("")
                );
                egui::CollapsingHeader::new(RichText::new(head).monospace())
                    .id_salt(("crawl-state", st["id"].as_u64()))
                    .show(ui, |ui| {
                        for (i, a) in st["path"].as_array().into_iter().flatten().enumerate() {
                            ui.label(
                                RichText::new(format!("{:>3}. {}", i + 1, step_text(a)))
                                    .monospace(),
                            );
                        }
                        if let Some(k) = st["key"].as_str() {
                            ui.label(RichText::new(format!("key {k}")).weak().small());
                        }
                    });
            }
        });
}

fn endpoints_ui(ui: &mut egui::Ui, summary: &Value, dynamic_only: bool) {
    let rows = endpoint_rows(summary, dynamic_only);
    if rows.is_empty() {
        ui.label(RichText::new("No endpoints.").weak());
        return;
    }
    egui::ScrollArea::both()
        .id_salt("crawl-endpoints")
        .auto_shrink(false)
        .show(ui, |ui| {
            egui::Grid::new("crawl-endpoints-grid")
                .num_columns(5)
                .striped(true)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    for h in ["METHOD", "ENDPOINT", "SEEN", "KIND", "PARAMETERS"] {
                        ui.label(RichText::new(h).monospace().strong());
                    }
                    ui.end_row();
                    for r in rows {
                        ui.label(RichText::new(&r.method).monospace());
                        let url = RichText::new(&r.url).monospace();
                        let url = if r.dynamic { url.color(BLUE) } else { url };
                        ui.label(url).on_hover_text(format!(
                            "{}{}",
                            r.example,
                            if r.dynamic {
                                "\ndynamic: only scripts asked for it"
                            } else {
                                ""
                            }
                        ));
                        ui.label(RichText::new(r.count.to_string()).monospace());
                        ui.label(RichText::new(&r.kinds).monospace());
                        ui.label(RichText::new(&r.params).monospace());
                        ui.end_row();
                    }
                });
        });
}

fn skipped_ui(ui: &mut egui::Ui, summary: &Value) {
    let skipped = summary["skipped_list"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let failed = summary["failed_list"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    egui::ScrollArea::vertical()
        .id_salt("crawl-skipped")
        .auto_shrink(false)
        .show(ui, |ui| {
            ui.label(RichText::new("Not clicked or submitted").strong());
            if skipped.is_empty() {
                ui.label(RichText::new("nothing").weak());
            }
            for s in &skipped {
                ui.label(
                    RichText::new(format!(
                        "screen #{}  {}  — {}",
                        s["state"],
                        s["what"].as_str().unwrap_or(""),
                        s["reason"].as_str().unwrap_or("")
                    ))
                    .monospace(),
                );
            }
            ui.add_space(8.0);
            ui.label(RichText::new("Failed actions").strong());
            if failed.is_empty() {
                ui.label(RichText::new("none").weak());
            }
            for f in &failed {
                ui.label(
                    RichText::new(format!(
                        "{}  — {}",
                        f["action"].as_str().unwrap_or(""),
                        f["reason"].as_str().unwrap_or("")
                    ))
                    .monospace()
                    .color(RED),
                );
            }
        });
}

/// Colour of a browser crawl in the job list.
pub(super) fn kind_tag(kind: &str) -> Option<(&'static str, Color32)> {
    (kind == "browser_crawl").then_some(("browser ", BLUE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn form_values_and_words_are_cleaned() {
        let v = form_values("Email = a@b.test\nno equals\n=x\npin=1234");
        assert_eq!(v.len(), 2);
        assert_eq!(
            (v[0].name.as_str(), v[0].value.as_str()),
            ("email", "a@b.test")
        );
        assert_eq!((v[1].name.as_str(), v[1].value.as_str()), ("pin", "1234"));
        assert_eq!(
            dnc_words(" Logout\n\nDelete account \n"),
            ["logout", "delete account"]
        );
    }

    #[test]
    fn steps_read_as_lines() {
        assert_eq!(
            step_text(&json!({"op": "navigate", "url": "https://a.test/"})),
            "open https://a.test/"
        );
        assert_eq!(
            step_text(&json!({"op": "click", "selector": "#go", "text": "Reports"})),
            "click \"Reports\"  (#go)"
        );
        assert_eq!(
            step_text(&json!({"op": "submit", "form": "#s", "fills": [{"name": "q"}]})),
            "submit #s with q"
        );
    }

    #[test]
    fn endpoints_from_the_summary() {
        let s = json!({"endpoint_list": [
            {"method": "GET", "origin": "https://a.test", "route": "/api/reports/{id}",
             "example": "https://a.test/api/reports/7", "kinds": ["fetch"], "params": ["full"],
             "count": 3, "dynamic": true},
            {"method": "GET", "origin": "https://a.test", "route": "/about",
             "example": "https://a.test/about", "kinds": ["document"], "params": [],
             "count": 1, "dynamic": false}
        ], "states": 2, "endpoints": 2, "dynamic_endpoints": 1, "requests": 9, "budget": 100});
        let all = endpoint_rows(&s, false);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].url, "https://a.test/api/reports/{id}");
        assert_eq!(
            (all[0].kinds.as_str(), all[0].params.as_str()),
            ("fetch", "full")
        );
        let dynamic = endpoint_rows(&s, true);
        assert_eq!(dynamic.len(), 1);
        assert!(dynamic[0].dynamic);
        assert!(summary_line(&s).starts_with("2 screen(s) · 2 endpoint(s), 1 dynamic · 9 of 100"));
        assert_eq!(relogin_line(&s), None);
        let r = serde_json::json!({ "relogins": 2, "relogin_failures": 1, "relogin_requests": 5 });
        assert_eq!(
            relogin_line(&r).unwrap(),
            "logged in again 2 time(s) (5 request(s)), 1 attempt(s) failed"
        );
    }
}
