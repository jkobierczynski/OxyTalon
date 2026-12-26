//! A script taken apart, in the JS Miner view: the modules of a bundle on
//! the left and the code of the chosen one beside them, with the strings of
//! obfuscated code decoded. The daemon does it (`UnpackJs`); this only asks
//! and shows.

use std::sync::mpsc::{Receiver, TryRecvError};

use eframe::egui::{self, RichText};
use serde::Deserialize;
use serde_json::{Value, json};

use super::jsminer::{cut, size_text};
use super::{AMBER, App, View};
use crate::editor::{ByteEditor, Panes};

/// Modules asked for at a time.
const PAGE: usize = 500;
/// Names listed of what a module requires and exports.
const NAMES: usize = 100;
/// Decoded strings asked for.
const STRINGS: usize = 2_000;
/// Bytes of a module's code shown at a time.
const CODE: usize = 256 * 1024;

type Answer = Receiver<Result<Value, String>>;

/// One part of the script, as `UnpackJs` lists it.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
struct Part {
    id: String,
    name: Option<String>,
    kind: String,
    requires: Vec<String>,
    exports: Vec<String>,
    hint: Option<String>,
    size: i64,
}

impl Part {
    /// What the list calls it: its source file, else its id.
    fn title(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }

    fn hover(&self) -> String {
        let mut t = vec![format!(
            "{} {}, {}",
            self.kind,
            self.id,
            size_text(self.size)
        )];
        t.extend(self.name.clone());
        t.extend(self.hint.clone());
        for (what, names) in [("requires", &self.requires), ("exports", &self.exports)] {
            if !names.is_empty() {
                t.push(format!("{what} {}", cut(&names.join(", "), 400)));
            }
        }
        t.join("\n")
    }
}

/// `UnpackJs`'s list of modules.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Listed {
    url: Option<String>,
    size: i64,
    format: Option<String>,
    total_modules: usize,
    matched_modules: usize,
    next_skip: Option<usize>,
    modules: Vec<Part>,
    decoded: usize,
    layers: usize,
    total_strings: usize,
    strings: Vec<String>,
    notes: Vec<String>,
}

impl Listed {
    fn summary(&self) -> String {
        let mut t = match &self.format {
            Some(f) => format!("{f} bundle, {} parts", self.total_modules),
            None => "not a bundle".to_string(),
        };
        if self.decoded > 0 {
            t += &format!(", {} obfuscated strings decoded", self.decoded);
        }
        if self.layers > 0 {
            t += &format!(", {} pieces of code kept in strings", self.layers);
        }
        if self.format.is_none() && self.decoded == 0 && self.layers == 0 {
            t += " and nothing is obfuscated: this is the script laid out";
        }
        t
    }
}

/// The script on view.
pub(super) struct Unpack {
    flow: i64,
    filter: String,
    /// The filter the list was asked with.
    asked: String,
    list: Option<Listed>,
    listing: Option<Answer>,
    selected: Option<String>,
    /// The lines on view: the first, how many, of how many, and where the
    /// next page starts.
    from: usize,
    lines: usize,
    total: usize,
    next: Option<usize>,
    reading: Option<Answer>,
    code: ByteEditor,
    show_strings: bool,
    error: Option<String>,
}

impl Unpack {
    fn new(flow: i64) -> Unpack {
        let mut code = ByteEditor::new("js-unpack-code", true).with_decoder_button();
        code.panes = Panes::Text;
        code.script = true;
        Unpack {
            flow,
            filter: String::new(),
            asked: String::new(),
            list: None,
            listing: None,
            selected: None,
            from: 1,
            lines: 0,
            total: 0,
            next: None,
            reading: None,
            code,
            show_strings: false,
            error: None,
        }
    }

    fn list_request(&self, skip: usize) -> Value {
        json!({
            "flow": self.flow, "contains": self.asked.trim(), "skip": skip,
            "limit": PAGE, "names": NAMES, "strings": STRINGS,
        })
    }

    fn code_request(&self, module: &str, from: usize) -> Value {
        json!({
            "flow": self.flow, "module": module, "from_line": from, "max_bytes": CODE,
        })
    }

    /// Take the daemon's list in; whether a module is to be shown now.
    fn listed(&mut self, v: Value) -> Option<String> {
        let mut new: Listed = serde_json::from_value(v).unwrap_or_default();
        // A search and a new script start without a list, so what is here is
        // the part before this one.
        if let Some(old) = &mut self.list {
            let mut all = std::mem::take(&mut old.modules);
            all.append(&mut new.modules);
            new.modules = all;
        }
        let shown = self.selected.is_some();
        // What a person looks for is seldom the bundler's own code.
        let first = new
            .modules
            .iter()
            .find(|m| m.kind != "runtime")
            .or(new.modules.first())
            .map(|m| m.id.clone());
        self.list = Some(new);
        first.filter(|_| !shown)
    }

    fn took_code(&mut self, v: &Value) {
        let n = |k: &str| v[k].as_u64().unwrap_or(0) as usize;
        self.from = n("from_line");
        self.lines = n("lines");
        self.total = n("total_lines");
        self.next = v["next_line"].as_u64().map(|n| n as usize);
        let text = v["text"].as_str().unwrap_or_default();
        self.code.set(text.as_bytes().to_vec());
    }
}

/// An answer, when it has come.
fn take(rx: &mut Option<Answer>) -> Option<Result<Value, String>> {
    let got = match rx.as_ref()?.try_recv() {
        Ok(r) => r,
        Err(TryRecvError::Empty) => return None,
        Err(TryRecvError::Disconnected) => Err("no answer from the daemon".into()),
    };
    *rx = None;
    Some(got)
}

impl App {
    /// Take a flow's script apart and show it.
    pub(super) fn unpack_flow(&mut self, id: i64) {
        let mut u = Unpack::new(id);
        u.listing = Some(self.backend.unpack_js(u.list_request(0)));
        self.unpack = Some(u);
        self.view = View::JsMiner;
    }

    fn poll_unpack(&mut self) {
        let Some(u) = &mut self.unpack else { return };
        if let Some(r) = take(&mut u.listing) {
            match r {
                Ok(v) => {
                    u.error = None;
                    if let Some(id) = u.listed(v) {
                        self.read_module(id, 1);
                    }
                }
                Err(e) => u.error = Some(e),
            }
        }
        let Some(u) = &mut self.unpack else { return };
        if let Some(r) = take(&mut u.reading) {
            match r {
                Ok(v) => {
                    u.error = None;
                    u.took_code(&v);
                }
                Err(e) => u.error = Some(e),
            }
        }
    }

    fn read_module(&mut self, id: String, from: usize) {
        if let Some(u) = &mut self.unpack {
            u.reading = Some(self.backend.unpack_js(u.code_request(&id, from)));
            u.selected = Some(id);
        }
    }

    /// The whole view while a script is on view.
    pub(super) fn unpack_view(&mut self, ui: &mut egui::Ui) {
        self.poll_unpack();
        let Some(u) = &mut self.unpack else { return };
        let (mut close, mut open_flow) = (false, false);
        ui.horizontal_wrapped(|ui| {
            close = ui
                .button("◀ Assets")
                .on_hover_text("Back to the scripts JS Miner analysed")
                .clicked();
            ui.heading("Unpacked");
            if ui
                .link(format!("#{}", u.flow))
                .on_hover_text("Show in History")
                .clicked()
            {
                open_flow = true;
            }
            if let Some(url) = u.list.as_ref().and_then(|l| l.url.as_ref()) {
                ui.label(RichText::new(cut(url, 120)).monospace())
                    .on_hover_text(url);
            }
        });
        if let Some(l) = &u.list {
            ui.horizontal_wrapped(|ui| {
                ui.label(l.summary());
                ui.label(RichText::new(size_text(l.size)).weak());
                if l.total_strings > 0 {
                    ui.toggle_value(
                        &mut u.show_strings,
                        format!("Decoded strings ({})", l.total_strings),
                    )
                    .on_hover_text("Every string that was decoded, once each");
                }
            });
            for n in &l.notes {
                ui.label(RichText::new(n).weak());
            }
        } else if u.error.is_none() {
            ui.label(RichText::new("taking the script apart…").weak());
        }
        if let Some(e) = &u.error {
            ui.colored_label(AMBER, e);
        }
        ui.separator();
        if close {
            self.unpack = None;
            return;
        }
        let mut pick = None;
        crate::panes::Pane::left("js-modules")
            .resizable(true)
            .default_size(360.0)
            .min_size(200.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                pick = self.unpack_modules(ui);
            });
        if let Some(id) = pick {
            self.read_module(id, 1);
        }
        let Some(u) = &mut self.unpack else { return };
        if u.show_strings {
            strings(ui, u);
        } else if let Some(from) = code(ui, u)
            && let Some(id) = u.selected.clone()
        {
            self.read_module(id, from);
        }
        if let Some(u) = &mut self.unpack
            && let Some((bytes, range)) = u.code.take_to_decoder()
        {
            let from = super::decoder::Source::Flow(u.flow);
            self.send_to_decoder(bytes, from, range);
        }
        if open_flow && let Some(id) = self.unpack.as_ref().map(|u| u.flow) {
            self.open_in_history(id);
        }
    }

    /// The modules; the one picked.
    fn unpack_modules(&mut self, ui: &mut egui::Ui) -> Option<String> {
        let u = self.unpack.as_mut()?;
        let mut ask = None;
        ui.horizontal(|ui| {
            ui.label("Find");
            let r = ui
                .add(
                    egui::TextEdit::singleline(&mut u.filter)
                        .hint_text("name or code, e.g. /api/")
                        .desired_width(f32::INFINITY),
                )
                .on_hover_text("Only modules with this text in their id, name or code");
            if r.lost_focus() && u.filter.trim() != u.asked.trim() {
                u.asked = u.filter.clone();
                u.list = None;
                ask = Some(0);
            }
        });
        let mut pick = None;
        if let Some(l) = &u.list {
            if !u.asked.trim().is_empty() {
                ui.label(
                    RichText::new(format!("{} of {}", l.matched_modules, l.total_modules)).weak(),
                );
            }
            let at = l
                .modules
                .iter()
                .position(|m| u.selected.as_deref() == Some(m.id.as_str()));
            let keys = crate::nav::ListNav::begin(ui, 0..l.modules.len(), at);
            pick = keys.pick.map(|i| l.modules[i].id.clone());
            egui::ScrollArea::vertical()
                .id_salt("js-modules")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (i, m) in l.modules.iter().enumerate() {
                        ui.horizontal(|ui| {
                            let r = ui
                                .selectable_label(
                                    at == Some(i),
                                    RichText::new(tail(m.title(), 44)).monospace().small(),
                                )
                                .on_hover_text(m.hover());
                            keys.row(i, &r);
                            if r.clicked() {
                                pick = Some(m.id.clone());
                            }
                            let mut about = size_text(m.size);
                            if m.kind != "module" {
                                about = format!("{}, {about}", m.kind);
                            }
                            ui.label(RichText::new(about).small().weak());
                        });
                    }
                    if let Some(next) = l.next_skip
                        && ui.button("More").clicked()
                    {
                        ask = Some(next);
                    }
                });
        }
        if let Some(skip) = ask {
            u.listing = Some(self.backend.unpack_js(u.list_request(skip)));
        }
        pick
    }
}

/// The end of a path says more than its start.
fn tail(s: &str, n: usize) -> String {
    let count = s.chars().count();
    if count <= n {
        return s.to_string();
    }
    let end: String = s.chars().skip(count - n).collect();
    format!("…{end}")
}

/// The chosen module's code; the line to go to, when a page is turned.
fn code(ui: &mut egui::Ui, u: &mut Unpack) -> Option<usize> {
    let id = u.selected.as_ref()?;
    let part = u
        .list
        .as_ref()
        .and_then(|l| l.modules.iter().find(|m| m.id == *id));
    let mut go = None;
    ui.horizontal_wrapped(|ui| {
        let title = part.map_or(id.as_str(), Part::title);
        ui.label(RichText::new(title).strong().monospace());
        if let Some(h) = part.and_then(|p| p.hint.as_ref()) {
            ui.label(RichText::new(cut(h, 80)).weak());
        }
        if ui
            .button("Copy code")
            .on_hover_text("The lines shown")
            .clicked()
        {
            let text = String::from_utf8_lossy(u.code.bytes()).into_owned();
            ui.ctx().copy_text(text);
        }
        if u.from > 1 || u.next.is_some() {
            if ui
                .add_enabled(u.from > 1, egui::Button::new("Start"))
                .clicked()
            {
                go = Some(1);
            }
            if ui
                .add_enabled(u.next.is_some(), egui::Button::new("Next lines"))
                .clicked()
            {
                go = u.next;
            }
            let last = u.from + u.lines.saturating_sub(1);
            ui.label(RichText::new(format!("lines {}-{last} of {}", u.from, u.total)).weak());
        }
    });
    if let Some(p) = part {
        for (what, names) in [("Requires", &p.requires), ("Exports", &p.exports)] {
            if !names.is_empty() {
                let all = names.join(", ");
                ui.label(RichText::new(format!("{what} {}", cut(&all, 160))).small())
                    .on_hover_text(all);
            }
        }
    }
    u.code.show(ui);
    go
}

fn strings(ui: &mut egui::Ui, u: &Unpack) {
    let Some(l) = &u.list else { return };
    ui.horizontal(|ui| {
        ui.label(RichText::new("Decoded strings").strong());
        if l.strings.len() < l.total_strings {
            ui.label(RichText::new(format!("the first {}", l.strings.len())).weak());
        }
        if ui.button("Copy all").clicked() {
            ui.ctx().copy_text(l.strings.join("\n"));
        }
    });
    let row = crate::panes::z(18.0);
    let area = egui::ScrollArea::both()
        .id_salt("js-strings")
        .auto_shrink([false, false]);
    area.show_rows(ui, row, l.strings.len(), |ui, rows| {
        for s in &l.strings[rows] {
            let r = ui
                .add(
                    egui::Label::new(RichText::new(cut(s, 200)).monospace())
                        .sense(egui::Sense::click()),
                )
                .on_hover_text("click to copy");
            if r.clicked() {
                ui.ctx().copy_text(s.clone());
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(ids: &[&str], next: Option<usize>) -> Value {
        let rows: Vec<Value> = ids
            .iter()
            .map(|id| {
                let kind = if *id == "runtime" {
                    "runtime"
                } else {
                    "module"
                };
                json!({ "id": id, "kind": kind, "size": 3 })
            })
            .collect();
        json!({
            "url": "https://a.test/x.js", "format": "webpack", "total_modules": 4,
            "matched_modules": 4, "modules": rows, "next_skip": next, "decoded": 2,
        })
    }

    #[test]
    fn a_list_shows_its_first_module_and_grows_by_pages() {
        let mut u = Unpack::new(7);
        assert_eq!(
            u.listed(page(&["runtime", "a"], Some(2))).as_deref(),
            Some("a")
        );
        u.selected = Some("a".into());
        assert_eq!(u.listed(page(&["b", "c"], None)), None);
        let l = u.list.as_ref().unwrap();
        let ids: Vec<&str> = l.modules.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["runtime", "a", "b", "c"]);
        assert_eq!(
            l.summary(),
            "webpack bundle, 4 parts, 2 obfuscated strings decoded"
        );
        // A search starts the list again and keeps the module on view.
        u.list = None;
        assert_eq!(u.listed(page(&["c"], None)), None);
        assert_eq!(u.list.as_ref().unwrap().modules.len(), 1);
    }

    #[test]
    fn code_comes_in_pages() {
        let mut u = Unpack::new(7);
        u.took_code(&json!({
            "text": "a();\n", "from_line": 3, "lines": 1, "total_lines": 9, "next_line": 4,
        }));
        assert_eq!((u.from, u.lines, u.total, u.next), (3, 1, 9, Some(4)));
        assert_eq!(u.code.bytes(), b"a();\n");
        let r = u.code_request("a", 4);
        assert_eq!((&r["flow"], &r["from_line"]), (&json!(7), &json!(4)));
    }

    #[test]
    fn long_paths_keep_their_end() {
        assert_eq!(tail("src/app.js", 20), "src/app.js");
        assert_eq!(tail("node_modules/x/app.js", 8), "…x/app.js");
    }
}
