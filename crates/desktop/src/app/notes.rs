//! The Notes view (the project's notebook), the line of notes that flows,
//! Replay sessions and findings carry, and Replay's collections. What a
//! note's text means is in `crate::notebook`.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError};

use egui::{Key, RichText};
use oxytalon_api::pb;
use serde_json::{Value, json};

use super::collaborator::clock;
use super::note_pictures::{Into, Pictures, code_block, field};
use super::organizer::highlight_color;
use super::{AMBER, App, RED, View};
use crate::client::{Backend, NotesCall};
use crate::notebook::{Block, Inline, Ref, Text, blocks, grouped};
use crate::panes::z;

type Answer<T> = Receiver<Result<T, String>>;

/// Typing that stopped this long ago is saved.
const IDLE_S: f64 = 5.0;
/// Notes named on a flow's line; the rest are counted.
const NAMED: usize = 3;

/// A note in the list.
#[derive(Debug, Clone, PartialEq)]
struct Row {
    id: i64,
    title: String,
    folder: String,
    excerpt: String,
}

fn text(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn rows(list: &Value) -> Vec<Row> {
    list["notes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|n| Row {
            id: n["id"].as_i64().unwrap_or_default(),
            title: text(n, "title"),
            folder: text(n, "folder"),
            excerpt: text(n, "excerpt"),
        })
        .collect()
}

fn text_of(note: &Value) -> Text {
    Text {
        title: text(note, "title"),
        folder: text(note, "folder"),
        body: text(note, "body"),
    }
}

/// The note in the editor.
#[derive(Default)]
pub(super) struct Open {
    /// `None`: not saved yet.
    pub(super) id: Option<i64>,
    revision: i64,
    /// As the daemon has it.
    base: Text,
    pub(super) mine: Text,
    /// When it was last typed in.
    pub(super) touched: f64,
    pub(super) reading: bool,
    /// What each reference stands for; `None`: it is gone.
    refs: HashMap<(String, i64), Option<String>>,
    mentioned_by: Vec<Row>,
    changed: String,
    /// The daemon's text and revision, when both sides changed the same.
    theirs: Option<(Text, i64)>,
    /// Why the last save failed: nothing is saved by itself until the
    /// person saves again.
    error: Option<String>,
}

impl Open {
    fn is_modified(&self) -> bool {
        self.mine != self.base
    }

    /// Whether it may be saved without being asked to.
    fn saves_itself(&self) -> bool {
        self.is_modified() && self.theirs.is_none() && self.error.is_none()
    }

    /// The `SaveNote` for the changes.
    fn request(&self) -> Value {
        let (m, b) = (&self.mine, &self.base);
        let Some(id) = self.id else {
            return json!({ "title": m.title, "folder": m.folder, "body": m.body });
        };
        let mut r = json!({ "id": id, "revision": self.revision });
        for (key, mine, base) in [
            ("title", &m.title, &b.title),
            ("folder", &m.folder, &b.folder),
            ("body", &m.body, &b.body),
        ] {
            if mine != base {
                r[key] = json!(mine);
            }
        }
        r
    }

    /// The note as the daemon has it now.
    fn arrived(&mut self, note: &Value) {
        let revision = note["revision"].as_i64().unwrap_or_default();
        if revision < self.revision {
            return;
        }
        self.changed = format!(
            "changed {} by {}",
            clock(note["updated_ms"].as_i64().unwrap_or_default()),
            text(note, "updated_by"),
        );
        self.refs = note["refs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let at = (text(r, "kind"), r["id"].as_i64().unwrap_or_default());
                (at, r["title"].as_str().map(str::to_string))
            })
            .collect();
        self.mentioned_by = rows(&json!({ "notes": note["mentioned_by"] }));
        let theirs = text_of(note);
        if theirs == self.base {
            self.revision = revision;
            return;
        }
        match self.mine.onto(&self.base, &theirs) {
            Some(both) => {
                self.mine = both;
                self.base = theirs;
                self.revision = revision;
                self.theirs = None;
                self.error = None;
            }
            None => self.theirs = Some((theirs, revision)),
        }
    }

    /// A save of `sent` succeeded; typing may have gone on since.
    fn saved(&mut self, sent: Text, note: &Value) {
        let now = text_of(note);
        // The daemon trims, and names a note without a title.
        if self.mine.title == sent.title {
            self.mine.title.clone_from(&now.title);
        }
        if self.mine.folder == sent.folder {
            self.mine.folder.clone_from(&now.folder);
        }
        if self.mine.body == sent.body {
            self.mine.body.clone_from(&now.body);
        }
        self.base = now;
        self.id = note["id"].as_i64();
        self.revision = note["revision"].as_i64().unwrap_or_default();
        self.error = None;
    }

    /// End a conflict: keep one of the two texts.
    fn settle(&mut self, keep_mine: bool) {
        if let Some((theirs, revision)) = self.theirs.take() {
            if !keep_mine {
                self.mine.clone_from(&theirs);
            }
            self.base = theirs;
            self.revision = revision;
            self.error = None;
        }
    }
}

/// What to show once the open note is saved.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Next {
    Note(i64),
    New,
}

/// "Add to note…"
pub(super) struct AddForm {
    about: Vec<Ref>,
    /// The part of the message that was selected, as a code block.
    quote: Option<String>,
    with_quote: bool,
    /// `None`: a new note.
    to: Option<i64>,
    title: String,
    folder: String,
    pub(super) text: String,
    find: String,
    focus: bool,
    error: Option<String>,
    rx: Option<Answer<Value>>,
}

impl AddForm {
    /// What goes into the note.
    fn body(&self) -> String {
        let refs: Vec<String> = self.about.iter().map(|r| r.markup()).collect();
        let mut out = match (refs.as_slice(), self.text.trim()) {
            (one, "") => one.join(" "),
            ([one], t) => format!("{one} {t}"),
            (many, t) => format!("{t}\n\n{}", many.join(" ")),
        };
        if let Some(q) = self.quote.as_ref().filter(|_| self.with_quote) {
            out.push_str("\n\n");
            out.push_str(q);
        }
        out
    }

    fn request(&self) -> Value {
        match self.to {
            Some(id) => json!({ "id": id, "append": self.body() }),
            None => json!({
                "title": self.title,
                "folder": self.folder,
                "body": self.body(),
            }),
        }
    }
}

/// A collection's name being typed.
struct CollectForm {
    /// These sessions, or (`from`) a whole collection under a new name.
    sessions: Vec<i64>,
    from: Option<String>,
    name: String,
    focus: bool,
}

struct ExportForm {
    folder: String,
    path: String,
    credentials: bool,
}

/// What is asked once per thing shown: its marks (a flow's) and its notes.
#[derive(Default)]
struct About {
    marks: Option<pb::FlowSummary>,
    notes: Vec<Row>,
}

#[derive(Default)]
pub(super) struct NotesUi {
    list: Vec<Row>,
    folders: Vec<String>,
    /// Folders that are folded, and Replay's collections.
    folded: BTreeSet<String>,
    pub(super) folded_collections: BTreeSet<String>,
    find: String,
    /// The list is to be asked for (again).
    stale: bool,
    asked: bool,
    list_rx: Option<Answer<Value>>,
    list_error: Option<String>,
    pub(super) open: Option<Open>,
    pub(super) pictures: Pictures,
    /// The text fields a paste goes to, once they were drawn.
    pub(super) body_field: Option<egui::Id>,
    pub(super) form_field: Option<egui::Id>,
    /// Bring the end of the note into view: something was added there.
    pub(super) to_end: bool,
    /// Why the last picture pasted was not kept.
    pub(super) paste_error: Option<String>,
    next: Option<Next>,
    focus: bool,
    get_rx: Option<(i64, Answer<Value>)>,
    save_rx: Option<(Text, Answer<Value>)>,
    delete: Option<(i64, String)>,
    delete_rx: Option<(i64, Answer<Value>)>,
    export: Option<ExportForm>,
    export_rx: Option<(PathBuf, Answer<Value>)>,
    pub(super) add: Option<AddForm>,
    /// Where the last addition went, offered first.
    last: Option<i64>,
    about: HashMap<Ref, About>,
    about_rx: Option<(Ref, Answer<AboutReply>)>,
    collect: Option<CollectForm>,
    move_rx: Option<Answer<Value>>,
    /// A session's note being typed.
    session_note: Option<(i64, String)>,
}

fn take<T>(rx: &mut Option<Answer<T>>) -> Option<Result<T, String>> {
    match rx.as_ref()?.try_recv() {
        Err(TryRecvError::Empty) => None,
        Ok(r) => {
            *rx = None;
            Some(r)
        }
        Err(TryRecvError::Disconnected) => {
            *rx = None;
            Some(Err("the call was dropped".into()))
        }
    }
}

impl NotesUi {
    /// Whether a dialog of the Notes view is open.
    pub(super) fn has_dialog(&self) -> bool {
        self.delete.is_some() || self.export.is_some() || self.collect.is_some()
    }
}

/// A flow's marks, for a flow, and the notes that mention the thing.
type AboutReply = (Option<pb::FlowSummary>, Value);

fn take_for<K, T>(rx: &mut Option<(K, Answer<T>)>) -> Option<(K, Result<T, String>)> {
    let r = match rx.as_ref()?.1.try_recv() {
        Err(TryRecvError::Empty) => return None,
        Ok(r) => r,
        Err(TryRecvError::Disconnected) => Err("the call was dropped".into()),
    };
    rx.take().map(|(k, _)| (k, r))
}

/// A link in its own colour. A theme that sets the text colour would draw
/// it like the words around it.
fn link_text(ui: &egui::Ui, text: &str) -> RichText {
    RichText::new(text).color(ui.visuals().hyperlink_color)
}

/// A text field for a folder or collection with the names in use.
fn name_field(ui: &mut egui::Ui, value: &mut String, names: &[String], hint: &str, width: f32) {
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(z(width)),
    );
    ui.menu_button("▾", |ui| {
        if names.is_empty() {
            ui.label(RichText::new("None yet").weak());
        }
        for n in names {
            if ui.button(n).clicked() {
                value.clone_from(n);
                ui.close();
            }
        }
    });
}

impl App {
    pub(super) fn notes_reset(&mut self) {
        self.notes = NotesUi::default();
    }

    /// A note changed, here or elsewhere.
    pub(super) fn notes_changed(&mut self) {
        let n = &mut self.notes;
        n.stale = true;
        n.about.clear();
        n.about_rx = None;
        if let Some(id) = n.open.as_ref().and_then(|o| o.id) {
            self.notes_get(id);
        }
    }

    /// Flows were highlighted or commented on.
    pub(super) fn notes_flows_marked(&mut self) {
        self.notes.about.clear();
        self.notes.about_rx = None;
    }

    fn notes_get(&mut self, id: i64) {
        self.notes.get_rx = Some((
            id,
            self.backend.notes_json(NotesCall::Get, json!({ "id": id })),
        ));
    }

    /// Show a note, after what is being written is saved.
    pub(super) fn open_note(&mut self, id: i64) {
        self.view = View::Notes;
        if self.notes.open.as_ref().and_then(|o| o.id) != Some(id) {
            self.notes.next = Some(Next::Note(id));
        }
    }

    pub(super) fn new_note(&mut self) {
        self.view = View::Notes;
        self.notes.next = Some(Next::New);
    }

    pub(super) fn save_note(&mut self) {
        let n = &mut self.notes;
        let Some(o) = &mut n.open else { return };
        if n.save_rx.is_some() || o.theirs.is_some() || !o.is_modified() {
            return;
        }
        o.error = None;
        let (sent, req) = (o.mine.clone(), o.request());
        n.save_rx = Some((sent, self.backend.notes_json(NotesCall::Save, req)));
    }

    fn open_ref(&mut self, r: Ref) {
        match r.kind {
            "flow" => self.open_in_history(r.id),
            "replay" => {
                self.view = View::Replay;
                self.select_session(r.id);
            }
            "finding" => {
                self.view = View::Findings;
                self.findings_select(r.id);
            }
            _ => self.open_note(r.id),
        }
    }

    pub(super) fn notes_tick(&mut self, ctx: &egui::Context) {
        if !self.backend.is_connected() {
            return;
        }
        self.notes_paste(ctx);
        self.notes_pictures_tick(ctx);
        let now = ctx.input(|i| i.time);
        if let Some(r) = take(&mut self.notes.list_rx) {
            match r {
                Ok(v) => {
                    self.notes.list = rows(&v);
                    self.notes.folders =
                        serde_json::from_value(v["folders"].clone()).unwrap_or_default();
                    self.notes.list_error = None;
                }
                Err(e) => self.notes.list_error = Some(e),
            }
        }
        // Asked for when something shows it.
        let shown = self.view == View::Notes || self.notes.add.is_some();
        let n = &mut self.notes;
        if shown && n.list_rx.is_none() && (n.stale || !n.asked) {
            (n.stale, n.asked) = (false, true);
            let find = if n.add.is_some() { "" } else { n.find.trim() };
            n.list_rx = Some(
                self.backend
                    .notes_json(NotesCall::List, json!({ "text": find })),
            );
        }
        if let Some((sent, r)) = take_for(&mut self.notes.save_rx)
            && let Some(o) = &mut self.notes.open
        {
            match r {
                Ok(v) => {
                    o.saved(sent, &v);
                    let id = o.id;
                    self.notes.stale = true;
                    if let Some(id) = id {
                        self.notes_get(id);
                    }
                }
                Err(e) => {
                    let id = o.id.filter(|_| e.starts_with("conflict"));
                    // Read again, a conflict may turn out to be none.
                    o.error = Some(e);
                    self.notes.next = None;
                    if let Some(id) = id {
                        self.notes_get(id);
                    }
                }
            }
        }
        // While a save is under way the answer to it comes first.
        if self.notes.save_rx.is_none()
            && let Some((id, r)) = take_for(&mut self.notes.get_rx)
        {
            self.note_arrived(id, r);
        }
        if let Some(o) = &self.notes.open
            && o.saves_itself()
        {
            let wait = o.touched + IDLE_S - now;
            if self.view != View::Notes || self.notes.next.is_some() || wait <= 0.0 {
                self.save_note();
            } else {
                ctx.request_repaint_after(std::time::Duration::from_secs_f64(wait));
            }
        }
        self.notes_next(now);
        if let Some((id, r)) = take_for(&mut self.notes.delete_rx) {
            match r {
                Ok(_) => {
                    if self.notes.open.as_ref().and_then(|o| o.id) == Some(id) {
                        self.notes.open = None;
                        self.notes.get_rx = None;
                    }
                    self.notes.stale = true;
                }
                Err(e) => self.log.info(format!("the note is not deleted: {e}")),
            }
        }
        if let Some((path, r)) = take_for(&mut self.notes.export_rx) {
            self.log.info(match r {
                Ok(v) => {
                    let pictures = match v["directory"].as_str() {
                        Some(d) => format!(", {} pictures to {d}", v["pictures"]),
                        None => String::new(),
                    };
                    format!(
                        "{} notes written to {}{pictures}{}",
                        v["notes"],
                        path.display(),
                        super::hidden::said_json(&v)
                    )
                }
                Err(e) => format!("no notes written to {}: {e}", path.display()),
            });
        }
        if let Some((r, answer)) = take_for(&mut self.notes.about_rx) {
            let (marks, list) = answer.unwrap_or_default();
            self.notes.about.insert(
                r,
                About {
                    marks,
                    notes: rows(&list),
                },
            );
        }
        if let Some(r) = take(&mut self.notes.move_rx) {
            if let Err(e) = r {
                self.log.info(format!("the sessions are not moved: {e}"));
            }
            self.backend.list_replay();
        }
        // A session's note is saved when the person leaves it.
        if let Some((id, _)) = &self.notes.session_note
            && (self.view != View::Replay || self.replay_selected != Some(*id))
        {
            self.save_session_note();
        }
    }

    fn note_arrived(&mut self, id: i64, r: Result<Value, String>) {
        let n = &mut self.notes;
        match r {
            Ok(v) => match &mut n.open {
                Some(o) if o.id == Some(id) => o.arrived(&v),
                _ => {
                    let mut o = Open {
                        id: Some(id),
                        reading: true,
                        ..Open::default()
                    };
                    o.arrived(&v);
                    n.open = Some(o);
                }
            },
            Err(e) => match &mut n.open {
                Some(o) if o.id == Some(id) && e.starts_with("not_found") => {
                    if o.is_modified() {
                        o.id = None;
                        o.base = Text::default();
                        o.theirs = None;
                        o.error = Some(
                            "This note was deleted elsewhere. Save writes it as a new one.".into(),
                        );
                    } else {
                        n.open = None;
                    }
                }
                _ => self.log.info(format!("note #{id}: {e}")),
            },
        }
    }

    /// Go to the note asked for once nothing is left to save.
    fn notes_next(&mut self, now: f64) {
        let n = &mut self.notes;
        let Some(next) = n.next else { return };
        // A pasted picture first gets its place in this note.
        if n.save_rx.is_some() || n.pictures.is_adding(Into::Note) {
            return;
        }
        if n.open.as_ref().is_some_and(Open::is_modified) {
            // Not saved by itself: the person decides first.
            if n.open.as_ref().is_some_and(|o| !o.saves_itself()) {
                n.next = None;
            }
            return;
        }
        n.next = None;
        n.open = None;
        n.get_rx = None;
        n.body_field = None;
        n.paste_error = None;
        n.pictures.forget();
        match next {
            Next::Note(id) => self.notes_get(id),
            Next::New => {
                n.open = Some(Open {
                    touched: now,
                    ..Open::default()
                });
                n.focus = true;
            }
        }
    }

    // ---- The view -------------------------------------------------------

    pub(super) fn notes_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("notes-list")
            .resizable(true)
            .default_size(280.0)
            .min_size(160.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.notes_list(ui);
            });
        // Text to read keeps off the line beside it.
        egui::Frame::new()
            .inner_margin(egui::Margin {
                left: 8,
                ..Default::default()
            })
            .show(ui, |ui| self.note_editor(ui));
    }

    fn notes_list(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui
                .button("New note")
                .on_hover_text(self.keymap.tip("Write a new note", "notes.new"))
                .clicked()
            {
                self.new_note();
            }
            if ui
                .add_enabled(!self.notes.list.is_empty(), egui::Button::new("Export…"))
                .on_hover_text("Write the notes to a Markdown file, with what they refer to")
                .clicked()
            {
                self.notes.export = Some(ExportForm {
                    folder: String::new(),
                    credentials: false,
                    path: crate::config::default_export_path("notes.md")
                        .display()
                        .to_string(),
                });
            }
        });
        let find = ui.add(
            egui::TextEdit::singleline(&mut self.notes.find)
                .id_salt("notes-find")
                .hint_text("Find in titles and texts")
                .desired_width(f32::INFINITY),
        );
        if find.changed() {
            self.notes.stale = true;
        }
        if let Some(e) = &self.notes.list_error {
            ui.colored_label(RED, e);
        }
        let list = std::mem::take(&mut self.notes.list);
        let groups = grouped(&list, |n| n.folder.as_str());
        let finding = !self.notes.find.trim().is_empty();
        let ids: Vec<i64> = groups
            .iter()
            .filter(|(f, _)| finding || !self.notes.folded.contains(*f))
            .flat_map(|(_, v)| v.iter().map(|n| n.id))
            .collect();
        let selected = match self.notes.next {
            Some(Next::Note(id)) => Some(id),
            _ => self.notes.open.as_ref().and_then(|o| o.id),
        };
        let keys = crate::nav::ListNav::begin(ui, ids, selected);
        let mut pick = keys.pick;
        let mut delete = None;
        egui::ScrollArea::vertical()
            .id_salt("notes-rows")
            .auto_shrink(false)
            .show(ui, |ui| {
                if list.is_empty() && self.notes.list_rx.is_none() {
                    ui.label(
                        RichText::new(if finding {
                            "No note has this."
                        } else {
                            "No notes yet. Write one here, or use Add to note… on a request, \
                             a Replay session or a finding."
                        })
                        .weak(),
                    );
                }
                for (folder, notes) in &groups {
                    let mut draw = |ui: &mut egui::Ui| {
                        for n in notes {
                            let r = ui
                                .add(
                                    egui::Button::selectable(selected == Some(n.id), &n.title)
                                        .truncate(),
                                )
                                .on_hover_text(&n.excerpt);
                            keys.row(n.id, &r);
                            if r.clicked() {
                                pick = Some(n.id);
                            }
                            r.context_menu(|ui| {
                                if ui
                                    .button("Copy reference")
                                    .on_hover_text("To paste into another note")
                                    .clicked()
                                {
                                    ui.ctx().copy_text(Ref::note(n.id).markup());
                                    ui.close();
                                }
                                if ui.button(RichText::new("Delete…").color(RED)).clicked() {
                                    delete = Some((n.id, n.title.clone()));
                                    ui.close();
                                }
                            });
                        }
                    };
                    if folder.is_empty() {
                        draw(ui);
                    } else {
                        let open = finding || !self.notes.folded.contains(*folder);
                        let h = folder_header(folder, notes.len(), open).show(ui, draw);
                        if h.header_response.clicked() {
                            toggle(&mut self.notes.folded, folder);
                        }
                    }
                }
            });
        drop(groups);
        self.notes.list = list;
        if let Some(id) = pick {
            self.open_note(id);
        }
        if delete.is_some() {
            self.notes.delete = delete;
        }
    }

    fn note_editor(&mut self, ui: &mut egui::Ui) {
        let mut open = self.notes.open.take();
        let Some(o) = &mut open else {
            ui.label(
                RichText::new(if self.notes.get_rx.is_some() {
                    "Loading…"
                } else {
                    "Select a note, or write a new one."
                })
                .weak(),
            );
            return;
        };
        let before = o.mine.clone();
        let mut save = false;
        let mut discard = false;
        let mut paste = None;
        ui.horizontal(|ui| {
            let title = ui.add(
                egui::TextEdit::singleline(&mut o.mine.title)
                    .hint_text("Title (else the first line)")
                    .font(egui::TextStyle::Heading)
                    .desired_width((ui.available_width() - z(330.0)).max(z(120.0))),
            );
            if std::mem::take(&mut self.notes.focus) {
                title.request_focus();
            }
            ui.label("Folder");
            name_field(ui, &mut o.mine.folder, &self.notes.folders, "none", 160.0);
        });
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut o.reading, true, "Read");
            ui.selectable_value(&mut o.reading, false, "Write")
                .on_hover_text("Markdown: # headings, - lists, - [ ] tasks, **bold**, `code`");
            ui.separator();
            let insert = [
                ("flow", self.selected_flow.map(Ref::flow)),
                ("Replay session", self.replay_selected.map(Ref::replay)),
                ("finding", self.findings.selected.map(Ref::finding)),
            ];
            ui.menu_button("Refer to ▾", |ui| {
                for (what, r) in insert {
                    let label = match r {
                        Some(r) => r.label(),
                        None => format!("No {what} selected"),
                    };
                    if ui
                        .add_enabled(r.is_some(), egui::Button::new(label))
                        .clicked()
                        && let Some(r) = r
                    {
                        let b = &mut o.mine.body;
                        if !b.is_empty() && !b.ends_with(char::is_whitespace) {
                            b.push(' ');
                        }
                        b.push_str(&r.markup());
                        ui.close();
                    }
                }
            })
            .response
            .on_hover_text("Add a reference to what is selected, at the end of the text");
            ui.menu_button("Paste ▾", |ui| {
                for (code, label, hint) in [
                    (
                        None,
                        "Picture or text",
                        "A screenshot, or text: requests, JSON and HTML become code blocks. \
                         The same as Ctrl+V.",
                    ),
                    (Some(true), "As a code block", "Keeps every line as it is"),
                    (Some(false), "As plain text", "Never as a code block"),
                ] {
                    let hint = match code {
                        Some(true) => self.keymap.tip(hint, "notes.paste-code"),
                        _ => hint.to_string(),
                    };
                    if ui.button(label).on_hover_text(hint).clicked() {
                        paste = Some(code);
                        ui.close();
                    }
                }
            });
            if self.notes.pictures.is_adding(Into::Note) {
                ui.label(RichText::new("adding the picture…").weak());
            }
            if ui
                .add_enabled(o.is_modified(), egui::Button::new("Save"))
                .on_hover_text(
                    self.keymap
                        .tip("Also saved when you pause, or go elsewhere", "notes.save"),
                )
                .clicked()
            {
                save = true;
            }
            if let Some(id) = o.id
                && ui.button("Delete…").clicked()
            {
                self.notes.delete = Some((id, o.base.title.clone()));
            }
            ui.label(
                RichText::new(if self.notes.save_rx.is_some() {
                    "saving…"
                } else if o.is_modified() {
                    "not saved yet"
                } else {
                    &o.changed
                })
                .weak(),
            );
        });
        if o.theirs.is_some() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(AMBER, "The same part was changed elsewhere.");
                if ui.button("Keep mine").clicked() {
                    o.settle(true);
                    save = true;
                }
                if ui.button("Take the other").clicked() {
                    o.settle(false);
                }
                if ui.button("Copy mine").clicked() {
                    ui.ctx().copy_text(o.mine.body.clone());
                }
            });
        } else if let Some(e) = &o.error {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(RED, format!("Not saved: {e}"));
                discard = ui.button("Discard my changes").clicked();
            });
        }
        if let Some(e) = &self.notes.paste_error {
            ui.colored_label(RED, format!("The picture is not added: {e}"));
        }
        if !o.mentioned_by.is_empty() {
            let mut to = None;
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Mentioned in").weak());
                for n in &o.mentioned_by {
                    if ui.link(link_text(ui, &n.title)).clicked() {
                        to = Some(n.id);
                    }
                }
            });
            if let Some(id) = to {
                self.notes.next = Some(Next::Note(id));
            }
        }
        ui.separator();
        let mut go = None;
        let (pictures, backend) = (&mut self.notes.pictures, &self.backend);
        egui::ScrollArea::vertical()
            .id_salt(("note-text", o.id))
            .auto_shrink(false)
            .show(ui, |ui| {
                if o.reading {
                    go = read(ui, &o.mine.body, &o.refs, pictures, backend);
                    if self.notes.to_end {
                        ui.scroll_to_cursor(Some(egui::Align::BOTTOM));
                        self.notes.to_end = pictures.is_loading();
                    }
                } else {
                    // Room for the pictures below the text.
                    let strip = if o.mine.body.contains("[[picture:") {
                        z(150.0)
                    } else {
                        0.0
                    };
                    let rows = ((ui.available_height() - strip)
                        / ui.text_style_height(&egui::TextStyle::Body))
                    .floor()
                    .max(4.0) as usize;
                    let id = egui::Id::unique(("note-body", o.id));
                    self.notes.body_field = Some(id);
                    ui.add(field(&mut o.mine.body, id).desired_rows(rows).hint_text(
                        "What you found, what is left to try. [[flow:12]], [[replay:3]], \
                                 [[finding:7]] and [[note:4]] become links. Paste screenshots \
                                 and pieces of a request with Ctrl+V.",
                    ));
                    pictures.strip(ui, backend, &o.mine.body);
                }
            });
        if o.mine != before {
            o.touched = ui.input(|i| i.time);
        }
        if discard {
            if o.id.is_some() {
                o.mine.clone_from(&o.base);
                o.error = None;
            } else {
                open = None;
            }
        }
        self.notes.open = open;
        if save {
            self.save_note();
        }
        match paste {
            // What is pasted arrives as if Ctrl+V was pressed.
            Some(None) => ui
                .ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestPaste),
            Some(Some(code)) => self.note_paste_text(ui.ctx(), code),
            None => {}
        }
        if let Some(r) = go {
            self.open_ref(r);
        }
    }

    // ---- Notes on a flow, a session, a finding --------------------------

    /// What is noted about `r`: a flow's comment and highlight, the notes
    /// that mention it, and a way to add.
    pub(super) fn notes_line(&mut self, ui: &mut egui::Ui, r: Ref) {
        if !self.notes.about.contains_key(&r)
            && self.notes.about_rx.as_ref().is_none_or(|(a, _)| *a != r)
            && self.backend.is_connected()
        {
            // Only what was looked at lately.
            if self.notes.about.len() > 200 {
                self.notes.about.clear();
            }
            let flow = (r.kind == "flow").then_some(r.id);
            self.notes.about_rx = Some((r, self.backend.notes_about(r.kind, r.id, flow)));
        }
        let mut to = None;
        let mut comment = None;
        let mut add = false;
        ui.horizontal_wrapped(|ui| {
            if let Some(a) = self.notes.about.get(&r) {
                if let Some(f) = &a.marks {
                    if let Some(c) = f.highlight.as_deref().and_then(highlight_color) {
                        ui.label(RichText::new("⏺").color(c));
                    }
                    let text = f.comment.as_deref().unwrap_or_default();
                    if !text.is_empty() {
                        ui.label(RichText::new(text.replace('\n', " ")).italics())
                            .on_hover_text(text);
                    }
                    let label = if text.is_empty() {
                        "Comment…"
                    } else {
                        "Edit…"
                    };
                    if ui
                        .small_button(label)
                        .on_hover_text("A comment on this request, shown in History")
                        .clicked()
                    {
                        comment = Some(text.to_string());
                    }
                }
                if !a.notes.is_empty() {
                    ui.label(RichText::new("In notes:").weak());
                }
                for n in a.notes.iter().take(NAMED) {
                    if ui
                        .link(link_text(ui, &n.title))
                        .on_hover_text(&n.excerpt)
                        .clicked()
                    {
                        to = Some(n.id);
                    }
                }
                if let Some(more) = a.notes.get(NAMED..).filter(|m| !m.is_empty()) {
                    ui.menu_button(format!("{} more", more.len()), |ui| {
                        for n in more {
                            if ui.button(&n.title).clicked() {
                                to = Some(n.id);
                                ui.close();
                            }
                        }
                    });
                }
            }
            add = ui
                .small_button("Add to note…")
                .on_hover_text("Write about this in a note, with a link back to it")
                .clicked();
        });
        if let Some(text) = comment {
            self.comment_form(vec![r.id], text);
        }
        if let Some(id) = to {
            self.open_note(id);
        }
        if add {
            self.add_to_note(vec![r], None);
        }
    }

    /// Open the "Add to note" form.
    pub(super) fn add_to_note(&mut self, about: Vec<Ref>, quote: Option<&[u8]>) {
        let n = &mut self.notes;
        // The whole list, whatever the Notes view is filtered by.
        (n.stale, n.list_rx) = (true, None);
        n.add = Some(AddForm {
            about,
            with_quote: quote.is_some(),
            quote: quote.map(crate::notebook::fenced),
            to: n.last,
            title: String::new(),
            folder: String::new(),
            text: String::new(),
            find: String::new(),
            focus: true,
            error: None,
            rx: None,
        });
    }

    fn add_dialog(&mut self, ctx: &egui::Context) {
        let Some(f) = &mut self.notes.add else { return };
        let mut done = None;
        if let Some(r) = take(&mut f.rx) {
            match r {
                Ok(v) => {
                    self.notes.last = v["id"].as_i64();
                    self.log
                        .info(format!("added to the note {}", text(&v, "title")));
                    done = Some(false);
                }
                Err(e) => f.error = Some(e),
            }
        }
        // A note deleted since is not offered.
        if self.notes.list_rx.is_none()
            && !self.notes.stale
            && !self.notes.list.iter().any(|n| Some(n.id) == f.to)
        {
            f.to = None;
        }
        let r = egui::Modal::new(egui::Id::unique("note-add")).show(ctx, |ui| {
            ui.set_width(z(480.0));
            ui.heading(match f.about.as_slice() {
                [one] => format!("Add {} to a note", one.label()),
                many => format!("Add {} flows to a note", many.len()),
            });
            let id = egui::Id::unique("note-add-text");
            self.notes.form_field = Some(id);
            let edit = ui.add(
                field(&mut f.text, id)
                    .desired_rows(4)
                    .hint_text("What about it? (may stay empty) Screenshots can be pasted here."),
            );
            self.notes.pictures.strip(ui, &self.backend, &f.text);
            if let Some(e) = &self.notes.paste_error {
                ui.colored_label(RED, format!("The picture is not added: {e}"));
            }
            if std::mem::take(&mut f.focus) {
                edit.request_focus();
            }
            if f.quote.is_some() {
                ui.checkbox(&mut f.with_quote, "With the text selected in the message");
            }
            ui.add_space(z(4.0));
            ui.radio_value(&mut f.to, None, "A new note");
            if f.to.is_none() {
                ui.horizontal(|ui| {
                    ui.add_space(z(20.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut f.title)
                            .hint_text("title (else the first line)")
                            .desired_width(z(220.0)),
                    );
                    name_field(ui, &mut f.folder, &self.notes.folders, "folder", 140.0);
                });
            }
            if !self.notes.list.is_empty() {
                ui.horizontal(|ui| {
                    ui.label("Or one of these");
                    ui.add(
                        egui::TextEdit::singleline(&mut f.find)
                            .hint_text("find")
                            .desired_width(z(160.0)),
                    );
                });
                let find = f.find.trim().to_lowercase();
                egui::ScrollArea::vertical()
                    .id_salt("note-add-list")
                    .max_height(z(160.0))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for n in &self.notes.list {
                            let name = match n.folder.as_str() {
                                "" => n.title.clone(),
                                folder => format!("{folder} / {}", n.title),
                            };
                            if name.to_lowercase().contains(&find) {
                                ui.radio_value(&mut f.to, Some(n.id), name);
                            }
                        }
                    });
            }
            if let Some(e) = &f.error {
                ui.colored_label(RED, e);
            }
            ui.add_space(z(6.0));
            ui.horizontal(|ui| {
                let key = ui.input(|i| i.modifiers.command && i.key_pressed(Key::Enter));
                let ready = f.rx.is_none() && !self.notes.pictures.is_adding(Into::Form);
                let b = ui
                    .add_enabled(ready, egui::Button::new("Add"))
                    .on_hover_text("Ctrl+Enter");
                if b.clicked() || (key && ready) {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
        if r.should_close() {
            done.get_or_insert(false);
        }
        match done {
            Some(true) => {
                f.error = None;
                f.rx = Some(self.backend.notes_json(NotesCall::Save, f.request()));
            }
            Some(false) => {
                self.notes.add = None;
                self.notes.paste_error = None;
                self.notes.stale = true;
            }
            None => {}
        }
    }

    pub(super) fn notes_dialogs(&mut self, ctx: &egui::Context) {
        self.add_dialog(ctx);
        self.notes.pictures.large_dialog(ctx);
        if let Some((id, title)) = self.notes.delete.clone() {
            let mut yes = None;
            let r = egui::Modal::new(egui::Id::unique("note-delete")).show(ctx, |ui| {
                ui.set_width(z(420.0));
                ui.heading("Delete this note?");
                ui.label(&title);
                ui.label(
                    RichText::new("What it refers to stays in the project. This cannot be undone.")
                        .weak(),
                );
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Delete").color(RED)).clicked() {
                        yes = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        yes = Some(false);
                    }
                });
            });
            if r.should_close() {
                yes.get_or_insert(false);
            }
            if yes == Some(true) {
                self.notes.delete_rx = Some((
                    id,
                    self.backend
                        .notes_json(NotesCall::Delete, json!({ "id": id })),
                ));
            }
            if yes.is_some() {
                self.notes.delete = None;
            }
        }
        if let Some(f) = &mut self.notes.export {
            let mut go = None;
            let r = egui::Modal::new(egui::Id::unique("notes-export")).show(ctx, |ui| {
                ui.set_width(z(460.0));
                ui.heading("Export notes");
                egui::Grid::new("notes-export-grid").show(ui, |ui| {
                    ui.label("Folder");
                    ui.horizontal(|ui| {
                        name_field(ui, &mut f.folder, &self.notes.folders, "all notes", 240.0);
                    });
                    ui.end_row();
                    ui.label("File");
                    ui.add(egui::TextEdit::singleline(&mut f.path).desired_width(z(360.0)));
                    ui.end_row();
                });
                super::hidden::switch(ui, &mut f.credentials);
                ui.label(
                    RichText::new(
                        "On this machine; an existing file is replaced. Pictures go in a \
                         directory beside it.",
                    )
                    .weak(),
                );
                ui.horizontal(|ui| {
                    let ok = !f.path.trim().is_empty();
                    if ui.add_enabled(ok, egui::Button::new("Export")).clicked() {
                        go = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        go = Some(false);
                    }
                });
            });
            if r.should_close() {
                go.get_or_insert(false);
            }
            if go == Some(true) {
                let folder = Some(f.folder.trim()).filter(|f| !f.is_empty());
                let path = PathBuf::from(f.path.trim());
                let spec = json!({ "folder": folder, "include_credentials": f.credentials });
                self.notes.export_rx = Some((path.clone(), self.backend.export_notes(spec, path)));
            }
            if go.is_some() {
                self.notes.export = None;
            }
        }
        self.collect_dialog(ctx);
    }

    // ---- Replay's collections -------------------------------------------

    /// The collections in use, in order.
    pub(super) fn replay_collections(&self) -> Vec<String> {
        grouped(&self.sessions, |s| s.collection.as_str())
            .into_iter()
            .map(|(c, _)| c.to_string())
            .filter(|c| !c.is_empty())
            .collect()
    }

    /// File sessions, or everything `from` a collection, under `to` (empty:
    /// under none).
    pub(super) fn replay_move(&mut self, sessions: &[i64], from: Option<&str>, to: &str) {
        let mut req = json!({ "sessions": sessions, "to": to });
        if let Some(f) = from {
            req["from"] = json!(f);
        }
        self.notes.move_rx = Some(self.backend.notes_json(NotesCall::Move, req));
    }

    /// The "Move to" entries for `sessions`, all in `now` when that is given.
    pub(super) fn replay_move_menu(
        &mut self,
        ui: &mut egui::Ui,
        collections: &[String],
        sessions: &[i64],
        now: Option<&str>,
    ) {
        ui.menu_button("Move to", |ui| {
            for c in collections {
                if ui
                    .add_enabled(now != Some(c), egui::Button::new(c))
                    .clicked()
                {
                    self.replay_move(sessions, None, c);
                    ui.close();
                }
            }
            if ui
                .add_enabled(now != Some(""), egui::Button::new("No collection"))
                .clicked()
            {
                self.replay_move(sessions, None, "");
                ui.close();
            }
            ui.separator();
            if ui.button("New collection…").clicked() {
                self.collect_form(sessions.to_vec(), None);
                ui.close();
            }
        });
    }

    /// Ask for a collection's name: a new one for `sessions`, or another for
    /// the one called `from`.
    pub(super) fn collect_form(&mut self, sessions: Vec<i64>, from: Option<String>) {
        self.notes.collect = Some(CollectForm {
            sessions,
            name: from.clone().unwrap_or_default(),
            from,
            focus: true,
        });
    }

    fn collect_dialog(&mut self, ctx: &egui::Context) {
        let names = self.replay_collections();
        let Some(f) = &mut self.notes.collect else {
            return;
        };
        let mut done = None;
        let r = egui::Modal::new(egui::Id::unique("replay-collect")).show(ctx, |ui| {
            ui.set_width(z(380.0));
            ui.heading(match (&f.from, f.sessions.len()) {
                (Some(c), _) => format!("Rename collection {c}"),
                (None, 1) => "New collection for this session".into(),
                (None, n) => format!("New collection for {n} sessions"),
            });
            let edit = ui.add(
                egui::TextEdit::singleline(&mut f.name)
                    .hint_text("login, checkout, …")
                    .desired_width(f32::INFINITY),
            );
            if std::mem::take(&mut f.focus) {
                edit.request_focus();
            }
            let name = f.name.trim();
            if names.iter().any(|c| c == name) && f.from.as_deref() != Some(name) {
                ui.label(RichText::new("This one exists: the sessions join it.").weak());
            }
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            ui.horizontal(|ui| {
                let ok = !name.is_empty();
                if ui.add_enabled(ok, egui::Button::new("OK")).clicked() || (enter && ok) {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
        if r.should_close() {
            done.get_or_insert(false);
        }
        if done.is_some()
            && let Some(f) = self.notes.collect.take()
            && done == Some(true)
        {
            self.replay_move(&f.sessions, f.from.as_deref(), f.name.trim());
        }
    }

    /// A Replay session's own note, typed in place.
    pub(super) fn session_note_field(&mut self, ui: &mut egui::Ui, s: &pb::ReplaySession) {
        let mut text = match &self.notes.session_note {
            Some((id, t)) if *id == s.id => t.clone(),
            _ => s.note.clone(),
        };
        let lines = text.lines().count().clamp(1, 4);
        let r = ui.add(
            egui::TextEdit::multiline(&mut text)
                .id_salt("replay-session-note")
                .hint_text("What this session is for, what you learned from it")
                .desired_rows(lines)
                .desired_width(f32::INFINITY),
        );
        if r.changed() {
            self.notes.session_note = Some((s.id, text));
        }
        if !r.has_focus() {
            self.save_session_note();
        }
    }

    fn save_session_note(&mut self) {
        if let Some((id, note)) = self.notes.session_note.take() {
            self.backend.set_replay_note(id, note);
        }
    }

    /// The sessions a menu on session `id` is about: the marked ones when
    /// it is one of them.
    pub(super) fn sessions_meant(&self, id: i64) -> Vec<i64> {
        let marked: &BTreeSet<i64> = &self.replay_marked;
        if marked.contains(&id) {
            marked.iter().copied().collect()
        } else {
            vec![id]
        }
    }
}

/// The header of a group of a list, with how many are in it. The caller
/// keeps which groups are folded, since the keys only walk the rows shown.
pub(super) fn folder_header(name: &str, n: usize, open: bool) -> egui::CollapsingHeader<'static> {
    egui::CollapsingHeader::new(format!("{name}  ({n})"))
        .id_salt(("group", name))
        .open(Some(open))
}

/// Fold what is unfolded and the other way round.
pub(super) fn toggle(folded: &mut BTreeSet<String>, name: &str) {
    if !folded.remove(name) {
        folded.insert(name.to_string());
    }
}

/// Draw a note for reading; gives the reference that was clicked.
fn read(
    ui: &mut egui::Ui,
    body: &str,
    refs: &HashMap<(String, i64), Option<String>>,
    pictures: &mut Pictures,
    backend: &Backend,
) -> Option<Ref> {
    let mut go = None;
    let line = |ui: &mut egui::Ui, parts: &[Inline], style: &dyn Fn(RichText) -> RichText| {
        let mut go = None;
        for p in parts {
            match p {
                Inline::Text(t) => {
                    ui.label(style(RichText::new(t)));
                }
                Inline::Bold(t) => {
                    ui.label(style(RichText::new(t).strong()));
                }
                Inline::Code(t) => {
                    ui.label(style(RichText::new(t).code()));
                }
                Inline::Ref(r, label) => {
                    let name = label.clone().unwrap_or_else(|| r.label());
                    match refs.get(&(r.kind.to_string(), r.id)) {
                        Some(None) => {
                            ui.label(RichText::new(name).weak().strikethrough())
                                .on_hover_text(format!(
                                    "{} is not in the project any more",
                                    r.label()
                                ));
                        }
                        title => {
                            let l = ui.link(style(link_text(ui, &name)));
                            let l = match title {
                                Some(Some(t)) => l.on_hover_text(format!("{}: {t}", r.label())),
                                _ => l.on_hover_text(r.label()),
                            };
                            if l.clicked() {
                                go = Some(*r);
                            }
                        }
                    }
                }
            }
        }
        go
    };
    let gap = ui.text_style_height(&egui::TextStyle::Body) * 0.5;
    for (i, b) in blocks(body).into_iter().enumerate() {
        let mut row = |ui: &mut egui::Ui,
                       before: &dyn Fn(&mut egui::Ui),
                       parts: &[Inline],
                       style: &dyn Fn(RichText) -> RichText| {
            ui.horizontal_wrapped(|ui| {
                before(ui);
                ui.spacing_mut().item_spacing.x = 0.0;
                if let Some(r) = line(ui, parts, style) {
                    go = Some(r);
                }
            });
        };
        match b {
            Block::Gap => {
                ui.add_space(gap);
            }
            Block::Rule => {
                ui.separator();
            }
            Block::Heading(n, t) => {
                let size = [1.5, 1.3, 1.15].get(n - 1).copied().unwrap_or(1.0);
                let size = ui.text_style_height(&egui::TextStyle::Body) * 0.8 * size;
                row(ui, &|_| {}, &t, &|r| r.strong().size(size));
            }
            Block::Text(t) => row(ui, &|_| {}, &t, &|r| r),
            Block::Quote(t) => row(
                ui,
                &|ui| {
                    ui.label(RichText::new("▌").weak());
                },
                &t,
                &|r| r.italics(),
            ),
            Block::Item {
                depth,
                mark,
                done,
                text,
            } => row(
                ui,
                &|ui| {
                    ui.add_space(z(8.0 + 16.0 * depth.min(8) as f32));
                    ui.label(match done {
                        Some(true) => "☑",
                        Some(false) => "☐",
                        None => &mark,
                    });
                },
                &text,
                &|r| {
                    if done == Some(true) { r.weak() } else { r }
                },
            ),
            Block::Code { lang, text } => {
                ui.push_id(("code", i), |ui| code_block(ui, &lang, &text));
            }
            Block::Picture(id, caption) => {
                let max = egui::Vec2::new(ui.available_width(), f32::INFINITY);
                ui.add_space(z(4.0));
                ui.push_id(("picture", i), |ui| {
                    pictures.show(ui, backend, id, caption.as_deref(), max);
                });
                ui.add_space(z(4.0));
            }
        }
    }
    go
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(revision: i64, title: &str, body: &str) -> Value {
        json!({ "id": 1, "revision": revision, "title": title, "folder": "", "body": body,
                "refs": [{ "kind": "flow", "id": 2, "title": null }] })
    }

    fn opened(revision: i64, body: &str) -> Open {
        let mut o = Open {
            id: Some(1),
            ..Open::default()
        };
        o.arrived(&note(revision, "t", body));
        o
    }

    #[test]
    fn only_what_changed_is_sent() {
        let mut o = opened(3, "a");
        assert!(!o.is_modified());
        assert_eq!(o.refs[&("flow".to_string(), 2)], None);
        o.mine.folder = "x".into();
        assert_eq!(
            o.request(),
            json!({ "id": 1, "revision": 3, "folder": "x" })
        );
        let new = Open {
            mine: Text {
                body: "b".into(),
                ..Text::default()
            },
            ..Open::default()
        };
        assert_eq!(
            new.request(),
            json!({ "title": "", "folder": "", "body": "b" })
        );
    }

    #[test]
    fn typing_goes_on_while_a_save_is_under_way() {
        let mut o = Open::default();
        o.mine.body = "one".into();
        let sent = o.mine.clone();
        o.mine.body = "one two".into();
        o.saved(sent, &note(1, "one", "one"));
        assert_eq!((o.id, o.revision), (Some(1), 1));
        // The daemon named it after its first line.
        assert_eq!(o.mine.title, "one");
        assert_eq!(o.mine.body, "one two");
        assert_eq!(
            o.request(),
            json!({ "id": 1, "revision": 1, "body": "one two" })
        );
    }

    #[test]
    fn a_change_made_elsewhere_never_loses_a_text() {
        let mut o = opened(1, "a");
        o.mine.body = "a, mine".into();
        // Added by an agent meanwhile: both.
        o.arrived(&note(2, "t", "a\n\nmore"));
        assert_eq!(o.mine.body, "a, mine\n\nmore");
        assert_eq!(o.revision, 2);
        assert!(o.saves_itself());
        // The same part: the person decides, and nothing is saved until then.
        o.arrived(&note(3, "t", "theirs"));
        assert_eq!(o.mine.body, "a, mine\n\nmore");
        assert!(!o.saves_itself());
        o.settle(true);
        assert_eq!(o.request()["revision"], 3);
        assert_eq!(o.request()["body"], "a, mine\n\nmore");
        o.arrived(&note(4, "t", "again"));
        o.settle(false);
        assert_eq!(o.mine.body, "again");
        assert!(!o.is_modified());
        // An answer that was overtaken.
        o.arrived(&note(2, "t", "old"));
        assert_eq!(o.mine.body, "again");
    }

    #[test]
    fn an_addition_says_what_it_is_about() {
        let mut f = AddForm {
            about: vec![Ref::flow(3)],
            quote: Some("```\nx\n```".into()),
            with_quote: false,
            to: Some(4),
            title: String::new(),
            folder: String::new(),
            text: " odd ".into(),
            find: String::new(),
            focus: false,
            error: None,
            rx: None,
        };
        assert_eq!(f.request(), json!({ "id": 4, "append": "[[flow:3]] odd" }));
        f.with_quote = true;
        f.about.push(Ref::flow(5));
        assert_eq!(f.body(), "odd\n\n[[flow:3]] [[flow:5]]\n\n```\nx\n```");
        f.text.clear();
        f.with_quote = false;
        assert_eq!(f.body(), "[[flow:3]] [[flow:5]]");
    }
}
