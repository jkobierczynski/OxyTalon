//! Repeater-style request versions, shared by Replay, the Fuzzer and the
//! Intruder tab. Each version keeps its own request bytes and an edit
//! history (snapshots, oldest first) with a position in it, and can be
//! renamed. Versions are client-side only: they live as long as the window
//! does. The widget is editor-agnostic: `show` draws the bar and returns an
//! [`Act`] the caller applies against its own [`crate::editor::ByteEditor`],
//! because the switch, navigate and new-version operations read the editor's
//! current bytes and set new ones.

use egui::RichText;

use crate::app::RED;

/// One saved version of a request: its label, its own bytes and an edit
/// history with the position in it.
pub struct Version {
    pub label: String,
    pub bytes: Vec<u8>,
    pub history: Vec<Vec<u8>>,
    pub pos: usize,
}

impl Version {
    fn new(label: String, bytes: Vec<u8>) -> Self {
        Self {
            label,
            history: vec![bytes.clone()],
            bytes,
            pos: 0,
        }
    }

    /// Make `current` the history's present entry. Bytes that are the entry
    /// shown change nothing, so the newer entries stay reachable after Back;
    /// only a real edit drops them.
    fn record(&mut self, current: &[u8]) {
        if self.history[self.pos] == current {
            return;
        }
        self.history.truncate(self.pos + 1);
        self.history.push(current.to_vec());
        self.pos = self.history.len() - 1;
    }
}

/// A rename in progress: the version being renamed, the draft label and
/// whether the text field still needs the keyboard focus.
struct Rename {
    k: usize,
    draft: String,
    focus: bool,
}

/// The version tabs of one request editor: the list, the active one and any
/// rename in progress.
#[derive(Default)]
pub struct Versions {
    items: Vec<Version>,
    active: usize,
    rename: Option<Rename>,
}

/// What the user asked of the version bar. Editor-coupled actions are
/// returned to the caller, which applies them against its editor; rename is
/// handled inside [`Versions::show`].
#[derive(Debug, PartialEq, Eq)]
pub enum Act {
    None,
    Switch(usize),
    New,
    Delete(usize),
    Back,
    Forward,
    Snapshot,
}

/// The result of deleting a version: its label (for a log line) and the
/// bytes to load into the editor when the active version changed.
pub struct Deleted {
    pub label: String,
    pub restore: Option<Vec<u8>>,
}

/// The label for a new version: one past the highest number in use, so a
/// label is never reused after a delete. Renamed (non-numeric) labels are
/// ignored, so numbering carries on.
fn next_label(items: &[Version]) -> String {
    let top = items
        .iter()
        .filter_map(|v| v.label.parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    (top + 1).to_string()
}

/// Remove version `k` (never the last one left). Returns the index of the
/// active version afterwards, or `None` when nothing was removed.
fn remove_at(items: &mut Vec<Version>, active: usize, k: usize) -> Option<usize> {
    if items.len() < 2 || k >= items.len() {
        return None;
    }
    items.remove(k);
    Some(if k < active || (k == active && active == items.len()) {
        active - 1
    } else {
        active
    })
}

impl Versions {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn active_index(&self) -> usize {
        self.active
    }

    /// Drop every version (e.g. when the editor loads a different request).
    pub fn clear(&mut self) {
        self.items.clear();
        self.active = 0;
        self.rename = None;
    }

    /// Seed a single version "1" with `bytes` when there is none yet.
    pub fn ensure(&mut self, bytes: &[u8]) {
        if self.items.is_empty() {
            self.items.push(Version::new("1".into(), bytes.to_vec()));
            self.active = 0;
        }
    }

    /// The active version's own bytes, if any.
    pub fn active_bytes(&self) -> Option<&[u8]> {
        self.items.get(self.active).map(|v| v.bytes.as_slice())
    }

    /// Snapshot the editor's current bytes into the active version's history
    /// (dropping any redo tail), unless nothing changed.
    pub fn snapshot(&mut self, current: &[u8]) {
        if let Some(v) = self.items.get_mut(self.active) {
            v.record(current);
        }
    }

    /// Move one snapshot back (undo) or forward (redo) in the active
    /// version's history; a change after navigating drops the redo tail.
    /// Returns the bytes to load into the editor.
    pub fn navigate(&mut self, current: &[u8], back: bool) -> Option<Vec<u8>> {
        let v = self.items.get_mut(self.active)?;
        if back {
            if v.pos == 0 {
                return None;
            }
            v.record(current);
            v.pos -= 1;
        } else {
            if v.pos + 1 >= v.history.len() {
                return None;
            }
            v.pos += 1;
        }
        Some(v.history[v.pos].clone())
    }

    /// Park the editor's current bytes in the active version and switch to
    /// version `k`. Returns the bytes to load into the editor.
    pub fn switch(&mut self, current: &[u8], k: usize) -> Option<Vec<u8>> {
        if k >= self.items.len() || k == self.active {
            return None;
        }
        let v = &mut self.items[self.active];
        v.bytes = current.to_vec();
        v.record(current);
        self.active = k;
        Some(self.items[k].bytes.clone())
    }

    /// Clone the editor's current bytes into a new version tab and switch to
    /// it. Returns the bytes to load into the editor (the same bytes).
    pub fn new_version(&mut self, current: &[u8]) -> Option<Vec<u8>> {
        self.add(current, next_label(&self.items), current.to_vec())
    }

    /// Put `bytes` into a new version tab and switch to it, parking the
    /// editor's current bytes. Returns the bytes to load into the editor.
    pub fn add(&mut self, current: &[u8], label: String, bytes: Vec<u8>) -> Option<Vec<u8>> {
        self.items.push(Version::new(label, bytes));
        self.switch(current, self.items.len() - 1)
    }

    /// Delete version `k`. Deleting the active one drops its unsaved edits
    /// and shows a neighbour (its bytes are returned to load).
    pub fn delete(&mut self, k: usize) -> Option<Deleted> {
        let label = self.items.get(k)?.label.clone();
        let was_active = k == self.active;
        let next = remove_at(&mut self.items, self.active, k)?;
        self.active = next;
        if self.rename.as_ref().is_some_and(|r| r.k == k) {
            self.rename = None;
        }
        Some(Deleted {
            label,
            restore: was_active.then(|| self.items[next].bytes.clone()),
        })
    }

    /// Draw the version bar: the tabs (double-click or the context menu to
    /// rename, right- or middle-click to delete), **+**, **✕**, Back / change
    /// N of M / Forward and Snapshot. Returns the editor-coupled action the
    /// caller must apply; rename is handled here.
    pub fn show(&mut self, ui: &mut egui::Ui, modified: bool, salt: &str) -> Act {
        let mut act = Act::None;
        ui.horizontal_wrapped(|ui| {
            let can_delete = self.items.len() > 1;
            let mut commit_rename: Option<(usize, String)> = None;
            let mut cancel_rename = false;
            for (k, v) in self.items.iter().enumerate() {
                if self.rename.as_ref().is_some_and(|r| r.k == k) {
                    let r = self.rename.as_mut().unwrap();
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut r.draft)
                            .desired_width(crate::panes::z(70.0))
                            .id_salt((salt, "rename", k)),
                    );
                    if r.focus {
                        edit.request_focus();
                        r.focus = false;
                    }
                    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        cancel_rename = true;
                    } else if edit.lost_focus() {
                        if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            commit_rename = Some((k, r.draft.clone()));
                        } else {
                            cancel_rename = true;
                        }
                    }
                    continue;
                }
                let dirty = modified && k == self.active;
                let label = if dirty {
                    RichText::new(format!("{}*", v.label)).strong()
                } else {
                    RichText::new(v.label.clone())
                };
                let hovered = if dirty {
                    "This version has unsaved edits"
                } else {
                    "Switch to this version of the request"
                };
                let tab = ui
                    .selectable_label(k == self.active, label)
                    .on_hover_text(format!(
                        "{hovered}. Double-click to rename; right- or middle-click to delete."
                    ));
                if tab.clicked() {
                    act = Act::Switch(k);
                }
                if tab.double_clicked() {
                    commit_rename = None;
                    self.rename = Some(Rename {
                        k,
                        draft: v.label.clone(),
                        focus: true,
                    });
                }
                if can_delete && tab.middle_clicked() {
                    act = Act::Delete(k);
                }
                tab.context_menu(|ui| {
                    if ui.button(format!("Rename version {}", v.label)).clicked() {
                        self.rename = Some(Rename {
                            k,
                            draft: v.label.clone(),
                            focus: true,
                        });
                        ui.close();
                    }
                    if ui
                        .add_enabled(
                            can_delete,
                            egui::Button::new(
                                RichText::new(format!("Delete version {}", v.label)).color(RED),
                            ),
                        )
                        .on_disabled_hover_text("The only version cannot be deleted")
                        .clicked()
                    {
                        act = Act::Delete(k);
                        ui.close();
                    }
                });
            }
            if let Some((k, draft)) = commit_rename {
                let name = draft.trim();
                if !name.is_empty()
                    && let Some(v) = self.items.get_mut(k)
                {
                    v.label = name.to_string();
                }
                self.rename = None;
            } else if cancel_rename {
                self.rename = None;
            }
            if ui
                .button("+")
                .on_hover_text(
                    "Copy this request into a new version (a new tab). Versions are kept \
                     in this window only.",
                )
                .clicked()
            {
                act = Act::New;
            }
            if ui
                .add_enabled(can_delete, egui::Button::new("✕"))
                .on_hover_text("Delete this version (the others stay)")
                .on_disabled_hover_text("The only version cannot be deleted")
                .clicked()
            {
                act = Act::Delete(self.active);
            }
            ui.separator();
            let (can_back, can_fwd) = self
                .items
                .get(self.active)
                .map(|v| (v.pos > 0, v.pos + 1 < v.history.len()))
                .unwrap_or((false, false));
            if ui
                .add_enabled(can_back, egui::Button::new("◀ Back"))
                .on_hover_text("Go back one change in this version's edit history")
                .clicked()
            {
                act = Act::Back;
            }
            if let Some(v) = self.items.get(self.active) {
                ui.label(
                    RichText::new(format!("change {} of {}", v.pos + 1, v.history.len())).weak(),
                );
            }
            if ui
                .add_enabled(can_fwd, egui::Button::new("Forward ▶"))
                .on_hover_text("Go forward one change in this version's edit history")
                .clicked()
            {
                act = Act::Forward;
            }
            if ui
                .add_enabled(modified, egui::Button::new("Snapshot"))
                .on_hover_text(
                    "Save the current edit as a named point in this version's history, \
                     so Back returns here",
                )
                .clicked()
            {
                act = Act::Snapshot;
            }
        });
        act
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(l: &str) -> Version {
        Version::new(l.into(), l.as_bytes().to_vec())
    }

    #[test]
    fn delete_shifts_the_active_and_relabels() {
        let mut items = vec![v("1"), v("2"), v("3")];
        // Deleting before the active one shifts it; the active stays shown.
        assert_eq!(remove_at(&mut items, 2, 0), Some(1));
        assert_eq!(items[1].label, "3");
        // Deleting the active last one moves to its left neighbour.
        assert_eq!(remove_at(&mut items, 1, 1), Some(0));
        assert_eq!(items.len(), 1);
        // The only version stays.
        assert_eq!(remove_at(&mut items, 0, 0), None);
        // Deleting the active one in the middle shows the next.
        let mut items = vec![v("1"), v("2"), v("3")];
        assert_eq!(remove_at(&mut items, 1, 1), Some(1));
        assert_eq!(items[1].label, "3");
        // Labels are never reused, and a renamed label does not break it.
        assert_eq!(next_label(&items), "4");
        items[0].label = "login".into();
        assert_eq!(next_label(&items), "4");
    }

    #[test]
    fn switch_parks_edits_and_restores() {
        let mut vs = Versions::default();
        vs.ensure(b"one");
        // A new version copies the current bytes and switches to it.
        assert_eq!(vs.new_version(b"one"), Some(b"one".to_vec()));
        assert_eq!(vs.len(), 2);
        assert_eq!(vs.active_index(), 1);
        // Editing version 2 then switching to 1 parks the edit and restores 1.
        assert_eq!(vs.switch(b"two-edited", 0), Some(b"one".to_vec()));
        // Switching back brings the parked edit of version 2.
        assert_eq!(vs.switch(b"one", 1), Some(b"two-edited".to_vec()));
    }

    #[test]
    fn navigate_walks_the_edit_history() {
        let mut vs = Versions::default();
        vs.ensure(b"a");
        vs.snapshot(b"b");
        vs.snapshot(b"c");
        // Back from the latest edit returns the previous snapshot.
        assert_eq!(vs.navigate(b"c", true), Some(b"b".to_vec()));
        assert_eq!(vs.navigate(b"b", true), Some(b"a".to_vec()));
        assert_eq!(vs.navigate(b"a", true), None);
        // Forward returns toward the latest.
        assert_eq!(vs.navigate(b"a", false), Some(b"b".to_vec()));
    }

    /// Version "1" with the history a, b, c, gone back to a.
    fn gone_back() -> Versions {
        let mut vs = Versions::default();
        vs.ensure(b"a");
        vs.snapshot(b"b");
        vs.snapshot(b"c");
        vs.navigate(b"c", true);
        assert_eq!(vs.navigate(b"b", true), Some(b"a".to_vec()));
        vs
    }

    fn reaches_the_newest(vs: &mut Versions) {
        assert_eq!(vs.navigate(b"a", false), Some(b"b".to_vec()));
        assert_eq!(vs.navigate(b"b", false), Some(b"c".to_vec()));
        assert_eq!(vs.navigate(b"c", false), None);
    }

    #[test]
    fn forward_still_works_after_leaving_a_version_that_went_back() {
        // To another tab and back again.
        let mut vs = gone_back();
        vs.new_version(b"a");
        assert_eq!(vs.switch(b"a", 0), Some(b"a".to_vec()));
        assert_eq!(vs.switch(b"a", 1), Some(b"a".to_vec()));
        assert_eq!(vs.switch(b"a", 0), Some(b"a".to_vec()));
        reaches_the_newest(&mut vs);
    }

    #[test]
    fn a_snapshot_without_an_edit_keeps_the_newer_entries() {
        // Send and Save take a snapshot of the request as it is.
        let mut vs = gone_back();
        vs.snapshot(b"a");
        reaches_the_newest(&mut vs);
    }

    #[test]
    fn an_edit_after_going_back_drops_the_newer_entries() {
        let mut vs = gone_back();
        vs.snapshot(b"a2");
        assert_eq!(vs.navigate(b"a2", false), None);
        assert_eq!(vs.navigate(b"a2", true), Some(b"a".to_vec()));
    }

    #[test]
    fn delete_reports_the_label_and_restore() {
        let mut vs = Versions::default();
        vs.ensure(b"one");
        vs.new_version(b"one"); // active is now version 2 ("2"), bytes "one"
        let d = vs.delete(1).unwrap();
        assert_eq!(d.label, "2");
        assert_eq!(d.restore, Some(b"one".to_vec()));
        // The only version left cannot be deleted.
        assert!(vs.delete(0).is_none());
    }
}
