//! Keyboard shortcuts: every action a key can be bound to, the keys it has
//! by default, and the person's own choices on top (`desktop.json`
//! `shortcuts`). Window-free but for [`take`], which reads one frame's
//! events; `app/shortcuts.rs` runs the actions and draws the window that
//! changes the keys.
//!
//! An action has one key or none. Its *scope* is the views it works in; the
//! same key may do different things in views apart (Ctrl+Enter sends in
//! Replay and approves in Agent), but never two things in one view.
//!
//! **A new shortcut is a row in [`FIXED`]**, with the id its command has in
//! the Command Palette when it is there too. Moving through lists, Esc, and
//! the text fields' own keys (copy, paste, undo) are not actions and stay as
//! they are.
//!
//! The defaults are Burp Suite's where it has a key for the same thing. Not
//! taken: its Command Palette key (Ctrl+Shift+K is the agents' kill switch
//! here), Ctrl+Minus and Ctrl+= for the tab before and after (they zoom),
//! and the keys a text field needs for itself.

use std::collections::BTreeMap;

use egui::{Event, Key, Modifiers};

/// The start of the id of an action that runs a workflow; its name follows.
pub const WORKFLOW: &str = "workflow.";
/// The start of the id of an action that opens a view; the view's id follows.
pub const VIEW: &str = "view.";
/// The start of the id of an action that converts the selection of a message
/// editor; an id of [`crate::selection::CONVERSIONS`] follows. The editor
/// with the focus reads these keys itself ([`take_convert`]).
pub const CONVERT: &str = "convert.";

/// Most choices read from the settings file.
const MAX_STORED: usize = 1000;

/// A key with the modifiers held. `command` is Ctrl, or Cmd on a Mac.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Chord {
    pub command: bool,
    pub shift: bool,
    pub alt: bool,
    pub key: Key,
}

fn is_modifier(key: Key) -> bool {
    matches!(
        key,
        Key::ShiftLeft
            | Key::ShiftRight
            | Key::ControlLeft
            | Key::ControlRight
            | Key::AltLeft
            | Key::AltRight
            | Key::SuperLeft
            | Key::SuperRight
    )
}

impl Chord {
    /// What was pressed; `None` for combinations no chord can name (Ctrl
    /// without Cmd on a Mac) and for a modifier going down by itself, which
    /// egui reports as a key too.
    pub fn pressed(key: Key, m: Modifiers) -> Option<Chord> {
        if is_modifier(key) {
            return None;
        }
        if m.ctrl && (m.mac_cmd || !m.command) {
            return None;
        }
        Some(Chord {
            command: m.command,
            shift: m.shift,
            alt: m.alt,
            key,
        })
    }

    /// Read `Ctrl+Shift+K`, as [`Chord::store`] writes it.
    pub fn parse(text: &str) -> Option<Chord> {
        let mut c = Chord {
            command: false,
            shift: false,
            alt: false,
            key: Key::Escape,
        };
        let mut rest = text.trim();
        loop {
            // A lone `+` is a key, not a separator.
            let Some((word, after)) = rest.split_once('+').filter(|(w, _)| !w.is_empty()) else {
                c.key = Key::from_name(rest).filter(|k| !is_modifier(*k))?;
                return Some(c);
            };
            let held = match word.trim().to_ascii_lowercase().as_str() {
                "ctrl" | "cmd" => &mut c.command,
                "shift" => &mut c.shift,
                "alt" => &mut c.alt,
                _ => return None,
            };
            if std::mem::replace(held, true) {
                return None;
            }
            rest = after.trim();
        }
    }

    fn text(self, command: &str, key: &str) -> String {
        let mut s = String::new();
        for (on, name) in [
            (self.command, command),
            (self.shift, "Shift"),
            (self.alt, "Alt"),
        ] {
            if on {
                s.push_str(name);
                s.push('+');
            }
        }
        s + key
    }

    /// The text kept in the settings file, the same on every platform.
    pub fn store(self) -> String {
        self.text("Ctrl", self.key.name())
    }

    /// The text shown to the person.
    pub fn label(self) -> String {
        let key = match self.key {
            Key::ArrowLeft => "←",
            Key::ArrowRight => "→",
            Key::ArrowUp => "↑",
            Key::ArrowDown => "↓",
            Key::PageUp => "Page Up",
            Key::PageDown => "Page Down",
            k => k.symbol_or_name(),
        };
        let command = if cfg!(target_os = "macos") {
            "Cmd"
        } else {
            "Ctrl"
        };
        self.text(command, key)
    }

    /// Why this can't be a shortcut.
    pub fn problem(self) -> Option<&'static str> {
        use Key::*;
        let c = self;
        if matches!(c.key, Escape | Tab) {
            return Some("Esc and Tab always close and move between fields");
        }
        if matches!(c.key, Copy | Cut | Paste)
            || (c.command && !c.alt && matches!(c.key, C | X | V | Z | Y) && !c.shift)
            || (c.command && !c.alt && c.key == Z)
        {
            return Some("this copies, cuts, pastes, undoes or redoes in text fields");
        }
        if c.command && !c.alt && matches!(c.key, Plus | Minus | Equals) {
            return Some("this zooms the whole window");
        }
        if c.command && !c.alt && !c.shift && c.key == Q {
            return Some("this closes the app");
        }
        if c.alt && c.key == F4 {
            return Some("this closes the window");
        }
        if c.command && c.alt && !cfg!(target_os = "macos") {
            return Some("Ctrl+Alt is AltGr on many keyboards, which types characters");
        }
        if !c.command
            && !c.alt
            && matches!(
                c.key,
                Enter
                    | Space
                    | Backspace
                    | ArrowUp
                    | ArrowDown
                    | ArrowLeft
                    | ArrowRight
                    | Home
                    | End
                    | PageUp
                    | PageDown
            )
        {
            return Some("this moves through lists or presses buttons; add Ctrl or Alt");
        }
        None
    }

    /// Whether a focused text field keeps this key: it types a character,
    /// or moves or edits there.
    fn yields(self) -> bool {
        use Key::*;
        let edits = matches!(
            self.key,
            ArrowUp
                | ArrowDown
                | ArrowLeft
                | ArrowRight
                | Home
                | End
                | PageUp
                | PageDown
                | Backspace
                | Delete
                | Insert
        );
        if self.command {
            return edits || self.key == A;
        }
        if function_key(self.key) {
            return false;
        }
        !self.alt || edits || cfg!(target_os = "macos")
    }

    /// Whether `self`, a bound key, is what `pressed` means. Digits and
    /// signs need Shift on some keyboards (the digits of a French or Belgian
    /// one), so for those a Shift too many still counts.
    fn loosely(self, pressed: Chord) -> bool {
        pressed.shift
            && !self.shift
            && sign(self.key)
            && Chord {
                shift: false,
                ..pressed
            } == self
    }
}

fn function_key(k: Key) -> bool {
    let n = k.name();
    n.len() > 1 && n.starts_with('F') && n[1..].bytes().all(|b| b.is_ascii_digit())
}

/// A digit or a punctuation key.
fn sign(k: Key) -> bool {
    let s = k.symbol_or_name();
    let mut chars = s.chars();
    matches!((chars.next(), chars.next()), (Some(c), None) if c.is_ascii_digit() || c.is_ascii_punctuation())
}

/// Something a key can be bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub id: String,
    pub title: String,
    pub group: &'static str,
    /// The ids of the views it works in; empty: everywhere; one id with a
    /// `!` before it: everywhere but there.
    pub scope: &'static [&'static str],
    pub default: Option<Chord>,
}

pub const GROUP_GENERAL: &str = "General";
pub const GROUP_VIEWS: &str = "Views";
pub const GROUP_FLOW: &str = "Selected flow";
pub const GROUP_CONVERT: &str = "Convert the selection in a message you can edit";
pub const GROUP_WORKFLOWS: &str = "Run a workflow on what is selected";

/// Where the selected flow is on screen.
const FLOW_VIEWS: &[&str] = &["history", "sitemap"];
const ANY: &[&str] = &[];

/// The view an action works everywhere but in.
fn all_but(scope: &[&'static str]) -> Option<&'static str> {
    scope.first().and_then(|v| v.strip_prefix('!'))
}

/// Whether an action of this scope works in `view`.
fn covers(scope: &[&'static str], view: &str) -> bool {
    match all_but(scope) {
        Some(not) => view != not,
        None => scope.is_empty() || scope.contains(&view),
    }
}

/// Whether some view is in both scopes.
fn meet(a: &[&'static str], b: &[&'static str]) -> bool {
    if a.is_empty() || b.is_empty() || (all_but(a).is_some() && all_but(b).is_some()) {
        return true;
    }
    let (list, other) = if all_but(a).is_some() { (b, a) } else { (a, b) };
    list.iter().any(|v| covers(other, v))
}

/// Cmd+Space is Spotlight's on a Mac.
const SEND: &str = if cfg!(target_os = "macos") {
    "Ctrl+Enter"
} else {
    "Ctrl+Space"
};

type Row = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
);

/// Id, title, group, scope and default key.
#[rustfmt::skip]
const FIXED: &[Row] = &[
    ("palette", "Command Palette", GROUP_GENERAL, ANY, "Ctrl+P"),
    ("find", "Find in the message, or go to the filter", GROUP_GENERAL, &["!proxy"], "Ctrl+F"),
    ("nav.back", "Back", GROUP_GENERAL, ANY, "Alt+Left"),
    ("nav.forward", "Forward", GROUP_GENERAL, ANY, "Alt+Right"),
    ("appearance", "Appearance", GROUP_GENERAL, ANY, "Ctrl+Comma"),
    ("shortcuts", "Keyboard shortcuts", GROUP_GENERAL, ANY, ""),
    ("editor.lines", "Show or hide line numbers", GROUP_GENERAL, ANY, ""),
    ("menu.customise", "Customise menu", GROUP_GENERAL, ANY, ""),
    ("log", "Show or hide the log", GROUP_GENERAL, ANY, ""),
    ("agents.stop", "Stop all agents (kill switch)", GROUP_GENERAL, ANY, "Ctrl+Shift+K"),
    ("lock", "Unlock with your passphrase, or lock now", GROUP_GENERAL, ANY, ""),
    ("browser.open", "Open browser", GROUP_GENERAL, ANY, ""),
    ("engagement.new", "New engagement", GROUP_GENERAL, ANY, ""),
    ("intruder.new", "New Intruder attack", GROUP_GENERAL, ANY, ""),
    ("notes.new", "New note", GROUP_GENERAL, ANY, ""),
    ("findings.suppress", "Suppression rules", GROUP_GENERAL, ANY, ""),
    ("intercept", "Turn intercept on or off", "Proxy", ANY, "Ctrl+T"),
    ("held.forward", "Forward the held message, from any view", "Proxy", ANY, ""),
    ("held.drop", "Drop the held message, from any view", "Proxy", ANY, ""),
    ("proxy.toggle", "Start or stop the proxy", "Proxy", ANY, ""),
    ("recording", "Pause or resume recording", "Proxy", ANY, ""),
    ("proxy.intercept", "Go to Proxy › Intercept", "Proxy", ANY, ""),
    ("proxy.http-rules", "Go to Proxy › HTTP match and replace", "Proxy", ANY, ""),
    ("proxy.ws-rules", "Go to Proxy › WebSocket match and replace", "Proxy", ANY, ""),
    ("proxy.settings", "Go to Proxy › Settings", "Proxy", ANY, ""),
    ("queue.forward", "Forward, with edits", "Proxy", &["proxy"], "Ctrl+F"),
    ("queue.forward-as-received", "Forward as received", "Proxy", &["proxy"], "Ctrl+Shift+Enter"),
    ("queue.forward-hold-response", "Forward, and hold the response", "Proxy", &["proxy"], ""),
    ("queue.drop", "Drop", "Proxy", &["proxy"], "Ctrl+D"),
    ("queue.to-replay", "Send the held request to Replay", "Proxy", &["proxy"], "Ctrl+R"),
    ("queue.to-intruder", "Send the held request to Intruder", "Proxy", &["proxy"], "Ctrl+I"),
    ("queue.find", "Find in the held message, or go to the filter", "Proxy", &["proxy"], "Ctrl+S"),
    ("queue.forward-all", "Forward every held message", "Proxy", &["proxy"], ""),
    ("queue.drop-all", "Drop every held message", "Proxy", &["proxy"], ""),
    ("history.select-all", "Select every flow listed", "History", &["history"], "Ctrl+A"),
    ("history.filter", "History filter settings", "History", ANY, ""),
    ("history.clear-filter", "Clear History's filter", "History", ANY, ""),
    ("history.scope", "Hide or show out-of-scope flows", "History", ANY, ""),
    ("sitemap.filter", "Site map filter settings", "History", ANY, ""),
    ("replay.send", "Send", "Replay", &["replay"], SEND),
    ("replay.to-intruder", "Send the request shown to Intruder", "Replay", &["replay"], "Ctrl+I"),
    ("replay.save", "Save", "Replay", &["replay"], "Ctrl+S"),
    ("replay.paste", "New session from a pasted URL or curl command", "Replay", ANY, ""),
    ("replay.delete", "Delete the marked sessions", "Replay", &["replay"], "Delete"),
    ("replay.reopen", "Open the session closed last again", "Replay", ANY, ""),
    ("notes.save", "Save the note", "Notes", &["notes"], "Ctrl+S"),
    ("notes.paste-code", "Paste as a code block", "Notes", &["notes"], "Ctrl+Shift+V"),
    ("agent.approve", "Approve", "Agent", &["agent"], "Ctrl+Enter"),
    ("agent.reject", "Reject, with the reason typed", "Agent", &["agent"], "Ctrl+D"),
    ("agent.reason", "Go to the reason", "Agent", &["agent"], "Ctrl+R"),
    ("workflows.run-now", "Run now (the workflow shown)", GROUP_WORKFLOWS, &["workflows"], "Ctrl+Enter"),
];

fn view_default(id: &str) -> &'static str {
    match id {
        "history" => "Ctrl+1",
        "proxy" => "Ctrl+Shift+P",
        "replay" => "Ctrl+Shift+R",
        "project" => "Ctrl+4",
        "agent" => "Ctrl+5",
        "findings" => "Ctrl+6",
        "fuzzer" => "Ctrl+Shift+I",
        "sitemap" => "Ctrl+Shift+T",
        "dashboard" => "Ctrl+Shift+D",
        "decoder" => "Ctrl+9",
        "sessions" => "Ctrl+0",
        "search" => "Ctrl+Shift+F",
        _ => "",
    }
}

fn convert_default(id: &str) -> &'static str {
    match id {
        "url-encode" => "Ctrl+U",
        "url-decode" => "Ctrl+Shift+U",
        "html-encode" => "Ctrl+H",
        "html-decode" => "Ctrl+Shift+H",
        "base64-encode" => "Ctrl+B",
        "base64-decode" => "Ctrl+Shift+B",
        _ => "",
    }
}

/// Every action the app itself has, in the order the window lists them.
/// Workflows and extension views come and go with the project, so they are
/// not here ([`dynamic`]).
fn catalogue() -> Vec<Action> {
    let action = |id: String, title: String, group, scope, default: &str| Action {
        id,
        title,
        group,
        scope,
        default: Chord::parse(default),
    };
    let views = crate::modules::KNOWN_VIEWS.iter().map(|(id, title, _)| {
        action(
            format!("{VIEW}{id}"),
            format!("Go to {title}"),
            GROUP_VIEWS,
            ANY,
            view_default(id),
        )
    });
    let flows = crate::app::flow_actions().map(|(id, title)| {
        let key = match id.as_str() {
            "flow.replay" => "Ctrl+R",
            "flow.intruder" => "Ctrl+I",
            _ => "",
        };
        action(id, title, GROUP_FLOW, FLOW_VIEWS, key)
    });
    let conversions = crate::selection::CONVERSIONS.iter().map(|(id, label, _)| {
        action(
            format!("{CONVERT}{id}"),
            (*label).to_string(),
            GROUP_CONVERT,
            ANY,
            convert_default(id),
        )
    });
    let mut all: Vec<Action> = FIXED
        .iter()
        .map(|(id, title, group, scope, key)| {
            action((*id).into(), (*title).into(), group, scope, key)
        })
        .collect();
    let at = |all: &[Action], after: &str| {
        let last = all.iter().rposition(|a| a.group == after);
        last.map_or(all.len(), |i| i + 1)
    };
    let i = at(&all, GROUP_GENERAL);
    all.splice(i..i, views);
    let i = at(&all, "History");
    all.splice(i..i, flows);
    let i = at(&all, "Replay");
    all.splice(i..i, conversions);
    all
}

/// The title of an action that depends on the project, from its id.
fn dynamic(id: &str) -> Option<String> {
    if let Some(name) = id.strip_prefix(WORKFLOW).filter(|n| !n.is_empty()) {
        return Some(format!("Run workflow {name}"));
    }
    let view = id.strip_prefix(VIEW).filter(|v| v.starts_with("ext:"))?;
    Some(format!("Go to extension view {}", &view["ext:".len()..]))
}

/// The keys in use.
#[derive(Debug, Clone)]
pub struct Keymap {
    actions: Vec<Action>,
    /// The person's choices, as stored: an action id and its key, empty for
    /// none. Only what differs from the defaults.
    stored: BTreeMap<String, String>,
    /// What the two together come to.
    keys: BTreeMap<String, Chord>,
}

impl Default for Keymap {
    fn default() -> Self {
        Keymap::new(BTreeMap::new())
    }
}

impl Keymap {
    /// From the settings file. A choice it can't use (an unknown action, a
    /// key that can't be one, a key two actions share) does nothing, but
    /// stays in the file.
    pub fn new(stored: BTreeMap<String, String>) -> Keymap {
        let mut map = Keymap {
            actions: catalogue(),
            stored,
            keys: BTreeMap::new(),
        };
        map.resolve();
        map
    }

    fn resolve(&mut self) {
        self.keys.clear();
        let mut chosen = Vec::new();
        for (id, text) in self.stored.iter().take(MAX_STORED) {
            if !self.knows(id) {
                continue;
            }
            if text.is_empty() {
                chosen.push((id.clone(), None));
            } else if let Some(c) = Chord::parse(text).filter(|c| c.problem().is_none()) {
                chosen.push((id.clone(), Some(c)));
            }
        }
        // Choices first: a default another action was given the key of gets
        // out of the way.
        for (id, chord) in &chosen {
            if let Some(c) = chord
                && self.users(*c, id).is_empty()
            {
                self.keys.insert(id.clone(), *c);
            }
        }
        for i in 0..self.actions.len() {
            let a = &self.actions[i];
            if let Some(c) = a.default
                && !chosen.iter().any(|(id, _)| *id == a.id)
                && self.users(c, &a.id).is_empty()
            {
                self.keys.insert(a.id.clone(), c);
            }
        }
    }

    pub fn actions(&self) -> &[Action] {
        &self.actions
    }

    /// The choices to keep in the settings file.
    pub fn stored(&self) -> &BTreeMap<String, String> {
        &self.stored
    }

    fn action(&self, id: &str) -> Option<&Action> {
        self.actions.iter().find(|a| a.id == id)
    }

    pub fn knows(&self, id: &str) -> bool {
        self.action(id).is_some() || dynamic(id).is_some()
    }

    fn scope(&self, id: &str) -> &'static [&'static str] {
        self.action(id).map_or(ANY, |a| a.scope)
    }

    /// Whether `id` works in the view `view`.
    pub fn works_in(&self, id: &str, view: &str) -> bool {
        covers(self.scope(id), view)
    }

    pub fn title(&self, id: &str) -> String {
        self.action(id)
            .map(|a| a.title.clone())
            .or_else(|| dynamic(id))
            .unwrap_or_else(|| id.to_string())
    }

    pub fn chord(&self, id: &str) -> Option<Chord> {
        self.keys.get(id).copied()
    }

    /// The key of `id` for people; empty when it has none.
    pub fn label(&self, id: &str) -> String {
        self.chord(id).map(Chord::label).unwrap_or_default()
    }

    /// `text` with the key of `id` after it, for a tooltip.
    pub fn tip(&self, text: &str, id: &str) -> String {
        match self.chord(id) {
            Some(c) => format!("{text} ({})", c.label()),
            None => text.to_string(),
        }
    }

    /// The actions with a key of their own that are not the app's.
    pub fn dynamic_ids(&self, prefix: &str) -> Vec<String> {
        self.stored
            .keys()
            .filter(|id| id.starts_with(prefix) && dynamic(id).is_some())
            .cloned()
            .collect()
    }

    /// The other actions that `chord` runs in a view `id` works in.
    pub fn users(&self, chord: Chord, id: &str) -> Vec<String> {
        let scope = self.scope(id);
        self.keys
            .iter()
            .filter(|(other, c)| {
                **c == chord && other.as_str() != id && meet(scope, self.scope(other))
            })
            .map(|(other, _)| other.clone())
            .collect()
    }

    /// Whether `id` has another key than by default.
    pub fn changed(&self, id: &str) -> bool {
        self.stored.contains_key(id)
    }

    /// Give `id` this key, or none, taking it from the actions that have it.
    pub fn set(&mut self, id: &str, chord: Option<Chord>) {
        if let Some(c) = chord {
            for other in self.users(c, id) {
                self.store(&other, None);
            }
        }
        self.store(id, chord);
        self.resolve();
    }

    fn store(&mut self, id: &str, chord: Option<Chord>) {
        if self.action(id).and_then(|a| a.default) == chord {
            self.stored.remove(id);
        } else {
            let text = chord.map(Chord::store).unwrap_or_default();
            self.stored.insert(id.into(), text);
        }
    }

    pub fn default_of(&self, id: &str) -> Option<Chord> {
        self.action(id).and_then(|a| a.default)
    }

    pub fn reset_all(&mut self) {
        self.stored.clear();
        self.resolve();
    }

    /// What `pressed` runs in the view `view`.
    fn hit(&self, pressed: Chord, view: &str) -> Option<(&str, Chord)> {
        let find = |ok: &dyn Fn(Chord) -> bool| {
            self.keys
                .iter()
                .find(|(id, c)| ok(**c) && self.works_in(id, view))
                .map(|(id, c)| (id.as_str(), *c))
        };
        find(&|c| c == pressed).or_else(|| find(&|c| c.loosely(pressed)))
    }
}

/// The actions whose keys were pressed in this frame, in order, with those
/// events taken so nothing else acts on them. `typing`: a field has the
/// keyboard, which keeps the keys it uses. A key held down runs its action
/// once. Only the actions `allowed` says are looked at.
pub fn take(
    events: &mut Vec<Event>,
    keys: &Keymap,
    view: &str,
    typing: bool,
    allowed: impl Fn(&str) -> bool,
) -> Vec<String> {
    pick(events, |pressed| {
        keys.hit(pressed, view)
            .filter(|(id, c)| allowed(id) && !(typing && c.yields()))
            .map(|(id, _)| id.to_string())
    })
}

/// Take the presses `hit` knows; what it says of each, repeats left out.
fn pick<T>(events: &mut Vec<Event>, hit: impl Fn(Chord) -> Option<T>) -> Vec<T> {
    let mut run = Vec::new();
    let mut i = 0;
    while i < events.len() {
        let Event::Key {
            key,
            pressed: true,
            repeat,
            modifiers,
            ..
        } = events[i]
        else {
            i += 1;
            continue;
        };
        let Some(what) = Chord::pressed(key, modifiers).and_then(&hit) else {
            i += 1;
            continue;
        };
        if !repeat {
            run.push(what);
        }
        events.remove(i);
        // The character it types follows; a field the action focuses must
        // not get it.
        if matches!(events.get(i), Some(Event::Text(_))) {
            events.remove(i);
        }
    }
    run
}

/// What was pressed while the window waits for a new key, with every
/// keyboard event taken. Copy, cut and paste do not arrive as keys.
pub fn capture(events: &mut Vec<Event>) -> Option<Capture> {
    let mut got = None;
    events.retain(|e| {
        let new = match e {
            Event::Key {
                key: Key::Escape,
                pressed: true,
                ..
            } => Capture::Cancelled,
            Event::Key {
                key,
                pressed: true,
                repeat: false,
                modifiers,
                ..
            } => match Chord::pressed(*key, *modifiers) {
                Some(c) => Capture::Pressed(c),
                None => return false,
            },
            Event::Copy | Event::Cut | Event::Paste(_) => Capture::Pressed(Chord {
                command: true,
                shift: false,
                alt: false,
                key: match e {
                    Event::Copy => Key::C,
                    Event::Cut => Key::X,
                    _ => Key::V,
                },
            }),
            Event::Key { .. } | Event::Text(_) => return false,
            _ => return true,
        };
        got.get_or_insert(new);
        false
    });
    got
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capture {
    Pressed(Chord),
    Cancelled,
}

fn find_key() -> egui::Id {
    egui::Id::unique("keymap-find")
}

/// The conversions with a key, by their place in `CONVERSIONS`.
type ConvertKeys = std::sync::Arc<Vec<(usize, Chord)>>;

fn convert_key() -> egui::Id {
    egui::Id::unique("keymap-convert")
}

fn convert_keys(keys: &Keymap) -> ConvertKeys {
    let all = crate::selection::CONVERSIONS.iter().enumerate();
    std::sync::Arc::new(
        all.filter_map(|(i, c)| Some((i, keys.chord(&format!("{CONVERT}{}", c.0))?)))
            .collect(),
    )
}

/// Keep the keys the message editors read themselves where they find them.
pub fn set_active(ctx: &egui::Context, keys: &Keymap) {
    let convert = convert_keys(keys);
    ctx.data_mut(|d| d.insert_temp(convert_key(), convert));
}

/// Keep the key that finds in a message in the view shown.
pub fn set_find(ctx: &egui::Context, keys: &Keymap, view: &str) {
    let id = if keys.works_in("find", view) {
        "find"
    } else {
        "queue.find"
    };
    let find = keys.chord(id);
    ctx.data_mut(|d| d.insert_temp(find_key(), find));
}

fn active_convert(ctx: &egui::Context) -> ConvertKeys {
    ctx.data(|d| d.get_temp(convert_key())).unwrap_or_default()
}

/// The key of the conversion at `index` in `CONVERSIONS`, for its menu item.
pub fn convert_label(ctx: &egui::Context, index: usize) -> String {
    let keys = active_convert(ctx);
    let key = keys.iter().find(|(i, _)| *i == index);
    key.map(|(_, c)| c.label()).unwrap_or_default()
}

/// The conversions whose keys were pressed, as places in `CONVERSIONS`, for
/// the message editor whose text or hex has the focus; the events are taken,
/// also from the text field, which deletes with some of these keys.
pub fn take_convert(ctx: &egui::Context) -> Vec<usize> {
    let keys = active_convert(ctx);
    let hit = |p| {
        let find = |ok: &dyn Fn(Chord) -> bool| keys.iter().find(|(_, c)| !c.yields() && ok(*c));
        find(&|c| c == p)
            .or_else(|| find(&|c| c.loosely(p)))
            .map(|(i, _)| *i)
    };
    ctx.input_mut(|i| pick(&mut i.events, hit))
}

/// Whether the key that finds ([`set_find`]) was pressed, for the focused message editor;
/// the event is taken.
pub fn take_find(ctx: &egui::Context) -> bool {
    let find: Option<Option<Chord>> = ctx.data(|d| d.get_temp(find_key()));
    let Some(chord) = find.unwrap_or_else(|| Chord::parse("Ctrl+F")) else {
        return false;
    };
    let hit = |p| (!chord.yields() && (p == chord || chord.loosely(p))).then_some(());
    !ctx.input_mut(|i| pick(&mut i.events, hit)).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chord(s: &str) -> Chord {
        Chord::parse(s).unwrap_or_else(|| panic!("{s}"))
    }

    fn map(pairs: &[(&str, &str)]) -> Keymap {
        Keymap::new(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    fn press(s: &str) -> Event {
        let c = chord(s);
        Event::Key {
            key: c.key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers {
                alt: c.alt,
                ctrl: c.command,
                shift: c.shift,
                mac_cmd: false,
                command: c.command,
            },
        }
    }

    fn ran(k: &Keymap, view: &str, typing: bool, s: &str) -> Vec<String> {
        take(&mut vec![press(s)], k, view, typing, |_| true)
    }

    #[test]
    fn chords_read_back_what_they_write() {
        for s in ["Ctrl+Shift+K", "Alt+Left", "Delete", "Ctrl+Shift+Alt+F5"] {
            assert_eq!(Chord::parse(&chord(s).store()), Some(chord(s)), "{s}");
        }
        for key in Key::ALL.iter().filter(|k| !is_modifier(**k)) {
            let c = Chord {
                command: true,
                shift: false,
                alt: true,
                key: *key,
            };
            assert_eq!(Chord::parse(&c.store()), Some(c));
        }
        assert_eq!(chord("Ctrl++").key, Key::Plus);
        assert_eq!(chord("ctrl + shift + f"), chord("Ctrl+Shift+F"));
        for bad in ["", "Ctrl", "Ctrl+", "Ctrl+Ctrl+K", "Hyper+K", "Ctrl+Nope"] {
            assert_eq!(Chord::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_default_is_a_key_that_works_and_none_collide() {
        let k = Keymap::default();
        let mut ids: Vec<&str> = k.actions().iter().map(|a| a.id.as_str()).collect();
        let n = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), n);
        for (id, _, _, scope, key) in FIXED {
            assert!(key.is_empty() || Chord::parse(key).is_some(), "{id}: {key}");
            for v in *scope {
                let v = &v.trim_start_matches('!');
                assert!(crate::modules::KNOWN_VIEWS.iter().any(|(k, _, _)| k == v));
            }
        }
        for a in k.actions() {
            if let Some(c) = a.default {
                assert_eq!(c.problem(), None, "{}", a.id);
                assert_eq!(k.chord(&a.id), Some(c), "{} lost its key", a.id);
            }
        }
        assert_eq!(k.chord("view.history"), Some(chord("Ctrl+1")));
        for (id, key) in [
            ("flow.replay", "Ctrl+R"),
            ("flow.intruder", "Ctrl+I"),
            ("intercept", "Ctrl+T"),
            ("view.sitemap", "Ctrl+Shift+T"),
            ("view.proxy", "Ctrl+Shift+P"),
            ("view.replay", "Ctrl+Shift+R"),
            ("view.fuzzer", "Ctrl+Shift+I"),
            ("view.dashboard", "Ctrl+Shift+D"),
            ("palette", "Ctrl+P"),
            ("agents.stop", "Ctrl+Shift+K"),
        ] {
            assert_eq!(k.chord(id), Some(chord(key)), "{id}");
        }
        assert!(k.stored().is_empty());
    }

    #[test]
    fn one_key_does_what_the_view_says() {
        let k = Keymap::default();
        assert_eq!(ran(&k, "replay", false, SEND), ["replay.send"]);
        assert_eq!(ran(&k, "proxy", false, "Ctrl+F"), ["queue.forward"]);
        assert_eq!(ran(&k, "proxy", false, "Ctrl+S"), ["queue.find"]);
        for view in ["history", "replay", "ext:jwt/editor"] {
            assert_eq!(ran(&k, view, true, "Ctrl+F"), ["find"], "{view}");
        }
        for (view, does) in [
            ("history", "flow.intruder"),
            ("replay", "replay.to-intruder"),
            ("proxy", "queue.to-intruder"),
        ] {
            assert_eq!(ran(&k, view, true, "Ctrl+I"), [does]);
        }
        assert_eq!(ran(&k, "agent", false, "Ctrl+Enter"), ["agent.approve"]);
        assert!(ran(&k, "decoder", false, "Ctrl+Enter").is_empty());
        assert_eq!(ran(&k, "decoder", false, "Ctrl+1"), ["view.history"]);
        // Shift makes another key of a letter, not of a digit.
        assert_eq!(ran(&k, "decoder", false, "Ctrl+Shift+F"), ["view.search"]);
        assert!(ran(&k, "decoder", false, "Ctrl+Shift+J").is_empty());
        assert_eq!(ran(&k, "decoder", false, "Ctrl+Shift+1"), ["view.history"]);
        assert!(ran(&k, "decoder", false, "Ctrl+Alt+1").is_empty());
        // Ctrl+Shift+Enter without a key does not fall back to Ctrl+Enter.
        let k = map(&[("queue.forward-as-received", "")]);
        assert!(ran(&k, "proxy", false, "Ctrl+Shift+Enter").is_empty());
    }

    #[test]
    fn a_text_field_keeps_the_keys_it_uses() {
        let k = map(&[
            ("workflow.a", "J"),
            ("workflow.b", "F6"),
            ("workflow.c", "Alt+J"),
        ]);
        assert_eq!(ran(&k, "history", false, "J"), ["workflow.a"]);
        assert!(ran(&k, "history", true, "J").is_empty());
        assert_eq!(ran(&k, "history", true, "F6"), ["workflow.b"]);
        assert!(ran(&k, "history", true, "Ctrl+A").is_empty());
        assert!(ran(&k, "history", true, "Alt+Left").is_empty());
        assert!(ran(&k, "replay", true, "Delete").is_empty());
        assert_eq!(ran(&k, "history", true, "Ctrl+R"), ["flow.replay"]);
        if !cfg!(target_os = "macos") {
            assert_eq!(ran(&k, "history", true, "Alt+J"), ["workflow.c"]);
        }
    }

    #[test]
    fn a_held_key_runs_once_and_leaves_no_text_behind() {
        let k = map(&[("workflow.a", "J")]);
        let mut again = press("J");
        if let Event::Key { repeat, .. } = &mut again {
            *repeat = true;
        }
        let typed = || Event::Text("j".into());
        let mut events = vec![press("J"), typed(), again, typed(), Event::Text("x".into())];
        let run = take(&mut events, &k, "history", false, |_| true);
        assert_eq!(run, ["workflow.a"]);
        assert_eq!(events, [Event::Text("x".into())]);
        // What may not run now is left for others.
        let mut events = vec![press("J")];
        assert!(take(&mut events, &k, "history", false, |id| id == "palette").is_empty());
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn a_choice_takes_the_key_from_the_default() {
        let mut k = Keymap::default();
        let c = chord("Ctrl+T");
        assert_eq!(k.users(c, "workflow.scan"), ["intercept"]);
        k.set("workflow.scan", Some(c));
        assert_eq!(k.chord("workflow.scan"), Some(c));
        assert_eq!(k.chord("intercept"), None);
        assert!(k.changed("intercept"));
        // The same after a restart.
        let again = Keymap::new(k.stored().clone());
        assert_eq!(again.chord("intercept"), None);
        assert_eq!(again.chord("workflow.scan"), Some(c));
        // Back to the default, which takes it back.
        k.set("intercept", k.default_of("intercept"));
        assert!(!k.changed("intercept"));
        assert_eq!(k.chord("workflow.scan"), None);
        k.reset_all();
        assert!(k.stored().is_empty());
        assert_eq!(k.chord("intercept"), Some(c));
    }

    #[test]
    fn the_same_key_in_views_apart_is_no_conflict() {
        let k = Keymap::default();
        assert!(k.users(chord("Ctrl+S"), "agent.approve").is_empty());
        assert_eq!(
            k.users(chord("Ctrl+S"), "log"),
            ["notes.save", "queue.find", "replay.save"]
        );
        assert_eq!(
            k.users(chord("Ctrl+D"), "log"),
            ["agent.reject", "queue.drop"]
        );
    }

    #[test]
    fn a_settings_file_with_mistakes_still_works() {
        let k = map(&[
            ("intercept", "Hyper+Q"),
            ("log", "Ctrl+C"),
            ("from.the.future", "Ctrl+J"),
            ("workflow.a", "Ctrl+J"),
            ("workflow.b", "Ctrl+J"),
            ("view.ext:jwt/editor", "Ctrl+1"),
        ]);
        assert_eq!(k.chord("intercept"), Some(chord("Ctrl+T")));
        assert_eq!(k.chord("log"), None);
        assert_eq!(k.chord("from.the.future"), None);
        assert_eq!(k.chord("workflow.a"), Some(chord("Ctrl+J")));
        assert_eq!(k.chord("workflow.b"), None);
        // A choice beats a default, also when the file does not clear it.
        assert_eq!(k.chord("view.history"), None);
        assert_eq!(k.chord("view.ext:jwt/editor"), Some(chord("Ctrl+1")));
        // Nothing is lost from the file.
        assert_eq!(k.stored().len(), 6);
    }

    #[test]
    fn keys_the_app_needs_are_refused() {
        for s in [
            "Escape",
            "Tab",
            "Ctrl+Tab",
            "Ctrl+C",
            "Ctrl+V",
            "Ctrl+X",
            "Ctrl+Z",
            "Ctrl+Shift+Z",
            "Ctrl+Plus",
            "Ctrl+Minus",
            "Enter",
            "Shift+Enter",
            "Space",
            "Up",
            "PageDown",
        ] {
            assert!(chord(s).problem().is_some(), "{s}");
        }
        assert_eq!(
            chord("Ctrl+Alt+E").problem().is_some(),
            !cfg!(target_os = "macos")
        );
        for s in [
            "F5",
            "J",
            "Shift+J",
            "Alt+1",
            "Ctrl+Shift+C",
            "Ctrl+Up",
            "Delete",
        ] {
            assert_eq!(chord(s).problem(), None, "{s}");
        }
    }

    #[test]
    fn capture_takes_every_key_and_the_first_one_counts() {
        let mut events = vec![
            Event::Text("k".into()),
            press("Ctrl+Shift+K"),
            press("Ctrl+J"),
            Event::PointerGone,
        ];
        assert_eq!(
            capture(&mut events),
            Some(Capture::Pressed(chord("Ctrl+Shift+K")))
        );
        assert_eq!(events, [Event::PointerGone]);
        assert_eq!(
            capture(&mut vec![Event::Copy]),
            Some(Capture::Pressed(chord("Ctrl+C")))
        );
        assert_eq!(
            capture(&mut vec![press("Escape")]),
            Some(Capture::Cancelled)
        );
        assert_eq!(capture(&mut vec![]), None);
    }

    /// Ctrl+J arrives as Ctrl, then J: the first is not the new key.
    #[test]
    fn a_modifier_going_down_is_waited_out() {
        for name in ["ControlLeft", "ShiftRight", "AltLeft", "SuperLeft"] {
            let key = Key::from_name(name).unwrap();
            assert_eq!(Chord::pressed(key, Modifiers::COMMAND), None, "{name}");
            assert_eq!(Chord::parse(name), None, "{name}");
        }
        let mut events = vec![press("Ctrl+J")];
        let Event::Key { key, .. } = &mut events[0] else {
            unreachable!()
        };
        *key = Key::ControlLeft;
        assert_eq!(capture(&mut events), None);
        assert!(events.is_empty());
        assert_eq!(
            capture(&mut vec![press("Ctrl+J")]),
            Some(Capture::Pressed(chord("Ctrl+J")))
        );
    }

    #[test]
    fn ctrl_without_cmd_on_a_mac_is_no_chord() {
        let raw = Modifiers {
            ctrl: true,
            ..Modifiers::NONE
        };
        assert_eq!(Chord::pressed(Key::K, raw), None);
        assert_eq!(
            Chord::pressed(Key::K, Modifiers::COMMAND).unwrap().store(),
            "Ctrl+K"
        );
    }

    #[test]
    fn conversions_have_the_keys_asked_for() {
        let k = Keymap::default();
        for (id, key) in [
            ("url-encode", "Ctrl+U"),
            ("url-decode", "Ctrl+Shift+U"),
            ("html-encode", "Ctrl+H"),
            ("html-decode", "Ctrl+Shift+H"),
            ("base64-encode", "Ctrl+B"),
            ("base64-decode", "Ctrl+Shift+B"),
        ] {
            assert_eq!(k.chord(&format!("{CONVERT}{id}")), Some(chord(key)), "{id}");
        }
        // The others are there to be given one.
        assert!(k.knows("convert.hex-encode"));
        assert_eq!(k.chord("convert.hex-encode"), None);
    }

    /// Everywhere but in Proxy, where the same key forwards.
    #[test]
    fn a_scope_can_leave_one_view_out() {
        let not = &["!proxy"][..];
        assert!(meet(not, ANY) && meet(ANY, not) && meet(not, not));
        assert!(!meet(not, &["proxy"]) && !meet(&["proxy"], not));
        assert!(meet(not, FLOW_VIEWS) && meet(&["proxy", "replay"], not));
        let k = Keymap::default();
        assert_eq!(k.users(chord("Ctrl+F"), "replay.save"), ["find"]);
        assert_eq!(k.users(chord("Ctrl+F"), "queue.drop"), ["queue.forward"]);
        let both = ["find", "queue.forward"];
        assert_eq!(k.users(chord("Ctrl+F"), "log"), both);
    }

    /// The focused message editor looks for the key of the view it is in.
    #[test]
    fn the_editors_find_key_follows_the_view() {
        let k = Keymap::default();
        for (view, key, found) in [
            ("replay", "Ctrl+F", true),
            ("replay", "Ctrl+S", false),
            ("proxy", "Ctrl+F", false),
            ("proxy", "Ctrl+S", true),
        ] {
            let ctx = egui::Context::default();
            set_find(&ctx, &k, view);
            let input = egui::RawInput {
                events: vec![press(key)],
                ..Default::default()
            };
            let mut got = false;
            let mut out = ctx.run_ui(input, |u| got |= take_find(u.ctx()));
            out.textures_delta.clear();
            assert_eq!(got, found, "{view} {key}");
        }
    }

    #[test]
    fn a_tip_names_the_key_in_use() {
        let k = map(&[("intercept", "F8")]);
        assert_eq!(k.tip("Intercept", "intercept"), "Intercept (F8)");
        assert_eq!(k.tip("Log", "log"), "Log");
        assert_eq!(k.title("workflow.x"), "Run workflow x");
    }
}
