//! Working in one project with others: a change somebody else made to what is
//! being edited here, and what others have open.
//!
//! An unsaved draft is never replaced by what somebody else saved, and the
//! daemon refuses to save it over that (`oxytalon_api::versions`). The person
//! is told as soon as it happens and chooses: take theirs, or keep their own
//! and save it over the other one. **A new editor whose save puts a whole
//! text or list in the place of the stored one goes in [`App::drafts`]**, and
//! in `drop_draft` and `read_again`.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use oxytalon_api::pb;
use serde_json::json;

use super::{AMBER, App, View};
use crate::client::ApiKind;

/// How often to say again what is open. The daemon forgets it after 45 s.
const SAY_EVERY: Duration = Duration::from_secs(15);
/// An event about this window's own save can come before the save's answer.
const SETTLE: Duration = Duration::from_millis(500);

/// A change somebody made.
#[derive(Clone, Debug, PartialEq)]
struct Change {
    change: u64,
    by: String,
    at: Instant,
    /// It is not this window's own, and what is shown was asked for again.
    theirs: bool,
}

pub(super) struct Together {
    /// Tells this window from the person's other ones.
    client: String,
    changed: HashMap<String, Change>,
    /// Drafts held at their version, and since when their editor is gone.
    held: HashMap<String, Option<Instant>>,
    said: Vec<String>,
    said_at: Option<Instant>,
    open: Vec<pb::Open>,
    asked: bool,
    open_rx: Option<Receiver<Result<Vec<pb::Open>, String>>>,
}

impl Default for Together {
    fn default() -> Self {
        Self {
            client: client_id(),
            changed: HashMap::new(),
            held: HashMap::new(),
            said: Vec::new(),
            said_at: None,
            open: Vec::new(),
            asked: false,
            open_rx: None,
        }
    }
}

/// Not a secret: only no other window has the same.
fn client_id() -> String {
    use std::hash::{BuildHasher, RandomState};
    let n = RandomState::new().hash_one(std::process::id());
    format!("desktop-{n:016x}")
}

impl Together {
    /// Who has what open is to be asked for again.
    pub(super) fn ask(&mut self) {
        self.asked = false;
    }

    fn note(&mut self, thing: String, change: u64, by: &str, at: Instant) {
        let newer = self.changed.get(&thing).is_none_or(|c| c.change < change);
        if newer {
            let by = who(by).to_string();
            self.changed.insert(
                thing,
                Change {
                    change,
                    by,
                    at,
                    theirs: false,
                },
            );
        }
    }

    /// What others changed and nobody looked at yet; own changes are dropped.
    fn settle(&mut self, now: Instant, is_own: impl Fn(&str, u64) -> bool) -> Vec<String> {
        self.changed.retain(|t, c| !is_own(t, c.change));
        let mut out = Vec::new();
        for (thing, c) in &mut self.changed {
            if !c.theirs && now.duration_since(c.at) >= SETTLE {
                c.theirs = true;
                out.push(thing.clone());
            }
        }
        out
    }

    /// The drafts that are saved or given up. A moment later than seen: a
    /// dialog closes when its save is sent, and the save takes the version
    /// held.
    fn let_go(&mut self, now: Instant, unsaved: impl Fn(&str) -> bool) -> Vec<String> {
        let mut out = Vec::new();
        self.held.retain(|thing, gone| {
            if unsaved(thing) {
                return true;
            }
            let since = *gone.get_or_insert(now);
            let keep = now.duration_since(since) < SETTLE;
            if !keep {
                out.push(thing.clone());
            }
            keep
        });
        out
    }

    /// The change of `thing` that a draft made from `held` does not have, and
    /// who made it. `refused` is one that only a refused save told of.
    fn newer(&self, thing: &str, held: Option<u64>, refused: Option<u64>) -> Option<(u64, &str)> {
        let held = held?;
        let told = self
            .changed
            .get(thing)
            .filter(|c| c.theirs && c.change > held);
        let refused = refused.filter(|n| *n > held);
        match (told, refused) {
            (Some(c), r) if r.is_none_or(|n| n <= c.change) => Some((c.change, &c.by)),
            (_, Some(n)) => Some((n, "Somebody")),
            _ => None,
        }
    }

    /// Who else has one of `mine` open: the name and the thing.
    fn others<'a>(&'a self, mine: &'a [String]) -> Vec<(&'a str, &'a str)> {
        let mut out: Vec<(&str, &str)> = self
            .open
            .iter()
            .filter(|o| o.client != self.client)
            .flat_map(|o| {
                mine.iter()
                    .filter(|t| o.things.contains(t))
                    .map(|t| (o.person.as_str(), t.as_str()))
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// `user:bob` as people say it.
fn who(actor: &str) -> &str {
    actor.strip_prefix("user:").unwrap_or(actor)
}

/// An editor on this screen that saves a whole text or list.
struct Draft {
    thing: String,
    /// In the middle of a sentence.
    label: String,
    unsaved: bool,
}

/// What a person chose about a newer version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Choice {
    Theirs,
    Mine,
}

/// A newer version of what is being edited.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Newer {
    thing: String,
    text: String,
    change: u64,
}

impl Newer {
    /// The line with its two buttons.
    pub(super) fn show(&self, ui: &mut egui::Ui) -> Option<Choice> {
        let mut choice = None;
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(AMBER, &self.text);
            if ui
                .button("Take theirs")
                .on_hover_text("Give up your unsaved changes and show the newer version")
                .clicked()
            {
                choice = Some(Choice::Theirs);
            }
            if ui
                .button("Keep mine")
                .on_hover_text("Go on with yours. Saving it then replaces the newer version")
                .clicked()
            {
                choice = Some(Choice::Mine);
            }
        });
        choice
    }
}

fn setting_label(thing: &str) -> &'static str {
    match thing {
        "intercept.rules" => "the interception rules",
        "proxy.connection" => "the HTTP version and connection settings",
        "collaborator.everywhere" => "the Collaborator Everywhere settings",
        "proxy.response_mods" => "the response modification settings",
        "proxy.logging" => "the history logging settings",
        "proxy.listeners" => "the proxy listeners",
        "network.hosts" => "the hostname overrides",
        "network.upstream" => "the upstream proxies",
        "network.passthrough" => "the TLS pass-through hosts",
        _ => "these settings",
    }
}

impl App {
    /// Every editor whose save replaces what is stored, also those of views
    /// not shown now: their drafts are kept.
    fn drafts(&self) -> Vec<Draft> {
        let mut out = Vec::new();
        let mut add = |thing: String, label: String, unsaved: bool| {
            out.push(Draft {
                thing,
                label,
                unsaved,
            });
        };
        for (thing, unsaved) in self
            .proxy_settings
            .unsaved()
            .into_iter()
            .chain(self.network.unsaved())
        {
            add(thing.into(), setting_label(thing).into(), unsaved);
        }
        for (thing, label, unsaved) in [
            (
                "highlight.rules",
                "the highlighter rules",
                self.highlight.unsaved(),
            ),
            (
                "panes.defs",
                "the message panes",
                self.panes_settings.dirty(),
            ),
            ("pipes.tools", "the external tools", self.pipes.dirty()),
            ("resource.pools", "the resource pools", self.pools.unsaved()),
            (
                "findings.suppress",
                "the suppression rules",
                self.verify.rules.unsaved(),
            ),
            (
                "crawl.browser.do_not_click",
                "the do-not-click list",
                self.crawl.b.list_unsaved(),
            ),
            (SCOPE, "the working scope", self.scope.dirty),
        ] {
            add(thing.into(), label.into(), unsaved);
        }
        if let Some(api) = self.apiwb.authz.api {
            add(
                format!("{AUTHZ}{api}"),
                "this API's authorization policy".into(),
                self.apiwb.authz.unsaved(),
            );
        }
        // A starter workflow that is only looked at is not one of these.
        let w = &self.workflows;
        if let Some(name) = &w.selected
            && w.list.iter().any(|i| i["name"] == name.as_str())
        {
            add(
                format!("workflow:{name}"),
                format!("the workflow {name}"),
                w.dirty,
            );
        }
        if let Some(name) = self.stepper.opened() {
            add(
                format!("workflow:{name}"),
                format!("the chain {name}"),
                self.stepper.unsaved(),
            );
        }
        if let Some(id) = self.replay_selected {
            add(
                format!("replay:{id}"),
                "this Replay session's request".into(),
                self.replay_editor.is_modified(),
            );
        }
        if let Some(d) = &self.rule_dialog
            && let Some(id) = d.editing
        {
            let kind = if d.ws { "ws_rule" } else { "rule" };
            add(format!("{kind}:{id}"), "this rule".into(), true);
        }
        if let Some(id) = self.manual.as_ref().and_then(|f| f.id) {
            add(format!("finding:{id}"), "this finding".into(), true);
        }
        out
    }

    /// Give up the unsaved changes of `thing`.
    fn drop_draft(&mut self, thing: &str) {
        match thing {
            "highlight.rules" => self.highlight.drop_edits(),
            "panes.defs" => self.panes_settings.drop_edits(),
            "pipes.tools" => self.pipes.drop_edits(),
            "resource.pools" => self.pools.drop_edits(),
            "findings.suppress" => self.verify.rules.drop_edits(),
            "crawl.browser.do_not_click" => self.crawl.b.drop_edits(),
            SCOPE => {
                self.scope.dirty = false;
                self.scope_on_status();
            }
            _ => {
                self.proxy_settings.drop_edits(thing);
                self.network.drop_edits(thing);
            }
        }
        let Some((kind, id)) = thing.split_once(':') else {
            if thing.starts_with(AUTHZ) {
                self.apiwb.authz.drop_edits();
            }
            return;
        };
        match kind {
            "workflow" => {
                if self.workflows.selected.as_deref() == Some(id) {
                    self.workflows.dirty = false;
                }
                if self.stepper.opened() == Some(id) {
                    self.stepper.drop_edits();
                }
            }
            "replay" => {
                let saved = self.replay_editor.original().to_vec();
                self.replay_editor.set(saved);
            }
            "rule" | "ws_rule" => self.rule_dialog = None,
            "finding" => self.manual = None,
            _ => {}
        }
    }

    /// Ask for `thing` again where it was shown. An editor with unsaved
    /// changes keeps them.
    fn read_again(&mut self, thing: &str) {
        match thing {
            "network.hosts" | "network.upstream" | "network.passthrough" => {
                if self.network.loaded() {
                    self.backend.get_network_settings();
                }
            }
            "collaborator.everywhere" => self.backend.collab_everywhere(),
            "panes.defs" => self.panes_settings.forget(),
            "pipes.tools" => self.pipes.forget(),
            "resource.pools" => self.backend.resource_pools(),
            "findings.suppress" => self.suppress_rules_again(),
            "crawl.browser.do_not_click" => {
                if self.crawl.b.settings.is_some() {
                    self.backend.browser_crawl_settings();
                }
            }
            SCOPE => self.backend.status(),
            // The others have an event of their own.
            _ => {}
        }
        if let Some(api) = thing.strip_prefix(AUTHZ)
            && let Ok(api) = api.parse::<i64>()
            && self.apiwb.authz.api == Some(api)
        {
            self.backend
                .api_json(ApiKind::AuthzPolicy, json!({ "api": api }));
        }
        match thing.split_once(':') {
            Some(("workflow", name)) => {
                let w = &mut self.workflows;
                if w.selected.as_deref() == Some(name) && !w.dirty {
                    w.wanted = Some(name.to_string());
                }
                self.backend.workflow_list();
                if self.stepper.opened() == Some(name) && !self.stepper.unsaved() {
                    self.stepper.open_again();
                }
            }
            Some(("replay", id)) => {
                self.backend.list_replay();
                if let Ok(id) = id.parse()
                    && self.replay_selected == Some(id)
                {
                    self.backend.get_replay(id);
                }
            }
            _ => {}
        }
    }

    /// The daemon says that `thing` was saved.
    pub(super) fn saved_by(&mut self, actor: &str, s: pb::Saved) {
        self.together.note(s.thing, s.change, actor, Instant::now());
    }

    /// What this window shows or edits, as others are told.
    fn open_things(&self, drafts: &[Draft]) -> Vec<String> {
        let mut out: Vec<String> = drafts
            .iter()
            .filter(|d| d.unsaved)
            .map(|d| d.thing.clone())
            .collect();
        out.extend(match self.view {
            View::Replay => self.replay_selected.map(|id| format!("replay:{id}")),
            View::Findings => self.findings.selected.map(|id| format!("finding:{id}")),
            View::Workflows => self
                .workflows
                .selected
                .as_ref()
                .map(|n| format!("workflow:{n}")),
            View::Stepper => self.stepper.opened().map(|n| format!("workflow:{n}")),
            View::Notes => self
                .notes
                .open
                .as_ref()
                .and_then(|o| o.id)
                .map(|id| format!("note:{id}")),
            _ => None,
        });
        out.sort_unstable();
        out.dedup();
        // What the daemon takes.
        out.truncate(16);
        out
    }

    pub(super) fn together_tick(&mut self) {
        if !self.backend.is_connected() {
            self.together.said_at = None;
            self.together.asked = false;
            return;
        }
        let keys = self.backend.keys();
        let drafts = self.drafts();
        let now = Instant::now();
        for d in drafts.iter().filter(|d| d.unsaved) {
            keys.hold(&d.thing);
            self.together.held.insert(d.thing.clone(), None);
        }
        for thing in self
            .together
            .let_go(now, |t| drafts.iter().any(|d| d.unsaved && d.thing == t))
        {
            keys.release(&thing);
        }
        for thing in self.together.settle(now, |t, n| keys.is_own(t, n)) {
            self.read_again(&thing);
        }
        let mine = self.open_things(&drafts);
        let t = &mut self.together;
        let again = t
            .said_at
            .is_none_or(|at| now.duration_since(at) >= SAY_EVERY && !mine.is_empty());
        if again || mine != t.said {
            t.said_at = Some(now);
            t.said.clone_from(&mine);
            self.backend.set_open(t.client.clone(), mine);
        }
        if !t.asked && t.open_rx.is_none() {
            t.asked = true;
            t.open_rx = Some(self.backend.list_open());
        }
        match t.open_rx.as_ref().map(Receiver::try_recv) {
            Some(Ok(r)) => {
                t.open_rx = None;
                // An older daemon has no such list.
                t.open = r.unwrap_or_default();
            }
            Some(Err(TryRecvError::Disconnected)) => t.open_rx = None,
            _ => {}
        }
    }

    /// A newer version of `d`, when it has unsaved changes.
    fn newer_of(&self, d: &Draft) -> Option<Newer> {
        if !d.unsaved {
            return None;
        }
        let keys = self.backend.keys();
        let (change, by) =
            self.together
                .newer(&d.thing, keys.held(&d.thing), keys.refused(&d.thing))?;
        Some(Newer {
            text: format!("{by} changed {} while you were editing.", d.label),
            thing: d.thing.clone(),
            change,
        })
    }

    /// For a dialog that shows the notice itself, taken out of `self` while
    /// it is drawn.
    pub(super) fn newer_than_dialog(&self, thing: String, label: &str) -> Option<Newer> {
        self.newer_of(&Draft {
            thing,
            label: label.into(),
            unsaved: true,
        })
    }

    pub(super) fn choose(&mut self, n: &Newer, choice: Choice) {
        let keys = self.backend.keys();
        match choice {
            Choice::Theirs => {
                self.drop_draft(&n.thing);
                keys.release(&n.thing);
                self.read_again(&n.thing);
            }
            Choice::Mine => keys.save_over(&n.thing, n.change),
        }
    }

    /// Above the view: newer versions of what is being edited, and who else
    /// has the item shown open.
    pub(super) fn together_strip(&mut self, ui: &mut egui::Ui) {
        let drafts = self.drafts();
        let newer: Vec<Newer> = drafts
            .iter()
            // Their dialogs show it themselves.
            .filter(|d| {
                !["finding:", "rule:", "ws_rule:"]
                    .iter()
                    .any(|k| d.thing.starts_with(k))
            })
            .filter_map(|d| self.newer_of(d))
            .collect();
        let mine = self.open_things(&drafts);
        let others: Vec<String> = self
            .together
            .others(&mine)
            .into_iter()
            .map(|(person, thing)| {
                let label = drafts
                    .iter()
                    .find(|d| d.thing == thing)
                    .map_or("this", |d| &d.label);
                format!("{person} has {label} open too.")
            })
            .collect();
        if newer.is_empty() && others.is_empty() {
            return;
        }
        let mut chosen = None;
        egui::Panel::top("together").show(ui, |ui| {
            for n in &newer {
                if let Some(c) = n.show(ui) {
                    chosen = Some((n.clone(), c));
                }
            }
            for line in &others {
                ui.weak(line);
            }
        });
        if let Some((n, c)) = chosen {
            self.choose(&n, c);
        }
    }
}

const AUTHZ: &str = "api.authz.policy.";
const SCOPE: &str = oxytalon_api::WORKING_SCOPE;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draft_is_told_of_others_changes_and_not_of_its_own() {
        let mut t = Together::default();
        let start = Instant::now();
        t.note("panes.defs".into(), 7, "user:ann", start);
        t.note("pipes.tools".into(), 8, "user:me", start);
        // Not yet: the answer to an own save may still be on its way.
        assert!(t.settle(start, |_, _| false).is_empty());
        assert_eq!(t.newer("panes.defs", Some(5), None), None);
        let later = start + SETTLE;
        let own = |thing: &str, n: u64| thing == "pipes.tools" && n == 8;
        assert_eq!(t.settle(later, own), ["panes.defs"]);
        assert!(t.settle(later, own).is_empty(), "read again once");
        assert_eq!(t.newer("panes.defs", Some(5), None), Some((7, "ann")));
        // Made from that version, or from none.
        assert_eq!(t.newer("panes.defs", Some(7), None), None);
        assert_eq!(t.newer("panes.defs", None, None), None);
        assert_eq!(t.newer("pipes.tools", Some(5), None), None);
        // An event that was missed: the refused save tells of the change.
        assert_eq!(
            t.newer("panes.defs", Some(7), Some(9)),
            Some((9, "Somebody"))
        );
        // An older event does not hide a newer one.
        t.note("panes.defs".into(), 6, "user:bob", later);
        assert_eq!(t.newer("panes.defs", Some(5), None), Some((7, "ann")));
    }

    #[test]
    fn only_other_windows_count_as_open_elsewhere() {
        let mut t = Together::default();
        let open = |person: &str, client: &str, things: &[&str]| pb::Open {
            person: person.into(),
            client: client.into(),
            things: things.iter().map(|s| s.to_string()).collect(),
            since_ms: 0,
        };
        t.open = vec![
            open("me", &t.client, &["replay:3"]),
            open("bob", "desktop-b", &["replay:3", "note:1"]),
            open("bob", "desktop-c", &["replay:3"]),
            open("ann", "desktop-a", &["replay:4"]),
        ];
        assert_eq!(t.others(&["replay:3".into()]), [("bob", "replay:3")]);
        assert!(t.others(&[]).is_empty());
    }

    #[test]
    fn a_draft_is_let_go_a_moment_after_its_editor() {
        let mut t = Together::default();
        let now = Instant::now();
        t.held.insert("rule:1".into(), None);
        assert!(t.let_go(now, |_| true).is_empty());
        assert!(
            t.let_go(now, |_| false).is_empty(),
            "its save is on its way"
        );
        assert_eq!(t.let_go(now + SETTLE, |_| false), ["rule:1"]);
        assert!(t.held.is_empty());
    }
}
