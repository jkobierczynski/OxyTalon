//! The passphrase lock in the app (`oxytalon_core::lock`): the question for
//! the passphrase, setting and removing it, "lock now", and the notice that
//! a lock went missing.
//!
//! The question comes from the client layer (`Msg::Passphrase`), when the
//! daemon refuses a call that needs it; the call is then sent again. What is
//! typed goes to the daemon and is dropped. Only the token it gives is kept,
//! in memory, and forgotten after an hour in which nobody used the app: the
//! app's own refreshes would otherwise keep it alive for as long as the app
//! is open.

use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use eframe::egui::{self, Key, RichText};
use oxytalon_api::pb;

use super::extensions::Pending;
use super::{AMBER, App, GREEN, RED, View};
use crate::client::ConnState;

/// As long as the daemon keeps a token nobody uses.
const IDLE: Duration = Duration::from_secs(60 * 60);
/// How often the app looks whether the lock was changed elsewhere.
const LOOK: Duration = Duration::from_secs(20);
const MIN: usize = 12;

pub struct LockUi {
    pub(super) state: Option<pb::LockState>,
    dialog: Option<Dialog>,
    /// Makes every field a new one, so that undo cannot bring back what was
    /// typed in an earlier question.
    opened: u64,
    /// Ask when the first answer after connecting says it is locked.
    pub(super) ask_when_locked: bool,
    used: Instant,
    looked: Instant,
}

impl Default for LockUi {
    fn default() -> Self {
        Self {
            state: None,
            dialog: None,
            opened: 0,
            ask_when_locked: false,
            used: Instant::now(),
            looked: Instant::now(),
        }
    }
}

#[derive(Default)]
struct Dialog {
    kind: Kind,
    current: String,
    new: String,
    again: String,
    error: String,
    pending: Pending<()>,
}

#[derive(Default)]
enum Kind {
    /// The client layer waits for the answer; `None` while it is checked, or
    /// after it was refused for a while.
    Ask(Option<Sender<Option<String>>>, bool),
    #[default]
    Set,
    Change,
    Remove,
}

impl Dialog {
    /// Why this cannot be sent yet; empty while nothing is typed.
    fn problem(&self) -> Option<&'static str> {
        let asks_current = !matches!(self.kind, Kind::Set);
        let sets = matches!(self.kind, Kind::Set | Kind::Change);
        if asks_current && self.current.is_empty() {
            return Some("");
        }
        if !sets {
            return None;
        }
        if self.new.is_empty() {
            return Some("");
        }
        if self.new.chars().count() < MIN {
            return Some("At least 12 characters.");
        }
        if self.again.is_empty() {
            return Some("");
        }
        (self.new != self.again).then_some("The two are not the same.")
    }
}

/// What the app shows of the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shown {
    Off,
    Locked,
    Unlocked,
}

impl LockUi {
    pub(super) fn shown(&self) -> Shown {
        match &self.state {
            Some(s) if s.on && s.unlocked => Shown::Unlocked,
            Some(s) if s.on => Shown::Locked,
            _ => Shown::Off,
        }
    }

    /// What the owner should know about the lock now.
    fn warnings(&self) -> impl Iterator<Item = &str> {
        self.state
            .iter()
            .flat_map(|s| [s.problem.as_str(), s.notice.as_str()])
            .filter(|w| !w.is_empty())
    }

    fn open(&mut self, kind: Kind) {
        self.opened += 1;
        self.dialog = Some(Dialog {
            kind,
            ..Dialog::default()
        });
    }

    /// The client layer asks for the passphrase.
    pub(super) fn asked(&mut self, wrong: bool, answer: Sender<Option<String>>) {
        self.open(Kind::Ask(Some(answer), false));
        if let Some(d) = self.dialog.as_mut().filter(|_| wrong) {
            d.error = "That is not the passphrase.".into();
        }
    }

    /// That question is over.
    pub(super) fn answered(&mut self, error: Option<String>) {
        let Some(d) = &mut self.dialog else { return };
        if !matches!(d.kind, Kind::Ask(..)) {
            return;
        }
        match error {
            Some(e) => {
                d.kind = Kind::Ask(None, false);
                d.error = e;
            }
            None => self.dialog = None,
        }
    }
}

impl App {
    pub(super) fn lock_state(&mut self, s: Option<pb::LockState>) {
        self.lock.state = s;
        if std::mem::take(&mut self.lock.ask_when_locked) && self.lock.shown() == Shown::Locked {
            self.backend.unlock();
        }
    }

    pub(super) fn lock_tick(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| !i.raw.events.is_empty()) {
            self.lock.used = Instant::now();
        }
        if self.conn != ConnState::Connected {
            return;
        }
        if self.lock.shown() == Shown::Unlocked {
            let idle = self.lock.used.elapsed();
            if idle >= IDLE {
                self.lock.used = Instant::now();
                self.log.info("locked: the app was not used for an hour");
                self.backend.lock_now();
            } else {
                ctx.request_repaint_after(IDLE - idle);
            }
        }
        // Set, changed or removed from a terminal, or gone.
        if self.lock.state.is_some() {
            if self.lock.looked.elapsed() >= LOOK {
                self.lock.looked = Instant::now();
                self.backend.lock_status();
            }
            ctx.request_repaint_after(LOOK);
        }
    }

    /// The Command Palette's and the shortcut's action.
    pub(super) fn lock_toggle(&mut self) {
        match self.lock.shown() {
            Shown::Off => self.lock.open(Kind::Set),
            Shown::Locked => self.backend.unlock(),
            Shown::Unlocked => self.backend.lock_now(),
        }
    }

    /// In the status group, while there is something to show.
    pub(super) fn lock_status(&mut self, ui: &mut egui::Ui) -> bool {
        let warning = self.lock.warnings().collect::<Vec<_>>().join("\n");
        if !warning.is_empty()
            && ui
                .button(RichText::new("⚠ passphrase lock").color(RED))
                .on_hover_text(&warning)
                .clicked()
        {
            self.view = View::Agent;
        }
        let shown = self.lock.shown();
        let (text, tip) = match shown {
            Shown::Off => return !warning.is_empty(),
            Shown::Locked => (
                RichText::new("🔒 locked").color(AMBER),
                "What you do here counts as an agent's until you give your passphrase",
            ),
            Shown::Unlocked => (
                RichText::new("🔓 unlocked"),
                "You gave your passphrase. Click to lock now",
            ),
        };
        if ui
            .button(text)
            .on_hover_text(self.keymap.tip(tip, "lock"))
            .clicked()
        {
            self.lock_toggle();
        }
        true
    }

    /// The Agent view's rows about the lock.
    pub(super) fn lock_row(&mut self, ui: &mut egui::Ui) {
        // An older daemon has no lock.
        let Some(s) = self.lock.state.clone() else {
            return;
        };
        if !s.problem.is_empty() {
            ui.colored_label(RED, &s.problem);
        }
        if !s.notice.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&s.notice).color(RED).strong());
                if ui
                    .button("Dismiss")
                    .on_hover_text("Stop showing this in this project")
                    .clicked()
                {
                    self.backend.dismiss_lock();
                }
            });
        }
        ui.horizontal(|ui| {
            ui.label("Passphrase lock").on_hover_text(
                "With a passphrase set, whatever does not give it counts as an agent: \
                 an AI that runs `oxytalon` in a shell of your account can then not \
                 approve its own actions. It holds for every project of your account.",
            );
            let shown = self.lock.shown();
            match shown {
                Shown::Off => {
                    ui.label(RichText::new("off").weak());
                    if ui.button("Set a passphrase…").clicked() {
                        self.lock.open(Kind::Set);
                    }
                }
                Shown::Locked => {
                    ui.label(RichText::new("on, locked").color(AMBER));
                    if ui.button("Unlock…").clicked() {
                        self.backend.unlock();
                    }
                }
                Shown::Unlocked => {
                    ui.label(RichText::new("on, unlocked").color(GREEN));
                    if ui.button("Lock now").clicked() {
                        self.backend.lock_now();
                    }
                }
            }
            if shown != Shown::Off {
                if ui.button("Change…").clicked() {
                    self.lock.open(Kind::Change);
                }
                if ui.button("Remove…").clicked() {
                    self.lock.open(Kind::Remove);
                }
                ui.label(RichText::new(format!("kept in {}", s.file)).weak());
            }
        });
    }

    pub(super) fn lock_dialog(&mut self, ctx: &egui::Context) {
        let id = self.lock.opened;
        let Some(d) = &mut self.lock.dialog else {
            return;
        };
        if let Some(r) = d.pending.as_ref().and_then(|p| p.try_recv().ok()) {
            match r {
                Ok(()) => {
                    self.lock.dialog = None;
                    self.backend.lock_status();
                    return;
                }
                Err(e) => {
                    d.pending = None;
                    d.error = e;
                }
            }
        }
        let checking = d.pending.is_some() || matches!(d.kind, Kind::Ask(None, true));
        let refused = matches!(d.kind, Kind::Ask(None, false));
        let (title, text, go) = match d.kind {
            Kind::Ask(..) => (
                "Your OxyTalon passphrase",
                "Until you give it, what you do in this app counts as an agent's.",
                "Unlock",
            ),
            Kind::Set => (
                "Set a passphrase",
                "From then on, whatever does not give it counts as an agent, in every \
                 project of your account on the daemon's computer. The app and the \
                 oxytalon command ask you for it. It cannot be recovered when you \
                 forget it.",
                "Set",
            ),
            Kind::Change => ("Change the passphrase", "", "Change"),
            Kind::Remove => (
                "Remove the passphrase",
                "Every program of your account can then act as you again.",
                "Remove",
            ),
        };
        let (mut submit, mut close) = (false, false);
        egui::Modal::new(egui::Id::unique("passphrase")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(420.0));
            ui.heading(title);
            if !text.is_empty() {
                ui.label(RichText::new(text).weak());
            }
            ui.add_space(crate::panes::z(6.0));
            let mut fields: Vec<(&str, &mut String)> = Vec::new();
            match d.kind {
                Kind::Ask(..) | Kind::Remove => fields.push(("Passphrase", &mut d.current)),
                Kind::Change => fields.push(("Passphrase it has now", &mut d.current)),
                Kind::Set => {}
            }
            if matches!(d.kind, Kind::Set | Kind::Change) {
                fields.push(("New passphrase", &mut d.new));
                fields.push(("The same again", &mut d.again));
            }
            if !refused {
                for (i, (label, value)) in fields.into_iter().enumerate() {
                    ui.label(label);
                    let field = egui::Id::unique(("passphrase", id, i));
                    let r = ui.add_enabled(
                        !checking,
                        egui::TextEdit::singleline(value)
                            .id(field)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if i == 0 && ui.memory(|m| m.focused().is_none()) && !r.lost_focus() {
                        r.request_focus();
                    }
                    submit |= r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                }
            }
            let problem = d.problem();
            match problem {
                Some(p) if !p.is_empty() => {
                    ui.colored_label(AMBER, p);
                }
                _ if !d.error.is_empty() => {
                    ui.colored_label(RED, &d.error);
                }
                _ => {}
            }
            ui.add_space(crate::panes::z(6.0));
            ui.horizontal(|ui| {
                if refused {
                    close |= ui.button("Close").clicked();
                    return;
                }
                let ready = problem.is_none() && !checking;
                submit |= ui.add_enabled(ready, egui::Button::new(go)).clicked();
                submit &= ready;
                close |= ui.button("Cancel").on_hover_text("Esc").clicked();
                if checking {
                    ui.spinner();
                }
            });
        });
        // Not a click beside it: that would lose what was typed.
        close |= ctx.input(|i| i.key_pressed(Key::Escape));
        if close {
            // Dropping the answer's sender would do too; say it at once.
            if let Kind::Ask(Some(answer), _) = &d.kind {
                let _ = answer.send(None);
            }
            self.lock.dialog = None;
            return;
        }
        if !submit {
            return;
        }
        d.error.clear();
        let current = std::mem::take(&mut d.current);
        let new = std::mem::take(&mut d.new);
        d.again.clear();
        match &mut d.kind {
            Kind::Ask(answer, checking) => {
                *checking = true;
                if let Some(a) = answer.take() {
                    let _ = a.send(Some(current));
                }
            }
            Kind::Set => d.pending = Some(self.backend.set_lock(None, new)),
            Kind::Change => d.pending = Some(self.backend.set_lock(Some(current), new)),
            Kind::Remove => d.pending = Some(self.backend.remove_lock(current)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(on: bool, unlocked: bool) -> LockUi {
        LockUi {
            state: Some(pb::LockState {
                on,
                unlocked,
                ..Default::default()
            }),
            ..LockUi::default()
        }
    }

    #[test]
    fn nothing_is_sent_before_both_new_passphrases_agree() {
        let mut d = Dialog::default();
        assert_eq!(d.problem(), Some(""));
        d.new = "short".into();
        assert!(d.problem().unwrap().contains("12"));
        d.new = "twelve chars".into();
        assert_eq!(d.problem(), Some(""));
        d.again = "twelve charz".into();
        assert!(d.problem().unwrap().contains("not the same"));
        d.again = d.new.clone();
        assert_eq!(d.problem(), None);
        d.kind = Kind::Change;
        assert_eq!(d.problem(), Some(""));
        d.current = "x".into();
        assert_eq!(d.problem(), None);
    }

    #[test]
    fn a_new_question_never_shows_an_old_answer() {
        let mut l = state(true, false);
        assert_eq!(l.shown(), Shown::Locked);
        let (tx, _rx) = std::sync::mpsc::channel();
        l.asked(false, tx.clone());
        let first = l.opened;
        l.dialog.as_mut().unwrap().current = "typed".into();
        l.asked(true, tx);
        assert_ne!(l.opened, first);
        let d = l.dialog.as_ref().unwrap();
        assert!(d.current.is_empty() && d.error.contains("not the passphrase"));
        // Too many tries: the reason stays on screen.
        l.answered(Some("try again in 2 s".into()));
        assert!(l.dialog.is_some());
        l.answered(None);
        assert!(l.dialog.is_none());
        // The end of a question does not close another dialog.
        l.open(Kind::Set);
        l.answered(None);
        assert!(l.dialog.is_some());
    }

    #[test]
    fn a_lock_that_went_missing_is_shown() {
        let mut l = state(false, true);
        assert_eq!((l.shown(), l.warnings().count()), (Shown::Off, 0));
        l.state.as_mut().unwrap().notice = "gone".into();
        assert_eq!(l.warnings().collect::<Vec<_>>(), ["gone"]);
        assert_eq!(state(true, true).shown(), Shown::Unlocked);
    }
}
