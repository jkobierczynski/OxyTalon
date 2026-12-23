//! The filters typed before, offered in History's filter field: a list
//! drops down under the field while it has focus, typing narrows it, the
//! arrows and Enter (or a click) use one again. `desktop.json` keeps them
//! (`history_filters_recent`), newest first.

use egui::{Key, Modifiers, Rect, Response, RichText, Sense};

use crate::panes::z;

/// The filters kept.
pub const MAX_RECENT: usize = 50;
/// Rows shown before the list scrolls.
const ROWS: f32 = 12.0;

/// Put `filter` at the front of the list. Returns whether it changed.
pub fn remember(recent: &mut Vec<String>, filter: &str) -> bool {
    let filter = filter.trim();
    if filter.is_empty() || recent.first().is_some_and(|r| r == filter) {
        return false;
    }
    recent.retain(|r| r != filter);
    recent.insert(0, filter.to_string());
    recent.truncate(MAX_RECENT);
    true
}

/// The filters holding every word of `typed` (any case), in their order.
pub fn matching<'a>(recent: &'a [String], typed: &str) -> Vec<&'a str> {
    let typed = typed.to_lowercase();
    let words: Vec<&str> = typed.split_whitespace().collect();
    recent
        .iter()
        .filter(|r| {
            let r = r.to_lowercase();
            words.iter().all(|w| r.contains(w))
        })
        .map(String::as_str)
        .collect()
}

/// What the person did in the field or its list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// Apply the field's text (typed, or just taken from the list).
    Apply,
    /// Take this filter out of the list.
    Forget(String),
    /// Empty the list.
    ForgetAll,
}

/// The field's state between frames.
#[derive(Debug, Default)]
pub struct FilterField {
    open: bool,
    /// The text was changed since the list opened, so it narrows the list
    /// (a filter in force would otherwise hide every other one).
    edited: bool,
    /// The row the arrows chose.
    selected: Option<usize>,
    /// The field, as last drawn.
    id: Option<egui::Id>,
    /// Where the list was last drawn.
    list: Option<Rect>,
    /// A filter just applied, kept once the daemon accepted it.
    pending: Option<String>,
}

impl FilterField {
    /// `filter` was applied by hand: keep it unless it proves invalid.
    pub fn applied(&mut self, filter: &str) {
        self.pending = Some(filter.to_string());
    }

    /// The filter to remember now that the list was read (`failed`: the
    /// daemon refused the filter).
    pub fn settled(&mut self, loading: bool, failed: bool) -> Option<String> {
        if loading {
            return None;
        }
        self.pending.take().filter(|_| !failed)
    }

    /// Draw the field and, while it has focus, the list under it.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        text: &mut String,
        recent: &[String],
        edit: impl FnOnce(&mut String) -> egui::TextEdit<'_>,
    ) -> (Response, Option<Act>) {
        let mut act = None;
        // Keys for the list, before the field takes them.
        let focused = self.id.is_some_and(|id| ui.memory(|m| m.has_focus(id)));
        if focused && !recent.is_empty() {
            let (up, down) = ui.input_mut(|i| {
                (
                    i.consume_key(Modifiers::NONE, Key::ArrowUp),
                    i.consume_key(Modifiers::NONE, Key::ArrowDown),
                )
            });
            if down && !self.open {
                self.open();
            } else if self.open && (up || down) {
                let n = self.rows(recent, text).len();
                self.selected = match (self.selected, down) {
                    (_, _) if n == 0 => None,
                    (None, true) => Some(0),
                    (None, false) => Some(n - 1),
                    (Some(i), true) => Some((i + 1).min(n - 1)),
                    // Up from the first row goes back to the field.
                    (Some(i), false) => i.checked_sub(1),
                };
            }
            if self.open
                && let Some(pick) = self
                    .selected
                    .and_then(|i| self.rows(recent, text).get(i).map(|s| s.to_string()))
                && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter))
            {
                *text = pick;
                act = Some(Act::Apply);
                self.open = false;
                if let Some(id) = self.id {
                    ui.memory_mut(|m| m.surrender_focus(id));
                }
            }
        }
        let r = ui.add(edit(text));
        self.id = Some(r.id);
        if r.changed() {
            self.selected = None;
            if !self.open {
                self.open();
            }
            self.edited = true;
        }
        if act.is_none() && (r.gained_focus() || r.clicked()) && !self.open {
            self.open();
        }
        if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            act = Some(Act::Apply);
            self.open = false;
        }
        // Pressing on the list takes the focus from the field before the
        // click is done, so the list stays while the pointer is on it.
        let on_list = self
            .list
            .zip(ui.input(|i| i.pointer.interact_pos()))
            .is_some_and(|(l, p)| l.contains(p));
        let escaped = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Escape));
        if escaped || !(r.has_focus() || on_list) {
            self.open = false;
        }
        let rows = self.rows(recent, text);
        if !self.open || rows.is_empty() {
            self.list = None;
            return (r, act);
        }
        let mut pick = None;
        let shown = egui::Popup::from_response(&r)
            .id(r.id.with("recent"))
            .open(true)
            .close_behavior(egui::PopupCloseBehavior::IgnoreClicks)
            .align(egui::RectAlign::BOTTOM_START)
            .gap(2.0)
            .width(r.rect.width())
            .show(|ui| {
                ui.set_width(r.rect.width() - 2.0 * z(6.0));
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Recent filters").weak().small());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .small_button("Clear all")
                            .on_hover_text("Forget every recent filter")
                            .clicked()
                        {
                            act = Some(Act::ForgetAll);
                        }
                        ui.label(RichText::new("↑↓ choose · Enter applies").weak().small());
                    });
                });
                let row_h = ui.spacing().interact_size.y;
                egui::ScrollArea::vertical()
                    .max_height(row_h * ROWS)
                    // Whole rows, also when the list grew since it was last
                    // open (the popup offers the height it had then).
                    .min_scrolled_height(row_h * ROWS.min(rows.len() as f32))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for (i, f) in rows.iter().enumerate() {
                            match row(ui, f, self.selected == Some(i), row_h) {
                                RowAct::None => {}
                                RowAct::Pick => pick = Some(f.to_string()),
                                RowAct::Forget => act = Some(Act::Forget(f.to_string())),
                            }
                        }
                    });
            });
        self.list = shown.map(|s| s.response.rect);
        if let Some(f) = pick {
            *text = f;
            act = Some(Act::Apply);
            self.open = false;
            self.list = None;
        } else if matches!(act, Some(Act::Forget(_) | Act::ForgetAll)) {
            self.selected = None;
            r.request_focus();
        }
        (r, act)
    }

    fn open(&mut self) {
        self.open = true;
        self.edited = false;
        self.selected = None;
    }

    fn rows<'a>(&self, recent: &'a [String], text: &str) -> Vec<&'a str> {
        matching(recent, if self.edited { text } else { "" })
    }
}

enum RowAct {
    None,
    Pick,
    Forget,
}

/// One filter: click it to use it, ✕ to forget it.
fn row(ui: &mut egui::Ui, filter: &str, selected: bool, h: f32) -> RowAct {
    let (rect, r) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, filter));
    let x_rect = Rect::from_min_max(egui::pos2(rect.right() - h, rect.top()), rect.max);
    let x = ui
        .interact(x_rect, r.id.with("forget"), Sense::click())
        .on_hover_text("Forget this filter");
    let v = ui.visuals();
    let (fill, color) = if selected {
        (v.selection.bg_fill, v.strong_text_color())
    } else if r.hovered() || x.hovered() {
        (v.widgets.hovered.weak_bg_fill, v.strong_text_color())
    } else {
        (egui::Color32::TRANSPARENT, v.text_color())
    };
    let x_color = if x.hovered() {
        color
    } else {
        v.weak_text_color()
    };
    ui.painter().rect_filled(rect, 3.0, fill);
    let text_rect = Rect::from_min_max(
        egui::pos2(rect.left() + z(4.0), rect.top()),
        egui::pos2(x_rect.left() - z(4.0), rect.bottom()),
    );
    let galley = egui::WidgetText::from(
        RichText::new(filter)
            .font(crate::fonts::code(13.0))
            .color(color),
    )
    .into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        text_rect.width(),
        egui::TextStyle::Monospace,
    );
    let cut = galley.elided;
    let at = egui::pos2(text_rect.left(), rect.center().y - galley.size().y / 2.0);
    ui.painter().galley(at, galley, color);
    let c = x_rect.center();
    let d = z(3.5);
    let stroke = egui::Stroke::new(1.3, x_color);
    for s in [-1.0, 1.0] {
        ui.painter().line_segment(
            [c + egui::vec2(-d, -d * s), c + egui::vec2(d, d * s)],
            stroke,
        );
    }
    if selected {
        r.scroll_to_me(None);
    }
    let picked = r.clicked();
    if cut {
        r.on_hover_text(filter);
    }
    if x.clicked() {
        RowAct::Forget
    } else if picked {
        RowAct::Pick
    } else {
        RowAct::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Pos2, RawInput, vec2};

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn filters_are_kept_once_newest_first() {
        let mut r = Vec::new();
        assert!(remember(&mut r, " host:a "));
        assert!(remember(&mut r, "status:500"));
        assert!(!remember(&mut r, "status:500"));
        assert!(!remember(&mut r, "  "));
        assert!(remember(&mut r, "host:a"));
        assert_eq!(r, ["host:a", "status:500"]);
        for i in 0..100 {
            remember(&mut r, &format!("id={i}"));
        }
        assert_eq!(r.len(), MAX_RECENT);
        assert_eq!(r[0], "id=99");
    }

    #[test]
    fn typing_narrows_by_every_word() {
        let r = list(&["host:a AND status:500", "HOST:b", "method:POST"]);
        assert_eq!(matching(&r, "").len(), 3);
        assert_eq!(matching(&r, "host"), ["host:a AND status:500", "HOST:b"]);
        assert_eq!(matching(&r, "500 host"), ["host:a AND status:500"]);
        assert!(matching(&r, "zzz").is_empty());
    }

    #[test]
    fn only_filters_the_daemon_accepted_are_remembered() {
        let mut f = FilterField::default();
        f.applied("status:500");
        assert_eq!(f.settled(true, false), None);
        assert_eq!(f.settled(false, false).as_deref(), Some("status:500"));
        assert_eq!(f.settled(false, false), None);
        f.applied("status:(");
        assert_eq!(f.settled(false, true), None);
        assert_eq!(f.settled(false, false), None);
    }

    /// The field on a headless context.
    struct Rig {
        ctx: egui::Context,
        f: FilterField,
        text: String,
        recent: Vec<String>,
        field: Rect,
    }

    impl Rig {
        fn new(text: &str, recent: &[&str]) -> Self {
            let mut rig = Rig {
                ctx: egui::Context::default(),
                f: FilterField::default(),
                text: text.into(),
                recent: list(recent),
                field: Rect::NOTHING,
            };
            rig.frame(vec![]);
            rig
        }

        fn frame(&mut self, events: Vec<Event>) -> Option<Act> {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(800.0, 600.0))),
                events,
                ..Default::default()
            };
            let mut act = None;
            let ctx = self.ctx.clone();
            let mut out = ctx.run_ui(input, |ui| {
                let (r, a) = self.f.show(ui, &mut self.text, &self.recent, |t| {
                    egui::TextEdit::singleline(t).desired_width(400.0)
                });
                self.field = r.rect;
                act = act.take().or(a);
            });
            out.textures_delta.clear();
            act
        }

        fn click(&mut self, p: Pos2) -> Option<Act> {
            let button = |pressed| Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            let mut act = self.frame(vec![Event::PointerMoved(p)]);
            // Press, a frame between, release: as a person clicks.
            for e in [vec![button(true)], vec![], vec![button(false)], vec![]] {
                act = act.or(self.frame(e));
            }
            act
        }

        fn key(&mut self, key: Key) -> Option<Act> {
            self.frame(vec![Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }])
        }
    }

    #[test]
    fn a_click_opens_the_list_and_the_arrows_pick() {
        // The filter in force does not narrow the list until it is edited.
        let mut rig = Rig::new("host:a", &["host:a", "status:500", "method:POST"]);
        assert!(!rig.f.open);
        rig.click(rig.field.center());
        assert!(rig.f.open && rig.f.list.is_some());
        assert_eq!(rig.key(Key::ArrowDown), None);
        assert_eq!(rig.key(Key::ArrowDown), None);
        assert_eq!(rig.key(Key::Enter), Some(Act::Apply));
        assert_eq!(rig.text, "status:500");
        assert!(!rig.f.open);
        rig.frame(vec![]);
        assert!(!rig.f.open, "stays closed after a pick");
    }

    #[test]
    fn enter_without_a_choice_applies_what_was_typed() {
        let mut rig = Rig::new("", &["host:a", "status:500"]);
        rig.click(rig.field.center());
        rig.frame(vec![Event::Text("stat".into())]);
        assert_eq!(rig.f.rows(&rig.recent, &rig.text), ["status:500"]);
        assert_eq!(rig.key(Key::Enter), Some(Act::Apply));
        assert_eq!(rig.text, "stat");
        assert!(!rig.f.open);
    }

    #[test]
    fn rows_are_clicked_and_forgotten_with_the_pointer() {
        let mut rig = Rig::new("", &["host:a", "status:500"]);
        rig.click(rig.field.center());
        rig.frame(vec![]);
        let l = rig.f.list.unwrap();
        let last = |x: f32| egui::pos2(x, l.bottom() - 14.0);
        // The ✕ at the end of the last row; the list stays open.
        let act = rig.click(last(l.right() - 16.0));
        assert_eq!(act, Some(Act::Forget("status:500".into())));
        assert!(rig.f.open);
        // The row itself.
        assert_eq!(rig.click(last(l.left() + 40.0)), Some(Act::Apply));
        assert_eq!(rig.text, "status:500");
        assert!(!rig.f.open);
    }

    #[test]
    fn escape_and_clicks_elsewhere_close_the_list() {
        let mut rig = Rig::new("", &["host:a"]);
        rig.click(rig.field.center());
        assert!(rig.f.open);
        assert_eq!(rig.key(Key::Escape), None);
        assert!(!rig.f.open);
        rig.click(rig.field.center());
        assert!(rig.f.open);
        assert_eq!(rig.click(egui::pos2(700.0, 500.0)), None);
        assert!(!rig.f.open);
    }
}
