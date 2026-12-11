//! Keyboard navigation, everywhere in the app: Up and Down move one row,
//! Page Up and Page Down one screen, Home and End to the start and the end.
//!
//! - A list with a keyboard selection (History, Findings, ...) registers
//!   its rect each frame with [`note_list`] and reads the keys with
//!   [`read`]: they move its selection.
//! - Every other pane scrolls: [`scroll_hovered`], called at the start of
//!   each frame, turns the keys into scrolling of the pane under the
//!   pointer (the innermost zoom zone, see `panes`), unless that pane holds
//!   a keyboard list.
//!
//! Text fields keep their own keys: nothing here acts while one has focus.

use egui::{Id, Key, Modifiers, Pos2, Rect};

/// A navigation key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nav {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
}

impl Nav {
    /// The navigation key for `key`, if it is one.
    pub fn from_key(key: Key) -> Option<Nav> {
        Some(match key {
            Key::ArrowUp => Nav::Up,
            Key::ArrowDown => Nav::Down,
            Key::PageUp => Nav::PageUp,
            Key::PageDown => Nav::PageDown,
            Key::Home => Nav::Home,
            Key::End => Nav::End,
            _ => return None,
        })
    }

    /// The row to select in a list of `len` rows, from the selected row
    /// `pos` (none: nothing selected yet), with `page` rows on screen.
    /// `None` for an empty list. Nothing selected: Up, Down and Home give
    /// the first row, End the last.
    pub fn target(self, pos: Option<usize>, len: usize, page: usize) -> Option<usize> {
        if len == 0 {
            return None;
        }
        let last = len - 1;
        // A screen less one row, so the row at the edge stays in view.
        let page = page.saturating_sub(1).max(1);
        Some(match (self, pos) {
            (Nav::Home, _) => 0,
            (Nav::End, _) => last,
            (Nav::PageDown, None) => page.min(last),
            (_, None) => 0,
            (Nav::Up, Some(p)) => p.saturating_sub(1),
            (Nav::Down, Some(p)) => (p + 1).min(last),
            (Nav::PageUp, Some(p)) => p.saturating_sub(page),
            (Nav::PageDown, Some(p)) => (p + page).min(last),
        })
    }
}

/// The navigation key pressed this frame (without modifiers), taken from
/// the input so nothing else acts on it. Only when no text field has focus:
/// a focused editor keeps its own keys.
pub fn read(ctx: &egui::Context) -> Option<Nav> {
    if ctx.memory(|m| m.focused().is_some()) {
        return None;
    }
    ctx.input_mut(|i| {
        KEYS.into_iter()
            .find(|&k| i.consume_key(Modifiers::NONE, k))
            .and_then(Nav::from_key)
    })
}

const KEYS: [Key; 6] = [
    Key::ArrowUp,
    Key::ArrowDown,
    Key::PageUp,
    Key::PageDown,
    Key::Home,
    Key::End,
];

/// One step of scrolling, in points (before a pane's zoom).
pub const LINE: f32 = 24.0;

/// Far enough to reach either end of any list.
const FAR: f32 = 1.0e7;

/// The keyboard lists drawn in a frame.
#[derive(Clone, Default)]
struct Lists {
    nr: u64,
    rects: Vec<Rect>,
}

fn lists_key() -> Id {
    Id::unique("oxytalon-nav-lists")
}

/// Note that a list with a keyboard selection was drawn in `rect` this
/// frame: keys over it (and over the pane holding it) move its selection
/// instead of scrolling.
pub fn note_list(ctx: &egui::Context, rect: Rect) {
    let nr = ctx.cumulative_frame_nr();
    ctx.data_mut(|d| {
        let l = d.get_temp_mut_or_default::<Lists>(lists_key());
        if l.nr != nr {
            l.nr = nr;
            l.rects.clear();
        }
        l.rects.push(rect);
    });
}

/// The lists the last frame drew (call at the start of a frame).
fn last_lists(ctx: &egui::Context) -> Vec<Rect> {
    let nr = ctx.cumulative_frame_nr();
    ctx.data(|d| {
        d.get_temp::<Lists>(lists_key())
            .filter(|l| l.nr + 1 >= nr)
            .map(|l| l.rects)
            .unwrap_or_default()
    })
}

/// How far a key scrolls a pane `height` points tall: positive moves the
/// view up (towards the start), as a mouse wheel does.
pub fn scroll_delta(nav: Nav, height: f32, line: f32) -> f32 {
    let page = (height - line).max(line);
    match nav {
        Nav::Up => line,
        Nav::Down => -line,
        Nav::PageUp => page,
        Nav::PageDown => -page,
        Nav::Home => FAR,
        Nav::End => -FAR,
    }
}

fn same_rect(a: Rect, b: Rect) -> bool {
    (a.min - b.min).length() < 1.0 && (a.max - b.max).length() < 1.0
}

/// The pane a list belongs to: the innermost of `zones` holding it. A
/// view's main zone also holds its side panes, so "the zone contains the
/// list" is not enough: a job list in the side pane is not the main pane's.
fn home(zones: &[Rect], list: Rect) -> Option<Rect> {
    zones
        .iter()
        .filter(|z| z.contains_rect(list))
        .min_by(|a, b| a.area().total_cmp(&b.area()))
        .copied()
}

/// Whether `list` belongs to the pane `zone` (see [`home`]).
fn belongs(zones: &[Rect], zone: Rect, list: Rect) -> bool {
    home(zones, list).is_some_and(|h| same_rect(h, zone))
}

/// Whether keys at `pos` scroll the pane `zone` (rather than go to a list):
/// not over a list, and not in a pane that holds one of its own.
fn scrolls(zone: Rect, zones: &[Rect], lists: &[Rect], pos: Pos2) -> bool {
    !lists
        .iter()
        .any(|l| l.contains(pos) || belongs(zones, zone, *l))
}

/// Turn this frame's navigation key into scrolling of the pane under the
/// pointer. Call at the start of a frame, before any list reads the keys;
/// a key used here is taken from the input.
pub fn scroll_hovered(ctx: &egui::Context) {
    if ctx.memory(|m| m.focused().is_some()) {
        return;
    }
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let Some((zone, zoom)) = crate::panes::zone_at(ctx, pos) else {
        return;
    };
    if !scrolls(zone, &crate::panes::zone_rects(ctx), &last_lists(ctx), pos) {
        return;
    }
    let Some(nav) = ctx.input_mut(|i| {
        KEYS.into_iter()
            .find(|&k| i.consume_key(Modifiers::NONE, k))
            .and_then(Nav::from_key)
    }) else {
        return;
    };
    let d = scroll_delta(nav, zone.height(), LINE * zoom);
    ctx.input_mut(|i| i.smooth_scroll_delta.y += d);
    ctx.request_repaint();
}

/// Whether the list drawn in `rect` takes this frame's keys: the pointer is
/// over it, or over the pane holding it and no other list (the first list
/// of that pane, as the last frame drew them). With the pointer outside the
/// window, the first list drawn takes them.
fn owns_keys(ctx: &egui::Context, rect: Rect, lists: &[Rect]) -> bool {
    let same = |a: &Rect| same_rect(*a, rect);
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return lists.first().is_some_and(same);
    };
    if rect.contains(pos) {
        return true;
    }
    if lists.iter().any(|l| l.contains(pos)) {
        return false;
    }
    let Some((zone, _)) = crate::panes::zone_at(ctx, pos) else {
        return false;
    };
    let zones = crate::panes::zone_rects(ctx);
    lists
        .iter()
        .find(|l| belongs(&zones, zone, **l))
        .is_some_and(same)
}

/// The navigation key for a keyboard list drawn in `rect` that is not a
/// [`ListNav`] (one that handles the keys itself, like History's table):
/// notes the list and reads the key when the list owns this frame's keys.
pub fn take(ui: &egui::Ui, rect: Rect) -> Option<Nav> {
    let ctx = ui.ctx();
    let lists = last_lists(ctx);
    note_list(ctx, rect);
    if ctx.memory(|m| m.focused().is_some()) || !owns_keys(ctx, rect, &lists) {
        return None;
    }
    read(ctx)
}

/// Keyboard selection for a list drawn with one clickable row per item.
///
/// `begin` at the top of the list, before its scroll area, with the ids in
/// order and the selected one; `pick` is the row the keys chose. Call `row`
/// with each row's response, so the chosen one is scrolled into view.
pub struct ListNav<T> {
    pub pick: Option<T>,
    /// The position of `pick` among the ids.
    pub index: Option<usize>,
}

impl<T: Copy + PartialEq> ListNav<T> {
    pub fn begin(ui: &egui::Ui, ids: impl IntoIterator<Item = T>, selected: Option<T>) -> Self {
        Self::begin_in(ui, ui.available_rect_before_wrap(), ids, selected)
    }

    /// As [`ListNav::begin`], for a list that takes only `rect` of the
    /// space left (another list follows it in the same pane).
    pub fn begin_in(
        ui: &egui::Ui,
        rect: Rect,
        ids: impl IntoIterator<Item = T>,
        selected: Option<T>,
    ) -> Self {
        let ctx = ui.ctx();
        let lists = last_lists(ctx);
        note_list(ctx, rect);
        if ctx.memory(|m| m.focused().is_some()) || !owns_keys(ctx, rect, &lists) {
            return ListNav {
                pick: None,
                index: None,
            };
        }
        let Some(nav) = read(ctx) else {
            return ListNav {
                pick: None,
                index: None,
            };
        };
        let row_h = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
        let ids: Vec<T> = ids.into_iter().collect();
        let pos = selected.and_then(|s| ids.iter().position(|&i| i == s));
        let index = nav.target(pos, ids.len(), page_rows(rect.height(), row_h));
        ListNav {
            pick: index.map(|n| ids[n]),
            index,
        }
    }

    /// Scroll the row of `id` into view if the keys just chose it.
    pub fn row(&self, id: T, resp: &egui::Response) {
        if self.pick == Some(id) {
            resp.scroll_to_me(None);
        }
    }
}

/// For lists drawn with `show_rows` (rows out of view are not drawn, so
/// [`ListNav::row`] cannot reach them): the scroll offset that brings row
/// `index` into a view `height` tall now at `offset`, if it must move.
pub fn reveal(offset: f32, height: f32, index: usize, row_total: f32) -> Option<f32> {
    let top = index as f32 * row_total;
    if top < offset {
        Some(top)
    } else if top + row_total > offset + height {
        Some((top + row_total - height).max(0.0))
    } else {
        None
    }
}

/// How many rows of `row_h` points fit in `height`, at least one.
pub fn page_rows(height: f32, row_h: f32) -> usize {
    if row_h <= 0.0 || !height.is_finite() {
        return 1;
    }
    ((height / row_h).floor() as usize).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_move_through_a_list() {
        let t = |n: Nav, pos| n.target(pos, 100, 21);
        assert_eq!(t(Nav::Down, Some(5)), Some(6));
        assert_eq!(t(Nav::Up, Some(5)), Some(4));
        assert_eq!(t(Nav::Up, Some(0)), Some(0));
        assert_eq!(t(Nav::Down, Some(99)), Some(99));
        assert_eq!(t(Nav::PageDown, Some(5)), Some(25));
        assert_eq!(t(Nav::PageDown, Some(90)), Some(99));
        assert_eq!(t(Nav::PageUp, Some(25)), Some(5));
        assert_eq!(t(Nav::PageUp, Some(7)), Some(0));
        assert_eq!(t(Nav::Home, Some(50)), Some(0));
        assert_eq!(t(Nav::End, Some(50)), Some(99));
    }

    #[test]
    fn nothing_selected_and_empty_lists() {
        assert_eq!(Nav::Down.target(None, 10, 5), Some(0));
        assert_eq!(Nav::Up.target(None, 10, 5), Some(0));
        assert_eq!(Nav::End.target(None, 10, 5), Some(9));
        assert_eq!(Nav::PageDown.target(None, 10, 5), Some(4));
        assert_eq!(Nav::Home.target(None, 0, 5), None);
        assert_eq!(Nav::End.target(Some(3), 0, 5), None);
        // A page of one row still moves.
        assert_eq!(Nav::PageDown.target(Some(3), 10, 1), Some(4));
        assert_eq!(Nav::PageDown.target(Some(3), 10, 0), Some(4));
    }

    #[test]
    fn keys_map_and_pages_count() {
        assert_eq!(Nav::from_key(Key::PageDown), Some(Nav::PageDown));
        assert_eq!(Nav::from_key(Key::End), Some(Nav::End));
        assert_eq!(Nav::from_key(Key::A), None);
        assert_eq!(page_rows(200.0, 20.0), 10);
        assert_eq!(page_rows(5.0, 20.0), 1);
        assert_eq!(page_rows(200.0, 0.0), 1);
    }

    /// A pane of 200 rows on the left and a keyboard list in the view.
    fn frame(ctx: &egui::Context, events: Vec<egui::Event>) -> (f32, Option<Nav>) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 600.0))),
            time: Some(ctx.input(|i| i.time) + 0.05),
            events,
            ..Default::default()
        };
        let mut offset = 0.0;
        let mut got = None;
        let mut out = ctx.run_ui(input, |ui| {
            scroll_hovered(ui.ctx());
            got = read(ui.ctx());
            crate::panes::zone(ui, "view", |ui| {
                crate::panes::Pane::left("pane")
                    .resizable(false)
                    .default_size(300.0)
                    .show(ui, |ui| {
                        let o = egui::ScrollArea::vertical()
                            .id_salt("rows")
                            .auto_shrink(false)
                            .show(ui, |ui| {
                                for i in 0..200 {
                                    ui.label(format!("row {i}"));
                                }
                            });
                        offset = o.state.clamped_offset().y;
                    });
                let r = ui.available_rect_before_wrap();
                note_list(ui.ctx(), r);
            });
        });
        out.textures_delta.clear();
        (offset, got)
    }

    fn key(k: Key) -> Vec<egui::Event> {
        vec![egui::Event::Key {
            key: k,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }]
    }

    fn at(x: f32) -> Vec<egui::Event> {
        vec![egui::Event::PointerMoved(egui::pos2(x, 300.0))]
    }

    fn settle(ctx: &egui::Context) -> f32 {
        let mut y = 0.0;
        for _ in 0..30 {
            y = frame(ctx, vec![]).0;
        }
        y
    }

    #[test]
    fn keys_scroll_the_pane_under_the_pointer() {
        let ctx = egui::Context::default();
        frame(&ctx, at(100.0));
        frame(&ctx, vec![]);
        let (_, got) = frame(&ctx, key(Key::PageDown));
        assert_eq!(got, None, "the pane took the key");
        let one_page = settle(&ctx);
        assert!(one_page > 400.0 && one_page < 600.0, "{one_page}");
        frame(&ctx, key(Key::ArrowDown));
        let line = settle(&ctx) - one_page;
        assert!((line - LINE).abs() < 1.0, "{line}");
        frame(&ctx, key(Key::End));
        let end = settle(&ctx);
        assert!(end > 2000.0, "{end}");
        frame(&ctx, key(Key::Home));
        assert_eq!(settle(&ctx), 0.0);
        frame(&ctx, key(Key::PageUp));
        assert_eq!(settle(&ctx), 0.0, "stays at the start");
    }

    #[test]
    fn keys_over_a_list_go_to_the_list() {
        let ctx = egui::Context::default();
        frame(&ctx, at(700.0));
        frame(&ctx, vec![]);
        let (_, got) = frame(&ctx, key(Key::PageDown));
        assert_eq!(got, Some(Nav::PageDown));
        assert_eq!(settle(&ctx), 0.0, "the pane did not scroll");
    }

    #[test]
    fn a_focused_text_field_keeps_its_keys() {
        let ctx = egui::Context::default();
        frame(&ctx, at(100.0));
        frame(&ctx, vec![]);
        ctx.memory_mut(|m| m.request_focus(Id::unique("some field")));
        let (_, got) = frame(&ctx, key(Key::PageDown));
        assert_eq!(got, None);
        assert_eq!(settle(&ctx), 0.0);
    }

    /// Two lists, one per pane; what each picked.
    fn two_lists(ctx: &egui::Context, events: Vec<egui::Event>) -> (Option<u8>, Option<u8>) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 600.0))),
            time: Some(ctx.input(|i| i.time) + 0.05),
            events,
            ..Default::default()
        };
        let (mut a, mut b) = (None, None);
        let mut out = ctx.run_ui(input, |ui| {
            scroll_hovered(ui.ctx());
            crate::panes::zone(ui, "view", |ui| {
                crate::panes::Pane::left("left")
                    .resizable(true)
                    .default_size(300.0)
                    .show(ui, |ui| {
                        a = ListNav::begin(ui, 0..10u8, Some(3)).pick;
                    });
                b = ListNav::begin(ui, 0..10u8, None).pick;
            });
        });
        out.textures_delta.clear();
        (a, b)
    }

    #[test]
    fn the_list_under_the_pointer_takes_the_keys() {
        let ctx = egui::Context::default();
        two_lists(&ctx, at(100.0));
        two_lists(&ctx, vec![]);
        assert_eq!(two_lists(&ctx, key(Key::ArrowDown)), (Some(4), None));
        two_lists(&ctx, at(700.0));
        assert_eq!(two_lists(&ctx, key(Key::End)), (None, Some(9)));
        assert_eq!(two_lists(&ctx, key(Key::Home)), (None, Some(0)));
    }

    #[test]
    fn rows_are_revealed_only_when_out_of_view() {
        assert_eq!(reveal(100.0, 200.0, 6, 20.0), None);
        assert_eq!(reveal(100.0, 200.0, 2, 20.0), Some(40.0));
        assert_eq!(reveal(100.0, 200.0, 20, 20.0), Some(220.0));
    }

    #[test]
    fn scroll_steps() {
        assert_eq!(scroll_delta(Nav::Down, 500.0, 20.0), -20.0);
        assert_eq!(scroll_delta(Nav::PageUp, 500.0, 20.0), 480.0);
        assert_eq!(scroll_delta(Nav::PageDown, 10.0, 20.0), -20.0);
        assert!(scroll_delta(Nav::End, 500.0, 20.0) < -1.0e6);
        let list = Rect::from_min_size(egui::pos2(300.0, 0.0), egui::vec2(100.0, 100.0));
        let pane = Rect::from_min_size(Pos2::ZERO, egui::vec2(200.0, 600.0));
        let view = Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 600.0));
        let zones = [view, pane];
        assert!(scrolls(pane, &zones, &[list], egui::pos2(50.0, 50.0)));
        assert!(
            !scrolls(view, &zones, &[list], egui::pos2(600.0, 300.0)),
            "the list's own pane"
        );
        assert!(!scrolls(view, &zones, &[list], egui::pos2(350.0, 50.0)));
        assert!(scrolls(view, &zones, &[], egui::pos2(600.0, 300.0)));
    }

    #[test]
    fn a_side_pane_list_is_not_the_main_panes() {
        // A job list in the side pane: the view's main zone holds the side
        // pane too, but keys over the main area still scroll it.
        let view = Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 600.0));
        let side = Rect::from_min_size(Pos2::ZERO, egui::vec2(300.0, 600.0));
        let jobs = Rect::from_min_size(egui::pos2(0.0, 400.0), egui::vec2(300.0, 200.0));
        let zones = [view, side];
        assert_eq!(home(&zones, jobs), Some(side));
        assert!(scrolls(view, &zones, &[jobs], egui::pos2(600.0, 300.0)));
        assert!(!scrolls(side, &zones, &[jobs], egui::pos2(100.0, 100.0)));
        // A list in the main area does belong to the view zone.
        let rows = Rect::from_min_size(egui::pos2(320.0, 100.0), egui::vec2(600.0, 400.0));
        assert!(!scrolls(
            view,
            &zones,
            &[jobs, rows],
            egui::pos2(600.0, 50.0)
        ));
    }
}
