//! Per-pane zoom: Ctrl+wheel (Cmd+wheel on macOS) over a pane makes its
//! contents larger or smaller (text, rows, columns, spacing), leaving the
//! other panes alone. Ctrl+middle-click puts the pane back to 100%.
//!
//! A *zone* is an area with a zoom of its own: every [`Pane`] (a wrapper of
//! `egui::Panel` with the same builder calls) and every view's main area
//! ([`zone`], used by `App::ui`). A zone's zoom is absolute: a pane inside a
//! zoomed view keeps its own zoom. Keys are the enclosing zone's key, `/`,
//! and the pane's salt (`fuzzer/fuzz-flow`), so they are stable and kept in
//! `desktop.json` (`pane_zoom`).
//!
//! Inside a zone the `Ui`'s text styles and spacing are scaled, and [`z`]
//! scales sizes the code draws itself: `fonts::code`, `fonts::body` and
//! `fonts::editor` already use it; row heights and column widths go through
//! `z(...)`. The zoom of the zone being drawn is a thread-local, as egui
//! draws on one thread.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use egui::{Id, InnerResponse, LayerId, Pos2, RawInput, Rect, Ui};

/// Zoom limits (factors).
pub const MIN_ZOOM: f32 = 0.5;
pub const MAX_ZOOM: f32 = 3.0;

/// Save a changed zoom once it has rested this long (seconds).
const SAVE_AFTER: f64 = 0.6;

thread_local! {
    /// The zoom of the zone being drawn.
    static SCALE: Cell<f32> = const { Cell::new(1.0) };
    /// The key of the zone being drawn.
    static KEY: RefCell<String> = const { RefCell::new(String::new()) };
}

/// The zoom of the zone being drawn (1.0 outside every zone).
pub fn scale() -> f32 {
    SCALE.with(Cell::get)
}

/// `points` at the zoom of the zone being drawn: for row heights, column
/// widths and other sizes the code chooses itself.
pub fn z(points: f32) -> f32 {
    points * scale()
}

/// `egui::Panel` whose contents are a zoom zone.
#[must_use = "call `show`"]
pub struct Pane {
    panel: egui::Panel,
    salt: &'static str,
    resizable: bool,
    /// Top or bottom (its size is a height), else left or right.
    vertical: bool,
    min: f32,
    max: f32,
}

impl Pane {
    pub fn left(salt: &'static str) -> Self {
        Self::new(egui::Panel::left(salt), salt, false, true)
    }

    pub fn right(salt: &'static str) -> Self {
        Self::new(egui::Panel::right(salt), salt, false, true)
    }

    /// Not resizable unless asked, like `egui::Panel::top`.
    pub fn top(salt: &'static str) -> Self {
        Self::new(egui::Panel::top(salt), salt, true, false)
    }

    /// Not resizable unless asked, like `egui::Panel::bottom`.
    pub fn bottom(salt: &'static str) -> Self {
        Self::new(egui::Panel::bottom(salt), salt, true, false)
    }

    fn new(panel: egui::Panel, salt: &'static str, vertical: bool, resizable: bool) -> Self {
        Self {
            panel,
            salt,
            resizable,
            vertical,
            min: 0.0,
            max: f32::INFINITY,
        }
    }

    pub fn resizable(mut self, resizable: bool) -> Self {
        self.panel = self.panel.resizable(resizable);
        self.resizable = resizable;
        self
    }

    pub fn default_size(mut self, size: f32) -> Self {
        self.panel = self.panel.default_size(size);
        self
    }

    pub fn min_size(mut self, size: f32) -> Self {
        self.panel = self.panel.min_size(size);
        self.min = size;
        self
    }

    pub fn max_size(mut self, size: f32) -> Self {
        self.panel = self.panel.max_size(size);
        self.max = size;
        self
    }

    pub fn show<R>(self, ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
        let salt = self.salt;
        if !self.resizable {
            // Sized by its contents, as egui does.
            return self.panel.show(ui, |ui| zone(ui, salt, add_contents));
        }
        // Leave the area beside the pane the room its controls need (what
        // `rest` measured last frame), so a dragged split, or a window made
        // smaller, never covers them. egui clamps a stored size to the cap.
        let mut panel = self.panel;
        let available = ui.available_rect_before_wrap();
        let (along, across) = if self.vertical {
            (available.height(), available.width())
        } else {
            (available.width(), available.height())
        };
        if let Some(need) = rest_need(ui.ctx(), &pane_key(salt), across) {
            let gap = if self.vertical {
                ui.spacing().item_spacing.y
            } else {
                ui.spacing().item_spacing.x
            };
            let cap = largest(along, need + gap, self.min).min(self.max);
            panel = panel.max_size(cap);
        }
        panel.show(ui, |ui| {
            // A resizable pane keeps the size it was given: contents that
            // need more (zoomed in, or asking for the space they have plus
            // a little) are clipped instead of pushing the pane bigger,
            // which egui would store as its new size, frame after frame.
            let rect = ui.max_rect();
            let mut inner =
                ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(*ui.layout()));
            inner.shrink_clip_rect(rect);
            let out = zone(&mut inner, salt, add_contents);
            ui.allocate_rect(rect, egui::Sense::hover());
            out
        })
    }
}

/// The key of the pane `salt` in the zone being drawn.
fn pane_key(salt: &str) -> String {
    KEY.with(|k| {
        let k = k.borrow();
        if k.is_empty() {
            salt.to_string()
        } else {
            format!("{k}/{salt}")
        }
    })
}

/// The largest size a pane may take out of `along` points so that `need`
/// stay for the area beside it, never below the pane's own minimum.
fn largest(along: f32, need: f32, min: f32) -> f32 {
    (along - need).max(min).max(0.0)
}

/// What the area beside a pane needs, as `rest` measured it: the size
/// across (the width beside a top or bottom pane) it was measured at, and
/// the size along the split it took when it had less than that.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Need {
    across: f32,
    along: f32,
}

fn need_id(key: &str) -> Id {
    Id::unique(("pane-rest", key))
}

/// The room the area beside the pane `key` needs, unless it was measured
/// at another size across (its controls may wrap differently now).
fn rest_need(ctx: &egui::Context, key: &str, across: f32) -> Option<f32> {
    let n: Need = ctx.data(|d| d.get_temp(need_id(key)))?;
    ((n.across - across).abs() < 1.0).then_some(n.along)
}

/// Draw the area beside the resizable pane `salt` (call it right after
/// the pane's `show`, on the same `ui`). It finds out how much room the
/// area's controls need along the split: when the pane leaves it less,
/// its contents overflow, and what they took is remembered, so from the
/// next frame on the pane stops short of it. The need is measured, never
/// guessed: it is whatever the area's own controls take at their smallest
/// (lists and editors shrink to their minimum height first).
pub fn rest<R>(
    ui: &mut Ui,
    salt: &'static str,
    vertical: bool,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    let key = pane_key(salt);
    let available = ui.available_rect_before_wrap();
    let (along, across) = if vertical {
        (available.height(), available.width())
    } else {
        (available.width(), available.height())
    };
    let r = ui.scope(add_contents);
    let used = if vertical {
        r.response.rect.height()
    } else {
        r.response.rect.width()
    };
    let id = need_id(&key);
    let old: Option<Need> = ui.ctx().data(|d| d.get_temp(id));
    let old = old.filter(|n| (n.across - across).abs() < 1.0);
    if used > along + 1.0 {
        // Squeezed: the contents took what they need.
        let along = old.map_or(used, |n| n.along.max(used));
        ui.ctx()
            .data_mut(|d| d.insert_temp(id, Need { across, along }));
        ui.ctx().request_repaint();
    } else if old.is_none() {
        ui.ctx().data_mut(|d| d.remove::<Need>(id));
    }
    r.inner
}

/// Draw `add_contents` as a zoom zone named `name` (inside the zone being
/// drawn, if any) covering the rest of `ui`.
pub fn zone<R>(ui: &mut Ui, name: &str, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let key = KEY.with(|k| {
        let k = k.borrow();
        if k.is_empty() {
            name.to_string()
        } else {
            format!("{k}/{name}")
        }
    });
    let rect = ui.available_rect_before_wrap();
    let s = zoom_of(ui.ctx(), &key);
    note(
        ui,
        Noted {
            key: key.clone(),
            layer: ui.layer_id(),
            rect,
        },
    );
    let (prev_scale, prev_key) = (scale(), KEY.with(|k| k.replace(key)));
    SCALE.with(|c| c.set(s));
    let out = ui
        .scope(|ui| {
            if s != prev_scale {
                rescale(ui, s / prev_scale);
            }
            add_contents(ui)
        })
        .inner;
    SCALE.with(|c| c.set(prev_scale));
    KEY.with(|k| *k.borrow_mut() = prev_key);
    out
}

/// Draw `add_contents` at `s` times the size around it, without a zoom of
/// its own (the menu bars' items, whose size is a setting).
pub fn sized<R>(ui: &mut Ui, s: f32, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let prev = scale();
    SCALE.with(|c| c.set(prev * s));
    let out = ui
        .scope(|ui| {
            rescale(ui, s);
            add_contents(ui)
        })
        .inner;
    SCALE.with(|c| c.set(prev));
    out
}

/// Scale a `Ui`'s text and spacing by `r`.
fn rescale(ui: &mut Ui, r: f32) {
    let style = ui.style_mut();
    for f in style.text_styles.values_mut() {
        f.size *= r;
    }
    let sp = &mut style.spacing;
    sp.item_spacing *= r;
    sp.button_padding *= r;
    sp.indent *= r;
    sp.interact_size *= r;
    sp.slider_width *= r;
    sp.slider_rail_height *= r;
    sp.combo_width *= r;
    sp.text_edit_width *= r;
    sp.icon_width *= r;
    sp.icon_width_inner *= r;
    sp.icon_spacing *= r;
    sp.combo_height *= r;
}

/// Lists keep the scroll offset the app sets. egui's rubber band treats an
/// offset past last frame's end (rows that just arrived: a flow paged in to
/// reveal it, live flows above the view, a zoom in) as an overscroll and
/// springs it back, which leaves a velocity that then coasts the list
/// somewhere else. Mouse wheels never rubber-band anyway; trackpads lose
/// the bounce at the ends.
///
/// No scrolling eases either: a jump to a row (`scroll_to_me`,
/// `scroll_to_rect`) lands at once instead of gliding there, and a drag
/// that lets go stops where it is instead of coasting. Mouse wheel steps
/// are made instant by [`instant_wheel`].
pub fn steady_scrolling(style: &mut egui::Style) {
    style.spacing.scroll.kinetic.rubber_band = false;
    style.spacing.scroll.kinetic.decay_time = 0.0;
    style.scroll_animation = egui::style::ScrollAnimation::none();
}

/// Largest wheel step, in points, that egui applies at once: a bigger one
/// (a mouse wheel notch, a line or a page) it spreads over several frames
/// with an easing curve.
const INSTANT_STEP: f32 = 7.5;

/// Make every mouse wheel step scroll (and Ctrl+wheel zoom) at once, in the
/// frame it arrives. egui eases a wheel notch over about a tenth of a
/// second, and only steps under 8 points go through unsmoothed, so each
/// step is turned into points and split into such steps (same distance,
/// same frame). Call on the raw input before egui sees it
/// (`eframe::App::raw_input_hook`). `line` is egui's
/// `InputOptions::line_scroll_speed`.
pub fn instant_wheel(raw: &mut RawInput, line: f32) {
    let page = raw.screen_rect.map_or(600.0, |r| r.height());
    if !raw.events.iter().any(|e| {
        matches!(
            e,
            egui::Event::MouseWheel {
                phase: egui::TouchPhase::Move,
                ..
            }
        )
    }) {
        return;
    }
    let events = std::mem::take(&mut raw.events);
    for e in events {
        match e {
            egui::Event::MouseWheel {
                unit,
                delta,
                phase: egui::TouchPhase::Move,
                source,
                modifiers,
            } => {
                let points = match unit {
                    egui::MouseWheelUnit::Point => delta,
                    egui::MouseWheelUnit::Line => delta * line,
                    egui::MouseWheelUnit::Page => delta * page,
                };
                let n = (points.length() / INSTANT_STEP).ceil().clamp(1.0, 10_000.0);
                let step = points / n;
                for _ in 0..n as usize {
                    raw.events.push(egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: step,
                        phase: egui::TouchPhase::Move,
                        source,
                        modifiers,
                    });
                }
            }
            e => raw.events.push(e),
        }
    }
}

/// The rects of every zone the last frame drew.
pub fn zone_rects(ctx: &egui::Context) -> Vec<Rect> {
    ctx.data(|d| {
        d.get_temp::<Frame>(frame_key())
            .map(|f| f.zones.into_iter().map(|z| z.rect).collect())
            .unwrap_or_default()
    })
}

// ---- Row lists -------------------------------------------------------------

/// Keeps a list of rows (`ScrollArea::show_rows`) on the same rows when its
/// zone's zoom changes the row height: the scroll offset is in points, so
/// without this a zoom out would land many rows further down.
///
/// `rows(ui, salt, row_h)` before the scroll area, `area(..)` on its builder,
/// `shown(..)` with its output's offset afterwards.
pub struct Rows {
    key: Id,
    row_total: f32,
    /// New row height over the last one, when it changed.
    pub ratio: Option<f32>,
    /// Last frame's offset, in this frame's points.
    pub offset: f32,
}

/// See [`Rows`]. `row_h` is the height passed to `show_rows`.
pub fn rows(ui: &Ui, salt: &str, row_h: f32) -> Rows {
    let key = ui.scope_id().with(("oxytalon-rows", salt));
    let row_total = row_h + ui.spacing().item_spacing.y;
    let (ratio, offset) = match ui.ctx().data(|d| d.get_temp::<(f32, f32)>(key)) {
        Some((last, off)) if last > 0.0 && (last - row_total).abs() > 0.01 => {
            let r = row_total / last;
            (Some(r), off * r)
        }
        Some((_, off)) => (None, off),
        None => (None, 0.0),
    };
    Rows {
        key,
        row_total,
        ratio,
        offset,
    }
}

impl Rows {
    /// The scroll area, moved to the same first row if the height changed.
    pub fn area(&self, area: egui::ScrollArea) -> egui::ScrollArea {
        if self.ratio.is_some() {
            area.vertical_scroll_offset(self.offset)
        } else {
            area
        }
    }

    /// Note the offset the scroll area ended at.
    pub fn shown(&self, ui: &Ui, offset_y: f32) {
        ui.ctx()
            .data_mut(|d| d.insert_temp(self.key, (self.row_total, offset_y)));
    }
}

// ---- Zoom state --------------------------------------------------------

/// The zooms by zone key, with what is waiting to be saved.
#[derive(Clone, Default)]
struct Zooms {
    by_key: BTreeMap<String, f32>,
    /// When a zoom last changed and is not saved yet.
    unsaved: Option<f64>,
}

fn zooms_key() -> Id {
    Id::unique("oxytalon-pane-zooms")
}

fn zoom_of(ctx: &egui::Context, key: &str) -> f32 {
    ctx.data(|d| {
        d.get_temp::<Zooms>(zooms_key())
            .and_then(|z| z.by_key.get(key).copied())
    })
    .unwrap_or(1.0)
}

/// Use these zooms (percentages by zone key, from the config).
pub fn load(ctx: &egui::Context, saved: &BTreeMap<String, u16>) {
    let by_key = saved
        .iter()
        .filter(|(_, p)| **p != 100)
        .map(|(k, p)| (k.clone(), (*p as f32 / 100.0).clamp(MIN_ZOOM, MAX_ZOOM)))
        .collect();
    ctx.data_mut(|d| {
        d.insert_temp(
            zooms_key(),
            Zooms {
                by_key,
                unsaved: None,
            },
        )
    });
}

/// The zooms to save, as percentages; zones at 100% are left out.
fn to_saved(z: &Zooms) -> BTreeMap<String, u16> {
    z.by_key
        .iter()
        .map(|(k, s)| (k.clone(), (s * 100.0).round() as u16))
        .filter(|(_, p)| *p != 100)
        .collect()
}

// ---- Zones of this frame -----------------------------------------------

#[derive(Clone, Debug)]
struct Noted {
    key: String,
    layer: LayerId,
    rect: Rect,
}

#[derive(Clone, Default)]
struct Frame {
    nr: u64,
    zones: Vec<Noted>,
}

fn frame_key() -> Id {
    Id::unique("oxytalon-zoom-zones")
}

fn note(ui: &Ui, zone: Noted) {
    let nr = ui.ctx().cumulative_frame_nr();
    ui.ctx().data_mut(|d| {
        let f = d.get_temp_mut_or_default::<Frame>(frame_key());
        if f.nr != nr {
            f.nr = nr;
            f.zones.clear();
        }
        f.zones.push(zone);
    });
}

/// The rect and zoom of the innermost zone under `pos`, as drawn in the
/// last frame that drew any (at the start of a frame: the frame before).
/// `None` over a window or popup, which are not zones.
pub fn zone_at(ctx: &egui::Context, pos: Pos2) -> Option<(Rect, f32)> {
    let layer = ctx.layer_id_at(pos)?;
    let zones: Vec<Noted> = ctx.data(|d| {
        d.get_temp::<Frame>(frame_key())
            .map(|f| f.zones)
            .unwrap_or_default()
    });
    let zones: Vec<&Noted> = zones.iter().filter(|z| z.layer == layer).collect();
    let rects: Vec<Rect> = zones.iter().map(|z| z.rect).collect();
    pick(&rects, pos).map(|i| (rects[i], zoom_of(ctx, &zones[i].key)))
}

/// The innermost of `rects` holding `pos`: the smallest, and of equal ones
/// the last drawn (a zone drawn inside another).
fn pick(rects: &[Rect], pos: Pos2) -> Option<usize> {
    let mut best: Option<(f32, usize)> = None;
    for (i, r) in rects.iter().enumerate() {
        if r.contains(pos) && best.is_none_or(|(a, _)| r.area() <= a) {
            best = Some((r.area(), i));
        }
    }
    best.map(|(_, i)| i)
}

/// The zoom after a frame of Ctrl+wheel (`zoom` is egui's zoom delta).
fn zoomed(from: f32, zoom: f32) -> f32 {
    let next = (from * zoom).clamp(MIN_ZOOM, MAX_ZOOM);
    // Land on 100% exactly when passing close by it.
    if (next - 1.0).abs() < 0.015 {
        1.0
    } else {
        next
    }
}

/// Apply this frame's Ctrl+wheel or Ctrl+middle-click to the zone under the
/// pointer. Call once per frame, after every zone is drawn. Returns the
/// zooms to save (percentages by key) once a change has rested.
pub fn apply_wheel(ctx: &egui::Context) -> Option<BTreeMap<String, u16>> {
    // Ctrl+wheel arrives as zoom; a touch-screen pinch is not a wheel.
    let (zoom, touch, pos, reset, now) = ctx.input(|i| {
        (
            i.zoom_delta(),
            i.multi_touch().is_some(),
            i.pointer.hover_pos(),
            i.modifiers.command && i.pointer.button_clicked(egui::PointerButton::Middle),
            i.time,
        )
    });
    let wheel = zoom != 1.0 && !touch;
    if (wheel || reset)
        && let Some(pos) = pos
        && let Some(layer) = ctx.layer_id_at(pos)
    {
        let nr = ctx.cumulative_frame_nr();
        let zones: Vec<Noted> = ctx.data(|d| {
            d.get_temp::<Frame>(frame_key())
                .filter(|f| f.nr == nr)
                .map(|f| f.zones)
                .unwrap_or_default()
        });
        let zones: Vec<Noted> = zones.into_iter().filter(|z| z.layer == layer).collect();
        let rects: Vec<Rect> = zones.iter().map(|z| z.rect).collect();
        if let Some(i) = pick(&rects, pos) {
            let key = zones[i].key.clone();
            ctx.data_mut(|d| {
                let z = d.get_temp_mut_or_default::<Zooms>(zooms_key());
                let from = z.by_key.get(&key).copied().unwrap_or(1.0);
                let next = if reset { 1.0 } else { zoomed(from, zoom) };
                if next == 1.0 {
                    z.by_key.remove(&key);
                } else {
                    z.by_key.insert(key, next);
                }
                if next != from {
                    z.unsaved = Some(now);
                }
            });
            ctx.request_repaint();
        }
    }
    let (save, waiting) = ctx.data_mut(|d| {
        let z = d.get_temp_mut_or_default::<Zooms>(zooms_key());
        match z.unsaved {
            Some(at) if now - at >= SAVE_AFTER => {
                z.unsaved = None;
                (Some(to_saved(z)), false)
            }
            Some(_) => (None, true),
            None => (None, false),
        }
    });
    // Outside `data_mut`: the context's lock is not reentrant.
    if waiting {
        ctx.request_repaint_after(std::time::Duration::from_secs_f64(SAVE_AFTER));
    }
    save
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Modifiers, RawInput, pos2, vec2};

    #[test]
    fn the_innermost_zone_under_the_pointer_is_picked() {
        let view = Rect::from_min_max(pos2(0.0, 0.0), pos2(1000.0, 800.0));
        let left = Rect::from_min_max(pos2(0.0, 0.0), pos2(200.0, 800.0));
        let bottom = Rect::from_min_max(pos2(200.0, 500.0), pos2(1000.0, 800.0));
        let rects = [view, left, bottom];
        assert_eq!(pick(&rects, pos2(100.0, 100.0)), Some(1));
        assert_eq!(pick(&rects, pos2(500.0, 600.0)), Some(2));
        assert_eq!(pick(&rects, pos2(500.0, 100.0)), Some(0));
        assert_eq!(pick(&rects, pos2(1100.0, 100.0)), None);
        // Equal rects: the later (inner) one.
        assert_eq!(pick(&[view, view], pos2(1.0, 1.0)), Some(1));
    }

    #[test]
    fn zoom_steps_are_bounded_and_snap_to_one() {
        assert_eq!(zoomed(1.0, 100.0), MAX_ZOOM);
        assert_eq!(zoomed(1.0, 0.01), MIN_ZOOM);
        assert_eq!(zoomed(1.1, 1.0 / 1.095), 1.0);
        assert!((zoomed(1.0, 1.2) - 1.2).abs() < 1e-6);
    }

    #[test]
    fn saved_zooms_round_trip_and_skip_100() {
        let ctx = egui::Context::default();
        let saved = BTreeMap::from([
            ("history".to_string(), 150u16),
            ("fuzzer/fuzz-flow".to_string(), 80),
            ("replay".to_string(), 100),
        ]);
        load(&ctx, &saved);
        assert_eq!(zoom_of(&ctx, "history"), 1.5);
        assert_eq!(zoom_of(&ctx, "replay"), 1.0);
        let z = ctx.data(|d| d.get_temp::<Zooms>(zooms_key())).unwrap();
        let back = to_saved(&z);
        assert_eq!(back.len(), 2);
        assert_eq!(back["fuzzer/fuzz-flow"], 80);
    }

    /// What a frame of the test UI saw.
    #[derive(Default, Debug)]
    struct Seen {
        pane_body: f32,
        pane_z: f32,
        rest_body: f32,
        rest_z: f32,
        save: Option<BTreeMap<String, u16>>,
    }

    fn frame(ctx: &egui::Context, input: RawInput) -> Seen {
        let mut seen = Seen::default();
        let mut out = ctx.run_ui(input, |ui| {
            zone(ui, "view", |ui| {
                Pane::left("list")
                    .resizable(true)
                    .default_size(200.0)
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        seen.pane_body = egui::TextStyle::Body.resolve(ui.style()).size;
                        seen.pane_z = z(20.0);
                    });
                seen.rest_body = egui::TextStyle::Body.resolve(ui.style()).size;
                seen.rest_z = z(20.0);
            });
            assert_eq!(scale(), 1.0, "the zoom ends with its zone");
            seen.save = apply_wheel(ui.ctx());
        });
        // No renderer here to take the font texture.
        out.textures_delta.clear();
        seen
    }

    fn input(ctx: &egui::Context, mut events: Vec<egui::Event>, modifiers: Modifiers) -> RawInput {
        events.insert(0, egui::Event::ModifiersChanged(modifiers));
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 600.0))),
            time: Some(ctx.input(|i| i.time) + 0.05),
            events,
            ..Default::default()
        }
    }

    fn wheel_at(x: f32, modifiers: Modifiers) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(pos2(x, 300.0)),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: vec2(0.0, 60.0),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Wheel,
                modifiers,
            },
        ]
    }

    /// Frames until the smoothed wheel has settled; the last frame seen and
    /// the zooms saved meanwhile.
    fn settle(ctx: &egui::Context) -> (Seen, Option<BTreeMap<String, u16>>) {
        let mut saved = None;
        let mut last = Seen::default();
        for _ in 0..60 {
            last = frame(ctx, input(ctx, vec![], Modifiers::NONE));
            if last.save.is_some() {
                saved = last.save.take();
            }
        }
        (last, saved)
    }

    #[test]
    fn ctrl_wheel_zooms_only_the_zone_under_the_pointer() {
        let ctx = egui::Context::default();
        let (start, _) = settle(&ctx);
        assert_eq!(start.pane_z, 20.0);
        assert_eq!(start.pane_body, start.rest_body);

        // A plain wheel scrolls; nothing zooms.
        frame(
            &ctx,
            input(&ctx, wheel_at(100.0, Modifiers::NONE), Modifiers::NONE),
        );
        let (plain, saved) = settle(&ctx);
        assert_eq!(plain.pane_z, 20.0);
        assert!(saved.is_none());

        // Ctrl+wheel over the pane: the pane's text and sizes grow, the rest
        // of the view keeps its size.
        frame(
            &ctx,
            input(
                &ctx,
                wheel_at(100.0, Modifiers::COMMAND),
                Modifiers::COMMAND,
            ),
        );
        let (pane, saved) = settle(&ctx);
        assert!(pane.pane_z > 21.0, "{pane:?}");
        assert!(pane.pane_body > start.pane_body, "{pane:?}");
        assert_eq!(pane.rest_z, 20.0);
        assert_eq!(pane.rest_body, start.rest_body);
        let saved = saved.expect("saved once it rested");
        assert!(saved["view/list"] > 105, "{saved:?}");
        assert!(!saved.contains_key("view"));

        // Over the rest of the view: the view zooms, the pane keeps its zoom.
        frame(
            &ctx,
            input(
                &ctx,
                wheel_at(700.0, Modifiers::COMMAND),
                Modifiers::COMMAND,
            ),
        );
        let (view, _) = settle(&ctx);
        assert!(view.rest_z > 21.0, "{view:?}");
        assert!((view.pane_z - pane.pane_z).abs() < 0.01, "{view:?}");

        // Ctrl+middle-click over the pane resets it.
        let click = |pressed| egui::Event::PointerButton {
            pos: pos2(100.0, 300.0),
            button: egui::PointerButton::Middle,
            pressed,
            modifiers: Modifiers::COMMAND,
        };
        frame(
            &ctx,
            input(
                &ctx,
                vec![egui::Event::PointerMoved(pos2(100.0, 300.0)), click(true)],
                Modifiers::COMMAND,
            ),
        );
        frame(&ctx, input(&ctx, vec![click(false)], Modifiers::COMMAND));
        let (reset, saved) = settle(&ctx);
        assert_eq!(reset.pane_z, 20.0);
        let saved = saved.expect("saved");
        assert!(!saved.contains_key("view/list"));
        assert!(saved.contains_key("view"));
    }

    /// Runs `f` for `n` frames at 1000x800 with the pointer moving.
    fn frames(ctx: &egui::Context, n: usize, mut f: impl FnMut(&mut Ui)) {
        for _ in 0..n {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 800.0))),
                time: Some(ctx.input(|i| i.time) + 0.05),
                events: vec![egui::Event::PointerMoved(pos2(500.0, 100.0))],
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, &mut f);
            out.textures_delta.clear();
        }
    }

    /// A bottom pane of `size` (as if dragged there) above an area whose
    /// controls take `controls` points; the pane's height and the area's
    /// rect per frame.
    fn split(size: f32, controls: f32) -> Vec<(f32, Rect, Rect)> {
        let ctx = egui::Context::default();
        let mut seen = vec![];
        frames(&ctx, 10, |ui| {
            let pane = Pane::bottom("detail")
                .resizable(true)
                .default_size(size)
                .min_size(60.0)
                .show(ui, |ui| ui.set_min_size(ui.available_size()))
                .response
                .rect;
            let area = rest(ui, "detail", true, |ui| {
                ui.label("filter");
                ui.allocate_space(vec2(10.0, controls))
            });
            seen.push((pane.height(), pane, area.1));
        });
        seen
    }

    #[test]
    fn a_lower_pane_stops_short_of_the_controls_above_it() {
        // Dragged nearly to the top: after the first frame (which measures
        // what the controls need) the pane leaves them their room.
        let seen = split(780.0, 200.0);
        let (h, pane, controls) = *seen.last().unwrap();
        assert!(h < 600.0, "{seen:?}");
        assert!(controls.bottom() <= pane.top() + 0.5, "{seen:?}");
        assert!(seen[2..].iter().all(|s| s.0 == h), "{seen:?}");
        // Controls that need little room let it grow as far as asked.
        let seen = split(700.0, 20.0);
        assert!((seen.last().unwrap().0 - 700.0).abs() < 1.0, "{seen:?}");
    }

    #[test]
    fn a_pane_whose_contents_need_more_room_keeps_its_size() {
        // The History split: a bottom pane filled to its size, plus a block
        // that wants more height than it has (zoomed-in editors). egui would
        // grow the pane a little every frame; it must stay put.
        let ctx = egui::Context::default();
        load(&ctx, &BTreeMap::from([("view/detail".to_string(), 200u16)]));
        let mut heights = vec![];
        frames(&ctx, 30, |ui| {
            zone(ui, "view", |ui| {
                let r = Pane::bottom("detail")
                    .resizable(true)
                    .default_size(300.0)
                    .min_size(120.0)
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        ui.label("header");
                        ui.allocate_space(vec2(10.0, z(400.0)));
                    });
                heights.push(r.response.rect.height());
                ui.label("table");
            });
        });
        assert!(
            heights.iter().all(|h| (h - 300.0).abs() < 1.0),
            "{heights:?}"
        );
    }

    #[test]
    fn a_row_list_stays_on_its_rows_when_the_zoom_changes() {
        let ctx = egui::Context::default();
        let mut first = vec![];
        let run =
            |ctx: &egui::Context, zoom: u16, scroll_to: Option<f32>, first: &mut Vec<usize>| {
                load(ctx, &BTreeMap::from([("view".to_string(), zoom)]));
                frames(ctx, 3, |ui| {
                    zone(ui, "view", |ui| {
                        let rows = rows(ui, "list", z(20.0));
                        let mut area = rows.area(egui::ScrollArea::vertical().id_salt("list"));
                        if let Some(y) = scroll_to {
                            area = area.vertical_scroll_offset(y);
                        }
                        let out = area.show_rows(ui, z(20.0), 10_000, |ui, range| {
                            first.push(range.start);
                            for _ in range {
                                ui.allocate_space(vec2(10.0, z(20.0)));
                            }
                        });
                        rows.shown(ui, out.state.clamped_offset().y);
                    });
                });
            };
        // Scroll to row 2000 at 100%.
        let row = 20.0 + egui::Style::default().spacing.item_spacing.y;
        run(&ctx, 100, Some(2000.0 * row), &mut first);
        let at = *first.last().unwrap();
        assert!((1999..=2001).contains(&at), "{at}");
        // Zoom out and in: still on that row.
        for zoom in [50u16, 160, 100] {
            first.clear();
            run(&ctx, zoom, None, &mut first);
            let now = *first.last().unwrap();
            assert!(now.abs_diff(at) <= 1, "{zoom}%: row {now}, was {at}");
        }
    }
    #[test]
    fn a_wheel_notch_scrolls_at_once() {
        let notch = |unit, delta: f32| egui::Event::MouseWheel {
            unit,
            delta: vec2(0.0, delta),
            phase: egui::TouchPhase::Move,
            source: egui::MouseWheelSource::Wheel,
            modifiers: Modifiers::NONE,
        };
        // Split into steps egui applies unsmoothed, same distance.
        let mut raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(800.0, 400.0))),
            events: vec![
                egui::Event::PointerMoved(pos2(10.0, 10.0)),
                notch(egui::MouseWheelUnit::Line, -3.0),
                notch(egui::MouseWheelUnit::Page, 1.0),
            ],
            ..Default::default()
        };
        instant_wheel(&mut raw, 40.0);
        assert!(matches!(raw.events[0], egui::Event::PointerMoved(_)));
        let deltas: Vec<f32> = raw
            .events
            .iter()
            .filter_map(|e| match e {
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta,
                    ..
                } => Some(delta.y),
                _ => None,
            })
            .collect();
        assert!(deltas.iter().all(|d| d.abs() < 8.0), "{deltas:?}");
        assert!((deltas.iter().sum::<f32>() - (-120.0 + 400.0)).abs() < 0.01);
        // In egui, the whole notch is this frame's scroll, none left over.
        let ctx = egui::Context::default();
        let line = ctx.options(|o| o.input_options.line_scroll_speed);
        let mut raw = RawInput {
            events: vec![notch(egui::MouseWheelUnit::Line, -1.0)],
            ..Default::default()
        };
        instant_wheel(&mut raw, line);
        let mut seen = 0.0;
        let mut out = ctx.run_ui(raw, |ui| seen = ui.input(|i| i.smooth_scroll_delta.y));
        out.textures_delta.clear();
        assert!((seen + line).abs() < 0.01, "{seen} of {}", -line);
    }

    #[test]
    fn scrolling_never_eases() {
        let mut style = egui::Style::default();
        steady_scrolling(&mut style);
        assert_eq!(style.spacing.scroll.kinetic.decay_time, 0.0);
        assert_eq!(style.scroll_animation.duration.max, 0.0);
    }

    #[test]
    fn a_list_stays_where_it_is_put_when_rows_arrive() {
        // Revealing a row that was just paged in: the offset is past the
        // end the list had last frame. It must stay, not spring back and
        // coast away.
        let ctx = egui::Context::default();
        ctx.all_styles_mut(steady_scrolling);
        let row = 20.0 + egui::Style::default().spacing.item_spacing.y;
        let mut first = vec![];
        let run = |n: usize, total: usize, scroll_to: Option<f32>, first: &mut Vec<usize>| {
            let mut once = scroll_to;
            frames(&ctx, n, |ui| {
                let mut area = egui::ScrollArea::vertical().id_salt("list");
                if let Some(y) = once.take() {
                    area = area.vertical_scroll_offset(y);
                }
                area.show_rows(ui, 20.0, total, |ui, range| {
                    first.push(range.start);
                    for _ in range {
                        ui.allocate_space(vec2(10.0, 20.0));
                    }
                });
            });
        };
        run(3, 500, Some(450.0 * row), &mut first);
        first.clear();
        run(40, 2000, Some(1500.0 * row), &mut first);
        assert!(
            first.iter().all(|r| r.abs_diff(1500) <= 1),
            "{:?}",
            &first[..first.len().min(12)]
        );
    }
}
