//! Panes that also resize with Ctrl+wheel (Cmd+wheel on macOS).
//!
//! [`Pane`] wraps `egui::Panel` with the same builder calls. Every resizable
//! pane shown in a frame is noted with the region it was laid out in; at the
//! end of the frame [`apply_wheel`] turns a Ctrl+wheel over the app into a
//! size change of one pane, which egui reads back from the panel's stored
//! state (and clamps to its size range) on the next frame:
//!
//! * over a pane, that pane grows (wheel up) or shrinks (wheel down);
//! * over the rest of a region that holds panes (a table beside a detail
//!   pane, say), that rest grows or shrinks: the nearest pane gives way.
//!
//! The innermost of these areas under the pointer is the one that changes.
//! Dragging the edges works as before.

use egui::{Id, InnerResponse, LayerId, Pos2, Rect, Ui};

/// Smallest size the wheel will leave a pane at (its own minimum may be
/// larger; egui applies that).
const MIN_SIZE: f32 = 40.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Axis {
    /// Left and right panes: the wheel changes their width.
    X,
    /// Top and bottom panes: their height.
    Y,
}

impl Axis {
    fn index(self) -> usize {
        match self {
            Axis::X => 0,
            Axis::Y => 1,
        }
    }
}

/// `egui::Panel` plus what Ctrl+wheel resizing needs.
#[must_use = "call `show`"]
pub struct Pane {
    panel: egui::Panel,
    salt: &'static str,
    axis: Axis,
    resizable: bool,
}

impl Pane {
    pub fn left(salt: &'static str) -> Self {
        Self::new(egui::Panel::left(salt), salt, Axis::X, true)
    }

    pub fn right(salt: &'static str) -> Self {
        Self::new(egui::Panel::right(salt), salt, Axis::X, true)
    }

    /// Not resizable unless asked, like `egui::Panel::top`.
    pub fn top(salt: &'static str) -> Self {
        Self::new(egui::Panel::top(salt), salt, Axis::Y, false)
    }

    /// Not resizable unless asked, like `egui::Panel::bottom`.
    pub fn bottom(salt: &'static str) -> Self {
        Self::new(egui::Panel::bottom(salt), salt, Axis::Y, false)
    }

    fn new(panel: egui::Panel, salt: &'static str, axis: Axis, resizable: bool) -> Self {
        Self {
            panel,
            salt,
            axis,
            resizable,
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
        self
    }

    pub fn max_size(mut self, size: f32) -> Self {
        self.panel = self.panel.max_size(size);
        self
    }

    pub fn show<R>(self, ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
        let region = ui.available_rect_before_wrap();
        // The key egui stores the panel's size under (`Panel::id`).
        let id = ui.scope_id().with(self.salt);
        let layer = ui.layer_id();
        let out = self.panel.show(ui, add_contents);
        if self.resizable {
            note(
                ui,
                Noted {
                    id,
                    layer,
                    axis: self.axis,
                    rect: out.response.rect,
                    region,
                },
            );
        }
        out
    }
}

/// A resizable pane shown this frame.
#[derive(Clone, Copy, Debug)]
struct Noted {
    /// Where egui keeps its `PanelState`.
    id: Id,
    layer: LayerId,
    axis: Axis,
    rect: Rect,
    /// The area it was laid out in: the pane plus what is beside it.
    region: Rect,
}

#[derive(Clone, Default)]
struct Frame {
    nr: u64,
    panes: Vec<Noted>,
}

fn frame_key() -> Id {
    Id::unique("oxytalon-wheel-panes")
}

fn note(ui: &Ui, pane: Noted) {
    let nr = ui.ctx().cumulative_frame_nr();
    ui.ctx().data_mut(|d| {
        let f = d.get_temp_mut_or_default::<Frame>(frame_key());
        if f.nr != nr {
            f.nr = nr;
            f.panes.clear();
        }
        f.panes.push(pane);
    });
}

/// What one wheel step does: change pane `index` by `sign` times the step.
#[derive(Debug, PartialEq)]
struct Change {
    index: usize,
    sign: f32,
}

/// Which pane a wheel at `pos` changes, and which way. `panes` are those on
/// the layer under the pointer.
fn pick(panes: &[(Rect, Rect)], pos: Pos2) -> Option<Change> {
    // The innermost area under the pointer: a pane, or the rest of a region.
    enum Hit {
        Pane(usize),
        Region(Rect),
    }
    let mut best: Option<(f32, Hit)> = None;
    let mut consider = |area: f32, hit: Hit| {
        if best.as_ref().is_none_or(|(a, _)| area < *a) {
            best = Some((area, hit));
        }
    };
    for (i, (rect, region)) in panes.iter().enumerate() {
        if rect.contains(pos) {
            consider(rect.area(), Hit::Pane(i));
        } else if region.contains(pos) {
            consider(region.area(), Hit::Region(*region));
        }
    }
    match best?.1 {
        Hit::Pane(index) => Some(Change { index, sign: 1.0 }),
        // The rest grows when the nearest pane of that region shrinks.
        Hit::Region(region) => panes
            .iter()
            .enumerate()
            .filter(|(_, (rect, r))| *r == region && !rect.contains(pos))
            .min_by(|(_, (a, _)), (_, (b, _))| {
                a.distance_to_pos(pos).total_cmp(&b.distance_to_pos(pos))
            })
            .map(|(index, _)| Change { index, sign: -1.0 }),
    }
}

/// Apply this frame's Ctrl+wheel to the pane it points at. Call once per
/// frame, after every pane is shown.
pub fn apply_wheel(ctx: &egui::Context) {
    // Ctrl+wheel arrives as zoom (still easing out for a few frames after
    // the wheel stopped); a touch-screen pinch is not a wheel.
    let (zoom, touch, pos) = ctx.input(|i| {
        (
            i.zoom_delta(),
            i.multi_touch().is_some(),
            i.pointer.hover_pos(),
        )
    });
    let speed = ctx.options(|o| o.input_options.scroll_zoom_speed);
    if zoom == 1.0 || touch || speed <= 0.0 {
        return;
    }
    let Some(pos) = pos else { return };
    let Some(layer) = ctx.layer_id_at(pos) else {
        return;
    };
    let nr = ctx.cumulative_frame_nr();
    let panes: Vec<Noted> = ctx.data(|d| {
        d.get_temp::<Frame>(frame_key())
            .filter(|f| f.nr == nr)
            .map(|f| f.panes)
            .unwrap_or_default()
    });
    let panes: Vec<Noted> = panes.into_iter().filter(|p| p.layer == layer).collect();
    let rects: Vec<(Rect, Rect)> = panes.iter().map(|p| (p.rect, p.region)).collect();
    let Some(change) = pick(&rects, pos) else {
        return;
    };
    // Back to wheel points (egui made them `exp(speed * points)`).
    let step = zoom.ln() / speed * change.sign;
    let pane = panes[change.index];
    resize(ctx, pane.id, pane.axis, step);
    ctx.request_repaint();
}

fn resize(ctx: &egui::Context, id: Id, axis: Axis, by: f32) {
    ctx.data_mut(|d| {
        let Some(mut state) = d.get_persisted::<egui::PanelState>(id) else {
            return;
        };
        let mut size = state.outer_rect.size();
        let a = axis.index();
        size[a] = (size[a] + by).max(MIN_SIZE);
        state.outer_rect = Rect::from_min_size(state.outer_rect.min, size);
        d.insert_persisted(id, state);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Modifiers, RawInput, pos2, vec2};

    fn r(x0: f32, y0: f32, x1: f32, y1: f32) -> Rect {
        Rect::from_min_max(pos2(x0, y0), pos2(x1, y1))
    }

    #[test]
    fn the_innermost_area_under_the_pointer_changes() {
        // A left job list in the whole view; a bottom detail pane in what is
        // right of it.
        let view = r(0.0, 0.0, 1000.0, 800.0);
        let rest = r(200.0, 0.0, 1000.0, 800.0);
        let panes = [
            (r(0.0, 0.0, 200.0, 800.0), view),
            (r(200.0, 500.0, 1000.0, 800.0), rest),
        ];
        // Over a pane: it grows with the wheel.
        assert_eq!(
            pick(&panes, pos2(100.0, 100.0)),
            Some(Change {
                index: 0,
                sign: 1.0
            })
        );
        assert_eq!(
            pick(&panes, pos2(500.0, 600.0)),
            Some(Change {
                index: 1,
                sign: 1.0
            })
        );
        // Over the table above the detail pane: the table grows, so the
        // detail pane shrinks (not the job list, whose region is larger).
        assert_eq!(
            pick(&panes, pos2(500.0, 100.0)),
            Some(Change {
                index: 1,
                sign: -1.0
            })
        );
        // Outside every region: nothing.
        assert_eq!(pick(&panes, pos2(1100.0, 100.0)), None);
        assert_eq!(pick(&[], pos2(1.0, 1.0)), None);
    }

    #[test]
    fn the_nearest_pane_of_a_region_gives_way() {
        let view = r(0.0, 0.0, 1000.0, 800.0);
        let panes = [
            (r(0.0, 0.0, 200.0, 800.0), view),
            (r(700.0, 0.0, 1000.0, 800.0), view),
        ];
        let near = |x| pick(&panes, pos2(x, 10.0)).map(|c| c.index);
        assert_eq!(near(300.0), Some(0));
        assert_eq!(near(650.0), Some(1));
    }

    fn frame(ctx: &egui::Context, input: RawInput, grown: &mut f32) {
        let mut out = ctx.run_ui(input, |ui| {
            let out = Pane::left("wheel-test")
                .resizable(true)
                .default_size(200.0)
                .show(ui, |ui| {
                    // Like the app's panes: fill it (egui shrinks a pane to
                    // its contents otherwise).
                    ui.set_min_size(ui.available_size());
                    ui.label("pane")
                });
            *grown = out.response.rect.width();
            ui.label("rest");
            apply_wheel(ui.ctx());
        });
        // No renderer here to take the font texture.
        out.textures_delta.clear();
    }

    fn input(mut events: Vec<egui::Event>, modifiers: Modifiers) -> RawInput {
        events.insert(0, egui::Event::ModifiersChanged(modifiers));
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 600.0))),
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

    /// Runs frames until the smoothed wheel has settled; the pane's width.
    fn settle(ctx: &egui::Context) -> f32 {
        let mut w = 0.0;
        for _ in 0..60 {
            let mut i = input(vec![], Modifiers::NONE);
            i.time = Some(ctx.input(|i| i.time) + 0.05);
            frame(ctx, i, &mut w);
        }
        w
    }

    #[test]
    fn ctrl_wheel_resizes_a_real_panel() {
        let ctx = egui::Context::default();
        let mut w = 0.0;
        frame(&ctx, input(vec![], Modifiers::NONE), &mut w);
        let start = settle(&ctx);
        assert!(start > 150.0 && start < 250.0, "{start}");

        // A plain wheel scrolls; the pane keeps its size.
        frame(
            &ctx,
            input(wheel_at(100.0, Modifiers::NONE), Modifiers::NONE),
            &mut w,
        );
        let plain = settle(&ctx);
        assert!((plain - start).abs() < 0.5, "{start} -> {plain}");

        // Ctrl+wheel up over the pane widens it.
        frame(
            &ctx,
            input(wheel_at(100.0, Modifiers::COMMAND), Modifiers::COMMAND),
            &mut w,
        );
        let wider = settle(&ctx);
        assert!(wider > start + 20.0, "{start} -> {wider}");

        // Ctrl+wheel up over the rest widens the rest: the pane narrows.
        frame(
            &ctx,
            input(wheel_at(700.0, Modifiers::COMMAND), Modifiers::COMMAND),
            &mut w,
        );
        let narrower = settle(&ctx);
        assert!(narrower < wider - 20.0, "{wider} -> {narrower}");
    }
}
