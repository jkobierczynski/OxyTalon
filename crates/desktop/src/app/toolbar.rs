//! The view menu's two bars, the top bar and the sidebar, and the groups
//! of controls in them (`crate::toolbars`): each group starts with a grip
//! that drags it to another place in either bar, and a bar with no group
//! is not shown. While a group is dragged, an empty bar shows as a strip
//! to drop it on.

use std::collections::HashMap;

use egui::{Color32, CursorIcon, Rect, RichText, Sense, Stroke, Vec2};

use super::{App, row_separator};
use crate::layout::MenuPlacement;
use crate::panes::z;
use crate::toolbars::{Bar, Group, Toolbars, drop_index, pack_width, rows};

/// The bars' state between frames.
#[derive(Default)]
pub(super) struct TbState {
    /// The group being dragged.
    drag: Option<Group>,
    /// Where each group was drawn this frame, in order.
    drawn: Vec<(Group, Bar, Rect)>,
    /// Each shown bar's area this frame.
    bars: Vec<(Bar, Rect)>,
    /// Each group's width in the top bar, as last drawn.
    widths: HashMap<Group, f32>,
    /// The tabs' width on one row, as last drawn there.
    tabs_w: f32,
    /// The menu placement the bars were last set from (the Appearance
    /// window's setting names the bar of the tabs).
    menu: Option<MenuPlacement>,
}

fn bar_of(menu: MenuPlacement) -> Bar {
    match menu {
        MenuPlacement::Top => Bar::Top,
        MenuPlacement::Left => Bar::Side,
    }
}

fn placement(tabs: Bar) -> MenuPlacement {
    match tabs {
        Bar::Top => MenuPlacement::Top,
        Bar::Side => MenuPlacement::Left,
    }
}

impl App {
    /// The top bar, the status bar and the sidebar, around the view.
    pub(super) fn menus(&mut self, ui: &mut egui::Ui) {
        self.sync_toolbars();
        self.tb.drawn.clear();
        self.tb.bars.clear();
        let dragging = self.tb.drag.is_some();
        if !self.toolbars.top.is_empty() {
            let r = egui::Panel::top("top").show(ui, |ui| self.top_bar(ui));
            self.tb.bars.push((Bar::Top, r.response.rect));
        } else if dragging {
            let r = egui::Panel::top("top-drop")
                .show(ui, |ui| drop_strip(ui, "Drop here for a top bar"));
            self.tb.bars.push((Bar::Top, r.response.rect));
        }
        egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        if !self.toolbars.side.is_empty() {
            let r = egui::Panel::left("menu")
                .resizable(true)
                .default_size(180.0)
                .show(ui, |ui| self.side_bar(ui));
            self.tb.bars.push((Bar::Side, r.response.rect));
        } else if dragging {
            let r = egui::Panel::left("menu-drop")
                .exact_size(z(90.0))
                .show(ui, |ui| drop_strip(ui, "Drop here for a sidebar"));
            self.tb.bars.push((Bar::Side, r.response.rect));
        }
        self.toolbar_drag(ui.ctx());
    }

    /// Follow the Appearance window's menu placement: it says where the
    /// tabs go (and the rest with them while nothing was moved).
    fn sync_toolbars(&mut self) {
        let menu = self.appearance.applied.layout.menu;
        let Some(last) = self.tb.menu else {
            self.tb.menu = Some(menu);
            self.toolbars = Toolbars::from_config(
                &self.config.toolbar_top,
                &self.config.toolbar_side,
                bar_of(menu),
            );
            // Kept bars win over the placement (files written before the
            // sidebar became the default name no placement for the top).
            let menu = placement(self.toolbars.bar_of(Group::Tabs));
            self.appearance.applied.layout.menu = menu;
            self.tb.menu = Some(menu);
            return;
        };
        if last == menu {
            return;
        }
        self.tb.menu = Some(menu);
        let bar = bar_of(menu);
        if self.toolbars == Toolbars::default_for(bar_of(last)) {
            self.toolbars = Toolbars::default_for(bar);
        } else if self.toolbars.bar_of(Group::Tabs) != bar {
            self.toolbars.move_to(Group::Tabs, bar, 0);
        }
        self.save_toolbars();
    }

    /// Keep the bars in `desktop.json`, with the menu placement following
    /// the tabs.
    fn save_toolbars(&mut self) {
        let bar = self.toolbars.bar_of(Group::Tabs);
        let menu = placement(bar);
        self.appearance.applied.layout.menu = menu;
        self.tb.menu = Some(menu);
        self.appearance.applied.layout.store(&mut self.config);
        let (top, side) = self.toolbars.to_config(bar);
        self.config.toolbar_top = top;
        self.config.toolbar_side = side;
        self.save_config();
    }

    fn width_of(&self, g: Group) -> f32 {
        self.tb.widths.get(&g).copied().unwrap_or(z(100.0))
    }

    /// The top bar: the groups before the tabs on the left, the tabs, the
    /// groups after them on the right. On one row when it all fits;
    /// otherwise the tabs wrap and the groups on each side pack into at
    /// most two rows, so the bar is no taller than it needs.
    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let (before, tabs, after) = self.toolbars.split(Bar::Top);
        let gap = ui.spacing().item_spacing.x;
        let sep = 3.0 * gap + 1.0;
        let widths_now = self.tb.widths.clone();
        let sum = move |gs: &[Group]| -> f32 {
            gs.iter()
                .map(|g| widths_now.get(g).copied().unwrap_or(z(100.0)) + sep)
                .sum::<f32>()
        };
        let fixed = sum(&before) + sum(&after);
        if !tabs {
            let w = ui.available_width();
            self.top_block(ui, &before, w);
            return;
        }
        let one_row =
            self.tb.tabs_w == 0.0 || fixed + self.tb.tabs_w + 16.0 <= ui.available_width();
        if one_row {
            ui.horizontal(|ui| {
                for g in &before {
                    self.top_group(ui, *g);
                    row_separator(ui);
                }
                let r = ui.horizontal(|ui| {
                    self.grip(ui, Group::Tabs, Bar::Top);
                    self.top_tabs(ui)
                });
                self.tb.tabs_w = r.response.rect.width();
                self.tb.drawn.push((Group::Tabs, Bar::Top, r.response.rect));
                if !after.is_empty() {
                    let room = ui.available_width() - sum(&after) + sep;
                    if room > 0.0 {
                        ui.add_space(room);
                    }
                    for (i, g) in after.iter().enumerate() {
                        if i > 0 {
                            row_separator(ui);
                        }
                        self.top_group(ui, *g);
                    }
                }
            });
            return;
        }
        let widths = |gs: &[Group]| gs.iter().map(|g| self.width_of(*g)).collect::<Vec<_>>();
        let left_w = pack_width(&widths(&before), 2.0 * gap, 2);
        let right_w = pack_width(&widths(&after), 2.0 * gap, 2);
        let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
        ui.horizontal_top(|ui| {
            let mut lines = Vec::new();
            if !before.is_empty() {
                self.top_block(ui, &before, left_w);
                lines.push(ui.cursor().left() + gap);
                ui.add_space(2.0 * gap + 1.0);
            }
            let mut tabs_w = ui.available_width();
            if !after.is_empty() {
                tabs_w -= right_w + 3.0 * gap + 1.0;
            }
            let r = ui.vertical(|ui| {
                ui.set_max_width(tabs_w.max(z(80.0)));
                ui.horizontal_wrapped(|ui| {
                    self.grip(ui, Group::Tabs, Bar::Top);
                    self.top_tabs(ui)
                })
            });
            let tabs_rect = r.response.rect;
            self.tb.drawn.push((Group::Tabs, Bar::Top, tabs_rect));
            if !after.is_empty() {
                lines.push(ui.cursor().left() + gap);
                ui.add_space(2.0 * gap + 1.0);
                self.top_block(ui, &after, right_w);
            }
            // As tall as the tab rows (`ui.separator()` would take all
            // the height left in the panel).
            for x in lines {
                ui.painter().vline(x, tabs_rect.y_range(), stroke);
            }
        });
    }

    /// Groups packed into rows `w` wide, each row left to right.
    fn top_block(&mut self, ui: &mut egui::Ui, groups: &[Group], w: f32) {
        let gap = 2.0 * ui.spacing().item_spacing.x;
        let widths: Vec<f32> = groups.iter().map(|g| self.width_of(*g)).collect();
        ui.vertical(|ui| {
            for row in rows(&widths, gap, w) {
                ui.horizontal(|ui| {
                    for (k, g) in groups[row].iter().enumerate() {
                        if k > 0 {
                            ui.add_space(gap - ui.spacing().item_spacing.x);
                        }
                        self.top_group(ui, *g);
                    }
                });
            }
        });
    }

    /// One group in the top bar, after its grip.
    fn top_group(&mut self, ui: &mut egui::Ui, g: Group) {
        let r = ui.horizontal(|ui| {
            self.grip(ui, g, Bar::Top);
            match g {
                Group::Intercept => self.intercept_button(ui, None),
                Group::Held => self.held_buttons(ui, None),
                Group::Nav => self.nav_buttons(ui, z(28.0)),
                Group::Status => self.top_status(ui),
                Group::Tabs => {}
            }
        });
        let rect = r.response.rect;
        self.tb.widths.insert(g, rect.width());
        self.tb.drawn.push((g, Bar::Top, rect));
    }

    /// The sidebar: the groups before the tabs at its head, the tabs in
    /// the middle (scrolling), the groups after them at its foot.
    fn side_bar(&mut self, ui: &mut egui::Ui) {
        let (before, tabs, after) = self.toolbars.split(Bar::Side);
        if !tabs {
            egui::ScrollArea::vertical()
                .id_salt("menu-column")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for g in &before {
                        self.side_group(ui, *g);
                    }
                });
            return;
        }
        if !after.is_empty() {
            egui::Panel::bottom("menu-status").show(ui, |ui| {
                for g in &after {
                    self.side_group(ui, *g);
                }
            });
        }
        if !before.is_empty() {
            egui::Panel::top("menu-nav").show(ui, |ui| {
                ui.add_space(4.0);
                for g in &before {
                    self.side_group(ui, *g);
                }
                ui.add_space(2.0);
            });
        }
        let top = ui.cursor().top();
        egui::ScrollArea::vertical()
            .id_salt("menu-column")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    self.grip(ui, Group::Tabs, Bar::Side);
                    ui.label(RichText::new("Views").weak().small());
                });
                ui.with_layout(egui::Layout::top_down_justified(egui::Align::LEFT), |ui| {
                    self.top_tabs(ui)
                });
            });
        let rect = Rect::from_x_y_ranges(ui.max_rect().x_range(), top..=ui.max_rect().bottom());
        self.tb.drawn.push((Group::Tabs, Bar::Side, rect));
    }

    /// One group in the sidebar: its grip, then the controls across the
    /// width left.
    fn side_group(&mut self, ui: &mut egui::Ui, g: Group) {
        let r = ui.horizontal(|ui| {
            self.grip(ui, g, Bar::Side);
            let w = ui.available_width();
            let gap = ui.spacing().item_spacing.x;
            let half = ((w - gap) / 2.0).max(20.0);
            match g {
                Group::Intercept => self.intercept_button(ui, Some(w)),
                Group::Held => self.held_buttons(ui, Some(half)),
                Group::Nav => self.nav_buttons(ui, half),
                Group::Status => {
                    ui.vertical(|ui| self.top_status(ui));
                }
                Group::Tabs => {}
            }
        });
        self.tb.drawn.push((g, Bar::Side, r.response.rect));
        ui.add_space(2.0);
    }

    /// The Intercept on/off switch, `w` wide when given.
    fn intercept_button(&mut self, ui: &mut egui::Ui, w: Option<f32>) {
        let icpt = self.queue.settings.enabled;
        let text = if icpt {
            RichText::new("● INTERCEPT ON")
                .strong()
                .color(Color32::BLACK)
        } else {
            RichText::new("● Intercept off").strong()
        };
        let mut button = egui::Button::new(text)
            .corner_radius(5.0)
            .min_size(Vec2::new(0.0, z(26.0)));
        button = if icpt {
            button
                .fill(super::AMBER)
                .stroke(Stroke::new(2.0, super::AMBER))
        } else {
            button.stroke(Stroke::new(2.0, Color32::GRAY))
        };
        let hint = if icpt {
            "Intercept is on: matching requests and responses are held in Proxy > Intercept. Click to turn it off"
        } else {
            "Intercept is off: traffic passes through. Click to hold matching messages in Proxy > Intercept"
        };
        let r = match w {
            Some(w) => ui.add_sized([w, z(28.0)], button),
            None => ui.add(button),
        };
        if r.on_hover_text(self.keymap.tip(hint, "intercept"))
            .clicked()
        {
            self.set_intercept(!icpt);
        }
    }

    /// The proxy's switch in the status, like the Intercept one: a click
    /// starts or stops it, a right-click leads to its settings. As wide as
    /// the sidebar, or as its text in the top bar.
    pub(super) fn proxy_button(&mut self, ui: &mut egui::Ui) {
        let Some(p) = &self.proxy else { return };
        let running = p.running;
        let at = super::listening(p);
        // The sidebar is narrow: a loopback address shows its port only (the
        // hint has it whole).
        let wide = ui.layout().is_horizontal();
        let short = if wide { &at } else { short_address(&at) };
        let text = if running {
            RichText::new(format!("● Proxy {short}"))
                .strong()
                .color(Color32::BLACK)
        } else {
            RichText::new("● Proxy off").strong()
        };
        let mut button = egui::Button::new(text)
            .corner_radius(5.0)
            .min_size(Vec2::new(0.0, z(26.0)));
        button = if running {
            button
                .fill(super::GREEN)
                .stroke(Stroke::new(2.0, super::GREEN))
        } else {
            button.stroke(Stroke::new(2.0, Color32::GRAY))
        };
        let hint = if running {
            format!(
                "The proxy is listening on {at}. Click to stop every listener; right-click for its settings"
            )
        } else {
            "The proxy is stopped. Click to start it (the saved listeners that start with the \
             project, else one on the default address); right-click for its settings"
                .to_string()
        };
        let connected = self.backend.is_connected();
        let r = ui
            .add_enabled_ui(connected, |ui| {
                if wide {
                    ui.add(button)
                } else {
                    ui.add_sized([ui.available_width(), z(28.0)], button.truncate())
                }
            })
            .inner
            .on_hover_text(hint);
        if r.clicked() {
            if running {
                self.backend.stop_proxy();
            } else {
                self.backend
                    .start_proxy_as_saved(self.listen_input.trim().to_string());
            }
        }
        r.context_menu(|ui| {
            if ui.button("Proxy settings…").clicked() {
                self.open_proxy_settings();
                ui.close();
            }
        });
    }

    /// The handle a group is dragged by (six dots), with a menu to send
    /// it to the other bar or put every group back.
    fn grip(&mut self, ui: &mut egui::Ui, g: Group, bar: Bar) {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(z(8.0), z(22.0)), Sense::hover());
        // Its own id: a grip keeps its drag when the bars are drawn
        // differently from one frame to the next.
        let r = ui.interact(
            rect,
            egui::Id::unique(("toolbar-grip", g.id())),
            Sense::click_and_drag(),
        );
        let color = if r.hovered() || self.tb.drag == Some(g) {
            ui.visuals().strong_text_color()
        } else {
            ui.visuals().weak_text_color()
        };
        let c = rect.center();
        for dx in [-2.0, 2.0] {
            for dy in [-5.0, 0.0, 5.0] {
                ui.painter()
                    .circle_filled(c + Vec2::new(dx, dy), 1.2, color);
            }
        }
        let r = r.on_hover_cursor(CursorIcon::Grab).on_hover_text(format!(
            "Drag to move the {} within this bar or to the other one (right-click for more)",
            g.title().to_lowercase()
        ));
        if r.drag_started() {
            self.tb.drag = Some(g);
        }
        let mut moved = false;
        r.context_menu(|ui| {
            let (other, text) = match bar {
                Bar::Top => (Bar::Side, "Move to the sidebar"),
                Bar::Side => (Bar::Top, "Move to the top bar"),
            };
            if ui.button(text).clicked() {
                moved |= self.toolbars.move_to(g, other, usize::MAX);
                ui.close();
            }
            let at = Toolbars::default();
            if ui
                .add_enabled(self.toolbars != at, egui::Button::new("Reset toolbars"))
                .on_hover_text("The default arrangement: Intercept, Forward / Drop and Back / Forward on top, the tabs and the status in the sidebar")
                .clicked()
            {
                self.toolbars = at;
                moved = true;
                ui.close();
            }
        });
        if moved {
            self.save_toolbars();
        }
    }

    /// While a group is dragged: show where it would land, and move it
    /// there when the button is let go.
    fn toolbar_drag(&mut self, ctx: &egui::Context) {
        let Some(g) = self.tb.drag else { return };
        ctx.set_cursor_icon(CursorIcon::Grabbing);
        let pos = ctx.pointer_latest_pos();
        let target = pos.and_then(|p| self.drop_target(p));
        if let Some((bar, index)) = target {
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::unique("toolbar-drop"),
            ));
            let stroke = Stroke::new(3.0, ctx.global_style().visuals.selection.bg_fill);
            let rects: Vec<Rect> = self.bar_rects(bar);
            match (bar, rects.get(index), rects.last()) {
                (Bar::Top, Some(r), _) => {
                    painter.vline(r.left() - 2.0, r.y_range(), stroke);
                }
                (Bar::Top, None, Some(r)) => {
                    painter.vline(r.right() + 2.0, r.y_range(), stroke);
                }
                (Bar::Side, Some(r), _) => {
                    painter.hline(r.x_range(), r.top() - 1.0, stroke);
                }
                (Bar::Side, None, Some(r)) => {
                    painter.hline(r.x_range(), r.bottom() + 1.0, stroke);
                }
                (_, _, None) => {
                    if let Some((_, r)) = self.tb.bars.iter().find(|(b, _)| *b == bar) {
                        painter.rect_stroke(r.shrink(2.0), 4.0, stroke, egui::StrokeKind::Inside);
                    }
                }
            }
        }
        ctx.request_repaint();
        if !ctx.input(|i| i.pointer.primary_down()) {
            self.tb.drag = None;
            if let Some((bar, index)) = target
                && self.toolbars.move_to(g, bar, index)
            {
                self.save_toolbars();
            }
        }
    }

    fn bar_rects(&self, bar: Bar) -> Vec<Rect> {
        self.toolbars
            .list(bar)
            .iter()
            .filter_map(|g| {
                self.tb
                    .drawn
                    .iter()
                    .find(|(d, b, _)| d == g && *b == bar)
                    .map(|(_, _, r)| *r)
            })
            .collect()
    }

    /// The bar under `p` and the index there a dropped group takes.
    fn drop_target(&self, p: egui::Pos2) -> Option<(Bar, usize)> {
        let (bar, _) = self.tb.bars.iter().find(|(_, r)| r.contains(p))?;
        let rects = self.bar_rects(*bar);
        let index = match bar {
            // Rows first, then across: a group on a later row is after.
            Bar::Top => rects
                .iter()
                .position(|r| p.y < r.top() || (p.y <= r.bottom() && p.x < r.center().x))
                .unwrap_or(rects.len()),
            Bar::Side => {
                let spans: Vec<(f32, f32)> = rects.iter().map(|r| (r.top(), r.bottom())).collect();
                drop_index(&spans, p.y)
            }
        };
        Some((*bar, index))
    }
}

/// The strip shown for an empty bar while a group is dragged.
fn drop_strip(ui: &mut egui::Ui, text: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(text).weak().italics());
    ui.add_space(4.0);
}

/// `:8080` for an IPv4 loopback address, anything else as it is.
fn short_address(at: &str) -> &str {
    match at.strip_prefix("127.0.0.1") {
        Some(port) if port.starts_with(':') && !port.contains(' ') => port,
        _ => at,
    }
}

#[cfg(test)]
mod tests {
    use super::short_address;

    #[test]
    fn only_a_single_loopback_address_is_shortened() {
        assert_eq!(short_address("127.0.0.1:8080"), ":8080");
        assert_eq!(short_address("192.168.1.4:8080"), "192.168.1.4:8080");
        assert_eq!(short_address("[::1]:8080"), "[::1]:8080");
        let two = "127.0.0.1:8080, 127.0.0.1:8081";
        assert_eq!(short_address(two), two);
    }
}
