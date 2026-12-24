//! The views listed in the sidebar and the top bar (`crate::menu`): their
//! items, each with a right-click menu, and the **Customise menu** window.

use egui::{Color32, CursorIcon, Rect, RichText, Sense, Stroke, Vec2};

use super::toolbar::{drop_line, drop_place};
use super::{App, View, view_id};
use crate::menu::{MAX_SIZE, MIN_SIZE, Menu, Place, Style, most_used};
use crate::modules::{Move, Tab};
use crate::toolbars::{Bar, Group};

/// The Customise menu window: a draft, in use on Apply.
pub(super) struct Customise {
    draft: Menu,
    /// The view being dragged, in the list (the sidebar's order) or in the
    /// preview of the top bar.
    drag: Option<(Bar, String)>,
}

/// What a button of the window asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    Apply,
    Close,
}

/// What an item's right-click menu asks for.
enum Pick {
    Show(Bar, bool),
    Order(Vec<String>),
    Customise,
}

/// A view as an item of a bar: a filled button in the top bar, a plain
/// line in the sidebar.
fn item(bar: Bar, on: bool, label: RichText) -> egui::Button<'static> {
    let b = egui::Button::selectable(on, label);
    match bar {
        Bar::Top => b
            .frame_when_inactive(true)
            .wrap_mode(egui::TextWrapMode::Extend),
        Bar::Side => b.truncate(),
    }
}

impl App {
    /// The registry id of the view on screen.
    fn shown_id(&self) -> Option<String> {
        if self.view == View::Extension {
            self.ext_views.current.clone()
        } else {
            view_id(self.view).map(String::from)
        }
    }

    /// The items of `bar` after its grip in the top bar (the sidebar has it
    /// in the line above), at the bar's size.
    pub(super) fn view_group(&mut self, ui: &mut egui::Ui, bar: Bar) {
        if bar == Bar::Top {
            self.grip(ui, Group::Tabs, bar);
        }
        let tabs = self.menu.shown(bar, self.modules.tabs());
        let items = self.menu.items(bar);
        let (scale, style) = (items.scale(), items.style);
        let shown = self.shown_id();
        // The room the items take on one row.
        let mut row = Vec2::new(crate::panes::z(8.0), 0.0);
        let mut picked = None;
        crate::panes::sized(ui, scale, |ui| {
            for tab in &tabs {
                let on = shown.as_ref() == Some(&tab.id);
                let title = style.title(&tab.id, &tab.title);
                let r = ui.add(item(bar, on, self.item_label(tab, &title)));
                row.x += r.rect.width() + ui.spacing().item_spacing.x;
                row.y = row.y.max(r.rect.height());
                let r = r.on_hover_text(format!(
                    "{}: {}\nRight-click to move it or choose its bars",
                    tab.title,
                    self.tab_tip(tab)
                ));
                if r.clicked() {
                    self.open_tab(&tab.id);
                }
                r.context_menu(|ui| {
                    if let Some(p) = self.item_menu(ui, bar, &tabs, tab) {
                        picked = Some((tab.id.clone(), p));
                        ui.close();
                    }
                });
            }
        });
        if bar == Bar::Top {
            self.tb.tabs_size = row;
        }
        match picked {
            Some((id, Pick::Show(bar, on))) => self.menu.set(&id, bar, on),
            Some((_, Pick::Order(order))) => self.menu.items_mut(bar).order = order,
            Some((_, Pick::Customise)) => return self.open_customise(),
            None => return,
        }
        self.save_menu();
    }

    /// An item's text: `title` with the view's count or state.
    fn item_label(&self, tab: &Tab, title: &str) -> RichText {
        match View::parse(&tab.id) {
            _ if tab.id.starts_with("ext:") => RichText::new(title).italics(),
            Some(view) => self.tab_label(view, title),
            None => RichText::new(title),
        }
    }

    fn open_tab(&mut self, id: &str) {
        if id.starts_with("ext:") {
            self.view = View::Extension;
            self.ext_views.current = Some(id.to_string());
        } else if let Some(view) = View::parse(id) {
            self.view = view;
        }
    }

    fn item_menu(&self, ui: &mut egui::Ui, bar: Bar, tabs: &[Tab], tab: &Tab) -> Option<Pick> {
        let mut pick = None;
        let place = self.menu.place(&tab.id);
        for (b, text) in [
            (Bar::Side, "Show in the sidebar"),
            (Bar::Top, "Show in the top bar"),
        ] {
            let mut on = place.on(b);
            if ui
                .checkbox(&mut on, text)
                .on_hover_text("On neither, a view still opens from the Command Palette")
                .changed()
            {
                pick = Some(Pick::Show(b, on));
            }
        }
        ui.separator();
        let (back, forth) = match bar {
            Bar::Side => ("Move up", "Move down"),
            Bar::Top => ("Move left", "Move right"),
        };
        for (how, text) in [
            (Move::Left, back),
            (Move::Right, forth),
            (Move::First, "Move to the start"),
            (Move::Last, "Move to the end"),
        ] {
            let order = self.menu.moved(bar, tabs, &tab.id, how);
            if ui
                .add_enabled(order.is_some(), egui::Button::new(text))
                .clicked()
            {
                pick = order.map(Pick::Order);
            }
        }
        ui.separator();
        if ui.button("Customise menu…").clicked() {
            pick = Some(Pick::Customise);
        }
        pick
    }

    /// Count the view on screen as opened when it is another one than
    /// before (the first after the start is not somebody's choice).
    pub(super) fn count_opened(&mut self) {
        let id = self.shown_id();
        if id.is_none() || id == self.tb.opened {
            return;
        }
        let first = self.tb.opened.is_none();
        self.tb.opened = id.clone();
        let (Some(id), Some(path), false) = (id, &self.config_path, first) else {
            return;
        };
        // Only the count is written, into the file as it is now: another
        // window may have saved settings since this one read them.
        let mut kept = crate::config::Config::load(path);
        *kept.view_opens.entry(id).or_default() += 1;
        self.config.view_opens = kept.view_opens.clone();
        // A file that cannot be written is reported when a setting is saved.
        let _ = kept.save(path);
    }

    pub(super) fn open_customise(&mut self) {
        self.customise = Some(Customise {
            draft: self.menu.clone(),
            drag: None,
        });
    }

    pub(super) fn customise_window(&mut self, ctx: &egui::Context) {
        let Some(mut c) = self.customise.take() else {
            return;
        };
        let tabs = self.modules.tabs();
        match c.window(ctx, &tabs, &self.config.view_opens) {
            Some(Ask::Apply) => {
                self.menu = c.draft;
                self.save_menu();
            }
            Some(Ask::Close) => {}
            None => self.customise = Some(c),
        }
    }
}

/// Six dots to drag a row by.
fn row_grip(ui: &mut egui::Ui, id: egui::Id) -> egui::Response {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 18.0), Sense::hover());
    let r = ui.interact(rect, id, Sense::drag());
    let color = if r.hovered() || r.dragged() {
        ui.visuals().strong_text_color()
    } else {
        ui.visuals().weak_text_color()
    };
    for dx in [-2.0, 2.0] {
        for dy in [-5.0, 0.0, 5.0] {
            let at = rect.center() + Vec2::new(dx, dy);
            ui.painter().circle_filled(at, 1.2, color);
        }
    }
    r.on_hover_cursor(CursorIcon::Grab)
}

impl Customise {
    fn window(
        &mut self,
        ctx: &egui::Context,
        tabs: &[Tab],
        opens: &std::collections::BTreeMap<String, u64>,
    ) -> Option<Ask> {
        let mut ask = None;
        let screen = ctx.content_rect();
        let width = (screen.width() - 80.0).clamp(200.0, 660.0);
        let height = (screen.height() - 420.0).clamp(100.0, 480.0);
        let modal = egui::Modal::new(egui::Id::unique("customise-menu")).show(ctx, |ui| {
            ui.set_width(width);
            ui.heading("Customise menu");
            ui.label(
                RichText::new(
                    "Tick the bars each view is listed on. A view on neither still opens \
                     from the Command Palette. Drag a row to change the sidebar's order, \
                     and a button in the preview to change the top bar's.",
                )
                .weak(),
            );
            ui.add_space(6.0);
            self.looks(ui);
            ui.add_space(6.0);
            self.preview(ui, tabs);
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .max_height(height)
                .min_scrolled_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| self.list(ui, tabs, opens));
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                let used = most_used(opens, &self.draft.arranged(Bar::Side, tabs.to_vec()));
                if ui
                    .add_enabled(
                        !used.is_empty(),
                        egui::Button::new("Put my most used on the top bar"),
                    )
                    .on_hover_text("The views opened most become the top bar's buttons, now; they do not move by themselves later")
                    .on_disabled_hover_text("No view was opened yet since OxyTalon counts them")
                    .clicked()
                {
                    self.draft.put_on_top(&used, tabs);
                }
                if ui
                    .button("Reset")
                    .on_hover_text("Every view in the sidebar, six on the top bar, at the usual size")
                    .clicked()
                {
                    self.draft = Menu::default();
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(RichText::new("Apply").strong()).clicked() {
                        ask = Some(Ask::Apply);
                    }
                    if ui.button("Cancel").clicked() {
                        ask = Some(Ask::Close);
                    }
                });
            });
        });
        if ask.is_none() && self.drag.is_none() && modal.should_close() {
            ask = Some(Ask::Close);
        }
        if ctx.input(|i| !i.pointer.primary_down()) {
            self.drag = None;
        }
        ask
    }

    /// Each bar's item size and style.
    fn looks(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("customise-looks")
            .num_columns(3)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                for (bar, name) in [(Bar::Top, "Top bar"), (Bar::Side, "Sidebar")] {
                    let items = self.draft.items_mut(bar);
                    ui.label(name);
                    ui.add(
                        egui::Slider::new(&mut items.size, MIN_SIZE..=MAX_SIZE)
                            .step_by(5.0)
                            .suffix(" %"),
                    )
                    .on_hover_text("Size of this bar's items");
                    egui::ComboBox::from_id_salt(("customise-style", name))
                        .selected_text(items.style.label())
                        .show_ui(ui, |ui| {
                            for s in Style::ALL {
                                ui.selectable_value(&mut items.style, s, s.label());
                            }
                        });
                    ui.end_row();
                }
            });
    }

    /// The top bar's buttons as they will be, dragged to change their order.
    fn preview(&mut self, ui: &mut egui::Ui, tabs: &[Tab]) {
        let shown = self.draft.shown(Bar::Top, tabs.to_vec());
        ui.label(RichText::new("Top bar preview").weak().small());
        let mut rects = Vec::new();
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if shown.is_empty() {
                ui.label(RichText::new("No buttons: tick Top bar for a view below.").weak());
                return;
            }
            let (scale, style) = (self.draft.top.scale(), self.draft.top.style);
            ui.horizontal_wrapped(|ui| {
                crate::panes::sized(ui, scale, |ui| {
                    for tab in &shown {
                        let title = style.title(&tab.id, &tab.title);
                        let b = item(Bar::Top, false, RichText::new(title)).sense(Sense::drag());
                        let r = ui.add(b).on_hover_text(&tab.title);
                        if r.drag_started() {
                            self.drag = Some((Bar::Top, tab.id.clone()));
                        }
                        rects.push(r.on_hover_cursor(CursorIcon::Grab).rect);
                    }
                });
            });
        });
        self.dragged(ui, Bar::Top, &shown, &rects);
    }

    /// A row per view, in the sidebar's order.
    fn list(
        &mut self,
        ui: &mut egui::Ui,
        tabs: &[Tab],
        opens: &std::collections::BTreeMap<String, u64>,
    ) {
        let views = self.draft.arranged(Bar::Side, tabs.to_vec());
        let mut rects = Vec::new();
        let left = ui.max_rect().x_range();
        egui::Grid::new("customise-views")
            .num_columns(6)
            .striped(true)
            .min_col_width(14.0)
            .spacing([32.0, 4.0])
            .show(ui, |ui| {
                for head in ["", "View", "Times opened", "Sidebar", "Top bar", "Shown in"] {
                    ui.label(RichText::new(head).strong());
                }
                ui.end_row();
                for tab in &views {
                    let grip = row_grip(ui, egui::Id::unique(("customise-grip", &tab.id)))
                        .on_hover_text("Drag to change the sidebar's order");
                    if grip.drag_started() {
                        self.drag = Some((Bar::Side, tab.id.clone()));
                    }
                    rects.push(Rect::from_x_y_ranges(left, grip.rect.y_range()));
                    let dragged = matches!(&self.drag, Some((Bar::Side, id)) if *id == tab.id);
                    let name = RichText::new(Style::IconText.title(&tab.id, &tab.title));
                    ui.label(if dragged { name.strong() } else { name })
                        .on_hover_text(&tab.hint);
                    let n = opens.get(&tab.id).copied().unwrap_or(0);
                    ui.label(n.to_string());
                    let place = self.draft.place(&tab.id);
                    for bar in [Bar::Side, Bar::Top] {
                        let mut on = place.on(bar);
                        if ui.checkbox(&mut on, "").changed() {
                            self.draft.set(&tab.id, bar, on);
                        }
                    }
                    let place = self.draft.place(&tab.id);
                    let text = RichText::new(place.label());
                    ui.label(if place == Place::Nowhere {
                        text.color(Color32::GRAY)
                    } else {
                        text
                    });
                    ui.end_row();
                }
            });
        // Near the list's ends a drag scrolls it.
        if matches!(self.drag, Some((Bar::Side, _)))
            && let Some(p) = ui.ctx().pointer_latest_pos()
        {
            let clip = ui.clip_rect();
            let by = if p.y < clip.top() + 24.0 {
                6.0
            } else if p.y > clip.bottom() - 24.0 {
                -6.0
            } else {
                0.0
            };
            if by != 0.0 {
                ui.scroll_with_delta(Vec2::new(0.0, by));
            }
        }
        self.dragged(ui, Bar::Side, &views, &rects);
    }

    /// While one of `views` (drawn at `rects`) is dragged: show where it
    /// lands, and put it there when it is let go.
    fn dragged(&mut self, ui: &egui::Ui, bar: Bar, views: &[Tab], rects: &[Rect]) {
        let Some((_, id)) = self.drag.as_ref().filter(|(b, _)| *b == bar) else {
            return;
        };
        let Some(p) = ui.ctx().pointer_latest_pos() else {
            return;
        };
        ui.ctx().set_cursor_icon(CursorIcon::Grabbing);
        let index = drop_place(bar, rects, p);
        let stroke = Stroke::new(3.0, ui.visuals().selection.bg_fill);
        drop_line(ui.painter(), bar, rects, index, stroke);
        ui.ctx().request_repaint();
        if ui.input(|i| i.pointer.primary_released()) {
            self.draft.drop_at(bar, views, id, index);
        }
    }
}
