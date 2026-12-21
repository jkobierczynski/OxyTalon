//! The Appearance window: theme, colour overrides, zoom, and a font and size
//! for every kind of text, with a live preview of the draft. Opened from the
//! small `Aa` button at the right of the top bar (or Ctrl+,); nothing changes
//! in the rest of the window until **Apply**, and the choice is kept in the
//! config file.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use egui::{FontId, RichText};

use super::App;
use crate::config::Config;
use crate::fonts::{self, FontChoice, FontEntry, FontSettings, FontStore, KINDS, Set, TextKind};
use crate::layout::{Density, Layout, MenuPlacement};
use crate::syntax::{self, Scheme};
use crate::theme::{self, Colors, TextWeight, Theme};

/// Everything the Appearance window sets.
#[derive(Debug, Clone, PartialEq)]
pub struct Look {
    pub theme: Theme,
    /// Whole-UI zoom percentage (`0` means 100%).
    pub zoom_pct: u16,
    pub fonts: FontSettings,
    /// Colour overrides per theme: each theme keeps its own, so colours
    /// picked for a dark theme never land on a light one.
    pub colors: BTreeMap<String, Colors>,
    /// How heavily text is drawn.
    pub weight: TextWeight,
    /// Syntax colours in the message editors.
    pub syntax: Scheme,
    /// Row density of History and the Site map, and the view menu.
    pub layout: Layout,
}

impl Default for Look {
    fn default() -> Self {
        Look {
            weight: TextWeight::default(),
            syntax: Scheme::default(),
            layout: Layout::default(),
            theme: Theme::System,
            zoom_pct: 100,
            fonts: FontSettings::default(),
            colors: BTreeMap::new(),
        }
    }
}

impl Look {
    pub fn from_config(c: &Config) -> Self {
        let theme = Theme::from_config(&c.theme);
        let mut colors: BTreeMap<String, Colors> = c
            .theme_colors
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        // A file from before per-theme colours: its overrides belong to the
        // theme it was saved with.
        if !c.colors.is_empty() {
            colors
                .entry(theme.as_str().to_string())
                .or_insert_with(|| c.colors.clone());
        }
        Look {
            theme,
            zoom_pct: if c.font_scale_pct == 0 {
                100
            } else {
                c.font_scale_pct
            },
            fonts: c.fonts.clone(),
            colors,
            weight: TextWeight::from_config(&c.text_weight),
            syntax: Scheme::from_config(&c.syntax),
            layout: Layout::from_config(c),
        }
    }

    pub fn store(&self, c: &mut Config) {
        c.theme = self.theme.as_str().to_string();
        c.font_scale_pct = self.zoom_pct;
        c.text_weight = self.weight.as_str().to_string();
        c.syntax = self.syntax.as_str().to_string();
        self.layout.store(c);
        c.fonts = self.fonts.clone();
        c.theme_colors = self
            .colors
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        c.colors = Colors::default();
    }

    /// The overrides of the current theme.
    pub fn colors(&self) -> Colors {
        self.colors
            .get(self.theme.as_str())
            .cloned()
            .unwrap_or_default()
    }

    fn colors_mut(&mut self) -> &mut Colors {
        self.colors
            .entry(self.theme.as_str().to_string())
            .or_default()
    }

    /// Equal looks: empty override sets do not count.
    fn same(&self, other: &Look) -> bool {
        let strip = |l: &Look| {
            let mut l = l.clone();
            l.colors.retain(|_, v| !v.is_empty());
            l
        };
        strip(self) == strip(other)
    }

    fn zoom(&self) -> f32 {
        theme::font_scale(self.zoom_pct)
    }
}

/// Most fonts listed at once in a picker; the search narrows the rest.
const MAX_LISTED: usize = 300;

#[derive(Default)]
pub struct AppearanceUi {
    pub open: bool,
    /// What the app uses now.
    pub applied: Look,
    /// The window's draft, while it is open.
    draft: Option<Look>,
    search: String,
    /// "Fixed-width only" per kind of text, while its picker is open.
    fixed_only: [Option<bool>; 6],
    /// System fonts, filled by a background scan when first needed.
    system: Arc<Mutex<Option<Vec<FontEntry>>>>,
    scanning: bool,
    store: FontStore,
    /// The font choices last installed (applied, preview).
    installed: Option<(Vec<FontChoice>, Vec<FontChoice>)>,
    errors: Vec<String>,
}

impl AppearanceUi {
    pub fn new(applied: Look) -> Self {
        AppearanceUi {
            applied,
            ..Default::default()
        }
    }
}

enum Action {
    Apply,
    Revert,
    Defaults,
}

fn choices(f: &FontSettings) -> Vec<FontChoice> {
    KINDS.iter().map(|k| f.get(*k).font.clone()).collect()
}

impl App {
    /// Apply the applied look to the context: theme, colours, zoom, fonts.
    pub(super) fn apply_look(&mut self, ctx: &egui::Context) {
        let look = self.appearance.applied.clone();
        look.theme.apply(ctx, &look.colors(), look.weight);
        syntax::set_active(ctx, look.syntax, look.theme);
        theme::set_message_panes(ctx, &look.colors());
        theme::mute_hint_text(ctx);
        theme::apply_font_scale(ctx, look.zoom_pct);
        self.sync_fonts(ctx);
        ctx.all_styles_mut(|s| {
            s.text_styles =
                fonts::text_styles(&look.fonts, Set::Applied, 1.0, s.text_styles.clone());
            crate::panes::steady_scrolling(s);
        });
        fonts::set_applied(&look.fonts);
    }

    /// Install font definitions when the applied fonts or the draft's
    /// changed (only then: it rebuilds egui's font atlas).
    fn sync_fonts(&mut self, ctx: &egui::Context) {
        let a = &mut self.appearance;
        let applied = a.applied.fonts.clone();
        let preview = a
            .draft
            .as_ref()
            .map_or_else(|| applied.clone(), |d| d.fonts.clone());
        let key = (choices(&applied), choices(&preview));
        if a.installed.as_ref() == Some(&key) {
            return;
        }
        let (defs, errors) = fonts::definitions(&applied, &preview, &mut a.store);
        ctx.set_fonts(defs);
        a.installed = Some(key);
        a.errors = errors;
    }

    /// Open the Appearance window (`--appearance`).
    pub fn open_appearance(&mut self) {
        self.appearance.open = true;
    }

    pub(super) fn toggle_appearance(&mut self) {
        self.appearance.open = !self.appearance.open;
    }

    /// Draw the window when open; called every frame.
    pub(super) fn appearance_window(&mut self, ctx: &egui::Context) {
        if !self.appearance.open {
            if self.appearance.draft.take().is_some() {
                // Drop the preview's fonts.
                self.sync_fonts(ctx);
            }
            return;
        }
        if self.appearance.draft.is_none() {
            self.appearance.draft = Some(self.appearance.applied.clone());
        }
        self.start_font_scan(ctx);
        self.sync_fonts(ctx);
        let mut open = true;
        let mut action = None;
        let system_dark = ctx.system_theme().is_none_or(|t| t == egui::Theme::Dark);
        let a = &mut self.appearance;
        let system = a.system.lock().ok().and_then(|g| g.clone());
        egui::Window::new("Appearance")
            .open(&mut open)
            .default_size([940.0, 640.0])
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| {
                let Some(draft) = a.draft.as_mut() else {
                    return;
                };
                let height = (ui.available_height() - 40.0).max(320.0);
                ui.columns(2, |cols| {
                    egui::ScrollArea::vertical()
                        .id_salt("appearance-settings")
                        .max_height(height)
                        .auto_shrink([false, false])
                        .show(&mut cols[0], |ui| {
                            settings(
                                ui,
                                draft,
                                system.as_deref(),
                                &mut a.search,
                                &mut a.fixed_only,
                                &a.errors,
                                system_dark,
                            );
                        });
                    egui::ScrollArea::vertical()
                        .id_salt("appearance-preview")
                        .max_height(height)
                        .auto_shrink([false, false])
                        .show(&mut cols[1], |ui| {
                            preview(ui, draft, a.applied.zoom(), system_dark);
                        });
                });
                ui.separator();
                ui.horizontal(|ui| {
                    let changed = !draft.same(&a.applied);
                    if ui
                        .add_enabled(changed, egui::Button::new("Apply"))
                        .on_hover_text("Use these settings in the whole window and keep them")
                        .clicked()
                    {
                        action = Some(Action::Apply);
                    }
                    if ui
                        .add_enabled(changed, egui::Button::new("Revert"))
                        .on_hover_text("Back to the settings in use")
                        .clicked()
                    {
                        action = Some(Action::Revert);
                    }
                    if ui
                        .button("Defaults")
                        .on_hover_text("System theme, no colour overrides, built-in fonts and sizes (Apply to keep)")
                        .clicked()
                    {
                        action = Some(Action::Defaults);
                    }
                    ui.label(
                        RichText::new(if changed {
                            "The preview shows the draft; Apply to use it."
                        } else {
                            "Kept in the app's config file (desktop.json)."
                        })
                        .weak(),
                    );
                });
            });
        match action {
            Some(Action::Apply) => {
                if let Some(d) = self.appearance.draft.clone() {
                    self.appearance.applied = d.clone();
                    d.store(&mut self.config);
                    self.save_config();
                    self.apply_look(ctx);
                }
            }
            Some(Action::Revert) => {
                self.appearance.draft = Some(self.appearance.applied.clone());
            }
            Some(Action::Defaults) => self.appearance.draft = Some(Look::default()),
            None => {}
        }
        if !open {
            self.appearance.open = false;
        }
    }

    /// List the system fonts on a background thread, once.
    fn start_font_scan(&mut self, ctx: &egui::Context) {
        if self.appearance.scanning {
            return;
        }
        self.appearance.scanning = true;
        let slot = self.appearance.system.clone();
        let ctx = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("oxytalon-fonts".into())
            .spawn(move || {
                let found = fonts::scan(&fonts::font_dirs());
                if let Ok(mut g) = slot.lock() {
                    *g = Some(found);
                }
                ctx.request_repaint();
            });
        if spawned.is_err()
            && let Ok(mut g) = self.appearance.system.lock()
        {
            *g = Some(Vec::new());
        }
    }
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(crate::panes::z(6.0));
    ui.label(RichText::new(title).strong());
    ui.add_space(crate::panes::z(2.0));
}

fn settings(
    ui: &mut egui::Ui,
    draft: &mut Look,
    system: Option<&[FontEntry]>,
    search: &mut String,
    fixed_only: &mut [Option<bool>; 6],
    errors: &[String],
    system_dark: bool,
) {
    layout_settings(ui, &mut draft.layout);
    section(ui, "Theme");
    egui::Grid::new("appearance-theme")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            ui.label("Colour theme");
            egui::ComboBox::from_id_salt("appearance-theme-pick")
                .width(220.0)
                .height(480.0)
                .selected_text(draft.theme.label())
                .show_ui(ui, |ui| {
                    for (i, (heading, themes)) in theme::GROUPS.iter().enumerate() {
                        if i > 0 {
                            ui.separator();
                        }
                        ui.label(RichText::new(*heading).weak().small());
                        for t in *themes {
                            let r = ui.selectable_value(&mut draft.theme, *t, t.label());
                            swatch_hover(r, *t, system_dark);
                        }
                    }
                });
            ui.end_row();
            ui.label("Zoom").on_hover_text(
                "Scales the whole window, controls included, on top of the text sizes below",
            );
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("appearance-zoom")
                    .width(120.0)
                    .selected_text(
                        theme::FONT_SIZES
                            .iter()
                            .find(|(p, _)| *p == draft.zoom_pct)
                            .map_or_else(|| "Custom".to_string(), |(_, l)| l.to_string()),
                    )
                    .show_ui(ui, |ui| {
                        for (pct, label) in theme::FONT_SIZES {
                            ui.selectable_value(
                                &mut draft.zoom_pct,
                                *pct,
                                format!("{label} ({pct}%)"),
                            );
                        }
                    });
                ui.add(
                    egui::DragValue::new(&mut draft.zoom_pct)
                        .range(50..=300)
                        .suffix(" %"),
                );
            });
            ui.end_row();
            ui.label("Text weight").on_hover_text(
                "How heavily text is drawn, in every font; heavier text reads better on light \
                 themes. Shown in the whole window once applied.",
            );
            egui::ComboBox::from_id_salt("appearance-weight")
                .width(120.0)
                .selected_text(draft.weight.label())
                .show_ui(ui, |ui| {
                    for (w, label, hint) in theme::WEIGHTS {
                        ui.selectable_value(&mut draft.weight, *w, *label)
                            .on_hover_text(*hint);
                    }
                });
            ui.end_row();
            ui.label("Code colours").on_hover_text(
                "Syntax colours in the message editors: start line and headers, HTML, \
                 JavaScript, JSON and CSS bodies",
            );
            egui::ComboBox::from_id_salt("appearance-syntax")
                .width(180.0)
                .selected_text(draft.syntax.label())
                .show_ui(ui, |ui| {
                    for (sc, _, label) in syntax::SCHEMES {
                        ui.selectable_value(&mut draft.syntax, *sc, *label);
                    }
                });
            ui.end_row();
        });

    section(ui, "Text");
    egui::Grid::new("appearance-text")
        .num_columns(4)
        .spacing([10.0, 6.0])
        .show(ui, |ui| {
            for kind in KINDS {
                ui.label(kind.label()).on_hover_text(kind.hint());
                let fixed = &mut fixed_only[KINDS.iter().position(|k| *k == kind).unwrap_or(0)];
                font_picker(
                    ui,
                    kind,
                    &mut draft.fonts.get_mut(kind).font,
                    system,
                    search,
                    fixed,
                );
                let mut size = draft.fonts.size(kind);
                if ui
                    .add(
                        egui::DragValue::new(&mut size)
                            .range(fonts::MIN_SIZE..=fonts::MAX_SIZE)
                            .speed(0.1)
                            .max_decimals(1)
                            .suffix(" pt"),
                    )
                    .on_hover_text(format!("Default {} pt", kind.default_size()))
                    .changed()
                {
                    draft.fonts.get_mut(kind).size = size;
                }
                let custom = *draft.fonts.get(kind) != fonts::TextSetting::default();
                if ui
                    .add_enabled(custom, egui::Button::new("↺").small())
                    .on_hover_text("Built-in font, default size")
                    .clicked()
                {
                    *draft.fonts.get_mut(kind) = fonts::TextSetting::default();
                }
                ui.end_row();
            }
        });
    match system {
        None => {
            ui.label(
                RichText::new("Looking for fonts on this computer…")
                    .weak()
                    .small(),
            );
        }
        Some(list) => {
            ui.label(
                RichText::new(format!(
                    "{} font{} found on this computer.",
                    list.len(),
                    if list.len() == 1 { "" } else { "s" }
                ))
                .weak()
                .small(),
            )
            .on_hover_text(
                fonts::font_dirs()
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        }
    }
    for e in errors {
        ui.colored_label(ui.visuals().error_fg_color, format!("Font not used: {e}"));
    }

    section(ui, "Colours");
    ui.label(
        RichText::new(format!(
            "Pane colours for the {} theme; each theme keeps its own. ↺ gives the theme's colour back.",
            draft.theme.label()
        ))
        .weak()
        .small(),
    );
    let base = draft.theme.visuals(system_dark);
    let mut colors = draft.colors();
    if let Some(warning) = readability(&base, &colors) {
        ui.colored_label(ui.visuals().warn_fg_color, warning);
    }
    egui::Grid::new("appearance-colors")
        .num_columns(3)
        .spacing([10.0, 4.0])
        .show(ui, |ui| {
            for (slot, label, hint) in theme::SLOTS {
                ui.label(*label).on_hover_text(*hint);
                let set = colors.get(*slot);
                let mut c = set.unwrap_or_else(|| theme::slot_color(&base, *slot));
                ui.horizontal(|ui| {
                    if egui::color_picker::color_edit_button_srgba(
                        ui,
                        &mut c,
                        egui::color_picker::Alpha::Opaque,
                    )
                    .changed()
                    {
                        colors.set(*slot, Some(c));
                    }
                    ui.label(
                        RichText::new(theme::to_hex(c))
                            .font(FontId::monospace(12.0))
                            .color(if set.is_some() {
                                ui.visuals().text_color()
                            } else {
                                ui.visuals().weak_text_color()
                            }),
                    );
                });
                if ui
                    .add_enabled(set.is_some(), egui::Button::new("↺").small())
                    .on_hover_text("The theme's colour")
                    .clicked()
                {
                    colors.set(*slot, None);
                }
                ui.end_row();
            }
        });
    if ui
        .add_enabled(!colors.is_empty(), egui::Button::new("Reset all colours"))
        .on_hover_text("Back to this theme's own colours")
        .clicked()
    {
        colors = Colors::default();
    }
    if colors != draft.colors() {
        *draft.colors_mut() = colors;
    }
}

/// Row density and the view menu (applied with the rest on Apply).
fn layout_settings(ui: &mut egui::Ui, layout: &mut Layout) {
    section(ui, "Layout");
    egui::Grid::new("appearance-layout")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            for (label, hint, value) in [
                (
                    "History rows",
                    "How close together History's flow rows are",
                    &mut layout.history_rows,
                ),
                (
                    "Site map rows",
                    "How close together the Site map tree's rows are",
                    &mut layout.sitemap_rows,
                ),
            ] {
                ui.label(label).on_hover_text(hint);
                ui.horizontal(|ui| {
                    for d in Density::ALL {
                        ui.selectable_value(value, d, d.label());
                    }
                });
                ui.end_row();
            }
            ui.label("Menu")
                .on_hover_text("Where the views (Proxy, History, ...) are listed");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut layout.menu, MenuPlacement::Top, "Row on top");
                ui.selectable_value(&mut layout.menu, MenuPlacement::Left, "Column on the left");
            });
            ui.end_row();
            ui.label("");
            ui.checkbox(&mut layout.menu_icons, "Icons in the menu");
            ui.end_row();
        });
}

/// A warning when the text colour would be hard to read on the background
/// (it is then not used) or in edit boxes.
fn readability(base: &egui::Visuals, colors: &Colors) -> Option<String> {
    if !colors.text_readable(base) {
        return Some(
            "This text colour is too close to the background, so it is not used. \
             Use ↺ next to Text, or pick a colour that stands out."
                .into(),
        );
    }
    let mut v = base.clone();
    colors.apply(&mut v);
    let text = theme::luminance(v.text_color());
    (theme::luminance(v.text_edit_bg_color()).abs_diff(text) < theme::MIN_TEXT_CONTRAST)
        .then(|| "Text is hard to read in edit boxes with these colours.".into())
}

/// A theme's colours as a hover over its entry in the list.
fn swatch_hover(r: egui::Response, t: Theme, system_dark: bool) {
    r.on_hover_ui(|ui| {
        let v = t.visuals(system_dark);
        egui::Frame::new()
            .fill(v.panel_fill)
            .inner_margin(8.0)
            .corner_radius(4.0)
            .show(ui, |ui| {
                ui.label(RichText::new(t.label()).color(v.text_color()));
                ui.label(RichText::new("link and accent").color(v.hyperlink_color));
                egui::Frame::new()
                    .fill(v.extreme_bg_color)
                    .inner_margin(4.0)
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("GET /api/users HTTP/1.1")
                                .monospace()
                                .color(v.text_color()),
                        );
                    });
            });
    });
}

fn font_picker(
    ui: &mut egui::Ui,
    kind: TextKind,
    choice: &mut FontChoice,
    system: Option<&[FontEntry]>,
    search: &mut String,
    fixed: &mut Option<bool>,
) {
    let resp = egui::ComboBox::from_id_salt(("appearance-font", kind))
        .width(240.0)
        .height(420.0)
        .truncate()
        .selected_text(choice.label(kind))
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show_ui(ui, |ui| {
            let fixed_only = fixed.get_or_insert(kind.mono());
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(search)
                        .hint_text("Search fonts")
                        .desired_width(crate::panes::z(150.0)),
                );
                ui.checkbox(fixed_only, "Fixed-width only");
            });
            ui.separator();
            let mut picked = false;
            for c in [FontChoice::Default, FontChoice::Sans, FontChoice::Mono] {
                let label = c.label(kind);
                picked |= ui.selectable_value(choice, c, label).clicked();
            }
            ui.separator();
            match system {
                None => {
                    ui.label(RichText::new("Looking for fonts…").weak());
                }
                Some(list) => {
                    let needle = search.trim().to_lowercase();
                    let mut shown = 0;
                    let mut more = 0;
                    for e in list {
                        if *fixed_only && !e.mono {
                            continue;
                        }
                        let name = e.name();
                        if !needle.is_empty() && !name.to_lowercase().contains(&needle) {
                            continue;
                        }
                        if shown >= MAX_LISTED {
                            more += 1;
                            continue;
                        }
                        shown += 1;
                        let c = e.choice();
                        let on = *choice == c;
                        if ui
                            .selectable_label(on, &name)
                            .on_hover_text(e.path.display().to_string())
                            .clicked()
                        {
                            *choice = c;
                            picked = true;
                        }
                    }
                    if shown == 0 {
                        ui.label(RichText::new("No font matches.").weak());
                    }
                    if more > 0 {
                        ui.label(RichText::new(format!("{more} more: refine the search")).weak());
                    }
                }
            }
            if picked {
                ui.close();
            }
        });
    if resp.response.clicked() && resp.inner.is_none() {
        // Opened now: start from an empty search.
        search.clear();
    }
}

/// The message shown in the preview's editor.
const PREVIEW_CODE: &str = "HTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: session=4f2c\n\n\
<!-- sign in -->\n<form action=\"/login\" method=post>\n  \
<input name=\"user\" value=\"alice\" required>\n</form>\n<p>Shop &amp; cart</p>\n\
<script>\n  const tries = 3; // left\n  fetch('/api', {method: \"POST\"});\n</script>";

/// `text` laid out with syntax colours.
fn code_sample(
    text: &str,
    palette: Option<syntax::Palette>,
    font: FontId,
    color: egui::Color32,
) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let plain = egui::TextFormat::simple(font, color);
    let mut at = 0;
    let spans = if palette.is_some() {
        syntax::spans(text)
    } else {
        Vec::new()
    };
    for (r, t) in spans {
        job.append(&text[at..r.start], 0.0, plain.clone());
        let mut f = plain.clone();
        if let Some(p) = palette {
            f.color = p.color(t);
        }
        job.append(&text[r.clone()], 0.0, f);
        at = r.end;
    }
    job.append(&text[at..], 0.0, plain);
    job
}

/// The preview: the draft's theme, colours, fonts and sizes on a sample of
/// the app's surfaces, drawn with the preview font families.
fn preview(ui: &mut egui::Ui, draft: &Look, applied_zoom: f32, system_dark: bool) {
    let mut v = draft.theme.visuals(system_dark);
    draft.colors().apply_readable(&mut v);
    let scale = draft.zoom() / applied_zoom;
    ui.label(RichText::new("Preview").strong());
    ui.add_space(crate::panes::z(2.0));
    ui.scope(|ui| {
        let style = ui.style_mut();
        style.visuals = v.clone();
        style.text_styles =
            fonts::text_styles(&draft.fonts, Set::Preview, scale, style.text_styles.clone());
        let code = |size: f32| {
            FontId::new(
                size * draft.fonts.size(TextKind::Code) / TextKind::Code.default_size() * scale,
                fonts::family(Set::Preview, TextKind::Code),
            )
        };
        egui::Frame::new()
            .fill(v.panel_fill)
            .stroke(v.widgets.noninteractive.bg_stroke)
            .inner_margin(12.0)
            .corner_radius(6.0)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let _ = ui.selectable_label(true, "History");
                    let _ = ui.selectable_label(false, "Proxy (2)");
                    let _ = ui.selectable_label(false, "Replay");
                    let _ = ui.selectable_label(false, "Findings");
                });
                ui.separator();
                ui.heading("Findings on shop.example");
                ui.label(
                    "Body text: three new findings since the last scan. Select one to see \
                     the request that raised it.",
                );
                ui.small("Small text: double-click a row to open its flow.");
                ui.add_space(crate::panes::z(4.0));
                ui.horizontal(|ui| {
                    let _ = ui.button("Send");
                    let _ = ui.button("Forward");
                    let mut on = true;
                    ui.checkbox(&mut on, "Intercept");
                    let _ = ui.link("Open in Replay");
                });
                ui.add_space(crate::panes::z(4.0));
                let mut filter = String::from("status:200 host:shop.example");
                ui.add(
                    egui::TextEdit::singleline(&mut filter)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(crate::panes::z(4.0));
                egui::Grid::new("appearance-preview-table")
                    .striped(true)
                    .num_columns(4)
                    .spacing([14.0, 4.0])
                    .show(ui, |ui| {
                        for h in ["Method", "URL", "Status", "Size"] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        let rows = [
                            ("GET", "/api/users?id=1", "200", "1.2 kB", false),
                            ("POST", "/login", "302", "0 B", true),
                            ("GET", "/static/app.js", "304", "0 B", false),
                            ("PUT", "/api/cart/7", "500", "88 B", false),
                        ];
                        for (m, url, status, size, sel) in rows {
                            let _ = ui.selectable_label(sel, RichText::new(m).font(code(13.0)));
                            ui.label(RichText::new(url).font(code(13.0)));
                            let st = RichText::new(status).font(code(13.0));
                            ui.label(if status.starts_with('5') {
                                st.color(v.error_fg_color)
                            } else {
                                st
                            });
                            ui.label(RichText::new(size).font(code(13.0)));
                            ui.end_row();
                        }
                    });
                ui.add_space(crate::panes::z(4.0));
                ui.colored_label(v.warn_fg_color, "Warning: the response was cut at 10 MiB.");
                ui.colored_label(v.error_fg_color, "Error: connection refused.");
                ui.add_space(crate::panes::z(6.0));
                ui.small("Message editor");
                let editor = FontId::new(
                    draft.fonts.size(TextKind::Editor) * scale,
                    fonts::family(Set::Preview, TextKind::Editor),
                );
                egui::Frame::new()
                    .fill(v.text_edit_bg_color())
                    .stroke(v.widgets.noninteractive.bg_stroke)
                    .inner_margin(8.0)
                    .corner_radius(4.0)
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        let palette = draft
                            .syntax
                            .resolve(draft.theme, v.dark_mode)
                            .map(|p| p.readable(v.text_edit_bg_color(), v.text_color()));
                        ui.label(code_sample(
                            PREVIEW_CODE,
                            palette,
                            editor.clone(),
                            v.text_color(),
                        ));
                        ui.label(
                            RichText::new("0000  50 4f 53 54 20 2f 6c 6f  POST /lo")
                                .font(editor.clone())
                                .color(v.weak_text_color()),
                        );
                    });
            });
    });
    if draft.theme == Theme::System {
        ui.label(
            RichText::new(if system_dark {
                "System follows the desktop: dark now."
            } else {
                "System follows the desktop: light now."
            })
            .weak()
            .small(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::Color32;

    #[test]
    fn look_round_trips_through_the_config() {
        let mut look = Look {
            theme: Theme::Dracula,
            zoom_pct: 125,
            ..Look::default()
        };
        look.fonts.code.size = 14.0;
        look.colors_mut()
            .set(theme::ColorSlot::Accent, Some(Color32::from_rgb(1, 2, 3)));
        let mut c = Config::default();
        look.store(&mut c);
        let json = serde_json::to_string(&c).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(Look::from_config(&back), look);
        // An old config (no fonts or colours, zoom unset) reads as defaults.
        let old: Config = serde_json::from_str(r#"{"theme":"nord"}"#).unwrap();
        let l = Look::from_config(&old);
        assert_eq!(l.theme, Theme::Nord);
        assert_eq!(l.zoom_pct, 100);
        assert!(l.fonts.is_default() && l.colors.is_empty());
        // Defaults are not written.
        let json = serde_json::to_string(&Config::default()).unwrap();
        assert!(
            !json.contains("fonts") && !json.contains("colors"),
            "{json}"
        );
    }

    #[test]
    fn colours_stay_with_the_theme_they_were_picked_for() {
        let white_text = Color32::from_rgb(0xF0, 0xED, 0xE4);
        let mut look = Look {
            theme: Theme::Dracula,
            ..Look::default()
        };
        look.colors_mut()
            .set(theme::ColorSlot::Text, Some(white_text));
        // Switching to Light shows Light's own dark text.
        look.theme = Theme::Light;
        assert!(look.colors().is_empty());
        let mut v = Theme::Light.visuals(false);
        look.colors().apply(&mut v);
        assert!(theme::luminance(v.text_color()) < 128);
        // And back on Dracula the pick is still there.
        look.theme = Theme::Dracula;
        assert_eq!(look.colors().get(theme::ColorSlot::Text), Some(white_text));
        // An empty set left by switching does not count as a change.
        let mut other = look.clone();
        other.theme = Theme::Light;
        let _ = other.colors_mut();
        other.theme = Theme::Dracula;
        assert!(other.same(&look));
    }

    #[test]
    fn an_older_config_keeps_its_colours_on_its_own_theme() {
        let old: Config =
            serde_json::from_str(r##"{"theme":"nord","colors":{"text":"#f0ede4"}}"##).unwrap();
        let mut look = Look::from_config(&old);
        assert_eq!(look.colors().0.len(), 1);
        look.theme = Theme::Light;
        assert!(look.colors().is_empty());
        let mut c = Config::default();
        look.store(&mut c);
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r#""theme_colors":{"nord""#), "{json}");
        assert!(!json.contains(r#""colors""#), "{json}");
    }

    #[test]
    fn unreadable_text_is_flagged() {
        let base = Theme::Light.visuals(false);
        assert!(readability(&base, &Colors::default()).is_none());
        let mut c = Colors::default();
        c.set(
            theme::ColorSlot::Text,
            Some(Color32::from_rgb(0xF0, 0xED, 0xE4)),
        );
        let w = readability(&base, &c).unwrap();
        assert!(w.contains("not used"), "{w}");
        // And it is not applied: the light theme keeps dark text.
        let mut v = base.clone();
        c.apply_readable(&mut v);
        assert!(theme::luminance(v.text_color()) < 128);
        // A readable pick is used.
        c.set(
            theme::ColorSlot::Text,
            Some(Color32::from_rgb(0x20, 0x20, 0x60)),
        );
        assert!(readability(&base, &c).is_none());
        let mut v = base.clone();
        c.apply_readable(&mut v);
        assert_eq!(v.text_color(), Color32::from_rgb(0x20, 0x20, 0x60));
    }
}
