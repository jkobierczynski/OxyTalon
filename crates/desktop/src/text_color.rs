//! A colour of its own for each kind of text (buttons, headings, small text,
//! code, message editor), set beside its font in the Appearance window.
//!
//! egui has one text colour. Every kind of text is drawn in a font family of
//! its own though (`crate::fonts::family`), so just before a frame is painted
//! [`KindColors`] gives text its kind's colour by family, wherever in the app
//! it was drawn. Only text in the theme's ordinary colours changes: links,
//! warnings, status colours and selections keep theirs. The message editor
//! colours its own text ([`editor`]), because its texts are large.
//!
//! On light themes the app's status colours (made for dark backgrounds) are
//! darkened the same way until they can be read ([`legible`]).

use std::sync::Arc;

use egui::epaint::TextShape;
use egui::{Color32, Context, FontFamily, FullOutput, Shape, Visuals};

use crate::fonts::{KINDS, Set, TextKind, family};
use crate::theme::{ColorSlot, Colors, luminance, mix, readable_on};

/// The colour setting of a kind of text. Body text has the theme's text
/// colour, which every kind without a colour of its own follows.
pub fn slot(kind: TextKind) -> ColorSlot {
    match kind {
        TextKind::Body => ColorSlot::Text,
        TextKind::Button => ColorSlot::ButtonText,
        TextKind::Heading => ColorSlot::HeadingText,
        TextKind::Small => ColorSlot::SmallText,
        TextKind::Code => ColorSlot::CodeText,
        TextKind::Editor => ColorSlot::EditorText,
    }
}

/// What a kind of text is mostly drawn on.
fn surface(v: &Visuals, kind: TextKind) -> Color32 {
    match kind {
        TextKind::Button => v.widgets.inactive.weak_bg_fill,
        TextKind::Editor => v.text_edit_bg_color(),
        _ => v.panel_fill,
    }
}

/// Whether a colour can be read as this kind of text with these visuals.
pub fn usable(v: &Visuals, kind: TextKind, c: Color32) -> bool {
    readable_on(c, v.panel_fill) && readable_on(c, surface(v, kind))
}

/// The colour a kind of text is drawn in: its own while it can be read, else
/// the theme's.
pub fn of(v: &Visuals, colors: &Colors, kind: TextKind) -> Color32 {
    own(v, colors, kind).unwrap_or_else(|| v.text_color())
}

fn own(v: &Visuals, colors: &Colors, kind: TextKind) -> Option<Color32> {
    if kind == TextKind::Body {
        return None;
    }
    colors.get(slot(kind)).filter(|c| usable(v, kind, *c))
}

/// How far status colours stay from a light background: they are mostly
/// drawn as small, thin text.
const STATUS_CONTRAST: u16 = 125;

/// `c`, darkened on a light theme until it stands out from the panels; as it
/// is on a dark one.
pub fn legible(v: &Visuals, c: Color32) -> Color32 {
    if v.dark_mode {
        return c;
    }
    let bg = luminance(v.panel_fill);
    let mut t = 0.0;
    let mut out = c;
    while bg.saturating_sub(luminance(out)) < STATUS_CONTRAST && t < 1.0 {
        t += 0.05;
        out = mix(c, Color32::BLACK, t);
    }
    out
}

/// What one set of families (the app's, or the preview's) is drawn with.
#[derive(Clone, Default)]
struct Scheme {
    visuals: Visuals,
    colors: Colors,
}

#[derive(Clone, Default)]
struct State {
    colors: Colors,
    preview: Option<Scheme>,
}

fn state_id() -> egui::Id {
    egui::Id::unique("oxytalon-text-colours")
}

/// Use these colours in the whole window (on start and every Apply).
pub fn set_applied(ctx: &Context, colors: &Colors) {
    ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<State>(state_id()).colors = colors.clone();
    });
    if ctx.plugin_opt::<KindColors>().is_none() {
        ctx.add_plugin(KindColors);
    }
}

/// Use these for the Appearance window's preview, drawn with `visuals`.
pub fn set_preview(ctx: &Context, visuals: &Visuals, colors: &Colors) {
    ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<State>(state_id()).preview = Some(Scheme {
            visuals: visuals.clone(),
            colors: colors.clone(),
        });
    });
}

/// The message editor's text colour in `ui`.
pub fn editor(ui: &egui::Ui) -> Color32 {
    let colors = ui
        .ctx()
        .data(|d| d.get_temp::<State>(state_id()))
        .unwrap_or_default()
        .colors;
    of(ui.visuals(), &colors, TextKind::Editor)
}

/// Recolours the text of a frame, as the module describes.
pub struct KindColors;

impl egui::Plugin for KindColors {
    fn debug_name(&self) -> &'static str {
        "oxytalon-text-colours"
    }

    fn output_hook(&mut self, ctx: &Context, output: &mut FullOutput) {
        let state: State = ctx.data(|d| d.get_temp(state_id())).unwrap_or_default();
        let applied = Scheme {
            visuals: ctx.global_style().visuals.clone(),
            colors: state.colors,
        };
        let mut rules: Vec<Rule> = rules(Set::Applied, &applied);
        if let Some(p) = &state.preview {
            rules.extend(self::rules(Set::Preview, p));
        }
        if rules.iter().all(|r| r.map.is_empty()) {
            return;
        }
        for s in &mut output.shapes {
            recolor(&mut s.shape, &rules);
        }
    }
}

/// The colours to change in text of one font family.
struct Rule {
    family: FontFamily,
    kind: TextKind,
    map: Vec<(Color32, Color32)>,
}

fn rules(set: Set, s: &Scheme) -> Vec<Rule> {
    let v = &s.visuals;
    let status: Vec<(Color32, Color32)> = crate::app::STATUS_COLORS
        .iter()
        .map(|c| (*c, legible(v, *c)))
        .filter(|(a, b)| a != b)
        .collect();
    let w = &v.widgets;
    let ordinary = [
        v.text_color(),
        v.strong_text_color(),
        w.noninteractive.fg_stroke.color,
        w.inactive.fg_stroke.color,
        w.open.fg_stroke.color,
        w.hovered.fg_stroke.color,
    ];
    let mut out = Vec::new();
    for kind in KINDS {
        let mut map = status.clone();
        if let Some(c) = own(v, &s.colors, kind) {
            map.extend(ordinary.iter().map(|o| (*o, c)));
            map.push((v.weak_text_color(), c.gamma_multiply(v.weak_text_alpha)));
        }
        let mut add = |family| {
            out.push(Rule {
                family,
                kind,
                map: map.clone(),
            });
        };
        add(family(set, kind));
        // Text given a plain family is body text or code.
        match (set, kind) {
            (Set::Applied, TextKind::Body) => add(FontFamily::Proportional),
            (Set::Applied, TextKind::Code) => add(FontFamily::Monospace),
            _ => {}
        }
    }
    out
}

fn recolor(shape: &mut Shape, rules: &[Rule]) {
    match shape {
        Shape::Vec(list) => list.iter_mut().for_each(|s| recolor(s, rules)),
        Shape::Text(t) => recolor_text(t, rules),
        _ => {}
    }
}

/// Longest text recoloured piece by piece (it is copied for that, every
/// frame); larger ones are messages, which colour themselves.
const MAX_PIECEWISE: usize = 20_000;

fn recolor_text(t: &mut TextShape, rules: &[Rule]) {
    let sections = &t.galley.job.sections;
    let Some(first) = sections.first() else {
        return;
    };
    let Some(rule) = rules
        .iter()
        .find(|r| r.family == first.format.font_id.family)
    else {
        return;
    };
    let new = |c: Color32| {
        rule.map
            .iter()
            .find(|(from, _)| *from == c)
            .map(|(_, to)| *to)
    };
    if let Some(c) = t.override_text_color {
        t.override_text_color = Some(new(c).unwrap_or(c));
        return;
    }
    if sections.len() == 1 {
        let c = match first.format.color {
            Color32::PLACEHOLDER => t.fallback_color,
            c => c,
        };
        t.override_text_color = new(c);
        return;
    }
    if rule.kind == TextKind::Editor
        || t.galley.job.text.len() > MAX_PIECEWISE
        || sections
            .iter()
            .any(|s| s.format.font_id.family != first.format.font_id.family)
        || !sections.iter().any(|s| new(s.format.color).is_some())
    {
        return;
    }
    for placed in &mut Arc::make_mut(&mut t.galley).rows {
        let row = Arc::make_mut(&mut placed.row);
        let glyphs = row.visuals.glyph_vertex_range.clone();
        for vertex in &mut row.visuals.mesh.vertices[glyphs] {
            if let Some(c) = new(vertex.color) {
                vertex.color = c;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fonts::{self, FontSettings, FontStore};
    use crate::theme::Theme;
    use egui::RichText;

    const RED: Color32 = Color32::from_rgb(0xA0, 0, 0);
    const TEAL: Color32 = Color32::from_rgb(0, 0x50, 0x50);

    /// The colour each text of a frame is painted in.
    fn painted(
        theme: Theme,
        colors: &Colors,
        add: impl Fn(&mut egui::Ui),
    ) -> Vec<(String, Color32)> {
        let ctx = Context::default();
        let set = FontSettings::default();
        let (defs, _) = fonts::definitions(&set, &set, &mut FontStore::default());
        ctx.set_fonts(defs);
        crate::theme::use_button_font(&ctx);
        ctx.set_theme(theme.preference());
        let v = theme.visuals(false);
        ctx.set_visuals_of(egui::Theme::Dark, v.clone());
        ctx.set_visuals_of(egui::Theme::Light, v);
        ctx.all_styles_mut(|s| {
            s.text_styles = fonts::text_styles(&set, Set::Applied, 1.0, s.text_styles.clone());
        });
        set_applied(&ctx, colors);
        set_applied(&ctx, colors);
        let mut out = Vec::new();
        for _ in 0..2 {
            let mut full = ctx.run_ui(egui::RawInput::default(), |ui| add(ui));
            full.textures_delta.clear();
            out.clear();
            for s in full.shapes {
                collect(&s.shape, &mut out);
            }
        }
        out
    }

    fn collect(s: &Shape, out: &mut Vec<(String, Color32)>) {
        match s {
            Shape::Vec(l) => l.iter().for_each(|s| collect(s, out)),
            Shape::Text(t) => {
                let row = &t.galley.rows[0].row.visuals;
                let own = row.mesh.vertices[row.glyph_vertex_range.start].color;
                let own = if own == Color32::PLACEHOLDER {
                    t.fallback_color
                } else {
                    own
                };
                out.push((
                    t.galley.job.text.clone(),
                    t.override_text_color.unwrap_or(own),
                ));
            }
            _ => {}
        }
    }

    fn color_of(list: &[(String, Color32)], text: &str) -> Color32 {
        list.iter()
            .find(|(t, _)| t == text)
            .unwrap_or_else(|| panic!("{text} in {list:?}"))
            .1
    }

    #[test]
    fn each_kind_of_text_takes_its_colour_and_other_colours_stay() {
        for theme in [Theme::Light, Theme::Fog] {
            let mut c = Colors::default();
            c.set(ColorSlot::HeadingText, Some(RED));
            c.set(ColorSlot::CodeText, Some(TEAL));
            c.set(ColorSlot::ButtonText, Some(RED));
            let link = Color32::from_rgb(1, 2, 200);
            let got = painted(theme, &c, |ui| {
                ui.heading("title");
                ui.label("body");
                ui.monospace("code");
                ui.label(RichText::new("sized code").font(fonts::code(12.0)));
                ui.label(RichText::new("blue code").monospace().color(link));
                let _ = ui.button("press");
                ui.small("caption");
            });
            let body = theme.visuals(false).text_color();
            assert_eq!(color_of(&got, "title"), RED);
            assert_eq!(color_of(&got, "press"), RED);
            assert_eq!(color_of(&got, "code"), TEAL);
            assert_eq!(color_of(&got, "sized code"), TEAL);
            assert_eq!(color_of(&got, "blue code"), link);
            assert_eq!(color_of(&got, "body"), body);
            assert_eq!(color_of(&got, "caption"), body);
        }
    }

    #[test]
    fn a_colour_that_cannot_be_read_is_not_used() {
        let mut c = Colors::default();
        c.set(ColorSlot::HeadingText, Some(Color32::WHITE));
        let got = painted(Theme::Light, &c, |ui| {
            ui.heading("title");
        });
        assert!(luminance(color_of(&got, "title")) < 60);
        // The same colour works on a dark theme.
        let v = Theme::Dark.visuals(true);
        assert_eq!(of(&v, &c, TextKind::Heading), Color32::WHITE);
    }

    #[test]
    fn mixed_texts_change_only_their_ordinary_pieces() {
        let mut c = Colors::default();
        c.set(ColorSlot::CodeText, Some(TEAL));
        let base = Theme::Fog.visuals(false).text_color();
        let got = painted(Theme::Fog, &c, |ui| {
            let mut job = egui::text::LayoutJob::default();
            let f = |c| egui::TextFormat::simple(fonts::code(12.0), c);
            job.append("ab", 0.0, f(base));
            job.append("cd", 0.0, f(RED));
            ui.label(job);
        });
        assert_eq!(color_of(&got, "abcd"), TEAL);
    }

    #[test]
    fn status_colours_are_darkened_on_light_themes_only() {
        for c in crate::app::STATUS_COLORS {
            assert_eq!(legible(&Theme::Dark.visuals(true), c), c);
            for t in crate::theme::SOFT_LIGHT {
                let v = t.visuals(false);
                assert!(readable_on(legible(&v, c), v.panel_fill), "{t:?} {c:?}");
            }
        }
        let amber = crate::app::STATUS_COLORS[2];
        let got = painted(Theme::Fog, &Colors::default(), |ui| {
            ui.colored_label(amber, "paused");
        });
        assert_ne!(color_of(&got, "paused"), amber);
    }
}
