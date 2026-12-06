//! Color themes and text size for the desktop app. Chosen in the top bar's
//! Theme menu and kept in the config file.
//!
//! `System` follows the desktop's light/dark preference. `Light` and `Dark`
//! are egui's built-ins. The rest are a palette (background, text, accent)
//! laid over egui's dark or light base — a ladder of neutral greys from
//! light to dark, then softly tinted neutrals (warm and cool), plus
//! Solarized and a high-contrast look. Every view stays readable because the
//! base visuals keep their structure; only the colors change.
//!
//! Text size scales the whole UI (fonts, spacing, icons) through egui's zoom
//! factor, like a browser's zoom, so layouts stay aligned at any size.

use egui::{Color32, Context, ThemePreference, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    System,
    Light,
    Dark,
    // Neutral greys, light to dark.
    SoftGrey,
    Silver,
    MidGrey,
    Steel,
    Graphite,
    Black,
    // Tinted neutrals, light then dark.
    Sand,
    Sage,
    Mist,
    Taupe,
    Slate,
    Moss,
    Espresso,
    Heather,
    // Accented looks.
    SolarizedLight,
    SolarizedDark,
    HighContrast,
}

pub const ALL: &[(Theme, &str)] = &[
    (Theme::System, "System"),
    (Theme::Light, "Light"),
    (Theme::Dark, "Dark"),
    (Theme::SoftGrey, "Soft grey"),
    (Theme::Silver, "Silver"),
    (Theme::MidGrey, "Mid grey"),
    (Theme::Steel, "Steel"),
    (Theme::Graphite, "Graphite"),
    (Theme::Black, "Black"),
    (Theme::Sand, "Sand"),
    (Theme::Sage, "Sage"),
    (Theme::Mist, "Mist"),
    (Theme::Taupe, "Taupe"),
    (Theme::Slate, "Slate"),
    (Theme::Moss, "Moss"),
    (Theme::Espresso, "Espresso"),
    (Theme::Heather, "Heather"),
    (Theme::SolarizedLight, "Solarized light"),
    (Theme::SolarizedDark, "Solarized dark"),
    (Theme::HighContrast, "High contrast"),
];

/// Text-size presets, as whole-UI zoom percentages. `100` is the default.
pub const FONT_SIZES: &[(u16, &str)] = &[
    (80, "Smaller"),
    (90, "Small"),
    (100, "Normal"),
    (110, "Large"),
    (125, "Larger"),
    (150, "Largest"),
];

/// The zoom factor for a stored percentage (`0` means the default, 100%).
pub fn font_scale(pct: u16) -> f32 {
    let pct = if pct == 0 { 100 } else { pct.clamp(50, 300) };
    pct as f32 / 100.0
}

/// Apply the text size (whole-UI zoom) to the context.
pub fn apply_font_scale(ctx: &Context, pct: u16) {
    ctx.set_zoom_factor(font_scale(pct));
}

/// Windows 11's accent blues for light and dark surfaces, the fallback
/// accents for the plain greys.
const LIGHT_ACCENT: Color32 = Color32::from_rgb(0x00, 0x5F, 0xB8);
const DARK_ACCENT: Color32 = Color32::from_rgb(0x4C, 0xC2, 0xFF);

impl Theme {
    /// From the config file; unknown names fall back to [`Theme::System`].
    pub fn from_config(s: &str) -> Self {
        ALL.iter()
            .find(|(t, _)| t.as_str() == s)
            .map(|(t, _)| *t)
            .unwrap_or(Theme::System)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
            Theme::SoftGrey => "soft_grey",
            Theme::Silver => "silver",
            Theme::MidGrey => "mid_grey",
            Theme::Steel => "steel",
            Theme::Graphite => "graphite",
            Theme::Black => "black",
            Theme::Sand => "sand",
            Theme::Sage => "sage",
            Theme::Mist => "mist",
            Theme::Taupe => "taupe",
            Theme::Slate => "slate",
            Theme::Moss => "moss",
            Theme::Espresso => "espresso",
            Theme::Heather => "heather",
            Theme::SolarizedLight => "solarized_light",
            Theme::SolarizedDark => "solarized_dark",
            Theme::HighContrast => "high_contrast",
        }
    }

    pub fn label(self) -> &'static str {
        ALL.iter()
            .find(|(t, _)| *t == self)
            .map_or("System", |(_, l)| *l)
    }

    /// The background, text and accent for a palette theme, or `None` for the
    /// ones that follow something or are left to egui (System, Light, Dark).
    fn palette(self) -> Option<(Color32, Color32, Color32)> {
        let grey = Color32::from_gray;
        let c = Color32::from_rgb;
        Some(match self {
            Theme::System | Theme::Light | Theme::Dark => return None,
            // Neutral greys, light to dark.
            Theme::SoftGrey => (grey(0xF3), grey(0x1A), LIGHT_ACCENT),
            Theme::Silver => (grey(0xDC), grey(0x14), LIGHT_ACCENT),
            Theme::MidGrey => (grey(0xB4), grey(0x00), LIGHT_ACCENT),
            Theme::Steel => (grey(0x5A), grey(0xFF), DARK_ACCENT),
            Theme::Graphite => (grey(0x38), grey(0xEA), DARK_ACCENT),
            Theme::Black => (grey(0x0C), grey(0xE0), DARK_ACCENT),
            // Tinted neutrals: background's own hue, text near black or white.
            Theme::Sand => (
                c(0xEC, 0xE5, 0xD8),
                c(0x2A, 0x24, 0x1C),
                c(0x8C, 0x5A, 0x1E),
            ),
            Theme::Sage => (
                c(0xE1, 0xE8, 0xDD),
                c(0x1E, 0x26, 0x1F),
                c(0x3D, 0x6B, 0x47),
            ),
            Theme::Mist => (
                c(0xE0, 0xE7, 0xEF),
                c(0x1B, 0x24, 0x30),
                c(0x2D, 0x5F, 0x92),
            ),
            Theme::Taupe => (
                c(0xCB, 0xC1, 0xB5),
                c(0x1C, 0x18, 0x14),
                c(0x5E, 0x3F, 0x24),
            ),
            Theme::Slate => (
                c(0x2A, 0x32, 0x3E),
                c(0xE2, 0xE8, 0xF0),
                c(0x8D, 0xB6, 0xE0),
            ),
            Theme::Moss => (
                c(0x2A, 0x31, 0x28),
                c(0xE0, 0xE7, 0xDA),
                c(0xA8, 0xC9, 0x8E),
            ),
            Theme::Espresso => (
                c(0x2F, 0x29, 0x25),
                c(0xEE, 0xE5, 0xDB),
                c(0xE0, 0xAA, 0x6E),
            ),
            Theme::Heather => (
                c(0x2E, 0x2A, 0x35),
                c(0xE8, 0xE2, 0xF0),
                c(0xB9, 0xA3, 0xDC),
            ),
            // These two set their own colors in `apply`.
            Theme::SolarizedLight | Theme::SolarizedDark | Theme::HighContrast => return None,
        })
    }

    /// Apply to the context. Called at start-up and on every change.
    pub fn apply(self, ctx: &Context) {
        match self {
            Theme::System => {
                ctx.set_theme(ThemePreference::System);
                ctx.set_visuals(Visuals::dark());
            }
            Theme::Light => {
                ctx.set_theme(ThemePreference::Light);
                ctx.set_visuals(Visuals::light());
            }
            Theme::Dark => {
                ctx.set_theme(ThemePreference::Dark);
                ctx.set_visuals(Visuals::dark());
            }
            Theme::SolarizedLight => {
                ctx.set_theme(ThemePreference::Light);
                let mut v = Visuals::light();
                solarize(&mut v, false);
                ctx.set_visuals(v);
            }
            Theme::SolarizedDark => {
                ctx.set_theme(ThemePreference::Dark);
                let mut v = Visuals::dark();
                solarize(&mut v, true);
                ctx.set_visuals(v);
            }
            Theme::HighContrast => {
                ctx.set_theme(ThemePreference::Dark);
                let mut v = Visuals::dark();
                v.override_text_color = Some(Color32::WHITE);
                v.panel_fill = Color32::BLACK;
                v.extreme_bg_color = Color32::BLACK;
                v.faint_bg_color = Color32::from_gray(25);
                v.widgets.noninteractive.fg_stroke.color = Color32::WHITE;
                v.widgets.inactive.fg_stroke.color = Color32::WHITE;
                v.widgets.hovered.fg_stroke.color = Color32::from_rgb(255, 255, 160);
                v.selection.bg_fill = Color32::from_rgb(255, 200, 0);
                v.selection.stroke.color = Color32::BLACK;
                ctx.set_visuals(v);
            }
            // The greys and tinted neutrals: a palette over the right base.
            _ => {
                if let Some(v) = self.palette_visuals() {
                    ctx.set_theme(if v.dark_mode {
                        ThemePreference::Dark
                    } else {
                        ThemePreference::Light
                    });
                    ctx.set_visuals(v);
                }
            }
        }
    }

    /// The visuals of a palette theme (`None` for the others).
    fn palette_visuals(self) -> Option<Visuals> {
        let (bg, text, accent) = self.palette()?;
        let dark = luminance(bg) < 140;
        let mut v = if dark {
            Visuals::dark()
        } else {
            Visuals::light()
        };
        paint(&mut v, bg, text, accent, dark);
        Some(v)
    }
}

/// Lay a (background, text, accent) palette over the base visuals. Shades for
/// controls, the faint stripe and edit boxes are derived from the background
/// so every surface stays in the theme's family and keeps its contrast.
fn paint(v: &mut Visuals, bg: Color32, text: Color32, accent: Color32, dark: bool) {
    // Toward white on dark themes, toward black on light ones: used to lift
    // controls off the panel. The opposite direction deepens edit boxes.
    let lift = if dark { Color32::WHITE } else { Color32::BLACK };
    let control = mix(bg, lift, 0.10);
    let faint = mix(bg, lift, 0.04);
    let hover = mix(bg, lift, 0.18);
    // A pressed control: the accent mixed into the panel, so its text stays
    // readable. egui also draws strong (bold) text in the pressed colour, so
    // that colour must be the theme's text, not a colour for on-the-accent.
    let pressed = mix(bg, accent, 0.45);
    // Edit boxes / code blocks: brighter than the panel on light themes,
    // darker on dark ones, so inputs stand out.
    let extreme = if dark {
        mix(bg, Color32::BLACK, 0.45)
    } else {
        mix(bg, Color32::WHITE, 0.7)
    };

    v.panel_fill = bg;
    v.window_fill = bg;
    v.extreme_bg_color = extreme;
    v.faint_bg_color = faint;
    v.override_text_color = Some(text);
    v.hyperlink_color = accent;

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = bg;
    w.noninteractive.weak_bg_fill = bg;
    w.noninteractive.bg_stroke.color = mix(bg, lift, 0.22);
    w.noninteractive.fg_stroke.color = text;

    w.inactive.bg_fill = control;
    w.inactive.weak_bg_fill = control;
    w.inactive.fg_stroke.color = text;

    w.hovered.bg_fill = hover;
    w.hovered.weak_bg_fill = hover;
    w.hovered.bg_stroke.color = accent;
    w.hovered.fg_stroke.color = text;

    w.active.bg_fill = pressed;
    w.active.weak_bg_fill = pressed;
    w.active.bg_stroke.color = accent;
    w.active.fg_stroke.color = text;

    w.open.bg_fill = control;
    w.open.weak_bg_fill = control;
    w.open.fg_stroke.color = text;

    v.selection.bg_fill = mix(bg, accent, 0.55);
    v.selection.stroke.color = text;
}

/// Mix two colors by `t` (0 keeps `a`, 1 gives `b`), per channel.
fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// Perceived brightness of a color, 0–255 (Rec. 601 luma).
fn luminance(c: Color32) -> u16 {
    ((c.r() as u32 * 299 + c.g() as u32 * 587 + c.b() as u32 * 114) / 1000) as u16
}

/// Solarized accents over egui's base visuals.
fn solarize(v: &mut Visuals, dark: bool) {
    let (bg, faint, text) = if dark {
        (
            Color32::from_rgb(0, 43, 54),     // base03
            Color32::from_rgb(7, 54, 66),     // base02
            Color32::from_rgb(131, 148, 150), // base0
        )
    } else {
        (
            Color32::from_rgb(253, 246, 227), // base3
            Color32::from_rgb(238, 232, 213), // base2
            Color32::from_rgb(101, 123, 131), // base00
        )
    };
    let accent = Color32::from_rgb(38, 139, 210); // blue
    let warn = Color32::from_rgb(203, 75, 22); // orange
    v.panel_fill = bg;
    v.extreme_bg_color = if dark {
        Color32::from_rgb(0, 30, 40)
    } else {
        Color32::WHITE
    };
    v.faint_bg_color = faint;
    v.override_text_color = Some(text);
    v.widgets.noninteractive.bg_fill = bg;
    v.widgets.noninteractive.fg_stroke.color = text;
    v.widgets.inactive.bg_fill = faint;
    v.widgets.inactive.fg_stroke.color = text;
    v.widgets.hovered.fg_stroke.color = accent;
    v.widgets.active.fg_stroke.color = warn;
    v.selection.bg_fill = accent;
    v.selection.stroke.color = Color32::WHITE;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_every_theme() {
        for (t, _) in ALL {
            assert_eq!(Theme::from_config(t.as_str()), *t, "{}", t.as_str());
        }
        assert_eq!(Theme::from_config("nonsense"), Theme::System);
    }

    #[test]
    fn palette_themes_have_readable_contrast() {
        // Every palette theme's text must stand clearly off its background.
        for (t, label) in ALL {
            if let Some((bg, text, _)) = t.palette() {
                let diff = luminance(bg).abs_diff(luminance(text));
                assert!(diff > 110, "{label}: text too close to background ({diff})");
            }
        }
    }

    #[test]
    fn strong_text_and_selection_stay_readable() {
        // Headings and bold labels use the pressed-widget colour; selected
        // items draw the text over the selection fill.
        for (t, label) in ALL {
            let Some(v) = t.palette_visuals() else {
                continue;
            };
            let bg = luminance(v.panel_fill);
            let strong = luminance(v.strong_text_color());
            assert!(
                bg.abs_diff(strong) > 110,
                "{label}: strong text ({bg} vs {strong})"
            );
            let sel = luminance(v.selection.bg_fill);
            let text = luminance(v.selection.stroke.color);
            assert!(
                sel.abs_diff(text) > 60,
                "{label}: selection ({sel} vs {text})"
            );
        }
    }

    #[test]
    fn font_scale_defaults_and_clamps() {
        assert_eq!(font_scale(0), 1.0);
        assert_eq!(font_scale(100), 1.0);
        assert_eq!(font_scale(150), 1.5);
        assert_eq!(font_scale(10), 0.5); // clamped
        assert_eq!(font_scale(999), 3.0); // clamped
    }

    #[test]
    fn mix_endpoints_and_midpoint() {
        let a = Color32::from_gray(0);
        let b = Color32::from_gray(200);
        assert_eq!(mix(a, b, 0.0), a);
        assert_eq!(mix(a, b, 1.0), b);
        assert_eq!(mix(a, b, 0.5), Color32::from_gray(100));
    }
}
