//! Color themes for the desktop app. Chosen in the top bar's Theme menu and
//! kept in the config file.
//!
//! `System` follows the desktop's light/dark preference. `Light` and `Dark`
//! are egui's built-ins. The others are egui's dark or light base with the
//! palette's colors applied, so every view stays readable.

use egui::{Context, ThemePreference, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    System,
    Light,
    Dark,
    SolarizedLight,
    SolarizedDark,
    HighContrast,
}

pub const ALL: &[(Theme, &str)] = &[
    (Theme::System, "System"),
    (Theme::Light, "Light"),
    (Theme::Dark, "Dark"),
    (Theme::SolarizedLight, "Solarized light"),
    (Theme::SolarizedDark, "Solarized dark"),
    (Theme::HighContrast, "High contrast"),
];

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
                v.override_text_color = Some(egui::Color32::WHITE);
                v.panel_fill = egui::Color32::BLACK;
                v.extreme_bg_color = egui::Color32::BLACK;
                v.faint_bg_color = egui::Color32::from_gray(25);
                v.widgets.noninteractive.fg_stroke.color = egui::Color32::WHITE;
                v.widgets.inactive.fg_stroke.color = egui::Color32::WHITE;
                v.widgets.hovered.fg_stroke.color = egui::Color32::from_rgb(255, 255, 160);
                v.selection.bg_fill = egui::Color32::from_rgb(255, 200, 0);
                v.selection.stroke.color = egui::Color32::BLACK;
                ctx.set_visuals(v);
            }
        }
    }
}

/// Solarized accents over egui's base visuals.
fn solarize(v: &mut Visuals, dark: bool) {
    use egui::Color32;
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
