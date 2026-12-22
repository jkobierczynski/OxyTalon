//! Color themes, colour overrides and text size for the desktop app. Chosen
//! in the Appearance window and kept in the config file.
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

use std::collections::BTreeMap;

use egui::epaint::FontColorTransferFunction;
use egui::{Color32, Context, ThemePreference, Visuals};
use serde::{Deserialize, Serialize};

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
    // Popular editor themes, dark.
    Dracula,
    Nord,
    GruvboxDark,
    Monokai,
    OneDark,
    TokyoNight,
    CatppuccinMocha,
    GithubDark,
    Everforest,
    RosePine,
    // Popular editor themes, light.
    GruvboxLight,
    OneLight,
    CatppuccinLatte,
    GithubLight,
    RosePineDawn,
    TokyoNightLight,
    EverforestLight,
    AyuLight,
    // Clear light looks: near-black text on white or paper.
    Paper,
    Snow,
    Ivory,
    HighContrastLight,
    // Soft light looks: dimmed backgrounds, no white surfaces.
    Linen,
    Parchment,
    Oatmeal,
    Clay,
    RoseDust,
    LavenderGrey,
    DuskBlue,
    SeaGlass,
    Eucalyptus,
    Lichen,
    Fog,
    Pebble,
    // Coloured text.
    GreenPhosphor,
    AmberTerminal,
    Ocean,
    Matrix,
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
    (Theme::Dracula, "Dracula"),
    (Theme::Nord, "Nord"),
    (Theme::GruvboxDark, "Gruvbox dark"),
    (Theme::Monokai, "Monokai"),
    (Theme::OneDark, "One Dark"),
    (Theme::TokyoNight, "Tokyo Night"),
    (Theme::CatppuccinMocha, "Catppuccin Mocha"),
    (Theme::GithubDark, "GitHub dark"),
    (Theme::Everforest, "Everforest"),
    (Theme::RosePine, "Rosé Pine"),
    (Theme::GruvboxLight, "Gruvbox light"),
    (Theme::OneLight, "One Light"),
    (Theme::CatppuccinLatte, "Catppuccin Latte"),
    (Theme::GithubLight, "GitHub light"),
    (Theme::RosePineDawn, "Rosé Pine Dawn"),
    (Theme::TokyoNightLight, "Tokyo Night Light"),
    (Theme::EverforestLight, "Everforest light"),
    (Theme::AyuLight, "Ayu light"),
    (Theme::Paper, "Paper"),
    (Theme::Snow, "Snow"),
    (Theme::Ivory, "Ivory"),
    (Theme::HighContrastLight, "High contrast light"),
    (Theme::Linen, "Linen"),
    (Theme::Parchment, "Parchment"),
    (Theme::Oatmeal, "Oatmeal"),
    (Theme::Clay, "Clay"),
    (Theme::RoseDust, "Rose dust"),
    (Theme::LavenderGrey, "Lavender grey"),
    (Theme::DuskBlue, "Dusk blue"),
    (Theme::SeaGlass, "Sea glass"),
    (Theme::Eucalyptus, "Eucalyptus"),
    (Theme::Lichen, "Lichen"),
    (Theme::Fog, "Fog"),
    (Theme::Pebble, "Pebble"),
    (Theme::GreenPhosphor, "Green phosphor"),
    (Theme::AmberTerminal, "Amber terminal"),
    (Theme::Ocean, "Ocean"),
    (Theme::Matrix, "Matrix"),
];

/// Light themes that go easy on the eyes: backgrounds well below white, and
/// edit boxes only a little lighter than the panels around them.
pub const SOFT_LIGHT: &[Theme] = &[
    Theme::Linen,
    Theme::Parchment,
    Theme::Oatmeal,
    Theme::Clay,
    Theme::RoseDust,
    Theme::LavenderGrey,
    Theme::DuskBlue,
    Theme::SeaGlass,
    Theme::Eucalyptus,
    Theme::Lichen,
    Theme::Fog,
    Theme::Pebble,
];

/// The themes as the Appearance window groups them.
pub const GROUPS: &[(&str, &[Theme])] = &[
    ("Basic", &[Theme::System, Theme::Light, Theme::Dark]),
    (
        "Popular dark",
        &[
            Theme::Dracula,
            Theme::Nord,
            Theme::GruvboxDark,
            Theme::Monokai,
            Theme::OneDark,
            Theme::TokyoNight,
            Theme::CatppuccinMocha,
            Theme::GithubDark,
            Theme::Everforest,
            Theme::RosePine,
            Theme::SolarizedDark,
        ],
    ),
    (
        "Popular light",
        &[
            Theme::GruvboxLight,
            Theme::OneLight,
            Theme::CatppuccinLatte,
            Theme::GithubLight,
            Theme::RosePineDawn,
            Theme::TokyoNightLight,
            Theme::EverforestLight,
            Theme::AyuLight,
            Theme::SolarizedLight,
        ],
    ),
    ("Clear light", &[Theme::Paper, Theme::Snow, Theme::Ivory]),
    ("Soft light (less bright)", SOFT_LIGHT),
    (
        "Coloured text",
        &[
            Theme::GreenPhosphor,
            Theme::AmberTerminal,
            Theme::Ocean,
            Theme::Matrix,
        ],
    ),
    (
        "Greys",
        &[
            Theme::SoftGrey,
            Theme::Silver,
            Theme::MidGrey,
            Theme::Steel,
            Theme::Graphite,
            Theme::Black,
        ],
    ),
    (
        "Tinted",
        &[
            Theme::Sand,
            Theme::Sage,
            Theme::Mist,
            Theme::Taupe,
            Theme::Slate,
            Theme::Moss,
            Theme::Espresso,
            Theme::Heather,
        ],
    ),
    (
        "Accessibility",
        &[Theme::HighContrast, Theme::HighContrastLight],
    ),
];

/// The pane colours a person can set on top of any theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorSlot {
    Background,
    Windows,
    Text,
    Accent,
    EditBoxes,
    Stripes,
    Controls,
    Selection,
    Warnings,
    Errors,
    RequestPane,
    ResponsePane,
    ButtonText,
    HeadingText,
    SmallText,
    CodeText,
    EditorText,
}

/// Every pane colour, with its label and what it colours. The colours of
/// one kind of text (`crate::text_color::slot`) are set beside its font.
pub const SLOTS: &[(ColorSlot, &str, &str)] = &[
    (
        ColorSlot::Background,
        "Background",
        "Panels behind every view",
    ),
    (
        ColorSlot::Windows,
        "Windows and menus",
        "Dialogs, pop-ups and menus",
    ),
    (ColorSlot::Text, "Text", "All ordinary text"),
    (
        ColorSlot::Accent,
        "Accent and links",
        "Links and the outline of hovered and pressed controls",
    ),
    (
        ColorSlot::EditBoxes,
        "Edit boxes",
        "Text fields, the message editor and code blocks",
    ),
    (
        ColorSlot::Stripes,
        "Table stripes",
        "Every other row in tables",
    ),
    (
        ColorSlot::Controls,
        "Buttons",
        "Buttons, combo boxes and other controls at rest",
    ),
    (
        ColorSlot::Selection,
        "Selection",
        "Selected rows, tabs and text",
    ),
    (ColorSlot::Warnings, "Warnings", "Warning text"),
    (ColorSlot::Errors, "Errors", "Error text"),
    (
        ColorSlot::RequestPane,
        "Request pane",
        "Behind request messages (History, Site map, Replay, Intercept)",
    ),
    (
        ColorSlot::ResponsePane,
        "Response pane",
        "Behind response messages (History, Site map, Replay, Intercept)",
    ),
];

/// Which side of an exchange a message editor shows, for its background.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessagePane {
    Request,
    Response,
}

impl MessagePane {
    fn slot(self) -> ColorSlot {
        match self {
            MessagePane::Request => ColorSlot::RequestPane,
            MessagePane::Response => ColorSlot::ResponsePane,
        }
    }

    /// The hue each side leans to by default: blue for what is sent, green
    /// for what comes back.
    fn tint(self) -> Color32 {
        match self {
            MessagePane::Request => Color32::from_rgb(70, 130, 235),
            MessagePane::Response => Color32::from_rgb(60, 185, 95),
        }
    }
}

/// How far a pane's default leans from the edit box colour to its hue:
/// enough to tell the sides apart, little enough to keep text and syntax
/// colours readable.
const PANE_TINT: f32 = 0.12;

/// A theme's own colour for a message pane: its edit box colour leaning to
/// the side's hue.
pub fn default_pane_color(v: &Visuals, pane: MessagePane) -> Color32 {
    mix(v.text_edit_bg_color(), pane.tint(), PANE_TINT)
}

fn panes_id() -> egui::Id {
    egui::Id::unique("oxytalon-message-panes")
}

/// Remember the message pane overrides in use (on start and every Apply);
/// [`pane_color`] reads them.
pub fn set_message_panes(ctx: &Context, colors: &Colors) {
    let pick = |p: MessagePane| colors.get(p.slot());
    let panes = [pick(MessagePane::Request), pick(MessagePane::Response)];
    ctx.data_mut(|d| d.insert_temp(panes_id(), panes));
}

/// The background of a message pane drawn with visuals `v`: the person's
/// colour when it leaves the text readable, else the theme's own.
pub fn pane_color(ctx: &Context, v: &Visuals, pane: MessagePane) -> Color32 {
    let set: [Option<Color32>; 2] = ctx.data(|d| d.get_temp(panes_id())).unwrap_or_default();
    let chosen = match pane {
        MessagePane::Request => set[0],
        MessagePane::Response => set[1],
    };
    chosen
        .filter(|c| readable_on(v.text_color(), *c))
        .unwrap_or_else(|| default_pane_color(v, pane))
}

/// Whether text of colour `text` can be read on `bg`.
pub fn readable_on(text: Color32, bg: Color32) -> bool {
    luminance(text).abs_diff(luminance(bg)) >= MIN_TEXT_CONTRAST
}

/// Colour overrides by slot, as `#rrggbb` (kept in the config file).
/// Unset slots keep the theme's colour; unreadable values are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Colors(pub BTreeMap<ColorSlot, String>);

/// Slots this version does not know are left out, so a config file or a
/// shared theme from a newer one still loads.
impl<'de> Deserialize<'de> for Colors {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::IntoDeserializer;
        use serde::de::value::{Error, StrDeserializer};
        let raw = BTreeMap::<String, String>::deserialize(d)?;
        Ok(Colors(
            raw.into_iter()
                .filter_map(|(k, v)| {
                    let k: StrDeserializer<'_, Error> = k.as_str().into_deserializer();
                    Some((ColorSlot::deserialize(k).ok()?, v))
                })
                .collect(),
        ))
    }
}

impl Colors {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, slot: ColorSlot) -> Option<Color32> {
        self.0.get(&slot).and_then(|s| parse_hex(s))
    }

    pub fn set(&mut self, slot: ColorSlot, color: Option<Color32>) {
        match color {
            Some(c) => {
                self.0.insert(slot, to_hex(c));
            }
            None => {
                self.0.remove(&slot);
            }
        }
    }

    /// Lay the overrides over a theme's visuals so that text always stays
    /// readable (the Appearance window included): a text colour too close to
    /// the background is not used, a background that swallows the theme's
    /// own text gets dark or light ink, and edit boxes and windows on which
    /// that text could not be read keep a colour close to the background.
    pub fn apply_readable(&self, v: &mut Visuals) {
        let mut c = self.clone();
        if !self.text_readable(v) {
            c.set(ColorSlot::Text, None);
        }
        c.apply(v);
        if !readable_on(v.text_color(), v.panel_fill) {
            set_slot(v, ColorSlot::Text, ink_for(v.panel_fill));
        }
        for slot in [ColorSlot::EditBoxes, ColorSlot::Windows] {
            if !readable_on(v.text_color(), slot_color(v, slot)) {
                set_slot(v, slot, v.panel_fill);
            }
        }
    }

    /// Whether the text override (if any) stands off the background these
    /// overrides give.
    pub fn text_readable(&self, base: &Visuals) -> bool {
        let mut v = base.clone();
        self.apply(&mut v);
        self.get(ColorSlot::Text).is_none()
            || luminance(v.text_color()).abs_diff(luminance(v.panel_fill)) >= MIN_TEXT_CONTRAST
    }

    /// Lay the overrides over a theme's visuals.
    pub fn apply(&self, v: &mut Visuals) {
        for (slot, _, _) in SLOTS {
            if let Some(c) = self.get(*slot) {
                set_slot(v, *slot, c);
            }
        }
    }
}

/// Dark or light ink, whichever stands out on `bg`.
pub fn ink_for(bg: Color32) -> Color32 {
    if luminance(bg) >= DARK_BELOW {
        Color32::from_gray(0x16)
    } else {
        Color32::from_gray(0xEC)
    }
}

/// The colour a slot has in the given visuals.
pub fn slot_color(v: &Visuals, slot: ColorSlot) -> Color32 {
    match slot {
        ColorSlot::Background => v.panel_fill,
        ColorSlot::Windows => v.window_fill,
        ColorSlot::Text => v.text_color(),
        ColorSlot::Accent => v.hyperlink_color,
        ColorSlot::EditBoxes => v.text_edit_bg_color(),
        ColorSlot::Stripes => v.faint_bg_color,
        ColorSlot::Controls => v.widgets.inactive.weak_bg_fill,
        ColorSlot::Selection => v.selection.bg_fill,
        ColorSlot::Warnings => v.warn_fg_color,
        ColorSlot::Errors => v.error_fg_color,
        ColorSlot::ButtonText
        | ColorSlot::HeadingText
        | ColorSlot::SmallText
        | ColorSlot::CodeText
        | ColorSlot::EditorText => v.text_color(),
        ColorSlot::RequestPane => default_pane_color(v, MessagePane::Request),
        ColorSlot::ResponsePane => default_pane_color(v, MessagePane::Response),
    }
}

fn set_slot(v: &mut Visuals, slot: ColorSlot, c: Color32) {
    let w = &mut v.widgets;
    match slot {
        ColorSlot::Background => {
            v.panel_fill = c;
            w.noninteractive.bg_fill = c;
            w.noninteractive.weak_bg_fill = c;
        }
        ColorSlot::Windows => v.window_fill = c,
        ColorSlot::Text => {
            v.override_text_color = Some(c);
            for s in [
                &mut w.noninteractive,
                &mut w.inactive,
                &mut w.hovered,
                &mut w.active,
                &mut w.open,
            ] {
                s.fg_stroke.color = c;
            }
        }
        ColorSlot::Accent => {
            v.hyperlink_color = c;
            w.hovered.bg_stroke.color = c;
            w.active.bg_stroke.color = c;
        }
        ColorSlot::EditBoxes => {
            v.extreme_bg_color = c;
            v.text_edit_bg_color = Some(c);
        }
        ColorSlot::Stripes => v.faint_bg_color = c,
        ColorSlot::Controls => {
            for s in [&mut w.inactive, &mut w.open] {
                s.bg_fill = c;
                s.weak_bg_fill = c;
            }
        }
        ColorSlot::Selection => v.selection.bg_fill = c,
        ColorSlot::Warnings => v.warn_fg_color = c,
        ColorSlot::Errors => v.error_fg_color = c,
        // Not part of egui's visuals: kept in the context's memory
        // (`set_message_panes`) and laid on by the message editors.
        ColorSlot::RequestPane | ColorSlot::ResponsePane => {}
        // One kind of text only: `crate::text_color` lays these on.
        ColorSlot::ButtonText
        | ColorSlot::HeadingText
        | ColorSlot::SmallText
        | ColorSlot::CodeText
        | ColorSlot::EditorText => {}
    }
}

pub fn parse_hex(s: &str) -> Option<Color32> {
    let h = s.trim().strip_prefix('#')?;
    if h.len() != 6 || !h.is_ascii() {
        return None;
    }
    let b = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok();
    Some(Color32::from_rgb(b(0)?, b(2)?, b(4)?))
}

pub fn to_hex(c: Color32) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
}

/// Backgrounds below this luminance make a dark theme.
const DARK_BELOW: u16 = 140;

/// Least luminance difference between text and the background for a text
/// colour override to be used.
pub const MIN_TEXT_CONTRAST: u16 = 90;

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
            Theme::Dracula => "dracula",
            Theme::Nord => "nord",
            Theme::GruvboxDark => "gruvbox_dark",
            Theme::Monokai => "monokai",
            Theme::OneDark => "one_dark",
            Theme::TokyoNight => "tokyo_night",
            Theme::CatppuccinMocha => "catppuccin_mocha",
            Theme::GithubDark => "github_dark",
            Theme::Everforest => "everforest",
            Theme::RosePine => "rose_pine",
            Theme::GruvboxLight => "gruvbox_light",
            Theme::OneLight => "one_light",
            Theme::CatppuccinLatte => "catppuccin_latte",
            Theme::GithubLight => "github_light",
            Theme::RosePineDawn => "rose_pine_dawn",
            Theme::TokyoNightLight => "tokyo_night_light",
            Theme::EverforestLight => "everforest_light",
            Theme::AyuLight => "ayu_light",
            Theme::Paper => "paper",
            Theme::Snow => "snow",
            Theme::Ivory => "ivory",
            Theme::HighContrastLight => "high_contrast_light",
            Theme::Linen => "linen",
            Theme::Parchment => "parchment",
            Theme::Oatmeal => "oatmeal",
            Theme::Clay => "clay",
            Theme::RoseDust => "rose_dust",
            Theme::LavenderGrey => "lavender_grey",
            Theme::DuskBlue => "dusk_blue",
            Theme::SeaGlass => "sea_glass",
            Theme::Eucalyptus => "eucalyptus",
            Theme::Lichen => "lichen",
            Theme::Fog => "fog",
            Theme::Pebble => "pebble",
            Theme::GreenPhosphor => "green_phosphor",
            Theme::AmberTerminal => "amber_terminal",
            Theme::Ocean => "ocean",
            Theme::Matrix => "matrix",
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
            // Popular editor themes: their background, foreground and a
            // signature accent.
            Theme::Dracula => (
                c(0x28, 0x2A, 0x36),
                c(0xF8, 0xF8, 0xF2),
                c(0xBD, 0x93, 0xF9),
            ),
            Theme::Nord => (
                c(0x2E, 0x34, 0x40),
                c(0xD8, 0xDE, 0xE9),
                c(0x88, 0xC0, 0xD0),
            ),
            Theme::GruvboxDark => (
                c(0x28, 0x28, 0x28),
                c(0xEB, 0xDB, 0xB2),
                c(0xFA, 0xBD, 0x2F),
            ),
            Theme::Monokai => (
                c(0x27, 0x28, 0x22),
                c(0xF8, 0xF8, 0xF2),
                c(0xA6, 0xE2, 0x2E),
            ),
            Theme::OneDark => (
                c(0x28, 0x2C, 0x34),
                c(0xAB, 0xB2, 0xBF),
                c(0x61, 0xAF, 0xEF),
            ),
            Theme::TokyoNight => (
                c(0x1A, 0x1B, 0x26),
                c(0xC0, 0xCA, 0xF5),
                c(0x7A, 0xA2, 0xF7),
            ),
            Theme::CatppuccinMocha => (
                c(0x1E, 0x1E, 0x2E),
                c(0xCD, 0xD6, 0xF4),
                c(0xCB, 0xA6, 0xF7),
            ),
            Theme::GithubDark => (
                c(0x0D, 0x11, 0x17),
                c(0xE6, 0xED, 0xF3),
                c(0x2F, 0x81, 0xF7),
            ),
            Theme::Everforest => (
                c(0x2D, 0x35, 0x3B),
                c(0xD3, 0xC6, 0xAA),
                c(0xA7, 0xC0, 0x80),
            ),
            Theme::RosePine => (
                c(0x19, 0x17, 0x24),
                c(0xE0, 0xDE, 0xF4),
                c(0xEB, 0xBC, 0xBA),
            ),
            Theme::GruvboxLight => (
                c(0xFB, 0xF1, 0xC7),
                c(0x3C, 0x38, 0x36),
                c(0x07, 0x66, 0x78),
            ),
            Theme::OneLight => (
                c(0xFA, 0xFA, 0xFA),
                c(0x38, 0x3A, 0x42),
                c(0x40, 0x78, 0xF2),
            ),
            Theme::CatppuccinLatte => (
                c(0xEF, 0xF1, 0xF5),
                c(0x4C, 0x4F, 0x69),
                c(0x88, 0x39, 0xEF),
            ),
            Theme::GithubLight => (
                c(0xFF, 0xFF, 0xFF),
                c(0x1F, 0x23, 0x28),
                c(0x09, 0x69, 0xDA),
            ),
            Theme::RosePineDawn => (
                c(0xFA, 0xF4, 0xED),
                c(0x46, 0x42, 0x61),
                c(0x28, 0x69, 0x83),
            ),
            Theme::TokyoNightLight => (
                c(0xE6, 0xE7, 0xED),
                c(0x34, 0x3B, 0x58),
                c(0x2E, 0x5D, 0xB8),
            ),
            Theme::EverforestLight => (
                c(0xFD, 0xF6, 0xE3),
                c(0x4A, 0x55, 0x5B),
                c(0x35, 0x7F, 0xA8),
            ),
            Theme::AyuLight => (
                c(0xFC, 0xFC, 0xFC),
                c(0x4A, 0x4F, 0x55),
                c(0x1F, 0x7F, 0xC8),
            ),
            // Clear light looks: near-black ink, for the best legibility.
            Theme::Paper => (
                c(0xF6, 0xF2, 0xE9),
                c(0x14, 0x12, 0x10),
                c(0x1F, 0x5F, 0xAD),
            ),
            Theme::Snow => (
                c(0xFF, 0xFF, 0xFF),
                c(0x0A, 0x0A, 0x0A),
                c(0x00, 0x5F, 0xB8),
            ),
            Theme::Ivory => (
                c(0xFF, 0xFD, 0xF4),
                c(0x1A, 0x1A, 0x24),
                c(0x7A, 0x3E, 0x9D),
            ),
            // Soft light looks.
            Theme::Linen => (
                c(0xE0, 0xD9, 0xCB),
                c(0x28, 0x23, 0x1B),
                c(0x7D, 0x4F, 0x1A),
            ),
            Theme::Parchment => (
                c(0xDA, 0xCF, 0xB2),
                c(0x2B, 0x24, 0x13),
                c(0x7A, 0x4A, 0x10),
            ),
            Theme::Oatmeal => (
                c(0xD5, 0xCE, 0xC1),
                c(0x25, 0x21, 0x1B),
                c(0x5D, 0x4A, 0x8A),
            ),
            Theme::Clay => (
                c(0xDC, 0xC9, 0xBC),
                c(0x2C, 0x1F, 0x18),
                c(0x8F, 0x3F, 0x1F),
            ),
            Theme::RoseDust => (
                c(0xDC, 0xCD, 0xCF),
                c(0x2C, 0x1D, 0x22),
                c(0x8C, 0x2F, 0x55),
            ),
            Theme::LavenderGrey => (
                c(0xD1, 0xCC, 0xDC),
                c(0x22, 0x1E, 0x2E),
                c(0x5B, 0x3F, 0xA0),
            ),
            Theme::DuskBlue => (
                c(0xC6, 0xD0, 0xDC),
                c(0x17, 0x21, 0x2D),
                c(0x1F, 0x52, 0x88),
            ),
            Theme::SeaGlass => (
                c(0xC5, 0xD6, 0xD3),
                c(0x14, 0x25, 0x1F),
                c(0x0F, 0x5F, 0x5C),
            ),
            Theme::Eucalyptus => (
                c(0xC9, 0xD5, 0xC6),
                c(0x1A, 0x26, 0x1A),
                c(0x2D, 0x61, 0x37),
            ),
            Theme::Lichen => (
                c(0xD1, 0xD3, 0xB8),
                c(0x22, 0x24, 0x0F),
                c(0x59, 0x61, 0x0F),
            ),
            Theme::Fog => (
                c(0xD2, 0xD5, 0xD9),
                c(0x1B, 0x1E, 0x22),
                c(0x1F, 0x5A, 0x96),
            ),
            Theme::Pebble => (
                c(0xC4, 0xC5, 0xC3),
                c(0x16, 0x17, 0x16),
                c(0x20, 0x5C, 0x8F),
            ),
            // Coloured text on a dark ground.
            Theme::GreenPhosphor => (
                c(0x0A, 0x14, 0x0A),
                c(0x4A, 0xF6, 0x26),
                c(0x2E, 0x8B, 0x57),
            ),
            Theme::AmberTerminal => (
                c(0x17, 0x10, 0x05),
                c(0xFF, 0xB0, 0x00),
                c(0xB3, 0x5C, 0x00),
            ),
            Theme::Ocean => (
                c(0x0F, 0x1C, 0x2E),
                c(0x9C, 0xDC, 0xFE),
                c(0xFF, 0xC6, 0x6D),
            ),
            Theme::Matrix => (
                c(0x00, 0x00, 0x00),
                c(0x00, 0xFF, 0x41),
                c(0x00, 0x8F, 0x11),
            ),
            // These two set their own colors in `apply`.
            Theme::SolarizedLight
            | Theme::SolarizedDark
            | Theme::HighContrast
            | Theme::HighContrastLight => return None,
        })
    }

    /// Whether egui should follow the desktop, or which base it uses.
    pub fn preference(self) -> ThemePreference {
        match self {
            Theme::System => ThemePreference::System,
            Theme::Light | Theme::SolarizedLight | Theme::HighContrastLight => {
                ThemePreference::Light
            }
            Theme::Dark | Theme::SolarizedDark | Theme::HighContrast => ThemePreference::Dark,
            _ => match self.palette_visuals() {
                Some(v) if !v.dark_mode => ThemePreference::Light,
                _ => ThemePreference::Dark,
            },
        }
    }

    /// The visuals of this theme; `system_dark` decides for `System`.
    pub fn visuals(self, system_dark: bool) -> Visuals {
        match self {
            Theme::System if system_dark => Visuals::dark(),
            Theme::System | Theme::Light => {
                let mut v = Visuals::light();
                darken_light_text(&mut v);
                v
            }
            Theme::Dark => Visuals::dark(),
            Theme::SolarizedLight => {
                let mut v = Visuals::light();
                solarize(&mut v, false);
                v
            }
            Theme::SolarizedDark => {
                let mut v = Visuals::dark();
                solarize(&mut v, true);
                v
            }
            Theme::HighContrast => {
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
                v
            }
            Theme::HighContrastLight => {
                let mut v = Visuals::light();
                let ink = Color32::BLACK;
                v.override_text_color = Some(ink);
                v.panel_fill = Color32::WHITE;
                v.window_fill = Color32::WHITE;
                v.extreme_bg_color = Color32::WHITE;
                v.faint_bg_color = Color32::from_gray(238);
                v.hyperlink_color = Color32::from_rgb(0, 0, 0xC8);
                v.window_stroke.color = ink;
                let w = &mut v.widgets;
                w.noninteractive.bg_fill = Color32::WHITE;
                w.noninteractive.weak_bg_fill = Color32::WHITE;
                w.noninteractive.bg_stroke.color = Color32::from_gray(90);
                for s in [
                    &mut w.noninteractive,
                    &mut w.inactive,
                    &mut w.hovered,
                    &mut w.active,
                    &mut w.open,
                ] {
                    s.fg_stroke.color = ink;
                }
                w.inactive.bg_stroke = egui::Stroke::new(1.0, ink);
                w.hovered.bg_stroke = egui::Stroke::new(2.0, Color32::from_rgb(0, 0, 0xC8));
                v.selection.bg_fill = Color32::from_rgb(255, 214, 0);
                v.selection.stroke.color = ink;
                v.warn_fg_color = Color32::from_rgb(0xA0, 0x40, 0x00);
                v.error_fg_color = Color32::from_rgb(0xC0, 0x00, 0x00);
                v
            }
            _ => self.palette_visuals().unwrap_or_else(Visuals::dark),
        }
    }

    /// The visuals of a palette theme (`None` for the others).
    fn palette_visuals(self) -> Option<Visuals> {
        let (bg, text, accent) = self.palette()?;
        let dark = luminance(bg) < DARK_BELOW;
        let mut v = if dark {
            Visuals::dark()
        } else {
            Visuals::light()
        };
        paint(&mut v, bg, text, accent, dark);
        if SOFT_LIGHT.contains(&self) {
            soften(&mut v, bg);
        }
        Some(v)
    }
}

/// Most themes of the person's own, and the longest name.
pub const MAX_CUSTOM: usize = 100;
pub const MAX_NAME: usize = 40;

/// A theme of the person's own: a built-in one to start from and the colours
/// changed. A changed background, text or accent shades everything derived
/// from it (controls, stripes, edit boxes), so three colours make a theme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomTheme {
    /// Unique, never shown; the config file's `theme` is `custom:<id>`.
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// The built-in theme below it ([`Theme::as_str`]).
    #[serde(default)]
    pub base: String,
    #[serde(default)]
    pub colors: Colors,
}

/// Set the window's visuals: `dark` while the desktop (or `pref`) says dark,
/// `light` otherwise. Called at start-up and on every change.
pub fn use_visuals(
    ctx: &Context,
    pref: ThemePreference,
    dark: Visuals,
    light: Visuals,
    weight: TextWeight,
) {
    ctx.set_theme(pref);
    for (theme, mut v) in [(egui::Theme::Dark, dark), (egui::Theme::Light, light)] {
        weight.apply(&mut v);
        ctx.set_visuals_of(theme, v);
    }
}

impl CustomTheme {
    /// Never `System`: a person's theme looks the same on every desktop.
    pub fn base(&self) -> Theme {
        match Theme::from_config(&self.base) {
            Theme::System => match self.colors.get(ColorSlot::Background) {
                Some(bg) if luminance(bg) < DARK_BELOW => Theme::Dark,
                _ => Theme::Light,
            },
            t => t,
        }
    }

    /// The theme before the colours of single surfaces are laid over it.
    pub fn base_visuals(&self) -> Visuals {
        let base = self.base().visuals(false);
        let get = |s| self.colors.get(s);
        let (bg, text, accent) = (
            get(ColorSlot::Background),
            get(ColorSlot::Text),
            get(ColorSlot::Accent),
        );
        if bg.is_none() && text.is_none() && accent.is_none() {
            return base;
        }
        let bg = bg.unwrap_or(base.panel_fill);
        let dark = luminance(bg) < DARK_BELOW;
        let text = text
            .filter(|t| readable_on(*t, bg))
            .or_else(|| Some(base.text_color()).filter(|t| readable_on(*t, bg)))
            .unwrap_or_else(|| ink_for(bg));
        let mut v = if dark {
            Visuals::dark()
        } else {
            Visuals::light()
        };
        paint(
            &mut v,
            bg,
            text,
            accent.unwrap_or(base.hyperlink_color),
            dark,
        );
        if !dark && luminance(bg) < SOFT_BELOW {
            soften(&mut v, bg);
        }
        v
    }

    /// The theme as text to share.
    pub fn export(&self) -> String {
        let doc = serde_json::json!({
            "oxytalon_theme": 1,
            "name": self.name,
            "base": self.base,
            "colors": self.colors,
        });
        serde_json::to_string_pretty(&doc).unwrap_or_default()
    }

    /// Read a shared theme (it gets its id when it is added).
    pub fn import(text: &str) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_str(text.trim()).map_err(|e| format!("This is not a theme: {e}"))?;
        if v.get("oxytalon_theme").and_then(|n| n.as_u64()) != Some(1) {
            return Err("This is not an OxyTalon theme (no \"oxytalon_theme\": 1).".into());
        }
        let mut t: CustomTheme =
            serde_json::from_value(v).map_err(|e| format!("This theme cannot be read: {e}"))?;
        t.id = String::new();
        t.base = t.base().as_str().into();
        t.name = clean_name(&t.name).ok_or("This theme has no name.")?;
        t.colors.0.retain(|_, c| parse_hex(c).is_some());
        Ok(t)
    }
}

/// A theme name as kept: trimmed, on one line, not too long; `None` when
/// nothing is left.
pub fn clean_name(name: &str) -> Option<String> {
    let n: String = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let n: String = n.trim().chars().take(MAX_NAME).collect();
    let n = n.trim_end();
    (!n.is_empty()).then(|| n.to_string())
}

/// Light backgrounds below this luminance get soft edit boxes too.
const SOFT_BELOW: u16 = 222;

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

/// A soft light look: edit boxes a little lighter than the panel instead of
/// near white, and warnings and errors dark enough for a dimmed background.
fn soften(v: &mut Visuals, bg: Color32) {
    v.extreme_bg_color = mix(bg, Color32::WHITE, 0.28);
    v.warn_fg_color = Color32::from_rgb(0x8A, 0x3D, 0x00);
    v.error_fg_color = Color32::from_rgb(0xA8, 0x14, 0x14);
}

/// egui's light base draws text in mid greys (80 and 60); a darker ink reads
/// far better on its near-white panels.
fn darken_light_text(v: &mut Visuals) {
    let w = &mut v.widgets;
    w.noninteractive.fg_stroke.color = Color32::from_gray(28);
    w.inactive.fg_stroke.color = Color32::from_gray(20);
}

/// How heavily glyphs are drawn. egui stores glyphs as coverage masks and
/// maps coverage to opacity; a gamma below 1 makes the edges more opaque,
/// so thin strokes (the built-in Ubuntu Light, small sizes) read heavier.
/// Light themes draw the raw coverage by default, which looks faint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TextWeight {
    /// Raw coverage on light and dark backgrounds alike.
    Thin,
    /// egui's own choice.
    Normal,
    /// A little heavier, and faint text less faint (the default).
    #[default]
    Medium,
    /// Heavier still.
    Bold,
}

pub const WEIGHTS: &[(TextWeight, &str, &str)] = &[
    (
        TextWeight::Thin,
        "Thin",
        "Glyphs as the font rasterizer draws them",
    ),
    (TextWeight::Normal, "Normal", "egui's own text rendering"),
    (
        TextWeight::Medium,
        "Medium",
        "Slightly heavier text, and hints less faint (default)",
    ),
    (
        TextWeight::Bold,
        "Bold",
        "Heaviest text, for small sizes or bright screens",
    ),
];

impl TextWeight {
    pub fn from_config(s: &str) -> Self {
        WEIGHTS
            .iter()
            .find(|(w, _, _)| w.as_str() == s)
            .map_or(TextWeight::default(), |(w, _, _)| *w)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TextWeight::Thin => "thin",
            TextWeight::Normal => "normal",
            TextWeight::Medium => "medium",
            TextWeight::Bold => "bold",
        }
    }

    pub fn label(self) -> &'static str {
        WEIGHTS
            .iter()
            .find(|(w, _, _)| *w == self)
            .map_or("Medium", |(_, l, _)| *l)
    }

    /// How glyph coverage becomes opacity on a dark or light background.
    pub fn transfer(self, dark: bool) -> FontColorTransferFunction {
        use FontColorTransferFunction as F;
        match (self, dark) {
            (TextWeight::Thin, _) => F::Off,
            (TextWeight::Normal, true) => F::DARK_MODE_DEFAULT,
            (TextWeight::Normal, false) => F::LIGHT_MODE_DEFAULT,
            (TextWeight::Medium, true) => F::Gamma(0.42),
            (TextWeight::Medium, false) => F::Gamma(0.72),
            (TextWeight::Bold, true) => F::Gamma(0.32),
            (TextWeight::Bold, false) => F::Gamma(0.5),
        }
    }

    /// Set the glyph weight on visuals, and for Medium and Bold make weak
    /// text (hints, captions) less faint.
    pub fn apply(self, v: &mut Visuals) {
        v.text_options.color_transfer_function = self.transfer(v.dark_mode);
        let weak = match self {
            TextWeight::Thin | TextWeight::Normal => return,
            TextWeight::Medium => 0.72,
            TextWeight::Bold => 0.8,
        };
        v.weak_text_alpha = v.weak_text_alpha.max(weak);
    }
}

/// Mix two colors by `t` (0 keeps `a`, 1 gives `b`), per channel.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// Perceived brightness of a color, 0–255 (Rec. 601 luma).
pub fn luminance(c: Color32) -> u16 {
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
            Color32::from_rgb(88, 110, 117),  // base01: darker than base00, easier to read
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

/// The colours of the native window's title bar for some visuals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TitleBarColors {
    pub caption: [u8; 3],
    pub text: [u8; 3],
    pub dark: bool,
}

/// The title bar matches the app's top bar: its fill (`panel_fill`) and
/// text colour, and dark caption buttons on a dark theme.
pub fn title_bar_colors(v: &Visuals) -> TitleBarColors {
    let rgb = |c: Color32| {
        let c = c.to_opaque();
        [c.r(), c.g(), c.b()]
    };
    TitleBarColors {
        caption: rgb(v.panel_fill),
        text: rgb(v.text_color()),
        dark: v.dark_mode,
    }
}

/// When to colour the title bar: on every change of colours, until a window
/// took them (none is shown before the first frame is painted), and then
/// again at [`TitleBarSync::AGAIN`] seconds after it first did, because the
/// window is still being shown, sized and themed by the toolkit then.
#[derive(Debug, Default)]
pub struct TitleBarSync {
    colors: Option<TitleBarColors>,
    /// When a window first took `colors`.
    since: Option<f64>,
    /// How many of the repeats in `AGAIN` were done.
    repeats: usize,
}

impl TitleBarSync {
    pub const AGAIN: [f64; 4] = [0.25, 1.0, 2.5, 5.0];

    /// Whether to colour the title bar now.
    pub fn due(&self, colors: TitleBarColors, now: f64) -> bool {
        self.colors != Some(colors) || self.since.is_none() || self.next(now) == Some(now)
    }

    /// Record a try at `now`; `styled`: a window took the colours.
    pub fn applied(&mut self, colors: TitleBarColors, now: f64, styled: bool) {
        if self.colors != Some(colors) {
            *self = Self {
                colors: Some(colors),
                ..Self::default()
            };
        }
        match self.since {
            None if styled => self.since = Some(now),
            None => {}
            Some(_) => self.repeats += 1,
        }
    }

    /// When the next repeat is due (`now` once it is past), if any.
    pub fn next(&self, now: f64) -> Option<f64> {
        let at = self.since? + *Self::AGAIN.get(self.repeats)?;
        Some(at.max(now))
    }
}

/// How much of the text colour a placeholder (hint text) gets, the rest
/// being the field's background: placeholders must never be taken for
/// something typed (Jurgen, 2026-12-21).
pub const HINT_TEXT_SHARE: f32 = 0.35;

/// The colour of placeholder text over a field's background.
pub fn hint_color(text: Color32, bg: Color32) -> Color32 {
    mix(bg, text, HINT_TEXT_SHARE)
}

/// egui's own text edit style with placeholders drawn in [`hint_color`]
/// instead of the weak text colour (which the text weight makes strong).
struct MutedHints(egui::theme::DefaultStyle);

impl egui::theme::StyleProvider<egui::widget_style::TextEditStyle> for MutedHints {
    fn style(
        &mut self,
        args: &egui::widget_style::StyleArgs<'_>,
    ) -> egui::widget_style::TextEditStyle {
        let mut s: egui::widget_style::TextEditStyle = self.0.style(args);
        let v = &args.style.visuals;
        s.hint_text_color = hint_color(v.text_color(), v.text_edit_bg_color());
        s
    }
}

/// egui's own button style, in the button font: egui 0.38 draws buttons in
/// the body font, so the Appearance window's button font had no effect.
struct ButtonFont(egui::theme::DefaultStyle);

impl egui::theme::StyleProvider<egui::widget_style::ButtonStyle> for ButtonFont {
    fn style(
        &mut self,
        args: &egui::widget_style::StyleArgs<'_>,
    ) -> egui::widget_style::ButtonStyle {
        let mut s: egui::widget_style::ButtonStyle = self.0.style(args);
        let color = s.atom_layout.text_style.color;
        s.atom_layout.text_style =
            egui::widget_style::TextVisuals::new(args.style, egui::TextStyle::Button, color);
        s
    }
}

/// Draw every button in the button font.
pub fn use_button_font(ctx: &Context) {
    ctx.add_widget_theme::<egui::widget_style::ButtonStyle>(ButtonFont(egui::theme::DefaultStyle));
}

/// Draw every text field's placeholder muted, in every theme.
pub fn mute_hint_text(ctx: &Context) {
    ctx.add_widget_theme::<egui::widget_style::TextEditStyle>(MutedHints(
        egui::theme::DefaultStyle,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_muted_towards_the_background() {
        for (text, bg) in [
            (Color32::from_gray(230), Color32::from_gray(20)),
            (Color32::from_gray(20), Color32::from_gray(250)),
        ] {
            let hint = hint_color(text, bg);
            let to_bg = luminance(hint).abs_diff(luminance(bg));
            let to_text = luminance(hint).abs_diff(luminance(text));
            assert!(to_bg > 0 && to_bg < to_text, "{hint:?} on {bg:?}");
        }
    }

    #[test]
    fn the_title_bar_is_coloured_again_after_start_up_and_on_changes() {
        let dark = title_bar_colors(&Theme::Dark.visuals(true));
        let light = title_bar_colors(&Theme::Light.visuals(false));
        let mut sync = TitleBarSync::default();
        // No window yet: try every frame.
        assert!(sync.due(dark, 0.0));
        sync.applied(dark, 0.0, false);
        assert!(sync.due(dark, 0.1));
        assert_eq!(sync.next(0.1), None);
        // Shown at 0.2: repeated at the times in AGAIN after that, then never.
        sync.applied(dark, 0.2, true);
        let mut tries = 0;
        let mut t = 0.2;
        while t < 20.0 {
            t += 0.05;
            if sync.due(dark, t) {
                sync.applied(dark, t, true);
                tries += 1;
            }
        }
        assert_eq!(tries, TitleBarSync::AGAIN.len());
        assert_eq!(sync.next(30.0), None);
        // A theme change applies at once and repeats again.
        assert!(sync.due(light, 30.0));
        sync.applied(light, 30.0, true);
        assert!(!sync.due(light, 30.1));
        assert!(sync.due(light, 30.25));
    }

    #[test]
    fn the_title_bar_follows_the_top_bar() {
        for (t, label) in ALL {
            for system_dark in [false, true] {
                let v = t.visuals(system_dark);
                let bar = title_bar_colors(&v);
                let fill = v.panel_fill;
                assert_eq!(bar.caption, [fill.r(), fill.g(), fill.b()], "{label}");
                assert_eq!(bar.dark, v.dark_mode, "{label}");
                assert_ne!(bar.caption, bar.text, "{label}");
            }
        }
        let matrix = title_bar_colors(&Theme::Matrix.visuals(false));
        assert_eq!(matrix.caption, [0, 0, 0]);
        assert!(matrix.dark);
        assert!(!title_bar_colors(&Theme::Light.visuals(true)).dark);
    }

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
    fn colour_overrides_apply_and_round_trip() {
        let mut c = Colors::default();
        c.set(ColorSlot::Background, Some(Color32::from_rgb(1, 2, 3)));
        c.set(ColorSlot::Text, Some(Color32::from_rgb(250, 240, 230)));
        c.0.insert(ColorSlot::Accent, "nonsense".into());
        let mut v = Theme::Nord.visuals(true);
        let accent = v.hyperlink_color;
        c.apply(&mut v);
        assert_eq!(
            slot_color(&v, ColorSlot::Background),
            Color32::from_rgb(1, 2, 3)
        );
        assert_eq!(
            slot_color(&v, ColorSlot::Text),
            Color32::from_rgb(250, 240, 230)
        );
        assert_eq!(v.strong_text_color(), Color32::from_rgb(250, 240, 230));
        assert_eq!(v.hyperlink_color, accent, "an unreadable value is ignored");
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r##""background":"#010203""##), "{json}");
        assert_eq!(serde_json::from_str::<Colors>(&json).unwrap(), c);
        c.set(ColorSlot::Background, None);
        assert!(c.get(ColorSlot::Background).is_none());
        for (slot, _, _) in SLOTS {
            if matches!(slot, ColorSlot::RequestPane | ColorSlot::ResponsePane) {
                continue; // not egui visuals: see `pane_overrides_are_used_when_readable`
            }
            let mut v = Theme::Dark.visuals(true);
            set_slot(&mut v, *slot, Color32::from_rgb(9, 8, 7));
            assert_eq!(
                slot_color(&v, *slot),
                Color32::from_rgb(9, 8, 7),
                "{slot:?}"
            );
        }
    }

    #[test]
    fn every_theme_is_in_one_group() {
        for (t, label) in ALL {
            let n = GROUPS.iter().filter(|(_, ts)| ts.contains(t)).count();
            assert_eq!(n, 1, "{label}");
        }
        assert_eq!(parse_hex("#0a0B0c"), Some(Color32::from_rgb(10, 11, 12)));
        assert_eq!(parse_hex("0a0b0c"), None);
        assert_eq!(to_hex(Color32::from_rgb(10, 11, 12)), "#0a0b0c");
    }

    #[test]
    fn text_weight_round_trips_and_gets_heavier() {
        for (w, _, _) in WEIGHTS {
            assert_eq!(TextWeight::from_config(w.as_str()), *w);
        }
        assert_eq!(TextWeight::from_config(""), TextWeight::Medium);
        // Heavier = a smaller gamma, on both backgrounds.
        let gamma = |w: TextWeight, dark| match w.transfer(dark) {
            FontColorTransferFunction::Gamma(g) => g,
            FontColorTransferFunction::Off => 1.0,
            FontColorTransferFunction::TwoCoverageMinusCoverageSq => 0.5,
        };
        for dark in [false, true] {
            let ladder = WEIGHTS.iter().map(|(w, _, _)| gamma(*w, dark));
            let ladder: Vec<f32> = ladder.collect();
            assert!(ladder.windows(2).all(|p| p[0] >= p[1]), "{ladder:?}");
        }
        let mut v = Theme::Light.visuals(false);
        TextWeight::Bold.apply(&mut v);
        assert!(v.weak_text_alpha >= 0.8);
        assert_eq!(
            v.text_options.color_transfer_function,
            FontColorTransferFunction::Gamma(0.5)
        );
    }

    #[test]
    fn light_themes_use_dark_ink() {
        for t in [Theme::Light, Theme::System, Theme::HighContrastLight] {
            let v = t.visuals(false);
            assert!(!v.dark_mode);
            assert!(luminance(v.text_color()) < 40, "{}", t.label());
            assert!(luminance(v.widgets.inactive.text_color()) < 40);
        }
        let light = GROUPS
            .iter()
            .filter(|(g, _)| g.contains("light"))
            .flat_map(|(_, ts)| ts.iter());
        for t in light {
            let v = t.visuals(true);
            assert!(!v.dark_mode, "{} is a light theme", t.label());
            let diff = luminance(v.panel_fill).abs_diff(luminance(v.text_color()));
            assert!(diff > 140, "{}: {diff}", t.label());
        }
    }

    #[test]
    fn request_and_response_panes_differ_and_stay_readable_in_every_theme() {
        for (t, _) in ALL {
            for dark in [true, false] {
                let v = t.visuals(dark);
                let req = default_pane_color(&v, MessagePane::Request);
                let resp = default_pane_color(&v, MessagePane::Response);
                assert_ne!(req, resp, "{}", t.label());
                assert_ne!(req, v.text_edit_bg_color(), "{}", t.label());
                // The tint never makes a theme's text harder to read than
                // the edit box itself allows.
                let base = luminance(v.text_color()).abs_diff(luminance(v.text_edit_bg_color()));
                for c in [req, resp] {
                    let d = luminance(v.text_color()).abs_diff(luminance(c));
                    assert!(d + 30 >= base, "{}: {d} vs {base}", t.label());
                }
            }
        }
    }

    #[test]
    fn pane_overrides_are_used_when_readable() {
        let ctx = Context::default();
        let v = Theme::Dark.visuals(true);
        let mut c = Colors::default();
        c.set(ColorSlot::RequestPane, Some(Color32::from_rgb(10, 20, 60)));
        // Too close to the dark theme's light text: ignored.
        c.set(ColorSlot::ResponsePane, Some(Color32::from_gray(160)));
        set_message_panes(&ctx, &c);
        assert_eq!(
            pane_color(&ctx, &v, MessagePane::Request),
            Color32::from_rgb(10, 20, 60)
        );
        assert_eq!(
            pane_color(&ctx, &v, MessagePane::Response),
            default_pane_color(&v, MessagePane::Response)
        );
        // Laying the overrides on the visuals leaves them alone.
        let mut w = v.clone();
        c.apply(&mut w);
        assert_eq!(w.text_edit_bg_color(), v.text_edit_bg_color());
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
