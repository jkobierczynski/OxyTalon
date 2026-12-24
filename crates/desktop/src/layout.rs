//! Window layout choices set in the Appearance window: how tightly the
//! History and Site map rows are packed, and where the view menu goes (a
//! row along the top or a column on the left, with or without icons).
//! Window-free, so it is unit-tested.

/// How tightly a list's rows are packed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Density {
    /// The spacing the app always had.
    #[default]
    Normal,
    /// Rows a little taller than their text, little space between them.
    Compact,
    /// Rows as tall as their text, no space between them.
    Dense,
}

impl Density {
    pub const ALL: [Density; 3] = [Density::Normal, Density::Compact, Density::Dense];

    pub fn as_str(self) -> &'static str {
        match self {
            Density::Normal => "normal",
            Density::Compact => "compact",
            Density::Dense => "dense",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Density::Normal => "Normal",
            Density::Compact => "Compact",
            Density::Dense => "Dense",
        }
    }

    /// Unknown or empty values read as normal.
    pub fn from_config(s: &str) -> Self {
        Density::ALL
            .into_iter()
            .find(|d| d.as_str() == s)
            .unwrap_or_default()
    }

    /// Config value: empty for the default, so it is not written.
    fn to_config(self) -> String {
        if self == Density::Normal {
            String::new()
        } else {
            self.as_str().to_string()
        }
    }

    /// A row's height for text `text_h` points high, given the height the
    /// list uses at normal density. Never taller than normal, never
    /// shorter than the text.
    pub fn row_height(self, normal: f32, text_h: f32) -> f32 {
        let pad = match self {
            Density::Normal => return normal,
            Density::Compact => 3.0,
            Density::Dense => 0.0,
        };
        (text_h + pad).min(normal).max(text_h)
    }

    /// The vertical space between rows, given the theme's.
    pub fn row_gap(self, normal: f32) -> f32 {
        match self {
            Density::Normal => normal,
            Density::Compact => normal.min(1.0),
            Density::Dense => 0.0,
        }
    }
}

/// Where the view menu (the tabs) is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MenuPlacement {
    /// A row along the top, beside the status.
    Top,
    /// A column on the left.
    #[default]
    Left,
}

impl MenuPlacement {
    pub fn as_str(self) -> &'static str {
        match self {
            MenuPlacement::Top => "top",
            MenuPlacement::Left => "left",
        }
    }

    pub fn from_config(s: &str) -> Self {
        if s == "top" {
            MenuPlacement::Top
        } else {
            MenuPlacement::Left
        }
    }
}

/// Everything this module sets, as kept in `desktop.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Layout {
    pub history_rows: Density,
    pub sitemap_rows: Density,
    pub menu: MenuPlacement,
    pub menu_icons: bool,
}

impl Layout {
    pub fn from_config(c: &crate::config::Config) -> Self {
        Layout {
            history_rows: Density::from_config(&c.history_rows),
            sitemap_rows: Density::from_config(&c.sitemap_rows),
            menu: MenuPlacement::from_config(&c.menu_placement),
            menu_icons: c.menu_icons,
        }
    }

    pub fn store(&self, c: &mut crate::config::Config) {
        c.history_rows = self.history_rows.to_config();
        c.sitemap_rows = self.sitemap_rows.to_config();
        c.menu_placement = match self.menu {
            MenuPlacement::Top => "top".into(),
            MenuPlacement::Left => String::new(),
        };
        c.menu_icons = self.menu_icons;
    }
}

/// The icon drawn before a view's title when the menu has icons. Every
/// one is in egui's built-in monochrome emoji fonts (the desktop turns on
/// egui's `monochrome_emoji_fonts`; a test checks), which stay behind every
/// font chosen in the Appearance window, so none shows as a box.
pub fn icon(view_id: &str) -> &'static str {
    match view_id {
        "project" => "🏠",
        "proxy" => "🔀",
        "sitemap" => "🗺",
        "history" => "🕘",
        "replay" => "🔁",
        "fuzzer" => "💥",
        "dashboard" => "📊",
        "agent" => "👾",
        "findings" => "⚠",
        "transform" => "🏷",
        "decoder" => "🔓",
        "sessions" => "🍪",
        "websockets" => "🔌",
        "imports" => "📥",
        "api" => "📚",
        "crawler" => "🕷",
        "sequencer" => "🎲",
        "comparer" => "⚖",
        "auth" => "🔑",
        "collaborator" => "📡",
        "search" => "🔎",
        "discovery" => "🔍",
        "attack-surface" => "🎯",
        "js-miner" => "📜",
        "organizer" => "📁",
        "notes" => "📝",
        "highlighter" => "🖊",
        "workflows" => "⚙",
        "playbooks" => "📖",
        "console" => "🖥",
        "stepper" => "👣",
        "access" => "🔒",
        "smuggler" => "🚢",
        "dom" => "🌐",
        "logger" => "📋",
        "marketplace" => "📦",
        "components" => "🐛",
        _ if view_id.starts_with("ext:") => "🔩",
        _ => "▪",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn densities_never_grow_a_row_or_cut_its_text() {
        for d in Density::ALL {
            for (normal, text) in [(20.0, 15.0), (20.0, 19.5), (30.0, 14.0), (16.0, 18.0)] {
                let h = d.row_height(normal, text);
                if d == Density::Normal {
                    assert_eq!(h, normal);
                } else {
                    assert!(
                        h <= normal.max(text) && h >= text,
                        "{d:?} {normal} {text} {h}"
                    );
                }
            }
        }
        assert!(Density::Dense.row_height(20.0, 15.0) < Density::Compact.row_height(20.0, 15.0));
        assert!(Density::Compact.row_height(20.0, 15.0) < 20.0);
        assert_eq!(Density::Normal.row_gap(4.0), 4.0);
        assert_eq!(Density::Compact.row_gap(4.0), 1.0);
        assert_eq!(Density::Dense.row_gap(4.0), 0.0);
    }

    #[test]
    fn layout_round_trips_and_defaults_are_not_written() {
        let l = Layout {
            history_rows: Density::Dense,
            sitemap_rows: Density::Compact,
            menu: MenuPlacement::Top,
            menu_icons: true,
        };
        let mut c = crate::config::Config::default();
        l.store(&mut c);
        let json = serde_json::to_string(&c).unwrap();
        let back: crate::config::Config = serde_json::from_str(&json).unwrap();
        assert_eq!(Layout::from_config(&back), l);
        let mut c = crate::config::Config::default();
        Layout::default().store(&mut c);
        let json = serde_json::to_string(&c).unwrap();
        for key in [
            "history_rows",
            "sitemap_rows",
            "menu_placement",
            "menu_icons",
        ] {
            assert!(!json.contains(key), "{json}");
        }
        assert_eq!(Density::from_config("bogus"), Density::Normal);
        assert_eq!(MenuPlacement::from_config(""), MenuPlacement::Left);
    }

    #[test]
    fn every_view_icon_is_in_the_built_in_fonts() {
        let ctx = egui::Context::default();
        let mut ids: Vec<&str> = crate::modules::KNOWN_VIEWS.iter().map(|v| v.0).collect();
        ids.push("ext:x/y");
        let mut out = ctx.run_ui(Default::default(), |ui| {
            ui.fonts_mut(|f| {
                for id in &ids {
                    let i = icon(id);
                    assert_ne!(i, "▪", "{id} has no icon of its own");
                    assert!(
                        f.has_glyphs(&egui::FontId::proportional(14.0), i),
                        "{id}: {i} is not in egui's fonts"
                    );
                }
            });
        });
        out.textures_delta.clear();
    }
}
