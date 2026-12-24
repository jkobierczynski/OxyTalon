//! The view menu's items (window-free): on which of the two bars each view
//! is listed (the sidebar, the top bar, both or neither), in what order,
//! and how large and in what style each bar draws its items. A view on
//! neither bar still opens from the Command Palette. Where the list of
//! items sits among the other controls of a bar is `crate::toolbars`.
//!
//! `desktop.json` keeps it as `menu`; files from before it are read from
//! `tab_order`, `menu_placement` and `menu_icons`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::modules::{Move, Tab, arrange, moved};
use crate::toolbars::Bar;

/// The top bar's buttons until somebody chooses others.
pub const DEFAULT_TOP: [&str; 6] = [
    "history", "proxy", "replay", "fuzzer", "sitemap", "findings",
];

/// Limits of a bar's item size, in percent.
pub const MIN_SIZE: u16 = 70;
pub const MAX_SIZE: u16 = 200;

/// How many views "Put my most used on the top bar" takes.
pub const MOST_USED: usize = 6;

/// The bars a view is listed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    Side,
    Top,
    Both,
    Nowhere,
}

impl Place {
    fn of(top: bool, side: bool) -> Self {
        match (top, side) {
            (true, true) => Place::Both,
            (true, false) => Place::Top,
            (false, true) => Place::Side,
            (false, false) => Place::Nowhere,
        }
    }

    pub fn on(self, bar: Bar) -> bool {
        match bar {
            Bar::Top => matches!(self, Place::Top | Place::Both),
            Bar::Side => matches!(self, Place::Side | Place::Both),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Place::Side => "Sidebar only",
            Place::Top => "Top bar only",
            Place::Both => "Both bars",
            Place::Nowhere => "Command Palette only",
        }
    }
}

/// What an item shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Style {
    #[default]
    IconText,
    Text,
    /// The icon, with the count some views have; the name on hover.
    Icons,
}

impl Style {
    pub const ALL: [Style; 3] = [Style::IconText, Style::Text, Style::Icons];

    pub fn label(self) -> &'static str {
        match self {
            Style::IconText => "Icon and text",
            Style::Text => "Text only",
            Style::Icons => "Icons only",
        }
    }

    /// An item's text, before any count.
    pub fn title(self, view_id: &str, title: &str) -> String {
        let icon = crate::layout::icon(view_id);
        match self {
            Style::IconText => format!("{icon} {title}"),
            Style::Text => title.to_string(),
            Style::Icons => icon.to_string(),
        }
    }
}

/// One bar's items: their order, size and style.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Items {
    /// View ids, as arranged; the rest keep the order of the modules
    /// (`crate::modules::arrange`).
    pub order: Vec<String>,
    /// Item size in percent.
    pub size: u16,
    pub style: Style,
}

impl Default for Items {
    fn default() -> Self {
        Items {
            order: Vec::new(),
            size: 100,
            style: Style::default(),
        }
    }
}

impl Items {
    /// The size as a factor, within the limits whatever the file says.
    pub fn scale(&self) -> f32 {
        f32::from(self.size.clamp(MIN_SIZE, MAX_SIZE)) / 100.0
    }
}

/// The items of both bars.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Menu {
    /// Where the views somebody placed are, by view id.
    places: BTreeMap<String, Place>,
    /// Every other view, such as a module added later, is on this bar.
    others_on_top: bool,
    pub side: Items,
    pub top: Items,
}

impl Default for Menu {
    fn default() -> Self {
        Menu {
            places: DEFAULT_TOP
                .iter()
                .map(|id| (id.to_string(), Place::Both))
                .collect(),
            others_on_top: false,
            side: Items {
                style: Style::Text,
                ..Items::default()
            },
            top: Items {
                order: DEFAULT_TOP.map(String::from).to_vec(),
                ..Items::default()
            },
        }
    }
}

impl Menu {
    /// From `desktop.json`. A file from before the two bars had items of
    /// their own keeps its sidebar (or its row on top) as it was.
    pub fn from_config(c: &Config) -> Self {
        if let Some(m) = &c.menu {
            return m.clone();
        }
        let mut m = Menu::default();
        m.side.order = c.tab_order.clone();
        if c.menu_icons {
            m.side.style = Style::IconText;
        }
        if crate::toolbars::was_row_on_top(c) {
            m.top.style = m.side.style;
            m.move_all(Bar::Top);
        }
        m
    }

    /// Into `desktop.json`, in place of the older settings.
    pub fn store(&self, c: &mut Config) {
        c.menu = (*self != Menu::default()).then(|| self.clone());
        c.tab_order = Vec::new();
        c.menu_placement = String::new();
        c.menu_icons = false;
    }

    pub fn items(&self, bar: Bar) -> &Items {
        match bar {
            Bar::Top => &self.top,
            Bar::Side => &self.side,
        }
    }

    pub fn items_mut(&mut self, bar: Bar) -> &mut Items {
        match bar {
            Bar::Top => &mut self.top,
            Bar::Side => &mut self.side,
        }
    }

    pub fn place(&self, id: &str) -> Place {
        self.places
            .get(id)
            .copied()
            .unwrap_or(Place::of(self.others_on_top, !self.others_on_top))
    }

    /// List view `id` on `bar`, or take it off; the other bar is left as
    /// it is.
    pub fn set(&mut self, id: &str, bar: Bar, on: bool) {
        let p = self.place(id);
        let p = match bar {
            Bar::Top => Place::of(on, p.on(Bar::Side)),
            Bar::Side => Place::of(p.on(Bar::Top), on),
        };
        self.places.insert(id.to_string(), p);
    }

    /// Every item to `bar`, and the views added later too. What is on
    /// neither bar stays there.
    pub fn move_all(&mut self, bar: Bar) {
        self.places.retain(|_, p| *p == Place::Nowhere);
        self.others_on_top = bar == Bar::Top;
        if bar == Bar::Top {
            self.top.order = self.side.order.clone();
        }
    }

    /// Every one of `tabs` in the order `bar` has, listed there or not.
    pub fn arranged(&self, bar: Bar, tabs: Vec<Tab>) -> Vec<Tab> {
        arrange(tabs, &self.items(bar).order)
    }

    /// The items of `bar`, in order.
    pub fn shown(&self, bar: Bar, tabs: Vec<Tab>) -> Vec<Tab> {
        let mut t = self.arranged(bar, tabs);
        t.retain(|t| self.place(&t.id).on(bar));
        t
    }

    /// The order of `bar` after moving `id` among its items `shown`, or
    /// `None` when it cannot move that way.
    pub fn moved(&self, bar: Bar, shown: &[Tab], id: &str, how: Move) -> Option<Vec<String>> {
        moved(shown, &self.items(bar).order, id, how)
    }

    /// Put `id` before the item now at `index` of `list` (the views of
    /// `bar` as drawn; past the end puts it last).
    pub fn drop_at(&mut self, bar: Bar, list: &[Tab], id: &str, index: usize) {
        let Some(from) = list.iter().position(|t| t.id == id) else {
            return;
        };
        let mut ids: Vec<String> = list.iter().map(|t| t.id.clone()).collect();
        let t = ids.remove(from);
        let index = if from < index { index - 1 } else { index };
        ids.insert(index.min(ids.len()), t);
        let items = self.items_mut(bar);
        // Views of modules that are off now keep a place in the order.
        let gone = items.order.iter().filter(|o| !ids.contains(o)).cloned();
        let gone: Vec<String> = gone.collect();
        ids.extend(gone);
        items.order = ids;
    }

    /// Make `ids` the top bar's buttons, in that order. A button that
    /// leaves goes to the sidebar when it is not there, so nothing is lost.
    pub fn put_on_top(&mut self, ids: &[String], tabs: &[Tab]) {
        // Taken before `others_on_top` changes what an unplaced view means.
        let now: Vec<(&str, Place)> = tabs
            .iter()
            .map(|t| (t.id.as_str(), self.place(&t.id)))
            .collect();
        self.others_on_top = false;
        for (id, p) in now {
            let top = ids.iter().any(|i| i == id);
            let side = p.on(Bar::Side) || (p == Place::Top && !top);
            self.places.insert(id.to_string(), Place::of(top, side));
        }
        self.top.order = ids.to_vec();
    }
}

/// The views of `tabs` opened most, most first: at most `MOST_USED`, and
/// none that was never opened. Equal counts keep the order of `tabs`.
pub fn most_used(opens: &BTreeMap<String, u64>, tabs: &[Tab]) -> Vec<String> {
    let count = |t: &Tab| opens.get(&t.id).copied().unwrap_or(0);
    let mut used: Vec<&Tab> = tabs.iter().filter(|t| count(t) > 0).collect();
    used.sort_by_key(|t| std::cmp::Reverse(count(t)));
    used.truncate(MOST_USED);
    used.into_iter().map(|t| t.id.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tabs(ids: &[&str]) -> Vec<Tab> {
        ids.iter()
            .map(|id| Tab {
                id: id.to_string(),
                title: id.to_string(),
                hint: String::new(),
            })
            .collect()
    }

    fn on(m: &Menu, bar: Bar, t: &[Tab]) -> Vec<String> {
        let shown = m.shown(bar, t.to_vec());
        shown.into_iter().map(|t| t.id).collect()
    }

    const VIEWS: [&str; 8] = [
        "history", "proxy", "replay", "decoder", "findings", "fuzzer", "sitemap", "logger",
    ];

    #[test]
    fn the_sidebar_starts_with_every_view_and_the_top_bar_with_six() {
        let all = crate::modules::Modules::default().tabs();
        let m = Menu::default();
        assert_eq!(m.shown(Bar::Side, all.clone()).len(), all.len());
        assert_eq!(on(&m, Bar::Top, &all), DEFAULT_TOP);
        // A view added later goes to the sidebar by itself.
        assert_eq!(m.place("ext:new/view"), Place::Side);
    }

    #[test]
    fn a_view_is_on_either_bar_both_or_neither() {
        let t = tabs(&VIEWS);
        let mut m = Menu::default();
        m.set("decoder", Bar::Top, true);
        m.set("decoder", Bar::Side, false);
        assert_eq!(m.place("decoder"), Place::Top);
        assert!(!on(&m, Bar::Side, &t).contains(&"decoder".into()));
        assert!(on(&m, Bar::Top, &t).contains(&"decoder".into()));
        m.set("decoder", Bar::Top, false);
        assert_eq!(m.place("decoder"), Place::Nowhere);
        m.set("history", Bar::Side, false);
        assert_eq!(m.place("history"), Place::Top);
    }

    #[test]
    fn each_bar_has_an_order_of_its_own() {
        let t = tabs(&VIEWS);
        let mut m = Menu::default();
        let top = m.shown(Bar::Top, t.clone());
        m.top.order = m.moved(Bar::Top, &top, "findings", Move::First).unwrap();
        assert_eq!(on(&m, Bar::Top, &t)[0], "findings");
        assert_eq!(on(&m, Bar::Side, &t), VIEWS);
        // Dropped before the third row, then past the end.
        let side = m.arranged(Bar::Side, t.clone());
        m.drop_at(Bar::Side, &side, "logger", 2);
        assert_eq!(on(&m, Bar::Side, &t)[..3], ["history", "proxy", "logger"]);
        let side = m.arranged(Bar::Side, t.clone());
        m.drop_at(Bar::Side, &side, "history", 99);
        assert_eq!(on(&m, Bar::Side, &t)[7], "history");
        // Dropped where it is: the same order.
        let before = on(&m, Bar::Side, &t);
        let side = m.arranged(Bar::Side, t.clone());
        m.drop_at(Bar::Side, &side, "proxy", 1);
        assert_eq!(on(&m, Bar::Side, &t), before);
        // A view whose module is off keeps its place in the order.
        let few = m.arranged(Bar::Side, tabs(&["replay", "proxy"]));
        m.drop_at(Bar::Side, &few, "replay", 0);
        assert!(m.side.order.contains(&"logger".into()));
    }

    #[test]
    fn the_most_used_replace_the_buttons_and_nothing_is_lost() {
        let t = tabs(&VIEWS);
        let mut opens = BTreeMap::new();
        assert!(most_used(&opens, &t).is_empty());
        for (id, n) in [("logger", 9), ("decoder", 4), ("history", 9), ("gone", 50)] {
            opens.insert(id.to_string(), n);
        }
        let used = most_used(&opens, &t);
        assert_eq!(used, ["history", "logger", "decoder"]);
        let mut m = Menu::default();
        m.set("replay", Bar::Side, false);
        m.set("fuzzer", Bar::Side, false);
        m.set("fuzzer", Bar::Top, false);
        m.put_on_top(&used, &t);
        assert_eq!(on(&m, Bar::Top, &t), used);
        // Replay was a button only: it is in the sidebar now. What was on
        // neither bar stays there.
        assert_eq!(m.place("replay"), Place::Side);
        assert_eq!(m.place("fuzzer"), Place::Nowhere);
        // From a menu that is all on top.
        let mut m = Menu::default();
        m.move_all(Bar::Top);
        assert!(on(&m, Bar::Side, &t).is_empty());
        m.put_on_top(&used, &t);
        assert_eq!(on(&m, Bar::Top, &t), used);
        assert_eq!(on(&m, Bar::Side, &t).len(), VIEWS.len() - used.len());
    }

    #[test]
    fn settings_are_kept_and_defaults_not_written() {
        let mut c = Config::default();
        Menu::default().store(&mut c);
        assert!(!serde_json::to_string(&c).unwrap().contains("menu"));
        let mut m = Menu::default();
        m.set("logger", Bar::Top, true);
        m.top.size = 120;
        m.side.size = 90;
        m.side.style = Style::Icons;
        m.store(&mut c);
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r#""logger":"both""#), "{json}");
        let c: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(Menu::from_config(&c), m);
        // A size nobody can use is not used.
        let c: Config = serde_json::from_str(r#"{"menu":{"top":{"size":0}}}"#).unwrap();
        assert_eq!(Menu::from_config(&c).top.scale(), 0.7);
    }

    #[test]
    fn older_files_keep_their_menu() {
        let t = tabs(&VIEWS);
        let c: Config =
            serde_json::from_str(r#"{"tab_order":["replay","history"],"menu_icons":true}"#)
                .unwrap();
        let m = Menu::from_config(&c);
        assert_eq!(on(&m, Bar::Side, &t)[..3], ["replay", "proxy", "history"]);
        assert_eq!(m.side.style, Style::IconText);
        assert_eq!(on(&m, Bar::Top, &t), DEFAULT_TOP);
        // The row on top stays one, with no sidebar.
        let c: Config =
            serde_json::from_str(r#"{"tab_order":["replay","history"],"menu_placement":"top"}"#)
                .unwrap();
        let mut m = Menu::from_config(&c);
        assert!(on(&m, Bar::Side, &t).is_empty());
        assert_eq!(on(&m, Bar::Top, &t)[..3], ["replay", "proxy", "history"]);
        assert_eq!(m.place("ext:new/view"), Place::Top);
        // And back again.
        m.move_all(Bar::Side);
        assert_eq!(on(&m, Bar::Side, &t).len(), VIEWS.len());
        assert!(on(&m, Bar::Top, &t).is_empty());
    }
}
