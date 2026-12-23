//! The view menu's toolbars (window-free): the groups of controls
//! (Intercept switch, Forward/Drop, Back/Forward, status, tabs) and which
//! bar holds each, in what order. There are two bars, one along the top
//! and a sidebar on the left; each is shown only when it holds a group.
//! People rearrange them by dragging a group's grip (`crate::app`);
//! `desktop.json` keeps the result (`toolbar_top`, `toolbar_side`).

/// A group of controls that moves as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Group {
    /// The Intercept on/off switch.
    Intercept,
    /// Forward and Drop for the held message.
    Held,
    /// Back and Forward between the places visited.
    Nav,
    /// Proxy, connection and the Appearance button.
    Status,
    /// The view tabs.
    Tabs,
}

/// Every group.
pub const ALL: [Group; 5] = [
    Group::Intercept,
    Group::Held,
    Group::Nav,
    Group::Tabs,
    Group::Status,
];

impl Group {
    pub fn id(self) -> &'static str {
        match self {
            Group::Intercept => "intercept",
            Group::Held => "held",
            Group::Nav => "nav",
            Group::Status => "status",
            Group::Tabs => "tabs",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        ALL.into_iter().find(|g| g.id() == s)
    }

    /// What people call it, in menus and hints.
    pub fn title(self) -> &'static str {
        match self {
            Group::Intercept => "Intercept switch",
            Group::Held => "Forward / Drop",
            Group::Nav => "Back / Forward",
            Group::Status => "Status",
            Group::Tabs => "Tabs",
        }
    }
}

/// One of the two bars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bar {
    Top,
    Side,
}

/// Which bar holds each group, in order. Every group is in exactly one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolbars {
    pub top: Vec<Group>,
    pub side: Vec<Group>,
}

impl Default for Toolbars {
    fn default() -> Self {
        Self::default_for(Bar::Side)
    }
}

impl Toolbars {
    /// The default arrangement with the tabs in `tabs`. In the sidebar
    /// (the default): the Intercept switch, Forward/Drop and Back/Forward
    /// along the top, the tabs down the side and the status at its foot.
    /// On top: everything there, the status before the tabs (under the
    /// buttons when the tabs wrap).
    pub fn default_for(tabs: Bar) -> Self {
        let mut top = vec![Group::Intercept, Group::Held, Group::Nav];
        match tabs {
            Bar::Top => {
                top.extend([Group::Status, Group::Tabs]);
                Toolbars {
                    top,
                    side: Vec::new(),
                }
            }
            Bar::Side => Toolbars {
                top,
                side: vec![Group::Tabs, Group::Status],
            },
        }
    }

    /// From `desktop.json`: nothing kept means the default arrangement
    /// with the tabs in `tabs` (the bar the menu placement names). Unknown
    /// ids and repeats are dropped; a group not named is added to the bar
    /// it has by default.
    pub fn from_config(top: &[String], side: &[String], tabs: Bar) -> Self {
        if top.is_empty() && side.is_empty() {
            return Self::default_for(tabs);
        }
        let mut seen = Vec::new();
        let mut take = |ids: &[String]| -> Vec<Group> {
            let mut out = Vec::new();
            for g in ids.iter().filter_map(|s| Group::parse(s)) {
                if !seen.contains(&g) {
                    seen.push(g);
                    out.push(g);
                }
            }
            out
        };
        let mut t = Toolbars {
            top: take(top),
            side: take(side),
        };
        for g in ALL {
            if !t.top.contains(&g) && !t.side.contains(&g) {
                t.list_mut(Self::default_for(tabs).bar_of(g)).push(g);
            }
        }
        t
    }

    /// For `desktop.json`: nothing for the default arrangement, so the
    /// menu placement alone says where the groups are.
    pub fn to_config(&self, tabs: Bar) -> (Vec<String>, Vec<String>) {
        if *self == Self::default_for(tabs) {
            return (Vec::new(), Vec::new());
        }
        let ids = |l: &[Group]| l.iter().map(|g| g.id().to_string()).collect();
        (ids(&self.top), ids(&self.side))
    }

    pub fn list(&self, bar: Bar) -> &[Group] {
        match bar {
            Bar::Top => &self.top,
            Bar::Side => &self.side,
        }
    }

    fn list_mut(&mut self, bar: Bar) -> &mut Vec<Group> {
        match bar {
            Bar::Top => &mut self.top,
            Bar::Side => &mut self.side,
        }
    }

    pub fn bar_of(&self, g: Group) -> Bar {
        if self.side.contains(&g) {
            Bar::Side
        } else {
            Bar::Top
        }
    }

    /// The groups of `bar` before the tabs and after them; without tabs
    /// in that bar, all of them come before.
    pub fn split(&self, bar: Bar) -> (Vec<Group>, bool, Vec<Group>) {
        let l = self.list(bar);
        match l.iter().position(|g| *g == Group::Tabs) {
            Some(i) => (l[..i].to_vec(), true, l[i + 1..].to_vec()),
            None => (l.to_vec(), false, Vec::new()),
        }
    }

    /// Put `g` in `bar` before the group now at `index` there (counted
    /// with `g` still in place; past the end puts it last). Returns
    /// whether anything changed.
    pub fn move_to(&mut self, g: Group, bar: Bar, index: usize) -> bool {
        let before = self.clone();
        let mut index = index.min(self.list(bar).len());
        if let Some(i) = self.list(bar).iter().position(|x| *x == g)
            && i < index
        {
            index -= 1;
        }
        self.top.retain(|x| *x != g);
        self.side.retain(|x| *x != g);
        let l = self.list_mut(bar);
        let index = index.min(l.len());
        l.insert(index, g);
        *self != before
    }
}

/// The width of a block of groups (widths `w`, `gap` apart) laid out in
/// at most `rows` rows: the narrowest that fits them, never narrower than
/// the widest group. One row when nothing narrower fits.
pub fn pack_width(w: &[f32], gap: f32, rows: usize) -> f32 {
    let total = w.iter().sum::<f32>() + gap * w.len().saturating_sub(1) as f32;
    let widest = w.iter().copied().fold(0.0, f32::max);
    let rows_at = |width: f32| {
        let (mut n, mut used) = (1, 0.0);
        for &x in w {
            if used > 0.0 && used + gap + x > width + 0.5 {
                n += 1;
                used = x;
            } else {
                used += if used > 0.0 { gap + x } else { x };
            }
        }
        n
    };
    // The candidates are the widths of the first groups together.
    let mut acc = 0.0;
    for (i, &x) in w.iter().enumerate() {
        acc += if i > 0 { gap + x } else { x };
        if acc >= widest && rows_at(acc) <= rows.max(1) {
            return acc;
        }
    }
    total
}

/// The groups (widths `w`, `gap` apart) on each row of a block `width`
/// wide, as index ranges: a row takes groups while they fit, and always
/// at least one.
pub fn rows(w: &[f32], gap: f32, width: f32) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let (mut start, mut used) = (0, 0.0);
    for (i, &x) in w.iter().enumerate() {
        if i > start && used + gap + x > width + 0.5 {
            out.push(start..i);
            start = i;
            used = x;
        } else {
            used += if i > start { gap + x } else { x };
        }
    }
    if start < w.len() {
        out.push(start..w.len());
    }
    out
}

/// Where a group dropped at `pos` along a bar goes: the index of the
/// first group whose middle is past `pos` (`spans` are each group's
/// start and end along the bar, in order).
pub fn drop_index(spans: &[(f32, f32)], pos: f32) -> usize {
    spans
        .iter()
        .position(|(a, b)| pos < (a + b) / 2.0)
        .unwrap_or(spans.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(l: &[Group]) -> Vec<&'static str> {
        l.iter().map(|g| g.id()).collect()
    }

    #[test]
    fn nothing_kept_gives_the_default_arrangement() {
        let t = Toolbars::from_config(&[], &[], Bar::Side);
        assert_eq!(t, Toolbars::default());
        assert_eq!(ids(&t.top), ["intercept", "held", "nav"]);
        assert_eq!(ids(&t.side), ["tabs", "status"]);
        let on_top = Toolbars::from_config(&[], &[], Bar::Top);
        assert!(on_top.side.is_empty());
        assert_eq!(on_top.to_config(Bar::Top), (vec![], vec![]));
        assert_eq!(t.to_config(Bar::Side), (vec![], vec![]));
    }

    #[test]
    fn kept_bars_are_read_back_and_missing_groups_added() {
        let top = vec!["tabs".into(), "bogus".into(), "tabs".into()];
        let side = vec!["status".into(), "nav".into()];
        let t = Toolbars::from_config(&top, &side, Bar::Top);
        assert_eq!(ids(&t.top), ["tabs", "intercept", "held"]);
        assert_eq!(ids(&t.side), ["status", "nav"]);
        let (a, b) = t.to_config(Bar::Top);
        assert_eq!(Toolbars::from_config(&a, &b, Bar::Top), t);
    }

    #[test]
    fn groups_move_within_and_between_bars() {
        let mut t = Toolbars::default_for(Bar::Top);
        assert_eq!(ids(&t.top), ["intercept", "held", "nav", "status", "tabs"]);
        // Status before the Intercept switch.
        assert!(t.move_to(Group::Status, Bar::Top, 0));
        assert_eq!(ids(&t.top), ["status", "intercept", "held", "nav", "tabs"]);
        // Intercept after Nav: index counted with it still in place.
        assert!(t.move_to(Group::Intercept, Bar::Top, 4));
        assert_eq!(ids(&t.top), ["status", "held", "nav", "intercept", "tabs"]);
        // Dropping a group where it is changes nothing.
        assert!(!t.move_to(Group::Held, Bar::Top, 1));
        assert!(!t.move_to(Group::Held, Bar::Top, 2));
        // The tabs to the sidebar, which was empty.
        assert!(t.move_to(Group::Tabs, Bar::Side, 0));
        assert_eq!(ids(&t.side), ["tabs"]);
        assert_eq!(t.bar_of(Group::Tabs), Bar::Side);
        assert!(!t.split(Bar::Top).1);
        let (before, tabs, after) = t.split(Bar::Side);
        assert!(before.is_empty() && tabs && after.is_empty());
    }

    #[test]
    fn blocks_pack_into_two_rows_when_they_can() {
        // Intercept, Forward/Drop, Back/Forward, then the status: the
        // first three on a row, the status under them.
        assert_eq!(pack_width(&[110.0, 160.0, 70.0, 220.0], 0.0, 2), 340.0);
        // One wide group: its width.
        assert_eq!(pack_width(&[300.0], 8.0, 2), 300.0);
        // One row asked: all of them.
        assert_eq!(pack_width(&[10.0, 20.0], 5.0, 1), 35.0);
        assert_eq!(pack_width(&[], 5.0, 2), 0.0);
    }

    #[test]
    fn rows_take_groups_while_they_fit() {
        let w = [110.0, 160.0, 70.0, 220.0];
        assert_eq!(rows(&w, 0.0, 340.0), vec![0..3, 3..4]);
        assert_eq!(rows(&w, 0.0, 100.0), vec![0..1, 1..2, 2..3, 3..4]);
        assert_eq!(rows(&w, 0.0, 1000.0), vec![0..4]);
        assert!(rows(&[], 0.0, 10.0).is_empty());
    }

    #[test]
    fn drops_land_before_the_group_whose_middle_is_past() {
        let spans = [(0.0, 10.0), (12.0, 30.0), (32.0, 40.0)];
        assert_eq!(drop_index(&spans, -5.0), 0);
        assert_eq!(drop_index(&spans, 6.0), 1);
        assert_eq!(drop_index(&spans, 25.0), 2);
        assert_eq!(drop_index(&spans, 99.0), 3);
    }
}
