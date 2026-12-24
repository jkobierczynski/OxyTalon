//! The view menu's toolbars (window-free): the groups of controls
//! (Intercept switch, Forward/Drop, Back/Forward, status, tabs) and which
//! bar holds each, in what order. There are two bars, one along the top
//! and a sidebar on the left; each is shown only when it holds a group.
//! Both can have tabs, each its own (`crate::menu`).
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
            Group::Tabs => "Views",
        }
    }
}

/// One of the two bars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bar {
    Top,
    Side,
}

/// Which bar holds each group, in order. Every group is in exactly one,
/// but the tabs: each bar has a list of its own (`crate::menu`), drawn
/// when it has items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolbars {
    pub top: Vec<Group>,
    pub side: Vec<Group>,
}

/// The Intercept switch, Forward/Drop, Back/Forward and the buttons of the
/// views along the top; the views down the side and the status at its foot.
impl Default for Toolbars {
    fn default() -> Self {
        Toolbars {
            top: vec![Group::Intercept, Group::Held, Group::Nav, Group::Tabs],
            side: vec![Group::Tabs, Group::Status],
        }
    }
}

/// Whether `desktop.json` is from before both bars had tabs and has them on
/// top.
pub fn was_row_on_top(c: &crate::config::Config) -> bool {
    let has = |l: &[String]| l.iter().any(|g| g == Group::Tabs.id());
    if c.toolbar_top.is_empty() && c.toolbar_side.is_empty() {
        c.menu_placement == "top"
    } else {
        has(&c.toolbar_top) && !has(&c.toolbar_side)
    }
}

impl Toolbars {
    /// From `desktop.json`: nothing kept means the default arrangement.
    /// Unknown ids and repeats are dropped; a group not named is added to
    /// the bar it has by default.
    pub fn from_config(c: &crate::config::Config) -> Self {
        if c.toolbar_top.is_empty() && c.toolbar_side.is_empty() {
            let mut t = Self::default();
            if was_row_on_top(c) {
                // The status was there too, before the tabs.
                t.move_to(Group::Status, Bar::Top, Some(Group::Tabs));
            }
            return t;
        }
        let mut seen = Vec::new();
        let mut take = |ids: &[String]| -> Vec<Group> {
            let mut out = Vec::new();
            for g in ids.iter().filter_map(|s| Group::parse(s)) {
                if !out.contains(&g) && !seen.contains(&g) {
                    out.push(g);
                }
            }
            seen.extend(out.iter().copied().filter(|g| *g != Group::Tabs));
            out
        };
        let mut t = Toolbars {
            top: take(&c.toolbar_top),
            side: take(&c.toolbar_side),
        };
        for g in ALL {
            if g != Group::Tabs && !t.top.contains(&g) && !t.side.contains(&g) {
                let default = Self::default();
                let bar = if default.side.contains(&g) {
                    Bar::Side
                } else {
                    Bar::Top
                };
                t.list_mut(bar).push(g);
            }
        }
        if !t.top.contains(&Group::Tabs) {
            t.top.push(Group::Tabs);
        }
        if !t.side.contains(&Group::Tabs) {
            t.side.insert(0, Group::Tabs);
        }
        t
    }

    /// Into `desktop.json`: nothing for the default arrangement.
    pub fn store(&self, c: &mut crate::config::Config) {
        let ids = |l: &[Group]| -> Vec<String> {
            if *self == Self::default() {
                return Vec::new();
            }
            l.iter().map(|g| g.id().to_string()).collect()
        };
        c.toolbar_top = ids(&self.top);
        c.toolbar_side = ids(&self.side);
    }

    fn list_mut(&mut self, bar: Bar) -> &mut Vec<Group> {
        match bar {
            Bar::Top => &mut self.top,
            Bar::Side => &mut self.side,
        }
    }

    /// The groups to draw in `bar`: the tabs only when it has any.
    pub fn shown(&self, bar: Bar, tabs: bool) -> Vec<Group> {
        let l = match bar {
            Bar::Top => &self.top,
            Bar::Side => &self.side,
        };
        let drawn = l.iter().copied();
        drawn.filter(|g| tabs || *g != Group::Tabs).collect()
    }

    /// Put `g` in `bar` before the group `before` there, or last. The tabs
    /// only move within a bar (their items go to the other one with
    /// `Menu::move_all`). Returns whether anything changed.
    pub fn move_to(&mut self, g: Group, bar: Bar, before: Option<Group>) -> bool {
        if before == Some(g) {
            return false;
        }
        let old = self.clone();
        if g == Group::Tabs {
            self.list_mut(bar).retain(|x| *x != g);
        } else {
            self.top.retain(|x| *x != g);
            self.side.retain(|x| *x != g);
        }
        let l = self.list_mut(bar);
        let at = before.and_then(|b| l.iter().position(|x| *x == b));
        l.insert(at.unwrap_or(l.len()), g);
        *self != old
    }
}

/// `groups` before the tabs and after them; without tabs, all of them come
/// before.
pub fn split(groups: &[Group]) -> (&[Group], bool, &[Group]) {
    match groups.iter().position(|g| *g == Group::Tabs) {
        Some(i) => (&groups[..i], true, &groups[i + 1..]),
        None => (groups, false, &[]),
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

    fn config(top: &[&str], side: &[&str]) -> crate::config::Config {
        let ids = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
        crate::config::Config {
            toolbar_top: ids(top),
            toolbar_side: ids(side),
            ..Default::default()
        }
    }

    #[test]
    fn nothing_kept_gives_the_default_arrangement() {
        let mut c = config(&[], &[]);
        let t = Toolbars::from_config(&c);
        assert_eq!(t, Toolbars::default());
        assert_eq!(ids(&t.top), ["intercept", "held", "nav", "tabs"]);
        assert_eq!(ids(&t.side), ["tabs", "status"]);
        t.store(&mut c);
        assert_eq!(c, config(&[], &[]));
        // The older row on top: everything there.
        c.menu_placement = "top".into();
        assert!(was_row_on_top(&c));
        let t = Toolbars::from_config(&c);
        assert_eq!(ids(&t.top), ["intercept", "held", "nav", "status", "tabs"]);
        assert!(t.shown(Bar::Side, false).is_empty());
        // Stored, it is no longer one: the items say where they are.
        t.store(&mut c);
        assert!(!was_row_on_top(&c));
        assert_eq!(Toolbars::from_config(&c), t);
    }

    #[test]
    fn kept_bars_are_read_back_and_missing_groups_added() {
        // From before both bars had tabs.
        let mut c = config(&["tabs", "bogus", "tabs"], &["status", "nav"]);
        assert!(was_row_on_top(&c));
        let t = Toolbars::from_config(&c);
        assert_eq!(ids(&t.top), ["tabs", "intercept", "held"]);
        assert_eq!(ids(&t.side), ["tabs", "status", "nav"]);
        t.store(&mut c);
        assert_eq!(Toolbars::from_config(&c), t);
        // A group is in one bar only.
        let c = config(&["nav"], &["intercept", "nav", "tabs", "status"]);
        assert!(!was_row_on_top(&c));
        let t = Toolbars::from_config(&c);
        assert_eq!(ids(&t.top), ["nav", "held", "tabs"]);
        assert_eq!(ids(&t.side), ["intercept", "tabs", "status"]);
    }

    #[test]
    fn groups_move_within_and_between_bars() {
        let mut t = Toolbars::default();
        // The status to the top, before the Intercept switch.
        assert!(t.move_to(Group::Status, Bar::Top, Some(Group::Intercept)));
        assert_eq!(ids(&t.top), ["status", "intercept", "held", "nav", "tabs"]);
        assert_eq!(ids(&t.side), ["tabs"]);
        assert!(t.move_to(Group::Intercept, Bar::Top, Some(Group::Tabs)));
        assert_eq!(ids(&t.top), ["status", "held", "nav", "intercept", "tabs"]);
        // Dropping a group where it is changes nothing.
        assert!(!t.move_to(Group::Held, Bar::Top, Some(Group::Held)));
        assert!(!t.move_to(Group::Held, Bar::Top, Some(Group::Nav)));
        // The tabs move in one bar and stay in the other.
        assert!(t.move_to(Group::Tabs, Bar::Top, Some(Group::Status)));
        assert_eq!(ids(&t.side), ["tabs"]);
        assert!(t.move_to(Group::Nav, Bar::Side, None));
        assert_eq!(ids(&t.side), ["tabs", "nav"]);
        let top = t.shown(Bar::Top, true);
        let (before, tabs, after) = split(&top);
        assert!(before.is_empty() && tabs);
        assert_eq!(ids(after), ["status", "held", "intercept"]);
        // A bar without items draws no tabs.
        let side = t.shown(Bar::Side, false);
        assert_eq!(split(&side), (&[Group::Nav][..], false, &[][..]));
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
