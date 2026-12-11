//! Keyboard navigation in lists: Up and Down move one row, Page Up and Page
//! Down one screen, Home and End to the first and last row. Window-free
//! except for [`read`], so the arithmetic is unit-tested.

use egui::{Key, Modifiers};

/// A navigation key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nav {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
}

impl Nav {
    /// The navigation key for `key`, if it is one.
    pub fn from_key(key: Key) -> Option<Nav> {
        Some(match key {
            Key::ArrowUp => Nav::Up,
            Key::ArrowDown => Nav::Down,
            Key::PageUp => Nav::PageUp,
            Key::PageDown => Nav::PageDown,
            Key::Home => Nav::Home,
            Key::End => Nav::End,
            _ => return None,
        })
    }

    /// The row to select in a list of `len` rows, from the selected row
    /// `pos` (none: nothing selected yet), with `page` rows on screen.
    /// `None` for an empty list. Nothing selected: Up, Down and Home give
    /// the first row, End the last.
    pub fn target(self, pos: Option<usize>, len: usize, page: usize) -> Option<usize> {
        if len == 0 {
            return None;
        }
        let last = len - 1;
        // A screen less one row, so the row at the edge stays in view.
        let page = page.saturating_sub(1).max(1);
        Some(match (self, pos) {
            (Nav::Home, _) => 0,
            (Nav::End, _) => last,
            (Nav::PageDown, None) => page.min(last),
            (_, None) => 0,
            (Nav::Up, Some(p)) => p.saturating_sub(1),
            (Nav::Down, Some(p)) => (p + 1).min(last),
            (Nav::PageUp, Some(p)) => p.saturating_sub(page),
            (Nav::PageDown, Some(p)) => (p + page).min(last),
        })
    }
}

/// The navigation key pressed this frame (without modifiers), taken from
/// the input so nothing else acts on it. Only when no text field has focus:
/// a focused editor keeps its own keys.
pub fn read(ctx: &egui::Context) -> Option<Nav> {
    if ctx.memory(|m| m.focused().is_some()) {
        return None;
    }
    ctx.input_mut(|i| {
        let keys = [
            Key::ArrowUp,
            Key::ArrowDown,
            Key::PageUp,
            Key::PageDown,
            Key::Home,
            Key::End,
        ];
        keys.into_iter()
            .find(|&k| i.consume_key(Modifiers::NONE, k))
            .and_then(Nav::from_key)
    })
}

/// How many rows of `row_h` points fit in `height`, at least one.
pub fn page_rows(height: f32, row_h: f32) -> usize {
    if row_h <= 0.0 || !height.is_finite() {
        return 1;
    }
    ((height / row_h).floor() as usize).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_move_through_a_list() {
        let t = |n: Nav, pos| n.target(pos, 100, 21);
        assert_eq!(t(Nav::Down, Some(5)), Some(6));
        assert_eq!(t(Nav::Up, Some(5)), Some(4));
        assert_eq!(t(Nav::Up, Some(0)), Some(0));
        assert_eq!(t(Nav::Down, Some(99)), Some(99));
        assert_eq!(t(Nav::PageDown, Some(5)), Some(25));
        assert_eq!(t(Nav::PageDown, Some(90)), Some(99));
        assert_eq!(t(Nav::PageUp, Some(25)), Some(5));
        assert_eq!(t(Nav::PageUp, Some(7)), Some(0));
        assert_eq!(t(Nav::Home, Some(50)), Some(0));
        assert_eq!(t(Nav::End, Some(50)), Some(99));
    }

    #[test]
    fn nothing_selected_and_empty_lists() {
        assert_eq!(Nav::Down.target(None, 10, 5), Some(0));
        assert_eq!(Nav::Up.target(None, 10, 5), Some(0));
        assert_eq!(Nav::End.target(None, 10, 5), Some(9));
        assert_eq!(Nav::PageDown.target(None, 10, 5), Some(4));
        assert_eq!(Nav::Home.target(None, 0, 5), None);
        assert_eq!(Nav::End.target(Some(3), 0, 5), None);
        // A page of one row still moves.
        assert_eq!(Nav::PageDown.target(Some(3), 10, 1), Some(4));
        assert_eq!(Nav::PageDown.target(Some(3), 10, 0), Some(4));
    }

    #[test]
    fn keys_map_and_pages_count() {
        assert_eq!(Nav::from_key(Key::PageDown), Some(Nav::PageDown));
        assert_eq!(Nav::from_key(Key::End), Some(Nav::End));
        assert_eq!(Nav::from_key(Key::A), None);
        assert_eq!(page_rows(200.0, 20.0), 10);
        assert_eq!(page_rows(5.0, 20.0), 1);
        assert_eq!(page_rows(200.0, 0.0), 1);
    }
}
