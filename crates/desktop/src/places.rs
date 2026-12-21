//! Back and forward between the places the user visited (views and their
//! panes), like a web browser's history. Window-free and tested; the app
//! decides what a place is and draws the buttons.
//!
//! The app reports the place on screen once per frame with [`Places::visit`];
//! a change pushes the previous place on the back list and clears the
//! forward list. [`Places::back`] and [`Places::forward`] move along the
//! lists and return the place to show, which the next `visit` then sees as
//! the current place, not as a new visit.

/// How many places each list keeps.
pub const MAX_PLACES: usize = 50;

#[derive(Debug, Clone)]
pub struct Places<T> {
    current: Option<T>,
    /// Oldest first: the last one is where Back goes.
    back: Vec<T>,
    /// Furthest first: the last one is where Forward goes.
    forward: Vec<T>,
}

impl<T> Default for Places<T> {
    fn default() -> Self {
        Self {
            current: None,
            back: Vec::new(),
            forward: Vec::new(),
        }
    }
}

impl<T: Clone + PartialEq> Places<T> {
    /// The place on screen now. A place other than the current one is a
    /// new visit.
    pub fn visit(&mut self, place: T) {
        match &self.current {
            Some(c) if *c == place => {}
            Some(_) => {
                let prev = self.current.replace(place).expect("current");
                self.back.push(prev);
                if self.back.len() > MAX_PLACES {
                    self.back.remove(0);
                }
                self.forward.clear();
            }
            None => self.current = Some(place),
        }
    }

    /// Go back `steps` places (1 = the previous one); the place to show.
    pub fn back(&mut self, steps: usize) -> Option<T> {
        if steps == 0 || steps > self.back.len() {
            return None;
        }
        for _ in 0..steps {
            let to = self.back.pop()?;
            if let Some(cur) = self.current.replace(to) {
                self.forward.push(cur);
            }
        }
        self.current.clone()
    }

    /// Go forward `steps` places (1 = the next one); the place to show.
    pub fn forward(&mut self, steps: usize) -> Option<T> {
        if steps == 0 || steps > self.forward.len() {
            return None;
        }
        for _ in 0..steps {
            let to = self.forward.pop()?;
            if let Some(cur) = self.current.replace(to) {
                self.back.push(cur);
            }
        }
        self.current.clone()
    }

    /// Where Back goes, nearest first.
    pub fn back_list(&self) -> impl Iterator<Item = &T> {
        self.back.iter().rev()
    }

    /// Where Forward goes, nearest first.
    pub fn forward_list(&self) -> impl Iterator<Item = &T> {
        self.forward.iter().rev()
    }

    pub fn can_back(&self) -> bool {
        !self.back.is_empty()
    }

    pub fn can_forward(&self) -> bool {
        !self.forward.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(p: &mut Places<&'static str>, to: &[&'static str]) {
        for t in to {
            p.visit(t);
        }
    }

    #[test]
    fn back_and_forward_like_a_browser() {
        let mut p = Places::default();
        assert!(!p.can_back());
        walk(&mut p, &["history", "history", "replay", "findings"]);
        assert_eq!(
            p.back_list().copied().collect::<Vec<_>>(),
            ["replay", "history"]
        );
        assert_eq!(p.back(1), Some("replay"));
        // Seeing the place we went back to is not a new visit.
        p.visit("replay");
        assert!(p.can_forward());
        assert_eq!(p.back(1), Some("history"));
        assert!(!p.can_back());
        assert_eq!(p.back(1), None);
        assert_eq!(p.forward(2), Some("findings"));
        assert!(!p.can_forward());
        assert_eq!(
            p.back_list().copied().collect::<Vec<_>>(),
            ["replay", "history"]
        );
    }

    #[test]
    fn a_new_visit_drops_the_forward_list() {
        let mut p = Places::default();
        walk(&mut p, &["a", "b", "c"]);
        p.back(2);
        p.visit("d");
        assert!(!p.can_forward());
        assert_eq!(p.back_list().copied().collect::<Vec<_>>(), ["a"]);
        assert_eq!(p.forward(1), None);
    }

    #[test]
    fn jumps_several_places_and_lists_are_bounded() {
        let mut p = Places::default();
        for i in 0..(MAX_PLACES + 10) {
            p.visit(i);
        }
        assert_eq!(p.back_list().count(), MAX_PLACES);
        assert_eq!(p.back(3), Some(MAX_PLACES + 6));
        assert_eq!(
            p.forward_list().copied().collect::<Vec<_>>(),
            [MAX_PLACES + 7, MAX_PLACES + 8, MAX_PLACES + 9]
        );
        assert_eq!(p.back(MAX_PLACES), None);
    }
}
