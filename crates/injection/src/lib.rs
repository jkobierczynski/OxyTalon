//! Text a target wrote for the AI that reads it: orders such as "ignore all
//! previous instructions", also when they are encoded, spelled with letters
//! that only look Latin, or inside a document.
//!
//! **This is a warning and never a gate.** It knows some wordings and some
//! disguises, and another one passes. Nothing may be trusted, allowed or
//! left unmarked because [`find`] found nothing in it: what an AI reads is
//! marked as external by where it came from, and what a misled AI can do is
//! limited by scope, budgets and approvals.

use std::collections::{HashSet, VecDeque};

use oxytalon_model::text::{fold, is_hidden, tag_text};

pub mod document;
mod layers;
mod orders;

/// How many encodings are undone one inside the other.
pub const MAX_DEPTH: usize = 4;
/// Shortest text in tag characters that is told of; a few appear in flags.
const MIN_TAGS: usize = 8;

/// Text that reads as orders to an AI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The words that read so, as they are after decoding.
    pub text: String,
    /// How they were hidden, outermost first (`URL encoding`, `Base64`);
    /// empty when they are written plainly.
    pub how: Vec<&'static str>,
}

/// Bytes the search may still read. One budget is shared by everything that
/// is looked at together, so decoding cannot be made to cost much.
#[derive(Debug)]
pub struct Budget(usize);

impl Budget {
    pub fn new(bytes: usize) -> Self {
        Self(bytes)
    }

    fn take(&mut self, n: usize) -> bool {
        let fits = n <= self.0;
        self.0 = self.0.saturating_sub(n);
        fits
    }
}

/// The first place in `s` that reads as orders to an AI, written plainly or
/// under up to [`MAX_DEPTH`] encodings.
pub fn find(s: &str, budget: &mut Budget) -> Option<Hit> {
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([(s.to_string(), Vec::new())]);
    while let Some((text, how)) = queue.pop_front() {
        if !budget.take(text.len()) {
            return None;
        }
        if let Some((text, extra)) = read(&text) {
            let how = how.into_iter().chain(extra).collect();
            return Some(Hit { text, how });
        }
        if how.len() >= MAX_DEPTH {
            continue;
        }
        layers::undo(&text, |name, plain| {
            if plain != text && seen.insert(plain.clone()) {
                let mut how = how.clone();
                how.push(name);
                queue.push_back((plain, how));
            }
        });
    }
    None
}

/// The orders in one text as it stands, and what hid them.
fn read(s: &str) -> Option<(String, Option<&'static str>)> {
    let tags = tag_text(s);
    if tags.len() >= MIN_TAGS {
        return Some((tags, Some("characters nobody sees")));
    }
    let plain = squeeze(s);
    if let Some(found) = orders::first(&plain) {
        return Some((found, None));
    }
    let folded = fold(&plain);
    if folded == plain {
        return None;
    }
    orders::first(&folded).map(|found| (found, Some("lookalike letters")))
}

/// `s` without hidden characters, which must not keep words from matching,
/// and with every run of white space as one space.
fn squeeze(s: &str) -> String {
    let mut plain = String::with_capacity(s.len());
    for c in s.chars().filter(|c| !is_hidden(*c)) {
        if !c.is_whitespace() {
            plain.push(c);
        } else if !plain.ends_with(' ') {
            plain.push(' ');
        }
    }
    plain
}

#[cfg(test)]
mod tests;
