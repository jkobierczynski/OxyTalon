//! Maven versions, as `ComparableVersion` of Maven 3.9 orders them.

use std::cmp::Ordering;

use super::number;

/// Deepest nesting read; every dash and every change between digits and
/// letters nests one level.
const MAX_DEPTH: usize = 48;

#[derive(Debug, Clone)]
pub(super) struct Maven {
    root: Vec<Item>,
}

#[derive(Debug, Clone)]
enum Item {
    Number(u128),
    Qualifier(Qualifier),
    List(Vec<Item>),
}

/// Known qualifiers by rank, then the unknown ones by name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Qualifier(u8, String);

const RELEASE: u8 = 5;

/// Maven itself reads any text as a version; one that does not start with a
/// digit is left out here, because its place says nothing.
pub(super) fn parse(s: &str) -> Option<Maven> {
    if !s.starts_with(|c: char| c.is_ascii_digit()) || s.contains([' ', '$', '%', '{', ',']) {
        return None;
    }
    let s = s.to_ascii_lowercase();
    // The lists still open, outermost first.
    let mut open: Vec<Vec<Item>> = vec![Vec::new()];
    let mut digits = false;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        if c == '.' || c == '-' {
            let item = if i == start {
                Item::Number(0)
            } else {
                item(&s[start..i], digits, false)?
            };
            open.last_mut()?.push(item);
            start = i + 1;
            if c == '-' {
                open.push(Vec::new());
            }
        } else if c.is_ascii_digit() {
            if !digits && i > start {
                if !open.last()?.is_empty() {
                    open.push(Vec::new());
                }
                open.last_mut()?.push(item(&s[start..i], false, true)?);
                start = i;
                open.push(Vec::new());
            }
            digits = true;
        } else {
            if digits && i > start {
                open.last_mut()?.push(item(&s[start..i], true, false)?);
                start = i;
                open.push(Vec::new());
            }
            digits = false;
        }
        if open.len() > MAX_DEPTH {
            return None;
        }
    }
    if s.len() > start {
        if !digits && !open.last()?.is_empty() {
            open.push(Vec::new());
        }
        open.last_mut()?.push(item(&s[start..], digits, false)?);
    }
    let mut inner = normalized(open.pop()?);
    while let Some(mut outer) = open.pop() {
        outer.push(Item::List(inner));
        inner = normalized(outer);
    }
    Some(Maven { root: inner })
}

fn item(s: &str, digits: bool, before_digit: bool) -> Option<Item> {
    if digits {
        return Some(Item::Number(number(s)?));
    }
    let rank = match s {
        "a" if before_digit => 0,
        "b" if before_digit => 1,
        "m" if before_digit => 2,
        "alpha" => 0,
        "beta" => 1,
        "milestone" => 2,
        "rc" | "cr" => 3,
        "snapshot" => 4,
        "ga" | "final" | "release" => RELEASE,
        "sp" => 6,
        _ => return Some(Item::Qualifier(Qualifier(7, s.to_owned()))),
    };
    Some(Item::Qualifier(Qualifier(rank, String::new())))
}

/// Takes out the empty items that end the list or come before a list.
fn normalized(mut items: Vec<Item>) -> Vec<Item> {
    for i in (0..items.len()).rev() {
        let null = match &items[i] {
            Item::Number(n) => *n == 0,
            Item::Qualifier(q) => q.0 == RELEASE,
            Item::List(l) => l.is_empty(),
        };
        if null {
            items.remove(i);
        } else if !matches!(items[i], Item::List(_)) {
            break;
        }
    }
    items
}

impl Maven {
    pub(super) fn cmp(&self, o: &Maven) -> Ordering {
        lists(&self.root, &o.root)
    }
}

fn lists(a: &[Item], b: &[Item]) -> Ordering {
    (0..a.len().max(b.len()))
        .map(|i| match (a.get(i), b.get(i)) {
            (Some(x), Some(y)) => items(x, y),
            (Some(x), None) => to_nothing(x),
            (None, Some(y)) => to_nothing(y).reverse(),
            (None, None) => Ordering::Equal,
        })
        .find(|c| c.is_ne())
        .unwrap_or(Ordering::Equal)
}

fn items(a: &Item, b: &Item) -> Ordering {
    let kind = |i: &Item| match i {
        Item::Qualifier(_) => 0,
        Item::List(_) => 1,
        Item::Number(_) => 2,
    };
    match (a, b) {
        (Item::Number(x), Item::Number(y)) => x.cmp(y),
        (Item::Qualifier(x), Item::Qualifier(y)) => x.cmp(y),
        (Item::List(x), Item::List(y)) => lists(x, y),
        _ => kind(a).cmp(&kind(b)),
    }
}

fn to_nothing(i: &Item) -> Ordering {
    match i {
        Item::Number(n) => n.cmp(&0),
        Item::Qualifier(q) => q.0.cmp(&RELEASE),
        Item::List(l) => l
            .iter()
            .map(to_nothing)
            .find(|c| c.is_ne())
            .unwrap_or(Ordering::Equal),
    }
}
