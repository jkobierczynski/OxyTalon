//! The Command Palette's search: which commands match what was typed, in
//! which order, and which commands were used last. Window-free and tested;
//! `app/palette.rs` lists the commands, draws the window and runs them.
//!
//! What is typed is split into words and every word must match. A word
//! matches a command's title at the start of a word best, then inside one,
//! then its other names, then as letters in order (`stmp` finds "Site
//! map"), then its description.

use std::ops::Range;

/// How many commands the recent list remembers.
pub const MAX_RECENT: usize = 20;
/// How many of them are listed first while nothing is typed.
pub const SHOWN_RECENT: usize = 5;

/// What the palette shows of one command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    /// A stable id for the recent list; empty for commands that are about
    /// one thing (a flow number, a job) and not remembered.
    pub id: String,
    pub title: String,
    /// A line about it, searched last.
    pub detail: String,
    /// The detail is only shown, not searched: a flow's URL, so that text
    /// typed to find in History does not run something on that flow.
    pub quiet_detail: bool,
    /// Other names it is found by.
    pub words: String,
    /// Its keyboard shortcut, shown at the right.
    pub keys: String,
}

/// A command that matches, and the parts of its title that do (byte
/// ranges, in order, not overlapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub index: usize,
    pub marks: Vec<Range<usize>>,
}

/// The commands `query` finds, best first. With nothing typed: the ones
/// used last (at most [`SHOWN_RECENT`]), then the rest in their own order.
pub fn search(entries: &[Entry], query: &str, recent: &[String]) -> Vec<Hit> {
    // ASCII case only, so byte positions stay those of the title.
    let query = query.to_ascii_lowercase();
    let words: Vec<&str> = query.split_whitespace().collect();
    let used = |e: &Entry| recent.iter().position(|r| !e.id.is_empty() && *r == e.id);
    if words.is_empty() {
        let mut order: Vec<usize> = (0..entries.len()).collect();
        order.sort_by_key(|&i| {
            used(&entries[i])
                .filter(|&at| at < SHOWN_RECENT)
                .unwrap_or(usize::MAX)
        });
        return order
            .into_iter()
            .map(|index| Hit {
                index,
                marks: Vec::new(),
            })
            .collect();
    }
    let mut hits: Vec<(i32, usize, Hit)> = entries
        .iter()
        .enumerate()
        .filter_map(|(index, e)| {
            let (score, marks) = score(e, &words)?;
            let rank = used(e).unwrap_or(usize::MAX);
            Some((score, rank, Hit { index, marks }))
        })
        .collect();
    // Stable: equal commands keep the order they were listed in.
    hits.sort_by_key(|(score, rank, _)| (std::cmp::Reverse(*score), *rank));
    hits.into_iter().map(|(_, _, h)| h).collect()
}

fn score(e: &Entry, words: &[&str]) -> Option<(i32, Vec<Range<usize>>)> {
    let title = e.title.to_ascii_lowercase();
    let names = e.words.to_ascii_lowercase();
    let detail = e.detail.to_ascii_lowercase();
    let mut total = 0;
    let mut marks: Vec<Range<usize>> = Vec::new();
    for w in words {
        if let Some((at, whole)) = at_word(&title, w) {
            total += 100 + if whole { 20 } else { 0 } + if at == 0 { 10 } else { 0 };
            marks.push(at..at + w.len());
        } else if let Some((_, whole)) = at_word(&names, w) {
            total += 80 + if whole { 15 } else { 0 };
        } else if let Some(at) = title.find(w) {
            total += 60;
            marks.push(at..at + w.len());
        } else if let Some(m) = letters(&title, w) {
            total += 30;
            marks.extend(m);
        } else if !e.quiet_detail && detail.contains(w) {
            total += 10;
        } else {
            return None;
        }
    }
    Some((total, join(marks)))
}

fn starts_word(text: &str, at: usize) -> bool {
    text[..at]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_alphanumeric())
}

/// Where `w` stands at the start of a word of `text`, and whether it is
/// that whole word (a whole word is preferred).
fn at_word(text: &str, w: &str) -> Option<(usize, bool)> {
    let mut first = None;
    for (at, _) in text
        .match_indices(w)
        .filter(|(at, _)| starts_word(text, *at))
    {
        let whole = text[at + w.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if whole {
            return Some((at, true));
        }
        first.get_or_insert((at, false));
    }
    first
}

/// The letters of `w` in order in `text`, the first one at the start of a
/// word. One letter is too little to go by.
fn letters(text: &str, w: &str) -> Option<Vec<Range<usize>>> {
    let mut want = w.chars();
    let first = want.next()?;
    want.clone().next()?;
    let rest: Vec<char> = want.collect();
    text.char_indices()
        .filter(|&(at, c)| c == first && starts_word(text, at))
        .find_map(|(start, _)| {
            let mut marks = Vec::with_capacity(w.len());
            marks.push(start..start + first.len_utf8());
            let mut chars = text[start..].char_indices().skip(1);
            for &c in &rest {
                let (at, _) = chars.find(|&(_, t)| t == c)?;
                marks.push(start + at..start + at + c.len_utf8());
            }
            Some(marks)
        })
}

/// Ranges in order, with overlapping and touching ones joined.
fn join(mut marks: Vec<Range<usize>>) -> Vec<Range<usize>> {
    marks.sort_by_key(|m| m.start);
    let mut out: Vec<Range<usize>> = Vec::new();
    for m in marks {
        match out.last_mut() {
            Some(l) if m.start <= l.end => l.end = l.end.max(m.end),
            _ => out.push(m),
        }
    }
    out
}

/// Put command `id` at the front of the recent list. Returns whether the
/// list changed.
pub fn touch(recent: &mut Vec<String>, id: &str) -> bool {
    if id.is_empty() || recent.first().is_some_and(|r| r == id) {
        return false;
    }
    recent.retain(|r| r != id);
    recent.insert(0, id.to_string());
    recent.truncate(MAX_RECENT);
    true
}

/// A flow number typed as `123` or `#123`.
pub fn flow_number(query: &str) -> Option<i64> {
    let q = query.trim();
    let digits = q.strip_prefix('#').unwrap_or(q);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|n| *n > 0)
}

/// The History filter for what was typed: a flow query as it is
/// (`status>=500`, `host:*.acme.test`), any other text searched for as one
/// phrase. The flag says which: true for a query.
pub fn history_filter(query: &str) -> Option<(String, bool)> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    // FIELD OP value: a field name straight before an operator, and no
    // `://` (a URL is text).
    let name = q.trim_start_matches("NOT ").trim_start_matches('(');
    let field = name
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
        .filter(|&at| at > 0)
        .map(|at| &name[at..]);
    let is_query = field.is_some_and(|rest| {
        [':', '=', '!', '>', '<', '~']
            .iter()
            .any(|c| rest.starts_with(*c))
            && !rest.starts_with("://")
    });
    Some(if is_query {
        (q.to_string(), true)
    } else {
        (crate::history_filter::quote(q), false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, title: &str, words: &str, detail: &str) -> Entry {
        Entry {
            id: id.into(),
            title: title.into(),
            words: words.into(),
            detail: detail.into(),
            ..Entry::default()
        }
    }

    fn sample() -> Vec<Entry> {
        vec![
            entry("history", "Go to History", "", "Every request, live"),
            entry("sitemap", "Go to Site map", "", "Hosts and paths"),
            entry("fuzzer", "Go to Intruder", "fuzzer", "Fuzz and race"),
            entry("replay", "Send flow #7 to Replay", "repeater", ""),
            entry("on", "Turn intercept on", "", "Hold requests"),
        ]
    }

    fn found(query: &str, recent: &[&str]) -> Vec<String> {
        let recent: Vec<String> = recent.iter().map(|r| r.to_string()).collect();
        let e = sample();
        search(&e, query, &recent)
            .into_iter()
            .map(|h| e[h.index].id.clone())
            .collect()
    }

    #[test]
    fn nothing_typed_lists_recent_ones_first() {
        assert_eq!(
            found("  ", &["on", "gone", "sitemap"]),
            ["on", "sitemap", "history", "fuzzer", "replay"]
        );
    }

    #[test]
    fn every_word_must_match_and_titles_win() {
        assert_eq!(found("site", &[]), ["sitemap"]);
        assert_eq!(found("replay send", &[]), ["replay"]);
        assert!(found("site replay", &[]).is_empty());
        // A word's start wins over letters in order (INTrudER).
        assert_eq!(found("INTER", &[]), ["on", "fuzzer"]);
        // Other names, letters in order, then the description.
        assert_eq!(found("repeater", &[]), ["replay"]);
        assert_eq!(found("fuzz", &[]), ["fuzzer"]);
        assert_eq!(found("stmp", &[]), ["sitemap"]);
        assert_eq!(found("request", &[]), ["history", "on"]);
        // A command used before goes first among equals.
        assert_eq!(found("go", &["fuzzer"])[0], "fuzzer");
    }

    #[test]
    fn marks_are_title_ranges() {
        let e = [entry("x", "Žluť: Site map", "", "")];
        let marked = |q: &str| -> Vec<String> {
            search(&e, q, &[])[0]
                .marks
                .iter()
                .map(|m| e[0].title[m.clone()].to_string())
                .collect()
        };
        assert_eq!(marked("map site"), ["Site", "map"]);
        assert_eq!(marked("simp"), ["Si", "m", "p"]);
        assert_eq!(marked("sit site"), ["Site"]);
        assert!(search(&e, "ž", &[]).is_empty());
        assert_eq!(marked("Žluť"), ["Žluť"]);
    }

    #[test]
    fn recent_is_unique_and_bounded() {
        let mut r = Vec::new();
        for i in 0..MAX_RECENT + 5 {
            assert!(touch(&mut r, &format!("c{i}")));
        }
        assert_eq!(r.len(), MAX_RECENT);
        assert!(touch(&mut r, "c20"));
        assert!(!touch(&mut r, "c20"));
        assert!(!touch(&mut r, ""));
        assert_eq!(r[0], "c20");
        assert_eq!(r.iter().filter(|c| *c == "c20").count(), 1);
    }

    #[test]
    fn flow_numbers() {
        assert_eq!(flow_number(" #42 "), Some(42));
        assert_eq!(flow_number("42"), Some(42));
        for no in ["", "#", "0", "4a", "-4", "99999999999999999999"] {
            assert_eq!(flow_number(no), None, "{no}");
        }
    }

    #[test]
    fn typed_text_becomes_a_history_filter_the_daemon_accepts() {
        for (typed, filter, query) in [
            ("status>=500", "status>=500", true),
            ("NOT host:a.test", "NOT host:a.test", true),
            ("resp.body~token x", "resp.body~token x", true),
            ("say \"hi\" (now)", "\"say \\\"hi\\\" (now)\"", false),
            ("https://a.test/x", "\"https://a.test/x\"", false),
            ("AND", "\"AND\"", false),
        ] {
            assert_eq!(
                history_filter(typed),
                Some((filter.to_string(), query)),
                "{typed}"
            );
            oxytalon_store::Query::parse(filter).unwrap();
        }
        assert_eq!(history_filter("  "), None);
    }

    #[test]
    fn a_quiet_detail_is_shown_but_not_searched() {
        let mut e = Entry {
            title: "Send flow #3 to Replay".into(),
            detail: "GET shop.example/api/orders.json".into(),
            ..Entry::default()
        };
        assert_eq!(
            search(std::slice::from_ref(&e), "orders.json", &[]).len(),
            1
        );
        e.quiet_detail = true;
        assert!(search(std::slice::from_ref(&e), "orders.json", &[]).is_empty());
        assert_eq!(search(&[e], "send", &[]).len(), 1);
    }
}
