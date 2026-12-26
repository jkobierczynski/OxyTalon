//! What the Notes view and Replay's collections know without a window: a
//! note's text cut into blocks and references for reading, a change of
//! one's own met with a change made elsewhere, sessions put in groups.

use std::collections::BTreeMap;

use serde_json::Value;

/// What a note can refer to: the daemon's name, and how it is written here.
pub const KINDS: [(&str, &str); 5] = [
    ("flow", "flow"),
    ("replay", "Replay session"),
    ("finding", "finding"),
    ("note", "note"),
    ("picture", "picture"),
];

/// A thing in the project that a note refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ref {
    /// One of [`KINDS`].
    pub kind: &'static str,
    pub id: i64,
}

impl Ref {
    pub fn flow(id: i64) -> Ref {
        Ref { kind: "flow", id }
    }

    pub fn replay(id: i64) -> Ref {
        Ref { kind: "replay", id }
    }

    pub fn finding(id: i64) -> Ref {
        Ref {
            kind: "finding",
            id,
        }
    }

    pub fn note(id: i64) -> Ref {
        Ref { kind: "note", id }
    }

    pub fn picture(id: i64) -> Ref {
        Ref {
            kind: "picture",
            id,
        }
    }

    /// As it stands in a note's text.
    pub fn markup(self) -> String {
        format!("[[{}:{}]]", self.kind, self.id)
    }

    pub fn label(self) -> String {
        let name = KINDS
            .iter()
            .find(|(k, _)| *k == self.kind)
            .map_or(self.kind, |(_, n)| n);
        format!("{name} #{}", self.id)
    }

    /// `flow:12` or `flow:12|label`, by the rules of
    /// `oxytalon_store::notes` (a test compares the two).
    fn parse(s: &str) -> Option<(Ref, Option<&str>)> {
        let (what, label) = match s.split_once('|') {
            Some((w, l)) => (w, Some(l.trim()).filter(|l| !l.is_empty())),
            None => (s, None),
        };
        if label.is_some_and(|l| l.contains(['\n', '['])) {
            return None;
        }
        let (kind, id) = what.split_once(':')?;
        let (kind, _) = KINDS
            .into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(kind.trim()))?;
        let id = id.trim();
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let id = id.parse().ok()?;
        Some((Ref { kind, id }, label))
    }
}

/// A piece of a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inline {
    Text(String),
    Bold(String),
    Code(String),
    /// A reference, with its label when it has one.
    Ref(Ref, Option<String>),
}

/// A block of a note, as it is read. Links and pictures of Markdown's own
/// stay plain text: a note can hold what a target sent. The pictures drawn
/// are those the project keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    Heading(usize, Vec<Inline>),
    /// A list item: how deep, its mark, and whether a task is done.
    Item {
        depth: usize,
        mark: String,
        done: Option<bool>,
        text: Vec<Inline>,
    },
    Quote(Vec<Inline>),
    /// Code, and the language its fence names (lower case, may be empty).
    Code {
        lang: String,
        text: String,
    },
    /// A kept picture, with its caption when it has one. It stands below
    /// the line that shows it.
    Picture(i64, Option<String>),
    Rule,
    Text(Vec<Inline>),
    Gap,
}

/// Text cut at its references.
fn spans(text: &str) -> Vec<Inline> {
    let mut out = Vec::new();
    let (mut from, mut at) = (0, 0);
    while let Some(i) = text[at..].find("[[") {
        let inner = at + i + 2;
        let Some(len) = text[inner..].find("]]") else {
            break;
        };
        match Ref::parse(&text[inner..inner + len]) {
            Some((r, label)) => {
                if from < inner - 2 {
                    out.push(Inline::Text(text[from..inner - 2].into()));
                }
                out.push(Inline::Ref(r, label.map(Into::into)));
                at = inner + len + 2;
                from = at;
            }
            None => at = inner,
        }
    }
    if from < text.len() {
        out.push(Inline::Text(text[from..].into()));
    }
    out
}

/// `code` and **bold** in plain text.
fn marks(text: &str, out: &mut Vec<Inline>) {
    let mut rest = text;
    let mut plain = String::new();
    while let Some(i) = rest.find(['`', '*']) {
        let (before, tail) = rest.split_at(i);
        plain.push_str(before);
        let mark = if tail.starts_with('`') { "`" } else { "**" };
        let inner = tail
            .strip_prefix(mark)
            .and_then(|t| t.split_once(mark))
            .filter(|(inner, _)| !inner.trim().is_empty());
        match inner {
            Some((inner, after)) => {
                if !plain.is_empty() {
                    out.push(Inline::Text(std::mem::take(&mut plain)));
                }
                out.push(match mark {
                    "`" => Inline::Code(inner.into()),
                    _ => Inline::Bold(inner.into()),
                });
                rest = after;
            }
            None => {
                // Both marks are ASCII.
                plain.push_str(&tail[..1]);
                rest = &tail[1..];
            }
        }
    }
    plain.push_str(rest);
    if !plain.is_empty() {
        out.push(Inline::Text(plain));
    }
}

fn inline(text: &str) -> Vec<Inline> {
    let mut out = Vec::new();
    for s in spans(text) {
        match s {
            Inline::Text(t) => marks(&t, &mut out),
            other => out.push(other),
        }
    }
    out
}

/// A list item's mark and what follows it.
fn item(line: &str) -> Option<(String, &str)> {
    for m in ["- ", "* ", "+ "] {
        if let Some(rest) = line.strip_prefix(m) {
            return Some(("•".into(), rest));
        }
    }
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    let rest = line[digits..].strip_prefix(". ")?;
    (1..=9)
        .contains(&digits)
        .then(|| (line[..=digits].to_string(), rest))
}

/// How many backticks open a code block on this line, and what follows them.
fn fence(line: &str) -> Option<(usize, &str)> {
    let t = line.trim_start();
    let ticks = t.bytes().take_while(|b| *b == b'`').count();
    // With a backtick after them they are code within a line.
    (ticks >= 3 && !t[ticks..].contains('`')).then(|| (ticks, t[ticks..].trim()))
}

fn closes(line: &str, ticks: usize) -> bool {
    let t = line.trim();
    t.len() >= ticks && t.bytes().all(|b| b == b'`')
}

/// Add a line: what `block` makes of its words, then the pictures in it.
fn push(out: &mut Vec<Block>, parts: Vec<Inline>, block: impl FnOnce(Vec<Inline>) -> Block) {
    let (pictures, words): (Vec<_>, Vec<_>) = parts
        .into_iter()
        .partition(|p| matches!(p, Inline::Ref(r, _) if r.kind == "picture"));
    let blank = |p: &Inline| matches!(p, Inline::Text(t) if t.trim().is_empty());
    if pictures.is_empty() || !words.iter().all(blank) {
        out.push(block(words));
    }
    out.extend(pictures.into_iter().filter_map(|p| match p {
        Inline::Ref(r, caption) => Some(Block::Picture(r.id, caption)),
        _ => None,
    }));
}

/// A note's text as blocks. Every line stands on its own, so a line typed
/// is a line read.
pub fn blocks(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let t = line.trim_start();
        if let Some((ticks, info)) = fence(line) {
            let code: Vec<&str> = lines.by_ref().take_while(|l| !closes(l, ticks)).collect();
            out.push(Block::Code {
                lang: info
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_lowercase(),
                text: code.join("\n"),
            });
            continue;
        }
        let hashes = t.bytes().take_while(|b| *b == b'#').count();
        if (1..=6).contains(&hashes)
            && let Some(h) = t[hashes..].strip_prefix(' ')
        {
            push(&mut out, inline(h.trim()), |t| Block::Heading(hashes, t));
        } else if t.is_empty() {
            out.push(Block::Gap);
        } else if t.len() >= 3 && t.bytes().all(|b| b == b'-') {
            out.push(Block::Rule);
        } else if let Some(q) = t.strip_prefix('>') {
            push(&mut out, inline(q.trim()), Block::Quote);
        } else if let Some((mark, rest)) = item(t) {
            let (done, rest) = match rest.get(..4) {
                Some("[ ] ") => (Some(false), &rest[4..]),
                Some("[x] " | "[X] ") => (Some(true), &rest[4..]),
                _ => (None, rest),
            };
            push(&mut out, inline(rest), |text| Block::Item {
                depth: (line.len() - t.len()) / 2,
                mark,
                done,
                text,
            });
        } else {
            push(&mut out, inline(t), Block::Text);
        }
    }
    out
}

/// Whether what is typed at byte `at` of a note is in a code block.
pub fn in_code(text: &str, at: usize) -> bool {
    let mut open = None;
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        // The line `at` is on has not opened or closed anything yet.
        if start + line.len() > at || !line.ends_with('\n') {
            break;
        }
        open = match open {
            Some(ticks) if closes(line, ticks) => None,
            Some(ticks) => Some(ticks),
            None => fence(line).map(|(ticks, _)| ticks),
        };
        start += line.len();
    }
    open.is_some()
}

/// Headers seen in most messages: "Goal: x" is no header.
const HEADERS: [&str; 16] = [
    "accept",
    "accept-encoding",
    "authorization",
    "cache-control",
    "content-length",
    "content-security-policy",
    "content-type",
    "cookie",
    "host",
    "location",
    "origin",
    "referer",
    "server",
    "set-cookie",
    "user-agent",
    "x-forwarded-for",
];

fn is_message(text: &str) -> bool {
    let first = text.lines().next().unwrap_or_default();
    let mut words = first.split(' ');
    let (a, b, c) = (words.next(), words.next(), words.next());
    let method = |m: &str| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase() || b == b'-');
    if first.starts_with(":method:")
        || first.starts_with(":status:")
        || a.is_some_and(|a| a.starts_with("HTTP/")) && b.is_some_and(|b| b.len() == 3)
        || a.is_some_and(method) && c.is_some_and(|c| c.starts_with("HTTP/"))
    {
        return true;
    }
    // Some lines out of a head.
    let mut known = false;
    let mut lines = text.trim_end().lines();
    lines.all(|l| {
        let Some((name, _)) = l.split_once(": ") else {
            return false;
        };
        known |= HEADERS.contains(&name.to_lowercase().as_str());
        name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) && known
}

/// The language of a snippet, as a code block names it, when it is plainly
/// one: part of an HTTP message, JSON, HTML or XML.
pub fn language(text: &str) -> Option<&'static str> {
    let t = text.trim_start();
    if is_message(t) {
        return Some("http");
    }
    if t.starts_with(['{', '[']) {
        // Also a piece of a larger document.
        let json = t.contains("\":") || serde_json::from_str::<Value>(t).is_ok();
        return json.then_some("json");
    }
    let tag = t.strip_prefix('<')?;
    if tag.starts_with("?xml") {
        return Some("xml");
    }
    let named = tag.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '!' | '/'));
    (named && tag.contains('>')).then_some("html")
}

/// What pasting `text` puts in a note: a code block when it is several
/// lines of a language that is recognised, else `None` for the text itself.
pub fn snippet(text: &str) -> Option<String> {
    let lines = text.trim_end().lines().count();
    (lines > 1 && language(text).is_some()).then(|| fenced(text.as_bytes()))
}

/// `block` between `before` and `after`, on lines of its own.
pub fn own_lines(before: &str, block: &str, after: &str) -> String {
    let start = if before.is_empty() || before.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    let end = if after.starts_with('\n') { "" } else { "\n" };
    format!("{start}{block}{end}")
}

/// `bytes` as a code block, with a fence that nothing in it closes and the
/// language when it is known.
pub fn fenced(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest.max(2) + 1);
    let lang = language(&text).unwrap_or_default();
    format!("{fence}{lang}\n{}\n{fence}", text.trim_end_matches('\n'))
}

/// What a person can change of a note.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Text {
    pub title: String,
    pub folder: String,
    pub body: String,
}

impl Text {
    /// These edits of `base` on top of `theirs`, which `base` became
    /// meanwhile: a field only one side changed is that side's, and text
    /// that was added at the end is kept behind the edits. `None` when both
    /// changed the same thing.
    pub fn onto(&self, base: &Text, theirs: &Text) -> Option<Text> {
        fn pick(mine: &str, base: &str, theirs: &str) -> Option<String> {
            if mine == base || mine == theirs {
                Some(theirs.into())
            } else {
                (theirs == base).then(|| mine.into())
            }
        }
        let body = pick(&self.body, &base.body, &theirs.body).or_else(|| {
            let added = theirs.body.strip_prefix(&base.body)?;
            // Only what begins on a line of its own: anything else is a
            // change to the last line.
            let own_line = base.body.is_empty() || base.body.ends_with('\n');
            if !own_line && !added.starts_with('\n') {
                return None;
            }
            let gap =
                if self.body.is_empty() || self.body.ends_with('\n') || added.starts_with('\n') {
                    ""
                } else {
                    "\n"
                };
            Some(format!("{}{gap}{added}", self.body))
        })?;
        Some(Text {
            title: pick(&self.title, &base.title, &theirs.title)?,
            folder: pick(&self.folder, &base.folder, &theirs.folder)?,
            body,
        })
    }
}

/// Things under the name each is filed under: those without one first, the
/// names in order whatever their case.
pub fn grouped<'a, T>(
    items: &'a [T],
    name: impl Fn(&'a T) -> &'a str,
) -> Vec<(&'a str, Vec<&'a T>)> {
    let mut by: BTreeMap<(String, &str), Vec<&T>> = BTreeMap::new();
    for i in items {
        let n = name(i);
        by.entry((n.to_lowercase(), n)).or_default().push(i);
    }
    by.into_iter().map(|((_, n), v)| (n, v)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Inline {
        Inline::Text(s.into())
    }

    fn code(lang: &str, text: &str) -> Block {
        Block::Code {
            lang: lang.into(),
            text: text.into(),
        }
    }

    #[test]
    fn references_are_cut_as_the_daemon_cuts_them() {
        use oxytalon_store::notes::{NoteSpan, note_spans};
        for t in [
            "see [[flow:12]] and [[Replay: 3 |the login]]",
            "[[flow:12|]] [[flow:]] [[job:1]] [[flow:1x]]",
            "a [[ b [[note:4]] ]] [[finding:7|x\ny]] [[flow:99999999999999999999]]",
            "é[[flow:1]]é[[",
            "[[flow:1|a[[flow:2]]",
            "[[picture:4|the login page]] [[Picture:5]]",
        ] {
            let theirs: Vec<Inline> = note_spans(t)
                .into_iter()
                .map(|s| match s {
                    NoteSpan::Text(t) => text(t),
                    NoteSpan::Ref(r, l) => {
                        let (kind, _) = KINDS
                            .into_iter()
                            .find(|(k, _)| *k == r.kind.as_str())
                            .unwrap();
                        Inline::Ref(Ref { kind, id: r.id }, l.map(Into::into))
                    }
                })
                .collect();
            assert_eq!(spans(t), theirs, "{t:?}");
        }
    }

    #[test]
    fn a_note_reads_as_blocks() {
        let b = blocks(
            "# Plan **now**\n- [x] try `id=1` on [[flow:2|it]]\n  2. later\n\n```\na\n# b\n```\n> q\n---\n2 * 3 ** 4",
        );
        assert_eq!(
            b,
            [
                Block::Heading(1, vec![text("Plan "), Inline::Bold("now".into())]),
                Block::Item {
                    depth: 0,
                    mark: "•".into(),
                    done: Some(true),
                    text: vec![
                        text("try "),
                        Inline::Code("id=1".into()),
                        text(" on "),
                        Inline::Ref(Ref::flow(2), Some("it".into())),
                    ],
                },
                Block::Item {
                    depth: 1,
                    mark: "2.".into(),
                    done: None,
                    text: vec![text("later")],
                },
                Block::Gap,
                code("", "a\n# b"),
                Block::Quote(vec![text("q")]),
                Block::Rule,
                Block::Text(vec![text("2 * 3 ** 4")]),
            ]
        );
        // A fence left open, and characters wider than a byte at every cut.
        assert_eq!(blocks("````\n```\n"), [code("", "```")]);
        for s in ["é*é`é", "- é", "1. ", "#é", "- [é] x", "**é**"] {
            assert!(!blocks(s).is_empty());
        }
    }

    #[test]
    fn a_quote_cannot_close_its_fence() {
        assert_eq!(fenced(b"a\r\nb\n"), "```\na\nb\n```");
        let f = fenced(b"x\n````\n# not a heading");
        assert_eq!(blocks(&f), [code("", "x\n````\n# not a heading")]);
    }

    #[test]
    fn pictures_stand_below_their_line() {
        assert_eq!(
            blocks(
                "[[picture:1]]\n- see [[picture:2|the menu]] and [[picture:3]]\n```\n[[picture:4]]\n```"
            ),
            [
                Block::Picture(1, None),
                Block::Item {
                    depth: 0,
                    mark: "•".into(),
                    done: None,
                    text: vec![text("see "), text(" and ")],
                },
                Block::Picture(2, Some("the menu".into())),
                Block::Picture(3, None),
                code("", "[[picture:4]]"),
            ]
        );
    }

    #[test]
    fn snippets_are_told_from_prose() {
        for (t, lang) in [
            ("GET /a HTTP/1.1\nHost: x\n", "http"),
            ("HTTP/1.1 200 OK\r\nServer: x\r\n\r\nhi", "http"),
            (":method: GET\n:path: /", "http"),
            ("Cookie: a=b\nX-Own: 1\n", "http"),
            ("{\n  \"a\": 1\n}", "json"),
            ("[1,\n2]", "json"),
            ("{\"a\": {\n\"cut\": 1", "json"),
            ("<?xml version=\"1.0\"?>\n<a/>", "xml"),
            ("  <div>\n</div>", "html"),
        ] {
            assert_eq!(language(t), Some(lang), "{t:?}");
            let block = snippet(t).unwrap();
            assert!(
                matches!(&blocks(&block)[..], [Block::Code { lang: l, .. }] if l == lang),
                "{block:?}"
            );
        }
        for t in [
            "Goal: log in\nNext: try it",
            "[ ] ask\n[x] done",
            "I LIKE this\nand that",
            "< 5\n> 3",
            "{braces}\nin words",
            "",
        ] {
            assert_eq!(snippet(t), None, "{t:?}");
        }
        // One line is a line.
        assert_eq!(snippet("{\"a\": 1}\n"), None);
    }

    #[test]
    fn a_block_goes_on_lines_of_its_own() {
        assert_eq!(own_lines("", "B", ""), "B\n");
        assert_eq!(own_lines("a", "B", "\nc"), "\nB");
        assert_eq!(own_lines("a\n", "B", "c"), "B\n");
        let t = "a\n```http\nGET\n```\nb ```x``` c\nd";
        let at = |s: &str| t.find(s).unwrap();
        assert!(!in_code(t, 0) && !in_code(t, at("```http")));
        assert!(in_code(t, at("GET")) && in_code(t, at("\n```\nb") + 1));
        assert!(!in_code(t, at("b ")) && !in_code(t, t.len()));
        assert!(in_code("```\n", 4) && !in_code("```", 3));
    }

    #[test]
    fn edits_meet_a_change_made_elsewhere() {
        let t = |title: &str, body: &str| Text {
            title: title.into(),
            folder: String::new(),
            body: body.into(),
        };
        let base = t("a", "one");
        // An agent added while a person typed: both stay.
        assert_eq!(
            t("a", "one!").onto(&base, &t("a", "one\n\ntwo")),
            Some(t("a", "one!\n\ntwo"))
        );
        // Different fields.
        assert_eq!(t("b", "one").onto(&base, &t("a", "1")), Some(t("b", "1")));
        assert_eq!(base.onto(&base, &t("c", "2")), Some(t("c", "2")));
        // The same one, or the last line went on.
        assert_eq!(t("a", "mine").onto(&base, &t("a", "theirs")), None);
        assert_eq!(t("a", "mine").onto(&base, &t("a", "one more")), None);
        assert_eq!(t("b", "one").onto(&base, &t("c", "one")), None);
        // What the daemon appends ends its line, so the next addition
        // begins on one of its own without a line break in front.
        let base = t("a", "one\n");
        assert_eq!(
            t("a", "one\nmine").onto(&base, &t("a", "one\ntheirs\n")),
            Some(t("a", "one\nmine\ntheirs\n"))
        );
    }

    #[test]
    fn groups_come_in_order_with_the_rest_first() {
        let items = [(1, "b"), (2, ""), (3, "A"), (4, "b")];
        let g = grouped(&items, |i| i.1);
        let g: Vec<(&str, Vec<i32>)> = g
            .into_iter()
            .map(|(n, v)| (n, v.iter().map(|i| i.0).collect()))
            .collect();
        assert_eq!(g, [("", vec![2]), ("A", vec![3]), ("b", vec![1, 4])]);
    }
}
