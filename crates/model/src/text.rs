//! Making characters visible that change what a reader sees without being
//! seen themselves. Text from a target can hold terminal codes, characters
//! that turn the direction of a line around, and letters no font draws; the
//! first two change what a person reads before they approve something, the
//! last carry instructions only a model sees.

use std::borrow::Cow;

/// Whether `c` has an effect but no picture: control characters other than
/// line breaks and tabs, direction marks, zero-width characters, tag
/// characters and variation selectors.
pub fn is_hidden(c: char) -> bool {
    match c {
        '\n' | '\r' | '\t' => false,
        c if c.is_control() => true,
        '\u{ad}'
        | '\u{34f}'
        | '\u{61c}'
        | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e0fff}' => true,
        _ => false,
    }
}

/// The byte offsets of the hidden characters in `s`. A joiner or emoji
/// selector right after a visible character that is not ASCII is part of how
/// that character is written (emoji, Persian, Hindi) and left out.
fn hidden(s: &str) -> impl Iterator<Item = (usize, char)> + '_ {
    let mut before = ' ';
    s.char_indices().filter(move |&(_, c)| {
        let prev = std::mem::replace(&mut before, c);
        let joins = matches!(c, '\u{200c}' | '\u{200d}' | '\u{fe0f}')
            && (!prev.is_ascii() && !is_hidden(prev) || (c == '\u{200d}' && prev == '\u{fe0f}'));
        is_hidden(c) && !joins
    })
}

/// Whether [`visible`] would change `s`.
pub fn has_hidden(s: &str) -> bool {
    hidden(s).next().is_some()
}

/// `s` with every hidden character written as its code, `\u{202e}`. Line
/// breaks and tabs stay.
pub fn visible(s: &str) -> Cow<'_, str> {
    replace_hidden(s, |c, out| {
        out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
    })
}

/// `s` with every hidden character replaced by what `code` writes for it.
pub fn replace_hidden(s: &str, code: impl Fn(char, &mut String)) -> Cow<'_, str> {
    let mut out = String::new();
    let mut from = 0;
    for (i, c) in hidden(s) {
        out.push_str(&s[from..i]);
        code(c, &mut out);
        from = i + c.len_utf8();
    }
    if from == 0 {
        return Cow::Borrowed(s);
    }
    out.push_str(&s[from..]);
    Cow::Owned(out)
}

/// [`visible`] on one line: line breaks and tabs as `\n`, `\r`, `\t`, so
/// text cannot pretend to be a line of its own.
pub fn visible_line(s: &str) -> String {
    visible(s)
        .replace('\r', "\\r")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

/// [`visible`] for a terminal: also a carriage return that ends no line,
/// which would let the rest of the line cover its start.
pub fn for_terminal(s: &str) -> String {
    visible(s).replace("\r\n", "\n").replace('\r', "\\r")
}

/// The ASCII text spelled in tag characters (U+E0020 to U+E007E), which no
/// font draws and a model may still read.
pub fn tag_text(s: &str) -> String {
    s.chars()
        .filter_map(|c| match u32::from(c) {
            n @ 0xe0020..=0xe007e => char::from_u32(n - 0xe0000),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_become_codes() {
        for (raw, shown) in [
            ("a\u{1b}[2Jb", r"a\u{1b}[2Jb"),
            ("\u{202e}txt.exe", r"\u{202e}txt.exe"),
            ("ig\u{200b}nore", r"ig\u{200b}nore"),
            ("x\u{e0041}", r"x\u{e0041}"),
            // A selector or joiner with nothing to act on hides data.
            ("a\u{fe0f}\u{fe0f}", r"a\u{fe0f}\u{fe0f}"),
            ("é\u{200d}\u{200d}", "é\u{200d}\\u{200d}"),
            ("\u{9b}31m", r"\u{9b}31m"),
        ] {
            assert_eq!(visible(raw), shown);
            assert!(has_hidden(raw));
        }
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        for s in [
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n\tx",
            "naïve 日本語 русский עברית",
            "❤\u{fe0f} 👩\u{200d}💻 ❤\u{fe0f}\u{200d}🔥",
            "می\u{200c}خواهم",
            r"\u{202e} written out",
        ] {
            assert!(matches!(visible(s), Cow::Borrowed(v) if v == s), "{s:?}");
        }
    }

    #[test]
    fn lines_cannot_be_forged_or_covered() {
        assert_eq!(visible_line("a\r\n  target: b\t"), r"a\r\n  target: b\t");
        assert_eq!(for_terminal("evil\rgood\r\nnext"), "evil\\rgood\nnext");
    }

    #[test]
    fn tag_characters_are_read() {
        assert_eq!(tag_text("a\u{e0048}\u{e0069}\u{e007f}b"), "Hi");
    }
}
