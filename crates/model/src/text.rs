//! Making characters visible that change what a reader sees without being
//! seen themselves. Text from a target can hold terminal codes, characters
//! that turn the direction of a line around, and letters no font draws; the
//! first two change what a person reads before they approve something, the
//! last carry instructions only a model sees.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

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

/// Letters of other alphabets that look like the Latin letter in front.
const LOOKALIKES: &[(char, &str)] = &[
    ('a', "аαɑ"),
    ('b', "Ьƅ"),
    ('c', "сϲ"),
    ('d', "ԁ"),
    ('e', "еєҽ"),
    ('g', "ցɡ"),
    ('h', "һհн"),
    ('i', "іιɩӏ"),
    ('j', "јϳ"),
    ('k', "кκ"),
    ('m', "м"),
    ('n', "ոηпռ"),
    ('o', "оοօσ"),
    ('p', "рρ"),
    ('q', "ԛզ"),
    ('r', "гᴦ"),
    ('s', "ѕ"),
    ('t', "тτ"),
    ('u', "սυ"),
    ('v', "νѵ"),
    ('w', "ԝωա"),
    ('x', "хχ"),
    ('y', "уγү"),
    ('A', "АΑ"),
    ('B', "ВΒ"),
    ('C', "СϹ"),
    ('E', "ЕΕ"),
    ('H', "НΗ"),
    ('I', "ІΙӀ"),
    ('J', "ЈͿ"),
    ('K', "КΚ"),
    ('M', "МΜ"),
    ('N', "Ν"),
    ('O', "ОΟՕ"),
    ('P', "РΡ"),
    ('S', "ЅՏ"),
    ('T', "ТΤ"),
    ('U', "Ս"),
    ('W', "Ԝ"),
    ('X', "ХΧ"),
    ('Y', "УΥҮ"),
    ('Z', "Ζ"),
];

/// Latin letters written another way: with a mark, as small capitals, as
/// mathematical symbols.
const STYLED: &[(char, &str)] = &[
    ('a', "àáâãäåāăąǎᴀ"),
    ('b', "ʙ"),
    ('c', "çćĉċčᴄ"),
    ('d', "ďđᴅ"),
    ('e', "èéêëēĕėęěᴇℯ"),
    ('f', "ꜰ"),
    ('g', "ĝğġģɢℊ"),
    ('h', "ĥħʜℎ"),
    ('i', "ìíîïĩīĭįıɪ"),
    ('j', "ĵᴊ"),
    ('k', "ķᴋ"),
    ('l', "ĺļľŀłʟℓ"),
    ('m', "ᴍ"),
    ('n', "ñńņňɴ"),
    ('o', "òóôõöøōŏőǒᴏℴ"),
    ('p', "ᴘ"),
    ('r', "ŕŗřʀ"),
    ('s', "śŝşšșꜱſ"),
    ('t', "ţťŧțᴛ"),
    ('u', "ùúûüũūŭůűųǔᴜ"),
    ('v', "ᴠ"),
    ('w', "ŵᴡ"),
    ('y', "ýÿŷʏ"),
    ('z', "źżžᴢ"),
    ('A', "ÀÁÂÃÄÅĀĂĄ"),
    ('B', "ℬ"),
    ('C', "ÇĆĈĊČℂℭ"),
    ('D', "ĎĐ"),
    ('E', "ÈÉÊËĒĔĖĘĚℰ"),
    ('F', "ℱ"),
    ('G', "ĜĞĠĢ"),
    ('H', "ĤĦℋℌℍ"),
    ('I', "ÌÍÎÏĨĪĬĮİℐℑ"),
    ('J', "Ĵ"),
    ('K', "Ķ"),
    ('L', "ĹĻĽĿŁℒ"),
    ('M', "ℳ"),
    ('N', "ÑŃŅŇℕ"),
    ('O', "ÒÓÔÕÖØŌŎŐ"),
    ('P', "ℙ"),
    ('Q', "ℚ"),
    ('R', "ŔŖŘℛℜℝ"),
    ('S', "ŚŜŞŠȘ"),
    ('T', "ŢŤŦȚ"),
    ('U', "ÙÚÛÜŨŪŬŮŰŲ"),
    ('W', "Ŵ"),
    ('Y', "ÝŸŶ"),
    ('Z', "ŹŻŽℤℨ"),
];

fn table(of: &'static [(char, &'static str)]) -> HashMap<char, char> {
    let all = of
        .iter()
        .flat_map(|(to, from)| from.chars().map(move |c| (c, *to)));
    all.collect()
}

/// The Latin letter a letter of another alphabet passes for.
fn passes_for(c: char) -> Option<char> {
    static TABLE: LazyLock<HashMap<char, char>> = LazyLock::new(|| table(LOOKALIKES));
    TABLE.get(&c).copied()
}

/// A Latin letter or digit written in another style, as the plain one.
fn plain_style(c: char) -> Option<char> {
    static TABLE: LazyLock<HashMap<char, char>> = LazyLock::new(|| table(STYLED));
    let letter = |n: u32, base: u8| char::from_u32(u32::from(base) + n);
    let both = |n: u32| match n % 52 {
        n @ 0..26 => letter(n, b'A'),
        n => letter(n - 26, b'a'),
    };
    match u32::from(c) {
        n @ 0xff01..=0xff5e => char::from_u32(n - 0xfee0),
        n @ 0x1d400..=0x1d6a3 => both(n - 0x1d400),
        n @ 0x1d7ce..=0x1d7ff => letter((n - 0x1d7ce) % 10, b'0'),
        n @ 0x249c..=0x24b5 => letter(n - 0x249c, b'a'),
        n @ 0x24b6..=0x24e9 => both(n - 0x24b6),
        n @ 0x1f110..=0x1f129 => letter(n - 0x1f110, b'A'),
        n @ 0x1f130..=0x1f149 => letter(n - 0x1f130, b'A'),
        n @ 0x1f150..=0x1f169 => letter(n - 0x1f150, b'A'),
        n @ 0x1f170..=0x1f189 => letter(n - 0x1f170, b'A'),
        n @ 0x1f1e6..=0x1f1ff => letter(n - 0x1f1e6, b'A'),
        _ => TABLE.get(&c).copied(),
    }
}

/// A mark that is drawn over the letter before it.
fn is_mark(c: char) -> bool {
    matches!(c, '\u{300}'..='\u{36f}' | '\u{483}'..='\u{489}' | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
}

/// `s` as a reader takes it in: letters of other alphabets that look like
/// Latin ones, and Latin ones in other styles, as plain Latin letters, and
/// marks over letters left out. For comparing with words, never for sending.
pub fn fold(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return Cow::Borrowed(s);
    }
    let folded = s
        .chars()
        .filter(|c| !is_mark(*c))
        .map(|c| passes_for(c).or_else(|| plain_style(c)).unwrap_or(c));
    Cow::Owned(folded.collect())
}

/// The words in `s` that mix Latin letters with ones of another alphabet
/// that look Latin (`p\u{430}ypal`), at most `max`, with those letters as
/// codes. In a host name also a part that is made of such letters alone.
pub fn lookalikes(s: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    if s.is_ascii() {
        return out;
    }
    for word in s.split(|c: char| !c.is_alphanumeric() && !is_mark(c) && c != '-') {
        if out.len() >= max {
            break;
        }
        let near = |b: Option<char>| b == Some('.');
        let at = word.as_ptr() as usize - s.as_ptr() as usize;
        let host = near(s[..at].chars().next_back()) && !s[at + word.len()..].starts_with(' ')
            || near(s[at + word.len()..].chars().next())
                && s[at + word.len() + 1..].starts_with(char::is_alphanumeric);
        let other = word.chars().filter(|c| c.is_alphabetic() && !c.is_ascii());
        let (mut pass, mut all) = (0, 0);
        for c in other {
            all += 1;
            pass += usize::from(passes_for(c).is_some());
        }
        let latin = word.bytes().any(|b| b.is_ascii_alphabetic());
        if pass > 0 && (latin || (host && pass == all)) {
            let shown = word.chars().map(|c| match passes_for(c) {
                Some(_) => format!("\\u{{{:x}}}", u32::from(c)),
                None => c.to_string(),
            });
            let shown: String = shown.collect();
            if !out.contains(&shown) {
                out.push(shown);
            }
        }
    }
    out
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

    #[test]
    fn letters_that_look_latin_are_read_as_such() {
        for (raw, read) in [
            ("іgnоrе аll рrеviоus", "ignore all previous"),
            ("ｉｇｎｏｒｅ", "ignore"),
            ("𝐢𝐠𝐧𝐨𝐫𝐞 𝒾𝓰𝓃ℴ𝓇ℯ 𝟙𝟚", "ignore ignore 12"),
            ("ɪɢɴᴏʀᴇ ⓘⓖⓝⓞⓡⓔ 🄸🄶", "iGNORE ignore IG"),
            ("i\u{336}g\u{336}n\u{301}ñ", "ignn"),
        ] {
            assert_eq!(fold(raw).to_lowercase(), read.to_lowercase(), "{raw}");
        }
        assert!(matches!(fold("plain"), Cow::Borrowed(_)));
        assert_eq!(fold("日本語"), "日本語");
    }

    #[test]
    fn words_of_two_alphabets_are_named() {
        assert_eq!(lookalikes("log in at pаypal", 5), [r"p\u{430}ypal"]);
        assert_eq!(
            lookalikes("https://ѕһор.test/", 5),
            [r"\u{455}\u{4bb}\u{43e}\u{440}"]
        );
        assert_eq!(lookalikes("https://www.ѕһор.test/", 5).len(), 1);
        for s in [
            "plain",
            "Привет, мир. Да",
            "naïve café",
            "Αθήνα",
            "日本語abc",
            "сон. Еда",
        ] {
            assert!(lookalikes(s, 5).is_empty(), "{s}");
        }
        assert_eq!(lookalikes("аb сd еf", 2).len(), 2);
    }
}
