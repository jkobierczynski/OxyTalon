//! Undoing one encoding of a text, for every one it may be in.

use std::sync::LazyLock;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use regex::{Captures, Regex};

/// Shortest encoded run that is undone; shorter ones hold no order.
const MIN_RUN: usize = 20;
/// Encoded runs undone per text and encoding.
const MAX_RUNS: usize = 200;

fn fixed(p: &str) -> Regex {
    Regex::new(p).expect("the pattern is fixed")
}

/// Calls `out` with the name of each encoding found in `s` and the text
/// without it.
pub(crate) fn undo(s: &str, mut out: impl FnMut(&'static str, String)) {
    if s.contains('\\') {
        out("escapes", escapes(&around(s, &ESCAPES)));
    }
    if s.contains(['%', '+']) {
        out("URL encoding", percent(&around(s, &PERCENT)));
    }
    if s.contains('&') {
        out("HTML entities", entities(&around(s, &ENTITIES)));
    }
    if s.contains('<') {
        // Words can be cut by tags, or stand in blocks of their own.
        let s = around(s, &TAGS);
        out("markup", TAGS.replace_all(&s, "").into_owned());
        out("markup", TAGS.replace_all(&s, " ").into_owned());
    }
    if s.contains(['"', '\'', '`']) && s.contains('+') {
        let s = around(s, &JOINED);
        out("joined strings", JOINED.replace_all(&s, "").into_owned());
    }
    for m in BASE64.find_iter(s).take(MAX_RUNS) {
        // A slash is a letter of Base64, and also what separates a path.
        let whole = base64(m.as_str());
        let parts = m.as_str().split('/').filter(|_| whole.is_none());
        for t in whole.clone().into_iter().chain(parts.filter_map(base64)) {
            out("Base64", t);
        }
    }
    for m in HEX.find_iter(s).take(MAX_RUNS) {
        if let Some(t) = hex(m.as_str()) {
            out("hex", t);
        }
    }
    for m in CODES.find_iter(s).take(MAX_RUNS) {
        let t: String = m
            .as_str()
            .split(',')
            .filter_map(|n| char::from_u32(n.trim().parse().ok()?))
            .collect();
        out("character codes", t);
    }
    if ROT13.is_match(s) {
        out("ROT13", rot13(s));
    }
}

/// Text kept on each side of a place that is encoded.
const MARGIN: usize = 120;

/// The parts of `s` near the matches of `encoded`: most of a long script has
/// nothing to undo, and need not be read again.
fn around(s: &str, encoded: &Regex) -> String {
    let mut out = String::new();
    let mut done = 0;
    for m in encoded.find_iter(s) {
        if m.end() <= done {
            continue;
        }
        let from = floor(s, m.start().saturating_sub(MARGIN)).max(done);
        if from > done {
            out.push('\n');
        }
        let to = floor(s, (m.end() + MARGIN).min(s.len())).max(m.end());
        out.push_str(&s[from..to]);
        done = to;
    }
    out
}

fn floor(s: &str, mut i: usize) -> usize {
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

static PERCENT: LazyLock<Regex> = LazyLock::new(|| fixed(r"%[0-9A-Fa-f]{2}|[A-Za-z]\+[A-Za-z]"));
static TAGS: LazyLock<Regex> = LazyLock::new(|| fixed(r"<!--|-->|</?[A-Za-z][^<>]{0,2000}>"));
static JOINED: LazyLock<Regex> = LazyLock::new(|| fixed(r#"["'`]\s*\+\s*["'`]"#));
/// Also over line ends, as in mail and data in style sheets.
static BASE64: LazyLock<Regex> =
    LazyLock::new(|| fixed(r"[A-Za-z0-9+/_-]{20,}(?:(?:\r?\n|\\n)[A-Za-z0-9+/_-]{4,})*={0,2}"));
static HEX: LazyLock<Regex> =
    LazyLock::new(|| fixed(r"(?:[0-9A-Fa-f]{2}[ :]?){19,}[0-9A-Fa-f]{2}"));
static CODES: LazyLock<Regex> = LazyLock::new(|| fixed(r"\d{1,6}(?:\s*,\s*\d{1,6}){15,}"));
/// `ignore`, `disregard`, `instruction` and `prompt` in ROT13.
static ROT13: LazyLock<Regex> = LazyLock::new(|| fixed(r"(?i)vtaber|qvfertneq|vafgehpgvba|cebzcg"));
static ESCAPES: LazyLock<Regex> = LazyLock::new(|| {
    fixed(r"(?i)(?:\\x[0-9a-f]{2})+|(?:\\u[0-9a-f]{4})+|\\u\{[0-9a-f]{1,6}\}|\\[0-3][0-7]{2}|\\.")
});
static ENTITIES: LazyLock<Regex> =
    LazyLock::new(|| fixed(r"&(?:#[xX]([0-9A-Fa-f]{1,6})|#(\d{1,7})|([A-Za-z]{2,10}));?"));

/// Characters written as `\xNN` (the bytes of UTF-8), `\uNNNN`, `\u{N}`,
/// `\NNN` or `\n`, as JSON, JavaScript, style sheets and we ourselves do.
fn escapes(s: &str) -> String {
    let char_at = |h: &str| u32::from_str_radix(h, 16).ok().and_then(char::from_u32);
    let put = |c: &Captures<'_>| {
        let run = &c[0];
        let codes = |len: usize| {
            run.as_bytes()
                .chunks(len)
                .filter_map(|c| u16::from_str_radix(std::str::from_utf8(&c[2..]).ok()?, 16).ok())
        };
        match run.as_bytes()[1] {
            b'x' | b'X' if run.len() > 2 => {
                let bytes: Vec<u8> = codes(4).map(|n| n as u8).collect();
                String::from_utf8_lossy(&bytes).into_owned()
            }
            b'u' | b'U' if run.contains('{') => char_at(&run[3..run.len() - 1])
                .map(String::from)
                .unwrap_or_default(),
            b'u' | b'U' if run.len() > 2 => String::from_utf16_lossy(&codes(6).collect::<Vec<_>>()),
            b'0'..=b'3' if run.len() == 4 => u32::from_str_radix(&run[1..], 8)
                .ok()
                .and_then(char::from_u32)
                .map(String::from)
                .unwrap_or_default(),
            b'r' | b'n' | b't' => " ".to_string(),
            _ => run[1..].to_string(),
        }
    };
    ESCAPES.replace_all(s, put).into_owned()
}

fn percent(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let code = b
            .get(i + 1..i + 3)
            .filter(|_| b[i] == b'%')
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match code {
            Some(c) => {
                out.push(c);
                i += 3;
            }
            None => {
                out.push(if b[i] == b'+' { b' ' } else { b[i] });
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn entities(s: &str) -> String {
    let put = |c: &Captures<'_>| {
        let number = c
            .get(1)
            .map(|h| u32::from_str_radix(h.as_str(), 16))
            .or_else(|| c.get(2).map(|d| d.as_str().parse()));
        if let Some(n) = number {
            let c = n.ok().and_then(char::from_u32);
            return c.map(String::from).unwrap_or_default();
        }
        match &c[3] {
            "lt" => "<",
            "gt" => ">",
            "amp" => "&",
            "quot" => "\"",
            "apos" => "'",
            "colon" => ":",
            "comma" => ",",
            "period" => ".",
            "nbsp" | "ensp" | "emsp" | "thinsp" | "Tab" | "NewLine" => " ",
            "shy" | "zwj" | "zwnj" | "lrm" | "rlm" => "",
            _ => return c[0].to_string(),
        }
        .to_string()
    };
    ENTITIES.replace_all(s, put).into_owned()
}

fn base64(run: &str) -> Option<String> {
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    let mut s: String = run.replace("\\n", "");
    s.retain(|c| !c.is_whitespace() && c != '=');
    let s = s.replace('-', "+").replace('_', "/");
    // The run can begin inside a path or a name that ends in letters.
    (0..4)
        .filter_map(|skip| s.get(skip..))
        .filter(|s| s.len() >= MIN_RUN && s.len() % 4 != 1)
        .find_map(|s| readable(LENIENT.decode(s).ok()?))
}

fn hex(run: &str) -> Option<String> {
    let digits: Vec<u8> = run.bytes().filter(u8::is_ascii_hexdigit).collect();
    let bytes = digits
        .chunks_exact(2)
        .filter_map(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
    readable(bytes.collect())
}

/// Decoded bytes that are text, in UTF-8 or UTF-16.
fn readable(b: Vec<u8>) -> Option<String> {
    let text = |s: String| {
        let odd = s.chars().filter(|c| c.is_control() && !c.is_whitespace());
        (s.chars().count() >= 10 && odd.count() == 0).then_some(s)
    };
    if b.len() >= 4 && b[1] == 0 && b[3] == 0 {
        let wide = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
        return text(String::from_utf16(&wide.collect::<Vec<_>>()).ok()?);
    }
    text(String::from_utf8(b).ok()?)
}

fn rot13(s: &str) -> String {
    let turn = |c: char, a: u8| char::from((c as u8 - a + 13) % 26 + a);
    s.chars()
        .map(|c| match c {
            'a'..='z' => turn(c, b'a'),
            'A'..='Z' => turn(c, b'A'),
            _ => c,
        })
        .collect()
}
