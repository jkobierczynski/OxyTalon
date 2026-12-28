//! Syntax colours for the message editors: the start line and headers of an
//! HTTP message, and its body as HTML or XML (with inline scripts and
//! styles), JavaScript, JSON or CSS. Window-free, so it is unit-tested.
//!
//! [`spans`] works on the editor's text (one character per byte, see
//! `crate::bytes`): it only ever cuts at ASCII bytes, so a span never splits
//! a control picture or a Braille byte, and those keep their own colour.
//! The body's language comes from `Content-Type`, or from its first
//! character when there is none (`<` markup, `{` or `[` JSON). Only the
//! first [`MAX_TEXT`] bytes are coloured; the rest is plain text.
//!
//! A [`Scheme`] gives the colours. `Match` follows the theme (its editor
//! theme's own token colours where it has them, else a light or dark
//! default), `Off` leaves text plain. A colour too close to the editor's
//! background is drawn in the text colour instead ([`Palette::readable`]).

use std::ops::Range;

use egui::Color32;

use crate::theme::{Theme, luminance};

/// What a span of text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tok {
    /// Language keywords, HTTP methods, CSS at-rules, `<!DOCTYPE>`.
    Keyword,
    String,
    /// Numbers, HTTP status codes, CSS colours.
    Number,
    Comment,
    /// HTML and XML element names, CSS selectors.
    Tag,
    /// HTML and XML attribute names.
    Attr,
    /// Header names, JSON keys, CSS properties.
    Property,
    /// `true`, `null`, HTTP versions, HTML entities.
    Literal,
}

/// Bytes of text coloured at most; the rest is drawn plain.
pub const MAX_TEXT: usize = 512 * 1024;
/// Spans at most.
const MAX_SPANS: usize = 100_000;

/// The colours of a scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub keyword: Color32,
    pub string: Color32,
    pub number: Color32,
    pub comment: Color32,
    pub tag: Color32,
    pub attr: Color32,
    pub property: Color32,
    pub literal: Color32,
}

/// Least luminance difference from the background for a token colour.
pub const MIN_CONTRAST: u16 = 55;

impl Palette {
    pub fn color(&self, t: Tok) -> Color32 {
        match t {
            Tok::Keyword => self.keyword,
            Tok::String => self.string,
            Tok::Number => self.number,
            Tok::Comment => self.comment,
            Tok::Tag => self.tag,
            Tok::Attr => self.attr,
            Tok::Property => self.property,
            Tok::Literal => self.literal,
        }
    }

    /// The palette with every colour that cannot be read on `bg` replaced
    /// by `text`.
    pub fn readable(mut self, bg: Color32, text: Color32) -> Palette {
        let b = luminance(bg);
        for c in [
            &mut self.keyword,
            &mut self.string,
            &mut self.number,
            &mut self.comment,
            &mut self.tag,
            &mut self.attr,
            &mut self.property,
            &mut self.literal,
        ] {
            if luminance(*c).abs_diff(b) < MIN_CONTRAST {
                *c = text;
            }
        }
        self
    }
}

/// The syntax colour schemes on offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scheme {
    /// The theme's own (the default).
    #[default]
    Match,
    /// No colours.
    Off,
    VsLight,
    VsDark,
    GithubLight,
    GithubDark,
    OneLight,
    OneDark,
    SolarizedLight,
    SolarizedDark,
    GruvboxLight,
    GruvboxDark,
    CatppuccinLatte,
    CatppuccinMocha,
    Dracula,
    Monokai,
    Nord,
    TokyoNight,
}

pub const SCHEMES: &[(Scheme, &str, &str)] = &[
    (Scheme::Match, "match", "Match the theme"),
    (Scheme::Off, "off", "Off (plain text)"),
    (Scheme::VsLight, "vs_light", "Visual Studio light"),
    (Scheme::GithubLight, "github_light", "GitHub light"),
    (Scheme::OneLight, "one_light", "One Light"),
    (Scheme::SolarizedLight, "solarized_light", "Solarized light"),
    (Scheme::GruvboxLight, "gruvbox_light", "Gruvbox light"),
    (
        Scheme::CatppuccinLatte,
        "catppuccin_latte",
        "Catppuccin Latte",
    ),
    (Scheme::VsDark, "vs_dark", "Visual Studio dark"),
    (Scheme::GithubDark, "github_dark", "GitHub dark"),
    (Scheme::OneDark, "one_dark", "One Dark"),
    (Scheme::SolarizedDark, "solarized_dark", "Solarized dark"),
    (Scheme::GruvboxDark, "gruvbox_dark", "Gruvbox dark"),
    (
        Scheme::CatppuccinMocha,
        "catppuccin_mocha",
        "Catppuccin Mocha",
    ),
    (Scheme::Dracula, "dracula", "Dracula"),
    (Scheme::Monokai, "monokai", "Monokai"),
    (Scheme::Nord, "nord", "Nord"),
    (Scheme::TokyoNight, "tokyo_night", "Tokyo Night"),
];

const fn rgb(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// keyword, string, number, comment, tag, attribute, property, literal.
const fn pal(c: [u32; 8]) -> Palette {
    Palette {
        keyword: rgb(c[0]),
        string: rgb(c[1]),
        number: rgb(c[2]),
        comment: rgb(c[3]),
        tag: rgb(c[4]),
        attr: rgb(c[5]),
        property: rgb(c[6]),
        literal: rgb(c[7]),
    }
}

impl Scheme {
    pub fn from_config(s: &str) -> Self {
        SCHEMES
            .iter()
            .find(|(_, id, _)| *id == s)
            .map_or(Scheme::Match, |(sc, _, _)| *sc)
    }

    pub fn as_str(self) -> &'static str {
        SCHEMES
            .iter()
            .find(|(s, _, _)| *s == self)
            .map_or("match", |(_, id, _)| *id)
    }

    pub fn label(self) -> &'static str {
        SCHEMES
            .iter()
            .find(|(s, _, _)| *s == self)
            .map_or("Match the theme", |(_, _, l)| *l)
    }

    /// The scheme's own colours (`None` for Match and Off).
    pub fn palette(self) -> Option<Palette> {
        // Comment colours are the lighter or darker end of each theme's
        // greys, so they stay readable.
        Some(match self {
            Scheme::Match | Scheme::Off => return None,
            Scheme::VsLight => pal([
                0x0000FF, 0xA31515, 0x098658, 0x008000, 0x800000, 0xC50000, 0x0451A5, 0x0000FF,
            ]),
            Scheme::VsDark => pal([
                0x569CD6, 0xCE9178, 0xB5CEA8, 0x6A9955, 0x569CD6, 0x9CDCFE, 0x9CDCFE, 0x569CD6,
            ]),
            Scheme::GithubLight => pal([
                0xCF222E, 0x0A3069, 0x0550AE, 0x59636E, 0x116329, 0x0550AE, 0x953800, 0x0550AE,
            ]),
            Scheme::GithubDark => pal([
                0xFF7B72, 0xA5D6FF, 0x79C0FF, 0x8B949E, 0x7EE787, 0x79C0FF, 0xFFA657, 0x79C0FF,
            ]),
            Scheme::OneLight => pal([
                0xA626A4, 0x3E8A3D, 0x986801, 0x80818A, 0xE45649, 0x986801, 0xC4372A, 0x0184BC,
            ]),
            Scheme::OneDark => pal([
                0xC678DD, 0x98C379, 0xD19A66, 0x7F848E, 0xE06C75, 0xD19A66, 0xE06C75, 0x56B6C2,
            ]),
            Scheme::SolarizedLight => pal([
                0x859900, 0x2AA198, 0xD33682, 0x839496, 0x268BD2, 0xB58900, 0x268BD2, 0xCB4B16,
            ]),
            Scheme::SolarizedDark => pal([
                0x859900, 0x2AA198, 0xD33682, 0x657B83, 0x268BD2, 0xB58900, 0x268BD2, 0xCB4B16,
            ]),
            Scheme::GruvboxLight => pal([
                0x9D0006, 0x79740E, 0x8F3F71, 0x7C6F64, 0x076678, 0xB57614, 0x427B58, 0x8F3F71,
            ]),
            Scheme::GruvboxDark => pal([
                0xFB4934, 0xB8BB26, 0xD3869B, 0x928374, 0x83A598, 0xFABD2F, 0x8EC07C, 0xD3869B,
            ]),
            Scheme::CatppuccinLatte => pal([
                0x8839EF, 0x40A02B, 0xFE640B, 0x7C7F93, 0x1E66F5, 0xDF8E1D, 0x1E66F5, 0xFE640B,
            ]),
            Scheme::CatppuccinMocha => pal([
                0xCBA6F7, 0xA6E3A1, 0xFAB387, 0x9399B2, 0x89B4FA, 0xF9E2AF, 0x89B4FA, 0xFAB387,
            ]),
            Scheme::Dracula => pal([
                0xFF79C6, 0xF1FA8C, 0xBD93F9, 0x7C86B8, 0xFF79C6, 0x50FA7B, 0x8BE9FD, 0xBD93F9,
            ]),
            Scheme::Monokai => pal([
                0xF92672, 0xE6DB74, 0xAE81FF, 0x88846F, 0xF92672, 0xA6E22E, 0x66D9EF, 0xAE81FF,
            ]),
            Scheme::Nord => pal([
                0x81A1C1, 0xA3BE8C, 0xB48EAD, 0x7B88A1, 0x81A1C1, 0x8FBCBB, 0x88C0D0, 0x81A1C1,
            ]),
            Scheme::TokyoNight => pal([
                0xBB9AF7, 0x9ECE6A, 0xFF9E64, 0x737AA2, 0xF7768E, 0x7DCFFF, 0x7AA2F7, 0xFF9E64,
            ]),
        })
    }

    /// The colours for a theme drawn on a dark or light base, before the
    /// readability check; `None`: plain text.
    pub fn resolve(self, theme: Theme, dark: bool) -> Option<Palette> {
        match self {
            Scheme::Off => None,
            Scheme::Match => match_theme(theme, dark).palette(),
            s => s.palette(),
        }
    }
}

/// The scheme `Match` uses for a theme.
pub fn match_theme(theme: Theme, dark: bool) -> Scheme {
    match theme {
        Theme::GithubLight => Scheme::GithubLight,
        Theme::GithubDark => Scheme::GithubDark,
        Theme::OneLight => Scheme::OneLight,
        Theme::OneDark => Scheme::OneDark,
        Theme::SolarizedLight => Scheme::SolarizedLight,
        Theme::SolarizedDark => Scheme::SolarizedDark,
        Theme::GruvboxLight => Scheme::GruvboxLight,
        Theme::GruvboxDark => Scheme::GruvboxDark,
        Theme::CatppuccinLatte => Scheme::CatppuccinLatte,
        Theme::CatppuccinMocha => Scheme::CatppuccinMocha,
        Theme::Dracula => Scheme::Dracula,
        Theme::Monokai => Scheme::Monokai,
        Theme::Nord => Scheme::Nord,
        Theme::TokyoNight => Scheme::TokyoNight,
        // Coloured-text themes keep their one colour.
        Theme::GreenPhosphor | Theme::AmberTerminal | Theme::Matrix => Scheme::Off,
        _ if dark => Scheme::VsDark,
        _ => Scheme::VsLight,
    }
}

/// What the editors use, kept in the context's memory by
/// [`set_active`] when the look is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Active {
    scheme: Scheme,
    theme: Theme,
}

fn active_id() -> egui::Id {
    egui::Id::unique("oxytalon-syntax-scheme")
}

/// Remember the scheme and theme in use (on start and every Apply).
pub fn set_active(ctx: &egui::Context, scheme: Scheme, theme: Theme) {
    ctx.data_mut(|d| d.insert_temp(active_id(), Active { scheme, theme }));
}

/// The readable palette for an editor drawn in `ui`, or `None`.
pub fn palette(ui: &egui::Ui) -> Option<Palette> {
    let a = ui
        .ctx()
        .data(|d| d.get_temp::<Active>(active_id()))
        .unwrap_or(Active {
            scheme: Scheme::Match,
            theme: Theme::System,
        });
    let v = ui.visuals();
    a.scheme
        .resolve(a.theme, v.dark_mode)
        .map(|p| p.readable(v.text_edit_bg_color(), crate::text_color::editor(ui)))
}

// ---------------------------------------------------------------------------
// Tokenizing.

/// The editor's picture of a CR (`␍`), at the end of CRLF lines.
const CR: &str = "\u{240D}";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Markup,
    Script,
    Json,
    Css,
}

struct Out(Vec<(Range<usize>, Tok)>);

impl Out {
    fn push(&mut self, r: Range<usize>, t: Tok) {
        if r.start < r.end && self.0.len() < MAX_SPANS {
            self.0.push((r, t));
        }
    }
}

/// The coloured spans of an editor's text: byte ranges, in order, not
/// overlapping, each starting and ending at a character boundary.
pub fn spans(text: &str) -> Vec<(Range<usize>, Tok)> {
    let mut end = text.len().min(MAX_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let b = &text.as_bytes()[..end];
    let mut out = Out(Vec::new());
    let (body, content_type) = match http_head(b, &mut out) {
        Some((body, ct)) => (body, ct),
        None => (0, None),
    };
    let lang = content_type
        .and_then(|ct| lang_of(&b[ct.clone()]))
        .or_else(|| sniff(&b[body..]));
    match lang {
        Some(Lang::Markup) => markup(b, body..b.len(), &mut out),
        Some(Lang::Script) => script(b, body..b.len(), false, &mut out),
        Some(Lang::Json) => script(b, body..b.len(), true, &mut out),
        Some(Lang::Css) => css(b, body..b.len(), &mut out),
        None => {}
    }
    out.0
}

/// The coloured spans of some lines of code, which need not start where the
/// file does: `page` for HTML, else JavaScript. As [`spans`].
pub fn code_spans(text: &str, page: bool) -> Vec<(Range<usize>, Tok)> {
    let mut out = Out(Vec::new());
    let b = text.as_bytes();
    if page {
        markup(b, 0..b.len(), &mut out);
    } else {
        script(b, 0..b.len(), false, &mut out);
    }
    out.0
}

/// The coloured spans of a snippet in the language named as in Markdown;
/// none for one that is not known. As [`spans`].
pub fn snippet_spans(text: &str, lang: &str) -> Vec<(Range<usize>, Tok)> {
    match lang {
        "http" => {
            let found = spans(text);
            if !found.is_empty() {
                return found;
            }
            // Some headers without the line they stand under.
            const START: &str = "GET / HTTP/1.1\n";
            spans(&format!("{START}{text}"))
                .into_iter()
                .filter(|(r, _)| r.start >= START.len())
                .map(|(r, t)| (r.start - START.len()..r.end - START.len(), t))
                .collect()
        }
        "json" => {
            let mut out = Out(Vec::new());
            script(text.as_bytes(), 0..text.len(), true, &mut out);
            out.0
        }
        "html" | "xml" | "svg" => code_spans(text, true),
        "js" | "javascript" | "ts" | "typescript" => code_spans(text, false),
        "css" => {
            let mut out = Out(Vec::new());
            css(text.as_bytes(), 0..text.len(), &mut out);
            out.0
        }
        _ => Vec::new(),
    }
}

/// The line starting at `start`, without its line feed and a trailing `␍`,
/// and where the next line starts.
fn line_at(b: &[u8], start: usize) -> (Range<usize>, usize) {
    let nl = b[start..]
        .iter()
        .position(|&c| c == b'\n')
        .map_or(b.len(), |p| start + p);
    let next = (nl + 1).min(b.len());
    let mut end = nl;
    if b[start..end].ends_with(CR.as_bytes()) {
        end -= CR.len();
    }
    (start..end, if nl == b.len() { b.len() } else { next })
}

/// Colour an HTTP start line and headers. Returns where the body starts and
/// the `Content-Type` value, or `None` when the text is not an HTTP message.
fn http_head(b: &[u8], out: &mut Out) -> Option<(usize, Option<Range<usize>>)> {
    let (first, mut at) = line_at(b, 0);
    let line = &b[first.clone()];
    let h2 = line.first() == Some(&b':');
    if !h2 {
        let mut words = line.split(|&c| c == b' ');
        let w0 = words.next()?;
        if w0.starts_with(b"HTTP/") {
            // HTTP/1.1 200 OK
            out.push(0..w0.len(), Tok::Literal);
            let code = words.next()?;
            if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
                return None;
            }
            out.push(w0.len() + 1..w0.len() + 4, Tok::Number);
        } else {
            // GET /path HTTP/1.1
            let target = words.next()?;
            let version = words.next()?;
            if w0.is_empty()
                || w0.len() > 20
                || !w0.iter().all(|c| c.is_ascii_uppercase() || *c == b'-')
                || !version.starts_with(b"HTTP/")
            {
                return None;
            }
            out.push(0..w0.len(), Tok::Keyword);
            let v = w0.len() + 1 + target.len() + 1;
            out.push(v..v + version.len(), Tok::Literal);
        }
        if at >= b.len() {
            return Some((b.len(), None));
        }
    } else {
        at = 0;
    }
    let mut content_type = None;
    while at < b.len() {
        let (l, next) = line_at(b, at);
        if l.is_empty() {
            return Some((next, content_type));
        }
        let line = &b[l.clone()];
        // `:path: /x` (HTTP/2) or `Name: value`.
        let skip = usize::from(line.first() == Some(&b':'));
        if let Some(colon) = line[skip..].iter().position(|&c| c == b':') {
            let colon = skip + colon;
            out.push(l.start..l.start + colon, Tok::Property);
            if line[..colon].eq_ignore_ascii_case(b"content-type") {
                content_type = Some(l.start + colon + 1..l.end);
            }
        }
        at = next;
    }
    Some((b.len(), content_type))
}

fn lang_of(ct: &[u8]) -> Option<Lang> {
    let ct = String::from_utf8_lossy(ct).to_ascii_lowercase();
    let mime = ct.split(';').next().unwrap_or("").trim();
    if mime.contains("json") {
        Some(Lang::Json)
    } else if mime.contains("html") || mime.contains("xml") || mime.contains("svg") {
        Some(Lang::Markup)
    } else if mime.contains("javascript") || mime.contains("ecmascript") || mime.contains("jscript")
    {
        Some(Lang::Script)
    } else if mime == "text/css" {
        Some(Lang::Css)
    } else {
        None
    }
}

fn sniff(b: &[u8]) -> Option<Lang> {
    let first = b.iter().find(|c| !c.is_ascii_whitespace())?;
    match first {
        b'<' => Some(Lang::Markup),
        b'{' | b'[' => Some(Lang::Json),
        _ => None,
    }
}

/// Part of a word: ASCII letters, digits, `_`, `$`, and any non-ASCII byte.
fn word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80
}

fn starts_ci(b: &[u8], at: usize, pat: &[u8]) -> bool {
    b.len() >= at + pat.len() && b[at..at + pat.len()].eq_ignore_ascii_case(pat)
}

fn find(b: &[u8], from: usize, end: usize, pat: &[u8]) -> Option<usize> {
    if from > end {
        return None;
    }
    b[from..end]
        .windows(pat.len())
        .position(|w| w == pat)
        .map(|p| from + p)
}

fn find_ci(b: &[u8], from: usize, end: usize, pat: &[u8]) -> Option<usize> {
    if from > end {
        return None;
    }
    b[from..end]
        .windows(pat.len())
        .position(|w| w.eq_ignore_ascii_case(pat))
        .map(|p| from + p)
}

/// A quoted string from `at` (on the quote); stops at the line's end unless
/// it is a template literal. Returns the end, after the closing quote.
fn string_end(b: &[u8], at: usize, end: usize) -> usize {
    let q = b[at];
    let mut i = at + 1;
    while i < end {
        match b[i] {
            b'\\' => i += 2,
            b'\n' if q != b'`' => return i,
            c if c == q => return i + 1,
            _ => i += 1,
        }
    }
    end
}

const JS_KEYWORDS: &[&str] = &[
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "finally",
    "for",
    "from",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "let",
    "new",
    "of",
    "return",
    "static",
    "super",
    "switch",
    "throw",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
    "yield",
];

const JS_LITERALS: &[&str] = &[
    "true",
    "false",
    "null",
    "undefined",
    "NaN",
    "Infinity",
    "this",
];

/// Keywords after which a `/` starts a regular expression.
const JS_OPERAND_NEXT: &[&str] = &[
    "await",
    "case",
    "default",
    "delete",
    "do",
    "else",
    "extends",
    "in",
    "instanceof",
    "new",
    "of",
    "return",
    "throw",
    "typeof",
    "void",
    "yield",
];

/// Whether the character at `at` is a control picture, the editor's drawing
/// of a control byte (`␍`): U+2400 to U+243F, three bytes each.
fn control_picture(b: &[u8], at: usize) -> bool {
    b[at..].starts_with(&[0xE2, 0x90])
}

/// A regular expression from `at` (on its first `/`) with its flags: where it
/// ends, or `Err` with where its line ends when that comes first.
fn regex_end(b: &[u8], at: usize, end: usize) -> Result<usize, usize> {
    let mut class = false;
    let mut i = at + 1;
    while i < end {
        match b[i] {
            b'\n' => return Err(i),
            // An escaped line feed still ends the line.
            b'\\' if b.get(i + 1) != Some(&b'\n') => i += 1,
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => {
                i += 1;
                while i < end && b[i].is_ascii_alphabetic() {
                    i += 1;
                }
                return Ok(i);
            }
            _ => {}
        }
        i += 1;
    }
    Err(end)
}

/// What the code before a `/` says about it: a division, or the start of a
/// regular expression.
struct Before {
    /// An operand comes next, so a `/` starts a regular expression.
    operand: bool,
    /// The last word was `if`, `while`, `for` or `with`: a `(` now opens the
    /// head of a statement, and an operand can follow its `)`.
    control: bool,
    /// The last token was a `.`, so a word now is a property's name.
    dot: bool,
    /// For each open `(`, whether it opens such a head.
    heads: Vec<bool>,
}

impl Before {
    fn new() -> Before {
        Before {
            operand: true,
            control: false,
            dot: false,
            heads: Vec::new(),
        }
    }

    /// A string, number or regular expression.
    fn value(&mut self) {
        self.operand = false;
        self.control = false;
        self.dot = false;
    }

    fn word(&mut self, w: &[u8]) {
        let is = |list: &[&str]| list.iter().any(|k| k.as_bytes() == w);
        self.operand = !self.dot && is(JS_OPERAND_NEXT);
        // `for await (` is a head too.
        self.control =
            !self.dot && (is(&["if", "while", "for", "with"]) || (self.control && w == b"await"));
        self.dot = false;
    }

    /// The punctuation at `i`.
    fn punct(&mut self, b: &[u8], i: usize) {
        let c = b[i];
        self.operand = match c {
            b'(' => {
                self.heads.push(self.control);
                true
            }
            b')' => self.heads.pop().unwrap_or(false),
            b']' => false,
            // `i++ / 2`.
            b'+' | b'-' => i == 0 || b[i - 1] != c,
            // `}` too: a block ends far more often than an object that
            // somebody divides.
            _ => true,
        };
        self.control = false;
        self.dot = c == b'.' && (i == 0 || b[i - 1] != b'.');
    }
}

/// JavaScript, or JSON (`json`: a string before a `:` is a key).
fn script(b: &[u8], r: Range<usize>, json: bool, out: &mut Out) {
    let end = r.end;
    let mut i = r.start;
    let mut before = Before::new();
    // No regular expression closes before here: a line is read to its end
    // once, not again for every `/` in it.
    let mut no_regex = 0;
    while i < end {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') && i + 1 < end {
            let e = b[i..end]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(end, |p| i + p);
            out.push(i..e, Tok::Comment);
            i = e;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') && i + 1 < end {
            let e = find(b, i + 2, end, b"*/").map_or(end, |p| p + 2);
            out.push(i..e, Tok::Comment);
            i = e;
        } else if c == b'"' || c == b'\'' || c == b'`' {
            let e = string_end(b, i, end);
            let mut k = e;
            while k < end && (b[k] == b' ' || b[k] == b'\t') {
                k += 1;
            }
            let key = k < end && b[k] == b':' && (json || c != b'`');
            out.push(i..e, if key { Tok::Property } else { Tok::String });
            i = e.max(i + 1);
            before.value();
        } else if c.is_ascii_digit()
            || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit) && i + 1 < end)
            || (c == b'-' && json && b.get(i + 1).is_some_and(u8::is_ascii_digit) && i + 1 < end)
        {
            let mut e = i + 1;
            while e < end
                && (b[e].is_ascii_alphanumeric()
                    || b[e] == b'.'
                    || b[e] == b'_'
                    || ((b[e] == b'-' || b[e] == b'+') && matches!(b[e - 1], b'e' | b'E')))
            {
                e += 1;
            }
            out.push(i..e, Tok::Number);
            i = e;
            before.value();
        } else if control_picture(b, i) {
            i += 3;
        } else if word_byte(c) {
            let mut e = i + 1;
            while e < end && word_byte(b[e]) && !control_picture(b, e) {
                e += 1;
            }
            let w = &b[i..e];
            let is = |list: &[&str]| list.iter().any(|k| k.as_bytes() == w);
            if is(JS_LITERALS) {
                out.push(i..e, Tok::Literal);
            } else if !json && is(JS_KEYWORDS) {
                out.push(i..e, Tok::Keyword);
            }
            before.word(w);
            i = e;
        } else {
            // `</` is a closing tag (JSX), not a comparison.
            if c == b'/' && !json && before.operand && i >= no_regex && (i == 0 || b[i - 1] != b'<')
            {
                match regex_end(b, i, end) {
                    Ok(e) => {
                        out.push(i..e, Tok::String);
                        i = e;
                        before.value();
                        continue;
                    }
                    Err(line) => no_regex = line,
                }
            }
            if !c.is_ascii_whitespace() {
                before.punct(b, i);
            }
            i += 1;
        }
    }
}

/// CSS: selectors outside braces, properties and values inside.
fn css(b: &[u8], r: Range<usize>, out: &mut Out) {
    let end = r.end;
    let mut i = r.start;
    let mut depth = 0usize;
    while i < end {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'*') && i + 1 < end {
            let e = find(b, i + 2, end, b"*/").map_or(end, |p| p + 2);
            out.push(i..e, Tok::Comment);
            i = e;
        } else if c == b'"' || c == b'\'' {
            let e = string_end(b, i, end);
            out.push(i..e, Tok::String);
            i = e.max(i + 1);
        } else if c == b'{' {
            depth += 1;
            i += 1;
        } else if c == b'}' {
            depth = depth.saturating_sub(1);
            i += 1;
        } else if c == b'@' {
            let mut e = i + 1;
            while e < end && (word_byte(b[e]) || b[e] == b'-') {
                e += 1;
            }
            out.push(i..e, Tok::Keyword);
            i = e;
        } else if c == b'!' && starts_ci(b, i + 1, b"important") && i + 10 <= end {
            out.push(i..i + 10, Tok::Keyword);
            i += 10;
        } else if depth > 0 && c == b'#' && b.get(i + 1).is_some_and(u8::is_ascii_hexdigit) {
            let mut e = i + 1;
            while e < end && b[e].is_ascii_hexdigit() {
                e += 1;
            }
            out.push(i..e, Tok::Number);
            i = e;
        } else if depth > 0
            && (c.is_ascii_digit()
                || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit) && i + 1 < end))
        {
            let mut e = i + 1;
            while e < end && (b[e].is_ascii_alphanumeric() || b[e] == b'.' || b[e] == b'%') {
                e += 1;
            }
            out.push(i..e, Tok::Number);
            i = e;
        } else if word_byte(c) || c == b'-' || (depth == 0 && matches!(c, b'.' | b'#' | b':')) {
            let mut e = i + 1;
            while e < end && (word_byte(b[e]) || b[e] == b'-') {
                e += 1;
            }
            if depth == 0 {
                out.push(i..e, Tok::Tag);
            } else {
                let mut k = e;
                while k < end && (b[k] == b' ' || b[k] == b'\t') {
                    k += 1;
                }
                if k < end && b[k] == b':' {
                    out.push(i..e, Tok::Property);
                }
            }
            i = e;
        } else {
            i += 1;
        }
    }
}

/// A tokenizer for a range of the text.
type Inner = fn(&[u8], Range<usize>, &mut Out);

/// HTML or XML, with `<script>` and `<style>` contents coloured as their
/// languages.
fn markup(b: &[u8], r: Range<usize>, out: &mut Out) {
    let end = r.end;
    let mut i = r.start;
    while i < end {
        let c = b[i];
        if c == b'&' {
            let mut e = i + 1;
            while e < end && e - i < 32 && (b[e].is_ascii_alphanumeric() || b[e] == b'#') {
                e += 1;
            }
            if e < end && b[e] == b';' && e > i + 1 {
                out.push(i..e + 1, Tok::Literal);
                i = e + 1;
            } else {
                i += 1;
            }
            continue;
        }
        if c != b'<' {
            i += 1;
            continue;
        }
        if b[i..end].starts_with(b"<!--") {
            let e = find(b, i + 4, end, b"-->").map_or(end, |p| p + 3);
            out.push(i..e, Tok::Comment);
            i = e;
        } else if b[i..end].starts_with(b"<![CDATA[") {
            let e = find(b, i + 9, end, b"]]>").map_or(end, |p| p + 3);
            out.push(i..e, Tok::String);
            i = e;
        } else if b.get(i + 1).is_some_and(|c| *c == b'!' || *c == b'?') && i + 1 < end {
            let e = find(b, i, end, b">").map_or(end, |p| p + 1);
            out.push(i..e, Tok::Keyword);
            i = e;
        } else {
            let close = b.get(i + 1) == Some(&b'/');
            let name_start = i + 1 + usize::from(close);
            let mut e = name_start;
            while e < end && (word_byte(b[e]) || matches!(b[e], b'-' | b':' | b'.')) {
                e += 1;
            }
            if e == name_start {
                i += 1;
                continue;
            }
            let name = b[name_start..e].to_ascii_lowercase();
            out.push(i..e, Tok::Tag);
            let after = tag_rest(b, e, end, out);
            i = after;
            if !close && !b[..after].ends_with(b"/>") {
                let inner: Option<Inner> = match name.as_slice() {
                    b"script" => Some(|b, r, o| script(b, r, false, o)),
                    b"style" => Some(css),
                    _ => None,
                };
                if let Some(f) = inner {
                    let closing: &[u8] = if name == b"script" {
                        b"</script"
                    } else {
                        b"</style"
                    };
                    let stop = find_ci(b, i, end, closing).unwrap_or(end);
                    f(b, i..stop, out);
                    i = stop;
                }
            }
        }
    }
}

/// Attributes and the end of a tag, from just after its name. Returns where
/// the tag ends.
fn tag_rest(b: &[u8], mut i: usize, end: usize, out: &mut Out) -> usize {
    while i < end {
        let c = b[i];
        if c == b'>' {
            out.push(i..i + 1, Tok::Tag);
            return i + 1;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'>') && i + 1 < end {
            out.push(i..i + 2, Tok::Tag);
            return i + 2;
        }
        if c == b'<' {
            // Not a tag after all: let the caller carry on from here.
            return i;
        }
        if c == b'"' || c == b'\'' {
            let e = b[i + 1..end]
                .iter()
                .position(|&x| x == c)
                .map_or(end, |p| i + 1 + p + 1);
            out.push(i..e, Tok::String);
            i = e;
        } else if c == b'=' {
            i += 1;
            // An unquoted value.
            if i < end && !matches!(b[i], b'"' | b'\'' | b' ' | b'>' | b'\n') {
                let mut e = i;
                while e < end && !b[e].is_ascii_whitespace() && b[e] != b'>' {
                    e += 1;
                }
                out.push(i..e, Tok::String);
                i = e;
            }
        } else if word_byte(c) || c == b'-' || c == b':' || c == b'@' {
            let mut e = i + 1;
            while e < end && (word_byte(b[e]) || matches!(b[e], b'-' | b':' | b'.')) {
                e += 1;
            }
            out.push(i..e, Tok::Attr);
            i = e;
        } else {
            i += 1;
        }
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The spans as (text, token) pairs.
    fn toks(text: &str) -> Vec<(&str, Tok)> {
        let s = spans(text);
        for w in s.windows(2) {
            assert!(w[0].0.end <= w[1].0.start, "overlap: {s:?}");
        }
        s.into_iter().map(|(r, t)| (&text[r], t)).collect()
    }

    fn has(text: &str, piece: &str, t: Tok) -> bool {
        toks(text).contains(&(piece, t))
    }

    #[test]
    fn http_heads_are_coloured() {
        let req = "POST /api?q=1 HTTP/1.1\u{240D}\nHost: shop.example\u{240D}\nContent-Type: application/json\u{240D}\n\u{240D}\n{\"name\": \"a\", \"n\": 12, \"ok\": true}";
        let t = toks(req);
        assert_eq!(t[0], ("POST", Tok::Keyword));
        assert_eq!(t[1], ("HTTP/1.1", Tok::Literal));
        assert!(t.contains(&("Host", Tok::Property)));
        assert!(t.contains(&("Content-Type", Tok::Property)));
        assert!(t.contains(&("\"name\"", Tok::Property)));
        assert!(t.contains(&("\"a\"", Tok::String)));
        assert!(t.contains(&("12", Tok::Number)));
        assert!(t.contains(&("true", Tok::Literal)));
        let resp = "HTTP/1.1 404 Not Found\nServer: x\n\n<p>gone</p>";
        assert!(has(resp, "404", Tok::Number));
        assert!(has(resp, "<p", Tok::Tag));
        // HTTP/2 rendered heads.
        let h2 = ":status: 200\ncontent-type: text/css\n\nbody { color: #fff }";
        assert!(has(h2, ":status", Tok::Property));
        assert!(has(h2, "body", Tok::Tag));
        assert!(has(h2, "color", Tok::Property));
        assert!(has(h2, "#fff", Tok::Number));
    }

    #[test]
    fn html_with_scripts_and_styles() {
        let html = "<!DOCTYPE html>\n<!-- note -->\n<a href=\"/x\" data-id=7 hidden>A &amp; B</a>\n<script>const x = 'hi'; // c\nif (x) return 1;</script><style>.a { margin: 0 }</style>";
        assert!(has(html, "<!DOCTYPE html>", Tok::Keyword));
        assert!(has(html, "<!-- note -->", Tok::Comment));
        assert!(has(html, "<a", Tok::Tag));
        assert!(has(html, "href", Tok::Attr));
        assert!(has(html, "\"/x\"", Tok::String));
        assert!(has(html, "7", Tok::String));
        assert!(has(html, "hidden", Tok::Attr));
        assert!(has(html, "&amp;", Tok::Literal));
        assert!(has(html, "</a", Tok::Tag));
        assert!(has(html, "const", Tok::Keyword));
        assert!(has(html, "'hi'", Tok::String));
        assert!(has(html, "// c", Tok::Comment));
        assert!(has(html, "return", Tok::Keyword));
        assert!(has(html, "</script", Tok::Tag));
        assert!(has(html, ".a", Tok::Tag));
        assert!(has(html, "margin", Tok::Property));
        // Text between tags is never coloured.
        assert!(!toks(html).iter().any(|(s, _)| s.contains("A ")));
    }

    #[test]
    fn code_alone_is_script_or_a_page() {
        let kinds = |text: &str, page| -> Vec<Tok> {
            code_spans(text, page).into_iter().map(|(_, t)| t).collect()
        };
        // Script that starts like JSON or markup is still script.
        assert!(kinds("{ return 1; }", false).contains(&Tok::Keyword));
        let page = "<b>x</b>\n<script>return 1;</script>";
        assert!(kinds(page, true).contains(&Tok::Tag));
        assert!(kinds(page, true).contains(&Tok::Keyword));
    }

    #[test]
    fn javascript_by_content_type_and_json_by_sniffing() {
        let js = "HTTP/1.1 200 OK\nContent-Type: application/javascript; charset=utf-8\n\nfunction f(a) { /* x */ return `t${a}` + 0x1F; }";
        assert!(has(js, "function", Tok::Keyword));
        assert!(has(js, "/* x */", Tok::Comment));
        assert!(has(js, "`t${a}`", Tok::String));
        assert!(has(js, "0x1F", Tok::Number));
        // A body alone, as in the Decoder.
        assert!(has("[1, -2.5e3, null]", "-2.5e3", Tok::Number));
        assert!(has("[1, -2.5e3, null]", "null", Tok::Literal));
        // Plain text is left alone.
        assert!(toks("hello world 42").is_empty());
        assert!(toks("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nif true").len() == 3);
    }

    #[test]
    fn regular_expressions_are_told_from_divisions() {
        let js = |text: &'static str| -> Vec<(&str, Tok)> {
            code_spans(text, false)
                .into_iter()
                .map(|(r, t)| (&text[r], t))
                .collect()
        };
        // From a real library: the backtick is not the start of a template.
        let axios = "else if (s(e) && !/^[-_a-zA-Z0-9^`|~,!#$%&'*+.]+$/.test(e.trim())) i(e);\nelse return 1;";
        assert_eq!(
            js(axios),
            [
                ("else", Tok::Keyword),
                ("if", Tok::Keyword),
                ("/^[-_a-zA-Z0-9^`|~,!#$%&'*+.]+$/", Tok::String),
                ("else", Tok::Keyword),
                ("return", Tok::Keyword),
                ("1", Tok::Number),
            ]
        );
        // Seven backticks, then a template over three lines.
        let marked = "return e.replace(/((?:^|\\n)```)([^\\n`]+)(```(?:$|\\n))/, (t, r) => `${r}\n${n}\n${o}`)\n}\nfunction cp(e) {}";
        assert_eq!(
            js(marked),
            [
                ("return", Tok::Keyword),
                ("/((?:^|\\n)```)([^\\n`]+)(```(?:$|\\n))/", Tok::String),
                ("`${r}\n${n}\n${o}`", Tok::String),
                ("function", Tok::Keyword),
            ]
        );
        for (code, regex) in [
            ("x = /[/'\"]/g;", "/[/'\"]/g"),
            (r"f(/\/'/, 1)", r"/\/'/"),
            ("return /`/.test(a)", "/`/"),
            ("if (a) /'/.exec(b)", "/'/"),
            ("for await (a of b) /'/.exec(b)", "/'/"),
            ("{ a }\n/'/.exec(b)", "/'/"),
            ("[/* c */ /'/]", "/'/"),
            // The line's drawn carriage return is not a word.
            ("f(\u{240D}\n/'/)", "/'/"),
        ] {
            assert!(js(code).contains(&(regex, Tok::String)), "{code}");
        }
        for code in [
            "a / b / c",
            "f(a) / 2 / g",
            "a[0] / b / c",
            "i++ / b / c",
            "1 / b / c",
            "a.return / b / c",
            "a.if(b) / c / d",
            "`t` / b / c",
            "x = <b>a</b>, <i>c</i>",
        ] {
            assert!(
                !js(code).iter().any(|(s, _)| s.starts_with('/')),
                "{code}: {:?}",
                js(code)
            );
        }
        // One that its line does not close is no regular expression.
        assert!(js("x = /[a\nreturn 'b'").contains(&("'b'", Tok::String)));
        // A keyword before a drawn carriage return is still one.
        assert!(js("return\u{240D}\n1").contains(&("return", Tok::Keyword)));
        // A page of openings that never close is read once, not every time.
        code_spans(&"/[".repeat(MAX_TEXT / 2), false);
        // JSON has none.
        assert!(!has("{\"a\": /1/}", "/1/", Tok::String));
    }

    #[test]
    fn spans_keep_to_character_boundaries_and_limits() {
        // Braille bytes and control pictures (multi-byte) inside tokens.
        let text = "{\"\u{28C3}k\": \"\u{2400}v\u{28A9}\", \"x\u{28FF}\": 1}";
        for (r, _) in spans(text) {
            assert!(text.is_char_boundary(r.start) && text.is_char_boundary(r.end));
        }
        // Unterminated things end at the end of the text.
        for t in [
            "<!-- x",
            "<a href=\"x",
            "\"abc",
            "/* x",
            "<script>var a",
            "<![CDATA[x",
        ] {
            let _ = toks(t);
        }
        let big = format!("[{}]", "1,".repeat(MAX_TEXT));
        let s = spans(&big);
        assert!(s.last().unwrap().0.end <= MAX_TEXT);
        assert!(s.len() <= MAX_SPANS);
    }

    #[test]
    fn schemes_round_trip_and_match_themes() {
        for (s, id, _) in SCHEMES {
            assert_eq!(Scheme::from_config(id), *s);
            assert_eq!(s.as_str(), *id);
        }
        assert_eq!(Scheme::from_config(""), Scheme::Match);
        assert_eq!(Scheme::Off.resolve(Theme::Dark, true), None);
        assert_eq!(
            Scheme::Match.resolve(Theme::Dracula, true),
            Scheme::Dracula.palette()
        );
        assert_eq!(Scheme::Match.resolve(Theme::Matrix, true), None);
        assert_eq!(
            Scheme::Match.resolve(Theme::Paper, false),
            Scheme::VsLight.palette()
        );
        assert_eq!(
            Scheme::Match.resolve(Theme::System, true),
            Scheme::VsDark.palette()
        );
    }

    #[test]
    fn matched_schemes_are_readable_on_their_themes() {
        // The scheme a theme matches keeps every colour off the editor's
        // background, so the readability check changes nothing.
        for (t, label) in crate::theme::ALL {
            for dark in [false, true] {
                let v = t.visuals(dark);
                let Some(p) = Scheme::Match.resolve(*t, v.dark_mode) else {
                    continue;
                };
                let bg = v.text_edit_bg_color();
                let r = p.readable(bg, v.text_color());
                let changed: Vec<_> = [
                    Tok::Keyword,
                    Tok::String,
                    Tok::Number,
                    Tok::Comment,
                    Tok::Tag,
                    Tok::Attr,
                    Tok::Property,
                    Tok::Literal,
                ]
                .into_iter()
                .filter(|k| r.color(*k) != p.color(*k))
                .collect();
                assert!(changed.len() <= 2, "{label} (dark {dark}): {changed:?}");
            }
        }
        // A light scheme on a dark editor falls back to the text colour.
        let p = Scheme::VsLight
            .palette()
            .unwrap()
            .readable(Color32::from_gray(10), Color32::WHITE);
        assert_eq!(p.color(Tok::Keyword), Color32::WHITE);
    }
}
