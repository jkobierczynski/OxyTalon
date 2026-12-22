//! Fonts and sizes per kind of text, chosen in the Appearance window and kept
//! in the config file. Window-free, so it is unit-tested.
//!
//! Each [`TextKind`] gets a font family of its own (`oxy-body`, `oxy-code`,
//! ...): the chosen font first, then egui's built-in fonts as fallbacks (so
//! icons and symbols keep working). egui's `Proportional` and `Monospace`
//! families follow the body and code choices, so text drawn with a plain
//! `FontId` follows them too. A second set of families (`oxy-preview-*`)
//! holds the draft shown in the Appearance window's preview.
//!
//! Font files are system fonts found by [`scan`] in the usual font
//! directories; [`read_faces`] reads their names from the `name` table, and
//! [`load`] checks a file with egui's own font loader (behind
//! `catch_unwind`, because a broken font panics there) before it is used.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use egui::epaint::text::{FontData, FontDefinitions, FontFamily, Fonts, TextOptions};
use egui::{Color32, FontId, TextStyle};
use serde::{Deserialize, Serialize};

/// The kinds of text the app draws, each with its own font and size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TextKind {
    Body,
    Button,
    Heading,
    Small,
    Code,
    Editor,
}

pub const KINDS: [TextKind; 6] = [
    TextKind::Body,
    TextKind::Button,
    TextKind::Heading,
    TextKind::Small,
    TextKind::Code,
    TextKind::Editor,
];

impl TextKind {
    pub fn label(self) -> &'static str {
        match self {
            TextKind::Body => "Body text",
            TextKind::Button => "Buttons and menus",
            TextKind::Heading => "Headings",
            TextKind::Small => "Small text",
            TextKind::Code => "Code and data",
            TextKind::Editor => "Message editor",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            TextKind::Body => "Labels, lists and most of the text in the views",
            TextKind::Button => "Buttons, tabs, menus and check boxes",
            TextKind::Heading => "View and section titles",
            TextKind::Small => "Hints, captions and group labels",
            TextKind::Code => "Tables, URLs, filters and other fixed-width text",
            TextKind::Editor => "Raw requests and responses, and the hex view",
        }
    }

    /// egui's default size for this kind (the editor's own default is 13).
    pub fn default_size(self) -> f32 {
        match self {
            TextKind::Heading => 18.0,
            TextKind::Small => 9.0,
            _ => 13.0,
        }
    }

    /// Fixed-width by default.
    pub fn mono(self) -> bool {
        matches!(self, TextKind::Code | TextKind::Editor)
    }

    fn key(self) -> &'static str {
        match self {
            TextKind::Body => "body",
            TextKind::Button => "button",
            TextKind::Heading => "heading",
            TextKind::Small => "small",
            TextKind::Code => "code",
            TextKind::Editor => "editor",
        }
    }

    fn index(self) -> usize {
        KINDS.iter().position(|k| *k == self).unwrap_or(0)
    }
}

/// Which font a kind of text uses.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FontChoice {
    /// egui's built-in sans for prose, its monospace for code.
    #[default]
    Default,
    /// The built-in sans (Ubuntu Light).
    Sans,
    /// The built-in monospace (Hack).
    Mono,
    /// A font file on this machine; `index` is the face in a collection.
    File {
        path: PathBuf,
        #[serde(default)]
        index: u32,
        /// The name shown, as read from the font.
        #[serde(default)]
        name: String,
    },
}

impl FontChoice {
    pub fn label(&self, kind: TextKind) -> String {
        match self {
            FontChoice::Default if kind.mono() => "Default (built-in monospace)".into(),
            FontChoice::Default => "Default (built-in sans)".into(),
            FontChoice::Sans => "Built-in sans".into(),
            FontChoice::Mono => "Built-in monospace".into(),
            FontChoice::File { path, name, .. } if name.is_empty() => path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            FontChoice::File { name, .. } => name.clone(),
        }
    }

    /// The font-data key of a file choice.
    fn data_key(&self) -> Option<String> {
        match self {
            FontChoice::File { path, index, .. } => {
                Some(format!("file:{}#{index}", path.display()))
            }
            _ => None,
        }
    }
}

/// One kind of text: its font and size (`0` is the default size).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TextSetting {
    #[serde(default)]
    pub font: FontChoice,
    #[serde(default)]
    pub size: f32,
}

pub const MIN_SIZE: f32 = 6.0;
pub const MAX_SIZE: f32 = 48.0;

/// Fonts and sizes for every kind of text.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FontSettings {
    #[serde(default)]
    pub body: TextSetting,
    #[serde(default)]
    pub button: TextSetting,
    #[serde(default)]
    pub heading: TextSetting,
    #[serde(default)]
    pub small: TextSetting,
    #[serde(default)]
    pub code: TextSetting,
    #[serde(default)]
    pub editor: TextSetting,
}

impl FontSettings {
    pub fn is_default(&self) -> bool {
        *self == FontSettings::default()
    }

    pub fn get(&self, kind: TextKind) -> &TextSetting {
        match kind {
            TextKind::Body => &self.body,
            TextKind::Button => &self.button,
            TextKind::Heading => &self.heading,
            TextKind::Small => &self.small,
            TextKind::Code => &self.code,
            TextKind::Editor => &self.editor,
        }
    }

    pub fn get_mut(&mut self, kind: TextKind) -> &mut TextSetting {
        match kind {
            TextKind::Body => &mut self.body,
            TextKind::Button => &mut self.button,
            TextKind::Heading => &mut self.heading,
            TextKind::Small => &mut self.small,
            TextKind::Code => &mut self.code,
            TextKind::Editor => &mut self.editor,
        }
    }

    /// The size in points: the default when unset, else clamped.
    pub fn size(&self, kind: TextKind) -> f32 {
        let s = self.get(kind).size;
        if s.is_finite() && s > 0.0 {
            s.clamp(MIN_SIZE, MAX_SIZE)
        } else {
            kind.default_size()
        }
    }

    /// The font files these settings use.
    pub fn files(&self) -> Vec<FontChoice> {
        let mut out: Vec<FontChoice> = Vec::new();
        for k in KINDS {
            let f = &self.get(k).font;
            if matches!(f, FontChoice::File { .. }) && !out.contains(f) {
                out.push(f.clone());
            }
        }
        out
    }
}

/// Which set of families: the one the app uses, or the preview's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Set {
    Applied,
    Preview,
}

impl Set {
    fn prefix(self) -> &'static str {
        match self {
            Set::Applied => "oxy",
            Set::Preview => "oxy-preview",
        }
    }
}

/// The family of a kind of text in a set.
pub fn family(set: Set, kind: TextKind) -> FontFamily {
    FontFamily::Name(format!("{}-{}", set.prefix(), kind.key()).into())
}

/// Font files read and checked, by data key. A file that failed keeps its
/// error, so it is not read again every frame.
#[derive(Default)]
pub struct FontStore {
    loaded: HashMap<String, Result<Arc<FontData>, String>>,
}

impl FontStore {
    /// Load (once) and check the file of a choice; `None` for built-ins.
    pub fn get(&mut self, choice: &FontChoice) -> Option<Result<Arc<FontData>, String>> {
        let FontChoice::File { path, index, .. } = choice else {
            return None;
        };
        let key = choice.data_key()?;
        Some(
            self.loaded
                .entry(key)
                .or_insert_with(|| load(path, *index).map(Arc::new))
                .clone(),
        )
    }
}

/// Largest font file read (CJK fonts run to tens of MiB).
const MAX_FONT_FILE: u64 = 64 << 20;

/// Read a font file and check that egui can use it.
pub fn load(path: &Path, index: u32) -> Result<FontData, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_FONT_FILE {
        return Err(format!("{}: larger than 64 MiB", path.display()));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    check(bytes, index).map_err(|e| format!("{}: {e}", path.display()))
}

/// Check font bytes: a readable sfnt header and names, then a layout with
/// egui's own loader, which panics on fonts it cannot parse.
pub fn check(mut bytes: Vec<u8>, index: u32) -> Result<FontData, String> {
    let faces =
        read_faces(&mut std::io::Cursor::new(&bytes)).ok_or("not a TrueType or OpenType font")?;
    if !faces.iter().any(|f| f.index == index) {
        return Err(format!("no face {index} in this file"));
    }
    hide_glyph_pictures(&mut bytes, index);
    let data = FontData::from_blob(Arc::new(bytes), index);
    let mut defs = FontDefinitions::empty();
    defs.font_data
        .insert("candidate".into(), Arc::new(data.clone()));
    defs.families
        .insert(FontFamily::Proportional, vec!["candidate".into()]);
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let mut fonts = Fonts::new(TextOptions::default(), defs);
        let g = fonts.with_pixels_per_point(1.0).layout_no_wrap(
            "Ag0 {}".into(),
            FontId::proportional(13.0),
            Color32::WHITE,
        );
        g.size().x > 0.0
    }));
    match ok {
        Ok(true) => Ok(data),
        Ok(false) => Err("the font draws no text".into()),
        Err(_) => Err("egui cannot read this font".into()),
    }
}

/// Hide a face's glyph pictures from egui, so its text is drawn from the
/// outlines in the colour asked for. egui 0.38 takes any glyph with a picture
/// for an emoji in colours of its own; it cannot draw the black-and-white
/// bitmaps many text fonts carry for small sizes (`EBDT`: Calibri, Cambria,
/// MS Gothic and other Windows fonts), draws the outline in white instead and
/// keeps that white on every theme. `COLR` version 0 layers are hidden for
/// the same reason (their outlines are complete); fonts that are pictures
/// only (`CBDT`, `sbix`, `COLR` version 1) stay as they are.
///
/// Only table names in memory change, to ones that sort in the same place.
fn hide_glyph_pictures(bytes: &mut [u8], index: u32) {
    let at = |b: &[u8], i: usize| b.get(i..i + 4).map(be32);
    let face = if bytes.starts_with(b"ttcf") {
        at(bytes, 12 + index as usize * 4).unwrap_or(0) as usize
    } else {
        0
    };
    let Some(n) = bytes.get(face + 4..face + 6).map(be16) else {
        return;
    };
    for i in 0..n as usize {
        let rec = face + 12 + i * 16;
        let Some(tag) = bytes.get(rec..rec + 4) else {
            return;
        };
        let hide = match tag {
            b"EBDT" | b"EBLC" => true,
            b"COLR" => at(bytes, rec + 8)
                .and_then(|o| bytes.get(o as usize..o as usize + 2))
                .is_some_and(|v| be16(v) == 0),
            _ => false,
        };
        if hide {
            bytes[rec + 3] = b'~';
        }
    }
}

/// Font definitions for the applied settings and the preview draft. Files
/// that fail to load are left out (their kind falls back to the built-in
/// font) and their errors returned.
pub fn definitions(
    applied: &FontSettings,
    preview: &FontSettings,
    store: &mut FontStore,
) -> (FontDefinitions, Vec<String>) {
    let mut defs = FontDefinitions::default();
    let sans = defs
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let mono = defs
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();
    let mut errors = Vec::new();
    for (set, settings) in [(Set::Applied, applied), (Set::Preview, preview)] {
        for kind in KINDS {
            let choice = &settings.get(kind).font;
            let base = match choice {
                FontChoice::Sans => &sans,
                FontChoice::Mono => &mono,
                _ if kind.mono() => &mono,
                _ => &sans,
            };
            let mut list = Vec::new();
            match store.get(choice) {
                Some(Ok(data)) => {
                    let key = choice.data_key().unwrap_or_default();
                    defs.font_data.insert(key.clone(), data);
                    list.push(key);
                }
                Some(Err(e)) if !errors.contains(&e) => errors.push(e),
                _ => {}
            }
            list.extend(base.iter().cloned());
            if set == Set::Applied {
                // Plain `FontId::proportional`/`monospace` follow body and code.
                match kind {
                    TextKind::Body => {
                        defs.families.insert(FontFamily::Proportional, list.clone());
                    }
                    TextKind::Code => {
                        defs.families.insert(FontFamily::Monospace, list.clone());
                    }
                    _ => {}
                }
            }
            defs.families.insert(family(set, kind), list);
        }
    }
    (defs, errors)
}

/// The text styles of a set, sizes multiplied by `scale`.
pub fn text_styles(
    settings: &FontSettings,
    set: Set,
    scale: f32,
    mut styles: BTreeMap<TextStyle, FontId>,
) -> BTreeMap<TextStyle, FontId> {
    for (style, kind) in [
        (TextStyle::Body, TextKind::Body),
        (TextStyle::Button, TextKind::Button),
        (TextStyle::Heading, TextKind::Heading),
        (TextStyle::Small, TextKind::Small),
        (TextStyle::Monospace, TextKind::Code),
    ] {
        styles.insert(
            style,
            FontId::new(settings.size(kind) * scale, family(set, kind)),
        );
    }
    styles
}

// ---- Fonts for text drawn with an explicit FontId ------------------------

/// Whether [`definitions`] have been installed (the named families exist).
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// Applied sizes per kind, as `f32` bits (0 = the default).
static SIZES: [AtomicU32; 6] = [const { AtomicU32::new(0) }; 6];

/// Note what was installed, for [`code`], [`body`] and [`editor`].
pub fn set_applied(settings: &FontSettings) {
    for k in KINDS {
        SIZES[k.index()].store(settings.size(k).to_bits(), Ordering::Relaxed);
    }
    INSTALLED.store(true, Ordering::Relaxed);
}

fn applied_size(kind: TextKind) -> f32 {
    let bits = SIZES[kind.index()].load(Ordering::Relaxed);
    if bits == 0 {
        kind.default_size()
    } else {
        f32::from_bits(bits)
    }
}

/// `base` (a size written for the default) scaled to the chosen size.
fn scaled(kind: TextKind, base: f32) -> f32 {
    // At the zoom of the pane being drawn (`crate::panes`).
    base * applied_size(kind) / kind.default_size() * crate::panes::scale()
}

/// Fixed-width text drawn at `base` points by default.
pub fn code(base: f32) -> FontId {
    FontId::new(scaled(TextKind::Code, base), FontFamily::Monospace)
}

/// Prose drawn at `base` points by default.
pub fn body(base: f32) -> FontId {
    FontId::new(scaled(TextKind::Body, base), FontFamily::Proportional)
}

/// The message editor's text drawn at `base` points by default.
pub fn editor(base: f32) -> FontId {
    let fam = if INSTALLED.load(Ordering::Relaxed) {
        family(Set::Applied, TextKind::Editor)
    } else {
        FontFamily::Monospace
    };
    FontId::new(scaled(TextKind::Editor, base), fam)
}

// ---- System fonts --------------------------------------------------------

/// A face in a font file on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontEntry {
    pub path: PathBuf,
    pub index: u32,
    pub family: String,
    pub style: String,
    /// The font says it is fixed-width (`post.isFixedPitch`).
    pub mono: bool,
}

impl FontEntry {
    pub fn name(&self) -> String {
        if self.style.is_empty() || self.style.eq_ignore_ascii_case("regular") {
            self.family.clone()
        } else {
            format!("{} {}", self.family, self.style)
        }
    }

    pub fn choice(&self) -> FontChoice {
        FontChoice::File {
            path: self.path.clone(),
            index: self.index,
            name: self.name(),
        }
    }
}

/// The usual font directories, from the given environment lookup.
pub fn font_dirs_from(env: impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    let get = |k: &str| env(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut dirs = Vec::new();
    if cfg!(windows) {
        dirs.push(
            get("WINDIR")
                .or_else(|| get("SystemRoot"))
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
                .join("Fonts"),
        );
        if let Some(l) = get("LOCALAPPDATA") {
            dirs.push(l.join("Microsoft").join("Windows").join("Fonts"));
        }
    } else if cfg!(target_os = "macos") {
        dirs.push("/System/Library/Fonts".into());
        dirs.push("/Library/Fonts".into());
        if let Some(h) = get("HOME") {
            dirs.push(h.join("Library").join("Fonts"));
        }
    } else {
        dirs.push("/usr/share/fonts".into());
        dirs.push("/usr/local/share/fonts".into());
        match get("XDG_DATA_HOME") {
            Some(d) => dirs.push(d.join("fonts")),
            None => {
                if let Some(h) = get("HOME") {
                    dirs.push(h.join(".local").join("share").join("fonts"));
                }
            }
        }
        if let Some(h) = get("HOME") {
            dirs.push(h.join(".fonts"));
        }
    }
    dirs
}

pub fn font_dirs() -> Vec<PathBuf> {
    font_dirs_from(|k| std::env::var(k).ok())
}

const MAX_FILES: usize = 5000;
const MAX_DEPTH: usize = 6;

/// Every face in the font files under `dirs`, sorted by name, one entry
/// per name (the first file wins).
pub fn scan(dirs: &[PathBuf]) -> Vec<FontEntry> {
    let mut files = Vec::new();
    for d in dirs {
        walk(d, 0, &mut files);
    }
    let mut out: Vec<FontEntry> = Vec::new();
    for path in files {
        let Ok(mut f) = std::fs::File::open(&path) else {
            continue;
        };
        for face in read_faces(&mut f).unwrap_or_default() {
            out.push(FontEntry {
                path: path.clone(),
                ..face
            });
        }
    }
    out.sort_by(|a, b| {
        a.name()
            .to_lowercase()
            .cmp(&b.name().to_lowercase())
            .then(a.path.cmp(&b.path))
    });
    out.dedup_by(|b, a| a.name() == b.name());
    out
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > MAX_DEPTH || out.len() >= MAX_FILES {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if out.len() >= MAX_FILES {
            return;
        }
        let p = e.path();
        let Ok(t) = e.file_type() else { continue };
        if t.is_dir() {
            walk(&p, depth + 1, out);
        } else if is_font_file(&p) {
            out.push(p);
        }
    }
}

fn is_font_file(p: &Path) -> bool {
    p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        matches!(
            e.to_ascii_lowercase().as_str(),
            "ttf" | "otf" | "ttc" | "otc"
        )
    })
}

// ---- Reading the sfnt tables we need -------------------------------------

/// The faces of a TrueType/OpenType file or collection, with names and the
/// fixed-width flag (path left empty). `None` when it is not one.
pub fn read_faces<R: Read + Seek>(r: &mut R) -> Option<Vec<FontEntry>> {
    let tag = read_at(r, 0, 4)?;
    let offsets: Vec<u32> = if tag == b"ttcf" {
        let n = be32(&read_at(r, 8, 4)?).min(64);
        let raw = read_at(r, 12, n as usize * 4)?;
        raw.chunks(4).map(be32).collect()
    } else {
        vec![0]
    };
    let mut out = Vec::new();
    for (index, off) in offsets.into_iter().enumerate() {
        if let Some(mut e) = read_face(r, off as u64) {
            e.index = index as u32;
            out.push(e);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn read_face<R: Read + Seek>(r: &mut R, at: u64) -> Option<FontEntry> {
    let head = read_at(r, at, 12)?;
    let version = &head[0..4];
    if !(version == [0, 1, 0, 0] || version == b"OTTO" || version == b"true") {
        return None;
    }
    let n = be16(&head[4..6]) as usize;
    if n == 0 || n > 200 {
        return None;
    }
    let dir = read_at(r, at + 12, n * 16)?;
    let mut tables = HashMap::new();
    for rec in dir.chunks(16) {
        let tag: [u8; 4] = rec[0..4].try_into().ok()?;
        tables.insert(tag, (be32(&rec[8..12]) as u64, be32(&rec[12..16]) as u64));
    }
    // What a usable outline font must have.
    for t in [b"cmap", b"head", b"hhea", b"hmtx", b"maxp"] {
        tables.get(t)?;
    }
    let &(name_off, name_len) = tables.get(b"name")?;
    if name_len > 1 << 20 {
        return None;
    }
    let name = read_at(r, name_off, name_len as usize)?;
    let (family, style) = names(&name)?;
    let mono = match tables.get(b"post") {
        Some(&(off, len)) if len >= 16 => read_at(r, off + 12, 4).is_some_and(|b| be32(&b) != 0),
        _ => false,
    };
    Some(FontEntry {
        path: PathBuf::new(),
        index: 0,
        family,
        style,
        mono,
    })
}

/// Family and style from a `name` table: the typographic names (16, 17)
/// when present, else 1 and 2; Windows English first.
fn names(t: &[u8]) -> Option<(String, String)> {
    if t.len() < 6 {
        return None;
    }
    let count = be16(&t[2..4]) as usize;
    let strings = be16(&t[4..6]) as usize;
    let mut best: HashMap<u16, (u8, String)> = HashMap::new();
    for i in 0..count {
        let rec = t.get(6 + i * 12..6 + i * 12 + 12)?;
        let (platform, encoding, language, id) = (
            be16(&rec[0..2]),
            be16(&rec[2..4]),
            be16(&rec[4..6]),
            be16(&rec[6..8]),
        );
        if !matches!(id, 1 | 2 | 16 | 17) {
            continue;
        }
        let (len, off) = (be16(&rec[8..10]) as usize, be16(&rec[10..12]) as usize);
        let Some(raw) = t.get(strings + off..strings + off + len) else {
            continue;
        };
        let (rank, text) = match (platform, encoding) {
            (3, 1 | 10) => (if language == 0x409 { 3 } else { 2 }, utf16be(raw)),
            (0, _) => (2, utf16be(raw)),
            (1, 0) if language == 0 => (1, raw.iter().map(|&b| b as char).collect()),
            _ => continue,
        };
        let text = text.trim().to_string();
        if text.is_empty() {
            continue;
        }
        if best.get(&id).is_none_or(|(r, _)| rank > *r) {
            best.insert(id, (rank, text));
        }
    }
    let pick = |a: u16, b: u16| {
        best.get(&a)
            .or_else(|| best.get(&b))
            .map(|(_, s)| s.clone())
    };
    let family = pick(16, 1)?;
    let style = pick(17, 2).unwrap_or_default();
    Some((family, style))
}

fn utf16be(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(be16).collect();
    String::from_utf16_lossy(&units)
}

fn read_at<R: Read + Seek>(r: &mut R, at: u64, len: usize) -> Option<Vec<u8>> {
    r.seek(SeekFrom::Start(at)).ok()?;
    let mut buf = vec![0; len];
    r.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin(name: &str) -> Vec<u8> {
        FontDefinitions::default().font_data[name].bytes().to_vec()
    }

    #[test]
    fn reads_names_and_fixed_width_of_the_builtin_fonts() {
        let hack = read_faces(&mut std::io::Cursor::new(builtin("Hack"))).unwrap();
        assert_eq!(hack.len(), 1);
        assert_eq!(hack[0].family, "Hack");
        assert!(hack[0].mono, "Hack is fixed-width");
        let ubuntu = read_faces(&mut std::io::Cursor::new(builtin("Ubuntu-Light"))).unwrap();
        assert!(ubuntu[0].family.starts_with("Ubuntu"), "{:?}", ubuntu[0]);
        assert!(!ubuntu[0].mono);
    }

    #[test]
    fn garbage_and_truncated_files_are_refused() {
        assert!(read_faces(&mut std::io::Cursor::new(b"not a font at all".to_vec())).is_none());
        assert!(check(b"\0\x01\0\0garbage".to_vec(), 0).is_err());
        let mut cut = builtin("Hack");
        cut.truncate(400);
        assert!(check(cut, 0).is_err());
        // A valid font is accepted, but only its own face.
        assert!(check(builtin("Hack"), 0).is_ok());
        assert!(check(builtin("Hack"), 3).is_err());
    }

    /// `font` with one more pair of tables: an 8 ppem black-and-white bitmap
    /// for glyphs 1 to 400, as Windows text fonts have.
    fn with_bitmaps(font: &[u8]) -> Vec<u8> {
        let mut eblc: Vec<u8> = Vec::new();
        let be = |v: &mut Vec<u8>, n: u32| v.extend(n.to_be_bytes());
        be(&mut eblc, 0x0002_0000);
        be(&mut eblc, 1); // one size
        be(&mut eblc, 56); // its subtable list
        be(&mut eblc, 8 + 20);
        be(&mut eblc, 1);
        be(&mut eblc, 0);
        eblc.extend([0; 24]); // line metrics
        eblc.extend([0, 1, 1, 0x90]); // glyphs 1 to 400
        eblc.extend([8, 8, 1, 1]); // ppem, depth, horizontal
        eblc.extend([0, 1, 1, 0x90]);
        be(&mut eblc, 8);
        // Index format 2: one size for all; image format 5.
        eblc.extend([0, 2, 0, 5]);
        be(&mut eblc, 4);
        be(&mut eblc, 8);
        eblc.extend([8, 8, 0, 8, 8, 0, 0, 8]);
        let mut ebdt = vec![0, 2, 0, 0];
        ebdt.resize(4 + 400 * 8, 0xFF);

        let n = be16(&font[4..6]) as usize;
        let mut dir: Vec<[u8; 16]> = font[12..12 + n * 16]
            .chunks(16)
            .map(|r| r.try_into().unwrap())
            .collect();
        let mut body = font[12 + n * 16..].to_vec();
        for r in &mut dir {
            let off = be32(&r[8..12]) + 32;
            r[8..12].copy_from_slice(&off.to_be_bytes());
        }
        for (tag, data) in [(b"EBDT", &ebdt), (b"EBLC", &eblc)] {
            while !body.len().is_multiple_of(4) {
                body.push(0);
            }
            let mut r = [0; 16];
            r[..4].copy_from_slice(tag);
            r[8..12].copy_from_slice(&((12 + (n + 2) * 16 + body.len()) as u32).to_be_bytes());
            r[12..].copy_from_slice(&(data.len() as u32).to_be_bytes());
            dir.push(r);
            body.extend(data);
        }
        dir.sort();
        let mut out = font[..12].to_vec();
        out[4..6].copy_from_slice(&((n + 2) as u16).to_be_bytes());
        out.extend(dir.concat());
        out.extend(body);
        out
    }

    /// Whether egui draws the letters as pictures, which ignore text colour.
    fn drawn_as_pictures(data: FontData) -> bool {
        let mut defs = FontDefinitions::empty();
        defs.font_data.insert("f".into(), Arc::new(data));
        defs.families
            .insert(FontFamily::Proportional, vec!["f".into()]);
        let g = Fonts::new(TextOptions::default(), defs)
            .with_pixels_per_point(1.0)
            .layout_no_wrap("Hello".into(), FontId::proportional(13.0), Color32::BLACK);
        g.rows[0].glyphs.iter().any(|g| g.is_color)
    }

    #[test]
    fn fonts_with_embedded_bitmaps_follow_the_text_colour() {
        let font = with_bitmaps(&builtin("Ubuntu-Light"));
        let raw = FontData::from_blob(Arc::new(font.clone()), 0);
        assert!(
            drawn_as_pictures(raw),
            "egui no longer needs the workaround"
        );
        assert!(!drawn_as_pictures(check(font, 0).unwrap()));
    }

    #[test]
    fn scan_finds_fonts_in_nested_directories_and_skips_others() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("truetype").join("hack");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("Hack-Regular.ttf"), builtin("Hack")).unwrap();
        std::fs::write(dir.path().join("Ubuntu.TTF"), builtin("Ubuntu-Light")).unwrap();
        std::fs::write(dir.path().join("broken.ttf"), b"nope").unwrap();
        std::fs::write(dir.path().join("readme.txt"), builtin("Hack")).unwrap();
        let found = scan(&[dir.path().to_path_buf(), dir.path().join("missing")]);
        let names: Vec<String> = found.iter().map(FontEntry::name).collect();
        assert_eq!(found.len(), 2, "{names:?}");
        assert!(names[0].starts_with("Hack"));
        assert!(found[0].mono && !found[1].mono);
        // Loading the scanned file works through the store.
        let mut store = FontStore::default();
        assert!(store.get(&found[0].choice()).unwrap().is_ok());
        let missing = FontChoice::File {
            path: dir.path().join("gone.ttf"),
            index: 0,
            name: "Gone".into(),
        };
        assert!(store.get(&missing).unwrap().is_err());
        assert!(store.get(&FontChoice::Mono).is_none());
    }

    #[test]
    fn definitions_bind_every_kind_with_fallbacks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Hack.ttf");
        std::fs::write(&path, builtin("Hack")).unwrap();
        let mut applied = FontSettings::default();
        applied.body.font = FontChoice::File {
            path: path.clone(),
            index: 0,
            name: "Hack".into(),
        };
        applied.code.font = FontChoice::Sans;
        let mut preview = applied.clone();
        preview.heading.font = FontChoice::File {
            path: dir.path().join("missing.ttf"),
            index: 0,
            name: "Missing".into(),
        };
        let mut store = FontStore::default();
        let (defs, errors) = definitions(&applied, &preview, &mut store);
        assert_eq!(errors.len(), 1, "{errors:?}");
        for set in [Set::Applied, Set::Preview] {
            for k in KINDS {
                let list = &defs.families[&family(set, k)];
                assert!(
                    list.iter().any(|n| n == "egui-icons"),
                    "{k:?} keeps fallbacks"
                );
            }
        }
        let key = applied.body.font.data_key().unwrap();
        assert_eq!(defs.families[&FontFamily::Proportional][0], key);
        assert_eq!(defs.families[&family(Set::Applied, TextKind::Body)][0], key);
        assert_eq!(defs.families[&FontFamily::Monospace][0], "Ubuntu-Light");
        // The missing heading font falls back to the built-in sans.
        assert_eq!(
            defs.families[&family(Set::Preview, TextKind::Heading)][0],
            "Ubuntu-Light"
        );
        assert!(defs.font_data.contains_key(&key));
    }

    #[test]
    fn sizes_default_clamp_and_scale() {
        let mut s = FontSettings::default();
        assert!(s.is_default());
        assert_eq!(s.size(TextKind::Heading), 18.0);
        s.body.size = 200.0;
        s.small.size = f32::NAN;
        s.code.size = 15.0;
        assert_eq!(s.size(TextKind::Body), MAX_SIZE);
        assert_eq!(s.size(TextKind::Small), 9.0);
        let styles = text_styles(&s, Set::Preview, 2.0, BTreeMap::new());
        assert_eq!(styles[&TextStyle::Monospace].size, 30.0);
        assert_eq!(
            styles[&TextStyle::Monospace].family,
            family(Set::Preview, TextKind::Code)
        );
    }

    #[test]
    fn settings_round_trip_through_json() {
        let mut s = FontSettings {
            editor: TextSetting {
                font: FontChoice::File {
                    path: "/fonts/x.ttc".into(),
                    index: 2,
                    name: "X Mono".into(),
                },
                size: 14.5,
            },
            ..Default::default()
        };
        s.button.font = FontChoice::Mono;
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<FontSettings>(&json).unwrap(), s);
        // Older or partial files read as defaults.
        let partial: FontSettings = serde_json::from_str(r#"{"code":{"size":12}}"#).unwrap();
        assert_eq!(partial.code.size, 12.0);
        assert_eq!(partial.body, TextSetting::default());
        assert_eq!(s.files().len(), 1);
    }

    #[test]
    fn font_dirs_per_platform() {
        let dirs = font_dirs_from(|k| match k {
            "HOME" => Some("/home/u".into()),
            "WINDIR" => Some(r"C:\Windows".into()),
            _ => None,
        });
        assert!(!dirs.is_empty());
        if cfg!(all(unix, not(target_os = "macos"))) {
            assert!(dirs.contains(&PathBuf::from("/usr/share/fonts")));
            assert!(dirs.contains(&PathBuf::from("/home/u/.local/share/fonts")));
        }
    }
}
