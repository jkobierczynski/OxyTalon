//! Response modification (Burp's "Response modification rules"): a pipeline
//! stage after match-and-replace that rewrites HTML responses so a tester
//! can work with them in the browser: hidden fields shown, disabled fields
//! enabled, length limits and client-side validation removed, CSS, object
//! tags or JavaScript stripped, and `Secure` dropped from cookies.
//!
//! Each toggle is off by default and may carry a flow-query filter. The
//! HTML toggles apply only to `text/html` and XHTML responses; `remove-secure`
//! to any response that sets a cookie. Two toggles are risky and must be
//! confirmed when switched on (`remove-js` breaks most modern applications,
//! `remove-secure` weakens the tester's own session).
//!
//! The HTML is rewritten with a small tag scanner, not a parser: text,
//! comments, unchanged tags and the content of `<script>`, `<style>` and
//! `<textarea>` are copied byte for byte; a changed tag keeps its other
//! attributes as written. Edits are made on the decoded body, which is sent
//! without `Content-Encoding` (and HTTP/1.x `Transfer-Encoding`) and with
//! `Content-Length` set, like match-and-replace body rules. The response as
//! the server sent it stays in the flow's `original_response`, and the
//! hook note `response_mod modified` says what changed.
//!
//! Setting `proxy.response_mods`, person-only, audited
//! `proxy.response_mods.set`, event `ResponseModsChanged`.

use std::sync::{Arc, Mutex, Weak};

use oxytalon_model::{Error, HookEvent, Origin};
use oxytalon_proxy::pipeline::{HeadLines, set_content_length};
use oxytalon_proxy::{BoxFuture, Direction, Interest, Message, Outcome, Stage, Verdict};
use oxytalon_store::Query;
use serde::{Deserialize, Serialize};

use crate::hooks::{flow_view, without_codings};
use crate::{Engine, EventKind};

pub(crate) const SETTING: &str = "proxy.response_mods";
const MAX_FILTER: usize = 4096;

/// One toggle of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ModInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// Switching it on needs an explicit confirmation.
    pub risky: bool,
}

/// Every toggle, in the order they are shown and applied.
pub const CATALOGUE: &[ModInfo] = &[
    ModInfo {
        id: "unhide-hidden",
        title: "Unhide hidden form fields",
        description: "type=hidden inputs become visible text inputs, outlined in red",
        risky: false,
    },
    ModInfo {
        id: "enable-disabled",
        title: "Enable disabled form fields",
        description: "remove disabled from inputs, selects, buttons, text areas, options and fieldsets",
        risky: false,
    },
    ModInfo {
        id: "remove-maxlength",
        title: "Remove input field length limits",
        description: "remove maxlength from inputs and text areas",
        risky: false,
    },
    ModInfo {
        id: "remove-validation",
        title: "Remove JavaScript form validation",
        description: "remove onsubmit and add novalidate on forms; remove required, pattern, min, max and minlength",
        risky: false,
    },
    ModInfo {
        id: "remove-css",
        title: "Remove CSS",
        description: "strip <style> elements, stylesheet links and style attributes",
        risky: false,
    },
    ModInfo {
        id: "remove-objects",
        title: "Remove object tags",
        description: "strip <object>, <embed> and <applet>",
        risky: false,
    },
    ModInfo {
        id: "remove-js",
        title: "Remove all JavaScript",
        description: "strip <script> elements, on* handlers and javascript: URLs; breaks most modern applications",
        risky: true,
    },
    ModInfo {
        id: "remove-secure",
        title: "Remove secure flag from cookies",
        description: "drop Secure (and SameSite=None, which needs it) from Set-Cookie; __Secure- and __Host- cookies are left alone; weakens your own session",
        risky: true,
    },
];

fn info(id: &str) -> Option<&'static ModInfo> {
    CATALOGUE.iter().find(|m| m.id == id)
}

/// One toggle's setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseMod {
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    /// Apply only to responses whose flow matches this query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
}

/// Every toggle's setting, in catalogue order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseMods {
    #[serde(default)]
    pub mods: Vec<ResponseMod>,
}

impl Default for ResponseMods {
    fn default() -> Self {
        Self {
            mods: CATALOGUE
                .iter()
                .map(|m| ResponseMod {
                    id: m.id.into(),
                    enabled: false,
                    filter: None,
                })
                .collect(),
        }
    }
}

impl ResponseMods {
    /// Check ids and filters; every toggle of the catalogue present, in its
    /// order (missing ones off).
    pub fn checked(self) -> Result<Self, Error> {
        let mut out = Self::default();
        let mut seen = Vec::new();
        for m in self.mods {
            if info(&m.id).is_none() {
                let ids: Vec<&str> = CATALOGUE.iter().map(|m| m.id).collect();
                return Err(Error::invalid(format!(
                    "unknown response modification {:?}; use one of {}",
                    m.id,
                    ids.join(", ")
                )));
            }
            if seen.contains(&m.id) {
                return Err(Error::invalid(format!("{} is listed twice", m.id)));
            }
            let filter = m
                .filter
                .map(|f| f.trim().to_string())
                .filter(|f| !f.is_empty());
            if let Some(f) = &filter {
                if f.len() > MAX_FILTER {
                    return Err(Error::invalid(format!(
                        "{}: the filter is longer than {MAX_FILTER} bytes",
                        m.id
                    )));
                }
                crate::parse_query(f)
                    .map_err(|e| Error::invalid(format!("{} filter: {}", m.id, e.message)))?;
            }
            seen.push(m.id.clone());
            let slot = out.mods.iter_mut().find(|s| s.id == m.id).expect("known");
            slot.enabled = m.enabled;
            slot.filter = filter;
        }
        Ok(out)
    }

    pub fn is_on(&self, id: &str) -> bool {
        self.mods.iter().any(|m| m.id == id && m.enabled)
    }
}

/// The settings, with the catalogue.
#[derive(Debug, Clone, Serialize)]
pub struct ResponseModsView {
    pub mods: Vec<ResponseMod>,
    pub catalogue: &'static [ModInfo],
    /// No setting is stored: everything is off.
    pub is_default: bool,
}

/// What the stage runs: the toggles that are on, with their filters.
#[derive(Default)]
pub(crate) struct Compiled {
    on: Vec<(&'static str, Option<Query>)>,
}

impl Compiled {
    fn new(s: &ResponseMods) -> Self {
        let on = s
            .mods
            .iter()
            .filter(|m| m.enabled)
            .filter_map(|m| {
                let id = info(&m.id)?.id;
                let q = m.filter.as_deref().and_then(|f| crate::parse_query(f).ok());
                Some((id, q))
            })
            .collect();
        Self { on }
    }

    fn html_on(&self) -> bool {
        self.on.iter().any(|(id, _)| *id != "remove-secure")
    }

    fn secure_on(&self) -> bool {
        self.on.iter().any(|(id, _)| *id == "remove-secure")
    }
}

/// The engine's live copy.
#[derive(Default)]
pub(crate) struct ModsState {
    settings: Mutex<Arc<ResponseMods>>,
    compiled: Mutex<Arc<Compiled>>,
}

impl ModsState {
    fn set(&self, s: ResponseMods) {
        *self.compiled.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(Compiled::new(&s));
        *self.settings.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(s);
    }

    fn get(&self) -> Arc<ResponseMods> {
        self.settings
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn compiled(&self) -> Arc<Compiled> {
        self.compiled
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl Engine {
    fn stored_response_mods(&self) -> Result<Option<ResponseMods>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(None),
            Some(v) => serde_json::from_value::<ResponseMods>(v)
                .map_err(|e| Error::internal(format!("{SETTING}: {e}")))?
                .checked()
                .map(Some),
        }
    }

    /// Read the stored settings into the live copy (at open).
    pub(crate) fn load_response_mods(&self) -> Result<(), Error> {
        let s = self.stored_response_mods()?.unwrap_or_default();
        self.response_mods.set(s);
        Ok(())
    }

    /// The response modification settings. A read.
    pub fn response_mods(&self) -> Result<ResponseModsView, Error> {
        Ok(ResponseModsView {
            mods: self.response_mods.get().mods.clone(),
            catalogue: CATALOGUE,
            is_default: self.stored_response_mods()?.is_none(),
        })
    }

    /// Replace the response modification settings (person-only, audited
    /// `proxy.response_mods.set`). Switching a risky toggle on needs
    /// `confirm_risky`.
    pub fn set_response_mods(
        &self,
        actor: &Origin,
        settings: ResponseMods,
        confirm_risky: bool,
    ) -> Result<ResponseModsView, Error> {
        crate::agent::human_only(actor, "change response modification")?;
        let settings = settings.checked()?;
        let before = self.response_mods.get();
        let newly_risky: Vec<&str> = CATALOGUE
            .iter()
            .filter(|m| m.risky && settings.is_on(m.id) && !before.is_on(m.id))
            .map(|m| m.id)
            .collect();
        if !newly_risky.is_empty() && !confirm_risky {
            return Err(Error::invalid(format!(
                "{} must be confirmed: {}",
                newly_risky.join(" and "),
                newly_risky
                    .iter()
                    .filter_map(|id| info(id))
                    .map(|m| m.description)
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        }
        self.store().set_setting(
            actor,
            SETTING,
            &serde_json::to_value(&settings).map_err(|e| Error::internal(e.to_string()))?,
            "proxy.response_mods.set",
            &serde_json::json!({ "settings": settings, "risky_confirmed": newly_risky }),
        )?;
        self.response_mods.set(settings);
        self.publish(actor, EventKind::ResponseModsChanged);
        self.response_mods()
    }

    pub(crate) fn response_mods_compiled(&self) -> Arc<Compiled> {
        self.response_mods.compiled()
    }
}

// ---------------------------------------------------------------------------
// The stage

pub(crate) struct ResponseModStage(pub(crate) Weak<Engine>);

impl ResponseModStage {
    fn compiled(&self) -> Arc<Compiled> {
        match self.0.upgrade() {
            Some(e) => e.response_mods_compiled(),
            None => Arc::new(Compiled::default()),
        }
    }

    fn limits(&self) -> oxytalon_http::DecodeLimits {
        self.0
            .upgrade()
            .map(|e| e.decode_limits())
            .unwrap_or_default()
    }
}

/// Whether a head says its body is HTML.
pub fn is_html(head: &[u8]) -> bool {
    header_values(head, b"content-type").any(|v| {
        let v = v.trim_ascii().to_ascii_lowercase();
        v.starts_with(b"text/html") || v.starts_with(b"application/xhtml+xml")
    })
}

fn header_values<'a>(head: &'a [u8], name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
    head.split(|b| *b == b'\n').skip(1).filter_map(move |line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|b| *b == b':')?;
        (colon > 0 && line[..colon].trim_ascii().eq_ignore_ascii_case(name))
            .then(|| &line[colon + 1..])
    })
}

impl Stage for ResponseModStage {
    fn name(&self) -> &'static str {
        "response_mod"
    }

    fn interest(&self, msg: &Message) -> Interest {
        if msg.direction != Direction::Response {
            return Interest::None;
        }
        let c = self.compiled();
        if c.html_on() && is_html(&msg.head) {
            return Interest::Body;
        }
        if c.secure_on() && header_values(&msg.head, b"set-cookie").next().is_some() {
            let body_filter = c
                .on
                .iter()
                .any(|(id, q)| *id == "remove-secure" && q.as_ref().is_some_and(Query::needs_body));
            return if body_filter {
                Interest::Body
            } else {
                Interest::Head
            };
        }
        Interest::None
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        let c = self.compiled();
        let view = flow_view(msg);
        let applies = |id: &str| {
            c.on.iter().any(|(on, q)| {
                *on == id
                    && q.as_ref()
                        .is_none_or(|q| q.matches_flow_of(None, &view, msg.person.as_deref()))
            })
        };
        let mut notes: Vec<String> = Vec::new();
        let mut head = msg.head.clone();
        let mut body = None;

        if applies("remove-secure") {
            let s = drop_secure(&head);
            if s.removed > 0 {
                head = s.head;
                let mut n = format!("remove-secure: Secure dropped from {} cookie(s)", s.removed);
                if s.samesite > 0 {
                    n.push_str(&format!(", SameSite=None from {}", s.samesite));
                }
                notes.push(n);
            }
            if s.prefixed > 0 {
                notes.push(format!(
                    "remove-secure: {} __Secure-/__Host- cookie(s) left as they are",
                    s.prefixed
                ));
            }
        }

        let ops = HtmlOps {
            unhide: applies("unhide-hidden"),
            enable: applies("enable-disabled"),
            maxlength: applies("remove-maxlength"),
            validation: applies("remove-validation"),
            css: applies("remove-css"),
            objects: applies("remove-objects"),
            js: applies("remove-js"),
        };
        if ops.any()
            && is_html(&msg.head)
            && let Some(raw) = &msg.body
        {
            let d = oxytalon_http::decode_message(&msg.head, raw, false, &self.limits());
            let (src, decoded) = if d.changed() && d.complete && d.remaining.is_empty() {
                (Some(d.body.clone()), true)
            } else if !d.changed() && d.remaining.is_empty() {
                (Some(raw.clone()), false)
            } else {
                notes.push(format!(
                    "HTML toggles skipped: the body could not be decoded ({})",
                    d.summary()
                ));
                (None, false)
            };
            if let Some(src) = src {
                let (out, counts) = rewrite_html(&src, &ops);
                if out != src {
                    head = if decoded {
                        without_codings(&head, msg.is_h2(), out.len())
                    } else {
                        set_content_length(&head, out.len())
                    };
                    notes.push(counts.summary());
                    if decoded {
                        notes.push(format!(
                            "body decoded ({}) and sent without its codings",
                            d.undone.join(", ")
                        ));
                    }
                    body = Some(out);
                }
            }
        }

        let changed = head != msg.head || body.is_some();
        let verdict = if !changed {
            Verdict::pass()
        } else {
            Verdict {
                outcome: Outcome::Replace { head, body },
                event: Some(HookEvent {
                    stage: "response_mod".into(),
                    action: "modified".into(),
                    direction: msg.direction.as_str().into(),
                    actor: None,
                    detail: Some(notes.join("; ")),
                }),
            }
        };
        Box::pin(std::future::ready(verdict))
    }
}

// ---------------------------------------------------------------------------
// Set-Cookie

/// A head with `Secure` dropped from its cookies.
pub struct SecureDropped {
    pub head: Vec<u8>,
    /// Cookies that lost `Secure`.
    pub removed: usize,
    /// Of those, cookies that also lost `SameSite=None` (browsers refuse it
    /// without `Secure`).
    pub samesite: usize,
    /// `__Secure-` and `__Host-` cookies left alone (browsers refuse them
    /// without `Secure`).
    pub prefixed: usize,
}

pub fn drop_secure(head: &[u8]) -> SecureDropped {
    let mut lines = HeadLines::parse(head);
    let (mut removed, mut samesite, mut prefixed) = (0, 0, 0);
    for (i, line) in lines.lines.iter_mut().enumerate() {
        let h2 = line.first() == Some(&b':');
        if (i == 0 && !h2)
            || !HeadLines::name(line)
                .trim_ascii()
                .eq_ignore_ascii_case(b"set-cookie")
        {
            continue;
        }
        let colon = HeadLines::name(line).len();
        let value = line[colon + 1..].to_vec();
        let parts: Vec<&[u8]> = value.split(|b| *b == b';').collect();
        let cookie_name = parts[0]
            .split(|b| *b == b'=')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        let attr = |p: &[u8], want: &[u8]| p.trim_ascii().eq_ignore_ascii_case(want);
        if !parts.iter().skip(1).any(|p| attr(p, b"secure")) {
            continue;
        }
        if cookie_name.starts_with(b"__Secure-") || cookie_name.starts_with(b"__Host-") {
            prefixed += 1;
            continue;
        }
        let mut dropped_samesite = false;
        let kept: Vec<&[u8]> = parts
            .iter()
            .enumerate()
            .filter(|(j, p)| {
                if *j == 0 {
                    return true;
                }
                if attr(p, b"secure") {
                    return false;
                }
                let compact: Vec<u8> = p
                    .iter()
                    .filter(|b| !b.is_ascii_whitespace())
                    .copied()
                    .collect();
                if compact.eq_ignore_ascii_case(b"samesite=none") {
                    dropped_samesite = true;
                    return false;
                }
                true
            })
            .map(|(_, p)| *p)
            .collect();
        let mut out = line[..=colon].to_vec();
        out.extend_from_slice(&kept.join(&b';'));
        *line = out;
        removed += 1;
        samesite += usize::from(dropped_samesite);
    }
    SecureDropped {
        head: if removed > 0 {
            lines.render()
        } else {
            head.to_vec()
        },
        removed,
        samesite,
        prefixed,
    }
}

// ---------------------------------------------------------------------------
// HTML

/// Which HTML rewrites to make.
#[derive(Debug, Clone, Copy, Default)]
pub struct HtmlOps {
    pub unhide: bool,
    pub enable: bool,
    pub maxlength: bool,
    pub validation: bool,
    pub css: bool,
    pub objects: bool,
    pub js: bool,
}

impl HtmlOps {
    pub fn any(&self) -> bool {
        self.unhide
            || self.enable
            || self.maxlength
            || self.validation
            || self.css
            || self.objects
            || self.js
    }
}

/// What a rewrite changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HtmlCounts {
    pub unhidden: usize,
    pub enabled: usize,
    pub maxlength: usize,
    pub validation: usize,
    pub css: usize,
    pub objects: usize,
    pub scripts: usize,
    pub handlers: usize,
}

impl HtmlCounts {
    fn summary(&self) -> String {
        let all = [
            ("unhide-hidden", self.unhidden, "field(s)"),
            ("enable-disabled", self.enabled, "field(s)"),
            ("remove-maxlength", self.maxlength, "limit(s)"),
            ("remove-validation", self.validation, "attribute(s)"),
            ("remove-css", self.css, "style(s)"),
            ("remove-objects", self.objects, "object(s)"),
            ("remove-js", self.scripts, "script(s)"),
            (
                "remove-js",
                self.handlers,
                "handler(s) or javascript: URL(s)",
            ),
        ];
        all.iter()
            .filter(|(_, n, _)| *n > 0)
            .map(|(id, n, what)| format!("{id}: {n} {what}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub(crate) struct Attr {
    /// Lower-cased name.
    pub name: String,
    /// The attribute as written (name, `=`, quoted or bare value).
    raw: std::ops::Range<usize>,
    /// The value without quotes.
    pub value: Option<std::ops::Range<usize>>,
}

pub(crate) struct Tag {
    pub name: String,
    name_raw: std::ops::Range<usize>,
    pub attrs: Vec<Attr>,
    pub self_closing: bool,
    /// Just after `>`.
    pub end: usize,
}

/// Parse the start tag at `src[at] == b'<'` (followed by a letter).
/// `None` when it never ends (then it is text).
pub(crate) fn parse_tag(src: &[u8], at: usize) -> Option<Tag> {
    let mut j = at + 1;
    let name_start = j;
    while j < src.len() && (src[j].is_ascii_alphanumeric() || matches!(src[j], b'-' | b':' | b'_'))
    {
        j += 1;
    }
    let name_raw = name_start..j;
    let name = String::from_utf8_lossy(&src[name_raw.clone()]).to_ascii_lowercase();
    let mut attrs = Vec::new();
    loop {
        while j < src.len() && src[j].is_ascii_whitespace() {
            j += 1;
        }
        match src.get(j)? {
            b'>' => {
                return Some(Tag {
                    name,
                    name_raw,
                    attrs,
                    self_closing: false,
                    end: j + 1,
                });
            }
            b'/' if src.get(j + 1) == Some(&b'>') => {
                return Some(Tag {
                    name,
                    name_raw,
                    attrs,
                    self_closing: true,
                    end: j + 2,
                });
            }
            b'/' => {
                j += 1;
                continue;
            }
            _ => {}
        }
        let a_start = j;
        while j < src.len() && !src[j].is_ascii_whitespace() && !matches!(src[j], b'=' | b'>') {
            if src[j] == b'/' && src.get(j + 1) == Some(&b'>') {
                break;
            }
            j += 1;
        }
        let a_name = String::from_utf8_lossy(&src[a_start..j]).to_ascii_lowercase();
        let mut k = j;
        while k < src.len() && src[k].is_ascii_whitespace() {
            k += 1;
        }
        let mut value = None;
        if src.get(k) == Some(&b'=') {
            k += 1;
            while k < src.len() && src[k].is_ascii_whitespace() {
                k += 1;
            }
            match src.get(k)? {
                q @ (b'"' | b'\'') => {
                    let close = src[k + 1..].iter().position(|b| b == q)? + k + 1;
                    value = Some(k + 1..close);
                    j = close + 1;
                }
                _ => {
                    let v = k;
                    while k < src.len() && !src[k].is_ascii_whitespace() && src[k] != b'>' {
                        k += 1;
                    }
                    value = Some(v..k);
                    j = k;
                }
            }
        }
        if !a_name.is_empty() {
            attrs.push(Attr {
                name: a_name,
                raw: a_start..j,
                value,
            });
        }
    }
}

pub(crate) fn find_ci(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from >= hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|p| p + from)
}

/// The end of the raw-text element `name` whose start tag ends at `from`:
/// just past the `>` of its closing tag (the end of input if there is none).
pub(crate) fn raw_text_end(src: &[u8], from: usize, name: &str) -> usize {
    let close = format!("</{name}");
    let mut at = from;
    while let Some(p) = find_ci(src, at, close.as_bytes()) {
        let after = p + close.len();
        if src
            .get(after)
            .is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
        {
            let end = src[after..]
                .iter()
                .position(|b| *b == b'>')
                .map_or(src.len(), |e| after + e + 1);
            return end;
        }
        at = after;
    }
    src.len()
}

/// The end of a nestable element (`object`, `applet`) starting at `at`.
fn element_end(src: &[u8], from: usize, name: &str) -> usize {
    let open = format!("<{name}");
    let close = format!("</{name}");
    let mut depth = 1;
    let mut at = from;
    loop {
        let o = find_ci(src, at, open.as_bytes());
        let c = find_ci(src, at, close.as_bytes());
        match (o, c) {
            (_, None) => return src.len(),
            (Some(o), Some(c)) if o < c => {
                depth += 1;
                at = o + open.len();
            }
            (_, Some(c)) => {
                depth -= 1;
                let end = src[c..]
                    .iter()
                    .position(|b| *b == b'>')
                    .map_or(src.len(), |e| c + e + 1);
                if depth == 0 {
                    return end;
                }
                at = end;
            }
        }
    }
}

const FORM_FIELDS: &[&str] = &[
    "input", "select", "button", "textarea", "option", "optgroup", "fieldset",
];
const VALIDATION: &[&str] = &["required", "pattern", "min", "max", "minlength"];
const URL_ATTRS: &[&str] = &["href", "src", "action", "formaction", "xlink:href"];

/// Rewrite an HTML document. Bytes not touched by an operation are copied
/// as they are.
pub fn rewrite_html(src: &[u8], ops: &HtmlOps) -> (Vec<u8>, HtmlCounts) {
    let mut out = Vec::with_capacity(src.len());
    let mut n = HtmlCounts::default();
    let mut i = 0;
    while i < src.len() {
        let Some(off) = src[i..].iter().position(|b| *b == b'<') else {
            out.extend_from_slice(&src[i..]);
            break;
        };
        out.extend_from_slice(&src[i..i + off]);
        i += off;
        if src[i..].starts_with(b"<!--") {
            let end = find_ci(src, i + 4, b"-->").map_or(src.len(), |e| e + 3);
            out.extend_from_slice(&src[i..end]);
            i = end;
            continue;
        }
        match src.get(i + 1) {
            Some(b) if b.is_ascii_alphabetic() => {}
            Some(b'/' | b'!' | b'?') => {
                let end = src[i..]
                    .iter()
                    .position(|b| *b == b'>')
                    .map_or(src.len(), |e| i + e + 1);
                out.extend_from_slice(&src[i..end]);
                i = end;
                continue;
            }
            _ => {
                out.push(b'<');
                i += 1;
                continue;
            }
        }
        let Some(tag) = parse_tag(src, i) else {
            out.extend_from_slice(&src[i..]);
            break;
        };
        let raw_text = matches!(tag.name.as_str(), "script" | "style" | "textarea" | "title");
        let elem_end = if raw_text && !tag.self_closing {
            raw_text_end(src, tag.end, &tag.name)
        } else {
            tag.end
        };

        // Whole elements removed.
        let attr_val = |name: &str| {
            tag.attrs
                .iter()
                .find(|a| a.name == name)
                .and_then(|a| a.value.clone())
                .map(|r| src[r].to_ascii_lowercase())
        };
        let remove_to = match tag.name.as_str() {
            "script" if ops.js => {
                n.scripts += 1;
                Some(elem_end)
            }
            "style" if ops.css => {
                n.css += 1;
                Some(elem_end)
            }
            "link"
                if ops.css
                    && attr_val("rel").is_some_and(|r| {
                        r.split(|b| b.is_ascii_whitespace())
                            .any(|w| w == b"stylesheet")
                    }) =>
            {
                n.css += 1;
                Some(tag.end)
            }
            "object" | "applet" if ops.objects => {
                n.objects += 1;
                Some(if tag.self_closing {
                    tag.end
                } else {
                    element_end(src, tag.end, &tag.name)
                })
            }
            "embed" if ops.objects => {
                n.objects += 1;
                Some(tag.end)
            }
            _ => None,
        };
        if let Some(end) = remove_to {
            i = end;
            continue;
        }

        // Attribute edits.
        let field = FORM_FIELDS.contains(&tag.name.as_str());
        let hidden_input =
            tag.name == "input" && attr_val("type").is_some_and(|t| t.trim_ascii() == b"hidden");
        let mut keep: Vec<&Attr> = Vec::new();
        let mut added: Vec<String> = Vec::new();
        let mut changed = false;
        for a in &tag.attrs {
            let name = a.name.as_str();
            let drop = if ops.js && name.len() > 2 && name.starts_with("on") {
                n.handlers += 1;
                true
            } else if ops.js
                && URL_ATTRS.contains(&name)
                && a.value.clone().is_some_and(|v| {
                    let v: Vec<u8> = src[v]
                        .iter()
                        .filter(|b| !b.is_ascii_whitespace())
                        .map(u8::to_ascii_lowercase)
                        .collect();
                    v.starts_with(b"javascript:")
                })
            {
                n.handlers += 1;
                added.push(format!("{name}=\"#\""));
                true
            } else if ops.unhide && hidden_input && name == "type" {
                n.unhidden += 1;
                added.push("type=\"text\"".into());
                added.push("data-oxytalon=\"unhidden\"".into());
                true
            } else if ops.unhide && hidden_input && name == "style" {
                true
            } else if ops.css && name == "style" {
                n.css += 1;
                true
            } else if ops.enable && field && name == "disabled" {
                n.enabled += 1;
                true
            } else if ops.maxlength
                && matches!(tag.name.as_str(), "input" | "textarea")
                && name == "maxlength"
            {
                n.maxlength += 1;
                true
            } else if ops.validation
                && ((matches!(tag.name.as_str(), "input" | "textarea" | "select")
                    && VALIDATION.contains(&name))
                    || (tag.name == "form" && name == "onsubmit"))
            {
                n.validation += 1;
                true
            } else {
                false
            };
            if drop {
                changed = true;
            } else {
                keep.push(a);
            }
        }
        if ops.unhide && hidden_input {
            // The outline survives remove-css: it is what shows the field.
            added.push("style=\"outline:2px dashed #d33\"".into());
            changed = true;
        }
        if ops.validation && tag.name == "form" && !tag.attrs.iter().any(|a| a.name == "novalidate")
        {
            n.validation += 1;
            added.push("novalidate".into());
            changed = true;
        }
        if changed {
            out.push(b'<');
            out.extend_from_slice(&src[tag.name_raw.clone()]);
            for a in keep {
                out.push(b' ');
                out.extend_from_slice(&src[a.raw.clone()]);
            }
            for a in added {
                out.push(b' ');
                out.extend_from_slice(a.as_bytes());
            }
            out.extend_from_slice(if tag.self_closing { b" />" } else { b">" });
        } else {
            out.extend_from_slice(&src[i..tag.end]);
        }
        out.extend_from_slice(&src[tag.end..elem_end]);
        i = elem_end;
    }
    (out, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rw(src: &str, ops: HtmlOps) -> (String, HtmlCounts) {
        let (out, n) = rewrite_html(src.as_bytes(), &ops);
        (String::from_utf8(out).unwrap(), n)
    }

    #[test]
    fn nothing_on_copies_every_byte() {
        let page = "<!doctype html><html><!-- <script>x</script> --><body a=1 B='2' c>\
                    <p>1 < 2 && 3 > 2</p><script>if (a<b) document.write('<input type=hidden>')</script>\
                    <textarea maxlength=3><input disabled></textarea><br/></body></html><unterminated";
        let (out, n) = rw(page, HtmlOps::default());
        assert_eq!(out, page);
        assert_eq!(n, HtmlCounts::default());
    }

    #[test]
    fn form_toggles_rewrite_only_the_tags_they_touch() {
        let page = "<form action=/x onsubmit=\"return check()\"><input type=\"hidden\" name=csrf value=\"a b\">\
                    <INPUT TYPE=text MaxLength='5' required pattern=\"\\d+\" disabled data-x=\"1\">\
                    <select disabled><option disabled>o</option></select>\
                    <textarea maxlength=9 disabled><input type=hidden></textarea>\
                    <a href=\"/keep\" disabled>link</a></form>";
        let ops = HtmlOps {
            unhide: true,
            enable: true,
            maxlength: true,
            validation: true,
            ..Default::default()
        };
        let (out, n) = rw(page, ops);
        assert!(out.contains("<form action=/x novalidate>"), "{out}");
        assert!(
            out.contains("<input name=csrf value=\"a b\" type=\"text\" data-oxytalon=\"unhidden\" style=\"outline:2px dashed #d33\">"),
            "{out}"
        );
        assert!(out.contains("<INPUT TYPE=text data-x=\"1\">"), "{out}");
        assert!(out.contains("<select><option>o</option></select>"), "{out}");
        // Text-area content is text, not markup.
        assert!(
            out.contains("<textarea><input type=hidden></textarea>"),
            "{out}"
        );
        // A disabled attribute on a link is not a form field's.
        assert!(out.contains("<a href=\"/keep\" disabled>"), "{out}");
        assert_eq!(n.unhidden, 1);
        assert_eq!(n.enabled, 4);
        assert_eq!(n.maxlength, 2);
        // required, pattern, onsubmit, novalidate.
        assert_eq!(n.validation, 4);
    }

    #[test]
    fn javascript_css_and_objects_are_stripped() {
        let page = "<head><style>p{}</style><link rel=\"preload stylesheet\" href=a.css>\
                    <link rel=icon href=i.png><script src=a.js></script>\
                    <SCRIPT>var s = \"</scriptx>\";</SCRIPT ></head>\
                    <body onload=\"go()\" style=\"color:red\"><a href=\" JavaScript:alert(1)\">x</a>\
                    <object data=a><object data=b></object><param name=p></object>\
                    <embed src=e.swf><p>after</p></body>";
        let ops = HtmlOps {
            js: true,
            css: true,
            objects: true,
            ..Default::default()
        };
        let (out, n) = rw(page, ops);
        assert_eq!(
            out,
            "<head><link rel=icon href=i.png></head><body><a href=\"#\">x</a><p>after</p></body>"
        );
        assert_eq!(n.scripts, 2);
        assert_eq!(n.handlers, 2);
        assert_eq!(n.css, 3);
        assert_eq!(n.objects, 2);
    }

    #[test]
    fn an_unhidden_field_keeps_its_outline_without_css() {
        let ops = HtmlOps {
            unhide: true,
            css: true,
            ..Default::default()
        };
        let (out, _) = rw("<input style=\"display:none\" type=hidden name=a>", ops);
        assert_eq!(
            out,
            "<input name=a type=\"text\" data-oxytalon=\"unhidden\" style=\"outline:2px dashed #d33\">"
        );
    }

    #[test]
    fn secure_is_dropped_except_from_prefixed_cookies() {
        let head = b"HTTP/1.1 200 OK\r\nSet-Cookie: s=1; Path=/; Secure; HttpOnly\r\n\
                     set-cookie: t=2; SameSite=None; secure\r\nSet-Cookie: __Host-u=3; Secure; Path=/\r\n\
                     Set-Cookie: v=4; Path=/\r\nX-Secure: Secure\r\n\r\n";
        let s = drop_secure(head);
        assert_eq!(
            String::from_utf8(s.head).unwrap(),
            "HTTP/1.1 200 OK\r\nSet-Cookie: s=1; Path=/; HttpOnly\r\nset-cookie: t=2\r\n\
             Set-Cookie: __Host-u=3; Secure; Path=/\r\nSet-Cookie: v=4; Path=/\r\nX-Secure: Secure\r\n\r\n"
        );
        assert_eq!((s.removed, s.samesite, s.prefixed), (2, 1, 1));
        // HTTP/2 rendered heads too.
        let s = drop_secure(b":status: 200\nset-cookie: a=b; Secure\n\n");
        assert_eq!(s.head, b":status: 200\nset-cookie: a=b\n\n");
        // Nothing to do: unchanged bytes.
        let plain = b"HTTP/1.1 200 OK\nSet-Cookie: a=b\n\n";
        assert_eq!(drop_secure(plain).head, plain);
    }

    #[test]
    fn settings_are_checked_and_completed() {
        let s = ResponseMods {
            mods: vec![ResponseMod {
                id: "remove-css".into(),
                enabled: true,
                filter: Some("  host=a.test ".into()),
            }],
        }
        .checked()
        .unwrap();
        assert_eq!(s.mods.len(), CATALOGUE.len());
        assert_eq!(s.mods[4].id, "remove-css");
        assert_eq!(s.mods[4].filter.as_deref(), Some("host=a.test"));
        assert!(s.is_on("remove-css") && !s.is_on("remove-js"));
        let bad = |m: ResponseMod| ResponseMods { mods: vec![m] }.checked().unwrap_err();
        bad(ResponseMod {
            id: "convert-https".into(),
            enabled: true,
            filter: None,
        });
        bad(ResponseMod {
            id: "remove-js".into(),
            enabled: true,
            filter: Some("host=(".into()),
        });
        let twice = ResponseMods {
            mods: vec![
                ResponseMod {
                    id: "remove-css".into(),
                    enabled: true,
                    filter: None,
                };
                2
            ],
        };
        twice.checked().unwrap_err();
    }

    #[test]
    fn html_is_recognised_by_content_type() {
        assert!(is_html(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        ));
        assert!(is_html(
            b":status: 200\ncontent-type: application/xhtml+xml\n\n"
        ));
        assert!(!is_html(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
        ));
        assert!(!is_html(b"HTTP/1.1 200 OK\r\n\r\n"));
    }
}
