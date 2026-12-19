//! PwnFox support: the Firefox extension PwnFox gives each container tab a
//! colour and adds `X-PwnFox-Color: <colour>` to every request it sends, so
//! a tester can browse as several users side by side (one container per
//! account) and tell their traffic apart. The proxy stage `pwnfox` (first
//! in the pipeline) removes that header before anything else sees the
//! request, and the flow is recorded with the container's colour as its
//! highlight, as Burp's PwnFox extension does.
//!
//! PwnFox's colours are blue, turquoise, green, yellow, orange, red, pink
//! and purple; turquoise is shown as `cyan` and purple as `magenta` (the
//! highlight colours OxyTalon has). A value that is no colour still has its
//! header removed, with a note, and gives no highlight. A highlight the
//! person sets later replaces it; the stage never overwrites one.
//!
//! On by default (it only acts on requests that carry the header). Setting
//! `proxy.pwnfox`, person-only, audited `proxy.pwnfox.set`; switched off,
//! the header goes to the target as the browser sent it.

use std::sync::{Mutex, Weak};

use oxytalon_model::{Error, HookEvent, Origin};
use oxytalon_proxy::{BoxFuture, Direction, Interest, Message, Outcome, Stage, Verdict};
use serde::{Deserialize, Serialize};

use crate::Engine;

pub(crate) const SETTING: &str = "proxy.pwnfox";
/// The header PwnFox adds (matched in any case).
pub const HEADER: &str = "X-PwnFox-Color";
/// Every name the extension has used: its README and the Burp extension say
/// `X-PwnFox-Color`, while current Firefox builds of it send
/// `X-PwnFoxy-Color` (seen on 2026-12-19).
pub const HEADERS: [&str; 2] = [HEADER, "X-PwnFoxy-Color"];

fn is_ours(name: &[u8]) -> bool {
    HEADERS
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h.as_bytes()))
}
/// The stage's name in flow notes.
pub const STAGE: &str = "pwnfox";
/// The note's action when the flow takes a colour.
pub const HIGHLIGHTED: &str = "highlighted";

/// The settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PwnFoxSettings {
    /// Remove `X-PwnFox-Color` and highlight the flow with its colour.
    pub enabled: bool,
}

impl Default for PwnFoxSettings {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// The settings with whether any are stored.
#[derive(Debug, Clone, Serialize)]
pub struct PwnFoxView {
    pub settings: PwnFoxSettings,
    /// No setting is stored: the defaults apply (on).
    pub is_default: bool,
}

/// The engine's live copy.
#[derive(Default)]
pub(crate) struct PwnFoxState(Mutex<PwnFoxSettings>);

impl PwnFoxState {
    fn get(&self) -> PwnFoxSettings {
        *self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn set(&self, s: PwnFoxSettings) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = s;
    }
}

impl Engine {
    fn stored_pwnfox(&self) -> Result<Option<PwnFoxSettings>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| Error::internal(format!("{SETTING}: {e}"))),
        }
    }

    /// Read the stored settings into the live copy (at open).
    pub(crate) fn load_pwnfox(&self) -> Result<(), Error> {
        let s = self.stored_pwnfox()?.unwrap_or_default();
        self.pwnfox.set(s);
        Ok(())
    }

    /// The PwnFox settings. A read.
    pub fn pwnfox(&self) -> Result<PwnFoxView, Error> {
        Ok(PwnFoxView {
            settings: self.pwnfox.get(),
            is_default: self.stored_pwnfox()?.is_none(),
        })
    }

    /// Replace the PwnFox settings (person-only, audited
    /// `proxy.pwnfox.set`). They apply to the next request.
    pub fn set_pwnfox(
        &self,
        actor: &Origin,
        settings: PwnFoxSettings,
    ) -> Result<PwnFoxView, Error> {
        crate::agent::human_only(actor, "change the proxy's PwnFox settings")?;
        let v = serde_json::to_value(settings).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, SETTING, &v, "proxy.pwnfox.set", &v)?;
        self.pwnfox.set(settings);
        self.pwnfox()
    }

    pub(crate) fn pwnfox_enabled(&self) -> bool {
        self.pwnfox.get().enabled
    }

    /// Give a recorded flow its container's colour when the stage noted one
    /// (and the flow has no highlight yet).
    pub(crate) fn pwnfox_highlight(&self, id: i64, hooks: &[HookEvent]) {
        let Some(color) = color_of(hooks) else {
            return;
        };
        if let Err(e) = self.store().set_container_highlight(id, color) {
            tracing::warn!(flow = id, error = %e.message, "PwnFox colour not set");
        }
    }
}

/// The colour a flow's hook notes give it, if the stage noted one.
pub fn color_of(hooks: &[HookEvent]) -> Option<&str> {
    hooks
        .iter()
        .find(|h| h.stage == STAGE && h.action == HIGHLIGHTED)
        .and_then(|h| h.detail.as_deref())
        .and_then(|d| d.split_whitespace().next())
}

/// OxyTalon's highlight for a PwnFox colour (case-insensitive).
pub fn highlight_for(value: &str) -> Option<&'static str> {
    let v = value.trim().to_ascii_lowercase();
    Some(match v.as_str() {
        "turquoise" | "cyan" => "cyan",
        "purple" | "magenta" => "magenta",
        "blue" => "blue",
        "green" => "green",
        "yellow" => "yellow",
        "orange" => "orange",
        "red" => "red",
        "pink" => "pink",
        "gray" | "grey" => "gray",
        _ => return None,
    })
}

/// Remove every `X-PwnFox-Color` line (with its folded continuation lines)
/// from a head, keeping every other byte. Returns the new head and the
/// first value, or `None` when the head has no such header.
pub fn strip(head: &[u8]) -> Option<(Vec<u8>, String)> {
    let mut out = Vec::with_capacity(head.len());
    let mut value: Option<String> = None;
    let mut dropping = false;
    let mut first = true;
    let mut rest = head;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let (line, tail) = rest.split_at(end);
        rest = tail;
        let text = line
            .strip_suffix(b"\n")
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .unwrap_or(line);
        if first {
            first = false;
            // An HTTP/1.x start line, or the first line of an HTTP/2 head
            // (a pseudo-header, never this header).
            out.extend_from_slice(line);
            continue;
        }
        if text.is_empty() {
            // The end of the head: copy it and anything after as it is.
            out.extend_from_slice(line);
            out.extend_from_slice(rest);
            break;
        }
        if matches!(text.first(), Some(b' ' | b'\t')) {
            if dropping {
                continue;
            }
            out.extend_from_slice(line);
            continue;
        }
        let colon = text.iter().position(|b| *b == b':');
        let is_ours = colon.is_some_and(|i| is_ours(text[..i].trim_ascii()));
        dropping = is_ours;
        if is_ours {
            if value.is_none() {
                let i = colon.unwrap_or(0);
                value = Some(String::from_utf8_lossy(text[i + 1..].trim_ascii()).into_owned());
            }
            continue;
        }
        out.extend_from_slice(line);
    }
    value.map(|v| (out, v))
}

fn note(action: &str, detail: String) -> Option<HookEvent> {
    Some(HookEvent {
        stage: STAGE.into(),
        action: action.into(),
        direction: Direction::Request.as_str().into(),
        actor: None,
        detail: Some(detail),
    })
}

/// What the stage does to a request head: `None` leaves it alone.
pub fn process_head(head: &[u8]) -> Option<Verdict> {
    let (head, value) = strip(head)?;
    let shown: String = value.chars().take(40).collect();
    let event = match highlight_for(&value) {
        Some(c) if c.eq_ignore_ascii_case(value.trim()) => note(HIGHLIGHTED, c.to_string()),
        Some(c) => note(HIGHLIGHTED, format!("{c} (container {shown})")),
        None => note("stripped", format!("unknown container colour {shown:?}")),
    };
    Some(Verdict {
        outcome: Outcome::Replace { head, body: None },
        event,
    })
}

pub(crate) struct PwnFoxStage(pub(crate) Weak<Engine>);

impl PwnFoxStage {
    fn enabled(&self) -> bool {
        self.0.upgrade().is_some_and(|e| e.pwnfox_enabled())
    }
}

fn has_header(head: &[u8]) -> bool {
    HEADERS.iter().any(|h| {
        let needle = h.as_bytes();
        head.windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    })
}

impl Stage for PwnFoxStage {
    fn name(&self) -> &'static str {
        STAGE
    }

    fn interest(&self, msg: &Message) -> Interest {
        if msg.direction == Direction::Request && has_header(&msg.head) && self.enabled() {
            Interest::Head
        } else {
            Interest::None
        }
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        let verdict = (msg.direction == Direction::Request && self.enabled())
            .then(|| process_head(&msg.head))
            .flatten()
            .unwrap_or_else(Verdict::pass);
        Box::pin(std::future::ready(verdict))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_is_removed_and_every_other_byte_kept() {
        let head = b"GET /a HTTP/1.1\r\nHost: x\r\nX-PwnFox-Color: blue\r\nAccept: */*\r\n\r\n";
        let (out, v) = strip(head).unwrap();
        assert_eq!(v, "blue");
        assert_eq!(out, b"GET /a HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n");
    }

    #[test]
    fn any_case_folded_lines_lf_and_http2() {
        let head = b"GET / HTTP/1.1\nx-pwnfox-COLOR:  Turquoise\n more\nHost: x\n\n";
        let (out, v) = strip(head).unwrap();
        assert_eq!(v, "Turquoise");
        assert_eq!(out, b"GET / HTTP/1.1\nHost: x\n\n");

        let h2 = b":method: GET\r\n:path: /\r\nx-pwnfox-color: purple\r\naccept: */*\r\n\r\n";
        let (out, v) = strip(h2).unwrap();
        assert_eq!(v, "purple");
        assert_eq!(out, b":method: GET\r\n:path: /\r\naccept: */*\r\n\r\n");
    }

    #[test]
    fn the_newer_pwnfoxy_name_is_handled_too() {
        let head = b"GET / HTTP/1.1\r\nHost: x\r\nX-PwnFoxy-Color: green\r\nPriority: u=2\r\n\r\n";
        assert!(has_header(head));
        let (out, v) = strip(head).unwrap();
        assert_eq!(out, b"GET / HTTP/1.1\r\nHost: x\r\nPriority: u=2\r\n\r\n");
        assert_eq!(v, "green");
    }

    #[test]
    fn heads_without_it_are_left_alone() {
        assert!(strip(b"GET / HTTP/1.1\r\nHost: x\r\nX-PwnFox: no\r\n\r\n").is_none());
        // A value naming the header is not the header.
        assert!(strip(b"GET / HTTP/1.1\r\nReferer: /?X-PwnFox-Color: red\r\n\r\n").is_none());
        assert!(process_head(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn colours_map_and_unknown_ones_are_still_stripped() {
        for (from, to) in [
            ("blue", "blue"),
            ("turquoise", "cyan"),
            ("green", "green"),
            ("yellow", "yellow"),
            ("orange", "orange"),
            ("red", "red"),
            ("pink", "pink"),
            ("purple", "magenta"),
        ] {
            assert_eq!(highlight_for(from), Some(to), "{from}");
        }
        assert_eq!(highlight_for("chartreuse"), None);

        let v = process_head(b"GET / HTTP/1.1\r\nX-PwnFox-Color: purple\r\n\r\n").unwrap();
        let hooks = vec![v.event.unwrap()];
        assert_eq!(color_of(&hooks), Some("magenta"));

        let v = process_head(b"GET / HTTP/1.1\r\nX-PwnFox-Color: blue\r\n\r\n").unwrap();
        assert_eq!(v.event.as_ref().unwrap().detail.as_deref(), Some("blue"));

        let v = process_head(b"GET / HTTP/1.1\r\nX-PwnFox-Color: chartreuse\r\n\r\n").unwrap();
        let Outcome::Replace { head, .. } = &v.outcome else {
            panic!("not replaced");
        };
        assert_eq!(head, b"GET / HTTP/1.1\r\n\r\n");
        let hooks = vec![v.event.unwrap()];
        assert_eq!(hooks[0].action, "stripped");
        assert_eq!(color_of(&hooks), None);
    }

    #[test]
    fn settings_default_on() {
        assert!(PwnFoxSettings::default().enabled);
        let s: PwnFoxSettings = serde_json::from_str("{}").unwrap();
        assert!(s.enabled);
    }
}
