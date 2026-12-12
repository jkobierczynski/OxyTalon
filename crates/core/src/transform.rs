//! Transform tags in requests the tools send (Hackvertor-style).
//!
//! A request written with tags (`<@base64>..</@base64>`, see
//! `oxytalon-transform` and docs/TRANSFORM.md) is expanded just before it
//! goes out, when the caller asks for it (`transform` on a replay send, a
//! fuzz job or a race). The flow records what was sent in `request` and the
//! request as written, tags and all, in `original_request`, with a hook note
//! `transform expanded` naming how many tags ran.
//!
//! Expansion happens before a session profile prepares the request, and
//! before scope is checked on the result: tags cannot reach a host the
//! request did not already name, because scope is judged on the expanded
//! bytes. A tag error is an `invalid_argument` and nothing is sent.
//!
//! Gated by the `transform` module (on by default; it sends nothing itself).

use oxytalon_model::{CapturedMessage, Error, HookEvent, NewFlow};
use oxytalon_transform::{Expanded, Options};

use crate::Engine;

/// The module that owns transform tags.
pub const MODULE: &str = "transform";

/// A request with its tags expanded.
#[derive(Debug, Clone)]
pub struct Transformed {
    /// The request as written.
    pub tagged: Vec<u8>,
    /// What goes on the wire.
    pub sent: Vec<u8>,
    pub tags: usize,
    pub notes: Vec<String>,
}

impl Transformed {
    /// Mark a flow sent from [`Self::sent`]: the request as written becomes
    /// its `original_request` (replacing what a session profile put there,
    /// which was already expanded), and a hook note says what ran.
    pub fn mark(&self, flow: &mut NewFlow, capture_limit: usize) {
        flow.original_request = Some(captured(&self.tagged, capture_limit));
        let mut detail = format!("{} tag{}", self.tags, if self.tags == 1 { "" } else { "s" });
        for n in &self.notes {
            detail.push_str("; ");
            detail.push_str(n);
        }
        flow.hooks.insert(
            0,
            HookEvent {
                stage: "transform".into(),
                action: "expanded".into(),
                direction: "request".into(),
                actor: None,
                detail: Some(detail),
            },
        );
    }
}

fn captured(raw: &[u8], capture_limit: usize) -> CapturedMessage {
    let m = oxytalon_session::Message::parse(raw);
    let body = m.body();
    CapturedMessage {
        head: m.head().to_vec(),
        body: body[..body.len().min(capture_limit)].to_vec(),
        body_truncated: body.len() > capture_limit,
    }
}

/// A tag error as the API's error.
pub fn tag_error(e: oxytalon_transform::TagError) -> Error {
    Error::invalid(format!("transform tags: {e}"))
}

impl Engine {
    /// Expand the tags in a raw request that is about to be sent, with
    /// `Content-Length` kept in step. `Ok(None)` when it holds no tags (it
    /// goes out as it is). Refused while the module is off.
    pub fn transform_request(&self, raw: &[u8]) -> Result<Option<Transformed>, Error> {
        self.require_module(MODULE)?;
        if !oxytalon_transform::has_tags(raw) {
            return Ok(None);
        }
        let Expanded {
            bytes, tags, notes, ..
        } = oxytalon_transform::expand_request(raw, &Options::default(), true)
            .map_err(tag_error)?;
        Ok(Some(Transformed {
            tagged: raw.to_vec(),
            sent: bytes,
            tags,
            notes,
        }))
    }
}
