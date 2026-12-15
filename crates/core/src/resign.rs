//! The proxy's `signer` stage: requests to a session profile's re-sign
//! hosts are signed again with the profile's signer, last in the pipeline
//! (after match-and-replace, extension hooks, Intercept edits and
//! connection forcing), so a person can change a signed request in the
//! browser or the queue and it still carries a valid signature.
//!
//! Off unless a person sets re-sign hosts on a profile that has a signer
//! (`SessionChange::SetResignHosts`, person-only). Only requests are
//! touched; a request whose body the signer needs but the proxy did not
//! buffer (over 10 MiB) passes unsigned with a note. The stage cannot
//! redirect anything: the proxy checks scope again on the result.

use std::sync::Weak;

use oxytalon_model::HookEvent;
use oxytalon_proxy::{BoxFuture, Direction, Interest, Message, Outcome, Stage, Verdict};

use crate::Engine;

pub(crate) struct ResignStage(pub(crate) Weak<Engine>);

fn note(action: &str, detail: String) -> Option<HookEvent> {
    Some(HookEvent {
        stage: "signer".into(),
        action: action.into(),
        direction: Direction::Request.as_str().into(),
        actor: None,
        detail: Some(detail),
    })
}

impl Stage for ResignStage {
    fn name(&self) -> &'static str {
        "signer"
    }

    fn interest(&self, msg: &Message) -> Interest {
        if msg.direction != Direction::Request {
            return Interest::None;
        }
        match self.0.upgrade().and_then(|e| e.resign_interest(&msg.host)) {
            None => Interest::None,
            Some(true) => Interest::Body,
            Some(false) => Interest::Head,
        }
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        let verdict = self.decide(msg).unwrap_or_else(Verdict::pass);
        Box::pin(std::future::ready(verdict))
    }
}

impl ResignStage {
    fn decide(&self, msg: &Message) -> Option<Verdict> {
        if msg.direction != Direction::Request {
            return None;
        }
        let engine = self.0.upgrade()?;
        let needs_body = engine.resign_interest(&msg.host)?;
        if needs_body && msg.body.is_none() {
            return Some(Verdict {
                outcome: Outcome::Pass,
                event: note(
                    "not_signed",
                    "the body was not buffered (too large): not signed".into(),
                ),
            });
        }
        let raw = msg.raw();
        let (profile, edited, what) = engine.resign_proxied(&raw, &msg.host)?;
        if edited.count == 0 {
            return Some(Verdict {
                outcome: Outcome::Pass,
                event: note(
                    "not_signed",
                    format!(
                        "profile {profile}: {}",
                        edited.note.unwrap_or_else(|| "not signed".into())
                    ),
                ),
            });
        }
        // The signer changes the head only.
        let body = msg.body.as_deref().unwrap_or_default();
        if !edited.bytes.ends_with(body) {
            return None;
        }
        let head = edited.bytes[..edited.bytes.len() - body.len()].to_vec();
        let mut detail = format!("profile {profile}: {what}");
        if let Some(n) = edited.note {
            detail.push_str("; ");
            detail.push_str(&n);
        }
        Some(Verdict {
            outcome: Outcome::Replace { head, body: None },
            event: note("signed", detail),
        })
    }
}
