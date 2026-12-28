//! The client's side of the passphrase lock (`oxytalon_core::lock`): what a
//! client knows about the owner's passphrase, put on every call it makes.
//!
//! [`Keys`] keeps the token that `Unlock` gave, and may have a way to ask a
//! person ([`Asker`]). With one, a call that the daemon refuses as `locked`
//! asks, unlocks and is sent again, so commands need no code of their own.
//! The passphrase itself is dropped as soon as the daemon has seen it.

use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use http_body_util::{BodyExt, Full};
use oxytalon_model::{Error, ErrorCode};
use tonic::body::Body;
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;
use tower::ServiceExt;

use crate::pb::UnlockRequest;
use crate::pb::oxy_talon_client::OxyTalonClient;
use crate::{
    ACTOR_KEY, ASK_KEY, Client, ERROR_CODE_KEY, MAX_MESSAGE, UNLOCK_KEY, from_status, to_status,
};

/// Asks a person for the passphrase.
pub trait Asker: Send + Sync {
    /// May block. `wrong` after a wrong passphrase. `None` gives up.
    fn ask(&self, wrong: bool) -> Option<String>;
    /// The question is over: a passphrase was taken, the person gave up, or
    /// the daemon takes none now (`error`).
    fn done(&self, _error: Option<&Error>) {}
}

impl<F: Fn(bool) -> Option<String> + Send + Sync> Asker for F {
    fn ask(&self, wrong: bool) -> Option<String> {
        self(wrong)
    }
}

#[derive(Default)]
struct Inner {
    token: Mutex<Option<MetadataValue<tonic::metadata::Ascii>>>,
    asker: Option<Box<dyn Asker>>,
    /// One question at a time, and when the person last gave up: the calls
    /// that were waiting by then are not asked about again.
    asking: tokio::sync::Mutex<Option<Instant>>,
    /// Every call is this agent's (`agent:NAME`), whatever it says itself.
    agent: Option<http::HeaderValue>,
}

/// What this client knows about the owner's passphrase. Clones share it.
#[derive(Clone, Default)]
pub struct Keys(Arc<Inner>);

impl Keys {
    /// Ask with `asker` when a call needs the passphrase.
    pub fn asking(asker: Box<dyn Asker>) -> Self {
        Self(Arc::new(Inner {
            asker: Some(asker),
            ..Inner::default()
        }))
    }

    /// For calls made on behalf of an agent: each carries its name, and none
    /// a passphrase or another actor.
    pub fn agent(name: &str) -> Result<Self, Error> {
        crate::validate_agent_name(name)?;
        let v = http::HeaderValue::from_str(&format!("agent:{name}"))
            .map_err(|_| Error::invalid("invalid agent name"))?;
        Ok(Self(Arc::new(Inner {
            agent: Some(v),
            ..Inner::default()
        })))
    }

    /// The token of `Unlock` or `SetLock`, for the calls from now on.
    pub fn set_token(&self, token: Option<&str>) {
        let v = token.and_then(|t| {
            let mut v: MetadataValue<_> = t.parse().ok()?;
            // Never in a debug print.
            v.set_sensitive(true);
            Some(v)
        });
        *self.0.token.lock().unwrap_or_else(|p| p.into_inner()) = v;
    }

    fn held(&self) -> Option<MetadataValue<tonic::metadata::Ascii>> {
        self.0
            .token
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// To hand to a process that goes on with this one's work.
    pub fn token(&self) -> Option<String> {
        self.held()?.to_str().ok().map(str::to_string)
    }

    pub(crate) fn client(&self, channel: Channel) -> Client {
        OxyTalonClient::new(Keyed {
            channel,
            keys: self.clone(),
        })
        .max_decoding_message_size(MAX_MESSAGE)
    }

    /// Ask until the daemon takes a passphrase or the person gives up. `had`
    /// is the token the refused call carried, `began` when it was made.
    async fn unlock(
        &self,
        channel: &Channel,
        began: Instant,
        had: Option<MetadataValue<tonic::metadata::Ascii>>,
    ) -> Result<(), Option<Error>> {
        let mut gave_up = self.0.asking.lock().await;
        // Another call asked while this one waited.
        if self.held() != had {
            return Ok(());
        }
        if gave_up.is_some_and(|at| at >= began) {
            return Err(None);
        }
        let r = self.ask(channel).await;
        if r.is_err() {
            *gave_up = Some(Instant::now());
        }
        if let Some(a) = &self.0.asker {
            a.done(r.as_ref().err().and_then(Option::as_ref));
        }
        r
    }

    async fn ask(&self, channel: &Channel) -> Result<(), Option<Error>> {
        let mut wrong = None;
        loop {
            let (inner, again) = (self.0.clone(), wrong.is_some());
            let asked = tokio::task::spawn_blocking(move || {
                inner.asker.as_ref().and_then(|a| a.ask(again))
            })
            .await
            .unwrap_or(None);
            let Some(passphrase) = asked else {
                return Err(wrong);
            };
            let r = OxyTalonClient::new(channel.clone())
                .unlock(UnlockRequest { passphrase })
                .await;
            match r.map_err(|s| from_status(&s)) {
                Ok(r) => {
                    self.set_token(Some(&r.into_inner().token));
                    return Ok(());
                }
                Err(e) if e.code == ErrorCode::PermissionDenied => wrong = Some(e),
                Err(e) => return Err(Some(e)),
            }
        }
    }
}

/// The connection a [`Client`] uses: the channel with [`Keys`] on each call.
#[derive(Clone)]
pub struct Keyed {
    channel: Channel,
    keys: Keys,
}

/// Without the token.
impl std::fmt::Debug for Keyed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyed").finish_non_exhaustive()
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Reply = http::Response<Body>;

impl tower::Service<http::Request<Body>> for Keyed {
    type Response = Reply;
    type Error = BoxError;
    type Future = std::pin::Pin<Box<dyn Future<Output = Result<Reply, BoxError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        // Each call waits for the channel itself: it may send twice.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut req: http::Request<Body>) -> Self::Future {
        let (channel, keys) = (self.channel.clone(), self.keys.clone());
        Box::pin(async move {
            if let Some(agent) = &keys.0.agent {
                let h = req.headers_mut();
                h.remove(UNLOCK_KEY);
                h.remove(ASK_KEY);
                h.insert(ACTOR_KEY, agent.clone());
                return Ok(channel.oneshot(req).await?);
            }
            let (had, began) = (keys.held(), Instant::now());
            put_token(&mut req, had.as_ref());
            if keys.0.asker.is_none() {
                return Ok(channel.oneshot(req).await?);
            }
            // Kept to send again. No call of this API streams its request.
            let (mut parts, body) = req.into_parts();
            parts
                .headers
                .insert(ASK_KEY, http::HeaderValue::from_static("1"));
            let bytes = body.collect().await?.to_bytes();
            let build = |parts: http::request::Parts| {
                http::Request::from_parts(parts, Body::new(Full::new(bytes.clone())))
            };
            let reply = channel.clone().oneshot(build(parts.clone())).await?;
            let locked = reply
                .headers()
                .get(ERROR_CODE_KEY)
                .is_some_and(|v| v == ErrorCode::Locked.as_str());
            if !locked {
                return Ok(reply);
            }
            match keys.unlock(&channel, began, had).await {
                Ok(()) => {
                    let mut again = build(parts);
                    put_token(&mut again, keys.held().as_ref());
                    Ok(channel.oneshot(again).await?)
                }
                Err(Some(e)) => Ok(to_status(e).into_http()),
                Err(None) => Ok(reply),
            }
        })
    }
}

fn put_token(req: &mut http::Request<Body>, token: Option<&MetadataValue<tonic::metadata::Ascii>>) {
    if let Some(v) = token.and_then(|t| http::HeaderValue::from_bytes(t.as_bytes()).ok()) {
        let mut v = v;
        v.set_sensitive(true);
        req.headers_mut().insert(UNLOCK_KEY, v);
    }
}
