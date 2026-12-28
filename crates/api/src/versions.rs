//! A save over a version its writer has not seen is refused.
//!
//! The daemon numbers every change (`oxytalon_store::versions`). It answers a
//! call that reads something people edit with the number it stood at
//! ([`SEEN_KEY`]); [`Keys`](crate::Keys) remembers that number and sends it
//! with the call that saves ([`BASED_ON_KEY`]). When somebody changed the
//! thing in between, the save is refused with `conflict` and stores nothing.
//! A client that never read the thing sends no number and is not held up.
//!
//! Both sides use the same tables: [`saves`] and [`reads`]. **A new call that
//! replaces something is in `saves`, or in the test's list of calls that do
//! not, with the reason.**

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http_body_util::{BodyExt, Full, Limited};
use oxytalon_core::Engine;
use prost::Message;
use tonic::Status;
use tonic::body::Body;
use tonic::server::NamedService;

use crate::{pb, to_status};

/// On a save: the number the writer read the thing at.
pub const BASED_ON_KEY: &str = "x-oxytalon-based-on";
/// On a reply: the number up to which the client has now seen the things the
/// call is about.
pub const SEEN_KEY: &str = "x-oxytalon-seen";
/// On a refused save: the change that is newer than what it was made from.
pub const NEWER_KEY: &str = "x-oxytalon-newer";

/// Every thing of a kind, for calls that list them.
const RULES: &str = "rule:*";
const WS_RULES: &str = "ws_rule:*";
/// Any workflow: the list has their definitions.
const WORKFLOWS: &str = "workflow:*";

/// The largest request the server reads; tonic's own limit is 4 MiB.
const MAX_REQUEST: usize = 5 << 20;

/// The name of the call in a request's path.
pub(crate) fn call_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

/// The message of a unary call, out of its gRPC frame.
fn message<M: Message + Default>(frame: &[u8]) -> Option<M> {
    // Compressed messages are not used by this API.
    if *frame.first()? != 0 {
        return None;
    }
    M::decode(frame.get(5..)?).ok()
}

/// A field of the JSON some calls carry.
fn json_field(json: &str, name: &str) -> Option<String> {
    match serde_json::from_str::<serde_json::Value>(json)
        .ok()?
        .get(name)?
    {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Whether `call` can replace something, so that its message is worth reading.
pub(crate) fn is_save(call: &str) -> bool {
    setting_saved(call).is_some()
        || matches!(
            call,
            "UpdateMatchReplaceRule"
                | "DeleteMatchReplaceRule"
                | "UpdateWsMatchReplaceRule"
                | "DeleteWsMatchReplaceRule"
                | "UpdateReplaySession"
                | "EditFinding"
                | "WorkflowSave"
                | "WorkflowCopyBuiltin"
                | "WorkflowDelete"
                | "SetApiAuthzPolicy"
                | "SetMessagePanes"
                | "SetPipes"
        )
}

/// The setting a call replaces, by its key in the store.
fn setting_saved(call: &str) -> Option<&'static str> {
    Some(match call {
        "SetHighlightRules" => "highlight.rules",
        "SetInterceptRules" => "intercept.rules",
        "SetReplayDefaults" => "replay.defaults",
        "SetSuppressRules" => "findings.suppress",
        "SetLoggerView" => "logger.views",
        "SetModuleLoadable" => "modules.loadable",
        // A new engagement starts without a working scope.
        "SetWorkingScope" | "NewEngagement" => oxytalon_store::versions::WORKING_SCOPE,
        "SetProxyListeners" => "proxy.listeners",
        "SetResourcePools" => "resource.pools",
        "SetProxyLogging" => "proxy.logging",
        "SetResponseMods" => "proxy.response_mods",
        "SetProxyConnection" => "proxy.connection",
        "SetCollabEverywhere" => "collaborator.everywhere",
        "SetHostOverrides" => "network.hosts",
        "SetUpstreamProxies" => "network.upstream",
        "SetTlsPassthrough" => "network.passthrough",
        "SetAgentPolicy" => "agent.policy",
        "SetBrowserCrawlSettings" => "crawl.browser.do_not_click",
        "SetActivePolicy" => "active.policy",
        "SetTemplateSettings" => "templates.dirs",
        "SetWordlistSettings" => "wordlists.dirs",
        "SetMinerAuto" => "miner.auto",
        "WorkflowHooksSet" => "workflows.passive",
        "WorkflowTriggersSet" => "workflows.triggers",
        _ => return None,
    })
}

/// What a call replaces; `frame` is its request as sent.
pub(crate) fn saves(call: &str, frame: &[u8]) -> Option<String> {
    if let Some(key) = setting_saved(call) {
        return Some(key.to_string());
    }
    match call {
        "UpdateMatchReplaceRule" => {
            message::<pb::UpdateMatchReplaceRuleRequest>(frame).map(|m| format!("rule:{}", m.id))
        }
        "DeleteMatchReplaceRule" => {
            message::<pb::DeleteMatchReplaceRuleRequest>(frame).map(|m| format!("rule:{}", m.id))
        }
        "UpdateWsMatchReplaceRule" => message::<pb::UpdateWsMatchReplaceRuleRequest>(frame)
            .map(|m| format!("ws_rule:{}", m.id)),
        "DeleteWsMatchReplaceRule" => message::<pb::DeleteWsMatchReplaceRuleRequest>(frame)
            .map(|m| format!("ws_rule:{}", m.id)),
        "UpdateReplaySession" => {
            let m = message::<pb::UpdateReplaySessionRequest>(frame)?;
            // Moving it to a collection replaces nothing in it.
            let only_moved = pb::UpdateReplaySessionRequest {
                session: m.session.clone(),
                collection: m.collection.clone(),
                ..Default::default()
            };
            (m != only_moved).then(|| format!("replay:{}", m.session))
        }
        "EditFinding" => {
            let m = message::<pb::FindingsJsonRequest>(frame)?;
            Some(format!("finding:{}", json_field(&m.json, "id")?))
        }
        "WorkflowSave" => {
            let m = message::<pb::WorkflowSaveRequest>(frame)?;
            Some(format!(
                "workflow:{}",
                json_field(&m.definition_json, "name")?
            ))
        }
        "WorkflowCopyBuiltin" => message::<pb::WorkflowCopyRequest>(frame).map(|m| {
            let copy = [m.save_as, m.name].into_iter().find(|n| !n.is_empty());
            format!("workflow:{}", copy.unwrap_or_default())
        }),
        "WorkflowDelete" => {
            message::<pb::WorkflowDeleteRequest>(frame).map(|m| format!("workflow:{}", m.name))
        }
        "SetApiAuthzPolicy" => {
            let m = message::<pb::ApiJsonRequest>(frame)?;
            Some(format!("api.authz.policy.{}", json_field(&m.json, "api")?))
        }
        // These two also carry a switch alone.
        "SetMessagePanes" => replaces_list(
            &message::<pb::PanesJsonRequest>(frame)?.json,
            "panes",
            "panes.defs",
        ),
        "SetPipes" => replaces_list(
            &message::<pb::PipesJsonRequest>(frame)?.json,
            "tools",
            "pipes.tools",
        ),
        _ => None,
    }
}

fn replaces_list(json: &str, field: &str, key: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let reset = v.get("reset").and_then(serde_json::Value::as_bool);
    (v.get(field).is_some() || reset == Some(true)).then(|| key.to_string())
}

/// Whether the reply to `call` shows something that a call in [`saves`]
/// replaces.
pub(crate) fn is_read(call: &str) -> bool {
    !setting_read(call).is_empty()
        || matches!(
            call,
            "GetReplaySession" | "GetFinding" | "WorkflowGet" | "GetApiAuthzPolicy"
        )
}

fn setting_read(call: &str) -> &'static [&'static str] {
    match call {
        "GetHighlightRules" => &["highlight.rules"],
        "GetInterceptRules" => &["intercept.rules"],
        "ListMatchReplaceRules" => &[RULES],
        "ListWsMatchReplaceRules" => &[WS_RULES],
        "WorkflowList" => &[WORKFLOWS],
        "GetReplayDefaults" => &["replay.defaults"],
        "GetSuppressRules" => &["findings.suppress"],
        "WorkflowHooksGet" => &["workflows.passive"],
        "WorkflowTriggersGet" => &["workflows.triggers"],
        "GetLoggerViews" => &["logger.views"],
        "GetNetworkSettings" => &["network.hosts", "network.upstream", "network.passthrough"],
        "GetProxyListeners" => &["proxy.listeners"],
        "GetTemplateSettings" => &["templates.dirs"],
        "GetWordlistSettings" => &["wordlists.dirs"],
        "GetActivePolicy" => &["active.policy"],
        "GetAgentPolicy" => &["agent.policy"],
        "GetPipes" => &["pipes.tools"],
        "GetMessagePanes" => &["panes.defs"],
        "GetModuleLoadable" => &["modules.loadable"],
        "GetBrowserCrawlSettings" => &["crawl.browser.do_not_click"],
        "GetResourcePools" => &["resource.pools"],
        "GetProxyLogging" => &["proxy.logging"],
        "GetResponseMods" => &["proxy.response_mods"],
        "GetProxyConnection" => &["proxy.connection"],
        "GetCollabEverywhere" => &["collaborator.everywhere"],
        "GetMinerAuto" => &["miner.auto"],
        "Status" => &[oxytalon_store::versions::WORKING_SCOPE],
        _ => &[],
    }
}

/// What the reply to a call shows whole.
pub(crate) fn reads(call: &str, frame: &[u8]) -> Vec<String> {
    let one = match call {
        "GetReplaySession" => {
            message::<pb::GetReplaySessionRequest>(frame).map(|m| format!("replay:{}", m.session))
        }
        "GetFinding" => {
            message::<pb::GetFindingRequest>(frame).map(|m| format!("finding:{}", m.id))
        }
        "WorkflowGet" => {
            message::<pb::WorkflowGetRequest>(frame).map(|m| format!("workflow:{}", m.name))
        }
        "GetApiAuthzPolicy" => message::<pb::ApiJsonRequest>(frame)
            .and_then(|m| json_field(&m.json, "api"))
            .map(|id| format!("api.authz.policy.{id}")),
        _ => {
            return setting_read(call).iter().map(|k| k.to_string()).collect();
        }
    };
    one.into_iter().collect()
}

/// The number in a header.
pub(crate) fn number(headers: &http::HeaderMap, key: &str) -> Option<u64> {
    headers.get(key)?.to_str().ok()?.parse().ok()
}

/// The server's side, around the API service.
#[derive(Clone)]
pub(crate) struct Versioned<S> {
    pub engine: Arc<Engine>,
    pub inner: S,
}

impl<S: NamedService> NamedService for Versioned<S> {
    const NAME: &'static str = S::NAME;
}

type Reply = http::Response<Body>;

impl<S> tower::Service<http::Request<Body>> for Versioned<S>
where
    S: tower::Service<http::Request<Body>, Response = Reply, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Reply;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Reply, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let call = call_of(req.uri().path());
        let read = is_read(call);
        if !read && !is_save(call) {
            return Box::pin(self.inner.call(req));
        }
        let call = call.to_string();
        let engine = self.engine.clone();
        // The one that is ready is this one; its clone takes its place.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            if read {
                // Before the read: a change while it runs counts as not seen.
                let seen = stored(&engine, |e| e.change_counter().ok()).await;
                let mut reply = inner.call(req).await?;
                if let Some(n) = seen {
                    put_seen(&mut reply, n);
                }
                return Ok(reply);
            }
            let based_on = number(req.headers(), BASED_ON_KEY);
            let (parts, body) = req.into_parts();
            let frame = match Limited::new(body, MAX_REQUEST).collect().await {
                Ok(b) => b.to_bytes(),
                Err(_) => {
                    return Ok(
                        Status::out_of_range("the request is too large or was cut off").into_http(),
                    );
                }
            };
            let thing = match saves(&call, &frame) {
                Some(t) => stored(&engine, move |e| Some(stored_name(e, t))).await,
                None => None,
            };
            let req = http::Request::from_parts(parts, Body::new(Full::new(frame)));
            let Some(thing) = thing else {
                return inner.call(req).await;
            };
            // Also without a number: another save may be between its check
            // and its end.
            let _turn = engine.saving().await;
            if let Some(seen) = based_on {
                let thing = thing.clone();
                let newer = stored(&engine, move |e| {
                    let refused = e.based_on(&thing, seen).err()?;
                    let change = e.last_change(&thing).ok().flatten();
                    Some((refused, change.map_or(0, |c| c.seq)))
                })
                .await;
                if let Some((refused, change)) = newer {
                    let mut reply: Reply = to_status(refused).into_http();
                    reply
                        .headers_mut()
                        .insert(NEWER_KEY, http::HeaderValue::from(change));
                    return Ok(reply);
                }
            }
            let mut reply = inner.call(req).await?;
            let own = stored(&engine, move |e| e.last_change(&thing).ok().flatten()).await;
            if let Some(c) = own {
                put_seen(&mut reply, c.seq);
            }
            Ok(reply)
        })
    }
}

/// Ask the store off the threads that serve connections.
async fn stored<T: Send + 'static>(
    engine: &Arc<Engine>,
    f: impl FnOnce(&Engine) -> Option<T> + Send + 'static,
) -> Option<T> {
    let engine = engine.clone();
    tokio::task::spawn_blocking(move || f(&engine))
        .await
        .ok()
        .flatten()
}

/// A Replay session can be named by its name; changes are noted by its id.
fn stored_name(engine: &Engine, thing: String) -> String {
    match thing
        .strip_prefix("replay:")
        .and_then(|s| engine.replay_session_id(s).ok())
    {
        Some(id) => format!("replay:{id}"),
        _ => thing,
    }
}

/// Not on an error: nothing was shown or saved.
fn put_seen(reply: &mut Reply, n: u64) {
    if succeeded(reply) {
        reply
            .headers_mut()
            .insert(SEEN_KEY, http::HeaderValue::from(n));
    }
}

/// An error of a unary call stands in the headers of its reply.
pub(crate) fn succeeded(reply: &Reply) -> bool {
    reply
        .headers()
        .get("grpc-status")
        .is_none_or(|v| v.as_bytes() == b"0")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Calls that change something and are not held to a version, and why.
    const NOT_HELD: &[(&str, &[&str])] = &[
        (
            "a switch, or one named value: the last word is meant to count",
            &[
                "SetModuleEnabled",
                "SetExtensionEnabled",
                "SetExtensionUpdateCheck",
                "SetVulnFeedUpdates",
                "SetPwnFox",
                "SetIntercept",
                "SetPagePause",
                "ConsoleShellSet",
                "WorkflowShellSet",
                "SetFindingStatus",
                "SetCheckEnabled",
                "SaveSearch",
            ],
        ),
        (
            "one narrow change to a part of something",
            &["UpdateSessionProfile", "OrganizerUpdate", "OrganizerSave"],
        ),
        (
            "moves something, and no text is lost",
            &[
                "MoveMatchReplaceRule",
                "MoveWsMatchReplaceRule",
                "MoveReplaySessions",
            ],
        ),
        (
            "it has a check of its own",
            &["SaveNote", "DeleteNote", "SetExtensionSettings"],
        ),
        ("it can be brought back", &["DeleteReplaySession"]),
        (
            "removes or forgets what the caller names",
            &[
                "RemoveExtensionPublisher",
                "RemoveExtensionRegistry",
                "RemoveClientCertificate",
                "RemoveVulnFeed",
                "RemoveAccount",
                "ForgetClosedReplaySessions",
                "ForgetSecrets",
                "ClearDomLeads",
                "ClearSearchHistory",
                "ClearMinerQueue",
                "DeleteSavedSearch",
                "DeleteJobs",
                "DeleteSessionProfile",
                "DeleteApi",
                "OrganizerDelete",
            ],
        ),
        (
            "not of the project, or for its owner alone",
            &[
                "SetLock",
                "RemoveLock",
                "MoveSecretKey",
                "SaveProjectDefaults",
                "ClearProjectDefaults",
            ],
        ),
        ("it stores nothing", &["SetOpen"]),
    ];

    /// A new call that replaces something is held to the version its writer
    /// saw, or somebody decided that it is not.
    #[test]
    fn every_call_that_replaces_something_is_held_to_a_version() {
        let calls = crate::roles::calls();
        let not_held: Vec<&str> = NOT_HELD
            .iter()
            .flat_map(|(_, c)| c.iter().copied())
            .collect();
        for c in &calls {
            let changes = ["Set", "Update", "Move", "Delete", "Edit", "Save", "Remove"]
                .iter()
                .chain(&["Clear", "Forget"])
                .any(|v| {
                    c.strip_prefix(v)
                        .is_some_and(|rest| rest.starts_with(char::is_uppercase))
                        || c.ends_with(v)
                });
            assert!(
                !changes || is_save(c) != not_held.contains(c),
                "is a save with {c} held to the version its writer saw? See versions.rs"
            );
            assert!(!(is_save(c) && is_read(c)), "{c}");
        }
        for c in not_held {
            assert!(calls.contains(&c), "{c} is no call of the API");
        }
    }

    fn frame(m: &impl Message) -> Vec<u8> {
        let body = m.encode_to_vec();
        let mut f = vec![0];
        f.extend((body.len() as u32).to_be_bytes());
        f.extend(body);
        f
    }

    /// Nothing can be held to a version that no call shows.
    #[test]
    fn what_is_saved_can_be_read() {
        let json = r#"{"id":3,"api":3,"name":"n","panes":[],"tools":[]}"#.to_string();
        let calls = crate::roles::calls();
        let mut shown: Vec<String> = Vec::new();
        for c in calls.iter().filter(|c| is_read(c)) {
            let f = match *c {
                "GetReplaySession" => frame(&pb::GetReplaySessionRequest {
                    session: "3".into(),
                }),
                "GetFinding" => frame(&pb::GetFindingRequest { id: 3 }),
                "WorkflowGet" => frame(&pb::WorkflowGetRequest { name: "n".into() }),
                _ => frame(&pb::ApiJsonRequest { json: json.clone() }),
            };
            let r = reads(c, &f);
            assert!(!r.is_empty(), "{c}");
            shown.extend(r);
        }
        for c in calls.iter().filter(|c| is_save(c)) {
            let f = match *c {
                "UpdateReplaySession" => frame(&pb::UpdateReplaySessionRequest {
                    session: "3".into(),
                    note: Some("x".into()),
                    ..Default::default()
                }),
                "UpdateMatchReplaceRule"
                | "UpdateWsMatchReplaceRule"
                | "DeleteMatchReplaceRule"
                | "DeleteWsMatchReplaceRule" => frame(&pb::DeleteMatchReplaceRuleRequest { id: 3 }),
                "WorkflowSave" => frame(&pb::WorkflowSaveRequest {
                    definition_json: json.clone(),
                }),
                "WorkflowDelete" => frame(&pb::WorkflowDeleteRequest { name: "n".into() }),
                "WorkflowCopyBuiltin" => frame(&pb::WorkflowCopyRequest {
                    name: "n".into(),
                    save_as: String::new(),
                }),
                _ => frame(&pb::ApiJsonRequest { json: json.clone() }),
            };
            let thing = saves(c, &f).unwrap_or_else(|| panic!("{c}"));
            let all = thing.split_once(':').map(|(k, _)| format!("{k}:*"));
            assert!(
                shown.contains(&thing) || all.is_some_and(|a| shown.contains(&a)),
                "{c} replaces {thing}, which no call shows"
            );
        }
    }

    #[test]
    fn a_call_with_a_switch_alone_replaces_no_list() {
        let panes = |json: &str| {
            saves(
                "SetMessagePanes",
                &frame(&pb::PanesJsonRequest { json: json.into() }),
            )
        };
        assert_eq!(panes(r#"{"shell":true}"#), None);
        assert_eq!(panes(r#"{"reset":true}"#).as_deref(), Some("panes.defs"));
        assert_eq!(
            panes(r#"{"shell":true,"panes":[]}"#).as_deref(),
            Some("panes.defs")
        );
        let session = |m: pb::UpdateReplaySessionRequest| saves("UpdateReplaySession", &frame(&m));
        let moved = pb::UpdateReplaySessionRequest {
            session: "a".into(),
            collection: Some("c".into()),
            ..Default::default()
        };
        assert_eq!(session(moved.clone()), None);
        let both = pb::UpdateReplaySessionRequest {
            note: Some("n".into()),
            ..moved
        };
        assert_eq!(session(both).as_deref(), Some("replay:a"));
        // What cannot be read is judged by the handler, which refuses it.
        assert_eq!(saves("UpdateReplaySession", b"\0\0"), None);
        assert_eq!(saves("UpdateReplaySession", b""), None);
    }
}
