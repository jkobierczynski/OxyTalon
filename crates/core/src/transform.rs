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
pub use oxytalon_transform::Expanded;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use oxytalon_model::ErrorCode;
use oxytalon_transform::{MessageEncoder, Messages, Options, WorkflowRunner, Workflows};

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
        trailers: Vec::new(),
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
        } = oxytalon_transform::expand_request(
            raw,
            &self.transform_options(runs_workflows(raw)),
            true,
        )
        .map_err(tag_error)?;
        Ok(Some(Transformed {
            tagged: raw.to_vec(),
            sent: bytes,
            tags,
            notes,
        }))
    }
}

impl Engine {
    /// The options every expansion starts from: the stored gRPC models'
    /// schemas for `<@grpc(type)>` and `<@protobuf(type)>`, while the `api`
    /// module is on and any model has them, and with `workflows` the saved
    /// workflows for `<@workflow(name)>`.
    pub(crate) fn transform_options(&self, workflows: bool) -> Options {
        let messages = if self.require_module(crate::apis::MODULE).is_ok() {
            let schemas: Vec<_> = self
                .api_models()
                .list
                .iter()
                .filter_map(|m| m.grpc.clone())
                .collect();
            (!schemas.is_empty()).then(|| Messages(Arc::new(StoredSchemas(schemas))))
        } else {
            None
        };
        Options {
            messages,
            workflows: workflows.then(|| Workflows(Arc::new(self.workflow_transforms()))),
            ..Options::default()
        }
    }

    fn workflow_transforms(&self) -> WorkflowTransforms {
        WorkflowTransforms {
            saved: self
                .store()
                .workflows()
                .map(|l| l.into_iter().map(|w| (w.name, w.definition)).collect())
                .map_err(|e| e.message),
            ready: Mutex::default(),
        }
    }

    /// Check that `name` is a workflow a transform can run: it exists and
    /// works offline, on the value alone.
    pub(crate) fn check_workflow_transform(&self, name: &str) -> Result<(), Error> {
        self.workflow_transforms()
            .get(name)
            .map(|_| ())
            .map_err(Error::invalid)
    }
}

/// Whether raw text may hold a `<@workflow(name)>` tag.
pub(crate) fn runs_workflows(raw: &[u8]) -> bool {
    let tag = b"<@workflow";
    raw.windows(tag.len()).any(|w| w == tag)
}

/// The saved and built-in workflows as transforms: the value goes in as the
/// payload, the output comes out. They run offline: one that sends, starts
/// tools or runs commands is refused.
struct WorkflowTransforms {
    saved: Result<BTreeMap<String, serde_json::Value>, String>,
    ready: Mutex<BTreeMap<String, Result<Arc<oxytalon_workflow::Compiled>, String>>>,
}

impl WorkflowTransforms {
    fn get(&self, name: &str) -> Result<Arc<oxytalon_workflow::Compiled>, String> {
        self.ready
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(name.to_string())
            .or_insert_with(|| {
                let def = match self.saved.as_ref().map_err(Clone::clone)?.get(name) {
                    Some(d) => oxytalon_workflow::Workflow::from_json(d.to_string().as_bytes())
                        .map_err(|e| e.message)?,
                    None => oxytalon_workflow::builtin(name)
                        .ok_or_else(|| format!("no workflow named {name:?}"))?
                        .workflow(),
                };
                crate::workflows::offline(def, "transform")
                    .map(Arc::new)
                    .map_err(|e| e.message)
            })
            .clone()
    }
}

impl WorkflowRunner for WorkflowTransforms {
    fn run(&self, name: &str, input: &[u8]) -> Result<Vec<u8>, String> {
        use oxytalon_workflow::RunStatus;
        let wf = self.get(name)?;
        let report = oxytalon_workflow::run_offline(
            &wf,
            oxytalon_workflow::RunInput {
                payload: Some(input.to_vec()),
                ..Default::default()
            },
        );
        match report.status {
            RunStatus::Completed => report
                .output
                .ok_or_else(|| format!("workflow {name:?} set no output")),
            RunStatus::Failed { step, error }
            | RunStatus::Stopped {
                step,
                reason: error,
            }
            | RunStatus::OutOfScope {
                step,
                reason: error,
            } => Err(format!("workflow {name:?} failed at {step}: {error}")),
        }
    }
}

/// The stored gRPC models' schemas: the first that knows a type encodes it.
struct StoredSchemas(Vec<Arc<oxytalon_grpc::Schemas>>);

impl MessageEncoder for StoredSchemas {
    fn encode(&self, type_name: &str, json: &[u8]) -> Result<Vec<u8>, String> {
        let value: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| format!("the content is not JSON: {e}"))?;
        for schemas in &self.0 {
            match schemas.encode(type_name, &value) {
                Ok(bytes) => return Ok(bytes),
                Err(e) if e.code == ErrorCode::NotFound => continue,
                Err(e) => return Err(e.message),
            }
        }
        Err(format!(
            "no stored gRPC schema has a message type {}",
            type_name.trim_start_matches('.')
        ))
    }
}

/// Most input [`Engine::transform_expand`] takes.
pub const MAX_EXPAND_INPUT: usize = 16 * 1024 * 1024;

/// What to expand, for a preview (`ExpandTransform`).
#[derive(Debug, Clone, Default)]
pub struct ExpandSpec {
    pub input: Vec<u8>,
    /// Expand as a raw HTTP request (head and body apart, `Content-Length`
    /// kept in step), as sends do.
    pub request: bool,
    /// Parse and check the tags without running any.
    pub check_only: bool,
    pub vars: std::collections::BTreeMap<String, Vec<u8>>,
    pub seed: Option<u64>,
    pub now_ms: Option<i64>,
}

impl Engine {
    /// The tag catalogue, optionally one category. Refused while the module
    /// is off, and for a category that does not exist.
    pub fn transform_tags(
        &self,
        category: Option<&str>,
    ) -> Result<Vec<&'static oxytalon_transform::TagInfo>, Error> {
        self.require_module(MODULE)?;
        let category = match category.filter(|c| !c.is_empty()) {
            None => None,
            Some(c) => Some(
                oxytalon_transform::Category::ALL
                    .into_iter()
                    .find(|k| k.name() == c)
                    .ok_or_else(|| {
                        Error::invalid(format!(
                            "unknown tag category {c:?} (one of {})",
                            oxytalon_transform::Category::ALL
                                .map(|k| k.name())
                                .join(", ")
                        ))
                    })?,
            ),
        };
        Ok(oxytalon_transform::TAGS
            .iter()
            .filter(|t| category.is_none_or(|c| t.category == c))
            .collect())
    }

    /// Expand (or only check) tags for a preview: a read, nothing is sent,
    /// stored or audited. The outer error is the API's (module off, input
    /// too large); the inner one is the tags' own, for the caller to show
    /// with its position. With `check_only` the result holds no bytes and
    /// `tags` is the number of tags.
    pub fn transform_expand(&self, spec: ExpandSpec) -> Result<Result<Expanded, TagError>, Error> {
        self.require_module(MODULE)?;
        if spec.input.len() > MAX_EXPAND_INPUT {
            return Err(Error::invalid(format!(
                "the input is larger than {MAX_EXPAND_INPUT} bytes"
            )));
        }
        let options = Options {
            vars: spec.vars,
            now_ms: spec.now_ms,
            seed: spec.seed,
            ..self.transform_options(runs_workflows(&spec.input))
        };
        if spec.check_only {
            return Ok(
                oxytalon_transform::check(&spec.input, &options.limits).map(|tags| Expanded {
                    tags,
                    vars: options.vars.clone(),
                    ..Expanded::default()
                }),
            );
        }
        Ok(if spec.request {
            oxytalon_transform::expand_request(&spec.input, &options, true)
        } else {
            oxytalon_transform::expand(&spec.input, &options)
        })
    }
}

pub use oxytalon_transform::{Form, TagError, TagInfo};
