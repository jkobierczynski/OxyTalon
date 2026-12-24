//! Typed data-flow ports for the workflow graph (DP1).
//!
//! A port is a named, typed input or output of a step [`Op`]. A
//! [`crate::DataLink`] joins one step's output port to another step's input
//! port. At [`crate::Workflow::compile`] time each link is **lowered** to the
//! existing variable-and-template machinery: the sink field becomes
//! `{{source_var.projection}}`. The interpreter never learns about ports, so a
//! workflow wired in the graph and one hand-written in JSON run identically.
//!
//! Ports add no new power — a wire can only move data a hand-written template
//! could already move. Every send still passes the workflow's policy, the
//! agent budget and the scope check.

use oxytalon_model::Error;

use crate::Op;

/// A value type on the wire. The domain types are refinements of a base type
/// (`url`/`host` of `string`, `flow` of `number`, `endpoints`/`findings` of
/// `list<json>`, `credential` of `json`); assignability is one-directional,
/// from a refinement to its base, never the other way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortType {
    String,
    Number,
    Bool,
    Json,
    List(Box<PortType>),
    Url,
    Host,
    Endpoints,
    Findings,
    Credential,
    Flow,
}

impl PortType {
    /// `list<json>`, the type of a generic list input (such as `each.list`).
    pub fn list_json() -> PortType {
        PortType::List(Box::new(PortType::Json))
    }

    /// The textual name, e.g. `url` or `list<flow>`. Used by the DP2 catalogue.
    pub fn as_str(&self) -> String {
        match self {
            PortType::String => "string".into(),
            PortType::Number => "number".into(),
            PortType::Bool => "bool".into(),
            PortType::Json => "json".into(),
            PortType::List(t) => format!("list<{}>", t.as_str()),
            PortType::Url => "url".into(),
            PortType::Host => "host".into(),
            PortType::Endpoints => "endpoints".into(),
            PortType::Findings => "findings".into(),
            PortType::Credential => "credential".into(),
            PortType::Flow => "flow".into(),
        }
    }

    /// A list of several items, where each is of this type (not a `list<T>`
    /// itself). `endpoints` and `findings` are `list<json>`.
    pub fn is_list_like(&self) -> bool {
        matches!(
            self,
            PortType::List(_) | PortType::Endpoints | PortType::Findings
        )
    }

    /// A single value, not a list. A list-like source into a scalar sink needs
    /// an `each` node between them (fan-out is explicit).
    pub fn is_scalar(&self) -> bool {
        matches!(
            self,
            PortType::String
                | PortType::Number
                | PortType::Bool
                | PortType::Url
                | PortType::Host
                | PortType::Credential
                | PortType::Flow
        )
    }

    /// The element type of a list-like type (`list<T>` → `T`,
    /// `endpoints`/`findings` → `json`), or `None` for a non-list type.
    pub fn element(&self) -> Option<PortType> {
        match self {
            PortType::List(t) => Some((**t).clone()),
            PortType::Endpoints | PortType::Findings => Some(PortType::Json),
            _ => None,
        }
    }

    /// Whether a value of this type may feed a sink of type `to`.
    pub fn assignable(&self, to: &PortType) -> bool {
        if self == to {
            return true;
        }
        // `json` is the top type: anything is assignable to it.
        if matches!(to, PortType::Json) {
            return true;
        }
        match (self, to) {
            // A refinement is assignable to its base.
            (PortType::Url | PortType::Host, PortType::String) => true,
            (PortType::Flow, PortType::Number) => true,
            (PortType::Endpoints | PortType::Findings, PortType::List(e)) => {
                PortType::Json.assignable(e)
            }
            // Lists are covariant in their element type.
            (PortType::List(a), PortType::List(b)) => a.assignable(b),
            _ => false,
        }
    }
}

/// A named, typed port of a step op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    pub name: &'static str,
    pub ty: PortType,
}

/// Where a step's output port reads from: the variable the step writes, a
/// dotted path into that value (empty for the whole value) and the type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutPort {
    pub var: String,
    pub path: String,
    pub ty: PortType,
}

fn p(name: &'static str, ty: PortType) -> Port {
    Port { name, ty }
}

/// The input ports of an op: step fields a connection can feed. Each maps to
/// one template field (see [`set_input`]).
pub fn inputs(op: &Op) -> Vec<Port> {
    use PortType::{Flow, Json, String as Str, Url};
    match op {
        Op::Set { .. } => vec![p("value", Json)],
        Op::Codec { .. } => vec![p("input", Str)],
        Op::Replace { .. } => vec![p("input", Str)],
        Op::Send { .. } => vec![p("request", Json), p("target", Url)],
        Op::Command { .. } => vec![p("params", Json)],
        Op::Job { .. } => vec![p("params", Json)],
        Op::Findings { .. } => vec![p("params", Json)],
        Op::Endpoints { .. } => vec![p("params", Json)],
        Op::Finding { .. } => vec![p("flow", Flow), p("param", Str)],
        Op::Each { .. } => vec![p("list", PortType::list_json())],
        Op::Color { .. } => vec![p("flow", Flow)],
        Op::Shell { .. } => vec![p("input", Str)],
        Op::Pipe { .. } => vec![p("input", Str)],
        Op::Javascript { .. } => vec![p("input", Str)],
        Op::Log { .. } => vec![p("message", Str)],
        Op::Output { .. } => vec![p("value", Json)],
        Op::Extract { .. } | Op::Branch { .. } | Op::Console { .. } | Op::Stop {} => Vec::new(),
    }
}

/// The output ports of an op: named pieces of its result. The element type of
/// an `each` item is given by `each_item` (the type wired into its `list`, or
/// `string` by default).
pub fn outputs(op: &Op, each_item: &PortType) -> Vec<Port> {
    use PortType::{Endpoints, Findings, Json, List, Number, String as Str, Url};
    match op {
        Op::Set { .. }
        | Op::Extract { .. }
        | Op::Codec { .. }
        | Op::Replace { .. }
        | Op::Shell { .. }
        | Op::Pipe { .. }
        | Op::Console { .. } => vec![p("value", Str)],
        Op::Send { .. } => vec![p("response", Json)],
        Op::Command { .. } | Op::Javascript { .. } => vec![p("result", Json)],
        Op::Job { .. } => vec![
            p("result", Json),
            p("flows", List(Box::new(PortType::Flow))),
            p("endpoints", Endpoints),
            p("urls", List(Box::new(Url))),
            p("findings", Findings),
        ],
        Op::Findings { .. } => vec![
            p("result", Json),
            p("findings", Findings),
            p("ids", List(Box::new(Number))),
        ],
        Op::Endpoints { .. } => vec![
            p("result", Json),
            p("endpoints", Endpoints),
            p("urls", List(Box::new(Url))),
            p("flows", List(Box::new(PortType::Flow))),
        ],
        Op::Finding { .. } => vec![p("result", Json)],
        Op::Each { .. } => vec![p("item", each_item.clone()), p("index", Number)],
        Op::Branch { .. } | Op::Color { .. } | Op::Log { .. } | Op::Output { .. } | Op::Stop {} => {
            Vec::new()
        }
    }
}

/// Resolve an output port to the variable and path a sink reads, with the
/// `each` item element type in hand. `None` when the op has no such output or
/// writes no variable for it.
pub fn output(op: &Op, port: &str, each_item: &PortType) -> Option<OutPort> {
    let ty = outputs(op, each_item)
        .into_iter()
        .find(|p| p.name == port)?
        .ty;
    // `each` outputs come from its own variables, not a projection of `into`.
    if let Op::Each { var, index, .. } = op {
        return match port {
            "item" => Some(OutPort {
                var: var.clone(),
                path: String::new(),
                ty,
            }),
            "index" => index.as_ref().map(|v| OutPort {
                var: v.clone(),
                path: String::new(),
                ty,
            }),
            _ => None,
        };
    }
    // Every other output is a (possibly projected) slice of the step's `into`.
    let var = op.sets()?.to_string();
    let path = match port {
        "value" | "result" | "response" => "",
        "flows" => ".flows",
        "endpoints" => ".endpoints",
        "urls" => ".urls",
        "findings" => ".findings",
        "ids" => ".ids",
        _ => return None,
    };
    Some(OutPort {
        var,
        path: path.to_string(),
        ty,
    })
}

/// Set an input port's template field on `op`, failing when it is already set
/// (hand-written, or wired by another connection).
pub fn set_input(op: &mut Op, port: &str, template: String) -> Result<(), Error> {
    // Set an Option<String> field, refusing a value already there.
    fn opt(slot: &mut Option<String>, template: String, port: &str) -> Result<(), Error> {
        if slot.as_deref().is_some_and(|s| !s.is_empty()) {
            return Err(Error::invalid(format!(
                "input {port:?} is already set (a connection cannot feed a field that is also wired or hand-set)"
            )));
        }
        *slot = Some(template);
        Ok(())
    }
    // Set a String field, refusing a non-empty value.
    fn req(slot: &mut String, template: String, port: &str) -> Result<(), Error> {
        if !slot.is_empty() {
            return Err(Error::invalid(format!(
                "input {port:?} is already set (a connection cannot feed a field that is also wired or hand-set)"
            )));
        }
        *slot = template;
        Ok(())
    }
    match (op, port) {
        (Op::Set { value, .. }, "value") => req(value, template, port),
        (Op::Codec { input, .. }, "input") => req(input, template, port),
        (Op::Replace { input, .. }, "input") => req(input, template, port),
        (Op::Send { request, .. }, "request") => req(request, template, port),
        (Op::Send { target, .. }, "target") => opt(target, template, port),
        (Op::Command { params, .. }, "params") => opt(params, template, port),
        (Op::Job { params, .. }, "params") => opt(params, template, port),
        (Op::Findings { params, .. }, "params") => opt(params, template, port),
        (Op::Endpoints { params, .. }, "params") => opt(params, template, port),
        (Op::Finding { flow, .. }, "flow") => opt(flow, template, port),
        (Op::Finding { param, .. }, "param") => opt(param, template, port),
        (Op::Each { list, items, .. }, "list") => {
            if items.is_some() {
                return Err(Error::invalid(
                    "each.list cannot be wired when the step already lists items",
                ));
            }
            opt(list, template, port)
        }
        (Op::Color { flow, .. }, "flow") => opt(flow, template, port),
        (Op::Shell { input, .. }, "input") => opt(input, template, port),
        (Op::Pipe { input, .. }, "input") => req(input, template, port),
        (Op::Javascript { input, .. }, "input") => opt(input, template, port),
        (Op::Log { message, .. }, "message") => req(message, template, port),
        (Op::Output { value, .. }, "value") => req(value, template, port),
        (op, _) => Err(Error::invalid(format!(
            "step {:?} has no input port {port:?}",
            op.name()
        ))),
    }
}

// ---- DP2: the port-schema catalogue ----

/// A port in the catalogue: a name and its type as text (e.g. `list<json>`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PortInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

/// One op's input and output ports, for the DP2 catalogue.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OpPorts {
    pub op: &'static str,
    pub inputs: Vec<PortInfo>,
    pub outputs: Vec<PortInfo>,
}

/// One type and the types a value of it may feed, for the DP2 catalogue. A
/// client greys out an end whose type is not in the sink's `assignable_from`
/// (equivalently: the source type's `assignable_to`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TypeInfo {
    #[serde(rename = "type")]
    pub ty: String,
    pub assignable_to: Vec<String>,
}

fn port_infos(ports: Vec<Port>) -> Vec<PortInfo> {
    ports
        .into_iter()
        .map(|p| PortInfo {
            name: p.name.to_string(),
            ty: p.ty.as_str(),
        })
        .collect()
}

/// One representative op of every kind. Only the variant matters: [`inputs`]
/// and [`outputs`] read the variant, never the field values. A test keeps
/// this in step with [`Op::name`], so a new op forces a new sample.
fn samples() -> Vec<Op> {
    use oxytalon_model::{Confidence, Severity};

    use crate::{Condition, FindingMode, Op};
    vec![
        Op::Set {
            var: String::new(),
            value: String::new(),
        },
        Op::Extract {
            from: String::new(),
            into: String::new(),
            header: None,
            cookie: None,
            json: None,
            form: None,
            meta: None,
            regex: None,
            group: None,
            part: None,
        },
        Op::Codec {
            input: String::new(),
            ops: Vec::new(),
            into: String::new(),
        },
        Op::Replace {
            input: String::new(),
            regex: String::new(),
            with: String::new(),
            into: String::new(),
        },
        Op::Branch {
            cond: Condition::default(),
            then: None,
            otherwise: None,
        },
        Op::Send {
            request: String::new(),
            target: None,
            into: String::new(),
            update_content_length: true,
        },
        Op::Command {
            extension: String::new(),
            command: String::new(),
            params: None,
            into: String::new(),
            error: None,
        },
        Op::Job {
            tool: String::new(),
            params: None,
            into: String::new(),
            error: None,
        },
        Op::Findings {
            params: None,
            into: String::new(),
        },
        Op::Endpoints {
            params: None,
            into: String::new(),
        },
        Op::Finding {
            check: String::new(),
            title: String::new(),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            detail: String::new(),
            evidence: None,
            flow: None,
            param: None,
            mode: FindingMode::default(),
            flows: None,
            screenshot: None,
            reproduction: None,
            steps: Vec::new(),
            verified: None,
            into: None,
        },
        Op::Each {
            items: None,
            list: None,
            sep: None,
            var: String::new(),
            index: None,
            done: String::new(),
        },
        Op::Color {
            color: String::new(),
            flow: None,
        },
        Op::Shell {
            command: String::new(),
            input: None,
            into: String::new(),
            error: None,
        },
        Op::Pipe {
            tool: String::new(),
            input: String::new(),
            into: String::new(),
            error: None,
        },
        Op::Console {
            command: String::new(),
            args: None,
            into: String::new(),
            error: None,
        },
        Op::Javascript {
            code: String::new(),
            input: None,
            into: String::new(),
            error: None,
        },
        Op::Log {
            message: String::new(),
        },
        Op::Output {
            value: String::new(),
        },
        Op::Stop {},
    ]
}

/// The port signature of every op kind: its inputs and outputs with types.
/// `each.item` is shown as `string`, its default element type; the real type
/// follows the list wired into the `each`.
pub fn catalogue() -> Vec<OpPorts> {
    samples()
        .iter()
        .map(|op| OpPorts {
            op: op.name(),
            inputs: port_infos(inputs(op)),
            outputs: port_infos(outputs(op, &PortType::String)),
        })
        .collect()
}

/// Every type that appears on a port, with the types it is assignable to. A
/// client validates a wire with this instead of re-deriving the lattice.
pub fn type_lattice() -> Vec<TypeInfo> {
    // Gather the distinct types used by any port, keeping one of each.
    let mut types: Vec<PortType> = Vec::new();
    for op in samples() {
        for p in inputs(&op)
            .into_iter()
            .chain(outputs(&op, &PortType::String))
        {
            if !types.contains(&p.ty) {
                types.push(p.ty);
            }
        }
    }
    types.sort_by_key(PortType::as_str);
    types
        .iter()
        .map(|from| TypeInfo {
            ty: from.as_str(),
            assignable_to: types
                .iter()
                .filter(|to| from.assignable(to))
                .map(|to| to.as_str())
                .collect(),
        })
        .collect()
}
