//! The workflow graph the visual editor draws (docs/WORKFLOWS.md): nodes
//! are the definition's steps, edges the ways a run goes from one to the
//! next. Window-free, so it is tested here; `app/workflow_canvas.rs` draws
//! it.
//!
//! A workflow is a list of steps that run in order, so a step without a
//! jump falls through to the one after it. The editor shows that as an
//! implicit (dashed) edge, and wiring a port to a node writes the jump
//! (`next`, `then`, `else`, `done`) by the target's id, giving it one when
//! it has none. Everything is an edit of the definition JSON: the daemon's
//! check stays the authority on whether it runs.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

/// A node's size on the canvas, in points at 100%.
pub const NODE_W: f32 = 210.0;
pub const NODE_H: f32 = 72.0;
/// Room between laid-out nodes.
pub const GAP_X: f32 = 50.0;
pub const GAP_Y: f32 = 56.0;

/// An output of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Port {
    /// Where the run goes after the step.
    Next,
    /// A branch's jump when the condition holds, and when it does not.
    Then,
    Else,
    /// An each's loop body, and where it goes when the list is done.
    Body,
    Done,
}

impl Port {
    pub fn name(self) -> &'static str {
        match self {
            Port::Next => "next",
            Port::Then => "then",
            Port::Else => "else",
            Port::Body => "body",
            Port::Done => "done",
        }
    }

    /// The key of the step that holds the jump.
    pub fn key(self) -> &'static str {
        match self {
            Port::Next | Port::Body => "next",
            Port::Then => "then",
            Port::Else => "else",
            Port::Done => "done",
        }
    }
}

/// The outputs of a step of `op`.
pub fn ports(op: &str) -> &'static [Port] {
    match op {
        "branch" => &[Port::Then, Port::Else],
        "each" => &[Port::Body, Port::Done],
        "stop" => &[],
        _ => &[Port::Next],
    }
}

/// One way the run can go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    pub from: usize,
    pub port: Port,
    /// The step it reaches; `None`: the run ends there (implicit), or the
    /// jump names a step that does not exist (`dangling`).
    pub to: Option<usize>,
    /// Not written in the definition: the step falls through.
    pub implicit: bool,
    /// The jump names an id no step has.
    pub dangling: bool,
}

/// An edge a step's `if` takes when it does not hold (to the following
/// step), drawn dashed beside the ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skip {
    pub from: usize,
    pub to: Option<usize>,
}

pub fn steps(def: &Value) -> &[Value] {
    def["steps"].as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn steps_mut(def: &mut Value) -> &mut Vec<Value> {
    if !def["steps"].is_array() {
        def["steps"] = json!([]);
    }
    def["steps"].as_array_mut().expect("set above")
}

pub fn op_of(step: &Value) -> &str {
    step["op"].as_str().unwrap_or("?")
}

/// A step's label as the daemon names it: its id, else `#N`.
pub fn label(step: &Value, i: usize) -> String {
    step["id"]
        .as_str()
        .map_or_else(|| format!("#{}", i + 1), str::to_string)
}

pub fn index_of(def: &Value, id: &str) -> Option<usize> {
    steps(def).iter().position(|s| s["id"].as_str() == Some(id))
}

/// Every edge of the graph, ports in order.
pub fn edges(def: &Value) -> Vec<Edge> {
    let all = steps(def);
    let n = all.len();
    let mut out = Vec::new();
    for (i, s) in all.iter().enumerate() {
        let fall = (i + 1 < n).then_some(i + 1);
        let jump = |key: &str| -> Option<(Option<usize>, bool)> {
            s[key].as_str().map(|id| match index_of(def, id) {
                Some(t) => (Some(t), false),
                None => (None, true),
            })
        };
        let next_or_fall = |port: Port| match jump("next") {
            Some((to, dangling)) => Edge {
                from: i,
                port,
                to,
                implicit: false,
                dangling,
            },
            None => Edge {
                from: i,
                port,
                to: fall,
                implicit: true,
                dangling: false,
            },
        };
        for &port in ports(op_of(s)) {
            let e = match port {
                Port::Then | Port::Else | Port::Done => match jump(port.key()) {
                    Some((to, dangling)) => Edge {
                        from: i,
                        port,
                        to,
                        implicit: false,
                        dangling,
                    },
                    // An each without `done` is refused by the check; a
                    // branch without a jump goes on.
                    None if port == Port::Done => Edge {
                        from: i,
                        port,
                        to: None,
                        implicit: false,
                        dangling: true,
                    },
                    None => next_or_fall(port),
                },
                Port::Next | Port::Body => next_or_fall(port),
            };
            out.push(e);
        }
    }
    out
}

/// The edges a step's `if` takes when it does not hold.
pub fn skips(def: &Value) -> Vec<Skip> {
    let all = steps(def);
    all.iter()
        .enumerate()
        .filter(|(_, s)| s.get("if").is_some_and(|c| !c.is_null()))
        .map(|(i, _)| Skip {
            from: i,
            to: (i + 1 < all.len()).then_some(i + 1),
        })
        .collect()
}

/// Whether `id` may name a step: 1-64 of `A-Z a-z 0-9 _ -`, not only
/// digits (the daemon's rule).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !id.bytes().all(|b| b.is_ascii_digit())
}

/// The step's id, giving it a new one (`op-N`) when it has none.
pub fn ensure_id(def: &mut Value, i: usize) -> String {
    if let Some(id) = steps(def).get(i).and_then(|s| s["id"].as_str()) {
        return id.to_string();
    }
    let op = steps(def)
        .get(i)
        .map(|s| op_of(s).to_string())
        .unwrap_or_else(|| "step".into());
    let id = fresh_id(def, &op);
    if let Some(s) = steps_mut(def).get_mut(i) {
        s["id"] = json!(id);
    }
    id
}

/// An id no step has yet: `base`, else `base-2`, `base-3`...
pub fn fresh_id(def: &Value, base: &str) -> String {
    let base = if valid_id(base) { base } else { "step" };
    let taken: BTreeSet<&str> = steps(def).iter().filter_map(|s| s["id"].as_str()).collect();
    if !taken.contains(base) {
        return base.to_string();
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|c| !taken.contains(c.as_str()))
        .expect("an unused id")
}

/// Wire `port` of step `from` to step `to`. A `next` (or a loop body, or
/// an `else` with no `next` to compete with) to the following step is
/// left implicit.
pub fn connect(def: &mut Value, from: usize, port: Port, to: usize) -> Result<(), String> {
    let n = steps(def).len();
    if from >= n || to >= n {
        return Err("no such step".into());
    }
    if !ports(op_of(&steps(def)[from])).contains(&port) {
        return Err(format!(
            "a {} step has no {} output",
            op_of(&steps(def)[from]),
            port.name()
        ));
    }
    let adjacent = to == from + 1;
    let has_next = steps(def)[from].get("next").is_some_and(|v| !v.is_null());
    let implicit = match port {
        Port::Next | Port::Body => adjacent,
        Port::Else => adjacent && !has_next,
        Port::Then | Port::Done => false,
    };
    if implicit {
        if let Some(o) = steps_mut(def)[from].as_object_mut() {
            o.remove(port.key());
        }
        return Ok(());
    }
    let id = ensure_id(def, to);
    steps_mut(def)[from][port.key()] = json!(id);
    Ok(())
}

/// Take the written jump off a port: the step falls through again. An
/// each's `done` cannot go.
pub fn disconnect(def: &mut Value, from: usize, port: Port) -> Result<(), String> {
    if port == Port::Done {
        return Err("an each step needs a done: wire it to another step".into());
    }
    if let Some(o) = steps_mut(def).get_mut(from).and_then(Value::as_object_mut) {
        o.remove(port.key());
    }
    Ok(())
}

/// The keys of a step that name another step.
const JUMPS: [&str; 4] = ["next", "then", "else", "done"];

/// Rename step `i` (empty: take its id off, when nothing jumps to it),
/// following every jump that named it.
pub fn rename(def: &mut Value, i: usize, new: &str) -> Result<(), String> {
    let new = new.trim();
    let Some(old) = steps(def)
        .get(i)
        .map(|s| s["id"].as_str().map(str::to_string))
    else {
        return Err("no such step".into());
    };
    if old.as_deref() == Some(new) {
        return Ok(());
    }
    let referred = |def: &Value, id: &str| {
        steps(def)
            .iter()
            .any(|s| JUMPS.iter().any(|k| s[*k].as_str() == Some(id)))
            || def["connections"].as_array().is_some_and(|a| {
                a.iter().any(|c| {
                    c["from"]["step"].as_str() == Some(id) || c["to"]["step"].as_str() == Some(id)
                })
            })
    };
    if new.is_empty() {
        if let Some(o) = &old
            && referred(def, o)
        {
            return Err(format!("other steps jump to {o}; it needs an id"));
        }
        if let Some(o) = steps_mut(def)[i].as_object_mut() {
            o.remove("id");
        }
        return Ok(());
    }
    if !valid_id(new) {
        return Err("an id is 1-64 of A-Z a-z 0-9 _ -, not only digits".into());
    }
    if index_of(def, new).is_some() {
        return Err(format!("another step is called {new}"));
    }
    for s in steps_mut(def).iter_mut() {
        for k in JUMPS {
            if old.is_some() && s[k].as_str() == old.as_deref() {
                s[k] = json!(new);
            }
        }
    }
    // Data connections name the step by id too (DP3): follow the rename.
    if let Some(old) = &old
        && let Some(arr) = def["connections"].as_array_mut()
    {
        for c in arr.iter_mut() {
            for end in ["from", "to"] {
                if c[end]["step"].as_str() == Some(old.as_str()) {
                    c[end]["step"] = json!(new);
                }
            }
        }
    }
    steps_mut(def)[i]["id"] = json!(new);
    Ok(())
}

/// Remove step `i`; jumps that named it are taken off (an each's `done`
/// stays, naming a step that is gone, so the check points at it).
pub fn remove(def: &mut Value, i: usize) {
    if i >= steps(def).len() {
        return;
    }
    let gone = steps_mut(def).remove(i);
    if let Some(id) = gone["id"].as_str().map(str::to_string) {
        for s in steps_mut(def).iter_mut() {
            for k in ["next", "then", "else"] {
                if s[k].as_str() == Some(id.as_str())
                    && let Some(o) = s.as_object_mut()
                {
                    o.remove(k);
                }
            }
        }
        // Data connections touching the gone step go too (DP3), else the
        // daemon's check refuses the saved workflow.
        if let Some(arr) = def["connections"].as_array_mut() {
            arr.retain(|c| {
                c["from"]["step"].as_str() != Some(id.as_str())
                    && c["to"]["step"].as_str() != Some(id.as_str())
            });
            if arr.is_empty()
                && let Some(o) = def.as_object_mut()
            {
                o.remove("connections");
            }
        }
    }
}

/// Snap a position to whole points.
pub fn set_pos(def: &mut Value, i: usize, pos: [f32; 2]) {
    if let Some(s) = steps_mut(def).get_mut(i) {
        s["pos"] = json!([pos[0].round() as i64, pos[1].round() as i64]);
    }
}

pub fn pos_of(step: &Value) -> Option<[f32; 2]> {
    let p = step["pos"].as_array()?;
    Some([p.first()?.as_f64()? as f32, p.get(1)?.as_f64()? as f32])
}

/// Positions for every step: its own `pos`, else a place from the
/// layered layout.
pub fn positions(def: &Value) -> Vec<[f32; 2]> {
    let auto = layered(def);
    steps(def)
        .iter()
        .enumerate()
        .map(|(i, s)| pos_of(s).unwrap_or(auto[i]))
        .collect()
}

/// A layered layout: each step a row below the furthest step that leads
/// to it forward (loops back are left out), steps of one row side by side
/// in list order.
pub fn layered(def: &Value) -> Vec<[f32; 2]> {
    let n = steps(def).len();
    let mut depth = vec![0usize; n];
    let mut forward: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in edges(def) {
        if let Some(t) = e.to
            && t > e.from
        {
            forward[e.from].push(t);
        }
    }
    for s in skips(def) {
        if let Some(t) = s.to {
            forward[s.from].push(t);
        }
    }
    for i in 0..n {
        for &t in &forward[i] {
            depth[t] = depth[t].max(depth[i] + 1);
        }
    }
    let mut col: BTreeMap<usize, usize> = BTreeMap::new();
    (0..n)
        .map(|i| {
            let c = col.entry(depth[i]).or_insert(0);
            let x = *c as f32 * (NODE_W + GAP_X);
            *c += 1;
            [x, depth[i] as f32 * (NODE_H + GAP_Y)]
        })
        .collect()
}

/// Give every step the layered layout's position.
pub fn auto_layout(def: &mut Value) {
    let p = layered(def);
    for (i, pos) in p.into_iter().enumerate() {
        set_pos(def, i, pos);
    }
}

/// A new step of `op` for the canvas, from the editor's templates, with no
/// jumps (the person wires them). An `each` comes as a loop: the each, a
/// body step that goes back to it and a stop it ends at. Returns the
/// index of the step added (the each, for a loop).
pub fn add(def: &mut Value, op: &str, pos: [f32; 2]) -> usize {
    let mut step = crate::app::workflows::step_template(op);
    if let Some(o) = step.as_object_mut() {
        for k in ["id", "then", "else", "done", "next"] {
            o.remove(k);
        }
    }
    if op == "send" && def["max_sends"].as_u64().unwrap_or(0) == 0 {
        def["max_sends"] = json!(1);
    }
    if op == "job" {
        prepare_job(def, step["tool"].as_str().unwrap_or("discover"));
    }
    let at = steps(def).len();
    steps_mut(def).push(step);
    set_pos(def, at, pos);
    if op == "each" {
        let loop_id = fresh_id(def, "loop");
        steps_mut(def)[at]["id"] = json!(loop_id);
        steps_mut(def).push(json!({"op": "log", "message": "{{verb}}", "next": loop_id}));
        set_pos(def, at + 1, [pos[0], pos[1] + NODE_H + GAP_Y]);
        let end = fresh_id(def, "done");
        steps_mut(def).push(json!({"id": end, "op": "stop"}));
        set_pos(def, at + 2, [pos[0] + NODE_W + GAP_X, pos[1]]);
        steps_mut(def)[at]["done"] = json!(end);
    }
    at
}

/// Where each step stands in a run, from its trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    Ran,
    Skipped,
    Failed,
}

/// The trace drawn over the graph.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Overlay {
    /// Passes per step.
    pub runs: Vec<u32>,
    /// How its last pass went.
    pub last: Vec<Option<NodeState>>,
    /// Each step's last trace entry (an index into the trace).
    pub entry: Vec<Option<usize>>,
    /// Edges the run took (from, to).
    pub taken: BTreeSet<(usize, usize)>,
}

/// The overlay of a trace (TraceStep JSON) over `n` steps.
pub fn overlay(n: usize, trace: &[Value]) -> Overlay {
    let mut o = Overlay {
        runs: vec![0; n],
        last: vec![None; n],
        entry: vec![None; n],
        taken: BTreeSet::new(),
    };
    for (k, t) in trace.iter().enumerate() {
        let Some(i) = t["step"].as_u64().map(|i| i as usize).filter(|i| *i < n) else {
            continue;
        };
        o.runs[i] += 1;
        o.entry[i] = Some(k);
        o.last[i] = Some(if t["error"].is_string() {
            NodeState::Failed
        } else if t["skipped"].as_bool().unwrap_or(false) {
            NodeState::Skipped
        } else {
            NodeState::Ran
        });
        if let Some(j) = t["next"].as_u64() {
            o.taken.insert((i, j as usize));
        }
    }
    o
}

fn short(v: &Value, max: usize) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let s = s.replace("\r\n", "⏎").replace('\n', "⏎");
    if s.chars().count() > max {
        format!("{}…", s.chars().take(max).collect::<String>())
    } else {
        s
    }
}

/// A condition in a few words: `reply.status = 200`, `all(2)`.
pub fn cond_text(c: &Value) -> String {
    if let Some(l) = c["all"].as_array() {
        return format!(
            "all of {}",
            l.iter().map(cond_text).collect::<Vec<_>>().join(", ")
        );
    }
    if let Some(l) = c["any"].as_array() {
        return format!(
            "any of {}",
            l.iter().map(cond_text).collect::<Vec<_>>().join(", ")
        );
    }
    if !c["not"].is_null() {
        return format!("not ({})", cond_text(&c["not"]));
    }
    let var = c["var"].as_str().unwrap_or("?");
    for (k, sym) in TESTS {
        if let Some(v) = c.get(*k) {
            return match *k {
                "exists" => {
                    if v.as_bool().unwrap_or(true) {
                        format!("{var} is set")
                    } else {
                        format!("{var} is not set")
                    }
                }
                _ => format!("{var} {sym} {}", short(v, 24)),
            };
        }
    }
    var.to_string()
}

/// The tests a condition can make, with how they read.
pub const TESTS: &[(&str, &str)] = &[
    ("exists", "exists"),
    ("equals", "="),
    ("contains", "contains"),
    ("starts_with", "starts with"),
    ("matches", "~"),
    ("in", "in"),
    ("greater_than", ">"),
    ("less_than", "<"),
    ("longer_than", "longer than"),
    ("shorter_than", "shorter than"),
];

/// What a step does, in one line.
pub fn summary(step: &Value) -> String {
    let s = |k: &str| short(&step[k], 28);
    match op_of(step) {
        "set" => format!("{} = {}", s("var"), s("value")),
        "extract" => {
            let at = ["header", "cookie", "json", "form", "meta", "regex"]
                .iter()
                .find(|k| step[**k].is_string())
                .map(|k| format!("{k} {}", s(k)))
                .unwrap_or_default();
            format!("{} ← {} {at}", s("into"), s("from"))
        }
        "codec" => format!(
            "{} ← {}",
            s("into"),
            step["ops"]
                .as_array()
                .map(|a| a
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" → "))
                .unwrap_or_default()
        ),
        "replace" => format!("{} ← /{}/", s("into"), s("regex")),
        "branch" => format!("if {}", cond_text(&step["when"])),
        "each" => format!(
            "{} in {}",
            s("var"),
            if step["items"].is_array() {
                short(&step["items"], 24)
            } else {
                s("list")
            }
        ),
        "send" => format!("{} ← send {}", s("into"), short(&step["request"], 18)),
        "command" => format!("{} ← {}/{}", s("into"), s("extension"), s("command")),
        "pipe" => format!("{} ← {}", s("into"), short(&step["tool"], 18)),
        "shell" => format!("{} ← $ {}", s("into"), short(&step["command"], 18)),
        "console" => format!(
            "{} ← console {}",
            s("into"),
            if step["args"].is_array() {
                short(&step["args"], 18)
            } else {
                short(&step["command"], 18)
            }
        ),
        "javascript" => format!("{} ← js {}", s("into"), short(&step["code"], 18)),
        "color" => format!("colour {}", s("color")),
        "job" => format!("{} ← {}", s("into"), s("tool")),
        "findings" => format!("{} ← stored findings", s("into")),
        "endpoints" => format!("{} ← endpoints", s("into")),
        "finding" => format!(
            "{} {}",
            step["severity"].as_str().unwrap_or("info").to_uppercase(),
            s("check")
        ),
        "log" => s("message"),
        "output" => s("value"),
        "stop" => "end of the run".into(),
        other => other.to_string(),
    }
}

/// How a field of a step is edited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    /// A template that may hold a whole message.
    Multiline,
    /// A list of strings, one per line.
    Lines,
    Number,
    Bool,
    Choice(&'static [&'static str]),
    /// A condition.
    Condition,
}

/// A field the inspector shows for a step of an op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub key: &'static str,
    pub kind: FieldKind,
    pub required: bool,
    pub help: &'static str,
}

const fn f(key: &'static str, kind: FieldKind, required: bool, help: &'static str) -> Field {
    Field {
        key,
        kind,
        required,
        help,
    }
}

use FieldKind::*;

/// The fields of each op, in the order the inspector shows them. Jumps
/// (`next`, `then`, `else`, `done`) are edges, not fields.
pub fn fields(op: &str) -> &'static [Field] {
    const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];
    const COLORS: &[&str] = &[
        "red", "orange", "yellow", "green", "cyan", "blue", "pink", "magenta", "gray", "none",
    ];
    const CONFIDENCES: &[&str] = &["low", "medium", "high"];
    match op {
        "set" => {
            const F: &[Field] = &[
                f("var", Text, true, "The variable to set"),
                f(
                    "value",
                    Multiline,
                    true,
                    "A template: {{name}}, {{name|filter}}",
                ),
            ];
            F
        }
        "extract" => {
            const F: &[Field] = &[
                f(
                    "from",
                    Text,
                    true,
                    "The variable holding the message (request, response, reply...)",
                ),
                f(
                    "into",
                    Text,
                    true,
                    "The variable it sets (unset when nothing is found)",
                ),
                f("header", Text, false, "A header's value"),
                f(
                    "cookie",
                    Text,
                    false,
                    "A cookie (Set-Cookie in a response, Cookie in a request)",
                ),
                f("json", Text, false, "A JSON path in the body"),
                f("form", Text, false, "A form or query parameter"),
                f("meta", Text, false, "An HTML meta tag's content"),
                f(
                    "regex",
                    Text,
                    false,
                    "A regex; narrows the others, or searches alone",
                ),
                f("group", Number, false, "The regex group"),
                f(
                    "part",
                    Choice(&["all", "head", "body"]),
                    false,
                    "Where a bare regex looks",
                ),
            ];
            F
        }
        "codec" => {
            const F: &[Field] = &[
                f("input", Multiline, true, "A template"),
                f(
                    "ops",
                    Lines,
                    true,
                    "Decoder steps, one per line: base64 decode, url encode, sha256...",
                ),
                f("into", Text, true, "The variable it sets"),
            ];
            F
        }
        "replace" => {
            const F: &[Field] = &[
                f("input", Multiline, true, "A template"),
                f("regex", Text, true, "What to replace"),
                f("with", Multiline, true, "A template; $1 names a group"),
                f("into", Text, true, "The variable it sets"),
            ];
            F
        }
        "branch" => {
            const F: &[Field] = &[f(
                "when",
                Condition,
                true,
                "Jumps to then when it holds, else to else",
            )];
            F
        }
        "each" => {
            const F: &[Field] = &[
                f("items", Lines, false, "The items, one template per line"),
                f("list", Multiline, false, "Or a template split on sep"),
                f("sep", Text, false, "Separator for list (default a newline)"),
                f("var", Text, true, "Set to the item on each pass"),
                f("index", Text, false, "Set to the pass number, from 0"),
            ];
            F
        }
        "send" => {
            const F: &[Field] = &[
                f("request", Multiline, true, "The request, a template"),
                f(
                    "target",
                    Text,
                    false,
                    "https://host:port (default: the input target)",
                ),
                f("into", Text, true, "The response, with its body decoded"),
                f(
                    "update_content_length",
                    Bool,
                    false,
                    "Set Content-Length to the body's length",
                ),
            ];
            F
        }
        "command" => {
            const F: &[Field] = &[
                f("extension", Text, true, "A loaded extension"),
                f("command", Text, true, "One of its commands"),
                f(
                    "params",
                    Multiline,
                    false,
                    "A template giving JSON (default {})",
                ),
                f("into", Text, true, "Its output"),
                f(
                    "error",
                    Text,
                    false,
                    "Its error, instead of failing the run",
                ),
            ];
            F
        }
        "finding" => {
            const F: &[Field] = &[
                f("check", Text, true, "Named workflow/<workflow>/<check>"),
                f("title", Text, true, "A template"),
                f("severity", Choice(SEVERITIES), false, ""),
                f("confidence", Choice(CONFIDENCES), false, ""),
                f("detail", Multiline, false, "A template"),
                f(
                    "evidence",
                    Text,
                    false,
                    "A template (redacted like every source)",
                ),
                f(
                    "flow",
                    Text,
                    false,
                    "The message variable whose flow shows it",
                ),
                f("param", Text, false, "A template"),
                f(
                    "mode",
                    Choice(&["upsert", "create", "update"]),
                    false,
                    "upsert (default), create (fails when it exists) or update (fails when it does not)",
                ),
                f(
                    "flows",
                    Text,
                    false,
                    "A template giving more flow ids to link (a JSON list or spaced)",
                ),
                f(
                    "steps",
                    Lines,
                    false,
                    "How to reproduce it by hand, one step (a template) per line",
                ),
                f(
                    "reproduction",
                    Multiline,
                    false,
                    "A template giving a proof as JSON, so retests can verify it",
                ),
                f(
                    "verified",
                    Text,
                    false,
                    "A template giving confirmed, reproduced, inconclusive or refuted",
                ),
                f(
                    "screenshot",
                    Text,
                    false,
                    "A message variable whose response page is drawn and attached",
                ),
                f("into", Text, false, "The recorded finding as JSON"),
            ];
            F
        }
        "job" => {
            const F: &[Field] = &[
                f(
                    "tool",
                    Choice(JOB_TOOLS),
                    true,
                    "The tool started as a job (it must be in the policy's tools)",
                ),
                f(
                    "params",
                    Multiline,
                    false,
                    "A template giving the tool's options as a JSON object",
                ),
                f(
                    "into",
                    Text,
                    true,
                    "The job's result (JSON: job, state, sent, flows, findings, summary...)",
                ),
                f(
                    "error",
                    Text,
                    false,
                    "Why it failed, instead of failing the run",
                ),
            ];
            F
        }
        "findings" => {
            const F: &[Field] = &[
                f(
                    "params",
                    Multiline,
                    false,
                    "A filter as a JSON object: host, check, source, severity, tiers, statuses, job, limit",
                ),
                f(
                    "into",
                    Text,
                    true,
                    "JSON: count, ids, findings (nothing is sent)",
                ),
            ];
            F
        }
        "endpoints" => {
            const F: &[Field] = &[
                f(
                    "params",
                    Multiline,
                    true,
                    "A JSON object: host (required), path, sources (sitemap, miner, jsminer), limit",
                ),
                f(
                    "into",
                    Text,
                    true,
                    "JSON: count, urls, flows, endpoints (nothing is sent)",
                ),
            ];
            F
        }
        "pipe" => {
            const F: &[Field] = &[
                f(
                    "tool",
                    Text,
                    true,
                    "The id of a saved external tool (Proxy > Settings)",
                ),
                f(
                    "input",
                    Multiline,
                    true,
                    "A template, given to the tool: {{response.body}}",
                ),
                f("into", Text, false, "What the tool writes"),
                f(
                    "error",
                    Text,
                    false,
                    "Holds why it failed; without it a failure ends the run",
                ),
            ];
            F
        }
        "shell" => {
            const F: &[Field] = &[
                f(
                    "command",
                    Text,
                    true,
                    "Run by the daemon host's shell (fixed text, no templates)",
                ),
                f(
                    "input",
                    Multiline,
                    false,
                    "A template, given on its standard input",
                ),
                f("into", Text, true, "Its standard output"),
                f(
                    "error",
                    Text,
                    false,
                    "Why it failed, instead of failing the run",
                ),
            ];
            F
        }
        "console" => {
            const F: &[Field] = &[
                f(
                    "args",
                    Lines,
                    false,
                    "Program then arguments, one per line; spawned with no shell (safe for flow values)",
                ),
                f(
                    "command",
                    Text,
                    false,
                    "Or one shell command line (templates allowed); use this OR args, not both",
                ),
                f(
                    "into",
                    Text,
                    true,
                    "The console id; it runs in the Console view and the step does not wait",
                ),
                f(
                    "error",
                    Text,
                    false,
                    "Why it could not start, instead of failing the run",
                ),
            ];
            F
        }
        "javascript" => {
            const F: &[Field] = &[
                f(
                    "code",
                    Multiline,
                    true,
                    "JavaScript; globals vars and input; its last value is kept",
                ),
                f("input", Multiline, false, "A template, the global input"),
                f(
                    "into",
                    Text,
                    true,
                    "The value (objects as JSON; null leaves it unset)",
                ),
                f(
                    "error",
                    Text,
                    false,
                    "An exception, instead of failing the run",
                ),
            ];
            F
        }
        "color" => {
            const F: &[Field] = &[
                f(
                    "color",
                    Choice(COLORS),
                    true,
                    "The flow's colour in History (a person's own colour wins)",
                ),
                f(
                    "flow",
                    Text,
                    false,
                    "The message variable whose flow is coloured (default: the input flow)",
                ),
            ];
            F
        }
        "log" => {
            const F: &[Field] = &[f("message", Multiline, true, "A template")];
            F
        }
        "output" => {
            const F: &[Field] = &[f("value", Multiline, true, "A template")];
            F
        }
        _ => &[],
    }
}

/// A field's value as the inspector edits it (text), or `None` when the
/// step does not have it.
pub fn field_text(step: &Value, field: &Field) -> Option<String> {
    let v = step.get(field.key)?;
    Some(match (field.kind, v) {
        (_, Value::Null) => return None,
        (Lines, Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
            .collect::<Vec<_>>()
            .join("\n"),
        (Condition, v) => v.to_string(),
        (_, Value::String(s)) => s.clone(),
        (_, other) => other.to_string(),
    })
}

/// Write a field from the inspector's text. An empty optional field is
/// taken off. A condition or a number that does not read is an error and
/// changes nothing.
pub fn set_field(def: &mut Value, i: usize, field: &Field, text: &str) -> Result<(), String> {
    let Some(step) = steps_mut(def).get_mut(i).and_then(Value::as_object_mut) else {
        return Err("no such step".into());
    };
    if text.trim().is_empty() && !field.required {
        step.remove(field.key);
        return Ok(());
    }
    let v = match field.kind {
        Text | Multiline | Choice(_) => json!(text),
        Lines => json!(
            text.lines()
                .map(str::trim_end)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
        ),
        Number => json!(
            text.trim()
                .parse::<u64>()
                .map_err(|_| format!("{} is a whole number", field.key))?
        ),
        Bool => json!(text.trim() == "true"),
        Condition => {
            let c: Value =
                serde_json::from_str(text).map_err(|e| format!("not a condition (JSON): {e}"))?;
            if !c.is_object() {
                return Err("a condition is a JSON object".into());
            }
            c
        }
    };
    let tool = (field.key == "tool" && step.get("op").and_then(Value::as_str) == Some("job"))
        .then(|| text.trim().to_string());
    step.insert(field.key.to_string(), v);
    if let Some(tool) = tool {
        prepare_job(def, &tool);
    }
    Ok(())
}

/// The tools a `job` step may start (`oxytalon_workflow::JOB_TOOLS`).
pub const JOB_TOOLS: &[&str] = &[
    "crawl",
    "browser_crawl",
    "discover",
    "mine",
    "active_scan",
    "dom_scan",
    "fuzz",
    "template_scan",
    "smuggle",
    "api_authz",
    "js_map_fetch",
    "js_chunk_fetch",
    "api_undocumented",
    "api_rematch",
    "api_infer",
];

/// The methods the policy editor offers.
pub const POLICY_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

/// The policy a workflow has when it carries no `policy` block
/// (`oxytalon_workflow::Policy::default()`).
pub fn default_policy() -> Value {
    json!({
        "max_requests": 500,
        "rate": 5.0,
        "methods": ["GET", "HEAD", "OPTIONS"],
        "daily_cap": 5000,
        "approval": "always",
        "max_minutes": 30
    })
}

/// The policy in force: the workflow's own block over the defaults.
pub fn policy(def: &Value) -> Value {
    let mut p = default_policy();
    if let (Some(own), Some(o)) = (def["policy"].as_object(), p.as_object_mut()) {
        for (k, v) in own {
            o.insert(k.clone(), v.clone());
        }
    }
    p
}

/// Set one key of the workflow's policy, writing the defaults first when
/// it had no block. `None` takes the key off (back to its default).
pub fn set_policy_key(def: &mut Value, key: &str, value: Option<Value>) {
    if !def["policy"].is_object() {
        def["policy"] = default_policy();
    }
    if let Some(o) = def["policy"].as_object_mut() {
        match value {
            Some(v) => {
                o.insert(key.to_string(), v);
            }
            None => {
                o.remove(key);
            }
        }
    }
}

/// Add or take an item off a list of the policy (`methods`, `tools`,
/// `hosts`), keeping the order of `order` where it names the items.
pub fn toggle_policy_item(def: &mut Value, key: &str, item: &str, on: bool, order: &[&str]) {
    let cur = policy(def);
    let mut items: Vec<String> = cur[key]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    items.retain(|x| x != item);
    if on {
        items.push(item.to_string());
    }
    items.sort_by_key(|x| order.iter().position(|o| o == x).unwrap_or(usize::MAX));
    set_policy_key(def, key, Some(json!(items)));
}

/// A `job` step needs its tool in the policy and a budget to spend.
fn prepare_job(def: &mut Value, tool: &str) {
    if !JOB_TOOLS.contains(&tool) {
        return;
    }
    let listed = policy(def)["tools"]
        .as_array()
        .is_some_and(|a| a.iter().any(|t| t == tool));
    if !listed {
        toggle_policy_item(def, "tools", tool, true, JOB_TOOLS);
    }
    if def["max_sends"].as_u64().unwrap_or(0) < 100 {
        def["max_sends"] = json!(500);
    }
}

/// A step's `if`, or take it off with `None`.
pub fn set_if(def: &mut Value, i: usize, cond: Option<Value>) {
    if let Some(step) = steps_mut(def).get_mut(i).and_then(Value::as_object_mut) {
        match cond {
            Some(c) => {
                step.insert("if".into(), c);
            }
            None => {
                step.remove("if");
            }
        }
    }
}

/// A simple condition (one test), split for the condition builder:
/// `(var, test, value, ignore_case)`; `None` for `all`/`any`/`not`.
pub fn simple_test(c: &Value) -> Option<(String, String, String, bool)> {
    let o = c.as_object()?;
    let var = o.get("var")?.as_str()?.to_string();
    let (test, v) = TESTS.iter().find_map(|(k, _)| o.get(*k).map(|v| (*k, v)))?;
    let value = match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    };
    Some((
        var,
        test.to_string(),
        value,
        o.get("ignore_case")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    ))
}

/// Build a one-test condition from the builder's fields.
pub fn make_test(var: &str, test: &str, value: &str, ignore_case: bool) -> Result<Value, String> {
    let mut c = serde_json::Map::new();
    c.insert("var".into(), json!(var.trim()));
    let v = match test {
        "exists" => json!(value.trim() != "false"),
        "in" => json!(
            value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        ),
        "greater_than" | "less_than" => json!(
            value
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("{test} takes a number"))?
        ),
        "longer_than" | "shorter_than" => json!(
            value
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("{test} takes a length in bytes"))?
        ),
        _ => json!(value),
    };
    c.insert(test.into(), v);
    if ignore_case {
        c.insert("ignore_case".into(), json!(true));
    }
    Ok(Value::Object(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_steps_bring_their_tool_into_the_policy() {
        let mut d = json!({"name": "w", "max_sends": 0, "steps": []});
        let at = add(&mut d, "job", [0.0, 0.0]);
        assert_eq!(op_of(&steps(&d)[at]), "job");
        assert_eq!(d["max_sends"], 500);
        assert_eq!(d["policy"]["tools"], json!(["discover"]));
        // The defaults stay written out beside it.
        assert_eq!(d["policy"]["methods"], json!(["GET", "HEAD", "OPTIONS"]));
        let tool = fields("job")[0];
        set_field(&mut d, at, &tool, "active_scan").unwrap();
        assert_eq!(d["policy"]["tools"], json!(["discover", "active_scan"]));
        assert_eq!(summary(&steps(&d)[at]), "found ← active_scan");
        for op in ["findings", "endpoints"] {
            let at = add(&mut d, op, [0.0, 0.0]);
            assert!(fields(op).iter().any(|f| f.key == "into" && f.required));
            assert!(summary(&steps(&d)[at]).starts_with(if op == "findings" {
                "known"
            } else {
                "ep"
            }));
        }
        assert!(fields("finding").iter().any(|f| f.key == "screenshot"));
        assert!(
            fields("finding")
                .iter()
                .any(|f| f.key == "steps" && f.kind == Lines)
        );
    }

    #[test]
    fn the_policy_reads_with_its_defaults_and_edits_in_place() {
        let mut d = json!({"name": "w", "steps": []});
        assert_eq!(policy(&d), default_policy());
        set_policy_key(&mut d, "approval", Some(json!("never")));
        assert_eq!(d["policy"]["approval"], "never");
        assert_eq!(d["policy"]["daily_cap"], 5000);
        toggle_policy_item(&mut d, "methods", "POST", true, POLICY_METHODS);
        toggle_policy_item(&mut d, "methods", "HEAD", false, POLICY_METHODS);
        assert_eq!(d["policy"]["methods"], json!(["GET", "OPTIONS", "POST"]));
        set_policy_key(&mut d, "hosts", Some(json!(["*.test"])));
        set_policy_key(&mut d, "hosts", None);
        assert!(d["policy"].get("hosts").is_none());
        assert_eq!(policy(&d)["rate"], 5.0);
    }

    fn jwt() -> Value {
        json!({"name": "w", "max_sends": 1, "steps": [
            {"op": "extract", "from": "request", "header": "authorization", "into": "auth"},
            {"op": "branch", "when": {"var": "auth", "exists": false}, "then": "end"},
            {"op": "send", "request": "{{request}}", "into": "reply"},
            {"op": "finding", "if": {"var": "reply.status", "equals": "200"},
             "check": "c", "title": "t"},
            {"id": "end", "op": "stop"}
        ]})
    }

    #[test]
    fn edges_follow_jumps_and_falls() {
        let d = jwt();
        let e = edges(&d);
        // extract → branch (implicit), branch then → end, else → send
        // (implicit), send → finding, finding → stop; stop has none.
        assert_eq!(e.len(), 5);
        assert_eq!(
            e[0],
            Edge {
                from: 0,
                port: Port::Next,
                to: Some(1),
                implicit: true,
                dangling: false
            }
        );
        assert_eq!(e[1].port, Port::Then);
        assert_eq!(e[1].to, Some(4));
        assert!(!e[1].implicit);
        assert_eq!(e[2].port, Port::Else);
        assert_eq!(e[2].to, Some(2));
        assert!(e[2].implicit);
        assert_eq!(
            skips(&d),
            vec![Skip {
                from: 3,
                to: Some(4)
            }]
        );
        // A jump to an id nobody has is dangling.
        let mut d = d;
        d["steps"][1]["then"] = json!("gone");
        assert!(edges(&d)[1].dangling);
    }

    #[test]
    fn connecting_writes_jumps_by_id_and_keeps_falls_implicit() {
        let mut d = jwt();
        // send → stop: the stop already has an id.
        connect(&mut d, 2, Port::Next, 4).unwrap();
        assert_eq!(d["steps"][2]["next"], "end");
        // extract → send: the send gets an id.
        connect(&mut d, 0, Port::Next, 2).unwrap();
        assert_eq!(d["steps"][2]["id"], "send");
        assert_eq!(d["steps"][0]["next"], "send");
        // Back to the following step: the jump goes, it falls through.
        connect(&mut d, 0, Port::Next, 1).unwrap();
        assert!(d["steps"][0].get("next").is_none());
        assert!(
            connect(&mut d, 4, Port::Next, 0).is_err(),
            "a stop has no output"
        );
        disconnect(&mut d, 2, Port::Next).unwrap();
        assert!(d["steps"][2].get("next").is_none());
        assert_eq!(edges(&d)[3].to, Some(3));
    }

    #[test]
    fn renaming_follows_jumps_and_removing_drops_them() {
        let mut d = jwt();
        rename(&mut d, 4, "finish").unwrap();
        assert_eq!(d["steps"][1]["then"], "finish");
        assert!(rename(&mut d, 0, "finish").is_err(), "taken");
        assert!(rename(&mut d, 0, "12").is_err(), "only digits");
        assert!(rename(&mut d, 4, "").is_err(), "the branch jumps to it");
        remove(&mut d, 4);
        assert!(d["steps"][1].get("then").is_none());
        assert_eq!(steps(&d).len(), 4);
    }

    #[test]
    fn a_loop_comes_wired_and_layout_stacks_rows() {
        let mut d = json!({"name": "l", "steps": []});
        let at = add(&mut d, "each", [0.0, 0.0]);
        assert_eq!(at, 0);
        let s = steps(&d);
        assert_eq!(s.len(), 3);
        assert_eq!(s[0]["op"], "each");
        assert_eq!(s[1]["next"], s[0]["id"]);
        assert_eq!(s[0]["done"], s[2]["id"]);
        let e = edges(&d);
        assert_eq!(e[0].port, Port::Body);
        assert_eq!(e[0].to, Some(1));
        assert_eq!(e[1].port, Port::Done);
        assert_eq!(e[1].to, Some(2));
        // The loop back is an edge too, but not a layer.
        assert_eq!(e[2].to, Some(0));
        let p = layered(&d);
        assert_eq!(p[0][1], 0.0);
        assert!(p[1][1] > 0.0);
        // A send raises max_sends; positions are whole points.
        let mut d = json!({"name": "s", "max_sends": 0, "steps": []});
        add(&mut d, "send", [10.4, 20.6]);
        assert_eq!(d["max_sends"], 1);
        assert_eq!(d["steps"][0]["pos"], json!([10, 21]));
        assert_eq!(pos_of(&d["steps"][0]), Some([10.0, 21.0]));
    }

    #[test]
    fn the_trace_marks_nodes_and_taken_edges() {
        let trace = vec![
            json!({"step": 0, "next": 1}),
            json!({"step": 1, "next": 4}),
            json!({"step": 4, "next": null}),
            json!({"step": 3, "skipped": true, "next": 4}),
            json!({"step": 2, "error": "boom", "next": null}),
        ];
        let o = overlay(5, &trace);
        assert_eq!(o.runs, vec![1, 1, 1, 1, 1]);
        assert_eq!(o.last[2], Some(NodeState::Failed));
        assert_eq!(o.last[3], Some(NodeState::Skipped));
        assert!(o.taken.contains(&(1, 4)));
        assert_eq!(o.entry[4], Some(2));
    }

    #[test]
    fn fields_read_and_write_back() {
        let mut d = jwt();
        let codec = Field {
            key: "ops",
            kind: Lines,
            required: true,
            help: "",
        };
        d["steps"][0] = json!({"op": "codec", "input": "x", "ops": ["base64 decode", "url encode"], "into": "y"});
        assert_eq!(
            field_text(&d["steps"][0], &codec).unwrap(),
            "base64 decode\nurl encode"
        );
        set_field(&mut d, 0, &codec, "sha256\n\n").unwrap();
        assert_eq!(d["steps"][0]["ops"], json!(["sha256"]));
        let group = Field {
            key: "group",
            kind: Number,
            required: false,
            help: "",
        };
        assert!(set_field(&mut d, 0, &group, "x").is_err());
        set_field(&mut d, 0, &group, "2").unwrap();
        assert_eq!(d["steps"][0]["group"], 2);
        set_field(&mut d, 0, &group, "").unwrap();
        assert!(d["steps"][0].get("group").is_none());
        // Conditions: the builder and its text.
        let c = make_test("reply.status", "in", "200, 201", true).unwrap();
        assert_eq!(
            c,
            json!({"var": "reply.status", "in": ["200", "201"], "ignore_case": true})
        );
        assert_eq!(simple_test(&c).unwrap().2, "200, 201");
        assert_eq!(cond_text(&c), "reply.status in [\"200\",\"201\"]");
        assert!(simple_test(&json!({"all": []})).is_none());
        assert!(make_test("a", "greater_than", "x", false).is_err());
        assert_eq!(summary(&d["steps"][3]), "INFO c");
    }

    #[test]
    fn removing_a_step_drops_its_data_connections() {
        let mut d = json!({
            "steps": [
                {"op": "endpoints", "id": "ep"},
                {"op": "each", "id": "loop"}
            ],
            "connections": [
                {"from": {"step": "ep", "port": "endpoints"}, "to": {"step": "loop", "port": "list"}}
            ]
        });
        remove(&mut d, 0);
        // The wire named the gone step, so it is dropped (and the now-empty
        // array removed), else the daemon's check would refuse the save.
        assert!(d.get("connections").is_none());
    }

    #[test]
    fn renaming_a_step_follows_its_data_connections() {
        let mut d = json!({
            "steps": [
                {"op": "endpoints", "id": "ep"},
                {"op": "each", "id": "loop"}
            ],
            "connections": [
                {"from": {"step": "ep", "port": "endpoints"}, "to": {"step": "loop", "port": "list"}}
            ]
        });
        rename(&mut d, 0, "scan").unwrap();
        assert_eq!(d["connections"][0]["from"]["step"].as_str(), Some("scan"));
        // Clearing an id a connection still names is refused.
        assert!(rename(&mut d, 1, "").is_err());
    }
}
