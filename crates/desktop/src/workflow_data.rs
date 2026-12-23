//! Typed data-flow ports and connections for the graph editor (DP3).
//!
//! The daemon owns the port catalogue and the type rules (DP1/DP2). The
//! editor fetches them once with the `WorkflowPorts` RPC and draws each
//! step's typed data ports and the stored `connections` as edges. Wiring
//! edits `doc["connections"]` directly — a connection is a `DataLink`
//! `{"from":{"step","port"},"to":{"step","port"}}`, keyed by step **id** —
//! so both ends get an id before a wire is written.
//!
//! The type checks here only mirror the daemon's `lower_connections` so the
//! editor can refuse an obviously bad drop and show the same message (which
//! tells the author to insert an `each` on a list-into-scalar wire).
//! `workflow check` on the daemon stays the authority: it runs `compile`,
//! which re-checks every connection and catches a field a wire and a hand
//! template both set.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::workflow_graph as g;

/// A step's typed data port (an input a connection may feed, or an output a
/// connection may read).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPort {
    pub name: String,
    pub ty: String,
}

/// One op's data ports.
#[derive(Clone, Debug, Default)]
struct OpPorts {
    inputs: Vec<DataPort>,
    outputs: Vec<DataPort>,
}

/// The port catalogue and type lattice, as the `WorkflowPorts` RPC returns
/// them (`{ "ops": [...], "types": [...] }`).
#[derive(Clone, Debug, Default)]
pub struct Catalogue {
    ops: BTreeMap<String, OpPorts>,
    /// Each type's `assignable_to` list (the types a value of it may feed).
    lattice: BTreeMap<String, Vec<String>>,
}

impl Catalogue {
    /// Read the catalogue from the daemon's reply.
    pub fn parse(v: &Value) -> Catalogue {
        let mut ops = BTreeMap::new();
        for op in v["ops"].as_array().into_iter().flatten() {
            let Some(name) = op["op"].as_str() else {
                continue;
            };
            let port_list = |key: &str| -> Vec<DataPort> {
                op[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|p| {
                        Some(DataPort {
                            name: p["name"].as_str()?.to_string(),
                            ty: p["type"].as_str()?.to_string(),
                        })
                    })
                    .collect()
            };
            ops.insert(
                name.to_string(),
                OpPorts {
                    inputs: port_list("inputs"),
                    outputs: port_list("outputs"),
                },
            );
        }
        let mut lattice = BTreeMap::new();
        for t in v["types"].as_array().into_iter().flatten() {
            if let Some(ty) = t["type"].as_str() {
                let to = t["assignable_to"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect();
                lattice.insert(ty.to_string(), to);
            }
        }
        Catalogue { ops, lattice }
    }

    /// No ops: the catalogue has not arrived yet.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// An op's input ports (the fields a connection may feed).
    pub fn inputs(&self, op: &str) -> &[DataPort] {
        self.ops.get(op).map_or(&[], |o| o.inputs.as_slice())
    }

    /// An op's output ports (the values a connection may read).
    pub fn outputs(&self, op: &str) -> &[DataPort] {
        self.ops.get(op).map_or(&[], |o| o.outputs.as_slice())
    }

    fn out_ty(&self, op: &str, port: &str) -> Option<&str> {
        self.outputs(op)
            .iter()
            .find(|p| p.name == port)
            .map(|p| p.ty.as_str())
    }

    fn in_ty(&self, op: &str, port: &str) -> Option<&str> {
        self.inputs(op)
            .iter()
            .find(|p| p.name == port)
            .map(|p| p.ty.as_str())
    }

    /// Whether a value of `from` may feed a sink of `to`: the daemon's
    /// one-directional rule, read from the lattice (`json` is the top type;
    /// a type is assignable to itself).
    pub fn assignable(&self, from: &str, to: &str) -> bool {
        from == to
            || to == "json"
            || self
                .lattice
                .get(from)
                .is_some_and(|tos| tos.iter().any(|t| t == to))
    }
}

/// A list-like type: a `list<…>`, `endpoints` or `findings`. Feeding one
/// into a scalar needs an `each` (fan-out is explicit). Mirrors
/// `oxytalon_workflow::PortType::is_list_like`.
pub fn is_list_like(ty: &str) -> bool {
    ty.starts_with("list<") || ty == "endpoints" || ty == "findings"
}

/// A single value, not a list. Mirrors `PortType::is_scalar`.
pub fn is_scalar(ty: &str) -> bool {
    matches!(
        ty,
        "string" | "number" | "bool" | "url" | "host" | "credential" | "flow"
    )
}

/// A stored data connection resolved to node indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataEdge {
    pub from: usize,
    pub from_port: String,
    pub to: usize,
    pub to_port: String,
}

fn links(def: &Value) -> &[Value] {
    def["connections"].as_array().map_or(&[][..], Vec::as_slice)
}

/// The `connections` resolved to node indices. A connection naming a step
/// that is gone is left out (the daemon's check refuses it; the editor just
/// does not draw it).
pub fn data_edges(def: &Value) -> Vec<DataEdge> {
    links(def)
        .iter()
        .filter_map(|c| {
            Some(DataEdge {
                from: g::index_of(def, c["from"]["step"].as_str()?)?,
                from_port: c["from"]["port"].as_str()?.to_string(),
                to: g::index_of(def, c["to"]["step"].as_str()?)?,
                to_port: c["to"]["port"].as_str()?.to_string(),
            })
        })
        .collect()
}

/// Whether an input port already has a connection into it (one wire per
/// input; the daemon refuses a second).
pub fn input_wired(def: &Value, to: usize, port: &str) -> bool {
    let Some(id) = g::steps(def).get(to).and_then(|s| s["id"].as_str()) else {
        return false;
    };
    links(def)
        .iter()
        .any(|c| c["to"]["step"].as_str() == Some(id) && c["to"]["port"].as_str() == Some(port))
}

/// Wire `from_port` of step `from` to `to_port` of step `to`, after the
/// daemon's checks (self, the ports exist, the input is free, the types are
/// compatible). Both steps get an id. The message on a list-into-scalar
/// mismatch is the daemon's, so the editor reads the same.
pub fn data_connect(
    def: &mut Value,
    cat: &Catalogue,
    from: usize,
    from_port: &str,
    to: usize,
    to_port: &str,
) -> Result<(), String> {
    let n = g::steps(def).len();
    if from >= n || to >= n {
        return Err("no such step".into());
    }
    let from_label = g::label(&g::steps(def)[from], from);
    let to_label = g::label(&g::steps(def)[to], to);
    if from == to {
        return Err(format!("a connection joins step {from_label:?} to itself"));
    }
    let from_op = g::op_of(&g::steps(def)[from]).to_string();
    let to_op = g::op_of(&g::steps(def)[to]).to_string();
    let out_ty = cat
        .out_ty(&from_op, from_port)
        .ok_or_else(|| format!("a {from_op} step has no {from_port} output"))?
        .to_string();
    let in_ty = cat
        .in_ty(&to_op, to_port)
        .ok_or_else(|| format!("a {to_op} step has no {to_port} input"))?
        .to_string();
    if input_wired(def, to, to_port) {
        return Err(format!(
            "the {to_port} input already has a connection — disconnect it first"
        ));
    }
    if !cat.assignable(&out_ty, &in_ty) {
        let head = format!(
            "connection from {from_label}.{from_port} ({out_ty}) to {to_label}.{to_port} ({in_ty})"
        );
        return Err(if is_list_like(&out_ty) && is_scalar(&in_ty) {
            format!(
                "{head}: a list cannot feed a single value — insert an `each` node between them to loop over the items"
            )
        } else {
            format!("{head}: the types are not compatible")
        });
    }
    let from_id = g::ensure_id(def, from);
    let to_id = g::ensure_id(def, to);
    if !def["connections"].is_array() {
        def["connections"] = json!([]);
    }
    def["connections"]
        .as_array_mut()
        .expect("set above")
        .push(json!({
            "from": {"step": from_id, "port": from_port},
            "to": {"step": to_id, "port": to_port},
        }));
    Ok(())
}

/// Remove the connection ending at `to_port` of step `to`. Returns whether
/// one was removed.
pub fn data_disconnect(def: &mut Value, to: usize, port: &str) -> bool {
    let Some(id) = g::steps(def)
        .get(to)
        .and_then(|s| s["id"].as_str())
        .map(str::to_string)
    else {
        return false;
    };
    let Some(arr) = def["connections"].as_array_mut() else {
        return false;
    };
    let before = arr.len();
    arr.retain(|c| {
        !(c["to"]["step"].as_str() == Some(id.as_str()) && c["to"]["port"].as_str() == Some(port))
    });
    let removed = arr.len() != before;
    if arr.is_empty()
        && let Some(o) = def.as_object_mut()
    {
        o.remove("connections");
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A catalogue like the daemon's `WorkflowPorts` reply, trimmed to the
    /// ops the tests wire.
    fn cat() -> Catalogue {
        Catalogue::parse(&json!({
            "ops": [
                {"op": "set", "inputs": [{"name": "value", "type": "string"}],
                 "outputs": [{"name": "value", "type": "json"}]},
                {"op": "endpoints", "inputs": [{"name": "host", "type": "string"}],
                 "outputs": [{"name": "urls", "type": "list<url>"},
                             {"name": "endpoints", "type": "endpoints"}]},
                {"op": "send", "inputs": [{"name": "url", "type": "url"}],
                 "outputs": [{"name": "status", "type": "number"}]},
                {"op": "each", "inputs": [{"name": "list", "type": "list<json>"}],
                 "outputs": [{"name": "item", "type": "json"}, {"name": "index", "type": "number"}]}
            ],
            "types": [
                {"type": "string", "assignable_to": ["string", "json"]},
                {"type": "url", "assignable_to": ["url", "string", "json"]},
                {"type": "number", "assignable_to": ["number", "json"]},
                {"type": "json", "assignable_to": ["json"]},
                {"type": "list<url>", "assignable_to": ["list<url>", "list<json>"]},
                {"type": "list<json>", "assignable_to": ["list<json>"]},
                {"type": "endpoints", "assignable_to": ["endpoints", "list<json>"]}
            ]
        }))
    }

    fn two_step() -> Value {
        json!({"steps": [
            {"op": "endpoints", "id": "ep", "host": ""},
            {"op": "each", "id": "loop", "list": ""}
        ]})
    }

    #[test]
    fn the_catalogue_reads_ports_and_the_lattice() {
        let c = cat();
        assert_eq!(c.inputs("each").len(), 1);
        assert_eq!(c.outputs("each").len(), 2);
        assert_eq!(c.inputs("each")[0].ty, "list<json>");
        // One-directional: url feeds string, string never feeds url.
        assert!(c.assignable("url", "string"));
        assert!(!c.assignable("string", "url"));
        // json is the top type; a type feeds itself.
        assert!(c.assignable("number", "json"));
        assert!(c.assignable("host", "host"));
    }

    #[test]
    fn list_and_scalar_are_told_apart() {
        assert!(is_list_like("list<url>"));
        assert!(is_list_like("endpoints"));
        assert!(is_list_like("findings"));
        assert!(!is_list_like("url"));
        assert!(is_scalar("url"));
        assert!(is_scalar("number"));
        assert!(!is_scalar("json"));
        assert!(!is_scalar("endpoints"));
    }

    #[test]
    fn a_compatible_wire_is_written_and_read_back() {
        let c = cat();
        let mut def = two_step();
        // endpoints.endpoints (endpoints) -> each.list (list<json>): ok.
        data_connect(&mut def, &c, 0, "endpoints", 1, "list").unwrap();
        let edges = data_edges(&def);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from, 0);
        assert_eq!(edges[0].from_port, "endpoints");
        assert_eq!(edges[0].to, 1);
        assert_eq!(edges[0].to_port, "list");
        assert!(input_wired(&def, 1, "list"));
        assert_eq!(def["connections"][0]["from"]["step"].as_str(), Some("ep"));
    }

    #[test]
    fn a_list_into_a_scalar_asks_for_an_each() {
        let c = cat();
        let mut def = json!({"steps": [
            {"op": "endpoints", "id": "ep"},
            {"op": "send", "id": "s"}
        ]});
        // endpoints.urls (list<url>) -> send.url (url): a list into a scalar.
        let err = data_connect(&mut def, &c, 0, "urls", 1, "url").unwrap_err();
        assert!(err.contains("insert an `each`"), "{err}");
        assert!(def["connections"].as_array().is_none());
    }

    #[test]
    fn an_incompatible_wire_is_refused() {
        let c = cat();
        let mut def = json!({"steps": [
            {"op": "send", "id": "s"},
            {"op": "send", "id": "s2"}
        ]});
        // send.status (number) -> send.url (url): not compatible.
        let err = data_connect(&mut def, &c, 0, "status", 1, "url").unwrap_err();
        assert!(err.contains("not compatible"), "{err}");
    }

    #[test]
    fn a_step_cannot_wire_to_itself() {
        let c = cat();
        let mut def = json!({"steps": [{"op": "each", "id": "loop"}]});
        let err = data_connect(&mut def, &c, 0, "item", 0, "list").unwrap_err();
        assert!(err.contains("itself"), "{err}");
    }

    #[test]
    fn an_input_takes_one_wire() {
        let c = cat();
        let mut def = two_step();
        data_connect(&mut def, &c, 0, "endpoints", 1, "list").unwrap();
        let err = data_connect(&mut def, &c, 0, "endpoints", 1, "list").unwrap_err();
        assert!(err.contains("already has a connection"), "{err}");
    }

    #[test]
    fn an_unknown_port_is_refused() {
        let c = cat();
        let mut def = two_step();
        let err = data_connect(&mut def, &c, 0, "nope", 1, "list").unwrap_err();
        assert!(err.contains("no nope output"), "{err}");
    }

    #[test]
    fn disconnect_removes_the_wire_and_the_empty_array() {
        let c = cat();
        let mut def = two_step();
        data_connect(&mut def, &c, 0, "endpoints", 1, "list").unwrap();
        assert!(data_disconnect(&mut def, 1, "list"));
        assert!(!input_wired(&def, 1, "list"));
        // The empty connections array is dropped so it is not serialised.
        assert!(def.get("connections").is_none());
        assert!(!data_disconnect(&mut def, 1, "list"));
    }

    #[test]
    fn a_wire_gives_both_ends_an_id() {
        let c = cat();
        let mut def = json!({"steps": [
            {"op": "endpoints"},
            {"op": "each"}
        ]});
        data_connect(&mut def, &c, 0, "endpoints", 1, "list").unwrap();
        assert!(g::steps(&def)[0]["id"].as_str().is_some());
        assert!(g::steps(&def)[1]["id"].as_str().is_some());
        let e = &data_edges(&def)[0];
        assert_eq!(e.from, 0);
        assert_eq!(e.to, 1);
    }
}
