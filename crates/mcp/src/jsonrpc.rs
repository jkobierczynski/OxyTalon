//! The JSON-RPC 2.0 layer: classify incoming messages, build responses and
//! notifications. Transport-agnostic: stdio frames one message per line;
//! a later HTTP transport passes the same values through.

use serde_json::{Value, json};

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;
/// MCP 2026-07-28: the request's protocol version is not supported.
pub const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

/// One incoming message.
#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Notification {
        method: String,
        params: Value,
    },
    /// A response to a request we sent (we send none today), ignored.
    Response,
    /// Not a valid JSON-RPC 2.0 message: answer with this error.
    Invalid(Value),
}

/// Parse one line of input.
pub fn parse(line: &str) -> Incoming {
    match serde_json::from_str::<Value>(line) {
        Ok(v) => classify(v),
        Err(e) => Incoming::Invalid(error(
            Value::Null,
            PARSE_ERROR,
            &format!("parse error: {e}"),
            None,
        )),
    }
}

/// Classify a parsed message.
pub fn classify(v: Value) -> Incoming {
    let Value::Object(mut m) = v else {
        // Batches were removed from MCP in 2025-06-18.
        return Incoming::Invalid(error(
            Value::Null,
            INVALID_REQUEST,
            "invalid request: expected one JSON-RPC 2.0 object (batches are not supported)",
            None,
        ));
    };
    let id = m.remove("id");
    if m.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Incoming::Invalid(error(
            id.unwrap_or(Value::Null),
            INVALID_REQUEST,
            "invalid request: jsonrpc must be \"2.0\"",
            None,
        ));
    }
    let method = m.remove("method");
    let params = m.remove("params").unwrap_or(Value::Null);
    match (id, method) {
        (Some(id), Some(Value::String(method))) => {
            if !(id.is_string() || id.is_i64() || id.is_u64()) {
                return Incoming::Invalid(error(
                    Value::Null,
                    INVALID_REQUEST,
                    "invalid request: id must be a string or an integer",
                    None,
                ));
            }
            Incoming::Request { id, method, params }
        }
        (None, Some(Value::String(method))) => Incoming::Notification { method, params },
        (Some(_), None) if m.contains_key("result") || m.contains_key("error") => {
            Incoming::Response
        }
        (id, _) => Incoming::Invalid(error(
            id.unwrap_or(Value::Null),
            INVALID_REQUEST,
            "invalid request: method must be a string",
            None,
        )),
    }
}

pub fn result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = json!({ "code": code, "message": message });
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": e })
}

pub fn notification(method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "method": method, "params": params })
}

/// A request id as a map key (`"7"` and `7` are different ids).
pub fn id_key(id: &Value) -> String {
    id.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_messages() {
        assert_eq!(
            parse(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            Incoming::Request {
                id: json!(1),
                method: "tools/list".into(),
                params: Value::Null
            }
        );
        assert_eq!(
            parse(r#"{"jsonrpc":"2.0","id":"a","method":"x","params":{"k":1}}"#),
            Incoming::Request {
                id: json!("a"),
                method: "x".into(),
                params: json!({"k":1})
            }
        );
        assert_eq!(
            parse(
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}"#
            ),
            Incoming::Notification {
                method: "notifications/cancelled".into(),
                params: json!({"requestId":3})
            }
        );
        assert_eq!(
            parse(r#"{"jsonrpc":"2.0","id":9,"result":{}}"#),
            Incoming::Response
        );
    }

    #[test]
    fn invalid_messages_get_errors() {
        let code = |line: &str| match parse(line) {
            Incoming::Invalid(v) => (v["error"]["code"].as_i64().unwrap(), v["id"].clone()),
            other => panic!("{other:?}"),
        };
        assert_eq!(code("{not json"), (PARSE_ERROR, Value::Null));
        assert_eq!(
            code(r#"[{"jsonrpc":"2.0","id":1,"method":"a"}]"#).0,
            INVALID_REQUEST
        );
        assert_eq!(
            code(r#"{"id":4,"method":"a"}"#),
            (INVALID_REQUEST, json!(4))
        );
        assert_eq!(
            code(r#"{"jsonrpc":"2.0","id":5,"method":7}"#),
            (INVALID_REQUEST, json!(5))
        );
        assert_eq!(
            code(r#"{"jsonrpc":"2.0","id":{"x":1},"method":"a"}"#).0,
            INVALID_REQUEST
        );
    }

    #[test]
    fn builds_responses() {
        assert_eq!(
            result(json!(1), json!({"a":1})),
            json!({"jsonrpc":"2.0","id":1,"result":{"a":1}})
        );
        assert_eq!(
            error(json!("x"), METHOD_NOT_FOUND, "nope", Some(json!({"m":"y"}))),
            json!({"jsonrpc":"2.0","id":"x","error":{"code":-32601,"message":"nope","data":{"m":"y"}}})
        );
        assert_eq!(id_key(&json!(7)), "7");
        assert_eq!(id_key(&json!("7")), "\"7\"");
    }
}
