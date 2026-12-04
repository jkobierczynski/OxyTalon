//! GraphQL misconfiguration.
//!
//! Ported from brainproxy's `scan/active/rules/graphql.rs` (its own rule,
//! Apache-2.0); the attack ideas follow the WSTG GraphQL testing guide and the
//! OWASP GraphQL cheat sheet. ZAP has no single equivalent scan rule, so this
//! keeps brainproxy's numbering intent but uses an OxyTalon rule id.
//!
//! Page-scoped. It runs on a request that carries a GraphQL document (a JSON
//! body's `query`, a `query` parameter, or an `application/graphql` body), or on
//! a GraphQL-looking endpoint (a path naming graphql) whose base response is a
//! JSON object with `data` or `errors`. Every request it sends is a read of the
//! root type's name (`__typename`) or the schema's query type name, never a
//! mutation, and the base request's own operation isn't sent again:
//!
//! 1. `query{__schema{queryType{name}}}`: introspection → **Introspection
//!    Enabled** (100012-1).
//! 2. A root field the base request selects, misspelt: a "Did you mean" in the
//!    errors → **Field Suggestions Enabled** (100012-2), at Low confidence when
//!    introspection is on anyway.
//! 3. A JSON array of `__typename` queries, and one query with that many aliases
//!    of `__typename` → **Batching Allowed** (100012-3). The size is fixed: it
//!    shows a missing limit, nothing more — this is not a load test.
//! 4. `{__typename}` over GET, a form-encoded POST and a `text/plain` POST, with
//!    only the headers a browser sends cross-site → **Queries Accepted over GET
//!    or a Simple POST** (100012-4), Medium when the base request sends cookies.
//!
//! Every request goes through `Cx::send`, so the engine's scope-checked
//! connector applies.

use oxytalon_model::{Confidence, Severity};
use serde_json::{Value, json};

use crate::encode::{form_encode, url_decode};
use crate::probe::{BoxFuture, Response};
use crate::raw::{header, set_header, split_head_body, target};
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::rules::probes::common::{request_for, with_body};

mod lexer;
use lexer::{Token, root_field, tokenize};

/// Queries in a batch, and aliases in one query: enough to show there is no
/// limit, far from a load test.
const BATCH: usize = 10;

const REFS: &[&str] = &[
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL",
    "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
];

static INTROSPECTION: AlertDef = AlertDef {
    alert_ref: "100012-1",
    name: "GraphQL Introspection Enabled",
    severity: Severity::Low,
    confidence: Confidence::High,
    cwe: 200,
    wasc: 13,
    description: "The GraphQL endpoint answers introspection queries (`__schema`), so anyone who can reach it can \
        download the whole schema: every query, mutation, type and argument, including those the application's \
        own pages never use. It maps the API for an attacker.",
    solution: "Turn introspection off in production, or allow it only to authenticated developers. Most GraphQL \
        servers have a setting for it.",
    references: REFS,
};

static SUGGESTIONS: AlertDef = AlertDef {
    alert_ref: "100012-2",
    name: "GraphQL Field Suggestions Enabled",
    severity: Severity::Low,
    confidence: Confidence::High,
    cwe: 209,
    wasc: 13,
    description: "Asked for a field that doesn't exist, the GraphQL endpoint answers \"Did you mean ...?\" with \
        the names of fields that do. With introspection off, those suggestions still let an attacker rebuild \
        the schema by guessing.",
    solution: "Turn field suggestions off in production (for example Apollo Server's \
        hideSchemaDetailsFromClientErrors, or a validation rule that strips \"Did you mean\" from errors).",
    references: REFS,
};

static BATCHING: AlertDef = AlertDef {
    alert_ref: "100012-3",
    name: "GraphQL Batching Allowed",
    severity: Severity::Low,
    confidence: Confidence::High,
    cwe: 799,
    wasc: 21,
    description: "The GraphQL endpoint runs many operations from one HTTP request: a JSON array of queries, or \
        one query that asks for the same field under many aliases. Rate limits that count HTTP requests then \
        count one where the server did many things, which lets an attacker guess passwords, one-time codes or \
        coupon codes many times per request.",
    solution: "Limit the number of operations in a batch and of aliases (or root fields) in a query, or turn \
        array batching off, and count each operation, not each HTTP request, against rate limits and lockouts.",
    references: REFS,
};

static CSRF: AlertDef = AlertDef {
    alert_ref: "100012-4",
    name: "GraphQL Queries Accepted over GET or a Simple POST",
    severity: Severity::Low,
    confidence: Confidence::Medium,
    cwe: 352,
    wasc: 9,
    description: "The GraphQL endpoint answers an operation sent as a GET query parameter, or as a POST whose \
        content type a form can send (application/x-www-form-urlencoded or text/plain). A page on another site \
        can make a visitor's browser send those without a CORS preflight, with the visitor's cookies: where the \
        session is a cookie and mutations go the same way, that is cross-site request forgery. Only a read was \
        sent; whether mutations are accepted the same way wasn't tried.",
    solution: "Accept operations only as POST with Content-Type application/json (or require a header a browser \
        won't send cross-site, as Apollo Server's CSRF prevention does), never run mutations sent over GET, and \
        give session cookies SameSite=Lax or Strict.",
    references: &[
        "https://owasp.org/www-community/attacks/csrf",
        "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
        "https://graphql.github.io/graphql-over-http/draft/",
    ],
};

static ALERTS: [&AlertDef; 4] = [&INTROSPECTION, &SUGGESTIONS, &BATCHING, &CSRF];

const TYPENAME: &str = "query{__typename}";
const INTROSPECT: &str = "query{__schema{queryType{name}}}";

/// Headers a browser puts on a request another site makes it send; the app's own
/// headers (a CSRF token, `Authorization`, Apollo's preflight header) are left off.
const SIMPLE_HEADERS: &[&str] = &[
    "host",
    "cookie",
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "connection",
    "content-length",
    "content-type",
];

fn json_of(resp: &Response) -> Option<Value> {
    serde_json::from_slice(&resp.body).ok()
}

/// Whether `v` is an answer with `data.__typename`.
fn typename(v: &Value) -> bool {
    v.pointer("/data/__typename").is_some_and(Value::is_string)
}

/// A JSON object with a top-level `data` or `errors`: how a GraphQL server answers.
fn graphql_answer(resp: &Response) -> bool {
    json_of(resp)
        .as_ref()
        .and_then(Value::as_object)
        .is_some_and(|o| o.contains_key("data") || o.contains_key("errors"))
}

/// The messages of an answer's `errors`.
fn error_messages(v: &Value) -> Vec<String> {
    v.get("errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e.get("message").and_then(Value::as_str).map(String::from))
        .collect()
}

/// The `query` of a form/GET query string.
fn query_param(s: &str) -> Option<String> {
    s.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (url_decode(k) == "query").then(|| url_decode(v))
    })
}

/// A GraphQL query document in the base request: a JSON body's `query`, a
/// `query` form or GET parameter, or an `application/graphql` body.
fn request_query(request: &[u8]) -> Option<String> {
    let (_, body) = split_head_body(request);
    let ct = header(request, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ct.contains("application/json") {
        if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(body) {
            if let Some(q) = m.get("query").and_then(Value::as_str) {
                return Some(q.to_string());
            }
        }
    }
    if ct.contains("application/graphql") && !body.is_empty() {
        return Some(String::from_utf8_lossy(body).into_owned());
    }
    if ct.contains("application/x-www-form-urlencoded") {
        if let Some(q) = query_param(&String::from_utf8_lossy(body)) {
            return Some(q);
        }
    }
    target(request)
        .split_once('?')
        .and_then(|(_, qs)| query_param(qs))
}

/// Whether the base request carries a GraphQL document.
fn carries_graphql(request: &[u8]) -> bool {
    request_query(request).is_some_and(|q| q.contains('{'))
}

/// A root field to misspell: one the base request's query selects, or failing
/// that (a persisted query) a key of the answer's `data`.
fn known_field(request: &[u8], resp: &Response) -> Option<String> {
    request_query(request)
        .filter(|d| !defines_mutation_only(d))
        .and_then(|d| root_field(&d))
        .or_else(|| {
            json_of(resp)?
                .get("data")?
                .as_object()?
                .keys()
                .find(|k| !k.starts_with("__"))
                .cloned()
        })
}

/// Whether the document's only operations are mutations/subscriptions (then it
/// has no query root field to misspell).
fn defines_mutation_only(doc: &str) -> bool {
    let t = tokenize(doc);
    let has_query = t.iter().enumerate().any(|(i, tok)| {
        matches!(tok, Token::Name("query")) || (matches!(tok, Token::Punct("{")) && i == 0)
    });
    !has_query
        && t.iter()
            .any(|tok| matches!(tok, Token::Name("mutation" | "subscription")))
}

/// `request` keeping only the headers a browser sends cross-site.
fn simple(request: &[u8]) -> Vec<u8> {
    let (head, body) = split_head_body(request);
    let head = String::from_utf8_lossy(head);
    let mut out = String::new();
    for (i, line) in head.trim_end_matches("\r\n").split("\r\n").enumerate() {
        let keep = i == 0
            || line.split_once(':').is_some_and(|(k, _)| {
                SIMPLE_HEADERS
                    .iter()
                    .any(|s| k.trim().eq_ignore_ascii_case(s))
            });
        if keep {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// `raw` with a body of this content type.
fn typed_body(raw: &[u8], content_type: &str, body: &[u8]) -> Vec<u8> {
    with_body(&set_header(raw, "Content-Type", content_type), body)
}

fn query_body(query: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({ "query": query })).unwrap_or_default()
}

pub struct GraphqlMisconfiguration;

impl GraphqlMisconfiguration {
    /// A POST of a JSON body to the endpoint, with the base request's headers.
    fn post_json(cx: &Cx, path: &str, body: &[u8]) -> Vec<u8> {
        typed_body(&request_for(cx, "POST", path), "application/json", body)
    }
}

impl ActiveRule for GraphqlMisconfiguration {
    fn id(&self) -> &'static str {
        "active/graphql"
    }
    fn name(&self) -> &'static str {
        "GraphQL Misconfiguration"
    }
    fn zap_plugin_id(&self) -> u32 {
        100012
    }
    fn cwe(&self) -> u32 {
        200
    }
    fn wasc(&self) -> u32 {
        13
    }
    fn category(&self) -> Category {
        Category::Misconfiguration
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Page
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move { run(cx).await })
    }
}

async fn run(cx: &Cx<'_>) {
    if cx.stopped() {
        return;
    }
    let request = cx.base_request().to_vec();
    let full = target(&request);
    let path = full.split('?').next().unwrap_or(&full).to_string();

    // Without history, run only where the request carries a GraphQL document, or
    // the path names a GraphQL endpoint and its answer looks like GraphQL.
    let looks_graphql =
        path.to_ascii_lowercase().contains("graphql") || path.to_ascii_lowercase().contains("/gql");
    if !carries_graphql(&request) && !(looks_graphql && graphql_answer(cx.base_response())) {
        return;
    }

    let cookies = header(&request, "cookie").is_some_and(|c| !c.trim().is_empty());

    // 1. Introspection.
    let mut introspection = false;
    if let Ok(resp) = cx
        .send(GraphqlMisconfiguration::post_json(
            cx,
            &path,
            &query_body(INTROSPECT),
        ))
        .await
    {
        if let Some(name) = json_of(&resp).and_then(|v| {
            v.pointer("/data/__schema/queryType/name")
                .and_then(Value::as_str)
                .map(String::from)
        }) {
            introspection = true;
            cx.report(
                INTROSPECTION
                    .raise(Some("query".to_string()), "__schema")
                    .payload(INTROSPECT)
                    .other_info(format!(
                        "The query type is named {name}. Only its name was asked for."
                    )),
                &resp,
            );
        }
    }

    // 2. Field suggestions, from a misspelt root field.
    if !cx.stopped() {
        if let Some(field) = known_field(&request, cx.base_response()) {
            let wrong = format!("{field}x");
            let query = format!("query{{{wrong}}}");
            if let Ok(resp) = cx
                .send(GraphqlMisconfiguration::post_json(
                    cx,
                    &path,
                    &query_body(&query),
                ))
                .await
            {
                let answer = json_of(&resp).unwrap_or(Value::Null);
                if let Some(msg) = error_messages(&answer)
                    .into_iter()
                    .find(|m| m.contains("Did you mean"))
                {
                    let mut info = format!("Asked for {wrong}, the server answered: {msg}");
                    let conf = if introspection {
                        info.push_str("\nIntrospection is on too (100012-1), so the suggestions give away nothing more.");
                        Confidence::Low
                    } else {
                        SUGGESTIONS.confidence
                    };
                    cx.report(
                        SUGGESTIONS
                            .raise(Some("query".to_string()), "Did you mean")
                            .payload(query)
                            .confidence(conf)
                            .other_info(info),
                        &resp,
                    );
                }
            }
        }
    }

    // 3. Batching: an array of queries, then aliases in one query.
    if cx.stopped() {
        return;
    }
    let array: Vec<Value> = (0..BATCH).map(|_| json!({ "query": TYPENAME })).collect();
    let array_body = serde_json::to_vec(&array).unwrap_or_default();
    let batched = cx
        .send(GraphqlMisconfiguration::post_json(cx, &path, &array_body))
        .await
        .ok()
        .filter(|resp| {
            json_of(resp)
                .as_ref()
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().filter(|x| typename(x)).count() == BATCH)
        });
    let aliases: Vec<String> = (0..BATCH).map(|i| format!("a{i}:__typename")).collect();
    let alias_query = format!("query{{{}}}", aliases.join(" "));
    let aliased = cx
        .send(GraphqlMisconfiguration::post_json(
            cx,
            &path,
            &query_body(&alias_query),
        ))
        .await
        .ok()
        .filter(|resp| {
            json_of(resp)
                .as_ref()
                .and_then(|v| v.get("data"))
                .and_then(Value::as_object)
                .is_some_and(|d| {
                    (0..BATCH).all(|i| d.get(&format!("a{i}")).is_some_and(Value::is_string))
                })
        });
    match (&batched, &aliased) {
        (Some(resp), _) => {
            let also = if aliased.is_some() {
                format!(" One query with {BATCH} aliases of __typename was answered in full too.")
            } else {
                String::new()
            };
            cx.report(
                BATCHING
                    .raise(Some("JSON array batch".to_string()), "__typename")
                    .payload(format!("[{{\"query\":\"{TYPENAME}\"}} x {BATCH}]"))
                    .other_info(format!(
                        "A JSON array of {BATCH} queries got {BATCH} answers in one response.{also} Only {BATCH} \
                         were sent: the limit, if any, is higher."
                    )),
                resp,
            );
        }
        (None, Some(resp)) => {
            cx.report(
                BATCHING
                    .raise(Some("aliases".to_string()), "a9")
                    .payload(alias_query)
                    .confidence(Confidence::Medium)
                    .other_info(format!(
                        "One query with {BATCH} aliases of __typename was answered in full; a JSON array of \
                         queries wasn't. This matters where a field guesses a secret and rate limits count requests."
                    )),
                resp,
            );
        }
        (None, None) => {}
    }

    // 4. The requests another site can make a browser send.
    if cx.stopped() {
        return;
    }
    let encoded = format!("query={}", form_encode(TYPENAME));
    let origin = format!("https://{}", crate::canary::canary());
    let probes: [(&str, Vec<u8>); 3] = [
        (
            "GET",
            crate::canary::bust(&simple(&request_for(
                cx,
                "GET",
                &format!("{path}?{encoded}"),
            ))),
        ),
        (
            "POST application/x-www-form-urlencoded",
            typed_body(
                &set_header(&simple(&request_for(cx, "POST", &path)), "Origin", &origin),
                "application/x-www-form-urlencoded",
                encoded.as_bytes(),
            ),
        ),
        (
            "POST text/plain",
            typed_body(
                &set_header(&simple(&request_for(cx, "POST", &path)), "Origin", &origin),
                "text/plain",
                &query_body(TYPENAME),
            ),
        ),
    ];
    let mut accepted: Vec<(&str, Response)> = Vec::new();
    for (how, req) in probes {
        if cx.stopped() {
            return;
        }
        if let Ok(resp) = cx.send(req).await {
            if json_of(&resp).as_ref().is_some_and(typename) {
                accepted.push((how, resp));
            }
        }
    }
    if let Some((how, resp)) = accepted.first() {
        let ways: Vec<&str> = accepted.iter().map(|(h, _)| *h).collect();
        let mut info = format!(
            "{{__typename}} was answered when sent as: {}. Each carried only the headers a browser would send \
             cross-site (no Authorization or custom headers; the POSTs with a foreign Origin).",
            ways.join(", ")
        );
        info.push_str(if cookies {
            " The base request authenticates with cookies, which a browser adds to such a request."
        } else {
            " The base request sends no cookies, so a forged request would most likely run without a session."
        });
        cx.report(
            CSRF.raise(Some((*how).to_string()), "__typename")
                .payload(format!("{how}: query={TYPENAME}"))
                .confidence(if cookies {
                    Confidence::Medium
                } else {
                    Confidence::Low
                })
                .other_info(info),
            resp,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::policy::Strength;

    fn gql_post(query: &str) -> Vec<u8> {
        let body = query_body(query);
        let mut req = format!(
            "POST /graphql HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(&body);
        req
    }

    #[test]
    fn carries_detects_a_json_query() {
        assert!(carries_graphql(&gql_post("query{user{id}}")));
        assert!(!carries_graphql(
            b"GET /graphql HTTP/1.1\r\nHost: a\r\n\r\n"
        ));
        let get = b"GET /graphql?query=%7B__typename%7D HTTP/1.1\r\nHost: a\r\n\r\n";
        assert!(carries_graphql(get));
    }

    #[test]
    fn known_field_from_query() {
        let req = gql_post("query { user(id: 1) { name } }");
        assert_eq!(known_field(&req, &html(200, "")).as_deref(), Some("user"));
    }

    /// Answers a parsed GraphQL request; `open` turns on each weakness.
    fn graphql_server(
        query_of: impl Fn(&Req) -> Option<Value> + Send + Sync + 'static,
    ) -> impl Fn(&Req) -> Response + Send + Sync + 'static {
        move |r| match query_of(r) {
            Some(v) => resp(200, &[("Content-Type", "application/json")], &v.to_string()),
            None => html(404, "no"),
        }
    }

    fn body_json(r: &Req) -> Value {
        let body = r.text();
        let b = body.split("\r\n\r\n").nth(1).unwrap_or("");
        serde_json::from_str(b).unwrap_or(Value::Null)
    }

    #[tokio::test]
    async fn introspection_and_batching_are_found() {
        let (f, _) = run_with(
            &GraphqlMisconfiguration,
            gql_post("query{user{id}}"),
            resp(
                200,
                &[("Content-Type", "application/json")],
                "{\"data\":{\"user\":{\"id\":1}}}",
            ),
            Strength::Medium,
            graphql_server(|r| {
                let v = body_json(r);
                // An array batch.
                if let Some(arr) = v.as_array() {
                    let answers: Vec<Value> = arr
                        .iter()
                        .map(|_| json!({"data":{"__typename":"Query"}}))
                        .collect();
                    return Some(Value::Array(answers));
                }
                let q = v.get("query").and_then(Value::as_str).unwrap_or("");
                if q.contains("__schema") {
                    Some(json!({"data":{"__schema":{"queryType":{"name":"Query"}}}}))
                } else if q.contains("a0:__typename") {
                    let mut data = serde_json::Map::new();
                    for i in 0..BATCH {
                        data.insert(format!("a{i}"), Value::from("Query"));
                    }
                    Some(json!({ "data": data }))
                } else if q.contains("__typename") {
                    Some(json!({"data":{"__typename":"Query"}}))
                } else {
                    Some(json!({"data":{}}))
                }
            }),
        )
        .await;
        assert!(
            f.iter().any(|a| a.alert.alert_ref == "100012-1"),
            "introspection"
        );
        assert!(
            f.iter().any(|a| a.alert.alert_ref == "100012-3"),
            "batching"
        );
    }

    #[tokio::test]
    async fn hardened_endpoint_is_quiet() {
        let (f, _) = run_with(
            &GraphqlMisconfiguration,
            gql_post("query{user{id}}"),
            resp(
                200,
                &[("Content-Type", "application/json")],
                "{\"data\":{\"user\":{\"id\":1}}}",
            ),
            Strength::Medium,
            graphql_server(|r| {
                let v = body_json(r);
                // Rejects arrays (no batching), introspection and simple content types.
                if v.is_array() {
                    return Some(json!({"errors":[{"message":"batching disabled"}]}));
                }
                let ct = r.header("content-type").unwrap_or_default();
                if !ct.contains("application/json") {
                    return Some(json!({"errors":[{"message":"must POST application/json"}]}));
                }
                let q = v.get("query").and_then(Value::as_str).unwrap_or("");
                if q.contains("__schema") {
                    Some(json!({"errors":[{"message":"introspection disabled"}]}))
                } else if q.contains("a0:__typename") {
                    Some(json!({"errors":[{"message":"too many aliases"}]}))
                } else if q.contains("userx") {
                    // No field suggestions.
                    Some(json!({"errors":[{"message":"Cannot query field userx"}]}))
                } else {
                    Some(json!({"data":{"__typename":"Query"}}))
                }
            }),
        )
        .await;
        assert!(f.is_empty(), "unexpected: {f:?}");
    }
}
