use serde_json::{Value, json};

use super::lexer::{Cursor, Tok};
use super::recover::{Options, Recover, SENTINEL, Step};
use super::*;
use crate::observe::Exchange;
use crate::{Match, OpKind, ParamLoc};

const SDL: &str = r#"
"""The app's schema."""
schema { query: Query mutation: Mutation }

type Query {
  "One user."
  user(id: ID!): User
  users(filter: UserFilter, first: Int = 10): [User!]!
  search(term: String!): [SearchResult]
  version: String @deprecated(reason: "gone")
}

type Mutation {
  deleteUser(id: ID!): Boolean
}

interface Node { id: ID! }

type User implements Node & Named {
  id: ID!
  name: String
  email: String
  role: Role
  posts(first: Int): [Post]
  friend: User
}

interface Named { name: String }

type Post implements Node { id: ID! title: String author: User }

union SearchResult = | User | Post

enum Role { ADMIN USER }

input UserFilter { role: Role! name: String nested: UserFilter }

scalar DateTime

extend type Query { now: DateTime }

directive @auth(role: String) repeatable on FIELD_DEFINITION | OBJECT
"#;

fn schema() -> Schema {
    parse_sdl(SDL).unwrap()
}

#[test]
fn sdl_is_read_with_roots_extensions_and_deprecation() {
    let s = schema();
    assert_eq!(s.query_type.as_deref(), Some("Query"));
    assert_eq!(s.mutation_type.as_deref(), Some("Mutation"));
    let q = s.get("Query").unwrap();
    let names: Vec<&str> = q.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["user", "users", "search", "version", "now"]);
    assert!(q.field("version").unwrap().deprecated);
    assert_eq!(
        q.field("user").unwrap().description.as_deref(),
        Some("One user.")
    );
    let users = q.field("users").unwrap();
    assert_eq!(users.ty.to_string(), "[User!]!");
    assert_eq!(users.args[1].default.as_deref(), Some("10"));
    assert!(!users.args[1].required());
    assert!(q.field("user").unwrap().args[0].required());
    assert_eq!(s.get("User").unwrap().interfaces, ["Node", "Named"]);
    assert_eq!(
        s.get("SearchResult").unwrap().possible_types,
        ["User", "Post"]
    );
    assert_eq!(s.get("Role").unwrap().enum_values, ["ADMIN", "USER"]);
    assert_eq!(s.get("ID").unwrap().kind, Kind::Scalar);
}

#[test]
fn sdl_mistakes_are_refused_with_a_position() {
    let e = parse_sdl("query { user { id } }").unwrap_err();
    assert!(e.message.contains("executable document"), "{}", e.message);
    let e = parse_sdl("type Query { a: Nope }").unwrap_err();
    assert!(e.message.contains("unknown type Nope"), "{}", e.message);
    let e = parse_sdl("type Query { a(x: Query): Int }").unwrap_err();
    assert!(e.message.contains("not an input type"), "{}", e.message);
    let e = parse_sdl("type Query { a: Int\n").unwrap_err();
    assert!(e.message.contains("byte"), "{}", e.message);
    assert!(parse_sdl("type A { a: Int } type A { b: Int }").is_err());
    assert!(parse_sdl("extend type Missing { a: Int }").is_err());
}

#[test]
fn type_refs_round_trip() {
    for t in ["ID", "[ID]", "[ID!]!", "[[Int!]]!"] {
        assert_eq!(TypeRef::parse(t).unwrap().to_string(), t);
    }
    assert!(TypeRef::parse("[ID").is_none());
    assert!(TypeRef::parse("ID!!").is_none());
    assert!(TypeRef::parse("1D").is_none());
    assert_eq!(TypeRef::parse("[User!]!").unwrap().name(), "User");
}

/// An introspection result built from the SDL schema, as a server would
/// return it.
fn introspection(s: &Schema) -> Value {
    fn tref(t: &TypeRef) -> Value {
        match t {
            TypeRef::Named(n) => json!({"kind": "SCALAR", "name": n}),
            TypeRef::List(i) => json!({"kind": "LIST", "name": null, "ofType": tref(i)}),
            TypeRef::NonNull(i) => json!({"kind": "NON_NULL", "name": null, "ofType": tref(i)}),
        }
    }
    let iv =
        |a: &InputValue| json!({"name": a.name, "type": tref(&a.ty), "defaultValue": a.default});
    let types: Vec<Value> = s
        .types
        .values()
        .map(|t| {
            json!({
                "kind": t.kind.as_str().to_uppercase(),
                "name": t.name,
                "description": t.description,
                "fields": t.fields.iter().map(|f| json!({
                    "name": f.name, "description": f.description, "args": f.args.iter().map(iv).collect::<Vec<_>>(),
                    "type": tref(&f.ty), "isDeprecated": f.deprecated,
                })).collect::<Vec<_>>(),
                "inputFields": t.input_fields.iter().map(iv).collect::<Vec<_>>(),
                "enumValues": t.enum_values.iter().map(|v| json!({"name": v})).collect::<Vec<_>>(),
                "possibleTypes": t.possible_types.iter().map(|v| json!({"name": v})).collect::<Vec<_>>(),
                "interfaces": t.interfaces.iter().map(|v| json!({"name": v})).collect::<Vec<_>>(),
            })
        })
        .chain([json!({"kind": "OBJECT", "name": "__Type", "fields": []})])
        .collect();
    json!({"data": {"__schema": {
        "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
        "subscriptionType": null, "types": types,
    }}})
}

#[test]
fn introspection_reads_back_the_same_schema() {
    let s = schema();
    let back = from_introspection(&introspection(&s)).unwrap();
    assert_eq!(back, s);
    assert!(from_introspection(&json!({"data": {}})).is_err());
}

#[test]
fn the_api_has_an_operation_per_root_field() {
    let s = schema();
    let (api, skipped) = to_api(&s, "Shop", "/graphql").unwrap();
    assert!(skipped.is_empty());
    let keys: Vec<&str> = api.operations.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "query user",
            "query users",
            "query search",
            "query version",
            "query now",
            "mutation deleteUser"
        ]
    );
    let user = api.operation("query user").unwrap();
    assert!(user.safe);
    assert_eq!(user.method, "POST");
    assert_eq!(user.path, "/graphql");
    assert_eq!(user.params[0].location, ParamLoc::Argument);
    assert!(user.params[0].required);
    let users = api.operation("query users").unwrap();
    assert_eq!(users.params[0].schema, crate::Schema::named("UserFilter"));
    assert!(api.schemas.contains_key("UserFilter") && api.schemas.contains_key("Role"));
    assert_eq!(api.schemas["UserFilter"].required, ["role"]);
    assert!(!api.operation("mutation deleteUser").unwrap().safe);
    assert!(api.operation("query version").unwrap().deprecated);
    assert_eq!(api.graphql.as_ref(), Some(&s));

    // The router finds them by root field.
    let r = api.router();
    assert!(r.is_graphql_endpoint("/graphql"));
    assert_eq!(r.route("POST", "/graphql"), Match::None);
    let i = r.graphql(&[("mutation", "deleteUser")]);
    assert!(
        matches!(&api.operations[i[0]].kind, OpKind::Graphql { field, .. } if field == "deleteUser")
    );

    // It survives a round trip through JSON, as it is stored.
    let back: crate::Api = serde_json::from_str(&serde_json::to_string(&api).unwrap()).unwrap();
    assert_eq!(back, api);
}

#[test]
fn subscriptions_are_listed_as_skipped() {
    let s = parse_sdl("type Query { a: Int } type Subscription { tick: Int }").unwrap();
    let (api, skipped) = to_api(&s, "t", "graphql").unwrap();
    assert_eq!(api.operations.len(), 1);
    assert_eq!(api.operations[0].path, "/graphql");
    assert!(skipped[0].reason.contains("WebSocket"), "{skipped:?}");
}

#[test]
fn generated_documents_pass_arguments_as_variables() {
    let s = schema();
    let g = generate(&s, "query", "user", &GenOptions::default()).unwrap();
    assert_eq!(
        g.query,
        "query user($id: ID!) { user(id: $id) { id name email role posts { id title } } }"
    );
    assert_eq!(g.variables["id"], json!("1"));
    assert_eq!(g.body()["operationName"], "user");

    let g = generate(&s, "query", "users", &GenOptions::default()).unwrap();
    assert!(g.query.starts_with(
        "query users($filter: UserFilter, $first: Int) { users(filter: $filter, first: $first) {"
    ));
    // Optional variables are left unset.
    assert!(g.variables.is_empty(), "{:?}", g.variables);

    // Depth 1: leaves only; a union gets __typename and fragments.
    let g = generate(
        &s,
        "query",
        "search",
        &GenOptions {
            depth: 1,
            max_fields: 10,
        },
    )
    .unwrap();
    assert_eq!(
        g.query,
        "query search($term: String!) { search(term: $term) { __typename } }"
    );
    let g = generate(&s, "query", "search", &GenOptions::default()).unwrap();
    assert!(
        g.query.contains("... on User { id name email role }"),
        "{}",
        g.query
    );

    // Leaf results take no selection; required input objects get their
    // required fields.
    let s2 = parse_sdl(
        "type Query { a: Int } type Mutation { make(input: In!): ID }
         input In { name: String! kind: K! note: String self: In }
         enum K { X Y }",
    )
    .unwrap();
    let g = generate(&s2, "mutation", "make", &GenOptions::default()).unwrap();
    assert_eq!(
        g.query,
        "mutation make($input: In!) { make(input: $input) }"
    );
    assert_eq!(g.variables["input"], json!({"name": "string", "kind": "X"}));

    assert!(generate(&s, "query", "nope", &GenOptions::default()).is_err());
    assert_eq!(generate_all(&s, false, &GenOptions::default()).len(), 5);
    assert_eq!(generate_all(&s, true, &GenOptions::default()).len(), 6);
    // Every generated document reads back as the field it calls.
    for g in generate_all(&s, true, &GenOptions::default()) {
        let c = document_calls(&g.query, Some(&g.operation_name)).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(format!("{} {}", c[0].operation_type, c[0].field), g.key);
    }
}

#[test]
fn calls_are_read_from_documents_bodies_and_query_strings() {
    let doc = r#"
        query A($id: ID!) { me: user(id: $id) { id } ...Root __typename }
        fragment Root on Query { users(first: 2) { id } ... on Query { search(term: "x") { __typename } } }
        mutation B { deleteUser(id: "1") }
    "#;
    let c = document_calls(doc, Some("A")).unwrap();
    let got: Vec<(String, Vec<String>)> = c
        .iter()
        .map(|c| (c.field.clone(), c.args.clone()))
        .collect();
    assert_eq!(
        got,
        [
            ("user".to_string(), vec!["id".to_string()]),
            ("users".into(), vec!["first".into()]),
            ("search".into(), vec!["term".into()])
        ]
    );
    let all = document_calls(doc, None).unwrap();
    assert!(
        all.iter()
            .any(|c| c.operation_type == "mutation" && c.field == "deleteUser")
    );
    assert!(document_calls("{ a ", None).is_err());
    // A fragment that spreads itself does not loop.
    assert_eq!(
        document_calls("{ ...F } fragment F on Q { a ...F }", None)
            .unwrap()
            .len(),
        1
    );

    let ex = |method: &'static str,
              target: &'static str,
              head: &'static [u8],
              body: &'static [u8]| Exchange {
        method,
        target,
        request_head: head,
        request_body: body,
        status: Some(200),
        response_head: None,
        response_body: None,
    };
    let head = b"POST /graphql HTTP/1.1\r\nContent-Type: application/json\r\n\r\n";
    let batch = br#"[{"query":"{ user(id: 1) { id } }"},{"query":"mutation M { deleteUser(id: 2) }","operationName":"M"}]"#;
    let c = calls(&ex("POST", "/graphql", head, batch));
    assert_eq!(c.len(), 2);
    let get = calls(&ex(
        "GET",
        "/graphql?query=query+Q+%7B+users+%7B+id+%7D+%7D&operationName=Q",
        b"GET /graphql HTTP/1.1\r\n\r\n",
        b"",
    ));
    assert_eq!(get[0].field, "users");
    let raw = calls(&ex(
        "POST",
        "/graphql",
        b"POST /graphql HTTP/1.1\r\nContent-Type: application/graphql\r\n\r\n",
        b"{ search(term: \"a\") { __typename } }",
    ));
    assert_eq!(raw[0].field, "search");
    assert!(calls(&ex("POST", "/graphql", head, b"{\"query\": 5}")).is_empty());
}

// ---------------------------------------------------------------------
// A fake GraphQL server that validates documents against a schema and
// answers with graphql-js's messages, for schema recovery.

struct Fake {
    s: Schema,
    errors: Vec<String>,
}

fn lev(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push(
                (prev[j] + usize::from(ca != *cb))
                    .min(prev[j + 1] + 1)
                    .min(cur[j] + 1),
            );
        }
        prev = cur;
    }
    prev[b.len()]
}

fn did_you_mean(word: &str, names: &[String]) -> String {
    let close: Vec<String> = names
        .iter()
        .filter(|n| lev(word, n) <= 2 || (word.len() >= 3 && n.starts_with(&word[..3])))
        .map(|n| format!("\"{n}\""))
        .collect();
    match close.len() {
        0 => String::new(),
        1 => format!(" Did you mean {}?", close[0]),
        _ => format!(
            " Did you mean {} or {}?",
            close[..close.len() - 1].join(", "),
            close[close.len() - 1]
        ),
    }
}

impl Fake {
    fn answer(s: &Schema, body: &Value) -> Value {
        let doc = body["query"].as_str().unwrap();
        let mut f = Fake {
            s: s.clone(),
            errors: Vec::new(),
        };
        let mut c = Cursor::new(doc).unwrap();
        let op = c.name().unwrap();
        let root = match op.as_str() {
            "query" => s.query_type.clone(),
            "mutation" => s.mutation_type.clone(),
            _ => None,
        };
        let Some(root) = root else {
            return json!({"errors": [{"message": "Schema is not configured for mutations."}]});
        };
        f.set(&mut c, &root);
        assert!(
            f.errors.iter().any(|e| e.contains(SENTINEL)),
            "a probe would have executed: {doc}"
        );
        json!({"errors": f.errors.iter().map(|m| json!({"message": m})).collect::<Vec<_>>()})
    }

    fn set(&mut self, c: &mut Cursor, ty: &str) {
        c.expect("{").unwrap();
        while !c.eat("}") {
            if c.eat("...") {
                assert!(c.is_name("on"));
                c.next();
                let t = c.name().unwrap();
                self.set(c, &t);
                continue;
            }
            let name = c.name().unwrap();
            let mut args = Vec::new();
            if c.eat("(") {
                while !c.eat(")") {
                    args.push(c.name().unwrap());
                    c.expect(":").unwrap();
                    c.value(0).unwrap();
                }
            }
            let t = self.s.get(ty).unwrap().clone();
            let field = if name == "__typename" {
                None
            } else if t.kind == Kind::Union {
                self.errors.push(format!(
                    "Cannot query field \"{name}\" on type \"{ty}\". Did you mean to use an inline fragment on {}?",
                    t.possible_types.iter().map(|p| format!("\"{p}\"")).collect::<Vec<_>>().join(" or ")
                ));
                None
            } else if let Some(f) = t.field(&name) {
                Some(f.clone())
            } else {
                let names: Vec<String> = t.fields.iter().map(|f| f.name.clone()).collect();
                self.errors.push(format!(
                    "Cannot query field \"{name}\" on type \"{ty}\".{}",
                    did_you_mean(&name, &names)
                ));
                None
            };
            let has_sel = c.is_punct("{");
            if let Some(f) = &field {
                let names: Vec<String> = f.args.iter().map(|a| a.name.clone()).collect();
                for a in &args {
                    if !names.contains(a) {
                        self.errors.push(format!(
                            "Unknown argument \"{a}\" on field \"{ty}.{name}\".{}",
                            did_you_mean(a, &names)
                        ));
                    }
                }
                for a in f.args.iter().filter(|a| a.required()) {
                    if !args.contains(&a.name) {
                        self.errors.push(format!(
                            "Field \"{name}\" argument \"{}\" of type \"{}\" is required, but it was not provided.",
                            a.name, a.ty
                        ));
                    }
                }
                let leaf = self.s.get(f.ty.name()).unwrap().kind.is_leaf();
                if leaf && has_sel {
                    self.errors.push(format!(
                        "Field \"{name}\" must not have a selection since type \"{}\" has no subfields.",
                        f.ty
                    ));
                } else if !leaf && !has_sel {
                    self.errors.push(format!(
                        "Field \"{name}\" of type \"{}\" must have a selection of subfields. Did you mean \"{name} {{ ... }}\"?",
                        f.ty
                    ));
                }
            }
            if has_sel {
                let inner = field
                    .as_ref()
                    .map(|f| f.ty.name().to_string())
                    .filter(|n| !self.s.get(n).unwrap().kind.is_leaf())
                    .unwrap_or_else(|| "__Skip".into());
                if inner == "__Skip" {
                    skip(c);
                } else {
                    self.set(c, &inner);
                }
            }
        }
    }
}

fn skip(c: &mut Cursor) {
    let mut depth = 0;
    loop {
        match c.next() {
            Some(Tok::Punct("{")) => depth += 1,
            Some(Tok::Punct("}")) => {
                depth -= 1;
                if depth == 0 {
                    return;
                }
            }
            None => return,
            _ => {}
        }
    }
}

fn run(s: &Schema, opts: Options) -> recover::Recovered {
    let mut r = Recover::new(opts);
    while let Step::Send(p) = r.step() {
        let a = Fake::answer(s, &p.body);
        r.record(p.id, Some(&a));
    }
    r.report()
}

fn words(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_schema_is_recovered_from_suggestions_without_running_anything() {
    let s = schema();
    let got = run(
        &s,
        Options {
            words: words(&[
                "usr",
                "serch",
                "deleteUsr",
                "nam",
                "titl",
                "frist",
                "filtr",
                "trm",
                "pst",
            ]),
            ..Options::default()
        },
    );
    assert!(got.suggestions);
    assert_eq!(got.stopped, None, "{got:?}");
    let r = &got.schema;
    assert_eq!(r.query_type.as_deref(), Some("Query"));
    assert_eq!(r.mutation_type.as_deref(), Some("Mutation"));
    let q = r.get("Query").unwrap();
    let user = q.field("user").unwrap();
    assert_eq!(user.ty.to_string(), "User");
    assert_eq!(user.args[0].name, "id");
    assert_eq!(user.args[0].ty.to_string(), "ID!");
    assert_eq!(q.field("users").unwrap().ty.to_string(), "[User!]!");
    let search = q.field("search").unwrap();
    assert_eq!(search.args[0].ty.to_string(), "String!");
    assert_eq!(r.get("SearchResult").unwrap().kind, Kind::Union);
    let m = r.get("Mutation").unwrap();
    assert_eq!(m.field("deleteUser").unwrap().ty.to_string(), "Boolean");
    let u = r.get("User").unwrap();
    let names: BTreeSet<&str> = u.fields.iter().map(|f| f.name.as_str()).collect();
    assert!(
        names.contains("name") && names.contains("posts"),
        "{names:?}"
    );
    assert_eq!(u.field("name").unwrap().ty.to_string(), "String");
    assert_eq!(
        r.get("Post")
            .unwrap()
            .field("title")
            .unwrap()
            .ty
            .to_string(),
        "String"
    );
    // Nullable argument types cannot be read: guessed and said so.
    assert!(
        got.guessed.iter().any(|g| g == "Query.users(filter)"),
        "{:?}",
        got.guessed
    );
    // The recovered schema becomes an API like any other.
    let (api, _) = to_api(r, "recovered", "/graphql").unwrap();
    assert!(api.operation("query user").is_some());
    assert!(api.operation("mutation deleteUser").is_some());
}

use std::collections::BTreeSet;

#[test]
fn recovery_without_suggestions_finds_only_wordlist_names() {
    let s = schema();
    // A server with suggestions off: strip "Did you mean".
    let mut r = Recover::new(Options {
        words: words(&["user", "usr", "users"]),
        probe_args: false,
        mutations: false,
        ..Options::default()
    });
    while let Step::Send(p) = r.step() {
        let mut a = Fake::answer(&s, &p.body);
        for e in a["errors"].as_array_mut().unwrap() {
            let m = e["message"].as_str().unwrap().to_string();
            if let Some(i) = m.find(" Did you mean \"") {
                e["message"] = Value::String(m[..i].to_string());
            }
        }
        r.record(p.id, Some(&a));
    }
    let got = r.report();
    assert!(!got.suggestions);
    assert!(got.notes.iter().any(|n| n.contains("no field suggestions")));
    let q = got.schema.get("Query").unwrap();
    assert!(q.field("user").is_some() && q.field("users").is_some());
    assert!(q.field("search").is_none());
    assert!(got.schema.mutation_type.is_none());
}

#[test]
fn recovery_respects_its_budget_and_stops_on_non_graphql_answers() {
    let s = schema();
    let got = run(
        &s,
        Options {
            words: words(&["usr", "serch"]),
            max_requests: 3,
            ..Options::default()
        },
    );
    assert_eq!(got.requests, 3);
    assert!(
        got.stopped.as_deref().unwrap().contains("budget"),
        "{got:?}"
    );

    let mut r = Recover::new(Options::default());
    let Step::Send(p) = r.step() else { panic!() };
    r.record(p.id, Some(&json!("<html>")));
    assert_eq!(r.step(), Step::Done);
    assert!(r.report().stopped.unwrap().contains("GraphQL"));
}

#[test]
fn limit_check_documents_are_valid_and_bounded() {
    use super::checks::*;
    let s = schema();
    let d = depth_document(&s).expect("User and Post recurse");
    assert!(
        d.query.starts_with("query OxyDepth($v0: ID!)"),
        "{}",
        d.query
    );
    assert_eq!(d.query.matches('{').count(), DEPTH + 1, "{}", d.query);
    assert_eq!(d.variables["v0"], json!("1"));
    let calls = document_calls(&d.query, None).unwrap();
    assert_eq!(calls[0].field, "user");
    // A schema with no recursion has no depth document.
    let flat = parse_sdl("type Query { a: String b: Thing } type Thing { x: Int }").unwrap();
    assert!(depth_document(&flat).is_none());

    let a = alias_document(Some(&s));
    assert!(a.query.contains("a0: now") && a.query.contains(&format!("a{}: now", ALIASES - 1)));
    assert_eq!(a.query.matches(": now").count(), ALIASES);
    document_calls(&a.query, None).unwrap();
    let a = alias_document(None);
    assert!(a.query.contains("a0: __typename"));

    let d = duplication_document();
    assert_eq!(d.query.matches("__typename").count(), DUPLICATES);
    let d = directive_document();
    assert_eq!(d.query.matches(PROBE_DIRECTIVE).count(), DIRECTIVES);
    document_calls(&d.query, None).unwrap();
}

#[test]
fn limit_answers_are_judged() {
    use super::checks::*;
    let ok = json!({"data": {"a0": "x"}});
    assert_eq!(judge(Check::Aliases, 200, Some(&ok)), Verdict::NoLimit);
    let limited =
        json!({"errors": [{"message": "Query has depth of 12, which exceeds max depth of 5"}]});
    assert_eq!(judge(Check::Depth, 400, Some(&limited)), Verdict::Limited);
    assert_eq!(
        judge(Check::Duplication, 413, Some(&json!({"errors": []}))),
        Verdict::Limited
    );
    assert_eq!(judge(Check::Aliases, 200, None), Verdict::Inconclusive);
    assert_eq!(
        judge(
            Check::Aliases,
            200,
            Some(&json!({"errors": [{"message": "Syntax Error"}]}))
        ),
        Verdict::Inconclusive
    );
    // Depth: data with resolver errors still passed validation.
    let resolver = json!({"data": {"user": null}, "errors": [{"message": "boom"}]});
    assert_eq!(judge(Check::Depth, 200, Some(&resolver)), Verdict::NoLimit);
    // Directives: one error per unknown directive is no limit.
    let many: Vec<Value> = (0..DIRECTIVES)
        .map(|_| json!({"message": "Unknown directive \"@oxyProbeDirective\"."}))
        .collect();
    assert_eq!(
        judge(Check::Directives, 400, Some(&json!({ "errors": many }))),
        Verdict::NoLimit
    );
    let few = json!({"errors": [{"message": "Unknown directive \"@oxyProbeDirective\"."}]});
    assert_eq!(
        judge(Check::Directives, 400, Some(&few)),
        Verdict::Inconclusive
    );
    assert!(introspected(
        &json!({"data": {"__schema": {"queryType": {"name": "Query"}}}})
    ));
    assert!(!introspected(
        &json!({"errors": [{"message": "GET not allowed"}]})
    ));
}

#[test]
fn error_details_are_found_and_plain_errors_are_not() {
    use super::checks::leaked;
    let apollo = json!({"errors": [{"message": "Syntax Error", "extensions": {"code": "GRAPHQL_PARSE_FAILED", "exception": {"stacktrace": ["GraphQLError: Syntax Error", "    at syntaxError (/app/node_modules/graphql/error/syntaxError.js:15:10)"]}}}]});
    assert!(leaked(&apollo).unwrap().contains("stacktrace"));
    let python = json!({"errors": [{"message": "Traceback (most recent call last):\n  File \"/srv/app/schema.py\", line 12"}]});
    assert!(leaked(&python).is_some());
    let java = json!({"errors": [{"message": "java.lang.NullPointerException: x\n\tat com.acme.Resolver.get(Resolver.java:42)"}]});
    assert!(leaked(&java).is_some());
    let plain = json!({"errors": [{"message": "Syntax Error: Expected Name, found <EOF>.", "locations": [{"line": 1, "column": 20}], "extensions": {"code": "GRAPHQL_PARSE_FAILED"}}]});
    assert_eq!(leaked(&plain), None);
}

#[test]
fn mutation_probes_pass_a_nonexistent_id_and_answers_are_read() {
    use super::checks::*;
    let s = schema();
    let p = mutation_probes(&s, 10);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].key, "mutation deleteUser");
    assert_eq!(p[0].id_args, ["id"]);
    assert_eq!(p[0].doc.variables["id"], json!(NONEXISTENT_ID));
    assert_eq!(
        p[0].doc.query,
        "mutation OxyAuthz($id: ID!) { deleteUser(id: $id) }"
    );
    document_calls(&p[0].doc.query, None).unwrap();
    assert!(mutation_probes(&s, 0).is_empty());

    let e = |m: &str| json!({"data": {"deleteUser": null}, "errors": [{"message": m}]});
    assert_eq!(
        outcome(200, Some(&e("Not authorized")), "deleteUser"),
        Outcome::Denied
    );
    assert_eq!(
        outcome(200, Some(&e("User 999999999 not found")), "deleteUser"),
        Outcome::NotFound
    );
    assert_eq!(outcome(403, None, "deleteUser"), Outcome::Denied);
    assert_eq!(
        outcome(
            200,
            Some(&json!({"data": {"deleteUser": true}})),
            "deleteUser"
        ),
        Outcome::Succeeded
    );
    assert_eq!(outcome(200, Some(&e("boom")), "deleteUser"), Outcome::Other);
    let coded = json!({"errors": [{"message": "nope", "extensions": {"code": "FORBIDDEN"}}]});
    assert_eq!(outcome(200, Some(&coded), "deleteUser"), Outcome::Denied);
}

#[test]
fn a_schema_round_trips_through_introspection() {
    let s = schema();
    let back = from_introspection(&super::checks::to_introspection(&s)).unwrap();
    assert_eq!(back, s);
}
