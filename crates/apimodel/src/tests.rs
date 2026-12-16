use serde_json::{Value, json};

use crate::openapi::from_openapi;
use crate::*;

fn petstore() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": {"title": "Pets", "version": "1.2"},
        "servers": [
            {"url": "https://{env}.example.com:8443/api/v1/", "variables": {"env": {"default": "prod"}}},
            {"url": "/api/v1"}
        ],
        "security": [{"bearer": []}],
        "components": {
            "securitySchemes": {
                "bearer": {"type": "http", "scheme": "Bearer", "bearerFormat": "JWT"},
                "key": {"type": "apiKey", "in": "header", "name": "X-Api-Key"},
                "oauth": {"type": "oauth2", "flows": {
                    "clientCredentials": {"tokenUrl": "https://auth.example.com/token", "scopes": {"pets:read": "", "pets:write": ""}}
                }}
            },
            "parameters": {
                "PetId": {"name": "petId", "in": "path", "required": true, "schema": {"type": "integer", "format": "int64", "minimum": 1}}
            },
            "schemas": {
                "Pet": {
                    "type": "object",
                    "required": ["id", "name"],
                    "properties": {
                        "id": {"type": "integer", "readOnly": true},
                        "name": {"type": "string", "minLength": 1, "maxLength": 20},
                        "tag": {"type": "string", "nullable": true, "enum": ["cat", "dog", null]},
                        "owner": {"$ref": "#/components/schemas/Owner"},
                        "children": {"type": "array", "items": {"$ref": "#/components/schemas/Pet"}}
                    },
                    "additionalProperties": false
                },
                "Owner": {
                    "type": "object",
                    "properties": {
                        "email": {"type": "string", "format": "email"},
                        "password": {"type": "string", "writeOnly": true}
                    }
                },
                "Error": {"type": "object", "properties": {"message": {"type": "string"}}}
            }
        },
        "paths": {
            "/pets": {
                "get": {
                    "operationId": "listPets",
                    "tags": ["pets"],
                    "security": [],
                    "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "maximum": 100}}],
                    "responses": {
                        "200": {"description": "ok", "content": {"application/json": {"schema": {"type": "array", "items": {"$ref": "#/components/schemas/Pet"}}}}},
                        "default": {"description": "err", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}
                    }
                },
                "post": {
                    "operationId": "createPet",
                    "security": [{"key": []}, {"oauth": ["pets:write"]}],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}},
                    "responses": {"201": {"description": "created"}, "4XX": {"description": "bad"}}
                }
            },
            "/pets/{petId}": {
                "parameters": [{"$ref": "#/components/parameters/PetId"}],
                "get": {"operationId": "getPet", "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}}}},
                "delete": {"operationId": "deletePet", "deprecated": true, "responses": {"204": {"description": "gone"}}}
            },
            "/pets/mine": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/files/{name}.{ext}": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/ext": {"get": {"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "other.yaml#/Thing"}}}}}}}
        }
    })
}

fn api() -> Api {
    from_openapi(&petstore()).unwrap().api
}

#[test]
fn openapi_operations_servers_and_security() {
    let c = from_openapi(&petstore()).unwrap();
    let a = &c.api;
    assert_eq!(a.kind, ApiKind::Openapi);
    assert_eq!(a.title, "Pets");
    assert_eq!(a.version.as_deref(), Some("1.2"));
    assert_eq!(
        a.servers[0],
        Server {
            scheme: "https".into(),
            host: "prod.example.com".into(),
            port: 8443,
            base_path: "/api/v1".into()
        }
    );
    assert_eq!(a.servers[1].host, "");
    assert_eq!(a.servers[1].base_path, "/api/v1");
    let keys: Vec<&str> = a.operations.iter().map(|o| o.key.as_str()).collect();
    assert!(keys.contains(&"GET /pets/{petId}"));
    assert!(keys.contains(&"DELETE /pets/{petId}"));

    let list = a.operation("GET /pets").unwrap();
    assert!(list.safe);
    assert_eq!(list.security, Security::Public);
    assert_eq!(list.operation_id.as_deref(), Some("listPets"));
    assert_eq!(list.tags, vec!["pets"]);
    assert_eq!(list.params[0].location, ParamLoc::Query);
    assert_eq!(list.params[0].schema.maximum, Some(100.0));

    let create = a.operation("POST /pets").unwrap();
    assert!(!create.safe);
    match &create.security {
        Security::Required { alternatives } => {
            assert_eq!(alternatives.len(), 2);
            assert_eq!(alternatives[1][0].scopes, vec!["pets:write"]);
        }
        s => panic!("{s:?}"),
    }
    assert!(create.body.as_ref().unwrap().required);
    assert_eq!(
        create
            .body_schema("application/json; charset=utf-8")
            .unwrap()
            .reference
            .as_deref(),
        Some("Pet")
    );

    let get = a.operation("GET /pets/{petId}").unwrap();
    // The path-item parameter, given by reference.
    assert_eq!(get.params[0].name, "petId");
    assert!(get.params[0].required);
    // Global security applies when the operation says nothing.
    assert!(get.security.requires_auth());
    assert!(a.operation("DELETE /pets/{petId}").unwrap().deprecated);

    // Security schemes.
    assert_eq!(
        a.security_schemes["bearer"],
        SecurityScheme::Http {
            scheme: "bearer".into(),
            bearer_format: Some("JWT".into())
        }
    );
    match &a.security_schemes["oauth"] {
        SecurityScheme::Oauth2 { flows } => {
            assert_eq!(flows[0].flow, "client_credentials");
            assert_eq!(
                flows[0].token_url.as_deref(),
                Some("https://auth.example.com/token")
            );
            assert_eq!(flows[0].scopes.len(), 2);
        }
        s => panic!("{s:?}"),
    }
    // The recursive schema stays a reference; the external one is open
    // and reported.
    assert!(a.schemas.contains_key("Pet") && a.schemas.contains_key("Owner"));
    assert_eq!(
        a.schemas["Pet"].properties["children"]
            .items
            .as_ref()
            .unwrap()
            .reference
            .as_deref(),
        Some("Pet")
    );
    assert!(c.skipped.iter().any(|s| s.label == "other.yaml#/Thing"));
    a.check().unwrap();
    // The model survives JSON.
    let back: Api = serde_json::from_str(&serde_json::to_string(a).unwrap()).unwrap();
    assert_eq!(&back, a);
}

#[test]
fn swagger_body_form_and_servers() {
    let doc = json!({
        "swagger": 2.0,
        "info": {"title": "Old", "version": "1"},
        "host": "old.example.com:8080",
        "basePath": "/v2",
        "schemes": ["http", "https"],
        "securityDefinitions": {
            "basic": {"type": "basic"},
            "oa": {"type": "oauth2", "flow": "application", "tokenUrl": "https://t/token", "scopes": {"a": ""}}
        },
        "definitions": {"User": {"type": "object", "properties": {"name": {"type": "string"}}}},
        "paths": {
            "/users": {"post": {
                "consumes": ["application/json"],
                "parameters": [{"name": "body", "in": "body", "required": true, "schema": {"$ref": "#/definitions/User"}}],
                "responses": {"200": {"description": "ok", "schema": {"$ref": "#/definitions/User"}}}
            }},
            "/login": {"post": {
                "security": [],
                "parameters": [
                    {"name": "user", "in": "formData", "type": "string", "required": true},
                    {"name": "age", "in": "formData", "type": "integer", "x-nullable": true},
                    {"name": "q", "in": "query", "type": "string", "maxLength": 5}
                ],
                "responses": {"302": {"description": "redirect"}}
            }}
        }
    });
    let a = from_openapi(&doc).unwrap().api;
    assert_eq!(a.kind, ApiKind::Swagger);
    assert_eq!(a.servers.len(), 2);
    assert_eq!(a.servers[0].scheme, "http");
    assert_eq!(a.servers[0].port, 8080);
    assert_eq!(a.servers[0].base_path, "/v2");
    let users = a.operation("POST /users").unwrap();
    assert_eq!(
        users
            .body_schema("application/json")
            .unwrap()
            .reference
            .as_deref(),
        Some("User")
    );
    assert_eq!(
        users
            .response_schema(200, "application/json")
            .unwrap()
            .reference
            .as_deref(),
        Some("User")
    );
    let login = a.operation("POST /login").unwrap();
    assert_eq!(login.security, Security::Public);
    let form = login
        .body_schema("application/x-www-form-urlencoded")
        .unwrap();
    assert_eq!(form.required, vec!["user"]);
    assert!(form.properties["age"].nullable);
    assert_eq!(login.params.len(), 1);
    assert_eq!(login.params[0].schema.max_length, Some(5));
    assert_eq!(
        a.security_schemes["basic"],
        SecurityScheme::Http {
            scheme: "basic".into(),
            bearer_format: None
        }
    );
    match &a.security_schemes["oa"] {
        SecurityScheme::Oauth2 { flows } => assert_eq!(flows[0].flow, "client_credentials"),
        s => panic!("{s:?}"),
    }
}

#[test]
fn bad_descriptions_are_refused() {
    assert!(from_openapi(&json!({"openapi": "2.5", "paths": {}})).is_err());
    assert!(from_openapi(&json!({"swagger": "1.2", "paths": {}})).is_err());
    assert!(from_openapi(&json!({"paths": {}})).is_err());
    assert!(from_openapi(&json!({"openapi": "3.1.0"})).is_err());
    assert!(from_openapi(&json!({"openapi": "3.1.0", "paths": {}})).is_err());
    // A broken template is skipped, not fatal.
    let c = from_openapi(&json!({"openapi": "3.1.0", "paths": {
        "/a/{b": {"get": {"responses": {}}},
        "/ok": {"get": {"responses": {}}}
    }}))
    .unwrap();
    assert_eq!(c.api.operations.len(), 1);
    assert!(c.skipped.iter().any(|s| s.label == "GET /a/{b"));
}

#[test]
fn routes_match_the_most_specific_operation() {
    let a = api();
    let r = a.router();
    let key = |m: Match| match m {
        Match::Operation { index, params } => (a.operations[index].key.clone(), params),
        other => panic!("{other:?}"),
    };
    // Under the base path, with a query and an absolute-form target.
    let (k, p) = key(r.route("GET", "/api/v1/pets/42?x=1"));
    assert_eq!(k, "GET /pets/{petId}");
    assert_eq!(p, vec![("petId".to_string(), "42".to_string())]);
    assert_eq!(
        key(r.route("get", "https://prod.example.com:8443/api/v1/pets")).0,
        "GET /pets"
    );
    // A literal beats a parameter.
    assert_eq!(key(r.route("GET", "/api/v1/pets/mine")).0, "GET /pets/mine");
    // ...but a parameter template with the right method wins over a
    // literal one without it.
    assert_eq!(
        key(r.route("DELETE", "/api/v1/pets/mine")).0,
        "DELETE /pets/{petId}"
    );
    // Trailing slashes and percent-encoding.
    assert_eq!(key(r.route("GET", "/api/v1/pets/")).0, "GET /pets");
    let (_, p) = key(r.route("GET", "/api/v1/pets/a%20b"));
    assert_eq!(p[0].1, "a b");
    // Mixed segments.
    let (k, p) = key(r.route("GET", "/api/v1/files/report.v2.pdf"));
    assert_eq!(k, "GET /files/{name}.{ext}");
    assert_eq!(
        p,
        vec![
            ("name".into(), "report".into()),
            ("ext".into(), "v2.pdf".into())
        ]
    );
    assert_eq!(r.route("GET", "/api/v1/files/report"), Match::None);
    // HEAD is answered by GET.
    assert_eq!(key(r.route("HEAD", "/api/v1/pets")).0, "GET /pets");
    // A documented path with another method.
    match r.route("PUT", "/api/v1/pets/7") {
        Match::MethodNotDocumented { indexes } => {
            let keys: Vec<&str> = indexes
                .iter()
                .map(|i| a.operations[*i].key.as_str())
                .collect();
            assert_eq!(keys, vec!["GET /pets/{petId}", "DELETE /pets/{petId}"]);
        }
        m => panic!("{m:?}"),
    }
    assert_eq!(r.route("GET", "/api/v1/owners"), Match::None);
    assert_eq!(r.route("GET", "/api/v1/pets/1/2"), Match::None);
}

#[test]
fn templates_are_checked() {
    for bad in ["/a/{", "/a/}b", "/{}", "/{a}{b}"] {
        assert!(PathTemplate::parse(bad).is_err(), "{bad}");
    }
    let t = PathTemplate::parse("/v{version}/items/{id}.json").unwrap();
    assert_eq!(t.params(), vec!["version", "id"]);
}

#[test]
fn servers_decide_hosts() {
    let a = api();
    assert!(a.serves("PROD.example.com", 8443));
    assert!(!a.serves("prod.example.com", 443));
    assert!(!a.serves("other.example.com", 8443));
    let mut open = a.clone();
    open.servers.retain(|s| s.host.is_empty());
    assert!(open.serves("anything", 1));
}

#[test]
fn responses_and_statuses() {
    let a = api();
    let list = a.operation("GET /pets").unwrap();
    assert!(list.documents_status(200));
    assert!(list.documents_status(500)); // default
    let create = a.operation("POST /pets").unwrap();
    assert!(create.documents_status(201));
    assert!(create.documents_status(404)); // 4XX
    assert!(!create.documents_status(500));
    assert_eq!(
        list.response_schema(503, "application/json")
            .unwrap()
            .reference
            .as_deref(),
        Some("Error")
    );
    assert!(
        list.response_schema(200, "application/json")
            .unwrap()
            .items
            .is_some()
    );
}

#[test]
fn values_are_validated_with_paths() {
    let a = api();
    let mut v = Validator::new(&a.schemas);
    let pet = Schema::named("Pet");
    let ok = json!({"id": 1, "name": "Rex", "tag": null, "owner": {"email": "a@b.co"}});
    assert_eq!(v.validate(&pet, &ok, Direction::Response), vec![]);

    let bad = json!({
        "id": "one",
        "name": "",
        "tag": "bird",
        "owner": {"email": "nope", "password": "hunter2"},
        "children": [{"name": "x"}],
        "secret": true
    });
    let vs = v.validate(&pet, &bad, Direction::Response);
    let got: Vec<(&str, &str)> = vs
        .iter()
        .map(|x| (x.path.as_str(), x.kind.as_str()))
        .collect();
    for want in [
        ("$.id", "type"),
        ("$.name", "length"),
        ("$.tag", "enum"),
        ("$.owner.email", "format"),
        ("$.owner.password", "write_only"),
        ("$.children[0]", "required"),
        ("$.secret", "additional"),
    ] {
        assert!(got.contains(&want), "{want:?} not in {got:?}");
    }
    // In a request, a readOnly property may be missing but not sent.
    let req = json!({"name": "Rex"});
    assert_eq!(v.validate(&pet, &req, Direction::Request), vec![]);
    let vs = v.validate(&pet, &json!({"id": 3, "name": "Rex"}), Direction::Request);
    assert_eq!(vs[0].kind, "read_only");
    // Bounds, integers, patterns, one_of.
    let n = Schema {
        types: vec![Type::Integer],
        minimum: Some(1.0),
        exclusive_maximum: true,
        maximum: Some(10.0),
        ..Schema::default()
    };
    assert!(v.validate(&n, &json!(5), Direction::Request).is_empty());
    assert!(v.validate(&n, &json!(5.0), Direction::Request).is_empty());
    assert_eq!(
        v.validate(&n, &json!(10), Direction::Request)[0].kind,
        "bounds"
    );
    assert_eq!(
        v.validate(&n, &json!(1.5), Direction::Request)[0].kind,
        "type"
    );
    let p = Schema {
        types: vec![Type::String],
        pattern: Some("^[a-z]+$".into()),
        ..Schema::default()
    };
    assert_eq!(
        v.validate(&p, &json!("ABC"), Direction::Request)[0].kind,
        "pattern"
    );
    // A pattern the regex engine cannot compile is not held against the value.
    let lookaround = Schema {
        pattern: Some("^(?!x)".into()),
        ..Schema::default()
    };
    assert!(
        v.validate(&lookaround, &json!("x"), Direction::Request)
            .is_empty()
    );
    let alt = Schema {
        one_of: vec![Schema::of(Type::String), Schema::of(Type::Integer)],
        ..Schema::default()
    };
    assert!(v.validate(&alt, &json!(3), Direction::Request).is_empty());
    assert_eq!(
        v.validate(&alt, &json!(true), Direction::Request)[0].kind,
        "one_of"
    );
}

#[test]
fn validation_is_bounded() {
    let a = api();
    let mut v = Validator::new(&a.schemas);
    let items = Schema {
        items: Some(Box::new(Schema::of(Type::String))),
        ..Schema::of(Type::Array)
    };
    let many = Value::Array((0..1000).map(Value::from).collect());
    assert_eq!(
        v.validate(&items, &many, Direction::Response).len(),
        schema_max()
    );
    // A loop of references resolves to the empty schema.
    let mut schemas = std::collections::BTreeMap::new();
    schemas.insert("A".to_string(), Schema::named("B"));
    schemas.insert("B".to_string(), Schema::named("A"));
    let mut v = Validator::new(&schemas);
    assert!(
        v.validate(&Schema::named("A"), &json!(1), Direction::Response)
            .is_empty()
    );
    // Deep values stop at the depth limit.
    let mut deep = json!(1);
    for _ in 0..200 {
        deep = json!({"c": deep});
    }
    let mut s = std::collections::BTreeMap::new();
    s.insert(
        "N".to_string(),
        Schema {
            types: vec![Type::Object],
            properties: [("c".to_string(), Schema::named("N"))].into(),
            ..Schema::default()
        },
    );
    let mut v = Validator::new(&s);
    let vs = v.validate(&Schema::named("N"), &deep, Direction::Response);
    assert!(vs.iter().any(|x| x.kind == "depth"));
}

fn schema_max() -> usize {
    crate::schema::MAX_VIOLATIONS
}

#[test]
fn undeclared_properties_are_listed() {
    let a = api();
    let v = Validator::new(&a.schemas);
    let list = a
        .operation("GET /pets")
        .unwrap()
        .response_schema(200, "application/json")
        .unwrap();
    let body = json!([
        {"id": 1, "name": "a", "internal_cost": 3, "owner": {"email": "x@y.z", "ssn": "1"}},
        {"id": 2, "name": "b", "internal_cost": 4}
    ]);
    assert_eq!(
        v.undeclared(list, &body),
        vec![
            "$[*].internal_cost".to_string(),
            "$[*].owner.ssn".to_string()
        ]
    );
    // Free-form objects say nothing about their properties.
    let free = Schema::of(Type::Object);
    assert!(v.undeclared(&free, &json!({"a": 1})).is_empty());
    let map = Schema {
        additional: Some(Box::new(Schema::of(Type::Integer))),
        ..Schema::of(Type::Object)
    };
    assert!(v.undeclared(&map, &json!({"a": 1})).is_empty());
    // allOf parts declare properties together.
    let both = Schema {
        all_of: vec![
            Schema::named("Error"),
            Schema {
                properties: [("code".to_string(), Schema::of(Type::Integer))].into(),
                ..Schema::default()
            },
        ],
        ..Schema::default()
    };
    assert_eq!(
        v.undeclared(&both, &json!({"message": "m", "code": 1, "trace": "x"})),
        vec!["$.trace"]
    );
}

#[test]
fn examples_fit_their_schemas() {
    let a = api();
    let pet = Schema::named("Pet");
    let req = example(&a.schemas, &pet, Direction::Request);
    // readOnly left out of requests, writeOnly out of responses; the
    // recursive children stop.
    assert!(req.get("id").is_none());
    assert_eq!(req["owner"]["password"], json!("test"));
    let resp = example(&a.schemas, &pet, Direction::Response);
    assert!(resp.get("id").is_some());
    assert!(resp["owner"].get("password").is_none());
    let mut v = Validator::new(&a.schemas);
    let vs = v.validate(&pet, &req, Direction::Request);
    assert!(
        vs.iter().all(|x| x.path.starts_with("$.children")),
        "{vs:?}"
    );
    let id = &a.operation("GET /pets/{petId}").unwrap().params[0].schema;
    assert_eq!(example(&a.schemas, id, Direction::Request), json!(1));
    let s = Schema {
        types: vec![Type::String],
        format: Some("uuid".into()),
        ..Schema::default()
    };
    assert!(
        v.validate(
            &s,
            &example(&a.schemas, &s, Direction::Request),
            Direction::Request
        )
        .is_empty()
    );
}

#[test]
fn unmatched_routes_collapse_ids() {
    assert_eq!(
        infer_route("/users/42/orders/9?x=1"),
        "/users/{id}/orders/{id}"
    );
    assert_eq!(
        infer_route("/a/3fa85f64-5717-4562-b3fc-2c963f66afa6/b"),
        "/a/{uuid}/b"
    );
    assert_eq!(
        infer_route("/blob/9f86d081884c7d659a2feaa0c55ad015"),
        "/blob/{hash}"
    );
    assert_eq!(infer_route("/u/alice@example.com"), "/u/{email}");
    assert_eq!(infer_route("/s/eyJhbGci0iJIUzI1NiIs1nR5"), "/s/{token}");
    assert_eq!(infer_route("/static/app.min.js"), "/static/app.min.js");
    assert_eq!(infer_route("/"), "/");
    assert_eq!(infer_route("http://h:1/x/1"), "/x/{id}");
}

#[test]
fn the_model_is_checked() {
    let mut a = api();
    a.check().unwrap();
    let mut dup = a.clone();
    dup.operations.push(dup.operations[0].clone());
    assert!(dup.check().is_err());
    a.schemas.remove("Owner");
    let e = a.check().unwrap_err();
    assert!(e.message.contains("Owner"), "{}", e.message);
}

#[test]
fn graphql_operations_route_by_field() {
    let mut a = api();
    a.operations.push(Operation {
        key: "query user".into(),
        kind: OpKind::Graphql {
            operation_type: "query".into(),
            field: "user".into(),
        },
        method: "POST".into(),
        path: "/graphql".into(),
        operation_id: None,
        summary: None,
        tags: vec![],
        safe: true,
        deprecated: false,
        params: vec![],
        body: None,
        responses: vec![],
        security: Security::Unspecified,
        roles: vec![],
    });
    let r = a.router();
    assert!(r.is_graphql_endpoint("/graphql?x"));
    assert!(!r.is_graphql_endpoint("/pets"));
    let idx = a.operations.len() - 1;
    assert_eq!(
        r.graphql(&[("query", "user"), ("query", "nope")]),
        vec![idx]
    );
    // GraphQL operations are not HTTP routes.
    assert_eq!(r.route("POST", "/graphql"), Match::None);
}

#[test]
fn x_roles_are_read_from_an_operation() {
    let doc = json!({
        "openapi": "3.0.3",
        "info": {"title": "Roles", "version": "1"},
        "paths": {
            "/admin/users": {
                "get": {
                    "x-roles": [" admin ", "ops", ""],
                    "responses": {"200": {"description": "ok"}}
                }
            }
        }
    });
    let api = from_openapi(&doc).unwrap().api;
    let op = api.operation("GET /admin/users").unwrap();
    assert_eq!(op.roles, vec!["admin".to_string(), "ops".to_string()]);
}

#[test]
fn exchanges_name_their_documented_parameters() {
    use crate::observe::{Exchange, present_params, undocumented_query};
    let api = api();
    let list = api.operation("GET /pets").unwrap();
    let ex = Exchange {
        method: "GET",
        target: "/api/v1/pets?limit=5&debug=1&a%5Fb=2",
        request_head: b"GET /api/v1/pets?limit=5 HTTP/1.1\r\nHost: x\r\nCookie: sid=1\r\n\r\n",
        ..Default::default()
    };
    assert_eq!(present_params(list, &[], &ex), ["query:limit"]);
    assert_eq!(undocumented_query(list, ex.target), ["a_b", "debug"]);
    let get = api.operation("GET /pets/{petId}").unwrap();
    let ex = Exchange {
        method: "GET",
        target: "/api/v1/pets/7",
        request_head: b":method: GET\r\n:path: /api/v1/pets/7\r\n",
        ..Default::default()
    };
    assert_eq!(
        present_params(get, &[("petId".into(), "7".into())], &ex),
        ["path:petId"]
    );
    // A JSON body's top-level properties count for an operation with a body.
    let create = api.operation("POST /pets").unwrap();
    let ex = Exchange {
        method: "POST",
        target: "/api/v1/pets",
        request_head: b"POST /api/v1/pets HTTP/1.1\r\nContent-Type: application/json\r\n\r\n",
        request_body: br#"{"name":"rex","tag":"dog"}"#,
        ..Default::default()
    };
    assert_eq!(present_params(create, &[], &ex), ["body:name", "body:tag"]);
}

#[test]
fn responses_are_checked_for_conformance() {
    use crate::observe::{Exchange, carries_credentials, check_response};
    let api = api();
    let get = api.operation("GET /pets/{petId}").unwrap();
    let head: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    let ok = Exchange {
        method: "GET",
        target: "/api/v1/pets/1",
        request_head: b"GET /api/v1/pets/1 HTTP/1.1\r\n\r\n",
        status: Some(200),
        response_head: Some(head),
        response_body: Some(br#"{"id":1,"name":"rex"}"#),
        ..Default::default()
    };
    let c = check_response(&api, get, &ok);
    assert!(c.is_clean() && c.schema_checked, "{c:?}");
    // Extra data, a broken type and a status nobody documented.
    let leak = Exchange {
        response_body: Some(br#"{"id":"x","name":"rex","ssn":"123"}"#),
        ..ok
    };
    let c = check_response(&api, get, &leak);
    assert_eq!(c.undeclared, ["$.ssn"]);
    assert!(c.violations.iter().any(|v| v.path == "$.id"), "{c:?}");
    let teapot = Exchange {
        status: Some(418),
        response_body: Some(b"no"),
        ..ok
    };
    let c = check_response(&api, get, &teapot);
    assert!(c.undocumented_status && !c.schema_checked);
    // `default` documents every status.
    let list = api.operation("GET /pets").unwrap();
    assert!(!check_response(&api, list, &teapot).undocumented_status);
    // Credentials: Authorization, a cookie, or an API-key header.
    assert!(!carries_credentials(&api, &ok));
    let keyed = Exchange {
        request_head: b"GET / HTTP/1.1\r\nX-Api-Key: k\r\n\r\n",
        ..ok
    };
    assert!(carries_credentials(&api, &keyed));
}
