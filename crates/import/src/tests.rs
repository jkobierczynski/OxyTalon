use base64::Engine as _;

use super::*;

fn request(op: &Operation) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&op.head),
        String::from_utf8_lossy(&op.body)
    )
}

fn find<'a>(p: &'a Parsed, label_start: &str) -> &'a Operation {
    p.operations
        .iter()
        .find(|o| o.label.starts_with(label_start))
        .unwrap_or_else(|| panic!("no operation {label_start}: {:?}", labels(p)))
}

fn labels(p: &Parsed) -> Vec<&str> {
    p.operations.iter().map(|o| o.label.as_str()).collect()
}

const PETSTORE: &str = r##"
openapi: 3.0.3
info:
  title: Pets
  version: 1.0.0
servers:
  - url: https://{env}.example.com:8443/v1/
    variables:
      env:
        default: api
paths:
  /pets/{petId}:
    parameters:
      - name: petId
        in: path
        required: true
        schema: { type: integer, format: int64 }
    get:
      operationId: getPet
      parameters:
        - name: fields
          in: query
          schema:
            type: array
            items: { type: string, enum: [name, tag] }
        - name: X-Trace
          in: header
          example: abc
        - name: session
          in: cookie
          schema: { type: string }
      responses:
        "200":
          description: ok
          content:
            application/xml: {}
            application/json:
              schema: { $ref: "#/components/schemas/Pet" }
    delete:
      operationId: deletePet
      responses: { "204": { description: gone } }
  /pets:
    post:
      operationId: addPet
      requestBody:
        $ref: "#/components/requestBodies/PetBody"
      responses: { "201": { description: created } }
components:
  requestBodies:
    PetBody:
      content:
        application/json:
          schema: { $ref: "#/components/schemas/Pet" }
  schemas:
    Pet:
      type: object
      properties:
        id: { type: integer, readOnly: true }
        name: { type: string, example: Rex }
        born: { type: string, format: date }
        tags:
          type: array
          items: { $ref: "#/components/schemas/Tag" }
    Tag:
      allOf:
        - type: object
          properties: { label: { type: string } }
        - type: object
          properties: { weight: { type: number, minimum: 3 } }
"##;

#[test]
fn openapi_operations_become_requests() {
    let p = parse(PETSTORE.as_bytes(), &Options::default()).unwrap();
    assert_eq!(p.kind, Kind::OpenApi);
    assert_eq!(p.title.as_deref(), Some("Pets 1.0.0"));
    // Paths in name order (a JSON object has no order to keep).
    assert_eq!(
        labels(&p),
        ["addPet: POST /pets", "getPet: GET /pets/{petId}"]
    );
    assert_eq!(p.skipped.len(), 1);
    assert!(p.skipped[0].label.starts_with("deletePet"));

    let get = find(&p, "getPet");
    assert_eq!(
        (get.scheme, get.host.as_str(), get.port),
        (Scheme::Https, "api.example.com", 8443)
    );
    assert_eq!(get.target, "/v1/pets/1?fields=name");
    assert_eq!(
        get.url(),
        "https://api.example.com:8443/v1/pets/1?fields=name"
    );
    let text = request(get);
    assert!(
        text.starts_with("GET /v1/pets/1?fields=name HTTP/1.1\r\nHost: api.example.com:8443\r\n"),
        "{text}"
    );
    assert!(text.contains("Accept: application/json\r\n"), "{text}");
    assert!(text.contains("X-Trace: abc\r\n"), "{text}");
    assert!(text.contains("Cookie: session=test\r\n"), "{text}");
    assert!(!text.contains("Content-Length"), "{text}");

    let post = find(&p, "addPet");
    let body: Value = serde_json::from_slice(&post.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "name": "Rex",
            "born": "2024-01-01",
            "tags": [{ "label": "test", "weight": 3.0 }]
        }),
        "readOnly id is left out of a request"
    );
    let text = request(post);
    assert!(
        text.contains("Content-Type: application/json\r\n"),
        "{text}"
    );
    assert!(
        text.contains(&format!("Content-Length: {}\r\n", post.body.len())),
        "{text}"
    );
}

#[test]
fn unsafe_methods_are_opt_in() {
    let opts = Options {
        include_unsafe: true,
        ..Options::default()
    };
    let p = parse(PETSTORE.as_bytes(), &opts).unwrap();
    assert!(p.skipped.is_empty());
    let del = find(&p, "deletePet");
    assert!(request(del).starts_with("DELETE /v1/pets/1 HTTP/1.1\r\n"));
}

#[test]
fn base_url_replaces_the_origin_and_optionally_the_path() {
    let origin_only = Options {
        base_url: Some(BaseUrl::parse("http://127.0.0.1:9000").unwrap()),
        ..Options::default()
    };
    let p = parse(PETSTORE.as_bytes(), &origin_only).unwrap();
    let get = find(&p, "getPet");
    assert_eq!(
        (get.scheme, get.host.as_str(), get.port),
        (Scheme::Http, "127.0.0.1", 9000)
    );
    assert!(get.target.starts_with("/v1/pets/1"));
    assert!(request(get).contains("Host: 127.0.0.1:9000\r\n"));

    let with_path = Options {
        base_url: Some(BaseUrl::parse("https://lab.example.net/api/").unwrap()),
        ..Options::default()
    };
    let p = parse(PETSTORE.as_bytes(), &with_path).unwrap();
    assert!(find(&p, "getPet").target.starts_with("/api/pets/1"));
    assert!(request(find(&p, "getPet")).contains("Host: lab.example.net\r\n"));
}

#[test]
fn openapi_imports_carry_the_api_model_with_matching_keys() {
    let p = parse(PETSTORE.as_bytes(), &Options::default()).unwrap();
    let model = p.model.as_ref().unwrap().as_ref().unwrap();
    let get = find(&p, "getPet");
    assert_eq!(get.key.as_deref(), Some("GET /pets/{petId}"));
    assert!(model.api.operation("GET /pets/{petId}").is_some());
    // Every request built from the description names an operation of the model.
    for op in &p.operations {
        let key = op.key.as_deref().unwrap();
        assert!(model.api.operation(key).is_some(), "{key}");
    }
    // Skipped unsafe operations are still in the model.
    assert!(model.api.operation("DELETE /pets/{petId}").is_some());
    assert_eq!(model.api.servers[0].host, "api.example.com");

    let opts = Options {
        base_url: Some(BaseUrl::parse("http://127.0.0.1:9000").unwrap()),
        ..Options::default()
    };
    let p = parse(PETSTORE.as_bytes(), &opts).unwrap();
    let model = p.model.unwrap().unwrap();
    assert_eq!(model.api.servers.len(), 1);
    let s = &model.api.servers[0];
    assert_eq!(
        (
            s.scheme.as_str(),
            s.host.as_str(),
            s.port,
            s.base_path.as_str()
        ),
        ("http", "127.0.0.1", 9000, "/v1")
    );
    assert!(model.api.serves("127.0.0.1", 9000));
}

#[test]
fn other_imports_carry_no_model() {
    let har = r#"{"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": "https://shop.example.com/a", "headers": []}}]}}"#;
    let p = parse(har.as_bytes(), &Options::default()).unwrap();
    assert_eq!(p.kind, Kind::Har);
    assert!(p.model.is_none());
    assert!(p.operations.iter().all(|o| o.key.is_none()));
}

#[test]
fn a_relative_server_needs_a_base_url() {
    let spec = r#"{"openapi":"3.1.0","info":{"title":"T"},"servers":[{"url":"/api/v3"}],
        "paths":{"/user/login":{"get":{"parameters":[
            {"name":"username","in":"query","schema":{"type":["string","null"]}},
            {"name":"q","in":"query","schema":{"type":"object","properties":{"a":{"type":"integer"}}}}
        ]}}}}"#;
    let p = parse(spec.as_bytes(), &Options::default()).unwrap();
    assert!(p.operations.is_empty());
    assert!(p.skipped[0].reason.contains("relative"), "{:?}", p.skipped);

    let opts = Options {
        base_url: Some(BaseUrl::parse("https://petstore3.example.org").unwrap()),
        ..Options::default()
    };
    let p = parse(spec.as_bytes(), &opts).unwrap();
    assert_eq!(
        p.operations[0].target,
        "/api/v3/user/login?username=test&a=1"
    );
}

#[test]
fn swagger_2_bodies_and_forms() {
    let spec = r##"{
      "swagger": "2.0",
      "info": {"title": "Old", "version": "2"},
      "host": "old.example.com",
      "basePath": "/base",
      "schemes": ["http"],
      "consumes": ["application/json"],
      "paths": {
        "/items": {
          "post": {
            "parameters": [{"in": "body", "name": "item", "schema": {"$ref": "#/definitions/Item"}}],
            "produces": ["application/xml", "application/json"]
          }
        },
        "/upload/{id}": {
          "post": {
            "operationId": "upload",
            "consumes": ["multipart/form-data"],
            "parameters": [
              {"in": "path", "name": "id", "type": "string", "x-example": "a b"},
              {"in": "query", "name": "tag", "type": "array", "items": {"type": "string"}, "collectionFormat": "multi"},
              {"in": "formData", "name": "note", "type": "string"},
              {"in": "formData", "name": "file", "type": "file"}
            ]
          }
        }
      },
      "definitions": {"Item": {"type": "object", "properties": {"n": {"type": "integer", "default": 7}}}}
    }"##;
    let p = parse(spec.as_bytes(), &Options::default()).unwrap();
    assert_eq!(p.kind, Kind::Swagger);
    let post = find(&p, "POST /items");
    assert_eq!(
        (post.scheme, post.host.as_str(), post.port),
        (Scheme::Http, "old.example.com", 80)
    );
    assert_eq!(post.target, "/base/items");
    assert_eq!(post.body, br#"{"n":7}"#);
    assert!(request(post).contains("Accept: application/json\r\n"));

    let up = find(&p, "upload");
    assert_eq!(up.target, "/base/upload/a%20b?tag=test");
    let text = request(up);
    assert!(
        text.contains("Content-Type: multipart/form-data; boundary="),
        "{text}"
    );
    assert!(
        text.contains("name=\"file\"; filename=\"test.txt\""),
        "{text}"
    );
    assert!(text.contains("name=\"note\"\r\n\r\ntest\r\n"), "{text}");
}

#[test]
fn har_entries_keep_their_request_and_response() {
    let har = r#"{"log": {"version": "1.2", "creator": {"name": "Firefox", "version": "140"},
      "entries": [
        {"startedDateTime": "2024-05-01T10:20:30.123+02:00", "time": 41.6,
         "request": {"method": "POST", "url": "https://shop.example.com/cart?x=1#frag", "httpVersion": "h2",
           "headers": [{"name": ":authority", "value": "shop.example.com"},
                       {"name": "Content-Length", "value": "999"},
                       {"name": "User-Agent", "value": "test"}],
           "cookies": [{"name": "session", "value": "abc"}],
           "postData": {"mimeType": "application/x-www-form-urlencoded",
                        "params": [{"name": "item", "value": "1 2"}]}},
         "response": {"status": 200, "statusText": "OK",
           "headers": [{"name": "Content-Encoding", "value": "gzip"},
                       {"name": "Content-Type", "value": "text/plain"}],
           "content": {"mimeType": "text/plain", "text": "aGVsbG8=", "encoding": "base64"}}},
        {"startedDateTime": "2024-05-01T08:20:31Z",
         "request": {"method": "GET", "url": "http://127.0.0.1:8000/blocked", "headers": []},
         "response": {"status": 0, "content": {}}},
        {"request": {"method": "GET", "url": "data:text/plain,hi"}}
      ]}}"#;
    let p = parse(har.as_bytes(), &Options::default()).unwrap();
    assert_eq!(p.kind, Kind::Har);
    assert_eq!(p.title.as_deref(), Some("Firefox 140"));
    assert_eq!(p.operations.len(), 2);
    assert_eq!(p.skipped.len(), 1, "the data: URL is skipped");

    let post = &p.operations[0];
    assert_eq!(post.label, "POST https://shop.example.com/cart?x=1#frag");
    assert_eq!(post.target, "/cart?x=1");
    assert_eq!(post.body, b"item=1%202");
    let text = request(post);
    assert!(
        text.starts_with(
            "POST /cart?x=1 HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: test\r\n"
        ),
        "{text}"
    );
    assert!(text.contains("Cookie: session=abc\r\n"), "{text}");
    assert!(text.contains("Content-Length: 10\r\n"), "{text}");
    assert!(
        !text.contains(":authority") && !text.contains("999"),
        "{text}"
    );
    let resp = post.response.as_ref().unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
    assert_eq!(
        String::from_utf8_lossy(&resp.head),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\n"
    );
    assert_eq!(resp.started_ms, Some(1_714_551_630_123));
    assert_eq!(resp.duration_ms, Some(42));

    assert!(
        p.operations[1].response.is_none(),
        "status 0 is no response"
    );
    assert_eq!(p.operations[1].port, 8000);

    let moved = Options {
        base_url: Some(BaseUrl::parse("https://0a1b.web-security-academy.net").unwrap()),
        ..Options::default()
    };
    let p = parse(har.as_bytes(), &moved).unwrap();
    assert_eq!(p.operations[1].host, "0a1b.web-security-academy.net");
    assert!(request(&p.operations[1]).contains("Host: 0a1b.web-security-academy.net\r\n"));
}

#[test]
fn unknown_files_are_refused() {
    let e = parse(b"{\"hello\": 1}", &Options::default()).unwrap_err();
    assert!(e.message.contains("not a HAR"), "{e}");
    let e = parse(b"openapi: 2.0\npaths: {}", &Options::default()).unwrap_err();
    assert!(e.message.contains("2.0"), "{e}");
    assert!(parse(b"- a\n- b\n", &Options::default()).is_err());
    assert!(parse(&[0xff, 0xfe], &Options::default()).is_err());
}

#[test]
fn timestamps() {
    assert_eq!(rfc3339_ms("1970-01-01T00:00:01.5Z"), Some(1500));
    assert_eq!(rfc3339_ms("2000-03-01T00:00:00Z"), Some(951_868_800_000));
    assert_eq!(
        rfc3339_ms("2024-05-01T08:20:30-01:30"),
        Some(1_714_557_030_000)
    );
    assert_eq!(rfc3339_ms("yesterday"), None);
}

#[test]
fn base_urls() {
    let b = BaseUrl::parse("https://[::1]:8443/x/").unwrap();
    assert_eq!(
        (b.host.as_str(), b.port, b.path.as_str()),
        ("::1", 8443, "/x")
    );
    assert_eq!(b.host_header(), "[::1]:8443");
    assert!(BaseUrl::parse("ftp://x").is_err());
    assert!(BaseUrl::parse("https://x/?q").is_err());
    assert!(BaseUrl::parse("https://:80").is_err());
}

#[test]
fn hostile_names_stay_inside_their_request() {
    let spec = r#"{"openapi":"3.0.0","servers":[{"url":"http://h"}],"paths":{"/a b\r\nX: y/{id}":{"get":{
        "parameters":[
          {"name":"id","in":"path","example":"1\r\nInjected: 1"},
          {"name":"Bad: header","in":"header","example":"v"},
          {"name":"Ok-Header","in":"header","example":"line1\r\nInjected: 2"}
        ]}}}}"#;
    let p = parse(spec.as_bytes(), &Options::default()).unwrap();
    let text = request(&p.operations[0]);
    assert!(
        text.starts_with("GET /a%20b%0D%0AX:%20y/1%0D%0AInjected%3A%201 HTTP/1.1\r\n"),
        "{text}"
    );
    assert!(!text.contains("Bad"), "{text}");
    assert!(text.contains("Ok-Header: line1  Injected: 2\r\n"), "{text}");
    assert_eq!(text.matches("\r\n").count(), 5, "{text}");
}

#[test]
fn postman_collection_becomes_requests() {
    let collection = r##"{
      "info": { "name": "Lab", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
      "variable": [{ "key": "base", "value": "https://lab.example.net" }, { "key": "token", "value": "collection-token" }],
      "auth": { "type": "bearer", "bearer": [{ "key": "token", "value": "{{token}}" }] },
      "item": [
        { "name": "Account", "item": [
          { "name": "Who am I", "request": {
              "method": "GET",
              "url": { "raw": "{{base}}/whoami?details=full&junk=", "host": ["{{base}}"], "path": ["whoami"],
                       "query": [ { "key": "details", "value": "full" }, { "key": "junk", "value": "", "disabled": true } ] } } }
        ]},
        { "name": "Login", "request": {
            "method": "POST",
            "header": [{ "key": "X-Trace", "value": "abc" }],
            "url": "{{base}}/login",
            "body": { "mode": "urlencoded", "urlencoded": [
              { "key": "username", "value": "wiener" }, { "key": "password", "value": "peter", "disabled": true }] } } },
        { "name": "GraphQL", "request": {
            "method": "POST", "url": "{{base}}/graphql/v1",
            "body": { "mode": "graphql", "graphql": { "query": "query { \"notifications\" { id } }", "variables": { "limit": 5 } } } } },
        { "name": "Delete user", "request": { "method": "DELETE", "url": "{{base}}/user/1" } }
      ]
    }"##;
    let env = br#"{"values": [{"key": "token", "value": "env-token", "enabled": true}]}"#;
    let opts = Options {
        base_url: None,
        include_unsafe: false,
        env: parse_env(env).unwrap(),
    };
    let p = parse(collection.as_bytes(), &opts).unwrap();
    assert_eq!(p.kind, Kind::Postman);
    assert_eq!(p.title.as_deref(), Some("Lab"));

    // GET: variables from the collection and the environment, folder
    // nesting, collection bearer auth. The `raw` URL is authoritative.
    let get = find(&p, "Who am I");
    assert_eq!(get.method, "GET");
    assert_eq!(
        get.url(),
        "https://lab.example.net/whoami?details=full&junk="
    );
    let head = String::from_utf8_lossy(&get.head);
    assert!(head.contains("Authorization: Bearer env-token"), "{head}");
    assert!(
        head.starts_with("GET /whoami?details=full&junk= HTTP/1.1\r\nHost: lab.example.net\r\n"),
        "{head}"
    );

    // POST urlencoded: the disabled field is left out, Content-Length set.
    let login = find(&p, "Login");
    assert_eq!(login.method, "POST");
    assert_eq!(login.url(), "https://lab.example.net/login");
    let text = request(login);
    assert!(text.contains("X-Trace: abc\r\n"), "{text}");
    assert!(
        text.contains("Content-Type: application/x-www-form-urlencoded\r\n"),
        "{text}"
    );
    assert!(text.contains("username=wiener"), "{text}");
    assert!(!text.contains("password"), "{text}");

    // GraphQL mode becomes a JSON body.
    let gql = find(&p, "GraphQL");
    let text = request(gql);
    assert!(
        text.contains("Content-Type: application/json\r\n"),
        "{text}"
    );
    assert!(text.contains("\"query\""), "{text}");
    assert!(text.contains("\"limit\":5"), "{text}");

    // DELETE is skipped like in OpenAPI unless asked for.
    assert!(p.skipped.iter().any(|s| s.label == "Delete user"));
    let opts = Options {
        include_unsafe: true,
        ..opts
    };
    let p = parse(collection.as_bytes(), &opts).unwrap();
    assert!(p.operations.iter().any(|o| o.method == "DELETE"));
}

#[test]
fn postman_relative_urls_need_a_base() {
    let collection = r##"{
      "info": { "name": "Rel", "schema": "postman" },
      "item": [
        { "name": "Local", "request": { "method": "GET", "url": "/admin/delete?csrf=t" } },
        { "name": "Structured", "request": { "method": "GET",
            "url": { "path": ["api", "v1"], "query": [
              { "key": "page", "value": "2" }, { "key": "all", "value": "1", "disabled": true }] } } }
      ]
    }"##;
    let p = parse(collection.as_bytes(), &Options::default()).unwrap();
    assert!(
        p.skipped
            .iter()
            .any(|s| s.reason.contains("give --base-url")),
        "{:?}",
        p.skipped
    );

    let base = BaseUrl::parse("http://127.0.0.1:8089/app/").unwrap();
    let opts = Options {
        base_url: Some(base),
        ..Options::default()
    };
    let p = parse(collection.as_bytes(), &opts).unwrap();
    assert_eq!(p.operations.len(), 2, "{:?}", p.skipped);
    assert_eq!(
        p.operations[0].url(),
        "http://127.0.0.1:8089/app/admin/delete?csrf=t"
    );
    assert_eq!(
        p.operations[1].url(),
        "http://127.0.0.1:8089/app/api/v1?page=2"
    );
}

#[test]
fn postman_basic_and_apikey_auth_and_environment_shapes() {
    let collection = r##"{
      "info": { "name": "Auth", "schema": "postman" },
      "item": [
        { "name": "Basic", "request": { "method": "GET", "url": "https://h.example.net/",
            "auth": { "type": "basic", "basic": [
              { "key": "username", "value": "carlos" }, { "key": "password", "value": "secret" }] } } },
        { "name": "Api key", "request": { "method": "GET", "url": "https://h.example.net/x",
            "auth": { "type": "apikey", "apikey": [
              { "key": "in", "value": "header" }, { "key": "key", "value": "X-Api-Key" },
              { "key": "value", "value": "k1" }] } } }
      ]
    }"##;
    let p = parse(collection.as_bytes(), &Options::default()).unwrap();
    let basic = find(&p, "Basic");
    let head = String::from_utf8_lossy(&basic.head);
    let expected = format!(
        "Authorization: Basic {}",
        base64::engine::general_purpose::STANDARD.encode("carlos:secret")
    );
    assert!(head.contains(&expected), "{head}");
    let key = find(&p, "Api key");
    assert!(
        String::from_utf8_lossy(&key.head).contains("X-Api-Key: k1"),
        "{}",
        String::from_utf8_lossy(&key.head)
    );

    // Environment export shapes: wrapped, plain list, plain object; disabled
    // values are skipped.
    let env = parse_env(
        br#"{"environment": {"values": [
        {"key": "a", "value": "1"}, {"key": "b", "value": "2", "enabled": false}]}}"#,
    )
    .unwrap();
    assert_eq!(env, vec![("a".into(), "1".into())]);
    let env = parse_env(br#"{"a": "1", "n": 2}"#).unwrap();
    assert_eq!(env, vec![("a".into(), "1".into())]);
}

// ---- GraphQL introspection -------------------------------------------------

const GRAPHQL: &str = r##"{
  "data": {
    "__schema": {
      "queryType": { "name": "Query" },
      "mutationType": { "name": "Mutation" },
      "subscriptionType": { "name": "Subscription" },
      "types": [
        { "kind": "OBJECT", "name": "Query", "fields": [
          { "name": "users", "args": [
              { "name": "role", "type": { "kind": "NON_NULL", "ofType": { "kind": "ENUM", "name": "Role" } } },
              { "name": "first", "type": { "kind": "SCALAR", "name": "Int" } }
            ],
            "type": { "kind": "NON_NULL", "ofType": { "kind": "LIST", "ofType": { "kind": "OBJECT", "name": "User" } } } },
          { "name": "user", "args": [
              { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }
            ],
            "type": { "kind": "OBJECT", "name": "User" } }
        ]},
        { "kind": "OBJECT", "name": "Mutation", "fields": [
          { "name": "deleteUser", "args": [
              { "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }
            ],
            "type": { "kind": "SCALAR", "name": "Boolean" } }
        ]},
        { "kind": "OBJECT", "name": "Subscription", "fields": [
          { "name": "events", "args": [], "type": { "kind": "SCALAR", "name": "String" } }
        ]},
        { "kind": "OBJECT", "name": "User", "fields": [
          { "name": "id", "args": [], "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } },
          { "name": "name", "args": [], "type": { "kind": "SCALAR", "name": "String" } },
          { "name": "friends", "args": [], "type": { "kind": "LIST", "ofType": { "kind": "OBJECT", "name": "User" } } }
        ]},
        { "kind": "ENUM", "name": "Role", "enumValues": [ { "name": "ADMIN" }, { "name": "USER" } ] }
      ]
    }
  }
}"##;

fn gql_opts(base: &str, include_unsafe: bool) -> Options {
    Options {
        base_url: Some(BaseUrl::parse(base).unwrap()),
        include_unsafe,
        ..Options::default()
    }
}

#[test]
fn a_graphql_import_builds_a_request_per_root_field() {
    let p = parse(
        GRAPHQL.as_bytes(),
        &gql_opts("http://api.example.com:4000/graphql", false),
    )
    .unwrap();
    assert_eq!(p.kind, Kind::Graphql);
    assert_eq!(
        labels(&p),
        vec![
            "users: POST /graphql (query)",
            "user: POST /graphql (query)"
        ]
    );

    let users = find(&p, "users");
    let raw = request(users);
    assert!(
        raw.starts_with("POST /graphql HTTP/1.1\r\nHost: api.example.com:4000\r\n"),
        "{raw}"
    );
    assert!(raw.contains("Content-Type: application/json"), "{raw}");
    // Arguments are variables; required ones get example values.
    assert!(
        raw.contains("\"query\":\"query users($role: Role!, $first: Int) { users(role: $role, first: $first) { id name } }\""),
        "{raw}"
    );
    assert!(raw.contains("\"variables\":{\"role\":\"ADMIN\"}"), "{raw}");
    assert!(raw.contains("operationName\":\"users"), "{raw}");
    assert_eq!(users.key.as_deref(), Some("query users"));

    // The schema is the import's model.
    let model = p.model.as_ref().unwrap().as_ref().unwrap();
    assert_eq!(model.api.kind, oxytalon_apimodel::ApiKind::Graphql);
    assert_eq!(model.api.servers[0].host, "api.example.com");
    assert_eq!(model.api.servers[0].port, 4000);
    let keys: Vec<&str> = model
        .api
        .operations
        .iter()
        .map(|o| o.key.as_str())
        .collect();
    assert_eq!(keys, ["query users", "query user", "mutation deleteUser"]);
    assert!(model.api.graphql.is_some());

    // Mutations are opt-in; subscriptions never come in.
    assert!(
        p.skipped
            .iter()
            .any(|s| s.reason.contains("mutations are opt-in")),
        "{:?}",
        p.skipped
    );
    assert!(
        p.skipped.iter().any(|s| s.reason.contains("subscriptions")),
        "{:?}",
        p.skipped
    );
}

#[test]
fn graphql_mutations_are_opt_in_and_the_endpoint_defaults_to_slash_graphql() {
    let p = parse(
        GRAPHQL.as_bytes(),
        &gql_opts("https://api.example.com", true),
    )
    .unwrap();
    assert_eq!(labels(&p).len(), 3, "{:?}", labels(&p));
    let del = find(&p, "deleteUser");
    assert!(request(del).starts_with("POST /graphql HTTP/1.1\r\nHost: api.example.com\r\n"));
    assert!(
        request(del).contains("mutation deleteUser($id: ID!) { deleteUser(id: $id) }"),
        "{}",
        request(del)
    );
}

#[test]
fn sdl_text_is_imported_like_introspection() {
    let sdl = "# The shop\n\"\"\"Root\"\"\"\ntype Query { product(sku: String!): Product }\ntype Product { sku: String price: Float }\ntype Mutation { buy(sku: String!): Boolean }\n";
    let p = parse(
        sdl.as_bytes(),
        &gql_opts("https://shop.example/api/gql", false),
    )
    .unwrap();
    assert_eq!(p.kind, Kind::Graphql);
    assert_eq!(labels(&p), vec!["product: POST /api/gql (query)"]);
    assert!(request(&p.operations[0]).starts_with("POST /api/gql HTTP/1.1\r\n"));
    let model = p.model.as_ref().unwrap().as_ref().unwrap();
    assert_eq!(model.api.operations.len(), 2);
    assert_eq!(model.api.operations[0].path, "/api/gql");
    // YAML that happens to start with a keyword is not SDL.
    assert!(parse(b"type: object\n", &gql_opts("https://x", false)).is_err());
    let e = parse(b"type Query { a: Nope }", &gql_opts("https://x", false)).unwrap_err();
    assert!(e.message.contains("Nope"), "{}", e.message);
}

#[test]
fn an_introspection_the_model_cannot_read_is_still_imported() {
    let broken = GRAPHQL.replace(
        "\"name\": \"Role\", \"enumValues\"",
        "\"name\": \"Rolez\", \"enumValues\"",
    );
    let p = parse(
        broken.as_bytes(),
        &gql_opts("http://api.example.com/graphql", false),
    )
    .unwrap();
    assert_eq!(p.operations.len(), 2);
    let err = p.model.as_ref().unwrap().as_ref().unwrap_err();
    assert!(err.contains("Role"), "{err}");
}

#[test]
fn a_graphql_import_without_a_base_url_is_refused() {
    let err = parse(
        GRAPHQL.as_bytes(),
        &Options {
            include_unsafe: true,
            ..Options::default()
        },
    )
    .unwrap_err();
    assert!(err.message.contains("base_url"), "{}", err.message);
}

const GREETER: &str = r#"// A greeter.
syntax = "proto3";
package demo.v1;

message HelloRequest { string name = 1; int32 times = 2; }
message HelloReply { string message = 1; }

service Greeter {
  rpc SayHello(HelloRequest) returns (HelloReply) {
    option idempotency_level = NO_SIDE_EFFECTS;
  }
  rpc Forget(HelloRequest) returns (HelloReply);
}
"#;

fn grpc_opts() -> Options {
    Options {
        base_url: Some(BaseUrl::parse("https://grpc.example:8443").unwrap()),
        ..Options::default()
    }
}

#[test]
fn a_proto_file_imports_as_http2_grpc_requests_and_a_model() {
    let p = parse(GREETER.as_bytes(), &grpc_opts()).expect("parses");
    assert_eq!(p.kind, Kind::Grpc);
    assert_eq!(p.title.as_deref(), Some("demo.v1.Greeter"));
    assert_eq!(p.operations.len(), 2, "unsafe methods are POSTs, kept");
    let op = find(&p, "SayHello");
    assert!(op.http2);
    assert_eq!(op.key.as_deref(), Some("POST /demo.v1.Greeter/SayHello"));
    assert_eq!(op.target, "/demo.v1.Greeter/SayHello");
    let head = String::from_utf8_lossy(&op.head);
    assert!(head.starts_with(":method: POST\r\n:scheme: https\r\n:authority: grpc.example:8443\r\n:path: /demo.v1.Greeter/SayHello\r\n"), "{head}");
    assert!(head.contains("content-type: application/grpc\r\nte: trailers\r\n\r\n"));
    // One uncompressed frame holding the example message.
    assert_eq!(op.body[0], 0);
    let len = u32::from_be_bytes(op.body[1..5].try_into().unwrap()) as usize;
    assert_eq!(op.body.len(), 5 + len);
    let model = p.model.expect("model").expect("built").api;
    assert_eq!(model.kind, oxytalon_apimodel::ApiKind::Grpc);
    assert_eq!(model.servers[0].host, "grpc.example");
    assert!(model.operations[0].safe && !model.operations[1].safe);
    assert_eq!(
        model.grpc.as_ref().map(|g| g.source.as_str()),
        Some("proto")
    );
}

#[test]
fn a_bundle_of_files_or_a_descriptor_set_imports_too() {
    let common = "syntax = \"proto3\";\npackage demo.common;\nmessage Id { string value = 1; }\n";
    let svc = "syntax = \"proto3\";\npackage demo.v1;\nimport \"demo/common.proto\";\nimport \"google/protobuf/empty.proto\";\nservice Things { rpc Get(demo.common.Id) returns (google.protobuf.Empty); }\n";
    let bundle = serde_json::json!({ "grpc": { "title": "Things API", "files": [
        { "name": "demo/v1/things.proto", "source": svc },
        { "name": "demo/common.proto", "source": common },
    ] } });
    let p = parse(bundle.to_string().as_bytes(), &grpc_opts()).expect("bundle");
    assert_eq!(p.title.as_deref(), Some("Things API"));
    assert_eq!(labels(&p), ["Get: POST /demo.v1.Things/Get"]);
    let model = p.model.unwrap().unwrap().api;
    let set = model.grpc.clone().unwrap();
    assert_eq!(set.files, ["demo/v1/things.proto", "demo/common.proto"]);
    // The same schemas as a binary descriptor set.
    let bundle = serde_json::json!({ "grpc": { "descriptor_set": set.descriptor_set } });
    let p = parse(bundle.to_string().as_bytes(), &grpc_opts()).expect("descriptor set");
    let api = p.model.unwrap().unwrap().api;
    let g = api.grpc.unwrap();
    assert_eq!(g.source, "descriptor_set");
    assert!(g.files.contains(&"demo/v1/things.proto".to_string()));
    assert!(!g.files.iter().any(|f| f.starts_with("google/")));
    // A reflection job's set says where it came from; an unknown source is refused.
    let bundle = serde_json::json!({ "grpc": { "descriptor_set": g.descriptor_set, "source": "reflection" } });
    let p = parse(bundle.to_string().as_bytes(), &grpc_opts()).expect("reflection set");
    assert_eq!(
        p.model.unwrap().unwrap().api.grpc.unwrap().source,
        "reflection"
    );
    let bundle =
        serde_json::json!({ "grpc": { "descriptor_set": g.descriptor_set, "source": "guess" } });
    assert!(parse(bundle.to_string().as_bytes(), &grpc_opts()).is_err());
    // A base path goes before the method paths.
    let opts = Options {
        base_url: Some(BaseUrl::parse("https://grpc.example/rpc").unwrap()),
        ..Options::default()
    };
    let p = parse(GREETER.as_bytes(), &opts).unwrap();
    assert_eq!(p.operations[0].target, "/rpc/demo.v1.Greeter/SayHello");
}

#[test]
fn grpc_imports_need_a_base_url_and_good_files() {
    let e = parse(GREETER.as_bytes(), &Options::default()).unwrap_err();
    assert!(e.message.contains("base_url"), "{}", e.message);
    let e = parse(
        b"syntax = \"proto3\";\nmessage A { strin x = 1; }\n",
        &grpc_opts(),
    )
    .unwrap_err();
    assert!(!e.message.is_empty());
    let e = parse(
        b"syntax = \"proto3\";\nmessage A { string x = 1; }\n",
        &grpc_opts(),
    )
    .unwrap_err();
    assert!(e.message.contains("no service"), "{}", e.message);
    let e = parse(
        br#"{"grpc": {"files": [{"name": "a.proto"}]}}"#,
        &grpc_opts(),
    )
    .unwrap_err();
    assert!(e.message.contains("source"), "{}", e.message);
    // GraphQL SDL is not mistaken for a .proto file, nor the other way.
    assert!(!grpc::looks_like_proto("type Query { a: Int }"));
    assert!(!grpc::looks_like_proto("enum Color { RED }"));
    assert!(grpc::looks_like_proto("/* x */\n// y\npackage a.b;"));
    assert!(!graphql::looks_like_sdl(GREETER));
}
