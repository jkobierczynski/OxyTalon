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
