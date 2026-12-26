use super::*;

fn run(src: &str) -> Report {
    analyze(
        &Asset {
            url: "https://app.example.com/static/js/main.js",
            kind: AssetKind::Script,
            body: src.as_bytes(),
        },
        &Limits::default(),
    )
}

fn item<'a>(r: &'a Report, kind: ItemKind, value: &str) -> &'a Item {
    r.of(kind)
        .find(|i| i.value == value)
        .unwrap_or_else(|| panic!("no {kind:?} {value:?} in {:#?}", r.values(kind)))
}

fn has(r: &Report, kind: ItemKind, value: &str) -> bool {
    r.of(kind).any(|i| i.value == value)
}

fn hint<'a>(r: &'a Report, check: &str) -> Option<&'a Hint> {
    r.hints.iter().find(|h| h.check == check)
}

// ---- lexer ----

#[test]
fn the_lexer_tells_strings_regexes_templates_and_comments_apart() {
    let src = r##"var a = "x\"yA\x42", b = 'it\'s'; // c "not a string"
/* block "nope" */ var r = /ab+c\/d[/]/gi, d = x / 2 / y;
var t = `pre ${user.id} mid ${f(1)} ${`in${n}ner`} post`;
return /re/.test(s)"##;
    let lx = lex::lex(src, 1000);
    let strs: Vec<&str> = lx
        .tokens
        .iter()
        .filter(|t| t.kind == lex::Kind::Str)
        .map(|t| t.value.as_str())
        .collect();
    assert_eq!(strs, vec!["x\"yAB", "it's"]);
    let regexes: Vec<&str> = (0..lx.tokens.len())
        .filter(|&i| lx.tokens[i].kind == lex::Kind::Regex)
        .map(|i| lx.text(i))
        .collect();
    assert_eq!(regexes, vec![r"/ab+c\/d[/]/gi", "/re/"]);
    let tpl: Vec<&str> = lx
        .tokens
        .iter()
        .filter(|t| t.kind == lex::Kind::Template)
        .map(|t| t.value.as_str())
        .collect();
    assert_eq!(tpl[0], "pre {id} mid {} {} post");
    assert!(tpl.contains(&"in{n}ner"));
    assert_eq!(lx.comments.len(), 2);
}

#[test]
fn the_lexer_never_fails_and_respects_its_budget() {
    for junk in [
        "\"unterminated",
        "`${",
        "/[",
        "\u{1F600} é ü",
        "a/**",
        "\\u{zz}'",
    ] {
        let _ = lex::lex(junk, 100);
    }
    let big = "a+".repeat(1000);
    let lx = lex::lex(&big, 50);
    assert!(lx.truncated);
    assert!(lx.tokens.len() <= 50);
}

// ---- endpoints ----

#[test]
fn request_calls_give_endpoints_methods_and_parameters() {
    let src = r##"
fetch("/api/v1/users?page=1&sort=name");
fetch(`/api/v1/users/${user.id}/posts`, { method: "POST", body: JSON.stringify({ title: t, content: { text: x } }) });
axios.post("/api/login", { username: u, password: p });
axios.get("/api/search", { params: { q: q, limit: 10 } });
this.http.delete(base + "/api/items/" + item.id);
$.ajax({ url: "/legacy/save.php", type: "post", data: { csrf: tok } });
var xhr = new XMLHttpRequest(); xhr.open("PUT", "/api/profile");
new WebSocket("wss://ws.example.com/live");
navigator.sendBeacon("/collect", data);
"##;
    let r = run(src);
    assert_eq!(
        item(&r, ItemKind::Endpoint, "/api/v1/users?page=1&sort=name").extra["method"],
        "GET"
    );
    assert_eq!(
        item(&r, ItemKind::Endpoint, "/api/v1/users/{id}/posts").extra["method"],
        "POST"
    );
    assert_eq!(
        item(&r, ItemKind::Endpoint, "/api/login").extra["method"],
        "POST"
    );
    assert_eq!(
        item(&r, ItemKind::Endpoint, "/api/search").extra["call"],
        "axios.get"
    );
    assert_eq!(
        item(&r, ItemKind::Endpoint, "/api/items/{id}").extra["method"],
        "DELETE"
    );
    assert_eq!(
        item(&r, ItemKind::Endpoint, "/legacy/save.php").extra["method"],
        "POST"
    );
    assert_eq!(
        item(&r, ItemKind::Endpoint, "/api/profile").extra["method"],
        "PUT"
    );
    assert_eq!(
        item(&r, ItemKind::Endpoint, "wss://ws.example.com/live").extra["websocket"],
        true
    );
    assert_eq!(
        item(&r, ItemKind::Endpoint, "/collect").extra["method"],
        "POST"
    );
    for p in [
        "page", "sort", "title", "content", "text", "username", "password", "q", "limit", "csrf",
    ] {
        assert!(
            has(&r, ItemKind::Param, p),
            "param {p}: {:?}",
            r.values(ItemKind::Param)
        );
    }
    assert_eq!(item(&r, ItemKind::Param, "q").extra["from"], "query");
    assert_eq!(item(&r, ItemKind::Param, "username").extra["from"], "body");
    // Config keys are not parameters.
    for not in ["method", "params", "url", "type", "data"] {
        assert!(!has(&r, ItemKind::Param, not), "{not} is a config key");
    }
    assert!(has(&r, ItemKind::Host, "ws.example.com"));
}

#[test]
fn literals_and_concatenations_that_look_like_routes_are_endpoints() {
    let r = run(r##"
const routes = [{ path: "/admin/users" }, { path: "/account/settings" }];
var u = "https://api.example.com/v2/orders";
var rel = "api/internal/report";
var page = "search.php?q=";
var x = API_BASE + "/reports/" + id + "/export";
"##);
    for e in [
        "/admin/users",
        "/account/settings",
        "https://api.example.com/v2/orders",
        "api/internal/report",
        "search.php?q=",
        "/reports/{id}/export",
    ] {
        assert!(
            has(&r, ItemKind::Endpoint, e),
            "{e}: {:?}",
            r.values(ItemKind::Endpoint)
        );
    }
    assert!(has(&r, ItemKind::Host, "api.example.com"));
}

#[test]
fn ordinary_strings_are_not_endpoints() {
    let r = run(r##"
var a = "text/html", b = "application/vnd.api+json", c = "12/31/2024", d = "/";
var e = "</div>", f = "a/b", g = "use strict", h = "/static/logo.png", i = "/fonts/x.woff2";
var j = "Hello world/goodbye", k = "/^\\d+$/", l = cache.get("user");
var m = "react-dom.production.min.js";
"##);
    assert!(
        r.values(ItemKind::Endpoint).is_empty(),
        "{:?}",
        r.values(ItemKind::Endpoint)
    );
}

#[test]
fn module_names_of_a_bundle_are_not_endpoints() {
    let r = run(r##"
var m = {"./src/api/client.js": (e, t, n) => { n("./src/ui/toast.ts"); fetch("./data/items.json"); }};
"##);
    assert_eq!(r.values(ItemKind::Endpoint), ["./data/items.json"]);
}

#[test]
fn urls_in_comments_are_found_and_marked() {
    let r = run("// TODO move to http://dev.internal.corp:8080/api/debug\nvar a = 1;");
    let e = item(
        &r,
        ItemKind::Endpoint,
        "http://dev.internal.corp:8080/api/debug",
    );
    assert_eq!(e.extra["in_comment"], true);
    assert_eq!(
        item(&r, ItemKind::Host, "dev.internal.corp").extra["internal"],
        true
    );
    assert!(hint(&r, "jsminer/internal-host").is_some());
}

#[test]
fn hosts_private_ips_and_storage_buckets() {
    let r = run(
        r##"var a = "10.1.2.3", b = "https://my-bucket.s3.amazonaws.com/x.json", c = "cdn.example.com", d = "user.name";"##,
    );
    assert_eq!(item(&r, ItemKind::Host, "10.1.2.3").extra["internal"], true);
    assert_eq!(
        item(&r, ItemKind::Host, "my-bucket.s3.amazonaws.com").extra["storage"],
        true
    );
    assert!(hint(&r, "jsminer/cloud-storage").is_some());
    assert!(has(&r, ItemKind::Host, "cdn.example.com"));
    assert!(!has(&r, ItemKind::Host, "user.name"));
}

#[test]
fn parameters_the_page_reads_and_form_fields() {
    let r = run(r##"
const p = new URLSearchParams(window.location.search);
const next = p.get("next");
const id = new URLSearchParams(location.search).get("id");
const fd = new FormData(); fd.append("avatar", file); fd.append("csrf_token", t);
el.append(node);
"##);
    for n in ["next", "id", "avatar", "csrf_token"] {
        assert!(
            has(&r, ItemKind::Param, n),
            "{n}: {:?}",
            r.values(ItemKind::Param)
        );
    }
    assert_eq!(item(&r, ItemKind::Param, "next").extra["from"], "url-read");
}

#[test]
fn graphql_operations_and_variables() {
    let r = run(r##"
const Q = gql`query GetUser($id: ID!, $withPosts: Boolean) { user(id: $id) { name } }`;
const M = "mutation { deleteUser(id: 1) { ok } }";
const text = "query string too long";
"##);
    let q = item(&r, ItemKind::Graphql, "query GetUser");
    assert_eq!(q.extra["variables"], serde_json::json!(["id", "withPosts"]));
    assert!(has(&r, ItemKind::Graphql, "mutation {deleteUser}"));
    assert!(has(&r, ItemKind::Param, "withPosts"));
    assert_eq!(r.of(ItemKind::Graphql).count(), 2);
}

// ---- secrets ----

#[test]
fn js_specific_secrets_are_found_with_their_kind() {
    // Assembled at run time so push protection does not take them for
    // real credentials.
    let sendgrid = format!("SG.{}.{}", "a".repeat(22), "b".repeat(43));
    let hook = format!(
        "https://hooks.{}.com/services/T0ABCDEFG/B0ABCDEFG/{}",
        "slack", "abcdefghijklmnopqrstuvwx"
    );
    let src = format!(
        r##"
Sentry.init({{ dsn: "https://0123456789abcdef0123456789abcdef@o12345.ingest.sentry.io/678" }});
var hook = "{hook}";
var sg = "{sendgrid}";
headers["Authorization"] = "Bearer abcdef0123456789ABCDEF.xyz";
const config = {{ clientSecret: "f9A3kQ7zL2pX8vB1nM4c" }};
"##
    );
    let r = run(&src);
    let kinds: Vec<&str> = r
        .of(ItemKind::Secret)
        .map(|i| i.extra["secret"].as_str().unwrap())
        .collect();
    for k in [
        "sentry-dsn",
        "slack-webhook",
        "sendgrid-api-key",
        "bearer-token",
        "hardcoded-credential",
    ] {
        assert!(kinds.contains(&k), "{k}: {kinds:?}");
    }
    assert_eq!(
        hint(&r, "jsminer/secret/slack-webhook").unwrap().severity,
        Severity::High
    );
    assert_eq!(
        hint(&r, "jsminer/secret/sentry-dsn").unwrap().severity,
        Severity::Info
    );
    // Values are kept whole; redaction is the engine's job.
    assert!(has(&r, ItemKind::Secret, &sendgrid));
}

#[test]
fn credential_names_with_placeholder_or_descriptive_values_stay_quiet() {
    let r = run(r##"
var a = { password: "your-password-here", apiKey: "process.env.API_KEY_VALUE" };
var b = { tokenType: "Bearer_access_token_x", passwordField: "#password-input-xx" };
var c = { secret: "password-reset-form" };
var token = localStorage.getItem("token");
"##);
    assert!(
        r.values(ItemKind::Secret).is_empty(),
        "{:?}",
        r.values(ItemKind::Secret)
    );
}

#[test]
fn firebase_configurations_are_listed() {
    let r = run(
        r##"firebase.initializeApp({ apiKey: "AIzaSyA1234567890abcdefghijklmnopqrstuv", authDomain: "demo.firebaseapp.com", projectId: "demo-app", databaseURL: "https://demo-app.firebaseio.com" });"##,
    );
    let s = r
        .of(ItemKind::Secret)
        .find(|i| i.extra["secret"] == "firebase-config")
        .expect("firebase");
    assert_eq!(s.extra["project"], "demo-app");
    assert_eq!(
        hint(&r, "jsminer/secret/firebase-config").unwrap().severity,
        Severity::Info
    );
}

// ---- weaknesses ----

#[test]
fn a_url_source_reaching_an_html_sink_is_dom_xss() {
    let r = run(r##"
document.getElementById("out").innerHTML = "Hello " + decodeURIComponent(location.hash.slice(1));
var name = location.search.split("=")[1];
$("#greet").html("<b>" + name + "</b>");
document.write(document.referrer);
"##);
    let h: Vec<&Hint> = r
        .hints
        .iter()
        .filter(|h| h.check == "jsminer/dom-xss")
        .collect();
    assert_eq!(h.len(), 3, "{h:#?}");
    assert!(
        h.iter()
            .any(|h| h.detail.contains("location.hash") && h.detail.contains("innerHTML"))
    );
    assert!(
        h.iter()
            .any(|h| h.detail.contains("name (from a URL source)"))
    );
}

#[test]
fn sinks_fed_constants_or_sanitized_values_raise_nothing() {
    let r = run(r##"
el.innerHTML = "<b>static</b>";
el.innerHTML = DOMPurify.sanitize(location.hash);
el.textContent = location.hash;
setTimeout(function () { go(); }, 10);
setTimeout(go, 10);
const v = map.get("x"); v.html();
el.append(child);
"##);
    assert!(hint(&r, "jsminer/dom-xss").is_none(), "{:#?}", r.hints);
    // The sanitized one is listed, marked.
    let w: Vec<&Item> = r.of(ItemKind::Weakness).collect();
    assert_eq!(w.len(), 1, "{w:#?}");
    assert_eq!(w[0].extra["sanitized"], true);
}

#[test]
fn a_sink_fed_a_variable_is_listed_without_a_finding() {
    let r = run("el.innerHTML = data.body;\neval(code);\nsetTimeout(\"run(\" + n + \")\", 5);");
    assert_eq!(
        r.of(ItemKind::Weakness).count(),
        3,
        "{:#?}",
        r.values(ItemKind::Weakness)
    );
    assert!(hint(&r, "jsminer/dom-xss").is_none());
}

#[test]
fn client_side_redirects_from_the_url() {
    let r = run(
        "var next = new URLSearchParams(location.search).get('next');\nlocation.href = location.hash.substr(1);",
    );
    assert!(
        hint(&r, "jsminer/open-redirect").is_some(),
        "{:#?}",
        r.hints
    );
}

#[test]
fn message_handlers_without_an_origin_check() {
    let r = run(r##"
window.addEventListener("message", function (e) { document.body.innerHTML = e.data; });
window.addEventListener("message", (e) => { if (e.origin !== "https://app.example.com") return; run(e.data); });
window.addEventListener("message", handler);
parent.postMessage({ token: t }, "*");
"##);
    let h: Vec<&Hint> = r
        .hints
        .iter()
        .filter(|h| h.check == "jsminer/postmessage-origin")
        .collect();
    assert_eq!(h.len(), 1, "{:#?}", r.hints);
    assert!(
        r.of(ItemKind::Weakness)
            .any(|i| i.extra["weakness"] == "postmessage-wildcard")
    );
    assert!(
        r.of(ItemKind::Weakness)
            .any(|i| i.extra["weakness"] == "message-handler")
    );
}

#[test]
fn tokens_in_web_storage() {
    let r = run(r##"
localStorage.setItem("access_token", res.token);
sessionStorage["jwt"] = t;
localStorage.theme = "dark";
localStorage.setItem("lang", "en");
"##);
    let h: Vec<&Hint> = r
        .hints
        .iter()
        .filter(|h| h.check == "jsminer/token-storage")
        .collect();
    assert_eq!(h.len(), 2, "{h:#?}");
}

#[test]
fn prototype_pollution_shapes_and_debug_flags() {
    let r = run(r##"
function merge(a, b) { for (var k in b) { if (k === "__proto__") continue; a[k] = b[k]; } }
var o = { __proto__: null };
target["__proto__"][key] = value;
var cfg = { debug: true, verbose: true }; var isDev = !0;
"##);
    let kinds: Vec<&str> = r
        .of(ItemKind::Weakness)
        .map(|i| i.extra["weakness"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == "prototype-pollution-shape")
            .count(),
        1,
        "{kinds:?}"
    );
    assert_eq!(
        kinds.iter().filter(|k| **k == "debug-flag").count(),
        2,
        "{kinds:?}"
    );
}

// ---- source maps ----

#[test]
fn source_map_references_resolve_against_the_script() {
    let r = run("console.log(1);\n//# sourceMappingURL=main.js.map");
    assert_eq!(
        r.map_url.as_deref(),
        Some("https://app.example.com/static/js/main.js.map")
    );
    assert!(has(
        &r,
        ItemKind::Sourcemap,
        "https://app.example.com/static/js/main.js.map"
    ));
    let r = run("x()\n/*# sourceMappingURL=../maps/a.map */");
    assert_eq!(
        r.map_url.as_deref(),
        Some("https://app.example.com/static/maps/a.map")
    );
}

#[test]
fn inline_source_maps_are_decoded() {
    use base64::Engine as _;
    let map = r##"{"version":3,"sources":["src/a.ts"],"mappings":"AAAA"}"##;
    let b64 = base64::engine::general_purpose::STANDARD.encode(map);
    let r = run(&format!(
        "x();\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{b64}"
    ));
    assert_eq!(r.inline_map.as_deref(), Some(map.as_bytes()));
    assert!(r.map_url.is_none());
}

#[test]
fn maps_list_application_sources_and_hand_back_their_content() {
    let map = serde_json::json!({
        "version": 3,
        "file": "main.js",
        "sourceRoot": "",
        "sources": ["webpack:///./src/api/client.ts", "webpack:///./node_modules/react/index.js", "webpack:///webpack/bootstrap"],
        "sourcesContent": ["// admin only\nexport const getUsers = () => fetch('/api/admin/users');", "module.exports = 1", null],
        "names": [],
        "mappings": "AAAA,SAASA;AACA"
    })
    .to_string();
    let r = analyze(
        &Asset {
            url: "https://app.example.com/main.js.map",
            kind: AssetKind::Map,
            body: map.as_bytes(),
        },
        &Limits::default(),
    );
    assert_eq!(
        r.values(ItemKind::Sourcemap),
        vec!["webpack:///./src/api/client.ts"]
    );
    assert_eq!(r.sources.len(), 1);
    let h = hint(&r, "jsminer/source-map-exposed").unwrap();
    assert_eq!(h.severity, Severity::Medium);
    // The original file is analysed as its own asset.
    let src = &r.sources[0];
    let r2 = analyze(
        &Asset {
            url: &src.path,
            kind: AssetKind::Source,
            body: src.content.as_bytes(),
        },
        &Limits::default(),
    );
    assert!(has(&r2, ItemKind::Endpoint, "/api/admin/users"));
}

#[test]
fn vlq_and_mapping_lookup() {
    assert_eq!(sourcemap::vlq("AAAA"), Some(vec![0, 0, 0, 0]));
    assert_eq!(sourcemap::vlq("SAASA"), Some(vec![9, 0, 0, 9, 0]));
    assert_eq!(sourcemap::vlq("D"), Some(vec![-1]));
    assert_eq!(sourcemap::vlq("2H"), Some(vec![123]));
    assert_eq!(sourcemap::vlq("!"), None);
    let map = parse_map(r##"{"version":3,"sources":["a.ts","b.ts"],"mappings":"AAAA,UACE;ACAA"}"##)
        .unwrap();
    assert_eq!(map.lookup(0, 0), Some(("a.ts".into(), 0, 0)));
    assert_eq!(map.lookup(0, 12), Some(("a.ts".into(), 1, 2)));
    assert_eq!(map.lookup(1, 0), Some(("b.ts".into(), 1, 2)));
    assert!(parse_map("{\"version\":2,\"sources\":[\"a\"],\"mappings\":\"\"}").is_err());
    assert!(parse_map("not json").is_err());
}

#[test]
fn index_maps_with_sections_are_flattened() {
    let map = parse_map(r##")]}'
{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["one.js"],"sourcesContent":["a()"],"mappings":"AAAA"}},{"offset":{"line":9,"column":0},"map":{"version":3,"sources":["two.js"],"mappings":"AAAA"}}]}"##).unwrap();
    assert_eq!(map.sources, vec!["one.js", "two.js"]);
    assert_eq!(map.sources_content, vec![Some("a()".into()), None]);
}

#[test]
fn url_resolution() {
    let b = "https://h.example/a/b/c.js?v=1";
    assert_eq!(resolve_url(b, "c.js.map"), "https://h.example/a/b/c.js.map");
    assert_eq!(resolve_url(b, "../d.map"), "https://h.example/a/d.map");
    assert_eq!(resolve_url(b, "/e.map"), "https://h.example/e.map");
    assert_eq!(
        resolve_url(b, "//cdn.example/f.map"),
        "https://cdn.example/f.map"
    );
    assert_eq!(
        resolve_url(b, "https://x.example/g.map"),
        "https://x.example/g.map"
    );
    assert_eq!(resolve_url("", "rel.map"), "rel.map");
    assert_eq!(
        sourcemap::guess_map_url(b).as_deref(),
        Some("https://h.example/a/b/c.js.map")
    );
    assert_eq!(
        sourcemap::map_from_header(b, "/maps/c.map").as_deref(),
        Some("https://h.example/maps/c.map")
    );
}

// ---- pages, classification, bounds ----

#[test]
fn inline_scripts_of_a_page_with_positions_in_the_page() {
    let html = "<html>\n<script src=\"/a.js\"></script>\n<script type=\"application/ld+json\">{\"url\":\"/ld\"}</script>\n<SCRIPT>\nfetch('/api/inline')\n</SCRIPT></html>";
    let r = analyze(
        &Asset {
            url: "https://app.example.com/",
            kind: AssetKind::Inline,
            body: html.as_bytes(),
        },
        &Limits::default(),
    );
    assert_eq!(r.values(ItemKind::Endpoint), vec!["/api/inline"]);
    let e = item(&r, ItemKind::Endpoint, "/api/inline");
    assert_eq!((e.line, e.col), (5, 7));
    assert!(e.snippet.contains("fetch('/api/inline')"));
}

#[test]
fn assets_are_classified() {
    assert_eq!(
        classify("application/javascript; charset=utf-8", "/a.js", b""),
        Some(AssetKind::Script)
    );
    assert_eq!(
        classify("", "/static/app.mjs?v=2", b"x"),
        Some(AssetKind::Script)
    );
    assert_eq!(
        classify("text/html", "/", b"<html>"),
        Some(AssetKind::Inline)
    );
    let map = br##"{"version":3,"sources":["a"],"mappings":"AAAA"}"##;
    assert_eq!(
        classify("application/json", "/main.js.map", map),
        Some(AssetKind::Map)
    );
    assert_eq!(classify("application/octet-stream", "/x", map), None);
    assert_eq!(
        classify("application/json", "/api/data", br##"{"a":1}"##),
        None
    );
    assert_eq!(classify("image/png", "/a.js", b""), None);
}

#[test]
fn limits_cut_the_analysis_and_say_so() {
    let src = (0..500)
        .map(|i| format!("fetch('/api/e{i}');\n"))
        .collect::<String>();
    let r = analyze(
        &Asset {
            url: "",
            kind: AssetKind::Script,
            body: src.as_bytes(),
        },
        &Limits {
            max_bytes: usize::MAX,
            max_items: 100,
            max_tokens: usize::MAX,
        },
    );
    assert_eq!(r.items.len(), 100);
    assert!(r.truncated);
    let r = analyze(
        &Asset {
            url: "",
            kind: AssetKind::Script,
            body: src.as_bytes(),
        },
        &Limits {
            max_bytes: 1000,
            max_items: 1000,
            max_tokens: usize::MAX,
        },
    );
    assert!(r.truncated && r.analysed == 1000);
    assert!(r.notes[0].contains("1000"));
}

#[test]
fn positions_are_lines_and_columns() {
    let r = run("var a = 1;\n  fetch('/api/x');");
    let e = item(&r, ItemKind::Endpoint, "/api/x");
    assert_eq!((e.line, e.col), (2, 9));
}

// ---- chunks ----

fn chunk_values(r: &Report) -> Vec<&str> {
    let mut v = r.values(ItemKind::Chunk);
    v.sort_unstable();
    v
}

#[test]
fn a_webpack_runtime_names_every_chunk() {
    let r = run(r#"(()=>{var e={},t={};function r(o){return t[o].exports}
r.m=e;r.f={};r.e=e=>Promise.all(Object.keys(r.f).reduce((t,n)=>(r.f[n](e,t),t),[]));
r.u=e=>"js/"+({12:"admin",34:"billing"}[e]||e)+"."+{12:"a1b2c3",34:"d4e5f6",56:"0a0b0c"}[e]+".chunk.js";
r.p="/assets/";r.e(12).then(r.bind(r,7))})();"#);
    assert_eq!(
        chunk_values(&r),
        [
            "https://app.example.com/assets/js/56.0a0b0c.chunk.js",
            "https://app.example.com/assets/js/admin.a1b2c3.chunk.js",
            "https://app.example.com/assets/js/billing.d4e5f6.chunk.js",
        ]
    );
    assert!(r.chunk_ids.iter().any(|i| i == "12"), "{:?}", r.chunk_ids);
    let c = item(
        &r,
        ItemKind::Chunk,
        "https://app.example.com/assets/js/admin.a1b2c3.chunk.js",
    );
    assert_eq!(c.extra["from"], "webpack");
    assert_eq!(c.extra["id"], "12");
}

#[test]
fn a_file_name_without_ids_stays_open_and_is_filled_later() {
    let r = run(r#"var r={};r.u=e=>"js/"+e+".js";r.p="/";r.e=x=>x;"#);
    let open = "https://app.example.com/js/{id}.js";
    assert_eq!(chunk_values(&r), [open]);
    assert_eq!(item(&r, ItemKind::Chunk, open).extra["open"], true);
    assert_eq!(chunks::fill(open, "41"), "https://app.example.com/js/41.js");
}

#[test]
fn imports_preloads_and_workers_name_scripts() {
    let r = run(r#"import{a}from"./vendor-1a2b.js";
const go=()=>import("./Admin-9f8e.js");
new Worker("/work/pdf.worker.js");navigator.serviceWorker.register("/sw.js");"#);
    for u in [
        "https://app.example.com/static/js/vendor-1a2b.js",
        "https://app.example.com/static/js/Admin-9f8e.js",
        "https://app.example.com/work/pdf.worker.js",
        "https://app.example.com/sw.js",
    ] {
        assert!(has(&r, ItemKind::Chunk, u), "{u}: {:?}", chunk_values(&r));
    }
}

#[test]
fn ordinary_code_names_no_chunks() {
    // A package name, a style sheet, a function that only looks like a
    // file name's, and text about scripts.
    let r = run(r#"import x from "react";import "./theme.css";
var u=e=>"/users/"+e+".json";log("see main.js for more");
var o={u:e=>"js/"+e};fetch("/api/list.json");"#);
    assert_eq!(chunk_values(&r), Vec::<&str>::new());
}

#[test]
fn a_file_name_function_with_very_many_ids_ends() {
    let many: String = (0..30_000).map(|i| format!("{i}:\"h{i}\",")).collect();
    let r = run(&format!(
        "var r={{}};r.u=e=>e+\".\"+{{{many}}}[e]+\".js\";r.p=\"/\";"
    ));
    assert!(r.items.len() <= Limits::default().max_items);
}

#[test]
fn a_deeply_nested_file_name_function_ends() {
    let deep = format!(
        "r.u=e=>{}e{}+\".js\"",
        "(".repeat(50_000),
        ")".repeat(50_000)
    );
    run(&deep);
}

#[test]
fn a_minified_bundle_is_mined() {
    let src = r##"!function(e){var t={};function n(r){if(t[r])return t[r].exports}n.p="/static/";e.exports=function(){return fetch(n.p+"api/v3/config",{method:"GET",headers:{"X-Api-Version":"3"}})}}([function(e,t){var o="https://graph.example.com/graphql";e.exports={q:"query Me { me { id } }",ep:o,dbg:!0,a:function(x){return x/2/3}}}]);//# sourceMappingURL=bundle.js.map"##;
    let r = run(src);
    assert!(
        has(&r, ItemKind::Endpoint, "https://graph.example.com/graphql"),
        "{:?}",
        r.values(ItemKind::Endpoint)
    );
    assert!(has(&r, ItemKind::Graphql, "query Me"));
    assert!(
        r.map_url
            .as_deref()
            .is_some_and(|u| u.ends_with("/static/js/bundle.js.map"))
    );
}

/// Run on a real script and print what comes out:
/// `OXYTALON_JS_FILE=bundle.js cargo test -p oxytalon-jsminer real_file -- --ignored --nocapture`.
#[test]
#[ignore]
fn real_file() {
    let path = std::env::var("OXYTALON_JS_FILE").expect("OXYTALON_JS_FILE");
    let body = std::fs::read(&path).expect("read");
    let kind = if path.ends_with(".map") {
        AssetKind::Map
    } else {
        AssetKind::Script
    };
    let t = std::time::Instant::now();
    let r = analyze(
        &Asset {
            url: "https://app.example.com/static/app.js",
            kind,
            body: &body,
        },
        &Limits::default(),
    );
    println!(
        "{} bytes in {:?}, truncated {}",
        body.len(),
        t.elapsed(),
        r.truncated
    );
    for k in ItemKind::ALL {
        let v = r.values(k);
        println!("{}: {} {:?}", k.as_str(), v.len(), &v[..v.len().min(15)]);
    }
    for h in &r.hints {
        println!(
            "hint {} {:?} {}",
            h.check,
            h.severity,
            crate::cut(&h.value, 100)
        );
    }
}

/// Every chunk of one file, one per line (`OXYTALON_JS_FILE`,
/// `OXYTALON_JS_URL`).
#[test]
#[ignore = "reads a file of your own"]
fn real_chunks() {
    let body = std::fs::read(std::env::var("OXYTALON_JS_FILE").unwrap()).unwrap();
    let url = std::env::var("OXYTALON_JS_URL").unwrap();
    let kind = match url.ends_with(".js") {
        true => AssetKind::Script,
        false => AssetKind::Inline,
    };
    let r = analyze(
        &Asset {
            url: &url,
            kind,
            body: &body,
        },
        &Limits::default(),
    );
    for i in r.of(ItemKind::Chunk) {
        println!(
            "CHUNK {} {}",
            i.value,
            serde_json::Value::Object(i.extra.clone())
        );
    }
    println!("IDS {:?}", r.chunk_ids);
}
