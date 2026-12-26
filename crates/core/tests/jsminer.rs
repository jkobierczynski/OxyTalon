//! JS Miner in the engine: scripts, inline scripts and source maps the
//! browser fetched are analysed once per distinct text, their items stored,
//! their hints raised as findings (values redacted), their parameter names
//! learned for Param Miner. In scope and proxied traffic only; the module
//! switch stops it. Nothing is sent: a referenced map waits for traffic.

use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::{Engine, FindingFilter, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::{JsAssetQuery, JsItemQuery, MinerWordQuery, Store};

fn flow(host: &str, target: &str, ct: &str, body: &str) -> NewFlow {
    NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: host.into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: target.into(),
        request: CapturedMessage {
            head: format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(200),
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
    e.new_engagement(&me(), "acme", scope).unwrap();
    e
}

fn me() -> Origin {
    Origin::User("t".into())
}

const JS: &str = "application/javascript";

/// Assembled at run time so push protection does not take it for a real
/// credential.
fn webhook() -> String {
    format!(
        "https://hooks.{}.com/services/T0ABCDEFG/B0ABCDEFG/{}",
        "slack", "abcdefghijklmnopqrstuvwx"
    )
}

fn bundle() -> String {
    format!(
        r#"function load(id) {{
  return fetch("/api/v1/users?id=" + id + "&expand=roles", {{ method: "POST" }});
}}
var hook = "{}";
document.getElementById("out").innerHTML = location.hash;
//# sourceMappingURL=app.js.map
"#,
        webhook()
    )
}

const MAP: &str = r#"{"version":3,"file":"app.js","sources":["webpack:///src/admin.js"],
"sourcesContent":["// TODO remove before release\nfetch('/internal/admin/reset?token=' + t);\n"],
"names":[],"mappings":"AAAA"}"#;

fn assets(e: &Engine, kind: &str) -> Vec<oxytalon_store::JsAsset> {
    e.js_assets(&JsAssetQuery {
        kind: Some(kind),
        limit: 100,
        ..Default::default()
    })
    .unwrap()
}

fn values(e: &Engine, kind: &str) -> Vec<String> {
    e.js_items(&JsItemQuery {
        kind: Some(kind),
        limit: 1000,
        ..Default::default()
    })
    .unwrap()
    .into_iter()
    .map(|i| i.value)
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scripts_maps_and_inline_scripts_are_mined_once_each() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let first = e
        .record_flow(flow("www.acme.test", "/static/app.js", JS, &bundle()))
        .unwrap()
        .0;
    // The same bytes again (another path): linked, not analysed again.
    let again = e
        .record_flow(flow("cdn.acme.test", "/v2/app.js", JS, &bundle()))
        .unwrap()
        .0;
    // An HTML page with an inline script, and one without any.
    e.record_flow(flow(
        "www.acme.test",
        "/",
        "text/html",
        r#"<html><script>fetch("/api/v1/session")</script><script src="/static/app.js"></script></html>"#,
    ))
    .unwrap();
    e.record_flow(flow("www.acme.test", "/plain", "text/html", "<p>hi</p>"))
        .unwrap();
    // Out of scope, and the tools' own traffic: never read.
    e.record_flow(flow("other.test", "/x.js", JS, r#"fetch("/api/outside")"#))
        .unwrap();
    let mut probe = flow("www.acme.test", "/probe.js", JS, r#"fetch("/api/probe")"#);
    probe.origin = Origin::Agent("a".into());
    e.record_flow(probe).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);

    let scripts = assets(&e, "script");
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    let s = &scripts[0];
    assert_eq!(s.url, "https://www.acme.test/static/app.js");
    assert_eq!(
        (s.flows, s.first_flow, s.last_flow),
        (2, Some(first), Some(again))
    );
    assert_eq!(
        s.map_url.as_deref(),
        Some("https://www.acme.test/static/app.js.map")
    );
    assert_eq!(s.map_state, "referenced");
    let (got, flows) = e.js_asset(&s.hash[..10], 10).unwrap();
    assert_eq!(got.hash, s.hash);
    assert_eq!(flows, [again, first]);

    let endpoints = values(&e, "endpoint");
    assert!(
        endpoints.iter().any(|v| v.starts_with("/api/v1/users")),
        "{endpoints:?}"
    );
    assert!(
        endpoints.iter().any(|v| v == "/api/v1/session"),
        "{endpoints:?}"
    );
    assert!(
        !endpoints
            .iter()
            .any(|v| v.contains("outside") || v.contains("probe"))
    );
    let params = values(&e, "param");
    for p in ["id", "expand"] {
        assert!(params.contains(&p.to_string()), "{p}: {params:?}");
    }
    // Secrets are kept whole in the store...
    assert!(
        values(&e, "secret").contains(&webhook()),
        "{:?}",
        values(&e, "secret")
    );
    assert_eq!(assets(&e, "inline").len(), 1);

    // ...and redacted in findings, which carry the source `jsminer`.
    let found = e
        .findings(&FindingFilter {
            source: Some("jsminer".into()),
            ..Default::default()
        })
        .unwrap();
    let checks: Vec<&str> = found.iter().map(|f| f.check_id.as_str()).collect();
    for c in ["jsminer/dom-xss", "jsminer/secret/slack-webhook"] {
        assert!(checks.contains(&c), "{c}: {checks:?}");
    }
    for f in &found {
        let text = format!("{} {} {}", f.description, f.evidence.excerpt, f.title);
        assert!(!text.contains(&webhook()), "{text}");
    }
    let xss = found
        .iter()
        .find(|f| f.check_id == "jsminer/dom-xss")
        .unwrap();
    assert_eq!(xss.taxonomy.cwe, Some(79));
    assert_eq!(xss.path, "/static/app.js");

    // Param Miner learns the names (Discovery is on in a fresh store).
    let words = e
        .miner_words(&MinerWordQuery {
            kind: Some("param"),
            hosts: &["www.acme.test".to_string()],
            limit: 1000,
        })
        .unwrap();
    assert!(words.iter().any(|w| w.name == "expand"), "{words:?}");

    // The map shows up in traffic: the script is marked captured, and the
    // map's application source is analysed as an asset of its own.
    e.record_flow(flow(
        "www.acme.test",
        "/static/app.js.map",
        "application/json",
        MAP,
    ))
    .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert_eq!(assets(&e, "script")[0].map_state, "captured");
    let maps = assets(&e, "map");
    assert_eq!(maps.len(), 1);
    let sources = e
        .js_assets(&JsAssetQuery {
            parent: Some(&maps[0].hash),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(sources.len(), 1, "{sources:?}");
    assert_eq!(sources[0].kind, "source");
    assert_eq!(sources[0].url, "webpack:///src/admin.js");
    assert!(
        values(&e, "endpoint")
            .iter()
            .any(|v| v.starts_with("/internal/admin/reset")),
        "{:?}",
        values(&e, "endpoint")
    );
    let exposed = e
        .findings(&FindingFilter {
            check_id: Some("jsminer/source-map-exposed".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(exposed.len(), 1);

    // A rescan changes nothing: every hash is known.
    let before = e
        .js_assets(&JsAssetQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    e.rescan_passive(&me(), 1000, true).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let after = e
        .js_assets(&JsAssetQuery {
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(after.iter().find(|a| a.kind == "script").unwrap().flows, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_module_switch_stops_js_miner() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.set_module_enabled(&me(), "jsminer", false).unwrap();
    e.record_flow(flow("www.acme.test", "/app.js", JS, &bundle()))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    let err = e
        .js_assets(&JsAssetQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(err.code, oxytalon_model::ErrorCode::PermissionDenied);
    e.set_module_enabled(&me(), "jsminer", true).unwrap();
    assert!(assets(&e, "script").is_empty());
    // Turned back on, a rescan picks up what was recorded meanwhile.
    e.rescan_passive(&me(), 1000, true).unwrap();
    assert!(e.passive_idle(Duration::from_secs(10)).await);
    assert_eq!(assets(&e, "script").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_read_api_lists_shows_and_analyses() {
    use oxytalon_core::jsminer::{
        JsAnalyzeReq, JsAssetReq, JsAssetsReq, JsBeautifyReq, JsItemsReq,
    };
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let js = e
        .record_flow(flow("www.acme.test", "/static/app.js", JS, &bundle()))
        .unwrap()
        .0;
    let page = e
        .record_flow(flow("www.acme.test", "/plain", "text/plain", "hello"))
        .unwrap()
        .0;
    assert!(e.passive_idle(Duration::from_secs(10)).await);

    // Lists, with totals.
    let v = e
        .js_assets_json(JsAssetsReq {
            kind: Some("script".into()),
            ..Default::default()
        })
        .unwrap();
    let list = v["assets"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert!(v["total_items"].as_i64().unwrap() > 0);
    let hash = list[0]["hash"].as_str().unwrap().to_string();

    // One asset by a prefix: its flow and counts per kind.
    let v = e
        .js_asset_json(JsAssetReq {
            hash: hash[..10].into(),
            flows: 0,
        })
        .unwrap();
    assert_eq!(v["asset"]["hash"], hash.as_str());
    assert_eq!(v["flows"], serde_json::json!([js]));
    assert!(v["items_by_kind"]["endpoint"].as_i64().unwrap() >= 1);
    assert!(v["items_by_kind"]["secret"].as_i64().unwrap() >= 1);

    // Items by kind, whole values (the secret too), and paging.
    let v = e
        .js_items_json(JsItemsReq {
            kind: Some("secret".into()),
            ..Default::default()
        })
        .unwrap();
    let secrets: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["value"].as_str().unwrap())
        .collect();
    assert!(secrets.contains(&webhook().as_str()), "{secrets:?}");
    let v = e
        .js_items_json(JsItemsReq {
            limit: 1,
            ..Default::default()
        })
        .unwrap();
    let after = v["next_after"].as_i64().expect("a next page");
    let v2 = e
        .js_items_json(JsItemsReq {
            limit: 1,
            after: Some(after),
            ..Default::default()
        })
        .unwrap();
    assert_ne!(v["items"][0]["id"], v2["items"][0]["id"]);

    // Bad kinds and states are refused by name.
    for bad in [
        e.js_items_json(JsItemsReq {
            kind: Some("nope".into()),
            ..Default::default()
        }),
        e.js_assets_json(JsAssetsReq {
            kind: Some("nope".into()),
            ..Default::default()
        }),
        e.js_assets_json(JsAssetsReq {
            map_state: Some("nope".into()),
            ..Default::default()
        }),
    ] {
        assert_eq!(
            bad.unwrap_err().code,
            oxytalon_model::ErrorCode::InvalidArgument
        );
    }

    // Analyse a stored flow: same report, says it is stored.
    let v = e
        .js_analyze_json(JsAnalyzeReq {
            flow: Some(js),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(v["kind"], "script");
    assert_eq!(v["url"], "https://www.acme.test/static/app.js");
    assert_eq!(v["stored"]["hash"], hash.as_str());
    assert_eq!(
        v["report"]["map_url"],
        "https://www.acme.test/static/app.js.map"
    );

    // Analyse text: nothing stored.
    let before = e.js_assets_json(JsAssetsReq::default()).unwrap()["total_assets"].clone();
    let v = e
        .js_analyze_json(JsAnalyzeReq {
            script: Some(r#"fetch("/api/v2/orders?page=" + p)"#.into()),
            ..Default::default()
        })
        .unwrap();
    let endpoints: Vec<&str> = v["report"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "endpoint")
        .map(|i| i["value"].as_str().unwrap())
        .collect();
    assert!(
        endpoints.iter().any(|e| e.starts_with("/api/v2/orders")),
        "{endpoints:?}"
    );
    assert!(v["stored"].is_null());
    assert_eq!(
        e.js_assets_json(JsAssetsReq::default()).unwrap()["total_assets"],
        before
    );

    // Not JavaScript: refused unless a kind is given; both or neither refused.
    let err = e
        .js_analyze_json(JsAnalyzeReq {
            flow: Some(page),
            ..Default::default()
        })
        .unwrap_err();
    assert_eq!(err.code, oxytalon_model::ErrorCode::InvalidArgument);
    e.js_analyze_json(JsAnalyzeReq {
        flow: Some(page),
        kind: Some("script".into()),
        ..Default::default()
    })
    .unwrap();
    for r in [
        JsAnalyzeReq::default(),
        JsAnalyzeReq {
            flow: Some(js),
            script: Some("x".into()),
            ..Default::default()
        },
    ] {
        assert_eq!(
            e.js_analyze_json(r).unwrap_err().code,
            oxytalon_model::ErrorCode::InvalidArgument
        );
    }

    // Laid out for reading: the flow's script, whole and a window of it.
    let b = e
        .js_beautify_json(JsBeautifyReq {
            flow: Some(js),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(b["url"], "https://www.acme.test/static/app.js");
    assert_eq!(b["next_line"], serde_json::Value::Null);
    let b = e
        .js_beautify_json(JsBeautifyReq {
            script: Some("function f(){a();b()}".into()),
            offset: 17,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(b["text"], "  b()\n}");
    for r in [
        JsBeautifyReq::default(),
        JsBeautifyReq {
            script: Some("x".into()),
            offset: 9,
            ..Default::default()
        },
        JsBeautifyReq {
            flow: Some(js),
            script: Some("x".into()),
            ..Default::default()
        },
    ] {
        assert_eq!(
            e.js_beautify_json(r).unwrap_err().code,
            oxytalon_model::ErrorCode::InvalidArgument
        );
    }

    // The module switch refuses every read.
    e.set_module_enabled(&me(), "jsminer", false).unwrap();
    assert_eq!(
        e.js_analyze_json(JsAnalyzeReq {
            script: Some("x".into()),
            ..Default::default()
        })
        .unwrap_err()
        .code,
        oxytalon_model::ErrorCode::PermissionDenied
    );
    assert_eq!(
        e.js_items_json(JsItemsReq::default()).unwrap_err().code,
        oxytalon_model::ErrorCode::PermissionDenied
    );
}

/// A webpack bundle of two modules.
const BUNDLE: &str = r#"(()=>{var e={384:(e,t,n)=>{n.d(t,{login:()=>r});const o=n(12);function r(e){a:for(;;){break a}return o.post("/login",{e:e})}},12(e,t){t.post=(e,t)=>fetch(e,t)}},t={};function n(r){var o=t[r];if(void 0!==o)return o.exports;var i=t[r]={exports:{}};return e[r](i,i.exports,n),i.exports}n.d=(e,t)=>{for(var r in t)n.o(t,r)&&Object.defineProperty(e,r,{get:t[r]})},n.o=(e,t)=>Object.prototype.hasOwnProperty.call(e,t);var r=n(384);r.login("me")})();"#;
/// A script of an obfuscator: its strings are base64 in a shuffled array.
const OBFUSCATED: &str = include_str!("../../jsminer/src/unpack/samples/v4-b64.js");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_is_taken_apart_for_reading() {
    use oxytalon_core::jsunpack::JsUnpackReq;
    use oxytalon_model::ErrorCode;

    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let id = |f| e.record_flow(f).unwrap().0;
    let js = id(flow("www.acme.test", "/static/app.js", JS, BUNDLE));
    let map = id(flow(
        "www.acme.test",
        "/static/app.js.map",
        "application/json",
        MAP,
    ));
    let page = format!("<html><script>{BUNDLE}</script></html>");
    let page = id(flow("www.acme.test", "/", "text/html", &page));
    // It is a way to look at a message: it needs no module.
    e.set_module_enabled(&me(), "jsminer", false).unwrap();
    let ask = |r: JsUnpackReq| e.js_unpack_json(r).unwrap();
    let of = |flow| JsUnpackReq {
        flow: Some(flow),
        ..Default::default()
    };

    let v = ask(of(js));
    assert_eq!(v["url"], "https://www.acme.test/static/app.js");
    assert_eq!(v["format"], "webpack");
    assert_eq!((&v["total_modules"], &v["decoded"]), (&3.into(), &0.into()));
    let m = &v["modules"][0];
    assert_eq!((&m["id"], &m["requires"][0]), (&"384".into(), &"12".into()));
    assert_eq!(m["exports"][0], "login");
    assert!(m["code"].is_null() && m["file"].is_null(), "{m}");

    // One at a time, with the code, as a client that saves them asks.
    let (mut skip, mut files) = (0, Vec::new());
    loop {
        let v = ask(JsUnpackReq {
            code: true,
            limit: 1,
            skip,
            ..of(js)
        });
        assert_eq!(v["modules"].as_array().unwrap().len(), 1);
        assert!(!v["modules"][0]["code"].as_str().unwrap().is_empty());
        files.push(v["modules"][0]["file"].as_str().unwrap().to_string());
        match v["next_skip"].as_u64() {
            Some(n) => skip = n as usize,
            None => break,
        }
    }
    assert_eq!(files, ["384.js", "12.js", "runtime.js"]);

    // Where a path is used, then that module's code, some lines of it.
    let v = ask(JsUnpackReq {
        contains: Some("/LOGIN".into()),
        ..of(page)
    });
    assert_eq!(v["matched_modules"], 1, "{v}");
    assert_eq!(v["modules"][0]["id"], "384");
    assert!(v["notes"].to_string().contains("inline scripts"), "{v}");
    let whole = ask(JsUnpackReq {
        module: Some("384".into()),
        ..of(js)
    });
    let text = whole["text"].as_str().unwrap();
    assert!(text.contains("require(12)") && text.contains("\"/login\""));
    assert!(whole["next_line"].is_null(), "{whole}");
    let part = ask(JsUnpackReq {
        module: Some("384".into()),
        from_line: 2,
        lines: 1,
        ..of(js)
    });
    assert_eq!(
        part["text"].as_str().unwrap().trim_end(),
        text.lines().nth(1).unwrap()
    );
    assert_eq!(part["next_line"], 3);

    // Obfuscated text given as it is.
    let v = ask(JsUnpackReq {
        script: Some(OBFUSCATED.into()),
        ..Default::default()
    });
    assert!(v["format"].is_null() && v["url"].is_null());
    assert!(v["decoded"].as_u64().unwrap() > 5);
    let strings = v["strings"].to_string();
    assert!(strings.contains("session_token"), "{strings}");

    let code = |r: JsUnpackReq| e.js_unpack_json(r).unwrap_err().code;
    assert_eq!(code(JsUnpackReq::default()), ErrorCode::InvalidArgument);
    assert_eq!(code(of(map)), ErrorCode::InvalidArgument);
    let both = JsUnpackReq {
        script: Some("x".into()),
        ..of(js)
    };
    assert_eq!(code(both), ErrorCode::InvalidArgument);
    let none = JsUnpackReq {
        module: Some("999".into()),
        ..of(js)
    };
    assert_eq!(code(none), ErrorCode::NotFound);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decoded_text_is_mined_as_an_asset_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.record_flow(flow("www.acme.test", "/o.js", JS, OBFUSCATED))
        .unwrap();
    e.record_flow(flow("www.acme.test", "/plain.js", JS, BUNDLE))
        .unwrap();
    assert!(e.passive_idle(Duration::from_secs(20)).await);

    // The script as served has the endpoint in base64 only.
    assert!(!OBFUSCATED.contains("internal-api"));
    let all = assets(&e, "script");
    let (made, served): (Vec<_>, Vec<_>) = all.iter().partition(|a| a.parent.is_some());
    assert_eq!((made.len(), served.len()), (1, 2), "{all:?}");
    assert_eq!(made[0].url, "https://www.acme.test/o.js#unpacked");
    let from = served.iter().find(|a| a.url.ends_with("/o.js")).unwrap();
    assert_eq!(made[0].parent.as_deref(), Some(from.hash.as_str()));
    let found = values(&e, "endpoint");
    assert!(
        found
            .iter()
            .any(|v| v.contains("internal-api.example.test")),
        "{found:?}"
    );

    // It was never served, so no map is guessed beside it.
    let spec = oxytalon_core::jsmap_fetch::JsMapFetchSpec {
        guess: true,
        ..Default::default()
    };
    let plan = e.preview_js_map_fetch(&me(), &spec).unwrap();
    let plan = format!("{plan:?}");
    assert!(plan.contains("/o.js.map"), "{plan}");
    assert!(!plan.contains("unpacked"), "{plan}");
}
