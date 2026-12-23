//! Loads the real example components from `extensions/` and exercises them
//! through the host, so the SDK and the examples keep working against this
//! host. The components are built by `extensions/scripts/build.sh` to
//! `extensions/dist/`; this test skips when they are missing, unless
//! `OXYTALON_REQUIRE_EXAMPLES` is set (CI sets it after building them).

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use oxytalon_ext::{
    Capability, Export, Host, HttpResponse, Level, Limits, NoServices, Sender, Services, ui,
};

fn dist(bundle: &str, wasm: &str) -> Option<Vec<u8>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../extensions/dist")
        .join(bundle)
        .join(wasm);
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            if std::env::var_os("OXYTALON_REQUIRE_EXAMPLES").is_some() {
                panic!(
                    "{} is missing; run extensions/scripts/build.sh first",
                    path.display()
                );
            }
            eprintln!(
                "skipping: {} not built (run extensions/scripts/build.sh)",
                path.display()
            );
            None
        }
    }
}

/// The SDK's copy of the interface must not drift from the host's.
#[test]
fn wit_copy_matches_host() {
    let host = include_str!("../wit/extension.wit");
    let copy = include_str!("../../../extensions/wit/extension.wit");
    assert_eq!(
        host, copy,
        "extensions/wit/extension.wit drifted from crates/ext/wit/extension.wit; copy it over"
    );
}

/// An in-memory stand-in for the engine's storage, so the loader test can
/// see the custom list round-trip through `storage` without a daemon.
#[derive(Default)]
struct MemServices {
    kv: HashMap<String, Vec<u8>>,
    /// Settings a person filled in, as JSON.
    settings: HashMap<String, String>,
}

impl Services for MemServices {
    fn log(&mut self, _level: Level, _message: &str) {}
    fn storage_get(&mut self, key: &str) -> Option<Vec<u8>> {
        self.kv.get(key).cloned()
    }
    fn storage_set(&mut self, key: &str, value: &[u8]) -> Result<(), String> {
        self.kv.insert(key.to_string(), value.to_vec());
        Ok(())
    }
    fn storage_delete(&mut self, key: &str) {
        self.kv.remove(key);
    }
    fn setting(&mut self, name: &str) -> Option<String> {
        self.settings.get(name).cloned()
    }
}

#[test]
fn payloads_example_loads_and_works() {
    let Some(bytes) = dist("payloads", "payloads.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();

    // It reads settings, which is no capability, and the manifest declares
    // the same.
    let manifest = include_str!("../../../extensions/examples/payloads/oxytalon-extension.toml");
    let manifest = oxytalon_ext::Manifest::parse(manifest).unwrap();
    let mut given = MemServices::default();
    for (name, value) in [("default-group", "\"sqli\""), ("max-payloads", "3")] {
        assert!(manifest.setting(name).is_some());
        given.settings.insert(name.into(), value.into());
    }

    // It declares its payload groups, which surface in the library as
    // ext:payloads/<name> and run the generator with these params.
    let groups: Vec<_> = manifest.payloads.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(groups, ["xss", "sqli", "traversal", "custom"]);
    assert_eq!(
        manifest.payload_group("custom").unwrap().params,
        r#"{"group":"custom"}"#
    );

    // It imports only the granted `storage` capability and exports the three
    // interfaces the manifest declares.
    let shape = host.shape(&component).unwrap();
    assert_eq!(
        shape.imports,
        [Capability::Storage].into_iter().collect::<BTreeSet<_>>(),
        "the payloads example should import only storage, got {:?}",
        shape.imports
    );
    assert_eq!(
        shape.exports,
        [Export::Command, Export::PayloadGenerator, Export::Ui]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    manifest.check_shape(&shape).unwrap();

    let grants = [Capability::Storage].into_iter().collect();
    let mut ext = host
        .load(
            &component,
            &grants,
            Limits::default(),
            Box::new(MemServices::default()),
        )
        .unwrap();

    // The settings count where the fuzzer says nothing.
    let mut set = host
        .load(&component, &grants, Limits::default(), Box::new(given))
        .unwrap();
    let preset = set.generate("{}").unwrap();
    assert_eq!(preset.len(), 3);
    let sqli = set.generate(r#"{"group":"sqli","limit":3}"#).unwrap();
    assert_eq!(preset, sqli);
    assert!(set.generate(r#"{"limit":4}"#).unwrap().len() > 3);

    // A built-in group emits its set; an unknown group is an error.
    let xss = ext.generate(r#"{"group":"xss"}"#).unwrap();
    assert!(
        xss.iter().any(|p| p == b"<script>alert(1)</script>"),
        "xss set includes the classic probe"
    );
    let limited = ext.generate(r#"{"group":"sqli","limit":2}"#).unwrap();
    assert_eq!(limited.len(), 2, "limit truncates the set");
    assert!(ext.generate(r#"{"group":"nope"}"#).is_err());

    // The custom list starts empty, `add` persists through storage, `list`
    // and the `custom` generator read it back, `clear` empties it.
    let empty = ext.generate(r#"{"group":"custom"}"#).unwrap();
    assert!(empty.is_empty(), "no custom payloads yet");

    let out = ext
        .run_command("add", r#"{"form":{"value":"FUZZ-1"}}"#, None)
        .unwrap();
    assert_eq!(out.result.unwrap(), r#"{"ok":true,"count":1}"#);
    assert_eq!(out.sends, 0, "a change command sends nothing");
    // A duplicate adds nothing.
    let out = ext
        .run_command("add", r#"{"form":{"value":"FUZZ-1"}}"#, None)
        .unwrap();
    assert!(out.result.unwrap().contains("already present"));

    ext.run_command("add", r#"{"form":{"value":"FUZZ-2"}}"#, None)
        .unwrap();
    let custom = ext.generate(r#"{"group":"custom"}"#).unwrap();
    assert_eq!(custom, [b"FUZZ-1".to_vec(), b"FUZZ-2".to_vec()]);

    let out = ext.run_command("list", "{}", None).unwrap();
    let listed = out.result.unwrap();
    assert!(listed.contains(r#""count":2"#), "{listed}");
    assert!(
        listed.contains("FUZZ-1") && listed.contains("FUZZ-2"),
        "{listed}"
    );

    // The library view renders a tree the host's vocabulary accepts and shows
    // the stored custom payloads.
    let tree = ext
        .render("library", r#"{"form":{"value":""}}"#)
        .unwrap()
        .expect("library view ok");
    let node = ui::check(&tree, &["add", "clear"]).expect("valid library tree");
    let text = ui::to_text(&node);
    assert!(text.contains("FUZZ-1"), "custom payload shown: {text}");

    let out = ext.run_command("clear", "{}", None).unwrap();
    assert_eq!(out.result.unwrap(), r#"{"ok":true,"count":0}"#);
    assert!(
        ext.generate(r#"{"group":"custom"}"#).unwrap().is_empty(),
        "cleared"
    );
}

#[test]
fn jwt_example_loads_and_works() {
    let Some(bytes) = dist("jwt", "jwt.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();

    // It imports nothing (no WASI, no granted capabilities) and exports the
    // command and ui interfaces the manifest declares.
    let shape = host.shape(&component).unwrap();
    assert!(
        shape.imports.is_empty(),
        "the JWT example should import nothing, got {:?}",
        shape.imports
    );
    assert_eq!(
        shape.exports,
        [Export::Command, Export::Ui]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );

    let mut ext = host
        .load(
            &component,
            &Default::default(),
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();

    // A real token (jwt.io sample, HS256, key "your-256-bit-secret").
    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.\
SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    // decode
    let out = ext
        .run_command(
            "decode",
            &format!(r#"{{"form":{{"token":"{JWT}"}}}}"#),
            None,
        )
        .unwrap();
    let decoded = out.result.expect("decode ok");
    assert!(decoded.contains(r#""alg":"HS256""#), "{decoded}");
    assert!(decoded.contains("John Doe"), "{decoded}");
    assert_eq!(out.sends, 0, "a read command sends nothing");

    // sign-hs256 reproduces the original token from the same claims + key
    let params = r#"{"form":{"header":"{\"alg\":\"HS256\",\"typ\":\"JWT\"}","payload":"{\"sub\":\"1234567890\",\"name\":\"John Doe\",\"iat\":1516239022}","key":"your-256-bit-secret"}}"#;
    let out = ext.run_command("sign-hs256", params, None).unwrap();
    let signed = out.result.expect("sign ok");
    assert!(
        signed.contains(JWT),
        "re-sign should reproduce the token: {signed}"
    );

    // forge-none
    let out = ext
        .run_command(
            "forge-none",
            r#"{"form":{"header":"{\"typ\":\"JWT\"}","payload":"{\"admin\":true}"}}"#,
            None,
        )
        .unwrap();
    let forged = out.result.expect("forge ok");
    assert!(forged.contains(r#""source":"forge""#), "{forged}");
    assert!(forged.contains(r#""ok":true"#), "{forged}");

    // The editor view renders a tree the host's vocabulary accepts.
    let tree = ext
        .render("editor", r#"{"form":{"token":""},"result":null}"#)
        .unwrap()
        .expect("editor view ok");
    ui::check(&tree, &["decode", "sign-hs256", "forge-none"]).expect("valid editor tree");

    // After a decode, the clients wrap the command's JSON result as
    // `{"command", "ok": true, "output": <command JSON>}` and pass it back as
    // the `result` object; the view unwraps `output` and shows the claims.
    let out = ext
        .run_command(
            "decode",
            &format!(r#"{{"form":{{"token":"{JWT}"}}}}"#),
            None,
        )
        .unwrap();
    let decoded = out.result.unwrap();
    let ctx = format!(
        r#"{{"form":{{"token":"{JWT}"}},"result":{{"command":"decode","ok":true,"output":{decoded}}}}}"#
    );
    let tree = ext.render("editor", &ctx).unwrap().expect("editor view ok");
    let node = ui::check(&tree, &["decode", "sign-hs256", "forge-none"]).expect("valid tree");
    let text = ui::to_text(&node);
    assert!(text.contains("John Doe"), "decoded claims shown: {text}");
    assert!(text.contains("HS256"), "alg shown: {text}");

    // The message view decodes a bearer token from a flow's request head.
    let flow = format!(
        r#"{{"flow":{{"request":{{"head":"GET /api HTTP/1.1\r\nAuthorization: Bearer {JWT}\r\n\r\n"}}}}}}"#
    );
    let tree = ext.render("token", &flow).unwrap().expect("token view ok");
    let node = ui::check(&tree, &[]).expect("valid token tree");
    assert!(
        ui::to_text(&node).contains("John Doe"),
        "decoded claims shown"
    );
}

#[test]
fn csrf_example_loads_and_works() {
    let Some(bytes) = dist("csrf-poc", "csrf-poc.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();

    // It imports nothing (no capabilities, no WASI) and exports command + ui.
    let shape = host.shape(&component).unwrap();
    assert!(
        shape.imports.is_empty(),
        "the CSRF example should import nothing, got {:?}",
        shape.imports
    );
    assert_eq!(
        shape.exports,
        [Export::Command, Export::Ui]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );

    let mut ext = host
        .load(
            &component,
            &Default::default(),
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();

    // generate: a urlencoded POST becomes an auto-posting form.
    let raw = "POST /account/email HTTP/1.1\\r\\nHost: bank.test\\r\\n\
Content-Type: application/x-www-form-urlencoded\\r\\nCookie: s=1\\r\\n\\r\\n\
email=attacker%40evil.test";
    let params = format!(r#"{{"form":{{"raw":"{raw}","style":"auto","auto_submit":true}}}}"#);
    let out = ext.run_command("generate", &params, None).unwrap();
    let result = out.result.expect("generate ok");
    assert!(result.contains(r#""technique":"form""#), "{result}");
    assert!(result.contains("document.forms[0].submit()"), "{result}");
    assert!(result.contains("attacker@evil.test"), "{result}");
    assert_eq!(out.sends, 0, "a read command sends nothing");

    // A JSON body falls back to a fetch PoC.
    let json_raw = "POST /api/user HTTP/1.1\\r\\nHost: api.test\\r\\n\
Content-Type: application/json\\r\\n\\r\\n{\\\"role\\\":\\\"admin\\\"}";
    let params = format!(r#"{{"form":{{"raw":"{json_raw}"}}}}"#);
    let out = ext.run_command("generate", &params, None).unwrap();
    let result = out.result.unwrap();
    assert!(result.contains(r#""technique":"fetch""#), "{result}");

    // An empty request is the command's own error.
    let out = ext
        .run_command("generate", r#"{"form":{"raw":""}}"#, None)
        .unwrap();
    assert!(out.result.unwrap().contains(r#""ok":false"#));

    // The builder view renders a tree the host's vocabulary accepts.
    let tree = ext
        .render("builder", r#"{"form":{"raw":""},"result":null}"#)
        .unwrap()
        .expect("builder view ok");
    ui::check(&tree, &["generate"]).expect("valid builder tree");

    // The message view builds a PoC straight from a flow's request.
    let flow = r#"{"flow":{"method":"POST","url":"https://bank.test/account/email","request":{"head":"POST /account/email HTTP/1.1\r\nHost: bank.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n","body":"email=x%40y.test"}}}"#;
    let tree = ext.render("poc", flow).unwrap().expect("poc view ok");
    let node = ui::check(&tree, &[]).expect("valid poc tree");
    let text = ui::to_text(&node);
    assert!(text.contains("x@y.test"), "poc built from the flow: {text}");
}

#[test]
fn session_cookie_example_loads_and_works() {
    let Some(bytes) = dist("session-cookie", "session-cookie.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();

    // It imports nothing (no capabilities, no WASI) and exports command + ui.
    let shape = host.shape(&component).unwrap();
    assert!(
        shape.imports.is_empty(),
        "the session-cookie example should import nothing, got {:?}",
        shape.imports
    );
    assert_eq!(
        shape.exports,
        [Export::Command, Export::Ui]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );

    let mut ext = host
        .load(
            &component,
            &Default::default(),
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();

    // A real Flask cookie (itsdangerous 2.2, secret "dev-secret-key").
    const FLASK: &str = "eyJ1c2VyIjoiYWRtaW4iLCJpZCI6MX0.aywqnw.B_vK51gvqEsAWzP2nb09dYcqkBc";

    // decode: detect the framework and read the session.
    let out = ext
        .run_command(
            "decode",
            &format!(r#"{{"form":{{"cookie":"{FLASK}"}}}}"#),
            None,
        )
        .unwrap();
    let decoded = out.result.expect("decode ok");
    assert!(decoded.contains(r#""framework":"Flask""#), "{decoded}");
    assert!(decoded.contains("admin"), "{decoded}");
    assert_eq!(out.sends, 0, "a read command sends nothing");

    // crack: the default wordlist finds the weak secret.
    let out = ext
        .run_command(
            "crack",
            &format!(r#"{{"form":{{"cookie":"{FLASK}","wordlist":""}}}}"#),
            None,
        )
        .unwrap();
    let cracked = out.result.expect("crack ok");
    assert!(
        cracked.contains(r#""secret":"dev-secret-key""#),
        "{cracked}"
    );

    // sign: re-sign a modified session, reproducing the Flask format.
    let params = r#"{"form":{"framework":"Flask","payload":"{\"user\":\"root\",\"id\":0}","secret":"dev-secret-key","timestamp":"1798056607"}}"#;
    let out = ext.run_command("sign", params, None).unwrap();
    let signed = out.result.expect("sign ok");
    assert!(signed.contains(r#""source":"sign""#), "{signed}");
    assert!(signed.contains(r#""ok":true"#), "{signed}");

    // The workbench view renders a tree the host's vocabulary accepts, and
    // after a decode it shows the session.
    let tree = ext
        .render("workbench", r#"{"form":{"cookie":""},"result":null}"#)
        .unwrap()
        .expect("workbench view ok");
    ui::check(&tree, &["decode", "crack", "sign"]).expect("valid workbench tree");

    let out = ext
        .run_command(
            "decode",
            &format!(r#"{{"form":{{"cookie":"{FLASK}"}}}}"#),
            None,
        )
        .unwrap();
    let decoded = out.result.unwrap();
    let ctx = format!(
        r#"{{"form":{{"cookie":"{FLASK}"}},"result":{{"command":"decode","ok":true,"output":{decoded}}}}}"#
    );
    let tree = ext
        .render("workbench", &ctx)
        .unwrap()
        .expect("workbench view ok");
    let node = ui::check(&tree, &["decode", "crack", "sign"]).expect("valid tree");
    assert!(
        ui::to_text(&node).contains("admin"),
        "decoded session shown"
    );

    // The message view decodes a session cookie from a flow's request head.
    let flow = format!(
        r#"{{"flow":{{"request":{{"head":"GET /app HTTP/1.1\r\nCookie: session={FLASK}\r\n\r\n"}}}}}}"#
    );
    let tree = ext
        .render("cookie", &flow)
        .unwrap()
        .expect("cookie view ok");
    let node = ui::check(&tree, &[]).expect("valid cookie tree");
    assert!(
        ui::to_text(&node).contains("Flask"),
        "framework shown in the message tab"
    );
}

/// A target for the minimizer: answers with the page `f` gives and counts.
struct Target<F> {
    sent: std::sync::Arc<std::sync::atomic::AtomicU32>,
    f: F,
}

impl<F: FnMut(&str) -> (u16, Vec<u8>) + Send> Sender for Target<F> {
    fn send(&mut self, url: &str, raw: &[u8]) -> Result<HttpResponse, String> {
        assert_eq!(url, "https://shop.test/");
        let n = self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (status, body) = (self.f)(std::str::from_utf8(raw).unwrap());
        Ok(HttpResponse {
            status,
            head: format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n\r\n").into_bytes(),
            body,
            flow_id: i64::from(n) + 1,
        })
    }
}

#[test]
fn minimizer_example_loads_and_works() {
    let Some(bytes) = dist("minimizer", "minimizer.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();
    let manifest = include_str!("../../../extensions/examples/minimizer/oxytalon-extension.toml");
    let manifest = oxytalon_ext::Manifest::parse(manifest).unwrap();

    // Sending is all it asks for, and only its one command may.
    let shape = host.shape(&component).unwrap();
    let grants: BTreeSet<_> = [Capability::HttpSend].into_iter().collect();
    assert_eq!(shape.imports, grants);
    manifest.check_shape(&shape).unwrap();
    let max = manifest.command("minimize").unwrap().max_sends;

    let mut ext = host
        .load(
            &component,
            &grants,
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();
    let sent = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    fn target<F: FnMut(&str) -> (u16, Vec<u8>) + Send + 'static>(
        sent: &std::sync::Arc<std::sync::atomic::AtomicU32>,
        f: F,
    ) -> Box<dyn Sender> {
        sent.store(0, std::sync::atomic::Ordering::SeqCst);
        Box::new(Target {
            sent: sent.clone(),
            f,
        })
    }
    let shop = |r: &str| {
        if r.contains("sid=abc") {
            (200, b"<p>Alice</p>".to_vec())
        } else {
            (302, Vec::new())
        }
    };

    // From the Minimize tab of a flow to the shortened request.
    let flow = r#""flow":{"method":"GET","url":"https://shop.test/","request":{"head":"GET /a?x=1 HTTP/1.1\r\nHost: shop.test\r\nAccept: */*\r\nCookie: sid=abc; t=1\r\n\r\n","body":"","body_cut":false}}"#;
    let tree = ext.render("flow", &format!("{{{flow}}}")).unwrap().unwrap();
    let tree = ui::check(&tree, &["minimize"]).unwrap();
    fn button(n: &ui::Node) -> Option<&serde_json::Map<String, serde_json::Value>> {
        match n {
            ui::Node::Button { params, .. } => params.as_ref(),
            ui::Node::Column { children } => children.iter().find_map(button),
            _ => None,
        }
    }
    let params = ui::button_params(button(&tree), &ui::form_values(&tree));
    let params = serde_json::Value::Object(params).to_string();
    let out = ext
        .run_command("minimize", &params, Some((target(&sent, shop), max)))
        .unwrap();
    let result = out.result.unwrap();
    let v: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert_eq!(
        v["request"],
        "GET /a HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=abc\r\n\r\n"
    );
    assert_eq!(v["confirmed"], true);
    assert_eq!(out.sends, v["requests_sent"].as_u64().unwrap() as u32);
    for (view, flow) in [("flow", format!("{flow},")), ("workbench", String::new())] {
        let ctx = format!(
            r#"{{{flow}"form":{{}},"result":{{"command":"minimize","ok":true,"output":{result}}}}}"#
        );
        let tree = ext.render(view, &ctx).unwrap().unwrap();
        let shown = ui::to_text(&ui::check(&tree, &["minimize"]).unwrap());
        assert!(shown.contains("Cookie: sid=abc"), "{shown}");
        assert!(shown.contains("status 200 became 302"), "{shown}");
    }

    // A request that may change data is not sent unless that was allowed.
    let post = r#""raw":"POST / HTTP/1.1\r\nHost: shop.test\r\nCookie: sid=abc\r\n\r\na""#;
    let out = ext
        .run_command(
            "minimize",
            &format!("{{{post}}}"),
            Some((target(&sent, shop), max)),
        )
        .unwrap();
    assert!(out.result.unwrap_err().contains("allow_unsafe"));
    assert_eq!(out.sends, 0);
    let out = ext
        .run_command(
            "minimize",
            &format!(r#"{{{post},"allow_unsafe":true}}"#),
            Some((target(&sent, shop), max)),
        )
        .unwrap();
    assert!(out.result.is_ok() && out.sends > 0);

    // Large pages, a request with very many parts that all matter, and the
    // most sends: it has to stay inside the host's memory and work limits.
    let query: String = (0..2000).map(|i| format!("&p{i}={i}")).collect();
    for size in [2_000, 60_000, 1 << 20] {
        let page = b"<li class=\"x\">some words 0123</li>\n".repeat(size / 34);
        let whole = query.clone();
        let raw = format!("GET /?a{query} HTTP/1.1\\r\\nHost: shop.test\\r\\n\\r\\n");
        let out = ext
            .run_command(
                "minimize",
                &format!(r#"{{"raw":"{raw}"}}"#),
                Some((
                    target(&sent, move |r| {
                        (if r.contains(&whole) { 200 } else { 404 }, page.clone())
                    }),
                    max,
                )),
            )
            .unwrap();
        eprintln!(
            "{size} byte pages: {} sends, {} fuel left",
            out.sends,
            ext.fuel_left()
        );
        let v: serde_json::Value = serde_json::from_str(&out.result.unwrap()).unwrap();
        assert!(v["stopped"].is_string() && v["confirmed"] == true);
        assert!(out.sends <= max);
        let page = b"<li class=\"x\">some words 0123</li>\n".repeat(size / 34);
        let last = "p1999=1999";
        let out = ext
            .run_command(
                "minimize",
                &format!(r#"{{"raw":"{raw}"}}"#),
                Some((
                    target(&sent, move |r| {
                        let mut p = page.clone();
                        if !r.contains(last) {
                            p.extend_from_slice(b"gone");
                            p.splice(0..0, *b"gone ");
                        }
                        (200, p)
                    }),
                    max,
                )),
            )
            .unwrap();
        eprintln!(
            "  same status: {} sends, {} fuel left",
            out.sends,
            ext.fuel_left()
        );
        let v: serde_json::Value = serde_json::from_str(&out.result.unwrap()).unwrap();
        assert!(v["request"].as_str().unwrap().contains(last), "{v}");
    }
}
