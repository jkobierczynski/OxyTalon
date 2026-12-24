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

#[test]
fn modern_stack_example_loads_and_works() {
    let Some(bytes) = dist("modern-stack", "modern-stack.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();

    // It imports the two granted capabilities and exports the passive check,
    // commands and views the manifest declares.
    let shape = host.shape(&component).unwrap();
    assert_eq!(
        shape.imports,
        [Capability::Storage, Capability::HttpSend]
            .into_iter()
            .collect::<BTreeSet<_>>(),
        "modern-stack imports storage and http-send, got {:?}",
        shape.imports
    );
    assert_eq!(
        shape.exports,
        [Export::PassiveCheck, Export::Command, Export::Ui]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    let manifest =
        include_str!("../../../extensions/examples/modern-stack/oxytalon-extension.toml");
    let manifest = oxytalon_ext::Manifest::parse(manifest).unwrap();
    manifest.check_shape(&shape).unwrap();

    let grants = [Capability::Storage, Capability::HttpSend]
        .into_iter()
        .collect();
    // One instance so the passive check's storage is read back by the views,
    // as the engine's runtime keeps it per extension.
    let mut ext = host
        .load(
            &component,
            &grants,
            Limits::default(),
            Box::new(MemServices::default()),
        )
        .unwrap();

    // ---- passive check ----
    // A Supabase request carrying a service_role key is the critical find.
    let svc = jwt_with_role("service_role");
    let anon = jwt_with_role("anon");
    let ms_exchange =
        |method: &str, url: &str, req_head: String, resp_head: &str, resp_body: &[u8]| {
            oxytalon_ext::Exchange {
                method: method.into(),
                url: url.into(),
                status: 200,
                request_head: req_head.into_bytes(),
                request_body: Vec::new(),
                response_head: resp_head.as_bytes().to_vec(),
                response_body: resp_body.to_vec(),
            }
        };

    let ex = ms_exchange(
        "GET",
        "https://proj.supabase.co/rest/v1/users?select=*",
        format!(
            "GET /rest/v1/users?select=* HTTP/1.1\r\nHost: proj.supabase.co\r\napikey: {svc}\r\n\r\n"
        ),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
        b"[]",
    );
    let checked = ext.check(&ex).unwrap();
    assert!(
        checked
            .issues
            .iter()
            .any(|i| i.title.contains("service_role")
                && matches!(i.severity, oxytalon_ext::Severity::Critical)),
        "a service_role key is critical: {:?}",
        checked.issues.iter().map(|i| &i.title).collect::<Vec<_>>()
    );

    // A Next.js bundle: the server actions are listed.
    let bundle = br#"var a=createServerReference("40aa11bb22cc33dd44ee55ff6600112233445566",x);
                     var b=(0,r.createServerReference)('aabbccddeeff00112233445566778899aabbccdd');"#;
    let ex = ms_exchange(
        "GET",
        "https://app.test/_next/static/chunks/page.js",
        "GET /_next/static/chunks/page.js HTTP/1.1\r\nHost: app.test\r\n\r\n".to_string(),
        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n",
        bundle,
    );
    let checked = ext.check(&ex).unwrap();
    assert!(
        checked
            .issues
            .iter()
            .any(|i| i.title.contains("found in client bundle"))
    );

    // Record an anon-keyed Supabase project so the workbench can offer a
    // probe button for it.
    let ex = ms_exchange(
        "GET",
        "https://proj.supabase.co/rest/v1/profiles",
        format!(
            "GET /rest/v1/profiles HTTP/1.1\r\nHost: proj.supabase.co\r\napikey: {anon}\r\n\r\n"
        ),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
        b"[]",
    );
    ext.check(&ex).unwrap();

    // ---- the workbench view reads back what was stored ----
    let tree = ext
        .render("workbench", r#"{"form":{},"result":null}"#)
        .unwrap()
        .expect("workbench view ok");
    let node = ui::check(&tree, &["probe-supabase", "probe-firebase", "clear"])
        .expect("valid workbench tree");
    let text = ui::to_text(&node);
    assert!(
        text.contains("proj.supabase.co"),
        "supabase project shown: {text}"
    );
    assert!(
        text.contains("40aa11bb22cc33dd44ee55ff6600112233445566"),
        "server action listed: {text}"
    );

    // ---- probe-supabase sends through the sender, scope-checked ----
    // The sender answers like PostgREST: `profiles` is open, `secrets` is not.
    struct FakeSender;
    impl oxytalon_ext::Sender for FakeSender {
        fn send(&mut self, url: &str, _raw: &[u8]) -> Result<oxytalon_ext::HttpResponse, String> {
            let (status, body): (u16, &[u8]) = if url.contains("/rest/v1/profiles") {
                (200, br#"[{"id":1}]"#)
            } else {
                (401, br#"{"message":"permission denied"}"#)
            };
            Ok(oxytalon_ext::HttpResponse {
                status,
                head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
                body: body.to_vec(),
                flow_id: 1,
            })
        }
    }
    let params = format!(
        r#"{{"base":"https://proj.supabase.co","apikey":"{anon}","tables":["profiles","secrets"]}}"#
    );
    let out = ext
        .run_command("probe-supabase", &params, Some((Box::new(FakeSender), 30)))
        .unwrap();
    assert_eq!(out.sends, 2, "one send per table");
    let result = out.result.expect("probe ok");
    assert!(result.contains(r#""open":["profiles"]"#), "{result}");
    assert!(
        result.contains("open (empty)") || result.contains("open (data)"),
        "{result}"
    );

    // Without a sender (e.g. risk below send) the host refuses the send; the
    // attempt is still counted, and the extension reports it as refused.
    let out = ext
        .run_command(
            "probe-firebase",
            r#"{"db":"https://x.firebaseio.com","paths":["/"]}"#,
            None,
        )
        .unwrap();
    assert_eq!(
        out.sends, 1,
        "the attempted send is counted even when refused"
    );
    assert!(out.result.unwrap().contains("refused"));
}

/// A SOAP server with a WSDL, for the WSDL request builder.
struct SoapServer {
    /// Address and headers of what was asked.
    seen: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
    files: HashMap<String, String>,
}

impl Sender for SoapServer {
    fn send(&mut self, url: &str, raw: &[u8]) -> Result<HttpResponse, String> {
        let raw = String::from_utf8(raw.to_vec()).unwrap();
        self.seen.lock().unwrap().push((url.to_string(), raw));
        let (status, head, body) = match self.files.get(url) {
            Some(to) if to.starts_with("http") => (302, format!("Location: {to}\r\n"), ""),
            Some(body) => (200, String::new(), body.as_str()),
            None if url.contains("outside.test") => {
                return Err("out_of_scope: outside.test".into());
            }
            None => (404, String::new(), "no"),
        };
        Ok(HttpResponse {
            status,
            head: format!("HTTP/1.1 {status} X\r\n{head}\r\n").into_bytes(),
            body: body.into(),
            flow_id: 7,
        })
    }
}

type Run = Option<(Box<dyn Sender>, u32)>;

fn run_wsdl(
    ext: &mut oxytalon_ext::Loaded,
    name: &str,
    params: serde_json::Value,
    sender: Run,
) -> Result<serde_json::Value, String> {
    let out = ext.run_command(name, &params.to_string(), sender).unwrap();
    out.result.map(|t| serde_json::from_str(&t).unwrap())
}

/// A WSDL with `operations` operations, each with an element of its own, and
/// extra schema elements.
fn sample_wsdl(operations: usize, extra: &str) -> String {
    let (mut types, mut messages, mut port, mut binding) = Default::default();
    let each = |out: &mut String, text: &str| {
        for i in 0..operations {
            out.push_str(&text.replace("{i}", &i.to_string()));
        }
    };
    each(
        &mut types,
        r#"<s:element name="Get{i}"><s:complexType><s:sequence><s:element name="id" type="s:int"/><s:element name="size" type="t:Size"/><s:element minOccurs="0" name="comment" type="s:string"/></s:sequence></s:complexType></s:element>"#,
    );
    each(
        &mut messages,
        r#"<message name="Get{i}In"><part name="parameters" element="t:Get{i}"/></message>"#,
    );
    each(
        &mut port,
        r#"<operation name="Get{i}"><input message="t:Get{i}In"/></operation>"#,
    );
    each(
        &mut binding,
        r#"<operation name="Get{i}"><soap:operation soapAction="urn:t/Get{i}"/><input><soap:body use="literal"/></input></operation>"#,
    );
    format!(
        r#"<?xml version="1.0"?><definitions name="Orders" xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:t" xmlns:t="urn:t" xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
<types><s:schema targetNamespace="urn:t" elementFormDefault="qualified"><s:include schemaLocation="types.xsd"/>{extra}{types}</s:schema></types>{messages}
<portType name="P">{port}</portType><binding name="B" type="t:P"><soap:binding style="document"/>{binding}</binding>
<service name="Orders"><port name="Soap" binding="t:B"><soap:address location="http://internal.test/orders.asmx"/></port></service></definitions>"#
    )
}

const SAMPLE_XSD: &str = r#"<s:schema targetNamespace="urn:t" xmlns:s="http://www.w3.org/2001/XMLSchema"><s:import namespace="urn:o" schemaLocation="http://outside.test/o.xsd"/><s:simpleType name="Size"><s:restriction base="s:string"><s:enumeration value="small"/></s:restriction></s:simpleType></s:schema>"#;

#[test]
fn wsdl_example_loads_and_works() {
    let Some(bytes) = dist("wsdl", "wsdl.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();
    let shape = host.shape(&component).unwrap();
    assert_eq!(
        shape.imports,
        BTreeSet::from([Capability::Storage, Capability::HttpSend])
    );
    assert_eq!(shape.exports, BTreeSet::from([Export::Command, Export::Ui]));
    let mut ext = host
        .load(
            &component,
            &shape.imports,
            Limits::default(),
            Box::new(MemServices::default()),
        )
        .unwrap();

    let address = "https://shop.test/ws/orders.asmx?wsdl";
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let files: HashMap<String, String> = [
        ("https://shop.test/orders", address),
        (
            address,
            &sample_wsdl(3, r#"<s:import schemaLocation="bad.xsd"/>"#),
        ),
        ("https://shop.test/ws/bad.xsd", "<html><br></html>"),
        ("https://shop.test/ws/types.xsd", SAMPLE_XSD),
        ("http://internal.test/orders.asmx", "<ok/>"),
    ]
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .into();
    let server = |files: &HashMap<String, String>| {
        let server = SoapServer {
            seen: seen.clone(),
            files: files.clone(),
        };
        Some((Box::new(server) as Box<dyn Sender>, 25))
    };
    let commands = ["fetch", "load", "list", "build", "send", "remove"];
    // Fetched through a redirect, with its include; what is out of scope is
    // named, and the cookie stays with the WSDL's own server.
    let got = run_wsdl(
        &mut ext,
        "fetch",
        serde_json::json!({"wsdl_url": "https://shop.test/orders", "headers": "Cookie: sid=1"}),
        server(&files),
    )
    .unwrap();
    assert_eq!(got["operations"].as_array().unwrap().len(), 3);
    assert_eq!(
        got["problems"],
        serde_json::json!([
            "https://shop.test/ws/bad.xsd: not well-formed XML at byte 10: </html> closes nothing",
            "http://outside.test/o.xsd: out_of_scope: outside.test"
        ])
    );
    let asked = std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(asked.len(), 5);
    for (to, raw) in &asked {
        assert_eq!(raw.contains("Cookie: sid=1"), to.contains("shop.test"));
    }

    // Built from what is kept, without sending.
    let built = run_wsdl(
        &mut ext,
        "build",
        serde_json::json!({"operation": "Orders.Soap.Get1", "headers": "Cookie: sid=1"}),
        None,
    )
    .unwrap();
    let raw = built["raw"].as_str().unwrap();
    assert!(raw.contains("<ns1:Get1>\n      <ns1:id>1</ns1:id>\n      <ns1:size>small</ns1:size>"));
    assert!(raw.contains("SOAPAction: \"urn:t/Get1\"\r\nCookie: sid=1\r\n"));
    assert_eq!(built["url"], "http://internal.test/orders.asmx");
    assert!(
        built["notes"][0]
            .as_str()
            .unwrap()
            .contains("internal.test")
    );

    // Sent as edited, with the length put right.
    let edited = raw
        .replace(">small<", ">small' OR 1<")
        .replace("\r\n", "\n");
    let sent = run_wsdl(
        &mut ext,
        "send",
        serde_json::json!({"form": {"url": built["url"], "raw": edited}}),
        server(&files),
    )
    .unwrap();
    assert_eq!((&sent["status"], &sent["flow"]), (&200.into(), &7.into()));
    let (_, wire) = seen.lock().unwrap().pop().unwrap();
    let (head, body) = wire.split_once("\r\n\r\n").unwrap();
    assert!(head.ends_with(&format!("Content-Length: {}", body.len())));

    // Markers are for the Intruder.
    let marked = run_wsdl(
        &mut ext,
        "build",
        serde_json::json!({"operation": "Get2", "marked": true}),
        None,
    )
    .unwrap();
    assert!(marked["raw"].as_str().unwrap().contains(">§small§<"));
    let refused = run_wsdl(&mut ext, "send", marked, server(&files)).unwrap_err();
    assert!(refused.contains("Intruder"), "{refused}");
    assert!(seen.lock().unwrap().is_empty());

    // A pasted one, then the same address again: one entry.
    for _ in 0..2 {
        run_wsdl(
            &mut ext,
            "load",
            serde_json::json!({"wsdl": sample_wsdl(120, ""), "wsdl_url": "http://b.test/s"}),
            None,
        )
        .unwrap();
    }
    let list = run_wsdl(
        &mut ext,
        "list",
        serde_json::json!({"filter": "get11"}),
        None,
    )
    .unwrap();
    assert_eq!(list["loaded"].as_array().unwrap().len(), 2);
    assert_eq!(list["operations"].as_array().unwrap().len(), 11);
    assert!(
        run_wsdl(
            &mut ext,
            "load",
            serde_json::json!({"wsdl": "<html/>"}),
            None
        )
        .is_err()
    );

    // The workbench: the operations of the chosen WSDL, and a built request
    // in its editor.
    let source = "1: Orders (https://shop.test/ws/orders.asmx?wsdl)";
    let form = serde_json::json!({"source": source, "operation": "Orders.Soap.Get1"});
    let render = |ext: &mut oxytalon_ext::Loaded, view: &str, ctx: serde_json::Value| {
        let tree = ext.render(view, &ctx.to_string()).unwrap().unwrap();
        ui::check(&tree, &commands).unwrap();
        tree
    };
    let tree = render(
        &mut ext,
        "workbench",
        serde_json::json!({"form": form, "result": {"command": "build", "ok": true, "output": built}}),
    );
    for want in [
        "Orders.Soap.Get1",
        "Send to",
        "SOAPAction",
        "names the endpoint",
    ] {
        assert!(tree.contains(want), "{want}");
    }
    // 120 operations: the first 100, unless filtered.
    let tree = render(&mut ext, "workbench", serde_json::json!({"form": {}}));
    assert!(tree.contains("The first 100 of 120"));
    assert!(!tree.contains("Get119"));
    let filtered = serde_json::json!({"form": {"filter": "get119"}});
    assert!(render(&mut ext, "workbench", filtered).contains("Get119"));

    // The tab on a captured flow.
    let flow = |body: &str, cut: bool| {
        serde_json::json!({"flow": {"url": address,
            "request": {"head": "GET /ws/orders.asmx?wsdl HTTP/1.1\r\nHost: shop.test\r\ncookie: a=b\r\n\r\n", "body": ""},
            "response": {"head": "HTTP/1.1 200 OK\r\n\r\n", "body": body, "body_cut": cut}}})
    };
    let tree = render(&mut ext, "flow", flow(&sample_wsdl(3, ""), false));
    assert!(tree.contains("3 SOAP operations, 1 imported"));
    assert!(tree.contains("sends nothing") && tree.contains("cookie: a=b"));
    let tree = render(&mut ext, "flow", flow("<definitions", true));
    assert!(tree.contains("too large") && tree.contains("\"fetch\""));
    render(
        &mut ext,
        "flow",
        flow("a page about schemas.xmlsoap.org/wsdl/", false),
    );

    run_wsdl(
        &mut ext,
        "remove",
        serde_json::json!({"source": source}),
        None,
    )
    .unwrap();
    assert!(
        run_wsdl(
            &mut ext,
            "build",
            serde_json::json!({"source": "1", "operation": "Get1"}),
            None
        )
        .is_err()
    );
}

/// Real WSDLs reach megabytes: reading, building and showing the largest the
/// extension takes must fit the host's limits for one call.
#[test]
fn wsdl_example_handles_large_wsdls() {
    let Some(bytes) = dist("wsdl", "wsdl.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();
    let grants = host.shape(&component).unwrap().imports;
    let mut ext = host
        .load(
            &component,
            &grants,
            Limits::default(),
            Box::new(MemServices::default()),
        )
        .unwrap();
    let fat = |ns: &str, size: usize| {
        let mut x = String::from(
            r#"<s:schema targetNamespace="urn:t" xmlns:s="http://www.w3.org/2001/XMLSchema">"#,
        );
        let mut i = 0;
        while x.len() < size {
            x.push_str(&format!(r#"<s:complexType name="{ns}{i}"><s:sequence><s:element minOccurs="0" maxOccurs="1" name="value" type="s:string"/></s:sequence></s:complexType>"#));
            i += 1;
        }
        x + "</s:schema>"
    };
    let wsdl = sample_wsdl(
        900,
        r#"<s:include schemaLocation="b.xsd"/><s:include schemaLocation="c.xsd"/>"#,
    );
    let files: HashMap<String, String> = [
        ("http://big.test/s.wsdl", wsdl),
        ("http://big.test/types.xsd", SAMPLE_XSD.to_string()),
        ("http://big.test/b.xsd", fat("B", 300_000)),
        ("http://big.test/c.xsd", fat("C", 300_000)),
    ]
    .map(|(a, b)| (a.to_string(), b))
    .into();
    let server = SoapServer {
        seen: Default::default(),
        files,
    };
    let got = run_wsdl(
        &mut ext,
        "fetch",
        serde_json::json!({"wsdl_url": "http://big.test/s.wsdl"}),
        Some((Box::new(server), 25)),
    )
    .unwrap();
    assert_eq!(got["documents"], 4, "{}", got["problems"]);
    run_wsdl(
        &mut ext,
        "build",
        serde_json::json!({"operation": "Orders.Soap.Get899"}),
        None,
    )
    .unwrap();
    ext.render("workbench", r#"{"form": {}}"#).unwrap().unwrap();
}

/// A JWT-shaped token whose payload carries `role` (only the payload is read).
fn jwt_with_role(role: &str) -> String {
    const HEADER: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
    let payload = b64url(format!(r#"{{"role":"{role}","iss":"supabase"}}"#).as_bytes());
    format!("{HEADER}.{payload}.c2ln")
}

fn b64url(data: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18 & 63) as usize] as char);
        out.push(B64[(n >> 12 & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6 & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 63) as usize] as char);
        }
    }
    out
}

/// A target for the 403 bypasser: answers each request by a rule on its raw
/// text, so a test can make one variation "open" the path and the rest stay
/// forbidden. Counts sends and hands out flow ids.
struct Forbidden<F> {
    f: F,
    sent: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl<F: FnMut(&str) -> u16 + Send> Sender for Forbidden<F> {
    fn send(&mut self, _url: &str, raw: &[u8]) -> Result<HttpResponse, String> {
        let n = self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let status = (self.f)(std::str::from_utf8(raw).unwrap());
        let body = if (200..300).contains(&status) {
            b"<h1>Admin</h1>".to_vec()
        } else {
            b"Forbidden".to_vec()
        };
        Ok(HttpResponse {
            status,
            head: format!("HTTP/1.1 {status} X\r\nContent-Type: text/html\r\n\r\n").into_bytes(),
            body,
            flow_id: i64::from(n) + 1,
        })
    }
}

#[test]
fn content_type_example_loads_and_works() {
    let Some(bytes) = dist("content-type", "content-type.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();
    let manifest =
        include_str!("../../../extensions/examples/content-type/oxytalon-extension.toml");
    let manifest = oxytalon_ext::Manifest::parse(manifest).unwrap();
    let shape = host.shape(&component).unwrap();
    assert!(shape.imports.is_empty(), "{:?}", shape.imports);
    manifest.check_shape(&shape).unwrap();
    let mut ext = host
        .load(
            &component,
            &Default::default(),
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();
    let mut run = |command: &str, params: serde_json::Value| {
        let out = ext
            .run_command(command, &params.to_string(), None)
            .unwrap()
            .result?;
        eprintln!("{command}: {} fuel left", ext.fuel_left());
        Ok::<serde_json::Value, String>(serde_json::from_str(&out).unwrap())
    };

    // A whole request, with the headers following the body.
    let raw = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"a\":{\"b\":1}}";
    let v = run("convert", serde_json::json!({ "raw": raw, "to": "xml" })).unwrap();
    let xml = "POST /a HTTP/1.1\r\nHost: x\r\nContent-Type: application/xml\r\nContent-Length: 53\r\n\r\n<?xml version=\"1.0\" encoding=\"UTF-8\"?><a><b>1</b></a>";
    assert_eq!(v["text"], xml);
    assert_eq!(v["from"], "json");
    let e = run("convert", serde_json::json!({ "raw": raw, "to": "yaml" })).unwrap_err();
    assert!(e.contains("json, xml, form, multipart, text"), "{e}");

    // Every Decoder step runs its command: `{"a":"1"}` and `a=1` in base64.
    assert_eq!(manifest.transforms.len(), 3);
    for t in &manifest.transforms {
        let input = if t.name == "to-json" {
            "YT0x"
        } else {
            "eyJhIjoiMSJ9"
        };
        let v = run(&t.command, serde_json::json!({ "input": input })).unwrap();
        let text = v["text"].as_str().unwrap();
        match t.name.as_str() {
            "to-json" => assert_eq!(text, r#"{"a":"1"}"#),
            "to-xml" => assert!(text.ends_with("<root><a>1</a></root>"), "{text}"),
            _ => assert_eq!(text, "a=1"),
        }
    }

    // The largest bodies the host hands over, and the shapes that cost most,
    // stay inside its fuel, memory and stack.
    let fields: String = (0..2000)
        .map(|i| format!("a_long_common_name_{i}=v{i}&"))
        .collect();
    let json = format!("[{}1]", "{\"a\":1},".repeat(7000));
    let elements: String = (0..1900).map(|i| format!("<e{i}>x</e{i}>")).collect();
    let deep = format!("{}1{}", "[".repeat(60), "]".repeat(60));
    let hostile = format!("{}1{}", "[".repeat(25_000), "]".repeat(25_000));
    for (raw, to) in [
        (fields.as_str(), "json"),
        (&fields.replace("a_long_common_name", "f"), "multipart"),
        (&json, "xml"),
        (&json, "form"),
        (&format!("<a>{elements}</a>"), "json"),
        (&format!("<a>{}</a>", "&".repeat(50_000)), "json"),
        (&deep, "xml"),
    ] {
        let v = run("convert", serde_json::json!({ "raw": raw, "to": to }));
        assert!(v.is_ok(), "to {to}: {v:?}");
    }
    let v = run(
        "convert",
        serde_json::json!({ "raw": hostile, "to": "xml" }),
    );
    assert!(v.unwrap_err().contains("deeper"));

    // The tab on a flow shows the likeliest conversion at once; its button
    // carries the request, and the result is shown after it ran.
    let flow = serde_json::json!({ "request": {
        "head": "POST /a HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n",
        "body": "{\"a\":{\"b\":1}}", "body_cut": false } });
    let show = |ext: &mut oxytalon_ext::Loaded, view: &str, ctx: serde_json::Value| {
        let tree = ext.render(view, &ctx.to_string()).unwrap().unwrap();
        ui::to_text(&ui::check(&tree, &["convert"]).unwrap())
    };
    let text = show(&mut ext, "flow", serde_json::json!({ "flow": flow }));
    assert!(text.contains("<a><b>1</b></a>"), "{text}");
    // Shown decoded, so the converted request does not claim it is compressed.
    let converted = text.split("now sent as").nth(1).unwrap();
    assert!(!converted.contains("gzip"), "{text}");
    let done = |output: serde_json::Value| serde_json::json!({ "command": "convert", "ok": true, "output": output });
    let ctx = serde_json::json!({ "flow": flow, "form": { "to": "form" },
        "result": done(serde_json::json!({ "from": "json", "content_type": "t", "text": "a%5Bb%5D=1", "notes": ["said"] })) });
    let text = show(&mut ext, "flow", ctx);
    assert!(
        text.contains("a%5Bb%5D=1") && text.contains("said"),
        "{text}"
    );
    let text = show(
        &mut ext,
        "flow",
        serde_json::json!({ "flow": { "request": { "head": "POST / HTTP/1.1\r\n\r\n", "body": "" } } }),
    );
    assert!(text.contains("no body"), "{text}");
    let ctx =
        serde_json::json!({ "form": { "raw": "a=1" }, "result": { "ok": false, "error": "why" } });
    let text = show(&mut ext, "workbench", ctx);
    assert!(text.contains("Error: why"), "{text}");
}

#[test]
fn bypass403_example_loads_and_works() {
    let Some(bytes) = dist("bypass403", "bypass403.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();
    let manifest = include_str!("../../../extensions/examples/bypass403/oxytalon-extension.toml");
    let manifest = oxytalon_ext::Manifest::parse(manifest).unwrap();

    // Sending is all it asks for, and only its one command may.
    let shape = host.shape(&component).unwrap();
    let grants: BTreeSet<_> = [Capability::HttpSend].into_iter().collect();
    assert_eq!(shape.imports, grants);
    assert_eq!(shape.exports, [Export::Command, Export::Ui].into());
    manifest.check_shape(&shape).unwrap();
    let max = manifest.command("bypass").unwrap().max_sends;

    let mut ext = host
        .load(
            &component,
            &grants,
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();

    let sent = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    // The front-end forbids exactly `GET /admin`. A trailing slash and a
    // trusted X-Forwarded-For both slip past it; everything else stays 403.
    fn target(sent: &std::sync::Arc<std::sync::atomic::AtomicU32>) -> Box<dyn Sender> {
        sent.store(0, std::sync::atomic::Ordering::SeqCst);
        Box::new(Forbidden {
            sent: sent.clone(),
            f: |r: &str| {
                let line = r.lines().next().unwrap_or("");
                if line.starts_with("GET /admin/ ") || r.contains("X-Forwarded-For: 127.0.0.1\r\n")
                {
                    200
                } else {
                    403
                }
            },
        })
    }

    // From the Try bypass tab of a captured 403 flow.
    let flow = r#""flow":{"method":"GET","url":"https://shop.test/admin","request":{"head":"GET /admin HTTP/1.1\r\nHost: shop.test\r\nAccept: */*\r\n\r\n","body":"","body_cut":false},"response":{"status":403}}"#;
    let tree = ext.render("flow", &format!("{{{flow}}}")).unwrap().unwrap();
    let tree = ui::check(&tree, &["bypass"]).unwrap();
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
        .run_command("bypass", &params, Some((target(&sent), max)))
        .unwrap();
    let result = out.result.unwrap();
    let v: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert_eq!(v["baseline_status"], 403);
    assert_eq!(v["opened"], 2, "trailing slash and X-Forwarded-For open it");
    assert_eq!(out.sends, v["requests_sent"].as_u64().unwrap() as u32);
    assert!(out.sends <= max);
    // The two opened variations are the ones we planted, by id.
    let opened: BTreeSet<&str> = v["trials"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["verdict"] == "opened")
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        opened,
        ["slash-suffix", "x-forwarded-for"].into_iter().collect()
    );
    // No data-changing method was tried (allow_unsafe was off).
    assert!(
        v["trials"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["method"] != "POST" && t["method"] != "DELETE"),
        "no unsafe method without the opt-in"
    );

    for (view, flow) in [("flow", format!("{flow},")), ("workbench", String::new())] {
        let ctx = format!(
            r#"{{{flow}"form":{{}},"result":{{"command":"bypass","ok":true,"output":{result}}}}}"#
        );
        let tree = ext.render(view, &ctx).unwrap().unwrap();
        let shown = ui::to_text(&ui::check(&tree, &["bypass"]).unwrap());
        assert!(shown.contains("Opened"), "{shown}");
        assert!(shown.contains("GET /admin/"), "{shown}");
    }

    // A request whose own method changes data is refused unless allowed.
    let post = r#""raw":"POST /admin HTTP/1.1\r\nHost: shop.test\r\n\r\nx=1""#;
    let out = ext
        .run_command("bypass", &format!("{{{post}}}"), Some((target(&sent), max)))
        .unwrap();
    assert!(out.result.unwrap_err().contains("allow_unsafe"));
    assert_eq!(out.sends, 0);
}

#[test]
fn csp_auditor_example_loads_and_works() {
    let Some(bytes) = dist("csp-auditor", "csp-auditor.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();
    let manifest = include_str!("../../../extensions/examples/csp-auditor/oxytalon-extension.toml");
    let manifest = oxytalon_ext::Manifest::parse(manifest).unwrap();
    let shape = host.shape(&component).unwrap();
    let grants: BTreeSet<_> = [Capability::Storage].into_iter().collect();
    assert_eq!(shape.imports, grants, "it sends nothing");
    manifest.check_shape(&shape).unwrap();
    let mut ext = host
        .load(
            &component,
            &grants,
            Limits::default(),
            Box::new(MemServices::default()),
        )
        .unwrap();
    let commands = ["audit", "clear"];

    let page = |url: &str, request: &str, headers: &str| oxytalon_ext::Exchange {
        method: "GET".into(),
        url: url.into(),
        status: 200,
        request_head: format!("GET / HTTP/1.1\r\nHost: x\r\n{request}\r\n").into_bytes(),
        request_body: Vec::new(),
        response_head: format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{headers}\r\n")
            .into_bytes(),
        // As large as the host hands over.
        response_body: b"<html><p>".repeat((1 << 20) / 9),
    };
    let mut titles = |url: &str, request: &str, headers: &str| -> Vec<String> {
        let issues = ext.check(&page(url, request, headers)).unwrap();
        issues.issues.into_iter().map(|i| i.title).collect()
    };

    // What the built-in checks report is left to them.
    assert!(titles("https://bare.test/", "", "Set-Cookie: sid=1\r\n").is_empty());

    // A problem is raised once per host, and again only where it was first.
    let jsonp = "Content-Security-Policy: script-src https://ajax.googleapis.com\r\n";
    let bypass = ["ajax.googleapis.com can be used to get around the policy"];
    assert_eq!(titles("https://shop.test/a?x=1", "", jsonp), bypass);
    assert!(titles("https://shop.test/b", "", jsonp).is_empty());
    assert_eq!(titles("https://shop.test/a?x=2", "", jsonp), bypass);
    assert_eq!(titles("https://other.test/b", "", jsonp), bypass);

    // One nonce on two pages.
    let nonce = "Content-Security-Policy: script-src 'nonce-bm9uY2Utd2l0aC0xMjgtYml0cw=='\r\n";
    let asks = "X-Nonce: bm9uY2Utd2l0aC0xMjgtYml0cw==\r\n";
    assert!(titles("https://n.test/1", "", nonce).is_empty());
    assert!(titles("https://n.test/1", "", nonce).is_empty(), "a rescan");
    assert!(
        titles("https://n.test/2", asks, nonce).is_empty(),
        "a script asked for it"
    );
    let reused = ["The CSP nonce is used again"];
    assert_eq!(titles("https://n.test/2", "", nonce), reused);
    assert!(titles("https://n.test/1", "", nonce).is_empty());
    assert!(titles("https://m.test/2", "", nonce).is_empty());

    // The hosts, worst first, and a run on pasted headers.
    let tree = ext.render("workbench", "{}").unwrap().unwrap();
    let shown = ui::to_text(&ui::check(&tree, &commands).unwrap());
    assert!(
        shown.contains("bare.test") && shown.contains("shop.test"),
        "{shown}"
    );
    let form = r#""form":{"headers":"script-src 'unsafe-inline'","url":""}"#;
    let out = ext
        .run_command(
            "audit",
            &format!("{{{form}}}"),
            None::<(Box<dyn Sender>, u32)>,
        )
        .unwrap()
        .result
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["csp"], "ineffective");
    assert_eq!(v["findings"][0]["id"], "unsafe-inline");
    let ctx = format!(r#"{{{form},"result":{{"command":"audit","ok":true,"output":{out}}}}}"#);
    let tree = ext.render("workbench", &ctx).unwrap().unwrap();
    let shown = ui::to_text(&ui::check(&tree, &commands).unwrap());
    assert!(shown.contains("Inline scripts are allowed"), "{shown}");
    assert!(shown.contains("'strict-dynamic'"), "{shown}");

    // The tab and the column of a flow, with the largest body a view gets.
    let flow = |kind: &str| {
        serde_json::json!({ "flow": {
            "id": 1, "method": "GET", "url": "https://shop.test/a", "status": 200,
            "request": { "head": "GET /a HTTP/1.1\r\n\r\n", "body": "", "body_cut": false },
            "response": {
                "head": format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n{jsonp}\r\n"),
                "body": "<p>\"\n".repeat((256 << 10) / 5),
                "body_cut": true,
            },
        }})
        .to_string()
    };
    let tree = ext.render("flow", &flow("text/html")).unwrap().unwrap();
    let shown = ui::to_text(&ui::check(&tree, &commands).unwrap());
    assert!(shown.contains("Grade F"), "{shown}");
    assert!(shown.contains("ajax.googleapis.com"), "{shown}");
    for (kind, grade) in [("text/html", "F"), ("application/json", "")] {
        let out = ext
            .run_command("column-grade", &flow(kind), None::<(Box<dyn Sender>, u32)>)
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&out.result.unwrap()).unwrap();
        assert_eq!(v["text"], grade, "{kind}");
    }

    ext.run_command("clear", "{}", None::<(Box<dyn Sender>, u32)>)
        .unwrap()
        .result
        .unwrap();
    let tree = ext.render("workbench", "{}").unwrap().unwrap();
    let shown = ui::to_text(&ui::check(&tree, &commands).unwrap());
    assert!(
        shown.contains("None yet") && !shown.contains("shop.test"),
        "{shown}"
    );
}

/// A fake IIS responder for the short-name extension's loader test. It
/// recognises the planted 8.3 names and answers with the two signatures the
/// component parses out of an IIS error page (`404.11` when a wildcard
/// matches, `404.0` when it does not).
struct IisShortnameServer {
    vulnerable: bool,
    sent: u32,
}

impl IisShortnameServer {
    fn observe(&mut self, raw: &[u8]) -> (u16, Vec<u8>, Vec<u8>) {
        self.sent += 1;
        let raw = String::from_utf8_lossy(raw);
        let first = raw.lines().next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let path = parts.next().unwrap_or("/");
        let prefix = "/app/";
        let pattern = path
            .strip_prefix(prefix)
            .and_then(|p| p.strip_suffix("/a.aspx"))
            .unwrap_or("");
        let aliases = ["BACKUP~1.ASP", "SECRET~1"];
        let hit = self.vulnerable
            && (method == "GET" || method == "OPTIONS")
            && aliases
                .iter()
                .any(|alias| iis_wildcard_match(pattern, alias));
        if hit {
            (
                404,
                b"HTTP/1.1 404 Not Found\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: 311\r\n\r\n".to_vec(),
                b"HTTP Error 404.11 - The request is forbidden.\r\n".to_vec(),
            )
        } else {
            (
                404,
                b"HTTP/1.1 404 Not Found\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: 27\r\n\r\n".to_vec(),
                b"HTTP Error 404.0 - Not Found\r\n".to_vec(),
            )
        }
    }
}

impl Sender for IisShortnameServer {
    fn send(&mut self, _url: &str, raw: &[u8]) -> Result<HttpResponse, String> {
        let (status, head, body) = self.observe(raw);
        Ok(HttpResponse {
            status,
            head,
            body,
            flow_id: i64::from(self.sent),
        })
    }
}

fn iis_wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[test]
fn iis_shortname_example_loads_and_works() {
    let Some(bytes) = dist("iis-shortname", "iis-shortname.wasm") else {
        return;
    };
    let host = Host::new().unwrap();
    let component = host.compile(&bytes).unwrap();

    // It imports only the granted http-send capability and exports command + ui.
    let shape = host.shape(&component).unwrap();
    assert_eq!(
        shape.imports,
        [Capability::HttpSend].into_iter().collect::<BTreeSet<_>>(),
        "iis-shortname imports http-send, got {:?}",
        shape.imports
    );
    assert_eq!(
        shape.exports,
        [Export::Command, Export::Ui]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    let manifest =
        include_str!("../../../extensions/examples/iis-shortname/oxytalon-extension.toml");
    let manifest = oxytalon_ext::Manifest::parse(manifest).unwrap();
    manifest.check_shape(&shape).unwrap();
    assert_eq!(manifest.command("check").unwrap().max_sends, 8);
    assert_eq!(manifest.command("enumerate").unwrap().max_sends, 1000);

    let grants = [Capability::HttpSend].into_iter().collect();
    let mut ext = host
        .load(
            &component,
            &grants,
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();

    // check calibrates against the fake vulnerable IIS.
    let out = ext
        .run_command(
            "check",
            r#"{"url":"https://iis.test/app/"}"#,
            Some((
                Box::new(IisShortnameServer {
                    vulnerable: true,
                    sent: 0,
                }),
                8,
            )),
        )
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.result.unwrap()).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["enumerable"], true, "{v}");
    assert_eq!(v["method"], "GET", "{v}");
    assert_eq!(v["exists"]["status"], 404, "{v}");
    assert_eq!(v["exists"]["sub_status"], 11, "{v}");
    assert_eq!(v["missing"]["sub_status"], 0, "{v}");
    assert_eq!(out.sends, v["requests"].as_u64().unwrap() as u32);

    // A uniform twin is not enumerable (GET then OPTIONS).
    let out = ext
        .run_command(
            "check",
            r#"{"url":"https://iis.test/app/"}"#,
            Some((
                Box::new(IisShortnameServer {
                    vulnerable: false,
                    sent: 0,
                }),
                8,
            )),
        )
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out.result.unwrap()).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["enumerable"], false, "{v}");
    assert_eq!(v["method"], "GET", "{v}");
    assert_eq!(out.sends, 8);

    // enumerate recovers both aliases through the real host connector.
    let out = ext
        .run_command(
            "enumerate",
            r#"{"url":"https://iis.test","dir":"/app","max_requests":1000}"#,
            Some((
                Box::new(IisShortnameServer {
                    vulnerable: true,
                    sent: 0,
                }),
                1000,
            )),
        )
        .unwrap();
    assert!(out.sends <= 1000, "{} sends", out.sends);
    let v: serde_json::Value = serde_json::from_str(&out.result.unwrap()).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["enumerable"], true, "{v}");
    assert_eq!(v["capped"], false, "{v}");
    assert_eq!(out.sends, v["requests"].as_u64().unwrap() as u32);
    let names = v["names"].as_array().unwrap();
    let aliases: Vec<&str> = names.iter().map(|n| n["alias"].as_str().unwrap()).collect();
    assert!(aliases.contains(&"BACKUP~1.ASP"), "{aliases:?}");
    assert!(aliases.contains(&"SECRET~1"), "{aliases:?}");
    let dir = names.iter().find(|n| n["alias"] == "SECRET~1").unwrap();
    assert_eq!(dir["is_dir"], true, "{dir}");
    assert!(dir["evidence_path"].as_str().unwrap().contains("SECRET~1"));
    assert!(dir["evidence_flow"].as_i64().unwrap() > 0);

    // The workbench view renders a tree the host's vocabulary accepts and
    // shows the recovered names after an enumerate.
    let result_json = serde_json::json!({
        "command": "enumerate",
        "ok": true,
        "output": v,
    });
    let ctx = serde_json::json!({
        "form": {"url": "https://iis.test", "dir": "/app"},
        "result": result_json,
    });
    let tree = ext.render("workbench", &ctx.to_string()).unwrap().unwrap();
    let node = ui::check(&tree, &["check", "enumerate"]).expect("valid workbench tree");
    let text = ui::to_text(&node);
    assert!(text.contains("BACKUP~1.ASP"), "{text}");
    assert!(text.contains("SECRET~1"), "{text}");
}
