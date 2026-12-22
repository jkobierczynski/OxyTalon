//! Components written in the text format, so the tests need no wasm
//! toolchain: a well-behaved check and generator, and hostile ones (a loop,
//! a memory bomb, deep recursion, ungranted and unknown imports).

use super::*;

use crate::samples::{generator, logging_generator, status_check};

fn host() -> Host {
    Host::new().unwrap()
}

fn load(h: &Host, wat: &str, grants: &[Capability]) -> Result<Loaded, Error> {
    let c = h.compile(wat.as_bytes())?;
    h.load(
        &c,
        &grants.iter().copied().collect(),
        Limits {
            fuel: 5_000_000,
            memory: 4 << 20,
            ..Limits::default()
        },
        Box::new(NoServices::default()),
    )
}

fn exchange(status: u16) -> Exchange {
    Exchange {
        method: "GET".into(),
        url: "https://example.test/".into(),
        status,
        request_head: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        request_body: vec![],
        response_head: b"HTTP/1.1 500 Oops\r\n\r\n".to_vec(),
        response_body: b"stack trace".to_vec(),
    }
}

#[test]
fn a_generator_returns_payloads() {
    let h = host();
    let mut x = load(&h, &generator("(i32.const 32)"), &[]).unwrap();
    assert_eq!(
        x.shape().exports,
        [Export::PayloadGenerator].into_iter().collect()
    );
    let p = x.generate("{}").unwrap();
    assert_eq!(p, vec![b"abc".to_vec(), b"xy".to_vec()]);
    // Calls can repeat; each gets its own fuel.
    assert_eq!(x.generate("{\"n\":1}").unwrap().len(), 2);
    assert!(x.check(&exchange(500)).is_err(), "no passive check here");
}

#[test]
fn a_passive_check_reports_issues() {
    let h = host();
    let mut x = load(&h, &status_check(), &[]).unwrap();
    let c = x.check(&exchange(500)).unwrap();
    assert_eq!(c.issues.len(), 1);
    let i = &c.issues[0];
    assert_eq!(i.title, "server error");
    assert_eq!(i.severity, Severity::Medium);
    assert_eq!(
        (i.detail.as_str(), i.evidence.as_str()),
        ("status 500", "500")
    );
    assert_eq!(i.param, None);
    assert!(x.check(&exchange(200)).unwrap().issues.is_empty());
}

#[test]
fn granted_log_reaches_the_services_and_ungranted_is_refused() {
    let h = host();
    let wat = logging_generator();
    // Not granted: refused before it runs, naming the import.
    let err = load(&h, &wat, &[]).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(
        err.message.contains("oxytalon:extension/log@0.1.0"),
        "{}",
        err.message
    );

    let c = h.compile(wat.as_bytes()).unwrap();
    assert_eq!(
        h.shape(&c).unwrap().imports,
        [Capability::Log].into_iter().collect()
    );

    struct Shared(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
    impl Services for Shared {
        fn log(&mut self, _level: Level, message: &str) {
            self.0.lock().unwrap().push(message.to_string());
        }
        fn storage_get(&mut self, _: &str) -> Option<Vec<u8>> {
            None
        }
        fn storage_set(&mut self, _: &str, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn storage_delete(&mut self, _: &str) {}
    }
    let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut x = h
        .load(
            &c,
            &[Capability::Log].into_iter().collect(),
            Limits::default(),
            Box::new(Shared(lines.clone())),
        )
        .unwrap();
    assert_eq!(x.generate("{}").unwrap().len(), 2);
    assert_eq!(*lines.lock().unwrap(), vec!["hello from wasm".to_string()]);
}

#[test]
fn imports_the_host_does_not_offer_are_refused() {
    let h = host();
    for import in [
        r#"(import "wasi:filesystem/types@0.2.0" (instance))"#,
        r#"(import "wasi:sockets/tcp@0.2.0" (instance))"#,
        r#"(import "oxytalon:extension/flows@0.1.0" (instance))"#,
    ] {
        let wat =
            generator("(i32.const 32)").replacen("(component", &format!("(component {import}"), 1);
        let c = h.compile(wat.as_bytes()).unwrap();
        let err = h
            .load(
                &c,
                &Capability::ALL.into_iter().collect(),
                Limits::default(),
                Box::new(NoServices::default()),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{import}");
        assert!(err.message.contains("does not offer"), "{}", err.message);
    }
}

#[test]
fn an_endless_loop_runs_out_of_fuel_and_faults() {
    let h = host();
    let mut x = load(&h, &generator("(loop (br 0)) (i32.const 32)"), &[]).unwrap();
    let t = std::time::Instant::now();
    let err = x.generate("{}").unwrap_err();
    assert!(err.message.contains("fuel"), "{}", err.message);
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
    // Faulted: not called again until loaded afresh.
    assert!(x.faulted().is_some());
    let again = x.generate("{}").unwrap_err();
    assert_eq!(again.code, ErrorCode::Conflict);
}

#[test]
fn a_memory_bomb_hits_the_limit() {
    let h = host();
    // Grow by 64 KiB pages until it fails; the host's limit makes it trap.
    let body =
        "(loop (br_if 0 (i32.ne (memory.grow (i32.const 16)) (i32.const -1)))) (i32.const 32)";
    let mut x = load(&h, &generator(body), &[]).unwrap();
    let err = x.generate("{}").unwrap_err();
    assert!(x.faulted().is_some(), "{err:?}");
}

#[test]
fn deep_recursion_traps() {
    let h = host();
    let wat = generator("(call $deep (i32.const 0)) (i32.const 32)").replace(
        r#"(func (export "generate")"#,
        r#"(func $deep (param i32) (call $deep (i32.add (local.get 0) (i32.const 1))))
    (func (export "generate")"#,
    );
    let mut x = load(&h, &wat, &[]).unwrap();
    let err = x.generate("{}").unwrap_err();
    assert!(x.faulted().is_some(), "{err:?}");
}

#[test]
fn garbage_is_not_a_component() {
    let h = host();
    let err = h.compile(b"\0asm\x01\0\0\0").unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(h.compile(b"not wasm at all").is_err());
}

#[test]
fn an_export_with_the_wrong_signature_is_refused_at_load() {
    let h = host();
    // `generate` taking a u32 instead of a string.
    let wat = r#"(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "generate") (param i32) (result i32) (i32.const 0)))
  (core instance $i (instantiate $m))
  (func $generate (param "params" u32) (result (result (list (list u8)) (error string)))
    (canon lift (core func $i "generate") (memory (core memory $i "memory"))))
  (instance $pg (export "generate" (func $generate)))
  (export "oxytalon:extension/payload-generator@0.1.0" (instance $pg))
)"#;
    let err = load(&h, wat, &[]).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(err.message.contains("does not fit"), "{}", err.message);
}

type Calls = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

struct FakeSender {
    calls: Calls,
    refuse: bool,
}

impl crate::Sender for FakeSender {
    fn send(&mut self, url: &str, raw: &[u8]) -> Result<crate::HttpResponse, String> {
        self.calls
            .lock()
            .unwrap()
            .push((url.to_string(), raw.to_vec()));
        if self.refuse {
            return Err("out of scope".into());
        }
        Ok(crate::HttpResponse {
            status: 200,
            head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            body: b"hi".to_vec(),
            flow_id: 7,
        })
    }
}

#[test]
fn commands_send_only_through_the_sender_they_are_given() {
    let host = Host::new().unwrap();
    let c = host.compile(samples::sender_command().as_bytes()).unwrap();
    let shape = host.shape(&c).unwrap();
    assert!(shape.imports.contains(&Capability::HttpSend));
    assert!(shape.exports.contains(&Export::Command));
    let m = crate::Manifest::parse(&samples::sender_manifest("pinger", "send")).unwrap();
    m.check_shape(&shape).unwrap();
    assert_eq!(m.command("ping").unwrap().max_sends, 2);

    // Not granted: refused at load.
    assert!(
        host.load(
            &c,
            &Grants::new(),
            Limits::default(),
            Box::new(NoServices::default())
        )
        .is_err()
    );
    let grants: Grants = [Capability::HttpSend].into_iter().collect();
    let mut x = host
        .load(
            &c,
            &grants,
            Limits::default(),
            Box::new(NoServices::default()),
        )
        .unwrap();

    // Without a sender (risk below send) every send is refused.
    let out = x.run_command("ping", "\"http://a.test\"", None).unwrap();
    assert_eq!(out.result, Err("send refused".to_string()));
    assert_eq!(out.sends, 1);

    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sender = FakeSender {
        calls: calls.clone(),
        refuse: false,
    };
    let out = x
        .run_command(
            "ping",
            "\"http://a.test:8080\"",
            Some((Box::new(sender), 2)),
        )
        .unwrap();
    assert_eq!(out.result, Ok("\"sent\"".to_string()));
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &[(
            "http://a.test:8080".to_string(),
            samples::SENDER_REQUEST.to_vec()
        )]
    );

    // A host refusal reaches the extension as an error; the budget of a run
    // is enforced.
    let sender = FakeSender {
        calls: calls.clone(),
        refuse: true,
    };
    let out = x
        .run_command("ping", "\"http://b.test\"", Some((Box::new(sender), 1)))
        .unwrap();
    assert_eq!(out.result, Err("send refused".to_string()));
    let sender = FakeSender {
        calls: calls.clone(),
        refuse: false,
    };
    let out = x
        .run_command("ping", "\"http://b.test\"", Some((Box::new(sender), 0)))
        .unwrap();
    assert_eq!(out.result, Err("send refused".to_string()));
    assert_eq!(calls.lock().unwrap().len(), 2, "no send past max_sends");
    // Many calls in a row stay within memory.
    for _ in 0..50 {
        x.run_command("ping", "\"http://a.test\"", None).unwrap();
    }
}

#[test]
fn command_manifests_are_checked() {
    let ok = samples::sender_manifest("pinger", "send");
    crate::Manifest::parse(&ok).unwrap();
    for (from, to) in [
        ("max_sends = 2", "max_sends = 0"),
        ("max_sends = 2", "max_sends = 5000"),
        ("risk = \"send\"", "risk = \"root\""),
        ("name = \"ping\"", "name = \"Ping!\""),
        ("capabilities = [\"http-send\"]", "capabilities = []"),
    ] {
        assert!(ok.contains(from), "{from}");
        assert!(
            crate::Manifest::parse(&ok.replace(from, to)).is_err(),
            "{to} accepted"
        );
    }
    // max_sends belongs to risk send only.
    let change = samples::sender_manifest("pinger", "change");
    crate::Manifest::parse(&change).unwrap();
    assert!(crate::Manifest::parse(&format!("{change}max_sends = 1\n")).is_err());
    // provides command needs commands, and the other way round.
    let no_cmds = samples::manifest("p", &["command"], &[]);
    assert!(crate::Manifest::parse(&no_cmds).is_err());
}

fn hook_message(direction: traffic_hook::Direction, status: u16) -> traffic_hook::Message {
    traffic_hook::Message {
        direction,
        method: "GET".into(),
        url: "http://example.test:80/".into(),
        status,
        head: b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".to_vec(),
        body: Some(b"hi".to_vec()),
    }
}

#[test]
fn a_traffic_hook_replaces_drops_and_passes() {
    use traffic_hook::{Direction, Verdict};
    let h = host();
    let wat = crate::samples::tagging_hook();
    // The hook needs the traffic grant.
    let err = load(&h, &wat, &[]).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    assert!(err.message.contains("traffic"), "{}", err.message);
    let c = h.compile(wat.as_bytes()).unwrap();
    let mut x = h
        .load(
            &c,
            &[Capability::Traffic].into_iter().collect(),
            Limits::hook(),
            Box::new(NoServices::default()),
        )
        .unwrap();
    assert_eq!(
        x.shape().exports,
        [Export::TrafficHook].into_iter().collect()
    );
    assert!(x.shape().imports.is_empty(), "traffic is not an import");
    match x.on_message(&hook_message(Direction::Request, 0)).unwrap() {
        Verdict::Replace(r) => {
            assert_eq!(
                r.head,
                b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Ext: 1\r\n\r\n".to_vec()
            );
            assert_eq!(r.body.as_deref(), Some(&b"hi"[..]));
        }
        v => panic!("{v:?}"),
    }
    match x
        .on_message(&hook_message(Direction::Response, 418))
        .unwrap()
    {
        Verdict::Drop(why) => assert_eq!(why, "teapot"),
        v => panic!("{v:?}"),
    }
    assert!(matches!(
        x.on_message(&hook_message(Direction::Response, 200))
            .unwrap(),
        Verdict::Pass
    ));
    assert!(x.generate("{}").is_err(), "no generator here");
}

#[test]
fn a_spinning_hook_runs_out_of_fuel_and_faults() {
    let h = host();
    let c = h
        .compile(crate::samples::spinning_hook().as_bytes())
        .unwrap();
    let mut x = h
        .load(
            &c,
            &[Capability::Traffic].into_iter().collect(),
            Limits::hook(),
            Box::new(NoServices::default()),
        )
        .unwrap();
    let t = std::time::Instant::now();
    let err = x
        .on_message(&hook_message(traffic_hook::Direction::Request, 0))
        .unwrap_err();
    assert!(err.message.contains("fuel"), "{}", err.message);
    assert!(x.faulted().is_some());
    eprintln!("hook out of fuel after {:?}", t.elapsed());
    // Faulted: refused until loaded again.
    let err = x
        .on_message(&hook_message(traffic_hook::Direction::Request, 0))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
}

#[test]
fn hook_manifests_match_the_sample() {
    let h = host();
    let m = Manifest::parse(&crate::samples::hook_manifest("tagger", "body = true")).unwrap();
    let shape = h
        .shape(
            &h.compile(crate::samples::tagging_hook().as_bytes())
                .unwrap(),
        )
        .unwrap();
    m.check_shape(&shape).unwrap();
}

#[test]
fn the_redirecting_sample_returns_its_head() {
    let h = host();
    let c = h
        .compile(crate::samples::redirecting_hook().as_bytes())
        .unwrap();
    let mut x = h
        .load(
            &c,
            &[Capability::Traffic].into_iter().collect(),
            Limits::hook(),
            Box::new(NoServices::default()),
        )
        .unwrap();
    match x
        .on_message(&hook_message(traffic_hook::Direction::Request, 0))
        .unwrap()
    {
        traffic_hook::Verdict::Replace(r) => {
            assert_eq!(r.head, crate::samples::REDIRECT_HEAD);
            assert_eq!(r.body, None);
        }
        v => panic!("{v:?}"),
    }
}

/// A prober that answers every send with `status`, records what it got
/// and injects by appending the payload.
struct FakeProber {
    status: u16,
    sent: Calls,
}

impl Prober for FakeProber {
    fn send(&mut self, raw: &[u8]) -> Result<ProbeResponse, String> {
        let mut s = self.sent.lock().unwrap();
        s.push((String::new(), raw.to_vec()));
        Ok(ProbeResponse {
            id: s.len() as u32,
            status: self.status,
            head: b"HTTP/1.1 500 Oops\r\n\r\n".to_vec(),
            body: Vec::new(),
        })
    }
    fn inject(&mut self, payload: &str) -> Result<Vec<u8>, String> {
        Ok(format!("GET /?q={payload} HTTP/1.1\r\n\r\n").into_bytes())
    }
    fn stopped(&mut self) -> bool {
        false
    }
}

fn rule_target(point: bool) -> active_rule::Target {
    active_rule::Target {
        rule: "server-error".into(),
        base_request: b"GET /?q=1 HTTP/1.1\r\n\r\n".to_vec(),
        base_status: 200,
        base_body: b"ok".to_vec(),
        point: point.then(|| active_rule::Point {
            label: "query:q".into(),
            value: "1".into(),
        }),
        strength: "medium".into(),
    }
}

#[test]
fn an_active_rule_probes_only_through_its_prober() {
    let h = host();
    let wat = crate::samples::error_rule();
    // The probe import needs the grant.
    assert_eq!(
        load(&h, &wat, &[]).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    let mut x = load(&h, &wat, &[Capability::Probe]).unwrap();
    assert_eq!(x.shape().imports, [Capability::Probe].into_iter().collect());
    assert_eq!(
        x.shape().exports,
        [Export::ActiveRule].into_iter().collect()
    );
    let sent: Calls = Default::default();
    let prober = |status| {
        Box::new(FakeProber {
            status,
            sent: sent.clone(),
        })
    };
    let s = x.scan(&rule_target(true), prober(500)).unwrap();
    assert_eq!(s.probes, 1);
    assert_eq!(s.reports.len(), 1);
    let r = &s.reports[0];
    assert_eq!(r.probe, 1);
    assert_eq!(r.param.as_deref(), Some("query:q"));
    assert_eq!(
        (r.payload.as_str(), r.evidence.as_str()),
        (crate::samples::RULE_PAYLOAD, "500")
    );
    assert_eq!(r.confidence, active_rule::Confidence::Medium);
    assert_eq!(
        sent.lock().unwrap()[0].1,
        b"GET /?q=zzext HTTP/1.1\r\n\r\n".to_vec()
    );
    // A healthy answer, or no point: nothing.
    assert!(
        x.scan(&rule_target(true), prober(200))
            .unwrap()
            .reports
            .is_empty()
    );
    assert!(
        x.scan(&rule_target(false), prober(500))
            .unwrap()
            .reports
            .is_empty()
    );
    assert_eq!(sent.lock().unwrap().len(), 2, "no probe without a point");
    let m = Manifest::parse(&crate::samples::rule_manifest("errs")).unwrap();
    m.check_shape(x.shape()).unwrap();
}

#[test]
fn a_view_renders_a_tree_the_host_checks() {
    let h = host();
    let mut x = load(&h, &crate::samples::view_sample(), &[]).unwrap();
    let m = Manifest::parse(&crate::samples::view_manifest("echo", None)).unwrap();
    m.check_shape(x.shape()).unwrap();
    assert!(x.shape().exports.contains(&Export::Ui));
    let ctx = r#"{"view":"main","form":{"q":"hello"}}"#;
    let tree = x.render("main", ctx).unwrap().unwrap();
    let node = crate::ui::check(&tree, &["echo"]).unwrap();
    let mut seen = None;
    crate::ui::walk(&node, &mut |n| {
        if let crate::ui::Node::Button { params, .. } = n {
            seen = params.clone();
        }
    });
    assert_eq!(seen.unwrap()["ctx"]["form"]["q"], "hello");
    assert_eq!(crate::ui::form_values(&node)["q"], "hi");
    // The command the button names answers with its params.
    let out = x.run_command("echo", r#"{"a":1}"#, None).unwrap();
    assert_eq!(out.result.unwrap(), r#"{"a":1}"#);
    // A tree naming an undeclared command is refused by the check.
    let bad = x.render("broken", "{}").unwrap().unwrap();
    assert!(
        crate::ui::check(&bad, &["echo"])
            .unwrap_err()
            .message
            .contains("does not declare")
    );
    // Without a ui export there is nothing to render.
    let mut g = load(&h, &generator("(i32.const 32)"), &[]).unwrap();
    assert!(g.render("main", "{}").is_err());
}

#[test]
fn view_manifests_are_checked() {
    let ok = crate::samples::view_manifest("echo", Some("path:/api*"));
    let m = Manifest::parse(&ok).unwrap();
    assert_eq!(m.views.len(), 5);
    assert_eq!(m.view("flowtab").unwrap().kind, manifest::ViewKind::Message);
    assert_eq!(
        m.view("settings").unwrap().kind,
        manifest::ViewKind::Settings
    );
    assert_eq!(
        m.view("flowtab").unwrap().when.as_deref(),
        Some("path:/api*")
    );
    assert_eq!(
        m.view("findingtab").unwrap().kind,
        manifest::ViewKind::Finding
    );
    // The sample also declares two context actions.
    assert_eq!(m.actions.len(), 2);
    let a = m.action("on-flow").unwrap();
    assert_eq!(a.command, "echo");
    assert_eq!(a.target, manifest::ActionTarget::Flows);
    assert_eq!(
        m.action("on-finding").unwrap().target,
        manifest::ActionTarget::Finding
    );
    // A finding view may carry a `when` (a check-id glob).
    let fv = ok.replace(
        "name = \"findingtab\"\ntitle = \"Echo finding\"\nkind = \"finding\"\n",
        "name = \"findingtab\"\ntitle = \"Echo finding\"\nkind = \"finding\"\nwhen = \"ext:*\"\n",
    );
    assert_eq!(
        Manifest::parse(&fv)
            .unwrap()
            .view("findingtab")
            .unwrap()
            .when
            .as_deref(),
        Some("ext:*")
    );
    let bad = [
        // ui without views, views without ui.
        ok.split("\n[[view]]").next().unwrap().to_string(),
        ok.replace("\"command\", \"ui\"", "\"command\""),
        ok.replace("name = \"main\"", "name = \"Main\""),
        ok.replace("name = \"broken\"", "name = \"main\""),
        ok.replace(
            "kind = \"tool\"\ndescription",
            "kind = \"window\"\ndescription",
        ),
        ok.replace("title = \"Echo\"", "title = \"\""),
        ok.replace(
            "kind = \"tool\"\ndescription = \"Echoes\"",
            "kind = \"tool\"\nwhen = \"host:x\"",
        ),
        // A settings view takes no `when` either.
        ok.replace(
            "name = \"settings\"\ntitle = \"Echo settings\"\nkind = \"settings\"\n",
            "name = \"settings\"\ntitle = \"Echo settings\"\nkind = \"settings\"\nwhen = \"host:x\"\n",
        ),
        ok.replace("title = \"Broken\"", "title = \"B\"\nicon = \"x\""),
    ];
    for b in bad {
        assert!(Manifest::parse(&b).is_err(), "{b}");
    }
}

#[test]
fn action_tables_are_checked() {
    let ok = crate::samples::view_manifest("echo", None);
    assert!(Manifest::parse(&ok).is_ok());
    let bad = [
        // Names a command the manifest does not declare.
        ok.replace(
            "command = \"echo\"\ntarget = \"flows\"",
            "command = \"nope\"\ntarget = \"flows\"",
        ),
        // An unknown target.
        ok.replace("target = \"flows\"", "target = \"project\""),
        // A name that is not a slug.
        ok.replace("name = \"on-flow\"", "name = \"On-Flow\""),
        // Two actions with the same name.
        ok.replace("name = \"on-finding\"", "name = \"on-flow\""),
        // A missing title.
        ok.replace("title = \"Echo this flow\"", "title = \"\""),
    ];
    for b in &bad {
        assert!(Manifest::parse(b).is_err(), "{b}");
    }
    // Actions without `command` in provides are refused.
    let no_cmd = "id = \"xx\"\nname = \"X\"\nversion = \"1\"\napi = \"0.1\"\ncomponent = \"x.wasm\"\n\
         provides = [\"passive-check\"]\n\
         \n[[action]]\nname = \"a\"\ntitle = \"A\"\ncommand = \"c\"\ntarget = \"flows\"\n";
    let e = Manifest::parse(no_cmd).unwrap_err();
    assert!(e.message.contains("provide command"), "{}", e.message);
}

#[test]
fn transform_tables_are_checked() {
    let ok = crate::samples::view_manifest("echo", None);
    let m = Manifest::parse(&ok).unwrap();
    assert_eq!(m.transforms.len(), 1);
    let t = m.transform("echo-bytes").unwrap();
    assert_eq!(t.command, "echo");
    assert_eq!(t.title, "Echo bytes");
    let bad = [
        // Names a command the manifest does not declare.
        ok.replace(
            "name = \"echo-bytes\"\ntitle = \"Echo bytes\"\ncommand = \"echo\"",
            "name = \"echo-bytes\"\ntitle = \"Echo bytes\"\ncommand = \"nope\"",
        ),
        // A name that is not a slug.
        ok.replace("name = \"echo-bytes\"", "name = \"Echo\""),
        // A missing title.
        ok.replace("title = \"Echo bytes\"", "title = \"\""),
    ];
    for b in &bad {
        assert!(Manifest::parse(b).is_err(), "{b}");
    }
    // Transforms without `command` in provides are refused.
    let no_cmd = "id = \"xx\"\nname = \"X\"\nversion = \"1\"\napi = \"0.1\"\ncomponent = \"x.wasm\"\n\
         provides = [\"passive-check\"]\n\
         \n[[transform]]\nname = \"t\"\ntitle = \"T\"\ncommand = \"c\"\n";
    let e = Manifest::parse(no_cmd).unwrap_err();
    assert!(e.message.contains("provide command"), "{}", e.message);
}

#[test]
fn a_static_view_returns_its_tree() {
    let tree = r#"{"type":"heading","text":"Fixed"}"#;
    let mut x = load(&host(), &crate::samples::static_view(tree), &[]).unwrap();
    assert_eq!(x.render("main", "{}").unwrap().unwrap(), tree);
    if let Ok(dir) = std::env::var("OXYTALON_DUMP_VIEW") {
        // Writes a demo bundle (for screenshots).
        let demo = include_str!("demo_view.json");
        std::fs::write(
            format!("{dir}/demo.wat"),
            crate::samples::static_view(demo.trim()),
        )
        .unwrap();
        std::fs::write(
            format!("{dir}/oxytalon-extension.toml"),
            crate::samples::view_manifest("demo", None),
        )
        .unwrap();
    }
}

#[test]
fn settings_are_read_through_their_own_import() {
    struct Given;
    impl Services for Given {
        fn log(&mut self, _: Level, _: &str) {}
        fn storage_get(&mut self, _: &str) -> Option<Vec<u8>> {
            None
        }
        fn storage_set(&mut self, _: &str, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn storage_delete(&mut self, _: &str) {}
        fn setting(&mut self, name: &str) -> Option<String> {
            (name == "path").then(|| "\"/api\"".into())
        }
    }
    let h = host();
    let c = h
        .compile(crate::samples::settings_generator().as_bytes())
        .unwrap();
    let shape = h.shape(&c).unwrap();
    assert!(shape.settings && shape.imports.is_empty(), "no capability");
    let mut x = h
        .load(&c, &Grants::new(), Limits::default(), Box::new(Given))
        .unwrap();
    assert_eq!(x.generate("path").unwrap(), vec![b"\"/api\"".to_vec()]);
    assert!(x.generate("other").is_err());

    // The manifest and the component say the same about settings.
    let plain = crate::samples::manifest("conf", &["payload-generator"], &[]);
    let with = format!("{plain}\n[[setting]]\nname = \"path\"\ntitle = \"P\"\ntype = \"text\"\n");
    let check = |m: &str, s: &Shape| Manifest::parse(m).unwrap().check_shape(s);
    check(&with, &shape).unwrap();
    assert!(check(&plain, &shape).is_err());
    let none = h
        .shape(&h.compile(generator("(i32.const 32)").as_bytes()).unwrap())
        .unwrap();
    check(&plain, &none).unwrap();
    assert!(check(&with, &none).is_err());
}
