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
        r#"(import "oxytalon:extension/http-send@0.1.0" (instance))"#,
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
