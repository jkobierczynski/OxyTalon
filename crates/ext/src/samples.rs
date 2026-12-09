//! Small components in the WebAssembly text format, for tests here and in
//! the crates that use the host (core, CLI, MCP, desktop): a payload
//! generator, a passive check and a generator that logs. They need no
//! wasm toolchain; [`crate::Host::compile`] accepts the text format.

/// A bump allocator and an exported memory, shared by the modules below.
const ALLOC: &str = r#"
    (memory (export "memory") 1)
    (global $heap (mut i32) (i32.const 4096))
    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
      (local $r i32)
      (local.set $r
        (i32.and
          (i32.add (global.get $heap) (i32.sub (local.get 2) (i32.const 1)))
          (i32.xor (i32.sub (local.get 2) (i32.const 1)) (i32.const -1))))
      (global.set $heap (i32.add (local.get $r) (local.get 3)))
      (local.get $r))
"#;

/// A payload generator whose core function is `body` (params: ptr, len;
/// returns a pointer to the result area). Data: "abc" at 0, "xy" at 8, the
/// list at 16, an ok result at 32.
pub fn generator(body: &str) -> String {
    format!(
        r#"(component
  (core module $m
    {ALLOC}
    (data (i32.const 0) "abc")
    (data (i32.const 8) "xy")
    (data (i32.const 16) "\00\00\00\00\03\00\00\00\08\00\00\00\02\00\00\00")
    (data (i32.const 32) "\00\00\00\00\10\00\00\00\02\00\00\00")
    (func (export "generate") (param i32 i32) (result i32) {body})
  )
  (core instance $i (instantiate $m))
  (func $generate (param "params" string) (result (result (list (list u8)) (error string)))
    (canon lift (core func $i "generate") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (instance $pg (export "generate" (func $generate)))
  (export "oxytalon:extension/payload-generator@0.1.0" (instance $pg))
)"#
    )
}

/// The types of `exchange` and `issue`, as a component spells them.
const TYPES: &str = r#"
  (type $severity_t (enum "info" "low" "medium" "high" "critical"))
  (export $severity "severity" (type $severity_t))
  (type $exchange_t (record
    (field "method" string) (field "url" string) (field "status" u16)
    (field "request-head" (list u8)) (field "request-body" (list u8))
    (field "response-head" (list u8)) (field "response-body" (list u8))))
  (export $exchange "exchange" (type $exchange_t))
  (type $issue_t (record
    (field "title" string) (field "severity" $severity) (field "detail" string)
    (field "evidence" string) (field "param" (option string))))
  (export $issue "issue" (type $issue_t))
"#;

/// A passive check: one issue when the status is 500, none otherwise.
/// Flat params: method (2), url (2), status, four lists (8).
pub fn status_check() -> String {
    format!(
        r#"(component
  {TYPES}
  (core module $m
    {ALLOC}
    (data (i32.const 0) "server error")
    (data (i32.const 16) "status 500")
    (data (i32.const 32) "500")
    ;; one issue at 64: title (0,12), severity medium (2), detail (16,10),
    ;; evidence (32,3), param none.
    (data (i32.const 64)
      "\00\00\00\00\0c\00\00\00\02\00\00\00\10\00\00\00\0a\00\00\00\20\00\00\00\03\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00")
    ;; result areas: (64, 1) at 128, (0, 0) at 136.
    (data (i32.const 128) "\40\00\00\00\01\00\00\00\00\00\00\00\00\00\00\00")
    (func (export "check")
      (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (if (result i32) (i32.eq (local.get 4) (i32.const 500))
        (then (i32.const 128))
        (else (i32.const 136))))
  )
  (core instance $i (instantiate $m))
  (func $check (param "ex" $exchange) (result (list $issue))
    (canon lift (core func $i "check") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (instance $pc
    (export "severity" (type $severity))
    (export "exchange" (type $exchange))
    (export "issue" (type $issue))
    (export "check" (func $check)))
  (export "oxytalon:extension/passive-check@0.1.0" (instance $pc))
)"#
    )
}

/// A generator that writes a log line through the `log` import first.
pub fn logging_generator() -> String {
    format!(
        r#"(component
  (type $level (enum "debug" "info" "warn" "error"))
  (import "oxytalon:extension/log@0.1.0" (instance $log
    (export "level" (type $lv (eq $level)))
    (export "log" (func (param "level" $lv) (param "message" string)))))
  (core module $mem
    {ALLOC}
    (data (i32.const 0) "abc")
    (data (i32.const 8) "xy")
    (data (i32.const 16) "\00\00\00\00\03\00\00\00\08\00\00\00\02\00\00\00")
    (data (i32.const 32) "\00\00\00\00\10\00\00\00\02\00\00\00")
    (data (i32.const 64) "hello from wasm")
  )
  (core instance $mi (instantiate $mem))
  (alias export $log "log" (func $log_f))
  (core func $log_c (canon lower (func $log_f) (memory (core memory $mi "memory"))))
  (core module $m
    (import "host" "log" (func $log (param i32 i32 i32)))
    (func (export "generate") (param i32 i32) (result i32)
      (call $log (i32.const 1) (i32.const 64) (i32.const 15))
      (i32.const 32))
  )
  (core instance $i (instantiate $m
    (with "host" (instance (export "log" (func $log_c))))))
  (func $generate (param "params" string) (result (result (list (list u8)) (error string)))
    (canon lift (core func $i "generate") (memory (core memory $mi "memory")) (realloc (core func $mi "cabi_realloc"))))
  (instance $pg (export "generate" (func $generate)))
  (export "oxytalon:extension/payload-generator@0.1.0" (instance $pg))
)"#
    )
}

/// A manifest for a sample (`provides` and `capabilities` as TOML arrays).
pub fn manifest(id: &str, provides: &[&str], capabilities: &[&str]) -> String {
    let list = |v: &[&str]| {
        v.iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "id = {id:?}\nname = \"Sample {id}\"\nversion = \"0.1.0\"\napi = \"0.1\"\n\
         description = \"A test extension\"\ncomponent = \"{id}.wat\"\n\
         capabilities = [{}]\nprovides = [{}]\n",
        list(capabilities),
        list(provides)
    )
}
