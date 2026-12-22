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

/// A generator whose one payload is the setting named by its params (the
/// bare name), as the host gives it; the error `not set` without a value.
pub fn settings_generator() -> String {
    format!(
        r#"(component
  (import "oxytalon:extension/settings@0.1.0" (instance $st
    (export "get" (func (param "name" string) (result (option string))))))
  (core module $mem
    {ALLOC}
    (data (i32.const 0) "not set")
    (data (i32.const 32) "\01\00\00\00\00\00\00\00\07\00\00\00")
  )
  (core instance $mi (instantiate $mem))
  (alias export $st "get" (func $get_f))
  (core func $get_c (canon lower (func $get_f) (memory (core memory $mi "memory")) (realloc (core func $mi "cabi_realloc"))))
  (core module $m
    (import "host" "get" (func $get (param i32 i32 i32)))
    (import "mem" "memory" (memory 1))
    ;; option<string> at 64: tag, ptr, len; ptr and len are the one payload.
    (func (export "generate") (param i32 i32) (result i32)
      (call $get (local.get 0) (local.get 1) (i32.const 64))
      (if (result i32) (i32.load8_u (i32.const 64))
        (then
          (i32.store (i32.const 80) (i32.const 0))
          (i32.store (i32.const 84) (i32.const 68))
          (i32.store (i32.const 88) (i32.const 1))
          (i32.const 80))
        (else (i32.const 32))))
  )
  (core instance $i (instantiate $m
    (with "host" (instance (export "get" (func $get_c))))
    (with "mem" (instance $mi))))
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

/// The request [`sender_command`] sends: `GET /ext` to `Host: 127.0.0.1`.
pub const SENDER_REQUEST: &[u8] = b"GET /ext HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

/// A command extension (any command name) that sends [`SENDER_REQUEST`] to
/// the URL given as its params (a JSON string: the quotes are dropped, no
/// escapes), then returns `"sent"` when the send
/// succeeded and the error `send refused` when the host refused it. With
/// the command's risk below `send` every send is refused.
pub fn sender_command() -> String {
    let alloc = ALLOC.replace(
        r#"(memory (export "memory") 1)"#,
        r#"(memory (export "memory") 32)"#,
    );
    format!(
        r#"(component
  (import "oxytalon:extension/http-send@0.1.0" (instance $hs
    (type $resp_t (record (field "status" u16) (field "head" (list u8)) (field "body" (list u8)) (field "flow-id" s64)))
    (export "http-response" (type $resp (eq $resp_t)))
    (export "send" (func (param "url" string) (param "raw" (list u8)) (result (result $resp (error string)))))))
  (core module $mem
    {alloc}
    (data (i32.const 0) "GET /ext HTTP/1.1\0d\0aHost: 127.0.0.1\0d\0a\0d\0a")
    (data (i32.const 128) "\22sent\22")
    (data (i32.const 160) "send refused")
    (data (i32.const 192) "\00\00\00\00\80\00\00\00\06\00\00\00")
    (data (i32.const 208) "\01\00\00\00\a0\00\00\00\0c\00\00\00")
  )
  (core instance $mi (instantiate $mem))
  (alias export $hs "send" (func $send_f))
  (core func $send_c (canon lower (func $send_f) (memory (core memory $mi "memory")) (realloc (core func $mi "cabi_realloc"))))
  (core module $m
    (import "host" "send" (func $send (param i32 i32 i32 i32 i32)))
    (import "mem" "memory" (memory 1))
    (func (export "run") (param i32 i32 i32 i32) (result i32)
      (call $send (i32.add (local.get 2) (i32.const 1)) (i32.sub (local.get 3) (i32.const 2)) (i32.const 0) (i32.const {len}) (i32.const 1024))
      (if (result i32) (i32.eqz (i32.load8_u (i32.const 1024)))
        (then (i32.const 192))
        (else (i32.const 208))))
  )
  (core instance $i (instantiate $m
    (with "host" (instance (export "send" (func $send_c))))
    (with "mem" (instance $mi))))
  (func $run (param "name" string) (param "params" string) (result (result string (error string)))
    (canon lift (core func $i "run") (memory (core memory $mi "memory")) (realloc (core func $mi "cabi_realloc"))))
  (instance $c (export "run" (func $run)))
  (export "oxytalon:extension/command@0.1.0" (instance $c))
)"#,
        len = SENDER_REQUEST.len()
    )
}

/// A manifest for [`sender_command`] with one command `ping` of `risk`
/// (`max_sends` only for `send`).
pub fn sender_manifest(id: &str, risk: &str) -> String {
    let sends = if risk == "send" {
        "max_sends = 2\n"
    } else {
        ""
    };
    format!(
        "{}\n[[command]]\nname = \"ping\"\ndescription = \"Send GET /ext to the URL given\"\nrisk = {risk:?}\n{sends}\
         params = {{ type = \"string\", description = \"the target URL\" }}\n",
        manifest(id, &["command"], &["http-send"])
    )
}

/// The types of the `traffic-hook` interface, as a component spells them.
const HOOK_TYPES: &str = r#"
  (type $direction_t (enum "request" "response"))
  (export $direction "direction" (type $direction_t))
  (type $message_t (record
    (field "direction" $direction) (field "method" string) (field "url" string)
    (field "status" u16) (field "head" (list u8)) (field "body" (option (list u8)))))
  (export $message "message" (type $message_t))
  (type $replacement_t (record (field "head" (list u8)) (field "body" (option (list u8)))))
  (export $replacement "replacement" (type $replacement_t))
  (type $verdict_t (variant (case "pass") (case "replace" $replacement) (case "drop" string)))
  (export $verdict "verdict" (type $verdict_t))
"#;

/// What [`tagging_hook`] adds to each request head.
pub const HOOK_HEADER: &str = "X-Ext: 1";

/// The function body of [`traffic_hook`] that [`tagging_hook`] uses.
/// Flat params: direction (0), method (1, 2), url (3, 4), status (5),
/// head (6, 7), body (8 = some, 9, 10).
const TAGGING: &str = r#"
      (if (i32.eqz (local.get 0))
        (then
          ;; The head without its final CRLF, then "X-Ext: 1\r\n\r\n".
          (memory.copy (i32.const 0x100000) (local.get 6) (i32.sub (local.get 7) (i32.const 2)))
          (memory.copy
            (i32.add (i32.const 0x100000) (i32.sub (local.get 7) (i32.const 2)))
            (i32.const 0) (i32.const 12))
          (i32.store8 (i32.const 64) (i32.const 1))
          (i32.store (i32.const 68) (i32.const 0x100000))
          (i32.store (i32.const 72) (i32.add (local.get 7) (i32.const 10)))
          ;; The body: the one it was given, when it was given one.
          (i32.store8 (i32.const 76) (local.get 8))
          (i32.store (i32.const 80) (local.get 9))
          (i32.store (i32.const 84) (local.get 10))
          (return (i32.const 64))))
      (if (i32.eq (local.get 5) (i32.const 418))
        (then (return (i32.const 96))))
      (i32.const 128)"#;

/// A traffic hook whose core function `on-message` has `body` (eleven i32
/// params, returns a pointer to the verdict). Data: "X-Ext: 1\r\n\r\n" at
/// 0, "teapot" at 32, a drop("teapot") verdict at 96, pass at 128, a
/// replace verdict with [`REDIRECT_HEAD`] (at 256) at 192; heads it builds
/// go at 1 MiB.
pub fn traffic_hook(body: &str) -> String {
    let alloc = ALLOC.replace(
        r#"(memory (export "memory") 1)"#,
        r#"(memory (export "memory") 32)"#,
    );
    format!(
        r#"(component
  {HOOK_TYPES}
  (core module $m
    {alloc}
    (data (i32.const 0) "X-Ext: 1\0d\0a\0d\0a")
    (data (i32.const 32) "teapot")
    (data (i32.const 96) "\02\00\00\00\20\00\00\00\06\00\00\00")
    (data (i32.const 128) "\00\00\00\00")
    (data (i32.const 192) "\01\00\00\00\00\01\00\00\29\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00")
    (data (i32.const 256) "GET /x HTTP/1.1\0d\0aHost: internal-admin\0d\0a\0d\0a")
    (func (export "on-message")
      (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32) {body})
  )
  (core instance $i (instantiate $m))
  (func $on (param "msg" $message) (result $verdict)
    (canon lift (core func $i "on-message") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (instance $th
    (export "direction" (type $direction))
    (export "message" (type $message))
    (export "replacement" (type $replacement))
    (export "verdict" (type $verdict))
    (export "on-message" (func $on)))
  (export "oxytalon:extension/traffic-hook@0.1.0" (instance $th))
)"#
    )
}

/// A hook that adds [`HOOK_HEADER`] to every request (an HTTP/1.x head)
/// and drops responses with status 418, passing everything else.
pub fn tagging_hook() -> String {
    traffic_hook(TAGGING)
}

/// A hook that replaces every request with [`REDIRECT_HEAD`] (a request
/// to `internal-admin`), passing responses.
pub fn redirecting_hook() -> String {
    traffic_hook("(if (i32.eqz (local.get 0)) (then (return (i32.const 192)))) (i32.const 128)")
}

/// The head [`redirecting_hook`] puts in place of every request's.
pub const REDIRECT_HEAD: &[u8] = b"GET /x HTTP/1.1\r\nHost: internal-admin\r\n\r\n";

/// A hook that never returns (it runs out of fuel every time).
pub fn spinning_hook() -> String {
    traffic_hook("(loop $l (br $l)) (unreachable)")
}

/// A manifest for a traffic hook with a `[hook]` table of `table` (TOML
/// lines; empty for the defaults).
pub fn hook_manifest(id: &str, table: &str) -> String {
    format!(
        "{}\n[hook]\n{table}\n",
        manifest(id, &["traffic-hook"], &["traffic"])
    )
}

/// What [`error_rule`] puts in the insertion point.
pub const RULE_PAYLOAD: &str = "zzext";

/// An active rule (any rule name, scope param): it injects
/// [`RULE_PAYLOAD`] into the unit's insertion point, sends that, and
/// reports one finding (confidence medium, on that probe, param = the
/// point's label, evidence `500`) when the response status is 500. Without
/// a point, or when a probe is refused, it reports nothing.
/// Flat params: rule (0, 1), base-request (2, 3), base-status (4),
/// base-body (5, 6), point (7 = some, label 8, 9, value 10, 11), strength
/// (12, 13).
pub fn error_rule() -> String {
    let alloc = ALLOC.replace(
        r#"(memory (export "memory") 1)"#,
        r#"(memory (export "memory") 32)"#,
    );
    format!(
        r#"(component
  (import "oxytalon:extension/probe@0.1.0" (instance $pr
    (type $resp_t (record (field "id" u32) (field "status" u16) (field "head" (list u8)) (field "body" (list u8))))
    (export "probe-response" (type $resp (eq $resp_t)))
    (export "send" (func (param "raw" (list u8)) (result (result $resp (error string)))))
    (export "inject" (func (param "payload" string) (result (result (list u8) (error string)))))))
  (type $point_t (record (field "label" string) (field "value" string)))
  (export $point "point" (type $point_t))
  (type $target_t (record
    (field "rule" string) (field "base-request" (list u8)) (field "base-status" u16)
    (field "base-body" (list u8)) (field "point" (option $point)) (field "strength" string)))
  (export $target "target" (type $target_t))
  (type $confidence_t (enum "low" "medium" "high"))
  (export $confidence "confidence" (type $confidence_t))
  (type $report_t (record
    (field "probe" u32) (field "param" (option string)) (field "payload" string)
    (field "evidence" string) (field "detail" string) (field "confidence" $confidence)))
  (export $report "report" (type $report_t))
  (core module $mem
    {alloc}
    (data (i32.const 0) "{RULE_PAYLOAD}")
    (data (i32.const 16) "500")
    (data (i32.const 32) "the server failed on the payload")
    ;; the report at 600: probe (set at run time), param some(label, set at
    ;; run time), payload (0, 5), evidence (16, 3), detail (32, 32), medium.
    (data (i32.const 616) "\00\00\00\00\05\00\00\00\10\00\00\00\03\00\00\00\20\00\00\00\20\00\00\00\01")
    ;; result lists: one report at 680, none at 688.
    (data (i32.const 680) "\58\02\00\00\01\00\00\00\00\00\00\00\00\00\00\00")
  )
  (core instance $mi (instantiate $mem))
  (alias export $pr "send" (func $send_f))
  (alias export $pr "inject" (func $inject_f))
  (core func $send_c (canon lower (func $send_f) (memory (core memory $mi "memory")) (realloc (core func $mi "cabi_realloc"))))
  (core func $inject_c (canon lower (func $inject_f) (memory (core memory $mi "memory")) (realloc (core func $mi "cabi_realloc"))))
  (core module $m
    (import "host" "send" (func $send (param i32 i32 i32)))
    (import "host" "inject" (func $inject (param i32 i32 i32)))
    (import "mem" "memory" (memory 1))
    (func (export "scan")
      (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)
      (if (i32.eqz (local.get 7)) (then (return (i32.const 688))))
      (call $inject (i32.const 0) (i32.const {len}) (i32.const 512))
      (if (i32.load8_u (i32.const 512)) (then (return (i32.const 688))))
      (call $send (i32.load (i32.const 516)) (i32.load (i32.const 520)) (i32.const 544))
      (if (i32.load8_u (i32.const 544)) (then (return (i32.const 688))))
      (if (i32.ne (i32.load16_u (i32.const 552)) (i32.const 500)) (then (return (i32.const 688))))
      (i32.store (i32.const 600) (i32.load (i32.const 548)))
      (i32.store8 (i32.const 604) (i32.const 1))
      (i32.store (i32.const 608) (local.get 8))
      (i32.store (i32.const 612) (local.get 9))
      (i32.const 680))
  )
  (core instance $i (instantiate $m
    (with "host" (instance (export "send" (func $send_c)) (export "inject" (func $inject_c))))
    (with "mem" (instance $mi))))
  (func $scan (param "target" $target) (result (list $report))
    (canon lift (core func $i "scan") (memory (core memory $mi "memory")) (realloc (core func $mi "cabi_realloc"))))
  (instance $ar
    (export "point" (type $point))
    (export "target" (type $target))
    (export "confidence" (type $confidence))
    (export "report" (type $report))
    (export "scan" (func $scan)))
  (export "oxytalon:extension/active-rule@0.1.0" (instance $ar))
)"#,
        len = RULE_PAYLOAD.len()
    )
}

/// A manifest for [`error_rule`] with one rule `server-error` (scope
/// param, severity medium, CWE 20, at most 2 probes per call).
pub fn rule_manifest(id: &str) -> String {
    format!(
        "{}\n[[rule]]\nname = \"server-error\"\ntitle = \"Server error on unexpected input\"\n\
         description = \"The server answered 500 to a short marker string.\"\n\
         solution = \"Validate input and handle errors.\"\nseverity = \"medium\"\n\
         category = \"injection\"\ncwe = 20\nwasc = 20\nmax_requests = 2\n",
        manifest(id, &["active-rule"], &["probe"])
    )
}

/// The part of [`view_sample`]'s tree before the context.
pub const VIEW_PREFIX: &str = r#"{"type":"column","children":[{"type":"heading","text":"Echo"},{"type":"input","id":"q","label":"Query","value":"hi"},{"type":"button","label":"Run","command":"echo","params":{"ctx":"#;
const VIEW_SUFFIX: &str = "}}]}";
const VIEW_BROKEN: &str = r#"{"type":"button","label":"Remove","command":"rm"}"#;

fn wat_bytes(s: &str) -> String {
    s.bytes().map(|b| format!("\\{b:02x}")).collect()
}

/// An extension with views and one command. `render` returns a column with
/// a heading, an input `q` and a button that runs `echo` with the render
/// context under `ctx` (so a test reads back what the host passed); the
/// view named `broken` (any 6-byte name) returns a button for a command the
/// manifest does not declare. The command `echo` returns its params.
pub fn view_sample() -> String {
    let alloc = ALLOC.replace(
        r#"(memory (export "memory") 1)"#,
        r#"(memory (export "memory") 64)"#,
    );
    let (p, s, b) = (VIEW_PREFIX.len(), VIEW_SUFFIX.len(), VIEW_BROKEN.len());
    const OUT: usize = 2 << 20;
    format!(
        r#"(component
  (core module $m
    {alloc}
    (data (i32.const 0) "{prefix}")
    (data (i32.const 512) "{suffix}")
    (data (i32.const 640) "{broken}")
    (func (export "render") (param $vp i32) (param $vl i32) (param $cp i32) (param $cl i32) (result i32)
      (if (i32.eq (local.get $vl) (i32.const 6))
        (then
          (i32.store (i32.const 768) (i32.const 0))
          (i32.store (i32.const 772) (i32.const 640))
          (i32.store (i32.const 776) (i32.const {b}))
          (return (i32.const 768))))
      (memory.copy (i32.const {OUT}) (i32.const 0) (i32.const {p}))
      (memory.copy (i32.const {out_p}) (local.get $cp) (local.get $cl))
      (memory.copy (i32.add (i32.const {out_p}) (local.get $cl)) (i32.const 512) (i32.const {s}))
      (i32.store (i32.const 784) (i32.const 0))
      (i32.store (i32.const 788) (i32.const {OUT}))
      (i32.store (i32.const 792) (i32.add (i32.const {ps}) (local.get $cl)))
      (i32.const 784))
    (func (export "run") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 800) (i32.const 0))
      (i32.store (i32.const 804) (local.get 2))
      (i32.store (i32.const 808) (local.get 3))
      (i32.const 800))
  )
  (core instance $i (instantiate $m))
  (func $render (param "view" string) (param "context" string) (result (result string (error string)))
    (canon lift (core func $i "render") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (func $run (param "name" string) (param "params" string) (result (result string (error string)))
    (canon lift (core func $i "run") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (instance $u (export "render" (func $render)))
  (instance $c (export "run" (func $run)))
  (export "oxytalon:extension/ui@0.1.0" (instance $u))
  (export "oxytalon:extension/command@0.1.0" (instance $c))
)"#,
        prefix = wat_bytes(VIEW_PREFIX),
        suffix = wat_bytes(VIEW_SUFFIX),
        broken = wat_bytes(VIEW_BROKEN),
        out_p = OUT + p,
        ps = p + s,
    )
}

/// A manifest for [`view_sample`]: the read command `echo`, a tool view
/// `main`, a message view `flowtab` shown on flows matching `when` (none:
/// every flow), a finding view `findingtab` shown on every finding, a
/// settings view `settings`, a tool view `broken`, two context actions
/// (`on-flow` on flows, `on-finding` on a finding), a Decoder transform
/// (`echo-bytes`), a History column (`echo-col`) and a status item
/// (`echo-stat`), all running `echo`.
pub fn view_manifest(id: &str, when: Option<&str>) -> String {
    let when = when.map(|w| format!("when = {w:?}\n")).unwrap_or_default();
    format!(
        "{}\n[[command]]\nname = \"echo\"\ndescription = \"Return the params\"\nrisk = \"read\"\n\
         \n[[view]]\nname = \"main\"\ntitle = \"Echo\"\nkind = \"tool\"\ndescription = \"Echoes\"\n\
         \n[[view]]\nname = \"flowtab\"\ntitle = \"Echo flow\"\nkind = \"message\"\n{when}\
         \n[[view]]\nname = \"findingtab\"\ntitle = \"Echo finding\"\nkind = \"finding\"\n\
         \n[[view]]\nname = \"settings\"\ntitle = \"Echo settings\"\nkind = \"settings\"\n\
         \n[[view]]\nname = \"broken\"\ntitle = \"Broken\"\nkind = \"tool\"\n\
         \n[[action]]\nname = \"on-flow\"\ntitle = \"Echo this flow\"\ncommand = \"echo\"\ntarget = \"flows\"\n\
         \n[[action]]\nname = \"on-finding\"\ntitle = \"Echo this finding\"\ncommand = \"echo\"\ntarget = \"finding\"\n\
         \n[[transform]]\nname = \"echo-bytes\"\ntitle = \"Echo bytes\"\ncommand = \"echo\"\n\
         \n[[column]]\nname = \"echo-col\"\ntitle = \"Echo\"\ncommand = \"echo\"\n\
         \n[[status]]\nname = \"echo-stat\"\ntitle = \"Echo\"\ncommand = \"echo\"\n",
        manifest(id, &["command", "ui"], &[])
    )
}

/// An extension whose views all return `tree` (JSON), with the command
/// `echo` of [`view_sample`]; use [`view_manifest`] for it. For demos and
/// client tests of particular widgets.
pub fn static_view(tree: &str) -> String {
    assert!(tree.len() <= 2048, "at most 2048 bytes");
    format!(
        r#"(component
  (core module $m
    {ALLOC}
    (data (i32.const 0) "{data}")
    (func (export "render") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 2048) (i32.const 0))
      (i32.store (i32.const 2052) (i32.const 0))
      (i32.store (i32.const 2056) (i32.const {len}))
      (i32.const 2048))
    (func (export "run") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 2064) (i32.const 0))
      (i32.store (i32.const 2068) (local.get 2))
      (i32.store (i32.const 2072) (local.get 3))
      (i32.const 2064))
  )
  (core instance $i (instantiate $m))
  (func $render (param "view" string) (param "context" string) (result (result string (error string)))
    (canon lift (core func $i "render") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (func $run (param "name" string) (param "params" string) (result (result string (error string)))
    (canon lift (core func $i "run") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (instance $u (export "render" (func $render)))
  (instance $c (export "run" (func $run)))
  (export "oxytalon:extension/ui@0.1.0" (instance $u))
  (export "oxytalon:extension/command@0.1.0" (instance $c))
)"#,
        data = wat_bytes(tree),
        len = tree.len(),
    )
}
