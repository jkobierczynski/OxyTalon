;; The payload generator of crates/ext/src/samples.rs: it answers "abc", "xy".
(component
  (core module $m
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
    (data (i32.const 0) "abc")
    (data (i32.const 8) "xy")
    (data (i32.const 16) "\00\00\00\00\03\00\00\00\08\00\00\00\02\00\00\00")
    (data (i32.const 32) "\00\00\00\00\10\00\00\00\02\00\00\00")
    (func (export "generate") (param i32 i32) (result i32) (i32.const 32))
  )
  (core instance $i (instantiate $m))
  (func $generate (param "params" string) (result (result (list (list u8)) (error string)))
    (canon lift (core func $i "generate") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (instance $pg (export "generate" (func $generate)))
  (export "oxytalon:extension/payload-generator@0.1.0" (instance $pg))
)
