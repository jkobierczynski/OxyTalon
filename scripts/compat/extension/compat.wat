;; A passive check: an issue on every answer with status 500. Written for
;; the extension interface as OxyTalon 1.0.0 has it, and never changed: it
;; stands for the extensions people have installed.
(component
  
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
)
