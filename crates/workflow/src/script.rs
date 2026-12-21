//! The `javascript` step: a script run by an embedded interpreter
//! (`boa_engine`, pure Rust), with no way out. The interpreter has no
//! console, timers, network, files or modules, so a script can only compute.
//!
//! A script sees two globals: `vars`, an object of the run's variables (each
//! as text), and `input`, the step's rendered `input` (text, or `undefined`
//! when the step has none). Its value is the value of its last expression
//! (`completion value`): a string is kept as it is, `undefined` and `null`
//! leave the step's variable unset, and anything else is turned into JSON
//! (`JSON.stringify`), so `({ok: true})` gives `{"ok":true}`.
//!
//! A run is bounded in time ([`SCRIPT_TIME`], checked while the script
//! runs, not only between statements), in loop iterations and recursion,
//! and its result in size ([`crate::VALUE_MAX`]).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use boa_engine::object::ObjectInitializer;
use boa_engine::property::Attribute;
use boa_engine::{Context, JsString, JsValue, Script, Source, js_string};

/// Longest script, in bytes.
pub const SCRIPT_MAX: usize = 64 * 1024;
/// How long a script may run.
pub const SCRIPT_TIME: Duration = Duration::from_secs(2);
/// Loop iterations one function call may make.
const LOOP_LIMIT: u64 = 10_000_000;
/// Nested calls a script may make.
const RECURSION_LIMIT: usize = 512;
/// VM "cycles" between two checks of the clock.
const BUDGET: u32 = 20_000;

/// Check a script's syntax without running it.
pub fn check(code: &str) -> Result<(), String> {
    if code.len() > SCRIPT_MAX {
        return Err(format!(
            "the script is {} bytes; at most {SCRIPT_MAX}",
            code.len()
        ));
    }
    if code.trim().is_empty() {
        return Err("give the script some code".into());
    }
    let mut ctx = Context::default();
    Script::parse(Source::from_bytes(code), None, &mut ctx)
        .map(|_| ())
        .map_err(|e| first_line(&e.to_string()))
}

/// Run `code` with the run's variables and an optional input. `Ok(None)`:
/// the script's value was `undefined` or `null`.
pub fn run(
    code: &str,
    vars: &BTreeMap<String, String>,
    input: Option<&str>,
    time: Duration,
) -> Result<Option<Vec<u8>>, String> {
    let mut ctx = Context::default();
    let limits = ctx.runtime_limits_mut();
    limits.set_loop_iteration_limit(LOOP_LIMIT);
    limits.set_recursion_limit(RECURSION_LIMIT);

    let mut obj = ObjectInitializer::new(&mut ctx);
    for (k, v) in vars {
        obj.property(
            JsString::from(k.as_str()),
            JsString::from(v.as_str()),
            Attribute::all(),
        );
    }
    let vars_obj = obj.build();
    ctx.register_global_property(js_string!("vars"), vars_obj, Attribute::all())
        .map_err(|e| first_line(&e.to_string()))?;
    let input_val = match input {
        Some(s) => JsValue::from(JsString::from(s)),
        None => JsValue::undefined(),
    };
    ctx.register_global_property(js_string!("input"), input_val, Attribute::all())
        .map_err(|e| first_line(&e.to_string()))?;

    let script = Script::parse(Source::from_bytes(code), None, &mut ctx)
        .map_err(|e| first_line(&e.to_string()))?;
    let started = Instant::now();
    let value = {
        let mut fut = std::pin::pin!(script.evaluate_async_with_budget(&mut ctx, BUDGET));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(r) => break r,
                std::task::Poll::Pending => {
                    if started.elapsed() >= time {
                        return Err(format!(
                            "the script ran longer than {} ms; it was stopped",
                            time.as_millis()
                        ));
                    }
                }
            }
        }
    };
    let value = value.map_err(|e| first_line(&e.to_string()))?;
    if value.is_undefined() || value.is_null() {
        return Ok(None);
    }
    let text = if let Some(s) = value.as_string() {
        s.to_std_string_escaped()
    } else {
        match stringify(&value, &mut ctx) {
            Ok(Some(j)) => j,
            Ok(None) => return Ok(None),
            Err(_) => value
                .to_string(&mut ctx)
                .map(|s| s.to_std_string_escaped())
                .map_err(|e| first_line(&e.to_string()))?,
        }
    };
    if text.len() > crate::VALUE_MAX {
        return Err(format!(
            "the script's value is {} bytes; at most {}",
            text.len(),
            crate::VALUE_MAX
        ));
    }
    Ok(Some(text.into_bytes()))
}

/// `JSON.stringify(value)`, the script's own way (key order kept);
/// `None` when it gives `undefined` (a function, say).
fn stringify(value: &JsValue, ctx: &mut Context) -> boa_engine::JsResult<Option<String>> {
    let json = ctx.global_object().get(js_string!("JSON"), ctx)?;
    let f = json
        .as_object()
        .map(|o| o.get(js_string!("stringify"), ctx))
        .transpose()?
        .unwrap_or_default();
    let Some(f) = f.as_callable() else {
        return Ok(None);
    };
    let out = f.call(&json, std::slice::from_ref(value), ctx)?;
    Ok(out.as_string().map(|s| s.to_std_string_escaped()))
}

/// The first line of an error (the interpreter adds a stack trace).
fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or(s).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> BTreeMap<String, String> {
        BTreeMap::from([("token".to_string(), "abc".to_string())])
    }

    #[test]
    fn scripts_read_variables_and_input_and_give_text_or_json() {
        let t = SCRIPT_TIME;
        assert_eq!(
            run("vars.token.toUpperCase() + input", &vars(), Some("!"), t).unwrap(),
            Some(b"ABC!".to_vec())
        );
        assert_eq!(
            run(
                "({ok: vars.token.length === 3, n: [1, 2]})",
                &vars(),
                None,
                t
            )
            .unwrap(),
            Some(br#"{"ok":true,"n":[1,2]}"#.to_vec())
        );
        assert_eq!(
            run("40 + 2", &vars(), None, t).unwrap(),
            Some(b"42".to_vec())
        );
        assert_eq!(run("undefined", &vars(), None, t).unwrap(), None);
        assert_eq!(
            run("typeof input", &vars(), None, t).unwrap(),
            Some(b"undefined".to_vec())
        );
    }

    #[test]
    fn scripts_have_no_way_out_and_are_bounded() {
        let t = SCRIPT_TIME;
        assert_eq!(
            run(
                "[typeof console, typeof fetch, typeof setTimeout, typeof require].join()",
                &vars(),
                None,
                t
            )
            .unwrap(),
            Some(b"undefined,undefined,undefined,undefined".to_vec())
        );
        let e = run("throw new Error('boom')", &vars(), None, t).unwrap_err();
        assert!(e.contains("boom") && !e.contains('\n'), "{e}");
        let e = run("function f(){ return f() } f()", &vars(), None, t).unwrap_err();
        assert!(e.contains("recursive"), "{e}");
        // Loops in loops, across calls: the clock stops them.
        let started = Instant::now();
        let e = run(
            "function g(){ let s = 0; for (let i = 0; i < 5000000; i++) s += i; return s }\
             let t = 0; for (let j = 0; j < 5000000; j++) t += g(); t",
            &vars(),
            None,
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(e.contains("longer than 300 ms"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn syntax_is_checked_without_running() {
        assert!(check("let x = 1; x + 1").is_ok());
        let e = check("let x = ;").unwrap_err();
        assert!(e.contains("SyntaxError"), "{e}");
        assert!(check("  ").is_err());
        assert!(check(&"x".repeat(SCRIPT_MAX + 1)).is_err());
    }
}
