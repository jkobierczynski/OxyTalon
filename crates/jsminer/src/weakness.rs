//! Client-side weaknesses, by heuristics over the token stream (no data
//! flow analysis):
//!
//! - DOM XSS sinks (`innerHTML`, `document.write`, `eval`, ...) whose value
//!   is not a constant; a finding only when a source (`location.hash`,
//!   `document.referrer`, `window.name`, ...) reaches the sink in the same
//!   statement, directly or through one variable assigned from a source.
//! - `message` handlers that never look at the event's `origin`, and
//!   `postMessage(..., "*")`.
//! - Tokens kept in `localStorage` or `sessionStorage`.
//! - `__proto__` / `constructor.prototype` writes (prototype pollution
//!   shapes), and debug switches left on.

use std::collections::BTreeSet;

use oxytalon_model::{Confidence, Severity};
use serde_json::json;

use crate::lex::Kind;
use crate::{Collector, Cx, ItemKind, extra};

/// Properties whose assignment renders HTML or navigates.
const PROP_SINKS: &[&str] = &["innerHTML", "outerHTML", "srcdoc"];
/// Functions and methods that render or run what they are given.
const CALL_SINKS: &[&str] = &[
    "document.write",
    "document.writeln",
    "insertAdjacentHTML",
    "eval",
    "Function",
    "setTimeout",
    "setInterval",
    "execScript",
    "createContextualFragment",
    "html",
    "append",
    "prepend",
    "after",
    "before",
    "replaceWith",
    "location.assign",
    "location.replace",
    "parseHTML",
];
/// Navigation sinks by assignment.
const NAV_SINKS: &[&str] = &[
    "location",
    "location.href",
    "window.location",
    "document.location",
    "window.location.href",
    "document.location.href",
];
/// Sources an attacker controls.
const SOURCES: &[&str] = &[
    "location.hash",
    "location.search",
    "location.href",
    "location.pathname",
    "document.URL",
    "document.documentURI",
    "document.baseURI",
    "document.referrer",
    "window.name",
];
/// Calls that make a value safe for the sink.
const SANITIZERS: &[&str] = &[
    "sanitize",
    "DOMPurify",
    "escapeHtml",
    "escapeHTML",
    "htmlEscape",
    "encodeURIComponent",
    "encodeURI",
    "escape",
    "textContent",
    "createTextNode",
];

pub(crate) fn run(cx: &Cx<'_>, c: &mut Collector<'_>) {
    let tainted = tainted_vars(cx);
    dom_sinks(cx, c, &tainted);
    message_handlers(cx, c);
    storage(cx, c);
    prototype(cx, c);
    debug_flags(cx, c);
    framework_sinks(cx, c);
}

/// Is a source named within tokens `from..to`? Returns its name.
fn source_in(cx: &Cx<'_>, from: usize, to: usize, tainted: &BTreeSet<String>) -> Option<String> {
    let mut i = from;
    while i < to {
        if let Some((_, chain)) = chain_from(cx, i) {
            if let Some(s) = SOURCES
                .iter()
                .find(|s| chain.ends_with(*s) || chain.contains(&format!("{s}.")))
            {
                return Some((*s).to_string());
            }
            if chain_len(&chain) == 1 && tainted.contains(&chain) {
                return Some(format!("{chain} (from a URL source)"));
            }
            i += 2 * chain_len(&chain) - 1;
            continue;
        }
        i += 1;
    }
    None
}

fn chain_len(chain: &str) -> usize {
    chain.split('.').count()
}

/// The member chain starting at token `i`.
fn chain_from(cx: &Cx<'_>, i: usize) -> Option<(usize, String)> {
    if cx.kind(i) != Some(Kind::Ident) || (i > 0 && (cx.is(i - 1, ".") || cx.is(i - 1, "?."))) {
        return None;
    }
    let mut parts = vec![cx.text(i)];
    let mut e = i;
    while (cx.is(e + 1, ".") || cx.is(e + 1, "?.")) && cx.kind(e + 2) == Some(Kind::Ident) {
        e += 2;
        parts.push(cx.text(e));
    }
    Some((e, parts.join(".")))
}

fn sanitized(cx: &Cx<'_>, from: usize, to: usize) -> bool {
    (from..to).any(|i| cx.kind(i) == Some(Kind::Ident) && SANITIZERS.contains(&cx.text(i)))
}

/// Is every token in the range a constant (literals without expressions,
/// numbers, `+`)?
fn constant(cx: &Cx<'_>, from: usize, to: usize) -> bool {
    from < to
        && (from..to).all(|i| match cx.kind(i) {
            Some(Kind::Str) | Some(Kind::Num) => true,
            Some(Kind::Template) => !cx.tok(i).value.contains('{') || !cx.text(i).contains("${"),
            Some(Kind::Punct) => matches!(cx.text(i), "+" | "(" | ")"),
            _ => false,
        })
}

/// End of the expression starting at `from`: the next depth-0 `;` or `,`
/// or closing bracket.
fn expr_end(cx: &Cx<'_>, from: usize) -> usize {
    let mut i = from;
    while i < cx.len() {
        if let Some(c) = cx.close(i) {
            i = c + 1;
            continue;
        }
        if cx.is(i, ";") || cx.is(i, ",") || cx.is(i, ")") || cx.is(i, "]") || cx.is(i, "}") {
            return i;
        }
        i += 1;
    }
    i
}

/// Variables assigned from a source: `var h = location.hash.slice(1)`.
fn tainted_vars(cx: &Cx<'_>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for i in 0..cx.len() {
        if cx.kind(i) == Some(Kind::Ident) && cx.is(i + 1, "=") && !(i > 0 && cx.is(i - 1, ".")) {
            let end = expr_end(cx, i + 2);
            if source_in(cx, i + 2, end, &BTreeSet::new()).is_some() && !sanitized(cx, i + 2, end) {
                out.insert(cx.text(i).to_string());
            }
        }
    }
    out
}

fn dom_sinks(cx: &Cx<'_>, c: &mut Collector<'_>, tainted: &BTreeSet<String>) {
    for i in 0..cx.len() {
        // Property assignment: `el.innerHTML = ...`, `location.href = ...`.
        if cx.kind(i) == Some(Kind::Ident) && (cx.is(i + 1, "=") || cx.is(i + 1, "+=")) {
            let prop = cx.text(i);
            let chain = cx.chain_before(i).map(|(_, ch)| ch).unwrap_or_default();
            let is_prop = PROP_SINKS.contains(&prop) && i > 0 && cx.is(i - 1, ".");
            let is_nav = NAV_SINKS.iter().any(|n| chain == *n);
            if is_prop || is_nav {
                let from = i + 2;
                let to = expr_end(cx, from);
                let sink = if is_prop {
                    prop.to_string()
                } else {
                    chain.clone()
                };
                sink_at(cx, c, &sink, from, to, cx.offset(i), tainted, is_nav);
            }
        }
        // Calls: `document.write(...)`, `$(x).html(...)`, `eval(...)`.
        if cx.is(i, "(") && i > 0 {
            let Some((start, chain)) = cx.chain_before(i - 1) else {
                continue;
            };
            let method = chain.contains('.') || (start > 0 && cx.is(start - 1, "."));
            let last = chain.rsplit('.').next().unwrap_or("");
            let sink = CALL_SINKS.iter().find(|s| {
                if s.contains('.') {
                    chain.ends_with(*s)
                } else {
                    last == **s
                }
            });
            let Some(sink) = sink else { continue };
            // jQuery-like methods only on a receiver; `html()` with no
            // argument is a read; `Function` and `eval` on their own.
            if matches!(
                *sink,
                "html" | "append" | "prepend" | "after" | "before" | "replaceWith"
            ) && !method
            {
                continue;
            }
            let args = cx.args(i);
            let Some(&(from, mut to)) = args.first() else {
                continue;
            };
            if *sink == "insertAdjacentHTML" {
                let Some(&(f, t)) = args.get(1) else { continue };
                to = t;
                sink_at(cx, c, sink, f, to, cx.offset(i - 1), tainted, false);
                continue;
            }
            if matches!(*sink, "setTimeout" | "setInterval") {
                // Only a string (or a string built at run time) is code.
                let stringy = cx.kind(from) == Some(Kind::Str) && !constant(cx, from, to)
                    || cx.kind(from) == Some(Kind::Template)
                    || (from..to).any(|k| {
                        cx.is(k, "+")
                            && (cx.literal(k - 1).is_some() || cx.literal(k + 1).is_some())
                    });
                if !stringy {
                    continue;
                }
            }
            if matches!(
                *sink,
                "append" | "prepend" | "after" | "before" | "replaceWith"
            ) {
                // DOM methods take nodes or text; only HTML strings matter,
                // and only through jQuery. Ask for markup in the argument.
                let markup = (from..to).any(|k| cx.literal(k).is_some_and(|v| v.contains('<')));
                if !markup {
                    continue;
                }
            }
            sink_at(
                cx,
                c,
                &chain_label(&chain, sink),
                from,
                to,
                cx.offset(i - 1),
                tainted,
                sink.starts_with("location"),
            );
        }
    }
}

fn chain_label(chain: &str, sink: &str) -> String {
    if sink.contains('.') || chain == sink {
        sink.to_string()
    } else {
        format!("{sink}()")
    }
}

#[allow(clippy::too_many_arguments)]
fn sink_at(
    cx: &Cx<'_>,
    c: &mut Collector<'_>,
    sink: &str,
    from: usize,
    to: usize,
    offset: usize,
    tainted: &BTreeSet<String>,
    nav: bool,
) {
    if from >= to || constant(cx, from, to) {
        return;
    }
    let source = source_in(cx, from, to, tainted);
    let safe = sanitized(cx, from, to);
    let mut x = extra([("weakness", json!("dom-sink")), ("sink", json!(sink))]);
    if let Some(s) = &source {
        x.insert("source".into(), json!(s));
    }
    if safe {
        x.insert("sanitized".into(), json!(true));
    }
    let expr = &cx.lx.src[cx.offset(from)..cx.lx.tokens[to - 1].end];
    let expr = crate::cut(expr.trim(), 200);
    let value = match sink.strip_suffix("()") {
        Some(f) => format!("{f}({expr})"),
        None if sink.contains('.') && !nav => format!("{sink}({expr})"),
        None => format!("{sink} = {expr}"),
    };
    c.add(ItemKind::Weakness, &value, offset, x);
    if let Some(s) = source
        && !safe
    {
        let (check, title) = if nav {
            (
                "jsminer/open-redirect",
                "Client-side redirect from a URL source",
            )
        } else {
            (
                "jsminer/dom-xss",
                "DOM XSS: a URL source reaches an HTML or script sink",
            )
        };
        c.hint(
            check,
            title,
            Severity::Medium,
            Confidence::Low,
            &value,
            format!("{s} reaches {sink} without a sanitizer in the same statement."),
            offset,
        );
    }
}

/// `addEventListener("message", fn)` and `onmessage = fn` without a look at
/// `origin`; `postMessage(x, "*")`.
fn message_handlers(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 0..cx.len() {
        let mut body = None;
        if cx.ident(i, "addEventListener") && cx.is(i + 1, "(") {
            let args = cx.args(i + 1);
            if args.len() >= 2 && crate::endpoints::single_literal(cx, args[0]) == Some("message") {
                body = Some(args[1]);
            }
        }
        if cx.ident(i, "onmessage") && cx.is(i + 1, "=") {
            body = Some((i + 2, handler_end(cx, i + 2)));
        }
        if let Some((from, to)) = body {
            // A handler passed by name: its body is elsewhere; skip.
            if to <= from + 1 {
                continue;
            }
            let checks = (from..to).any(|k| {
                cx.ident(k, "origin") || cx.ident(k, "source") && cx.is(k.saturating_sub(1), ".")
            });
            let x = extra([(
                "weakness",
                json!(if checks {
                    "message-handler"
                } else {
                    "message-handler-no-origin"
                }),
            )]);
            let value = format!("message handler at {}", cx.offset(i));
            c.add(ItemKind::Weakness, &value, cx.offset(i), x);
            if !checks {
                c.hint(
                    "jsminer/postmessage-origin",
                    "postMessage handler without an origin check",
                    Severity::Medium,
                    Confidence::Medium,
                    &value,
                    "A message event handler uses the message without checking event.origin, so any window can send it data.".into(),
                    cx.offset(i),
                );
            }
        }
        if cx.ident(i, "postMessage") && cx.is(i + 1, "(") {
            let args = cx.args(i + 1);
            if args.len() >= 2 && crate::endpoints::single_literal(cx, args[1]) == Some("*") {
                let value = format!("postMessage(..., \"*\") at {}", cx.offset(i));
                c.add(
                    ItemKind::Weakness,
                    &value,
                    cx.offset(i),
                    extra([("weakness", json!("postmessage-wildcard"))]),
                );
            }
        }
    }
}

/// End of a handler assigned with `=`: a function's closing brace.
fn handler_end(cx: &Cx<'_>, from: usize) -> usize {
    let mut i = from;
    while i < cx.len() && i < from + 64 {
        if cx.is(i, "{") {
            return cx.close(i).map_or(i + 1, |c| c + 1);
        }
        if cx.is(i, ";") {
            return i;
        }
        i += 1;
    }
    i
}

fn token_name(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    [
        "token",
        "jwt",
        "auth",
        "session",
        "bearer",
        "credential",
        "password",
        "apikey",
        "api_key",
        "secret",
    ]
    .iter()
    .any(|k| l.contains(k))
}

/// `localStorage.setItem("access_token", ...)`, `localStorage.token = ...`,
/// `sessionStorage["jwt"] = ...`.
fn storage(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 0..cx.len() {
        let store = cx.text(i);
        if !(cx.kind(i) == Some(Kind::Ident)
            && (store == "localStorage" || store == "sessionStorage"))
        {
            continue;
        }
        let name = if cx.is(i + 1, ".") && cx.ident(i + 2, "setItem") && cx.is(i + 3, "(") {
            cx.args(i + 3)
                .first()
                .and_then(|&a| crate::endpoints::single_literal(cx, a))
                .map(str::to_string)
        } else if cx.is(i + 1, ".") && cx.kind(i + 2) == Some(Kind::Ident) && cx.is(i + 3, "=") {
            Some(cx.text(i + 2).to_string())
        } else if cx.is(i + 1, "[")
            && cx.kind(i + 2) == Some(Kind::Str)
            && cx.is(i + 3, "]")
            && cx.is(i + 4, "=")
        {
            Some(cx.tok(i + 2).value.clone())
        } else {
            None
        };
        let Some(name) = name else { continue };
        if !token_name(&name) {
            continue;
        }
        let value = format!("{store}: {name}");
        c.add(
            ItemKind::Weakness,
            &value,
            cx.offset(i),
            extra([("weakness", json!("token-storage")), ("key", json!(name))]),
        );
        c.hint(
            "jsminer/token-storage",
            "Credential kept in web storage",
            Severity::Low,
            Confidence::Medium,
            &value,
            format!("The script stores \"{name}\" in {store}, where any script running on the origin (an XSS) can read it."),
            cx.offset(i),
        );
    }
}

/// `obj["__proto__"]`, `x.__proto__ = `, `constructor.prototype` writes;
/// comparisons with `__proto__` are guards and do not count.
fn prototype(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 0..cx.len() {
        let is_proto = cx.ident(i, "__proto__")
            || (cx.kind(i) == Some(Kind::Str) && cx.tok(i).value == "__proto__");
        if !is_proto {
            continue;
        }
        let guard = |k: usize| {
            matches!(cx.text(k), "===" | "!==" | "==" | "!=") && cx.kind(k) == Some(Kind::Punct)
        };
        if (i > 0 && guard(i - 1)) || guard(i + 1) {
            continue;
        }
        // A literal key in an object (`{__proto__: null}`) is a common
        // safe idiom.
        if cx.is(i + 1, ":") {
            continue;
        }
        c.add(
            ItemKind::Weakness,
            &format!("__proto__ access at {}", cx.offset(i)),
            cx.offset(i),
            extra([("weakness", json!("prototype-pollution-shape"))]),
        );
    }
}

/// `debug: true`, `isDebug = !0`, `DEV_MODE = true`.
fn debug_flags(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 0..cx.len() {
        let name = match cx.kind(i) {
            Some(Kind::Ident) => cx.text(i),
            Some(Kind::Str) => cx.tok(i).value.as_str(),
            _ => continue,
        };
        let l = name.to_ascii_lowercase().replace(['_', '-'], "");
        if !matches!(
            l.as_str(),
            "debug"
                | "isdebug"
                | "debugmode"
                | "enabledebug"
                | "devmode"
                | "isdev"
                | "developmentmode"
                | "debugenabled"
        ) {
            continue;
        }
        if !(cx.is(i + 1, ":") || cx.is(i + 1, "=")) {
            continue;
        }
        let on = cx.ident(i + 2, "true") || (cx.is(i + 2, "!") && cx.text(i + 3) == "0");
        if on {
            c.add(
                ItemKind::Weakness,
                &format!("{name} = true"),
                cx.offset(i),
                extra([("weakness", json!("debug-flag"))]),
            );
        }
    }
}

/// `dangerouslySetInnerHTML` (React) and `v-html` (Vue) bindings.
fn framework_sinks(cx: &Cx<'_>, c: &mut Collector<'_>) {
    for i in 0..cx.len() {
        if cx.ident(i, "dangerouslySetInnerHTML")
            || (cx.kind(i) == Some(Kind::Str) && cx.tok(i).value == "dangerouslySetInnerHTML")
        {
            c.add(
                ItemKind::Weakness,
                &format!("dangerouslySetInnerHTML at {}", cx.offset(i)),
                cx.offset(i),
                extra([
                    ("weakness", json!("dom-sink")),
                    ("sink", json!("dangerouslySetInnerHTML")),
                ]),
            );
        }
        if let Some(v) = cx.literal(i)
            && v.contains("v-html=")
        {
            c.add(
                ItemKind::Weakness,
                &format!("v-html at {}", cx.offset(i)),
                cx.offset(i),
                extra([("weakness", json!("dom-sink")), ("sink", json!("v-html"))]),
            );
        }
    }
}
