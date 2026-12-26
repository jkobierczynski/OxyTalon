//! Takes generated JavaScript apart for reading: opens code kept in strings
//! ([`layers`]), writes the strings of obfuscated code in the place of the
//! calls that decode them ([`strings`]), tidies what is left ([`tidy`]) and
//! splits a bundle into its modules ([`bundle`]).
//!
//! Nothing runs. Values are worked out from the text ([`eval`]), and what
//! cannot be worked out stays as it was. The result is for reading and for
//! analysis: line breaks and names are not those of the file as served, and
//! the decoding code itself is left in place.

mod bundle;
mod eval;
mod files;
mod layers;
mod scope;
mod strings;
mod syntax;
mod tidy;

#[cfg(test)]
mod tests;

use std::collections::HashSet;

use serde::Serialize;

pub use files::file_names;

use crate::{Cx, MAX_TOKENS, lex};

/// Most times that strings can hold code that holds code.
const MAX_LAYERS: usize = 5;
/// Most rounds of decoding: one round can show the next its constants.
const MAX_ROUNDS: usize = 4;
/// Largest text made on the way.
const MAX_TEXT: usize = 32 << 20;
/// Most decoded strings listed.
const MAX_VALUES: usize = 5_000;

/// What a part of a script is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    /// A module of a bundle.
    Module,
    /// The code a bundle starts with.
    Entry,
    /// What is left of a bundle without its modules.
    Runtime,
    /// A script that is no bundle, whole.
    Script,
}

/// One part of a script.
#[derive(Debug, Clone, Serialize)]
pub struct Module {
    /// Its id in the bundle; a second part with the same id gets ` (2)`.
    pub id: String,
    /// The path of its source file, when the bundle has it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub kind: ModuleKind,
    /// The ids of the modules it asks for.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    /// The names it gives out.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exports: Vec<String>,
    /// The first line of its licence comment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip)]
    pub code: String,
}

/// A script taken apart.
#[derive(Debug, Clone)]
pub struct Unpacked {
    /// The bundler's format; `None` for a script that is no bundle.
    pub format: Option<&'static str>,
    /// At least one part.
    pub modules: Vec<Module>,
    /// The strings that were decoded, each once.
    pub strings: Vec<String>,
    /// How many places got their string.
    pub decoded: usize,
    /// How many pieces of code were kept in strings.
    pub evaluated: usize,
    /// The whole script with its strings decoded and its layers opened,
    /// when it had any.
    pub text: Option<String>,
    pub notes: Vec<String>,
}

impl Unpacked {
    fn new() -> Unpacked {
        Unpacked {
            format: None,
            modules: Vec::new(),
            strings: Vec::new(),
            decoded: 0,
            evaluated: 0,
            text: None,
            notes: Vec::new(),
        }
    }
}

/// The script with its strings decoded and its layers opened, when it had
/// any: [`Unpacked::text`] without splitting anything.
pub fn decoded(src: &str) -> Option<String> {
    let mut text = src.to_string();
    let mut out = Unpacked::new();
    decode_all(&mut text, &mut out);
    (out.decoded > 0 || out.evaluated > 0).then_some(text)
}

/// Take a script apart.
pub fn unpack(src: &str) -> Unpacked {
    let mut out = Unpacked::new();
    let mut text = src.to_string();
    let complete = decode_all(&mut text, &mut out);
    let lexed = lex::lex(&text, MAX_TOKENS);
    let cx = Cx::new(&lexed);
    if complete
        && !lexed.truncated
        && let Some(scopes) = scope::Scopes::new(&cx)
    {
        (out.format, out.modules) = bundle::split(&cx, &scopes);
    } else {
        out.notes
            .push("the script is too large or too deeply nested to take apart".into());
    }
    if out.modules.is_empty() {
        out.modules.push(Module {
            id: "script".into(),
            name: None,
            kind: ModuleKind::Script,
            requires: Vec::new(),
            exports: Vec::new(),
            hint: None,
            code: text.clone(),
        });
    }
    if out.decoded > 0 || out.evaluated > 0 {
        out.text = Some(text);
    }
    out
}

/// Decode strings and open layers, in turns. `false` when the script cannot
/// be read.
fn decode_all(text: &mut String, out: &mut Unpacked) -> bool {
    for _ in 0..MAX_LAYERS {
        if !decode(text, out) {
            return false;
        }
        match opened(text) {
            Some((next, count)) if next.len() <= MAX_TEXT => {
                out.evaluated += count;
                *text = next;
            }
            _ => break,
        }
    }
    true
}

/// Write code out of the strings it is kept in.
fn opened(text: &str) -> Option<(String, usize)> {
    if !text.contains("eval") && !text.contains("Function") {
        return None;
    }
    let lexed = lex::lex(text, MAX_TOKENS);
    let cx = Cx::new(&lexed);
    let scopes = scope::Scopes::new(&cx).filter(|_| !lexed.truncated)?;
    let e = eval::Evaluator::new(&cx, &scopes);
    let (edits, count) = layers::open(&e);
    (count > 0).then(|| (edits.render(text, 0, text.len()), count))
}

/// Decode strings and tidy the code, until a round finds nothing new.
/// `false` when the script cannot be read.
fn decode(text: &mut String, out: &mut Unpacked) -> bool {
    let mut seen: HashSet<String> = out.strings.iter().cloned().collect();
    for round in 0..MAX_ROUNDS {
        let next = {
            let lexed = lex::lex(text, MAX_TOKENS);
            let cx = Cx::new(&lexed);
            let Some(scopes) = scope::Scopes::new(&cx).filter(|_| !lexed.truncated) else {
                return false;
            };
            let (e, machinery) = strings::detect(&cx, &scopes);
            let obfuscated = !e.decoders.is_empty() || generated_names(&scopes, &cx);
            let (edits, found) = strings::resolve(&e, &machinery, obfuscated);
            if round == 0 && found.broken > 0 {
                out.notes.push(format!(
                    "{} string array(s) could not be put in order; their strings are left as they are",
                    found.broken
                ));
            }
            out.decoded += found.places;
            for v in found.values {
                if out.strings.len() < MAX_VALUES && seen.insert(v.clone()) {
                    out.strings.push(v);
                }
            }
            let decoded = !edits.is_empty();
            let tidied = if decoded {
                None
            } else {
                Some(tidy::tidy(&cx, obfuscated.then_some(&e)))
            };
            let edits = tidied.unwrap_or(edits);
            if edits.is_empty() {
                return true;
            }
            (edits.render(text, 0, text.len()), decoded || obfuscated)
        };
        if next.0.len() > MAX_TEXT {
            return true;
        }
        *text = next.0;
        if !next.1 {
            return true;
        }
    }
    true
}

/// Most of the names are of the kind obfuscators make up.
fn generated_names(scopes: &scope::Scopes<'_>, cx: &Cx<'_>) -> bool {
    let all = scopes.bindings.len();
    let made = scopes
        .bindings
        .iter()
        .filter(|b| cx.text(b.token).starts_with("_0x"))
        .count();
    made >= 3 && made * 3 >= all
}

/// The nearest character boundary at or before `at`.
fn floor(s: &str, mut at: usize) -> usize {
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}
