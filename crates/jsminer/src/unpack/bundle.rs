//! The modules inside a bundle: where webpack, Rspack, Turbopack,
//! Browserify, Parcel, Metro, esbuild and Rolldown keep them, what each one
//! takes in and gives out, and its code with the wrapper left off.

use std::collections::{HashMap, HashSet};

use crate::Cx;
use crate::lex::Kind;

use super::scope::Scopes;
use super::syntax::{
    Edits, Function, Range, items, parameters, parameters_and_block, whole_function,
};
use super::{Module, ModuleKind};

/// Most modules listed.
const MAX_MODULES: usize = 20_000;
/// Longest hint.
const MAX_HINT: usize = 120;

const WEBPACK: &[&str] = &["module", "exports", "require"];
const BROWSERIFY: &[&str] = &["require", "module", "exports"];
const PARCEL: &[&str] = &["module", "exports"];
const ESBUILD: &[&str] = &["exports", "module"];
const TURBOPACK: &[&str] = &["context", "module", "exports"];
const METRO: &[&str] = &[
    "global",
    "require",
    "importDefault",
    "importAll",
    "module",
    "exports",
    "dependencyMap",
];

/// A module as it was found.
struct Raw {
    id: String,
    kind: ModuleKind,
    function: Option<Function>,
    /// The bytes of its code.
    code: (usize, usize),
    /// The bytes that leave the rest of the bundle with it.
    whole: (usize, usize),
    /// What its parameters are for.
    roles: &'static [&'static str],
    /// The names it asks for others by, with their ids.
    imports: HashMap<String, String>,
    /// The variable that stands for it.
    binding: Option<u32>,
    /// The path of its file, when a comment gives it.
    name: Option<String>,
}

/// Split a script. Returns the name of the format and the modules, the
/// rest of the bundle last. Without any there is no format.
pub(crate) fn split(cx: &Cx<'_>, scopes: &Scopes<'_>) -> (Option<&'static str>, Vec<Module>) {
    let src = cx.lx.src;
    let mut finder = Finder {
        cx,
        scopes,
        format: None,
        raw: Vec::new(),
        exports_object: (0..cx.len())
            .any(|i| is_key(cx, i, "exports") && cx.is(i + 2, "{") && cx.is(i + 3, "}")),
        parcel: src.contains("parcelRequire"),
        helpers: HashSet::new(),
        called: called_by_key(cx, scopes),
    };
    finder.helpers = finder.wrappers();
    finder.find();
    finder.entry();
    finder.sections();
    let Finder {
        mut raw, format, ..
    } = finder;
    let mut taken: HashMap<String, usize> = HashMap::new();
    for r in &mut raw {
        let n = taken.entry(r.id.clone()).or_default();
        *n += 1;
        if *n > 1 {
            r.id = format!("{} ({n})", r.id);
        }
    }
    if raw.is_empty() {
        return (None, Vec::new());
    }
    let ids: HashMap<u32, String> = raw
        .iter()
        .filter_map(|r| Some((r.binding?, r.id.clone())))
        .collect();
    let shared = Shared {
        ids,
        loader: loader(cx, scopes),
        files: files(cx, scopes, &raw),
    };
    let mut rest = Edits::default();
    let mut modules: Vec<Module> = Vec::with_capacity(raw.len() + 1);
    for r in &raw {
        rest.add(
            r.whole.0,
            r.whole.1,
            format!("/* module {} */", comment(&r.id)),
        );
        modules.push(module(cx, scopes, r, &shared));
    }
    let code = rest.render(src, 0, src.len());
    modules.push(Module {
        id: "runtime".into(),
        name: None,
        kind: ModuleKind::Runtime,
        requires: started(cx, scopes, &raw, shared.loader),
        exports: Vec::new(),
        hint: None,
        code,
    });
    (format, modules)
}

/// The modules a webpack bundle starts with when its start is not in a
/// function of its own.
fn started(cx: &Cx<'_>, scopes: &Scopes<'_>, raw: &[Raw], loader: Option<u32>) -> Vec<String> {
    let mut found = List::default();
    if loader.is_none() {
        return found.0;
    }
    for i in 0..cx.len() {
        // webpack 4 writes `n(n.s=12)`.
        let argument = if cx.ident(i + 4, "s") && cx.is(i + 5, "=") {
            i + 6
        } else {
            i + 2
        };
        if cx.is(i + 1, "(")
            && cx.is(argument + 1, ")")
            && scopes.resolve(cx, i) == loader
            && let Some(id) = key(cx, argument)
            && raw.iter().any(|r| r.id == id)
            && !raw
                .iter()
                .any(|r| (r.whole.0..r.whole.1).contains(&cx.offset(i)))
        {
            found.add(&id);
        }
    }
    found.0
}

/// What modules know of each other.
struct Shared {
    /// The variables that stand for a module.
    ids: HashMap<u32, String>,
    loader: Option<u32>,
    /// The file that declares each variable, in a bundle of files that were
    /// put one after another.
    files: HashMap<u32, String>,
}

fn files(cx: &Cx<'_>, scopes: &Scopes<'_>, raw: &[Raw]) -> HashMap<u32, String> {
    let files: Vec<&Raw> = raw.iter().filter(|r| r.function.is_none()).collect();
    if files.is_empty() {
        return HashMap::new();
    }
    (0u32..)
        .zip(&scopes.bindings)
        .filter_map(|(id, b)| {
            let at = cx.offset(b.token);
            let n = files.partition_point(|r| r.code.0 <= at).checked_sub(1)?;
            (at < files[n].code.1).then(|| (id, files[n].id.clone()))
        })
        .collect()
}

/// Text that cannot end the comment it is put in.
fn comment(s: &str) -> String {
    s.replace("*/", "* /")
}

/// Token `i` is the key `name` of an object, quoted or not.
fn is_key(cx: &Cx<'_>, i: usize, name: &str) -> bool {
    (cx.ident(i, name) || cx.literal(i) == Some(name)) && cx.is(i + 1, ":")
}

/// webpack's own function that loads a module, from the call it makes:
/// `modules[id](m, m.exports, require)`.
fn loader(cx: &Cx<'_>, scopes: &Scopes<'_>) -> Option<u32> {
    (1..cx.len())
        .filter(|&i| {
            cx.ident(i, "exports") && cx.is(i - 1, ".") && cx.is(i + 1, ",") && cx.is(i + 3, ")")
        })
        .filter_map(|i| scopes.resolve(cx, i + 2))
        .find(|b| scopes.bindings[*b as usize].function.is_some())
}

/// The variables that are used as `name[..](` or `name[..].call(`.
fn called_by_key(cx: &Cx<'_>, scopes: &Scopes<'_>) -> HashSet<u32> {
    (0..cx.len())
        .filter(|i| cx.is(i + 1, "[") && cx.kind(*i) == Some(Kind::Ident))
        .filter(|i| {
            cx.close(i + 1).is_some_and(|c| {
                cx.is(c + 1, "(")
                    || cx.is(c + 1, ".") && cx.ident(c + 2, "call")
                    // Browserify: `e[i][0].call(`
                    || cx.is(c + 1, "[") && cx.is(c + 3, "]")
            })
        })
        .filter_map(|i| scopes.resolve(cx, i))
        .collect()
}

struct Finder<'a, 'b> {
    cx: &'b Cx<'a>,
    scopes: &'b Scopes<'a>,
    format: Option<&'static str>,
    raw: Vec<Raw>,
    /// Somewhere a module object is made: `{exports: {}}`.
    exports_object: bool,
    parcel: bool,
    /// esbuild's and Rolldown's functions that wrap a module.
    helpers: HashSet<u32>,
    called: HashSet<u32>,
}

/// A property of an object literal, methods included.
struct Entry {
    key: String,
    from: usize,
    value: Range,
    function: Option<Function>,
}

impl Finder<'_, '_> {
    fn find(&mut self) {
        let cx = self.cx;
        let mut i = 0;
        while i < cx.len() && self.raw.len() < MAX_MODULES {
            i = self.at(i).unwrap_or(i + 1).max(i + 1);
        }
    }

    /// Modules that start at token `i`; returns where they end.
    fn at(&mut self, i: usize) -> Option<usize> {
        let cx = self.cx;
        match cx.kind(i)? {
            Kind::Punct if cx.is(i, "{") || cx.is(i, "[") => {
                let format = self.container(i)?;
                self.take(i, format)
            }
            Kind::Ident => match cx.text(i) {
                "push" if cx.is(i + 1, "(") && cx.is(i + 2, "[") => self.turbopack(i + 2),
                "register" if self.parcel && cx.is(i + 1, "(") => {
                    self.call(i, "Parcel", PARCEL, 0, 1)
                }
                "define" if cx.is(i + 1, "(") && cx.kind(i + 2) == Some(Kind::Str) => {
                    let last = items(cx, i + 1).len().checked_sub(1)?;
                    self.call(i, "AMD", &[], 0, last)
                }
                "__d" if cx.is(i + 1, "(") => self.call(i, "Metro", METRO, 1, 0),
                _ if self.helpers.contains(&self.scopes.resolve(cx, i)?) => self.wrapped(i),
                _ => None,
            },
            _ => None,
        }
    }

    /// The format of a bundle whose modules are in the literal at `i`.
    fn container(&self, i: usize) -> Option<&'static str> {
        let cx = self.cx;
        let mut before = i.checked_sub(1)?;
        let mut after = cx.close(i)? + 1;
        // `push([[1, 2], {..}])`
        if cx.is(before, ",")
            && let Some(ids) = before.checked_sub(1)
            && cx.is(ids, "]")
        {
            let open = cx.open(ids)?;
            if open >= 3
                && cx.is(open - 1, "[")
                && cx.is(open - 2, "(")
                && cx.ident(open - 3, "push")
            {
                return Some("webpack");
            }
        }
        if !self.exports_object {
            return None;
        }
        while cx.is(before, "(")
            && cx.is(after, ")")
            && before > 0
            && !cx.is(before - 1, ")")
            && !cx.is(before - 1, "}")
        {
            before -= 1;
            after += 1;
        }
        if cx.is(before, "=") {
            let name = self.scopes.resolve(cx, before.checked_sub(1)?)?;
            return self.called.contains(&name).then_some("webpack");
        }
        // The first argument of the function that starts the bundle.
        let function = before.checked_sub(1)?;
        (cx.is(before, "(") && (cx.is(function, "}") || cx.is(function, ")"))).then_some("webpack")
    }

    /// Take the modules of the literal at `open`, when all of it is some.
    fn take(&mut self, open: usize, format: &'static str) -> Option<usize> {
        let cx = self.cx;
        let end = cx.close(open)? + 1;
        let entries = if cx.is(open, "{") {
            entries(cx, open)?
        } else {
            items(cx, open)
                .into_iter()
                .enumerate()
                .filter(|(_, r)| r.0 < r.1)
                .map(|(n, value)| Entry {
                    key: n.to_string(),
                    from: value.0,
                    value,
                    function: whole_function(cx, value),
                })
                .collect()
        };
        if entries.is_empty() {
            return None;
        }
        let browserify = entries.iter().all(|e| pair(cx, e.value).is_some());
        if !browserify && entries.iter().any(|e| e.function.is_none()) {
            return None;
        }
        self.format
            .get_or_insert(if browserify { "Browserify" } else { format });
        for e in entries {
            let (function, imports) = match pair(cx, e.value) {
                Some((f, map)) if browserify => (f, imports(cx, map)),
                _ => (e.function?, HashMap::new()),
            };
            self.raw.push(Raw {
                id: e.key,
                kind: ModuleKind::Module,
                function: Some(function),
                code: bytes(cx, function.body),
                whole: bytes(cx, (e.from, e.value.1)),
                roles: if browserify { BROWSERIFY } else { WEBPACK },
                imports,
                binding: None,
                name: None,
            });
        }
        Some(end)
    }

    /// `TURBOPACK.push(["file", 12, (e)=>{..}, 13, ..])`
    fn turbopack(&mut self, open: usize) -> Option<usize> {
        let cx = self.cx;
        let start = cx.offset(open);
        let before = &cx.lx.src[super::floor(cx.lx.src, start.saturating_sub(120))..start];
        if !before.contains("TURBOPACK") {
            return None;
        }
        let found = self.raw.len();
        let mut id = None;
        for r in items(cx, open) {
            if cx.is(r.0, "{") {
                for e in entries(cx, r.0).unwrap_or_default() {
                    if let Some(f) = e.function {
                        self.push(e.key, f, (e.from, e.value.1), TURBOPACK);
                    }
                }
            } else if let Some(f) = whole_function(cx, r) {
                if let Some((from, id)) = id.take() {
                    self.push(id, f, (from, r.1), TURBOPACK);
                }
            } else if r.1 == r.0 + 1
                && id.is_none()
                && let Some(key) = key(cx, r.0)
            {
                id = Some((r.0, key));
            }
        }
        (self.raw.len() > found).then(|| {
            self.format.get_or_insert("Turbopack");
            cx.close(open).map_or(open, |c| c + 1)
        })
    }

    fn push(&mut self, id: String, f: Function, whole: Range, roles: &'static [&'static str]) {
        self.raw.push(Raw {
            id,
            kind: ModuleKind::Module,
            function: Some(f),
            code: bytes(self.cx, f.body),
            whole: bytes(self.cx, whole),
            roles,
            imports: HashMap::new(),
            binding: None,
            name: None,
        });
    }

    /// A call that defines one module: which argument is its id and which
    /// its function.
    fn call(
        &mut self,
        i: usize,
        format: &'static str,
        roles: &'static [&'static str],
        id: usize,
        function: usize,
    ) -> Option<usize> {
        let cx = self.cx;
        let args = items(cx, i + 1);
        let f = whole_function(cx, *args.get(function)?)?;
        let id = key(cx, args.get(id)?.0)?;
        self.format.get_or_insert(format);
        self.push(id, f, *args.get(function)?, roles);
        cx.close(i + 1).map(|c| c + 1)
    }

    /// The functions that make a module of the function they get:
    /// `(e,t)=>()=>(t||e((t={exports:{}}).exports,t),t.exports)` and, for
    /// modules without exports, `(e,t)=>()=>(e&&(t=e(e=0)),t)`.
    fn wrappers(&self) -> HashSet<u32> {
        let cx = self.cx;
        let mut out = HashSet::new();
        for (id, b) in self.scopes.bindings.iter().enumerate() {
            let Some(f) = b.function else { continue };
            let (from, to) = f.body;
            if f.block || to - from > 200 || super::syntax::function_at(cx, from).is_none() {
                continue;
            }
            let has = |test: &dyn Fn(usize) -> bool| (from..to).any(test);
            let exports = has(&|i| is_key(cx, i, "exports"));
            let once = has(&|i| {
                cx.is(i, "=")
                    && (cx.text(i + 1) == "0" || cx.text(i + 1) == "null")
                    && cx.is(i + 2, ")")
            });
            if exports || once {
                out.insert(id as u32);
            }
        }
        out
    }

    /// `name = helper((exports, module) => {..})` at the helper's name.
    fn wrapped(&mut self, i: usize) -> Option<usize> {
        let cx = self.cx;
        if !cx.is(i + 1, "(") || !cx.is(i.checked_sub(1)?, "=") {
            return None;
        }
        let name = i.checked_sub(2)?;
        let binding = self.scopes.resolve(cx, name);
        let arg = *items(cx, i + 1).first()?;
        let (id, f) = match whole_function(cx, arg) {
            Some(f) => (cx.text(name).to_string(), f),
            None if cx.is(arg.0, "{") => {
                let mut all = entries(cx, arg.0)?;
                let e = all.pop().filter(|_| all.is_empty())?;
                (e.key, e.function?)
            }
            None => return None,
        };
        self.format.get_or_insert("esbuild or Rolldown");
        let end = cx.close(i + 1)? + 1;
        self.push(id, f, (i, end), ESBUILD);
        if let Some(raw) = self.raw.last_mut() {
            raw.binding = binding;
        }
        Some(end)
    }

    /// The code that starts a webpack bundle: the last function that is
    /// called at once, after the runtime.
    fn entry(&mut self) {
        let cx = self.cx;
        if self.format != Some("webpack") || self.raw.len() >= MAX_MODULES {
            return;
        }
        let last = self.raw.iter().map(|r| r.whole.1).max().unwrap_or(0);
        let mut found = None;
        let mut i = 0;
        while i < cx.len() {
            if cx.offset(i) > last
                && cx.is(i, "(")
                && !(i > 0 && super::syntax::ends_operand(cx, i - 1) && !cx.is(i - 1, "}"))
                && let Some(close) = cx.close(i)
                && cx.is(close + 1, "(")
                && cx.is(close + 2, ")")
                && let Some(f) = whole_function(cx, (i + 1, close))
            {
                found = Some((f, (i, close + 3)));
                i = close + 3;
                continue;
            }
            i += 1;
        }
        // The runtime has small ones of its own; the start comes last.
        if let Some((f, whole)) = found
            && (whole.1..cx.len())
                .find(|t| !cx.is(*t, ";"))
                .is_none_or(|t| cx.is(t, "}") || cx.is(t, ")"))
        {
            self.push("entry".into(), f, whole, &[]);
            if let Some(raw) = self.raw.last_mut() {
                raw.kind = ModuleKind::Entry;
            }
        }
    }

    /// Files that a bundler put one after another with a comment that names
    /// each: `// src/a.js` and `//#region src/a.js`.
    fn sections(&mut self) {
        let cx = self.cx;
        if !matches!(self.format, None | Some("esbuild or Rolldown")) {
            return;
        }
        let src = cx.lx.src;
        // How deep in brackets each comment is.
        let mut marks: Vec<(usize, Option<&str>)> = Vec::new();
        let (mut depth, mut t) = (0usize, 0usize);
        for c in &cx.lx.comments {
            while t < cx.len() && cx.offset(t) < c.start {
                if cx.close(t).is_some() {
                    depth += 1;
                } else if cx.open(t).is_some() {
                    depth -= 1;
                }
                t += 1;
            }
            // esbuild puts all of a script in one function.
            if depth > 2 {
                continue;
            }
            let text = cx.lx.comment(c);
            if let Some(path) = section(text) {
                marks.push((c.start, Some(path)));
            } else if text.starts_with("//#endregion") {
                marks.push((c.start, None));
            }
        }
        if marks.iter().filter(|m| m.1.is_some()).count() < 2 {
            return;
        }
        self.format.get_or_insert("esbuild or Rolldown");
        // The last file ends where the brackets around everything close.
        let last = marks.last().map_or(0, |m| m.0);
        let mut t = tokens_in(cx, (last, src.len())).0;
        while t < cx.len() && cx.open(t).is_none() {
            t = super::syntax::step(cx, t);
        }
        let tail = if t < cx.len() {
            cx.offset(t)
        } else {
            src.len()
        };
        let known = self.raw.len();
        let wrapped: HashSet<String> = self.raw.iter().map(|r| r.id.clone()).collect();
        for (n, (start, path)) in marks.iter().enumerate() {
            let Some(path) = path else { continue };
            let end = marks.get(n + 1).map_or(tail, |m| m.0).max(*start);
            // A wrapped module of that name is the file.
            if self.raw.len() >= MAX_MODULES || wrapped.contains(*path) {
                continue;
            }
            // Rolldown: `var name = helper(..)` is all there is.
            let inside = tokens_in(cx, (*start, end));
            let mut held = self.raw[..known]
                .iter_mut()
                .filter(|r| r.whole.0 >= *start && r.whole.1 <= end);
            if let (Some(one), None) = (held.next(), held.next()) {
                let own = tokens_in(cx, one.whole);
                if (inside.1 - inside.0) - (own.1 - own.0) <= 4 {
                    one.name = Some((*path).to_string());
                    continue;
                }
            }
            self.raw.push(Raw {
                id: (*path).to_string(),
                kind: ModuleKind::Module,
                function: None,
                code: (*start, end),
                whole: (*start, end),
                roles: &[],
                imports: HashMap::new(),
                binding: None,
                name: None,
            });
        }
        self.raw.sort_by_key(|r| r.whole.0);
    }
}

/// The path in a comment that names a file.
fn section(text: &str) -> Option<&str> {
    let path = text
        .strip_prefix("//#region ")
        .or_else(|| text.strip_prefix("// "))?
        .trim();
    let file = path.rsplit('/').next()?;
    let path_like = !path.contains(char::is_whitespace)
        && !path.contains("://")
        && path.len() < 300
        && file.contains('.')
        && !file.ends_with('.');
    let known = [
        ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".json",
        ".css",
    ]
    .iter()
    .any(|e| file.ends_with(e));
    (path_like && known).then_some(path)
}

fn bytes(cx: &Cx<'_>, r: Range) -> (usize, usize) {
    if r.0 >= r.1 {
        let at = cx.offset(r.0);
        return (at, at);
    }
    (cx.offset(r.0), cx.tok(r.1 - 1).end)
}

/// A module's id: a string, a number or a name.
fn key(cx: &Cx<'_>, i: usize) -> Option<String> {
    match cx.kind(i)? {
        Kind::Str => Some(cx.tok(i).value.clone()),
        Kind::Num => Some(match super::eval::number(cx.text(i)) {
            Some(n) => super::eval::number_text(n),
            None => cx.text(i).to_string(),
        }),
        Kind::Ident => Some(cx.text(i).to_string()),
        _ => None,
    }
}

/// The properties of the object at `open`; `None` when it has a part that
/// is no plain property, such as a spread.
fn entries(cx: &Cx<'_>, open: usize) -> Option<Vec<Entry>> {
    let mut out = Vec::new();
    for (from, to) in items(cx, open) {
        if from == to {
            continue;
        }
        let at = if cx.ident(from, "async") && !cx.is(from + 1, ":") && !cx.is(from + 1, "(") {
            from + 1
        } else {
            from
        };
        let key = key(cx, at)?;
        let (value, function) = if cx.is(at + 1, ":") {
            ((at + 2, to), whole_function(cx, (at + 2, to)))
        } else {
            let f = parameters_and_block(cx, at + 1, None).filter(|f| f.end == to)?;
            ((at + 1, to), Some(f))
        };
        out.push(Entry {
            key,
            from,
            value,
            function,
        });
    }
    Some(out)
}

/// Browserify's `[function(require,module,exports){..}, {"./a": 2}]`.
fn pair(cx: &Cx<'_>, value: Range) -> Option<(Function, usize)> {
    if !cx.is(value.0, "[") || cx.close(value.0)? + 1 != value.1 {
        return None;
    }
    let [f, map] = items(cx, value.0)[..] else {
        return None;
    };
    Some((whole_function(cx, f)?, cx.is(map.0, "{").then_some(map.0)?))
}

fn imports(cx: &Cx<'_>, open: usize) -> HashMap<String, String> {
    cx.object_keys(open)
        .into_iter()
        .filter_map(|(name, _, v)| Some((name, key(cx, v.0)?)))
        .collect()
}

/// Write one module out.
fn module(cx: &Cx<'_>, scopes: &Scopes<'_>, r: &Raw, shared: &Shared) -> Module {
    let src = cx.lx.src;
    // The parameters by what they are for.
    let mut roles: HashMap<u32, &'static str> = HashMap::new();
    if let Some(f) = r.function {
        for (name, role) in parameters(cx, f.params).into_iter().zip(r.roles) {
            if let Some(b) = name.and_then(|t| scopes.resolve(cx, t)) {
                roles.insert(b, role);
            }
        }
    }
    if r.kind == ModuleKind::Entry
        && let Some(b) = shared.loader
    {
        roles.insert(b, "require");
    }
    let range = tokens_in(cx, r.code);
    let mut edits = Edits::default();
    let (mut requires, mut exports) = (List::default(), List::default());
    let taken: HashSet<&str> = (range.0..range.1)
        .filter(|i| super::scope::is_reference(cx, *i))
        .map(|i| cx.text(i))
        .collect();
    let mut around: Vec<bool> = Vec::new();
    for i in range.0..range.1 {
        if cx.close(i).is_some() {
            around.push(cx.is(i, "{"));
        } else if cx.open(i).is_some() {
            around.pop();
        }
        let Some(b) = scopes.resolve(cx, i) else {
            continue;
        };
        if r.function.is_none()
            && let Some(file) = shared.files.get(&b)
            && *file != r.id
        {
            requires.add(file);
        }
        if let Some(id) = shared.ids.get(&b)
            && cx.is(i + 1, "(")
            && r.binding != Some(b)
        {
            requires.add(id);
        }
        let Some(role) = roles.get(&b).copied() else {
            continue;
        };
        match role {
            "require" | "context" => uses(cx, i, r, &mut requires, &mut exports),
            "exports" => {
                if let Some(name) = assigned_property(cx, i) {
                    exports.add(name);
                }
            }
            "module" if assigned_property(cx, i) == Some("exports") => {
                exports.add("module.exports");
            }
            _ => {}
        }
        let name = cx.text(i);
        let generated = name.len() <= 2
            || name.starts_with("_0x")
            || name.starts_with("__webpack_")
            || name.starts_with("__unused_webpack_")
            || name.starts_with("__rspack_");
        if name != role && generated && !taken.contains(role) {
            let shorthand = around.last() == Some(&true)
                && (cx.is(i + 1, ",") || cx.is(i + 1, "}"))
                && i > 0
                && (cx.is(i - 1, ",") || cx.is(i - 1, "{"));
            let text = if shorthand {
                format!("{name}: {role}")
            } else {
                role.to_string()
            };
            edits.add(cx.offset(i), cx.tok(i).end, text);
        }
    }
    let name = match &r.name {
        Some(name) => Some(name.clone()),
        None if r.id.contains('/') => Some(r.id.clone()),
        None => source_name(cx, r.code),
    };
    Module {
        id: r.id.clone(),
        name,
        kind: r.kind,
        requires: requires.0,
        exports: exports.0,
        hint: hint(cx, r.code),
        code: edits.render(src, r.code.0, r.code.1),
    }
}

/// Values in the order they come, each once.
#[derive(Default)]
struct List(Vec<String>);

impl List {
    fn add(&mut self, s: &str) {
        if self.0.len() < 1000 && !self.0.iter().any(|v| v == s) {
            self.0.push(s.to_string());
        }
    }
}

/// The tokens that lie in a range of bytes.
fn tokens_in(cx: &Cx<'_>, (from, to): (usize, usize)) -> Range {
    let tokens = &cx.lx.tokens;
    (
        tokens.partition_point(|t| t.start < from),
        tokens.partition_point(|t| t.start < to),
    )
}

/// `name.x = ..` or `name["x"] = ..`: the `x`.
fn assigned_property<'a>(cx: &Cx<'a>, i: usize) -> Option<&'a str> {
    if cx.is(i + 1, ".") && cx.is(i + 3, "=") {
        Some(cx.text(i + 2))
    } else if cx.is(i + 1, "[") && cx.is(i + 3, "]") && cx.is(i + 4, "=") {
        cx.literal(i + 2)
    } else {
        None
    }
}

/// What a use of the `require` parameter at `i` says.
fn uses(cx: &Cx<'_>, i: usize, r: &Raw, requires: &mut List, exports: &mut List) {
    let id = |t: usize| {
        let id = match cx.kind(t) {
            Some(Kind::Str | Kind::Num) => key(cx, t)?,
            _ => return None,
        };
        Some(r.imports.get(&id).cloned().unwrap_or(id))
    };
    if cx.is(i + 1, "(") {
        if let Some(id) = id(i + 2) {
            requires.add(&id);
        }
        return;
    }
    if !cx.is(i + 1, ".") || !cx.is(i + 3, "(") {
        return;
    }
    match cx.text(i + 2) {
        // `n.bind(n, 447)`
        "bind" if cx.is(i + 5, ",") => {
            if let Some(id) = id(i + 6) {
                requires.add(&id);
            }
        }
        "d" => {
            for (a, b) in items(cx, i + 3).into_iter().skip(1) {
                if cx.is(a, "{") {
                    for e in entries(cx, a).unwrap_or_default() {
                        exports.add(&e.key);
                    }
                } else if cx.is(a, "[") {
                    listed(cx, a, exports);
                } else if b == a + 1
                    && let Some(name) = cx.literal(a)
                {
                    exports.add(name);
                }
            }
        }
        "i" | "r" | "A" if r.roles == TURBOPACK => {
            if let Some(id) = id(i + 4) {
                requires.add(&id);
            }
        }
        "s" if r.roles == TURBOPACK && cx.is(i + 4, "[") => listed(cx, i + 4, exports),
        _ => {}
    }
}

/// `["name", 0, value, "other", () => x]`: the names.
fn listed(cx: &Cx<'_>, open: usize, exports: &mut List) {
    let list = items(cx, open);
    let mut n = 0;
    while let Some(name) = list.get(n).and_then(|r| cx.literal(r.0)) {
        exports.add(name);
        n += match list.get(n + 1) {
            Some(r) if cx.text(r.0) == "0" => 3,
            _ => 2,
        };
    }
}

/// The comments in a range of bytes.
fn comments<'a>(cx: &Cx<'a>, code: (usize, usize)) -> impl DoubleEndedIterator<Item = &'a str> {
    let all = &cx.lx.comments;
    let from = all.partition_point(|c| c.start < code.0);
    let to = all.partition_point(|c| c.start < code.1).max(from);
    all[from..to].iter().map(|c| cx.lx.comment(c))
}

/// The path that a `sourceURL` comment gives.
fn source_name(cx: &Cx<'_>, code: (usize, usize)) -> Option<String> {
    let url = comments(cx, code)
        .rev()
        .find_map(|c| c.strip_prefix("//# sourceURL="))?
        .trim();
    let path = match url.find(":///") {
        Some(p) => &url[p + 4..],
        None => url,
    };
    let path = path.split('?').next()?;
    (!path.is_empty()).then(|| path.to_string())
}

/// The first line of the licence comment that a module starts with: often
/// the name and version of a library.
fn hint(cx: &Cx<'_>, code: (usize, usize)) -> Option<String> {
    // webpack writes `/*! ./file.js */` beside every import.
    let c = comments(cx, code).find(|c| {
        c.contains("@license") || c.starts_with("/*!") && (c.contains('\n') || c.contains("(c)"))
    })?;
    let line = c
        .trim_start_matches("/*")
        .trim_end_matches("*/")
        .lines()
        .map(|l| l.trim_matches(|c: char| c.is_whitespace() || matches!(c, '*' | '!')))
        .find(|l| l.chars().any(char::is_alphanumeric))?;
    let line = line.trim_start_matches("@license").trim();
    (!line.is_empty()).then(|| line.chars().take(MAX_HINT).collect())
}
