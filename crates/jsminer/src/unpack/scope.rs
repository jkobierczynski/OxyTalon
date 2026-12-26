//! Which declaration a name refers to: function and block scopes over the
//! token stream. Enough for generated code; `with`, `eval` and names that
//! imports bring in are not followed.

use std::collections::{HashMap, HashSet};

use crate::Cx;
use crate::lex::Kind;

use super::syntax::{
    Function, Range, ends_operand, expr_end, function_at, is_property, parameters_and_block, step,
};

/// Deepest nesting of scopes that is followed.
const MAX_DEPTH: usize = 2_000;
/// Most tokens looked ahead at, all functions and values together.
const MAX_WORK: usize = 200_000_000;

/// How a name was declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decl {
    Variable,
    Function,
    Parameter,
    Other,
}

/// One declared name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Binding {
    /// The token that declares it.
    pub token: usize,
    pub decl: Decl,
    /// The tokens of a variable's initial value.
    pub init: Option<Range>,
    /// The function a declaration names, or a variable starts as.
    pub function: Option<Function>,
    /// How often it is written to after its declaration.
    pub writes: u32,
}

struct Scope<'a> {
    parent: Option<u32>,
    function: bool,
    names: HashMap<&'a str, u32>,
}

/// The scopes of one script.
pub(crate) struct Scopes<'a> {
    scopes: Vec<Scope<'a>>,
    /// The scope of each token.
    at: Vec<u32>,
    pub bindings: Vec<Binding>,
    work: usize,
}

impl<'a> Scopes<'a> {
    /// `None` for a script nested deeper than scripts are.
    pub fn new(cx: &Cx<'a>) -> Option<Self> {
        let mut s = Scopes {
            scopes: vec![Scope {
                parent: None,
                function: true,
                names: HashMap::new(),
            }],
            at: Vec::with_capacity(cx.len()),
            bindings: Vec::new(),
            work: 0,
        };
        if !s.build(cx) {
            return None;
        }
        s.count_writes(cx);
        Some(s)
    }

    /// The binding that the name at token `i` refers to.
    pub fn resolve(&self, cx: &Cx<'a>, i: usize) -> Option<u32> {
        if !is_reference(cx, i) {
            return None;
        }
        self.lookup(*self.at.get(i)?, cx.text(i))
    }

    fn lookup(&self, scope: u32, name: &str) -> Option<u32> {
        let mut at = Some(scope);
        while let Some(s) = at {
            let scope = &self.scopes[s as usize];
            if let Some(b) = scope.names.get(name) {
                return Some(*b);
            }
            at = scope.parent;
        }
        None
    }

    fn open(&mut self, parent: u32, function: bool) -> u32 {
        self.scopes.push(Scope {
            parent: Some(parent),
            function,
            names: HashMap::new(),
        });
        (self.scopes.len() - 1) as u32
    }

    fn declare(
        &mut self,
        cx: &Cx<'a>,
        scope: u32,
        token: usize,
        decl: Decl,
        init: Option<Range>,
        function: Option<Function>,
    ) -> u32 {
        if let Some(&b) = self.scopes[scope as usize].names.get(cx.text(token)) {
            // Declared again: a second value makes it no constant.
            let known = &mut self.bindings[b as usize];
            if init.is_some() || function.is_some() {
                if known.init.is_none() && known.function.is_none() && known.decl == Decl::Variable
                {
                    known.init = init;
                    known.function = function;
                    known.token = token;
                } else {
                    known.writes += 1;
                }
            }
            return b;
        }
        let id = self.bindings.len() as u32;
        self.bindings.push(Binding {
            token,
            decl,
            init,
            function,
            writes: 0,
        });
        self.scopes[scope as usize].names.insert(cx.text(token), id);
        id
    }

    /// The nearest function scope, where `var` goes.
    fn function_scope(&self, mut scope: u32) -> u32 {
        while !self.scopes[scope as usize].function {
            match self.scopes[scope as usize].parent {
                Some(p) => scope = p,
                None => break,
            }
        }
        scope
    }

    fn build(&mut self, cx: &Cx<'a>) -> bool {
        // Open scopes with the token that ends each.
        let mut stack: Vec<(usize, u32)> = vec![(usize::MAX, 0)];
        // Braces that belong to a scope already open.
        let mut bodies: HashSet<usize> = HashSet::new();
        for i in 0..cx.len() {
            while stack.last().is_some_and(|(end, _)| *end <= i) {
                stack.pop();
            }
            if stack.len() > MAX_DEPTH || self.work > MAX_WORK {
                return false;
            }
            let here = stack.last().map_or(0, |s| s.1);
            self.at.push(here);
            let mut function = None;
            match cx.kind(i) {
                Some(Kind::Ident) if !is_property(cx, i) => match cx.text(i) {
                    "function" => {
                        function = function_at(cx, i);
                        if let Some(f) = function
                            && let Some(name) = f.name
                            && is_declaration(cx, i)
                        {
                            self.declare(cx, here, name, Decl::Function, None, function);
                        }
                    }
                    "var" | "let" | "const" => {
                        let scope = if cx.text(i) == "var" {
                            self.function_scope(here)
                        } else {
                            here
                        };
                        self.variables(cx, i + 1, scope);
                    }
                    "class"
                        if cx.kind(i + 1) == Some(Kind::Ident) && !cx.ident(i + 1, "extends") =>
                    {
                        self.declare(cx, here, i + 1, Decl::Other, None, None);
                    }
                    "for" => {
                        let open = if cx.is(i + 1, "(") { i + 1 } else { i + 2 };
                        if cx.is(open, "(")
                            && let Some(close) = cx.close(open)
                        {
                            let s = self.open(here, false);
                            stack.push((statement_end(cx, close + 1), s));
                        }
                    }
                    "catch" if cx.is(i + 1, "(") => {
                        if let Some(close) = cx.close(i + 1) {
                            let s = self.open(here, false);
                            self.pattern(cx, (i + 2, close), s, Decl::Other);
                            stack.push((step(cx, close + 1), s));
                        }
                    }
                    _ if cx.is(i + 1, "=>") => function = function_at(cx, i),
                    _ if cx.is(i + 1, "(") && !is_control(cx.text(i)) => {
                        self.method(cx, i, here, &mut stack, &mut bodies);
                    }
                    _ => {}
                },
                // `384(module, exports) {..}`
                Some(Kind::Num | Kind::Str) => {
                    self.method(cx, i, here, &mut stack, &mut bodies);
                }
                Some(Kind::Punct) => match cx.text(i) {
                    "(" => function = function_at(cx, i),
                    "{" if !bodies.contains(&i) => {
                        if let Some(close) = cx.close(i) {
                            let s = self.open(here, false);
                            stack.push((close + 1, s));
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
            if let Some(f) = function {
                self.work += f.end - i;
                let s = self.open(here, true);
                if let Some(name) = f.name
                    && !is_declaration(cx, i)
                {
                    self.declare(cx, s, name, Decl::Function, None, Some(f));
                }
                self.pattern(cx, f.params, s, Decl::Parameter);
                if f.params.0 == i {
                    // `name => ..` starts with its parameter.
                    self.at[i] = s;
                }
                if f.block {
                    bodies.insert(f.body.0 - 1);
                }
                stack.push((f.end, s));
            }
        }
        true
    }

    /// `name(..) {..}` at `i`, which can only be a method.
    fn method(
        &mut self,
        cx: &Cx<'a>,
        i: usize,
        here: u32,
        stack: &mut Vec<(usize, u32)>,
        bodies: &mut HashSet<usize>,
    ) {
        if let Some(f) = parameters_and_block(cx, i + 1, None)
            && !(i > 0 && cx.ident(i - 1, "function"))
        {
            let s = self.open(here, true);
            self.pattern(cx, f.params, s, Decl::Parameter);
            bodies.insert(f.body.0 - 1);
            stack.push((f.end, s));
        }
    }

    /// The declarators that follow `var`, `let` or `const`.
    fn variables(&mut self, cx: &Cx<'a>, mut i: usize, scope: u32) {
        loop {
            let plain = cx.kind(i) == Some(Kind::Ident);
            if !plain && !cx.is(i, "{") && !cx.is(i, "[") {
                return;
            }
            let name = i;
            i = step(cx, i);
            let mut init = None;
            if cx.is(i, "=") {
                let end = expr_end(cx, i + 1, cx.len());
                init = Some((i + 1, end));
                self.work += end - i;
                i = end;
            }
            if plain {
                let function = init.and_then(|r| function_at(cx, r.0).filter(|f| f.end == r.1));
                self.declare(cx, scope, name, Decl::Variable, init, function);
            } else {
                self.pattern(cx, (name, step(cx, name)), scope, Decl::Other);
            }
            if !cx.is(i, ",") {
                return;
            }
            i += 1;
        }
    }

    /// Declare every name of a parameter list or destructuring pattern.
    fn pattern(&mut self, cx: &Cx<'a>, range: Range, scope: u32, decl: Decl) {
        let mut i = range.0;
        while i < range.1 {
            if cx.is(i, "=") {
                // A default value.
                i = expr_end(cx, i + 1, range.1).max(i + 1);
                continue;
            }
            if cx.kind(i) == Some(Kind::Ident) && !cx.is(i + 1, ":") {
                self.declare(cx, scope, i, decl, None, None);
            }
            i += 1;
        }
    }

    fn count_writes(&mut self, cx: &Cx<'a>) {
        for i in 0..cx.len() {
            if cx.kind(i) != Some(Kind::Ident) {
                continue;
            }
            let written = is_assignment(cx, i + 1)
                || cx.is(i + 1, "++")
                || cx.is(i + 1, "--")
                || (i > 0 && (cx.is(i - 1, "++") || cx.is(i - 1, "--")));
            if written
                && let Some(b) = self.resolve(cx, i)
                && self.bindings[b as usize].token != i
            {
                self.bindings[b as usize].writes += 1;
            }
        }
    }
}

fn is_assignment(cx: &Cx<'_>, i: usize) -> bool {
    cx.kind(i) == Some(Kind::Punct)
        && matches!(
            cx.text(i),
            "=" | "+="
                | "-="
                | "*="
                | "/="
                | "%="
                | "&="
                | "|="
                | "^="
                | "<<="
                | ">>="
                | ">>>="
                | "**="
                | "&&="
                | "||="
                | "??="
        )
}

fn is_control(word: &str) -> bool {
    matches!(
        word,
        "if" | "while" | "for" | "with" | "switch" | "catch" | "function" | "return" | "await"
    )
}

/// The name at `i` names a statement: `name: for ..`, `break name`.
fn names_statement(cx: &Cx<'_>, i: usize) -> bool {
    let Some(p) = i.checked_sub(1) else {
        return cx.is(i + 1, ":");
    };
    if (cx.ident(p, "break") || cx.ident(p, "continue")) && !is_property(cx, p) {
        return !cx.lx.src[cx.tok(p).end..cx.offset(i)].contains('\n');
    }
    cx.is(i + 1, ":")
        && ([";", "}", ")"].iter().any(|t| cx.is(p, t)) || cx.ident(p, "else") || cx.ident(p, "do"))
}

/// The name at `i` is used as a variable: no property, key, label or method
/// name.
pub(crate) fn is_reference(cx: &Cx<'_>, i: usize) -> bool {
    if cx.kind(i) != Some(Kind::Ident) || is_property(cx, i) || names_statement(cx, i) {
        return false;
    }
    let starts_entry = i > 0 && (cx.is(i - 1, "{") || cx.is(i - 1, ","));
    if starts_entry && cx.is(i + 1, ":") {
        return false;
    }
    // `name(..) {..}` in an object or a class.
    !(cx.is(i + 1, "(")
        && !(i > 0 && cx.ident(i - 1, "function"))
        && !is_control(cx.text(i))
        && cx.close(i + 1).is_some_and(|c| cx.is(c + 1, "{"))
        && (starts_entry || cx.is(i.wrapping_sub(1), "}") || cx.is(i.wrapping_sub(1), ";")))
}

/// The `function` at `i` starts a statement.
fn is_declaration(cx: &Cx<'_>, i: usize) -> bool {
    let i = if i > 0 && cx.ident(i - 1, "async") {
        i - 1
    } else {
        i
    };
    if i == 0 {
        return true;
    }
    let p = i - 1;
    cx.is(p, ";")
        || cx.is(p, "{")
        || (cx.is(p, ":") && is_label(cx, p))
        || cx.ident(p, "else")
        || cx.ident(p, "do")
        || ends_operand(cx, p)
}

/// The `:` at `p` ends a label or a `case`, not an object key or a ternary.
fn is_label(cx: &Cx<'_>, p: usize) -> bool {
    p >= 2 && (cx.ident(p - 2, "case") || cx.ident(p - 1, "default"))
}

/// Where the statement that starts at `i` ends.
fn statement_end(cx: &Cx<'_>, i: usize) -> usize {
    if cx.is(i, "{") {
        return step(cx, i);
    }
    let mut j = i;
    while j < cx.len() && !cx.is(j, ";") && !cx.is(j, "}") {
        let next = step(cx, j);
        let block = cx.is(j, "{");
        j = next;
        if block {
            break;
        }
    }
    j
}
