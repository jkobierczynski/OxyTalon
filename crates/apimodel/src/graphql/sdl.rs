//! A parser for GraphQL's type system definition language (SDL): `schema`,
//! `type`, `interface`, `union`, `enum`, `input`, `scalar` and
//! `directive` definitions, and their `extend` forms. Descriptions and the
//! `@deprecated` directive are kept; other directives are read and
//! dropped. An executable document (`query`, `mutation`, `fragment`, `{`)
//! is refused with a message saying so.

use oxytalon_model::Error;

use super::lexer::{Cursor, Tok};
use super::{Field, InputValue, Kind, MAX_TYPES, Schema, TypeDef, TypeRef};

/// Largest SDL text read.
pub const MAX_SDL: usize = 16 << 20;

/// Read SDL text into a schema. Without a `schema { ... }` block the root
/// types are the ones named `Query`, `Mutation` and `Subscription`.
pub fn parse_sdl(src: &str) -> Result<Schema, Error> {
    if src.len() > MAX_SDL {
        return Err(Error::invalid(format!(
            "SDL text is larger than {} MiB",
            MAX_SDL >> 20
        )));
    }
    let mut c = Cursor::new(src)?;
    let mut s = Schema::default();
    let mut roots_given = false;
    // Extensions of types defined later are applied at the end.
    let mut extensions: Vec<TypeDef> = Vec::new();
    while !c.done() {
        let description = c.description();
        let extend = c.is_name("extend");
        if extend {
            c.next();
        }
        let keyword = match c.peek() {
            Some(Tok::Name(n)) => n.clone(),
            Some(Tok::Punct("{")) => {
                return Err(c.error(
                    "this is an executable document (a query), not a schema: give SDL type definitions",
                ));
            }
            _ => return Err(c.error("expected a definition")),
        };
        c.next();
        match keyword.as_str() {
            "schema" => {
                c.directives()?;
                if c.eat("{") {
                    while !c.eat("}") {
                        let op = c.name()?;
                        c.expect(":")?;
                        let t = c.name()?;
                        match op.as_str() {
                            "query" => s.query_type = Some(t),
                            "mutation" => s.mutation_type = Some(t),
                            "subscription" => s.subscription_type = Some(t),
                            _ => return Err(c.error(&format!("unknown operation type {op:?}"))),
                        }
                    }
                }
                roots_given = true;
            }
            "scalar" => {
                let name = c.name()?;
                c.directives()?;
                let mut t = TypeDef::new(name, Kind::Scalar);
                t.description = description;
                add(&mut s, &mut extensions, t, extend, &c)?;
            }
            "type" | "interface" => {
                let kind = if keyword == "type" {
                    Kind::Object
                } else {
                    Kind::Interface
                };
                let name = c.name()?;
                let mut t = TypeDef::new(name, kind);
                t.description = description;
                if c.is_name("implements") {
                    c.next();
                    c.eat("&");
                    t.interfaces.push(c.name()?);
                    while c.eat("&") {
                        t.interfaces.push(c.name()?);
                    }
                    // The old comma-or-space form: `implements A B`.
                    while let Some(Tok::Name(n)) = c.peek() {
                        let n = n.clone();
                        c.next();
                        t.interfaces.push(n);
                    }
                }
                c.directives()?;
                if c.eat("{") {
                    while !c.eat("}") {
                        if c.done() {
                            return Err(c.error("an unterminated field list"));
                        }
                        t.fields.push(field(&mut c)?);
                    }
                }
                add(&mut s, &mut extensions, t, extend, &c)?;
            }
            "union" => {
                let name = c.name()?;
                c.directives()?;
                let mut t = TypeDef::new(name, Kind::Union);
                t.description = description;
                if c.eat("=") {
                    c.eat("|");
                    t.possible_types.push(c.name()?);
                    while c.eat("|") {
                        t.possible_types.push(c.name()?);
                    }
                }
                add(&mut s, &mut extensions, t, extend, &c)?;
            }
            "enum" => {
                let name = c.name()?;
                c.directives()?;
                let mut t = TypeDef::new(name, Kind::Enum);
                t.description = description;
                if c.eat("{") {
                    while !c.eat("}") {
                        c.description();
                        t.enum_values.push(c.name()?);
                        c.directives()?;
                    }
                }
                add(&mut s, &mut extensions, t, extend, &c)?;
            }
            "input" => {
                let name = c.name()?;
                c.directives()?;
                let mut t = TypeDef::new(name, Kind::InputObject);
                t.description = description;
                if c.eat("{") {
                    while !c.eat("}") {
                        if c.done() {
                            return Err(c.error("an unterminated input field list"));
                        }
                        t.input_fields.push(input_value(&mut c)?);
                    }
                }
                add(&mut s, &mut extensions, t, extend, &c)?;
            }
            "directive" => {
                c.expect("@")?;
                c.name()?;
                if c.eat("(") {
                    while !c.eat(")") {
                        input_value(&mut c)?;
                    }
                }
                if c.is_name("repeatable") {
                    c.next();
                }
                if !c.is_name("on") {
                    return Err(c.error("expected 'on' and directive locations"));
                }
                c.next();
                c.eat("|");
                c.name()?;
                while c.eat("|") {
                    c.name()?;
                }
            }
            "query" | "mutation" | "subscription" | "fragment" => {
                return Err(c.error(
                    "this is an executable document (a query), not a schema: give SDL type definitions",
                ));
            }
            other => return Err(c.error(&format!("unknown definition {other:?}"))),
        }
    }
    for e in extensions {
        merge(&mut s, e)?;
    }
    if !roots_given {
        for (slot, name) in [
            (&mut s.query_type, "Query"),
            (&mut s.mutation_type, "Mutation"),
            (&mut s.subscription_type, "Subscription"),
        ] {
            if s.types.contains_key(name) {
                *slot = Some(name.to_string());
            }
        }
    }
    s.add_builtins();
    s.check()?;
    Ok(s)
}

fn add(
    s: &mut Schema,
    extensions: &mut Vec<TypeDef>,
    t: TypeDef,
    extend: bool,
    c: &Cursor,
) -> Result<(), Error> {
    if extend {
        extensions.push(t);
        return Ok(());
    }
    if s.types.len() >= MAX_TYPES {
        return Err(c.error(&format!("more than {MAX_TYPES} types")));
    }
    if s.types.contains_key(&t.name) {
        return Err(c.error(&format!("type {} is defined twice", t.name)));
    }
    s.types.insert(t.name.clone(), t);
    Ok(())
}

/// Apply an `extend` definition to the type it extends.
fn merge(s: &mut Schema, e: TypeDef) -> Result<(), Error> {
    let Some(t) = s.types.get_mut(&e.name) else {
        return Err(Error::invalid(format!(
            "GraphQL: extend {} names a type that is not defined",
            e.name
        )));
    };
    if t.kind != e.kind {
        return Err(Error::invalid(format!(
            "GraphQL: extend {} changes its kind",
            e.name
        )));
    }
    t.fields.extend(e.fields);
    t.input_fields.extend(e.input_fields);
    t.enum_values.extend(e.enum_values);
    t.possible_types.extend(e.possible_types);
    t.interfaces.extend(e.interfaces);
    Ok(())
}

fn field(c: &mut Cursor) -> Result<Field, Error> {
    let description = c.description();
    let name = c.name()?;
    let mut args = Vec::new();
    if c.eat("(") {
        while !c.eat(")") {
            if c.done() {
                return Err(c.error("an unterminated argument list"));
            }
            args.push(input_value(c)?);
        }
    }
    c.expect(":")?;
    let ty = type_ref(c, 0)?;
    let deprecated = c.directives()?.iter().any(|d| d == "deprecated");
    Ok(Field {
        name,
        description,
        args,
        ty,
        deprecated,
    })
}

fn input_value(c: &mut Cursor) -> Result<InputValue, Error> {
    let description = c.description();
    let name = c.name()?;
    c.expect(":")?;
    let ty = type_ref(c, 0)?;
    let default = if c.eat("=") { Some(c.value(0)?) } else { None };
    c.directives()?;
    Ok(InputValue {
        name,
        description,
        ty,
        default,
    })
}

fn type_ref(c: &mut Cursor, depth: u32) -> Result<TypeRef, Error> {
    if depth > 16 {
        return Err(c.error("a type nested too deep"));
    }
    let t = if c.eat("[") {
        let inner = type_ref(c, depth + 1)?;
        c.expect("]")?;
        TypeRef::List(Box::new(inner))
    } else {
        TypeRef::Named(c.name()?)
    };
    Ok(if c.eat("!") {
        TypeRef::NonNull(Box::new(t))
    } else {
        t
    })
}
