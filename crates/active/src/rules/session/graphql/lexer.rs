//! A tiny GraphQL lexer, enough to find a query's first root field to misspell.
//! Ported from brainproxy's `graphql.rs` (Apache-2.0).

#[derive(Debug, PartialEq)]
pub(super) enum Token<'a> {
    Name(&'a str),
    Punct(&'a str),
    /// A string, number or anything else that can't name a field.
    Other,
}

/// GraphQL's lexical tokens, as far as finding a root field needs: names,
/// punctuators, and strings (block strings too) and comments skipped so a brace
/// in one isn't counted.
pub(super) fn tokenize(doc: &str) -> Vec<Token<'_>> {
    let b = doc.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() || c == b',' {
            i += 1;
        } else if c == b'#' {
            while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                i += 1;
            }
        } else if doc.get(i..).is_some_and(|s| s.starts_with("\"\"\"")) {
            i += 3;
            while i < b.len() && !doc.get(i..).is_some_and(|s| s.starts_with("\"\"\"")) {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i += 3;
            out.push(Token::Other);
        } else if c == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i += 1;
            out.push(Token::Other);
        } else if c == b'_' || c.is_ascii_alphabetic() {
            let start = i;
            while i < b.len() && (b[i] == b'_' || b[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            out.push(Token::Name(&doc[start..i]));
        } else if doc.get(i..).is_some_and(|s| s.starts_with("...")) {
            out.push(Token::Punct("..."));
            i += 3;
        } else if b"{}():@$".contains(&c) {
            out.push(Token::Punct(&doc[i..i + 1]));
            i += 1;
        } else {
            i += 1;
            out.push(Token::Other);
        }
    }
    out
}

/// The first field a query operation in `doc` selects at its root, aliases
/// resolved, meta fields (`__typename`) and fragment spreads passed over.
/// Fragments, mutations and subscriptions are skipped.
pub(super) fn root_field(doc: &str) -> Option<String> {
    let t = tokenize(doc);
    let mut i = 0;
    while i < t.len() {
        let query = matches!(t[i], Token::Name("query") | Token::Punct("{"));
        // The definition's selection set: the first `{` outside its variable definitions.
        let mut parens = 0;
        while i < t.len() {
            match t[i] {
                Token::Punct("(") => parens += 1,
                Token::Punct(")") => parens -= 1,
                Token::Punct("{") if parens == 0 => break,
                _ => {}
            }
            i += 1;
        }
        let (mut depth, mut parens) = (0usize, 0usize);
        while i < t.len() {
            match t[i] {
                Token::Punct("{") => depth += 1,
                Token::Punct("}") => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                Token::Punct("(") => parens += 1,
                Token::Punct(")") => parens = parens.saturating_sub(1),
                Token::Name(name) if query && depth == 1 && parens == 0 => {
                    let prev = |n: usize| i.checked_sub(n).map(|p| &t[p]);
                    // `...F`, `... on Type`, `@directive`, `$variable`.
                    let spread = matches!(prev(1), Some(Token::Punct("..." | "@" | "$")))
                        || (name == "on" && matches!(prev(1), Some(Token::Punct("..."))))
                        || (matches!(prev(1), Some(Token::Name("on")))
                            && matches!(prev(2), Some(Token::Punct("..."))));
                    if !spread {
                        let field = match (t.get(i + 1), t.get(i + 2)) {
                            (Some(Token::Punct(":")), Some(Token::Name(f))) => {
                                i += 2;
                                *f
                            }
                            _ => name,
                        };
                        if !field.starts_with("__") {
                            return Some(field.to_string());
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_query_field_is_found() {
        assert_eq!(
            root_field("query { user(id: 1) { name } }").as_deref(),
            Some("user")
        );
        assert_eq!(
            root_field("{ __typename me: viewer { id } }").as_deref(),
            Some("viewer")
        );
        assert_eq!(
            root_field(
                "fragment F on User { secret } query Q($a: String = \"{x}\") @live { ...F ... on Query { deep } items }"
            )
            .as_deref(),
            Some("items")
        );
        assert_eq!(
            root_field("# { commented }\nquery { \"\"\" { \"\"\" posts }").as_deref(),
            Some("posts")
        );
        assert_eq!(root_field("mutation { deleteUser(id: 1) }"), None);
        assert_eq!(
            root_field("subscription { onEvent } query { ok }").as_deref(),
            Some("ok")
        );
        assert_eq!(root_field("{ __typename }"), None);
        assert_eq!(root_field("{ unclosed"), Some("unclosed".into()));
    }
}
