//! The tag syntax, on bytes.
//!
//! * `<@name>` ... `</@name>`: a tag around content (which may hold tags).
//! * `<@name(arg, 'arg', "arg")>`: arguments, bare or quoted. In a quoted
//!   argument a backslash before the quote or another backslash stands for
//!   that character; every other backslash is kept (so regexes stay as
//!   written).
//! * `<@name/>`, `<@name(args)/>`: a tag without content.
//! * `<@raw>` ... `</@raw>`: content taken literally, tags and all.
//!
//! `<@` not followed by a name and `>`, `/>` or `(` is ordinary text, and
//! so is `</@` not followed by a name and `>`. A well-formed tag with a
//! name that does not exist is an error: a typo must not go out as text.

use crate::tags::{self, Form};
use crate::{Limits, TagError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    Text(Vec<u8>),
    Tag(Tag),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tag {
    pub name: String,
    pub args: Vec<String>,
    /// `None` for `<@name/>`.
    pub body: Option<Vec<Node>>,
    /// Byte offset of the `<@`.
    pub at: usize,
}

/// Most arguments one tag takes.
const MAX_ARGS: usize = 8;

pub(crate) struct Open {
    pub name: String,
    pub args: Vec<String>,
    pub self_closing: bool,
    pub end: usize,
}

fn name_at(input: &[u8], mut i: usize) -> Option<(String, usize)> {
    let start = i;
    while i < input.len() && (input[i].is_ascii_alphanumeric() || input[i] == b'_') {
        i += 1;
    }
    if i == start || input[start].is_ascii_digit() || i - start > 64 {
        return None;
    }
    let name = String::from_utf8_lossy(&input[start..i]).to_ascii_lowercase();
    Some((name, i))
}

fn skip_ws(input: &[u8], mut i: usize) -> usize {
    while i < input.len() && matches!(input[i], b' ' | b'\t') {
        i += 1;
    }
    i
}

/// The arguments from the byte after `(`; returns them and the offset
/// after `)`.
fn args_at(input: &[u8], mut i: usize, at: usize) -> Result<(Vec<String>, usize), TagError> {
    let mut args = Vec::new();
    let unclosed = || TagError::at(at, "the argument list is not closed with )");
    i = skip_ws(input, i);
    if input.get(i) == Some(&b')') {
        return Ok((args, i + 1));
    }
    loop {
        i = skip_ws(input, i);
        let q = *input.get(i).ok_or_else(unclosed)?;
        let value = if q == b'\'' || q == b'"' {
            i += 1;
            let mut v = Vec::new();
            loop {
                let b = *input.get(i).ok_or_else(|| {
                    TagError::at(
                        at,
                        format!("a quoted argument is not closed with {}", q as char),
                    )
                })?;
                if b == b'\\' && matches!(input.get(i + 1), Some(&n) if n == q || n == b'\\') {
                    v.push(input[i + 1]);
                    i += 2;
                } else if b == q {
                    i += 1;
                    break;
                } else {
                    v.push(b);
                    i += 1;
                }
            }
            v
        } else {
            let start = i;
            while i < input.len() && !matches!(input[i], b',' | b')' | b'>' | b'\n') {
                i += 1;
            }
            input[start..i].trim_ascii().to_vec()
        };
        args.push(String::from_utf8_lossy(&value).into_owned());
        if args.len() > MAX_ARGS {
            return Err(TagError::at(at, format!("more than {MAX_ARGS} arguments")));
        }
        i = skip_ws(input, i);
        match input.get(i) {
            Some(b',') => i += 1,
            Some(b')') => return Ok((args, i + 1)),
            Some(b'>' | b'\n') | None => return Err(unclosed()),
            Some(_) => {
                return Err(TagError::at(
                    at,
                    "arguments are separated by , and the list ends with ); quote an argument that holds them",
                ));
            }
        }
    }
}

/// An opening tag at `at` (which holds `<@`). `Ok(None)`: not a tag.
pub(crate) fn open_at(input: &[u8], at: usize) -> Result<Option<Open>, TagError> {
    let Some((name, mut i)) = name_at(input, at + 2) else {
        return Ok(None);
    };
    let mut args = Vec::new();
    if input.get(i) == Some(&b'(') {
        let (a, next) = args_at(input, i + 1, at)?;
        args = a;
        i = next;
    }
    let (self_closing, end) = match (input.get(i), input.get(i + 1)) {
        (Some(b'>'), _) => (false, i + 1),
        (Some(b'/'), Some(b'>')) => (true, i + 2),
        _ if args.is_empty() => return Ok(None),
        _ => {
            return Err(TagError::at(
                at,
                format!("<@{name}(...) must end with > or />"),
            ));
        }
    };
    Ok(Some(Open {
        name,
        args,
        self_closing,
        end,
    }))
}

/// A closing tag at `at` (which holds `</@`): its name and end.
fn close_at(input: &[u8], at: usize) -> Option<(String, usize)> {
    let (name, i) = name_at(input, at + 3)?;
    (input.get(i) == Some(&b'>')).then_some((name, i + 1))
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

pub(crate) fn parse(input: &[u8], limits: &Limits) -> Result<Vec<Node>, TagError> {
    // Open tags: the tag and the nodes read so far inside it.
    let mut stack: Vec<(Tag, Vec<Node>)> = Vec::new();
    let mut root: Vec<Node> = Vec::new();
    let mut text: Vec<u8> = Vec::new();
    let mut count = 0usize;
    let mut i = 0;

    fn flush(text: &mut Vec<u8>, stack: &mut [(Tag, Vec<Node>)], root: &mut Vec<Node>) {
        if !text.is_empty() {
            let t = std::mem::take(text);
            match stack.last_mut() {
                Some((_, nodes)) => nodes.push(Node::Text(t)),
                None => root.push(Node::Text(t)),
            }
        }
    }

    while i < input.len() {
        if input[i] != b'<' {
            text.push(input[i]);
            i += 1;
            continue;
        }
        if input[i..].starts_with(b"</@") {
            let Some((name, end)) = close_at(input, i) else {
                text.push(b'<');
                i += 1;
                continue;
            };
            let Some((tag, nodes)) = stack.pop() else {
                return Err(TagError::at(i, format!("</@{name}> closes no open tag")));
            };
            if tag.name != name {
                return Err(TagError::at(
                    i,
                    format!(
                        "</@{name}> found where </@{} (opened at byte {}) was expected",
                        tag.name, tag.at
                    ),
                ));
            }
            let mut nodes = nodes;
            if !text.is_empty() {
                nodes.push(Node::Text(std::mem::take(&mut text)));
            }
            let node = Node::Tag(Tag {
                body: Some(nodes),
                ..tag
            });
            match stack.last_mut() {
                Some((_, parent)) => parent.push(node),
                None => root.push(node),
            }
            i = end;
            continue;
        }
        if !input[i..].starts_with(b"<@") {
            text.push(b'<');
            i += 1;
            continue;
        }
        let Some(open) = open_at(input, i)? else {
            text.push(b'<');
            i += 1;
            continue;
        };
        let Some(info) = tags::info(&open.name) else {
            return Err(tags::unknown(&open.name).with_position(i));
        };
        count += 1;
        if count > limits.max_tags {
            return Err(TagError::at(
                i,
                format!("more than {} tags", limits.max_tags),
            ));
        }
        tags::check_args(info, &open.args).map_err(|m| TagError::at(i, m).in_tag(&open.name))?;
        if open.name == "raw" {
            if open.self_closing {
                i = open.end;
                continue;
            }
            let Some(close) = find(input, b"</@raw>", open.end) else {
                return Err(TagError::at(i, "<@raw> is not closed with </@raw>"));
            };
            text.extend_from_slice(&input[open.end..close]);
            i = close + b"</@raw>".len();
            continue;
        }
        if open.self_closing && info.form == Form::Wrap {
            return Err(TagError::at(
                i,
                format!("<@{}/> needs content: <@{0}>...</@{0}>", open.name),
            ));
        }
        flush(&mut text, &mut stack, &mut root);
        let tag = Tag {
            name: open.name,
            args: open.args,
            body: None,
            at: i,
        };
        i = open.end;
        if open.self_closing {
            let node = Node::Tag(tag);
            match stack.last_mut() {
                Some((_, nodes)) => nodes.push(node),
                None => root.push(node),
            }
        } else {
            if stack.len() >= limits.max_depth {
                return Err(TagError::at(
                    tag.at,
                    format!("tags nested deeper than {}", limits.max_depth),
                ));
            }
            stack.push((tag, Vec::new()));
        }
    }
    if let Some((tag, _)) = stack.last() {
        return Err(TagError::at(
            tag.at,
            format!("<@{}> is not closed with </@{0}>", tag.name),
        ));
    }
    flush(&mut text, &mut stack, &mut root);
    Ok(root)
}
