//! A chain of transforms: tags applied one after the other to a value.
//!
//! A step is written as the inside of an opening tag: `d_base64`,
//! `hex(' ')`, `workflow(app-decrypt)`. Match-and-replace rules decode a
//! matched value with a chain, show the plain text wrapped in the tags of
//! the opposite chain ([`Chain::wrap`]) and encode it again by expanding
//! them.

use std::fmt;

use crate::tags::{self, Category, Form};
use crate::{Cx, Expanded, Options, TagError, has_tags, parse, wrap};

/// Most steps in one chain.
pub const MAX_STEPS: usize = 16;

/// Decoding tags and the tag that undoes each. Several encoders decode
/// with the same tag; the first pair naming a tag on its side is used.
const PAIRS: &[(&str, &str)] = &[
    ("d_base64", "base64"),
    ("d_base64url", "base64url"),
    ("d_url", "urlencode"),
    ("d_url", "urlencode_all"),
    ("d_url_plus", "urlencode_plus"),
    ("d_hex", "hex"),
    ("d_js", "js_string"),
    ("d_js", "hex_escape"),
    ("d_js", "unicode_escape"),
    ("d_octal_escape", "octal_escape"),
    ("d_html", "html_entities"),
    ("d_html", "html_hex_entities"),
    ("d_html", "html_dec_entities"),
    ("d_css_escape", "css_escape"),
    ("d_binary", "binary"),
    ("d_gzip", "gzip"),
    ("gunzip", "gzip"),
    ("d_deflate", "deflate"),
    ("from_charcodes", "to_charcodes"),
    ("hex2dec", "dec2hex"),
    ("reverse", "reverse"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    name: String,
    args: Vec<String>,
}

/// Transforms applied in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain(Vec<Step>);

impl Chain {
    /// Read the steps; the error names the one that is wrong.
    pub fn parse(steps: &[String]) -> Result<Chain, TagError> {
        if steps.is_empty() {
            return Err(TagError::new("a transform needs at least one step"));
        }
        if steps.len() > MAX_STEPS {
            return Err(TagError::new(format!("more than {MAX_STEPS} steps")));
        }
        steps
            .iter()
            .map(|s| step(s))
            .collect::<Result<_, _>>()
            .map(Chain)
    }

    /// Run the steps on `input`, the first one first.
    pub fn run(&self, input: &[u8], options: &Options) -> Result<Expanded, TagError> {
        let mut cx = Cx::new(options);
        let mut value = input.to_vec();
        for s in &self.0 {
            value = tags::apply(&s.name, &s.args, &value, &mut cx)
                .map_err(|m| TagError::new(m).in_tag(&s.name))?;
            if value.len() > cx.limits.max_output {
                return Err(TagError::new(format!(
                    "the output would be larger than {} bytes",
                    cx.limits.max_output
                ))
                .in_tag(&s.name));
            }
            cx.tags += 1;
        }
        Ok(cx.finish(value))
    }

    /// The chain that undoes this one, or the step that has no opposite
    /// (a hash, `auto_decode`, a workflow).
    pub fn inverse(&self) -> Result<Chain, TagError> {
        self.0
            .iter()
            .rev()
            .map(|s| {
                let name = PAIRS
                    .iter()
                    .find(|(d, _)| *d == s.name)
                    .map(|(_, e)| *e)
                    .or_else(|| PAIRS.iter().find(|(_, e)| *e == s.name).map(|(d, _)| *d))
                    .ok_or_else(|| {
                        TagError::new("has no opposite; say how to undo it").in_tag(&s.name)
                    })?;
                Ok(Step {
                    name: name.to_string(),
                    args: Vec::new(),
                })
            })
            .collect::<Result<_, _>>()
            .map(Chain)
    }

    /// `content` inside this chain's tags, so that expanding the result
    /// runs the chain on it. Content that holds tag syntax of its own is
    /// refused: expanding would run it.
    pub fn wrap(&self, content: &[u8]) -> Result<Vec<u8>, TagError> {
        if has_tags(content) {
            return Err(TagError::new("the text holds <@ itself"));
        }
        Ok(self.0.iter().fold(content.to_vec(), |inner, s| {
            let args: Vec<&str> = s.args.iter().map(String::as_str).collect();
            wrap(&s.name, &args, &inner)
        }))
    }

    /// The workflows the chain runs.
    pub fn workflows(&self) -> impl Iterator<Item = &str> {
        self.0
            .iter()
            .filter(|s| s.name == "workflow")
            .filter_map(|s| s.args.first().map(String::as_str))
    }
}

/// `d_base64, hex(' ')`.
impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(&s.name)?;
            if !s.args.is_empty() {
                write!(f, "({})", s.args.join(", "))?;
            }
        }
        Ok(())
    }
}

fn step(text: &str) -> Result<Step, TagError> {
    let text = text.trim();
    let tag = format!("<@{text}>");
    let open = parse::open_at(tag.as_bytes(), 0)?
        .filter(|o| o.end == tag.len() && !o.self_closing)
        .ok_or_else(|| {
            TagError::new(format!(
                "{text:?} is not a transform; write a tag name, with arguments in brackets: d_base64, hex(' ')"
            ))
        })?;
    let info = tags::info(&open.name).ok_or_else(|| tags::unknown(&open.name))?;
    tags::check_args(info, &open.args).map_err(|m| TagError::new(m).in_tag(info.name))?;
    if info.form == Form::Empty || info.category == Category::Variables {
        return Err(TagError::new("does not transform a value").in_tag(info.name));
    }
    Ok(Step {
        name: open.name,
        args: open.args,
    })
}
