//! Templates: text with `{{reference}}` and `{{reference|filter|...}}`
//! insertions. A reference is a variable or a message part
//! (`reply.body`); a filter is a Decoder step (`base64`, `url`,
//! `base64 decode`, `sha256`) or one of `len`, `lower`, `upper`, `trim`.
//! `{{` always opens an insertion; a lone `}}` is literal.

use std::collections::BTreeSet;

use oxytalon_model::Error;

use crate::{VALUE_MAX, check_ref, parse_codec_op};

/// Most insertions in one template.
pub const MAX_PARTS: usize = 256;

#[derive(Debug, Clone, PartialEq)]
pub struct Template {
    parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq)]
enum Part {
    Text(Vec<u8>),
    Ref { name: String, filters: Vec<Filter> },
}

#[derive(Debug, Clone, PartialEq)]
enum Filter {
    Codec(oxytalon_codec::Op),
    Len,
    Lower,
    Upper,
    Trim,
}

impl Template {
    /// Parse `src`, checking every reference against `known` variables.
    pub fn parse(src: &str, known: &BTreeSet<String>) -> Result<Template, Error> {
        let mut parts = Vec::new();
        let mut rest = src;
        while let Some(open) = rest.find("{{") {
            if open > 0 {
                parts.push(Part::Text(rest.as_bytes()[..open].to_vec()));
            }
            let after = &rest[open + 2..];
            let close = after
                .find("}}")
                .ok_or_else(|| Error::invalid(format!("unclosed {{{{ in template {src:?}")))?;
            let inner = after[..close].trim();
            let mut pieces = inner.split('|').map(str::trim);
            let name = pieces.next().unwrap_or_default();
            if name.is_empty() {
                return Err(Error::invalid(format!(
                    "empty {{{{}}}} in template {src:?}"
                )));
            }
            check_ref(name, known)?;
            let filters = pieces.map(parse_filter).collect::<Result<_, _>>()?;
            parts.push(Part::Ref {
                name: name.to_string(),
                filters,
            });
            if parts.len() > MAX_PARTS {
                return Err(Error::invalid(format!(
                    "a template holds at most {MAX_PARTS} insertions"
                )));
            }
            rest = &after[close + 2..];
        }
        if !rest.is_empty() {
            parts.push(Part::Text(rest.as_bytes().to_vec()));
        }
        Ok(Template { parts })
    }

    /// The template's text with each reference replaced. A reference that
    /// is not set is an error naming it (workflows fail closed).
    pub fn render(&self, get: &dyn Fn(&str) -> Option<Vec<u8>>) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for p in &self.parts {
            match p {
                Part::Text(t) => out.extend_from_slice(t),
                Part::Ref { name, filters } => {
                    let mut v = get(name).ok_or_else(|| format!("{name} is not set"))?;
                    for f in filters {
                        v = apply(f, v)?;
                    }
                    out.extend_from_slice(&v);
                }
            }
            if out.len() > VALUE_MAX {
                return Err(format!("value longer than {VALUE_MAX} bytes"));
            }
        }
        Ok(out)
    }

    /// The variables the template reads (base names).
    pub fn refs(&self) -> impl Iterator<Item = &str> {
        self.parts.iter().filter_map(|p| match p {
            Part::Ref { name, .. } => Some(name.as_str()),
            Part::Text(_) => None,
        })
    }
}

fn parse_filter(s: &str) -> Result<Filter, Error> {
    Ok(match s {
        "len" | "length" => Filter::Len,
        "lower" => Filter::Lower,
        "upper" => Filter::Upper,
        "trim" => Filter::Trim,
        _ => Filter::Codec(parse_codec_op(s)?),
    })
}

fn apply(f: &Filter, v: Vec<u8>) -> Result<Vec<u8>, String> {
    Ok(match f {
        Filter::Len => v.len().to_string().into_bytes(),
        Filter::Lower => v.to_ascii_lowercase(),
        Filter::Upper => v.to_ascii_uppercase(),
        Filter::Trim => v.trim_ascii().to_vec(),
        Filter::Codec(op) => {
            oxytalon_codec::run(*op, &v)
                .map_err(|e| format!("{op}: {}", e.message))?
                .bytes
        }
    })
}
