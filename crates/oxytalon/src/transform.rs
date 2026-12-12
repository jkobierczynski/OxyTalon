//! `oxytalon transform`: the transform tag catalogue and an expansion
//! preview (docs/TRANSFORM.md). Reads only: nothing is sent. Sends expand
//! tags with `--transform` on `replay send`, `fuzz start` and `race`.

use std::collections::HashMap;
use std::path::PathBuf;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode};
use serde_json::json;

use super::ws::read_input;
use super::{Output, clip, st};

#[derive(Subcommand)]
pub(crate) enum TransformCmd {
    /// The tags: name, category, form, arguments and an example. Give a
    /// name to see one tag.
    Tags {
        /// Show only this tag.
        name: Option<String>,
        /// Only this category (encode, decode, convert, string, hash,
        /// compress, generate, variables).
        #[arg(long)]
        category: Option<String>,
    },
    /// Show what text with tags becomes, without sending anything.
    Expand {
        /// The text (default: --in, else stdin).
        #[arg(conflicts_with = "input")]
        text: Option<String>,
        /// Read the input from this file (`-` for stdin).
        #[arg(long = "in", value_name = "FILE")]
        input: Option<PathBuf>,
        /// The input is a raw HTTP request: head and body are expanded apart
        /// and Content-Length follows a changed body, as sends do.
        #[arg(long)]
        request: bool,
        /// Only parse and check the tags; run none.
        #[arg(long)]
        check: bool,
        /// A variable set before expansion, NAME=VALUE (repeatable).
        #[arg(long = "var", value_name = "NAME=VALUE")]
        vars: Vec<String>,
        /// Seed for the random tags.
        #[arg(long)]
        seed: Option<u64>,
        /// Write only the result's exact bytes to stdout.
        #[arg(long)]
        raw: bool,
    },
}

pub(crate) async fn transform(
    cmd: TransformCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    match cmd {
        TransformCmd::Tags { name, category } => {
            let r = c
                .list_transform_tags(pb::ListTransformTagsRequest {
                    category: category.unwrap_or_default(),
                })
                .await
                .map_err(st)?
                .into_inner();
            if let Some(name) = name {
                let t = r.tags.iter().find(|t| t.name == name).ok_or_else(|| {
                    Error::new(ErrorCode::NotFound, format!("no tag named {name:?}"))
                })?;
                out.ok(t, || one_tag(t));
                return Ok(());
            }
            out.ok(&r, || {
                let mut lines = vec![format!("{:<18} {:<10} {}", "TAG", "CATEGORY", "SUMMARY")];
                for t in &r.tags {
                    lines.push(format!(
                        "{:<18} {:<10} {}",
                        clip(&usage(t), 18),
                        t.category,
                        clip(&t.summary, 60)
                    ));
                }
                lines.push(String::new());
                lines.push("`oxytalon transform tags NAME` shows one tag with an example".into());
                lines.join("\n")
            });
        }
        TransformCmd::Expand {
            text,
            input,
            request,
            check,
            vars,
            seed,
            raw,
        } => {
            let input = match (text, input) {
                (Some(t), _) => t.into_bytes(),
                (None, Some(p)) => read_input(&p)?,
                (None, None) => read_input(std::path::Path::new("-"))?,
            };
            let vars = vars
                .iter()
                .map(|v| {
                    v.split_once('=')
                        .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
                        .ok_or_else(|| Error::invalid(format!("--var {v:?}: write NAME=VALUE")))
                })
                .collect::<Result<HashMap<_, _>, _>>()?;
            let r = c
                .expand_transform(pb::ExpandTransformRequest {
                    input,
                    request,
                    check_only: check,
                    vars,
                    seed,
                    now_ms: None,
                })
                .await
                .map_err(st)?
                .into_inner();
            if let Some(e) = &r.error {
                let mut msg = String::new();
                if let Some(p) = r.error_position {
                    msg += &format!("at byte {p}: ");
                }
                if let Some(t) = &r.error_tag {
                    msg += &format!("<@{t}>: ");
                }
                return Err(Error::invalid(format!("transform tags: {msg}{e}")));
            }
            if check {
                let tags = r.tags;
                out.ok(&json!({ "tags": tags }), || {
                    format!("{tags} tag{} checked, no errors", plural(tags))
                });
                return Ok(());
            }
            if raw {
                use std::io::Write;
                let mut so = std::io::stdout().lock();
                return so
                    .write_all(&r.output)
                    .and_then(|_| so.flush())
                    .map_err(|e| Error::internal(format!("stdout: {e}")));
            }
            let text = std::str::from_utf8(&r.output).ok();
            let mut data = json!({ "tags": r.tags, "len": r.output.len(), "notes": r.notes });
            match text {
                Some(t) => data["text"] = json!(t),
                None => data["hex"] = json!(hex(&r.output)),
            }
            out.ok(&data, || {
                let mut head =
                    format!("{} tag{}, {} bytes", r.tags, plural(r.tags), r.output.len());
                for n in &r.notes {
                    head += &format!("\nnote: {n}");
                }
                let body = match text {
                    Some(t) => t.to_string(),
                    None => format!(
                        "(binary, shown as hex; --raw writes the bytes)\n{}",
                        hex(&r.output)
                    ),
                };
                format!("{head}\n\n{body}")
            });
        }
    }
    Ok(())
}

fn plural(n: u32) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `<@name(args)>` or `<@name/>`, as the tag is written.
fn usage(t: &pb::TransformTagInfo) -> String {
    let args = if t.args.is_empty() {
        String::new()
    } else {
        let names: Vec<String> = t
            .args
            .iter()
            .map(|a| {
                if a.required {
                    a.name.clone()
                } else {
                    format!("{}?", a.name)
                }
            })
            .collect();
        format!("({})", names.join(","))
    };
    if t.form == "empty" {
        format!("<@{}{args}/>", t.name)
    } else {
        format!("<@{}{args}>", t.name)
    }
}

fn one_tag(t: &pb::TransformTagInfo) -> String {
    let mut lines = vec![
        format!("{}  ({}, {})", usage(t), t.category, t.form),
        t.summary.clone(),
    ];
    for a in &t.args {
        lines.push(if a.required {
            format!("  {}  required", a.name)
        } else {
            format!("  {}  optional, default {:?}", a.name, a.default_value)
        });
    }
    lines.push(String::new());
    lines.push(format!("example  {}", t.example));
    lines.push(format!("gives    {}", t.example_output));
    lines.join("\n")
}
