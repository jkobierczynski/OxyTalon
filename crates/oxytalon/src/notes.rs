//! `oxytalon notes`: the project's notebook. Markdown notes in folders that
//! refer to flows, replay sessions, findings and other notes, and show
//! pictures.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use oxytalon_api::{Client, notebook, pb};
use oxytalon_model::{Error, ErrorCode};
use serde_json::{Map, Value, json};

use super::hidden::{Credentials, told_json};
use super::{Output, clip, st};

#[derive(Args, Clone, Default)]
pub(crate) struct FilterArgs {
    /// Only this folder and those in it.
    #[arg(long, value_name = "FOLDER")]
    folder: Option<String>,
    /// Only notes with this in their title or text (case ignored).
    #[arg(long, value_name = "TEXT")]
    find: Option<String>,
    /// Only notes that refer to this: flow:12, replay:3, finding:7 or
    /// note:4.
    #[arg(long, value_name = "KIND:ID", value_parser = parse_ref)]
    on: Option<Value>,
}

#[derive(Args, Clone, Default)]
pub(crate) struct TextArgs {
    /// The text (Markdown). [[flow:12]], [[replay:3]], [[finding:7]] and
    /// [[note:4]] in it refer to those things; [[flow:12|the login]] gives
    /// one a label.
    #[arg(long, value_name = "TEXT", conflicts_with = "file")]
    text: Option<String>,
    /// Read the text from a file, or `-` for stdin.
    #[arg(long, value_name = "FILE")]
    file: Option<PathBuf>,
}

#[derive(Args, Clone, Default)]
pub(crate) struct PictureArgs {
    /// Show this PNG image at its end, such as a screenshot. Repeatable.
    #[arg(long = "picture", value_name = "FILE")]
    pictures: Vec<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum NotesCmd {
    /// List the notes, the last changed first.
    List {
        #[command(flatten)]
        filter: FilterArgs,
    },
    /// Show a note, what it refers to and which notes refer to it.
    Show {
        id: i64,
        /// Write only its text to stdout (to edit and load with `edit --file`).
        #[arg(long)]
        raw: bool,
    },
    /// Write a new note.
    Add {
        /// Its title; without one, the first line of the text.
        title: Option<String>,
        /// The folder to file it in, such as `acme/login`.
        #[arg(long)]
        folder: Option<String>,
        #[command(flatten)]
        text: TextArgs,
        /// Refer to this in a line at its end: flow:12, replay:3, finding:7
        /// or note:4. Repeatable.
        #[arg(long, value_name = "KIND:ID", value_parser = parse_ref)]
        on: Vec<Value>,
        #[command(flatten)]
        pictures: PictureArgs,
    },
    /// Add text or pictures at the end of a note.
    Append {
        id: i64,
        #[command(flatten)]
        text: TextArgs,
        /// Refer to this in a line at its end. Repeatable.
        #[arg(long, value_name = "KIND:ID", value_parser = parse_ref)]
        on: Vec<Value>,
        #[command(flatten)]
        pictures: PictureArgs,
    },
    /// Save a picture of a note ([[picture:4]]) as a PNG file.
    Picture {
        id: i64,
        /// The file to write on this machine; `-` for stdout.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Change a note's title or folder, or replace its text.
    Edit {
        id: i64,
        #[arg(long)]
        title: Option<String>,
        /// An empty value takes it out of its folder.
        #[arg(long)]
        folder: Option<String>,
        #[command(flatten)]
        text: TextArgs,
        /// Refuse when the note is no longer at this revision (see `show`).
        #[arg(long)]
        revision: Option<i64>,
    },
    /// Delete a note. What it refers to stays.
    Rm { id: i64 },
    /// Write notes to one Markdown file, and their pictures to a directory
    /// beside it (NAME-pictures).
    Export {
        #[command(flatten)]
        filter: FilterArgs,
        /// The file to write on this machine; `-` for stdout.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        #[command(flatten)]
        credentials: Credentials,
    },
}

impl NotesCmd {
    /// Whether the output is a text of its own, without the JSON envelope.
    pub(crate) fn raw(&self) -> bool {
        match self {
            NotesCmd::Show { raw, .. } => *raw,
            NotesCmd::Export { out, .. } | NotesCmd::Picture { out, .. } => is_stdio(out),
            _ => false,
        }
    }
}

fn is_stdio(path: &Path) -> bool {
    path.as_os_str() == "-"
}

fn parse_ref(s: &str) -> Result<Value, String> {
    let bad = || "give KIND:ID, as flow:12, replay:3, finding:7 or note:4".to_string();
    let (kind, id) = s.split_once(':').ok_or_else(bad)?;
    let id: i64 = id.parse().map_err(|_| bad())?;
    if !["flow", "replay", "finding", "note"].contains(&kind) {
        return Err(bad());
    }
    Ok(json!({ "kind": kind, "id": id }))
}

fn ref_text(r: &Value) -> String {
    format!("[[{}:{}]]", text(&r["kind"]), r["id"])
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// One line for the terminal: titles can come from targets.
fn line(v: &Value) -> String {
    text(v)
        .chars()
        .map(|c| if c.is_control() { '·' } else { c })
        .collect()
}

impl FilterArgs {
    fn json(self) -> Value {
        let mut m = Map::new();
        if let Some(f) = self.folder {
            m.insert("folder".into(), f.into());
        }
        if let Some(t) = self.find {
            m.insert("text".into(), t.into());
        }
        if let Some(r) = self.on {
            m.insert("mentions".into(), r);
        }
        m.into()
    }
}

impl TextArgs {
    fn read(self) -> Result<Option<String>, Error> {
        let Some(path) = self.file else {
            return Ok(self.text);
        };
        if is_stdio(&path) {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| Error::invalid(format!("stdin: {e}")))?;
            return Ok(Some(s));
        }
        std::fs::read_to_string(&path)
            .map(Some)
            .map_err(|e| Error::invalid(format!("cannot read {}: {e}", path.display())))
    }
}

impl PictureArgs {
    /// Hand the pictures to the daemon; the references that show them.
    async fn add(self, c: &mut Client) -> Result<Vec<Value>, Error> {
        let mut images = Vec::new();
        for path in &self.pictures {
            let png = std::fs::read(path)
                .map_err(|e| Error::invalid(format!("cannot read {}: {e}", path.display())))?;
            images.push((path, png));
        }
        let mut out = Vec::new();
        for (path, png) in images {
            let p = notebook::add_picture(c, &png).await.map_err(|mut e| {
                e.message = format!("{}: {}", path.display(), e.message);
                e
            })?;
            out.push(json!({ "kind": "picture", "id": p["id"] }));
        }
        Ok(out)
    }
}

/// The text with a line of references at its end.
fn with_refs(text: Option<String>, on: &[Value]) -> String {
    let refs: Vec<String> = on.iter().map(ref_text).collect();
    match (text.unwrap_or_default(), refs.join(" ")) {
        (t, r) if r.is_empty() => t,
        (t, r) if t.is_empty() => r,
        (t, r) => format!("{}\n\n{r}", t.trim_end()),
    }
}

fn read(r: Result<tonic::Response<pb::OrganizerJsonReply>, tonic::Status>) -> Result<Value, Error> {
    serde_json::from_str(&r.map_err(st)?.into_inner().json)
        .map_err(|e| Error::internal(format!("bad reply: {e}")))
}

pub(crate) fn req(v: &Value) -> pb::NotesJsonRequest {
    pb::NotesJsonRequest {
        json: v.to_string(),
    }
}

fn row(n: &Value) -> String {
    let folder = line(&n["folder"]);
    let place = if folder.is_empty() {
        String::new()
    } else {
        format!("{folder}/ ")
    };
    format!(
        "{:>5}  {place}{}  {}",
        n["id"],
        clip(&line(&n["title"]), 60),
        clip(&line(&n["excerpt"]), 70)
    )
}

fn human_note(n: &Value) -> String {
    let mut out = vec![row(n)];
    out.push(format!(
        "       revision {}, last changed by {}",
        n["revision"],
        line(&n["updated_by"])
    ));
    out.push(String::new());
    // Kept as written, but for control characters a terminal would act on.
    out.push(
        text(&n["body"])
            .chars()
            .map(|c| {
                if c.is_control() && c != '\n' && c != '\t' {
                    '·'
                } else {
                    c
                }
            })
            .collect(),
    );
    let refs = n["refs"].as_array().map(Vec::as_slice).unwrap_or_default();
    if !refs.is_empty() {
        out.push("\nrefers to".into());
        for r in refs {
            let title = r["title"]
                .as_str()
                .map_or("(gone)".into(), |_| clip(&line(&r["title"]), 80));
            out.push(format!("  {}:{}  {title}", text(&r["kind"]), r["id"]));
        }
    }
    let back = n["mentioned_by"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if !back.is_empty() {
        out.push("\nmentioned by".into());
        out.extend(back.iter().map(row));
    }
    out.join("\n")
}

pub(crate) async fn notes(cmd: NotesCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        NotesCmd::List { filter } => {
            let v = read(c.list_notes(req(&filter.json())).await)?;
            out.ok(&v, || match v["notes"].as_array() {
                Some(n) if !n.is_empty() => n.iter().map(row).collect::<Vec<_>>().join("\n"),
                _ => "no notes".into(),
            });
        }
        NotesCmd::Show { id, raw } => {
            let v = read(c.get_note(req(&json!({ "id": id }))).await)?;
            if raw {
                print!("{}", text(&v["body"]));
                return Ok(());
            }
            out.ok(&v, || human_note(&v));
        }
        NotesCmd::Add {
            title,
            folder,
            text: body,
            mut on,
            pictures,
        } => {
            let body = body.read()?;
            on.extend(pictures.add(c).await?);
            let body = with_refs(body, &on);
            let spec = json!({ "title": title, "folder": folder, "body": body });
            let v = read(c.save_note(req(&spec)).await)?;
            out.ok(&v, || format!("wrote note {}", row(&v).trim_start()));
        }
        NotesCmd::Append {
            id,
            text: body,
            mut on,
            pictures,
        } => {
            let body = body.read()?;
            on.extend(pictures.add(c).await?);
            let body = with_refs(body, &on);
            if body.is_empty() {
                return Err(Error::invalid("give --text, --file, --on or --picture"));
            }
            let v = read(c.save_note(req(&json!({ "id": id, "append": body }))).await)?;
            out.ok(&v, || format!("added to note {}", row(&v).trim_start()));
        }
        NotesCmd::Picture { id, out: file } => {
            let (mut v, png) = notebook::picture(c, id).await?;
            let wrote = |r: std::io::Result<()>| {
                r.map_err(|e| Error::invalid(format!("cannot write {}: {e}", file.display())))
            };
            if is_stdio(&file) {
                return wrote(std::io::stdout().write_all(&png));
            }
            wrote(std::fs::write(&file, &png))?;
            v["file"] = json!(file);
            out.ok(&v, || {
                format!(
                    "picture {id} ({} × {}) written to {}",
                    v["width"],
                    v["height"],
                    file.display()
                )
            });
        }
        NotesCmd::Edit {
            id,
            title,
            folder,
            text: body,
            revision,
        } => {
            let body = body.read()?;
            // Replacing a text needs the revision it is based on: without
            // one, what the note is now.
            let revision = match revision {
                None if body.is_some() => {
                    read(c.get_note(req(&json!({ "id": id }))).await)?["revision"].as_i64()
                }
                r => r,
            };
            let spec = json!({
                "id": id,
                "title": title,
                "folder": folder,
                "body": body,
                "revision": revision,
            });
            let v = read(c.save_note(req(&spec)).await)?;
            out.ok(&v, || format!("changed note {}", row(&v).trim_start()));
        }
        NotesCmd::Rm { id } => {
            let v = read(c.delete_note(req(&json!({ "id": id }))).await)?;
            out.ok(&v, || format!("deleted note {}", row(&v).trim_start()));
        }
        NotesCmd::Export {
            filter,
            out: file,
            credentials,
        } => {
            let mut spec = filter.json();
            spec["include_credentials"] = json!(credentials.include);
            if is_stdio(&file) {
                let v = read(c.export_notes(req(&spec)).await)?;
                told_json(&v);
                print!("{}", text(&v["content"]));
                return Ok(());
            }
            let v = notebook::export(c, spec, &file).await?;
            told_json(&v);
            out.ok(&v, || {
                let done = format!("exported {} notes to {}", v["notes"], file.display());
                match v["directory"].as_str() {
                    Some(d) => format!("{done}, and {} pictures to {d}", v["pictures"]),
                    None => done,
                }
            });
        }
    }
    Ok(())
}

/// `replay move`: sessions, or a whole collection, into a collection.
pub(crate) async fn move_sessions(
    c: &mut Client,
    out: &Output,
    sessions: Vec<String>,
    from: Option<String>,
    to: String,
) -> Result<(), Error> {
    let mut ids = Vec::new();
    if !sessions.is_empty() {
        let all = c
            .list_replay_sessions(pb::ListReplaySessionsRequest {})
            .await
            .map_err(st)?
            .into_inner()
            .sessions;
        for name in sessions {
            // A name never consists of digits only, so an id is no name.
            let id = all
                .iter()
                .find(|s| s.name == name || s.id.to_string() == name)
                .map(|s| s.id)
                .ok_or_else(|| {
                    Error::new(ErrorCode::NotFound, format!("no replay session {name:?}"))
                })?;
            ids.push(id);
        }
    }
    let spec = json!({ "sessions": ids, "from": from, "to": to });
    let v = read(c.move_replay_sessions(req(&spec)).await)?;
    out.ok(&v, || {
        let n = &v["moved"];
        if to.trim().is_empty() {
            format!("{n} sessions are in no collection now")
        } else {
            format!("moved {n} sessions to {}", to.trim())
        }
    });
    Ok(())
}
