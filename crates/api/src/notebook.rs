//! What clients of the notebook share: a picture on its way in and out, and
//! an export with its pictures. The files are the client's own; the daemon
//! never sees where they are.

use std::path::Path;

use oxytalon_codec::{Codec, Op};
use oxytalon_model::Error;
use serde_json::{Value, json};

use crate::{Client, from_status, pb};

fn req(v: &Value) -> pb::NotesJsonRequest {
    pb::NotesJsonRequest {
        json: v.to_string(),
    }
}

fn read(r: Result<tonic::Response<pb::OrganizerJsonReply>, tonic::Status>) -> Result<Value, Error> {
    let json = r.map_err(|s| from_status(&s))?.into_inner().json;
    serde_json::from_str(&json).map_err(|e| Error::internal(format!("bad reply: {e}")))
}

/// Keep a PNG image for a note to show (`AddNotePicture`): its `id`,
/// `width`, `height`, `size` and so on.
pub async fn add_picture(c: &mut Client, png: &[u8]) -> Result<Value, Error> {
    let data: String = oxytalon_codec::text::base64_encode(png, false)
        .into_iter()
        .map(char::from)
        .collect();
    read(c.add_note_picture(req(&json!({ "data": data }))).await)
}

/// A picture and its PNG image (`GetNotePicture`).
pub async fn picture(c: &mut Client, id: i64) -> Result<(Value, Vec<u8>), Error> {
    let mut v = read(c.get_note_picture(req(&json!({ "id": id }))).await)?;
    let data = v["data"].as_str().unwrap_or_default().as_bytes();
    let png = oxytalon_codec::run(Op::decode(Codec::Base64), data)
        .map_err(|e| Error::internal(format!("bad reply: the picture is not base64: {e}")))?
        .bytes;
    Ok((v["picture"].take(), png))
}

/// The notes `filter` selects as Markdown in `file`, and their pictures in
/// a directory beside it, named after the file. Gives `file`, `notes`,
/// `bytes`, `pictures` (how many) and, with pictures, `directory`.
pub async fn export(c: &mut Client, mut filter: Value, file: &Path) -> Result<Value, Error> {
    let stem = file
        .file_stem()
        .ok_or_else(|| Error::invalid(format!("{} is not a file name", file.display())))?;
    // What Markdown could not write between < and >.
    let stem: String = stem
        .to_string_lossy()
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '<' | '>' | '\\') {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let name = format!("{stem}-pictures");
    filter["pictures"] = json!(name);
    let v = read(c.export_notes(req(&filter)).await)?;
    let content = v["content"].as_str().unwrap_or_default();
    let wrote = |p: &Path, r: std::io::Result<()>| {
        r.map_err(|e| Error::invalid(format!("cannot write {}: {e}", p.display())))
    };
    wrote(file, std::fs::write(file, content))?;
    let mut out =
        json!({ "file": file, "notes": v["notes"], "bytes": content.len(), "pictures": 0 });
    if !v["hidden"].is_null() {
        out["hidden"] = v["hidden"].clone();
    }
    let pictures: Vec<i64> = v["pictures"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p["id"].as_i64())
        .collect();
    if pictures.is_empty() {
        return Ok(out);
    }
    let dir = file.with_file_name(&name);
    wrote(&dir, std::fs::create_dir_all(&dir))?;
    for id in &pictures {
        let (_, png) = picture(c, *id).await?;
        // The name the export gives it; never a path out of the reply.
        let to = dir.join(format!("picture-{id}.png"));
        wrote(&to, std::fs::write(&to, png))?;
    }
    out["pictures"] = json!(pictures.len());
    out["directory"] = json!(dir);
    Ok(out)
}
