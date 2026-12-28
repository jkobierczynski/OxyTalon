//! The notebook: the project's own notes, as Markdown text in folders, with
//! references to what the project holds (`[[flow:12]]`; see
//! [`oxytalon_store::notes`]) and pictures (`[[picture:4]]`; see
//! [`oxytalon_store::note_pictures`]). From a flow, a Replay session or a finding
//! one gets the notes that mention it.
//!
//! Writing a new note and adding to one are free for everybody, like
//! annotating in the Organizer. An agent's change of what is already there
//! (a new text, title or folder) or a deletion follows the agent policy:
//! see [`crate::Action::NoteEdit`]. Nothing here is sent anywhere.

use oxytalon_model::{Error, Origin};
pub use oxytalon_store::note_pictures::{NOTE_PICTURE_MAX, NotePicture};
pub use oxytalon_store::notes::{
    NOTE_BODY_MAX, NOTE_FOLDER_MAX, NOTE_TITLE_MAX, Note, NoteEdit, NoteFilter, NoteRef, NoteSpan,
    NoteSummary, RefKind, note_refs, note_spans,
};
use serde::{Deserialize, Serialize};

use crate::panes::{b64, b64_encode};
use crate::{Engine, EventKind};

/// Largest export (the API's messages stop at 64 MiB).
const MAX_EXPORT: usize = 48 << 20;

/// The notes a filter selects.
#[derive(Debug, Clone, Serialize)]
pub struct NoteList {
    pub notes: Vec<NoteSummary>,
    /// Every folder a note is in, whatever the filter.
    pub folders: Vec<String>,
}

/// A reference of a note, with what it stands for now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedRef {
    #[serde(flatten)]
    pub at: NoteRef,
    /// `None`: the project has no such thing (any more).
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NoteDetail {
    #[serde(flatten)]
    pub note: Note,
    pub refs: Vec<ResolvedRef>,
    /// The notes that refer to this one.
    pub mentioned_by: Vec<NoteSummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteId {
    pub id: i64,
}

/// A picture for the notes: a PNG image as base64.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddNotePicture {
    pub data: String,
}

/// A picture with its PNG image as base64.
#[derive(Debug, Clone, Serialize)]
pub struct NotePictureData {
    pub picture: NotePicture,
    pub data: String,
}

/// Which notes to export: the fields of a [`NoteFilter`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExportNotes {
    pub folder: Option<String>,
    pub text: String,
    pub mentions: Option<NoteRef>,
    /// The directory beside the exported file that the client writes the
    /// pictures into: they become images of the Markdown text. Without one
    /// they are written out in words, as every other reference.
    pub pictures: Option<String>,
    /// Write credentials as they are instead of hiding them.
    pub include_credentials: bool,
}

/// A file the client writes into the pictures' directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportedPicture {
    pub id: i64,
    pub file: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotesExport {
    pub content: String,
    /// Absent when they were asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden: Option<crate::hide::Hidden>,
    pub notes: usize,
    pub pictures: Vec<ExportedPicture>,
}

/// Write a note: a new one without `id`, else a change to that one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SaveNote {
    pub id: Option<i64>,
    pub title: Option<String>,
    pub folder: Option<String>,
    /// The whole text. To replace one, `revision` is needed.
    pub body: Option<String>,
    /// Text to add at the end instead.
    pub append: Option<String>,
    /// The revision the change is based on: a note changed since then is a
    /// `conflict`.
    pub revision: Option<i64>,
}

/// What a [`SaveNote`] comes down to.
pub enum NoteWrite {
    /// A new note or an addition: nothing that was there is lost.
    Add(SaveNote),
    /// A change to what a note says, is called or is filed under.
    Edit { id: i64, edit: NoteEdit },
}

impl SaveNote {
    pub fn into_write(self) -> Result<NoteWrite, Error> {
        let Some(id) = self.id else {
            if self.append.is_some() || self.revision.is_some() {
                return Err(Error::invalid("name the note (id) to add to or change"));
            }
            return Ok(NoteWrite::Add(self));
        };
        if self.append.is_some() {
            if self.title.is_some() || self.folder.is_some() || self.body.is_some() {
                return Err(Error::invalid(
                    "add text or change the note, not both in one call",
                ));
            }
            return Ok(NoteWrite::Add(self));
        }
        if self.title.is_none() && self.folder.is_none() && self.body.is_none() {
            return Err(Error::invalid("nothing to change"));
        }
        if self.body.is_some() && self.revision.is_none() {
            return Err(Error::invalid(
                "replacing a note's text needs the revision it is based on (read the note first), or add to it instead",
            ));
        }
        Ok(NoteWrite::Edit {
            id,
            edit: NoteEdit {
                title: self.title,
                folder: self.folder,
                body: self.body,
                revision: self.revision,
            },
        })
    }
}

/// Move Replay sessions into a collection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MoveReplaySessions {
    /// These sessions.
    pub sessions: Vec<i64>,
    /// Every session in this collection: with `to` a new name, a rename.
    pub from: Option<String>,
    /// Empty: into none.
    pub to: String,
}

impl Engine {
    pub fn notes(&self, f: &NoteFilter) -> Result<NoteList, Error> {
        let store = self.store();
        let notes = store.notes(f)?;
        let mut folders: Vec<String> = if *f == NoteFilter::default() {
            notes.iter().map(|n| n.folder.clone()).collect()
        } else {
            let all = store.notes(&NoteFilter::default())?;
            all.into_iter().map(|n| n.folder).collect()
        };
        folders.retain(|f| !f.is_empty());
        folders.sort();
        folders.dedup();
        Ok(NoteList { notes, folders })
    }

    pub fn note(&self, id: i64) -> Result<NoteDetail, Error> {
        let store = self.store();
        let note = store.note(id)?;
        let refs = note_refs(&note.body)
            .into_iter()
            .map(|at| {
                Ok(ResolvedRef {
                    at,
                    title: store.note_ref_title(at)?,
                })
            })
            .collect::<Result<_, Error>>()?;
        let mentioned_by = store.notes(&NoteFilter {
            mentions: Some(NoteRef {
                kind: RefKind::Note,
                id,
            }),
            ..Default::default()
        })?;
        Ok(NoteDetail {
            note,
            refs,
            mentioned_by,
        })
    }

    /// Write a new note, or add to one.
    pub fn add_note(&self, actor: &Origin, s: &SaveNote) -> Result<Note, Error> {
        let mut store = self.store();
        let n = match (s.id, &s.append) {
            (Some(id), Some(text)) => store.append_note(actor, id, text)?,
            (None, None) => store.create_note(
                actor,
                s.folder.as_deref().unwrap_or_default(),
                s.title.as_deref().unwrap_or_default(),
                s.body.as_deref().unwrap_or_default(),
            )?,
            _ => return Err(Error::invalid("this changes a note; it is not an addition")),
        };
        drop(store);
        self.note_changed(actor, n.summary.id);
        Ok(n)
    }

    pub fn edit_note(&self, actor: &Origin, id: i64, edit: &NoteEdit) -> Result<Note, Error> {
        let n = self.store().update_note(actor, id, edit)?;
        self.note_changed(actor, id);
        Ok(n)
    }

    pub fn delete_note(&self, actor: &Origin, id: i64) -> Result<NoteSummary, Error> {
        let n = self.store().delete_note(actor, id)?;
        self.note_changed(actor, id);
        Ok(n)
    }

    fn note_changed(&self, actor: &Origin, id: i64) {
        self.publish(actor, EventKind::NotesChanged { id });
    }

    /// Keep a picture for a note to show. Free for everybody, like adding
    /// to a note: nothing that was there is lost.
    pub fn add_note_picture(
        &self,
        actor: &Origin,
        p: &AddNotePicture,
    ) -> Result<NotePicture, Error> {
        // Base64 is 4 characters for 3 bytes; line breaks are allowed.
        if p.data.len() > NOTE_PICTURE_MAX * 3 / 2 {
            return Err(Error::invalid(format!(
                "a picture is at most {} MiB",
                NOTE_PICTURE_MAX >> 20
            )));
        }
        let png = b64(&p.data, "the picture")?;
        self.store().add_note_picture(actor, &png)
    }

    pub fn note_picture(&self, id: i64) -> Result<NotePictureData, Error> {
        let (picture, png) = self.store().note_picture(id)?;
        Ok(NotePictureData {
            picture,
            data: b64_encode(&png),
        })
    }

    /// The notes a filter selects as one Markdown text, each reference
    /// written out, so that it reads without the project. Credentials are
    /// hidden unless they are asked for; pictures are as they are.
    pub fn export_notes(&self, x: &ExportNotes) -> Result<NotesExport, Error> {
        if let Some(d) = &x.pictures
            && (d.is_empty()
                || d.contains(['/', '\\', '<', '>'])
                || d.chars().any(char::is_control))
        {
            return Err(Error::invalid(
                "the pictures' directory is one name, without / \\ < or >",
            ));
        }
        let store = self.store();
        let list = store.notes(&NoteFilter {
            folder: x.folder.clone(),
            text: x.text.clone(),
            mentions: x.mentions,
        })?;
        let mut pictures: Vec<ExportedPicture> = Vec::new();
        let mut out = String::from("# Notes\n");
        for s in &list {
            let n = store.note(s.id)?;
            out.push_str(&format!("\n---\n\n## {}\n\n", s.title));
            if !s.folder.is_empty() {
                out.push_str(&format!("Folder: {}\n\n", s.folder));
            }
            for span in note_spans(&n.body) {
                match span {
                    NoteSpan::Text(t) => out.push_str(t),
                    NoteSpan::Ref(r, label) => {
                        let title = store.note_ref_title(r)?;
                        if let (RefKind::Picture, Some(dir), Some(_)) =
                            (r.kind, &x.pictures, &title)
                        {
                            let file = format!("picture-{}.png", r.id);
                            let caption = label.unwrap_or("picture").replace(']', "\\]");
                            out.push_str(&format!("![{caption}](<{dir}/{file}>)"));
                            if !pictures.iter().any(|p| p.id == r.id) {
                                pictures.push(ExportedPicture { id: r.id, file });
                            }
                            continue;
                        }
                        if let Some(l) = label {
                            out.push_str(l);
                            out.push(' ');
                        }
                        let what = title.unwrap_or_else(|| "not in the project any more".into());
                        out.push_str(&format!("({} #{}: {what})", r.kind.as_str(), r.id));
                    }
                }
            }
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if out.len() > MAX_EXPORT {
                return Err(Error::invalid(
                    "these notes are too much for one export; export a folder at a time",
                ));
            }
        }
        drop(store);
        let hidden = (!x.include_credentials).then(|| {
            let h = self.hider();
            out = h.text(&out);
            let mut said = h.said();
            if !pictures.is_empty() {
                said.notes.push(
                    "credentials that a picture shows cannot be hidden: look at the pictures before you share them"
                        .into(),
                );
            }
            said
        });
        Ok(NotesExport {
            content: out,
            hidden,
            notes: list.len(),
            pictures,
        })
    }

    /// Move Replay sessions into a collection, out of one, or rename one.
    pub fn move_replay_sessions(
        &self,
        actor: &Origin,
        m: &MoveReplaySessions,
    ) -> Result<usize, Error> {
        self.store()
            .move_replay_sessions(actor, &m.sessions, m.from.as_deref(), &m.to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn save(json: &str) -> Result<NoteWrite, Error> {
        serde_json::from_str::<SaveNote>(json)
            .expect("json")
            .into_write()
    }

    #[test]
    fn only_additions_are_additions() {
        for add in [
            r#"{"body": "x"}"#,
            r#"{"title": "t"}"#,
            r#"{"id": 1, "append": "x"}"#,
        ] {
            assert!(matches!(save(add), Ok(NoteWrite::Add(_))), "{add}");
        }
        for edit in [
            r#"{"id": 1, "title": "t"}"#,
            r#"{"id": 1, "folder": ""}"#,
            r#"{"id": 1, "body": "", "revision": 2}"#,
        ] {
            assert!(matches!(save(edit), Ok(NoteWrite::Edit { .. })), "{edit}");
        }
        for bad in [
            r#"{"id": 1}"#,
            r#"{"id": 1, "body": "x"}"#,
            r#"{"append": "x"}"#,
            r#"{"id": 1, "append": "x", "title": "t"}"#,
        ] {
            assert!(save(bad).is_err(), "{bad}");
        }
    }
}
