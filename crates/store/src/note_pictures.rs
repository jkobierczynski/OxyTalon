//! Pictures in the notebook (migration 51): PNG images, such as a pasted
//! screenshot, that a note shows with `[[picture:4]]` or
//! `[[picture:4|the caption]]`. The reference is one of a note's ordinary
//! references ([`crate::notes::RefKind::Picture`]), so a picture is in as
//! many notes as mention it.
//!
//! The bytes are kept in the table and not in the blob store, because a
//! picture is deleted when it is no longer used and the blob store deletes
//! nothing: with the last note that shows it, or, when it was only taken out
//! of a text, when another picture is added at least a day later. Until then
//! an undo or a paste into another note brings it back.
//!
//! Adding is audited with the size and hash, never the bytes.

use oxytalon_model::{Error, ErrorCode, Origin};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{Store, append_audit_tx, db_err, now_ms};

/// `unused_ms` stands before the bytes, so that reading or changing it does
/// not walk through them.
pub(crate) const MIGRATION: &str = r#"
CREATE TABLE note_pictures (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256      TEXT NOT NULL UNIQUE,
    width       INTEGER NOT NULL,
    height      INTEGER NOT NULL,
    size        INTEGER NOT NULL,
    created_ms  INTEGER NOT NULL,
    created_by  TEXT NOT NULL,
    unused_ms   INTEGER,
    data        BLOB NOT NULL
);
"#;

/// Largest picture, in bytes.
pub const NOTE_PICTURE_MAX: usize = 8 << 20;
/// Longest side, and most pixels: what a client can still draw.
pub const NOTE_PICTURE_SIDE: u32 = 16_384;
pub const NOTE_PICTURE_PIXELS: u64 = 40_000_000;
/// Pictures per project.
pub const NOTE_PICTURES_MAX: i64 = 2000;
/// How long a picture no note shows is kept.
const UNUSED_KEPT_MS: i64 = 24 * 60 * 60 * 1000;

/// A picture without its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotePicture {
    pub id: i64,
    pub sha256: String,
    pub width: u32,
    pub height: u32,
    pub size: u64,
    pub created_ms: i64,
    pub created_by: String,
}

const COLS: &str = "id, sha256, width, height, size, created_ms, created_by";

fn picture(r: &Row<'_>) -> rusqlite::Result<NotePicture> {
    Ok(NotePicture {
        id: r.get(0)?,
        sha256: r.get(1)?,
        width: r.get(2)?,
        height: r.get(3)?,
        size: r.get::<_, i64>(4)?.max(0) as u64,
        created_ms: r.get(5)?,
        created_by: r.get(6)?,
    })
}

/// The width and height of a PNG image that is whole and within the limits.
/// Only the structure is read, nothing is decompressed.
fn png_size(data: &[u8]) -> Result<(u32, u32), Error> {
    if data.len() > NOTE_PICTURE_MAX {
        return Err(Error::invalid(format!(
            "a picture is at most {} MiB; this one is {} KiB",
            NOTE_PICTURE_MAX >> 20,
            data.len() / 1024
        )));
    }
    let Some(mut rest) = data.strip_prefix(b"\x89PNG\r\n\x1a\n") else {
        return Err(Error::invalid(
            "a picture in a note must be a PNG image; convert this one first",
        ));
    };
    let cut = || Error::invalid("this PNG image is damaged or cut off");
    let mut size = None;
    let mut pixels = false;
    loop {
        // Length, type, data, checksum.
        let (head, after) = rest.split_at_checked(8).ok_or_else(cut)?;
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let body = after.get(..len).ok_or_else(cut)?;
        rest = after.get(len + 4..).ok_or_else(cut)?;
        match (&head[4..], size) {
            (b"IHDR", None) if len == 13 => {
                let n = |at: usize| {
                    u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]])
                };
                size = Some((n(0), n(4)));
            }
            (_, None) => return Err(cut()),
            (b"IDAT", _) => pixels = true,
            (b"IEND", Some((w, h))) if pixels => {
                if w == 0 || h == 0 {
                    return Err(cut());
                }
                if w.max(h) > NOTE_PICTURE_SIDE || u64::from(w) * u64::from(h) > NOTE_PICTURE_PIXELS
                {
                    return Err(Error::invalid(format!(
                        "a picture of {w} × {h} is too large for a note (at most \
                         {NOTE_PICTURE_SIDE} a side and {} million pixels)",
                        NOTE_PICTURE_PIXELS / 1_000_000
                    )));
                }
                return Ok((w, h));
            }
            (b"IEND", _) => return Err(cut()),
            _ => {}
        }
    }
}

const MENTIONED: &str =
    "EXISTS (SELECT 1 FROM note_refs x WHERE x.kind = 'picture' AND x.target = note_pictures.id)";

/// Note which pictures are in use after the references of a note changed.
pub(crate) fn mark_used(tx: &Transaction<'_>) -> Result<(), Error> {
    tx.execute(
        &format!(
            "UPDATE note_pictures SET unused_ms = CASE WHEN {MENTIONED} THEN NULL ELSE ?1 END \
             WHERE (unused_ms IS NULL) <> {MENTIONED}"
        ),
        [now_ms()],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Delete those of `ids` that no note shows.
pub(crate) fn drop_unused(tx: &Transaction<'_>, ids: &[i64]) -> Result<(), Error> {
    for id in ids {
        tx.execute(
            &format!("DELETE FROM note_pictures WHERE id = ?1 AND NOT {MENTIONED}"),
            [id],
        )
        .map_err(db_err)?;
    }
    Ok(())
}

impl Store {
    /// Keep a picture for the notes. The same picture again is the one
    /// already there.
    pub fn add_note_picture(&mut self, actor: &Origin, data: &[u8]) -> Result<NotePicture, Error> {
        let (width, height) = png_size(data)?;
        let sha: String = Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let now = now_ms();
        let tx = self.conn.transaction().map_err(db_err)?;
        let have: Option<i64> = tx
            .query_row(
                "SELECT id FROM note_pictures WHERE sha256 = ?1",
                [&sha],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let id = match have {
            Some(id) => {
                // Its day starts again: a note is about to show it.
                tx.execute(
                    "UPDATE note_pictures SET unused_ms = ?2 WHERE id = ?1 AND unused_ms IS NOT NULL",
                    params![id, now],
                )
                .map_err(db_err)?;
                id
            }
            None => {
                tx.execute(
                    &format!("DELETE FROM note_pictures WHERE unused_ms < ?1 AND NOT {MENTIONED}"),
                    [now - UNUSED_KEPT_MS],
                )
                .map_err(db_err)?;
                let n: i64 = tx
                    .query_row("SELECT count(*) FROM note_pictures", [], |r| r.get(0))
                    .map_err(db_err)?;
                if n >= NOTE_PICTURES_MAX {
                    return Err(Error::invalid(format!(
                        "a project's notes keep at most {NOTE_PICTURES_MAX} pictures"
                    )));
                }
                tx.execute(
                    "INSERT INTO note_pictures (sha256, width, height, size, created_ms, \
                     created_by, unused_ms, data) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?5, ?7)",
                    params![
                        sha,
                        width,
                        height,
                        data.len() as i64,
                        now,
                        actor.to_string(),
                        data
                    ],
                )
                .map_err(db_err)?;
                let id = tx.last_insert_rowid();
                append_audit_tx(
                    &tx,
                    actor,
                    "note.picture.add",
                    &serde_json::json!({
                        "picture_id": id,
                        "width": width,
                        "height": height,
                        "length": data.len(),
                        "sha256": sha,
                    }),
                    "ok",
                )?;
                id
            }
        };
        let p = tx
            .query_row(
                &format!("SELECT {COLS} FROM note_pictures WHERE id = ?1"),
                [id],
                picture,
            )
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(p)
    }

    pub fn note_picture(&self, id: i64) -> Result<(NotePicture, Vec<u8>), Error> {
        self.conn
            .query_row(
                &format!("SELECT {COLS}, data FROM note_pictures WHERE id = ?1"),
                [id],
                |r| Ok((picture(r)?, r.get(7)?)),
            )
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no picture {id}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notes::{NoteEdit, NoteRef, RefKind};

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().expect("dir");
        let s = Store::create(&dir.path().join("p.db")).expect("store");
        (dir, s)
    }

    fn who() -> Origin {
        Origin::User("ana".into())
    }

    /// The structure of a PNG image; the checksums and pixels are made up.
    fn png(w: u32, h: u32, pixels: &[u8]) -> Vec<u8> {
        let mut head = [w.to_be_bytes(), h.to_be_bytes()].concat();
        head.extend([8, 6, 0, 0, 0]);
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        for (kind, data) in [(b"IHDR", &head[..]), (b"IDAT", pixels), (b"IEND", &[])] {
            out.extend((data.len() as u32).to_be_bytes());
            out.extend(kind);
            out.extend(data);
            out.extend([0; 4]);
        }
        out
    }

    fn age(s: &Store, id: i64) {
        s.conn
            .execute(
                "UPDATE note_pictures SET unused_ms = unused_ms - ?2 WHERE id = ?1",
                params![id, UNUSED_KEPT_MS + 1],
            )
            .expect("age");
    }

    #[test]
    fn only_whole_png_images_of_a_drawable_size() {
        let (_d, mut s) = store();
        let good = png(640, 480, b"pixels");
        let p = s.add_note_picture(&who(), &good).expect("add");
        assert_eq!((p.width, p.height, p.size), (640, 480, good.len() as u64));
        assert_eq!(
            s.note_picture(p.id).expect("read"),
            (p.clone(), good.clone())
        );
        assert_eq!(
            s.note_ref_title(NoteRef {
                kind: RefKind::Picture,
                id: p.id
            })
            .expect("title")
            .as_deref(),
            Some("640 × 480, 1 KiB")
        );
        for cut in 0..good.len() {
            assert!(s.add_note_picture(&who(), &good[..cut]).is_err(), "{cut}");
        }
        for (bad, why) in [
            (b"GIF89a".to_vec(), "PNG"),
            (png(0, 5, b"x"), "damaged"),
            (png(NOTE_PICTURE_SIDE + 1, 5, b"x"), "too large"),
            (png(10_000, 10_000, b"x"), "too large"),
            (vec![0; NOTE_PICTURE_MAX + 1], "at most 8 MiB"),
        ] {
            let e = s.add_note_picture(&who(), &bad).expect_err(why);
            assert!(e.message.contains(why), "{}", e.message);
        }
        let e = s.note_picture(99).expect_err("none");
        assert_eq!(e.code, ErrorCode::NotFound);
    }

    #[test]
    fn a_picture_lives_as_long_as_a_note_shows_it() {
        let (_d, mut s) = store();
        let a = s.add_note_picture(&who(), &png(1, 1, b"a")).expect("a").id;
        let again = s.add_note_picture(&who(), &png(1, 1, b"a")).expect("a").id;
        assert_eq!(a, again, "one picture is kept once");
        let body = format!("[[picture:{a}|login]]");
        let one = s.create_note(&who(), "", "one", &body).expect("note");
        let two = s.create_note(&who(), "", "two", &body).expect("note");

        // In use: neither a day nor the end of one of its notes removes it.
        age(&s, a);
        s.add_note_picture(&who(), &png(2, 2, b"b")).expect("b");
        s.delete_note(&who(), one.summary.id).expect("delete");
        s.note_picture(a).expect("still in the other note");

        // Taken out of the text: an undo within the day brings it back.
        let id = two.summary.id;
        let text = |body: &str| NoteEdit {
            body: Some(body.into()),
            ..Default::default()
        };
        s.update_note(&who(), id, &text("nothing")).expect("edit");
        s.add_note_picture(&who(), &png(3, 3, b"c")).expect("c");
        s.update_note(&who(), id, &text(&body)).expect("undo");
        age(&s, a);
        s.add_note_picture(&who(), &png(4, 4, b"d")).expect("d");
        s.note_picture(a).expect("in use again");

        // Taken out for good: the next picture after a day sweeps it.
        s.update_note(&who(), id, &text("nothing")).expect("edit");
        age(&s, a);
        s.add_note_picture(&who(), &png(5, 5, b"e")).expect("e");
        assert!(s.note_picture(a).is_err());

        // The last note that shows one takes it along.
        let f = s.add_note_picture(&who(), &png(6, 6, b"f")).expect("f").id;
        let n = s
            .create_note(&who(), "", "", &format!("[[picture:{f}]]"))
            .expect("note");
        assert_eq!(n.summary.title, format!("picture #{f}"));
        s.delete_note(&who(), n.summary.id).expect("delete");
        assert!(s.note_picture(f).is_err());
    }
}
