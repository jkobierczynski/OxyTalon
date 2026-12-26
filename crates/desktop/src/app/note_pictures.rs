//! Pictures in notes, and what is pasted into a note: a picture from the
//! clipboard is kept by the daemon and shown where the cursor was; several
//! lines of HTTP, JSON or HTML become a code block.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};

use egui::text::{CCursor, CCursorRange, LayoutJob};
use egui::text_edit::TextEditState;
use egui::{Event, RichText, TextEdit, TextFormat, Vec2};

use super::{App, RED, View};
use crate::client::{Backend, Rendered};
use crate::notebook::{Block, Ref, blocks, in_code, own_lines, snippet};
use crate::panes::z;
use crate::syntax;

/// Where a pasted picture goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Into {
    /// The note in the editor.
    Note,
    /// "Add to note…".
    Form,
}

struct Adding {
    to: Into,
    rx: Receiver<Result<i64, String>>,
}

enum Picture {
    Asked(Receiver<Result<Rendered, String>>),
    Here {
        /// Kept to be copied.
        image: Arc<egui::ColorImage>,
        texture: egui::TextureHandle,
        /// Larger than the screen's renderer takes.
        cut: bool,
    },
    Failed(String),
}

/// The pictures of the notes on screen.
#[derive(Default)]
pub(super) struct Pictures {
    kept: HashMap<i64, Picture>,
    /// Pasted, and on their way to the daemon.
    adding: Vec<Adding>,
    /// The one shown on its own, at its full size.
    large: Option<i64>,
}

impl Pictures {
    /// Whether a picture for `to` is still on its way.
    pub(super) fn is_adding(&self, to: Into) -> bool {
        self.adding.iter().any(|a| a.to == to)
    }

    /// Whether one is still to be read, so the note will grow.
    pub(super) fn is_loading(&self) -> bool {
        self.kept.values().any(|p| matches!(p, Picture::Asked(_)))
    }

    /// Another note is shown.
    pub(super) fn forget(&mut self) {
        self.kept.clear();
        self.large = None;
    }

    fn get(&mut self, ctx: &egui::Context, backend: &Backend, id: i64) -> &Picture {
        let p = self.kept.entry(id).or_insert_with(|| {
            let side = ctx.input(|i| i.max_texture_side);
            Picture::Asked(backend.note_picture(id, side))
        });
        if let Picture::Asked(rx) = p {
            let r = match rx.try_recv() {
                Err(TryRecvError::Empty) => return p,
                Ok(r) => r,
                Err(TryRecvError::Disconnected) => Err("the call was dropped".into()),
            };
            *p = match r {
                Ok(r) => {
                    let image = Arc::new(egui::ColorImage::from_rgba_unmultiplied(r.size, &r.rgba));
                    Picture::Here {
                        texture: ctx.load_texture(
                            format!("note-picture-{id}"),
                            image.clone(),
                            egui::TextureOptions::LINEAR,
                        ),
                        image,
                        cut: r.cut,
                    }
                }
                Err(e) => Picture::Failed(e),
            };
        }
        p
    }

    /// Draw a picture no larger than `max`; a click shows it at full size.
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        backend: &Backend,
        id: i64,
        caption: Option<&str>,
        max: Vec2,
    ) {
        let name = Ref::picture(id).label();
        let mut open = false;
        match self.get(ui.ctx(), backend, id) {
            Picture::Asked(_) => {
                ui.label(RichText::new(format!("{name} is loading…")).weak());
            }
            Picture::Failed(e) if e.starts_with("not_found") => {
                ui.label(
                    RichText::new(caption.unwrap_or(&name))
                        .weak()
                        .strikethrough(),
                )
                .on_hover_text(format!("{name} is not in the project any more"));
            }
            Picture::Failed(e) => {
                ui.colored_label(RED, format!("{name} is not shown: {e}"));
            }
            Picture::Here { image, texture, .. } => {
                // One pixel of the picture is one of the screen's.
                let full = texture.resolution_vec2() / ui.ctx().pixels_per_point();
                let size = full * (max.x / full.x).min(max.y / full.y).min(1.0);
                let [w, h] = image.resolution();
                let r = ui
                    .add(egui::Image::new((texture.id(), size)).sense(egui::Sense::click()))
                    .on_hover_cursor(egui::CursorIcon::ZoomIn)
                    .on_hover_text(format!("{name}, {w} × {h}. Click to enlarge."));
                open = r.clicked();
                r.context_menu(|ui| {
                    if ui.button("Copy picture").clicked() {
                        ui.ctx().copy_image(image.as_ref().clone());
                        ui.close();
                    }
                    if ui
                        .button("Copy reference")
                        .on_hover_text("To paste into another note")
                        .clicked()
                    {
                        ui.ctx().copy_text(Ref::picture(id).markup());
                        ui.close();
                    }
                });
                if let Some(c) = caption {
                    ui.label(RichText::new(c).weak().italics());
                }
            }
        }
        if open {
            self.large = Some(id);
        }
    }

    /// The pictures `text` shows, small and in a row.
    pub(super) fn strip(&mut self, ui: &mut egui::Ui, backend: &Backend, text: &str) {
        let mut ids: Vec<i64> = Vec::new();
        for b in blocks(text) {
            if let Block::Picture(id, _) = b
                && !ids.contains(&id)
            {
                ids.push(id);
            }
        }
        if ids.is_empty() {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            for id in ids {
                ui.vertical(|ui| {
                    let max = Vec2::new(z(200.0), z(110.0));
                    self.show(ui, backend, id, None, max);
                    ui.label(RichText::new(format!("[[picture:{id}]]")).small().weak());
                });
            }
        });
    }

    /// The picture that was clicked, at its full size.
    pub(super) fn large_dialog(&mut self, ctx: &egui::Context) {
        let Some(id) = self.large else { return };
        let Some(Picture::Here {
            image,
            texture,
            cut,
        }) = self.kept.get(&id)
        else {
            self.large = None;
            return;
        };
        let mut close = false;
        let r = egui::Modal::new(egui::Id::unique("note-picture")).show(ctx, |ui| {
            let [w, h] = image.resolution();
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Picture #{id}")).strong());
                ui.label(RichText::new(format!("{w} × {h}")).weak());
                if *cut {
                    ui.label(RichText::new("cut: larger than can be drawn here").weak());
                }
                if ui.button("Copy picture").clicked() {
                    ui.ctx().copy_image(image.as_ref().clone());
                }
                close = ui.button("Close").clicked();
            });
            let room = ctx.content_rect().size() - Vec2::new(60.0, 110.0);
            egui::ScrollArea::both()
                .max_width(room.x)
                .max_height(room.y)
                .show(ui, |ui| {
                    let size = texture.resolution_vec2() / ctx.pixels_per_point();
                    ui.add(egui::Image::new((texture.id(), size)).fit_to_exact_size(size));
                });
        });
        if close || r.should_close() {
            self.large = None;
        }
    }
}

/// A code block, coloured by its language, with a button that copies it.
pub(super) fn code_block(ui: &mut egui::Ui, lang: &str, text: &str) {
    let palette = syntax::palette(ui);
    let ink = crate::text_color::editor(ui);
    let font = crate::fonts::code(12.5);
    let fill = ui.visuals().text_edit_bg_color();
    egui::Frame::group(ui.style()).fill(fill).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(lang).small().weak());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("Copy")
                    .on_hover_text("Copy this block")
                    .clicked()
                {
                    ui.ctx().copy_text(text.to_string());
                }
            });
        });
        let mut job = LayoutJob::default();
        job.wrap.max_width = ui.available_width();
        let mut add = |r: Range<usize>, color| {
            if !r.is_empty() {
                job.append(&text[r], 0.0, TextFormat::simple(font.clone(), color));
            }
        };
        let mut at = 0;
        if let Some(p) = &palette {
            for (r, tok) in syntax::snippet_spans(text, lang) {
                add(at..r.start, ink);
                add(r.clone(), p.color(tok));
                at = r.end;
            }
        }
        add(at..text.len(), ink);
        ui.add(egui::Label::new(job).selectable(true));
    });
}

/// The bytes of `text` that the editor `id` has selected; its end when the
/// editor was not used yet.
fn selection(ctx: &egui::Context, id: Option<egui::Id>, text: &str) -> Range<usize> {
    let range = id
        .and_then(|id| TextEditState::load(ctx, id))
        .and_then(|s| s.cursor.char_range());
    let Some(r) = range else {
        return text.len()..text.len();
    };
    let byte = |c: CCursor| {
        let c = usize::from(c.index);
        text.char_indices().nth(c).map_or(text.len(), |(i, _)| i)
    };
    let (a, b) = (byte(r.primary), byte(r.secondary));
    a.min(b)..a.max(b)
}

/// Put `new` in place of `at`, and the editor's cursor behind it.
fn put(ctx: &egui::Context, id: Option<egui::Id>, text: &mut String, at: Range<usize>, new: &str) {
    text.replace_range(at.clone(), new);
    if let Some(id) = id
        && let Some(mut state) = TextEditState::load(ctx, id)
    {
        let chars = text[..at.start + new.len()].chars().count();
        state
            .cursor
            .set_char_range(Some(CCursorRange::one(CCursor::new(chars))));
        state.store(ctx, id);
    }
}

/// What pasting `new` over `at` puts there. `code`: a code block whatever
/// it is.
fn pasted(text: &str, at: &Range<usize>, new: &str, code: bool) -> String {
    let new = new.replace("\r\n", "\n");
    if in_code(text, at.start) {
        return new;
    }
    let block = if code {
        Some(crate::notebook::fenced(new.as_bytes()))
    } else {
        snippet(&new)
    };
    match block {
        Some(b) => own_lines(&text[..at.start], &b, &text[at.end..]),
        None => new,
    }
}

impl App {
    /// Take what was pasted for a note, before the views draw: a picture
    /// wherever the cursor is, text when a note's text field has it.
    pub(super) fn notes_paste(&mut self, ctx: &egui::Context) {
        let n = &mut self.notes;
        let to = if n.add.is_some() {
            Into::Form
        } else if self.view == View::Notes && n.open.is_some() && !n.has_dialog() {
            Into::Note
        } else {
            return;
        };
        let mut images = Vec::new();
        let mut texts = Vec::new();
        let focus = ctx.memory(|m| m.focused());
        let field = match to {
            Into::Form => n.form_field,
            Into::Note => n.body_field,
        };
        let mine = focus.is_some() && focus == field;
        // With nothing focused, a paste is for the note on screen.
        let takes_text = mine || (focus.is_none() && to == Into::Note);
        ctx.input_mut(|i| {
            i.events.retain(|e| match e {
                Event::PasteImage(image) => {
                    images.push(image.clone());
                    false
                }
                Event::Paste(t) if takes_text => {
                    texts.push(t.clone());
                    false
                }
                _ => true,
            });
        });
        for image in images {
            let rx = self.backend.add_note_picture(image);
            self.notes.pictures.adding.push(Adding { to, rx });
        }
        for t in texts {
            if mine {
                // The field itself takes it, so that it can be undone.
                let n = &self.notes;
                let text = match to {
                    Into::Form => n.add.as_ref().map(|f| &f.text),
                    Into::Note => n.open.as_ref().map(|o| &o.mine.body),
                };
                let Some(text) = text else { continue };
                let at = selection(ctx, field, text);
                let new = pasted(text, &at, &t, false);
                ctx.input_mut(|i| i.events.push(Event::Paste(new)));
            } else {
                self.note_put(ctx, &t, false);
            }
        }
    }

    /// Put text in the open note: where the cursor was, or at the end while
    /// it is being read.
    fn note_put(&mut self, ctx: &egui::Context, text: &str, code: bool) {
        let n = &mut self.notes;
        let Some(o) = &mut n.open else { return };
        let field = n.body_field.filter(|_| !o.reading);
        let body = &mut o.mine.body;
        let at = selection(ctx, field, body);
        let new = if o.reading {
            // Never glued to the last line.
            let new = pasted(body, &at, text, code);
            own_lines(body, new.trim_matches('\n'), "")
        } else {
            pasted(body, &at, text, code)
        };
        put(ctx, field, body, at, &new);
        o.touched = ctx.input(|i| i.time);
        n.to_end = o.reading;
    }

    /// Paste the clipboard's text: as a code block, or just as it is.
    pub(super) fn note_paste_text(&mut self, ctx: &egui::Context, code: bool) {
        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            Ok(t) if code => self.note_put(ctx, &t, true),
            Ok(t) => {
                let n = &mut self.notes;
                let Some(o) = &mut n.open else { return };
                let field = n.body_field.filter(|_| !o.reading);
                let at = selection(ctx, field, &o.mine.body);
                put(ctx, field, &mut o.mine.body, at, &t.replace("\r\n", "\n"));
                o.touched = ctx.input(|i| i.time);
                n.to_end = o.reading;
            }
            Err(e) => self.log.info(format!("no text to paste: {e}")),
        }
    }

    /// Show the pictures the daemon has kept since the last frame.
    pub(super) fn notes_pictures_tick(&mut self, ctx: &egui::Context) {
        // One after the other, in the order they were pasted.
        while let Some(a) = self.notes.pictures.adding.first() {
            let (to, r) = match a.rx.try_recv() {
                Err(TryRecvError::Empty) => return,
                Ok(r) => (a.to, r),
                Err(TryRecvError::Disconnected) => (a.to, Err("the call was dropped".into())),
            };
            self.notes.pictures.adding.remove(0);
            let id = match r {
                Ok(id) => id,
                Err(e) => {
                    self.log.info(format!("the picture is not kept: {e}"));
                    self.notes.paste_error = Some(e);
                    continue;
                }
            };
            self.notes.paste_error = None;
            let n = &mut self.notes;
            let (text, field): (&mut String, _) = match to {
                Into::Form => {
                    let Some(f) = &mut n.add else { continue };
                    (&mut f.text, n.form_field)
                }
                Into::Note => {
                    let Some(o) = &mut n.open else { continue };
                    o.touched = ctx.input(|i| i.time);
                    n.to_end = o.reading;
                    (&mut o.mine.body, n.body_field.filter(|_| !o.reading))
                }
            };
            let at = selection(ctx, field, text).end;
            let line = own_lines(&text[..at], &Ref::picture(id).markup(), &text[at..]);
            put(ctx, field, text, at..at, &line);
        }
    }
}

/// The text field of a note, by the name its cursor is kept under.
pub(super) fn field<'t>(text: &'t mut String, id: egui::Id) -> TextEdit<'t> {
    TextEdit::multiline(text)
        .id(id)
        .desired_width(f32::INFINITY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_pasted_depends_on_where_and_what() {
        let http = "GET / HTTP/1.1\r\nHost: x\r\n";
        let block = "```http\nGET / HTTP/1.1\nHost: x\n```";
        // On a line of its own, whatever it lands in.
        assert_eq!(pasted("ab", &(1..1), http, false), format!("\n{block}\n"));
        assert_eq!(pasted("", &(0..0), "a\nb", false), "a\nb");
        assert_eq!(pasted("", &(0..0), "a", true), "```\na\n```\n");
        // Code in code is only text.
        let text = "```\n\n```";
        assert_eq!(pasted(text, &(4..4), http, true), http.replace('\r', ""));
    }

    #[test]
    fn the_cursor_is_counted_in_characters_and_follows_what_is_put() {
        let ctx = egui::Context::default();
        let id = egui::Id::unique("t");
        let mut text = "éa\nb".to_string();
        assert_eq!(selection(&ctx, Some(id), &text), 5..5);
        let mut s = TextEditState::default();
        s.cursor
            .set_char_range(Some(CCursorRange::two(CCursor::new(2), CCursor::new(1))));
        s.store(&ctx, id);
        let at = selection(&ctx, Some(id), &text);
        assert_eq!(at, 2..3);
        put(&ctx, Some(id), &mut text, at, "üü");
        assert_eq!(text, "éüü\nb");
        assert_eq!(selection(&ctx, Some(id), &text), 6..6);
        assert_eq!(selection(&ctx, None, &text), 8..8);
    }
}
