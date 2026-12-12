//! The Transform view: write text or a whole request with transform tags
//! (`<@urlencode><@base64>..</@base64></@urlencode>`) and see what it
//! becomes. The daemon expands it (`ExpandTransform`, a read: nothing is
//! sent); the tag list on the right comes from `ListTransformTags` and a
//! click wraps the input's selection in the tag. Replay and the Fuzzer send
//! with tags expanded when their "Expand tags" box is ticked.

use egui::RichText;
use oxytalon_api::pb;

use super::{App, RED};
use crate::client::{ApiError, Reply};
use crate::editor::ByteEditor;

/// What the last preview gave.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Expanded {
        tags: u32,
        notes: Vec<String>,
    },
    Checked {
        tags: u32,
    },
    /// A tag error, with the byte it is at when known.
    TagError {
        message: String,
        position: Option<u64>,
    },
    /// The call failed (module off, daemon gone).
    Failed(String),
}

/// The inputs of a preview; a change starts a new one in live mode.
#[derive(Debug, Clone, PartialEq, Default)]
struct Key {
    input: Vec<u8>,
    request: bool,
    check: bool,
    vars: String,
    seed: String,
}

pub struct TransformUi {
    pub input: ByteEditor,
    pub output: ByteEditor,
    /// Expand as a raw HTTP request (head and body apart, Content-Length
    /// following the body), as sends do.
    pub request_mode: bool,
    /// Only check the tags.
    pub check_only: bool,
    /// Preview on every change.
    pub live: bool,
    /// `name=value` per line.
    pub vars: String,
    pub seed: String,
    pub outcome: Option<Outcome>,
    /// The tag list, once the daemon sent it.
    pub tags: Option<Vec<pb::TransformTagInfo>>,
    tags_asked: bool,
    pub filter: String,
    /// The category shown; empty means all.
    pub category: String,
    seq: u64,
    busy: bool,
    last: Option<Key>,
}

impl Default for TransformUi {
    fn default() -> Self {
        let mut input = ByteEditor::new("transform-input", false).with_tags_button();
        input.enter_crlf = false;
        input.set(b"<@urlencode><@base64>user=admin&role=<@d_hex>61646d696e</@d_hex></@base64></@urlencode>".to_vec());
        TransformUi {
            input,
            output: ByteEditor::new("transform-output", true),
            request_mode: false,
            check_only: false,
            live: true,
            vars: String::new(),
            seed: String::new(),
            outcome: None,
            tags: None,
            tags_asked: false,
            filter: String::new(),
            category: String::new(),
            seq: 0,
            busy: false,
            last: None,
        }
    }
}

/// Parse the variables field: one `name=value` per line (or `;`-separated);
/// blank lines are skipped. A line without `=` is an error naming it.
pub fn parse_vars(s: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    s.split(['\n', ';'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            l.split_once('=')
                .map(|(k, v)| (k.trim().to_string(), v.as_bytes().to_vec()))
                .filter(|(k, _)| !k.is_empty())
                .ok_or_else(|| format!("variable {l:?}: write name=value"))
        })
        .collect()
}

impl TransformUi {
    fn key(&self) -> Key {
        Key {
            input: self.input.bytes().to_vec(),
            request: self.request_mode,
            check: self.check_only,
            vars: self.vars.clone(),
            seed: self.seed.clone(),
        }
    }

    /// The preview request for the current inputs.
    pub fn request(&self) -> Result<pb::ExpandTransformRequest, String> {
        let seed = match self.seed.trim() {
            "" => None,
            s => Some(
                s.parse::<u64>()
                    .map_err(|_| format!("seed {s:?} is not a number"))?,
            ),
        };
        Ok(pb::ExpandTransformRequest {
            input: self.input.bytes().to_vec(),
            request: self.request_mode,
            check_only: self.check_only,
            vars: parse_vars(&self.vars)?.into_iter().collect(),
            seed,
            now_ms: None,
        })
    }

    /// Take a preview reply; a stale one (an older run) is dropped.
    pub fn on_reply(&mut self, seq: u64, r: pb::ExpandTransformReply) {
        if seq != self.seq {
            return;
        }
        self.busy = false;
        self.outcome = Some(match r.error {
            Some(message) => {
                let message = match &r.error_tag {
                    Some(t) => format!("<@{t}>: {message}"),
                    None => message,
                };
                Outcome::TagError {
                    message,
                    position: r.error_position,
                }
            }
            None if self.check_only => Outcome::Checked { tags: r.tags },
            None => {
                self.output.set(r.output);
                Outcome::Expanded {
                    tags: r.tags,
                    notes: r.notes,
                }
            }
        });
    }

    fn on_failure(&mut self, message: String) {
        self.busy = false;
        self.outcome = Some(Outcome::Failed(message));
    }
}

impl App {
    pub(super) fn transform_reply(&mut self, r: Reply) {
        match r {
            Reply::TransformTags(t) => self.transform.tags = Some(t),
            Reply::TransformExpanded(seq, r) => self.transform.on_reply(seq, *r),
            _ => {}
        }
    }

    /// A failed preview or tag list, shown in the view.
    pub(super) fn transform_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        match op {
            "ExpandTransform" => {
                self.transform
                    .on_failure(format!("[{}] {}", err.code, err.message));
                true
            }
            "ListTransformTags" => {
                self.transform.tags = Some(Vec::new());
                self.transform.outcome =
                    Some(Outcome::Failed(format!("[{}] {}", err.code, err.message)));
                true
            }
            _ => false,
        }
    }

    fn transform_run(&mut self) {
        let t = &mut self.transform;
        match t.request() {
            Ok(req) => {
                t.seq += 1;
                t.busy = true;
                t.last = Some(t.key());
                self.backend.transform_expand(t.seq, req);
            }
            Err(e) => {
                t.last = Some(t.key());
                t.outcome = Some(Outcome::Failed(e));
            }
        }
    }

    pub(super) fn transform_view(&mut self, ui: &mut egui::Ui) {
        if !self.transform.tags_asked {
            self.transform.tags_asked = true;
            self.backend.transform_tags();
        }
        ui.horizontal_wrapped(|ui| {
            let t = &mut self.transform;
            ui.checkbox(&mut t.request_mode, "Raw HTTP request")
                .on_hover_text("Expand head and body apart and set Content-Length to the new body length, exactly as Replay and the Fuzzer do with \"Expand tags\"");
            ui.checkbox(&mut t.check_only, "Check only")
                .on_hover_text("Parse and check every tag without running any");
            ui.checkbox(&mut t.live, "Live")
                .on_hover_text("Preview on every change");
            ui.separator();
            ui.label("seed").on_hover_text("Seed for the random tags (empty: random each time)");
            ui.add(egui::TextEdit::singleline(&mut t.seed).desired_width(crate::panes::z(80.0)));
            ui.label("variables").on_hover_text("name=value, one per line or separated by ;. Read with <@get(name)/>");
            ui.add(
                egui::TextEdit::singleline(&mut t.vars)
                    .desired_width(crate::panes::z(220.0))
                    .hint_text("user=admin; id=7"),
            );
        });
        let run_clicked = ui
            .horizontal(|ui| {
                let clicked = ui
                    .button(RichText::new("Expand").strong())
                    .on_hover_text("Expand the tags now (nothing is sent)")
                    .clicked();
                if self.transform.busy {
                    ui.spinner();
                }
                match &self.transform.outcome {
                    None => {}
                    Some(Outcome::Expanded { tags, notes }) => {
                        let mut s = format!(
                            "{tags} tag{} expanded, {} bytes",
                            if *tags == 1 { "" } else { "s" },
                            self.transform.output.bytes().len()
                        );
                        for n in notes {
                            s += &format!(" · {n}");
                        }
                        ui.label(s);
                    }
                    Some(Outcome::Checked { tags }) => {
                        ui.label(format!(
                            "{tags} tag{} checked, no errors",
                            if *tags == 1 { "" } else { "s" }
                        ));
                    }
                    Some(Outcome::TagError { message, position }) => {
                        let at = position
                            .map(|p| format!("at byte {p}: "))
                            .unwrap_or_default();
                        ui.label(RichText::new(format!("{at}{message}")).color(RED));
                        if let Some(p) = *position
                            && ui.small_button("Go to").clicked()
                        {
                            let p = p as usize;
                            self.transform.input.select(p..p + 2);
                        }
                    }
                    Some(Outcome::Failed(m)) => {
                        ui.label(RichText::new(m).color(RED));
                    }
                }
                clicked
            })
            .inner;
        let changed = self.transform.last.as_ref() != Some(&self.transform.key());
        if run_clicked || (self.transform.live && changed && !self.transform.busy) {
            self.transform_run();
        }

        let mut picked: Option<String> = None;
        crate::panes::Pane::right("transform-tags")
            .resizable(true)
            .default_size(300.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                picked = self.tag_list(ui);
            });
        if let Some(name) = picked
            && let Some(info) = oxytalon_transform::info(&name)
        {
            self.transform.input.wrap_in_tag(info);
        }
        crate::panes::Pane::bottom("transform-output")
            .resizable(true)
            .default_size(ui.available_height() * 0.5)
            .show(ui, |ui| {
                ui.label(RichText::new("Output").strong());
                self.transform.output.show(ui);
            });
        crate::panes::rest(ui, "transform-output", true, |ui| {
            ui.label(RichText::new("Input").strong()).on_hover_text(
                "Tags nest and run inside out. Select text and pick a tag (Tags ▾ or the list on the right) to wrap it.",
            );
            self.transform.input.show(ui);
        });
    }

    /// The tag list; returns the tag a click picked.
    fn tag_list(&mut self, ui: &mut egui::Ui) -> Option<String> {
        let t = &mut self.transform;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Tags").strong());
            ui.add(
                egui::TextEdit::singleline(&mut t.filter)
                    .hint_text("filter")
                    .desired_width(crate::panes::z(120.0)),
            );
        });
        egui::ComboBox::from_id_salt("transform-category")
            .selected_text(if t.category.is_empty() {
                "all categories"
            } else {
                &t.category
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut t.category, String::new(), "all categories");
                for c in oxytalon_transform::Category::ALL {
                    ui.selectable_value(&mut t.category, c.name().to_string(), c.name());
                }
            });
        ui.label(
            RichText::new("Click a tag to wrap the input's selection in it.")
                .small()
                .weak(),
        );
        ui.separator();
        let Some(tags) = &t.tags else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("loading tags…").weak());
            });
            return None;
        };
        let mut picked = None;
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                for tag in tags.iter().filter(|x| {
                    (t.category.is_empty() || x.category == t.category)
                        && crate::tags::matches(&x.name, &x.summary, &t.filter)
                }) {
                    ui.horizontal(|ui| {
                        if ui
                            .button(RichText::new(&tag.name).monospace())
                            .on_hover_text(format!(
                                "{}\n\n{}\n→ {}",
                                tag.summary, tag.example, tag.example_output
                            ))
                            .clicked()
                        {
                            picked = Some(tag.name.clone());
                        }
                        ui.label(RichText::new(&tag.summary).small().weak());
                    });
                }
            });
        picked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_are_read_by_line_or_semicolon() {
        let v = parse_vars("user=admin; id = 7\n\nempty=").unwrap();
        assert_eq!(
            v,
            vec![
                ("user".to_string(), b"admin".to_vec()),
                ("id".to_string(), b" 7".to_vec()),
                ("empty".to_string(), Vec::new()),
            ]
        );
        assert!(parse_vars("oops").unwrap_err().contains("oops"));
        assert!(parse_vars("=x").is_err());
    }

    #[test]
    fn the_request_carries_the_options_and_a_bad_seed_is_refused() {
        let mut t = TransformUi::default();
        t.input.set(b"<@hex>a</@hex>".to_vec());
        t.request_mode = true;
        t.vars = "a=b".into();
        t.seed = "42".into();
        let r = t.request().unwrap();
        assert!(r.request && !r.check_only);
        assert_eq!(r.seed, Some(42));
        assert_eq!(r.vars.get("a").map(Vec::as_slice), Some(&b"b"[..]));
        t.seed = "x".into();
        assert!(t.request().is_err());
    }

    #[test]
    fn a_stale_reply_is_dropped_and_errors_keep_their_position() {
        let mut t = TransformUi {
            seq: 2,
            busy: true,
            ..TransformUi::default()
        };
        t.on_reply(
            1,
            pb::ExpandTransformReply {
                output: b"old".to_vec(),
                ..Default::default()
            },
        );
        assert!(t.busy && t.outcome.is_none());
        t.on_reply(
            2,
            pb::ExpandTransformReply {
                error: Some("unknown tag".into()),
                error_position: Some(3),
                error_tag: Some("nope".into()),
                ..Default::default()
            },
        );
        assert!(!t.busy);
        assert_eq!(
            t.outcome,
            Some(Outcome::TagError {
                message: "<@nope>: unknown tag".into(),
                position: Some(3)
            })
        );
        t.seq = 3;
        t.on_reply(
            3,
            pb::ExpandTransformReply {
                output: b"YQ==".to_vec(),
                tags: 1,
                ..Default::default()
            },
        );
        assert_eq!(t.output.bytes(), b"YQ==");
        assert!(matches!(t.outcome, Some(Outcome::Expanded { tags: 1, .. })));
    }
}
