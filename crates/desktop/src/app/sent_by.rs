//! What sent a request, beside it in the flow detail: the call stack a
//! linked browser reported and the code around the chosen call. The Browser
//! view shows the calls of a live DOM lead the same way. The daemon
//! finds and lays out the script (`GetRequestCode`); nothing is fetched.

use std::ops::Range;
use std::sync::mpsc::{Receiver, TryRecvError};

use egui::text::LayoutJob;
use egui::{Rect, RichText, TextFormat};
use oxytalon_api::pb;
use oxytalon_model::pause::PauseOn;
use serde_json::{Value, json};

use super::AMBER;
use super::App;
use super::history::short_code;
use super::render_view::RenderEnv;
use crate::client::{Backend, CodeOf};
use crate::syntax::{self, Tok};

/// Where to show the script: its flow in History, or JS Miner. Or where to
/// stop the page next time (a `SetPagePause` request).
#[derive(Debug, Clone, PartialEq)]
pub(super) enum OpenCode {
    Flow(i64),
    JsMiner(i64),
    Pause(Value),
}

/// What the modules that are on allow here.
#[derive(Debug, Clone, Copy)]
pub(super) struct Offers {
    pub js_miner: bool,
    pub pause: bool,
}

impl Offers {
    pub fn of(modules: &crate::modules::Modules) -> Offers {
        Offers {
            js_miner: modules.has_action("jsminer.analyze_flow"),
            pause: modules.has_action("browser.open"),
        }
    }
}

/// The code the daemon answered with.
#[derive(Debug, Clone, Default, PartialEq)]
struct Code {
    flow: Option<i64>,
    /// Some lines of it, empty when it was not found.
    text: String,
    from_line: usize,
    beautified: bool,
    page: bool,
    /// The line of the call: its bytes in `text`, and the call itself.
    mark: Range<usize>,
    at: usize,
    notes: Vec<String>,
}

fn code_of(v: &Value) -> Code {
    let n = |v: &Value| v.as_u64().unwrap_or(0) as usize;
    let text = v["text"].as_str().unwrap_or_default().to_string();
    let within = |i: usize| i.min(text.len());
    Code {
        flow: v["code_flow"].as_i64(),
        from_line: n(&v["from_line"]),
        beautified: v["beautified"] == true,
        page: v["inline"] == true && v["beautified"] != true,
        mark: within(n(&v["mark"]["start"]))..within(n(&v["mark"]["end"])),
        at: within(n(&v["mark"]["at"])),
        notes: v["notes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        text,
    }
}

/// The panel's state: the call chosen, and its code.
#[derive(Default)]
pub(super) struct SentBy {
    /// What and which call `code` is for, and whether as served.
    key: Option<(CodeOf, usize, bool)>,
    frame: usize,
    as_served: bool,
    asked: Option<Receiver<Result<Value, String>>>,
    code: Option<Result<Code, String>>,
    /// Bring the call into view when its code is drawn first, and when it
    /// is drawn in another place (the layout changed).
    scroll: bool,
    drawn_in: Option<egui::Id>,
}

impl SentBy {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        flow: i64,
        source: &pb::RequestSource,
        env: &RenderEnv<'_>,
        open: &mut Option<OpenCode>,
    ) {
        let s = oxytalon_api::convert::request_source_from_pb(source.clone());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(short_code(&s.sent_by())).strong())
                .on_hover_text(s.sent_by());
            if s.redirected {
                ui.label(RichText::new("after a redirect").weak());
            }
            if s.tab > 0 {
                ui.label(RichText::new(format!("tab {}", s.tab)).weak());
            }
            if !s.page.is_empty() {
                ui.label(RichText::new(format!("page {}", s.page)).weak());
            }
        });
        let of = CodeOf::Flow(flow);
        self.calls(ui, of, &s.stack, env.backend, env.offers, open);
    }

    /// The calls to choose from, and the code of the chosen one.
    pub fn calls(
        &mut self,
        ui: &mut egui::Ui,
        of: CodeOf,
        stack: &[oxytalon_model::SourceFrame],
        backend: &Backend,
        offers: Offers,
        open: &mut Option<OpenCode>,
    ) {
        if self.key.is_none_or(|(k, _, _)| k != of) {
            self.frame = 0;
        }
        if offers.pause
            && let Some(call) = stack.get(self.frame)
        {
            pause_buttons(ui, of, call, open);
        }
        // One call has nothing to choose from.
        if stack.len() > 1 {
            let row = ui.text_style_height(&egui::TextStyle::Body) + ui.spacing().item_spacing.y;
            let fits = row * (stack.len() as f32 + 1.0);
            crate::panes::Pane::top("sent-by-stack")
                .resizable(true)
                .default_size(fits.min(ui.available_height() * 0.35))
                .min_size(crate::panes::z(40.0))
                .show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    self.stack(ui, stack);
                });
            crate::panes::rest(ui, "sent-by-stack", true, |ui| {
                self.code(ui, of, backend, offers, open);
            });
        } else {
            self.code(ui, of, backend, offers, open);
        }
    }

    fn stack(&mut self, ui: &mut egui::Ui, stack: &[oxytalon_model::SourceFrame]) {
        let nav = crate::nav::ListNav::begin(ui, 0..stack.len(), Some(self.frame));
        if let Some(i) = nav.pick {
            self.frame = i;
        }
        egui::ScrollArea::vertical()
            .id_salt("sent-by-stack-list")
            .auto_shrink(false)
            .show(ui, |ui| {
                for (i, f) in stack.iter().enumerate() {
                    if let Some(after) = &f.after {
                        ui.label(RichText::new(format!("— {after} —")).weak().small());
                    }
                    let full = f.to_string();
                    let r = ui
                        .selectable_label(self.frame == i, short_code(&full))
                        .on_hover_text(full);
                    nav.row(i, &r);
                    if r.clicked() {
                        self.frame = i;
                    }
                }
            });
    }

    fn code(
        &mut self,
        ui: &mut egui::Ui,
        of: CodeOf,
        backend: &Backend,
        offers: Offers,
        open: &mut Option<OpenCode>,
    ) {
        let key = (of, self.frame, self.as_served);
        if self.key != Some(key) {
            self.key = Some(key);
            self.code = None;
            self.asked = Some(backend.request_code(of, self.frame, self.as_served));
        }
        if let Some(rx) = &self.asked {
            let answer = match rx.try_recv() {
                Ok(r) => Some(r.map(|v| code_of(&v))),
                Err(TryRecvError::Disconnected) => Some(Err("the daemon did not answer".into())),
                Err(TryRecvError::Empty) => None,
            };
            if answer.is_some() {
                self.code = answer;
                self.asked = None;
                self.scroll = true;
            }
        }
        let code = match &self.code {
            None => {
                ui.weak("Looking up the script…");
                return;
            }
            Some(Err(e)) => {
                ui.colored_label(AMBER, e);
                return;
            }
            Some(Ok(c)) => c,
        };
        for n in &code.notes {
            ui.label(RichText::new(n).color(AMBER));
        }
        let mut as_served = self.as_served;
        ui.horizontal_wrapped(|ui| {
            if code.beautified || as_served {
                ui.selectable_value(&mut as_served, false, "Pretty")
                    .on_hover_text("Minified script laid out in lines; only white space differs");
                ui.selectable_value(&mut as_served, true, "As served");
                ui.separator();
            }
            if let Some(id) = code.flow {
                if ui
                    .button(format!("Open flow #{id}"))
                    .on_hover_text("The recorded answer this code is from")
                    .clicked()
                {
                    *open = Some(OpenCode::Flow(id));
                }
                if offers.js_miner && ui.button("Show in JS Miner").clicked() {
                    *open = Some(OpenCode::JsMiner(id));
                }
            }
        });
        if !code.text.is_empty() {
            let here = Some(ui.scope_id());
            self.scroll |= self.drawn_in != here;
            self.drawn_in = here;
            draw_code(ui, code, std::mem::take(&mut self.scroll));
        }
        self.as_served = as_served;
    }
}

/// Stop the page next time at this call, or before this request.
fn pause_buttons(
    ui: &mut egui::Ui,
    of: CodeOf,
    call: &oxytalon_model::SourceFrame,
    open: &mut Option<OpenCode>,
) {
    ui.horizontal_wrapped(|ui| {
        let at = PauseOn::Code {
            url: call.url.clone(),
            line: call.line,
            column: call.column,
        };
        if at.check().is_ok()
            && ui
                .button("Pause here next time")
                .on_hover_text(
                    "The page in the managed browser stands still just before this call, and you can read \
                     the values its code holds there. Choose an older call to see them before they are signed",
                )
                .clicked()
        {
            *open = Some(OpenCode::Pause(json!({ "do": "pause", "at": at })));
        }
        if let CodeOf::Flow(id) = of
            && ui
                .button("Pause before this request")
                .on_hover_text("The next time a page is about to send a request to this address")
                .clicked()
        {
            *open = Some(OpenCode::Pause(json!({ "do": "pause", "flow": id })));
        }
    });
}

/// The lines with their numbers, the call's line shaded and the call marked.
fn draw_code(ui: &mut egui::Ui, code: &Code, scroll: bool) {
    let palette = syntax::palette(ui);
    let ink = crate::text_color::editor(ui);
    let font = crate::fonts::editor(12.0);
    let mut job = LayoutJob::default();
    job.wrap.max_width = f32::INFINITY;
    for (r, tok) in pieces(&code.text, code.page) {
        let color = match (tok, &palette) {
            (Some(t), Some(p)) => p.color(t),
            _ => ink,
        };
        job.append(&code.text[r], 0.0, TextFormat::simple(font.clone(), color));
    }
    let lines = code.text.matches('\n').count();
    let numbers: String = (0..lines)
        .map(|i| format!("{}\n", code.from_line + i))
        .collect();
    let weak = ui.visuals().weak_text_color();
    let accent = ui.visuals().warn_fg_color;
    egui::ScrollArea::both()
        .id_salt("sent-by-code")
        .auto_shrink(false)
        .show(ui, |ui| {
            let shade = ui.painter().add(egui::Shape::Noop);
            ui.horizontal_top(|ui| {
                ui.add(
                    egui::Label::new(RichText::new(numbers).font(font).color(weak))
                        .selectable(false)
                        .extend(),
                );
                let galley = ui.fonts_mut(|f| f.layout_job(job));
                let chars = |i: usize| code.text[..i].chars().count();
                let place = |i: usize| galley.pos_from_cursor(egui::text::CCursor::new(chars(i)));
                let (line, at) = (place(code.mark.start), place(code.at));
                let r = ui.add(egui::Label::new(galley.clone()).selectable(true));
                let to = r.rect.min.to_vec2();
                let line = line.translate(to);
                let full = Rect::from_x_y_ranges(ui.clip_rect().x_range(), line.y_range());
                ui.painter().set(
                    shade,
                    egui::Shape::rect_filled(full, 0.0, accent.gamma_multiply(0.18)),
                );
                let at = at.translate(to);
                ui.painter().line_segment(
                    [at.left_top(), at.left_bottom()],
                    egui::Stroke::new(2.0, accent),
                );
                if scroll {
                    // Room before the call, so its line start shows if it can.
                    let near = Rect::from_min_max(
                        egui::pos2((at.left() - crate::panes::z(240.0)).max(to.x), at.top()),
                        egui::pos2(at.left() + crate::panes::z(120.0), at.bottom()),
                    );
                    ui.scroll_to_rect(near, Some(egui::Align::Center));
                }
            });
        });
}

/// `text` cut where its colour changes.
fn pieces(text: &str, page: bool) -> Vec<(Range<usize>, Option<Tok>)> {
    let mut out = Vec::new();
    let mut at = 0;
    for (r, tok) in syntax::code_spans(text, page) {
        if at < r.start {
            out.push((at..r.start, None));
        }
        at = r.end;
        out.push((r, Some(tok)));
    }
    if at < text.len() {
        out.push((at..text.len(), None));
    }
    out
}

impl App {
    /// Open the script a request was sent by, where the panel asked for.
    pub(super) fn open_code(&mut self, open: Option<OpenCode>) {
        match open {
            Some(OpenCode::Flow(id)) => self.open_in_history(id),
            Some(OpenCode::JsMiner(id)) => self.open_js_flow(id),
            Some(OpenCode::Pause(req)) => self.pause_at(req),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_answer_is_read_and_kept_within_its_text() {
        let c = code_of(&json!({
            "code_flow": 7, "text": "a();\nb();\n", "from_line": 3, "beautified": true,
            "inline": true, "mark": { "line": 4, "start": 5, "end": 9, "at": 5 }, "notes": ["n"],
        }));
        assert_eq!(
            (c.flow, c.from_line, c.mark.clone(), c.at),
            (Some(7), 3, 5..9, 5)
        );
        assert!(c.beautified && !c.page && c.notes == ["n"]);
        let c = code_of(&json!({ "text": "ab", "mark": { "start": 1, "end": 99, "at": 50 } }));
        assert_eq!((c.mark, c.at), (1..2, 2));
        assert_eq!(code_of(&json!({ "notes": [] })), Code::default());
    }

    #[test]
    fn coloured_pieces_make_the_text() {
        let text = "  if (é) { return \"x\"; } // done\n";
        for page in [false, true] {
            let p = pieces(text, page);
            let joined: String = p.iter().map(|(r, _)| &text[r.clone()]).collect();
            assert_eq!(joined, text);
        }
        assert!(pieces(text, false).iter().any(|(_, t)| t.is_some()));
    }
}
