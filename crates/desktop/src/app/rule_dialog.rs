//! The dialog that adds or edits a match-and-replace rule: text in the
//! match's place, or for HTTP rules a transform (decode the match, and with
//! a round trip encode it again on the way out), and a try-out of the rule
//! on a stored flow (`TestMatchReplaceRule`).

use std::sync::mpsc::Receiver;

use egui::RichText;
use oxytalon_api::pb;

use super::together::Choice;
use super::{AMBER, App, GREEN, RED};
use crate::panes::z;

/// HTTP rule parts: wire name and label, in the dialog's order.
const RULE_PARTS: [(&str, &str); 7] = [
    ("start_line", "start line"),
    ("header", "header"),
    ("header_line", "header line"),
    ("head", "head"),
    ("body", "body"),
    ("param_name", "param name"),
    ("param_value", "param value"),
];

/// One rule being added or edited in the Proxy view's dialog. `ws` picks
/// the WebSocket table (no part selector, to_server/to_client only).
pub(super) struct RuleDialog {
    pub(super) ws: bool,
    pub(super) editing: Option<i64>,
    enabled: bool,
    name: String,
    /// 0 request / to_server, 1 response / to_client.
    direction: usize,
    /// HTTP only: an index into [`RULE_PARTS`].
    part: usize,
    header: String,
    regex: bool,
    pattern: String,
    replacement: String,
    filter: String,
    update_cl: bool,
    transform: Transform,
    /// The flow to try the rule on.
    flow: String,
    /// The answer on its way.
    testing: Option<Answer>,
    /// The last answer, and the rule and flow it is for.
    tested: Option<Tested>,
}

type Answer = Receiver<Result<pb::TestMatchReplaceRuleReply, String>>;

struct Tested {
    spec: pb::MatchReplaceRuleSpec,
    flow: String,
    result: Result<pb::TestMatchReplaceRuleReply, String>,
}

/// The transform as typed.
#[derive(Default)]
struct Transform {
    on: bool,
    steps: String,
    group: u32,
    restore: bool,
    back: String,
}

impl RuleDialog {
    pub(super) fn new(ws: bool) -> Self {
        Self {
            ws,
            editing: None,
            enabled: true,
            name: String::new(),
            direction: 0,
            part: 0,
            header: String::new(),
            regex: false,
            pattern: String::new(),
            replacement: String::new(),
            filter: String::new(),
            update_cl: false,
            transform: Transform::default(),
            flow: String::new(),
            testing: None,
            tested: None,
        }
    }

    /// A new rule that matches what was selected in a message editor;
    /// `flow` is the stored flow it can be tried on.
    pub(super) fn for_selection(
        ws: bool,
        response: bool,
        part: &str,
        header: String,
        regex: bool,
        pattern: String,
        flow: Option<i64>,
    ) -> Self {
        let short: String = pattern.chars().take(40).collect();
        Self {
            name: format!("Replace {short}"),
            direction: usize::from(response),
            part: RULE_PARTS.iter().position(|p| p.0 == part).unwrap_or(0),
            header,
            regex,
            pattern,
            flow: flow.map(|f| f.to_string()).unwrap_or_default(),
            ..Self::new(ws)
        }
    }

    /// A new rule filled in from a preset.
    pub(super) fn from_preset(s: &pb::MatchReplaceRuleSpec) -> Self {
        Self {
            editing: None,
            ..Self::from_http(0, s)
        }
    }

    pub(super) fn from_http(id: i64, s: &pb::MatchReplaceRuleSpec) -> Self {
        Self {
            ws: false,
            editing: Some(id),
            enabled: s.enabled,
            name: s.name.clone(),
            direction: usize::from(s.direction == "response"),
            part: match s.part.as_str() {
                "header" => 1,
                "header_line" => 2,
                "head" => 3,
                "body" => 4,
                "param_name" => 5,
                "param_value" => 6,
                _ => 0,
            },
            header: s.header_name.clone().unwrap_or_default(),
            regex: s.regex,
            pattern: s.pattern.clone(),
            replacement: s.replacement.clone(),
            filter: s.filter.clone().unwrap_or_default(),
            update_cl: s.update_content_length,
            transform: s
                .transform
                .as_ref()
                .map_or_else(Transform::default, |t| Transform {
                    on: true,
                    steps: t.steps.join("\n"),
                    group: t.group,
                    restore: t.restore,
                    back: t.back.join("\n"),
                }),
            flow: String::new(),
            testing: None,
            tested: None,
        }
    }

    pub(super) fn from_ws(id: i64, s: &pb::WsMatchReplaceRuleSpec) -> Self {
        Self {
            ws: true,
            editing: Some(id),
            enabled: s.enabled,
            name: s.name.clone(),
            direction: usize::from(s.direction == "to_client"),
            part: 0,
            header: String::new(),
            regex: s.regex,
            pattern: s.pattern.clone(),
            replacement: s.replacement.clone(),
            filter: s.filter.clone().unwrap_or_default(),
            update_cl: false,
            transform: Transform::default(),
            flow: String::new(),
            testing: None,
            tested: None,
        }
    }

    /// The HTTP rule as typed.
    fn http_spec(&self) -> pb::MatchReplaceRuleSpec {
        pb::MatchReplaceRuleSpec {
            enabled: self.enabled,
            name: self.name.trim().to_string(),
            direction: if self.direction == 1 {
                "response"
            } else {
                "request"
            }
            .into(),
            part: RULE_PARTS[self.part].0.into(),
            header_name: (self.part == 1 && !self.header.trim().is_empty())
                .then(|| self.header.trim().to_string()),
            regex: self.regex,
            pattern: self.pattern.clone(),
            replacement: if self.transform.on {
                String::new()
            } else {
                self.replacement.clone()
            },
            filter: (!self.filter.trim().is_empty()).then(|| self.filter.trim().to_string()),
            update_content_length: self.update_cl,
            transform: self.transform.on.then(|| pb::RuleTransform {
                steps: lines(&self.transform.steps),
                group: self.transform.group,
                restore: self.transform.restore,
                back: if self.transform.restore {
                    lines(&self.transform.back)
                } else {
                    Vec::new()
                },
            }),
        }
    }

    /// Whether it can be saved.
    fn complete(&self) -> bool {
        // An empty match is only for adding a header line.
        let matches = !self.pattern.is_empty()
            || (!self.ws && self.part == 2 && self.replacement.contains(':'));
        !self.name.trim().is_empty()
            && matches
            && (self.ws || !self.transform.on || !lines(&self.transform.steps).is_empty())
    }
}

/// The steps typed, one per line.
fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// What a rule puts in its match's place, for the table.
pub(super) fn replace_text(s: &pb::MatchReplaceRuleSpec) -> String {
    let Some(t) = &s.transform else {
        return s.replacement.clone();
    };
    let mut out = t.steps.join(" > ");
    if t.group > 0 {
        out.push_str(&format!(" (group {})", t.group));
    }
    if t.restore {
        out.push_str(" ⟲");
    }
    out
}

/// One line on a rule.
pub(super) fn summary(s: &pb::MatchReplaceRuleSpec) -> String {
    let what = match &s.transform {
        None => format!("{:?}", s.replacement),
        Some(t) if t.restore => format!(
            "{}, encoded again on the way out",
            replace_text(s).trim_end_matches(" ⟲")
        ),
        Some(_) => replace_text(s),
    };
    format!("{} {} {} -> {what}", s.direction, s.part, s.pattern)
}

impl RuleDialog {
    /// Take the answer to the last test, once it is here.
    fn poll(&mut self) {
        let Some(rx) = &self.testing else { return };
        let result = match rx.try_recv() {
            Ok(r) => r,
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(_) => Err("the test was cut off".into()),
        };
        self.testing = None;
        if let Some(t) = &mut self.tested {
            t.result = result;
        }
    }
}

fn transform_ui(ui: &mut egui::Ui, d: &mut RuleDialog) {
    let t = &mut d.transform;
    let steps = |ui: &mut egui::Ui, text: &mut String, hint: &str| {
        ui.add(
            egui::TextEdit::multiline(text)
                .desired_rows(2)
                .desired_width(z(320.0))
                .font(crate::fonts::code(13.0))
                .hint_text(hint),
        );
        ui.menu_button("Add ▾", |ui| {
            for c in crate::tags::by_category() {
                ui.menu_button(c.0, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(z(320.0))
                        .show(ui, |ui| {
                            for info in c.1.iter().filter(|i| usable(i)) {
                                if ui.button(info.name).on_hover_text(info.summary).clicked() {
                                    if !text.is_empty() && !text.ends_with('\n') {
                                        text.push('\n');
                                    }
                                    text.push_str(&step(info));
                                    ui.close();
                                }
                            }
                        });
                });
            }
        });
    };
    ui.horizontal(|ui| {
        ui.label("Steps");
        steps(
            ui,
            &mut t.steps,
            "one per line, in order: d_url, d_base64, workflow(name)",
        );
    });
    if d.regex {
        ui.horizontal(|ui| {
            ui.label("Capture group");
            ui.add(egui::DragValue::new(&mut t.group).range(0..=99));
            ui.label(RichText::new("0 is the whole match").weak());
        });
    } else {
        t.group = 0;
    }
    ui.checkbox(
        &mut t.restore,
        "Decode for Intercept, encode again on the way out",
    )
    .on_hover_text(
        "The rules after this one, extensions and Intercept work on the plain text, \
         inside tags that encode it. What nobody changes goes out with the bytes it \
         came with.",
    );
    if t.restore {
        ui.horizontal(|ui| {
            ui.label("Encode with");
            steps(ui, &mut t.back, "empty: the opposite of the steps above");
        });
    }
}

/// Tags that turn one value into another (not generators or variables).
fn usable(t: &oxytalon_transform::TagInfo) -> bool {
    t.form == oxytalon_transform::Form::Wrap
        && t.category != oxytalon_transform::Category::Variables
        && t.name != "raw"
}

/// A step for a tag, its required arguments as their names.
fn step(t: &oxytalon_transform::TagInfo) -> String {
    let (open, _) = crate::tags::parts(t);
    String::from_utf8_lossy(&open)
        .trim_start_matches("<@")
        .trim_end_matches('>')
        .into()
}

/// The test row; returns whether to run the test.
fn test_ui(ui: &mut egui::Ui, d: &mut RuleDialog, selected: Option<i64>) -> bool {
    ui.separator();
    let mut run = false;
    ui.horizontal(|ui| {
        ui.label("Try it on flow");
        ui.add(
            egui::TextEdit::singleline(&mut d.flow)
                .desired_width(z(80.0))
                .hint_text("id"),
        );
        if let Some(id) = selected
            && ui.button(format!("Use #{id}")).clicked()
        {
            d.flow = id.to_string();
        }
        let flow = d.flow.trim().trim_start_matches('#').parse::<i64>().is_ok();
        let ok = flow && d.testing.is_none() && (!d.pattern.is_empty() || d.part == 2);
        run = ui.add_enabled(ok, egui::Button::new("Test")).clicked();
        if d.testing.is_some() {
            ui.spinner();
        }
    });
    if d.testing.is_some() {
        return run;
    }
    let Some(t) = &d.tested else { return run };
    if t.spec != d.http_spec() || t.flow != d.flow {
        ui.label(RichText::new("The rule changed since the last test.").weak());
        return run;
    }
    match &t.result {
        Err(e) => {
            ui.colored_label(RED, e);
        }
        Ok(r) => {
            let (color, line) = verdict(r);
            ui.colored_label(color, line);
            for n in &r.notes {
                ui.label(RichText::new(n).weak());
            }
            if r.changed {
                let mut text = shown(r);
                egui::ScrollArea::both()
                    .id_salt("rule-test")
                    .max_height(z(200.0))
                    .max_width(z(520.0))
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut text)
                                .font(crate::fonts::code(12.0))
                                .desired_width(f32::INFINITY)
                                .interactive(true),
                        );
                    });
            }
        }
    }
    run
}

/// The message after the rule, as much as the dialog shows.
fn shown(r: &pb::TestMatchReplaceRuleReply) -> String {
    const MAX: usize = 16 * 1024;
    let all = [r.head.as_slice(), &r.body].concat();
    let mut text = String::from_utf8_lossy(&all[..all.len().min(MAX)]).into_owned();
    if all.len() > MAX {
        text.push_str(&format!("\n… ({} bytes in all)", all.len()));
    }
    text
}

fn verdict(r: &pb::TestMatchReplaceRuleReply) -> (egui::Color32, String) {
    match (r.changed, r.decoded, r.encodes_the_same) {
        (false, ..) => (AMBER, "The rule changes nothing in this flow.".into()),
        (true, 0, _) => (GREEN, "The message after the rule:".into()),
        (true, n, Some(true)) => (
            GREEN,
            format!("{n} decoded; encoding again gives the same bytes."),
        ),
        (true, n, Some(false)) => (
            AMBER,
            format!("{n} decoded; an edited value will be encoded a little differently."),
        ),
        (true, n, None) => (RED, format!("{n} decoded, but it cannot be encoded again.")),
    }
}

impl App {
    pub(super) fn rule_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.rule_dialog.take() else {
            return;
        };
        let mut open = true;
        let title = if d.editing.is_some() {
            "Edit match-and-replace rule"
        } else {
            "Add a match-and-replace rule"
        };
        let mut save = false;
        let mut cancel = false;
        let mut test = false;
        let selected = self.selected_flow;
        let newer = d.editing.and_then(|id| {
            let kind = if d.ws { "ws_rule" } else { "rule" };
            self.newer_than_dialog(format!("{kind}:{id}"), "this rule")
        });
        let mut choice = None;
        d.poll();
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.add_space(z(4.0));
                ui.checkbox(&mut d.enabled, "Enabled");
                ui.horizontal(|ui| {
                    ui.label("Name");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.name)
                            .desired_width(z(240.0))
                            .hint_text("comment for the table"),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("Direction");
                    let choices: [&str; 2] = if d.ws {
                        ["to server", "to client"]
                    } else {
                        ["request", "response"]
                    };
                    for (i, c) in choices.iter().enumerate() {
                        ui.radio_value(&mut d.direction, i, *c);
                    }
                });
                if !d.ws {
                    ui.horizontal(|ui| {
                        ui.label("Where");
                        for (i, (_, c)) in RULE_PARTS.iter().enumerate() {
                            // Parameter parts are request-only.
                            if i >= 5 && d.direction == 1 {
                                continue;
                            }
                            ui.radio_value(&mut d.part, i, *c);
                        }
                    });
                    if d.direction == 1 && d.part >= 5 {
                        d.part = 0;
                    }
                    if d.part >= 5 {
                        ui.label(
                            RichText::new(
                                "Each query and form parameter, matched decoded and \
                                 encoded again; a name replaced by nothing removes it.",
                            )
                            .weak(),
                        );
                    }
                    if d.part == 1 {
                        ui.horizontal(|ui| {
                            ui.label("Header name");
                            ui.add(
                                egui::TextEdit::singleline(&mut d.header)
                                    .desired_width(z(160.0))
                                    .hint_text("User-Agent"),
                            );
                        });
                    }
                }
                ui.horizontal(|ui| {
                    ui.label("Type");
                    ui.radio_value(&mut d.regex, false, "Literal");
                    ui.radio_value(&mut d.regex, true, "Regex");
                });
                ui.horizontal(|ui| {
                    ui.label("Match");
                    let mut edit = egui::TextEdit::singleline(&mut d.pattern)
                        .desired_width(z(320.0))
                        .font(crate::fonts::code(13.0));
                    if !d.ws && d.part == 2 {
                        edit = edit.hint_text("empty: add Replace as a header when absent");
                    }
                    ui.add(edit);
                });
                if !d.ws {
                    ui.horizontal(|ui| {
                        ui.label("Replace with");
                        ui.radio_value(&mut d.transform.on, false, "Text");
                        ui.radio_value(&mut d.transform.on, true, "Transform")
                            .on_hover_text("Decode or encode the match itself");
                    });
                }
                if !d.ws && d.transform.on {
                    transform_ui(ui, &mut d);
                } else {
                    ui.horizontal(|ui| {
                        ui.label("Replace");
                        ui.add(
                            egui::TextEdit::singleline(&mut d.replacement)
                                .desired_width(z(320.0))
                                .font(crate::fonts::code(13.0)),
                        );
                    });
                }
                ui.horizontal(|ui| {
                    ui.label("Filter");
                    ui.add(
                        egui::TextEdit::singleline(&mut d.filter)
                            .desired_width(z(320.0))
                            .hint_text(if d.ws {
                                "flow query over the handshake; empty = all"
                            } else {
                                "flow query; empty = all"
                            }),
                    );
                });
                if !d.ws && d.part == 4 {
                    ui.checkbox(&mut d.update_cl, "update Content-Length after a change");
                }
                if !d.ws {
                    test = test_ui(ui, &mut d, selected);
                }
                ui.separator();
                if let Some(n) = &newer {
                    choice = n.show(ui);
                }
                ui.horizontal(|ui| {
                    let ok = d.complete() && newer.is_none();
                    if ui
                        .add_enabled(ok, egui::Button::new(RichText::new("Save").strong()))
                        .clicked()
                    {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if test && let Ok(flow) = d.flow.trim().trim_start_matches('#').parse() {
            let spec = d.http_spec();
            d.testing = Some(self.backend.test_rule(spec.clone(), flow));
            d.tested = Some(Tested {
                spec,
                flow: d.flow.clone(),
                result: Err(String::new()),
            });
        }
        if let (Some(n), Some(c)) = (&newer, choice) {
            self.choose(n, c);
            open = c == Choice::Mine;
        }
        if cancel || save {
            open = false;
        }
        if save {
            let filter = (!d.filter.trim().is_empty()).then(|| d.filter.trim().to_string());
            if d.ws {
                let spec = pb::WsMatchReplaceRuleSpec {
                    enabled: d.enabled,
                    name: d.name.trim().to_string(),
                    direction: if d.direction == 1 {
                        "to_client"
                    } else {
                        "to_server"
                    }
                    .into(),
                    regex: d.regex,
                    pattern: d.pattern.clone(),
                    replacement: d.replacement.clone(),
                    filter,
                };
                match d.editing {
                    Some(id) => self.backend.update_ws_rule(id, spec),
                    None => self.backend.add_ws_rule(spec),
                }
            } else {
                let spec = d.http_spec();
                match d.editing {
                    Some(id) => self.backend.update_rule(id, spec),
                    None => self.backend.add_rule(spec),
                }
            }
        }
        self.rule_dialog = open.then_some(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed() -> RuleDialog {
        let mut d = RuleDialog::new(false);
        d.name = "decode".into();
        d.part = 6;
        d.regex = true;
        d.pattern = "^eyJ".into();
        d.transform = Transform {
            on: true,
            steps: " d_url \n\nd_base64\n".into(),
            group: 0,
            restore: true,
            back: String::new(),
        };
        d
    }

    #[test]
    fn a_transform_survives_the_dialog() {
        let spec = typed().http_spec();
        let t = spec.transform.clone().unwrap();
        assert_eq!(t.steps, ["d_url", "d_base64"]);
        assert!(t.restore && t.back.is_empty());
        assert_eq!(RuleDialog::from_http(3, &spec).http_spec(), spec);
        assert_eq!(replace_text(&spec), "d_url > d_base64 ⟲");
        assert!(summary(&spec).ends_with("encoded again on the way out"));
    }

    #[test]
    fn the_text_typed_before_is_not_sent_with_a_transform() {
        let mut d = typed();
        d.replacement = "left over".into();
        assert_eq!(d.http_spec().replacement, "");
        d.transform.on = false;
        let spec = d.http_spec();
        assert_eq!(
            (spec.replacement.as_str(), spec.transform),
            ("left over", None)
        );
    }

    #[test]
    fn a_transform_needs_steps_to_be_saved() {
        let mut d = typed();
        assert!(d.complete());
        d.transform.steps = " \n".into();
        assert!(!d.complete());
    }

    #[test]
    fn every_step_the_menu_adds_is_one_the_chain_knows() {
        for (_, tags) in crate::tags::by_category() {
            for t in tags.iter().filter(|t| usable(t)) {
                let s = step(t);
                oxytalon_transform::Chain::parse(std::slice::from_ref(&s))
                    .unwrap_or_else(|e| panic!("{s}: {e}"));
            }
        }
    }
}
