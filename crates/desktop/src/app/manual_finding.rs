//! The form for a finding written by hand: from a flow (with the text
//! selected in it as evidence), or to change one recorded that way.
//! The daemon looks up where the evidence is and stores it.

use std::sync::mpsc::{Receiver, TryRecvError};

use eframe::egui::{self, RichText};
use oxytalon_api::pb;
use serde_json::{Value, json};

use super::together::Choice;
use super::{App, RED, View, findings, verification};
use crate::client::FindingsCall;

const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];
const TIERS: [(&str, &str); 3] = [
    ("confirmed", "You saw it work"),
    ("likely", "It points that way, but you did not prove it"),
    ("tentative", "Worth a look; listed apart in the report"),
];

/// What the form's fields hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Fields {
    title: String,
    severity: String,
    tier: String,
    param: String,
    description: String,
    evidence: String,
    /// One step per line.
    steps: String,
    remediation: String,
    cwe: String,
    /// One link per line.
    references: String,
}

pub(super) struct Form {
    /// The finding being changed, else a new one.
    pub(super) id: Option<i64>,
    /// The flow a new finding is about.
    flow: i64,
    now: Fields,
    /// The fields as the finding has them: only what differs is sent.
    was: Fields,
    /// The steps of the finding being changed, on their way.
    steps_rx: Option<Receiver<Result<Value, String>>>,
    saving: Option<Receiver<Result<pb::Finding, String>>>,
    error: Option<String>,
    /// The title field gets the cursor once.
    focus: bool,
}

fn lines(s: &str) -> Vec<&str> {
    s.lines().map(str::trim).filter(|l| !l.is_empty()).collect()
}

fn cwe(s: &str) -> Result<u32, String> {
    let s = s.trim();
    let s = match s.get(..4) {
        Some(p) if p.eq_ignore_ascii_case("cwe-") => &s[4..],
        _ => s,
    };
    if s.is_empty() {
        return Ok(0);
    }
    s.parse()
        .map_err(|_| format!("{s:?} is no CWE number, such as 639"))
}

impl Form {
    fn new(flow: i64, evidence: Option<&[u8]>) -> Self {
        Self {
            id: None,
            flow,
            now: Fields {
                severity: "medium".into(),
                tier: "confirmed".into(),
                evidence: evidence
                    .and_then(|e| std::str::from_utf8(e).ok())
                    .unwrap_or_default()
                    .to_string(),
                ..Default::default()
            },
            was: Fields::default(),
            steps_rx: None,
            saving: None,
            error: None,
            focus: true,
        }
    }

    fn edit(f: &pb::Finding) -> Self {
        let was = Fields {
            title: f.title.clone(),
            severity: f.severity.clone(),
            tier: f.tier.clone(),
            param: f.param.clone().unwrap_or_default(),
            description: f.description.clone(),
            evidence: f
                .evidence
                .as_ref()
                .map(|e| e.excerpt.clone())
                .unwrap_or_default(),
            steps: String::new(),
            remediation: f.remediation.clone(),
            cwe: f.cwe.map(|c| c.to_string()).unwrap_or_default(),
            references: f.references.join("\n"),
        };
        Self {
            id: Some(f.id),
            now: was.clone(),
            was,
            ..Self::new(f.first_flow_id.unwrap_or(0), None)
        }
    }

    /// What to send: every field of a new finding, only the changed ones
    /// of an existing one.
    fn request(&self) -> Result<Value, String> {
        let (n, w) = (&self.now, &self.was);
        if n.title.trim().is_empty() {
            return Err("Give the finding a title.".into());
        }
        let mut m = match self.id {
            Some(id) => json!({ "id": id }),
            None => json!({ "flow": self.flow, "param": n.param.trim() }),
        };
        for (k, now, was) in [
            ("title", &n.title, &w.title),
            ("severity", &n.severity, &w.severity),
            ("tier", &n.tier, &w.tier),
            ("description", &n.description, &w.description),
            ("remediation", &n.remediation, &w.remediation),
            ("evidence", &n.evidence, &w.evidence),
        ] {
            if now != was {
                m[k] = json!(now);
            }
        }
        for (k, now, was) in [
            ("steps", &n.steps, &w.steps),
            ("references", &n.references, &w.references),
        ] {
            if now != was {
                m[k] = json!(lines(now));
            }
        }
        if n.cwe != w.cwe {
            m["cwe"] = json!(cwe(&n.cwe)?);
        }
        Ok(m)
    }

    fn steps_came(&mut self, steps: &[String]) {
        let steps = steps.join("\n");
        if self.now.steps == self.was.steps {
            self.now.steps.clone_from(&steps);
        }
        self.was.steps = steps;
    }
}

/// An answer that came, or that never will.
fn came<T>(rx: &mut Option<Receiver<Result<T, String>>>) -> Option<Result<T, String>> {
    let r = match rx.as_ref()?.try_recv() {
        Ok(r) => r,
        Err(TryRecvError::Empty) => return None,
        Err(TryRecvError::Disconnected) => Err("the call ended without an answer".into()),
    };
    *rx = None;
    Some(r)
}

impl App {
    /// Open the form for a new finding about `flow`; `evidence` is what was
    /// selected in it.
    pub(super) fn record_finding_form(&mut self, flow: i64, evidence: Option<&[u8]>) {
        self.manual = Some(Form::new(flow, evidence));
    }

    /// Open the form to change a finding recorded by hand.
    pub(super) fn edit_finding_form(&mut self, f: &pb::Finding) {
        let mut form = Form::edit(f);
        form.steps_rx = Some(
            self.backend
                .findings_json(FindingsCall::Proof, json!({ "finding_id": f.id })),
        );
        self.manual = Some(form);
    }

    pub(super) fn manual_finding_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.manual.take() else {
            return;
        };
        match came(&mut d.steps_rx) {
            Some(Ok(v)) => d.steps_came(&verification::steps_of(&v)),
            // Untouched steps are not sent, so nothing is lost.
            Some(Err(e)) => d.error = Some(format!("the steps could not be read: {e}")),
            None => {}
        }
        match came(&mut d.saving) {
            Some(Ok(f)) => {
                self.log.info(format!(
                    "finding #{} {}",
                    f.id,
                    if d.id.is_some() {
                        "changed"
                    } else {
                        "recorded"
                    }
                ));
                self.view = View::Findings;
                self.findings_select(f.id);
                self.findings_reload();
                return;
            }
            Some(Err(e)) => d.error = Some(e),
            None => {}
        }
        let mut keep = true;
        let mut save = false;
        let newer =
            d.id.and_then(|id| self.newer_than_dialog(format!("finding:{id}"), "this finding"));
        let mut choice = None;
        let modal = egui::Modal::new(egui::Id::unique("manual-finding")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(660.0));
            ui.heading(match d.id {
                Some(id) => format!("Change finding #{id}"),
                None => format!("Record a finding from flow #{}", d.flow),
            });
            if let Some(n) = &newer {
                choice = n.show(ui);
            }
            egui::ScrollArea::vertical()
                .max_height((ctx.content_rect().height() - crate::panes::z(170.0)).max(160.0))
                .show(ui, |ui| form(ui, &mut d));
            if let Some(e) = &d.error {
                ui.label(RichText::new(e).color(RED));
            }
            ui.add_space(crate::panes::z(4.0));
            ui.horizontal(|ui| {
                let busy = d.saving.is_some() || d.steps_rx.is_some();
                let label = if d.id.is_some() {
                    "Save"
                } else {
                    "Record finding"
                };
                save = ui
                    .add_enabled(!busy && newer.is_none(), egui::Button::new(label))
                    .clicked();
                if ui.button("Cancel").clicked() {
                    keep = false;
                }
                if busy {
                    ui.spinner();
                }
            });
        });
        // A click beside the form must not lose what was written.
        // (Esc is read first: `should_close` takes the key.)
        let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        if modal.should_close() && (d.now == d.was || esc) {
            keep = false;
        }
        if save {
            match d.request() {
                Ok(r) => {
                    d.error = None;
                    d.saving = Some(self.backend.save_finding(d.id.is_some(), r));
                }
                Err(e) => d.error = Some(e),
            }
        }
        if let (Some(n), Some(c)) = (&newer, choice) {
            self.choose(n, c);
            keep = c == Choice::Mine;
        }
        if keep {
            self.manual = Some(d);
        }
    }
}

fn form(ui: &mut egui::Ui, d: &mut Form) {
    let wide = crate::panes::z(560.0);
    let new = d.id.is_none();
    let focus = std::mem::take(&mut d.focus);
    let f = &mut d.now;
    egui::Grid::new("manual-finding-form")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            ui.label("Title");
            let r = ui.add(
                egui::TextEdit::singleline(&mut f.title)
                    .hint_text("Order lookup shows other customers' orders")
                    .desired_width(wide),
            );
            if focus {
                r.request_focus();
            }
            ui.end_row();
            ui.label("Severity");
            ui.horizontal(|ui| {
                for s in SEVERITIES {
                    ui.radio_value(
                        &mut f.severity,
                        s.to_string(),
                        RichText::new(s).color(findings::severity_color(s)),
                    );
                }
            });
            ui.end_row();
            ui.label("How sure");
            ui.horizontal(|ui| {
                for (t, why) in TIERS {
                    ui.radio_value(&mut f.tier, t.to_string(), t)
                        .on_hover_text(why);
                }
            });
            ui.end_row();
            if new {
                ui.label("Parameter");
                ui.add(
                    egui::TextEdit::singleline(&mut f.param)
                        .hint_text("the parameter, header or cookie it is in (optional)")
                        .desired_width(wide),
                );
                ui.end_row();
            }
            let long = |ui: &mut egui::Ui, label: &str, text: &mut String, rows, hint: &str| {
                ui.label(label);
                ui.add(
                    egui::TextEdit::multiline(text)
                        .hint_text(hint.to_string())
                        .desired_rows(rows)
                        .desired_width(wide),
                );
                ui.end_row();
            };
            long(
                ui,
                "Description",
                &mut f.description,
                4,
                "What is wrong and why it matters",
            );
            long(
                ui,
                "Evidence",
                &mut f.evidence,
                2,
                "The text of the flow that shows it: select it before you open this form",
            );
            long(
                ui,
                "Steps",
                &mut f.steps,
                3,
                "How to reproduce it, one step per line",
            );
            long(ui, "Remediation", &mut f.remediation, 2, "How to fix it");
            ui.label("CWE");
            ui.add(
                egui::TextEdit::singleline(&mut f.cwe)
                    .hint_text("639")
                    .desired_width(crate::panes::z(80.0)),
            );
            ui.end_row();
            long(
                ui,
                "References",
                &mut f.references,
                2,
                "Links, one per line",
            );
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_finding_sends_what_was_filled_in() {
        let mut d = Form::new(7, Some(b"\"owner\":\"bob\""));
        assert!(d.request().is_err(), "no title");
        d.now.title = "Shows others' orders".into();
        d.now.steps = "Log in as alice\n\n Open order 2 ".into();
        d.now.cwe = "CWE-639".into();
        let r = d.request().unwrap();
        assert_eq!(r["flow"], 7);
        assert_eq!(r["severity"], "medium");
        assert_eq!(r["tier"], "confirmed");
        assert_eq!(r["evidence"], "\"owner\":\"bob\"");
        assert_eq!(r["steps"], json!(["Log in as alice", "Open order 2"]));
        assert_eq!(r["cwe"], 639);
        assert!(r.get("remediation").is_none());
        d.now.cwe = "idor".into();
        assert!(d.request().is_err());
        // Bytes that are no text are no evidence to type over.
        assert_eq!(Form::new(7, Some(&[0xff, 0xfe])).now.evidence, "");
    }

    #[test]
    fn an_edit_sends_only_what_changed() {
        let f = pb::Finding {
            id: 3,
            title: "Old".into(),
            severity: "low".into(),
            tier: "likely".into(),
            cwe: Some(200),
            references: vec!["https://example.com/a".into()],
            ..Default::default()
        };
        let mut d = Form::edit(&f);
        assert_eq!(d.request().unwrap(), json!({ "id": 3 }));
        d.steps_came(&["One".into(), "Two".into()]);
        assert_eq!(d.now.steps, "One\nTwo");
        assert_eq!(d.request().unwrap(), json!({ "id": 3 }));
        d.now.severity = "high".into();
        d.now.cwe.clear();
        d.now.references.clear();
        assert_eq!(
            d.request().unwrap(),
            json!({ "id": 3, "severity": "high", "cwe": 0, "references": [] })
        );
        // Steps typed before the stored ones came are kept.
        let mut d = Form::edit(&f);
        d.now.steps = "Mine".into();
        d.steps_came(&["One".into()]);
        assert_eq!(d.request().unwrap()["steps"], json!(["Mine"]));
    }
}
