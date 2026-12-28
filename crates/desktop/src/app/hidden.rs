//! Credentials in what leaves the app are hidden, unless a person asks for
//! them: the switch, and what is said afterwards.

use eframe::egui;
use oxytalon_api::pb;
use serde_json::Value;

/// The switch of an export, or of copying. It is off whenever the app starts.
pub(super) fn switch(ui: &mut egui::Ui, include: &mut bool) -> egui::Response {
    ui.checkbox(include, "Include credentials")
        .on_hover_text("Off: cookies, tokens, passwords and stored secrets are hidden")
}

fn text(credentials: u64, notes: &[String]) -> String {
    let mut s = match credentials {
        0 => String::new(),
        1 => ", 1 credential hidden".into(),
        n => format!(", {n} credentials hidden"),
    };
    for n in notes {
        s.push_str("; ");
        s.push_str(n);
    }
    s
}

/// To put after "Wrote 12 rows": what was hidden, or nothing.
pub(crate) fn said(h: Option<&pb::HiddenCredentials>) -> String {
    h.map_or_else(String::new, |h| text(h.credentials, &h.notes))
}

/// The same from a JSON reply's `hidden`.
pub(crate) fn said_json(reply: &Value) -> String {
    let h = &reply["hidden"];
    let notes: Vec<String> = h["notes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str().map(str::to_string))
        .collect();
    text(h["credentials"].as_u64().unwrap_or(0), &notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn it_says_what_was_hidden() {
        assert_eq!(said_json(&json!({"rows": 2, "hidden": null})), "");
        assert_eq!(
            said_json(&json!({"hidden": {"credentials": 1}})),
            ", 1 credential hidden"
        );
        assert_eq!(
            said_json(&json!({"hidden": {"credentials": 0, "notes": ["look first"]}})),
            "; look first"
        );
    }
}
