//! Opening a stored request or response in a browser, live (the Render tab
//! is a picture). The daemon makes a link that sends the request, or shows
//! the response, once (`OpenInBrowser`); a linked browser opens it by itself,
//! otherwise the app starts the managed browser with it.

use eframe::egui;
use serde_json::{Value, json};

use super::App;
use crate::editor::MessageAction;

/// The stored message a link is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stored {
    Flow(i64),
    /// A Replay session's draft; its response is that of the last send.
    Replay(i64),
}

/// What the browser gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Open {
    Request,
    /// The request, with the cookies the browser has.
    RequestAsBrowser,
    Response,
    /// Only a link, for a browser of the person's own.
    CopyRequestLink,
    CopyResponseLink,
}

impl Open {
    fn link_only(self) -> bool {
        matches!(self, Open::CopyRequestLink | Open::CopyResponseLink)
    }

    fn is_response(self) -> bool {
        matches!(self, Open::Response | Open::CopyResponseLink)
    }
}

/// The `OpenInBrowser` request.
/// `isolated`: a browser that is open may not be, so a new one is opened.
fn request(of: Stored, open: Open, isolated: bool) -> Value {
    let mut v = json!({
        "what": if open.is_response() { "response" } else { "request" },
        "cookies": if open == Open::RequestAsBrowser { "browser" } else { "request" },
        "link_only": open.link_only(),
        "new_browser": isolated,
    });
    match of {
        Stored::Flow(id) => v["flow"] = id.into(),
        Stored::Replay(id) => v["replay"] = id.to_string().into(),
    }
    v
}

/// The menu's entries; returns the one clicked.
fn entries(ui: &mut egui::Ui, has_response: bool) -> Option<Open> {
    let mut picked = None;
    let mut entry = |ui: &mut egui::Ui, open: Open, label: &str, tip: &str| {
        let can = has_response || !open.is_response();
        if ui
            .add_enabled(can, egui::Button::new(label))
            .on_hover_text(tip)
            .on_disabled_hover_text("There is no response")
            .clicked()
        {
            picked = Some(open);
            ui.close();
        }
    };
    entry(
        ui,
        Open::Request,
        "Send this request",
        "The browser sends it as it is here (method, headers, cookies and body) and shows \
         the answer live",
    );
    entry(
        ui,
        Open::RequestAsBrowser,
        "Send it with the browser's cookies",
        "The same request, as whoever is logged in there",
    );
    entry(
        ui,
        Open::Response,
        "Show this response",
        "The page as it was received. The target gets no request for it, only for what the \
         page loads itself",
    );
    ui.separator();
    let tip = "For a browser of your own that uses this proxy. The link works for ten minutes";
    entry(
        ui,
        Open::CopyRequestLink,
        "Copy link that sends the request",
        tip,
    );
    entry(
        ui,
        Open::CopyResponseLink,
        "Copy link that shows the response",
        tip,
    );
    picked
}

impl App {
    /// The **Open in browser** submenu, while browsers can be opened.
    pub(super) fn browser_menu(&mut self, ui: &mut egui::Ui, of: Stored, has_response: bool) {
        if !self.modules.has_action("browser.open") {
            return;
        }
        let r = ui.menu_button("Open in browser", |ui| entries(ui, has_response));
        if let Some(open) = r.inner.flatten() {
            self.open_stored(of, open);
        }
    }

    /// Replay's **Browser** button: the request shown, or its response.
    pub(super) fn replay_browser_menu(&mut self, ui: &mut egui::Ui, session: i64) {
        if !self.modules.has_action("browser.open") {
            return;
        }
        let of = match self.replay_sends.flow() {
            Some(flow) => Stored::Flow(flow),
            None => Stored::Replay(session),
        };
        let has_response = self.response_shown.is_some();
        let r = ui.menu_button("Browser", |ui| entries(ui, has_response));
        r.response
            .on_hover_text("Open the request or the response shown in a browser, live");
        if let Some(open) = r.inner.flatten() {
            self.open_stored(of, open);
        }
    }

    pub(super) fn open_stored(&mut self, of: Stored, open: Open) {
        // The draft is opened as it is on screen, so it is saved first.
        let mut save = None;
        if let Stored::Replay(id) = of
            && !open.is_response()
            && self.replay_selected == Some(id)
            && self.replay_editor.is_modified()
        {
            self.replay_snapshot();
            save = Some((id, self.replay_editor.bytes().to_vec()));
        }
        let request = request(of, open, self.config.browser_isolated);
        self.backend.open_in_browser(request, save);
    }

    /// The daemon's answer: opened, or a link that is still to be.
    pub(super) fn opened_in_browser(&mut self, v: &Value) {
        for n in v["notes"].as_array().into_iter().flatten() {
            self.log.info(n.as_str().unwrap_or_default().to_string());
        }
        let link = v["link"].as_str().unwrap_or_default().to_string();
        let url = v["url"].as_str().unwrap_or_default();
        if let Some(name) = v["opened"]["name"].as_str() {
            self.log.info(format!("opened {url} in {name}"));
        } else if v["link_only"] == true {
            self.log
                .info(format!("copied a link that opens {url}: {link}"));
            self.hist.copy = Some(link);
        } else {
            self.open_managed_browser_at(Some(link));
        }
    }

    pub(super) fn open_flow_message(&mut self, id: i64, a: MessageAction) {
        let open = match a {
            MessageAction::BrowserResponse => Open::Response,
            _ => Open::Request,
        };
        self.open_stored(Stored::Flow(id), open);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_name_the_message_and_whose_cookies() {
        let v = request(Stored::Flow(7), Open::RequestAsBrowser, true);
        assert_eq!(
            v,
            json!({ "flow": 7, "what": "request", "cookies": "browser", "link_only": false,
                "new_browser": true })
        );
        let v = request(Stored::Replay(3), Open::CopyResponseLink, false);
        assert_eq!(
            v,
            json!({ "replay": "3", "what": "response", "cookies": "request", "link_only": true,
                "new_browser": false })
        );
    }
}
