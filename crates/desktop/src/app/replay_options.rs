//! The Replay view's request options: a menu next to Send, per session,
//! with the project defaults behind it (Burp Repeater's tab settings).

use egui::RichText;
use oxytalon_api::pb;

use super::App;

/// Streaming response timeouts offered, in milliseconds (0: off).
const STREAM_TIMEOUTS: [u32; 7] = [0, 1_000, 2_000, 5_000, 10_000, 30_000, 60_000];

const REDIRECTS: [(&str, &str, &str); 3] = [
    ("never", "Never", "Show the redirect response itself"),
    (
        "on_site",
        "On-site only",
        "Follow redirects to the same host name (any scheme or port)",
    ),
    (
        "in_scope",
        "In-scope only",
        "Follow redirects to any host the scope allows; out-of-scope ones stop the chain",
    ),
];

fn timeout_label(ms: u32) -> String {
    match ms {
        0 => "Off".into(),
        ms if ms % 1000 == 0 => format!("{} s", ms / 1000),
        ms => format!("{ms} ms"),
    }
}

fn follow_key(s: &pb::ReplaySettings) -> &str {
    if s.follow_redirects.is_empty() {
        "never"
    } else {
        &s.follow_redirects
    }
}

impl App {
    /// The options the selected session sends with: its own, or the
    /// project defaults.
    pub(super) fn replay_options(&self) -> pb::ReplaySettings {
        self.replay
            .as_ref()
            .and_then(|r| r.session.as_ref())
            .and_then(|s| s.settings.clone())
            .unwrap_or_else(|| self.replay_defaults.clone())
    }

    pub(super) fn replay_options_menu(&mut self, ui: &mut egui::Ui, s: &pb::ReplaySession) {
        let own = s.settings.is_some();
        let before = self.replay_options();
        let mut o = before.clone();
        let mut restore = false;
        let mut save_defaults = false;
        let title = if own {
            "⚙ Options •"
        } else {
            "⚙ Options"
        };
        let summary = options_summary(&o);
        // Stays open while options are toggled; a click outside closes it.
        let config = egui::containers::menu::MenuConfig::new()
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
        let (button, _) = egui::containers::menu::MenuButton::new(title)
            .config(config)
            .ui(ui, |ui| {
            ui.label(RichText::new("Replay options for this session").strong());
            ui.label(
                RichText::new(if own {
                    "This session has its own options."
                } else {
                    "This session follows the project defaults."
                })
                .weak(),
            );
            if ui
                .add_enabled(own, egui::Button::new("Restore project defaults"))
                .on_hover_text("Drop this session's own options and follow the project defaults")
                .on_disabled_hover_text("This session already follows the project defaults")
                .clicked()
            {
                restore = true;
                ui.close();
            }
            if ui
                .add_enabled(o != self.replay_defaults, egui::Button::new("Save as project defaults"))
                .on_hover_text(
                    "Make these the defaults: sessions without their own options (and new ones) send with them",
                )
                .on_disabled_hover_text("These are the project defaults")
                .clicked()
            {
                save_defaults = true;
                ui.close();
            }
            ui.separator();
            ui.checkbox(&mut o.update_content_length, "Update Content-Length")
                .on_hover_text("Rewrite the value of each Content-Length header to the body length before sending. No header is added.");
            ui.checkbox(&mut o.unpack_compressed, "Unpack compressed responses")
                .on_hover_text("Show responses with chunked framing and gzip, deflate, br or zstd undone. The flow keeps the bytes as received.");
            let follow = follow_key(&o).to_string();
            let label = REDIRECTS
                .iter()
                .find(|r| r.0 == follow)
                .map_or("Never", |r| r.1);
            ui.menu_button(format!("Follow redirections: {label}"), |ui| {
                for (key, label, help) in REDIRECTS {
                    if ui
                        .radio(follow == key, label)
                        .on_hover_text(help)
                        .clicked()
                    {
                        o.follow_redirects = key.into();
                        ui.close();
                    }
                }
                ui.label(
                    RichText::new("Each hop is scope-checked, recorded as a flow and audited; at most 10.")
                        .weak()
                        .small(),
                );
            })
            .response
            .on_hover_text("Send the request a redirect points to, and show the last response");
            let following = follow != "never";
            ui.add_enabled(
                following,
                egui::Checkbox::new(&mut o.redirect_cookies, "Process cookies in redirections"),
            )
            .on_hover_text("Send the cookies each redirect response sets on the hops they apply to (domain, path and Secure respected)");
            ui.add_enabled(
                following,
                egui::Checkbox::new(
                    &mut o.enforce_protocol,
                    "Enforce protocol choice on cross-domain redirections",
                ),
            )
            .on_hover_text("Keep this session's HTTP version on a redirect to another host; off, such a hop goes over HTTP/1.1");
            ui.checkbox(&mut o.normalize_line_endings, "Normalize HTTP/1 line endings")
                .on_hover_text("End every line of the request head with CRLF (bare LF becomes CRLF). The body is left alone. Off: the head is sent byte for byte.");
            ui.checkbox(&mut o.http1_reuse, "Enable HTTP/1 connection reuse")
                .on_hover_text("Keep HTTP/1.1 keep-alive connections open and send the next request on them. Each request is still scope-checked.");
            ui.checkbox(&mut o.http2_reuse, "Enable HTTP/2 connection reuse")
                .on_hover_text("Keep HTTP/2 connections open and send the next request on them as a new stream. Each request is still scope-checked.");
            ui.checkbox(&mut o.strip_http2_connection, "Strip Connection header over HTTP/2")
                .on_hover_text("Drop Connection, the headers it names, Keep-Alive, Proxy-Connection, Transfer-Encoding, Upgrade, and TE other than trailers. HTTP/2 forbids them: with this off, a request carrying one is not sent.");
            ui.checkbox(&mut o.http2_alpn_override, "Allow HTTP/2 ALPN override")
                .on_hover_text("Send HTTP/2 even when TLS did not negotiate h2");
            ui.menu_button(
                format!("Streaming response timeout: {}", timeout_label(o.stream_timeout_ms)),
                |ui| {
                    for ms in STREAM_TIMEOUTS {
                        if ui
                            .radio(o.stream_timeout_ms == ms, timeout_label(ms))
                            .clicked()
                        {
                            o.stream_timeout_ms = ms;
                            ui.close();
                        }
                    }
                },
            )
            .response
            .on_hover_text("Stop reading a response body this long after its head arrived and show what came (for event streams and long polls). Off: read until the body ends or the send times out.");
            });
        button.on_hover_text(summary);
        if restore {
            self.backend.set_replay_options(s.id, None);
        } else if save_defaults {
            self.backend.set_replay_defaults(o);
        } else if o != before {
            // Show the change at once; the reply confirms it.
            if let Some(cur) = self.replay.as_mut().and_then(|r| r.session.as_mut()) {
                cur.settings = Some(o.clone());
            }
            self.backend.set_replay_options(s.id, Some(o));
        }
    }
}

/// The options that differ from sending byte for byte, for the hover text.
fn options_summary(o: &pb::ReplaySettings) -> String {
    let mut on = Vec::new();
    if o.update_content_length {
        on.push("update Content-Length".to_string());
    }
    if follow_key(o) != "never" {
        on.push(format!(
            "follow redirects ({})",
            follow_key(o).replace('_', "-")
        ));
    }
    if o.normalize_line_endings {
        on.push("normalize line endings".into());
    }
    if o.http1_reuse || o.http2_reuse {
        on.push("reuse connections".into());
    }
    if o.stream_timeout_ms > 0 {
        on.push(format!(
            "stream timeout {}",
            timeout_label(o.stream_timeout_ms)
        ));
    }
    let mut text = "Request options: Content-Length, redirects, line endings, connection reuse, HTTP/2, streaming timeout.".to_string();
    if !on.is_empty() {
        text += &format!("\nOn: {}.", on.join(", "));
    }
    text
}
