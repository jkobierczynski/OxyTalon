//! The Network section of the Project view: the project's network settings
//! (Burp's "Network > Connections"). Hostname resolution overrides are
//! edited as text, one host per line, like a hosts file but name first.
//! The daemon checks and normalizes them; nothing here widens scope.

use egui::RichText;
use oxytalon_api::pb;

use super::{App, RED};
use crate::client::ApiError;

#[derive(Default)]
pub(super) struct NetworkUi {
    /// The settings as the daemon last reported them.
    settings: Option<pb::NetworkSettings>,
    /// Asked for on this connection.
    requested: bool,
    /// The overrides being edited.
    hosts_text: String,
    /// The text differs from what the daemon has.
    dirty: bool,
    /// A parse error or the daemon's refusal.
    error: Option<String>,
}

/// Overrides as text: `host address [address ...]` per line, sorted as the
/// daemon keeps them.
pub(crate) fn hosts_to_text(hosts: &[pb::HostOverride]) -> String {
    let mut s = String::new();
    for h in hosts {
        s += &h.host;
        for a in &h.addresses {
            s.push(' ');
            s += a;
        }
        s.push('\n');
    }
    s
}

/// Parse the text form. Blank lines and `#` comments are skipped; a line
/// needs a host and at least one address. Addresses are checked by the
/// daemon; here only the shape is.
pub(crate) fn hosts_from_text(text: &str) -> Result<Vec<pb::HostOverride>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut words = line.split_whitespace();
        let host = words.next().unwrap_or_default().to_string();
        let addresses: Vec<String> = words.map(str::to_string).collect();
        if addresses.is_empty() {
            return Err(format!(
                "line {}: \"{host}\" needs at least one address",
                n + 1
            ));
        }
        out.push(pb::HostOverride { host, addresses });
    }
    Ok(out)
}

impl App {
    pub(super) fn network_reset(&mut self) {
        self.network = NetworkUi::default();
    }

    pub(super) fn network_reply(&mut self, s: pb::NetworkSettings) {
        let n = &mut self.network;
        n.hosts_text = hosts_to_text(&s.hosts);
        n.dirty = false;
        n.error = None;
        n.settings = Some(s);
    }

    pub(super) fn network_error(&mut self, op: &str, err: &ApiError) -> bool {
        if op != "GetNetworkSettings" && op != "SetHostOverrides" {
            return false;
        }
        self.network.error = Some(format!("[{}] {}", err.code, err.message));
        true
    }

    pub(super) fn network_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Network");
        ui.label(
            RichText::new(
                "How targets are reached, for every tool (proxy, replay, scanners, extensions). \
                 None of these settings widens scope: every address is still checked. People \
                 only; every change is audited.",
            )
            .weak(),
        );
        if !self.network.requested && self.conn == super::ConnState::Connected {
            self.network.requested = true;
            self.backend.get_network_settings();
        }
        ui.label(RichText::new("Hostname resolution overrides").strong())
            .on_hover_text(
                "One host per line: name, then one or more IPv4/IPv6 addresses. The name resolves \
                 to these addresses instead of asking DNS. Lines starting with # are comments.",
            );
        let r = ui.add(
            egui::TextEdit::multiline(&mut self.network.hosts_text)
                .code_editor()
                .desired_rows(4)
                .desired_width(600.0)
                .hint_text("app.internal.test 10.20.0.15"),
        );
        if r.changed() {
            self.network.dirty = true;
        }
        let mut save = false;
        ui.horizontal(|ui| {
            save = ui
                .add_enabled(self.network.dirty, egui::Button::new("Save overrides"))
                .clicked();
            if ui
                .add_enabled(self.network.dirty, egui::Button::new("Revert"))
                .clicked()
                && let Some(s) = self.network.settings.clone()
            {
                self.network_reply(s);
            }
            if let Some(s) = &self.network.settings {
                ui.label(RichText::new(format!("{} in force", s.hosts.len())).weak());
            }
        });
        if save {
            match hosts_from_text(&self.network.hosts_text) {
                Ok(hosts) => {
                    self.network.error = None;
                    self.backend.set_host_overrides(hosts);
                }
                Err(e) => self.network.error = Some(e),
            }
        }
        if let Some(e) = &self.network.error {
            ui.label(RichText::new(e).color(RED));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_round_trip_through_text() {
        let hosts = vec![
            pb::HostOverride {
                host: "a.test".into(),
                addresses: vec!["10.0.0.1".into()],
            },
            pb::HostOverride {
                host: "b.test".into(),
                addresses: vec!["10.0.0.2".into(), "::1".into()],
            },
        ];
        let text = hosts_to_text(&hosts);
        assert_eq!(text, "a.test 10.0.0.1\nb.test 10.0.0.2 ::1\n");
        assert_eq!(hosts_from_text(&text).unwrap(), hosts);
    }

    #[test]
    fn comments_and_blank_lines_are_skipped_and_bare_hosts_refused() {
        let got = hosts_from_text("# lab\n\n  a.test   10.0.0.1  # db\n").unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].addresses, vec!["10.0.0.1".to_string()]);
        let err = hosts_from_text("a.test 10.0.0.1\nb.test\n").unwrap_err();
        assert!(err.starts_with("line 2:"), "{err}");
    }
}
