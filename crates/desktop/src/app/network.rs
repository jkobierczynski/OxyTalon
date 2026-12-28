//! The Network section of Proxy > Settings: the project's network settings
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
    /// The upstream proxy rules being edited.
    upstream_text: String,
    upstream_dirty: bool,
    /// The TLS pass-through rules being edited, one per line.
    passthrough_text: String,
    passthrough_dirty: bool,
    /// The client certificate being added: pattern and local PEM files.
    cert_host: String,
    cert_path: String,
    key_path: String,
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

/// Upstream rules as text: `host proxy-url` (or `host direct`) per line,
/// in order. Passwords are never shown.
pub(crate) fn upstream_to_text(rules: &[pb::UpstreamRule]) -> String {
    let mut s = String::new();
    for r in rules {
        let via = if r.proxy.is_empty() {
            "direct"
        } else {
            &r.proxy
        };
        s += &format!("{} {via}\n", r.host);
    }
    s
}

/// Parse the text form of upstream rules. A URL with a user and no
/// password keeps the stored password (`keep_password`).
pub(crate) fn upstream_from_text(text: &str) -> Result<Vec<pb::UpstreamRule>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let [host, via] = words[..] else {
            return Err(format!(
                "line {}: write a host pattern and a proxy URL (or direct)",
                n + 1
            ));
        };
        let proxy = if via == "direct" {
            String::new()
        } else {
            via.to_string()
        };
        let keep_password = proxy
            .split_once("://")
            .and_then(|(_, rest)| rest.rsplit_once('@'))
            .is_some_and(|(user, _)| !user.contains(':'));
        out.push(pb::UpstreamRule {
            host: host.to_string(),
            proxy,
            has_password: false,
            keep_password,
        });
    }
    Ok(out)
}

/// TLS pass-through rules from text: one per line, `#` comments skipped.
pub(crate) fn lines_from_text(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

impl NetworkUi {
    fn take(&mut self, s: pb::NetworkSettings) {
        let hosts = hosts_to_text(&s.hosts);
        if hosts_from_text(&self.hosts_text).is_ok_and(|h| hosts_to_text(&h) == hosts) {
            self.dirty = false;
        }
        let upstream = upstream_to_text(&s.upstream);
        if self.upstream_text.trim() == upstream.trim() {
            self.upstream_dirty = false;
        }
        if lines_from_text(&self.passthrough_text) == s.passthrough {
            self.passthrough_dirty = false;
        }
        self.error = None;
        self.settings = Some(s);
        self.fill();
    }

    /// Show the daemon's settings where nothing is being edited.
    fn fill(&mut self) {
        let Some(s) = &self.settings else { return };
        if !self.dirty {
            self.hosts_text = hosts_to_text(&s.hosts);
        }
        if !self.upstream_dirty {
            self.upstream_text = upstream_to_text(&s.upstream);
        }
        if !self.passthrough_dirty {
            self.passthrough_text = s.passthrough.iter().map(|r| format!("{r}\n")).collect();
        }
    }

    pub(super) fn loaded(&self) -> bool {
        self.requested
    }

    pub(super) fn unsaved(&self) -> [(&'static str, bool); 3] {
        [
            ("network.hosts", self.dirty),
            ("network.upstream", self.upstream_dirty),
            ("network.passthrough", self.passthrough_dirty),
        ]
    }

    pub(super) fn drop_edits(&mut self, thing: &str) {
        match thing {
            "network.hosts" => self.dirty = false,
            "network.upstream" => self.upstream_dirty = false,
            "network.passthrough" => self.passthrough_dirty = false,
            _ => return,
        }
        self.error = None;
        self.fill();
    }
}

impl App {
    pub(super) fn network_reset(&mut self) {
        self.network = NetworkUi::default();
    }

    /// The daemon's settings. What is being edited stays, unless it is what
    /// was saved.
    pub(super) fn network_reply(&mut self, s: pb::NetworkSettings) {
        self.network.take(s);
    }

    pub(super) fn network_error(&mut self, op: &str, err: &ApiError) -> bool {
        if !matches!(
            op,
            "GetNetworkSettings"
                | "SetHostOverrides"
                | "SetUpstreamProxies"
                | "SetTlsPassthrough"
                | "AddClientCertificate"
                | "RemoveClientCertificate"
        ) {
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
                .desired_width(crate::panes::z(600.0))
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
            {
                self.network.drop_edits("network.hosts");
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
        ui.add_space(crate::panes::z(6.0));
        ui.label(RichText::new("Upstream proxies").strong())
            .on_hover_text(
                "One rule per line: destination host pattern (*, a name or *.suffix), then \
             http://[user[:password]@]host:port, socks5://... or direct. The first matching \
             rule wins; no match connects directly. The proxy is asked for a tunnel to the \
             address that passed scope, never a name. Passwords are stored in the project and \
             never shown: leave user@ without a password to keep the stored one.",
            );
        if let Some(s) = &self.network.settings
            && s.upstream.iter().any(|u| u.has_password)
        {
            ui.label(
                RichText::new(format!(
                    "Passwords stored for: {}",
                    s.upstream
                        .iter()
                        .filter(|u| u.has_password)
                        .map(|u| u.proxy.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
                .weak(),
            );
        }
        let r = ui.add(
            egui::TextEdit::multiline(&mut self.network.upstream_text)
                .code_editor()
                .desired_rows(3)
                .desired_width(crate::panes::z(600.0))
                .hint_text("*.internal.test direct\n* http://user@proxy.corp:3128"),
        );
        if r.changed() {
            self.network.upstream_dirty = true;
        }
        let mut save = false;
        ui.horizontal(|ui| {
            save = ui
                .add_enabled(
                    self.network.upstream_dirty,
                    egui::Button::new("Save proxies"),
                )
                .clicked();
            if ui
                .add_enabled(self.network.upstream_dirty, egui::Button::new("Revert"))
                .clicked()
            {
                self.network.drop_edits("network.upstream");
            }
        });
        if save {
            match upstream_from_text(&self.network.upstream_text) {
                Ok(rules) => {
                    self.network.error = None;
                    self.backend.set_upstream_proxies(rules);
                }
                Err(e) => self.network.error = Some(e),
            }
        }
        ui.add_space(crate::panes::z(6.0));
        ui.label(RichText::new("TLS pass-through").strong()).on_hover_text(
            "One per line: host, *.suffix or *, optionally :port. The proxy relays TLS to these \
             destinations without interception, so certificate-pinned clients keep working; \
             their traffic is not recorded. A rule also matches the name a client sends in its \
             TLS ClientHello (SNI), for clients that tunnel to an address. Scope still applies.",
        );
        let r = ui.add(
            egui::TextEdit::multiline(&mut self.network.passthrough_text)
                .code_editor()
                .desired_rows(3)
                .desired_width(crate::panes::z(600.0))
                .hint_text("*.pinned-app.test:443"),
        );
        if r.changed() {
            self.network.passthrough_dirty = true;
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.network.passthrough_dirty,
                    egui::Button::new("Save pass-through"),
                )
                .clicked()
            {
                self.network.error = None;
                self.backend
                    .set_tls_passthrough(lines_from_text(&self.network.passthrough_text));
            }
            if ui
                .add_enabled(self.network.passthrough_dirty, egui::Button::new("Revert"))
                .clicked()
            {
                self.network.drop_edits("network.passthrough");
            }
        });
        ui.add_space(crate::panes::z(6.0));
        self.client_certs_section(ui);
        if let Some(e) = &self.network.error {
            ui.label(RichText::new(e).color(RED));
        }
    }

    fn client_certs_section(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Client TLS certificates").strong())
            .on_hover_text(
                "Presented in TLS handshakes with matching targets; the most specific pattern \
             wins. PEM files on this machine: the chain (leaf first) and the unencrypted key \
             (the key may be in the same file). The key is stored in the project and never \
             shown. Convert a .p12 with: openssl pkcs12 -in c.p12 -out c.pem -nodes",
            );
        let mut remove = None;
        if let Some(s) = &self.network.settings {
            if s.client_certs.is_empty() {
                ui.label(RichText::new("None.").weak());
            }
            egui::Grid::new("client_certs")
                .striped(true)
                .show(ui, |ui| {
                    for c in &s.client_certs {
                        ui.monospace(&c.host);
                        ui.label(
                            RichText::new(format!(
                                "sha256 {}…",
                                c.sha256.get(..16).unwrap_or(&c.sha256)
                            ))
                            .weak(),
                        )
                        .on_hover_text(&c.sha256);
                        ui.label(format!("{} in chain", c.chain_len));
                        if ui.button("Remove").clicked() {
                            remove = Some(c.host.clone());
                        }
                        ui.end_row();
                    }
                });
        }
        if let Some(host) = remove {
            self.network.error = None;
            self.backend.remove_client_certificate(host);
        }
        ui.horizontal(|ui| {
            let n = &mut self.network;
            ui.add(
                egui::TextEdit::singleline(&mut n.cert_host)
                    .desired_width(crate::panes::z(160.0))
                    .hint_text("api.acme.test:443"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut n.cert_path)
                    .desired_width(crate::panes::z(200.0))
                    .hint_text("certificate PEM file"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut n.key_path)
                    .desired_width(crate::panes::z(200.0))
                    .hint_text("key PEM file (default: same)"),
            );
            let ready = !n.cert_host.trim().is_empty() && !n.cert_path.trim().is_empty();
            if ui.add_enabled(ready, egui::Button::new("Add")).clicked() {
                let key = n.key_path.trim();
                let key = (!key.is_empty()).then(|| std::path::PathBuf::from(key));
                n.error = None;
                self.backend.add_client_certificate(
                    n.cert_host.trim().to_string(),
                    std::path::PathBuf::from(n.cert_path.trim()),
                    key,
                );
            }
        });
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
    fn upstream_rules_round_trip_and_keep_passwords_without_one() {
        let rules = upstream_from_text(
            "*.internal.test direct\n* http://me@proxy.corp:3128\nx.test socks5://u:pw@s:1080\n",
        )
        .unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].proxy, "");
        assert!(!rules[0].keep_password);
        assert!(rules[1].keep_password, "user without a password keeps it");
        assert!(!rules[2].keep_password, "a new password replaces it");
        assert_eq!(
            upstream_to_text(&rules[..2]),
            "*.internal.test direct\n* http://me@proxy.corp:3128\n"
        );
        assert!(
            upstream_from_text("* \n")
                .unwrap_err()
                .starts_with("line 1:")
        );
        assert!(upstream_from_text("a b c\n").is_err());
    }

    #[test]
    fn passthrough_lines_skip_comments() {
        assert_eq!(
            lines_from_text("# pinned\n*.app.test:443\n\n telemetry.test # noisy\n"),
            vec!["*.app.test:443".to_string(), "telemetry.test".to_string()]
        );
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
