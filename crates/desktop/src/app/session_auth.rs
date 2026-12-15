//! The Sessions view's credential and signer sections: a profile's
//! credential (bearer, API key, basic, OAuth 2) and request signer (HMAC,
//! AWS SigV4) edited as JSON from a template, the secrets they need set
//! through masked fields (never shown again: the daemon only says which
//! are set), an OAuth 2 token test, and the hosts the proxy signs again.
//!
//! Every change is one `UpdateSessionProfile` call; the daemon checks it.
//! Credentials, signers, secrets and re-sign hosts are for people only, so
//! this view is where they are set (MCP has no tool for them).

use std::collections::BTreeMap;

use egui::{Color32, RichText};
use oxytalon_api::pb;
use pb::update_session_profile_request::Change;
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED};

/// The credential kinds offered as templates.
pub const CREDENTIALS: [(&str, &str); 5] = [
    ("bearer", "Bearer token"),
    ("api_key", "API key"),
    ("basic", "Basic"),
    ("oauth2", "OAuth 2 (client credentials)"),
    ("oauth2_password", "OAuth 2 (password)"),
];

/// The signer kinds offered as templates.
pub const SIGNERS: [(&str, &str); 2] = [("hmac", "HMAC"), ("aws_sigv4", "AWS SigV4")];

/// A starting point for a credential of `kind`, pretty JSON.
pub fn credential_template(kind: &str) -> String {
    let v = match kind {
        "bearer" => json!({ "type": "bearer" }),
        "api_key" => json!({ "type": "api_key", "location": "header", "name": "X-Api-Key" }),
        "basic" => json!({ "type": "basic", "username": "user" }),
        "oauth2_password" => json!({
            "type": "oauth2",
            "grant": "password",
            "token_url": "https://auth.example/oauth/token",
            "client_id": "app",
            "username": "user",
            "scope": "api",
            "refresh_on": [401],
            "record": "masked",
        }),
        _ => json!({
            "type": "oauth2",
            "grant": "client_credentials",
            "token_url": "https://auth.example/oauth/token",
            "client_id": "app",
            "scope": "api",
            "refresh_on": [401],
            "record": "masked",
        }),
    };
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// A starting point for a signer of `kind`, pretty JSON.
pub fn signer_template(kind: &str) -> String {
    let v = match kind {
        "aws_sigv4" => json!({
            "type": "aws_sigv4",
            "access_key_id": "AKIDEXAMPLE",
            "region": "us-east-1",
            "service": "execute-api",
        }),
        _ => json!({
            "type": "hmac",
            "algorithm": "sha256",
            "parts": ["method", "path", "query", "timestamp", "body_sha256"],
            "header": "X-Signature",
            "value": "{signature}",
            "timestamp_header": "X-Timestamp",
        }),
    };
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// Pretty JSON for a stored definition (empty stays empty).
pub fn pretty(json_text: &str) -> String {
    if json_text.trim().is_empty() {
        return String::new();
    }
    serde_json::from_str::<Value>(json_text)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| json_text.to_string())
}

/// The secrets a credential and a signer use, in the order to ask for
/// them (names as the daemon takes them).
pub fn secrets_for(credential: &str, signer: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    if let Ok(c) = serde_json::from_str::<Value>(credential) {
        match c["type"].as_str() {
            Some("bearer") => out.push("token"),
            Some("api_key") => out.push("api_key"),
            Some("basic") => out.push("password"),
            Some("oauth2") => {
                out.push("client_secret");
                match c["grant"].as_str() {
                    Some("password") => out.push("password"),
                    Some("refresh_token") => out.push("refresh_token"),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if let Ok(s) = serde_json::from_str::<Value>(signer) {
        match s["type"].as_str() {
            Some("hmac") => out.push("signing_key"),
            Some("aws_sigv4") => {
                out.push("aws_secret_key");
                out.push("aws_session_token");
            }
            _ => {}
        }
    }
    out
}

/// Whether a credential is OAuth 2 (it fetches tokens).
pub fn is_oauth(credential: &str) -> bool {
    serde_json::from_str::<Value>(credential).is_ok_and(|c| c["type"].as_str() == Some("oauth2"))
}

/// Re-sign hosts from a text field: comma, space or line separated.
pub fn parse_hosts(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
        .collect()
}

/// A one-line summary of a profile's OAuth 2 token details.
pub fn token_line(token_json: &str, held: bool, now_ms: i64) -> String {
    let Ok(t) = serde_json::from_str::<Value>(token_json) else {
        return if held {
            "a token is held".into()
        } else {
            "no token yet".into()
        };
    };
    let mut parts = vec![if held {
        "token held".to_string()
    } else {
        "no token held".to_string()
    }];
    if let Some(g) = t["grant"].as_str() {
        parts.push(format!("grant {g}"));
    }
    if let Some(exp) = t["expires_ms"].as_i64() {
        let left = (exp - now_ms) / 1000;
        parts.push(if left > 0 {
            format!("expires in {}", duration(left))
        } else {
            "expired".into()
        });
    }
    if let Some(s) = t["scope"].as_str().filter(|s| !s.is_empty()) {
        parts.push(format!("scope {s}"));
    }
    if let Some(g) = t["generation"].as_u64() {
        parts.push(format!("generation {g}"));
    }
    if let Some(e) = t["last_error"].as_str().filter(|s| !s.is_empty()) {
        parts.push(format!("last error: {e}"));
    }
    parts.join(" · ")
}

fn duration(secs: i64) -> String {
    match secs {
        s if s < 120 => format!("{s} s"),
        s if s < 7200 => format!("{} min", s / 60),
        s => format!("{} h", s / 3600),
    }
}

/// Checks a draft before sending: empty, or a JSON object with a `type`.
pub fn check_draft(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Ok(());
    }
    match serde_json::from_str::<Value>(text) {
        Ok(v) if v["type"].is_string() => Ok(()),
        Ok(_) => Err("needs a \"type\"".into()),
        Err(e) => Err(format!("not JSON: {e}")),
    }
}

/// One JSON editor that follows the stored value until it is edited.
#[derive(Default)]
pub struct Draft {
    /// The profile the draft belongs to.
    profile: Option<i64>,
    /// The stored value, pretty, as last loaded.
    loaded: String,
    pub text: String,
}

impl Draft {
    /// Follow the stored value: a new profile replaces the draft, a
    /// changed stored value replaces it unless it was edited.
    pub fn sync(&mut self, profile: i64, stored: &str) {
        let stored = pretty(stored);
        if self.profile != Some(profile) || (self.text == self.loaded && stored != self.loaded) {
            self.profile = Some(profile);
            self.text = stored.clone();
            self.loaded = stored;
        } else if stored != self.loaded {
            // Edited here and changed elsewhere: keep the edit.
            self.loaded = stored;
        }
    }

    pub fn edited(&self) -> bool {
        self.text != self.loaded
    }
}

#[derive(Default)]
pub struct AuthUi {
    pub credential: Draft,
    pub signer: Draft,
    cred_kind: usize,
    signer_kind: usize,
    /// Typed secrets, cleared once sent.
    secrets: BTreeMap<String, String>,
    resign: String,
    resign_for: Option<(i64, Vec<String>)>,
    /// A token fetch running for this profile.
    pub fetching: Option<String>,
    /// The last token fetch error, per profile.
    pub fetch_error: Option<(String, String)>,
}

impl App {
    pub(super) fn session_auth_error(&mut self, op: &str, message: &str) {
        if op == "FetchSessionToken"
            && let Some(p) = self.profiles.auth.fetching.take()
        {
            self.profiles.auth.fetch_error = Some((p, message.to_string()));
            // The daemon keeps the error with the token details.
            self.profiles.stale = true;
        }
    }

    pub(super) fn session_auth_saved(&mut self, p: &pb::SessionProfile) {
        if self.profiles.auth.fetching.as_deref() == Some(p.name.as_str()) {
            self.profiles.auth.fetching = None;
            self.profiles.auth.fetch_error = None;
            self.log.info(format!("{}: token fetched", p.name));
        }
    }

    pub(super) fn session_credential(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        let a = &mut self.profiles.auth;
        a.credential.sync(p.id, &p.credential_json);
        a.signer.sync(p.id, &p.signer_json);
        ui.strong("Credential");
        ui.label(
            RichText::new(
                "Added to every request the profile sends, after its rules. Secrets go in the \
                 fields below, never in the JSON. People only: agents cannot change this.",
            )
            .weak(),
        );
        let mut change = None;
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("cred-kind")
                .selected_text(CREDENTIALS[a.cred_kind].1)
                .show_ui(ui, |ui| {
                    for (i, (_, label)) in CREDENTIALS.iter().enumerate() {
                        ui.selectable_value(&mut a.cred_kind, i, *label);
                    }
                });
            if ui
                .button("Template")
                .on_hover_text("Replace the editor's text with a starting point")
                .clicked()
            {
                a.credential.text = credential_template(CREDENTIALS[a.cred_kind].0);
            }
        });
        json_editor(ui, "cred-json", &mut a.credential.text);
        let problem = check_draft(&a.credential.text).err();
        ui.horizontal(|ui| {
            let empty = a.credential.text.trim().is_empty();
            let label = if empty && !p.credential_json.is_empty() {
                "Remove credential"
            } else {
                "Save credential"
            };
            if ui
                .add_enabled(
                    problem.is_none() && (a.credential.edited() || empty),
                    egui::Button::new(label),
                )
                .clicked()
            {
                change = Some(Change::SetCredential(pb::SetSessionCredential {
                    json: compact(&a.credential.text),
                }));
            }
            if a.credential.edited() && ui.button("Revert").clicked() {
                a.credential.text = a.credential.loaded.clone();
            }
            if let Some(e) = &problem {
                ui.label(RichText::new(e).color(RED));
            } else if a.credential.edited() {
                ui.label(RichText::new("not saved").color(AMBER));
            }
        });
        if is_oauth(&p.credential_json) {
            self.token_row(ui, p);
        }
        if let Some(c) = change {
            self.update_selected(c);
        }
    }

    fn token_row(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        let a = &mut self.profiles.auth;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let mut clear = false;
        ui.horizontal_wrapped(|ui| {
            let busy = a.fetching.as_deref() == Some(p.name.as_str());
            if ui
                .add_enabled(!busy, egui::Button::new("Test token"))
                .on_hover_text(
                    "Fetch a token from the token endpoint now (scope-checked and recorded)",
                )
                .clicked()
            {
                a.fetching = Some(p.name.clone());
                a.fetch_error = None;
                self.backend.fetch_session_token(p.name.clone());
            }
            if busy {
                ui.spinner();
            }
            if ui
                .add_enabled(p.has_token, egui::Button::new("Forget token"))
                .on_hover_text("The next send fetches a new one")
                .clicked()
            {
                clear = true;
            }
            let color = if p.has_token { GREEN } else { Color32::GRAY };
            ui.label(RichText::new(token_line(&p.token_json, p.has_token, now)).color(color));
        });
        if let Some((name, e)) = &a.fetch_error
            && name == &p.name
        {
            ui.label(RichText::new(format!("token request failed: {e}")).color(RED));
        }
        if clear {
            self.update_selected(Change::ClearToken(true));
        }
    }

    pub(super) fn session_signer(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        let a = &mut self.profiles.auth;
        ui.strong("Request signer");
        ui.label(
            RichText::new(
                "Signs every request the profile sends, last (after the credential). Its key is \
                 a secret below. People only.",
            )
            .weak(),
        );
        let mut changes = Vec::new();
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("signer-kind")
                .selected_text(SIGNERS[a.signer_kind].1)
                .show_ui(ui, |ui| {
                    for (i, (_, label)) in SIGNERS.iter().enumerate() {
                        ui.selectable_value(&mut a.signer_kind, i, *label);
                    }
                });
            if ui
                .button("Template")
                .on_hover_text("Replace the editor's text with a starting point")
                .clicked()
            {
                a.signer.text = signer_template(SIGNERS[a.signer_kind].0);
            }
        });
        json_editor(ui, "signer-json", &mut a.signer.text);
        let problem = check_draft(&a.signer.text).err();
        ui.horizontal(|ui| {
            let empty = a.signer.text.trim().is_empty();
            let label = if empty && !p.signer_json.is_empty() {
                "Remove signer"
            } else {
                "Save signer"
            };
            if ui
                .add_enabled(
                    problem.is_none() && (a.signer.edited() || empty),
                    egui::Button::new(label),
                )
                .on_hover_text("Removing the signer also stops proxy re-signing")
                .clicked()
            {
                changes.push(Change::SetSigner(pb::SetSessionSigner {
                    json: compact(&a.signer.text),
                }));
            }
            if a.signer.edited() && ui.button("Revert").clicked() {
                a.signer.text = a.signer.loaded.clone();
            }
            if let Some(e) = &problem {
                ui.label(RichText::new(e).color(RED));
            } else if a.signer.edited() {
                ui.label(RichText::new("not saved").color(AMBER));
            }
        });

        // Proxy re-signing.
        if a.resign_for.as_ref() != Some(&(p.id, p.resign_hosts.clone())) {
            a.resign = p.resign_hosts.join(", ");
            a.resign_for = Some((p.id, p.resign_hosts.clone()));
        }
        ui.add_enabled_ui(!p.signer_json.is_empty(), |ui| {
            ui.horizontal(|ui| {
                ui.label("Proxy signs again for").on_hover_text(
                    "Proxied requests to these hosts (host or *.domain) are signed again \
                         after match-and-replace and Intercept edits. Empty: off.",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut a.resign)
                        .id_salt("resign-hosts")
                        .desired_width(crate::panes::z(260.0))
                        .hint_text("api.example.com, *.example.org"),
                );
                let hosts = parse_hosts(&a.resign);
                if ui
                    .add_enabled(hosts != p.resign_hosts, egui::Button::new("Set"))
                    .clicked()
                {
                    changes.push(Change::SetResignHosts(pb::SessionHosts { hosts }));
                }
            });
        });
        if p.signer_json.is_empty() {
            ui.label(RichText::new("Save a signer to let the proxy sign requests again.").weak());
        }
        for c in changes {
            self.update_selected(c);
        }
    }

    pub(super) fn session_secrets(&mut self, ui: &mut egui::Ui, p: &pb::SessionProfile) {
        let a = &mut self.profiles.auth;
        let mut wanted: Vec<String> = secrets_for(&p.credential_json, &p.signer_json)
            .into_iter()
            .map(str::to_string)
            .collect();
        for s in &p.secrets {
            if !wanted.contains(s) {
                wanted.push(s.clone());
            }
        }
        if wanted.is_empty() {
            return;
        }
        ui.strong("Secrets");
        ui.label(
            RichText::new(
                "Stored in the project for this profile, never shown again and never in the \
                 audit log. Typed values are sent once and cleared.",
            )
            .weak(),
        );
        let mut changes = Vec::new();
        egui::Grid::new("session-secrets")
            .num_columns(4)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                for name in &wanted {
                    let set = p.secrets.contains(name);
                    ui.label(RichText::new(name).monospace());
                    ui.label(if set {
                        RichText::new("set").color(GREEN)
                    } else {
                        RichText::new("not set").color(AMBER)
                    });
                    let value = a.secrets.entry(name.clone()).or_default();
                    ui.add(
                        egui::TextEdit::singleline(value)
                            .id_salt(("secret", name.as_str()))
                            .password(true)
                            .desired_width(crate::panes::z(220.0))
                            .hint_text(if set { "replace" } else { "value" }),
                    );
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!value.is_empty(), egui::Button::new("Set"))
                            .clicked()
                        {
                            changes.push(Change::SetSecret(pb::SetSessionSecret {
                                name: name.clone(),
                                value: Some(std::mem::take(value)),
                            }));
                        }
                        if set && ui.button("Remove").clicked() {
                            changes.push(Change::SetSecret(pb::SetSessionSecret {
                                name: name.clone(),
                                value: None,
                            }));
                        }
                    });
                    ui.end_row();
                }
            });
        for c in changes {
            self.update_selected(c);
        }
    }
}

fn json_editor(ui: &mut egui::Ui, id: &str, text: &mut String) {
    ui.add(
        egui::TextEdit::multiline(text)
            .id_salt(id)
            .code_editor()
            .desired_rows(4)
            .desired_width(f32::INFINITY)
            .hint_text("none: pick a kind and press Template"),
    );
}

/// The draft as compact JSON for the daemon (as typed if it isn't JSON;
/// the daemon names the problem).
fn compact(text: &str) -> String {
    if text.trim().is_empty() {
        return String::new();
    }
    serde_json::from_str::<Value>(text)
        .map(|v| v.to_string())
        .unwrap_or_else(|_| text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_are_valid_and_name_their_secrets() {
        for (k, _) in CREDENTIALS {
            let t = credential_template(k);
            check_draft(&t).unwrap();
            assert!(!secrets_for(&t, "").is_empty(), "{k}");
        }
        for (k, _) in SIGNERS {
            let t = signer_template(k);
            check_draft(&t).unwrap();
            assert!(!secrets_for("", &t).is_empty(), "{k}");
        }
        assert_eq!(
            secrets_for(
                &credential_template("oauth2_password"),
                &signer_template("aws_sigv4")
            ),
            vec![
                "client_secret",
                "password",
                "aws_secret_key",
                "aws_session_token"
            ]
        );
        assert!(is_oauth(&credential_template("oauth2")));
        assert!(!is_oauth(&credential_template("bearer")));
    }

    #[test]
    fn templates_are_accepted_by_the_session_crate() {
        for (k, _) in CREDENTIALS {
            serde_json::from_str::<oxytalon_session::credential::Credential>(&credential_template(
                k,
            ))
            .unwrap_or_else(|e| panic!("{k}: {e}"));
        }
        for (k, _) in SIGNERS {
            let s: oxytalon_session::Signer =
                serde_json::from_str(&signer_template(k)).unwrap_or_else(|e| panic!("{k}: {e}"));
            s.validate().unwrap();
        }
    }

    #[test]
    fn drafts_follow_the_stored_value_until_edited() {
        let mut d = Draft::default();
        d.sync(1, r#"{"type":"bearer"}"#);
        assert!(d.text.contains("bearer") && !d.edited());
        d.sync(1, r#"{"type":"basic"}"#);
        assert!(d.text.contains("basic"), "follows while not edited");
        d.text = "{\"type\":\"x\"}".into();
        d.sync(1, r#"{"type":"bearer"}"#);
        assert_eq!(d.text, "{\"type\":\"x\"}", "an edit is kept");
        assert!(d.edited());
        d.sync(2, "");
        assert_eq!(d.text, "", "another profile replaces it");
    }

    #[test]
    fn drafts_hosts_and_tokens() {
        assert!(check_draft("").is_ok());
        assert!(check_draft("{}").is_err());
        assert!(check_draft("nope").is_err());
        assert_eq!(compact("{ \"type\" : \"bearer\" }"), r#"{"type":"bearer"}"#);
        assert_eq!(
            parse_hosts("a.test, *.b.test\nc.test  "),
            vec!["a.test", "*.b.test", "c.test"]
        );
        assert!(parse_hosts(" , ").is_empty());
        let line = token_line(
            r#"{"grant":"client_credentials","expires_ms":70000,"scope":"api","generation":2}"#,
            true,
            10_000,
        );
        assert_eq!(
            line,
            "token held · grant client_credentials · expires in 60 s · scope api · generation 2"
        );
        assert!(
            token_line(r#"{"last_error":"invalid_grant"}"#, false, 0).contains("invalid_grant")
        );
        assert_eq!(token_line("", false, 0), "no token yet");
    }
}
