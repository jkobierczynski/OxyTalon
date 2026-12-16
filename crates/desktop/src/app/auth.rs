//! The Auth workbench view (module `auth`): JWT inspection and minting,
//! OAuth 2.0 / OIDC flow analysis, PKCE checks, SAML inspection / signature
//! verification / XSW replay templates, and OAuth redirect-URI testing.
//!
//! Every panel but the redirect *scan* is read-only compute: the daemon
//! parses and analyses what you paste and sends nothing to a target (the
//! stateless P5 RPCs). The redirect scan (P6) is the one sending part: it
//! starts an `oauth_redirect` job through the scope-checked connector and
//! the agent-approval path; the job shows in the Fuzzer's job list and its
//! findings in Findings (source `auth`).
//!
//! A flow from History or a node from the site map can be sent here
//! (context actions `auth.send_to` / `auth.send_node`), prefilling the
//! authorization URL for a redirect scan and OAuth analysis.

use egui::RichText;
use oxytalon_api::pb;
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED, VIEW_BYTES, View};
use crate::client::{ApiError, AuthKind, FlowPurpose, Reply};

/// The workbench's panels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthTab {
    Token,
    Oauth,
    Pkce,
    Saml,
    Redirect,
}

/// The JWT-minting attacks, in the order the dropdown shows them.
const MINT_ATTACKS: [&str; 5] = ["alg-none", "strip", "confusion", "sign", "tamper"];
/// The casings `alg-none` offers.
const NONE_CASES: [&str; 4] = ["lower", "upper", "title", "mixed"];
/// PKCE methods (index 0 is the default).
const PKCE_METHODS: [&str; 2] = ["S256", "plain"];

pub struct AuthUi {
    tab: AuthTab,
    // Token
    token: String,
    verify_key: String,
    mint_attack: usize,
    mint_alg: String,
    mint_none_case: usize,
    mint_secret: String,
    mint_key: String,
    mint_claims: String,
    // OAuth / OIDC
    authorize: String,
    redirect: String,
    token_request: String,
    token_response: String,
    id_token: String,
    nonce: String,
    grant_type: String,
    // PKCE
    verifier: String,
    challenge: String,
    pkce_method: usize,
    // SAML
    saml_msg: String,
    saml_cert: String,
    // Redirect candidates (compute)
    registered: String,
    attacker: String,
    // Redirect scan (sends)
    scan_url: String,
    scan_redirect_uri: String,
    scan_attacker: String,
    scan_rate: f64,
    scan_max: u64,
    scan_profile: String,
    scan_busy: bool,
    scan_plan: Option<Result<pb::Job, String>>,
    // The last compute reply and its tab, plus any error / in-flight flag.
    result: Option<(AuthKind, Value)>,
    error: Option<String>,
    pending: bool,
}

impl Default for AuthUi {
    fn default() -> Self {
        AuthUi {
            tab: AuthTab::Token,
            token: String::new(),
            verify_key: String::new(),
            mint_attack: 0,
            mint_alg: String::new(),
            mint_none_case: 0,
            mint_secret: String::new(),
            mint_key: String::new(),
            mint_claims: String::new(),
            authorize: String::new(),
            redirect: String::new(),
            token_request: String::new(),
            token_response: String::new(),
            id_token: String::new(),
            nonce: String::new(),
            grant_type: String::new(),
            verifier: String::new(),
            challenge: String::new(),
            pkce_method: 0,
            saml_msg: String::new(),
            saml_cert: String::new(),
            registered: String::new(),
            attacker: String::new(),
            scan_url: String::new(),
            scan_redirect_uri: String::new(),
            scan_attacker: String::new(),
            scan_rate: 0.0,
            scan_max: 0,
            scan_profile: String::new(),
            scan_busy: false,
            scan_plan: None,
            result: None,
            error: None,
            pending: false,
        }
    }
}

/// The tab a compute reply belongs to, so a result only shows on its panel.
fn tab_of(kind: AuthKind) -> AuthTab {
    match kind {
        AuthKind::InspectToken | AuthKind::MintToken => AuthTab::Token,
        AuthKind::Oauth => AuthTab::Oauth,
        AuthKind::Pkce => AuthTab::Pkce,
        AuthKind::SamlInspect | AuthKind::SamlVerify | AuthKind::SamlReplay => AuthTab::Saml,
        AuthKind::Redirect => AuthTab::Redirect,
    }
}

impl App {
    pub(super) fn auth_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let a = &mut self.auth;
            ui.selectable_value(&mut a.tab, AuthTab::Token, "JWT");
            ui.selectable_value(&mut a.tab, AuthTab::Oauth, "OAuth / OIDC");
            ui.selectable_value(&mut a.tab, AuthTab::Pkce, "PKCE");
            ui.selectable_value(&mut a.tab, AuthTab::Saml, "SAML");
            ui.selectable_value(&mut a.tab, AuthTab::Redirect, "Redirect URI");
        });
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.set_width(ui.available_width());
            match self.auth.tab {
                AuthTab::Token => self.auth_token_panel(ui),
                AuthTab::Oauth => self.auth_oauth_panel(ui),
                AuthTab::Pkce => self.auth_pkce_panel(ui),
                AuthTab::Saml => self.auth_saml_panel(ui),
                AuthTab::Redirect => self.auth_redirect_panel(ui),
            }
            self.auth_result(ui);
        });
    }

    // ---- panels ---------------------------------------------------------

    fn auth_token_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(
                "Parse and review a JWT, optionally verifying its signature, or mint a \
                 manipulated token. Nothing is sent to a target.",
            )
            .weak(),
        );
        let a = &mut self.auth;
        ui.add_space(4.0);
        ui.label("Token (a Bearer prefix is stripped):");
        text_area(ui, &mut a.token, 3);
        ui.horizontal(|ui| {
            ui.label("Verify key:");
            ui.add(
                egui::TextEdit::singleline(&mut a.verify_key)
                    .hint_text("HMAC secret (HS*) or RSA public-key PEM (RS*/PS*)")
                    .desired_width(f32::INFINITY),
            );
        });
        let mut do_inspect = false;
        ui.horizontal(|ui| {
            do_inspect = ui.button("Inspect").clicked();
        });

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Mint a manipulated token").strong());
        egui::Grid::new("auth-mint").num_columns(2).show(ui, |ui| {
            ui.label("Attack:");
            egui::ComboBox::from_id_salt("auth-mint-attack")
                .selected_text(MINT_ATTACKS[a.mint_attack])
                .show_ui(ui, |ui| {
                    for (i, name) in MINT_ATTACKS.iter().enumerate() {
                        ui.selectable_value(&mut a.mint_attack, i, *name);
                    }
                });
            ui.end_row();

            let attack = MINT_ATTACKS[a.mint_attack];
            if attack == "alg-none" {
                ui.label("Casing:");
                egui::ComboBox::from_id_salt("auth-mint-case")
                    .selected_text(NONE_CASES[a.mint_none_case])
                    .show_ui(ui, |ui| {
                        for (i, name) in NONE_CASES.iter().enumerate() {
                            ui.selectable_value(&mut a.mint_none_case, i, *name);
                        }
                    });
                ui.end_row();
            }
            if attack == "sign" || attack == "tamper" {
                ui.label("Algorithm:");
                ui.add(
                    egui::TextEdit::singleline(&mut a.mint_alg)
                        .hint_text("default: base token's, else HS256"),
                );
                ui.end_row();
                ui.label("HMAC secret:");
                ui.add(egui::TextEdit::singleline(&mut a.mint_secret).hint_text("for HS*"));
                ui.end_row();
            }
            if attack == "sign" || attack == "confusion" {
                ui.label("Key PEM:");
                ui.add(egui::TextEdit::singleline(&mut a.mint_key).hint_text(
                    "RSA private key (sign RS*), or the server's RSA public key (confusion)",
                ));
                ui.end_row();
            }
            ui.label("Claims override (JSON):");
            ui.add(egui::TextEdit::singleline(&mut a.mint_claims).hint_text(r#"{"sub":"admin"}"#));
            ui.end_row();
        });
        let do_mint = ui.button("Mint").clicked();

        if do_inspect {
            self.auth_inspect_token();
        }
        if do_mint {
            self.auth_mint_token();
        }
    }

    fn auth_oauth_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(
                "Classify an OAuth 2.0 / OIDC flow and run the static checks over whichever \
                 legs you paste. Read-only.",
            )
            .weak(),
        );
        let a = &mut self.auth;
        egui::Grid::new("auth-oauth").num_columns(2).show(ui, |ui| {
            field(
                ui,
                "Authorization request:",
                &mut a.authorize,
                "full URL or query string",
            );
            field(
                ui,
                "Redirect / callback:",
                &mut a.redirect,
                "a Location value",
            );
            field(
                ui,
                "Token request body:",
                &mut a.token_request,
                "form-encoded",
            );
            field(ui, "Token response:", &mut a.token_response, "JSON");
            field(ui, "id_token:", &mut a.id_token, "review on its own");
            field(ui, "Expected nonce:", &mut a.nonce, "for the id_token");
            field(
                ui,
                "grant_type:",
                &mut a.grant_type,
                "when there is no auth request",
            );
        });
        if ui.button("Analyse").clicked() {
            self.auth_analyze_oauth();
        }
    }

    fn auth_pkce_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new("Compute a PKCE code challenge for a verifier and check it against a given challenge.")
                .weak(),
        );
        let a = &mut self.auth;
        egui::Grid::new("auth-pkce").num_columns(2).show(ui, |ui| {
            field(ui, "Verifier:", &mut a.verifier, "the code_verifier");
            field(
                ui,
                "Challenge:",
                &mut a.challenge,
                "to check against (optional)",
            );
            ui.label("Method:");
            egui::ComboBox::from_id_salt("auth-pkce-method")
                .selected_text(PKCE_METHODS[a.pkce_method])
                .show_ui(ui, |ui| {
                    for (i, name) in PKCE_METHODS.iter().enumerate() {
                        ui.selectable_value(&mut a.pkce_method, i, *name);
                    }
                });
            ui.end_row();
        });
        if ui.button("Check").clicked() {
            self.auth_check_pkce();
        }
    }

    fn auth_saml_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(
                "Decode a SAML message (POST or Redirect binding) and inspect it, verify its \
                 signatures (real exclusive XML c14n), or build XML Signature Wrapping replay \
                 templates. Read-only.",
            )
            .weak(),
        );
        let a = &mut self.auth;
        ui.label("SAMLRequest / SAMLResponse value:");
        text_area(ui, &mut a.saml_msg, 4);
        ui.horizontal(|ui| {
            ui.label("Verify cert PEM:");
            ui.add(
                egui::TextEdit::singleline(&mut a.saml_cert)
                    .hint_text("RSA public-key or certificate PEM; empty: the embedded cert")
                    .desired_width(f32::INFINITY),
            );
        });
        let mut inspect = false;
        let mut verify = false;
        let mut replay = false;
        ui.horizontal(|ui| {
            inspect = ui.button("Inspect").clicked();
            verify = ui.button("Verify signatures").clicked();
            replay = ui.button("Replay templates (XSW)").clicked();
        });
        if inspect {
            self.auth_inspect_saml();
        }
        if verify {
            self.auth_verify_saml();
        }
        if replay {
            self.auth_saml_replay();
        }
    }

    fn auth_redirect_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new(
                "Generate redirect-URI bypass candidates for a registered URI and a host you \
                 control (compute), then actively scan them: each candidate is sent to the \
                 authorization endpoint through the scope-checked connector and the ones the \
                 server honours are flagged. The scan is a Send-class job.",
            )
            .weak(),
        );
        let a = &mut self.auth;
        ui.add_space(4.0);
        ui.label(RichText::new("Bypass candidates (compute, sends nothing)").strong());
        egui::Grid::new("auth-redir").num_columns(2).show(ui, |ui| {
            field(
                ui,
                "Registered redirect_uri:",
                &mut a.registered,
                "the client's registered URI",
            );
            field(ui, "Attacker host:", &mut a.attacker, "a host you control");
        });
        if ui.button("List candidates").clicked() {
            self.auth_redirect_mutations();
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Active redirect-URI scan (sends)").strong());
        let a = &mut self.auth;
        egui::Grid::new("auth-scan").num_columns(2).show(ui, |ui| {
            field(
                ui,
                "Authorization URL:",
                &mut a.scan_url,
                "endpoint + query, incl. redirect_uri",
            );
            field(
                ui,
                "redirect_uri:",
                &mut a.scan_redirect_uri,
                "to mutate, when the URL has none",
            );
            field(
                ui,
                "Attacker host:",
                &mut a.scan_attacker,
                "the marker for the candidates",
            );
            ui.label("Rate (req/s):");
            ui.add(egui::DragValue::new(&mut a.scan_rate).range(0.0..=100.0));
            ui.end_row();
            ui.label("Max requests:");
            ui.add(egui::DragValue::new(&mut a.scan_max).range(0..=2000));
            ui.end_row();
            field(
                ui,
                "Session profile:",
                &mut a.scan_profile,
                "name or id (optional)",
            );
        });
        let busy = self.auth.scan_busy;
        let mut preview = false;
        let mut scan = false;
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!busy, |ui| {
                preview = ui
                    .button("Preview")
                    .on_hover_text("Describe the scan without sending anything")
                    .clicked();
                scan = ui
                    .button("Scan")
                    .on_hover_text("Start the oauth_redirect job (shows in the Fuzzer)")
                    .clicked();
            });
            if busy {
                ui.spinner();
            }
        });
        if preview {
            self.auth_redirect_scan(true);
        }
        if scan {
            self.auth_redirect_scan(false);
        }
        if let Some(plan) = &self.auth.scan_plan {
            ui.add_space(4.0);
            match plan {
                Ok(j) => {
                    ui.colored_label(
                        AMBER,
                        format!(
                            "preview: {} probe(s) planned{}",
                            j.total,
                            j.message
                                .as_deref()
                                .map(|m| format!(" — {m}"))
                                .unwrap_or_default()
                        ),
                    );
                }
                Err(e) => {
                    ui.colored_label(RED, e);
                }
            }
        }
    }

    // ---- result rendering ----------------------------------------------

    fn auth_result(&mut self, ui: &mut egui::Ui) {
        if self.auth.pending {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("computing…");
            });
        }
        if let Some(e) = self.auth.error.clone() {
            ui.add_space(6.0);
            ui.colored_label(RED, e);
        }
        let Some((kind, v)) = self.auth.result.clone() else {
            return;
        };
        if tab_of(kind) != self.auth.tab {
            return;
        }
        ui.add_space(8.0);
        ui.separator();
        match kind {
            AuthKind::InspectToken => render_token(ui, &v),
            AuthKind::MintToken => render_mint(ui, &v),
            AuthKind::Oauth => render_oauth(ui, &v),
            AuthKind::Pkce => render_pkce(ui, &v),
            AuthKind::SamlInspect => render_saml_inspect(ui, &v),
            AuthKind::SamlVerify => render_saml_verify(ui, &v),
            AuthKind::SamlReplay => render_saml_replay(ui, &v),
            AuthKind::Redirect => render_redirect(ui, &v),
        }
        ui.add_space(4.0);
        ui.collapsing("Raw JSON", |ui| {
            let mut pretty = serde_json::to_string_pretty(&v).unwrap_or_default();
            ui.add(
                egui::TextEdit::multiline(&mut pretty)
                    .code_editor()
                    .desired_width(f32::INFINITY),
            );
        });
    }

    // ---- calls ----------------------------------------------------------

    fn auth_inspect_token(&mut self) {
        let a = &self.auth;
        if a.token.trim().is_empty() {
            self.auth.error = Some("paste a token to inspect".into());
            return;
        }
        let mut req = json!({ "token": a.token.trim() });
        if !a.verify_key.trim().is_empty() {
            req["verify_key"] = json!(a.verify_key.trim());
        }
        self.auth.begin();
        self.backend.auth_inspect_token(req);
    }

    fn auth_mint_token(&mut self) {
        let a = &self.auth;
        let mut req = json!({ "attack": MINT_ATTACKS[a.mint_attack] });
        if !a.token.trim().is_empty() {
            req["token"] = json!(a.token.trim());
        }
        if !a.mint_claims.trim().is_empty() {
            match serde_json::from_str::<Value>(a.mint_claims.trim()) {
                Ok(parsed) => req["claims_override"] = parsed,
                Err(e) => {
                    self.auth.error = Some(format!("claims override is not JSON: {e}"));
                    return;
                }
            }
        }
        if !a.mint_secret.trim().is_empty() {
            req["secret"] = json!(a.mint_secret.trim());
        }
        if !a.mint_key.trim().is_empty() {
            req["key_pem"] = json!(a.mint_key);
        }
        if !a.mint_alg.trim().is_empty() {
            req["alg"] = json!(a.mint_alg.trim());
        }
        if MINT_ATTACKS[a.mint_attack] == "alg-none" {
            req["none_case"] = json!(NONE_CASES[a.mint_none_case]);
        }
        self.auth.begin();
        self.backend.auth_mint_token(req);
    }

    fn auth_analyze_oauth(&mut self) {
        let a = &self.auth;
        let mut req = json!({});
        set(&mut req, "authorize_url", &a.authorize);
        set(&mut req, "redirect", &a.redirect);
        set(&mut req, "token_request_body", &a.token_request);
        set(&mut req, "token_response_json", &a.token_response);
        set(&mut req, "id_token", &a.id_token);
        set(&mut req, "expected_nonce", &a.nonce);
        set(&mut req, "grant_type", &a.grant_type);
        if req.as_object().is_some_and(|o| o.is_empty()) {
            self.auth.error = Some("paste at least one leg of the flow".into());
            return;
        }
        self.auth.begin();
        self.backend.auth_analyze_oauth(req);
    }

    fn auth_check_pkce(&mut self) {
        let a = &self.auth;
        if a.verifier.trim().is_empty() {
            self.auth.error = Some("enter a verifier".into());
            return;
        }
        let mut req =
            json!({ "verifier": a.verifier.trim(), "method": PKCE_METHODS[a.pkce_method] });
        set(&mut req, "challenge", &a.challenge);
        self.auth.begin();
        self.backend.auth_check_pkce(req);
    }

    fn auth_inspect_saml(&mut self) {
        let Some(req) = self.saml_req(false) else {
            return;
        };
        self.auth.begin();
        self.backend.auth_inspect_saml(req);
    }

    fn auth_verify_saml(&mut self) {
        let Some(req) = self.saml_req(true) else {
            return;
        };
        self.auth.begin();
        self.backend.auth_verify_saml(req);
    }

    fn auth_saml_replay(&mut self) {
        let Some(req) = self.saml_req(false) else {
            return;
        };
        self.auth.begin();
        self.backend.auth_saml_replay(req);
    }

    /// The `SamlMessageReq` for the pasted message, or `None` (with an error
    /// shown) when it is empty. `with_cert` adds the cert PEM when given.
    fn saml_req(&mut self, with_cert: bool) -> Option<Value> {
        let a = &self.auth;
        if a.saml_msg.trim().is_empty() {
            self.auth.error = Some("paste a SAML message".into());
            return None;
        }
        let mut req = json!({ "message": a.saml_msg.trim() });
        if with_cert && !a.saml_cert.trim().is_empty() {
            req["cert_pem"] = json!(a.saml_cert);
        }
        Some(req)
    }

    fn auth_redirect_mutations(&mut self) {
        let a = &self.auth;
        if a.registered.trim().is_empty() || a.attacker.trim().is_empty() {
            self.auth.error = Some("enter a registered redirect_uri and an attacker host".into());
            return;
        }
        let req = json!({ "registered": a.registered.trim(), "attacker_host": a.attacker.trim() });
        self.auth.begin();
        self.backend.auth_redirect_mutations(req);
    }

    fn auth_redirect_scan(&mut self, dry_run: bool) {
        let a = &self.auth;
        if a.scan_url.trim().is_empty() || a.scan_attacker.trim().is_empty() {
            self.auth.scan_plan =
                Some(Err("enter an authorization URL and an attacker host".into()));
            return;
        }
        let redirect_uri = opt(&a.scan_redirect_uri);
        let session_profile = opt(&a.scan_profile);
        let req = pb::StartOAuthRedirectRequest {
            authorize_url: a.scan_url.trim().to_string(),
            redirect_uri,
            attacker_host: a.scan_attacker.trim().to_string(),
            rate_per_s: a.scan_rate,
            max_requests: a.scan_max,
            timeout_ms: 0,
            max_duration_ms: 0,
            session_profile,
            dry_run,
        };
        self.auth.scan_busy = true;
        self.auth.scan_plan = None;
        self.backend.oauth_redirect_scan(req);
    }

    // ---- replies and context actions -----------------------------------

    pub(super) fn auth_reply(&mut self, r: Reply) {
        match r {
            Reply::Auth(kind, v) => {
                self.auth.pending = false;
                self.auth.error = None;
                self.auth.result = Some((kind, *v));
            }
            Reply::AuthRedirectScan(j) => {
                self.auth.scan_busy = false;
                if j.state == "preview" {
                    self.auth.scan_plan = Some(Ok(*j));
                } else {
                    self.auth.scan_plan = None;
                    self.log
                        .info(format!("redirect scan started as job #{}", j.id));
                    self.fuzzer_reply(Reply::JobStarted(j));
                    self.view = View::Fuzzer;
                }
            }
            _ => {}
        }
    }

    /// A failed Auth call: shown in the view, not the log. Returns whether it
    /// handled `op`.
    pub(super) fn auth_error(&mut self, op: &'static str, err: &ApiError) -> bool {
        let msg = format!("[{}] {}", err.code, err.message);
        match op {
            "StartOAuthRedirect" => {
                self.auth.scan_busy = false;
                self.auth.scan_plan = Some(Err(msg));
                true
            }
            "AuthInspectToken"
            | "AuthMintToken"
            | "AuthAnalyzeOAuth"
            | "AuthCheckPkce"
            | "AuthInspectSaml"
            | "AuthVerifySaml"
            | "AuthSamlReplay"
            | "AuthRedirectMutations" => {
                self.auth.pending = false;
                self.auth.error = Some(msg);
                true
            }
            _ => false,
        }
    }

    /// Fetch a flow and send it to the Auth workbench (context action
    /// `auth.send_to`).
    pub(super) fn open_auth_flow(&mut self, id: i64) {
        self.backend.get_flow(id, 0, VIEW_BYTES, FlowPurpose::Auth);
    }

    /// Prefill the redirect scan with a URL and show the workbench (site-map
    /// context action `auth.send_node`).
    pub(super) fn open_auth_url(&mut self, url: String) {
        self.auth.scan_url = url.clone();
        self.auth.authorize = url;
        self.auth.tab = AuthTab::Redirect;
        self.view = View::Auth;
    }

    /// A flow fetched for the Auth workbench: reconstruct its request URL and
    /// prefill the redirect scan and OAuth analysis.
    pub(super) fn auth_from_flow(&mut self, f: pb::Flow) {
        match request_url(&f) {
            Some(url) => self.open_auth_url(url),
            None => {
                self.open_auth_url(String::new());
                self.log
                    .info(format!("flow #{} has no request line to prefill", f.id));
            }
        }
    }
}

impl AuthUi {
    /// Mark a compute in flight and clear the last error.
    fn begin(&mut self) {
        self.pending = true;
        self.error = None;
    }
}

// ---- small UI helpers ------------------------------------------------------

/// A two-column grid row: a label and a full-width single-line field.
fn field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    );
    ui.end_row();
}

/// A multi-line, full-width code field of `rows` rows.
fn text_area(ui: &mut egui::Ui, value: &mut String, rows: usize) {
    ui.add(
        egui::TextEdit::multiline(value)
            .code_editor()
            .desired_rows(rows)
            .desired_width(f32::INFINITY),
    );
}

/// Copy `value` into the request under `key` when it is not blank.
fn set(req: &mut Value, key: &str, value: &str) {
    if !value.trim().is_empty() {
        req[key] = json!(value.trim());
    }
}

/// `Some(trimmed)` when not blank, else `None` (for optional proto fields).
fn opt(value: &str) -> Option<String> {
    let t = value.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// The request URL of a flow: `{scheme}://{host}:{port}{target}` where the
/// target is the HTTP/1.x request-line path or the HTTP/2 `:path` header.
pub(super) fn request_url(f: &pb::Flow) -> Option<String> {
    if f.host.is_empty() || f.port == 0 {
        return None;
    }
    let data = f.request.as_ref()?.head.as_ref().map(|h| &h.data)?;
    let text = String::from_utf8_lossy(data);
    let target = if text.starts_with(':') {
        text.lines()
            .find_map(|l| l.strip_prefix(":path:"))
            .map(|v| v.trim())?
            .to_string()
    } else {
        text.lines().next()?.split_whitespace().nth(1)?.to_string()
    };
    let scheme = if f.scheme.is_empty() {
        "https"
    } else {
        &f.scheme
    };
    if target.starts_with("http://") || target.starts_with("https://") {
        return Some(target);
    }
    Some(format!("{scheme}://{}:{}{target}", f.host, f.port))
}

// ---- result renderers (mirror the CLI's human text) ------------------------

fn severity_color(sev: &str) -> egui::Color32 {
    match sev {
        "high" | "critical" => RED,
        "medium" => AMBER,
        _ => GREEN,
    }
}

fn render_token(ui: &mut egui::Ui, v: &Value) {
    ui.label(format!(
        "alg: {}{}",
        v["alg"].as_str().unwrap_or("(none)"),
        if v["alg_supported"].as_bool().unwrap_or(false) {
            ""
        } else {
            "  (not verifiable here)"
        }
    ));
    if let Some(kid) = v["kid"].as_str() {
        ui.label(format!("kid: {kid}"));
    }
    ui.label(format!(
        "header: {}",
        serde_json::to_string(&v["header"]).unwrap_or_default()
    ));
    ui.label(format!(
        "claims: {}",
        serde_json::to_string(&v["claims"]).unwrap_or_default()
    ));
    for n in v["claims_review"]["notes"].as_array().into_iter().flatten() {
        ui.colored_label(AMBER, format!("• {}", n.as_str().unwrap_or_default()));
    }
    match v["verified"].as_bool() {
        Some(true) => ui.colored_label(GREEN, "signature: VALID"),
        Some(false) => ui.colored_label(RED, "signature: INVALID"),
        None => ui.label(format!(
            "signature: not checked{}",
            v["verify_error"]
                .as_str()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        )),
    };
}

fn render_mint(ui: &mut egui::Ui, v: &Value) {
    ui.label(RichText::new(v["note"].as_str().unwrap_or_default()).italics());
    let mut token = v["token"].as_str().unwrap_or_default().to_string();
    ui.add(
        egui::TextEdit::multiline(&mut token)
            .code_editor()
            .desired_rows(3)
            .desired_width(f32::INFINITY),
    );
}

fn render_checks(ui: &mut egui::Ui, v: &Value) {
    let checks = v["checks"].as_array().cloned().unwrap_or_default();
    if checks.is_empty() {
        ui.colored_label(GREEN, "no issues");
        return;
    }
    ui.label(format!("{} issue(s):", checks.len()));
    for c in &checks {
        let sev = c["severity"].as_str().unwrap_or_default();
        ui.colored_label(
            severity_color(sev),
            format!(
                "[{}] {} — {}",
                sev,
                c["title"].as_str().unwrap_or_default(),
                c["detail"].as_str().unwrap_or_default()
            ),
        );
    }
}

fn render_oauth(ui: &mut egui::Ui, v: &Value) {
    ui.label(format!(
        "flow: {}{}",
        v["flow_kind"].as_str().unwrap_or("(unknown)"),
        if v["is_oidc"].as_bool().unwrap_or(false) {
            "  (OIDC)"
        } else {
            ""
        }
    ));
    render_checks(ui, v);
}

fn render_pkce(ui: &mut egui::Ui, v: &Value) {
    ui.label(format!(
        "method: {}",
        v["method"].as_str().unwrap_or_default()
    ));
    ui.label(format!(
        "challenge: {}",
        v["computed_challenge"].as_str().unwrap_or_default()
    ));
    if let Some(ch) = v["check"].as_object() {
        let matches = ch["matches"].as_bool().unwrap_or(false);
        ui.colored_label(
            if matches { GREEN } else { RED },
            format!("match: {}", if matches { "YES" } else { "NO" }),
        );
        for n in ch["notes"].as_array().into_iter().flatten() {
            ui.label(format!("• {}", n.as_str().unwrap_or_default()));
        }
    }
}

fn render_saml_inspect(ui: &mut egui::Ui, v: &Value) {
    let d = &v["doc"];
    ui.label(format!(
        "binding: {}   kind: {}",
        v["binding"].as_str().unwrap_or_default(),
        d["kind"].as_str().unwrap_or_default()
    ));
    if let Some(iss) = d["issuer"].as_str() {
        ui.label(format!("issuer: {iss}"));
    }
    ui.label(format!(
        "signatures: {}   assertions: {}",
        d["signatures"].as_array().map_or(0, Vec::len),
        d["assertions"].as_array().map_or(0, Vec::len)
    ));
    let issues = d["issues"].as_array().cloned().unwrap_or_default();
    if issues.is_empty() {
        ui.colored_label(GREEN, "no issues");
        return;
    }
    ui.label(format!("{} issue(s):", issues.len()));
    for i in &issues {
        let sev = i["severity"].as_str().unwrap_or_default();
        ui.colored_label(
            severity_color(sev),
            format!(
                "[{}] {} — {}",
                sev,
                i["title"].as_str().unwrap_or_default(),
                i["detail"].as_str().unwrap_or_default()
            ),
        );
    }
}

fn render_saml_verify(ui: &mut egui::Ui, v: &Value) {
    let r = &v["report"];
    let ok = r["verified"].as_bool().unwrap_or(false);
    ui.colored_label(
        if ok { GREEN } else { RED },
        if ok {
            "verified: YES — every signature checks out"
        } else {
            "verified: NO"
        },
    );
    for s in r["signatures"].as_array().into_iter().flatten() {
        let sok = s["verified"].as_bool().unwrap_or(false);
        ui.colored_label(
            if sok { GREEN } else { RED },
            format!(
                "over <{}>: {}{}",
                s["over_element"].as_str().unwrap_or_default(),
                if sok { "ok" } else { "FAILED" },
                if s["used_embedded_cert"].as_bool().unwrap_or(false) {
                    "  (embedded cert — confirm it is the IdP's)"
                } else {
                    ""
                }
            ),
        );
        for p in s["problems"].as_array().into_iter().flatten() {
            ui.label(format!("   • {}", p.as_str().unwrap_or_default()));
        }
    }
}

fn render_saml_replay(ui: &mut egui::Ui, v: &Value) {
    let tpls = v["templates"].as_array().cloned().unwrap_or_default();
    if tpls.is_empty() {
        ui.colored_label(AMBER, "no signed assertion found — nothing to wrap");
        return;
    }
    ui.label(format!("{} replay template(s):", tpls.len()));
    for x in &tpls {
        ui.label(
            RichText::new(format!(
                "{} — {}",
                x["name"].as_str().unwrap_or_default(),
                x["description"].as_str().unwrap_or_default()
            ))
            .strong(),
        );
        if let Some(post) = x["post"].as_str() {
            let mut post = post.to_string();
            ui.add(
                egui::TextEdit::multiline(&mut post)
                    .code_editor()
                    .desired_rows(2)
                    .desired_width(f32::INFINITY),
            );
        }
    }
}

fn render_redirect(ui: &mut egui::Ui, v: &Value) {
    let muts = v["mutations"].as_array().cloned().unwrap_or_default();
    ui.label(format!(
        "{} candidate(s) for {} (attacker host {}):",
        muts.len(),
        v["registered"].as_str().unwrap_or_default(),
        v["attacker_host"].as_str().unwrap_or_default()
    ));
    for m in &muts {
        let sev = m["severity"].as_str().unwrap_or_default();
        ui.colored_label(
            severity_color(sev),
            format!(
                "[{}] {}   {}",
                sev,
                m["name"].as_str().unwrap_or_default(),
                m["redirect_uri"].as_str().unwrap_or_default()
            ),
        );
    }
}
