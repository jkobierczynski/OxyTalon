//! `oxytalon auth`: the Auth workbench (SAML / OAuth2 / OIDC). Read-only
//! compute — nothing is sent to a target. Inspect and mint JWTs, analyse
//! OAuth/OIDC flows, check PKCE, inspect/verify/replay SAML, and generate
//! redirect-URI bypass candidates. The active redirect scan that sends
//! requests is a fuzz-style job (P6), not here.

use std::path::PathBuf;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::ws::read_input;
use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum AuthCmd {
    /// JWT: inspect a token or mint a manipulated one.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Analyse an OAuth 2.0 / OIDC flow: classify it and run the static
    /// checks over whichever legs you supply.
    Oauth {
        /// The authorization request: a full URL or a bare query string.
        #[arg(long)]
        authorize: Option<String>,
        /// The redirect/callback target (a `Location` value).
        #[arg(long)]
        redirect: Option<String>,
        /// The token-endpoint request body (form-encoded).
        #[arg(long)]
        token_request: Option<String>,
        /// The token-endpoint response (JSON).
        #[arg(long)]
        token_response: Option<String>,
        /// An `id_token` to review on its own.
        #[arg(long)]
        id_token: Option<String>,
        /// The nonce expected in the id_token.
        #[arg(long)]
        nonce: Option<String>,
        /// A `grant_type` to classify when there is no authorization request.
        #[arg(long)]
        grant_type: Option<String>,
    },
    /// PKCE: compute the code challenge for a verifier, and check it against
    /// a given challenge.
    Pkce {
        verifier: String,
        /// The challenge to check against; omit to only compute.
        #[arg(long)]
        challenge: Option<String>,
        /// `plain` or `S256` (default `S256`).
        #[arg(long)]
        method: Option<String>,
    },
    /// SAML: inspect, verify or build replay (XSW) templates.
    #[command(subcommand)]
    Saml(SamlCmd),
    /// OAuth redirect-URI bypass candidates for a registered URI and a host
    /// you control. The compute preview; the active scan is `redirect-scan`.
    Redirect {
        /// The redirect URI the client is registered with.
        registered: String,
        /// A host you control, used to build the candidates.
        attacker_host: String,
    },
    /// Active redirect-URI scan: send each bypass candidate to the
    /// authorization endpoint through the scope-checked connector and flag
    /// the ones the server honours. A Send-class job; findings have source
    /// `auth`.
    #[command(name = "redirect-scan")]
    RedirectScan {
        /// The captured authorization request URL (endpoint + query,
        /// including the registered redirect_uri).
        authorize_url: String,
        /// A host you control, the marker for the bypass candidates.
        attacker_host: String,
        /// The registered redirect_uri to mutate, when the URL carries none.
        #[arg(long)]
        redirect_uri: Option<String>,
        /// Requests per second (0: 10).
        #[arg(long, default_value_t = 0.0)]
        rate: f64,
        /// The most probes to send (0: 200; at most 2000).
        #[arg(long, default_value_t = 0)]
        max_requests: u64,
        /// Per-request timeout in milliseconds (0: 15000).
        #[arg(long, default_value_t = 0)]
        timeout_ms: u64,
        /// Stop after this long in milliseconds (0: no limit).
        #[arg(long, default_value_t = 0)]
        max_duration_ms: u64,
        /// Send under this session profile (name or id).
        #[arg(long)]
        session_profile: Option<String>,
        /// Check and describe the scan without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Return as soon as the job starts, without waiting for it.
        #[arg(long)]
        no_wait: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum TokenCmd {
    /// Parse and review a JWT, optionally verifying its signature.
    Inspect {
        /// The token (`-` reads stdin). A `Bearer ` prefix is stripped.
        token: String,
        /// Verify with this key: an HMAC secret (HS*) or an RSA public-key
        /// PEM file (RS*/PS*; `@FILE`).
        #[arg(long)]
        verify_key: Option<String>,
        /// Unix seconds to judge exp/nbf against (default: now).
        #[arg(long)]
        now: Option<i64>,
    },
    /// Mint a manipulated token and print it.
    Mint {
        /// `alg-none`, `strip`, `confusion` or `sign`.
        attack: String,
        /// The base token (`-` reads stdin). Required for
        /// alg-none/strip/confusion.
        #[arg(long)]
        token: Option<String>,
        /// Claims to merge over the base/built claims (JSON).
        #[arg(long)]
        claims_override: Option<String>,
        /// HMAC secret for `sign` with HS*.
        #[arg(long)]
        secret: Option<String>,
        /// A PEM file: the RSA private key for `sign` with RS*, or the
        /// server's RSA public key for `confusion`.
        #[arg(long, value_name = "FILE")]
        key_pem: Option<PathBuf>,
        /// The algorithm for `sign` (default: the base token's, else HS256).
        #[arg(long)]
        alg: Option<String>,
        /// Casing for `alg-none`: `lower` (default), `upper`, `title`, `mixed`.
        #[arg(long)]
        none_case: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum SamlCmd {
    /// Decode and statically inspect a SAML message (POST or Redirect
    /// binding), listing its issues.
    Inspect {
        /// The `SAMLRequest`/`SAMLResponse` value (`-` reads stdin).
        message: String,
    },
    /// Decode and verify the signatures in a SAML message.
    Verify {
        /// The SAML message (`-` reads stdin).
        message: String,
        /// Verify with this RSA public-key or certificate PEM file; omit to
        /// use the certificate embedded in each signature.
        #[arg(long, value_name = "FILE")]
        cert: Option<PathBuf>,
    },
    /// Build XML Signature Wrapping replay templates from a signed message.
    /// Each keeps the original signed element and adds a forged decoy, with
    /// both bindings to replay against an in-scope service provider.
    Replay {
        /// The signed SAML message (`-` reads stdin).
        message: String,
    },
}

fn parse(r: pb::OrganizerJsonReply) -> Result<Value, Error> {
    serde_json::from_str(&r.json).map_err(|e| Error::internal(format!("bad reply: {e}")))
}

/// A value that may be `@FILE` (read the file) or literal text; `-` reads
/// stdin either way.
pub(crate) fn value_or_file(s: &str) -> Result<String, Error> {
    if let Some(path) = s.strip_prefix('@') {
        return String::from_utf8(read_input(std::path::Path::new(path))?)
            .map_err(|_| Error::invalid(format!("{path} is not UTF-8 text")));
    }
    if s == "-" {
        return String::from_utf8(read_input(std::path::Path::new("-"))?)
            .map_err(|_| Error::invalid("stdin is not UTF-8 text".to_string()));
    }
    Ok(s.to_string())
}

fn read_pem(p: &std::path::Path) -> Result<String, Error> {
    String::from_utf8(read_input(p)?)
        .map_err(|_| Error::invalid(format!("{} is not UTF-8 text", p.display())))
}

pub(crate) async fn auth(cmd: AuthCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        AuthCmd::Token(TokenCmd::Inspect {
            token,
            verify_key,
            now,
        }) => {
            let token = value_or_file(&token)?;
            let verify_key = verify_key.map(|k| value_or_file(&k)).transpose()?;
            let mut req = json!({ "token": token });
            if let Some(k) = verify_key {
                req["verify_key"] = json!(k);
            }
            if let Some(n) = now {
                req["now"] = json!(n);
            }
            let v = call(c, Op::InspectToken, req).await?;
            out.ok(&v, || inspect_token_text(&v));
        }
        AuthCmd::Token(TokenCmd::Mint {
            attack,
            token,
            claims_override,
            secret,
            key_pem,
            alg,
            none_case,
        }) => {
            let mut req = json!({ "attack": attack });
            if let Some(t) = token {
                req["token"] = json!(value_or_file(&t)?);
            }
            if let Some(o) = claims_override {
                let parsed: Value = serde_json::from_str(&o)
                    .map_err(|e| Error::invalid(format!("claims_override is not JSON: {e}")))?;
                req["claims_override"] = parsed;
            }
            if let Some(s) = secret {
                req["secret"] = json!(s);
            }
            if let Some(p) = key_pem {
                req["key_pem"] = json!(read_pem(&p)?);
            }
            if let Some(a) = alg {
                req["alg"] = json!(a);
            }
            if let Some(nc) = none_case {
                req["none_case"] = json!(nc);
            }
            let v = call(c, Op::MintToken, req).await?;
            out.ok(&v, || {
                format!(
                    "{}\n({})",
                    v["token"].as_str().unwrap_or_default(),
                    v["note"].as_str().unwrap_or_default()
                )
            });
        }
        AuthCmd::Oauth {
            authorize,
            redirect,
            token_request,
            token_response,
            id_token,
            nonce,
            grant_type,
        } => {
            let mut req = json!({});
            set(&mut req, "authorize_url", authorize);
            set(&mut req, "redirect", redirect);
            set(&mut req, "token_request_body", token_request);
            set(&mut req, "token_response_json", token_response);
            set(&mut req, "id_token", id_token);
            set(&mut req, "expected_nonce", nonce);
            set(&mut req, "grant_type", grant_type);
            let v = call(c, Op::AnalyzeOAuth, req).await?;
            out.ok(&v, || oauth_text(&v));
        }
        AuthCmd::Pkce {
            verifier,
            challenge,
            method,
        } => {
            let mut req = json!({ "verifier": verifier });
            set(&mut req, "challenge", challenge);
            set(&mut req, "method", method);
            let v = call(c, Op::CheckPkce, req).await?;
            out.ok(&v, || pkce_text(&v));
        }
        AuthCmd::Saml(SamlCmd::Inspect { message }) => {
            let req = json!({ "message": value_or_file(&message)? });
            let v = call(c, Op::InspectSaml, req).await?;
            out.ok(&v, || saml_inspect_text(&v));
        }
        AuthCmd::Saml(SamlCmd::Verify { message, cert }) => {
            let mut req = json!({ "message": value_or_file(&message)? });
            if let Some(p) = cert {
                req["cert_pem"] = json!(read_pem(&p)?);
            }
            let v = call(c, Op::VerifySaml, req).await?;
            out.ok(&v, || saml_verify_text(&v));
        }
        AuthCmd::Saml(SamlCmd::Replay { message }) => {
            let req = json!({ "message": value_or_file(&message)? });
            let v = call(c, Op::SamlReplay, req).await?;
            out.ok(&v, || saml_replay_text(&v));
        }
        AuthCmd::Redirect {
            registered,
            attacker_host,
        } => {
            let req = json!({ "registered": registered, "attacker_host": attacker_host });
            let v = call(c, Op::RedirectMutations, req).await?;
            out.ok(&v, || redirect_text(&v));
        }
        AuthCmd::RedirectScan {
            authorize_url,
            attacker_host,
            redirect_uri,
            rate,
            max_requests,
            timeout_ms,
            max_duration_ms,
            session_profile,
            dry_run,
            no_wait,
        } => {
            let req = pb::StartOAuthRedirectRequest {
                authorize_url,
                redirect_uri,
                attacker_host,
                rate_per_s: rate,
                max_requests,
                timeout_ms,
                max_duration_ms,
                session_profile,
                dry_run,
            };
            let job = c.start_o_auth_redirect(req).await.map_err(st)?.into_inner();
            if dry_run || no_wait {
                out.ok(&job, || human_job(&job));
                return Ok(());
            }
            let job = wait_job(c, job.id).await?;
            out.ok(&job, || {
                format!(
                    "{}\n\nread what was found with `oxytalon findings list --source auth`",
                    human_job(&job)
                )
            });
        }
    }
    Ok(())
}

/// Poll a job until it leaves a running state.
async fn wait_job(c: &mut Client, id: i64) -> Result<pb::Job, Error> {
    loop {
        let j = c
            .get_job(pb::GetJobRequest { id })
            .await
            .map_err(st)?
            .into_inner();
        if !matches!(j.state.as_str(), "queued" | "running" | "paused") {
            return Ok(j);
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

fn human_job(j: &pb::Job) -> String {
    format!(
        "job {} ({}): {} — {} sent, {} refused, {} errors",
        j.id, j.kind, j.state, j.sent, j.refused, j.errors
    )
}

fn set(req: &mut Value, key: &str, value: Option<String>) {
    if let Some(v) = value {
        req[key] = json!(v);
    }
}

enum Op {
    InspectToken,
    AnalyzeOAuth,
    CheckPkce,
    InspectSaml,
    VerifySaml,
    SamlReplay,
    MintToken,
    RedirectMutations,
}

async fn call(c: &mut Client, op: Op, req: Value) -> Result<Value, Error> {
    let r = pb::AuthJsonRequest {
        json: req.to_string(),
    };
    let reply = match op {
        Op::InspectToken => c.auth_inspect_token(r).await,
        Op::AnalyzeOAuth => c.auth_analyze_o_auth(r).await,
        Op::CheckPkce => c.auth_check_pkce(r).await,
        Op::InspectSaml => c.auth_inspect_saml(r).await,
        Op::VerifySaml => c.auth_verify_saml(r).await,
        Op::SamlReplay => c.auth_saml_replay(r).await,
        Op::MintToken => c.auth_mint_token(r).await,
        Op::RedirectMutations => c.auth_redirect_mutations(r).await,
    };
    parse(reply.map_err(st)?.into_inner())
}

// --- human-readable renderings ---------------------------------------------

fn inspect_token_text(v: &Value) -> String {
    let mut t = vec![format!(
        "alg: {}{}",
        v["alg"].as_str().unwrap_or("(none)"),
        if v["alg_supported"].as_bool().unwrap_or(false) {
            ""
        } else {
            " (not verifiable here)"
        }
    )];
    if let Some(kid) = v["kid"].as_str() {
        t.push(format!("kid: {kid}"));
    }
    t.push(format!(
        "header: {}",
        serde_json::to_string(&v["header"]).unwrap_or_default()
    ));
    t.push(format!(
        "claims: {}",
        serde_json::to_string(&v["claims"]).unwrap_or_default()
    ));
    for n in v["claims_review"]["notes"].as_array().into_iter().flatten() {
        t.push(format!("  - {}", n.as_str().unwrap_or_default()));
    }
    match v["verified"].as_bool() {
        Some(true) => t.push("signature: VALID".into()),
        Some(false) => t.push("signature: INVALID".into()),
        None => {
            if let Some(e) = v["verify_error"].as_str() {
                t.push(format!("signature: not checked ({e})"));
            }
        }
    }
    t.join("\n")
}

fn checks_text(v: &Value, t: &mut Vec<String>) {
    for c in v["checks"].as_array().into_iter().flatten() {
        t.push(format!(
            "  [{}] {} — {}",
            c["severity"].as_str().unwrap_or_default(),
            c["title"].as_str().unwrap_or_default(),
            c["detail"].as_str().unwrap_or_default()
        ));
    }
}

fn oauth_text(v: &Value) -> String {
    let mut t = vec![format!(
        "flow: {}{}",
        v["flow_kind"].as_str().unwrap_or("(unknown)"),
        if v["is_oidc"].as_bool().unwrap_or(false) {
            " (OIDC)"
        } else {
            ""
        }
    )];
    let n = v["checks"].as_array().map_or(0, Vec::len);
    t.push(if n == 0 {
        "no issues".into()
    } else {
        format!("{n} issue(s):")
    });
    checks_text(v, &mut t);
    t.join("\n")
}

fn pkce_text(v: &Value) -> String {
    let mut t = vec![format!(
        "method: {}\nchallenge: {}",
        v["method"].as_str().unwrap_or_default(),
        v["computed_challenge"].as_str().unwrap_or_default()
    )];
    if let Some(ch) = v["check"].as_object() {
        t.push(format!(
            "match: {}",
            if ch["matches"].as_bool().unwrap_or(false) {
                "YES"
            } else {
                "NO"
            }
        ));
        for n in ch["notes"].as_array().into_iter().flatten() {
            t.push(format!("  - {}", n.as_str().unwrap_or_default()));
        }
    }
    t.join("\n")
}

fn saml_inspect_text(v: &Value) -> String {
    let d = &v["doc"];
    let mut t = vec![format!(
        "binding: {}  kind: {}",
        v["binding"].as_str().unwrap_or_default(),
        d["kind"].as_str().unwrap_or_default()
    )];
    if let Some(iss) = d["issuer"].as_str() {
        t.push(format!("issuer: {iss}"));
    }
    t.push(format!(
        "signatures: {}  assertions: {}",
        d["signatures"].as_array().map_or(0, Vec::len),
        d["assertions"].as_array().map_or(0, Vec::len)
    ));
    let issues = d["issues"].as_array().cloned().unwrap_or_default();
    t.push(if issues.is_empty() {
        "no issues".into()
    } else {
        format!("{} issue(s):", issues.len())
    });
    for i in &issues {
        t.push(format!(
            "  [{}] {} — {}",
            i["severity"].as_str().unwrap_or_default(),
            i["title"].as_str().unwrap_or_default(),
            i["detail"].as_str().unwrap_or_default()
        ));
    }
    t.join("\n")
}

fn saml_verify_text(v: &Value) -> String {
    let r = &v["report"];
    let mut t = vec![format!(
        "verified: {}",
        if r["verified"].as_bool().unwrap_or(false) {
            "YES — every signature checks out"
        } else {
            "NO"
        }
    )];
    for s in r["signatures"].as_array().into_iter().flatten() {
        t.push(format!(
            "  over <{}>: {}{}",
            s["over_element"].as_str().unwrap_or_default(),
            if s["verified"].as_bool().unwrap_or(false) {
                "ok"
            } else {
                "FAILED"
            },
            if s["used_embedded_cert"].as_bool().unwrap_or(false) {
                " (embedded cert — confirm it is the IdP's)"
            } else {
                ""
            }
        ));
        for p in s["problems"].as_array().into_iter().flatten() {
            t.push(format!("    - {}", p.as_str().unwrap_or_default()));
        }
    }
    t.join("\n")
}

fn saml_replay_text(v: &Value) -> String {
    let tpls = v["templates"].as_array().cloned().unwrap_or_default();
    if tpls.is_empty() {
        return "no signed assertion found — nothing to wrap".into();
    }
    let mut t = vec![format!("{} replay template(s):", tpls.len())];
    for x in &tpls {
        t.push(format!(
            "  {} — {}",
            x["name"].as_str().unwrap_or_default(),
            x["description"].as_str().unwrap_or_default()
        ));
        if let Some(post) = x["post"].as_str() {
            t.push(format!("    SAMLResponse (POST): {post}"));
        }
    }
    t.join("\n")
}

fn redirect_text(v: &Value) -> String {
    let muts = v["mutations"].as_array().cloned().unwrap_or_default();
    let mut t = vec![format!(
        "{} candidate(s) for {} (attacker host {}):",
        muts.len(),
        v["registered"].as_str().unwrap_or_default(),
        v["attacker_host"].as_str().unwrap_or_default()
    )];
    for m in &muts {
        t.push(format!(
            "  [{}] {:<20} {}",
            m["severity"].as_str().unwrap_or_default(),
            m["name"].as_str().unwrap_or_default(),
            m["redirect_uri"].as_str().unwrap_or_default()
        ));
    }
    t.join("\n")
}
