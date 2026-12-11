//! The Auth workbench (SAML / OAuth2 / OIDC), compute side (P5).
//!
//! Thin wrappers over the pure [`oxytalon_auth`] crate: JWT inspection and
//! token minting, OAuth/OIDC flow and PKCE analysis, SAML inspection,
//! signature verification and replay-template (XSW) building, and
//! redirect-URI mutation generation. Everything here is read-only compute:
//! nothing is sent to a target, stored or audited. Sending (the active
//! redirect-URI scan) is the `oauth_redirect` job in P6.
//!
//! The results are JSON, returned to clients through the `OrganizerJsonReply`
//! envelope, so no new proto messages or `convert` code per field. The
//! requests are the small serde structs below (one `*_json` string each).
//!
//! All of it is gated on the `auth` module ([`Engine::require_module`]), so a
//! project that switches the workbench off refuses these calls.

use oxytalon_auth::{oauth, redirect, saml, tokens};
use oxytalon_model::Error;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;

const MODULE: &str = "auth";

/// Map a workbench error (bad token, bad key, unsupported alg, malformed
/// XML) to an invalid-argument error for the caller.
fn bad(e: oxytalon_auth::AuthError) -> Error {
    Error::invalid(e.to_string())
}

/// Seconds since the Unix epoch, for judging `exp`/`nbf` when the caller
/// gives no `now`.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Request shapes (deserialized from the client's JSON)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct InspectTokenReq {
    pub token: String,
    /// HMAC secret (HS*) or RSA public-key PEM (RS*/PS*) to verify with.
    pub verify_key: Option<String>,
    pub now: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AnalyzeOAuthReq {
    /// The authorization request: a full URL or a bare query string.
    pub authorize_url: Option<String>,
    /// The authorization request as explicit parameter pairs.
    pub authorize_params: Option<Vec<(String, String)>>,
    /// The redirect/callback target (a `Location` value).
    pub redirect: Option<String>,
    /// The token-endpoint request body (form-encoded).
    pub token_request_body: Option<String>,
    /// The token-endpoint response (JSON).
    pub token_response_json: Option<String>,
    /// An `id_token` to review on its own.
    pub id_token: Option<String>,
    pub expected_nonce: Option<String>,
    /// A `grant_type` to classify when there is no authorization request.
    pub grant_type: Option<String>,
    pub now: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CheckPkceReq {
    pub verifier: String,
    /// The challenge to check against; omit to only compute challenges.
    pub challenge: Option<String>,
    /// `plain` or `S256` (default `S256`).
    pub method: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SamlMessageReq {
    /// A `SAMLRequest`/`SAMLResponse` value (POST or Redirect binding).
    pub message: String,
    /// An RSA public-key or certificate PEM to verify with; omit to use the
    /// certificate embedded in each signature (proves only that *some* key
    /// signed, not whose).
    pub cert_pem: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct MintTokenReq {
    /// `alg-none`, `strip`, `confusion` or `sign`.
    pub attack: String,
    /// The base token to mutate (required for `alg-none`/`strip`/`confusion`).
    pub token: Option<String>,
    /// Build from scratch (for `sign` without a base token).
    pub header: Option<Value>,
    pub claims: Option<Value>,
    /// Claims to merge over the base/built claims before minting.
    pub claims_override: Option<Value>,
    /// HMAC secret for `sign` with HS*.
    pub secret: Option<String>,
    /// RSA private-key PEM for `sign` with RS*, or the server's RSA
    /// public-key PEM for `confusion`.
    pub key_pem: Option<String>,
    /// The algorithm for `sign` (default: the base token's, else HS256).
    pub alg: Option<String>,
    /// Casing for `alg-none`: `lower` (default), `upper`, `title`, `mixed`.
    pub none_case: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RedirectMutationsReq {
    /// The redirect URI the client is registered with.
    pub registered: String,
    /// A host the analyst controls, used to build bypass candidates.
    pub attacker_host: String,
}

// ---------------------------------------------------------------------------
// Engine methods
// ---------------------------------------------------------------------------

impl Engine {
    /// Parse and review a JWT, optionally verifying it, and list the token
    /// attacks the workbench can build.
    pub fn auth_inspect_token(&self, req: InspectTokenReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let jwt = tokens::Jwt::parse(&req.token).map_err(bad)?;
        let alg = jwt.alg();
        let now = req.now.unwrap_or_else(now_secs);
        let review = tokens::review_claims(&jwt.claims, now);

        let (verified, verify_error) = match &req.verify_key {
            None => (None, None),
            Some(key) => match self.build_verify_key(alg, key) {
                Err(e) => (None, Some(e.message)),
                Ok(vk) => match tokens::verify(&jwt, &vk) {
                    Ok(ok) => (Some(ok), None),
                    Err(e) => (None, Some(e.to_string())),
                },
            },
        };

        Ok(json!({
            "header": jwt.header,
            "claims": jwt.claims,
            "alg": alg.map(|a| a.name()),
            "alg_supported": alg.map(|a| a.supported()).unwrap_or(false),
            "kid": jwt.kid(),
            "typ": jwt.typ(),
            "signing_input": jwt.signing_input(),
            "signature_present": !jwt.signature.is_empty(),
            "claims_review": review,
            "verified": verified,
            "verify_error": verify_error,
            "attacks": tokens::attack_catalogue(),
        }))
    }

    fn build_verify_key(
        &self,
        alg: Option<tokens::Alg>,
        key: &str,
    ) -> Result<tokens::VerifyKey, Error> {
        match alg {
            Some(tokens::Alg::Hs256 | tokens::Alg::Hs384 | tokens::Alg::Hs512) | None => {
                Ok(tokens::VerifyKey::Hmac(key.as_bytes().to_vec()))
            }
            Some(_) => {
                let pk = tokens::rsa_public_from_pem(key).map_err(bad)?;
                Ok(tokens::VerifyKey::Rsa(Box::new(pk)))
            }
        }
    }

    /// Classify an OAuth/OIDC flow and run the static checks over whichever
    /// legs the caller supplied.
    pub fn auth_analyze_oauth(&self, req: AnalyzeOAuthReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let now = req.now.unwrap_or_else(now_secs);
        let mut checks: Vec<oauth::Check> = Vec::new();

        let auth_request = if let Some(params) = req.authorize_params {
            Some(oauth::AuthRequest::from_params(params))
        } else {
            req.authorize_url
                .as_deref()
                .map(oauth::AuthRequest::from_url)
        };
        if let Some(ar) = &auth_request {
            checks.extend(oauth::check_auth_request(ar));
        }

        let auth_response = req
            .redirect
            .as_deref()
            .map(oauth::AuthResponse::from_redirect);
        if let Some(resp) = &auth_response {
            checks.extend(oauth::check_auth_response(auth_request.as_ref(), resp));
        }

        let token_request = req
            .token_request_body
            .as_deref()
            .map(oauth::TokenRequest::from_body);
        if let Some(tr) = &token_request {
            checks.extend(oauth::check_token_request(tr));
        }

        let token_response = match &req.token_response_json {
            None => None,
            Some(body) => Some(oauth::TokenResponse::from_json(body.as_bytes()).map_err(bad)?),
        };

        // An id_token to review: from the explicit field, else the one in the
        // callback or the token response.
        let id_token = req
            .id_token
            .clone()
            .or_else(|| auth_response.as_ref().and_then(|r| r.id_token.clone()))
            .or_else(|| token_response.as_ref().and_then(|r| r.id_token.clone()));
        if let Some(idt) = &id_token {
            checks.extend(oauth::check_id_token(
                idt,
                req.expected_nonce.as_deref(),
                now,
            ));
        }

        let flow_kind = auth_request
            .as_ref()
            .map(oauth::classify_request)
            .or_else(|| req.grant_type.as_deref().map(oauth::classify_grant));

        Ok(json!({
            "flow_kind": flow_kind.map(|k| k.name()),
            "is_oidc": auth_request.as_ref().map(oauth::AuthRequest::is_oidc),
            "auth_request": auth_request,
            "auth_response": auth_response,
            "token_request": token_request,
            "token_response": token_response,
            "checks": checks,
        }))
    }

    /// Compute PKCE challenges and, when a challenge is given, check it.
    pub fn auth_check_pkce(&self, req: CheckPkceReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let method = match req.method.as_deref() {
            None | Some("") => tokens::PkceMethod::S256,
            Some(m) => tokens::PkceMethod::parse(m)
                .ok_or_else(|| Error::invalid(format!("unknown PKCE method {m:?}")))?,
        };
        let check = req.challenge.as_deref().map(|c| {
            let r = tokens::pkce_check(&req.verifier, c, method);
            json!({
                "method": r.method.name(),
                "expected": r.expected,
                "given": r.given,
                "matches": r.matches,
                "notes": r.notes,
            })
        });
        Ok(json!({
            "method": method.name(),
            "computed_challenge": tokens::pkce_challenge(&req.verifier, method),
            "plain": tokens::pkce_challenge(&req.verifier, tokens::PkceMethod::Plain),
            "s256": tokens::pkce_challenge(&req.verifier, tokens::PkceMethod::S256),
            "check": check,
        }))
    }

    /// Decode and statically inspect a SAML message.
    pub fn auth_inspect_saml(&self, req: SamlMessageReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let decoded = saml::decode_message(&req.message).map_err(bad)?;
        let doc = saml::inspect(&decoded.xml).map_err(bad)?;
        Ok(json!({
            "binding": decoded.binding,
            "xml": decoded.xml,
            "doc": doc,
        }))
    }

    /// Decode and verify the signatures in a SAML message.
    pub fn auth_verify_saml(&self, req: SamlMessageReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let decoded = saml::decode_message(&req.message).map_err(bad)?;
        let key = match &req.cert_pem {
            None => saml::VerifyKey::Embedded,
            Some(pem) => {
                saml::VerifyKey::Rsa(Box::new(saml::rsa_public_from_cert_pem(pem).map_err(bad)?))
            }
        };
        let report = saml::verify(&decoded.xml, &key).map_err(bad)?;
        Ok(json!({
            "binding": decoded.binding,
            "report": report,
        }))
    }

    /// Build XML Signature Wrapping replay templates from a signed SAML
    /// message. Each keeps the original signed element byte-for-byte and adds
    /// a forged decoy; both bindings are offered for an analyst to replay
    /// against an in-scope service provider.
    pub fn auth_saml_replay(&self, req: SamlMessageReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let decoded = saml::decode_message(&req.message).map_err(bad)?;
        let templates: Vec<Value> = saml::xsw_templates(&decoded.xml)
            .map_err(bad)?
            .into_iter()
            .map(|t| {
                let post = saml::encode_post(t.xml.as_bytes());
                let redirect = saml::encode_redirect(t.xml.as_bytes()).ok();
                json!({
                    "name": t.name,
                    "description": t.description,
                    "xml": t.xml,
                    "post": post,
                    "redirect": redirect,
                })
            })
            .collect();
        Ok(json!({
            "binding": decoded.binding,
            "templates": templates,
        }))
    }

    /// Mint a manipulated token: `alg:none`, signature stripping, RS→HS
    /// algorithm confusion, or a re-signed (tampered) token.
    pub fn auth_mint_token(&self, req: MintTokenReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let base = match &req.token {
            Some(t) => Some(tokens::Jwt::parse(t).map_err(bad)?),
            None => None,
        };
        // The effective claims: the base token's (or the supplied object),
        // with any overrides merged over them.
        let base_claims = base
            .as_ref()
            .map(|j| j.claims.clone())
            .or_else(|| req.claims.clone())
            .unwrap_or_else(|| json!({}));
        let claims = match &req.claims_override {
            Some(ov) => tokens::merge_claims(&base_claims, ov),
            None => base_claims,
        };

        let forged = match req.attack.as_str() {
            "alg-none" | "none" => {
                let jwt = base
                    .as_ref()
                    .ok_or_else(|| Error::invalid("alg-none needs a base token"))?;
                let case = match req.none_case.as_deref() {
                    None | Some("") | Some("lower") => tokens::NoneCase::Lower,
                    Some("upper") => tokens::NoneCase::Upper,
                    Some("title") => tokens::NoneCase::Title,
                    Some("mixed") => tokens::NoneCase::Mixed,
                    Some(c) => return Err(Error::invalid(format!("unknown none casing {c:?}"))),
                };
                tokens::forge_alg_none(jwt, Some(&claims), case).map_err(bad)?
            }
            "strip" | "strip-signature" => {
                let jwt = base
                    .as_ref()
                    .ok_or_else(|| Error::invalid("strip needs a base token"))?;
                tokens::forge_strip_signature(jwt)
            }
            "confusion" | "algorithm-confusion" => {
                let jwt = base
                    .as_ref()
                    .ok_or_else(|| Error::invalid("confusion needs a base token"))?;
                let pem = req.key_pem.as_deref().ok_or_else(|| {
                    Error::invalid("confusion needs key_pem (the RSA public key)")
                })?;
                tokens::forge_algorithm_confusion(jwt, pem, Some(&claims)).map_err(bad)?
            }
            "sign" | "tamper" => {
                let alg = match req.alg.as_deref() {
                    Some(a) => tokens::Alg::parse(a)
                        .ok_or_else(|| Error::invalid(format!("unknown alg {a:?}")))?,
                    None => base
                        .as_ref()
                        .and_then(|j| j.alg())
                        .unwrap_or(tokens::Alg::Hs256),
                };
                let header = base
                    .as_ref()
                    .map(|j| j.header.clone())
                    .or_else(|| req.header.clone())
                    .unwrap_or_else(|| json!({ "typ": "JWT" }));
                let key = self.build_sign_key(alg, &req)?;
                let token = tokens::sign(&header, &claims, alg, &key).map_err(bad)?;
                tokens::Forged {
                    token,
                    note: format!("re-signed as {}", alg.name()),
                }
            }
            other => {
                return Err(Error::invalid(format!(
                    "unknown attack {other:?} (alg-none, strip, confusion, sign)"
                )));
            }
        };

        Ok(json!({
            "token": forged.token,
            "note": forged.note,
        }))
    }

    fn build_sign_key(
        &self,
        alg: tokens::Alg,
        req: &MintTokenReq,
    ) -> Result<tokens::SignKey, Error> {
        match alg {
            tokens::Alg::Hs256 | tokens::Alg::Hs384 | tokens::Alg::Hs512 => {
                let secret = req
                    .secret
                    .as_deref()
                    .ok_or_else(|| Error::invalid("signing with HS* needs a secret"))?;
                Ok(tokens::SignKey::Hmac(secret.as_bytes().to_vec()))
            }
            _ => {
                let pem = req.key_pem.as_deref().ok_or_else(|| {
                    Error::invalid("signing with RS* needs key_pem (an RSA private key)")
                })?;
                let sk = tokens::rsa_private_from_pem(pem).map_err(bad)?;
                Ok(tokens::SignKey::Rsa(Box::new(sk)))
            }
        }
    }

    /// The redirect-URI bypass candidates for a registered URI and an
    /// attacker-controlled host. This is the compute preview; the active scan
    /// that sends them is the `oauth_redirect` job (P6).
    pub fn auth_redirect_mutations(&self, req: RedirectMutationsReq) -> Result<Value, Error> {
        self.require_module(MODULE)?;
        let muts = redirect::mutations(&req.registered, &req.attacker_host);
        Ok(json!({
            "registered": req.registered,
            "attacker_host": req.attacker_host,
            "count": muts.len(),
            "mutations": muts,
        }))
    }
}
