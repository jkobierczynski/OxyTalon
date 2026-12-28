//! `oxytalon session`: session profiles (cookie jar, variables, extraction
//! and injection rules, macros) used with `--session-profile` by `replay
//! send`, `fuzz start` and `race`.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, st};

#[derive(Subcommand)]
pub(crate) enum SessionCmd {
    /// Create an empty profile.
    New { name: String },
    /// List profiles.
    List,
    /// Show a profile: rules, macros, cookies and variables.
    Show { profile: String },
    /// Delete a profile (the flows it sent stay).
    Rm { profile: String },
    /// Extraction and injection rules.
    #[command(subcommand)]
    Rule(RuleCmd),
    /// Macros: requests run before the main one (or when its response
    /// matches), with their own extraction rules.
    #[command(subcommand)]
    Macro(MacroCmd),
    /// The session check: a request that tells whether the profile is
    /// still logged in, and the macro that logs in again when it is not.
    #[command(subcommand)]
    Check(CheckCmd),
    /// The cookie jar.
    #[command(subcommand)]
    Jar(JarCmd),
    /// Set or remove a variable by hand.
    #[command(subcommand)]
    Var(VarCmd),
    /// Track browser cookies: proxied traffic to these hosts (`host` or
    /// `*.domain`) updates the jar. No hosts stops tracking.
    Track { profile: String, hosts: Vec<String> },
    /// The flows a profile sent for a flow (macro steps, a retried attempt,
    /// token requests).
    Flows { flow_id: i64 },
    /// The credential: what authenticates the profile's requests, applied
    /// after the rules (people only).
    #[command(subcommand)]
    Credential(CredentialCmd),
    /// The request signer: signs every request last, after the credential
    /// (people only).
    #[command(subcommand)]
    Signer(SignerCmd),
    /// The credential's and signer's secrets (people only; values are
    /// never shown): token, api_key, password, client_secret,
    /// refresh_token, signing_key, aws_secret_key, aws_session_token.
    #[command(subcommand)]
    Secret(SecretCmd),
    /// The OAuth 2 token the profile holds.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Where an agent may send the profile's credential and variables,
    /// because a person did or allowed it (`session show` lists them).
    #[command(subcommand)]
    Sent(SentCmd),
}

#[derive(Subcommand)]
pub(crate) enum CredentialCmd {
    /// Show the credential, the secrets set and the token's details.
    Show { profile: String },
    /// A static token (secret `token`) in `Authorization: Bearer ...`.
    Bearer {
        profile: String,
        /// Header instead of Authorization.
        #[arg(long)]
        header: Option<String>,
        /// Text before the token instead of `Bearer `.
        #[arg(long)]
        prefix: Option<String>,
    },
    /// An API key (secret `api_key`) in a header, query parameter or cookie.
    ApiKey {
        profile: String,
        /// The header, parameter or cookie name.
        name: String,
        /// header, query or cookie.
        #[arg(long = "in", default_value = "header")]
        location: String,
    },
    /// Basic authentication (secret `password`).
    Basic { profile: String, username: String },
    /// An OAuth 2 client: an access token from the token endpoint, renewed
    /// before it expires and once when a response says it is refused.
    Oauth2(Box<OAuth2Args>),
    /// Remove the credential.
    Rm { profile: String },
}

#[derive(clap::Args)]
pub(crate) struct OAuth2Args {
    profile: String,
    /// client_credentials (secret client_secret), password (secret
    /// password, --username) or refresh_token (secret refresh_token).
    #[arg(long, default_value = "client_credentials")]
    grant: String,
    #[arg(long)]
    token_url: String,
    #[arg(long)]
    client_id: String,
    /// client_secret_basic (default) or client_secret_post.
    #[arg(long, default_value = "client_secret_basic")]
    client_auth: String,
    #[arg(long)]
    scope: Option<String>,
    #[arg(long)]
    audience: Option<String>,
    /// For the password grant.
    #[arg(long)]
    username: Option<String>,
    /// Extra token-request parameter `NAME=VALUE` (repeat).
    #[arg(long = "param")]
    params: Vec<String>,
    /// Header for the token instead of Authorization.
    #[arg(long)]
    header: Option<String>,
    /// Text before the token instead of `Bearer `.
    #[arg(long)]
    prefix: Option<String>,
    /// Statuses that get a new token and a second try (`401,403`;
    /// `none` never). Default 401.
    #[arg(long)]
    refresh_on: Option<String>,
    /// How token requests are kept in History: masked (default: secrets
    /// and issued tokens replaced), as-sent, or none (not recorded).
    #[arg(long, default_value = "masked")]
    record: String,
}

#[derive(Subcommand)]
pub(crate) enum SignerCmd {
    /// Show the signer and the hosts the proxy re-signs.
    Show { profile: String },
    /// An HMAC over a canonical string (secret `signing_key`).
    Hmac(Box<HmacArgs>),
    /// AWS Signature Version 4 (secrets `aws_secret_key` and, for temporary
    /// credentials, `aws_session_token`).
    AwsSigv4 {
        profile: String,
        #[arg(long)]
        access_key_id: String,
        #[arg(long)]
        region: String,
        #[arg(long)]
        service: String,
        /// Sign the payload as UNSIGNED-PAYLOAD.
        #[arg(long)]
        unsigned_payload: bool,
        /// Add x-amz-content-sha256 (S3 needs it).
        #[arg(long)]
        content_sha256: bool,
        /// Sign only these headers (comma-separated; host and x-amz-* are
        /// always signed). Default: every header but a few that change on
        /// the way.
        #[arg(long, value_delimiter = ',')]
        signed_headers: Vec<String>,
    },
    /// The proxy signs requests to these hosts (`host` or `*.domain`)
    /// again, after match-and-replace and Intercept edits. No hosts stops
    /// it.
    Resign { profile: String, hosts: Vec<String> },
    /// Remove the signer (and proxy re-signing).
    Rm { profile: String },
}

#[derive(clap::Args)]
pub(crate) struct HmacArgs {
    profile: String,
    /// sha256 (default) or sha512.
    #[arg(long, default_value = "sha256")]
    algorithm: String,
    /// Names the key in the value template (`{key_id}`); not secret.
    #[arg(long)]
    key_id: Option<String>,
    /// How the signing_key secret is written: text (default), hex, base64.
    #[arg(long, default_value = "text")]
    key_encoding: String,
    /// Canonical-string parts, comma-separated: method, path, query,
    /// target, host, headers, body_sha256, body_sha256_base64, body,
    /// timestamp, nonce, key_id, literal:TEXT. Default
    /// method,path,query,timestamp,body_sha256.
    #[arg(long, value_delimiter = ',')]
    parts: Vec<String>,
    /// What joins the parts (`\n` for a newline, the default).
    #[arg(long)]
    separator: Option<String>,
    /// The headers of the `headers` part (comma-separated).
    #[arg(long, value_delimiter = ',')]
    headers: Vec<String>,
    /// hex (default), base64 or base64url.
    #[arg(long, default_value = "hex")]
    encoding: String,
    /// The header the signature goes into (default Authorization).
    #[arg(long, default_value = "Authorization")]
    header: String,
    /// Its value: {signature}, {key_id}, {timestamp}, {nonce} and
    /// {algorithm} are replaced. Default `{signature}`.
    #[arg(long, default_value = "{signature}")]
    value: String,
    /// Also send the timestamp in this header.
    #[arg(long)]
    timestamp_header: Option<String>,
    /// unix (default), unix_ms or iso8601.
    #[arg(long, default_value = "unix")]
    timestamp_format: String,
    /// Also send the nonce in this header.
    #[arg(long)]
    nonce_header: Option<String>,
}

#[derive(Subcommand)]
pub(crate) enum SecretCmd {
    /// Set a secret from an environment variable or standard input (never
    /// from the command line, which shells keep in their history).
    Set {
        profile: String,
        /// token, api_key, password, client_secret, refresh_token,
        /// signing_key, aws_secret_key or aws_session_token.
        name: String,
        /// Read the value from this environment variable.
        #[arg(long, conflicts_with = "stdin", required_unless_present = "stdin")]
        from_env: Option<String>,
        /// Read the value from standard input (one line).
        #[arg(long)]
        stdin: bool,
    },
    /// Remove a secret.
    Rm { profile: String, name: String },
}

#[derive(Subcommand)]
pub(crate) enum TokenCmd {
    /// Get a token now and show its details (never the token).
    Fetch { profile: String },
    /// Forget the issued tokens; the next send gets new ones.
    Clear { profile: String },
}

#[derive(Subcommand)]
pub(crate) enum SentCmd {
    /// Forget them all: an agent's next send to such a site asks again.
    Clear { profile: String },
}

#[derive(Subcommand)]
pub(crate) enum RuleCmd {
    /// Add a rule: `--extract VAR=LOCATION:NAME` (regex, form, meta, json,
    /// header, cookie) or `--inject VAR=LOCATION:NAME` (query, body, param,
    /// header, cookie). Examples: `--extract csrf=form:csrf`,
    /// `--extract token=json:data.token`, `--inject csrf=body:csrf`,
    /// `--inject csrf=header:X-CSRF-Token`. `{{VAR}}` placeholders in
    /// requests need no rule.
    Add {
        profile: String,
        #[arg(long, conflicts_with = "inject", required_unless_present = "inject")]
        extract: Option<String>,
        #[arg(long)]
        inject: Option<String>,
        /// Regex capture group (default: 1 if the regex has a group, else 0).
        #[arg(long)]
        group: Option<u32>,
        /// Inject query and form values without percent-encoding.
        #[arg(long)]
        raw: bool,
    },
    /// Remove a rule by id.
    Rm { profile: String, id: u32 },
}

#[derive(Subcommand)]
pub(crate) enum MacroCmd {
    /// Add a macro from flows or replay sessions, copied now:
    /// `--step flow:12 --step replay:login`.
    Add {
        profile: String,
        name: String,
        /// `flow:ID` or `replay:NAME` (repeat, in order).
        #[arg(long = "step", required = true)]
        steps: Vec<String>,
        /// `before` (every request, default), `every:N`, `on-status:403[,401]`
        /// (run, then send the request once more), `on-match:REGEX`, `manual`.
        #[arg(long, default_value = "before")]
        trigger: String,
        /// Extraction rules applied to every step's response:
        /// `VAR=LOCATION:NAME` (repeat).
        #[arg(long)]
        extract: Vec<String>,
    },
    /// Remove a macro.
    Rm { profile: String, name: String },
    /// Run a macro now and show what it extracted.
    Run { profile: String, name: String },
}

#[derive(Subcommand)]
pub(crate) enum CheckCmd {
    /// Set the session check: `--request flow:12` (or `replay:NAME`) is
    /// copied now; `--logged-in`/`--logged-out` with `--status` and/or
    /// `--match` say what its answer looks like; `--login` names the macro
    /// that logs in again.
    Set {
        profile: String,
        /// `flow:ID` or `replay:NAME`.
        #[arg(long)]
        request: String,
        /// The condition describes a logged-in answer (the default).
        #[arg(long, conflicts_with = "logged_out")]
        logged_in: bool,
        /// The condition describes a logged-out answer.
        #[arg(long)]
        logged_out: bool,
        /// Statuses (`200` or `302,401`; repeat or comma-separate).
        #[arg(long = "status", value_delimiter = ',')]
        statuses: Vec<u16>,
        /// Regex over the head and the decoded body.
        #[arg(long = "match")]
        pattern: Option<String>,
        /// Check before every N-th request with the profile (and every
        /// N-th action of a browser crawl); 0: only by hand and when a
        /// crawl's traffic looks logged out.
        #[arg(long, default_value_t = 0)]
        every: u32,
        /// The macro that logs in again.
        #[arg(long)]
        login: String,
    },
    /// Remove the session check.
    Rm { profile: String },
    /// Run the check now; with `--relogin`, log in again when it says
    /// logged out and check once more.
    Run {
        profile: String,
        #[arg(long)]
        relogin: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum JarCmd {
    /// Show the cookies.
    Show { profile: String },
    /// Remove every cookie.
    Clear { profile: String },
    /// Take the cookies a flow's request sent and its response set.
    Seed {
        profile: String,
        #[arg(long)]
        from_flow: i64,
    },
    /// Apply and update the jar (the default).
    Enable { profile: String },
    /// Neither apply nor update the jar (rules and macros still run).
    Disable { profile: String },
}

#[derive(Subcommand)]
pub(crate) enum VarCmd {
    Set {
        profile: String,
        name: String,
        value: String,
    },
    Rm {
        profile: String,
        name: String,
    },
}

pub(crate) fn when(ms: i64) -> String {
    if ms <= 0 {
        return "-".into();
    }
    let secs = ms / 1000;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn human_cookies(p: &pb::SessionProfile) -> String {
    if p.cookies.is_empty() {
        return "no cookies".into();
    }
    p.cookies
        .iter()
        .map(|c| {
            let mut flags = Vec::new();
            if c.secure {
                flags.push("secure");
            }
            if c.http_only {
                flags.push("httponly");
            }
            format!(
                "{}={}  domain {}{}  path {}  expires {}{}",
                c.name,
                clip(&c.value, 120),
                if c.host_only { "" } else { "." },
                c.domain,
                c.path,
                c.expires_ms.map_or("session".into(), when),
                if flags.is_empty() {
                    String::new()
                } else {
                    format!("  {}", flags.join(" "))
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn human_credential(p: &pb::SessionProfile) -> Vec<String> {
    let mut out = Vec::new();
    if p.credential_json.is_empty() {
        out.push("credential: none".into());
    } else {
        out.push(format!("credential: {}", p.credential_json));
    }
    out.push(format!(
        "secrets: {}",
        if p.secrets.is_empty() {
            "none".into()
        } else {
            p.secrets.join(", ")
        }
    ));
    if !p.token_json.is_empty() {
        let t: serde_json::Value = serde_json::from_str(&p.token_json).unwrap_or_default();
        let ms = |k: &str| t.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
        let mut line = format!(
            "token: {}  generation {}  obtained {}  expires {}",
            if p.has_token { "held" } else { "none" },
            ms("generation"),
            when(ms("obtained_ms")),
            t.get("expires_ms")
                .and_then(|v| v.as_i64())
                .map_or("unknown".into(), when)
        );
        if let Some(s) = t.get("scope").and_then(|v| v.as_str()) {
            line.push_str(&format!("  scope {s}"));
        }
        if t.get("has_refresh").and_then(|v| v.as_bool()) == Some(true) {
            line.push_str("  refresh token kept");
        }
        if let Some(f) = t.get("last_flow").and_then(|v| v.as_i64()) {
            line.push_str(&format!("  flow {f}"));
        }
        out.push(line);
        if let Some(e) = t.get("last_error").and_then(|v| v.as_str()) {
            out.push(format!("last token error: {e}"));
        }
    }
    out
}

fn human_signer(p: &pb::SessionProfile) -> Vec<String> {
    let mut out = Vec::new();
    if p.signer_json.is_empty() {
        out.push("signer: none".into());
    } else {
        out.push(format!("signer: {}", p.signer_json));
    }
    if !p.resign_hosts.is_empty() {
        out.push(format!("proxy re-signs: {}", p.resign_hosts.join(", ")));
    }
    out.push(format!(
        "secrets: {}",
        if p.secrets.is_empty() {
            "none".into()
        } else {
            p.secrets.join(", ")
        }
    ));
    out
}

fn hmac_json(a: &HmacArgs) -> serde_json::Value {
    let mut v = serde_json::json!({
        "type": "hmac",
        "algorithm": a.algorithm.to_ascii_lowercase(),
        "key_encoding": a.key_encoding,
        "encoding": a.encoding,
        "header": a.header,
        "value": a.value,
        "timestamp_format": a.timestamp_format.replace('-', "_"),
    });
    if let Some(k) = &a.key_id {
        v["key_id"] = k.clone().into();
    }
    if !a.parts.is_empty() {
        v["parts"] = serde_json::json!(a.parts);
    }
    if let Some(sep) = &a.separator {
        v["separator"] = sep.replace("\\n", "\n").replace("\\t", "\t").into();
    }
    if !a.headers.is_empty() {
        v["headers"] = serde_json::json!(a.headers);
    }
    if let Some(h) = &a.timestamp_header {
        v["timestamp_header"] = h.clone().into();
    }
    if let Some(h) = &a.nonce_header {
        v["nonce_header"] = h.clone().into();
    }
    v
}

fn credential_json(cmd: &CredentialCmd) -> Result<serde_json::Value, Error> {
    use serde_json::json;
    let mut v = match cmd {
        CredentialCmd::Bearer { header, prefix, .. } => {
            json!({ "type": "bearer", "header": header, "prefix": prefix })
        }
        CredentialCmd::ApiKey { name, location, .. } => {
            json!({ "type": "api_key", "name": name, "location": location })
        }
        CredentialCmd::Basic { username, .. } => json!({ "type": "basic", "username": username }),
        CredentialCmd::Oauth2(o) => {
            let OAuth2Args {
                grant,
                token_url,
                client_id,
                client_auth,
                scope,
                audience,
                username,
                params,
                header,
                prefix,
                refresh_on,
                record,
                ..
            } = &**o;
            let extra = params
                .iter()
                .map(|p| {
                    p.split_once('=')
                        .map(|(n, v)| json!({ "name": n, "value": v }))
                        .ok_or_else(|| Error::invalid(format!("--param {p:?}: use NAME=VALUE")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut o = json!({
                "type": "oauth2",
                "grant": grant.replace('-', "_"),
                "token_url": token_url,
                "client_id": client_id,
                "client_auth": client_auth.replace('-', "_"),
                "scope": scope,
                "audience": audience,
                "username": username,
                "extra": extra,
                "header": header,
                "prefix": prefix,
                "record": record.replace('-', "_"),
            });
            if let Some(r) = refresh_on {
                let codes: Vec<u16> = if r == "none" {
                    Vec::new()
                } else {
                    r.split(',')
                        .map(|c| c.trim().parse::<u16>())
                        .collect::<Result<_, _>>()
                        .map_err(|_| {
                            Error::invalid(format!("--refresh-on {r:?}: use 401,403 or none"))
                        })?
                };
                o["refresh_on"] = json!(codes);
            }
            o
        }
        CredentialCmd::Show { .. } | CredentialCmd::Rm { .. } => {
            return Err(Error::internal("not a credential"));
        }
    };
    // Unset options are left to the daemon's defaults.
    if let Some(m) = v.as_object_mut() {
        m.retain(|_, x| !x.is_null());
    }
    Ok(v)
}

pub(crate) fn human_profile(p: &pb::SessionProfile) -> String {
    let mut out = vec![format!(
        "session profile {} ({})  {} request(s) sent  jar {}{}",
        p.name,
        p.id,
        p.requests,
        if p.use_jar { "on" } else { "off" },
        if p.track_hosts.is_empty() {
            String::new()
        } else {
            format!("  tracking {}", p.track_hosts.join(", "))
        }
    )];
    if !p.locked.is_empty() {
        out.push(format!(
            "LOCKED: it can't be used, and its rules, macros, cookies and variables can't be shown: {}",
            p.locked
        ));
        return out.join("\n");
    }
    out.push("rules:".into());
    if p.rules.is_empty() {
        out.push("  none".into());
    }
    for r in &p.rules {
        out.push(format!("  {:>3}  {}", r.id, r.text));
    }
    out.push("macros:".into());
    if p.macros.is_empty() {
        out.push("  none".into());
    }
    for m in &p.macros {
        out.push(format!("  {} ({})", m.name, m.trigger));
        for (i, s) in m.steps.iter().enumerate() {
            out.push(format!(
                "    {}. {} {}",
                i + 1,
                s.target,
                clip(&s.request_line, 120)
            ));
        }
        for r in &m.extract {
            out.push(format!("    {}", r.text));
        }
    }
    match &p.check {
        Some(ch) => out.push(format!("session check: {}", ch.text)),
        None => out.push("session check: none".into()),
    }
    out.push("variables:".into());
    if p.variables.is_empty() {
        out.push("  none".into());
    }
    for v in &p.variables {
        out.push(format!(
            "  {} = {}  ({}, {})",
            v.name,
            clip(&v.value, 120),
            v.source,
            when(v.updated_ms)
        ));
    }
    out.push("cookies:".into());
    for line in human_cookies(p).lines() {
        out.push(format!("  {line}"));
    }
    out.extend(human_credential(p));
    for s in &p.sent {
        out.push(format!(
            "agents may send {} to {}  ({}, {})",
            s.what,
            s.to,
            s.by,
            when(s.at_ms)
        ));
    }
    out.join("\n")
}

fn step_source(s: &str) -> Result<pb::JobSource, Error> {
    use pb::job_source::Source;
    let source = match s.split_once(':') {
        Some(("flow", id)) => Source::FlowId(
            id.trim()
                .parse()
                .map_err(|_| Error::invalid(format!("--step {s}: flow:ID needs a number")))?,
        ),
        Some(("replay", name)) if !name.trim().is_empty() => {
            Source::Session(name.trim().to_string())
        }
        _ => {
            return Err(Error::invalid(format!(
                "--step {s:?}: use flow:ID or replay:NAME"
            )));
        }
    };
    Ok(pb::JobSource {
        source: Some(source),
    })
}

fn spec_rule(kind: &str, spec: String, group: Option<u32>, raw: bool) -> pb::SessionRule {
    pb::SessionRule {
        kind: kind.into(),
        text: spec,
        group: group.unwrap_or(0),
        raw,
        enabled: true,
        ..Default::default()
    }
}

async fn update(
    c: &mut Client,
    profile: String,
    change: pb::update_session_profile_request::Change,
) -> Result<pb::SessionProfile, Error> {
    Ok(c.update_session_profile(pb::UpdateSessionProfileRequest {
        profile,
        change: Some(change),
    })
    .await
    .map_err(st)?
    .into_inner())
}

pub(crate) async fn session(cmd: SessionCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    use pb::update_session_profile_request::Change;
    match cmd {
        SessionCmd::New { name } => {
            let p = c
                .create_session_profile(pb::CreateSessionProfileRequest { name })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p, || {
                format!("created session profile {} ({})", p.name, p.id)
            });
        }
        SessionCmd::List => {
            let r = c
                .list_session_profiles(pb::ListSessionProfilesRequest {})
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                if r.profiles.is_empty() {
                    return "no session profiles".into();
                }
                r.profiles
                    .iter()
                    .map(|p| {
                        format!(
                            "{:>4}  {}  {} rule(s)  {} macro(s)  {} cookie(s)  {} variable(s)",
                            p.id,
                            p.name,
                            p.rules.len(),
                            p.macros.len(),
                            p.cookies.len(),
                            p.variables.len()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        SessionCmd::Show { profile } => {
            let p = c
                .get_session_profile(pb::GetSessionProfileRequest { profile })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p, || human_profile(&p));
        }
        SessionCmd::Rm { profile } => {
            let p = c
                .delete_session_profile(pb::DeleteSessionProfileRequest { profile })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p, || {
                format!("deleted session profile {} ({})", p.name, p.id)
            });
        }
        SessionCmd::Rule(RuleCmd::Add {
            profile,
            extract,
            inject,
            group,
            raw,
        }) => {
            let rule = match (extract, inject) {
                (Some(e), None) => spec_rule("extract", e, group, raw),
                (None, Some(i)) => spec_rule("inject", i, group, raw),
                _ => return Err(Error::invalid("give --extract or --inject")),
            };
            let p = update(c, profile, Change::AddRule(rule)).await?;
            out.ok(&p, || {
                let r = p.rules.last().cloned().unwrap_or_default();
                format!("added rule {} to {}: {}", r.id, p.name, r.text)
            });
        }
        SessionCmd::Rule(RuleCmd::Rm { profile, id }) => {
            let p = update(c, profile, Change::RemoveRule(id)).await?;
            out.ok(&p, || format!("removed rule {id} from {}", p.name));
        }
        SessionCmd::Macro(MacroCmd::Add {
            profile,
            name,
            steps,
            trigger,
            extract,
        }) => {
            let m = pb::AddSessionMacro {
                name: name.clone(),
                trigger,
                steps: steps
                    .iter()
                    .map(|s| step_source(s))
                    .collect::<Result<_, _>>()?,
                extract: extract
                    .into_iter()
                    .map(|e| spec_rule("extract", e, None, false))
                    .collect(),
            };
            let p = update(c, profile, Change::AddMacro(m)).await?;
            out.ok(&p, || {
                let m = p.macros.iter().find(|m| m.name == name);
                format!(
                    "added macro {name} to {} ({}, {} step(s))",
                    p.name,
                    m.map(|m| m.trigger.as_str()).unwrap_or_default(),
                    m.map_or(0, |m| m.steps.len())
                )
            });
        }
        SessionCmd::Macro(MacroCmd::Rm { profile, name }) => {
            let p = update(c, profile, Change::RemoveMacro(name.clone())).await?;
            out.ok(&p, || format!("removed macro {name} from {}", p.name));
        }
        SessionCmd::Macro(MacroCmd::Run { profile, name }) => {
            let r = c
                .run_session_macro(pb::RunSessionMacroRequest {
                    profile,
                    r#macro: name,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut lines: Vec<String> = r
                    .steps
                    .iter()
                    .map(|s| {
                        format!(
                            "step {}  flow {}  status {}  {} {}{}",
                            s.step,
                            s.flow_id.map_or("-".into(), |f| f.to_string()),
                            s.status.map_or("-".into(), |v| v.to_string()),
                            s.url,
                            clip(&s.request_line, 100),
                            s.error
                                .as_deref()
                                .map(|e| format!("  error: {e}"))
                                .unwrap_or_default()
                        )
                    })
                    .collect();
                if r.extracted.is_empty() {
                    lines.push("extracted nothing".into());
                }
                for e in &r.extracted {
                    lines.push(format!(
                        "{} = {}  ({}, flow {})",
                        e.variable,
                        clip(&e.value, 120),
                        e.rule,
                        e.flow_id.map_or("-".into(), |f| f.to_string())
                    ));
                }
                lines.join("\n")
            });
        }
        SessionCmd::Check(CheckCmd::Set {
            profile,
            request,
            logged_in: _,
            logged_out,
            statuses,
            pattern,
            every,
            login,
        }) => {
            let set = pb::SetSessionCheck {
                step: Some(step_source(&request)?),
                expect: if logged_out {
                    "logged_out"
                } else {
                    "logged_in"
                }
                .into(),
                statuses: statuses.into_iter().map(u32::from).collect(),
                pattern,
                every,
                login,
            };
            let p = update(c, profile, Change::SetCheck(set)).await?;
            out.ok(&p, || {
                format!(
                    "{}: session check {}",
                    p.name,
                    p.check.as_ref().map(|c| c.text.as_str()).unwrap_or("set")
                )
            });
        }
        SessionCmd::Check(CheckCmd::Rm { profile }) => {
            let p = update(c, profile, Change::RemoveCheck(true)).await?;
            out.ok(&p, || format!("removed the session check of {}", p.name));
        }
        SessionCmd::Check(CheckCmd::Run { profile, relogin }) => {
            let r = c
                .run_session_check(pb::RunSessionCheckRequest { profile, relogin })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let said = |v: Option<bool>| match v {
                    Some(true) => "logged in",
                    Some(false) => "logged out",
                    None => "no answer",
                };
                let mut lines = vec![format!(
                    "check: {}  status {}  flow {}{}",
                    said(r.logged_in),
                    r.status.map_or("-".into(), |v| v.to_string()),
                    r.flow_id.map_or("-".into(), |f| f.to_string()),
                    r.error
                        .as_deref()
                        .map(|e| format!("  error: {e}"))
                        .unwrap_or_default()
                )];
                if r.relogged_in {
                    for s in &r.steps {
                        lines.push(format!(
                            "login {} step {}  flow {}  status {}",
                            s.r#macro,
                            s.step,
                            s.flow_id.map_or("-".into(), |f| f.to_string()),
                            s.status.map_or("-".into(), |v| v.to_string()),
                        ));
                    }
                    lines.push(format!(
                        "after logging in again: {}",
                        said(r.logged_in_after)
                    ));
                }
                lines.join("\n")
            });
        }
        SessionCmd::Jar(JarCmd::Show { profile }) => {
            let p = c
                .get_session_profile(pb::GetSessionProfileRequest { profile })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p.cookies, || human_cookies(&p));
        }
        SessionCmd::Jar(JarCmd::Clear { profile }) => {
            let p = update(c, profile, Change::ClearJar(true)).await?;
            out.ok(&p, || format!("cleared the cookie jar of {}", p.name));
        }
        SessionCmd::Jar(JarCmd::Seed { profile, from_flow }) => {
            let p = update(c, profile, Change::SeedJarFromFlow(from_flow)).await?;
            out.ok(&p, || {
                format!(
                    "took the cookies of flow {from_flow}\n{}",
                    human_cookies(&p)
                )
            });
        }
        SessionCmd::Jar(JarCmd::Enable { profile }) => {
            let p = update(c, profile, Change::UseJar(true)).await?;
            out.ok(&p, || format!("{} uses its cookie jar", p.name));
        }
        SessionCmd::Jar(JarCmd::Disable { profile }) => {
            let p = update(c, profile, Change::UseJar(false)).await?;
            out.ok(&p, || format!("{} no longer uses its cookie jar", p.name));
        }
        SessionCmd::Var(VarCmd::Set {
            profile,
            name,
            value,
        }) => {
            let p = update(
                c,
                profile,
                Change::SetVariable(pb::SetSessionVariable {
                    name: name.clone(),
                    value: Some(value),
                }),
            )
            .await?;
            out.ok(&p, || format!("set {name} in {}", p.name));
        }
        SessionCmd::Var(VarCmd::Rm { profile, name }) => {
            let p = update(
                c,
                profile,
                Change::SetVariable(pb::SetSessionVariable {
                    name: name.clone(),
                    value: None,
                }),
            )
            .await?;
            out.ok(&p, || format!("removed {name} from {}", p.name));
        }
        SessionCmd::Track { profile, hosts } => {
            let p = update(
                c,
                profile,
                Change::SetTrackHosts(pb::SessionHosts { hosts }),
            )
            .await?;
            out.ok(&p, || {
                if p.track_hosts.is_empty() {
                    format!("{} tracks no browser cookies", p.name)
                } else {
                    format!(
                        "{} tracks browser cookies for {}",
                        p.name,
                        p.track_hosts.join(", ")
                    )
                }
            });
        }
        SessionCmd::Flows { flow_id } => {
            let r = c
                .list_session_flows(pb::ListSessionFlowsRequest { flow_id })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                if r.links.is_empty() {
                    return format!("no session flows for flow {flow_id}");
                }
                r.links
                    .iter()
                    .map(|l| {
                        format!(
                            "flow {}  {}  profile {}{}{}{}",
                            l.flow_id,
                            l.role,
                            l.profile,
                            l.r#macro
                                .as_deref()
                                .map(|m| format!("  macro {m}"))
                                .unwrap_or_default(),
                            l.step.map(|s| format!(" step {s}")).unwrap_or_default(),
                            l.main_flow_id
                                .map(|m| format!("  for flow {m}"))
                                .unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        SessionCmd::Credential(CredentialCmd::Show { profile }) => {
            let p = c
                .get_session_profile(pb::GetSessionProfileRequest { profile })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p, || human_credential(&p).join("\n"));
        }
        SessionCmd::Credential(CredentialCmd::Rm { profile }) => {
            let p = update(
                c,
                profile,
                Change::SetCredential(pb::SetSessionCredential::default()),
            )
            .await?;
            out.ok(&p, || format!("{} has no credential", p.name));
        }
        SessionCmd::Credential(cmd) => {
            let json = credential_json(&cmd)?;
            let profile = match cmd {
                CredentialCmd::Bearer { profile, .. }
                | CredentialCmd::ApiKey { profile, .. }
                | CredentialCmd::Basic { profile, .. }
                | CredentialCmd::Show { profile }
                | CredentialCmd::Rm { profile } => profile,
                CredentialCmd::Oauth2(o) => o.profile,
            };
            let p = update(
                c,
                profile,
                Change::SetCredential(pb::SetSessionCredential {
                    json: json.to_string(),
                }),
            )
            .await?;
            out.ok(&p, || {
                let mut lines = vec![format!("{} uses a credential", p.name)];
                lines.extend(human_credential(&p));
                lines.join("\n")
            });
        }
        SessionCmd::Signer(SignerCmd::Show { profile }) => {
            let p = c
                .get_session_profile(pb::GetSessionProfileRequest { profile })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p, || human_signer(&p).join("\n"));
        }
        SessionCmd::Signer(SignerCmd::Rm { profile }) => {
            let p = update(
                c,
                profile,
                Change::SetSigner(pb::SetSessionSigner::default()),
            )
            .await?;
            out.ok(&p, || format!("{} has no signer", p.name));
        }
        SessionCmd::Signer(SignerCmd::Resign { profile, hosts }) => {
            let p = update(
                c,
                profile,
                Change::SetResignHosts(pb::SessionHosts { hosts }),
            )
            .await?;
            out.ok(&p, || {
                if p.resign_hosts.is_empty() {
                    format!("the proxy re-signs nothing for {}", p.name)
                } else {
                    format!(
                        "the proxy re-signs requests to {} with {}",
                        p.resign_hosts.join(", "),
                        p.name
                    )
                }
            });
        }
        SessionCmd::Signer(cmd) => {
            let (profile, json) = match cmd {
                SignerCmd::Hmac(a) => {
                    let j = hmac_json(&a);
                    (a.profile, j)
                }
                SignerCmd::AwsSigv4 {
                    profile,
                    access_key_id,
                    region,
                    service,
                    unsigned_payload,
                    content_sha256,
                    signed_headers,
                } => (
                    profile,
                    serde_json::json!({
                        "type": "aws_sigv4",
                        "access_key_id": access_key_id,
                        "region": region,
                        "service": service,
                        "unsigned_payload": unsigned_payload,
                        "content_sha256_header": content_sha256,
                        "signed_headers": signed_headers,
                    }),
                ),
                SignerCmd::Show { .. } | SignerCmd::Rm { .. } | SignerCmd::Resign { .. } => {
                    unreachable!("handled above")
                }
            };
            let p = update(
                c,
                profile,
                Change::SetSigner(pb::SetSessionSigner {
                    json: json.to_string(),
                }),
            )
            .await?;
            out.ok(&p, || {
                let mut lines = vec![format!("{} signs its requests", p.name)];
                lines.extend(human_signer(&p));
                lines.join("\n")
            });
        }
        SessionCmd::Secret(SecretCmd::Set {
            profile,
            name,
            from_env,
            stdin,
        }) => {
            let value = match (from_env, stdin) {
                (Some(var), _) => std::env::var(&var).map_err(|_| {
                    Error::invalid(format!("the environment variable {var} is not set"))
                })?,
                (None, true) => {
                    let mut line = String::new();
                    std::io::stdin()
                        .read_line(&mut line)
                        .map_err(|e| Error::invalid(format!("cannot read standard input: {e}")))?;
                    line.trim_end_matches(['\r', '\n']).to_string()
                }
                (None, false) => return Err(Error::invalid("give --from-env VAR or --stdin")),
            };
            let p = update(
                c,
                profile,
                Change::SetSecret(pb::SetSessionSecret {
                    name: name.clone(),
                    value: Some(value),
                }),
            )
            .await?;
            out.ok(&p, || format!("set secret {name} of {}", p.name));
        }
        SessionCmd::Secret(SecretCmd::Rm { profile, name }) => {
            let p = update(
                c,
                profile,
                Change::SetSecret(pb::SetSessionSecret {
                    name: name.clone(),
                    value: None,
                }),
            )
            .await?;
            out.ok(&p, || format!("removed secret {name} from {}", p.name));
        }
        SessionCmd::Token(TokenCmd::Fetch { profile }) => {
            let p = c
                .fetch_session_token(pb::GetSessionProfileRequest { profile })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&p, || human_credential(&p).join("\n"));
        }
        SessionCmd::Token(TokenCmd::Clear { profile }) => {
            let p = update(c, profile, Change::ClearToken(true)).await?;
            out.ok(&p, || format!("{} forgot its tokens", p.name));
        }
        SessionCmd::Sent(SentCmd::Clear { profile }) => {
            let p = update(c, profile, Change::ForgetSent(true)).await?;
            out.ok(&p, || format!("{}: agents ask again", p.name));
        }
    }
    Ok(())
}
