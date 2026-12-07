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
    /// The cookie jar.
    #[command(subcommand)]
    Jar(JarCmd),
    /// Set or remove a variable by hand.
    #[command(subcommand)]
    Var(VarCmd),
    /// Track browser cookies: proxied traffic to these hosts (`host` or
    /// `*.domain`) updates the jar. No hosts stops tracking.
    Track { profile: String, hosts: Vec<String> },
    /// The flows a profile sent for a flow (macro steps, a retried attempt).
    Flows { flow_id: i64 },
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
    }
    Ok(())
}
