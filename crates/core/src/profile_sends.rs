//! Where the variables and the credential of a session profile may go when
//! an agent sends with it.
//!
//! A macro takes a token from one site's answer and puts it in the next
//! request, whoever that goes to. The bytes an agent asks for then hold
//! `{{csrf}}`, or nothing at all, so looking at them says nothing. What
//! decides is where a value came from and where it goes: an agent may send
//! a value back to the site it came from, and anything else of a profile
//! only to a site that a person sent it to, or allowed. Those are kept with
//! the profile ([`oxytalon_session::Sent`]).
//!
//! The check that counts is the one on the prepared request
//! ([`Engine::vet_profile`]). [`Engine::profile_uses`] looks ahead, so that a
//! person is asked before something starts instead of it failing halfway.

use std::collections::{BTreeMap, BTreeSet};

use oxytalon_model::{Error, Origin};
use oxytalon_session::{Came, Carried, Prepared, ProfileConfig, ProfileState, RuleKind, Step};
use oxytalon_session::{Trigger, Variable};

use crate::Engine;
use crate::agent::{Action, Approval, hex_sha256};
use crate::agent_tokens::{MIN, site_of};
use oxytalon_store::now_ms;

/// Places kept per profile; past it the oldest go.
const MAX_SENT: usize = 1000;

/// What approving an action lets go of one profile.
#[derive(Debug, Clone)]
pub(crate) struct ProfileUse {
    pub(crate) profile: String,
    /// The definition this was worked out from: another one may put
    /// something else in the same variable.
    definition: String,
    pub(crate) sends: BTreeSet<(Carried, String)>,
}

impl ProfileUse {
    /// For the approval's line.
    pub(crate) fn describe(&self) -> String {
        let l: Vec<String> = self
            .sends
            .iter()
            .map(|(what, to)| format!("{what} to {to}"))
            .collect();
        format!(
            "sends {} of session profile {}, and may from then on",
            l.join(", "),
            self.profile
        )
    }
}

fn definition(c: &ProfileConfig) -> String {
    hex_sha256(&serde_json::to_vec(c).unwrap_or_default())
}

/// The site a profile's credential came from: a token endpoint's own answer
/// for OAuth 2, otherwise a person.
fn credential_site(c: &ProfileConfig) -> Option<String> {
    use oxytalon_session::credential::{Credential, HttpUrl};
    match (&c.signer, &c.credential) {
        (None, Some(Credential::Oauth2(o))) => {
            HttpUrl::parse(&o.token_url).ok().map(|u| site_of(&u.host))
        }
        _ => None,
    }
}

/// What a variable is when it goes out; `None`: an agent wrote it itself,
/// and its bytes are looked at like any others.
fn variable(name: &str, v: &Variable) -> Option<Carried> {
    let site = match &v.from {
        Came::Agent => return None,
        Came::Host(h) => Some(site_of(h)),
        Came::Person | Came::Unknown => None,
    };
    Some(Carried::Variable {
        name: name.to_string(),
        site,
    })
}

fn is_sent(state: &ProfileState, what: &Carried, to: &str) -> bool {
    state.sent.iter().any(|s| s.what == *what && s.to == to)
}

/// Keep where something of the profile went. Returns whether that is new.
pub(crate) fn keep(state: &mut ProfileState, what: Carried, to: &str, by: &str) -> bool {
    if is_sent(state, &what, to) {
        return false;
    }
    if state.sent.len() >= MAX_SENT {
        state.sent.remove(0);
    }
    state.sent.push(oxytalon_session::Sent {
        what,
        to: to.to_string(),
        by: by.to_string(),
        at_ms: now_ms(),
    });
    true
}

/// The outcome of [`Engine::vet_profile`].
#[derive(Debug, Default)]
pub(crate) struct Vetted {
    /// What an agent may not send there.
    pub(crate) refused: BTreeSet<Carried>,
    /// What to keep with the profile, and who let it go.
    pub(crate) keep: Vec<(Carried, String)>,
}

impl Vetted {
    pub(crate) fn error(&self, profile: &str, host: &str) -> Option<Error> {
        if self.refused.is_empty() {
            return None;
        }
        let what: Vec<String> = self.refused.iter().map(ToString::to_string).collect();
        Some(Error::permission_denied(format!(
            "not sent: session profile {profile} would send {} to {}, which no person did or \
             allowed yet; an agent may do it once a person has sent a request there with this \
             profile, or approved one that names it",
            what.join(", "),
            site_of(host)
        )))
    }
}

impl Engine {
    /// Judge what a prepared request takes from a profile to `host`.
    pub(crate) fn vet_profile(
        &self,
        actor: &Origin,
        config: &ProfileConfig,
        state: &ProfileState,
        prepared: &Prepared,
        auth: Option<&str>,
        host: &str,
    ) -> Vetted {
        let mut out = Vetted::default();
        if !matches!(
            actor,
            Origin::Agent(_) | Origin::User(_) | Origin::Member { .. }
        ) {
            return out;
        }
        let to = site_of(host);
        let mut carried: Vec<(Carried, Option<&str>)> = prepared
            .variables
            .iter()
            .filter_map(|n| {
                let v = state.vars.get(n)?;
                Some((variable(n, v)?, Some(v.value.as_str())))
            })
            .collect();
        if prepared.credential && credential_site(config).as_ref() != Some(&to) {
            // A signature is another each time: there is nothing to look up.
            let value = auth.filter(|_| config.signer.is_none());
            carried.push((Carried::Credential, value));
        }
        for (what, value) in carried {
            if matches!(&what, Carried::Variable { site: Some(s), .. } if *s == to)
                || is_sent(state, &what, &to)
            {
                continue;
            }
            match actor {
                Origin::Agent(_) if value.is_some_and(|v| self.site_knows(state, &to, v)) => {
                    out.keep.push((what, "traffic".into()));
                }
                Origin::Agent(_) => {
                    out.refused.insert(what);
                }
                _ => out.keep.push((what, actor.to_string())),
            }
        }
        out
    }

    /// Whether real traffic already took a value to a site. Short ones are
    /// in too many messages by chance to say so.
    fn site_knows(&self, state: &ProfileState, site: &str, value: &str) -> bool {
        !state.sent_only && value.len() >= MIN && self.seen_by(site, value).unwrap_or(false)
    }

    /// What an agent's action would send of its session profiles to places
    /// where nobody sent it yet: a person decides.
    pub(crate) fn profile_uses(
        &self,
        action: &Action,
        approval: &Approval,
    ) -> Result<Vec<ProfileUse>, Error> {
        let mut args = approval.args.clone();
        if let Action::WorkflowRun(spec) = action {
            args["spec"] = serde_json::to_value(spec).unwrap_or_default();
        }
        // The profiles, and the macro or check when only that runs.
        let mut names = BTreeSet::new();
        let mut only = None;
        match action {
            Action::SessionMacroRun {
                profile,
                macro_name,
                ..
            } => {
                names.insert(profile.clone());
                only = Some(Some(macro_name.as_str()));
            }
            Action::SessionCheckRun { profile, .. } => {
                names.insert(profile.clone());
                only = Some(None);
            }
            _ => crate::agent_tokens::profiles_in(&args, false, &mut names),
        }
        if names.is_empty() {
            return Ok(Vec::new());
        }
        // The description of a profile names its macros' addresses too.
        if let Some(m) = args.as_object_mut()
            && m.get("session").is_some_and(|s| s.is_object())
        {
            m.remove("session");
        }
        let mut hosts = BTreeSet::new();
        if only.is_none() {
            let mut found = BTreeSet::new();
            crate::agent_names::urls_in(approval.target.as_deref().unwrap_or(""), &mut found);
            crate::agent_names::walk(&args, false, &mut found);
            hosts.extend(found.into_iter().map(|(h, _)| h));
            self.flow_hosts(&args, &mut hosts);
        }
        let mut bytes = approval.request.clone().unwrap_or_default();
        bytes.push(b'\n');
        bytes.extend(crate::agent_tokens::unlisted(action));
        bytes.extend(serde_json::to_vec(&args).unwrap_or_default());
        let mut out = Vec::new();
        for name in names {
            // Not a profile: `unauthenticated`, `as captured` and the like.
            let Ok(p) = self.get_session(&name) else {
                continue;
            };
            let sends = self.sends_of(&p, only, &hosts, &bytes)?;
            if !sends.is_empty() {
                out.push(ProfileUse {
                    profile: p.name,
                    definition: definition(&p.config),
                    sends,
                });
            }
        }
        Ok(out)
    }

    fn sends_of(
        &self,
        p: &crate::session::SessionProfile,
        only: Option<Option<&str>>,
        hosts: &BTreeSet<String>,
        bytes: &[u8],
    ) -> Result<BTreeSet<(Carried, String)>, Error> {
        let c = &p.config;
        let compiled = oxytalon_session::Compiled::new(c.clone())?;
        let login = c.check.as_ref().map(|k| k.login.as_str());
        // The requests: where to, what they name, and whether the credential
        // goes with them.
        let mut to: Vec<(String, BTreeSet<String>, bool)> = hosts
            .iter()
            .map(|h| (site_of(h), compiled.variables_for(bytes), true))
            .collect();
        let mut step = |s: &Step, credential: bool| {
            let vars = compiled.variables_for(&s.request);
            to.push((site_of(&s.host), vars, credential));
        };
        // Where each variable can come from while this runs.
        let mut from: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for m in &c.macros {
            let runs = match only {
                Some(Some(name)) => m.name == name,
                Some(None) => login == Some(m.name.as_str()),
                None => m.trigger != Trigger::Manual || login == Some(m.name.as_str()),
            };
            if !runs {
                continue;
            }
            m.steps.iter().for_each(|s| step(s, false));
            for r in &m.extract {
                let l = from.entry(&r.variable).or_default();
                l.extend(m.steps.iter().map(|s| site_of(&s.host)));
            }
        }
        if let Some(k) = &c.check
            && !matches!(only, Some(Some(_)))
        {
            step(&k.step, true);
        }
        for r in &c.rules {
            if r.enabled && r.kind == RuleKind::Extract {
                let l = from.entry(&r.variable).or_default();
                l.extend(to.iter().map(|(site, _, _)| site.clone()));
            }
        }
        let has_credential = c.credential.is_some() || c.signer.is_some();
        let issued_by = credential_site(c);
        let auth = match &c.signer {
            None => self.current_auth_of(p.id, c),
            Some(_) => None,
        };
        let mut out = BTreeSet::new();
        for (site, vars, credential) in &to {
            let mut add = |what: Carried, value: Option<&str>| {
                let own = matches!(&what, Carried::Variable { site: Some(s), .. } if s == site);
                if !own
                    && !is_sent(&p.state, &what, site)
                    && !value.is_some_and(|v| self.site_knows(&p.state, site, v))
                {
                    out.insert((what, site.clone()));
                }
            };
            for name in vars {
                if let Some(v) = p.state.vars.get(name)
                    && let Some(what) = variable(name, v)
                {
                    add(what, Some(&v.value));
                }
                // A value still to be taken is not known yet, so there is
                // nothing to look up: what the site saw was an older one.
                for s in from.get(name.as_str()).into_iter().flatten() {
                    let what = Carried::Variable {
                        name: name.clone(),
                        site: Some(s.clone()),
                    };
                    add(what, None);
                }
            }
            if *credential && has_credential && issued_by.as_ref() != Some(site) {
                add(Carried::Credential, auth.as_deref());
            }
        }
        Ok(out)
    }

    /// A person approved these: keep them with their profiles. A profile
    /// that changed since they were worked out gets none, and the run is
    /// then refused where it needs one.
    pub(crate) fn allow_profile_uses(&self, person: &Origin, uses: &[ProfileUse]) {
        for u in uses {
            let Ok(sel) = self.session_use(&crate::session::SessionSel::named(&u.profile)) else {
                continue;
            };
            if definition(&sel.compiled().config) != u.definition {
                continue;
            }
            self.keep_sends(
                &sel,
                u.sends
                    .iter()
                    .map(|(w, to)| (w.clone(), to.clone(), person.to_string())),
            );
        }
    }
}
