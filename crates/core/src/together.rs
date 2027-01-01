//! Several people in one project at the same time: a save over a version its
//! writer has not seen is refused, changes are told to every client, and
//! people see who else has something open.
//!
//! The store numbers every change (`oxytalon_store::versions`). A client sends
//! the number it read a thing at with its save; [`Engine::based_on`] refuses
//! the save when somebody changed the thing since. The API asks this for every
//! call that replaces something (`oxytalon_api::versions`), an approval for
//! what an agent wants to replace.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::versions::Change;
use serde::Serialize;

use crate::agent::Action;
use crate::{Engine, EventKind};

/// A client says every [`OPEN_EVERY`] what it has open; without a word for
/// this long, it has nothing open any more.
const OPEN_FOR: Duration = Duration::from_secs(45);
/// How often a client should say what it has open.
pub const OPEN_EVERY: Duration = Duration::from_secs(15);
/// Things one client may have open at once.
pub const OPEN_THINGS_MAX: usize = 16;
/// Clients that may have something open at once.
const OPEN_CLIENTS_MAX: usize = 500;
/// The longest name of a client or a thing, in characters.
const NAME_MAX: usize = 200;

#[derive(Default)]
pub(crate) struct State {
    /// Held from the check of a save until the save is stored.
    saving: tokio::sync::Mutex<()>,
    open: Mutex<BTreeMap<(String, String), Client>>,
}

struct Client {
    things: Vec<String>,
    since_ms: i64,
    until: Instant,
}

/// What one client of a person has open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Open {
    /// `user:bob`.
    pub person: String,
    /// Which of the person's clients: a name it made up.
    pub client: String,
    pub things: Vec<String>,
    pub since_ms: i64,
}

impl Engine {
    /// Have changes in the store told to every client.
    pub(crate) fn tell_changes(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.store().on_change(Box::new(move |c| {
            if let Some(e) = weak.upgrade() {
                e.publish_as(
                    c.by.clone(),
                    EventKind::Saved {
                        thing: c.thing.clone(),
                        change: c.seq,
                    },
                );
            }
        }));
    }

    /// Wait for the turn to save. Whoever checks a version with
    /// [`Engine::based_on`] keeps this until the save is stored.
    pub async fn saving(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.together.saving.lock().await
    }

    /// The number of the newest change of anything.
    pub fn change_counter(&self) -> Result<u64, Error> {
        self.store().change_counter()
    }

    /// The last change of a thing.
    pub fn last_change(&self, thing: &str) -> Result<Option<Change>, Error> {
        self.store().last_change(thing)
    }

    /// The id of a Replay session named by its id or name.
    pub fn replay_session_id(&self, session: &str) -> Result<i64, Error> {
        let r = oxytalon_store::SessionRef::parse(session)?;
        Ok(self.store().replay_session(&r)?.id)
    }

    /// Refuse when `thing` was changed after `seen`, the counter when the
    /// writer read it.
    pub fn based_on(&self, thing: &str, seen: u64) -> Result<(), Error> {
        match self.last_change(thing)? {
            Some(c) if c.seq > seen => Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "{} changed {thing} {} ago, after it was read here; nothing was saved. \
                     Read it again and make the change in the newest version",
                    who(&c.by),
                    ago(oxytalon_store::now_ms() - c.changed_ms),
                ),
            )),
            _ => Ok(()),
        }
    }

    /// What a client of `actor` has open now, instead of what it said before.
    /// Only shown to others: nothing may be allowed or decided by it.
    pub fn set_open(
        &self,
        actor: &Origin,
        client: &str,
        mut things: Vec<String>,
    ) -> Result<(), Error> {
        if !matches!(actor, Origin::User(_) | Origin::Member { .. }) {
            return Err(Error::permission_denied(
                "only people have something open that others are shown",
            ));
        }
        let fits = |s: &str| {
            !s.is_empty() && s.chars().count() <= NAME_MAX && !s.contains(char::is_control)
        };
        if !fits(client) || !things.iter().all(|t| fits(t)) {
            return Err(Error::invalid(format!(
                "names of clients and things are 1 to {NAME_MAX} characters"
            )));
        }
        things.sort();
        things.dedup();
        if things.len() > OPEN_THINGS_MAX {
            return Err(Error::invalid(format!(
                "at most {OPEN_THINGS_MAX} things can be open in one client"
            )));
        }
        let key = (actor.to_string(), client.to_string());
        let changed = {
            let mut open = self.opened();
            let before = open.remove(&key);
            if things.is_empty() {
                before.is_some()
            } else {
                if open.len() >= OPEN_CLIENTS_MAX {
                    return Err(Error::new(
                        ErrorCode::Conflict,
                        "too many clients have something open",
                    ));
                }
                let same = before.as_ref().is_some_and(|b| b.things == things);
                open.insert(
                    key,
                    Client {
                        things,
                        since_ms: match before {
                            Some(b) if same => b.since_ms,
                            _ => oxytalon_store::now_ms(),
                        },
                        until: Instant::now() + OPEN_FOR,
                    },
                );
                !same
            }
        };
        if changed {
            self.publish(actor, EventKind::OpenChanged);
        }
        Ok(())
    }

    /// Who has what open.
    pub fn open_now(&self) -> Vec<Open> {
        self.opened()
            .iter()
            .map(|((person, client), c)| Open {
                person: person.clone(),
                client: client.clone(),
                things: c.things.clone(),
                since_ms: c.since_ms,
            })
            .collect()
    }

    /// The clients that are still there.
    fn opened(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), Client>> {
        let mut open = self
            .together
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        open.retain(|_, c| c.until > now);
        open
    }
}

/// `user:bob` as people say it.
pub fn who(actor: &str) -> &str {
    actor.strip_prefix("user:").unwrap_or(actor)
}

fn ago(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    let (n, unit) = match s {
        ..60 => (s, "second"),
        60..3600 => (s / 60, "minute"),
        3600..86_400 => (s / 3600, "hour"),
        _ => (s / 86_400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// What an agent's action puts something else in the place of. Its approval
/// is only good while nobody changed that. **An action that replaces a whole
/// text or list goes here**; one that names a single small change does not.
pub(crate) fn replaced_by(action: &Action) -> Option<String> {
    Some(match action {
        Action::RuleUpdate { id, .. } | Action::RuleDelete { id } => format!("rule:{id}"),
        Action::WsRuleUpdate { id, .. } | Action::WsRuleDelete { id } => format!("ws_rule:{id}"),
        Action::HighlightRulesSet(_) => crate::highlight::SETTING.into(),
        Action::SuppressRulesSet(_) => oxytalon_store::suppress::SUPPRESS_SETTING.into(),
        Action::InterceptRulesSet(_) => crate::intercept_rules::SETTING.into(),
        Action::TemplateDirsSet { .. } => crate::templates::SETTING_DIRS.into(),
        Action::ReplayDefaultsSet(_) => crate::replay::DEFAULTS_KEY.into(),
        Action::ApiAuthzPolicySet { api, .. } => crate::api_authz::policy_key(*api),
        Action::WorkflowSave(w) => format!("workflow:{}", w.name),
        Action::WorkflowDelete { name } => format!("workflow:{name}"),
        Action::FindingEdit(e) => format!("finding:{}", e.id),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_names_read_as_people_say_them() {
        assert_eq!(ago(-5), "0 seconds");
        assert_eq!(ago(61_000), "1 minute");
        assert_eq!(ago(7_200_000), "2 hours");
        assert_eq!(ago(3 * 86_400_000), "3 days");
        assert_eq!(who("user:bob"), "bob");
        assert_eq!(who("agent:claude"), "agent:claude");
    }
}
