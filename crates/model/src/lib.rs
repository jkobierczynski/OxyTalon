//! Types shared by every OxyTalon crate. No I/O lives here.

pub mod error;
pub mod finding;
pub mod flow;
pub mod lead;
pub mod page_state;
pub mod pause;
pub mod replay;
pub mod scope;
pub mod source;
pub mod target;
pub mod text;
pub mod ui;
pub mod ws;

pub use error::{Error, ErrorCode};
pub use finding::{
    Confidence, Dedup, EVIDENCE_MAX, Evidence, FindingStatus, Issue, Location, Severity, Taxonomy,
    Tier, clip,
};
pub use flow::{CapturedMessage, FlowId, HookEvent, HttpVersion, NewFlow, Scheme, TlsInfo};
pub use lead::DomLead;
pub use replay::{FollowRedirects, MAX_REDIRECTS, ReplaySettings};
pub use scope::{
    Decision, HostPattern, Layer, NameScope, PortRange, Rule, Scope, ScopeLayers, SystemScope,
    Target,
};
pub use source::{RequestSource, SourceFrame, SourceKind};
pub use ws::{NewWsMessage, WsDirection, WsOpcode};

/// Who caused an action. Recorded on every audit entry and, from phase 1, on every flow.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(from = "OriginText", into = "OriginText")]
pub enum Origin {
    /// The owner of the daemon, or a person as a record names them.
    User(String),
    /// Another person of the project, whom the operating system vouched for,
    /// with what they may do. The role goes with the call, so it is never
    /// looked up by a name that may be gone from the list. A record has only
    /// the name and reads back as `User`: **rights are never taken from a
    /// record.**
    Member { name: String, role: Role },
    /// A named agent session; `PERSON/NAME` where it works for a person of the
    /// project ([`Origin::agent_of`]).
    Agent(String),
    /// The daemon itself (startup, migrations).
    System,
    /// Traffic that arrived through a proxy listener (a browser or other client).
    Proxy,
}

impl Origin {
    /// The agent `name` of `person`. A name has no `/`, so no agent can say
    /// that it is one of these: only the daemon, which knows the person,
    /// makes them.
    pub fn agent_of(person: &str, name: &str) -> Self {
        Origin::Agent(format!("{person}/{name}"))
    }

    /// The person of the project that this caller is or works for; `None`
    /// for the daemon's owner and for agents of the project itself.
    pub fn person(&self) -> Option<&str> {
        match self {
            Origin::Member { name, .. } => Some(name),
            Origin::Agent(n) => n.split_once('/').map(|(person, _)| person),
            Origin::User(_) | Origin::System | Origin::Proxy => None,
        }
    }

    /// What a person may do; `None` for agents, the daemon and the proxy.
    pub fn role(&self) -> Option<Role> {
        match self {
            Origin::User(_) => Some(Role::Owner),
            Origin::Member { role, .. } => Some(*role),
            Origin::Agent(_) | Origin::System | Origin::Proxy => None,
        }
    }

    /// Whether this caller may not have the daemon run programs or read files
    /// of its computer: an agent, or a person below the lead.
    pub fn is_restricted(&self) -> bool {
        match self {
            Origin::Agent(_) => true,
            Origin::Member { role, .. } => *role < Role::Lead,
            Origin::User(_) | Origin::System | Origin::Proxy => false,
        }
    }
}

/// What a person may do in a project. Each may do what the ones before may.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Reads.
    Viewer,
    /// Sends requests, runs scans, edits findings and notes.
    Tester,
    /// Decides about scope, people, the network, secrets and extensions.
    Lead,
    /// The account the daemon runs as. It is nobody's to give.
    Owner,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Tester => "tester",
            Role::Lead => "lead",
            Role::Owner => "owner",
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How an [`Origin`] is written down.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
enum OriginText {
    User(String),
    Agent(String),
    System,
    Proxy,
}

impl From<OriginText> for Origin {
    fn from(t: OriginText) -> Self {
        match t {
            OriginText::User(n) => Origin::User(n),
            OriginText::Agent(n) => Origin::Agent(n),
            OriginText::System => Origin::System,
            OriginText::Proxy => Origin::Proxy,
        }
    }
}

impl From<Origin> for OriginText {
    fn from(o: Origin) -> Self {
        match o {
            Origin::User(name) | Origin::Member { name, .. } => OriginText::User(name),
            Origin::Agent(n) => OriginText::Agent(n),
            Origin::System => OriginText::System,
            Origin::Proxy => OriginText::Proxy,
        }
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Origin::User(n) | Origin::Member { name: n, .. } => write!(f, "user:{n}"),
            Origin::Agent(n) => write!(f, "agent:{n}"),
            Origin::System => f.write_str("system"),
            Origin::Proxy => f.write_str("proxy"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records keep who somebody was and never what they might do.
    #[test]
    fn a_record_names_a_person_and_gives_no_rights() {
        let bob = Origin::Member {
            name: "bob".into(),
            role: Role::Viewer,
        };
        let text = serde_json::to_string(&bob).unwrap();
        assert_eq!(text, r#"{"kind":"user","name":"bob"}"#);
        assert_eq!(
            serde_json::from_str::<Origin>(&text).unwrap(),
            Origin::User("bob".into())
        );
        assert_eq!(bob.to_string(), "user:bob");
        assert!(serde_json::from_str::<Origin>(r#"{"kind":"member","name":"bob"}"#).is_err());
    }

    #[test]
    fn an_agent_of_a_person_is_an_agent() {
        let a = Origin::agent_of("anna", "claude");
        assert_eq!(a.to_string(), "agent:anna/claude");
        assert_eq!((a.person(), a.role()), (Some("anna"), None));
        assert!(a.is_restricted());
        let text = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<Origin>(&text).unwrap(), a);
        for none in [
            Origin::Agent("claude".into()),
            Origin::Agent("trigger:new-api".into()),
            Origin::User("anna/claude".into()),
        ] {
            assert_eq!(none.person(), None);
        }
    }
}
