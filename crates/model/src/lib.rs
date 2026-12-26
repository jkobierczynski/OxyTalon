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
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Origin {
    /// A person on the local socket or a token holder.
    User(String),
    /// A named agent session.
    Agent(String),
    /// The daemon itself (startup, migrations).
    System,
    /// Traffic that arrived through a proxy listener (a browser or other client).
    Proxy,
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Origin::User(n) => write!(f, "user:{n}"),
            Origin::Agent(n) => write!(f, "agent:{n}"),
            Origin::System => f.write_str("system"),
            Origin::Proxy => f.write_str("proxy"),
        }
    }
}
