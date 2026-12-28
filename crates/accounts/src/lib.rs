//! Operating system accounts, for an AI agent that gets one of its own.
//!
//! - `lookup`: an account's id, and whose this process is.
//! - [`network`]: closing an account's network, and trying whether it is.
//! - [`plan`]: what has to change on the machine to make such an account or
//!   take it away. Pure: every system's plan can be made and tested anywhere.
//! - [`probe`]: what an account can reach, tried by a process of that
//!   account, and what of that is wrong.
//! - [`run`]: carrying a plan out with administrator rights, and starting a
//!   process as another account.
//! - [`start`]: how an agent is started there, and what it is configured with.
//!
//! All of it runs on the machine of the person who asks, with their rights:
//! the daemon has none that could make an account.

mod lookup;
pub mod network;
pub mod plan;
pub mod probe;
pub mod run;
pub mod start;

pub use lookup::{ADMIN_ID, lookup, own_id, same_name};

/// The account `accounts setup` makes when no name is given.
pub const DEFAULT_ACCOUNT: &str = "oxyagent";

/// The description of an account made here. Only one with it is taken away
/// again.
pub const MARK: &str = "OxyTalon agent";
