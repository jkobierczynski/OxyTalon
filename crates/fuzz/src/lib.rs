//! The fuzzer's pure parts: where payloads go, which payloads, in which
//! combinations, how fast, and what to look for in the responses.
//!
//! Nothing here does I/O. The engine (`oxytalon-core`) runs a [`Plan`] as a
//! job and sends every request through `oxytalon-replay`, so scope is
//! checked on the resolved address for each one.
//!
//! - [`template`]: insertion points, marked in the raw request with a marker
//!   pair (`§value§` by default) or found automatically (query parameters,
//!   form fields, JSON values, cookies, header values).
//! - [`payload`]: payload sources (inline lists, number ranges, dates,
//!   brute force, null payloads) and processors (encodings, case, hashes,
//!   match and replace, skip).
//! - [`generate`]: the generated sources, and variants of base items
//!   (character substitution, case, bit flips, usernames).
//! - [`attack`]: sniper, battering ram, pitchfork and cluster bomb, as random
//!   access over the request index, so the total is known up front and any
//!   request can be rebuilt from its index.
//! - [`rate`]: a token-bucket rate limiter.
//! - [`throttle`]: throttled answers versus results, `Retry-After`,
//!   backoff with jitter, adaptive concurrency and rate, per-endpoint pauses,
//!   and what became of each request ([`Outcome`]).
//! - [`grep`]: literal or regex matches and extracts on responses, and the
//!   word and line counts shown per result.

pub mod attack;
pub mod generate;
pub mod grep;
pub mod library;
pub mod payload;
pub mod rate;
pub mod template;
pub mod throttle;
pub mod waf;

pub use attack::{Attack, Plan, Slot};
pub use generate::{CaseMode, DateUnit, VariantKind};
pub use grep::{Grep, GrepKind, RecursiveGrep, count_lines, count_words};
pub use library::{Group, Item};
pub use payload::{HashAlg, PayloadSet, Processor, Source};
pub use rate::RateLimiter;
pub use template::{AutoKind, Markers, Point, Template};
pub use throttle::{Adaptive, Outcome, Pacer, Throttle};
