//! An authoritative DNS server for the self-hosted OAST provider, without
//! I/O: the wire format ([`wire`]), the zone's answers ([`zone`]) and a
//! per-source rate limiter ([`limit`]). The listener runs it over UDP and
//! TCP.
//!
//! Written in-crate (decided with Jurgen 2026-12-15) rather than with a DNS
//! crate: one zone, a handful of record types and a strict, bounded parser.

pub mod limit;
pub mod wire;
pub mod zone;

#[cfg(test)]
mod tests;

pub use limit::RateLimiter;
pub use wire::{Query, parse_query};
pub use zone::{Handled, Outcome, Zone};

/// The labels below the zone that could be probe ids, leftmost first: valid
/// UTF-8, `[a-z0-9]` (they are already lower case). A payload that puts data
/// before the id (`whoami.{id}.{zone}`) still finds it.
pub fn candidate_ids(relative: &[Vec<u8>]) -> impl Iterator<Item = &str> {
    relative.iter().filter_map(|l| {
        let s = std::str::from_utf8(l).ok()?;
        (!s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
        .then_some(s)
    })
}

/// Frame a message for DNS over TCP (RFC 7766): a two-byte length first.
pub fn tcp_frame(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 2);
    out.extend_from_slice(&(msg.len().min(u16::MAX as usize) as u16).to_be_bytes());
    out.extend_from_slice(&msg[..msg.len().min(u16::MAX as usize)]);
    out
}
