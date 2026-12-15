//! The answers of an authoritative server for one OAST zone.
//!
//! Every name under the zone exists and resolves to the configured address,
//! so a payload host `{id}.{zone}` reaches the HTTP listener as well; the
//! zone's apex has SOA and NS records so a delegation from the parent zone
//! works. Names outside the zone are refused: the server never recurses and
//! is never an open resolver. Names inside the zone never get NXDOMAIN, which
//! would make a resolver that minimises query names (RFC 7816, RFC 8020)
//! stop before it asks for the probe's own name.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::wire::{
    self, CLASS_IN, Query, RCODE_BADVERS, RCODE_NOERROR, RCODE_NOTIMP, RCODE_REFUSED, RData,
    Record, Response, TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_NS, TYPE_SOA,
};

/// TTL of the answers for names under the zone: 0, so a payload that fires
/// again is looked up again instead of answered from a resolver's cache.
pub const ANSWER_TTL: u32 = 0;
/// TTL of the apex's SOA and NS records.
pub const APEX_TTL: u32 = 3600;
/// The name server's own name below the zone.
pub const NS_LABEL: &str = "ns1";

/// One zone's answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    /// The apex, lower case.
    apex: Vec<Vec<u8>>,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    serial: u32,
}

/// What a query was, for counting and recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A name in the zone. `relative` = its labels below the apex, lower
    /// case, leftmost first (empty at the apex): where a probe id is looked
    /// for.
    InZone { relative: Vec<Vec<u8>> },
    /// Outside the zone, another class, or a zone transfer: refused.
    Refused,
    /// An opcode other than QUERY.
    NotImplemented,
    /// An EDNS version we do not speak.
    BadVersion,
}

impl Zone {
    /// A zone at `apex` (a validated domain name) answering with `v4`
    /// and/or `v6`. `serial` goes into the SOA record (use the start time).
    pub fn new(apex: &str, v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>, serial: u32) -> Self {
        Self {
            apex: wire::labels_of(apex),
            v4,
            v6,
            serial,
        }
    }

    /// The apex in dotted form.
    pub fn apex(&self) -> String {
        wire::name_text(&self.apex)
    }

    /// The labels of `name` below the apex, or `None` outside the zone.
    pub fn relative(&self, lower: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
        let n = self.apex.len();
        if lower.len() < n || lower[lower.len() - n..] != self.apex[..] {
            return None;
        }
        Some(lower[..lower.len() - n].to_vec())
    }

    fn named(&self, below: &[&str]) -> Vec<Vec<u8>> {
        below
            .iter()
            .map(|l| l.as_bytes().to_vec())
            .chain(self.apex.iter().cloned())
            .collect()
    }

    fn soa(&self) -> Record {
        Record {
            name: self.apex.clone(),
            ttl: APEX_TTL,
            data: RData::Soa {
                mname: self.named(&[NS_LABEL]),
                rname: self.named(&["hostmaster"]),
                serial: self.serial,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                // Negative answers are not cached either (RFC 2308).
                minimum: ANSWER_TTL,
            },
        }
    }

    fn address_records(&self, name: &[Vec<u8>], ttl: u32, qtype: u16) -> Vec<Record> {
        let mut out = Vec::new();
        if let (Some(a), TYPE_A | TYPE_ANY) = (self.v4, qtype) {
            out.push(Record {
                name: name.to_vec(),
                ttl,
                data: RData::A(a),
            });
        }
        if let (Some(a), TYPE_AAAA) = (self.v6, qtype) {
            out.push(Record {
                name: name.to_vec(),
                ttl,
                data: RData::Aaaa(a),
            });
        }
        // ANY gets one record only (RFC 8482): the IPv6 one when there is
        // no IPv4 address.
        if out.is_empty()
            && qtype == TYPE_ANY
            && let Some(a) = self.v6
        {
            out.push(Record {
                name: name.to_vec(),
                ttl,
                data: RData::Aaaa(a),
            });
        }
        out
    }

    /// The response to `q` and what it was.
    pub fn answer(&self, q: &Query) -> (Response, Outcome) {
        let refused = || {
            (
                Response {
                    rcode: RCODE_REFUSED as u16,
                    ..Response::default()
                },
                Outcome::Refused,
            )
        };
        if q.opcode != 0 {
            return (
                Response {
                    rcode: RCODE_NOTIMP as u16,
                    ..Response::default()
                },
                Outcome::NotImplemented,
            );
        }
        if q.edns.as_ref().is_some_and(|e| e.version > 0) {
            return (
                Response {
                    rcode: RCODE_BADVERS,
                    ..Response::default()
                },
                Outcome::BadVersion,
            );
        }
        let lower = q.name_lower();
        let Some(relative) = self.relative(&lower) else {
            return refused();
        };
        // Zone transfers (AXFR, IXFR) and other classes are refused.
        if q.qclass != CLASS_IN || matches!(q.qtype, 251 | 252) {
            return refused();
        }
        let mut resp = Response {
            aa: true,
            rcode: RCODE_NOERROR as u16,
            ..Response::default()
        };
        let apex = relative.is_empty();
        match q.qtype {
            TYPE_SOA if apex => resp.answers.push(self.soa()),
            TYPE_NS if apex => {
                let ns = self.named(&[NS_LABEL]);
                resp.answers.push(Record {
                    name: q.labels.clone(),
                    ttl: APEX_TTL,
                    data: RData::Ns(ns.clone()),
                });
                // Glue, so a resolver that asks for NS learns the address.
                resp.additional = self.address_records(&ns, APEX_TTL, TYPE_A);
                resp.additional
                    .extend(self.address_records(&ns, APEX_TTL, TYPE_AAAA));
            }
            TYPE_A | TYPE_AAAA | TYPE_ANY => {
                resp.answers = self.address_records(&q.labels, ANSWER_TTL, q.qtype);
            }
            _ => {}
        }
        if resp.answers.is_empty() {
            // NODATA: the name exists, the type does not. The SOA lets the
            // resolver cache that for `minimum` (0) seconds.
            resp.authority.push(self.soa());
        }
        (resp, Outcome::InZone { relative })
    }

    /// Parse `packet` and answer it: the bytes to send back (none for a
    /// packet that must not be answered) and what it was. `limit` is the
    /// most the transport takes (UDP: the client's size; TCP: 65535).
    pub fn handle(&self, packet: &[u8], tcp: bool) -> Handled {
        match wire::parse_query(packet) {
            Err(wire::ParseError::Drop) => Handled {
                reply: None,
                query: None,
                outcome: None,
            },
            Err(wire::ParseError::FormErr { id, opcode, rd }) => Handled {
                reply: Some(wire::formerr(id, opcode, rd)),
                query: None,
                outcome: None,
            },
            Ok(q) => {
                let (resp, outcome) = self.answer(&q);
                let limit = if tcp {
                    u16::MAX as usize
                } else {
                    q.udp_limit()
                };
                Handled {
                    reply: Some(wire::write_response(&q, &resp, limit)),
                    query: Some(q),
                    outcome: Some(outcome),
                }
            }
        }
    }
}

/// The result of [`Zone::handle`].
#[derive(Debug, Clone)]
pub struct Handled {
    /// What to send back.
    pub reply: Option<Vec<u8>>,
    /// The query, when it could be read.
    pub query: Option<Query>,
    /// What it was; `None` for a packet that could not be read (malformed).
    pub outcome: Option<Outcome>,
}
