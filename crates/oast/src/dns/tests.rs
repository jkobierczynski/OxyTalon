use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::wire::*;
use super::*;

const APEX: &str = "oast.example.com";
const V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);

fn zone() -> Zone {
    Zone::new(APEX, Some(V4), Some(V6), 2026121501)
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for l in name.split('.').filter(|l| !l.is_empty()) {
        out.push(l.len() as u8);
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
    out
}

/// A query packet: id 0x1234, RD set, one question, optional OPT record
/// with the given UDP size, version and options.
fn query(name: &str, qtype: u16, edns: Option<(u16, u8, Vec<u8>)>) -> Vec<u8> {
    query_with(0x0100, name, qtype, CLASS_IN, edns)
}

fn query_with(
    flags: u16,
    name: &str,
    qtype: u16,
    qclass: u16,
    edns: Option<(u16, u8, Vec<u8>)>,
) -> Vec<u8> {
    let mut p = vec![0x12, 0x34];
    p.extend_from_slice(&flags.to_be_bytes());
    p.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(edns.is_some())]);
    p.extend_from_slice(&encode_name(name));
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&qclass.to_be_bytes());
    if let Some((size, version, opts)) = edns {
        p.push(0);
        p.extend_from_slice(&TYPE_OPT.to_be_bytes());
        p.extend_from_slice(&size.to_be_bytes());
        p.extend_from_slice(&[0, version, 0, 0]);
        p.extend_from_slice(&(opts.len() as u16).to_be_bytes());
        p.extend_from_slice(&opts);
    }
    p
}

fn ecs_v4(addr: [u8; 3], prefix: u8) -> Vec<u8> {
    let mut o = vec![0, 8, 0, 7, 0, 1, prefix, 0];
    o.extend_from_slice(&addr);
    o
}

fn handle(packet: &[u8]) -> Handled {
    zone().handle(packet, false)
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// rcode, and the answer, authority and additional counts.
fn counts(reply: &[u8]) -> (u16, u16, u16, u16) {
    (
        u16_at(reply, 2) & 0x0F,
        u16_at(reply, 6),
        u16_at(reply, 8),
        u16_at(reply, 10),
    )
}

#[test]
fn an_a_query_gets_the_exact_answer() {
    let h = handle(&query("ab.oast.example.com", TYPE_A, None));
    let mut want = vec![0x12, 0x34, 0x85, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
    want.extend_from_slice(&encode_name("ab.oast.example.com"));
    want.extend_from_slice(&[0, 1, 0, 1]);
    // The answer's name points at the question (offset 12), TTL 0.
    want.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 203, 0, 113, 7]);
    assert_eq!(h.reply.unwrap(), want);
    assert_eq!(
        h.outcome,
        Some(Outcome::InZone {
            relative: vec![b"ab".to_vec()]
        })
    );
}

#[test]
fn letter_case_is_echoed_and_matched_without_it() {
    // Resolvers randomise letter case (the 0x20 trick) and check the answer
    // echoes it.
    let packet = query("Ab3X.OaSt.Example.COM", TYPE_AAAA, None);
    let h = handle(&packet);
    let reply = h.reply.unwrap();
    let q = encode_name("Ab3X.OaSt.Example.COM");
    assert_eq!(&reply[12..12 + q.len()], &q[..]);
    assert_eq!(counts(&reply), (0, 1, 0, 0));
    assert!(reply.ends_with(&V6.octets()));
    let Some(Outcome::InZone { relative }) = h.outcome else {
        panic!("in zone")
    };
    assert_eq!(relative, vec![b"ab3x".to_vec()]);
    assert_eq!(candidate_ids(&relative).collect::<Vec<_>>(), ["ab3x"]);
}

#[test]
fn the_apex_has_soa_and_ns_with_glue() {
    let reply = handle(&query(APEX, TYPE_SOA, None)).reply.unwrap();
    assert_eq!(counts(&reply), (0, 1, 0, 0));
    assert_eq!(reply[2] & 0x04, 0x04, "authoritative");

    let reply = handle(&query(APEX, TYPE_NS, None)).reply.unwrap();
    assert_eq!(counts(&reply), (0, 1, 0, 2), "NS plus A and AAAA glue");
    let text = String::from_utf8_lossy(&reply);
    assert!(text.contains("ns1"), "{reply:?}");

    // NS below the apex: no delegation there, so NODATA with the SOA.
    let reply = handle(&query("x.oast.example.com", TYPE_NS, None))
        .reply
        .unwrap();
    assert_eq!(counts(&reply), (0, 0, 1, 0));
}

#[test]
fn other_types_get_nodata_never_nxdomain() {
    for t in [16u16, 15, 5, 65, 99] {
        let reply = handle(&query("deep.er.id.oast.example.com", t, None))
            .reply
            .unwrap();
        assert_eq!(counts(&reply), (RCODE_NOERROR as u16, 0, 1, 0), "type {t}");
    }
    // AAAA without an IPv6 address: NODATA too.
    let z = Zone::new(APEX, Some(V4), None, 1);
    let reply = z
        .handle(&query("x.oast.example.com", TYPE_AAAA, None), false)
        .reply
        .unwrap();
    assert_eq!(counts(&reply), (0, 0, 1, 0));
}

#[test]
fn any_gets_one_record() {
    let reply = handle(&query("x.oast.example.com", TYPE_ANY, None))
        .reply
        .unwrap();
    assert_eq!(counts(&reply), (0, 1, 0, 0));
    let z = Zone::new(APEX, None, Some(V6), 1);
    let reply = z
        .handle(&query("x.oast.example.com", TYPE_ANY, None), false)
        .reply
        .unwrap();
    assert_eq!(counts(&reply), (0, 1, 0, 0));
    assert!(reply.ends_with(&V6.octets()));
}

#[test]
fn names_outside_the_zone_and_transfers_are_refused() {
    for name in [
        "example.com",
        "xoast.example.com",
        "oast.example.org",
        "google.com",
        "",
    ] {
        let h = handle(&query(name, TYPE_A, None));
        let reply = h.reply.unwrap();
        assert_eq!(counts(&reply), (RCODE_REFUSED as u16, 0, 0, 0), "{name:?}");
        assert_eq!(reply[3] & 0x80, 0, "never recursion available");
        assert_eq!(h.outcome, Some(Outcome::Refused));
    }
    for t in [252u16, 251] {
        let reply = handle(&query(APEX, t, None)).reply.unwrap();
        assert_eq!(counts(&reply).0, RCODE_REFUSED as u16);
    }
    let chaos = query_with(0x0100, "x.oast.example.com", TYPE_A, 3, None);
    assert_eq!(
        counts(&handle(&chaos).reply.unwrap()).0,
        RCODE_REFUSED as u16
    );
}

#[test]
fn other_opcodes_are_not_implemented() {
    // opcode 2 (STATUS)
    let p = query_with(0x1000, "x.oast.example.com", TYPE_A, CLASS_IN, None);
    let h = handle(&p);
    let reply = h.reply.unwrap();
    assert_eq!(counts(&reply).0, RCODE_NOTIMP as u16);
    assert_eq!((reply[2] >> 3) & 0x0F, 2, "opcode echoed");
    assert_eq!(h.outcome, Some(Outcome::NotImplemented));
}

#[test]
fn edns_is_answered_with_opt_and_client_subnet_is_kept() {
    let p = query(
        "x.ID.oast.example.com",
        TYPE_A,
        Some((4096, 0, ecs_v4([198, 51, 100], 24))),
    );
    let h = handle(&p);
    let q = h.query.unwrap();
    let e = q.edns.clone().unwrap();
    assert_eq!(e.udp_size, 4096);
    assert_eq!(q.udp_limit(), MAX_UDP);
    assert_eq!(
        e.ecs,
        Some(wire::Ecs {
            addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            prefix: 24
        })
    );
    assert_eq!(
        q.describe("udp"),
        "A? x.ID.oast.example.com  udp  id=0x1234  edns=4096  ecs=198.51.100.0/24"
    );
    let reply = h.reply.unwrap();
    assert_eq!(counts(&reply), (0, 1, 0, 1), "the OPT record");
    // OPT: root, type 41, our size 1232, ttl 0, no data.
    assert!(reply.ends_with(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]));

    // A small advertised size is raised to 512; a malformed ECS is ignored.
    let p = query(
        "x.oast.example.com",
        TYPE_A,
        Some((100, 0, vec![0, 8, 0, 2, 0, 1])),
    );
    let q = handle(&p).query.unwrap();
    assert_eq!(q.udp_limit(), PLAIN_UDP);
    assert_eq!(q.edns.unwrap().ecs, None);
}

#[test]
fn an_unknown_edns_version_gets_badvers() {
    let h = handle(&query(
        "x.oast.example.com",
        TYPE_A,
        Some((1232, 1, vec![])),
    ));
    let reply = h.reply.unwrap();
    assert_eq!(
        counts(&reply),
        (0, 0, 0, 1),
        "low rcode bits 0, OPT present"
    );
    // Extended rcode 16 = 1 in the OPT's TTL high byte.
    let opt_ttl = &reply[reply.len() - 6..reply.len() - 2];
    assert_eq!(opt_ttl, [1, 0, 0, 0]);
    assert_eq!(h.outcome, Some(Outcome::BadVersion));
}

#[test]
fn malformed_queries_get_formerr_and_responses_are_dropped() {
    // Two questions.
    let mut p = query("x.oast.example.com", TYPE_A, None);
    p[5] = 2;
    let h = handle(&p);
    assert_eq!(counts(&h.reply.unwrap()), (RCODE_FORMERR as u16, 0, 0, 0));
    assert!(h.outcome.is_none());
    // Cut in the question.
    let p = query("x.oast.example.com", TYPE_A, None);
    let h = handle(&p[..p.len() - 3]);
    let reply = h.reply.unwrap();
    assert_eq!(&reply[..2], &[0x12, 0x34]);
    assert_eq!(counts(&reply).0, RCODE_FORMERR as u16);
    // A response (QR set) and a runt are never answered.
    let p = query_with(0x8100, "x.oast.example.com", TYPE_A, CLASS_IN, None);
    assert!(handle(&p).reply.is_none());
    assert!(handle(&[0x12, 0x34, 0]).reply.is_none());
    assert!(handle(&[]).reply.is_none());
}

fn header_one_question() -> Vec<u8> {
    vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
}

#[test]
fn bad_names_are_refused_by_the_parser() {
    // A pointer to itself.
    let mut p = header_one_question();
    p.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
    assert!(matches!(parse_query(&p), Err(ParseError::FormErr { .. })));
    // A pointer forward.
    let mut p = header_one_question();
    p.extend_from_slice(&[0xC0, 20, 0, 1, 0, 1, 0, 0, 0]);
    assert!(parse_query(&p).is_err());
    // Two pointers pointing at each other: a backward pointer whose target
    // label runs past it and points back again.
    let mut p = header_one_question();
    // offset 12: label of length 1 'a', then a pointer at 14 back to 12.
    p.extend_from_slice(&[1, b'a', 0xC0, 12, 0, 1, 0, 1]);
    assert!(parse_query(&p).is_err(), "loop must stop");
    // Extended label types.
    let mut p = header_one_question();
    p.extend_from_slice(&[0x41, 0, 0, 1, 0, 1]);
    assert!(parse_query(&p).is_err());
    // A name over 255 bytes.
    let long = vec!["a".repeat(63); 4].join(".");
    let p = query(&long, TYPE_A, None);
    assert!(parse_query(&p).is_err());
    // 253 characters is fine.
    let ok = [
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(61),
    ]
    .join(".");
    assert_eq!(ok.len(), 253);
    assert!(parse_query(&query(&ok, TYPE_A, None)).is_ok());
}

#[test]
fn an_answer_too_large_for_the_client_is_truncated() {
    let p = query("x.oast.example.com", TYPE_NS, None);
    let q = parse_query(&p).unwrap();
    let (resp, _) = zone().answer(&q);
    let full = write_response(&q, &resp, 4096);
    let cut = write_response(&q, &resp, full.len() - 1);
    assert_eq!(cut[2] & 0x02, 0x02, "TC");
    assert_eq!(counts(&cut), (0, 0, 0, 0));
    assert_eq!(cut.len(), p.len(), "header and question only");
}

#[test]
fn names_print_escaped() {
    let q = Query {
        id: 1,
        opcode: 0,
        rd: false,
        cd: false,
        labels: vec![b"a.b".to_vec(), vec![0, b'\\', 0xFF, b' '], b"com".to_vec()],
        qtype: 64999,
        qclass: CLASS_IN,
        edns: None,
    };
    assert_eq!(q.name_text(), "a\\.b.\\000\\\\\\255\\032.com");
    assert_eq!(
        q.describe("tcp"),
        "TYPE64999? a\\.b.\\000\\\\\\255\\032.com  tcp  id=0x0001"
    );
}

#[test]
fn ids_are_found_under_exfiltrated_data() {
    let p = query(
        "root.Box-1.abcdef0123456789abcd.oast.example.com",
        TYPE_A,
        None,
    );
    let Some(Outcome::InZone { relative }) = handle(&p).outcome else {
        panic!()
    };
    let ids: Vec<&str> = candidate_ids(&relative).collect();
    assert_eq!(ids, ["root", "abcdef0123456789abcd"], "box-1 has a dash");
}

#[test]
fn random_and_mutated_packets_never_panic() {
    // xorshift: deterministic, no dependency on rand's API.
    let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let z = zone();
    let base = query(
        "abc.oast.example.com",
        TYPE_A,
        Some((1232, 0, ecs_v4([10, 0, 0], 24))),
    );
    for i in 0..30_000 {
        let p: Vec<u8> = if i % 2 == 0 {
            let len = (next() % 300) as usize;
            (0..len).map(|_| next() as u8).collect()
        } else {
            let mut p = base.clone();
            for _ in 0..(next() % 4 + 1) {
                let at = (next() as usize) % p.len();
                p[at] = next() as u8;
            }
            p.truncate((next() as usize) % (p.len() + 1));
            p
        };
        for tcp in [false, true] {
            if let Some(reply) = z.handle(&p, tcp).reply {
                assert!(reply.len() >= HEADER_LEN);
                assert_eq!(reply[2] & 0x80, 0x80, "a response");
                assert!(tcp || reply.len() <= MAX_UDP);
            }
        }
    }
}

#[test]
fn the_rate_limiter_allows_a_burst_then_the_rate() {
    let mut r = RateLimiter::new(10, 20);
    let a: IpAddr = "198.51.100.1".parse().unwrap();
    let b: IpAddr = "198.51.100.2".parse().unwrap();
    assert_eq!((0..25).filter(|_| r.allow(a, 1000)).count(), 20);
    assert!(r.allow(b, 1000), "another source has its own bucket");
    assert!(!r.allow(a, 1050), "half a token");
    assert!(r.allow(a, 1100), "one token after 100 ms");
    // A long pause refills only up to the burst.
    assert_eq!((0..50).filter(|_| r.allow(a, 60_000)).count(), 20);
    // A clock that goes back does not mint tokens.
    assert!(!r.allow(a, 0));

    // One IPv6 /64 is one source; a mapped IPv4 address is that address.
    let mut r = RateLimiter::new(1, 2);
    assert!(r.allow("2001:db8::1".parse().unwrap(), 0));
    assert!(r.allow("2001:db8::2".parse().unwrap(), 0));
    assert!(!r.allow("2001:db8::ffff:3".parse().unwrap(), 0));
    assert!(r.allow("2001:db8:0:1::1".parse().unwrap(), 0));
    assert!(r.allow("::ffff:198.51.100.9".parse().unwrap(), 0));
    assert!(r.allow("198.51.100.9".parse().unwrap(), 0));
    assert!(!r.allow("198.51.100.9".parse().unwrap(), 0));
}

#[test]
fn the_rate_limiter_stays_bounded() {
    let mut r = RateLimiter::new(1, 1);
    for i in 0..(limit::MAX_SOURCES as u32 + 10) {
        r.allow(IpAddr::V4(Ipv4Addr::from(i)), 0);
    }
    assert!(r.sources() <= limit::MAX_SOURCES);
}

#[test]
fn tcp_messages_are_length_prefixed() {
    assert_eq!(tcp_frame(&[1, 2, 3]), vec![0, 3, 1, 2, 3]);
}
