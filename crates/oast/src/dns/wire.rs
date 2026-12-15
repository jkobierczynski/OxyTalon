//! The DNS wire format (RFC 1035), as much as an authoritative server for one
//! zone needs: parse a query (header, one question, an EDNS0 OPT record with
//! its Client Subnet option) and write a response.
//!
//! The parser is strict and bounded: labels of at most 63 bytes, names of at
//! most 255, compression pointers only backwards and at most
//! [`MAX_POINTER_HOPS`] of them, exactly one question. It never panics on
//! any input; the tests feed it truncated, looping and random packets.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The fixed header length.
pub const HEADER_LEN: usize = 12;
/// RFC 1035's limit on a name's wire length.
pub const MAX_NAME: usize = 255;
/// RFC 1035's limit on a label.
pub const MAX_LABEL: usize = 63;
/// Compression pointers followed per name.
pub const MAX_POINTER_HOPS: usize = 32;
/// A UDP answer without EDNS.
pub const PLAIN_UDP: usize = 512;
/// The largest UDP answer we send whatever the client advertises (the DNS
/// flag day 2020 value, which avoids IP fragmentation).
pub const MAX_UDP: usize = 1232;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_ANY: u16 = 255;
pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;
/// Extended rcode (RFC 6891): the upper 8 bits go in the OPT record.
pub const RCODE_BADVERS: u16 = 16;

/// EDNS option code of Client Subnet (RFC 7871).
const OPT_ECS: u16 = 8;

/// Why a packet could not be parsed as a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Not answerable at all: shorter than a header, or a response (QR set),
    /// which a server must never answer (it would loop with another server).
    Drop,
    /// A query whose header was read but whose body is malformed: answer
    /// `FORMERR` with this header's id, opcode and RD bit.
    FormErr { id: u16, opcode: u8, rd: bool },
}

/// EDNS Client Subnet as a resolver sent it: the client's network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ecs {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl std::fmt::Display for Ecs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// The EDNS0 pseudo-record of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns {
    /// The UDP payload size the client accepts.
    pub udp_size: u16,
    pub version: u8,
    /// The DNSSEC OK bit.
    pub dnssec_ok: bool,
    pub ecs: Option<Ecs>,
}

/// A parsed query: one question, maybe EDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub opcode: u8,
    /// Recursion desired. Echoed, never acted on.
    pub rd: bool,
    /// Checking disabled. Echoed.
    pub cd: bool,
    /// The question name's labels as sent (letter case kept: resolvers
    /// randomise it, and the answer must echo it).
    pub labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
    pub edns: Option<Edns>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u16(&mut self) -> Option<u16> {
        let b = self.buf.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.buf.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(b)
    }

    /// A name at the current position, following compression pointers.
    /// Leaves the position after the name as it appears here.
    fn name(&mut self) -> Option<Vec<Vec<u8>>> {
        let mut labels = Vec::new();
        let mut wire_len = 1; // the root label
        let mut pos = self.pos;
        let mut hops = 0;
        let mut resume: Option<usize> = None;
        loop {
            let len = *self.buf.get(pos)?;
            match len & 0xC0 {
                0x00 => {
                    pos += 1;
                    if len == 0 {
                        break;
                    }
                    let len = len as usize;
                    let label = self.buf.get(pos..pos + len)?;
                    wire_len += len + 1;
                    if wire_len > MAX_NAME {
                        return None;
                    }
                    labels.push(label.to_vec());
                    pos += len;
                }
                0xC0 => {
                    let low = *self.buf.get(pos + 1)?;
                    let target = (((len & 0x3F) as usize) << 8) | low as usize;
                    // Only backwards: a pointer to itself or ahead could loop.
                    if target >= pos {
                        return None;
                    }
                    hops += 1;
                    if hops > MAX_POINTER_HOPS {
                        return None;
                    }
                    resume.get_or_insert(pos + 2);
                    pos = target;
                }
                // 0x40 and 0x80: extended label types, obsolete.
                _ => return None,
            }
        }
        self.pos = resume.unwrap_or(pos);
        Some(labels)
    }
}

/// Parse a query.
pub fn parse_query(buf: &[u8]) -> Result<Query, ParseError> {
    if buf.len() < HEADER_LEN {
        return Err(ParseError::Drop);
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 != 0 {
        return Err(ParseError::Drop);
    }
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let rd = flags & 0x0100 != 0;
    let cd = flags & 0x0010 != 0;
    let formerr = ParseError::FormErr { id, opcode, rd };
    let count = |i: usize| u16::from_be_bytes([buf[i], buf[i + 1]]);
    let (qd, an, ns, ar) = (count(4), count(6), count(8), count(10));
    if qd != 1 || an != 0 || ns != 0 {
        return Err(formerr);
    }
    let mut r = Reader {
        buf,
        pos: HEADER_LEN,
    };
    let labels = r.name().ok_or(formerr.clone())?;
    let qtype = r.u16().ok_or(formerr.clone())?;
    let qclass = r.u16().ok_or(formerr.clone())?;
    let mut edns = None;
    for _ in 0..ar {
        let name = r.name().ok_or(formerr.clone())?;
        let rtype = r.u16().ok_or(formerr.clone())?;
        let class = r.u16().ok_or(formerr.clone())?;
        let ttl = r.u32().ok_or(formerr.clone())?;
        let rdlen = r.u16().ok_or(formerr.clone())? as usize;
        let rdata = r.take(rdlen).ok_or(formerr.clone())?;
        if rtype != TYPE_OPT {
            // TSIG and the like: not ours to check, and nothing we answer
            // depends on them.
            continue;
        }
        // One OPT, owned by the root (RFC 6891 6.1.1).
        if edns.is_some() || !name.is_empty() {
            return Err(formerr);
        }
        edns = Some(Edns {
            udp_size: class,
            version: ((ttl >> 16) & 0xFF) as u8,
            dnssec_ok: ttl & 0x8000 != 0,
            ecs: parse_options(rdata).ok_or(formerr.clone())?,
        });
    }
    Ok(Query {
        id,
        opcode,
        rd,
        cd,
        labels,
        qtype,
        qclass,
        edns,
    })
}

/// The OPT record's options; only Client Subnet is kept.
fn parse_options(mut data: &[u8]) -> Option<Option<Ecs>> {
    let mut ecs = None;
    while !data.is_empty() {
        if data.len() < 4 {
            return None;
        }
        let code = u16::from_be_bytes([data[0], data[1]]);
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        let value = data.get(4..4 + len)?;
        if code == OPT_ECS {
            ecs = parse_ecs(value);
        }
        data = &data[4 + len..];
    }
    Some(ecs)
}

/// A Client Subnet option; a malformed one is ignored, not an error.
fn parse_ecs(v: &[u8]) -> Option<Ecs> {
    let family = u16::from_be_bytes([*v.first()?, *v.get(1)?]);
    let prefix = *v.get(2)?;
    let addr = v.get(4..)?;
    let need = (prefix as usize).div_ceil(8);
    if addr.len() != need {
        return None;
    }
    let addr = match family {
        1 if prefix <= 32 => {
            let mut b = [0u8; 4];
            b[..addr.len()].copy_from_slice(addr);
            IpAddr::V4(Ipv4Addr::from(b))
        }
        2 if prefix <= 128 => {
            let mut b = [0u8; 16];
            b[..addr.len()].copy_from_slice(addr);
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some(Ecs { addr, prefix })
}

impl Query {
    /// The question name in lower case, without the trailing dot, for
    /// matching. Labels that are not ASCII are lower-cased byte-wise.
    pub fn name_lower(&self) -> Vec<Vec<u8>> {
        self.labels.iter().map(|l| l.to_ascii_lowercase()).collect()
    }

    /// The question name in presentation format (RFC 1035 5.1): dots
    /// between labels, `\.` and `\\` escaped, bytes outside printable ASCII
    /// as `\DDD`. Attacker-chosen text, safe to print.
    pub fn name_text(&self) -> String {
        name_text(&self.labels)
    }

    /// The answer size this client takes over UDP.
    pub fn udp_limit(&self) -> usize {
        match &self.edns {
            Some(e) => (e.udp_size as usize).clamp(PLAIN_UDP, MAX_UDP),
            None => PLAIN_UDP,
        }
    }

    /// One line for the callback's raw text:
    /// `AAAA? a.b.example.com  udp  id=0x1c2f  edns=1232  ecs=198.51.100.0/24`.
    pub fn describe(&self, transport: &str) -> String {
        let mut s = format!(
            "{}? {}  {transport}  id=0x{:04x}",
            type_name(self.qtype),
            self.name_text(),
            self.id
        );
        if self.qclass != CLASS_IN {
            let _ = write!(s, "  class={}", self.qclass);
        }
        if let Some(e) = &self.edns {
            let _ = write!(s, "  edns={}", e.udp_size);
            if e.dnssec_ok {
                s.push_str("  do");
            }
            if let Some(ecs) = &e.ecs {
                let _ = write!(s, "  ecs={ecs}");
            }
        }
        s
    }
}

/// Labels in presentation format, without the trailing dot (`.` for the root).
pub fn name_text(labels: &[Vec<u8>]) -> String {
    if labels.is_empty() {
        return ".".into();
    }
    let mut s = String::new();
    for (i, l) in labels.iter().enumerate() {
        if i > 0 {
            s.push('.');
        }
        for &b in l {
            match b {
                b'.' | b'\\' => {
                    s.push('\\');
                    s.push(b as char);
                }
                0x21..=0x7E => s.push(b as char),
                _ => {
                    let _ = write!(s, "\\{b:03}");
                }
            }
        }
    }
    s
}

/// A record type's mnemonic, or `TYPE<n>` (RFC 3597).
pub fn type_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        35 => "NAPTR".into(),
        43 => "DS".into(),
        48 => "DNSKEY".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        252 => "AXFR".into(),
        255 => "ANY".into(),
        257 => "CAA".into(),
        n => format!("TYPE{n}"),
    }
}

/// The data of one resource record we write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Vec<Vec<u8>>),
    Soa {
        mname: Vec<Vec<u8>>,
        rname: Vec<Vec<u8>>,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
}

impl RData {
    fn rtype(&self) -> u16 {
        match self {
            Self::A(_) => TYPE_A,
            Self::Aaaa(_) => TYPE_AAAA,
            Self::Ns(_) => TYPE_NS,
            Self::Soa { .. } => TYPE_SOA,
        }
    }
}

/// One resource record of a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Vec<Vec<u8>>,
    pub ttl: u32,
    pub data: RData,
}

/// A response to write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// Authoritative answer.
    pub aa: bool,
    /// The extended rcode (values above 15 need the query's OPT record).
    pub rcode: u16,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

/// Writes names with compression against names written before.
struct Writer {
    out: Vec<u8>,
    /// Names already written, by their lower-case labels and where each
    /// suffix starts: a later name with the same suffix points at it.
    suffixes: Vec<(Vec<Vec<u8>>, u16)>,
}

impl Writer {
    fn u16(&mut self, v: u16) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_be_bytes());
    }

    fn name(&mut self, labels: &[Vec<u8>]) {
        for i in 0..labels.len() {
            let suffix: Vec<Vec<u8>> = labels[i..].iter().map(|l| l.to_ascii_lowercase()).collect();
            if let Some((_, at)) = self.suffixes.iter().find(|(s, _)| *s == suffix) {
                self.u16(0xC000 | at);
                return;
            }
            // A pointer holds 14 bits; past that, write in full.
            if self.out.len() < 0x3FFF {
                self.suffixes.push((suffix, self.out.len() as u16));
            }
            self.out.push(labels[i].len() as u8);
            self.out.extend_from_slice(&labels[i]);
        }
        self.out.push(0);
    }

    fn record(&mut self, r: &Record) {
        self.name(&r.name);
        self.u16(r.data.rtype());
        self.u16(CLASS_IN);
        self.u32(r.ttl);
        let len_at = self.out.len();
        self.u16(0);
        match &r.data {
            RData::A(a) => self.out.extend_from_slice(&a.octets()),
            RData::Aaaa(a) => self.out.extend_from_slice(&a.octets()),
            RData::Ns(n) => self.name(n),
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                self.name(mname);
                self.name(rname);
                for v in [*serial, *refresh, *retry, *expire, *minimum] {
                    self.u32(v);
                }
            }
        }
        let len = (self.out.len() - len_at - 2) as u16;
        self.out[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
    }
}

/// Write `resp` to `query`. The question is echoed as sent (letter case
/// kept). With EDNS in the query, an OPT record is added (our payload size,
/// the extended rcode). When the whole answer would exceed `limit` bytes the
/// records are left out and TC is set, so the client retries over TCP.
pub fn write_response(query: &Query, resp: &Response, limit: usize) -> Vec<u8> {
    let full = write_sections(query, resp, true);
    if full.len() <= limit {
        return full;
    }
    let mut cut = write_sections(query, resp, false);
    cut[2] |= 0x02; // TC
    cut
}

fn write_sections(query: &Query, resp: &Response, records: bool) -> Vec<u8> {
    let mut w = Writer {
        out: Vec::with_capacity(128),
        suffixes: Vec::new(),
    };
    let mut flags: u16 = 0x8000 | ((query.opcode as u16 & 0x0F) << 11);
    if resp.aa {
        flags |= 0x0400;
    }
    if query.rd {
        flags |= 0x0100;
    }
    if query.cd {
        flags |= 0x0010;
    }
    flags |= resp.rcode & 0x0F;
    let empty = Vec::new();
    let (an, ns, ad) = if records {
        (&resp.answers, &resp.authority, &resp.additional)
    } else {
        (&empty, &empty, &empty)
    };
    let opt = query.edns.is_some();
    w.u16(query.id);
    w.u16(flags);
    w.u16(1);
    w.u16(an.len() as u16);
    w.u16(ns.len() as u16);
    w.u16(ad.len() as u16 + u16::from(opt));
    w.name(&query.labels);
    w.u16(query.qtype);
    w.u16(query.qclass);
    for r in an.iter().chain(ns).chain(ad) {
        w.record(r);
    }
    if opt {
        w.out.push(0); // root
        w.u16(TYPE_OPT);
        w.u16(MAX_UDP as u16);
        // Extended rcode high bits, version 0, no flags.
        w.u32(((resp.rcode >> 4) as u32 & 0xFF) << 24);
        w.u16(0);
    }
    w.out
}

/// A FORMERR response to a query whose body could not be read: the header
/// alone, no question.
pub fn formerr(id: u16, opcode: u8, rd: bool) -> Vec<u8> {
    let mut flags: u16 = 0x8000 | ((opcode as u16 & 0x0F) << 11) | RCODE_FORMERR as u16;
    if rd {
        flags |= 0x0100;
    }
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    out
}

/// Labels of a dotted name (`oast.example.com`), lower case, without the
/// trailing dot. No escapes: callers pass names they validated.
pub fn labels_of(name: &str) -> Vec<Vec<u8>> {
    name.trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| l.to_ascii_lowercase().into_bytes())
        .collect()
}
