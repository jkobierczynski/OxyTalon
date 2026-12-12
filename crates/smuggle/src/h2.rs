//! A minimal HTTP/2 wire layer for HTTP/2-downgrade smuggling — pure, no I/O.
//!
//! HTTP/2-downgrade smuggling needs the scanner to send *malformed* HTTP/2
//! requests: a `content-length` that lies about the DATA, a forbidden
//! `transfer-encoding` header, or CRLF bytes inside a header value. The `h2`
//! crate refuses all of these (it lower-cases names, rejects connection
//! headers and will not carry CR or LF in a value), so this module builds the
//! frames and HPACK blocks by hand.
//!
//! It encodes request header fields as *literal without indexing, new name,
//! not Huffman* (`0x00` prefix), so every octet — uppercase, CRLF,
//! `transfer-encoding` — survives verbatim on the wire. It also parses
//! response frames and decodes HPACK (static table, dynamic table and Huffman)
//! far enough to read a response's `:status` and headers for the differential
//! comparison.
//!
//! Nothing here does I/O: the engine owns the socket and feeds bytes in.

use std::collections::VecDeque;

/// The HTTP/2 client connection preface.
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Frame type bytes we use.
pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

/// HEADERS/DATA frame flags.
pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;

/// One HTTP/2 request to send on its own stream: header fields (pseudo-headers
/// first, as HTTP/2 requires) and an optional body. The bytes are written
/// exactly as given, so a value may legally-for-us contain CRLF or a forbidden
/// header name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Request {
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl H2Request {
    /// A render of the request as a capture-format HTTP/2 head
    /// (`:method: GET` ...), for storing the probe as a flow.
    pub fn render_head(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (n, v) in &self.headers {
            out.extend_from_slice(&String::from_utf8_lossy(n).into_owned().into_bytes());
            out.extend_from_slice(b": ");
            // Keep CRLF visible but not framing-breaking in the stored head.
            let v = String::from_utf8_lossy(v)
                .replace('\r', "\\r")
                .replace('\n', "\\n");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    /// The whole client byte sequence for this request on `stream_id`: a
    /// HEADERS frame (END_HEADERS, END_STREAM when there is no body) and, when
    /// there is a body, a DATA frame ending the stream.
    pub fn frames(&self, stream_id: u32) -> Vec<u8> {
        let block = hpack_encode_raw(&self.headers);
        let mut out = Vec::new();
        let end_stream = self.body.is_empty();
        let mut flags = FLAG_END_HEADERS;
        if end_stream {
            flags |= FLAG_END_STREAM;
        }
        out.extend_from_slice(&frame(FRAME_HEADERS, flags, stream_id, &block));
        if !self.body.is_empty() {
            out.extend_from_slice(&frame(FRAME_DATA, FLAG_END_STREAM, stream_id, &self.body));
        }
        out
    }
}

/// Build a frame: 24-bit length, type, flags, 31-bit stream id, payload.
pub fn frame(typ: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// An empty SETTINGS frame (we accept the peer's defaults).
pub fn settings_empty() -> Vec<u8> {
    frame(FRAME_SETTINGS, 0, 0, &[])
}

/// A SETTINGS ACK.
pub fn settings_ack() -> Vec<u8> {
    frame(FRAME_SETTINGS, FLAG_ACK, 0, &[])
}

/// A PING ACK echoing the 8-byte opaque data.
pub fn ping_ack(opaque: &[u8]) -> Vec<u8> {
    let mut data = [0u8; 8];
    for (i, b) in opaque.iter().take(8).enumerate() {
        data[i] = *b;
    }
    frame(FRAME_PING, FLAG_ACK, 0, &data)
}

/// A parsed frame.
#[derive(Debug, Clone)]
pub struct Frame {
    pub typ: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
}

/// Take one complete frame off the front of `buf`, if there is one. Leaves a
/// partial frame in place for the next read.
pub fn take_frame(buf: &mut Vec<u8>) -> Option<Frame> {
    if buf.len() < 9 {
        return None;
    }
    let len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | buf[2] as usize;
    if buf.len() < 9 + len {
        return None;
    }
    let typ = buf[3];
    let flags = buf[4];
    let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
    let payload = buf[9..9 + len].to_vec();
    buf.drain(..9 + len);
    Some(Frame {
        typ,
        flags,
        stream,
        payload,
    })
}

/// The HEADERS/CONTINUATION payload, stripped of padding and priority, holding
/// the HPACK block.
pub fn headers_block(f: &Frame) -> Vec<u8> {
    // PADDED (0x8) and PRIORITY (0x20) flags add fields around the block.
    let padded = f.flags & 0x8 != 0;
    let priority = f.flags & 0x20 != 0;
    let mut p = f.payload.as_slice();
    let mut pad = 0usize;
    if padded {
        if p.is_empty() {
            return Vec::new();
        }
        pad = p[0] as usize;
        p = &p[1..];
    }
    if priority {
        if p.len() < 5 {
            return Vec::new();
        }
        p = &p[5..];
    }
    let end = p.len().saturating_sub(pad);
    p[..end].to_vec()
}

// ---------------------------------------------------------------------------
// HPACK encoding of request headers (literal without indexing, never Huffman).
// ---------------------------------------------------------------------------

/// Encode header fields so every octet survives: each as a *literal header
/// field without indexing — new name*, with raw (non-Huffman) strings.
pub fn hpack_encode_raw(headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
        out.push(0x00); // literal, without indexing, new name
        encode_str(&mut out, name);
        encode_str(&mut out, value);
    }
    out
}

/// A raw (non-Huffman) HPACK string: 1-bit H=0, 7-bit prefix length, bytes.
fn encode_str(out: &mut Vec<u8>, s: &[u8]) {
    encode_int(out, 7, s.len() as u64, 0x00);
    out.extend_from_slice(s);
}

/// HPACK integer with an `n`-bit prefix. `first` holds the flag bits above the
/// prefix.
fn encode_int(out: &mut Vec<u8>, n: u32, value: u64, first: u8) {
    let max = (1u64 << n) - 1;
    if value < max {
        out.push(first | value as u8);
        return;
    }
    out.push(first | max as u8);
    let mut v = value - max;
    while v >= 128 {
        out.push((v % 128) as u8 + 128);
        v /= 128;
    }
    out.push(v as u8);
}

// ---------------------------------------------------------------------------
// HPACK decoding of response headers.
// ---------------------------------------------------------------------------

/// A stateful HPACK decoder (one per connection): keeps the dynamic table so
/// successive response header blocks stay in sync.
pub struct HpackDecoder {
    table: VecDeque<(Vec<u8>, Vec<u8>)>,
    cap: usize,
    size: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        HpackDecoder {
            table: VecDeque::new(),
            cap: 4096,
            size: 0,
        }
    }
}

impl HpackDecoder {
    /// Decode one header block into `(name, value)` pairs. On a malformed block
    /// it returns what it decoded so far.
    pub fn decode(&mut self, block: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < block.len() {
            let b = block[i];
            if b & 0x80 != 0 {
                // Indexed header field.
                let Some((idx, ni)) = decode_int(block, i, 7) else {
                    break;
                };
                i = ni;
                if let Some(h) = self.get(idx) {
                    out.push(h);
                }
            } else if b & 0x40 != 0 {
                // Literal with incremental indexing.
                let Some((name, value, ni)) = self.literal(block, i, 6) else {
                    break;
                };
                i = ni;
                self.insert(name.clone(), value.clone());
                out.push((name, value));
            } else if b & 0x20 != 0 {
                // Dynamic table size update.
                let Some((newcap, ni)) = decode_int(block, i, 5) else {
                    break;
                };
                i = ni;
                self.cap = newcap as usize;
                self.evict();
            } else {
                // Literal without indexing / never indexed (4-bit prefix).
                let Some((name, value, ni)) = self.literal(block, i, 4) else {
                    break;
                };
                i = ni;
                out.push((name, value));
            }
        }
        out
    }

    fn literal(&self, block: &[u8], i: usize, prefix: u32) -> Option<(Vec<u8>, Vec<u8>, usize)> {
        let (idx, mut j) = decode_int(block, i, prefix)?;
        let name = if idx == 0 {
            let (n, nj) = decode_str(block, j)?;
            j = nj;
            n
        } else {
            self.get(idx)?.0
        };
        let (value, j) = decode_str(block, j)?;
        Some((name, value, j))
    }

    fn get(&self, idx: u64) -> Option<(Vec<u8>, Vec<u8>)> {
        if idx == 0 {
            return None;
        }
        if (idx as usize) <= STATIC_TABLE.len() {
            let (n, v) = STATIC_TABLE[idx as usize - 1];
            return Some((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        let d = idx as usize - STATIC_TABLE.len() - 1;
        self.table.get(d).cloned()
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry = name.len() + value.len() + 32;
        self.table.push_front((name, value));
        self.size += entry;
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.cap {
            match self.table.pop_back() {
                Some((n, v)) => self.size -= n.len() + v.len() + 32,
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }
}

/// Decode an HPACK integer with an `n`-bit prefix, returning the value and the
/// index past it.
fn decode_int(block: &[u8], i: usize, n: u32) -> Option<(u64, usize)> {
    let max = (1u64 << n) - 1;
    let mut value = (block.get(i)? & max as u8) as u64;
    let mut j = i + 1;
    if value < max {
        return Some((value, j));
    }
    let mut m = 0u32;
    loop {
        let b = *block.get(j)?;
        j += 1;
        value = value.checked_add(((b & 0x7f) as u64) << m)?;
        if b & 0x80 == 0 {
            break;
        }
        m += 7;
        if m > 63 {
            return None;
        }
    }
    Some((value, j))
}

/// Decode an HPACK string (maybe Huffman-coded), returning it and the index
/// past it.
fn decode_str(block: &[u8], i: usize) -> Option<(Vec<u8>, usize)> {
    let huff = block.get(i)? & 0x80 != 0;
    let (len, j) = decode_int(block, i, 7)?;
    let end = j.checked_add(len as usize)?;
    let raw = block.get(j..end)?;
    let s = if huff {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    Some((s, end))
}

/// Decode an HPACK Huffman string. Returns `None` on an invalid code.
fn huffman_decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    for &byte in data {
        acc = (acc << 8) | byte as u64;
        nbits += 8;
        // Try to pull off as many symbols as the accumulator allows.
        while nbits >= 5 {
            let mut matched = false;
            for len in 5..=nbits.min(30) {
                let code = ((acc >> (nbits - len)) & ((1u64 << len) - 1)) as u32;
                if let Some(sym) = HUFFMAN_LOOKUP.with(|m| m.get(&(len as u8, code)).copied()) {
                    if sym == 256 {
                        return None; // EOS must not appear as a symbol.
                    }
                    out.push(sym as u8);
                    nbits -= len;
                    matched = true;
                    break;
                }
            }
            if !matched {
                break;
            }
        }
    }
    // The remainder (< 8 bits) must be all 1s (EOS padding).
    if nbits > 7 {
        return None;
    }
    if nbits > 0 {
        let pad = acc & ((1u64 << nbits) - 1);
        if pad != (1u64 << nbits) - 1 {
            return None;
        }
    }
    Some(out)
}

thread_local! {
    static HUFFMAN_LOOKUP: std::collections::HashMap<(u8, u32), u16> = {
        let mut m = std::collections::HashMap::new();
        for (sym, &(code, bits)) in HUFFMAN.iter().enumerate() {
            m.insert((bits, code), sym as u16);
        }
        m
    };
}

/// The HPACK static table (RFC 7541 Appendix A), names and values.
const STATIC_TABLE: &[(&str, &str)] = &[
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// The HPACK Huffman code table (RFC 7541 Appendix B): `(code, bit length)`
/// per symbol 0..=256 (256 is EOS).
#[rustfmt::skip]
const HUFFMAN: &[(u32, u8)] = &[
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28),
    (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24),
    (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28),
    (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28), (0xffffff4, 28),
    (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10),
    (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8),
    (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5),
    (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6),
    (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffd, 12), (0x3fc, 10), (0x1ffa, 13),
    (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7),
    (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7),
    (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7),
    (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14),
    (0x22, 6), (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6),
    (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6),
    (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7), (0x2c, 6),
    (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11),
    (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22),
    (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22),
    (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
    (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24),
    (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
    (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22),
    (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22),
    (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22),
    (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23),
    (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20),
    (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22),
    (0x3fffe6, 22), (0x7ffff1, 23), (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20),
    (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27),
    (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
    (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27),
    (0xfffff2, 24), (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
    (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20),
    (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21),
    (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25),
    (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27),
    (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28),
    (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27),
    (0x3ffffee, 26), (0x3fffffff, 30),
];
