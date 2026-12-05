//! WebSocket (RFC 6455) frame decoding for capture, with permessage-deflate
//! (RFC 7692).
//!
//! Observe-only: the relay feeds the bytes it forwards, unchanged, into one
//! [`Decoder`] per direction. A decoding problem never breaks the
//! connection: the decoder stops, says why ([`Decoder::failed`]), and the
//! relay goes on copying bytes. Memory is bounded: frames are decoded as
//! they stream past, a message keeps at most `cap` bytes, and decompression
//! of one message stops at [`MAX_INFLATE`].

use flate2::{Decompress, FlushDecompress, Status};
use oxytalon_model::{NewWsMessage, WsDirection, WsOpcode};

/// Decompressed bytes of one message past which decompression stops (a
/// compression bomb guard); the message is kept with a `decode_error`.
pub const MAX_INFLATE: u64 = 64 << 20;

/// The tail RFC 7692 strips from each compressed message.
const TAIL: [u8; 4] = [0, 0, 0xff, 0xff];

/// How one direction's messages are compressed, from the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    /// permessage-deflate; `reset` when this direction's sender negotiated
    /// `*_no_context_takeover` (each message is compressed on its own).
    Deflate {
        reset: bool,
    },
    /// An extension we cannot decode: frames with RSV bits are kept as sent.
    Opaque,
}

/// What a handshake's `Sec-WebSocket-Extensions` response header(s)
/// negotiated, as (client-to-server, server-to-client) compression.
pub fn negotiated(values: &[&[u8]]) -> (Compression, Compression) {
    let mut names = Vec::new();
    let mut deflate = None;
    for value in values {
        for ext in String::from_utf8_lossy(value).split(',') {
            let mut parts = ext.split(';').map(str::trim);
            let name = parts.next().unwrap_or("").to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if name == "permessage-deflate" {
                let (mut server_nct, mut client_nct) = (false, false);
                for p in parts {
                    let key = p
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    match key.as_str() {
                        "server_no_context_takeover" => server_nct = true,
                        "client_no_context_takeover" => client_nct = true,
                        _ => {}
                    }
                }
                deflate = Some((client_nct, server_nct));
            }
            names.push(name);
        }
    }
    match (deflate, names.len()) {
        (_, 0) => (Compression::None, Compression::None),
        (Some((client, server)), 1) => (
            Compression::Deflate { reset: client },
            Compression::Deflate { reset: server },
        ),
        _ => (Compression::Opaque, Compression::Opaque),
    }
}

/// A message being assembled.
struct Partial {
    opcode: WsOpcode,
    compressed: bool,
    data: Vec<u8>,
    length: u64,
    truncated: bool,
    /// The compressed bytes (up to the cap), kept in case decompression fails.
    raw: Vec<u8>,
    error: Option<String>,
}

impl Partial {
    fn new(opcode: WsOpcode, compressed: bool) -> Self {
        Self {
            opcode,
            compressed,
            data: Vec::new(),
            length: 0,
            truncated: false,
            raw: Vec::new(),
            error: None,
        }
    }
}

/// Append to a capped buffer; true when everything fit.
fn push_capped(buf: &mut Vec<u8>, bytes: &[u8], cap: usize) -> bool {
    let room = cap.saturating_sub(buf.len());
    buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
    bytes.len() <= room
}

enum State {
    Header,
    Payload {
        left: u64,
        mask: Option<[u8; 4]>,
        offset: usize,
        control: bool,
        fin: bool,
    },
}

/// What fed bytes were, in order; see [`Decoder::feed_events`].
#[derive(Debug)]
pub enum Event {
    /// These input bytes belong to a control frame (`control`) or to the
    /// frames of a data message.
    Bytes {
        range: std::ops::Range<usize>,
        control: bool,
    },
    /// A message completed.
    Message(NewWsMessage),
}

/// One whole frame (FIN set). `rsv1` marks a compressed message; `mask` is
/// required for frames a client sends.
pub fn encode_frame(
    opcode: WsOpcode,
    payload: &[u8],
    rsv1: bool,
    mask: Option<[u8; 4]>,
) -> Vec<u8> {
    let mut f = Vec::with_capacity(payload.len() + 14);
    f.push(0x80 | if rsv1 { 0x40 } else { 0 } | opcode.wire());
    let m = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => f.push(m | n as u8),
        n if n <= 0xffff => {
            f.push(m | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(m | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(k) => {
            f.extend_from_slice(&k);
            f.extend(payload.iter().enumerate().map(|(i, b)| b ^ k[i % 4]));
        }
        None => f.extend_from_slice(payload),
    }
    f
}

/// Decodes one direction of a WebSocket connection.
pub struct Decoder {
    direction: WsDirection,
    cap: usize,
    compression: Compression,
    inflate: Option<Decompress>,
    /// The shared compression context was lost (a message could not be
    /// decompressed and the sender keeps its context): later compressed
    /// messages cannot be decoded.
    inflate_broken: bool,
    state: State,
    header: Vec<u8>,
    message: Option<Partial>,
    control: Option<Partial>,
    failed: Option<String>,
}

impl Decoder {
    /// `cap` is the most payload bytes kept per message.
    pub fn new(direction: WsDirection, compression: Compression, cap: usize) -> Self {
        let inflate = match compression {
            Compression::Deflate { .. } => Some(Decompress::new(false)),
            _ => None,
        };
        Self {
            direction,
            cap,
            compression,
            inflate,
            inflate_broken: false,
            state: State::Header,
            header: Vec::with_capacity(14),
            message: None,
            control: None,
            failed: None,
        }
    }

    /// Why decoding stopped, if it did. Bytes fed after that are ignored.
    pub fn failed(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// Between messages: no frame or message is part-way through, so the
    /// next byte fed starts a new frame of a new message (or a control
    /// frame).
    pub fn idle(&self) -> bool {
        self.failed.is_none()
            && matches!(self.state, State::Header)
            && self.header.is_empty()
            && self.message.is_none()
    }

    /// Change how many payload bytes are kept per message, from the next
    /// message on.
    pub fn set_cap(&mut self, cap: usize) {
        self.cap = cap;
    }

    /// Feed bytes as they pass; returns the messages they complete.
    pub fn feed(&mut self, bytes: &[u8], at_ms: i64) -> Vec<NewWsMessage> {
        self.feed_events(bytes, at_ms)
            .into_iter()
            .filter_map(|e| match e {
                Event::Message(m) => Some(m),
                Event::Bytes { .. } => None,
            })
            .collect()
    }

    /// Feed bytes as they pass; returns, in order, which of them belong to
    /// control frames or to data frames, and the messages they complete. A
    /// relay uses it to hold the exact bytes of one message.
    pub fn feed_events(&mut self, bytes: &[u8], at_ms: i64) -> Vec<Event> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos < bytes.len() && self.failed.is_none() {
            match &mut self.state {
                State::Header => {
                    let want = header_len(&self.header);
                    let take = (want - self.header.len()).min(bytes.len() - pos);
                    self.header.extend_from_slice(&bytes[pos..pos + take]);
                    out.push(Event::Bytes {
                        range: pos..pos + take,
                        control: self.header[0] & 0x0f >= 8,
                    });
                    pos += take;
                    if self.header.len() == header_len(&self.header) {
                        if let Err(e) = self.start_frame() {
                            self.failed = Some(e);
                            break;
                        }
                        if let State::Payload { left: 0, .. } = self.state {
                            self.end_frame(at_ms, &mut out);
                        }
                    }
                }
                State::Payload {
                    left,
                    mask,
                    offset,
                    control,
                    ..
                } => {
                    let n = (*left).min((bytes.len() - pos) as u64) as usize;
                    let mut chunk = bytes[pos..pos + n].to_vec();
                    if let Some(m) = mask {
                        for (i, b) in chunk.iter_mut().enumerate() {
                            *b ^= m[(*offset + i) % 4];
                        }
                    }
                    *left -= n as u64;
                    *offset += n;
                    let (control, done) = (*control, *left == 0);
                    out.push(Event::Bytes {
                        range: pos..pos + n,
                        control,
                    });
                    pos += n;
                    self.payload(&chunk, control);
                    if done {
                        self.end_frame(at_ms, &mut out);
                    }
                }
            }
        }
        out
    }

    /// Parse a complete header in `self.header` and enter its payload.
    fn start_frame(&mut self) -> Result<(), String> {
        let h = std::mem::take(&mut self.header);
        let fin = h[0] & 0x80 != 0;
        let rsv = h[0] & 0x70;
        let op = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let (len, at) = match h[1] & 0x7f {
            126 => (u64::from(u16::from_be_bytes([h[2], h[3]])), 4),
            127 => (
                u64::from_be_bytes(h[2..10].try_into().expect("8 bytes")),
                10,
            ),
            n => (u64::from(n), 2),
        };
        let mask = masked.then(|| [h[at], h[at + 1], h[at + 2], h[at + 3]]);
        let control = op >= 8;
        if control {
            let opcode =
                WsOpcode::from_wire(op).ok_or_else(|| format!("unknown control opcode {op}"))?;
            if !fin || len > 125 {
                return Err("a control frame was fragmented or longer than 125 bytes".into());
            }
            if rsv != 0 {
                return Err("a control frame had RSV bits set".into());
            }
            self.control = Some(Partial::new(opcode, false));
        } else if op == 0 {
            if self.message.is_none() {
                return Err("a continuation frame without a message to continue".into());
            }
            if rsv != 0 && self.compression != Compression::Opaque {
                return Err("a continuation frame had RSV bits set".into());
            }
        } else {
            let opcode = match op {
                1 | 2 => WsOpcode::from_wire(op).expect("text or binary"),
                _ => return Err(format!("unknown opcode {op}")),
            };
            if self.message.is_some() {
                return Err("a new message started before the last one finished".into());
            }
            let compressed = match (rsv, self.compression) {
                (0, _) => false,
                (0x40, Compression::Deflate { .. }) => true,
                (_, Compression::Opaque) => true,
                _ => {
                    return Err(format!(
                        "RSV bits {rsv:#x} set without an extension for them"
                    ));
                }
            };
            self.message = Some(Partial::new(opcode, compressed));
        }
        self.state = State::Payload {
            left: len,
            mask,
            offset: 0,
            control,
            fin,
        };
        Ok(())
    }

    fn payload(&mut self, chunk: &[u8], control: bool) {
        let cap = self.cap;
        if control {
            if let Some(c) = self.control.as_mut() {
                c.length += chunk.len() as u64;
                c.data.extend_from_slice(chunk);
            }
            return;
        }
        let Some(m) = self.message.as_mut() else {
            return;
        };
        if !m.compressed || self.compression == Compression::Opaque {
            m.length += chunk.len() as u64;
            m.truncated |= !push_capped(&mut m.data, chunk, cap);
            return;
        }
        if !push_capped(&mut m.raw, chunk, cap) {
            m.truncated = true;
        }
        inflate_into(
            self.inflate.as_mut(),
            &mut self.inflate_broken,
            m,
            chunk,
            cap,
        );
    }

    fn end_frame(&mut self, at_ms: i64, out: &mut Vec<Event>) {
        let State::Payload { control, fin, .. } = self.state else {
            return;
        };
        self.state = State::Header;
        if control {
            if let Some(c) = self.control.take() {
                out.push(Event::Message(self.emit(c, at_ms)));
            }
            return;
        }
        if !fin {
            return;
        }
        let Some(mut m) = self.message.take() else {
            return;
        };
        if m.compressed
            && let Compression::Deflate { reset } = self.compression
        {
            inflate_into(
                self.inflate.as_mut(),
                &mut self.inflate_broken,
                &mut m,
                &TAIL,
                self.cap,
            );
            if (reset || self.inflate_broken)
                && let Some(d) = self.inflate.as_mut()
            {
                d.reset(false);
                // A fresh context decodes the next message when the sender
                // also starts fresh; otherwise it stays broken.
                self.inflate_broken = self.inflate_broken && !reset;
            }
        }
        out.push(Event::Message(self.emit(m, at_ms)));
    }

    fn emit(&self, m: Partial, at_ms: i64) -> NewWsMessage {
        let (payload, length, truncated) = if m.error.is_some() {
            let len = m.raw.len() as u64;
            (m.raw, len, m.truncated)
        } else {
            (m.data, m.length, m.truncated)
        };
        NewWsMessage {
            direction: self.direction,
            opcode: m.opcode,
            payload,
            length,
            truncated,
            compressed: m.compressed,
            decode_error: m.error,
            at_ms,
            hook: None,
            original: None,
        }
    }
}

/// Bytes of a frame header given its first bytes (2 until those are known).
fn header_len(h: &[u8]) -> usize {
    if h.len() < 2 {
        return 2;
    }
    let ext = match h[1] & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    2 + ext + if h[1] & 0x80 != 0 { 4 } else { 0 }
}

/// Decompress `input` into the message, up to the caps.
fn inflate_into(
    d: Option<&mut Decompress>,
    broken: &mut bool,
    m: &mut Partial,
    mut input: &[u8],
    cap: usize,
) {
    if m.error.is_some() {
        return;
    }
    let Some(d) = d else {
        return;
    };
    if *broken {
        m.error = Some("an earlier message could not be decompressed".into());
        return;
    }
    let mut buf = [0u8; 16 * 1024];
    loop {
        let (in0, out0) = (d.total_in(), d.total_out());
        let status = match d.decompress(input, &mut buf, FlushDecompress::Sync) {
            Ok(s) => s,
            Err(e) => {
                m.error = Some(format!("permessage-deflate: {e}"));
                *broken = true;
                return;
            }
        };
        let used = (d.total_in() - in0) as usize;
        let produced = (d.total_out() - out0) as usize;
        input = &input[used..];
        m.length += produced as u64;
        m.truncated |= !push_capped(&mut m.data, &buf[..produced], cap);
        if m.length > MAX_INFLATE {
            m.error = Some(format!(
                "decompressed message over {} MiB",
                MAX_INFLATE >> 20
            ));
            *broken = true;
            return;
        }
        if status == Status::StreamEnd {
            // A final block ended the stream; the next message starts a new one.
            d.reset(false);
            return;
        }
        if (input.is_empty() && produced < buf.len()) || (used == 0 && produced == 0) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression as Level, FlushCompress};

    fn frame(fin: bool, op: u8, rsv1: bool, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut f = vec![(u8::from(fin) << 7) | (u8::from(rsv1) << 6) | op];
        let m = if mask.is_some() { 0x80 } else { 0 };
        match payload.len() {
            n if n < 126 => f.push(m | n as u8),
            n if n <= 0xffff => {
                f.push(m | 126);
                f.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                f.push(m | 127);
                f.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        match mask {
            Some(k) => {
                f.extend_from_slice(&k);
                f.extend(payload.iter().enumerate().map(|(i, b)| b ^ k[i % 4]));
            }
            None => f.extend_from_slice(payload),
        }
        f
    }

    fn text(m: &NewWsMessage) -> String {
        String::from_utf8_lossy(&m.payload).into_owned()
    }

    #[test]
    fn a_server_text_frame() {
        let mut d = Decoder::new(WsDirection::ToClient, Compression::None, 1024);
        let got = d.feed(&frame(true, 1, false, b"hello", None), 7);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].opcode, WsOpcode::Text);
        assert_eq!(text(&got[0]), "hello");
        assert_eq!((got[0].length, got[0].at_ms), (5, 7));
        assert_eq!(got[0].direction, WsDirection::ToClient);
    }

    #[test]
    fn masked_fragments_with_a_ping_between_fed_byte_by_byte() {
        let k = Some([1, 2, 3, 4]);
        let mut wire = frame(false, 1, false, b"{\"op\":", k);
        wire.extend(frame(true, 9, false, b"hb", k));
        wire.extend(frame(true, 0, false, b"\"buy\"}", k));
        let mut d = Decoder::new(WsDirection::ToServer, Compression::None, 1024);
        let mut got = Vec::new();
        for b in &wire {
            got.extend(d.feed(std::slice::from_ref(b), 1));
        }
        assert!(d.failed().is_none());
        assert_eq!(got.len(), 2);
        assert_eq!(
            (got[0].opcode, text(&got[0]).as_str()),
            (WsOpcode::Ping, "hb")
        );
        assert_eq!(text(&got[1]), "{\"op\":\"buy\"}");
    }

    #[test]
    fn extended_lengths_and_the_capture_cap() {
        let big = vec![b'a'; 70_000];
        let mut d = Decoder::new(WsDirection::ToClient, Compression::None, 100);
        let mut wire = frame(true, 2, false, &big, None);
        wire.extend(frame(true, 1, false, &big[..300], None));
        let got = d.feed(&wire, 0);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].opcode, WsOpcode::Binary);
        assert_eq!((got[0].length, got[0].payload.len()), (70_000, 100));
        assert!(got[0].truncated);
        assert_eq!((got[1].length, got[1].payload.len()), (300, 100));
    }

    #[test]
    fn a_close_frame_keeps_code_and_reason() {
        let mut d = Decoder::new(WsDirection::ToClient, Compression::None, 1024);
        let got = d.feed(&frame(true, 8, false, b"\x03\xe8bye", None), 0);
        assert_eq!(got[0].opcode, WsOpcode::Close);
        assert_eq!(got[0].payload, b"\x03\xe8bye");
    }

    /// Compress messages as a permessage-deflate sender does.
    fn deflate(c: &mut Compress, msg: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(msg.len() + 64);
        c.compress_vec(msg, &mut out, FlushCompress::Sync).unwrap();
        assert!(out.ends_with(&TAIL));
        out.truncate(out.len() - 4);
        out
    }

    #[test]
    fn permessage_deflate_with_context_takeover() {
        let mut c = Compress::new(Level::default(), false);
        let a = deflate(&mut c, b"price update: BTC 100000, ETH 4000");
        // The second message refers back to the first one's bytes.
        let b = deflate(&mut c, b"price update: BTC 100001, ETH 4001");
        let mut d = Decoder::new(
            WsDirection::ToClient,
            Compression::Deflate { reset: false },
            1024,
        );
        let mut wire = frame(true, 1, true, &a, None);
        wire.extend(frame(true, 1, true, &b, None));
        let got = d.feed(&wire, 0);
        assert!(d.failed().is_none());
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|m| m.compressed && m.decode_error.is_none()));
        assert_eq!(text(&got[0]), "price update: BTC 100000, ETH 4000");
        assert_eq!(text(&got[1]), "price update: BTC 100001, ETH 4001");
    }

    #[test]
    fn permessage_deflate_without_context_takeover_and_fragmented() {
        let mut d = Decoder::new(
            WsDirection::ToServer,
            Compression::Deflate { reset: true },
            1024,
        );
        let k = Some([9, 8, 7, 6]);
        for msg in [&b"first message"[..], b"second message"] {
            let mut c = Compress::new(Level::default(), false);
            let z = deflate(&mut c, msg);
            let (x, y) = z.split_at(z.len() / 2);
            // RSV1 only on the first frame.
            let mut wire = frame(false, 1, true, x, k);
            wire.extend(frame(true, 0, false, y, k));
            let got = d.feed(&wire, 0);
            assert_eq!(got.len(), 1, "{:?}", d.failed());
            assert_eq!(got[0].payload, msg);
        }
    }

    #[test]
    fn corrupt_compressed_data_is_kept_raw_with_an_error() {
        let mut d = Decoder::new(
            WsDirection::ToClient,
            Compression::Deflate { reset: false },
            1024,
        );
        let got = d.feed(&frame(true, 1, true, &[0xff, 0xff, 0xff, 0xff], None), 0);
        assert_eq!(got.len(), 1);
        assert!(got[0].decode_error.is_some());
        assert_eq!(got[0].payload, [0xff, 0xff, 0xff, 0xff]);
        // The context is lost for later messages too, but framing goes on.
        let got = d.feed(&frame(true, 1, true, b"\x01\x02", None), 0);
        assert!(got[0].decode_error.is_some());
        let got = d.feed(&frame(true, 1, false, b"plain", None), 0);
        assert_eq!(text(&got[0]), "plain");
    }

    #[test]
    fn protocol_errors_stop_decoding_without_panicking() {
        for wire in [
            frame(true, 3, false, b"x", None),        // reserved opcode
            frame(true, 0, false, b"x", None),        // continuation first
            frame(false, 9, false, b"x", None),       // fragmented control
            frame(true, 1, true, b"x", None),         // RSV1 with no extension
            frame(true, 9, false, &[0u8; 126], None), // long control
        ] {
            let mut d = Decoder::new(WsDirection::ToClient, Compression::None, 1024);
            assert!(d.feed(&wire, 0).is_empty());
            assert!(d.failed().is_some());
            assert!(d.feed(b"\x81\x01a", 0).is_empty());
        }
    }

    #[test]
    fn negotiation() {
        assert_eq!(negotiated(&[]), (Compression::None, Compression::None));
        assert_eq!(
            negotiated(&[
                b"permessage-deflate; client_no_context_takeover; server_max_window_bits=10"
            ]),
            (
                Compression::Deflate { reset: true },
                Compression::Deflate { reset: false }
            )
        );
        assert_eq!(
            negotiated(&[b"x-webkit-deflate-frame"]),
            (Compression::Opaque, Compression::Opaque)
        );
    }

    #[test]
    fn encoded_frames_decode_back() {
        for n in [0usize, 5, 125, 126, 300, 70_000] {
            let payload: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            for mask in [None, Some([9, 8, 7, 6])] {
                let f = encode_frame(WsOpcode::Binary, &payload, false, mask);
                assert_eq!(f, frame(true, 2, false, &payload, mask), "{n} bytes");
                let mut d = Decoder::new(WsDirection::ToServer, Compression::None, 1 << 20);
                let got = d.feed(&f, 0);
                assert_eq!(got.len(), 1);
                assert_eq!(got[0].payload, payload);
                assert!(d.idle());
            }
        }
    }

    #[test]
    fn events_say_which_bytes_are_control_and_which_data() {
        let k = Some([1, 2, 3, 4]);
        let first = frame(false, 1, false, b"hel", k);
        let ping = frame(true, 9, false, b"p", k);
        let last = frame(true, 0, false, b"lo", k);
        let wire = [first.clone(), ping.clone(), last.clone()].concat();
        let mut d = Decoder::new(WsDirection::ToServer, Compression::None, 1024);
        assert!(d.idle());
        let (mut control, mut data, mut messages) = (Vec::new(), Vec::new(), Vec::new());
        let mut idle_after = Vec::new();
        for (n, chunk) in wire.chunks(3).enumerate() {
            for e in d.feed_events(chunk, 0) {
                match e {
                    Event::Bytes {
                        range,
                        control: true,
                    } => control.extend_from_slice(&chunk[range]),
                    Event::Bytes { range, .. } => data.extend_from_slice(&chunk[range]),
                    Event::Message(m) => messages.push((m.opcode, text(&m))),
                }
            }
            idle_after.push((n, d.idle()));
        }
        assert_eq!(control, ping);
        assert_eq!(data, [first, last].concat());
        assert_eq!(
            messages,
            [
                (WsOpcode::Ping, "p".into()),
                (WsOpcode::Text, "hello".into())
            ]
        );
        // Only idle once the whole message is through.
        let last_chunk = idle_after.len() - 1;
        assert!(
            idle_after
                .iter()
                .all(|&(n, idle)| idle == (n == last_chunk))
        );
    }
}
