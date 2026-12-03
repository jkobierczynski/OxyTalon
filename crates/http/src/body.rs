//! Incremental body decoding: how many wire bytes belong to the current
//! message, whether it is complete, and the payload with chunked framing
//! removed. The wire bytes themselves are never changed; a proxy forwards
//! exactly the bytes reported as consumed.

use crate::HttpError;
use crate::framing::Framing;

/// The result of feeding bytes to a [`BodyDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// How many input bytes belong to this message. Bytes after them belong
    /// to the next message on the connection.
    pub consumed: usize,
    /// The message is complete.
    pub done: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    /// Reading hex digits of a chunk size. `digits` counts them.
    Size { size: u64, digits: u8 },
    /// After the size: optional whitespace and extensions until LF.
    SizeRest { size: u64 },
    /// Inside chunk data.
    Data { left: u64 },
    /// After chunk data: expecting CR LF (or a bare LF).
    DataEnd { saw_cr: bool },
    /// At the start of a trailer line (or the final empty line).
    TrailerStart,
    /// Inside a trailer line; skipping to LF.
    TrailerLine,
    /// Saw CR at the start of a trailer line; expecting LF.
    FinalCr,
}

#[derive(Debug, Clone)]
enum State {
    Done,
    Length { left: u64 },
    Chunked(Chunk),
    UntilClose,
}

/// Decodes one message body. Create it with the message's [`Framing`].
#[derive(Debug, Clone)]
pub struct BodyDecoder {
    state: State,
}

impl BodyDecoder {
    /// A decoder for a body with this framing. `Empty` and `Tunnel` are
    /// complete immediately: a tunnel is not a body.
    pub fn new(framing: Framing) -> Self {
        let state = match framing {
            Framing::Empty | Framing::Tunnel | Framing::Length(0) => State::Done,
            Framing::Length(n) => State::Length { left: n },
            Framing::Chunked => State::Chunked(Chunk::Size { size: 0, digits: 0 }),
            Framing::CloseDelimited => State::UntilClose,
        };
        Self { state }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Feed wire bytes. Decoded payload bytes are appended to `decoded` when
    /// it is given.
    pub fn feed(
        &mut self,
        input: &[u8],
        mut decoded: Option<&mut Vec<u8>>,
    ) -> Result<Progress, HttpError> {
        let mut i = 0;
        while i < input.len() {
            match &mut self.state {
                State::Done => break,
                State::UntilClose => {
                    if let Some(d) = decoded.as_deref_mut() {
                        d.extend_from_slice(&input[i..]);
                    }
                    i = input.len();
                }
                State::Length { left } => {
                    let take = (*left).min((input.len() - i) as u64) as usize;
                    if let Some(d) = decoded.as_deref_mut() {
                        d.extend_from_slice(&input[i..i + take]);
                    }
                    i += take;
                    *left -= take as u64;
                    if *left == 0 {
                        self.state = State::Done;
                    }
                }
                State::Chunked(c) => {
                    if let Chunk::Data { left } = c {
                        let take = (*left).min((input.len() - i) as u64) as usize;
                        if let Some(d) = decoded.as_deref_mut() {
                            d.extend_from_slice(&input[i..i + take]);
                        }
                        i += take;
                        *left -= take as u64;
                        if *left == 0 {
                            *c = Chunk::DataEnd { saw_cr: false };
                        }
                        continue;
                    }
                    let b = input[i];
                    i += 1;
                    let next = step(*c, b)?;
                    match next {
                        Some(n) => *c = n,
                        None => self.state = State::Done,
                    }
                }
            }
        }
        Ok(Progress {
            consumed: i,
            done: self.is_done(),
        })
    }

    /// The connection closed. Completes a close-delimited body; for any other
    /// unfinished body the message was cut short.
    pub fn finish_eof(&mut self) -> Result<(), HttpError> {
        match self.state {
            State::Done => Ok(()),
            State::UntilClose => {
                self.state = State::Done;
                Ok(())
            }
            _ => Err(HttpError::UnexpectedEof),
        }
    }
}

/// One byte of chunked framing (not chunk data). `None` means the body is complete.
fn step(c: Chunk, b: u8) -> Result<Option<Chunk>, HttpError> {
    Ok(Some(match c {
        Chunk::Size { size, digits } => match b {
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                if digits >= 16 {
                    return Err(HttpError::InvalidChunk("chunk size too large"));
                }
                let v = (b as char).to_digit(16).expect("hex digit") as u64;
                Chunk::Size {
                    size: size << 4 | v,
                    digits: digits + 1,
                }
            }
            _ if digits == 0 => return Err(HttpError::InvalidChunk("missing chunk size")),
            b';' | b' ' | b'\t' | b'\r' => Chunk::SizeRest { size },
            b'\n' => after_size(size),
            _ => return Err(HttpError::InvalidChunk("invalid character in chunk size")),
        },
        Chunk::SizeRest { size } => match b {
            b'\n' => after_size(size),
            _ => Chunk::SizeRest { size },
        },
        Chunk::Data { .. } => unreachable!("data is consumed in bulk"),
        Chunk::DataEnd { saw_cr } => match (saw_cr, b) {
            (false, b'\r') => Chunk::DataEnd { saw_cr: true },
            (_, b'\n') => Chunk::Size { size: 0, digits: 0 },
            _ => {
                return Err(HttpError::InvalidChunk(
                    "chunk data not followed by a line ending",
                ));
            }
        },
        Chunk::TrailerStart => match b {
            b'\n' => return Ok(None),
            b'\r' => Chunk::FinalCr,
            _ => Chunk::TrailerLine,
        },
        Chunk::FinalCr => match b {
            b'\n' => return Ok(None),
            _ => Chunk::TrailerLine,
        },
        Chunk::TrailerLine => match b {
            b'\n' => Chunk::TrailerStart,
            _ => Chunk::TrailerLine,
        },
    }))
}

fn after_size(size: u64) -> Chunk {
    if size == 0 {
        Chunk::TrailerStart
    } else {
        Chunk::Data { left: size }
    }
}

/// Remove chunked framing from a complete captured body.
pub fn decode_chunked(wire: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut d = BodyDecoder::new(Framing::Chunked);
    let mut out = Vec::with_capacity(wire.len());
    let p = d.feed(wire, Some(&mut out))?;
    if !p.done {
        return Err(HttpError::UnexpectedEof);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_at_once(framing: Framing, wire: &[u8]) -> (Progress, Vec<u8>) {
        let mut d = BodyDecoder::new(framing);
        let mut out = Vec::new();
        let p = d.feed(wire, Some(&mut out)).unwrap();
        (p, out)
    }

    #[test]
    fn length_stops_at_boundary() {
        let (p, out) = all_at_once(Framing::Length(3), b"abcGET /next");
        assert_eq!(
            p,
            Progress {
                consumed: 3,
                done: true
            }
        );
        assert_eq!(out, b"abc");
    }

    #[test]
    fn chunked_with_extensions_trailers_and_bare_lf() {
        let wire = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\nE \r\n in\r\n\r\nchunks.\r\n0\r\nX-Trailer: 1\r\n\r\nNEXT";
        let (p, out) = all_at_once(Framing::Chunked, wire);
        assert_eq!(out, b"Wikipedia in\r\n\r\nchunks.");
        assert_eq!(&wire[p.consumed..], b"NEXT");
        assert!(p.done);

        let (p, out) = all_at_once(Framing::Chunked, b"3\nabc\n0\n\nX");
        assert_eq!((out.as_slice(), p.consumed, p.done), (&b"abc"[..], 9, true));
    }

    #[test]
    fn chunked_errors() {
        let mut d = BodyDecoder::new(Framing::Chunked);
        assert!(d.feed(b"zz\r\n", None).is_err());
        let mut d = BodyDecoder::new(Framing::Chunked);
        assert!(d.feed(b"\r\n", None).is_err());
        let mut d = BodyDecoder::new(Framing::Chunked);
        assert!(d.feed(b"11111111111111111\r\n", None).is_err());
        let mut d = BodyDecoder::new(Framing::Chunked);
        assert!(d.feed(b"3\r\nabcX", None).is_err());
        let mut d = BodyDecoder::new(Framing::Chunked);
        d.feed(b"3\r\nab", None).unwrap();
        assert!(matches!(d.finish_eof(), Err(HttpError::UnexpectedEof)));
    }

    #[test]
    fn close_delimited_ends_at_eof() {
        let mut d = BodyDecoder::new(Framing::CloseDelimited);
        assert!(!d.feed(b"abc", None).unwrap().done);
        d.finish_eof().unwrap();
        assert!(d.is_done());
    }

    /// Feeding in every possible pair of pieces, and byte by byte, gives the
    /// same consumed count and payload as feeding everything at once.
    #[test]
    fn split_feeding_matches_whole() {
        let cases: &[(Framing, &[u8])] = &[
            (
                Framing::Chunked,
                b"4;a=b\r\nWiki\r\n5\r\npedia\r\n0\r\nT: 1\r\n\r\nGET / HTTP/1.1\r\n",
            ),
            (Framing::Chunked, b"a\nabcdefghij\n0\n\n"),
            (Framing::Length(5), b"hello world"),
        ];
        for (framing, wire) in cases {
            let (whole, whole_out) = all_at_once(*framing, wire);
            for split in 0..=wire.len() {
                let mut d = BodyDecoder::new(*framing);
                let mut out = Vec::new();
                let a = d.feed(&wire[..split], Some(&mut out)).unwrap();
                let consumed = if a.done {
                    a.consumed
                } else {
                    assert_eq!(a.consumed, split);
                    split + d.feed(&wire[split..], Some(&mut out)).unwrap().consumed
                };
                assert_eq!(
                    (consumed, &out),
                    (whole.consumed, &whole_out),
                    "split at {split}"
                );
            }
            let mut d = BodyDecoder::new(*framing);
            let mut out = Vec::new();
            let mut consumed = 0;
            for b in wire.iter() {
                if d.is_done() {
                    break;
                }
                consumed += d
                    .feed(std::slice::from_ref(b), Some(&mut out))
                    .unwrap()
                    .consumed;
            }
            assert_eq!((consumed, out), (whole.consumed, whole_out));
        }
    }

    #[test]
    fn decode_chunked_helper() {
        assert_eq!(decode_chunked(b"2\r\nhi\r\n0\r\n\r\n").unwrap(), b"hi");
        assert!(decode_chunked(b"2\r\nhi\r\n").is_err());
    }
}
