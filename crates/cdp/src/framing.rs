//! Message framing on the DevTools pipe: each message is one JSON text
//! followed by a NUL byte. JSON never holds a raw NUL (it is escaped as
//! `\u0000` inside strings), so the NUL is an unambiguous separator.

/// Largest message accepted (a DOM snapshot or a screenshot can be big; a
/// message past this ends the connection rather than growing without end).
pub const MAX_MESSAGE: usize = 64 << 20;

/// A message grew past [`MAX_MESSAGE`] without its NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge;

/// Splits a byte stream into messages.
#[derive(Debug, Default)]
pub struct Framer {
    buf: Vec<u8>,
}

impl Framer {
    /// Feed bytes as they arrive; returns the messages they complete, in
    /// order, without their NUL. A partial message is kept for the next call.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, TooLarge> {
        let mut out = Vec::new();
        let mut rest = data;
        while let Some(p) = rest.iter().position(|&b| b == 0) {
            if self.buf.len() + p > MAX_MESSAGE {
                return Err(TooLarge);
            }
            self.buf.extend_from_slice(&rest[..p]);
            out.push(std::mem::take(&mut self.buf));
            rest = &rest[p + 1..];
        }
        if self.buf.len() + rest.len() > MAX_MESSAGE {
            return Err(TooLarge);
        }
        self.buf.extend_from_slice(rest);
        Ok(out)
    }

    /// Bytes of an unfinished message held.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

/// One message as it goes on the pipe.
pub fn frame(json: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(json.len() + 1);
    v.extend_from_slice(json);
    v.push(0);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_split_on_nul_across_chunks() {
        let mut f = Framer::default();
        assert!(f.push(b"{\"id\":1").unwrap().is_empty());
        assert_eq!(f.pending(), 7);
        let got = f.push(b"}\0{\"id\":2}\0{\"me").unwrap();
        assert_eq!(got, vec![b"{\"id\":1}".to_vec(), b"{\"id\":2}".to_vec()]);
        let got = f.push(b"thod\":\"x\"}\0").unwrap();
        assert_eq!(got, vec![b"{\"method\":\"x\"}".to_vec()]);
        assert_eq!(f.pending(), 0);
        // Empty messages (two NULs in a row) come out as empty, not lost.
        assert_eq!(f.push(b"\0").unwrap(), vec![Vec::<u8>::new()]);
    }

    #[test]
    fn a_message_without_end_is_refused_past_the_limit() {
        let mut f = Framer::default();
        let chunk = vec![b'a'; 1 << 20];
        for _ in 0..(MAX_MESSAGE >> 20) {
            f.push(&chunk).unwrap();
        }
        assert_eq!(f.push(b"a"), Err(TooLarge));
        let mut f = Framer::default();
        let mut big = vec![b'a'; MAX_MESSAGE + 1];
        big.push(0);
        assert_eq!(f.push(&big), Err(TooLarge));
    }

    #[test]
    fn frames_end_with_nul() {
        assert_eq!(frame(b"{}"), b"{}\0");
    }
}
