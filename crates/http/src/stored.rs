//! Encoders that produce valid `gzip`, `deflate` (zlib and raw), `br` and
//! `zstd` streams without compressing: stored, uncompressed or raw blocks.
//! Tests across the workspace build their fixtures with these, so no
//! compressed binary blobs are committed and no encoder dependency is needed.
//! [`zstd_rle`] builds a tiny input that expands to any size, for
//! decompression-bomb tests.

/// Raw DEFLATE (RFC 1951) in stored blocks.
pub fn deflate_raw(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 65535 * 5 + 5);
    let mut chunks = data.chunks(65535).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
        return out;
    }
    while let Some(c) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let len = c.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(c);
    }
    out
}

/// gzip (RFC 1952): header, stored DEFLATE, CRC-32 and size.
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    out.extend_from_slice(&deflate_raw(data));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// zlib (RFC 1950), which is what `Content-Encoding: deflate` means.
pub fn zlib(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&deflate_raw(data));
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// Brotli (RFC 7932): uncompressed meta-blocks, then an empty last one.
pub fn brotli(data: &[u8]) -> Vec<u8> {
    let mut w = Bits::default();
    w.put(0, 1); // WBITS = 16
    for c in data.chunks(1 << 16) {
        w.put(0, 1); // ISLAST
        w.put(0, 2); // MNIBBLES = 4
        w.put((c.len() - 1) as u32, 16); // MLEN - 1
        w.put(1, 1); // ISUNCOMPRESSED
        w.align();
        w.out.extend_from_slice(c);
    }
    w.put(1, 1); // ISLAST
    w.put(1, 1); // ISLASTEMPTY
    w.align();
    w.out
}

/// Zstandard (RFC 8878): one frame of raw blocks.
pub fn zstd(data: &[u8]) -> Vec<u8> {
    let mut out = zstd_header();
    let mut chunks = data.chunks(ZSTD_BLOCK).peekable();
    if chunks.peek().is_none() {
        zstd_block(&mut out, true, 0, 0);
        return out;
    }
    while let Some(c) = chunks.next() {
        zstd_block(&mut out, chunks.peek().is_none(), 0, c.len());
        out.extend_from_slice(c);
    }
    out
}

/// Zstandard: `n` copies of `byte` in RLE blocks, a few bytes per 128 KiB.
pub fn zstd_rle(byte: u8, n: usize) -> Vec<u8> {
    let mut out = zstd_header();
    let mut left = n;
    loop {
        let len = left.min(ZSTD_BLOCK);
        left -= len;
        zstd_block(&mut out, left == 0, 1, len);
        out.push(byte);
        if left == 0 {
            return out;
        }
    }
}

const ZSTD_BLOCK: usize = 128 << 10;

fn zstd_header() -> Vec<u8> {
    // Magic; no content size, not single-segment, no checksum, no
    // dictionary; window 128 KiB.
    vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, 7 << 3]
}

fn zstd_block(out: &mut Vec<u8>, last: bool, kind: u32, size: usize) {
    let h = u32::from(last) | kind << 1 | (size as u32) << 3;
    out.extend_from_slice(&h.to_le_bytes()[..3]);
}

#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}

impl Bits {
    /// Append the low `bits` bits of `v`, least significant first.
    fn put(&mut self, v: u32, bits: u32) {
        for i in 0..bits {
            self.acc |= (v >> i & 1) << self.n;
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.acc as u8);
                self.acc = 0;
                self.n = 0;
            }
        }
    }

    fn align(&mut self) {
        if self.n > 0 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.n = 0;
        }
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for b in data {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                c >> 1 ^ 0xedb8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for x in data {
        a = (a + u32::from(*x)) % 65521;
        b = (b + a) % 65521;
    }
    b << 16 | a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        // The empty brotli stream is the single byte 0x06.
        assert_eq!(brotli(b""), [0x06]);
        assert_eq!(gzip(b"").len(), 10 + 5 + 8);
    }
}
