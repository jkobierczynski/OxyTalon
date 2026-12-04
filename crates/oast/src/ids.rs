//! Random ids: lower case, valid DNS labels, from the OS's CSPRNG.

use rand::RngExt as _;

/// interactsh's correlation-id length (`-cidl`, an xid) and nonce length
/// (`-cidn`). Public servers use these defaults.
pub(crate) const CORRELATION_ID_LEN: usize = 20;
pub(crate) const NONCE_LEN: usize = 13;

/// xid's alphabet (base32hex, lower case).
const BASE32HEX: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
/// The nonce alphabet the interactsh client uses (z-base-32).
const ZBASE32: &[u8] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

fn random_from(alphabet: &[u8], len: usize) -> String {
    let mut rng = rand::rng();
    (0..len)
        .map(|_| alphabet[rng.random_range(0..alphabet.len())] as char)
        .collect()
}

/// Base32hex, lower case, no padding.
fn base32hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32HEX[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32HEX[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// A correlation id (interactsh) or probe id (self-hosted): an xid, as the
/// interactsh client makes it (a 4-byte timestamp, then 8 random bytes
/// instead of machine, process and counter), which servers validate.
pub(crate) fn correlation_id() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut id = [0u8; 12];
    id[..4].copy_from_slice(&now.to_be_bytes());
    let random: [u8; 8] = rand::random();
    id[4..].copy_from_slice(&random);
    base32hex(&id)
}

/// The per-probe suffix after an interactsh correlation id.
pub(crate) fn nonce() -> String {
    random_from(ZBASE32, NONCE_LEN)
}

/// A random UUID (version 4) string: interactsh's secret key.
pub(crate) fn uuid_v4() -> String {
    let mut b: [u8; 16] = rand::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes() {
        // The xid of github.com/rs/xid's README.
        let xid = [
            0x4d, 0x88, 0xe1, 0x5b, 0x60, 0xf4, 0x86, 0xe4, 0x28, 0x41, 0x2d, 0xc9,
        ];
        assert_eq!(base32hex(&xid), "9m4e2mr0ui3e8a215n4g");
        let c = correlation_id();
        assert_eq!(c.len(), CORRELATION_ID_LEN);
        assert!(c.bytes().all(|b| BASE32HEX.contains(&b)));
        assert_ne!(c, correlation_id());
        assert_eq!(nonce().len(), NONCE_LEN);
        let u = uuid_v4();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }
}
