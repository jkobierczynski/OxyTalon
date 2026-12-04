//! Small shared utilities.

use std::hash::{BuildHasher, Hasher};

/// A fresh pseudo-random u64. Not cryptographic; used for canary tokens and
/// random control values, where only unpredictability-per-run matters.
pub fn rand_u64() -> u64 {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    );
    h.write_usize(&h as *const _ as usize);
    h.finish()
}

/// A random value for control requests: `digits` lowercase letters (or digits).
pub fn control_token(numeric: bool) -> String {
    let mut n = rand_u64();
    (0..8)
        .map(|_| {
            let c = if numeric {
                b'1' + (n % 9) as u8
            } else {
                b'a' + (n % 26) as u8
            };
            n /= 26;
            c as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_vary() {
        assert_ne!(rand_u64(), rand_u64());
        let t = control_token(false);
        assert_eq!(t.len(), 8);
        assert!(t.chars().all(|c| c.is_ascii_lowercase()));
        assert!(control_token(true).chars().all(|c| c.is_ascii_digit()));
    }
}
