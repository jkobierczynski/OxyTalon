//! The recovery key of an encrypted project: 160 random bits that a person
//! writes down or prints, and that open the project on any computer when
//! whoever keeps its key is gone.
//!
//! It is shown once and stored nowhere. `project.db` has the project's key
//! wrapped with one derived from it, as it has one for the ordinary holder.
//! Because it is random and long, it needs no slow stretching as a
//! passphrase does.

use oxytalon_model::Error;
use ring::hmac;
use sha2::{Digest, Sha256};

use crate::keys::{KEY_LEN, random};

const BITS: usize = 160;
const LEN: usize = BITS / 8;
/// Digits of the key, and of what tells a typing mistake.
const DIGITS: usize = BITS / 5;
const CHECK: usize = 4;
const GROUP: usize = 4;
/// Crockford's digits: none of them is taken for another.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// It has no `Debug`, so that no log shows one.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RecoveryKey([u8; LEN]);

/// Five bits at a time, from the first byte on.
fn digits(bytes: &[u8], count: usize) -> impl Iterator<Item = u8> + '_ {
    (0..count).map(|i| {
        (0..5).fold(0, |d, b| {
            let bit = i * 5 + b;
            d << 1 | (bytes[bit / 8] >> (7 - bit % 8) & 1)
        })
    })
}

fn check(key: &[u8; LEN]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"oxytalon recovery key check");
    h.update(key);
    h.finalize().into()
}

impl RecoveryKey {
    pub fn new() -> Result<Self, Error> {
        random().map(Self)
    }

    /// As people see it: groups of four digits with dashes between them.
    pub fn text(&self) -> String {
        let check = check(&self.0);
        let mut out = String::new();
        for (i, d) in digits(&self.0, DIGITS)
            .chain(digits(&check, CHECK))
            .enumerate()
        {
            if i > 0 && i % GROUP == 0 {
                out.push('-');
            }
            out.push(ALPHABET[usize::from(d)] as char);
        }
        out
    }

    /// What a person typed: the case, spaces and dashes do not matter, nor
    /// O for 0, and I or L for 1. `None` when it is no recovery key or has a
    /// typing mistake.
    pub fn parse(text: &str) -> Option<Self> {
        let mut all = Vec::with_capacity(DIGITS + CHECK);
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let d = ALPHABET.iter().position(|a| char::from(*a) == c)?;
            all.push(d as u8);
            if all.len() > DIGITS + CHECK {
                return None;
            }
        }
        if all.len() != DIGITS + CHECK {
            return None;
        }
        let mut key = [0; LEN];
        for (i, d) in all[..DIGITS].iter().enumerate() {
            for b in 0..5 {
                let bit = i * 5 + b;
                key[bit / 8] |= (d >> (4 - b) & 1) << (7 - bit % 8);
            }
        }
        digits(&check(&key), CHECK)
            .eq(all[DIGITS..].iter().copied())
            .then_some(Self(key))
    }

    /// What a project's key is wrapped with.
    pub fn with(&self) -> [u8; KEY_LEN] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        let tag = hmac::sign(&key, b"oxytalon recovery key v1");
        tag.as_ref().try_into().expect("SHA-256 has 32 bytes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_shown_is_read_back_however_it_is_typed() {
        for _ in 0..200 {
            let key = RecoveryKey::new().unwrap();
            let text = key.text();
            assert_eq!(text.len(), 36 + 8);
            let typed = [
                text.clone(),
                text.to_lowercase(),
                text.replace('-', ""),
                format!("  {}\n", text.replace('-', " ")),
                text.replace('0', "o").replace('1', "l"),
                text.replace('0', "O").replace('1', "I"),
            ];
            for t in typed {
                assert!(RecoveryKey::parse(&t) == Some(key.clone()), "{t}");
            }
        }
    }

    #[test]
    fn a_typing_mistake_is_noticed() {
        let text = RecoveryKey([0x5a; LEN]).text();
        let plain = text.replace('-', "");
        for (i, c) in plain.char_indices() {
            let other = if c == '7' { "8" } else { "7" };
            let mut t = plain.clone();
            t.replace_range(i..=i, other);
            assert!(RecoveryKey::parse(&t).is_none(), "{t}");
        }
        for t in [&plain[1..], &format!("{plain}0"), "", "a passphrase", "ü"] {
            assert!(RecoveryKey::parse(t).is_none(), "{t}");
        }
    }

    /// Keys that people keep have to open their projects for good.
    #[test]
    fn the_form_never_changes() {
        let key = RecoveryKey(std::array::from_fn(|i| i as u8 * 13));
        assert_eq!(key.text(), "006H-M9SM-8575-PT3N-GA7S-SADP-RF8D-VTQQ-WXZ3");
        assert_eq!(
            hex::encode(key.with()),
            "b84368512013f9f78463781fd71054d8c462ce9d0139d7babde24270bfb3671b"
        );
    }
}
