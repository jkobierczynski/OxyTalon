use super::*;

/// SplitMix64: a deterministic stand-in for a good random source.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn token(&mut self, alphabet: &str, len: usize) -> String {
        let a: Vec<char> = alphabet.chars().collect();
        (0..len)
            .map(|_| a[(self.next() % a.len() as u64) as usize])
            .collect()
    }
}

const HEX: &str = "0123456789abcdef";

fn random(n: usize, alphabet: &str, len: usize, seed: u64) -> Vec<String> {
    let mut r = Rng(seed);
    (0..n).map(|_| r.token(alphabet, len)).collect()
}

#[test]
fn random_hex_is_excellent() {
    let a = analyze(&random(2_000, HEX, 32, 1)).unwrap();
    assert_eq!(a.charset.kind, "hex");
    assert_eq!(a.charset.bits_per_char, 4);
    assert_eq!(a.bits.len(), 128);
    // About 3% of truly random bits fail one of three 1% tests by chance.
    assert!(a.effective_bits >= 118, "{}", a.effective_bits);
    assert_eq!(a.rating, Rating::Excellent, "{}", a.summary);
    assert!(a.char_entropy_bits > 120.0, "{}", a.char_entropy_bits);
    assert_eq!(a.duplicates, 0);
    let f = a.fips.as_ref().expect("64,000 bits is enough for FIPS");
    assert!(f.pass(), "{f:?}");
    let c = a.compression.as_ref().unwrap();
    assert!(c.ratio > 0.97, "{c:?}");
    assert!(
        !a.issues.iter().any(|i| i.severity >= Severity::Medium),
        "{:?}",
        a.issues
    );
}

#[test]
fn random_base64_and_decimal() {
    // 22 base64url characters: 132 bits.
    let a = analyze(&random(1_500, B64URL, 22, 2)).unwrap();
    assert_eq!(a.charset.bits_per_char, 6);
    assert!(a.effective_bits >= 120, "{}", a.effective_bits);
    assert!(a.fips.as_ref().unwrap().pass());

    // 20 random digits: log2(10^20) = 66.4 bits, read as one 67-bit number
    // whose top bits are biased (the number stays under 10^20).
    let d = analyze(&random(2_000, "0123456789", 20, 3)).unwrap();
    assert_eq!(d.charset.kind, "decimal");
    assert!(d.charset.as_number);
    assert_eq!(d.bits.len(), 67);
    // The top bits and a few by chance fail: close to, a little under, 66.
    assert!(
        (58..=66).contains(&d.effective_bits),
        "{}",
        d.effective_bits
    );
    assert!(d.char_entropy_bits > 62.0, "{}", d.char_entropy_bits);
    // The exact base-10 stream is unbiased: FIPS passes.
    assert!(d.fips.as_ref().unwrap().pass(), "{:?}", d.fips);
    assert!(d.sequence.as_ref().unwrap().timestamp.is_none());
}

#[test]
fn a_counter_is_predictable() {
    let tokens: Vec<String> = (0..300u64)
        .map(|i| format!("{:016x}", 0x1000 + i * 3))
        .collect();
    let a = analyze(&tokens).unwrap();
    assert_eq!(a.rating, Rating::Predictable);
    let s = a.sequence.as_ref().unwrap();
    assert_eq!(s.increasing, 1.0);
    assert_eq!(s.constant_delta.as_deref(), Some("3"));
    assert!(
        a.issues
            .iter()
            .any(|i| i.title == "Values follow each other")
    );
    // The high bits never move.
    assert!(a.effective_bits < 10, "{}", a.effective_bits);
}

#[test]
fn a_counter_mixed_with_random_bits_still_shows() {
    // 8 random hex characters then a 6-hex-digit counter: the counter's high
    // characters never change, its low ones flip too often.
    let mut r = Rng(9);
    let tokens: Vec<String> = (0..1_000u64)
        .map(|i| format!("{}{:06x}", r.token(HEX, 8), 0xabc000 + i))
        .collect();
    let a = analyze(&tokens).unwrap();
    assert!(
        (26..=36).contains(&a.effective_bits),
        "{}",
        a.effective_bits
    );
    assert_eq!(a.rating, Rating::Poor);
    // A counter's bit 1 flips every other step and passes; the rest fail.
    let counter_bits = &a.bits[32..];
    assert!(counter_bits.iter().filter(|b| b.pass).count() <= 2);
}

#[test]
fn a_counter_prefix_before_enough_random_bits() {
    // A counter first, then 128 random bits: the order shows (and leaks the
    // issue count) but the token is not guessable, so it is rated by its bits.
    let mut r = Rng(21);
    let tokens: Vec<String> = (0..500u64)
        .map(|i| format!("{:06x}{}", 0x3a2f00 + i, r.token(HEX, 32)))
        .collect();
    let a = analyze(&tokens).unwrap();
    assert!(a.effective_bits >= 112, "{}", a.effective_bits);
    assert_eq!(a.rating, Rating::Excellent);
    let order = a
        .issues
        .iter()
        .find(|i| i.title == "Values follow each other")
        .unwrap();
    assert_eq!(order.severity, Severity::Medium);
}

#[test]
fn timestamps_are_spotted() {
    let tokens: Vec<String> = (0..120u64)
        .map(|i| (1_765_000_000 + i * 7).to_string())
        .collect();
    let a = analyze(&tokens).unwrap();
    assert_eq!(
        a.sequence.as_ref().unwrap().timestamp.as_deref(),
        Some("unix seconds")
    );
    assert_eq!(a.rating, Rating::Predictable);
    // Shuffled, the clock still shows.
    let mut r = Rng(4);
    let mut shuffled = tokens.clone();
    for i in (1..shuffled.len()).rev() {
        shuffled.swap(i, (r.next() % (i as u64 + 1)) as usize);
    }
    let b = analyze(&shuffled).unwrap();
    assert!(b.issues.iter().any(|i| i.title == "Looks like a timestamp"));
}

#[test]
fn numbers_inside_prefixed_tokens() {
    // A letter prefix and suffix around a counter: the step still shows.
    let tokens: Vec<String> = (0..60u64)
        .map(|i| format!("sid-{:08}.v1", 41_000 + i * 3))
        .collect();
    let s = analyze(&tokens).unwrap().sequence.unwrap();
    assert_eq!(s.constant_delta.as_deref(), Some("3"));
    // And a clock behind a prefix.
    let tokens: Vec<String> = (0..60u64)
        .map(|i| format!("tok_{}", 1_765_000_000 + i * 11))
        .collect();
    let s = analyze(&tokens).unwrap().sequence.unwrap();
    assert_eq!(s.timestamp.as_deref(), Some("unix seconds"));
    // Random alphanumerics have no number in them.
    let a = analyze(&random(
        100,
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        20,
        3,
    ))
    .unwrap();
    assert!(a.sequence.unwrap().median_delta.is_none());
}

#[test]
fn duplicates_and_short_tokens() {
    // 16-bit random tokens: 4 hex characters. 500 samples of 65,536 values
    // repeat by the birthday bound.
    let a = analyze(&random(500, HEX, 4, 5)).unwrap();
    assert!(a.duplicates > 0);
    assert_eq!(a.rating, Rating::Predictable);
    assert!(a.most_repeated.is_some());
    assert!(a.effective_bits <= 16);
}

#[test]
fn fixed_parts_and_uneven_characters() {
    // A version prefix, a biased character (only 0-3) and random hex.
    let mut r = Rng(6);
    let tokens: Vec<String> = (0..2_000)
        .map(|_| format!("v2-{}{}", r.token("0123", 1), r.token(HEX, 16)))
        .collect();
    let a = analyze(&tokens).unwrap();
    assert_eq!(a.common_prefix, "v2-");
    // `-` makes it read as base64url (6 bits per character).
    assert_eq!(a.charset.kind, "base64url");
    // Position 4 (index 3) carries 2 bits, not the alphabet's ~4.2.
    let p = &a.positions[3];
    assert!(!p.pass);
    assert!((p.entropy_bits - 2.0).abs() < 0.05, "{}", p.entropy_bits);
    // Its 6 bits: 4 fixed, 2 random.
    assert_eq!(a.bits[18..24].iter().filter(|b| b.pass).count(), 2);

    // Base 62 is read as a number too, and random base 62 rates well:
    // 22 characters are 131 bits.
    let b62 = analyze(&random(1_500, &B64[..62], 22, 11)).unwrap();
    assert!(b62.charset.as_number);
    assert!(b62.effective_bits >= 118, "{}", b62.effective_bits);
    assert!(b62.fips.as_ref().unwrap().pass());
    assert!(a.issues.iter().any(|i| i.title == "Fixed characters"));
    assert!(a.issues.iter().any(|i| i.title == "Uneven characters"));
}

#[test]
fn padding_is_ignored_and_too_few_is_an_error() {
    let mut r = Rng(7);
    let tokens: Vec<String> = (0..200)
        .map(|_| format!("{}==", r.token(B64, 22)))
        .collect();
    let a = analyze(&tokens).unwrap();
    assert!(a.charset.padding_removed);
    assert_eq!(a.max_len, 22);
    assert_eq!(a.common_suffix, "");

    let few: Vec<String> = random(5, HEX, 32, 8);
    assert_eq!(analyze(&few), Err(AnalyzeError::TooFew { got: 5 }));
    let warn = analyze(&random(40, HEX, 32, 8)).unwrap();
    assert_eq!(
        warn.issues.last().map(|i| i.title.as_str()),
        Some("Few samples")
    );
}

#[test]
fn fips_catches_bias() {
    let bits: Vec<u8> = (0..20_000).map(|i| u8::from(i % 3 == 0)).collect();
    let f = fips::test(&bits).unwrap();
    assert!(!f.monobit_pass && !f.pass());
    assert!(fips::test(&bits[..100]).is_none());
}

#[test]
fn the_analysis_round_trips_as_json() {
    let a = analyze(&random(100, HEX, 16, 10)).unwrap();
    let json = serde_json::to_string(&a).unwrap();
    let back: Analysis = serde_json::from_str(&json).unwrap();
    assert_eq!(back.effective_bits, a.effective_bits);
    assert_eq!(back.rating, a.rating);
}
