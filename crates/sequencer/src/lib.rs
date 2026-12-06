//! The sequencer: how random a set of tokens is (session identifiers,
//! password-reset tokens, CSRF tokens, API keys), in the manner of Burp
//! Sequencer. No I/O: give it the samples, in the order they were issued.
//!
//! Two views, as Burp reports them:
//!
//! - **Character level.** Per character position: how many different
//!   characters appear, their Shannon entropy and a chi-square test against
//!   an even spread over the token's alphabet.
//! - **Bit level.** Each character becomes the bits of its value in the
//!   alphabet (4 for hex, 6 for base64). Per bit position: a monobit test
//!   (ones about half the time), a transition test (flips from one sample to
//!   the next about half the time, which catches counters and clocks) and a
//!   correlation test with the next bit. The bits that pass all three, at
//!   the 1% significance level, are the **effective entropy**: the headline
//!   figure.
//!
//! Then whole-sample checks: duplicates, values that grow from one sample to
//! the next (counters, timestamps), the FIPS 140-2 tests over a 20,000-bit
//! stream, and how well the bits compress.
//!
//! Statistics find patterns, not secrets: a counter run through a keyed hash
//! looks perfectly random here. Treat a good result as "no pattern found in
//! N samples", and a bad one as a real weakness.

pub mod extract;
pub mod fips;
mod stats;

use std::collections::HashMap;
use std::io::Write as _;

use serde::{Deserialize, Serialize};

pub use extract::{Extract, Extractor, Location, MAX_TOKEN_LEN, cookie_names};
pub use fips::Fips;

/// Fewest samples analysed.
pub const MIN_SAMPLES: usize = 20;
/// Fewer than this and the result comes with a warning.
pub const RECOMMENDED_SAMPLES: usize = 100;
/// Most samples analysed (the rest are ignored).
pub const MAX_SAMPLES: usize = 100_000;
/// The significance level of every test.
pub const SIGNIFICANCE: f64 = 0.01;
/// What every result should be read with.
pub const CAVEAT: &str = "Statistical tests find patterns, not secrets: a value derived from a \
     counter or a timestamp through a keyed hash looks random here. A good result means no \
     pattern was found in these samples.";

/// Packed bytes kept for the compression test.
const COMPRESSION_BYTES: usize = 256 * 1024;
/// Smallest input the compression test is meaningful for.
const COMPRESSION_MIN_BYTES: usize = 2 * 1024;
/// Consecutive pairs needed before the order of the samples is judged.
const MIN_PAIRS: usize = 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rating {
    /// Duplicates, or values in order (a counter, a clock) with little
    /// randomness besides: the next one can be guessed.
    Predictable,
    /// Under 32 effective bits.
    VeryPoor,
    /// Under 64 effective bits (OWASP's minimum for session identifiers).
    Poor,
    /// 64 to 79 bits.
    Reasonable,
    /// 80 to 111 bits.
    Good,
    /// 112 bits or more (a 128-bit random token measures about 124: at the
    /// 1% level a few random bits fail by chance).
    Excellent,
}

impl Rating {
    pub fn label(self) -> &'static str {
        match self {
            Rating::Predictable => "predictable",
            Rating::VeryPoor => "very poor",
            Rating::Poor => "poor",
            Rating::Reasonable => "reasonable",
            Rating::Good => "good",
            Rating::Excellent => "excellent",
        }
    }

    fn of_bits(bits: u32) -> Rating {
        match bits {
            0..32 => Rating::VeryPoor,
            32..64 => Rating::Poor,
            64..80 => Rating::Reasonable,
            80..112 => Rating::Good,
            _ => Rating::Excellent,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

/// Something worth knowing about the tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Issue {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

/// The alphabet the tokens were read in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Charset {
    /// `decimal`, `hex`, `base64`, `base64url`, `alphanumeric`,
    /// `lowercase alphanumeric`, `uppercase alphanumeric` or `observed`.
    pub kind: String,
    /// The alphabet, in value order.
    pub alphabet: String,
    /// Bits each character is read as in the bit-level tests (for a
    /// power-of-two alphabet; otherwise its width, rounded up).
    pub bits_per_char: u32,
    /// For alphabets that are not a power of two (decimal, base36, base62),
    /// the bit-level tests read the varying characters as one number in
    /// that base: a character's bits are not whole, and reading each one as
    /// `bits_per_char` bits would bias them. Bit `i` is then bit `i` of
    /// that number (most significant first) and its `char_index` is
    /// approximate.
    #[serde(default)]
    pub as_number: bool,
    /// Trailing `=` padding was removed before the analysis.
    pub padding_removed: bool,
}

/// One character position.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Position {
    pub index: usize,
    /// Samples long enough to have this position.
    pub present: usize,
    pub distinct: usize,
    /// Shannon entropy of the characters seen here, bias-corrected, in bits.
    pub entropy_bits: f64,
    /// The most a character here can carry: log2 of the alphabet size.
    pub max_bits: f64,
    /// Chi-square test against an even spread over the alphabet; `None`
    /// when there are too few samples for it (under 5 per character).
    pub chi2_p: Option<f64>,
    pub pass: bool,
}

/// One bit position.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bit {
    pub index: usize,
    /// The character position it comes from.
    pub char_index: usize,
    pub present: usize,
    /// Share of samples with this bit set.
    pub ones: f64,
    pub monobit_p: f64,
    /// Share of consecutive samples where this bit changed.
    pub flips: Option<f64>,
    pub transition_p: Option<f64>,
    /// Depends on the bit before it (chi-square, 1% level).
    pub correlated: bool,
    pub pass: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Compression {
    pub input_bytes: usize,
    pub compressed_bytes: usize,
    /// Compressed over input: about 1 for random data, lower when the bits
    /// repeat.
    pub ratio: f64,
}

/// How the values change from one sample to the next.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sequence {
    /// Pairs of consecutive samples of the same length compared.
    pub pairs: usize,
    /// Share of those pairs where the value grew.
    pub increasing: f64,
    /// For decimal and hex tokens: the median difference between
    /// consecutive values, and the difference when it never changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_delta: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constant_delta: Option<String>,
    /// `unix seconds` or `unix milliseconds` when the values look like a clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Repeat {
    pub token: String,
    pub count: usize,
}

/// The whole result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Analysis {
    pub samples: usize,
    pub distinct: usize,
    pub duplicates: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most_repeated: Option<Repeat>,
    pub min_len: usize,
    pub max_len: usize,
    pub mean_len: f64,
    pub charset: Charset,
    /// Characters every sample starts or ends with (no entropy there).
    pub common_prefix: String,
    pub common_suffix: String,
    pub positions: Vec<Position>,
    /// The character-level estimate: per position, its full width when it
    /// passes, else its measured entropy.
    pub char_entropy_bits: f64,
    /// The most the format could carry: positions × bits per character.
    pub max_entropy_bits: f64,
    pub bits: Vec<Bit>,
    /// Bit positions that pass every test: the headline figure.
    pub effective_bits: u32,
    /// Over the varying characters as one bit stream; `None` under 20,000 bits.
    pub fips: Option<Fips>,
    /// `None` when there is too little data.
    pub compression: Option<Compression>,
    pub sequence: Option<Sequence>,
    pub rating: Rating,
    pub summary: String,
    pub issues: Vec<Issue>,
    pub significance: f64,
}

/// Why there is no analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalyzeError {
    TooFew { got: usize },
}

impl std::fmt::Display for AnalyzeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnalyzeError::TooFew { got } => write!(
                f,
                "{got} sample(s): at least {MIN_SAMPLES} are needed (100 or more recommended)"
            ),
        }
    }
}

impl std::error::Error for AnalyzeError {}

// ---- The alphabet -------------------------------------------------------

const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// How characters become values.
struct Alphabet {
    kind: &'static str,
    chars: Vec<char>,
    index: HashMap<char, u32>,
    bits: u32,
}

impl Alphabet {
    fn new(kind: &'static str, chars: Vec<char>, case_insensitive: bool) -> Alphabet {
        let mut index = HashMap::new();
        for (i, c) in chars.iter().enumerate() {
            index.insert(*c, i as u32);
            if case_insensitive {
                index.insert(c.to_ascii_uppercase(), i as u32);
            }
        }
        let size = chars.len().max(2);
        let bits = usize::BITS - (size - 1).leading_zeros();
        Alphabet {
            kind,
            chars,
            index,
            bits,
        }
    }

    fn size(&self) -> usize {
        self.chars.len()
    }

    fn value(&self, c: char) -> u32 {
        self.index.get(&c).copied().unwrap_or(0)
    }
}

fn detect(tokens: &[Vec<char>]) -> Alphabet {
    let mut seen: Vec<char> = tokens.iter().flatten().copied().collect();
    seen.sort_unstable();
    seen.dedup();
    let all = |f: &dyn Fn(char) -> bool| seen.iter().all(|c| f(*c));
    let any = |f: &dyn Fn(char) -> bool| seen.iter().any(|c| f(*c));
    let lower = any(&|c| c.is_ascii_lowercase());
    let upper = any(&|c| c.is_ascii_uppercase());
    if all(&|c| c.is_ascii_digit()) {
        return Alphabet::new("decimal", "0123456789".chars().collect(), false);
    }
    if all(&|c| c.is_ascii_hexdigit()) && !(lower && upper) {
        return Alphabet::new("hex", "0123456789abcdef".chars().collect(), true);
    }
    if all(&|c| B64.contains(c)) && any(&|c| c == '+' || c == '/') {
        return Alphabet::new("base64", B64.chars().collect(), false);
    }
    if all(&|c| B64URL.contains(c)) && any(&|c| c == '-' || c == '_') {
        return Alphabet::new("base64url", B64URL.chars().collect(), false);
    }
    if all(&|c| c.is_ascii_alphanumeric()) {
        return match (lower, upper) {
            (true, true) => Alphabet::new("alphanumeric", B64[..62].chars().collect(), false),
            (true, false) => Alphabet::new(
                "lowercase alphanumeric",
                "0123456789abcdefghijklmnopqrstuvwxyz".chars().collect(),
                false,
            ),
            _ => Alphabet::new(
                "uppercase alphanumeric",
                "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ".chars().collect(),
                false,
            ),
        };
    }
    Alphabet::new("observed", seen, false)
}

// ---- Helpers ------------------------------------------------------------

fn common_prefix(tokens: &[Vec<char>]) -> usize {
    let first = &tokens[0];
    let mut n = first.len();
    for t in &tokens[1..] {
        n = n.min(t.iter().zip(first).take_while(|(a, b)| a == b).count());
    }
    n
}

fn common_suffix(tokens: &[Vec<char>], prefix: usize) -> usize {
    let first = &tokens[0];
    let mut n = first.len() - prefix;
    for t in &tokens[1..] {
        let m = t
            .iter()
            .rev()
            .zip(first.iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        n = n.min(m).min(t.len() - prefix.min(t.len()));
    }
    n
}

/// Shannon entropy of `counts` in bits, with the Miller–Madow correction.
fn entropy(counts: &[u64], n: u64) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let nf = n as f64;
    let mut h = 0.0;
    let mut used = 0u64;
    for &c in counts {
        if c > 0 {
            used += 1;
            let p = c as f64 / nf;
            h -= p * p.log2();
        }
    }
    h + (used.saturating_sub(1)) as f64 / (2.0 * nf * std::f64::consts::LN_2)
}

/// `value` in base `k` (digits most significant first) as its low `m` bits,
/// most significant first, appended to `out`.
fn base_k_bits(digits: &[u32], k: u32, m: usize, out: &mut Vec<u8>) {
    // Little-endian 32-bit limbs.
    let mut limbs: Vec<u32> = vec![0];
    for &d in digits {
        let mut carry = u64::from(d);
        for l in &mut limbs {
            let v = u64::from(*l) * u64::from(k) + carry;
            *l = v as u32;
            carry = v >> 32;
        }
        if carry > 0 {
            limbs.push(carry as u32);
        }
    }
    for i in (0..m).rev() {
        let limb = limbs.get(i / 32).copied().unwrap_or(0);
        out.push(((limb >> (i % 32)) & 1) as u8);
    }
}

fn pack(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8)
        .map(|c| c.iter().fold(0u8, |a, b| (a << 1) | b) << (8 - c.len()))
        .collect()
}

fn list(items: &[usize], max: usize) -> String {
    let mut s: Vec<String> = items
        .iter()
        .take(max)
        .map(|i| (i + 1).to_string())
        .collect();
    if items.len() > max {
        s.push(format!("and {} more", items.len() - max));
    }
    s.join(", ")
}

// ---- The analysis -------------------------------------------------------

/// Analyse `tokens`, in the order they were issued. Empty strings are
/// skipped; at most [`MAX_SAMPLES`] are used.
pub fn analyze<S: AsRef<str>>(tokens: &[S]) -> Result<Analysis, AnalyzeError> {
    let raw: Vec<&str> = tokens
        .iter()
        .map(|t| t.as_ref())
        .filter(|t| !t.is_empty())
        .take(MAX_SAMPLES)
        .collect();
    if raw.len() < MIN_SAMPLES {
        return Err(AnalyzeError::TooFew { got: raw.len() });
    }
    let n = raw.len();

    // Duplicates (on the tokens as given).
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for t in &raw {
        *counts.entry(t).or_default() += 1;
    }
    let distinct = counts.len();
    let most_repeated = counts
        .iter()
        .filter(|(_, c)| **c > 1)
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
        .map(|(t, c)| Repeat {
            token: (*t).to_string(),
            count: *c,
        });

    // Base64 padding carries no information.
    let padded = raw.iter().any(|t| t.ends_with('='))
        && raw.iter().all(|t| {
            t.trim_end_matches('=')
                .chars()
                .all(|c| B64.contains(c) || "-_".contains(c))
        });
    let chars: Vec<Vec<char>> = raw
        .iter()
        .map(|t| {
            if padded {
                t.trim_end_matches('=').chars().collect()
            } else {
                t.chars().collect()
            }
        })
        .collect();
    let alpha = detect(&chars);
    let k = alpha.size().max(2);
    let max_bits_char = (k as f64).log2();

    let lens: Vec<usize> = chars.iter().map(Vec::len).collect();
    let min_len = lens.iter().copied().min().unwrap_or(0);
    let max_len = lens.iter().copied().max().unwrap_or(0);
    let mean_len = lens.iter().sum::<usize>() as f64 / n as f64;
    let prefix = common_prefix(&chars);
    let suffix = common_suffix(&chars, prefix);

    // ---- Character level.
    let mut positions = Vec::with_capacity(max_len);
    let mut char_entropy = 0.0;
    for i in 0..max_len {
        let mut counts = vec![0u64; k];
        let mut present = 0u64;
        for t in &chars {
            if let Some(&c) = t.get(i) {
                counts[alpha.value(c) as usize % k] += 1;
                present += 1;
            }
        }
        let distinct = counts.iter().filter(|c| **c > 0).count();
        let h = entropy(&counts, present).min(max_bits_char);
        let expected = present as f64 / k as f64;
        let chi2_p = (expected >= 5.0).then(|| {
            let chi2: f64 = counts
                .iter()
                .map(|&c| (c as f64 - expected).powi(2) / expected)
                .sum();
            stats::chi2_p(chi2, (k - 1) as f64)
        });
        let pass = distinct > 1
            && match chi2_p {
                Some(p) => p >= SIGNIFICANCE,
                // Too few samples for chi-square: near the most these
                // samples can show.
                None => h >= 0.9 * (k.min(present as usize).max(2) as f64).log2(),
            };
        let width = if pass { max_bits_char } else { h };
        char_entropy += width * present as f64 / n as f64;
        positions.push(Position {
            index: i,
            present: present as usize,
            distinct,
            entropy_bits: h,
            max_bits: max_bits_char,
            chi2_p,
            pass,
        });
    }

    // ---- Bit level. A power-of-two alphabet: each character as its
    // `bits` bits, left-aligned by character position. Otherwise the varying
    // characters as one base-k number, right-aligned (its low bits line up).
    let varying: Vec<usize> = positions
        .iter()
        .filter(|p| p.distinct > 1)
        .map(|p| p.index)
        .collect();
    let per_char = k.is_power_of_two();
    let bpc = alpha.bits as usize;
    let number_width = |digits: usize| (digits as f64 * max_bits_char).ceil() as usize;
    let nbits = if per_char {
        max_len * bpc
    } else {
        number_width(varying.len())
    };
    let mut digits: Vec<u32> = Vec::new();
    let token_bits = |t: &Vec<char>, digits: &mut Vec<u32>, out: &mut Vec<u8>| -> usize {
        out.clear();
        if per_char {
            for &c in t {
                let v = alpha.value(c);
                for b in (0..bpc).rev() {
                    out.push(((v >> b) & 1) as u8);
                }
            }
            0
        } else {
            digits.clear();
            digits.extend(
                varying
                    .iter()
                    .filter_map(|&i| t.get(i))
                    .map(|&c| alpha.value(c)),
            );
            let m = number_width(digits.len());
            base_k_bits(digits, k as u32, m, out);
            nbits - m
        }
    };
    let mut present = vec![0u64; nbits];
    let mut ones = vec![0u64; nbits];
    let mut pairs = vec![0u64; nbits];
    let mut flips = vec![0u64; nbits];
    // Adjacent-bit 2×2 tables: [00, 01, 10, 11].
    let mut tables = vec![[0u64; 4]; nbits.saturating_sub(1)];
    // The previous sample's bits by absolute position (2: absent).
    let mut prev = vec![2u8; nbits];
    let mut cur_abs = vec![2u8; nbits];
    let mut cur: Vec<u8> = Vec::with_capacity(nbits);
    for t in &chars {
        let offset = token_bits(t, &mut digits, &mut cur);
        cur_abs.fill(2);
        for (j, &b) in cur.iter().enumerate() {
            let i = offset + j;
            if i >= nbits {
                break;
            }
            cur_abs[i] = b;
            present[i] += 1;
            ones[i] += u64::from(b);
            if prev[i] != 2 {
                pairs[i] += 1;
                flips[i] += u64::from(prev[i] != b);
            }
            if let Some(&next) = cur.get(j + 1)
                && i + 1 < nbits
            {
                tables[i][((b << 1) | next) as usize] += 1;
            }
        }
        std::mem::swap(&mut prev, &mut cur_abs);
    }
    let char_of = |i: usize| -> usize {
        if per_char {
            i / bpc.max(1)
        } else {
            // Count digits from the low end of the number.
            let from_low = ((nbits - 1 - i) as f64 / max_bits_char) as usize;
            let j = varying.len().saturating_sub(1).saturating_sub(from_low);
            varying.get(j).copied().unwrap_or(0)
        }
    };
    let mut bits = Vec::with_capacity(nbits);
    for i in 0..nbits {
        let monobit_p = stats::fair_coin_p(ones[i], present[i]);
        let (flip_share, transition_p) = if pairs[i] >= MIN_PAIRS as u64 {
            (
                Some(flips[i] as f64 / pairs[i] as f64),
                Some(stats::fair_coin_p(flips[i], pairs[i])),
            )
        } else {
            (None, None)
        };
        let correlated = i > 0 && {
            let [d, c, b, a] = tables[i - 1].map(|x| x as f64);
            // a: 11, b: 10, c: 01, d: 00 (previous bit, this bit).
            let m = a + b + c + d;
            let den = (a + b) * (c + d) * (a + c) * (b + d);
            den > 0.0 && stats::chi2_p(m * (a * d - b * c).powi(2) / den, 1.0) < SIGNIFICANCE
        };
        let pass = present[i] * 2 >= n as u64
            && ones[i] > 0
            && ones[i] < present[i]
            && monobit_p >= SIGNIFICANCE
            && transition_p.is_none_or(|p| p >= SIGNIFICANCE)
            && !correlated;
        bits.push(Bit {
            index: i,
            char_index: char_of(i),
            present: present[i] as usize,
            ones: if present[i] > 0 {
                ones[i] as f64 / present[i] as f64
            } else {
                0.0
            },
            monobit_p,
            flips: flip_share,
            transition_p,
            correlated,
            pass,
        });
    }
    let effective_bits = bits.iter().filter(|b| b.pass).count() as u32;

    // ---- One bit stream over the varying characters, read exactly.
    let power_of_two = per_char;
    let mut stream: Vec<u8> = Vec::new();
    for t in &chars {
        if stream.len() >= COMPRESSION_BYTES * 8 {
            break;
        }
        digits.clear();
        digits.extend(
            varying
                .iter()
                .filter_map(|&i| t.get(i))
                .map(|&c| alpha.value(c)),
        );
        if power_of_two {
            for &v in &digits {
                for b in (0..k.trailing_zeros()).rev() {
                    stream.push(((v >> b) & 1) as u8);
                }
            }
        } else {
            // The low bits of the number these digits spell are close to
            // uniform; the top 8 bits are dropped as they are not.
            let m = (digits.len() as f64 * max_bits_char).floor() as usize;
            if m > 8 {
                base_k_bits(&digits, k as u32, m - 8, &mut stream);
            }
        }
    }
    let fips = fips::test(&stream);
    let compression = {
        let packed = pack(&stream);
        (packed.len() >= COMPRESSION_MIN_BYTES).then(|| {
            let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
            let _ = z.write_all(&packed);
            let out = z.finish().unwrap_or_default();
            Compression {
                input_bytes: packed.len(),
                compressed_bytes: out.len(),
                ratio: out.len() as f64 / packed.len() as f64,
            }
        })
    };

    // ---- Order: do the values grow from one sample to the next?
    let sequence = sequence(&chars, &alpha);

    // ---- Verdict.
    let duplicates = n - distinct;
    let ordered = sequence
        .as_ref()
        .is_some_and(|s| s.pairs >= MIN_PAIRS && !(0.1..=0.9).contains(&s.increasing));
    let clock = sequence.as_ref().and_then(|s| s.timestamp.clone());
    // An ordered part next to plenty of random bits leaks how many tokens
    // were issued (and when), but does not make the next one guessable.
    let rating = if duplicates > 0 || ((ordered || clock.is_some()) && effective_bits < 32) {
        Rating::Predictable
    } else {
        Rating::of_bits(effective_bits)
    };

    let mut issues = Vec::new();
    if n < RECOMMENDED_SAMPLES {
        issues.push(Issue {
            severity: Severity::Info,
            title: "Few samples".into(),
            detail: format!(
                "{n} samples. Capture at least {RECOMMENDED_SAMPLES}, and 1,000 or more for a \
                 reliable estimate: with few samples the tests miss small biases, so the \
                 effective entropy is optimistic."
            ),
        });
    }
    if duplicates > 0 {
        let rep = most_repeated
            .as_ref()
            .map(|r| format!(" `{}` appeared {} times.", r.token, r.count))
            .unwrap_or_default();
        issues.push(Issue {
            severity: Severity::High,
            title: "Duplicate tokens".into(),
            detail: format!(
                "{duplicates} sample(s) repeat an earlier value.{rep} A token issued twice can be \
                 guessed. If these are session cookies, check the request did not carry a session \
                 the server simply kept."
            ),
        });
    }
    if let Some(s) = &sequence
        && ordered
    {
        let dir = if s.increasing > 0.5 { "grow" } else { "shrink" };
        let delta = s
            .constant_delta
            .as_ref()
            .map(|d| format!(" by exactly {d} each time"))
            .or_else(|| {
                // With random bits after the counter the step is noise.
                s.median_delta
                    .as_ref()
                    .filter(|_| effective_bits < 32)
                    .map(|d| format!(" (median step {d})"))
            })
            .unwrap_or_default();
        let consequence = if effective_bits < 32 {
            "The next token can be predicted from the last."
        } else {
            "That part can be predicted from the last token (and shows how many were issued); \
             only the random bits protect the token."
        };
        issues.push(Issue {
            severity: if effective_bits < 64 {
                Severity::High
            } else {
                Severity::Medium
            },
            title: "Values follow each other".into(),
            detail: format!(
                "In {:.0}% of {} consecutive pairs the value {dir}s{delta}: a counter or a clock. \
                 {consequence}",
                100.0
                    * if s.increasing > 0.5 {
                        s.increasing
                    } else {
                        1.0 - s.increasing
                    },
                s.pairs
            ),
        });
    }
    if let Some(c) = &clock {
        issues.push(Issue {
            severity: if effective_bits < 64 {
                Severity::High
            } else {
                Severity::Medium
            },
            title: "Looks like a timestamp".into(),
            detail: format!(
                "The values read as {c} close to now. Anyone who knows when the token was issued \
                 can guess it."
            ),
        });
    }
    if effective_bits < 64 {
        issues.push(Issue {
            severity: if effective_bits < 32 {
                Severity::High
            } else {
                Severity::Medium
            },
            title: "Low effective entropy".into(),
            detail: format!(
                "{effective_bits} effective bits, under the 64 bits OWASP asks of session \
                 identifiers. An attacker who can try many values online could guess a valid one."
            ),
        });
    }
    let weak: Vec<usize> = positions
        .iter()
        .filter(|p| p.distinct > 1 && !p.pass)
        .map(|p| p.index)
        .collect();
    if !weak.is_empty() {
        issues.push(Issue {
            severity: Severity::Medium,
            title: "Uneven characters".into(),
            detail: format!(
                "Characters at position {} are not spread evenly over the alphabet: some values \
                 are much more likely than others.",
                list(&weak, 10)
            ),
        });
    }
    let fixed: Vec<usize> = positions
        .iter()
        .filter(|p| p.distinct <= 1 && (p.index >= prefix && p.index + suffix < max_len))
        .map(|p| p.index)
        .collect();
    if prefix > 0 || suffix > 0 || !fixed.is_empty() {
        let mut parts = Vec::new();
        if prefix > 0 {
            parts.push(format!("the first {prefix} character(s)"));
        }
        if suffix > 0 {
            parts.push(format!("the last {suffix}"));
        }
        if !fixed.is_empty() {
            parts.push(format!("position {}", list(&fixed, 10)));
        }
        issues.push(Issue {
            severity: Severity::Info,
            title: "Fixed characters".into(),
            detail: format!(
                "{} never change: they carry no entropy (often a version, a host id or a \
                 delimiter).",
                parts.join(", ")
            ),
        });
    }
    if let Some(f) = &fips
        && !f.pass()
    {
        let mut failed = Vec::new();
        if !f.monobit_pass {
            failed.push("monobit");
        }
        if !f.poker_pass {
            failed.push("poker");
        }
        if !f.runs_pass {
            failed.push("runs");
        }
        if !f.long_run_pass {
            failed.push("long run");
        }
        issues.push(Issue {
            severity: Severity::Medium,
            title: "FIPS 140-2 tests failed".into(),
            detail: format!(
                "The {} test(s) failed over 20,000 bits of the varying characters. A random \
                 source fails one about once in 10,000 tries.",
                failed.join(", ")
            ),
        });
    }
    if let Some(c) = &compression
        && c.ratio < 0.95
    {
        issues.push(Issue {
            severity: Severity::Medium,
            title: "The bits compress".into(),
            detail: format!(
                "{} bytes of token bits compress to {} ({:.0}%): they repeat in ways random data \
                 does not.",
                c.input_bytes,
                c.compressed_bytes,
                100.0 * c.ratio
            ),
        });
    }
    issues.sort_by_key(|i| std::cmp::Reverse(i.severity));

    let summary = format!(
        "Effective entropy {effective_bits} bits (character level {:.0} of at most {:.0}) over \
         {n} samples, at the 1% significance level: {}.",
        char_entropy,
        max_len as f64 * max_bits_char,
        rating.label()
    );

    Ok(Analysis {
        samples: n,
        distinct,
        duplicates,
        most_repeated,
        min_len,
        max_len,
        mean_len,
        charset: Charset {
            kind: alpha.kind.into(),
            alphabet: alpha.chars.iter().collect(),
            bits_per_char: alpha.bits,
            as_number: !k.is_power_of_two(),
            padding_removed: padded,
        },
        common_prefix: chars[0][..prefix].iter().collect(),
        common_suffix: chars[0][chars[0].len() - suffix..].iter().collect(),
        positions,
        char_entropy_bits: char_entropy,
        max_entropy_bits: max_len as f64 * max_bits_char,
        bits,
        effective_bits,
        fips,
        compression,
        sequence,
        rating,
        summary,
        issues,
        significance: SIGNIFICANCE,
    })
}

/// Compare consecutive samples of the same length as numbers in the
/// alphabet's base; for decimal and hex tokens also the differences and
/// whether they read as a Unix time.
fn sequence(chars: &[Vec<char>], alpha: &Alphabet) -> Option<Sequence> {
    let mut pairs = 0usize;
    let mut up = 0usize;
    for w in chars.windows(2) {
        let (a, b) = (&w[0], &w[1]);
        if a.len() != b.len() || a == b {
            continue;
        }
        pairs += 1;
        let ord = a
            .iter()
            .zip(b)
            .map(|(x, y)| alpha.value(*x).cmp(&alpha.value(*y)))
            .find(|o| o.is_ne());
        if ord == Some(std::cmp::Ordering::Less) {
            up += 1;
        }
    }
    if pairs == 0 {
        return None;
    }
    let mut seq = Sequence {
        pairs,
        increasing: up as f64 / pairs as f64,
        median_delta: None,
        constant_delta: None,
        timestamp: None,
    };
    // The number in the tokens: what varies, widened over any digits of
    // the fixed prefix and suffix (`sid-000417` reads as 417). Decimal
    // first, else hex.
    let Some((radix, cores)) = numeric_cores(chars, 10).or_else(|| numeric_cores(chars, 16)) else {
        return Some(seq);
    };
    let values: Option<Vec<u128>> = cores
        .iter()
        .map(|s| u128::from_str_radix(s, radix).ok())
        .collect();
    let Some(values) = values else {
        return Some(seq);
    };
    let mut deltas: Vec<i128> = values
        .windows(2)
        .filter_map(|w| {
            let (a, b) = (i128::try_from(w[0]).ok()?, i128::try_from(w[1]).ok()?);
            b.checked_sub(a)
        })
        .collect();
    if !deltas.is_empty() {
        if deltas.iter().all(|d| *d == deltas[0]) {
            seq.constant_delta = Some(deltas[0].to_string());
        }
        deltas.sort_unstable();
        seq.median_delta = Some(deltas[deltas.len() / 2].to_string());
    }
    if radix == 10 {
        let mut sorted = values.clone();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];
        let spread = sorted[sorted.len() - 1] - sorted[0];
        let len = cores[0].len();
        let same_len = cores.iter().all(|t| t.len() == len);
        // Between 2001 and 2100, and all within about 4 months of each other
        // (random numbers of that length spread over billions).
        if same_len
            && len == 10
            && (1_000_000_000..4_102_444_800).contains(&median)
            && spread < 10_000_000
        {
            seq.timestamp = Some("unix seconds".into());
        } else if same_len
            && len == 13
            && (1_000_000_000_000..4_102_444_800_000).contains(&median)
            && spread < 10_000_000_000
        {
            seq.timestamp = Some("unix milliseconds".into());
        }
    }
    Some(seq)
}

/// Each token's number in `radix`: the part that varies, widened over the
/// digits of the common prefix and suffix next to it. `None` unless every
/// token's part is all digits of that radix (and not empty).
fn numeric_cores(chars: &[Vec<char>], radix: u32) -> Option<(u32, Vec<String>)> {
    let first = chars.first()?;
    let min = chars.iter().map(Vec::len).min()?;
    let prefix = (0..min)
        .take_while(|&i| chars.iter().all(|t| t[i] == first[i]))
        .count();
    let suffix = (0..min - prefix)
        .take_while(|&i| {
            chars
                .iter()
                .all(|t| t[t.len() - 1 - i] == first[first.len() - 1 - i])
        })
        .count();
    let digit = |c: &char| c.is_digit(radix);
    let start = first[..prefix]
        .iter()
        .rposition(|c| !digit(c))
        .map_or(0, |i| i + 1);
    let tail = first[first.len() - suffix..]
        .iter()
        .position(|c| !digit(c))
        .unwrap_or(suffix);
    let cores: Option<Vec<String>> = chars
        .iter()
        .map(|t| {
            let core = &t[start..t.len() - suffix + tail];
            (!core.is_empty() && core.iter().all(digit)).then(|| core.iter().collect())
        })
        .collect();
    Some((radix, cores?))
}

#[cfg(test)]
mod tests;
