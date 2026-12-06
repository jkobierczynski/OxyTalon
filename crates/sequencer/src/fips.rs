//! The FIPS 140-2 statistical tests (section 4.9.1, as published before the
//! 2002 change notice) over one 20,000-bit stream: monobit, poker, runs and
//! long run. A random source fails any one of them with probability about
//! 10^-4, so a failure is a strong sign of bias.

use serde::{Deserialize, Serialize};

/// The stream length the tests are defined for.
pub const BITS: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fips {
    /// Ones in the stream; passes when 9,725 < ones < 10,275.
    pub monobit_ones: u32,
    pub monobit_pass: bool,
    /// The poker statistic over 5,000 4-bit nibbles; passes when 2.16 < X < 46.17.
    pub poker: f64,
    pub poker_pass: bool,
    /// Runs of 1, 2, 3, 4, 5 and 6+ equal bits, for zeros and for ones.
    pub runs_zeros: [u32; 6],
    pub runs_ones: [u32; 6],
    pub runs_pass: bool,
    /// The longest run of equal bits; passes when it is below 26.
    pub longest_run: u32,
    pub long_run_pass: bool,
}

impl Fips {
    pub fn pass(&self) -> bool {
        self.monobit_pass && self.poker_pass && self.runs_pass && self.long_run_pass
    }
}

/// Allowed counts for runs of length 1 to 5 and 6+ (the same for zeros and ones).
const RUN_RANGES: [(u32, u32); 6] = [
    (2_315, 2_685),
    (1_114, 1_386),
    (527, 723),
    (240, 384),
    (103, 209),
    (103, 209),
];

/// Run the four tests over the first [`BITS`] bits (each 0 or 1). `None`
/// when there are fewer.
pub fn test(bits: &[u8]) -> Option<Fips> {
    let bits = bits.get(..BITS)?;
    let ones: u32 = bits.iter().map(|b| u32::from(*b)).sum();

    let mut nibbles = [0u32; 16];
    for c in bits.chunks_exact(4) {
        let v = (c[0] << 3) | (c[1] << 2) | (c[2] << 1) | c[3];
        nibbles[v as usize] += 1;
    }
    let sum_sq: f64 = nibbles.iter().map(|&f| f64::from(f) * f64::from(f)).sum();
    let poker = 16.0 / 5_000.0 * sum_sq - 5_000.0;

    let mut runs = [[0u32; 6]; 2];
    let mut longest = 0u32;
    let mut i = 0;
    while i < bits.len() {
        let b = bits[i];
        let mut j = i + 1;
        while j < bits.len() && bits[j] == b {
            j += 1;
        }
        let len = (j - i) as u32;
        longest = longest.max(len);
        runs[b as usize][(len.min(6) - 1) as usize] += 1;
        i = j;
    }
    let in_range = |r: &[u32; 6]| {
        r.iter()
            .zip(RUN_RANGES)
            .all(|(&n, (lo, hi))| (lo..=hi).contains(&n))
    };
    Some(Fips {
        monobit_ones: ones,
        monobit_pass: ones > 9_725 && ones < 10_275,
        poker,
        poker_pass: poker > 2.16 && poker < 46.17,
        runs_zeros: runs[0],
        runs_ones: runs[1],
        runs_pass: in_range(&runs[0]) && in_range(&runs[1]),
        longest_run: longest,
        long_run_pass: longest < 26,
    })
}
