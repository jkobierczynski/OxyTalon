//! Word-level diff: texts split into words, spaces, punctuation and
//! placeholders, then Myers' O(ND) diff over the tokens after trimming the
//! common prefix and suffix. Past [`MAX_EDITS`] the middle is reported as
//! one replaced block.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};

/// Most differing tokens searched for before giving up on a minimal diff.
pub const MAX_EDITS: usize = 3000;
/// Characters of segment text kept in a diff; the rest is cut.
pub const MAX_SEGMENT_CHARS: usize = 400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Keep,
    Remove,
    Add,
}

/// A run of tokens with the same operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub op: Op,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WordDiff {
    /// Words (not spaces or punctuation) in each side.
    pub a_words: usize,
    pub b_words: usize,
    /// Words only in A, only in B.
    pub removed: usize,
    pub added: usize,
    /// Shared words over all words, 0 to 1 (1 when both are empty).
    pub similarity: f64,
    /// The diff, as runs (texts are masked: dynamic values are placeholders).
    pub segments: Vec<Segment>,
    /// The segments stop early (the texts were long).
    pub truncated: bool,
    /// Too different for a minimal diff: the middle is one replaced block.
    pub approximate: bool,
}

/// Split into tokens: a placeholder `⟪…⟫`, a run of word characters, a run
/// of white space, or one other character.
pub fn tokenize(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut it = s.char_indices().peekable();
    while let Some(&(start, c)) = it.peek() {
        let class = |c: char| {
            if c.is_alphanumeric() || c == '_' {
                1
            } else if c.is_whitespace() {
                2
            } else {
                0
            }
        };
        if c == '⟪' {
            let mut end = start + c.len_utf8();
            it.next();
            for (i, d) in it.by_ref() {
                end = i + d.len_utf8();
                if d == '⟫' {
                    break;
                }
            }
            out.push(&s[start..end]);
            continue;
        }
        let k = class(c);
        let mut end = start + c.len_utf8();
        it.next();
        if k != 0 {
            while let Some(&(i, d)) = it.peek() {
                if class(d) != k || d == '⟪' {
                    break;
                }
                end = i + d.len_utf8();
                it.next();
            }
        }
        out.push(&s[start..end]);
    }
    out
}

pub(crate) fn is_word(t: &str) -> bool {
    t.starts_with('⟪')
        || t.chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
}

/// The edit script between `a` and `b`: (op, count) runs in order, or
/// `None` when more than `max_edits` edits are needed.
pub fn edit_script<T: PartialEq>(a: &[T], b: &[T], max_edits: usize) -> Option<Vec<(Op, usize)>> {
    let pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a2, b2) = (&a[pre..], &b[pre..]);
    let suf = a2
        .iter()
        .rev()
        .zip(b2.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (a3, b3) = (&a2[..a2.len() - suf], &b2[..b2.len() - suf]);
    let mut script = Vec::new();
    push(&mut script, Op::Keep, pre);
    for op in myers(a3, b3, max_edits)? {
        push(&mut script, op, 1);
    }
    push(&mut script, Op::Keep, suf);
    Some(script)
}

fn push(script: &mut Vec<(Op, usize)>, op: Op, n: usize) {
    if n == 0 {
        return;
    }
    match script.last_mut() {
        Some((o, c)) if *o == op => *c += n,
        _ => script.push((op, n)),
    }
}

/// Myers' greedy diff, one op per token. The trace keeps only the diagonals
/// reached at each step, so memory grows with the square of the edits.
fn myers<T: PartialEq>(a: &[T], b: &[T], max_edits: usize) -> Option<Vec<Op>> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    if n == 0 || m == 0 {
        if (n + m) as usize > max_edits {
            return None;
        }
        return Some(
            std::iter::repeat_n(Op::Remove, n as usize)
                .chain(std::iter::repeat_n(Op::Add, m as usize))
                .collect(),
        );
    }
    let max = (n + m) as usize;
    let limit = max.min(max_edits);
    // trace[d][k + d] = furthest x on diagonal k after d edits.
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut v: Vec<isize> = vec![0; 3];
    let mut found = None;
    for d in 0..=limit as isize {
        let mut next = vec![0isize; (2 * d + 1) as usize];
        let get = |v: &Vec<isize>, k: isize| -> isize {
            let off = (v.len() as isize - 1) / 2;
            let i = k + off;
            if i < 0 || i >= v.len() as isize {
                -1
            } else {
                v[i as usize]
            }
        };
        let mut k = -d;
        while k <= d {
            let mut x = if d == 0 {
                0
            } else if k == -d || (k != d && get(&v, k - 1) < get(&v, k + 1)) {
                get(&v, k + 1)
            } else {
                get(&v, k - 1) + 1
            };
            let mut y = x - k;
            while x < n && y < m && x >= 0 && y >= 0 && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            next[(k + d) as usize] = x;
            if x >= n && y >= m {
                found = Some(d);
                break;
            }
            k += 2;
        }
        trace.push(next.clone());
        v = next;
        if found.is_some() {
            break;
        }
    }
    let dfound = found?;
    // Walk back.
    let mut ops = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (1..=dfound).rev() {
        let prev = &trace[(d - 1) as usize];
        let get = |k: isize| -> isize {
            let i = k + (d - 1);
            if i < 0 || i >= prev.len() as isize {
                -1
            } else {
                prev[i as usize]
            }
        };
        let k = x - y;
        let down = k == -d || (k != d && get(k - 1) < get(k + 1));
        let pk = if down { k + 1 } else { k - 1 };
        let px = get(pk);
        let py = px - pk;
        // The edit lands on (mx, my); the snake runs from there to (x, y).
        let (mx, my) = if down { (px, py + 1) } else { (px + 1, py) };
        while x > mx && y > my {
            ops.push(Op::Keep);
            x -= 1;
            y -= 1;
        }
        ops.push(if down { Op::Add } else { Op::Remove });
        x = px;
        y = py;
    }
    while x > 0 && y > 0 {
        ops.push(Op::Keep);
        x -= 1;
        y -= 1;
    }
    ops.reverse();
    Some(ops)
}

/// Compare two (masked) texts word by word.
pub fn diff(a: &str, b: &str) -> WordDiff {
    let ta = tokenize(a);
    let tb = tokenize(b);
    let a_words = ta.iter().filter(|t| is_word(t)).count();
    let b_words = tb.iter().filter(|t| is_word(t)).count();
    let (script, approximate) = match edit_script(&ta, &tb, MAX_EDITS) {
        Some(s) => (s, false),
        None => {
            let pre = ta.iter().zip(&tb).take_while(|(x, y)| x == y).count();
            let suf = ta[pre..]
                .iter()
                .rev()
                .zip(tb[pre..].iter().rev())
                .take_while(|(x, y)| x == y)
                .count();
            let mut s = Vec::new();
            push(&mut s, Op::Keep, pre);
            push(&mut s, Op::Remove, ta.len() - pre - suf);
            push(&mut s, Op::Add, tb.len() - pre - suf);
            push(&mut s, Op::Keep, suf);
            (s, true)
        }
    };
    let (mut i, mut j) = (0usize, 0usize);
    let (mut kept, mut removed, mut added) = (0usize, 0usize, 0usize);
    let mut segments: Vec<Segment> = Vec::new();
    let mut chars = 0usize;
    let mut truncated = false;
    for (op, n) in script {
        let toks: &[&str] = match op {
            Op::Keep | Op::Remove => &ta[i..i + n],
            Op::Add => &tb[j..j + n],
        };
        let words = toks.iter().filter(|t| is_word(t)).count();
        match op {
            Op::Keep => {
                kept += words;
                i += n;
                j += n;
            }
            Op::Remove => {
                removed += words;
                i += n;
            }
            Op::Add => {
                added += words;
                j += n;
            }
        }
        if truncated {
            continue;
        }
        let text: String = toks.concat();
        chars += text.len();
        if chars > MAX_SEGMENT_CHARS {
            truncated = true;
        }
        segments.push(Segment { op, text });
    }
    let similarity = if a_words + b_words == 0 {
        if a == b { 1.0 } else { 0.0 }
    } else {
        2.0 * kept as f64 / (a_words + b_words) as f64
    };
    WordDiff {
        a_words,
        b_words,
        removed,
        added,
        similarity,
        segments,
        truncated,
        approximate,
    }
}

/// The word tokens of `s`, hashed, order kept (non-word tokens dropped).
fn word_hashes(s: &str) -> Vec<u64> {
    tokenize(s)
        .into_iter()
        .filter(|t| is_word(t))
        .map(|t| {
            let mut h = DefaultHasher::new();
            t.hash(&mut h);
            h.finish()
        })
        .collect()
}

/// An upper bound on [`diff`] word similarity from the word multisets alone:
/// the words a diff keeps are common to both, so at most 2·|common| / (a+b).
/// Linear, and a hash collision only makes the bags look more alike, so it
/// stays an upper bound.
fn bag_bound(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let mut bag: HashMap<u64, i64> = HashMap::new();
    for &w in a {
        *bag.entry(w).or_default() += 1;
    }
    let mut common = 0usize;
    for &w in b {
        let e = bag.entry(w).or_default();
        if *e > 0 {
            *e -= 1;
            common += 1;
        }
    }
    2.0 * common as f64 / (a.len() + b.len()) as f64
}

/// Whether `a` and `b` reach word `similarity` at least `threshold`, decided
/// cheaply: a word-multiset bound first (linear), then a word edit script
/// capped at the distance the threshold allows. The words a diff keeps are a
/// common subsequence, so word similarity ≥ s exactly when the word edit
/// distance is ≤ (1−s)·(na+nb); this answers that without the full [`diff`],
/// which can cost up to `MAX_EDITS`² steps and as much memory. Use it when a
/// yes/no at a threshold is all that is needed (comparing many large pages),
/// not when the diff segments or the exact ratio are wanted.
///
/// It compares words only (whitespace and punctuation ignored), so it is a
/// touch more lenient than `diff(a, b).similarity >= threshold`.
pub fn similar_at_least(a: &str, b: &str, threshold: f64) -> bool {
    if a == b {
        return true;
    }
    let (ha, hb) = (word_hashes(a), word_hashes(b));
    if ha.is_empty() && hb.is_empty() {
        return a == b;
    }
    if bag_bound(&ha, &hb) < threshold {
        return false;
    }
    let cap = ((1.0 - threshold) * (ha.len() + hb.len()) as f64).floor() as usize;
    edit_script(&ha, &hb, cap).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similar_at_least_agrees_with_diff_and_is_bounded() {
        // Identical and trivially equal.
        assert!(similar_at_least("", "", 0.9));
        assert!(similar_at_least("the same page", "the same page", 0.9));

        // Near-identical large pages (one word changed in a thousand) are
        // alike; wholly different ones are not. Build them big so the full
        // diff would be the expensive path.
        let base: String = (0..1000).map(|i| format!("word{i} ")).collect();
        let mut one = base.clone();
        one.push_str("extra");
        assert!(
            similar_at_least(&base, &one, 0.9),
            "one word added stays alike"
        );

        let other: String = (0..1000).map(|i| format!("diff{i} ")).collect();
        assert!(!similar_at_least(&base, &other, 0.9), "no shared words");

        // Agreement with the exact diff similarity on a mixed case: half the
        // words shared, well under the 0.9 threshold.
        let a = "alpha beta gamma delta epsilon zeta eta theta";
        let b = "alpha beta gamma delta one two three four";
        assert_eq!(similar_at_least(a, b, 0.9), diff(a, b).similarity >= 0.9,);
        // And at a threshold the half-shared pair does reach.
        assert!(similar_at_least(a, b, 0.5));
    }

    #[test]
    fn similar_at_least_terminates_on_two_large_unlike_texts() {
        // The pathological case for the full diff: two long texts that share
        // almost nothing. The multiset bound rejects them in linear time.
        let a: String = (0..8000).map(|i| format!("a{i} ")).collect();
        let b: String = (0..8000).map(|i| format!("b{i} ")).collect();
        let t = std::time::Instant::now();
        assert!(!similar_at_least(&a, &b, 0.9));
        assert!(
            t.elapsed().as_secs() < 2,
            "must not run the full O(n^2) diff"
        );
    }

    #[test]
    fn tokens() {
        assert_eq!(
            tokenize("Hi, bob ⟪uuid⟫x  1.5"),
            [
                "Hi",
                ",",
                " ",
                "bob",
                " ",
                "⟪uuid⟫",
                "x",
                "  ",
                "1",
                ".",
                "5"
            ]
        );
        assert!(tokenize("").is_empty());
    }

    #[test]
    fn scripts_are_minimal_and_reconstruct() {
        let check = |a: &str, b: &str| {
            let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
            let s = edit_script(&a, &b, 1000).unwrap();
            let (mut i, mut j) = (0, 0);
            let (mut ra, mut rb) = (Vec::new(), Vec::new());
            let mut edits = 0;
            for (op, n) in s {
                match op {
                    Op::Keep => {
                        ra.extend_from_slice(&a[i..i + n]);
                        rb.extend_from_slice(&b[j..j + n]);
                        assert_eq!(a[i..i + n], b[j..j + n]);
                        i += n;
                        j += n;
                    }
                    Op::Remove => {
                        ra.extend_from_slice(&a[i..i + n]);
                        i += n;
                        edits += n;
                    }
                    Op::Add => {
                        rb.extend_from_slice(&b[j..j + n]);
                        j += n;
                        edits += n;
                    }
                }
            }
            assert_eq!((ra, rb), (a, b));
            edits
        };
        assert_eq!(check("abcabba", "cbabac"), 5);
        assert_eq!(check("", "abc"), 3);
        assert_eq!(check("same", "same"), 0);
        assert_eq!(check("kitten", "sitting"), 5);
        assert!(edit_script(&[1, 2, 3], &[4, 5, 6], 2).is_none());
    }

    #[test]
    fn word_diff() {
        let d = diff(
            "Welcome back, alice. Balance: 10",
            "Welcome back, bob. Balance: 10",
        );
        assert_eq!((d.a_words, d.removed, d.added), (5, 1, 1));
        assert!((d.similarity - 0.8).abs() < 1e-9);
        assert!(d.segments.contains(&Segment {
            op: Op::Remove,
            text: "alice".into()
        }));
        let same = diff("a b", "a b");
        assert_eq!(same.similarity, 1.0);
        assert_eq!(same.segments.len(), 1);
        let empty = diff("", "");
        assert_eq!(empty.similarity, 1.0);
    }
}
