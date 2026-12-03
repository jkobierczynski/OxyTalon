//! Side-by-side line diff (LCS) of two messages in their one-char-per-byte
//! form, so a changed line ending or a stray byte shows as a change.

use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Same,
    Changed,
    Removed,
    Added,
}

#[derive(Debug, Clone)]
pub struct DiffRow {
    pub kind: Kind,
    pub left: Option<String>,
    pub right: Option<String>,
    /// Changed character range within each side (for `Changed` rows).
    pub left_hl: Option<Range<usize>>,
    pub right_hl: Option<Range<usize>>,
}

/// Split encoded text into lines, keeping the `␍` markers visible.
fn lines(text: &str) -> Vec<&str> {
    text.split('\n').collect()
}

pub fn diff(a: &[u8], b: &[u8]) -> Vec<DiffRow> {
    let ta = crate::bytes::encode(a);
    let tb = crate::bytes::encode(b);
    let (la, lb) = (lines(&ta), lines(&tb));
    let (n, m) = (la.len(), lb.len());
    // lcs[i][j] = LCS length of la[i..] and lb[j..]
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if la[i] == lb[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let mut rows = Vec::new();
    let (mut removed, mut added) = (Vec::new(), Vec::new());
    let (mut i, mut j) = (0, 0);
    let flush = |rows: &mut Vec<DiffRow>, removed: &mut Vec<&str>, added: &mut Vec<&str>| {
        let pairs = removed.len().max(added.len());
        for k in 0..pairs {
            let (l, r) = (removed.get(k), added.get(k));
            let mut row = DiffRow {
                kind: match (l, r) {
                    (Some(_), Some(_)) => Kind::Changed,
                    (Some(_), None) => Kind::Removed,
                    _ => Kind::Added,
                },
                left: l.map(|s| s.to_string()),
                right: r.map(|s| s.to_string()),
                left_hl: None,
                right_hl: None,
            };
            if let (Some(l), Some(r)) = (l, r) {
                let (lh, rh) = changed_ranges(l, r);
                row.left_hl = Some(lh);
                row.right_hl = Some(rh);
            }
            rows.push(row);
        }
        removed.clear();
        added.clear();
    };
    while i < n || j < m {
        if i < n && j < m && la[i] == lb[j] {
            flush(&mut rows, &mut removed, &mut added);
            rows.push(DiffRow {
                kind: Kind::Same,
                left: Some(la[i].to_string()),
                right: Some(lb[j].to_string()),
                left_hl: None,
                right_hl: None,
            });
            i += 1;
            j += 1;
        } else if j < m && (i == n || lcs[i][j + 1] >= lcs[i + 1][j]) {
            added.push(lb[j]);
            j += 1;
        } else {
            removed.push(la[i]);
            i += 1;
        }
    }
    flush(&mut rows, &mut removed, &mut added);
    rows
}

/// Character ranges that differ, after the common prefix and suffix.
fn changed_ranges(a: &str, b: &str) -> (Range<usize>, Range<usize>) {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let prefix = ac.iter().zip(&bc).take_while(|(x, y)| x == y).count();
    let max_suffix = ac.len().min(bc.len()) - prefix;
    let suffix = ac
        .iter()
        .rev()
        .zip(bc.iter().rev())
        .take(max_suffix)
        .take_while(|(x, y)| x == y)
        .count();
    (prefix..ac.len() - suffix, prefix..bc.len() - suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_changes() {
        let rows = diff(b"a\nb\nc\n", b"a\nB\nc\nd\n");
        let kinds: Vec<Kind> = rows.iter().map(|r| r.kind).collect();
        assert_eq!(
            kinds,
            [
                Kind::Same,
                Kind::Changed,
                Kind::Same,
                Kind::Added,
                Kind::Same
            ]
        );
        assert_eq!(rows[1].left_hl, Some(0..1));
    }
}
