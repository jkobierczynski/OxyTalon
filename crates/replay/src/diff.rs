//! Line-based diff of two messages (heads and bodies), with a byte-level
//! summary when a body is binary.
//!
//! Lines are compared as raw bytes, line ending excluded but a CR before the
//! LF included, so `\r\n` against a bare `\n` counts as a change. The edit
//! script comes from Myers' O(ND) algorithm after trimming the common prefix
//! and suffix; past [`MAX_EDITS`] differences the rest is reported as one
//! replaced block instead of searching further.

use oxytalon_http::decode::{DecodeLimits, decode_message};
use serde::Serialize;

/// Unchanged lines shown around each change.
pub const CONTEXT: usize = 3;
/// Beyond this many differing lines, the middle is reported as replaced wholesale.
pub const MAX_EDITS: usize = 2000;
/// Lines listed in a diff's hunks; the rest is counted but not listed.
pub const MAX_LINES: usize = 10_000;

/// One message's parts.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a> {
    pub head: &'a [u8],
    pub body: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MessageDiff {
    pub identical: bool,
    pub head: TextDiff,
    pub body: BodyDiff,
    /// What was undone on the bodies before comparing them.
    pub decoding: BodyDecoding,
}

/// How the bodies were prepared for comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BodyDecoding {
    /// The bodies were compared as captured, byte for byte.
    pub raw: bool,
    /// Codings undone on either body (`chunked`, `gzip`, ...), in order.
    pub undone: Vec<String>,
    /// Why a body could not be decoded completely, prefixed `a:` or `b:`.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LineOp {
    Keep,
    Add,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Line {
    pub op: LineOp,
    /// The line without its line ending, as UTF-8 (invalid bytes replaced).
    pub text: String,
}

/// A run of changes with up to [`CONTEXT`] unchanged lines around it.
/// Starts are 1-based line numbers in A and B, as in a unified diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hunk {
    pub a_start: usize,
    pub a_len: usize,
    pub b_start: usize,
    pub b_len: usize,
    pub lines: Vec<Line>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TextDiff {
    pub identical: bool,
    pub added: usize,
    pub removed: usize,
    pub hunks: Vec<Hunk>,
    /// More than [`MAX_LINES`] lines; the hunks stop there.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BodyDiff {
    Text {
        #[serde(flatten)]
        diff: TextDiff,
        /// Chunked framing was removed before comparing (see
        /// [`MessageDiff::decoding`] for every coding undone).
        dechunked: bool,
    },
    Binary(BinaryDiff),
}

impl BodyDiff {
    pub fn identical(&self) -> bool {
        match self {
            BodyDiff::Text { diff, .. } => diff.identical,
            BodyDiff::Binary(b) => b.identical,
        }
    }
}

/// Byte-level summary for bodies that are not text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BinaryDiff {
    pub identical: bool,
    pub a_len: usize,
    pub b_len: usize,
    /// Bytes equal at the start of both.
    pub common_prefix: usize,
    /// Bytes equal at the end of both, not overlapping the prefix.
    pub common_suffix: usize,
}

/// Compare two messages, bodies decoded (chunked framing and content
/// codings undone, each body on its own) with the default limits.
pub fn diff_messages(a: Message<'_>, b: Message<'_>) -> MessageDiff {
    diff_messages_with(a, b, false, &DecodeLimits::default())
}

/// Compare two messages; with `raw`, the bodies byte for byte as captured.
pub fn diff_messages_with(
    a: Message<'_>,
    b: Message<'_>,
    raw: bool,
    limits: &DecodeLimits,
) -> MessageDiff {
    let head = diff_text(a.head, b.head);
    let mut decoding = BodyDecoding {
        raw,
        ..BodyDecoding::default()
    };
    let (a_body, b_body) = if raw {
        (a.body.to_vec(), b.body.to_vec())
    } else {
        let mut side = |tag: &str, m: Message<'_>| {
            let d = decode_message(m.head, m.body, false, limits);
            for c in &d.undone {
                if !decoding.undone.contains(c) {
                    decoding.undone.push(c.clone());
                }
            }
            decoding
                .notes
                .extend(d.notes.iter().map(|n| format!("{tag}: {n}")));
            d.body
        };
        (side("a", a), side("b", b))
    };
    let dechunked = decoding.undone.iter().any(|c| c == "chunked");
    let body = if is_text(&a_body) && is_text(&b_body) {
        BodyDiff::Text {
            diff: diff_text(&a_body, &b_body),
            dechunked,
        }
    } else {
        BodyDiff::Binary(diff_binary(&a_body, &b_body))
    };
    MessageDiff {
        identical: head.identical && body.identical(),
        head,
        body,
        decoding,
    }
}

/// Text if it is UTF-8 (a sequence cut off at the end is allowed, as a
/// captured body may be) and has no NUL bytes.
fn is_text(b: &[u8]) -> bool {
    if b.contains(&0) {
        return false;
    }
    match std::str::from_utf8(b) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

pub fn diff_binary(a: &[u8], b: &[u8]) -> BinaryDiff {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let max_suffix = a.len().min(b.len()) - prefix;
    let suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take(max_suffix)
        .take_while(|(x, y)| x == y)
        .count();
    BinaryDiff {
        identical: a == b,
        a_len: a.len(),
        b_len: b.len(),
        common_prefix: prefix,
        common_suffix: suffix,
    }
}

/// Lines without the `\n`; no empty last line for text that ends in `\n`.
fn lines(text: &[u8]) -> Vec<&[u8]> {
    if text.is_empty() {
        return Vec::new();
    }
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    text.split(|b| *b == b'\n').collect()
}

fn show(line: &[u8]) -> String {
    String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line)).into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    Keep(usize, usize),
    Remove(usize),
    Add(usize),
}

/// Line diff of two texts.
pub fn diff_text(a: &[u8], b: &[u8]) -> TextDiff {
    let (la, lb) = (lines(a), lines(b));
    let edits = edit_script(&la, &lb);
    let added = edits.iter().filter(|e| matches!(e, Edit::Add(_))).count();
    let removed = edits
        .iter()
        .filter(|e| matches!(e, Edit::Remove(_)))
        .count();
    let (hunks, truncated) = hunks(&edits, &la, &lb);
    TextDiff {
        identical: added == 0 && removed == 0 && a == b,
        added,
        removed,
        hunks,
        truncated,
    }
}

fn edit_script(a: &[&[u8]], b: &[&[u8]]) -> Vec<Edit> {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let max_suffix = a.len().min(b.len()) - prefix;
    let suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take(max_suffix)
        .take_while(|(x, y)| x == y)
        .count();
    let (a_mid, b_mid) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let mut out: Vec<Edit> = (0..prefix).map(|i| Edit::Keep(i, i)).collect();
    match myers(a_mid, b_mid, MAX_EDITS) {
        Some(mid) => out.extend(mid.into_iter().map(|e| match e {
            Edit::Keep(x, y) => Edit::Keep(x + prefix, y + prefix),
            Edit::Remove(x) => Edit::Remove(x + prefix),
            Edit::Add(y) => Edit::Add(y + prefix),
        })),
        None => {
            out.extend((0..a_mid.len()).map(|i| Edit::Remove(i + prefix)));
            out.extend((0..b_mid.len()).map(|i| Edit::Add(i + prefix)));
        }
    }
    let (a_end, b_end) = (a.len() - suffix, b.len() - suffix);
    out.extend((0..suffix).map(|i| Edit::Keep(a_end + i, b_end + i)));
    out
}

/// Myers' greedy shortest edit script, or `None` past `max_d` edits. Keeps a
/// copy of the frontier per step (`O(D²)` memory) to walk the path back.
fn myers(a: &[&[u8]], b: &[&[u8]], max_d: usize) -> Option<Vec<Edit>> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    if n == 0 || m == 0 {
        let mut out: Vec<Edit> = (0..a.len()).map(Edit::Remove).collect();
        out.extend((0..b.len()).map(Edit::Add));
        return Some(out);
    }
    let limit = (n + m).min(max_d as isize);
    // v[k + off] = furthest x on diagonal k.
    let off = limit + 1;
    let mut v = vec![0isize; (2 * off + 1) as usize];
    // trace[d] = v[-d-1 ..= d+1] before step d.
    let mut trace: Vec<Vec<isize>> = Vec::new();
    for d in 0..=limit {
        trace.push(v[(off - d - 1) as usize..=(off + d + 1) as usize].to_vec());
        let mut k = -d;
        while k <= d {
            let i = (k + off) as usize;
            let mut x = if k == -d || (k != d && v[i - 1] < v[i + 1]) {
                v[i + 1]
            } else {
                v[i - 1] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[i] = x;
            if x >= n && y >= m {
                return Some(backtrack(&trace, n, m));
            }
            k += 2;
        }
    }
    None
}

fn backtrack(trace: &[Vec<isize>], n: isize, m: isize) -> Vec<Edit> {
    let mut out = Vec::new();
    let (mut x, mut y) = (n, m);
    for (d, v) in trace.iter().enumerate().rev() {
        let d = d as isize;
        // v holds diagonals -d-1 ..= d+1.
        let at = |k: isize| v[(k + d + 1) as usize];
        let k = x - y;
        let prev_k = if k == -d || (k != d && at(k - 1) < at(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = if d == 0 { 0 } else { at(prev_k) };
        let prev_y = if d == 0 { 0 } else { prev_x - prev_k };
        while x > prev_x && y > prev_y {
            out.push(Edit::Keep((x - 1) as usize, (y - 1) as usize));
            x -= 1;
            y -= 1;
        }
        if d > 0 {
            if x == prev_x {
                out.push(Edit::Add((y - 1) as usize));
            } else {
                out.push(Edit::Remove((x - 1) as usize));
            }
        }
        x = prev_x;
        y = prev_y;
    }
    out.reverse();
    out
}

/// Group edits into hunks with [`CONTEXT`] lines of context.
fn hunks(edits: &[Edit], a: &[&[u8]], b: &[&[u8]]) -> (Vec<Hunk>, bool) {
    let changes: Vec<usize> = edits
        .iter()
        .enumerate()
        .filter(|(_, e)| !matches!(e, Edit::Keep(..)))
        .map(|(i, _)| i)
        .collect();
    let mut out = Vec::new();
    let mut listed = 0;
    let mut i = 0;
    while i < changes.len() {
        // Extend the group while the gap between changes fits in the context of both.
        let mut j = i;
        while j + 1 < changes.len() && changes[j + 1] - changes[j] <= 2 * CONTEXT + 1 {
            j += 1;
        }
        let from = changes[i].saturating_sub(CONTEXT);
        let to = (changes[j] + CONTEXT + 1).min(edits.len());
        let (mut a_start, mut b_start) = (None, None);
        let (mut a_len, mut b_len) = (0, 0);
        let mut lines = Vec::new();
        for e in &edits[from..to] {
            let (op, text) = match *e {
                Edit::Keep(x, y) => {
                    a_start.get_or_insert(x);
                    b_start.get_or_insert(y);
                    a_len += 1;
                    b_len += 1;
                    (LineOp::Keep, a[x])
                }
                Edit::Remove(x) => {
                    a_start.get_or_insert(x);
                    a_len += 1;
                    (LineOp::Remove, a[x])
                }
                Edit::Add(y) => {
                    b_start.get_or_insert(y);
                    b_len += 1;
                    (LineOp::Add, b[y])
                }
            };
            if listed < MAX_LINES {
                lines.push(Line {
                    op,
                    text: show(text),
                });
                listed += 1;
            }
        }
        // An empty side starts after the line before it (unified-diff style).
        let start = |s: Option<usize>, edits: &[Edit], side_a: bool| match s {
            Some(s) => s + 1,
            None => edits[..from]
                .iter()
                .filter(|e| match e {
                    Edit::Keep(..) => true,
                    Edit::Remove(_) => side_a,
                    Edit::Add(_) => !side_a,
                })
                .count(),
        };
        out.push(Hunk {
            a_start: start(a_start, edits, true),
            a_len,
            b_start: start(b_start, edits, false),
            b_len,
            lines,
        });
        if listed >= MAX_LINES {
            return (out, true);
        }
        i = j + 1;
    }
    (out, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A diff rendered compactly: " keep", "+add", "-remove", hunks separated by "@@".
    fn render(d: &TextDiff) -> Vec<String> {
        let mut out = Vec::new();
        for h in &d.hunks {
            out.push(format!(
                "@@ -{},{} +{},{}",
                h.a_start, h.a_len, h.b_start, h.b_len
            ));
            for l in &h.lines {
                let sign = match l.op {
                    LineOp::Keep => ' ',
                    LineOp::Add => '+',
                    LineOp::Remove => '-',
                };
                out.push(format!("{sign}{}", l.text));
            }
        }
        out
    }

    #[test]
    fn table() {
        struct Case {
            name: &'static str,
            a: &'static str,
            b: &'static str,
            added: usize,
            removed: usize,
            want: &'static [&'static str],
        }
        let cases = [
            Case {
                name: "identical",
                a: "a\nb\nc\n",
                b: "a\nb\nc\n",
                added: 0,
                removed: 0,
                want: &[],
            },
            Case {
                name: "both empty",
                a: "",
                b: "",
                added: 0,
                removed: 0,
                want: &[],
            },
            Case {
                name: "added line",
                a: "a\nb\n",
                b: "a\nx\nb\n",
                added: 1,
                removed: 0,
                want: &["@@ -1,2 +1,3", " a", "+x", " b"],
            },
            Case {
                name: "removed line",
                a: "a\nx\nb\n",
                b: "a\nb\n",
                added: 0,
                removed: 1,
                want: &["@@ -1,3 +1,2", " a", "-x", " b"],
            },
            Case {
                name: "changed line",
                a: "HTTP/1.1 200 OK\r\nA: 1\r\n\r\n",
                b: "HTTP/1.1 500 Oops\r\nA: 1\r\n\r\n",
                added: 1,
                removed: 1,
                want: &[
                    "@@ -1,3 +1,3",
                    "-HTTP/1.1 200 OK",
                    "+HTTP/1.1 500 Oops",
                    " A: 1",
                    " ",
                ],
            },
            Case {
                name: "from empty",
                a: "",
                b: "x\ny",
                added: 2,
                removed: 0,
                want: &["@@ -0,0 +1,2", "+x", "+y"],
            },
            Case {
                name: "to empty",
                a: "x\n",
                b: "",
                added: 0,
                removed: 1,
                want: &["@@ -1,1 +0,0", "-x"],
            },
            Case {
                name: "two hunks",
                a: "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n",
                b: "1\nX\n3\n4\n5\n6\n7\n8\n9\n10\nY\n12\n",
                added: 2,
                removed: 2,
                want: &[
                    "@@ -1,5 +1,5",
                    " 1",
                    "-2",
                    "+X",
                    " 3",
                    " 4",
                    " 5",
                    "@@ -8,5 +8,5",
                    " 8",
                    " 9",
                    " 10",
                    "-11",
                    "+Y",
                    " 12",
                ],
            },
            Case {
                name: "line ending change is a change",
                a: "a\r\nb\r\n",
                b: "a\nb\r\n",
                added: 1,
                removed: 1,
                want: &["@@ -1,2 +1,2", "-a", "+a", " b"],
            },
        ];
        for c in cases {
            let d = diff_text(c.a.as_bytes(), c.b.as_bytes());
            assert_eq!((d.added, d.removed), (c.added, c.removed), "{}", c.name);
            assert_eq!(render(&d), c.want, "{}", c.name);
            assert_eq!(d.identical, c.a == c.b, "{}", c.name);
            assert!(!d.truncated);
        }
    }

    #[test]
    fn interleaved_changes_are_minimal() {
        let a = "a\nb\nc\nd\ne\nf\ng\n";
        let b = "a\nc\nd\nX\ne\ng\nh\n";
        let d = diff_text(a.as_bytes(), b.as_bytes());
        assert_eq!((d.added, d.removed), (2, 2));
        // Applying the edits to A gives B.
        let rebuilt: Vec<String> = d
            .hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter(|l| l.op != LineOp::Remove)
            .map(|l| l.text.clone())
            .collect();
        assert_eq!(rebuilt.join("\n") + "\n", b);
    }

    #[test]
    fn too_many_differences_fall_back_to_one_block() {
        let a: String = (0..3000).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..3000).map(|i| format!("b{i}\n")).collect();
        let d = diff_text(a.as_bytes(), b.as_bytes());
        assert_eq!((d.added, d.removed), (3000, 3000));
        assert_eq!(d.hunks.len(), 1);
        assert_eq!(d.hunks[0].lines.len(), 6000);
    }

    #[test]
    fn binary_bodies_get_a_byte_summary() {
        let head = b"HTTP/1.1 200 OK\r\n\r\n";
        let d = diff_messages(
            Message {
                head,
                body: b"\x89PNG\x00\x01\x02tail",
            },
            Message {
                head,
                body: b"\x89PNG\x00\xff\xfe\xfdtail",
            },
        );
        assert!(!d.identical);
        assert!(d.head.identical);
        assert_eq!(
            d.body,
            BodyDiff::Binary(BinaryDiff {
                identical: false,
                a_len: 11,
                b_len: 12,
                common_prefix: 5,
                common_suffix: 4,
            })
        );
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(json["body"]["kind"], "binary");
        assert_eq!(json["head"]["identical"], true);

        let same = diff_messages(
            Message {
                head,
                body: b"\x00\x00",
            },
            Message {
                head,
                body: b"\x00\x00",
            },
        );
        assert!(same.identical);
        assert_eq!(diff_binary(b"aaa", b"aa").common_suffix, 0);
    }

    #[test]
    fn chunked_bodies_compare_by_content() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let d = diff_messages(
            Message {
                head,
                body: b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            },
            Message {
                head,
                body: b"5\r\nabcde\r\n0\r\n\r\n",
            },
        );
        assert!(d.identical, "{d:?}");
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(json["body"]["kind"], "text");
        assert_eq!(json["body"]["dechunked"], true);
        assert_eq!(json["body"]["hunks"], serde_json::json!([]));
    }

    #[test]
    fn text_cut_mid_character_is_still_text() {
        assert!(is_text("héllo".as_bytes()));
        assert!(is_text(&"hé".as_bytes()[..2]));
        assert!(!is_text(b"\xff\xfe"));
        assert!(!is_text(b"a\x00b"));
    }
}
