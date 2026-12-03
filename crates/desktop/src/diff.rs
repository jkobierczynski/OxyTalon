//! Side-by-side rows from the daemon's line diff (`DiffFlows`). The diff
//! itself is computed by the engine; this only lays its hunks out in two
//! columns, pairing removed and added lines and marking the characters that
//! changed (as in the egui prototype).

use std::ops::Range;

use oxytalon_api::pb;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A hunk header or a note.
    Header,
    Same,
    Changed,
    Removed,
    Added,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffRow {
    pub kind: Kind,
    pub left: Option<String>,
    pub right: Option<String>,
    /// Changed character range on each side (for `Changed` rows).
    pub left_hl: Option<Range<usize>>,
    pub right_hl: Option<Range<usize>>,
}

impl DiffRow {
    fn header(text: String) -> Self {
        DiffRow {
            kind: Kind::Header,
            left: Some(text),
            right: None,
            left_hl: None,
            right_hl: None,
        }
    }
}

/// All rows for a diff reply: the head's hunks, then the body's.
pub fn rows(d: &pb::DiffFlowsReply) -> Vec<DiffRow> {
    let mut out = Vec::new();
    if d.identical {
        out.push(DiffRow::header(format!(
            "{} of #{} and #{} are identical",
            d.side, d.a, d.b
        )));
        return out;
    }
    if let Some(head) = &d.head {
        out.push(DiffRow::header(format!(
            "── head: +{} −{}{}",
            head.added,
            head.removed,
            if head.identical { " (identical)" } else { "" }
        )));
        text_rows(head, &mut out);
    }
    let Some(body) = &d.body else { return out };
    // What was undone on the bodies before comparing (older daemons only
    // report chunked framing).
    let dechunked = if body.raw {
        ", raw bytes".to_string()
    } else if !body.undone.is_empty() {
        format!(", decoded: {}", body.undone.join(", "))
    } else if body.dechunked {
        ", dechunked".to_string()
    } else {
        String::new()
    };
    match &body.kind {
        Some(pb::body_diff::Kind::Text(t)) => {
            out.push(DiffRow::header(format!(
                "── body: +{} −{}{}{dechunked}",
                t.added,
                t.removed,
                if t.identical { " (identical)" } else { "" }
            )));
            text_rows(t, &mut out);
        }
        Some(pb::body_diff::Kind::Binary(b)) => out.push(DiffRow::header(format!(
            "── body (binary{dechunked}): {} vs {} bytes, {}; common prefix {}, common suffix {}",
            b.a_len,
            b.b_len,
            if b.identical {
                "identical"
            } else {
                "different"
            },
            b.common_prefix,
            b.common_suffix
        ))),
        None => {}
    }
    out
}

fn text_rows(t: &pb::TextDiff, out: &mut Vec<DiffRow>) {
    for h in &t.hunks {
        out.push(DiffRow::header(format!(
            "@@ -{},{} +{},{} @@",
            h.a_start, h.a_len, h.b_start, h.b_len
        )));
        let (mut removed, mut added): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
        for l in &h.lines {
            match l.op.as_str() {
                "remove" => removed.push(&l.text),
                "add" => added.push(&l.text),
                _ => {
                    flush(out, &mut removed, &mut added);
                    out.push(DiffRow {
                        kind: Kind::Same,
                        left: Some(l.text.clone()),
                        right: Some(l.text.clone()),
                        left_hl: None,
                        right_hl: None,
                    });
                }
            }
        }
        flush(out, &mut removed, &mut added);
    }
    if t.truncated {
        out.push(DiffRow::header(
            "… diff cut at 10 000 lines by the daemon".into(),
        ));
    }
}

fn flush(out: &mut Vec<DiffRow>, removed: &mut Vec<&str>, added: &mut Vec<&str>) {
    for k in 0..removed.len().max(added.len()) {
        let (l, r) = (removed.get(k), added.get(k));
        let (left_hl, right_hl) = match (l, r) {
            (Some(l), Some(r)) => {
                let (a, b) = changed_ranges(l, r);
                (Some(a), Some(b))
            }
            _ => (None, None),
        };
        out.push(DiffRow {
            kind: match (l, r) {
                (Some(_), Some(_)) => Kind::Changed,
                (Some(_), None) => Kind::Removed,
                _ => Kind::Added,
            },
            left: l.map(|s| s.to_string()),
            right: r.map(|s| s.to_string()),
            left_hl,
            right_hl,
        });
    }
    removed.clear();
    added.clear();
}

/// Character ranges that differ, after the common prefix and suffix.
pub fn changed_ranges(a: &str, b: &str) -> (Range<usize>, Range<usize>) {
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

    fn line(op: &str, text: &str) -> pb::DiffLine {
        pb::DiffLine {
            op: op.into(),
            text: text.into(),
        }
    }

    #[test]
    fn pairs_removed_and_added_lines() {
        let d = pb::DiffFlowsReply {
            a: 1,
            b: 2,
            side: "response".into(),
            identical: false,
            head: Some(pb::TextDiff {
                identical: false,
                added: 2,
                removed: 1,
                hunks: vec![pb::DiffHunk {
                    a_start: 1,
                    a_len: 2,
                    b_start: 1,
                    b_len: 3,
                    lines: vec![
                        line("keep", "HTTP/1.1 200 OK"),
                        line("remove", "X-User: alice"),
                        line("add", "X-User: bob"),
                        line("add", "X-New: 1"),
                    ],
                }],
                truncated: false,
            }),
            body: Some(pb::BodyDiff {
                kind: Some(pb::body_diff::Kind::Binary(pb::BinaryDiff {
                    identical: false,
                    a_len: 3,
                    b_len: 4,
                    common_prefix: 1,
                    common_suffix: 0,
                })),
                undone: vec!["gzip".into()],
                ..Default::default()
            }),
        };
        let r = rows(&d);
        let kinds: Vec<Kind> = r.iter().map(|r| r.kind).collect();
        assert_eq!(
            kinds,
            [
                Kind::Header,
                Kind::Header,
                Kind::Same,
                Kind::Changed,
                Kind::Added,
                Kind::Header
            ]
        );
        assert_eq!(r[3].left_hl, Some(8..13));
        assert_eq!(r[3].right_hl, Some(8..11));
        assert!(r[5].left.as_ref().unwrap().contains("3 vs 4 bytes"));
    }

    #[test]
    fn identical() {
        let d = pb::DiffFlowsReply {
            a: 3,
            b: 4,
            side: "request".into(),
            identical: true,
            ..Default::default()
        };
        assert_eq!(rows(&d).len(), 1);
    }
}
