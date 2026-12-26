//! The code at a place in a recorded script or page: what a linked browser
//! names when it says which code sent a request ([`RequestSource`]).
//!
//! A read: nothing is sent, stored or audited. Addresses, lines and columns
//! are the page's word, so they are only looked up among recorded flows and
//! never fetched. It is a way to look at traffic, so it does not need the JS
//! Miner module.

use std::ops::Range;

use oxytalon_codec::beautify::{MAX_INPUT, beautify_at, looks_minified};
use oxytalon_http::DecodeLimits;
use oxytalon_model::{Error, ErrorCode, RequestSource};
use oxytalon_store::FlowReader;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Engine;
use crate::jsminer::asset_url;

/// Lines returned by default and at most.
const LINES: usize = 40;
const MAX_LINES: usize = 1000;
/// Longest line returned whole, in bytes; of a longer one the part around
/// the place is shown.
const MAX_LINE: usize = 1000;
/// Flows with the same path that are compared with the address.
const CANDIDATES: usize = 100;

/// `GetRequestCode`: the code of one call that led to a request.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RequestCodeReq {
    /// The request.
    pub flow: i64,
    /// Instead of a request: a lead of the live DOM
    /// ([`crate::dom_leads`]).
    pub lead: i64,
    /// The call in its stack, 0 the newest. Without a stack (a request the
    /// HTML itself asked for) 0 is the line of the page.
    pub frame: usize,
    /// Lines to return, the place in the middle (0: 40, at most 1000).
    pub lines: usize,
    /// The script as it was served, also when it is minified.
    pub as_served: bool,
}

/// A place in a file, as a browser gives it: from 1, 0 when not known.
struct Place<'a> {
    function: &'a str,
    url: &'a str,
    line: u32,
    column: u32,
}

fn place_of(s: &RequestSource, frame: usize) -> Result<Place<'_>, Error> {
    if s.stack.is_empty() && frame == 0 {
        return Ok(Place {
            function: "",
            url: &s.url,
            line: s.line,
            column: 0,
        });
    }
    let f = s.stack.get(frame).ok_or_else(|| {
        Error::invalid(format!(
            "the request has {} calls in its stack; there is no call {frame}",
            s.stack.len()
        ))
    })?;
    Ok(Place {
        function: &f.function,
        url: &f.url,
        line: f.line,
        column: f.column,
    })
}

/// The recorded file a place is in, and its text.
struct File {
    flow: i64,
    text: String,
    html: bool,
    incomplete: bool,
}

impl Engine {
    /// `GetRequestCode`: the code around one call of a request's stack, from
    /// the script or page recorded nearest before the request. A minified
    /// script is laid out in lines and the place found again in it.
    pub fn request_code_json(&self, r: RequestCodeReq) -> Result<Value, Error> {
        match (r.flow, r.lead) {
            (_, 0) => self.flow_code(r),
            (0, _) => self.lead_code(r),
            _ => Err(Error::invalid("name a flow or a lead, not both")),
        }
    }

    fn lead_code(&self, r: RequestCodeReq) -> Result<Value, Error> {
        let l = self.dom_lead(r.lead)?;
        // Only frames: a lead has no line of its own.
        let source = RequestSource {
            stack: l.lead.stack,
            ..Default::default()
        };
        let place = place_of(&source, r.frame)?;
        let out = place_json(json!({ "lead": r.lead }), &place, r.frame);
        if source.stack.is_empty() {
            return missing(out, "the browser did not say which code did this");
        }
        self.code_at(out, &place, l.last_ms, &r)
    }

    fn flow_code(&self, r: RequestCodeReq) -> Result<Value, Error> {
        let reader = self.reader();
        let request = reader.flow(r.flow)?;
        let source = reader.flow_source(r.flow)?.ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!(
                    "flow {} has no source: only requests of a linked managed browser have one",
                    r.flow
                ),
            )
        })?;
        let place = place_of(&source, r.frame)?;
        drop(reader);
        let out = place_json(json!({ "flow": r.flow }), &place, r.frame);
        if source.stack.is_empty() && place.url.is_empty() {
            return missing(
                out,
                "the browser sent this itself: nothing in a page asked for it",
            );
        }
        self.code_at(out, &place, request.started_ms, &r)
    }

    /// The code at a place, from the file recorded nearest before `at_ms`.
    fn code_at(
        &self,
        mut out: Value,
        place: &Place<'_>,
        at_ms: i64,
        r: &RequestCodeReq,
    ) -> Result<Value, Error> {
        let url = place.url.split('#').next().unwrap_or_default();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return missing(
                out,
                "this code has no web address: the page made it while running, or the browser \
                 brought it",
            );
        }
        if place.line == 0 {
            return missing(out, "the browser gave no line");
        }
        let reader = self.reader();
        let Some(file) = recorded_file(&reader, &self.decode_limits(), at_ms, url)? else {
            return missing(
                out,
                "no answer with this address was recorded (the browser may have had it in its \
                 cache, or it is out of scope)",
            );
        };
        drop(reader);
        out["code_flow"] = json!(file.flow);
        let mut notes: Vec<String> = Vec::new();
        if file.incomplete {
            notes.push("the recorded file is incomplete: its end is missing".into());
        }
        let Some(at) = offset_of(&file.text, place.line, place.column, !file.html) else {
            notes.push(format!(
                "the recorded file has no line {}: the server may have sent another version",
                place.line
            ));
            out["notes"] = json!(notes);
            return Ok(out);
        };
        // The script the place is in; on a page, the inline one.
        let script = if file.html {
            oxytalon_jsminer::html::inline_scripts(&file.text)
                .into_iter()
                .map(|(start, s)| start..start + s.len())
                .find(|r| r.contains(&at))
        } else {
            Some(0..file.text.len())
        };
        let laid_out = script
            .filter(|_| !r.as_served)
            .map(|s| (s.start, &file.text.as_bytes()[s]))
            .filter(|(_, s)| s.len() <= MAX_INPUT && looks_minified(s))
            .map(|(start, s)| {
                let (b, at) = beautify_at(s, at - start);
                (String::from_utf8_lossy(&b.bytes).into_owned(), at)
            });
        let beautified = laid_out.is_some();
        let (text, at) = laid_out.unwrap_or((file.text, at));
        let lines = match r.lines {
            0 => LINES,
            n => n.min(MAX_LINES),
        };
        let w = window(&text, at, lines);
        out["found"] = json!(true);
        out["beautified"] = json!(beautified);
        out["inline"] = json!(file.html);
        out["text"] = json!(w.text);
        out["from_line"] = json!(w.from);
        out["total_lines"] = json!(w.total);
        out["mark"] = json!({
            "line": w.line,
            "start": w.mark.start,
            "end": w.mark.end,
            "at": w.at,
        });
        out["notes"] = json!(notes);
        Ok(out)
    }
}

/// What every answer says of the place asked for.
fn place_json(mut of: Value, place: &Place<'_>, frame: usize) -> Value {
    of["frame"] = json!(frame);
    of["function"] = json!(place.function);
    of["url"] = json!(place.url);
    of["line"] = json!(place.line);
    of["column"] = json!(place.column);
    of["found"] = json!(false);
    of["notes"] = json!([]);
    of
}

fn missing(mut out: Value, why: &str) -> Result<Value, Error> {
    out["notes"] = json!([why]);
    Ok(out)
}

/// The answer with this address the browser had at `at_ms`:
/// of those recorded, the one asked for last before it.
fn recorded_file(
    reader: &FlowReader,
    limits: &DecodeLimits,
    at_ms: i64,
    url: &str,
) -> Result<Option<File>, Error> {
    let Some((host, path)) = host_and_path(url) else {
        return Ok(None);
    };
    for id in reader.answers_near(host, path, at_ms, CANDIDATES)? {
        let flow = reader.flow(id)?;
        let asked = asset_url(flow.scheme, &flow.host, flow.port, &flow.target);
        if asked.split('#').next() != Some(url) {
            continue;
        }
        // What the browser got, after any change by a rule.
        let Some(resp) = flow.response.as_ref() else {
            continue;
        };
        let raw = reader.body(resp.body_hash.as_deref())?;
        let d = oxytalon_http::decode_message(&resp.head, &raw, resp.body_truncated, limits);
        if !d.remaining.is_empty() {
            continue;
        }
        let ct = oxytalon_store::content_type(&resp.head)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let text = String::from_utf8_lossy(&d.body);
        return Ok(Some(File {
            flow: id,
            html: ct.contains("html"),
            text: text.strip_prefix('\u{feff}').unwrap_or(&text).to_string(),
            incomplete: resp.body_truncated || d.limited,
        }));
    }
    Ok(None)
}

/// `app.test` and `/a.js` of `https://app.test:8443/a.js?v=1`.
fn host_and_path(url: &str) -> Option<(&str, &str)> {
    let rest = url.split_once("://")?.1;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => authority.split(':').next()?,
    };
    (!host.is_empty()).then(|| (host, oxytalon_store::path_of(url)))
}

/// The byte a line and column (from 1; column 0: the line's start) stand for.
/// Columns count UTF-16 units, as browsers do; one past the line's end is its
/// end. In a script two more characters end a line.
fn offset_of(text: &str, line: u32, column: u32, script: bool) -> Option<usize> {
    let ends = |c: char| match c {
        '\n' | '\r' => true,
        '\u{2028}' | '\u{2029}' => script,
        _ => false,
    };
    let (mut at, mut left) = (0, line.checked_sub(1)?);
    while left > 0 {
        let (i, c) = text[at..].char_indices().find(|(_, c)| ends(*c))?;
        at += i + c.len_utf8();
        if c == '\r' && text[at..].starts_with('\n') {
            at += 1;
        }
        left -= 1;
    }
    let mut units = column.saturating_sub(1) as usize;
    for (i, c) in text[at..].char_indices() {
        if units == 0 || ends(c) {
            return Some(at + i);
        }
        units = units.saturating_sub(c.len_utf16());
    }
    Some(text.len())
}

/// Some lines with a place in them.
struct Window {
    text: String,
    /// The first line's number, and how many the text has.
    from: usize,
    total: usize,
    /// The place's line: its number, its bytes in `text`, and the place.
    line: usize,
    mark: Range<usize>,
    at: usize,
}

/// `lines` lines of `text` with byte `at` in the middle one.
fn window(text: &str, at: usize, lines: usize) -> Window {
    let line = text.as_bytes()[..at]
        .iter()
        .filter(|b| **b == b'\n')
        .count();
    let first = line.saturating_sub(lines / 2);
    let mut w = Window {
        text: String::new(),
        from: first + 1,
        total: 0,
        line: line + 1,
        mark: 0..0,
        at: 0,
    };
    let mut start = 0;
    for (n, l) in text.split_inclusive('\n').enumerate() {
        w.total += 1;
        if (first..first + lines).contains(&n) {
            let body = l.trim_end_matches(['\n', '\r']);
            let place = (n == line).then(|| (at - start).min(body.len()));
            let from = w.text.len();
            let shown = push_line(&mut w.text, body, place);
            if n == line {
                w.mark = from..w.text.len();
                w.at = shown;
            }
            w.text.push('\n');
        }
        start += l.len();
    }
    // The place is past the last line end.
    if line == w.total {
        w.mark = w.text.len()..w.text.len();
        w.at = w.text.len();
    }
    w
}

/// Append a line, of a very long one the part around `place`. Returns where
/// the place is in `out`.
fn push_line(out: &mut String, line: &str, place: Option<usize>) -> usize {
    let place = place.unwrap_or(0);
    if line.len() <= MAX_LINE {
        out.push_str(line);
        return out.len() - line.len() + place;
    }
    let from = line.floor_char_boundary(place.saturating_sub(MAX_LINE / 2));
    let to = line.floor_char_boundary(from + MAX_LINE);
    if from > 0 {
        out.push('…');
    }
    let at = out.len() + place - from;
    out.push_str(&line[from..to]);
    if to < line.len() {
        out.push('…');
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_and_column_are_a_byte() {
        let t = "ab\r\ncd\ré€𝄞x\nlast";
        let rest = |l, c| offset_of(t, l, c, true).map(|o| &t[o..]);
        assert_eq!(rest(1, 1), Some(t));
        assert_eq!(rest(2, 2), Some("d\ré€𝄞x\nlast"));
        // é and € are one unit each, the clef two.
        assert_eq!(rest(3, 5), Some("x\nlast"));
        assert_eq!(rest(3, 99), Some("\nlast"));
        assert_eq!(rest(4, 0), Some("last"));
        assert_eq!(rest(4, 99), Some(""));
        assert_eq!((rest(5, 1), rest(0, 1)), (None, None));
        let sep = "a\u{2028}b";
        assert_eq!(offset_of(sep, 2, 1, true), Some(4));
        assert_eq!(offset_of(sep, 2, 1, false), None);
    }

    #[test]
    fn the_place_is_in_the_middle_and_long_lines_are_cut_around_it() {
        let t: String = (1..=100).map(|n| format!("line {n}\n")).collect();
        let w = window(&t, t.find("50").unwrap(), 5);
        assert_eq!((w.from, w.line, w.total), (48, 50, 100));
        assert_eq!(w.text.lines().count(), 5);
        assert_eq!(&w.text[w.mark.clone()], "line 50");
        assert!(w.text[w.at..].starts_with("50\n"));
        let w = window(&t, t.len(), 5);
        assert_eq!((w.line, w.mark.clone()), (101, w.text.len()..w.text.len()));

        let long = format!("a\n{}HERE{}\nb", "é".repeat(5000), "z".repeat(5000));
        let w = window(&long, long.find("HERE").unwrap(), 3);
        assert!(w.text.len() < MAX_LINE + 20, "{}", w.text.len());
        assert!(w.text[w.at..].starts_with("HERE"));
        assert!(w.text[w.mark.clone()].starts_with('…') && w.text[w.mark].ends_with('…'));
        assert!(w.text.starts_with("a\n") && w.text.ends_with("\nb\n"));
        let w = window("", 0, 3);
        assert_eq!((w.text.as_str(), w.at), ("", 0));
    }

    #[test]
    fn addresses_give_a_host_and_path() {
        for (url, want) in [
            ("https://a.test:8443/x/a.js?v=1", ("a.test", "/x/a.js")),
            ("http://[::1]:80/a.js", ("::1", "/a.js")),
            ("http://a.test?x", ("a.test", "/")),
        ] {
            assert_eq!(host_and_path(url), Some(want));
        }
        assert_eq!(host_and_path("https:///a"), None);
    }
}
