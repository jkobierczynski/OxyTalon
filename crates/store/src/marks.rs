//! What the History list shows besides the request line: a flow's
//! highlight colour and comment (set by the user), its page title (taken
//! from an HTML response when the flow is stored) and a few response
//! headers (read from the stored head when a page is listed).

use oxytalon_model::Error;
use rusqlite::params_from_iter;

use oxytalon_model::Origin;

use crate::{ORGANIZER_HIGHLIGHTS, Store, append_audit_tx, db_err, organizer_highlight};

pub(crate) const MIGRATION: &str = r#"
ALTER TABLE flows ADD COLUMN title TEXT;
ALTER TABLE flows ADD COLUMN highlight TEXT;
ALTER TABLE flows ADD COLUMN comment TEXT;
CREATE INDEX flows_highlight ON flows (highlight) WHERE highlight IS NOT NULL;
"#;

/// Longest comment, in bytes.
pub const COMMENT_MAX: usize = 4096;
/// Most flows per mark call.
pub const MARK_MAX: usize = 10_000;
/// Longest stored title, in characters.
const TITLE_MAX: usize = 200;
/// Where a title is looked for: the start of the page.
const TITLE_SCAN: usize = 128 * 1024;

/// A flow highlight: one of the Organizer's colours
/// ([`ORGANIZER_HIGHLIGHTS`]) or `#rrggbb`, lower case; `None` for empty or
/// `none`.
pub fn flow_highlight(h: &str) -> Result<Option<String>, Error> {
    let h = h.trim().to_ascii_lowercase();
    let hex = h.len() == 7 && h.starts_with('#') && h[1..].bytes().all(|b| b.is_ascii_hexdigit());
    if hex {
        return Ok(Some(h));
    }
    organizer_highlight(&h).map_err(|_| {
        Error::invalid(format!(
            "unknown highlight {h:?}; one of {}, #rrggbb (or none)",
            ORGANIZER_HIGHLIGHTS.join(", ")
        ))
    })
}

/// A change to flows' marks. `None` leaves a field as it is; an empty
/// string (or `none` for the highlight) clears it.
#[derive(Debug, Clone, Default)]
pub struct FlowMark {
    pub highlight: Option<String>,
    pub comment: Option<String>,
}

impl Store {
    /// Highlight a just-recorded flow with the colour of the browser
    /// container that sent it (PwnFox), unless it has a highlight already.
    /// Derived from the traffic, like the flow itself: not audited.
    pub fn set_container_highlight(&mut self, id: i64, color: &str) -> Result<bool, Error> {
        let Some(color) = flow_highlight(color)? else {
            return Ok(false);
        };
        let n = self
            .conn
            .execute(
                "UPDATE flows SET highlight = ?2 WHERE id = ?1 AND highlight IS NULL",
                rusqlite::params![id, color],
            )
            .map_err(db_err)?;
        Ok(n > 0)
    }

    /// Set or clear the automatic colour a workflow's `color` step gives a
    /// flow (`flows.auto_highlight`, as the Highlighter's; a person's own
    /// highlight still wins when drawn). Derived from a run, not audited:
    /// the run's own audit entry lists the colours. `None` or `none`
    /// clears it. Returns whether the flow exists.
    pub fn set_auto_highlight(&mut self, id: i64, color: Option<&str>) -> Result<bool, Error> {
        let color = match color {
            Some(c) => flow_highlight(c)?,
            None => None,
        };
        let n = self
            .conn
            .execute(
                "UPDATE flows SET auto_highlight = ?2 WHERE id = ?1",
                rusqlite::params![id, color],
            )
            .map_err(db_err)?;
        Ok(n > 0)
    }

    /// Set or clear the highlight and comment of `ids`, audited. Returns
    /// how many flows exist among them.
    pub fn mark_flows(
        &mut self,
        actor: &Origin,
        ids: &[i64],
        m: &FlowMark,
    ) -> Result<usize, Error> {
        if ids.is_empty() {
            return Err(Error::invalid("no flows given"));
        }
        if ids.len() > MARK_MAX {
            return Err(Error::invalid(format!("at most {MARK_MAX} flows per call")));
        }
        if m.highlight.is_none() && m.comment.is_none() {
            return Err(Error::invalid("give a highlight, a comment or both"));
        }
        let highlight = m.highlight.as_deref().map(flow_highlight).transpose()?;
        let comment = match m.comment.as_deref().map(str::trim) {
            None => None,
            Some("") => Some(None),
            Some(c) if c.len() > COMMENT_MAX => {
                return Err(Error::invalid(format!(
                    "a comment is at most {COMMENT_MAX} bytes"
                )));
            }
            Some(c) => Some(Some(c.to_string())),
        };
        let tx = self.conn.transaction().map_err(db_err)?;
        let mut n = 0;
        for chunk in ids.chunks(500) {
            let marks = chunk.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            let mut sets = Vec::new();
            let mut values: Vec<rusqlite::types::Value> = Vec::new();
            if let Some(h) = &highlight {
                sets.push("highlight = ?");
                values.push(h.clone().into());
            }
            if let Some(c) = &comment {
                sets.push("comment = ?");
                values.push(c.clone().into());
            }
            values.extend(chunk.iter().map(|id| (*id).into()));
            n += tx
                .execute(
                    &format!("UPDATE flows SET {} WHERE id IN ({marks})", sets.join(", ")),
                    params_from_iter(values),
                )
                .map_err(db_err)?;
        }
        let mut args = serde_json::json!({ "flows": ids.len(), "marked": n });
        if ids.len() <= 20 {
            args["ids"] = serde_json::json!(ids);
        }
        if let Some(h) = &highlight {
            args["highlight"] = serde_json::json!(h);
        }
        if let Some(c) = &comment {
            let c = c
                .as_deref()
                .map(|c| c.chars().take(200).collect::<String>());
            args["comment"] = serde_json::json!(c);
        }
        append_audit_tx(&tx, actor, "flows.mark", &args, "ok")?;
        tx.commit().map_err(db_err)?;
        Ok(n)
    }
}

/// Most header columns per listing.
pub const MAX_HEADER_COLUMNS: usize = 8;

/// Header names to list: `Name` or `resp:Name` for a response header,
/// `req:Name` for a request header. Returns (as asked, request side,
/// header name).
pub fn check_header_names(names: &[String]) -> Result<Vec<(String, bool, String)>, Error> {
    if names.len() > MAX_HEADER_COLUMNS {
        return Err(Error::invalid(format!(
            "at most {MAX_HEADER_COLUMNS} header columns"
        )));
    }
    names
        .iter()
        .map(|n| {
            let (request, name) = match n.split_once(':') {
                Some((side, name)) if side.eq_ignore_ascii_case("req") => (true, name),
                Some((side, name)) if side.eq_ignore_ascii_case("resp") => (false, name),
                None => (false, n.as_str()),
                Some(_) => {
                    return Err(Error::invalid(format!(
                        "header {n:?}: give NAME, req:NAME or resp:NAME"
                    )));
                }
            };
            let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
            if name.is_empty() || name.len() > 100 || !name.bytes().all(token) {
                return Err(Error::invalid(format!("header {n:?}: not a header name")));
            }
            Ok((n.clone(), request, name.to_string()))
        })
        .collect()
}

/// The values of header `name` in a head, joined with `, `.
pub(crate) fn header_values(head: &[u8], name: &str) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    for line in head.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        // HTTP/2 heads carry pseudo-headers (`:path: /`); skip their colon.
        let from = usize::from(line.starts_with(b":"));
        let Some(colon) = line[from..]
            .iter()
            .position(|b| *b == b':')
            .map(|c| c + from)
        else {
            continue;
        };
        if line[..colon].eq_ignore_ascii_case(name.as_bytes()) {
            out.push(String::from_utf8_lossy(line[colon + 1..].trim_ascii()).into_owned());
        }
    }
    (!out.is_empty()).then(|| out.join(", "))
}

/// The `<title>` of an HTML page, whitespace collapsed and the common
/// entities decoded.
pub(crate) fn html_title(content_type: Option<&str>, text: &str) -> Option<String> {
    if !matches!(content_type, Some("text/html" | "application/xhtml+xml")) {
        return None;
    }
    let mut end = text.len().min(TITLE_SCAN);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let page = &text[..end];
    let lower = page.to_ascii_lowercase();
    let mut from = 0;
    // `<title>` or `<title lang=..>`, not `<titles>`.
    let open = loop {
        let at = from + lower[from..].find("<title")?;
        match lower.as_bytes().get(at + 6) {
            Some(b'>' | b' ' | b'\t' | b'\r' | b'\n') => break at,
            _ => from = at + 6,
        }
    };
    let start = open + lower[open..].find('>')? + 1;
    let close = start + lower[start..].find("</title")?;
    let raw = page[start..close]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let t = raw
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&");
    let t = t.trim();
    (!t.is_empty()).then(|| t.chars().take(TITLE_MAX).collect())
}

/// Response headers a listing shows: `Server`, `Location`, and the names
/// of the cookies `Set-Cookie` sets.
pub(crate) fn listed_headers(head: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    let mut server = None;
    let mut location = None;
    let mut cookies: Vec<String> = Vec::new();
    for line in head.split(|b| *b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let (name, value) = (&line[..colon], line[colon + 1..].trim_ascii());
        let text = || String::from_utf8_lossy(value).into_owned();
        if name.eq_ignore_ascii_case(b"server") {
            server.get_or_insert_with(text);
        } else if name.eq_ignore_ascii_case(b"location") {
            location.get_or_insert_with(text);
        } else if name.eq_ignore_ascii_case(b"set-cookie") {
            let pair = value.split(|b| *b == b';').next().unwrap_or(value);
            let name = pair
                .split(|b| *b == b'=')
                .next()
                .unwrap_or(pair)
                .trim_ascii();
            if !name.is_empty() {
                cookies.push(String::from_utf8_lossy(name).into_owned());
            }
        }
    }
    let cookies = (!cookies.is_empty()).then(|| cookies.join(", "));
    (server, location, cookies)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Page, Query};
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Scheme};

    fn flow(resp_head: &str, body: &str) -> NewFlow {
        NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Http,
            host: "lab.test".into(),
            port: 80,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "POST".into(),
            target: "/login?next=/".into(),
            request: CapturedMessage {
                head: b"POST /login?next=/ HTTP/1.1\r\nHost: lab.test\r\n\
                    Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                    .to_vec(),
                body: b"user=a".to_vec(),
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: Some(CapturedMessage {
                head: resp_head.as_bytes().to_vec(),
                body: body.as_bytes().to_vec(),
                body_truncated: false,
                trailers: Vec::new(),
            }),
            status: Some(200),
            started_ms: 1,
            ttfb_ms: Some(2),
            duration_ms: Some(3),
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: vec![],
        }
    }

    fn listed(s: &Store, q: &str) -> Vec<crate::FlowSummary> {
        let page = Page {
            after: None,
            limit: 100,
            oldest_first: true,
        };
        s.flow_reader()
            .unwrap()
            .query(&Query::parse(q).unwrap(), page)
            .unwrap()
    }

    #[test]
    fn a_container_colour_never_replaces_a_highlight() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let a = s
            .insert_flow(&flow("HTTP/1.1 200 OK\r\n\r\n", ""))
            .unwrap()
            .0;
        let b = s
            .insert_flow(&flow("HTTP/1.1 200 OK\r\n\r\n", ""))
            .unwrap()
            .0;
        s.mark_flows(
            &me,
            &[b],
            &FlowMark {
                highlight: Some("red".into()),
                comment: None,
            },
        )
        .unwrap();
        assert!(s.set_container_highlight(a, "Blue").unwrap());
        assert!(!s.set_container_highlight(b, "blue").unwrap());
        assert!(s.set_container_highlight(a, "no-such-colour").is_err());
        let rows = listed(&s, "");
        assert_eq!(rows[0].highlight.as_deref(), Some("blue"));
        assert_eq!(rows[1].highlight.as_deref(), Some("red"));
    }

    #[test]
    fn listings_carry_marks_titles_and_headers() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::create(dir.path()).unwrap();
        let me = Origin::User("t".into());
        let html = s
            .insert_flow(&flow(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Server: lab\r\nSet-Cookie: sid=1; Path=/\r\n\r\n",
                "<html><title>Lab &amp; login</title></html>",
            ))
            .unwrap()
            .0;
        let json = s
            .insert_flow(&flow(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                r#"{"title":"<title>no</title>"}"#,
            ))
            .unwrap()
            .0;
        let rows = listed(&s, "");
        let (a, b) = (&rows[0], &rows[1]);
        assert_eq!(a.title.as_deref(), Some("Lab & login"));
        assert_eq!(a.server.as_deref(), Some("lab"));
        assert_eq!(a.set_cookies.as_deref(), Some("sid"));
        assert_eq!(a.component.as_deref(), Some("proxy"));
        assert_eq!(
            a.request_content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        assert_eq!((a.request_body_len, a.ttfb_ms, a.tls), (6, Some(2), false));
        assert_eq!((b.title.as_deref(), b.server.as_deref()), (None, None));
        let page = Page {
            after: None,
            limit: 10,
            oldest_first: true,
        };
        let names = [
            "Server".to_string(),
            "req:content-type".to_string(),
            "X-None".to_string(),
        ];
        let reader = s.flow_reader().unwrap();
        let mut rows = reader.query(&Query::parse("").unwrap(), page).unwrap();
        reader.fill_headers(&mut rows, &names).unwrap();
        assert_eq!(
            rows[0].headers.get("Server").map(String::as_str),
            Some("lab")
        );
        assert_eq!(
            rows[0].headers.get("req:content-type").map(String::as_str),
            Some("application/x-www-form-urlencoded")
        );
        assert!(!rows[0].headers.contains_key("X-None"));
        assert!(!rows[1].headers.contains_key("Server"));

        let both = FlowMark {
            highlight: Some("Red".into()),
            comment: Some(" check the CSRF token ".into()),
        };
        assert_eq!(s.mark_flows(&me, &[html, json, 999], &both).unwrap(), 2);
        // Only the comment changes; the highlight stays.
        let clear = FlowMark {
            comment: Some(String::new()),
            ..Default::default()
        };
        assert_eq!(s.mark_flows(&me, &[json], &clear).unwrap(), 1);
        let rows = listed(&s, "");
        assert_eq!(rows[0].highlight.as_deref(), Some("red"));
        assert_eq!(rows[0].comment.as_deref(), Some("check the CSRF token"));
        assert_eq!(
            (rows[1].highlight.as_deref(), rows[1].comment.as_deref()),
            (Some("red"), None)
        );

        let ids = |s: &Store, q: &str| listed(s, q).iter().map(|f| f.id).collect::<Vec<_>>();
        assert_eq!(ids(&s, "highlight:RED"), [html, json]);
        assert_eq!(ids(&s, "comment~csrf"), [html]);
        assert_eq!(ids(&s, r#"title~"login""#), [html]);
        s.mark_flows(
            &me,
            &[html],
            &FlowMark {
                highlight: Some("none".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(ids(&s, "highlight:*"), [json]);

        assert!(s.mark_flows(&me, &[], &both).is_err());
        assert!(s.mark_flows(&me, &[html], &FlowMark::default()).is_err());
        let bad = FlowMark {
            highlight: Some("mauve".into()),
            ..Default::default()
        };
        assert!(s.mark_flows(&me, &[html], &bad).is_err());
        let long = FlowMark {
            comment: Some("x".repeat(COMMENT_MAX + 1)),
            ..Default::default()
        };
        assert!(s.mark_flows(&me, &[html], &long).is_err());
    }

    #[test]
    fn titles_come_from_html_only() {
        let page = "<html><head>\n<TITLE lang=en>\n  Sign in &amp; go\n</TITLE></head>";
        assert_eq!(
            html_title(Some("text/html"), page).as_deref(),
            Some("Sign in & go")
        );
        assert_eq!(html_title(Some("application/json"), page), None);
        assert_eq!(html_title(Some("text/html"), "<titles>x</titles>"), None);
        assert_eq!(html_title(Some("text/html"), "<title></title>"), None);
        assert_eq!(html_title(Some("text/html"), "<title>open"), None);
        let long = format!("<title>{}</title>", "é".repeat(500));
        assert_eq!(
            html_title(Some("text/html"), &long)
                .unwrap()
                .chars()
                .count(),
            TITLE_MAX
        );
    }

    #[test]
    fn listed_headers_read_the_response_head() {
        let head = b"HTTP/1.1 302 Found\r\nServer: nginx\r\nLocation: /login\r\n\
            Set-Cookie: sid=1; HttpOnly\r\nset-cookie: csrf=2\r\n\r\nServer: body";
        assert_eq!(
            listed_headers(head),
            (
                Some("nginx".into()),
                Some("/login".into()),
                Some("sid, csrf".into())
            )
        );
        assert_eq!(
            listed_headers(b"HTTP/1.1 200 OK\r\n\r\n"),
            (None, None, None)
        );
    }

    #[test]
    fn header_columns_read_either_head() {
        let head = b"GET / HTTP/1.1\r\nX-A: 1\r\nx-a: 2\r\nHost: h\r\n\r\nX-A: body";
        assert_eq!(header_values(head, "x-a").as_deref(), Some("1, 2"));
        assert_eq!(header_values(head, "X-B"), None);
        assert_eq!(
            header_values(b":path: /a\r\nx: y\r\n\r\n", "x").as_deref(),
            Some("y")
        );
        let ok =
            check_header_names(&["Server".into(), "req:Authorization".into(), "RESP:X".into()])
                .unwrap();
        assert_eq!(
            ok.iter()
                .map(|(_, r, n)| (*r, n.as_str()))
                .collect::<Vec<_>>(),
            [(false, "Server"), (true, "Authorization"), (false, "X")]
        );
        assert!(check_header_names(&["a b".into()]).is_err());
        assert!(check_header_names(&["body:x".into()]).is_err());
        assert!(check_header_names(&["req:".into()]).is_err());
        assert!(check_header_names(&vec!["x".to_string(); 9]).is_err());
    }

    #[test]
    fn highlights_are_named_or_hex() {
        assert_eq!(flow_highlight(" Red ").unwrap().as_deref(), Some("red"));
        assert_eq!(flow_highlight("grey").unwrap().as_deref(), Some("gray"));
        assert_eq!(
            flow_highlight("#A0b1C2").unwrap().as_deref(),
            Some("#a0b1c2")
        );
        assert_eq!(flow_highlight("none").unwrap(), None);
        assert_eq!(flow_highlight("").unwrap(), None);
        assert!(flow_highlight("#12345").is_err());
        assert!(flow_highlight("mauve").is_err());
    }
}
