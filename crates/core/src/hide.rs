//! Hides credentials in what leaves the project: exports, copied commands
//! and what the command line prints of flows. A credential is found in three
//! ways: it is one of the project's stored secrets, a name says so (a
//! header, a parameter, a JSON key), or it looks like one
//! ([`oxytalon_scan::redact`]).
//!
//! This guards against an accident, not against somebody who hides a
//! credential on purpose: one the project does not store, that stands under
//! an ordinary name and looks like ordinary text, is not found.

use std::cell::Cell;
use std::ops::Range;
use std::sync::OnceLock;

use oxytalon_model::Error;
use oxytalon_scan::redact::secret_ranges;
use oxytalon_store::FlowSummary;
use regex::bytes::{Captures, Regex};
use serde_json::Value;

use crate::secrets::SecretFinder;
use crate::{Engine, FlowDetail, MessageDetail, Part};

/// What stands in the place of a credential starts with this.
const MARK: &str = "[redacted,";

/// Ends of names whose values are credentials: `password`, `X-Auth-Token`,
/// `client_secret`.
const NAMES: &str = r"(?:passw(?:or)?d|passwort|pwd|passphrase|secret|token|[cx]srf|(?:api|private|access)[_-]?key|session[_-]?id|sessid|credentials?|jwt|assertion|signature|samlresponse|code_verifier)";

struct Rules {
    /// Rules whose one group is the value.
    values: Vec<Regex>,
    /// `Authorization` and `Proxy-Authorization`; the scheme is kept.
    auth: Vec<Regex>,
    /// Group 1: `Set-` or nothing. Group 2: the cookies; names are kept.
    cookie: Regex,
    /// `Bearer eyJ...` anywhere, when what follows is not a word.
    scheme: Regex,
}

fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(|| {
        let re = |s: String| Regex::new(&format!("(?i-u){s}")).expect("a valid rule");
        Rules {
            values: [
                // A query or a form, and one encoded inside a parameter.
                format!(r#"(?:^|[?&])[^=&\s"'<>]*(?:{NAMES}|\bsid|\bpass)(?:\]|%5D)?=([^&\s"'<>]+)"#),
                format!(r#"{NAMES}(?:\]|%5D)?(?:%3D)([^&\s"'<>%]+)"#),
                format!(r#"{NAMES}\s*=\s*["']?([^&\s;"'<>(){{}}]{{4,}})"#),
                // JSON, also inside a JSON string, and script objects.
                format!(r#""[^"\s]*(?:{NAMES}|\bsid|\bpass)"\s*:\s*"((?:[^"\\]|\\.)+)""#),
                format!(r#"{NAMES}\\+"\s*:\s*\\+"([^"\\]+)"#),
                format!(r#"{NAMES}["']?\s*:\s*'([^'\n]+)'"#),
                format!(r#"{NAMES}\s*:\s*"((?:[^"\\\n]|\\.)+)""#),
                // XML, multipart and HTML forms.
                format!(r"{NAMES}(?:\s[^<>]*)?>([^<\s][^<]*)</"),
                format!(
                    r#"name="[^"\r\n]*(?:{NAMES}|\bsid|\bpass)\]?"[^\r\n]*(?:\r?\n[^\r\n]+)*\r?\n\r?\n([^\r\n]+)"#
                ),
                format!(r#"name=["'][^"'<>]*{NAMES}\]?["'][^<>]*\svalue=["']([^"'<>]+)"#),
                format!(r#"\svalue=["']([^"'<>]+)["'][^<>]*\sname=["'][^"'<>]*{NAMES}\]?["']"#),
                // A header, or a line of a note.
                format!(r"(?m)^[ \t>*-]*[\w-]*{NAMES}[\w-]*:[ \t]*([^\s][^\r\n]*)"),
                format!(r#"\b[\w-]*{NAMES}:[ \t]*([^\s,;'"&(){{}}]{{4,}})"#),
                // curl -u name:password
                r#"\s(?:-u|--user)[ \t]+["']?[^\s"':]+:([^\s"']+)"#.into(),
            ]
            .into_iter()
            .map(re)
            .collect(),
            auth: [
                // A header with its folded lines: a digest has quotes in it.
                r"(?m)^(?:proxy-)?authorization:[ \t]*([^\r\n]+(?:\r?\n[ \t][^\r\n]+)*)",
                r#"\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?([^'"\r\n]+)"#,
            ]
            .map(|s| re(s.into()))
            .into(),
            cookie: re(r#"\b(set-)?cookie2?["']?\s*:\s*["']?([^'"\r\n]+(?:\r?\n[ \t][^'"\r\n]+)*)"#.into()),
            scheme: re(r"\b(?:basic|bearer|negotiate|apikey)[ +]([a-z0-9+/=._~-]{8,})".into()),
        }
    })
}

/// Whether a value says nothing worth hiding: a switch, a small number, or a
/// mark that is there already.
fn plain(v: &[u8]) -> bool {
    // A rule may have ended before the comma.
    v.starts_with(MARK.trim_end_matches(',').as_bytes())
        || v.len() <= 3 && v.iter().all(u8::is_ascii_digit)
        || [&b"true"[..], b"false", b"null", b"undefined"]
            .iter()
            .any(|w| v.eq_ignore_ascii_case(w))
}

/// Whether what follows `Bearer` is a credential and not the next word of a
/// sentence.
fn coded(v: &[u8]) -> bool {
    let has = |f: fn(&u8) -> bool| v[1..].iter().any(f);
    has(u8::is_ascii_digit) || has(|b| *b == b'=') || has(u8::is_ascii_uppercase)
}

/// Where a name says that the value is a credential.
fn named_ranges(bytes: &[u8]) -> Vec<Range<usize>> {
    let r = rules();
    let group = |c: &Captures<'_>, n| c.get(n).map(|m| m.range());
    let mut out: Vec<Range<usize>> = r
        .values
        .iter()
        .flat_map(|re| {
            re.captures_iter(bytes)
                .filter_map(|c| group(&c, 1))
                .collect::<Vec<_>>()
        })
        .collect();
    for c in r.auth.iter().flat_map(|re| re.captures_iter(bytes)) {
        let v = group(&c, 1).unwrap_or_default();
        if plain(&bytes[v.clone()]) {
            continue;
        }
        let kept = match bytes[v.clone()].iter().position(|b| *b == b' ') {
            Some(i) => v.start + i + 1,
            None => v.start,
        };
        out.push(kept..v.end);
    }
    for c in r.cookie.captures_iter(bytes) {
        let all = group(&c, 2).unwrap_or_default();
        let mut at = all.start;
        for (i, part) in bytes[all].split(|b| *b == b';').enumerate() {
            // Of a Set-Cookie, the rest are attributes.
            if (i == 0 || c.get(1).is_none())
                && let Some(eq) = part.iter().position(|b| *b == b'=')
            {
                let end = part.trim_ascii_end().len();
                if eq + 1 < end {
                    out.push(at + eq + 1..at + end);
                }
            }
            at += part.len() + 1;
        }
    }
    out.extend(
        r.scheme
            .captures_iter(bytes)
            .filter_map(|c| group(&c, 1))
            .filter(|v| coded(&bytes[v.clone()])),
    );
    out.retain(|v| !plain(&bytes[v.clone()]));
    out
}

/// The values a request names as credentials, for looking them up elsewhere.
pub(crate) fn named_values(request: &[u8]) -> Vec<String> {
    named_ranges(request)
        .into_iter()
        .filter_map(|r| std::str::from_utf8(&request[r]).ok())
        // A placeholder is filled in when the macro runs.
        .filter(|v| !v.contains("{{"))
        .flat_map(|v| [v.to_string(), oxytalon_active::encode::url_decode(v)])
        .collect()
}

/// Whether a cookie or a variable is worth hiding wherever it stands. Many
/// hold a name, an address or a language, which would leave holes in a
/// report.
pub(crate) fn like_credential(name: &str, value: &str) -> bool {
    let named = !named_ranges(format!("{name}: a value").as_bytes()).is_empty();
    let has = |f: fn(char) -> bool| value.contains(f);
    let upper = has(|c| c.is_ascii_uppercase());
    let address = has(|c| matches!(c, '/' | '@' | ' ')) || (value.contains('.') && !upper);
    named || !address && (has(|c| c.is_ascii_digit()) || upper && has(|c| c.is_ascii_lowercase()))
}

fn mark(len: usize) -> String {
    format!("{MARK} {len} chars]")
}

/// Hides credentials, and counts them. Made for one reply.
pub(crate) struct Hider {
    stored: SecretFinder,
    hidden: Cell<u64>,
}

impl Engine {
    pub(crate) fn hider(&self) -> Hider {
        Hider {
            stored: self.secret_finder(),
            hidden: Cell::new(0),
        }
    }

    /// [`Engine::get_flow_view`] with credentials hidden. A body in a
    /// content coding is given decoded, since nothing can be found in it
    /// otherwise.
    pub fn get_flow_hidden(
        &self,
        id: i64,
        max_bytes: usize,
        offset: u64,
        decoded: bool,
    ) -> Result<(FlowDetail, Hidden), Error> {
        let h = self.hider();
        let mut d = self.flow_view(id, max_bytes, offset, decoded, Some(&h))?;
        let f = &mut d.flow;
        for s in [&mut f.target, &mut f.path] {
            h.string(s);
        }
        for s in [&mut f.error].into_iter().flatten() {
            h.string(s);
        }
        for e in &mut f.hooks {
            h.value_of(e)?;
        }
        if let Some(s) = &mut d.source {
            h.value_of(s)?;
        }
        Ok((d, h.said()))
    }

    /// Hide credentials in listed flows.
    pub fn hide_in_flows(&self, flows: &mut [FlowSummary]) -> Hidden {
        let h = self.hider();
        for f in flows {
            h.flow(f);
        }
        h.said()
    }
}

/// What was hidden, for people.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Hidden {
    pub credentials: u64,
    /// What a person has to know about it; empty when there is nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Hider {
    /// Where credentials stand, in order and without overlaps.
    pub(crate) fn ranges(&self, bytes: &[u8]) -> Vec<Range<usize>> {
        let mut all = named_ranges(bytes);
        all.extend(secret_ranges(bytes));
        all.retain(|r| !plain(&bytes[r.clone()]));
        all.extend(self.stored.ranges(bytes));
        merged(all)
    }

    fn replace(&self, bytes: &[u8], ranges: &[Range<usize>]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        for r in ranges {
            out.extend_from_slice(&bytes[at..r.start]);
            out.extend_from_slice(mark(r.len()).as_bytes());
            at = r.end;
        }
        out.extend_from_slice(&bytes[at..]);
        self.hidden.set(self.hidden.get() + ranges.len() as u64);
        out
    }

    pub(crate) fn bytes(&self, bytes: &[u8]) -> Vec<u8> {
        self.replace(bytes, &self.ranges(bytes))
    }

    pub(crate) fn text(&self, s: &str) -> String {
        // A credential may end inside a character of a text that is no
        // UTF-8, never of one that is.
        String::from_utf8_lossy(&self.bytes(s.as_bytes())).into_owned()
    }

    pub(crate) fn string(&self, s: &mut String) {
        if !s.is_empty() {
            *s = self.text(s);
        }
    }

    /// Only what the project stores: for a text whose other credentials are
    /// hidden already and whose form must not be broken.
    pub(crate) fn stored_only(&self, s: &str) -> String {
        let bytes = s.as_bytes();
        String::from_utf8_lossy(&self.replace(bytes, &merged(self.stored.ranges(bytes))))
            .into_owned()
    }

    /// The value of the header or parameter `name`.
    pub(crate) fn value(&self, name: &str, value: &str) -> String {
        let head = format!("{name}: ");
        let all = self.text(&format!("{head}{value}"));
        match all.strip_prefix(&head) {
            Some(v) => v.to_string(),
            None => self.whole(value),
        }
    }

    /// Whether what stands under this name is a credential.
    pub(crate) fn names(&self, name: &str) -> bool {
        like_credential(name, "")
    }

    /// `name=value` or `name: value` that is known to be a credential: the
    /// name stays.
    pub(crate) fn pair(&self, s: &str) -> String {
        let shown = self.text(s);
        if shown != s {
            return shown;
        }
        match s.find(['=', ':']) {
            Some(i) => format!("{}{}", &s[..=i], self.whole(s[i + 1..].trim())),
            None => self.whole(s),
        }
    }

    /// A text that is known to be a credential.
    pub(crate) fn whole(&self, s: &str) -> String {
        if s.is_empty() || plain(s.as_bytes()) {
            return s.to_string();
        }
        self.hidden.set(self.hidden.get() + 1);
        mark(s.chars().count())
    }

    /// Every text of a JSON value, a key naming what stands under it.
    pub(crate) fn json(&self, v: &mut Value) {
        match v {
            Value::String(s) => self.string(s),
            Value::Array(list) => list.iter_mut().for_each(|v| self.json(v)),
            Value::Object(map) => {
                for (k, v) in map {
                    match v {
                        Value::String(s) if !s.is_empty() => *s = self.value(k, s),
                        v => self.json(v),
                    }
                }
            }
            _ => {}
        }
    }

    /// [`Hider::json`] for anything that reads and writes as JSON.
    pub(crate) fn value_of<T>(&self, t: &mut T) -> Result<(), Error>
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let bad = |e: serde_json::Error| Error::internal(e.to_string());
        let mut v = serde_json::to_value(&*t).map_err(bad)?;
        self.json(&mut v);
        *t = serde_json::from_value(v).map_err(bad)?;
        Ok(())
    }

    /// `from..to` of `bytes` with its credentials hidden, also one that
    /// begins before it or ends after it.
    pub(crate) fn part(&self, bytes: &[u8], from: usize, to: usize) -> Vec<u8> {
        /// How far around it is looked for one.
        const AROUND: usize = 8 << 10;
        let start = from.saturating_sub(AROUND);
        let end = to.saturating_add(AROUND).min(bytes.len());
        let window = &bytes[start..end];
        let cut: Vec<Range<usize>> = self
            .ranges(window)
            .into_iter()
            .map(|r| r.start.max(from - start)..r.end.min(to - start))
            .filter(|r| r.start < r.end)
            .map(|r| r.start - (from - start)..r.end - (from - start))
            .collect();
        self.replace(&bytes[from..to], &cut)
    }

    pub(crate) fn flow(&self, f: &mut FlowSummary) {
        self.string(&mut f.path);
        self.string(&mut f.target);
        for s in [
            &mut f.error,
            &mut f.title,
            &mut f.location,
            &mut f.comment,
            &mut f.sent_by,
            &mut f.page,
            &mut f.test,
            &mut f.sort_key,
        ]
        .into_iter()
        .flatten()
        {
            self.string(s);
        }
        for (name, v) in &mut f.headers {
            let name = name.split_once(':').map_or(name.as_str(), |(_, n)| n);
            *v = self.value(name, v);
        }
    }

    /// A message's body with its credentials hidden; `None` when it has none
    /// and can stay as it is. In a content coding they are looked for in the
    /// decoded body, and that is given then.
    pub(crate) fn body(
        &self,
        head: &[u8],
        body: &[u8],
        cut: bool,
        engine: &Engine,
    ) -> Option<Vec<u8>> {
        let d = oxytalon_http::decode_message(head, body, cut, &engine.decode_limits());
        let info = d.info();
        if !info.remaining.is_empty() {
            let left = format!(
                "[left out: {} bytes in the coding {}, in which credentials cannot be found]",
                body.len(),
                info.remaining.join(", ")
            );
            return Some(left.into_bytes());
        }
        let ranges = self.ranges(&d.body);
        (!ranges.is_empty()).then(|| self.replace(&d.body, &ranges))
    }

    /// How many were hidden, and what cannot be promised.
    pub(crate) fn said(&self) -> Hidden {
        let mut notes = Vec::new();
        if !self.stored.complete {
            notes.push(
                "stored secrets cannot be read now, so only what looks like a credential or is named as one is hidden"
                    .into(),
            );
        }
        Hidden {
            credentials: self.hidden.get(),
            notes,
        }
    }
}

fn merged(mut all: Vec<Range<usize>>) -> Vec<Range<usize>> {
    all.retain(|r| r.start < r.end);
    all.sort_by_key(|r| (r.start, r.end));
    let mut out: Vec<Range<usize>> = Vec::with_capacity(all.len());
    for r in all {
        match out.last_mut() {
            Some(last) if r.start < last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// A message of a flow detail, cut out of what was hidden in the whole.
pub(crate) fn hide_message(
    h: &Hider,
    engine: &Engine,
    raw: (&[u8], &[u8]),
    m: &mut MessageDetail,
    offset: u64,
    max: usize,
) {
    let (head, body) = raw;
    m.head = Part::slice(&h.bytes(head), offset, max);
    if let Some(body) = h.body(head, body, m.body_capture_truncated, engine) {
        m.body = Part::slice(&body, offset, max);
        if m.decoded_body.is_some() {
            m.decoded_body = Some(m.body.clone());
        }
    }
    m.trailers = h.bytes(&m.trailers);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hider() -> Hider {
        Hider {
            stored: SecretFinder::new(vec!["blue horse/7".into()], true),
            hidden: Cell::new(0),
        }
    }

    #[test]
    fn a_stored_key_is_found_with_either_line_ending() {
        let lf = "-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n-----END PRIVATE KEY-----\n";
        let crlf = lf.replace('\n', "\r\n");
        for stored in [lf, &crlf] {
            let finder = SecretFinder::new(vec![stored.into()], true);
            for sent in [lf, &crlf] {
                let json = serde_json::Value::from(sent).to_string();
                let url = oxytalon_active::encode::form_encode(sent);
                let b64 = {
                    use base64::Engine as _;
                    base64::engine::general_purpose::STANDARD.encode(sent)
                };
                for text in [sent, &json, &url, &b64] {
                    assert_eq!(finder.ranges(text.as_bytes()).len(), 1, "{text}");
                }
            }
        }
    }

    /// Every way a name or a form gives a credential away; each holds `S3`.
    #[test]
    fn a_named_credential_is_hidden_wherever_it_stands() {
        let h = hider();
        for text in [
            "GET /a?access_token=S3cret&b=1 HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /cb?next=%2Fa%3Ftoken%3DS3cret&b=1 HTTP/1.1\r\n\r\n",
            "authorization: Bearer S3cret\r\n",
            "Authorization: Digest username=\"a\", response=\"S3cret\"\r\nHost: a\r\n",
            "Authorization: Basic a\r\n S3cret\r\nHost: a\r\n",
            "X-Api-Key: S3 cret\r\n",
            "X-Auth-Token:S3cret",
            "Cookie: a=S3cret; theme=S3",
            "Set-Cookie: sid=S3; Path=/; HttpOnly",
            "user=bob&password=S3&x=1",
            "user%5Bpassword%5D=S3cret",
            r#"{"user":"bob","password":"S3 \" S3","n":1}"#,
            r#"{"Authorization": "Bearer S3cret"}"#,
            r#"{"a":"{\"client_secret\":\"S3cret\"}"}"#,
            "cfg = { apiKey: 'S3cret', b: 1 }",
            "<a:Password Type=\"t\">S3cret</a:Password>",
            "--x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nS3cret\r\n--x--",
            "<input type=hidden name=\"csrf_token\" value=\"S3cret\">",
            "<input value='S3cret' type=hidden name='csrf_token'>",
            "curl -H 'Authorization: Bearer S3cret' -b 'x' https://a.test",
            "curl -H \"Cookie: a=S3cret\" https://a.test",
            "curl https://a.test -u bob:S3cret",
            "I logged in with\npassword: S3cret\nand it worked",
            "it takes Bearer S3cretAbc1 too",
            "https://bob:S3cret@a.test/",
        ] {
            let shown = h.text(text);
            assert!(!shown.contains("S3"), "{text:?} gives {shown:?}");
            assert!(shown.contains(MARK), "{shown}");
            assert_eq!(h.text(&shown), shown, "once is enough");
        }
    }

    #[test]
    fn ordinary_text_stays_as_it_is() {
        let h = hider();
        for text in [
            "GET /a?b=1&page=2 HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n",
            "Access-Control-Allow-Credentials: true\r\n",
            "The server takes basic authentication and a bearer token.",
            r#"{"user":"bob","token":null,"has_password":true}"#,
            "Set-Cookie: a=; Path=/",
        ] {
            assert_eq!(h.text(text), text);
        }
        assert_eq!(h.said().credentials, 0);
        let set = h.text("Set-Cookie: a=12345; Path=/app; SameSite=Lax");
        assert_eq!(
            set,
            "Set-Cookie: a=[redacted, 5 chars]; Path=/app; SameSite=Lax"
        );
    }

    #[test]
    fn a_stored_secret_is_hidden_in_every_way_it_is_written() {
        let h = hider();
        for text in [
            "x blue horse/7 y",
            "?q=blue+horse%2F7",
            "?q=blue%20horse%2F7",
            "Ymx1ZSBob3JzZS83",
        ] {
            assert!(h.text(text).contains(MARK), "{text}");
        }
        assert_eq!(h.text("a blue horse"), "a blue horse");
        // In bytes that are no text, the rest keeps its value.
        let odd = [&b"\xff\x00"[..], b"blue horse/7", b"\xfe"].concat();
        let shown = h.bytes(&odd);
        assert_eq!(
            shown,
            [&b"\xff\x00"[..], b"[redacted, 12 chars]", b"\xfe"].concat()
        );
    }

    #[test]
    fn a_part_shows_nothing_of_a_credential_that_reaches_into_it() {
        let h = hider();
        let text = b"token=abcdefghijklmnop&x=1";
        for (from, to, shows) in [
            (10, 14, false),
            (0, 8, false),
            (12, 26, false),
            (22, 26, true),
        ] {
            let part = String::from_utf8(h.part(text, from, to)).unwrap();
            assert_eq!(part.contains(MARK), !shows, "{part}");
            assert!(!part.contains("cd") && !part.contains("op"), "{part}");
        }
    }

    #[test]
    fn json_keys_name_what_is_under_them() {
        let h = hider();
        let mut v = serde_json::json!({"password": "a b&c", "n": [1, "x"], "o": {"api_key": "k1"}});
        h.json(&mut v);
        let s = v.to_string();
        assert!(!s.contains("a b") && !s.contains("k1"), "{s}");
        assert_eq!(v["n"], serde_json::json!([1, "x"]));
    }

    #[test]
    fn a_value_that_is_only_a_name_or_an_address_leaves_no_holes() {
        for (name, value) in [
            ("lang", "english"),
            ("host", "app1.acme.test"),
            ("next", "/a/B7"),
        ] {
            assert!(!like_credential(name, value), "{name}");
        }
        for (name, value) in [
            ("id", "a81bc81b"),
            ("x", "aGVsbG8gdGhlcmU"),
            ("csrf", "word"),
        ] {
            assert!(like_credential(name, value), "{name}");
        }
    }
}
