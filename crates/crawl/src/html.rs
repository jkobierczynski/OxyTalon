//! Pull links and forms out of an HTML page. This is a tolerant scanner,
//! not a conformant parser: it finds start tags and their attributes and
//! ignores the rest, which is all a crawler needs. Values come from the
//! page, so the caller treats them as untrusted data.

/// A form found on a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// Upper-case method; `GET` when none is given.
    pub method: String,
    /// The `action`, as written (empty means the page itself).
    pub action: String,
    /// `multipart/form-data` or `text/plain` when the form sets `enctype`;
    /// otherwise empty (urlencoded).
    pub enctype: String,
    /// Fields in order: name and default value.
    pub fields: Vec<(String, String)>,
}

/// Links and forms found on a page.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Page {
    /// `href`/`src` values, as written, in order, deduplicated.
    pub links: Vec<String>,
    pub forms: Vec<Form>,
}

/// Elements whose `href` or `src` is a link to follow.
const LINK_TAGS: &[(&str, &str)] = &[
    ("a", "href"),
    ("area", "href"),
    ("iframe", "src"),
    ("frame", "src"),
];

/// Scan `html` for links and forms. `max` caps the links and forms kept, so
/// a huge or hostile page cannot blow up memory.
pub fn scan(html: &[u8], max: usize) -> Page {
    let text = String::from_utf8_lossy(html);
    let bytes = text.as_bytes();
    let mut page = Page::default();
    let mut seen_links = std::collections::HashSet::new();
    let mut i = 0;
    let mut current: Option<Form> = None;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Skip comments.
        if bytes[i..].starts_with(b"<!--") {
            i = find(bytes, b"-->", i + 4).map_or(bytes.len(), |p| p + 3);
            continue;
        }
        let Some((tag, attrs, next)) = tag_at(bytes, i) else {
            i += 1;
            continue;
        };
        i = next;
        let name = tag.trim_start_matches('/').to_ascii_lowercase();
        let closing = tag.starts_with('/');
        if let Some((_, attr)) = LINK_TAGS.iter().find(|(t, _)| *t == name) {
            if !closing
                && let Some(v) = attribute(attrs, attr)
                && !v.trim().is_empty()
                && seen_links.insert(v.clone())
                && page.links.len() < max
            {
                page.links.push(v);
            }
        } else if name == "form" && !closing {
            if let Some(f) = current.take() {
                push_form(&mut page, f, max);
            }
            let method = attribute(attrs, "method")
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| m == "POST")
                .unwrap_or_else(|| "GET".into());
            let enctype = attribute(attrs, "enctype")
                .map(|e| e.trim().to_ascii_lowercase())
                .filter(|e| e.contains("multipart") || e.contains("text/plain"))
                .map(|e| {
                    if e.contains("multipart") {
                        "multipart/form-data".into()
                    } else {
                        "text/plain".into()
                    }
                })
                .unwrap_or_default();
            current = Some(Form {
                method,
                action: attribute(attrs, "action").unwrap_or_default(),
                enctype,
                fields: Vec::new(),
            });
        } else if name == "form" && closing {
            if let Some(f) = current.take() {
                push_form(&mut page, f, max);
            }
        } else if matches!(name.as_str(), "input" | "select" | "textarea")
            && !closing
            && let Some(form) = current.as_mut()
            && let Some(field) = field(&name, attrs)
            && form.fields.len() < max
        {
            form.fields.push(field);
        }
    }
    if let Some(f) = current.take() {
        push_form(&mut page, f, max);
    }
    page
}

fn push_form(page: &mut Page, form: Form, max: usize) {
    if page.forms.len() < max {
        page.forms.push(form);
    }
}

/// One form field: its name and default value. Submit and image buttons,
/// unchecked checkboxes and radios, and nameless fields are left out.
fn field(tag: &str, attrs: &str) -> Option<(String, String)> {
    let name = attribute(attrs, "name")?;
    if name.trim().is_empty() {
        return None;
    }
    if tag == "input" {
        let ty = attribute(attrs, "type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        match ty.as_str() {
            "submit" | "button" | "image" | "reset" | "file" => return None,
            "checkbox" | "radio" if attribute(attrs, "checked").is_none() => return None,
            _ => {}
        }
    }
    let value = attribute(attrs, "value").unwrap_or_default();
    Some((name, value))
}

/// The start tag at `start` (`bytes[start] == b'<'`): its name, the raw
/// attribute text, and the index just past `>`. `None` when it is not a
/// start/end tag (`<!`, `<?`, text).
fn tag_at(bytes: &[u8], start: usize) -> Option<(String, &str, usize)> {
    let after = start + 1;
    let first = *bytes.get(after)?;
    if !(first.is_ascii_alphabetic() || first == b'/') {
        return None;
    }
    // Find the matching '>', skipping quoted attribute values.
    let mut j = after;
    let mut quote = 0u8;
    while j < bytes.len() {
        let b = bytes[j];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            break;
        }
        j += 1;
    }
    if j >= bytes.len() {
        return None;
    }
    let inner = &bytes[after..j];
    // Split the tag name from the attributes at the first whitespace.
    let name_end = inner
        .iter()
        .position(|b| b.is_ascii_whitespace() || *b == b'/')
        .unwrap_or(inner.len());
    let name = std::str::from_utf8(&inner[..name_end]).ok()?.to_string();
    let attrs = std::str::from_utf8(&inner[name_end..]).unwrap_or("");
    Some((name, attrs, j + 1))
}

/// The value of attribute `name` in a tag's attribute text, case-insensitive.
/// Handles `name="v"`, `name='v'`, `name=v` and valueless `name`.
fn attribute(attrs: &str, name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = &attrs[start..i];
        // Skip whitespace before a possible '='.
        let mut k = i;
        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if k < bytes.len() && bytes[k] == b'=' {
            k += 1;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let (value, next) = read_value(attrs, k);
            if key.eq_ignore_ascii_case(name) {
                return Some(decode_entities(value));
            }
            i = next;
        } else {
            if key.eq_ignore_ascii_case(name) {
                return Some(String::new());
            }
            i = k;
        }
    }
    None
}

/// Read an attribute value at `k`: quoted or bare. Returns the value and the
/// index after it.
fn read_value(attrs: &str, k: usize) -> (&str, usize) {
    let bytes = attrs.as_bytes();
    if k >= bytes.len() {
        return ("", k);
    }
    let q = bytes[k];
    if q == b'"' || q == b'\'' {
        let start = k + 1;
        let mut j = start;
        while j < bytes.len() && bytes[j] != q {
            j += 1;
        }
        (&attrs[start..j.min(bytes.len())], (j + 1).min(bytes.len()))
    } else {
        let start = k;
        let mut j = start;
        while j < bytes.len() && !bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        (&attrs[start..j], j)
    }
}

/// The few HTML entities a URL commonly carries.
fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_links() {
        let html = br##"
            <a href="/one">1</a>
            <a href='two?x=1&amp;y=2'>2</a>
            <A HREF=three>3</A>
            <area href="/four">
            <iframe src="//cdn/five"></iframe>
            <a href="#top">skip</a>
            <a href="/one">dup</a>
            <a>no href</a>
            <!-- <a href="/commented"> -->
        "##;
        let p = scan(html, 100);
        assert_eq!(
            p.links,
            [
                "/one",
                "two?x=1&y=2",
                "three",
                "/four",
                "//cdn/five",
                "#top"
            ]
        );
    }

    #[test]
    fn extracts_forms() {
        let html = br##"
            <form action="/login" method="POST">
              <input type="text" name="user" value="admin">
              <input type="password" name="pass">
              <input type="hidden" name="csrf" value="tok">
              <input type="checkbox" name="remember">
              <input type="checkbox" name="agree" checked>
              <select name="role"><option>a</option></select>
              <input type="submit" value="Go">
            </form>
            <form><input name="q"></form>
        "##;
        let p = scan(html, 100);
        assert_eq!(p.forms.len(), 2);
        let f = &p.forms[0];
        assert_eq!((f.method.as_str(), f.action.as_str()), ("POST", "/login"));
        assert_eq!(
            f.fields,
            [
                ("user".into(), "admin".into()),
                ("pass".into(), "".into()),
                ("csrf".into(), "tok".into()),
                ("agree".into(), "".into()),
                ("role".into(), "".into()),
            ]
        );
        assert_eq!(p.forms[1].method, "GET");
        assert_eq!(p.forms[1].fields, [("q".into(), "".into())]);
    }

    #[test]
    fn tolerates_junk() {
        let p = scan(b"<a href=\"/ok\"> < not a tag <<< <a href=/ok2 >", 100);
        assert_eq!(p.links, ["/ok", "/ok2"]);
    }
}
