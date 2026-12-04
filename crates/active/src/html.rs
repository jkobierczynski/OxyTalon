//! A small HTML context finder for the reflected-XSS rule: where a reflected
//! value lands in a response, which decides whether a payload can execute and
//! how to break out. This is a focused reconstruction of the part of ZAP's
//! `HtmlContext`/`HtmlContextAnalyser` the reflected-XSS check needs, not the
//! full analyser.

/// Where a reflected value sits in an HTML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Context {
    /// Between tags, as element text: a `<script>` payload runs.
    Text,
    /// Inside a `<script>` block.
    Script,
    /// Inside an HTML comment `<!-- ... -->`.
    Comment,
    /// Inside a tag's attribute value, with the quote used (`"`, `'` or `\0`
    /// for an unquoted value): break out with that quote then `>`.
    Attribute(char),
    /// Inside a tag but not in an attribute value (e.g. after the tag name).
    Tag,
}

/// The context of the first occurrence of `needle` (case-insensitive) in
/// `body`, or None when it is not reflected.
pub fn context_of(body: &str, needle: &str) -> Option<Context> {
    if needle.is_empty() {
        return None;
    }
    let lower_body = body.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let pos = lower_body.find(&lower_needle)?;
    Some(context_at(body, pos))
}

/// The context at byte offset `pos`.
pub fn context_at(body: &str, pos: usize) -> Context {
    let before = &body[..pos];
    let lower = before.to_ascii_lowercase();

    // Inside a comment?
    if let Some(open) = lower.rfind("<!--")
        && !lower[open..].contains("-->")
    {
        return Context::Comment;
    }

    // Inside a <script> block (open tag before, no close after it)?
    if let Some(open) = lower.rfind("<script") {
        let after_open = lower[open..].find('>').map(|i| open + i + 1);
        if let Some(body_start) = after_open
            && body_start <= pos
            && !lower[body_start..].contains("</script")
        {
            return Context::Script;
        }
    }

    // Inside a tag? The last unmatched '<' before pos with no '>' after it.
    if let Some(open) = before.rfind('<') {
        if before[open..].contains('>') {
            return Context::Text;
        }
        // Within a tag: are we inside an attribute value?
        let in_tag = &before[open..];
        if let Some(q) = last_open_quote(in_tag) {
            return Context::Attribute(q);
        }
        return Context::Tag;
    }
    Context::Text
}

/// If `s` ends inside an open quoted string, the quote character; `\0` if it
/// ends right after an unquoted `attr=` value, else None.
fn last_open_quote(s: &str) -> Option<char> {
    let mut quote: Option<char> = None;
    let mut after_eq = false;
    for c in s.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                    after_eq = false;
                }
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    after_eq = false;
                }
                '=' => after_eq = true,
                c if c.is_whitespace() => after_eq = false,
                _ => {}
            },
        }
    }
    match quote {
        Some(q) => Some(q),
        None if after_eq => Some('\0'),
        None => None,
    }
}

/// Whether a browser shown this content type parses it as markup, so a
/// reflected script runs: HTML or SVG, or no type at all without a `nosniff`.
pub fn renders_as_html(content_type: &str, nosniff: bool) -> bool {
    let mime = content_type.split(';').next().unwrap_or("").trim();
    if mime.is_empty() {
        return !nosniff;
    }
    mime.contains("html") || mime == "image/svg+xml"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contexts() {
        assert_eq!(context_of("<p>HERE</p>", "HERE"), Some(Context::Text));
        assert_eq!(
            context_of("<input value=\"HERE\">", "HERE"),
            Some(Context::Attribute('"'))
        );
        assert_eq!(
            context_of("<input value='HERE'>", "HERE"),
            Some(Context::Attribute('\''))
        );
        assert_eq!(
            context_of("<input value=HERE>", "HERE"),
            Some(Context::Attribute('\0'))
        );
        assert_eq!(
            context_of("<script>var x='HERE'</script>", "HERE"),
            Some(Context::Script)
        );
        assert_eq!(context_of("<!-- HERE -->", "HERE"), Some(Context::Comment));
        assert_eq!(context_of("<p>none</p>", "HERE"), None);
        // After a closed tag it is text again.
        assert_eq!(
            context_of("<a href=\"/x\">HERE</a>", "HERE"),
            Some(Context::Text)
        );
    }

    #[test]
    fn rendering() {
        assert!(renders_as_html("text/html; charset=utf-8", false));
        assert!(renders_as_html("", false));
        assert!(!renders_as_html("", true));
        assert!(!renders_as_html("application/json", false));
        assert!(renders_as_html("image/svg+xml", false));
    }
}
