//! Encoding and decoding for the places a value is injected. Self-contained so
//! the crate needs no `percent_encoding` or `url` dependency; the behaviour
//! matches what ZAP and brainproxy rely on (URLEncoder for form values, a
//! percent set for path segments, XML entities, cookie-octet escaping).

/// Percent-encode a path segment: everything but RFC 3986 unreserved
/// characters (`A-Z a-z 0-9 - . _ ~`).
pub fn path_segment_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `application/x-www-form-urlencoded` encoding, as Java's `URLEncoder`: keep
/// `A-Z a-z 0-9 * - . _`, a space becomes `+`, every other byte `%XX`.
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decode a form or query value: `%XX` to its byte, `+` to a space; lossy UTF-8.
pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match (hexval(b[i + 1]), hexval(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h << 4) | l);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode only `%XX` (path segments): `+` is kept.
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// XML text / attribute escaping (`StringEscapeUtils.escapeXml10` basics).
pub fn xml_encode(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Escape a value to live in one cookie-octet: `;`, `,`, space, quotes and
/// control bytes become `%XX`.
pub fn cookie_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            ';' | ',' | ' ' | '"' | '\\' | '%' | '\r' | '\n' => {
                out.push_str(&format!("%{:02X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// A header name of `s`: RFC 9110 token characters kept, every other byte
/// percent-encoded, so the request stays well-formed.
pub fn header_name_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A multipart file name value: quotes and line ends escaped the way browsers
/// escape them; when the original had no quotes, the value is wrapped in them.
pub fn filename_encode(s: &str, quoted: bool) -> String {
    let s = s
        .replace('\\', "\\\\")
        .replace('"', "%22")
        .replace('\r', "%0D")
        .replace('\n', "%0A");
    if quoted { s } else { format!("\"{s}\"") }
}

/// commons-text `StringEscapeUtils.unescapeHtml4` for numeric entities and the
/// basic and ISO-8859-1 named ones; other named entities are left as-is.
pub fn unescape_html4(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let decoded = rest[1..]
            .find(';')
            .filter(|&end| end > 0 && end <= 10)
            .and_then(|end| {
                let name = &rest[1..1 + end];
                let c = if let Some(num) = name.strip_prefix('#') {
                    let v = match num.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok(),
                        None => num.parse::<u32>().ok(),
                    };
                    v.and_then(char::from_u32)
                } else {
                    named_entity(name)
                };
                c.map(|c| (c, end + 2))
            });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// ISO-8859-1 entity names for U+00A0..=U+00FF, in code point order.
const ISO8859_1: [&str; 96] = [
    "nbsp", "iexcl", "cent", "pound", "curren", "yen", "brvbar", "sect", "uml", "copy", "ordf",
    "laquo", "not", "shy", "reg", "macr", "deg", "plusmn", "sup2", "sup3", "acute", "micro",
    "para", "middot", "cedil", "sup1", "ordm", "raquo", "frac14", "frac12", "frac34", "iquest",
    "Agrave", "Aacute", "Acirc", "Atilde", "Auml", "Aring", "AElig", "Ccedil", "Egrave", "Eacute",
    "Ecirc", "Euml", "Igrave", "Iacute", "Icirc", "Iuml", "ETH", "Ntilde", "Ograve", "Oacute",
    "Ocirc", "Otilde", "Ouml", "times", "Oslash", "Ugrave", "Uacute", "Ucirc", "Uuml", "Yacute",
    "THORN", "szlig", "agrave", "aacute", "acirc", "atilde", "auml", "aring", "aelig", "ccedil",
    "egrave", "eacute", "ecirc", "euml", "igrave", "iacute", "icirc", "iuml", "eth", "ntilde",
    "ograve", "oacute", "ocirc", "otilde", "ouml", "divide", "oslash", "ugrave", "uacute", "ucirc",
    "uuml", "yacute", "thorn", "yuml",
];

fn named_entity(name: &str) -> Option<char> {
    match name {
        "quot" => Some('"'),
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        _ => ISO8859_1
            .iter()
            .position(|n| *n == name)
            .and_then(|i| char::from_u32(0xa0 + i as u32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_and_path() {
        assert_eq!(form_encode("x y&z"), "x+y%26z");
        assert_eq!(form_encode("a*b-c.d_e"), "a*b-c.d_e");
        assert_eq!(path_segment_encode("a b/c"), "a%20b%2Fc");
        assert_eq!(path_segment_encode("a-b_c.d~e"), "a-b_c.d~e");
    }

    #[test]
    fn decode_round_trips() {
        assert_eq!(url_decode("x+y%26z"), "x y&z");
        assert_eq!(percent_decode("a%20b+c"), "a b+c");
    }

    #[test]
    fn escapes() {
        assert_eq!(xml_encode("<a>&'\""), "&lt;a&gt;&amp;&apos;&quot;");
        assert_eq!(cookie_encode("a b;c"), "a%20b%3Bc");
        assert_eq!(header_name_encode("X Bad:"), "X%20Bad%3A");
        assert_eq!(filename_encode("a\"b", false), "\"a%22b\"");
        assert_eq!(
            unescape_html4("root&#58;x&#x3a;0:0 &lt;b&gt; &amp;amp; &eacute; &bogus; &"),
            "root:x:0:0 <b> &amp; é &bogus; &"
        );
    }
}
