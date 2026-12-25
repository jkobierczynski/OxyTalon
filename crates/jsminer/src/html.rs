//! The inline scripts of an HTML page.

/// Script types that hold JavaScript.
const JS_TYPES: &[&str] = &[
    "",
    "text/javascript",
    "application/javascript",
    "module",
    "text/ecmascript",
    "application/ecmascript",
    "text/babel",
    "text/jsx",
];

/// Whether a `<script>` element's `type` says JavaScript.
pub fn is_js_type(ty: &str) -> bool {
    let ty = ty.split(';').next().unwrap_or("").trim();
    JS_TYPES.contains(&ty.to_ascii_lowercase().as_str())
}

/// The bodies of the page's `<script>` elements that have no `src` and hold
/// JavaScript, each with its byte offset in the page.
pub fn inline_scripts(html: &str) -> Vec<(usize, &str)> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(p) = lower[pos..].find("<script") {
        let open = pos + p;
        let after = open + "<script".len();
        // `<scripts>` or `<script-x>` are other elements.
        if !lower[after..].starts_with(|c: char| c == '>' || c.is_ascii_whitespace() || c == '/') {
            pos = after;
            continue;
        }
        let Some(gt) = lower[after..].find('>') else {
            break;
        };
        let attrs = &lower[after..after + gt];
        let body_start = after + gt + 1;
        let Some(end) = lower[body_start..].find("</script") else {
            break;
        };
        let body_end = body_start + end;
        pos = body_end + "</script".len();
        if has_attr(attrs, "src") {
            continue;
        }
        let ty = attr_value(attrs, "type").unwrap_or_default();
        if !is_js_type(&ty) {
            continue;
        }
        let body = &html[body_start..body_end];
        if !body.trim().is_empty() {
            out.push((body_start, body));
        }
    }
    out
}

fn has_attr(attrs: &str, name: &str) -> bool {
    attr_value(attrs, name).is_some()
}

/// The value of an attribute in a lower-cased attribute list.
fn attr_value(attrs: &str, name: &str) -> Option<String> {
    let b = attrs.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'/' {
            i += 1;
        }
        let key = &attrs[start..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vs = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                value = attrs[vs..i].to_string();
                i += 1;
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = attrs[vs..i].to_string();
            }
        }
        if key == name {
            return Some(value);
        }
        if i == start {
            i += 1;
        }
    }
    None
}
