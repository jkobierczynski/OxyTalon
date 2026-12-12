//! Transform tags for the message editors' **Tags** menu and the Transform
//! view's tag list (window-free). The catalogue is `oxytalon-transform`'s
//! own table, the same one the daemon expands with; expansion itself always
//! happens in the daemon (`ExpandTransform`, or a send with `transform`).

use oxytalon_transform::{Category, Form, TAGS, TagInfo};

/// What goes before and after the selection to wrap it in `t`. Required
/// arguments are written as their names, to be replaced by the person
/// (`<@hmac_sha256(key)>`); optional ones are left out. A tag that takes no
/// content (`<@uuid/>`) is all `before`, with an empty `after`.
pub fn parts(t: &TagInfo) -> (Vec<u8>, Vec<u8>) {
    let args: Vec<&str> = t
        .args
        .iter()
        .filter(|a| a.required)
        .map(|a| a.name)
        .collect();
    let args = if args.is_empty() {
        String::new()
    } else {
        format!("({})", args.join(","))
    };
    match t.form {
        Form::Wrap => (
            format!("<@{}{args}>", t.name).into_bytes(),
            format!("</@{}>", t.name).into_bytes(),
        ),
        Form::Empty => (format!("<@{}{args}/>", t.name).into_bytes(), Vec::new()),
    }
}

/// The tags by category, in the catalogue's order.
pub fn by_category() -> Vec<(&'static str, Vec<&'static TagInfo>)> {
    Category::ALL
        .iter()
        .map(|c| (c.name(), TAGS.iter().filter(|t| t.category == *c).collect()))
        .filter(|(_, v): &(_, Vec<_>)| !v.is_empty())
        .collect()
}

/// Hover text for a tag: its summary and example.
pub fn hover(t: &TagInfo) -> String {
    format!("{}\n\n{}\n→ {}", t.summary, t.example, t.example_output)
}

/// Whether a tag matches a filter (name or summary, case-insensitive).
pub fn matches(name: &str, summary: &str, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    f.is_empty()
        || name.to_ascii_lowercase().contains(&f)
        || summary.to_ascii_lowercase().contains(&f)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(name: &str) -> &'static TagInfo {
        oxytalon_transform::info(name).unwrap()
    }

    #[test]
    fn wrapping_tags_open_and_close() {
        assert_eq!(
            parts(tag("base64")),
            (b"<@base64>".to_vec(), b"</@base64>".to_vec())
        );
    }

    #[test]
    fn required_arguments_are_named_and_optional_ones_left_out() {
        let t = TAGS
            .iter()
            .find(|t| t.form == Form::Wrap && t.args.iter().any(|a| a.required))
            .unwrap();
        let (before, after) = parts(t);
        let names: Vec<&str> = t
            .args
            .iter()
            .filter(|a| a.required)
            .map(|a| a.name)
            .collect();
        assert_eq!(
            String::from_utf8(before).unwrap(),
            format!("<@{}({})>", t.name, names.join(","))
        );
        assert_eq!(after, format!("</@{}>", t.name).into_bytes());
    }

    #[test]
    fn empty_tags_are_inserted_whole() {
        let t = TAGS
            .iter()
            .find(|t| t.form == Form::Empty && t.args.is_empty())
            .unwrap();
        let (before, after) = parts(t);
        assert_eq!(before, format!("<@{}/>", t.name).into_bytes());
        assert!(after.is_empty());
    }

    #[test]
    fn every_tag_is_in_one_category_and_wrapping_it_checks() {
        let all: usize = by_category().iter().map(|(_, v)| v.len()).sum();
        assert_eq!(all, TAGS.len());
        // What the menu inserts parses: wrapped around text, with any
        // required argument names replaced by a plain value.
        for t in TAGS.iter() {
            let (mut before, after) = parts(t);
            for a in t.args.iter().filter(|a| a.required) {
                let s = String::from_utf8(before).unwrap().replace(a.name, "1");
                before = s.into_bytes();
            }
            let mut text = before;
            if t.form == Form::Wrap {
                text.extend_from_slice(b"x");
            }
            text.extend_from_slice(&after);
            oxytalon_transform::check(&text, &Default::default())
                .unwrap_or_else(|e| panic!("{}: {e}: {}", t.name, String::from_utf8_lossy(&text)));
        }
    }

    #[test]
    fn the_filter_looks_at_names_and_summaries() {
        assert!(matches("base64", "Base64 (standard)", "B64") || matches("base64", "", "base"));
        assert!(matches("d_url", "URL-decode", "decode"));
        assert!(!matches("hex", "Hex", "gzip"));
        assert!(matches("hex", "Hex", "  "));
    }
}
