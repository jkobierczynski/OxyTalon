//! A small `robots.txt` reader: the rules for our user-agent (or `*`), and
//! the `Sitemap:` lines. Path matching follows the de-facto rules: longest
//! match wins, `Allow` beats `Disallow` on a tie, `*` is a wildcard and `$`
//! anchors the end.

/// The rules from one `robots.txt`, for one user-agent.
#[derive(Debug, Default, Clone)]
pub struct Robots {
    rules: Vec<Rule>,
    /// `Sitemap:` URLs, as written.
    pub sitemaps: Vec<String>,
}

#[derive(Debug, Clone)]
struct Rule {
    allow: bool,
    pattern: String,
}

impl Robots {
    /// Parse `robots.txt` for `agent` (matched case-insensitively against
    /// each `User-agent` group, falling back to `*`). `Sitemap:` lines apply
    /// to every agent.
    pub fn parse(text: &str, agent: &str) -> Robots {
        let agent = agent.to_ascii_lowercase();
        let mut sitemaps = Vec::new();
        // Collect rules per group; a group's agents are the `User-agent`
        // lines directly above its first rule.
        let mut groups: Vec<(Vec<String>, Vec<Rule>)> = Vec::new();
        let mut pending_agents: Vec<String> = Vec::new();
        let mut cur: Option<usize> = None;
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            let field = field.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            match field.as_str() {
                "user-agent" => {
                    // A user-agent line after a rule starts a new group.
                    if cur.is_some() {
                        cur = None;
                        pending_agents.clear();
                    }
                    pending_agents.push(value.to_ascii_lowercase());
                }
                "allow" | "disallow" => {
                    if cur.is_none() {
                        groups.push((std::mem::take(&mut pending_agents), Vec::new()));
                        cur = Some(groups.len() - 1);
                    }
                    // An empty Disallow allows everything: no rule.
                    if !(field == "disallow" && value.is_empty())
                        && let Some(idx) = cur
                    {
                        groups[idx].1.push(Rule {
                            allow: field == "allow",
                            pattern: value,
                        });
                    }
                }
                "sitemap" if !value.is_empty() => sitemaps.push(value),
                _ => {}
            }
        }
        // Prefer the group naming our agent exactly; else `*`; else nothing.
        let pick = |want: &dyn Fn(&str) -> bool| {
            groups
                .iter()
                .find(|(agents, _)| agents.iter().any(|a| want(a)))
                .map(|(_, rules)| rules.clone())
        };
        let rules = pick(&|a: &str| a == agent)
            .or_else(|| pick(&|a: &str| a != "*" && agent.contains(a)))
            .or_else(|| pick(&|a: &str| a == "*"))
            .unwrap_or_default();
        Robots { rules, sitemaps }
    }

    /// Whether `path` (with query, as sent) may be fetched. The longest
    /// matching pattern wins; `Allow` wins a tie; no match allows.
    pub fn allows(&self, path: &str) -> bool {
        let mut best: Option<(&Rule, usize)> = None;
        for rule in &self.rules {
            if let Some(len) = pattern_match(&rule.pattern, path) {
                let better = match best {
                    None => true,
                    Some((b, blen)) => len > blen || (len == blen && rule.allow && !b.allow),
                };
                if better {
                    best = Some((rule, len));
                }
            }
        }
        best.map(|(r, _)| r.allow).unwrap_or(true)
    }
}

/// If `pattern` matches a prefix of `path`, the length of the pattern that
/// matched (its specificity), else `None`. Supports `*` and a trailing `$`.
fn pattern_match(pattern: &str, path: &str) -> Option<usize> {
    let (pattern, anchored) = match pattern.strip_suffix('$') {
        Some(p) => (p, true),
        None => (pattern, false),
    };
    let specificity = pattern.len();
    let segments: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0;
    for (i, seg) in segments.iter().enumerate() {
        if seg.is_empty() {
            continue;
        }
        if i == 0 {
            // The first segment must match at the start.
            if !path[pos..].starts_with(seg) {
                return None;
            }
            pos += seg.len();
        } else {
            let at = path[pos..].find(seg)?;
            pos += at + seg.len();
        }
    }
    if anchored && pos != path.len() {
        return None;
    }
    Some(specificity)
}

/// The `<loc>` URLs in a `sitemap.xml` (or sitemap index). A tolerant scan,
/// not an XML parser.
pub fn sitemap_locs(xml: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<loc>") {
        rest = &rest[start + 5..];
        if let Some(end) = rest.find("</loc>") {
            let loc = rest[..end].trim();
            if !loc.is_empty() {
                out.push(decode(loc));
                if out.len() >= max {
                    break;
                }
            }
            rest = &rest[end + 6..];
        } else {
            break;
        }
    }
    out
}

fn decode(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_right_group_and_matches() {
        let txt = "\
User-agent: *\nDisallow: /private\nAllow: /private/public\n\n\
User-agent: oxytalon\nDisallow: /secret\nSitemap: https://h/sitemap.xml\n";
        let r = Robots::parse(txt, "oxytalon");
        assert!(r.allows("/anything"));
        assert!(!r.allows("/secret/x"));
        // Our group has no /private rule, so it is allowed for us.
        assert!(r.allows("/private/x"));
        assert_eq!(r.sitemaps, ["https://h/sitemap.xml"]);

        let star = Robots::parse(txt, "googlebot");
        assert!(!star.allows("/private/x"));
        assert!(
            star.allows("/private/public/page"),
            "Allow beats Disallow by length"
        );
    }

    #[test]
    fn wildcards_and_anchors() {
        let r = Robots::parse(
            "User-agent: *\nDisallow: /*.php$\nDisallow: /tmp/*/old\n",
            "x",
        );
        assert!(!r.allows("/a/b.php"));
        assert!(r.allows("/a/b.php?x=1"), "$ anchors the end");
        assert!(!r.allows("/tmp/1/old"));
        assert!(r.allows("/tmp/1/new"));
    }

    #[test]
    fn reads_sitemap_locs() {
        let xml = "<urlset><url><loc>https://h/a?x=1&amp;y=2</loc></url><url><loc>https://h/b</loc></url></urlset>";
        assert_eq!(
            sitemap_locs(xml, 10),
            ["https://h/a?x=1&y=2", "https://h/b"]
        );
    }
}
