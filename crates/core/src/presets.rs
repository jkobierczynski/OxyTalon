//! Match-and-replace presets: starter rules a person adds to their list
//! (switched off) and then switches on. A preset is only a template: adding
//! one goes through the ordinary [`Engine::add_match_replace_rule`] path
//! (`AddMatchReplaceRule`, audited `match_replace.add`), so there is no write
//! path of its own.

use oxytalon_model::Error;
use oxytalon_store::{MatchKind, RuleDirection, RulePart, RuleSpec, RuleTransform};
use serde::Serialize;

use crate::Engine;

/// One preset of the catalogue.
#[derive(Clone, Debug, Serialize)]
pub struct Preset {
    /// Stable id (`[a-z0-9-]`); clients key on it.
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// The rule it adds; always `enabled: false`.
    pub rule: RuleSpec,
}

/// A mobile Safari User-Agent (iOS 17).
const MOBILE_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) \
                         AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 \
                         Mobile/15E148 Safari/604.1";

fn line_rule(
    name: &str,
    direction: RuleDirection,
    kind: MatchKind,
    pattern: &str,
    replacement: &str,
) -> RuleSpec {
    RuleSpec {
        enabled: false,
        name: name.into(),
        direction,
        part: RulePart::HeaderLine,
        header_name: None,
        match_kind: kind,
        pattern: pattern.into(),
        replacement: replacement.into(),
        filter: None,
        update_content_length: false,
        transform: None,
    }
}

/// Base64 decoded for the later stages and encoded again on the way out.
fn decode_rule(name: &str, part: RulePart, pattern: &str, group: u32) -> RuleSpec {
    RuleSpec {
        enabled: false,
        name: name.into(),
        direction: RuleDirection::Request,
        part,
        header_name: None,
        match_kind: MatchKind::Regex,
        pattern: pattern.into(),
        replacement: String::new(),
        filter: None,
        update_content_length: true,
        transform: Some(RuleTransform {
            steps: vec!["d_base64".into()],
            group,
            restore: true,
            back: Vec::new(),
        }),
    }
}

/// The catalogue, in the order clients show it.
pub fn presets() -> Vec<Preset> {
    use MatchKind::*;
    use RuleDirection::*;
    vec![
        Preset {
            id: "no-conditional-requests",
            title: "Drop conditional request headers",
            description: "Removes If-Modified-Since and If-None-Match, so the server \
                          sends a full response instead of 304 Not Modified.",
            rule: line_rule(
                "Drop If-Modified-Since / If-None-Match",
                Request,
                Regex,
                r"(?i)^if-(modified-since|none-match)\s*:.*$",
                "",
            ),
        },
        Preset {
            id: "mobile-user-agent",
            title: "Mobile User-Agent",
            description: "Replaces the User-Agent with a mobile Safari one, to reach \
                          a site's mobile pages and API.",
            rule: line_rule(
                "Mobile User-Agent",
                Request,
                Regex,
                r"(?i)^(user-agent)\s*:.*$",
                &format!("${{1}}: {MOBILE_UA}"),
            ),
        },
        Preset {
            id: "no-accept-encoding",
            title: "Remove Accept-Encoding",
            description: "Removes Accept-Encoding, so responses come back uncompressed \
                          and match-and-replace rules can read their bodies.",
            rule: line_rule(
                "Remove Accept-Encoding",
                Request,
                Regex,
                r"(?i)^accept-encoding\s*:.*$",
                "",
            ),
        },
        Preset {
            id: "x-forwarded-for-localhost",
            title: "Add X-Forwarded-For: 127.0.0.1",
            description: "Adds X-Forwarded-For: 127.0.0.1 to requests that have none \
                          (an empty pattern on a header line adds the replacement as a \
                          header), to test IP-based access controls.",
            rule: line_rule(
                "Add X-Forwarded-For: 127.0.0.1",
                Request,
                Literal,
                "",
                "X-Forwarded-For: 127.0.0.1",
            ),
        },
        Preset {
            id: "strip-csp",
            title: "Strip Content-Security-Policy",
            description: "Removes Content-Security-Policy and its report-only form from \
                          responses, so injected test scripts run in the browser.",
            rule: line_rule(
                "Strip Content-Security-Policy",
                Response,
                Regex,
                r"(?i)^content-security-policy(-report-only)?\s*:.*$",
                "",
            ),
        },
        Preset {
            id: "strip-hsts",
            title: "Strip Strict-Transport-Security",
            description: "Removes Strict-Transport-Security from responses, so the \
                          browser does not remember to force HTTPS for the host.",
            rule: line_rule(
                "Strip Strict-Transport-Security",
                Response,
                Regex,
                r"(?i)^strict-transport-security\s*:.*$",
                "",
            ),
        },
        Preset {
            id: "decode-base64-params",
            title: "Decode base64 JSON in parameters",
            description: "Query and form parameters holding base64 JSON are plain text for \
                          the other rules and in Intercept, and are encoded again before \
                          they are sent.",
            rule: decode_rule(
                "Decode base64 JSON in parameters",
                RulePart::ParamValue,
                // `{"`, `[{` and `["` in base64.
                r"^(?:eyJ|W3s|WyJ)[A-Za-z0-9+/]+={0,2}$",
                0,
            ),
        },
        Preset {
            id: "decode-base64-json-fields",
            title: "Decode base64 JSON in JSON bodies",
            description: "String fields of a request body holding base64 JSON are plain \
                          text for the other rules and in Intercept, and are encoded again \
                          before they are sent.",
            rule: decode_rule(
                "Decode base64 JSON in JSON bodies",
                RulePart::Body,
                r#""((?:eyJ|W3s|WyJ)[A-Za-z0-9+/]+={0,2})""#,
                1,
            ),
        },
    ]
}

impl Engine {
    /// The preset catalogue (a read). Each preset's rule is checked as an
    /// added rule would be, so a broken catalogue fails here, not on add.
    pub fn match_replace_presets(&self) -> Result<Vec<Preset>, Error> {
        presets()
            .into_iter()
            .map(|p| {
                let mut spec = p.rule.clone();
                spec.validate()?;
                crate::hooks::check_rule(&spec)?;
                Ok(p)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_valid_off_and_unique() {
        let all = presets();
        let mut ids: Vec<_> = all.iter().map(|p| p.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), all.len());
        for p in all {
            assert!(!p.rule.enabled, "{}", p.id);
            assert!(
                p.id.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            );
            let mut spec = p.rule.clone();
            spec.validate().unwrap();
            crate::hooks::check_rule(&spec).unwrap();
        }
    }
}
