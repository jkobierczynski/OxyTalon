//! Where the token is in a response: a cookie set by `Set-Cookie`, a header,
//! or the body, optionally narrowed by a regex (its first group, or the
//! whole match).

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Longest token kept, in bytes. Longer values are not tokens worth
/// analysing (and would make the bit-level tables huge).
pub const MAX_TOKEN_LEN: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// The value of the cookie `name` in a `Set-Cookie` response header.
    Cookie,
    /// The value of the response header `name`.
    Header,
    /// The response body (decoded); needs a regex.
    Body,
}

impl Location {
    pub fn parse(s: &str) -> Option<Location> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "cookie" | "set-cookie" => Location::Cookie,
            "header" => Location::Header,
            "body" => Location::Body,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Location::Cookie => "cookie",
            Location::Header => "header",
            Location::Body => "body",
        }
    }
}

/// What to extract, as configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extract {
    pub location: Location,
    /// The cookie or header name (ignored for the body).
    #[serde(default)]
    pub name: String,
    /// Narrow the value: the first capture group if it has one, else the
    /// whole match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
}

impl Extract {
    /// Check the configuration and compile the regex.
    pub fn compile(&self) -> Result<Extractor, String> {
        let name = self.name.trim().to_string();
        if self.location != Location::Body && name.is_empty() {
            return Err(format!("name the {} to read", self.location.as_str()));
        }
        let re = match self
            .regex
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
        {
            Some(r) => Some(Regex::new(r).map_err(|e| format!("regex: {e}"))?),
            None if self.location == Location::Body => {
                return Err("reading the body needs a regex".into());
            }
            None => None,
        };
        Ok(Extractor {
            location: self.location,
            name,
            re,
        })
    }

    /// A short description: `cookie session`, `body /token=(\w+)/`.
    pub fn describe(&self) -> String {
        let mut s = self.location.as_str().to_string();
        if self.location != Location::Body {
            s.push(' ');
            s.push_str(self.name.trim());
        }
        if let Some(r) = self.regex.as_deref().filter(|r| !r.trim().is_empty()) {
            s.push_str(&format!(" /{r}/"));
        }
        s
    }
}

#[derive(Debug, Clone)]
pub struct Extractor {
    location: Location,
    name: String,
    re: Option<Regex>,
}

impl Extractor {
    /// The token in a response (its head as HTTP/1.x text, and its decoded
    /// body), if found, not empty and not longer than [`MAX_TOKEN_LEN`].
    pub fn extract(&self, head: &[u8], body: &[u8]) -> Option<String> {
        let value = match self.location {
            Location::Cookie => set_cookie(head, &self.name)?,
            Location::Header => header(head, &self.name)?,
            Location::Body => String::from_utf8_lossy(body).into_owned(),
        };
        let token = match &self.re {
            Some(re) => {
                let c = re.captures(&value)?;
                c.get(1).or_else(|| c.get(0))?.as_str().to_string()
            }
            None => value,
        };
        (!token.is_empty() && token.len() <= MAX_TOKEN_LEN).then_some(token)
    }
}

/// The header lines of an HTTP/1.x head, as (name, value).
fn header_lines(head: &[u8]) -> impl Iterator<Item = (String, String)> + '_ {
    let text = String::from_utf8_lossy(head).into_owned();
    text.lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect::<Vec<_>>()
        .into_iter()
}

fn header(head: &[u8], name: &str) -> Option<String> {
    header_lines(head)
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

/// The value cookie `name` gets in a `Set-Cookie` header (the last one wins).
fn set_cookie(head: &[u8], name: &str) -> Option<String> {
    header_lines(head)
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| {
            let pair = v.split(';').next()?;
            let (n, val) = pair.split_once('=')?;
            (n.trim() == name).then(|| val.trim().trim_matches('"').to_string())
        })
        .last()
}

/// The cookie names a response sets, in order, without repeats: what a
/// person picks from.
pub fn cookie_names(head: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (k, v) in header_lines(head) {
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        if let Some((n, _)) = v.split(';').next().and_then(|p| p.split_once('=')) {
            let n = n.trim().to_string();
            if !n.is_empty() && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &[u8] = b"HTTP/1.1 302 Found\r\nSet-Cookie: theme=dark; Path=/\r\nSet-Cookie: SESSION=\"a1b2c3\"; HttpOnly; Secure\r\nLocation: /reset?token=XyZ123&u=7\r\nX-Request-Id: 42\r\n\r\n";

    fn ex(location: Location, name: &str, regex: Option<&str>) -> Extractor {
        Extract {
            location,
            name: name.into(),
            regex: regex.map(str::to_string),
        }
        .compile()
        .unwrap()
    }

    #[test]
    fn cookie_header_and_body() {
        assert_eq!(
            ex(Location::Cookie, "SESSION", None).extract(HEAD, b""),
            Some("a1b2c3".into())
        );
        assert_eq!(
            ex(Location::Cookie, "missing", None).extract(HEAD, b""),
            None
        );
        assert_eq!(
            ex(Location::Header, "location", Some(r"token=([^&]+)")).extract(HEAD, b""),
            Some("XyZ123".into())
        );
        assert_eq!(
            ex(Location::Body, "", Some(r#""csrf":"(\w+)""#))
                .extract(HEAD, br#"{"csrf":"q9w8e7","x":1}"#),
            Some("q9w8e7".into())
        );
        // No group: the whole match.
        assert_eq!(
            ex(Location::Header, "x-request-id", Some(r"\d+")).extract(HEAD, b""),
            Some("42".into())
        );
        assert_eq!(cookie_names(HEAD), ["theme", "SESSION"]);
    }

    #[test]
    fn bad_configurations_are_refused() {
        let e = |l, n: &str, r: Option<&str>| {
            Extract {
                location: l,
                name: n.into(),
                regex: r.map(str::to_string),
            }
            .compile()
            .is_err()
        };
        assert!(e(Location::Cookie, " ", None));
        assert!(e(Location::Body, "", None));
        assert!(e(Location::Header, "x", Some("(")));
        assert_eq!(Location::parse("Set-Cookie"), Some(Location::Cookie));
        assert_eq!(
            Extract {
                location: Location::Header,
                name: "Location".into(),
                regex: Some("t=(\\w+)".into())
            }
            .describe(),
            "header Location /t=(\\w+)/"
        );
    }
}
