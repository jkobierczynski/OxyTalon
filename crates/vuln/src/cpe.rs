//! CPE 2.3 names in the formatted string form
//! (`cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*`).

use std::fmt;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

/// The eleven attributes after `cpe:2.3:`, in order, unescaped except for
/// `*` (any) and `-` (not applicable), which stand alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cpe {
    parts: [String; 11],
}

const VERSION: usize = 3;

impl Cpe {
    /// An application, with any version.
    pub fn application(vendor: &str, product: &str) -> Cpe {
        let mut parts: [String; 11] = std::array::from_fn(|_| "*".to_owned());
        parts[0] = "a".to_owned();
        parts[1] = vendor.to_ascii_lowercase();
        parts[2] = product.to_ascii_lowercase();
        Cpe { parts }
    }

    pub fn parse(s: &str) -> Result<Cpe, Error> {
        let bad = || {
            Error::invalid(format!(
                "CPE {s:?}: use the 2.3 form, cpe:2.3:a:VENDOR:PRODUCT:VERSION:*:*:*:*:*:*:*"
            ))
        };
        if s.len() > 1024 {
            return Err(Error::invalid("CPE is too long"));
        }
        let rest = s.strip_prefix("cpe:2.3:").ok_or_else(bad)?;
        let mut parts = vec![String::new()];
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    let c = chars.next().ok_or_else(bad)?;
                    parts.last_mut().ok_or_else(bad)?.push(c);
                }
                ':' => parts.push(String::new()),
                c if c.is_control() || c.is_whitespace() => return Err(bad()),
                c => parts
                    .last_mut()
                    .ok_or_else(bad)?
                    .push(c.to_ascii_lowercase()),
            }
        }
        if parts.iter().any(String::is_empty) || !matches!(parts[0].as_str(), "a" | "o" | "h") {
            return Err(bad());
        }
        let parts = parts.try_into().map_err(|_| bad())?;
        Ok(Cpe { parts })
    }

    pub fn vendor(&self) -> &str {
        &self.parts[1]
    }

    pub fn product(&self) -> &str {
        &self.parts[2]
    }

    /// The version, unless it is any or none.
    pub fn version(&self) -> Option<&str> {
        Some(self.parts[VERSION].as_str()).filter(|v| !matches!(*v, "*" | "-"))
    }

    pub fn with_version(mut self, version: &str) -> Cpe {
        self.parts[VERSION] = if version.is_empty() {
            "*".to_owned()
        } else {
            version.to_ascii_lowercase()
        };
        self
    }

    /// Whether both name one product, whatever the version and edition.
    pub fn same_product(&self, other: &Cpe) -> bool {
        self.parts[..VERSION] == other.parts[..VERSION]
    }
}

impl fmt::Display for Cpe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cpe:2.3")?;
        for p in &self.parts {
            f.write_str(":")?;
            if matches!(p.as_str(), "*" | "-") {
                f.write_str(p)?;
                continue;
            }
            for c in p.chars() {
                if c.is_ascii_punctuation() && !matches!(c, '_' | '-' | '.') {
                    f.write_str("\\")?;
                }
                write!(f, "{c}")?;
            }
        }
        Ok(())
    }
}

impl From<Cpe> for String {
    fn from(c: Cpe) -> String {
        c.to_string()
    }
}

impl TryFrom<String> for Cpe {
    type Error = Error;
    fn try_from(s: String) -> Result<Cpe, Error> {
        Cpe::parse(&s)
    }
}
