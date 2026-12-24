//! Package names: the ecosystem, its rules for writing a name, and package
//! URLs (`pkg:npm/%40babel/core@7.0.0`).

use std::fmt;

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

/// Longest name or package URL read.
const MAX_NAME: usize = 512;

/// Where a package comes from. It decides how names are written and how
/// versions are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Npm,
    PyPi,
    Packagist,
    Maven,
    RubyGems,
    NuGet,
    Go,
    /// Server products (Apache, nginx, PHP, ...), named as Bitnami's
    /// vulnerability records name them.
    Bitnami,
}

impl Ecosystem {
    pub const ALL: [Ecosystem; 8] = [
        Ecosystem::Npm,
        Ecosystem::PyPi,
        Ecosystem::Packagist,
        Ecosystem::Maven,
        Ecosystem::RubyGems,
        Ecosystem::NuGet,
        Ecosystem::Go,
        Ecosystem::Bitnami,
    ];

    /// The name OSV uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPi => "PyPI",
            Ecosystem::Packagist => "Packagist",
            Ecosystem::Maven => "Maven",
            Ecosystem::RubyGems => "RubyGems",
            Ecosystem::NuGet => "NuGet",
            Ecosystem::Go => "Go",
            Ecosystem::Bitnami => "Bitnami",
        }
    }

    /// The type in a package URL.
    pub fn purl_type(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPi => "pypi",
            Ecosystem::Packagist => "composer",
            Ecosystem::Maven => "maven",
            Ecosystem::RubyGems => "gem",
            Ecosystem::NuGet => "nuget",
            Ecosystem::Go => "golang",
            Ecosystem::Bitnami => "bitnami",
        }
    }

    /// Reads OSV's name; a registry after a colon
    /// (`Packagist:https://packages.drupal.org/8`) is left out.
    pub fn parse(s: &str) -> Option<Ecosystem> {
        let name = s.split(':').next().unwrap_or(s);
        Self::ALL
            .into_iter()
            .find(|e| e.as_str().eq_ignore_ascii_case(name))
    }

    /// A name as this ecosystem compares it.
    fn normalize(self, name: &str) -> String {
        match self {
            // PEP 503: runs of - _ . are one dash.
            Ecosystem::PyPi => {
                let mut out = String::with_capacity(name.len());
                for c in name.chars() {
                    if matches!(c, '-' | '_' | '.') {
                        if !out.ends_with('-') {
                            out.push('-');
                        }
                    } else {
                        out.push(c.to_ascii_lowercase());
                    }
                }
                out
            }
            Ecosystem::Packagist | Ecosystem::NuGet | Ecosystem::Bitnami => {
                name.to_ascii_lowercase()
            }
            // Old npm names differ in case only (JSONStream, jsonstream), and
            // the others are case-sensitive.
            Ecosystem::Npm | Ecosystem::Maven | Ecosystem::RubyGems | Ecosystem::Go => {
                name.to_owned()
            }
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A package without a version. Two spellings of one name are equal.
/// Written in JSON as its package URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Package {
    ecosystem: Ecosystem,
    name: String,
}

impl Package {
    /// `name` as the ecosystem writes it: `@babel/core`, `symfony/http-kernel`,
    /// `org.apache.struts:struts2-core`, `github.com/gin-gonic/gin`.
    pub fn new(ecosystem: Ecosystem, name: &str) -> Result<Package, Error> {
        let name = name.trim();
        if name.is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
            return Err(Error::invalid(format!(
                "package name {name:?} cannot be read"
            )));
        }
        if ecosystem == Ecosystem::Maven && name.split(':').filter(|p| !p.is_empty()).count() != 2 {
            return Err(Error::invalid(format!(
                "Maven package {name:?}: use group:artifact"
            )));
        }
        Ok(Package {
            ecosystem,
            name: ecosystem.normalize(name),
        })
    }

    pub fn ecosystem(&self) -> Ecosystem {
        self.ecosystem
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The package URL, with the version when one is given.
    pub fn purl(&self, version: Option<&str>) -> String {
        let path = match self.ecosystem {
            Ecosystem::Maven => self.name.replacen(':', "/", 1),
            _ => self.name.clone(),
        };
        let path: Vec<String> = path.split('/').map(encode).collect();
        let mut out = format!("pkg:{}/{}", self.ecosystem.purl_type(), path.join("/"));
        if let Some(v) = version.filter(|v| !v.is_empty()) {
            out.push('@');
            out.push_str(&encode(v));
        }
        out
    }

    /// Reads a package URL into the package and its version. Qualifiers and
    /// a subpath are left out.
    pub fn from_purl(s: &str) -> Result<(Package, Option<String>), Error> {
        let bad = |why: &str| Error::invalid(format!("package URL {s:?}: {why}"));
        if s.len() > MAX_NAME {
            return Err(Error::invalid("package URL is too long"));
        }
        let rest = s
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("pkg:"))
            .map(|_| s[4..].trim_start_matches('/'))
            .ok_or_else(|| bad("it must start with pkg:"))?;
        let rest = rest.split(['?', '#']).next().unwrap_or(rest);
        let (kind, path) = rest
            .split_once('/')
            .ok_or_else(|| bad("it names no package"))?;
        let ecosystem = Ecosystem::ALL
            .into_iter()
            .find(|e| e.purl_type().eq_ignore_ascii_case(kind))
            .ok_or_else(|| bad("unknown package type"))?;
        // A scope's @ may be written plainly; the version's comes after the
        // last slash.
        let last = path.rfind('/').map_or(0, |i| i + 1);
        let (path, version) = match path[last..].rfind('@') {
            Some(i) if i > 0 => (&path[..last + i], Some(&path[last + i + 1..])),
            _ => (path, None),
        };
        let parts: Option<Vec<String>> = path
            .split('/')
            .filter(|p| !p.is_empty())
            .map(decode)
            .collect();
        let parts = parts.ok_or_else(|| bad("bad percent-encoding"))?;
        let sep = if ecosystem == Ecosystem::Maven {
            ":"
        } else {
            "/"
        };
        let package = Package::new(ecosystem, &parts.join(sep))?;
        let version = match version {
            Some(v) => Some(decode(v).ok_or_else(|| bad("bad percent-encoding"))?),
            None => None,
        };
        Ok((package, version.filter(|v| !v.is_empty())))
    }
}

impl fmt::Display for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name, self.ecosystem)
    }
}

impl From<Package> for String {
    fn from(p: Package) -> String {
        p.purl(None)
    }
}

impl TryFrom<String> for Package {
    type Error = Error;
    fn try_from(s: String) -> Result<Package, Error> {
        match Package::from_purl(&s)? {
            (p, None) => Ok(p),
            (_, Some(_)) => Err(Error::invalid(format!(
                "package URL {s:?}: a version does not belong here"
            ))),
        }
    }
}

/// Percent-encodes everything a package URL does not allow plainly.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b':') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            out.push(u8::try_from(hi * 16 + lo).ok()?);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}
