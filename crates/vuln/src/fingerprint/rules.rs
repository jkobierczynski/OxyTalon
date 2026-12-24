//! OxyTalon's fingerprint rules, read from JSON (`data/fingerprints.json`):
//!
//! ```json
//! {
//!   "format": 1,
//!   "products": [{
//!     "name": "nginx",
//!     "package": "pkg:bitnami/nginx",
//!     "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
//!     "match": [{ "in": "header:server", "re": "(?i)^nginx(?:/{v})?", "strength": "strong" }]
//!   }],
//!   "libraries": { "pkg:npm/lodash": ["lodash", "lodash.js"] },
//!   "unpackaged": ["ExtJS"],
//!   "cdns": [{ "host": "unpkg.com", "npm": "/" }]
//! }
//! ```
//!
//! A rule looks in one place: `header:NAME`, `cookie` (a cookie's name),
//! `generator` (`<meta name="generator">`), `page` (text or markup),
//! `error_page` (the same, status 400 and up), `script` (code) or `url` (a
//! script or style). `{v}` in its regular expression is the version, group 1;
//! without one the rule names the product only.
//!
//! `libraries` gives the names a package goes by in banners, on CDNs and in
//! Retire.js's database; `unpackaged` those of the latter that are in no
//! registry under that name, so that they are never looked up as a stranger's
//! package.
//!
//! The rules are data and can do nothing but match: regular expressions run
//! in linear time and their size is bounded. A file with one bad rule is
//! refused.

use std::collections::BTreeMap;

use regex::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::state::Strength;
use crate::{Cpe, Ecosystem, Package};

pub const FORMAT: u32 = 1;
const MAX_FILE: usize = 4 << 20;
const MAX_PRODUCTS: usize = 5000;
const MAX_MATCHES: usize = 50;
const MAX_NAMES: usize = 20_000;
const MAX_PATTERN: usize = 1000;
const MAX_COMPILED: usize = 1 << 20;

/// A version as products write it: numbers, then perhaps a pre-release or a
/// build word. What a distribution appends is left out.
const VERSION: &str = concat!(
    r"([0-9]{1,10}(?:\.[0-9]{1,10}){0,5}(?:[a-z]\b|[ab][0-9]{1,4}\b",
    r"|[.-]?(?:alpha|beta|rc|canary|next|dev|preview|pre|snapshot|nightly|milestone|m|sp|pl",
    r"|final|release|v)(?:[.-]?[0-9][0-9a-z]*)*\b)?)"
);

/// `pattern` with `{v}` replaced.
pub(super) fn with_version(pattern: &str) -> String {
    pattern.replace("{v}", &format!("(?i:{VERSION})"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: u32,
    products: Vec<ProductDoc>,
    libraries: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    unpackaged: Vec<String>,
    #[serde(default)]
    cdns: Vec<CdnDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductDoc {
    name: String,
    package: Option<String>,
    cpe: Option<String>,
    #[serde(rename = "match")]
    matches: Vec<MatchDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MatchDoc {
    #[serde(rename = "in")]
    place: String,
    re: String,
    /// The version from the pattern's own groups, `$1.$2.$3`, for a product
    /// that writes it in parts.
    version: Option<String>,
    strength: Strength,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CdnDoc {
    host: String,
    /// The path before `NAME@VERSION/`, npm's names.
    npm: Option<String>,
    /// The path before `NAME/VERSION/`, the CDN's own names.
    libs: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Place {
    /// Lower case.
    Header(String),
    Cookie,
    Generator,
    Page,
    ErrorPage,
    Script,
    Url,
}

impl Place {
    fn parse(s: &str) -> Option<Place> {
        Some(match s {
            "cookie" => Place::Cookie,
            "generator" => Place::Generator,
            "page" => Place::Page,
            "error_page" => Place::ErrorPage,
            "script" => Place::Script,
            "url" => Place::Url,
            _ => {
                let name = s.strip_prefix("header:")?;
                let good = !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                return good.then(|| Place::Header(name.to_owned()));
            }
        })
    }
}

/// A product the rules know.
#[derive(Debug, Clone)]
pub struct Product {
    pub name: String,
    pub package: Option<Package>,
    pub cpe: Option<Cpe>,
}

pub(super) struct Rule {
    pub product: usize,
    pub strength: Strength,
    re: Regex,
    version: Option<String>,
}

impl Rule {
    /// The version, when it shows one, and the text that matched. A match
    /// with a version is preferred to an earlier one without.
    pub fn read<'h>(&self, text: &'h str) -> Option<(Option<String>, &'h str)> {
        let mut first = None;
        for c in self.re.captures_iter(text).take(20) {
            let all = c.get(0)?.as_str();
            if let Some(template) = &self.version {
                let mut version = String::new();
                c.expand(template, &mut version);
                return Some((Some(version), all));
            }
            match c.get(1) {
                Some(v) => return Some((Some(v.as_str().to_owned()), all)),
                None => first = first.or(Some((None, all))),
            }
        }
        first
    }
}

struct Cdn {
    host: String,
    npm: Option<String>,
    libs: Option<String>,
}

/// The rules, compiled.
pub struct Rules {
    products: Vec<Product>,
    rules: BTreeMap<Place, Vec<Rule>>,
    /// Lower-case name; `None` for a library in no registry.
    libraries: BTreeMap<String, Option<Package>>,
    cdns: Vec<Cdn>,
}

impl std::fmt::Debug for Rules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rules")
            .field("products", &self.products.len())
            .field("libraries", &self.libraries.len())
            .finish_non_exhaustive()
    }
}

impl Rules {
    pub(super) fn parse(text: &str) -> Result<Rules, String> {
        if text.len() > MAX_FILE {
            return Err(String::from("the fingerprint rules are too large"));
        }
        let file: File =
            serde_json::from_str(text).map_err(|e| format!("not a fingerprint file: {e}"))?;
        if file.format != FORMAT {
            return Err(format!(
                "fingerprint format {} is not {FORMAT}, the one this version reads",
                file.format
            ));
        }
        if file.products.len() > MAX_PRODUCTS {
            return Err(format!("more than {MAX_PRODUCTS} products"));
        }
        let mut out = Rules {
            products: Vec::new(),
            rules: BTreeMap::new(),
            libraries: BTreeMap::new(),
            cdns: Vec::new(),
        };
        for p in file.products {
            out.add(p)?;
        }
        out.name_libraries(file.libraries, file.unpackaged)?;
        for c in file.cdns {
            let starts = |p: &Option<String>| p.as_ref().is_none_or(|p| p.starts_with('/'));
            if c.host.is_empty()
                || c.host.contains(['/', ':'])
                || !starts(&c.npm)
                || !starts(&c.libs)
            {
                return Err(format!("CDN {:?}: a host name, and paths from /", c.host));
            }
            out.cdns.push(Cdn {
                host: c.host.to_ascii_lowercase(),
                npm: c.npm,
                libs: c.libs,
            });
        }
        Ok(out)
    }

    fn add(&mut self, p: ProductDoc) -> Result<(), String> {
        let name = p.name;
        let bad = |why: String| format!("product {name:?}: {why}");
        if name.is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
            return Err(bad(String::from("a name of 1 to 100 characters")));
        }
        if self.products.iter().any(|q| q.name == name) {
            return Err(bad(String::from("listed twice")));
        }
        if p.matches.is_empty() || p.matches.len() > MAX_MATCHES {
            return Err(bad(format!("1 to {MAX_MATCHES} matches")));
        }
        let package = p.package.map(|s| package(&s)).transpose().map_err(&bad)?;
        let cpe = p
            .cpe
            .map(|s| Cpe::parse(&s))
            .transpose()
            .map_err(|e| bad(e.to_string()))?;
        for m in p.matches {
            let place = Place::parse(&m.place)
                .ok_or_else(|| bad(format!("{:?} is no place to look in", m.place)))?;
            if m.re.len() > MAX_PATTERN {
                return Err(bad(format!("a pattern over {MAX_PATTERN} bytes")));
            }
            let re = RegexBuilder::new(&with_version(&m.re))
                .size_limit(MAX_COMPILED)
                .build()
                .map_err(|e| bad(e.to_string()))?;
            let written = m.re.matches("{v}").count();
            let groups = re.captures_len() - 1;
            let good = match &m.version {
                // Group 1 is the version and nothing else.
                None => written == groups && groups <= 1,
                Some(template) => written == 0 && in_parts(template, groups),
            };
            if !good {
                return Err(bad(format!(
                    "{:?}: at most one {{v}} and no other capturing group, or a version made of numbers, dots and every group ($1.$2)",
                    m.re
                )));
            }
            if re.is_match("") {
                return Err(bad(format!("{:?} matches empty text", m.re)));
            }
            self.rules.entry(place).or_default().push(Rule {
                product: self.products.len(),
                strength: m.strength,
                re,
                version: m.version,
            });
        }
        self.products.push(Product { name, package, cpe });
        Ok(())
    }

    fn name_libraries(
        &mut self,
        libraries: BTreeMap<String, Vec<String>>,
        unpackaged: Vec<String>,
    ) -> Result<(), String> {
        let named = libraries
            .into_iter()
            .map(|(purl, names)| Ok((Some(package(&purl)?), names)))
            .collect::<Result<Vec<_>, String>>()?;
        for (package, names) in named.into_iter().chain([(None, unpackaged)]) {
            for name in names {
                let key = name.to_lowercase();
                if self.libraries.insert(key, package.clone()).is_some() {
                    return Err(format!("library {name:?} is listed twice"));
                }
            }
        }
        if self.libraries.len() > MAX_NAMES {
            return Err(format!("more than {MAX_NAMES} library names"));
        }
        Ok(())
    }

    pub(super) fn at(&self, place: &Place) -> &[Rule] {
        self.rules.get(place).map_or(&[], Vec::as_slice)
    }

    pub(super) fn product(&self, i: usize) -> &Product {
        &self.products[i]
    }

    /// The product that is `package`.
    pub(super) fn packaged(&self, package: &Package) -> Option<&Product> {
        self.products
            .iter()
            .find(|p| p.package.as_ref() == Some(package))
    }

    pub fn products(&self) -> &[Product] {
        &self.products
    }

    /// The package a library name stands for: `None` when the rules do not
    /// know the name, `Some(None)` when it is in no registry.
    pub fn library(&self, name: &str) -> Option<Option<&Package>> {
        self.libraries.get(&name.to_lowercase()).map(Option::as_ref)
    }

    /// The CDN a URL is on, and its path there.
    pub(super) fn cdn<'u>(&self, url: &'u str) -> Option<OnCdn<'_, 'u>> {
        let rest = url
            .strip_prefix("https:")
            .or_else(|| url.strip_prefix("http:"))
            .unwrap_or(url)
            .strip_prefix("//")?;
        let (host, path) = rest.split_at(rest.find('/')?);
        self.cdns
            .iter()
            .find(|c| c.host.eq_ignore_ascii_case(host))
            .map(|cdn| OnCdn { cdn, path })
    }
}

/// `$1.$2.$3`: numbers, and each of the `groups` once.
fn in_parts(template: &str, groups: usize) -> bool {
    let parts: Vec<&str> = template.split('.').collect();
    let number = |p: &&str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    groups > 0
        && (1..=groups).all(|i| parts.iter().filter(|p| **p == format!("${i}")).count() == 1)
        && parts.iter().filter(|p| number(p)).count() + groups == parts.len()
}

fn package(purl: &str) -> Result<Package, String> {
    match Package::from_purl(purl).map_err(|e| e.to_string())? {
        (package, None) => Ok(package),
        (_, Some(_)) => Err(format!("{purl}: a package without a version")),
    }
}

#[derive(Clone, Copy)]
pub(super) struct OnCdn<'r, 'u> {
    cdn: &'r Cdn,
    path: &'u str,
}

impl OnCdn<'_, '_> {
    /// Package, name, version.
    pub fn libraries(self, rules: &Rules) -> Vec<(Option<Package>, String, Option<String>)> {
        let path = self.path;
        if let Some(rest) = self.cdn.npm.as_deref().and_then(|p| path.strip_prefix(p)) {
            return npm_spec(rest).into_iter().collect();
        }
        // jsDelivr's `/combine/npm/a@1.0.0/a.js,npm/b@2.0.0/b.js`.
        if self.cdn.npm.as_deref() == Some("/npm/")
            && let Some(list) = path.strip_prefix("/combine/")
        {
            return list
                .split(',')
                .filter_map(|one| npm_spec(one.strip_prefix("npm/")?))
                .collect();
        }
        let named = self.cdn.libs.as_deref().and_then(|p| {
            let mut parts = path.strip_prefix(p)?.split('/');
            let (name, version) = (parts.next()?, parts.next()?);
            // A file must follow the version.
            parts.next()?;
            let version = full_version(version)?;
            let package = rules.library(name).flatten().cloned();
            Some((package, name.to_owned(), Some(version)))
        });
        named.into_iter().collect()
    }
}

/// `name@1.2.3/file`, `@scope/name@1.2.3`. `name@3`, `name@latest` and `name`
/// stand for whatever is newest, so they show no version.
fn npm_spec(s: &str) -> Option<(Option<Package>, String, Option<String>)> {
    let scoped = usize::from(s.starts_with('@'));
    let end = s.match_indices('/').nth(scoped).map_or(s.len(), |(i, _)| i);
    let spec = &s[..end];
    let (name, version) = match spec[scoped..].split_once('@') {
        Some((n, v)) => (&spec[..scoped + n.len()], Some(v)),
        None => (spec, None),
    };
    // Without an `@` it may be any path of the CDN's.
    let version = full_version(version?);
    let package = Package::new(Ecosystem::Npm, name).ok()?;
    Some((Some(package), name.to_owned(), version))
}

fn full_version(v: &str) -> Option<String> {
    let v = v.strip_prefix('v').unwrap_or(v);
    let mut numbers = v.split(['-', '+']).next()?.split('.');
    let good = (0..3).all(|_| {
        numbers
            .next()
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    });
    good.then(|| v.to_owned())
}
