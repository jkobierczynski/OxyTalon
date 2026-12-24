//! Recognising products and their versions in a captured response. No I/O.
//!
//! [`Fingerprints::identify`] reads one response ([`Page`]) and names what it
//! shows ([`Found`]), each with the text that showed it and how far that can
//! be trusted ([`Strength`]):
//!
//! | Source | Strength |
//! | --- | --- |
//! | a library file, by its SHA-1; lock files | exact |
//! | a library's own code or banner; a response header; a versioned URL of a public CDN | strong |
//! | page content: `<meta name="generator">`, error pages, plugin paths; source maps | medium |
//! | a file name or path; a cookie, which names a product only | weak |
//!
//! What is recognised is data: Retire.js's database ([`retire`]) and
//! OxyTalon's own rules ([`RULES`], `data/fingerprints.json`, see
//! [`Rules`]). Both are text given to [`Fingerprints::new`], so newer ones can
//! be loaded without a new release.
//!
//! **Finding a version says nothing about a vulnerability.** A product whose
//! version is not shown has none here; nothing is guessed.

mod files;
pub mod retire;
mod rules;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::state::{Evidence, Strength};
use crate::{Cpe, Ecosystem, Observed, Package};

use rules::{Place, Rule};
pub use rules::{Product, Rules};

/// OxyTalon's own rules, as shipped.
pub const RULES: &str = include_str!("../data/fingerprints.json");

/// Bodies are read up to here.
pub const MAX_BODY: usize = 8 << 20;
/// The most products one response can name; a lock file can hold thousands.
pub const MAX_FOUND: usize = 5000;
const MAX_EVIDENCE: usize = 200;
/// Scripts and styles a page loads that are looked at.
const MAX_LOADED: usize = 500;

/// A captured response, its body decoded.
#[derive(Debug, Clone, Copy)]
pub struct Page<'a> {
    pub url: &'a str,
    pub status: u16,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

impl<'a> Page<'a> {
    fn header(&self, name: &str) -> impl Iterator<Item = &'a str> {
        let name = name.to_owned();
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(&name))
            .map(|(_, v)| *v)
    }

    fn path(&self) -> &'a str {
        let rest = self.url.split_once("://").map_or(self.url, |(_, r)| r);
        let path = rest.find('/').map_or("", |i| &rest[i..]);
        path.split(['?', '#']).next().unwrap_or("")
    }

    fn kind(&self) -> Kind {
        let content_type = self
            .header("content-type")
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let path = self.path().to_ascii_lowercase();
        // Object stores and some CDNs send scripts as plain text or bytes.
        let untyped = content_type.is_empty()
            || content_type.starts_with("text/plain")
            || content_type.starts_with("application/octet-stream");
        let ends = |e: &[&str]| e.iter().any(|e| path.ends_with(e));
        if content_type.contains("html") {
            Kind::Html
        } else if content_type.contains("javascript")
            || content_type.contains("ecmascript")
            || (untyped && ends(&[".js", ".mjs", ".cjs"]))
        {
            Kind::Script
        } else if content_type.starts_with("text/css") || (untyped && ends(&[".css"])) {
            Kind::Style
        } else if untyped
            || ["text/", "application/json", "application/xml"]
                .iter()
                .any(|t| content_type.starts_with(t))
            || content_type.contains("+json")
            || content_type.contains("+xml")
        {
            Kind::Text
        } else {
            Kind::Other
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Html,
    Script,
    Style,
    Text,
    Other,
}

/// What showed a product.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The file's SHA-1.
    Hash,
    /// A lock file or a list of installed packages.
    LockFile,
    /// The code or banner of a script or style sheet.
    Content,
    Header,
    /// A page's text or markup.
    Page,
    SourceMap,
    /// A URL or file name.
    Url,
    Cookie,
}

/// A product a response shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    /// The package's name, or the product's.
    pub name: String,
    pub package: Option<Package>,
    pub cpe: Option<Cpe>,
    /// As it was written, without a distribution's suffix.
    pub version: Option<String>,
    pub strength: Strength,
    pub source: Source,
    /// The text that showed it.
    pub evidence: String,
    /// A distribution's build, which may hold a fix under an old number.
    pub backportable: bool,
    /// The script or style the page loads it from, when that was not the
    /// response itself.
    pub loaded_from: Option<String>,
}

impl Found {
    /// The version, to be compared with affected ranges. A product without a
    /// package is read as server software.
    pub fn observed(&self) -> Option<Observed> {
        let ecosystem = self
            .package
            .as_ref()
            .map_or(Ecosystem::Bitnami, Package::ecosystem);
        Some(Observed::new(ecosystem, self.version.as_deref()?))
    }

    /// How far the version can be trusted.
    pub fn trust(&self) -> Option<Evidence> {
        Some(Evidence {
            precision: self.observed()?.precision(),
            strength: self.strength,
            backportable: self.backportable,
        })
    }
}

/// The compiled patterns.
pub struct Fingerprints {
    retire: Arc<retire::Repo>,
    rules: Rules,
}

impl std::fmt::Debug for Fingerprints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fingerprints")
            .field("libraries", &self.retire.libs.len())
            .field("rules", &self.rules)
            .finish()
    }
}

/// `<script src>` and `<link href>`.
static LOADED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)<(?:script\b[^>]*?\ssrc|link\b[^>]*?\shref)\s*=\s*(?:"([^"]{1,2048})"|'([^']{1,2048})'|([^\s>"']{1,2048}))"#,
    )
    .unwrap()
});
static SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<script\b[^>]*>(.*?)(?:</script\s*>|\z)").unwrap());
static META: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<meta\b[^>]{0,2000}>").unwrap());
static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\b(name|content)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#).unwrap()
});
/// How a distribution shows in a server's own words.
static DISTRIBUTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)ubuntu|debian|\bdeb[0-9]|\+dfsg|raspbian|red ?hat|centos|fedora|alma ?linux|rocky ?linux|oracle ?linux|amazon ?linux|\bamzn|suse|alpine|\.el[0-9]|\.fc[0-9]",
    )
    .unwrap()
});
/// `/*! name v1.2.3 ...`: the name is looked up in the rules. What follows the
/// version must look like a banner, not a sentence (`/* jQuery 1.9 removed ...`).
static BANNER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&rules::with_version(concat!(
        r"(?:/\*[*!]?|//!|\n[ \t]*\*[ \t]*@license)[\s*!]{0,40}(?:@(?:license|preserve|overview|module)[\s*]+){0,2}",
        r"([@A-Za-z][\w.@/-]*(?: [A-Za-z][\w.-]*){0,4}?)",
        r"(?:[\s,:]|\s-\s){1,3}(?:[Vv]ersion[\s:]+|v\.? ?)?{v}",
        r"(?:\+[a-z]+)?(?:[ ,;]*(?:[|(<*©@]|- |\r?\n|Copyright|https?:|$))",
    )))
    .unwrap()
});
/// A WordPress plugin's or theme's file with its version.
static WORDPRESS_PART: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&rules::with_version(
        r"/wp-content/(plugin|theme)s/([a-z0-9_-]{1,100})/[^?#]*(?:\?(?:[^#]*&)?ver={v}(?:&|#|$))?",
    ))
    .unwrap()
});

impl Fingerprints {
    /// Reads Retire.js's database and OxyTalon's rules.
    pub fn new(retire: &str, rules: &str) -> Result<Fingerprints, String> {
        Ok(Fingerprints {
            retire: Arc::new(retire::parse(retire)?),
            rules: Rules::parse(rules)?,
        })
    }

    /// The same Retire.js database with other rules.
    pub fn with_rules(&self, rules: &str) -> Result<Fingerprints, String> {
        Ok(Fingerprints {
            retire: self.retire.clone(),
            rules: Rules::parse(rules)?,
        })
    }

    pub fn retire(&self) -> &retire::Repo {
        &self.retire
    }

    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    /// The products `page` shows, by name and version. One found in several
    /// ways is listed once, with the strongest; two versions of one product
    /// are both listed.
    pub fn identify(&self, page: &Page) -> Vec<Found> {
        let mut found = self.read(page).finish();
        // WordPress puts its own version on a plugin's file that names none.
        let core = found
            .iter()
            .find(|f| f.name == "WordPress")
            .and_then(|f| f.version.clone());
        for f in &mut found {
            // One name for a package, whichever way it was found.
            if let Some(product) = f.package.as_ref().and_then(|p| self.rules.packaged(p)) {
                f.name.clone_from(&product.name);
                f.cpe.clone_from(&product.cpe);
            }
            if core.is_some() && f.version == core && f.name.starts_with("wordpress-") {
                f.version = None;
            }
        }
        found
    }

    fn read(&self, page: &Page) -> Collected {
        let mut out = Collected::default();
        self.headers(page, &mut out);
        let kind = page.kind();
        if kind == Kind::Other {
            return out;
        }
        let body = &page.body[..page.body.len().min(MAX_BODY)];
        let text = String::from_utf8_lossy(body);
        // A missing file answered with a page is no library, whatever its name.
        let served = (200..300).contains(&page.status);
        match kind {
            Kind::Html => self.html(page, &text, &mut out),
            Kind::Script if served => {
                self.url(page.url, None, &mut out);
                self.script(&text, &mut out);
                self.hash(page.body, &mut out);
            }
            Kind::Style if served => {
                self.url(page.url, None, &mut out);
                self.banners(&text, &mut out);
            }
            _ => {}
        }
        if kind != Kind::Script && kind != Kind::Style {
            self.apply(&Place::Page, &text, Source::Page, &mut out);
            if page.status >= 400 {
                self.apply(&Place::ErrorPage, &text, Source::Page, &mut out);
            }
        }
        if served && kind != Kind::Html {
            files::read(page.path(), &text, &mut out);
        }
        out
    }

    fn headers(&self, page: &Page, out: &mut Collected) {
        for (name, value) in page.headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                let cookie = value.split('=').next().unwrap_or("").trim();
                self.apply(&Place::Cookie, cookie, Source::Cookie, out);
            } else {
                let place = Place::Header(name.to_ascii_lowercase());
                self.apply(&place, value, Source::Header, out);
            }
        }
    }

    fn html(&self, page: &Page, text: &str, out: &mut Collected) {
        for meta in META.find_iter(text) {
            let (mut name, mut content) = ("", "");
            for a in ATTRIBUTE.captures_iter(meta.as_str()) {
                let value = [2, 3, 4]
                    .iter()
                    .find_map(|&i| a.get(i))
                    .map_or("", |m| m.as_str());
                match a[1].as_bytes()[0].to_ascii_lowercase() {
                    b'n' => name = value,
                    _ => content = value,
                }
            }
            if name.eq_ignore_ascii_case("generator") {
                self.apply(&Place::Generator, content, Source::Page, out);
            }
        }
        let scripts: Vec<&str> = SCRIPT
            .captures_iter(text)
            .filter_map(|c| c.get(1))
            .map(|m| m.as_str())
            .filter(|s| !s.trim().is_empty())
            .collect();
        self.script(&scripts.join("\n"), out);
        for c in LOADED.captures_iter(text).take(MAX_LOADED) {
            if let Some(url) = [1, 2, 3].iter().find_map(|&i| c.get(i)) {
                let url = url.as_str().replace("&amp;", "&").replace("&#038;", "&");
                self.url(&url, Some(page.url), out);
            }
        }
    }

    /// A script's code.
    fn script(&self, text: &str, out: &mut Collected) {
        for lib in &self.retire.libs {
            for p in &lib.content {
                if let Some((version, evidence)) = p.version(text)
                    && self.library(
                        &lib.name,
                        &version,
                        Strength::Strong,
                        Source::Content,
                        evidence,
                        out,
                    )
                {
                    break;
                }
            }
        }
        self.apply(&Place::Script, text, Source::Content, out);
        self.banners(text, out);
    }

    fn banners(&self, text: &str, out: &mut Collected) {
        for c in BANNER.captures_iter(text) {
            // `@license Angular v20` signs @angular/core and its siblings, which
            // the file patterns tell apart. AngularJS signs with its full name.
            if &c[1] == "Angular" {
                continue;
            }
            if let Some(Some(package)) = self.rules.library(&c[1]) {
                out.package(
                    package.clone(),
                    Some(&c[2]),
                    Strength::Strong,
                    Source::Content,
                    &c[0],
                );
            }
        }
    }

    fn hash(&self, body: &[u8], out: &mut Collected) {
        let hash = crate::sha1_hex(body);
        for lib in &self.retire.libs {
            if let Some(version) = lib.hashes.get(&hash) {
                let evidence = format!("SHA-1 {hash}");
                self.library(
                    &lib.name,
                    version,
                    Strength::Exact,
                    Source::Hash,
                    &evidence,
                    out,
                );
            }
        }
    }

    /// The URL of a script or style: the response's own, or one the page
    /// `from` loads.
    fn url(&self, url: &str, from: Option<&str>, out: &mut Collected) {
        if self.retire.skip.iter().any(|p| p.is_match(url)) {
            return;
        }
        let before = out.len();
        let bare = url.split(['?', '#']).next().unwrap_or("");
        let cdn = self.rules.cdn(bare);
        if let Some(cdn) = cdn {
            for (package, name, version) in cdn.libraries(&self.rules) {
                out.push(Found {
                    name: package.as_ref().map_or(name, |p| p.name().to_owned()),
                    package,
                    cpe: None,
                    version,
                    strength: Strength::Strong,
                    source: Source::Url,
                    evidence: url.to_owned(),
                    backportable: false,
                    loaded_from: None,
                });
            }
        }
        if out.len() == before {
            // A CDN's file name is the CDN's, not one a site made up.
            let strength = if cdn.is_some() {
                Strength::Strong
            } else {
                Strength::Weak
            };
            let file = bare.rsplit('/').next().unwrap_or("");
            for lib in &self.retire.libs {
                let by_url = lib.uri.iter().map(|p| (p, bare));
                let by_name = lib.filename.iter().map(|p| (p, file));
                for (p, input) in by_url.chain(by_name) {
                    if let Some((version, _)) = p.version(input)
                        && self.library(&lib.name, &version, strength, Source::Url, url, out)
                    {
                        break;
                    }
                }
            }
        }
        if let Some(c) = WORDPRESS_PART.captures(url) {
            out.push(Found {
                name: format!("wordpress-{}:{}", &c[1], &c[2]),
                package: None,
                cpe: None,
                version: c.get(3).map(|v| v.as_str().to_owned()),
                strength: Strength::Medium,
                source: Source::Url,
                evidence: url.to_owned(),
                backportable: false,
                loaded_from: None,
            });
        }
        self.apply(&Place::Url, url, Source::Url, out);
        if from.is_some() {
            out.loaded_from(before, url);
        }
    }

    /// A library by its name in Retire.js's database; false when the version
    /// is none.
    fn library(
        &self,
        name: &str,
        version: &str,
        strength: Strength,
        source: Source,
        evidence: &str,
        out: &mut Collected,
    ) -> bool {
        // The entry Retire.js tests itself with.
        if name == "retire-example" || !retire::good_candidate(version) {
            return false;
        }
        let version = version.trim_end_matches(['.', '-', '_']);
        match self.rules.library(name) {
            Some(Some(package)) => {
                out.package(package.clone(), Some(version), strength, source, evidence)
            }
            _ => out.push(Found {
                name: name.to_owned(),
                package: None,
                cpe: None,
                version: Some(version.to_owned()),
                strength,
                source,
                evidence: evidence.to_owned(),
                backportable: false,
                loaded_from: None,
            }),
        }
        true
    }

    /// Every rule for `place` on `text`.
    fn apply(&self, place: &Place, text: &str, source: Source, out: &mut Collected) {
        for rule in self.rules.at(place) {
            let Some((version, evidence)) = rule.read(text) else {
                continue;
            };
            let Rule {
                product, strength, ..
            } = rule;
            let product = self.rules.product(*product);
            // A header names its distribution once, for every product in it.
            let around = if source == Source::Header {
                text
            } else {
                evidence
            };
            out.push(Found {
                name: product.name.clone(),
                package: product.package.clone(),
                cpe: product.cpe.clone(),
                backportable: version.is_some() && DISTRIBUTION.is_match(around),
                version,
                strength: *strength,
                source,
                evidence: evidence.to_owned(),
                loaded_from: None,
            });
        }
    }
}

/// What was found so far, before it is merged.
#[derive(Default)]
struct Collected(Vec<Found>);

impl Collected {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn push(&mut self, mut found: Found) {
        if self.0.len() < MAX_FOUND {
            found.evidence = excerpt(&found.evidence);
            self.0.push(found);
        }
    }

    fn package(
        &mut self,
        package: Package,
        version: Option<&str>,
        strength: Strength,
        source: Source,
        evidence: &str,
    ) {
        self.push(Found {
            name: package.name().to_owned(),
            package: Some(package),
            cpe: None,
            version: version.map(str::to_owned),
            strength,
            source,
            evidence: evidence.to_owned(),
            backportable: false,
            loaded_from: None,
        });
    }

    /// Those from `start` on were seen in a URL the page loads.
    fn loaded_from(&mut self, start: usize, url: &str) {
        for f in &mut self.0[start..] {
            f.loaded_from = Some(excerpt(url));
        }
    }

    fn finish(self) -> Vec<Found> {
        // By product, then version: the strongest, the first of equals.
        let mut by: BTreeMap<String, BTreeMap<Option<String>, Found>> = BTreeMap::new();
        for f in self.0 {
            let key = f
                .package
                .as_ref()
                .map_or_else(|| f.name.clone(), |p| p.purl(None));
            let versions = by.entry(key).or_default();
            match versions.get_mut(&f.version) {
                Some(kept) => {
                    let backportable = kept.backportable || f.backportable;
                    if f.strength > kept.strength {
                        *kept = f;
                    }
                    kept.backportable = backportable;
                }
                None => {
                    versions.insert(f.version.clone(), f);
                }
            }
        }
        let mut out = Vec::new();
        for versions in by.into_values() {
            let written: Vec<String> = versions.keys().flatten().cloned().collect();
            out.extend(versions.into_values().filter(|f| match &f.version {
                None => written.is_empty(),
                // `9` beside `9.5.1` is the same one, cut.
                Some(v) => !written.iter().any(|w| {
                    w.strip_prefix(v.as_str())
                        .is_some_and(|r| r.starts_with('.'))
                }),
            }));
        }
        out
    }
}

/// One line of at most [`MAX_EVIDENCE`] bytes.
fn excerpt(text: &str) -> String {
    let mut out = String::new();
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.len() > MAX_EVIDENCE {
            out.truncate(out.floor_char_boundary(MAX_EVIDENCE));
            out.push('…');
            break;
        }
    }
    out
}
