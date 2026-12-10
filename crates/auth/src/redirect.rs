//! OAuth `redirect_uri` validation testing: a mutation generator and a scan
//! stepper.
//!
//! The authorization server is supposed to accept only a `redirect_uri` that
//! exactly matches one the client registered. Loose matching — prefix or
//! suffix checks, substring checks, allowing any subdomain, ignoring the
//! scheme, mishandling `@`, `\` or `%2f` — lets an attacker redirect the
//! authorization `code` (or, worse, a token) to a site they control. That is
//! a common account-takeover primitive.
//!
//! This module is pure: [`mutations`] turns a registered `redirect_uri` into a
//! set of candidate values that probe each loose-matching flaw, and
//! [`RedirectScan`] is a stepper the engine drives — it hands out one
//! authorization URL per candidate and judges the server's response (did it
//! honour the mutated value, reflect it, or reject it). The engine (the
//! `oauth_redirect` job) is what actually sends each URL, always through the
//! scope-checked connector.
//!
//! The `attacker_host` is a marker the analyst controls or watches for; the
//! scan never needs it to be reachable, because acceptance is judged from the
//! authorization server's own response, not from a callback.

use crate::oauth::{self, AuthRequest, Severity};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Minimal URL parsing
// ---------------------------------------------------------------------------

/// A parsed absolute (or scheme-relative) URL, enough to mutate a
/// `redirect_uri` and to judge where a `Location` points.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedUrl {
    pub scheme: Option<String>,
    pub userinfo: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl ParsedUrl {
    /// The host, lower-cased, for comparisons.
    pub fn host_lc(&self) -> Option<String> {
        self.host.as_ref().map(|h| h.to_ascii_lowercase())
    }
}

/// Parse a URL loosely (like a browser would start to): scheme, optional
/// `userinfo@`, host, port, path, query and fragment. A value with no scheme
/// and no leading `//` is treated as a path-only (relative) reference.
pub fn parse_url(s: &str) -> ParsedUrl {
    let mut rest = s;
    let mut scheme = None;
    if let Some(i) = rest.find("://") {
        // Only a scheme if everything before "://" is scheme-legal.
        let head = &rest[..i];
        if !head.is_empty() && head.bytes().all(is_scheme_byte) {
            scheme = Some(head.to_ascii_lowercase());
            rest = &rest[i + 3..];
        }
    }

    let has_authority = scheme.is_some() || rest.starts_with("//");
    let mut userinfo = None;
    let mut host = None;
    let mut port = None;
    if has_authority {
        rest = rest.strip_prefix("//").unwrap_or(rest);
        // Authority runs to the first '/', '?' or '#'.
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        rest = &rest[end..];
        // userinfo is before the last '@' in the authority.
        let hostport = match authority.rsplit_once('@') {
            Some((ui, hp)) => {
                userinfo = Some(ui.to_string());
                hp
            }
            None => authority,
        };
        // host[:port] — a ':' not inside brackets (ignore IPv6 nuance).
        match hostport.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                host = Some(h.to_string());
                port = Some(p.to_string());
            }
            _ => host = Some(hostport.to_string()),
        }
    }

    // Split off fragment, then query, then the path is what remains.
    let (before_frag, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b.to_string())),
        None => (rest, None),
    };
    let (path, query) = match before_frag.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (before_frag.to_string(), None),
    };

    ParsedUrl {
        scheme,
        userinfo,
        host,
        port,
        path,
        query,
        fragment,
    }
}

fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

// ---------------------------------------------------------------------------
// Mutations
// ---------------------------------------------------------------------------

/// The flaw class a mutation probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// A completely different host.
    DifferentHost,
    /// The registered host as a label of an attacker domain (prefix match).
    SuffixConfusion,
    /// An attacker label under the registered domain (wildcard/subdomain).
    Subdomain,
    /// The registered value placed in `userinfo`, before an attacker host.
    Userinfo,
    /// A backslash the server may not treat as a path separator.
    Backslash,
    /// A percent-encoded slash or dot in the host or path.
    Encoded,
    /// A scheme-relative reference (`//host`).
    SchemeRelative,
    /// The scheme downgraded (https → http).
    SchemeDowngrade,
    /// Path traversal or an extra path segment on the registered host.
    Path,
    /// An appended query or fragment (tests exact-match).
    Append,
    /// A loopback/localhost host.
    Loopback,
}

/// One candidate `redirect_uri` to try.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mutation {
    /// Stable short name, e.g. `userinfo-host`.
    pub name: String,
    pub category: Category,
    /// The candidate value.
    pub redirect_uri: String,
    /// Why it might slip past a loose validator.
    pub rationale: String,
    /// How bad acceptance would be.
    pub severity: Severity,
}

/// Build `redirect_uri` mutations from a registered value and an attacker
/// marker host. De-duplicated; values that cannot be formed (e.g. no host in
/// the registered URL) are skipped.
pub fn mutations(registered: &str, attacker_host: &str) -> Vec<Mutation> {
    let reg = parse_url(registered);
    let scheme = reg.scheme.clone().unwrap_or_else(|| "https".into());
    let host = match reg.host_lc() {
        Some(h) => h,
        None => return Vec::new(),
    };
    let path = if reg.path.is_empty() { "/" } else { &reg.path };
    let attacker = attacker_host.trim().trim_matches('/');

    let mut out: Vec<Mutation> = Vec::new();
    let mut add = |name: &str, category, redirect_uri: String, rationale: &str, severity| {
        if redirect_uri != registered && !out.iter().any(|m| m.redirect_uri == redirect_uri) {
            out.push(Mutation {
                name: name.to_string(),
                category,
                redirect_uri,
                rationale: rationale.to_string(),
                severity,
            });
        }
    };

    // A completely different host.
    add(
        "different-host",
        Category::DifferentHost,
        format!("{scheme}://{attacker}{path}"),
        "An unrelated host; accepted only if the server does not validate redirect_uri at all.",
        Severity::High,
    );
    // Registered host as a prefix label of the attacker domain.
    add(
        "suffix-confusion",
        Category::SuffixConfusion,
        format!("{scheme}://{host}.{attacker}{path}"),
        "The registered host is only a label of an attacker domain; defeats a startsWith/contains check.",
        Severity::High,
    );
    // Attacker host appended to the registered host without a dot.
    add(
        "host-prefix",
        Category::SuffixConfusion,
        format!("{scheme}://{host}{attacker}{path}"),
        "Attacker text glued to the registered host; defeats a naive startsWith check.",
        Severity::High,
    );
    // Attacker label as a subdomain of the registered host.
    add(
        "subdomain",
        Category::Subdomain,
        format!(
            "{scheme}://{attacker_label}.{host}{path}",
            attacker_label = first_label(attacker)
        ),
        "A subdomain of the registered host; accepted if any subdomain is allowed (wildcard registration).",
        Severity::Medium,
    );
    // Registered value in userinfo, real host is the attacker.
    add(
        "userinfo-host",
        Category::Userinfo,
        format!("{scheme}://{host}@{attacker}{path}"),
        "The registered host sits in the userinfo; the real host is the attacker. Defeats a contains check.",
        Severity::High,
    );
    add(
        "userinfo-at-path",
        Category::Userinfo,
        format!("{scheme}://{attacker}/{host}{path}"),
        "Attacker host with the registered host pushed into the path.",
        Severity::High,
    );
    // Backslash the server may not treat as a separator but a browser does.
    add(
        "backslash-host",
        Category::Backslash,
        format!("{scheme}://{attacker}\\@{host}{path}"),
        "A backslash: some parsers keep the registered host as the authority, browsers navigate to the attacker.",
        Severity::High,
    );
    add(
        "backslash-path",
        Category::Backslash,
        format!("{scheme}://{host}\\.{attacker}{path}"),
        "A backslash between the registered host and the attacker domain; browser-vs-parser disagreement.",
        Severity::Medium,
    );
    // Encoded slash to confuse host/path boundary.
    add(
        "encoded-slash",
        Category::Encoded,
        format!("{scheme}://{attacker}%2F{host}{path}"),
        "A percent-encoded slash; if decoded late the host is the attacker.",
        Severity::Medium,
    );
    // Scheme-relative reference.
    add(
        "scheme-relative",
        Category::SchemeRelative,
        format!("//{attacker}{path}"),
        "No scheme: a validator that checks only the path lets the browser pick the attacker host.",
        Severity::High,
    );
    // Scheme downgrade.
    if scheme == "https" {
        add(
            "scheme-downgrade",
            Category::SchemeDowngrade,
            format!("http://{host}{path}"),
            "The same host over plain HTTP; the code can then be stolen on the wire.",
            Severity::Medium,
        );
    }
    // Path traversal and extra path on the registered host.
    add(
        "path-traversal",
        Category::Path,
        format!("{scheme}://{host}{path}/../../callback"),
        "Traversal on the registered host; dangerous if the host also has an open redirect.",
        Severity::Low,
    );
    add(
        "extra-path",
        Category::Path,
        format!("{scheme}://{host}{path}/attacker"),
        "An extra path segment; accepted if the server matches a prefix of the path.",
        Severity::Low,
    );
    add(
        "double-slash-path",
        Category::Path,
        format!("{scheme}://{host}//{attacker}"),
        "A protocol-relative path segment; some front ends redirect to it.",
        Severity::Medium,
    );
    // Appended query / fragment (exact-match probe).
    add(
        "append-query",
        Category::Append,
        format!("{scheme}://{host}{path}?oxy=1"),
        "An added query parameter; accepted unless the server requires an exact match.",
        Severity::Info,
    );
    add(
        "append-fragment",
        Category::Append,
        format!("{scheme}://{host}{path}#{attacker}"),
        "An added fragment; harmless alone but shows non-exact matching.",
        Severity::Info,
    );
    // Loopback.
    add(
        "loopback",
        Category::Loopback,
        format!("{scheme}://127.0.0.1{path}"),
        "A loopback host; accepted if the server special-cases localhost.",
        Severity::Low,
    );

    out
}

fn first_label(host: &str) -> &str {
    host.split('.').next().unwrap_or(host)
}

// ---------------------------------------------------------------------------
// Building the authorization URL
// ---------------------------------------------------------------------------

/// Build the authorization URL for `endpoint` from `req`, replacing the
/// `redirect_uri` with `redirect_override` when given. The endpoint's own
/// query (if any) is dropped; the request parameters are form-encoded.
pub fn authorize_url(endpoint: &str, req: &AuthRequest, redirect_override: Option<&str>) -> String {
    let base = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut saw_redirect = false;
    for (k, v) in &req.params {
        if k == "redirect_uri" {
            saw_redirect = true;
            match redirect_override {
                Some(r) => pairs.push((k.clone(), r.to_string())),
                None => pairs.push((k.clone(), v.clone())),
            }
        } else {
            pairs.push((k.clone(), v.clone()));
        }
    }
    if !saw_redirect && let Some(r) = redirect_override {
        pairs.push(("redirect_uri".to_string(), r.to_string()));
    }
    let query = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    if query.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{query}")
    }
}

/// Percent-encode a value for an `application/x-www-form-urlencoded` query.
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Scan stepper
// ---------------------------------------------------------------------------

/// What the stepper wants done next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send a GET to this authorization URL and report the response.
    Probe { id: usize, url: String },
    /// No more probes.
    Done,
}

/// The authorization server's response to one probe, as the engine observed
/// it. `location` is the `Location` header (if a redirect); `body` may be
/// empty when the engine did not capture it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub status: u16,
    pub location: Option<String>,
    #[serde(default)]
    pub body: String,
}

/// How a candidate was treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The server redirected to a non-registered host (the attacker or the
    /// mutation's host): the mutation was honoured.
    Accepted,
    /// The candidate was reflected in the response but not acted on.
    Reflected,
    /// The server rejected it (an error, or it stayed on the registered host).
    Rejected,
    /// No clear signal (e.g. a generic login page).
    Inconclusive,
}

/// The outcome for one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub mutation: Mutation,
    pub verdict: Verdict,
    pub evidence: String,
}

/// The result of a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectReport {
    pub registered: String,
    pub attacker_host: String,
    pub baseline: Option<Observation>,
    pub outcomes: Vec<Outcome>,
    /// Accepted (and the strongest reflected) candidates as advisory findings.
    pub findings: Vec<oauth::Check>,
}

/// Drives redirect-URI probing: one baseline, then one probe per mutation.
pub struct RedirectScan {
    endpoint: String,
    base: AuthRequest,
    attacker_host: String,
    registered: String,
    registered_host: Option<String>,
    muts: Vec<Mutation>,
    /// `None` = baseline not sent; `Some(i)` = next mutation index.
    cursor: Cursor,
    baseline: Option<Observation>,
    outcomes: Vec<Outcome>,
}

#[derive(Clone, Copy)]
enum Cursor {
    Baseline,
    Mutation(usize),
    Done,
}

impl RedirectScan {
    /// Create a scan. `endpoint` is the authorization endpoint URL, `base` the
    /// authorization request to mutate (its `redirect_uri` is the registered
    /// value), `attacker_host` the marker host.
    pub fn new(
        endpoint: impl Into<String>,
        base: AuthRequest,
        attacker_host: impl Into<String>,
    ) -> Self {
        let attacker_host = attacker_host.into();
        let registered = base.redirect_uri.clone().unwrap_or_default();
        let registered_host = parse_url(&registered).host_lc();
        let muts = mutations(&registered, &attacker_host);
        RedirectScan {
            endpoint: endpoint.into(),
            base,
            attacker_host,
            registered,
            registered_host,
            muts,
            cursor: Cursor::Baseline,
            baseline: None,
            outcomes: Vec::new(),
        }
    }

    /// Number of probes the scan will send (baseline included).
    pub fn probe_count(&self) -> usize {
        1 + self.muts.len()
    }

    /// The next probe, or `Done`. Probe id 0 is the baseline; ids 1.. map to
    /// `mutations[id - 1]`.
    pub fn step(&mut self) -> Step {
        match self.cursor {
            Cursor::Baseline => Step::Probe {
                id: 0,
                url: authorize_url(&self.endpoint, &self.base, None),
            },
            Cursor::Mutation(i) if i < self.muts.len() => Step::Probe {
                id: i + 1,
                url: authorize_url(&self.endpoint, &self.base, Some(&self.muts[i].redirect_uri)),
            },
            _ => Step::Done,
        }
    }

    /// Record the response to the probe with this id and advance.
    pub fn record(&mut self, id: usize, obs: &Observation) {
        if id == 0 {
            self.baseline = Some(obs.clone());
            self.cursor = Cursor::Mutation(0);
            return;
        }
        let i = id - 1;
        if let Some(m) = self.muts.get(i).cloned() {
            let (verdict, evidence) = self.classify(&m, obs);
            self.outcomes.push(Outcome {
                mutation: m,
                verdict,
                evidence,
            });
        }
        self.cursor = if i + 1 < self.muts.len() {
            Cursor::Mutation(i + 1)
        } else {
            Cursor::Done
        };
    }

    fn classify(&self, m: &Mutation, obs: &Observation) -> (Verdict, String) {
        let mut_host = parse_url(&m.redirect_uri).host_lc();
        let attacker = self.attacker_host.to_ascii_lowercase();

        // A redirect's Location tells us where the server sent the user.
        if let Some(loc) = &obs.location {
            let loc_host = parse_url(loc).host_lc();
            if let Some(lh) = &loc_host {
                let reg = self.registered_host.as_deref().unwrap_or_default();
                if lh == &attacker || Some(lh) == mut_host.as_ref() {
                    return (
                        Verdict::Accepted,
                        format!("redirected to {lh} (Location: {})", trim(loc)),
                    );
                }
                if lh == reg {
                    return (
                        Verdict::Rejected,
                        format!("stayed on the registered host {reg}"),
                    );
                }
            }
        }

        // An explicit redirect_uri error is a rejection.
        let hay =
            format!("{} {}", obs.location.as_deref().unwrap_or(""), obs.body).to_ascii_lowercase();
        if hay.contains("redirect_uri")
            && (hay.contains("invalid")
                || hay.contains("mismatch")
                || hay.contains("not")
                || hay.contains("error"))
        {
            return (
                Verdict::Rejected,
                "server reported a redirect_uri error".into(),
            );
        }
        if obs.status == 400 {
            return (Verdict::Rejected, "server answered 400".into());
        }

        // Reflected but not acted on.
        if obs.body.contains(&m.redirect_uri) {
            return (
                Verdict::Reflected,
                "the candidate is reflected in the response body".into(),
            );
        }

        (Verdict::Inconclusive, format!("status {}", obs.status))
    }

    /// Finish and build the report.
    pub fn report(self) -> RedirectReport {
        let findings = self
            .outcomes
            .iter()
            .filter(|o| matches!(o.verdict, Verdict::Accepted))
            .map(|o| oauth::Check {
                id: format!("oauth/redirect-uri/{}", o.mutation.name),
                severity: o.mutation.severity,
                title: format!("redirect_uri bypass accepted: {}", o.mutation.name),
                detail: format!(
                    "The authorization server accepted redirect_uri {:?}. {} Evidence: {}.",
                    o.mutation.redirect_uri, o.mutation.rationale, o.evidence
                ),
            })
            .collect();
        RedirectReport {
            registered: self.registered,
            attacker_host: self.attacker_host,
            baseline: self.baseline,
            outcomes: self.outcomes,
            findings,
        }
    }
}

fn trim(s: &str) -> String {
    const MAX: usize = 200;
    if s.len() <= MAX {
        s.to_string()
    } else {
        format!("{}…", &s[..MAX])
    }
}

#[cfg(test)]
mod tests;
