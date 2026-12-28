//! Tokens of one site on their way to another.
//!
//! An agent misled by a target's own text could send a cookie or a token
//! captured from one site to another site in scope, where whoever runs that
//! site reads it. Scope allows both, so scope does not stop it. Before an
//! agent's send, the values in it are looked up in captured traffic: one
//! that is a credential on another site, and that this site has never
//! seen, waits for a person, in policy `auto` too. While something runs and
//! nobody can be asked, such a send is refused.
//!
//! The same goes for a secret the project stores (a password, a key),
//! wherever the agent has it from, unless the site it goes to has it. When
//! the stored secrets cannot be read, nobody can say, and that counts as one.
//!
//! This recognises a value as it was captured, URL-encoded or in Base64. It
//! does not see one cut into parts, glued to other letters or encoded in
//! another way, nor one shorter than [`MIN`] characters.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use oxytalon_fuzz::payload::{PayloadSet, Processor, Source};
use oxytalon_model::{Error, Origin};
use serde_json::Value;

use crate::Engine;
use crate::active::ActiveTargetSel;
use crate::agent::{Action, Approval};
use crate::agent_names::{ADDRESS_KEYS, urls_in, walk};
use crate::secrets::{MIN_MATCH, SecretLookup, SecretMatch};

/// Shorter values are left alone: they are too often ordinary words, ids and
/// dates.
pub(crate) const MIN: usize = 16;
const MAX: usize = 4096;
/// More values than this are not looked up one by one: a person decides.
const MAX_VALUES: usize = 2000;
/// Characters of a value the text index is asked for (its end, which is what
/// tells tokens apart); the whole value is compared afterwards.
const INDEXED: usize = 64;
/// Flows per site read to see where a value stands in them.
const SAMPLE: usize = 15;
/// A value captured on more sites than this is nobody's secret.
const MAX_SITES: usize = 40;
/// How far before a value its name is looked for.
const NAME_REACH: usize = 200;

/// Arguments that name session profiles.
const PROFILE_KEYS: [&str; 6] = [
    "session_profile",
    "profiles",
    "identities",
    "baseline_profile",
    "baseline",
    "session",
];
/// Arguments that name flows, whose hosts are then contacted.
const FLOW_KEYS: [&str; 5] = ["flow", "flows", "flow_id", "flow_ids", "source_flow"];

/// Bytes on their way out, and the hosts they go to (none: not known).
#[derive(Debug, Default)]
struct Piece {
    hosts: BTreeSet<String>,
    bytes: Vec<u8>,
    /// Put in by a session profile and not by the agent: where a profile's
    /// own secrets may go is judged in `profile_sends`.
    profile: bool,
}

type Hosts = BTreeSet<String>;

impl Engine {
    /// What a person has to know about the tokens an action would send:
    /// `carries a token captured from A to B`.
    pub(crate) fn foreign_tokens(
        &self,
        action: &Action,
        approval: &Approval,
    ) -> Result<Option<String>, Error> {
        let mut all: Hosts = crate::agent_names::hosts_of(approval)
            .into_iter()
            .map(|(h, _)| h)
            .collect();
        self.flow_hosts(&approval.args, &mut all);
        let mut pieces = Vec::new();
        if let Some(r) = &approval.request {
            let own = hosts_in(approval.target.as_deref().unwrap_or_default());
            pieces.push(Piece {
                hosts: if own.is_empty() { all.clone() } else { own },
                bytes: r.clone(),
                profile: false,
            });
        }
        for r in &approval.extra_requests {
            pieces.push(Piece {
                hosts: hosts_in(&r.target),
                bytes: r.request.clone(),
                profile: false,
            });
        }
        split_args(&approval.args, false, &all, &mut pieces);
        // What a description leaves out or only counts.
        let bytes = unlisted(action);
        if !bytes.is_empty() {
            pieces.push(Piece {
                hosts: all.clone(),
                bytes,
                profile: false,
            });
        }
        if let Action::WorkflowRun(spec) = action {
            let v = serde_json::to_value(spec).unwrap_or_default();
            split_args(&v, false, &all, &mut pieces);
        }
        let mut profiles = BTreeSet::new();
        profiles_in(&approval.args, false, &mut profiles);
        for p in profiles {
            self.profile_pieces(&p, &all, &mut pieces);
        }
        self.first_foreign(&pieces)
    }

    /// Refuse an agent's send to `host` when it carries another site's token
    /// and no person approved it: for what is chosen while something runs.
    pub(crate) fn may_carry(&self, actor: &Origin, host: &str, raw: &[u8]) -> Result<(), String> {
        if !matches!(actor, Origin::Agent(_)) {
            return Ok(());
        }
        let piece = Piece {
            hosts: Hosts::from([host.to_ascii_lowercase()]),
            bytes: raw.to_vec(),
            profile: false,
        };
        refused(self.first_foreign(&[piece]))
    }

    /// As [`Engine::may_carry`], for the parameters of a tool a workflow
    /// starts.
    pub(crate) fn may_carry_params(
        &self,
        actor: &Origin,
        params: &Value,
        origins: &BTreeSet<String>,
    ) -> Result<(), String> {
        if !matches!(actor, Origin::Agent(_)) {
            return Ok(());
        }
        let mut found = BTreeSet::new();
        walk(params, false, &mut found);
        let mut all: Hosts = found.into_iter().map(|(h, _)| h).collect();
        self.flow_hosts(params, &mut all);
        may_move(actor, origins, &all.iter().collect::<Vec<_>>())?;
        let mut pieces = Vec::new();
        split_args(params, false, &all, &mut pieces);
        let mut profiles = BTreeSet::new();
        profiles_in(params, false, &mut profiles);
        for p in profiles {
            self.profile_pieces(&p, &all, &mut pieces);
        }
        refused(self.first_foreign(&pieces))
    }

    /// The hosts of the flows a value names.
    pub(crate) fn flow_hosts(&self, v: &Value, out: &mut Hosts) {
        let mut ids = BTreeSet::new();
        flows_in(v, false, &mut ids);
        let reader = self.reader();
        for id in ids {
            if let Ok(f) = reader.flow(id) {
                out.insert(f.host.to_ascii_lowercase());
            }
        }
    }

    /// What a session profile adds to the requests to `hosts`: its rules and
    /// variables, its credential, and the cookies whose domain matches.
    fn profile_pieces(&self, name: &str, hosts: &Hosts, out: &mut Vec<Piece>) {
        // Not a profile: `unauthenticated`, `as captured` and the like.
        let Ok(parts) = self.profile_values(name) else {
            return;
        };
        out.push(Piece {
            hosts: hosts.clone(),
            bytes: parts.values.join("\n").into_bytes(),
            profile: true,
        });
        for (domain, value) in parts.cookies {
            let to: Hosts = hosts
                .iter()
                .filter(|h| oxytalon_session::cookies::domain_match(h, &domain))
                .cloned()
                .collect();
            if !to.is_empty() {
                out.push(Piece {
                    hosts: to,
                    bytes: value.into_bytes(),
                    profile: true,
                });
            }
        }
    }

    fn first_foreign(&self, pieces: &[Piece]) -> Result<Option<String>, Error> {
        let mut seen = BTreeSet::new();
        let stored = self.secret_lookup();
        for p in pieces {
            let sites: BTreeSet<String> = p.hosts.iter().map(|h| site_of(h)).collect();
            if !p.profile
                && let Some(why) = self.stored_in(&stored, &p.bytes, &sites)?
            {
                return Ok(Some(why));
            }
            let Some(values) = values_in(&p.bytes) else {
                return Ok(Some("carries too many values to check for tokens".into()));
            };
            for v in values {
                if !seen.insert((sites.clone(), v.clone())) {
                    continue;
                }
                if let Some((from, to)) = self.foreign(&v, &sites)? {
                    return Ok(Some(format!(
                        "carries a token captured from {from} to {to}"
                    )));
                }
            }
        }
        Ok(None)
    }

    /// The stored secret some bytes hold that one of `sites` has not seen.
    fn stored_in(
        &self,
        stored: &SecretLookup,
        bytes: &[u8],
        sites: &BTreeSet<String>,
    ) -> Result<Option<String>, Error> {
        let found = stored.within(&readings(bytes), |value| {
            for site in sites {
                if !self.seen_by(site, value)? {
                    return Ok(false);
                }
            }
            Ok(!sites.is_empty())
        })?;
        Ok(match found {
            SecretMatch::No => None,
            SecretMatch::Yes(names) => {
                let to = sites.first().map_or("another site", |s| s.as_str());
                let name = names.first().map(ToString::to_string).unwrap_or_default();
                Some(format!("carries the stored secret {name} to {to}"))
            }
            SecretMatch::Unknown => {
                Some("cannot be checked: the project's stored secrets cannot be read".into())
            }
        })
    }

    /// Where a value was captured as a credential, when one of `sites` has
    /// not seen it.
    fn foreign(
        &self,
        value: &str,
        sites: &BTreeSet<String>,
    ) -> Result<Option<(String, String)>, Error> {
        for form in forms(value) {
            let mut new: BTreeSet<&String> = sites.iter().collect();
            let mut places: BTreeMap<String, Vec<i64>> = BTreeMap::new();
            let mut oldest: BTreeMap<String, i64> = BTreeMap::new();
            let tail = &form[form.len().saturating_sub(INDEXED)..];
            self.reader().flows_holding(tail, |id, host, real| {
                let site = site_of(host);
                // Only traffic that reached the site makes a value its own;
                // a request an agent wrote and never sent does not.
                if real {
                    new.remove(&site);
                }
                let l = places.entry(site.clone()).or_default();
                if l.len() < SAMPLE {
                    l.push(id);
                } else {
                    oldest.insert(site, id);
                }
                sites.is_empty() || !new.is_empty()
            })?;
            if new.is_empty() && !sites.is_empty() {
                return Ok(None);
            }
            if places.len() > MAX_SITES {
                continue;
            }
            for (site, mut ids) in places {
                if new.contains(&site) {
                    continue;
                }
                ids.extend(oldest.get(&site));
                for id in ids {
                    if self.is_credential_in(id, &form)? {
                        let to = new.first().map_or("another site", |s| s.as_str());
                        return Ok(Some((site, to.to_string())));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Whether traffic that reached `site` had `value` in it.
    pub(crate) fn seen_by(&self, site: &str, value: &str) -> Result<bool, Error> {
        for form in forms(value) {
            let mut seen = false;
            let mut start = form.len().saturating_sub(INDEXED);
            while !form.is_char_boundary(start) {
                start += 1;
            }
            self.reader()
                .flows_holding(&form[start..], |_, host, real| {
                    seen = real && site_of(host) == site;
                    !seen
                })?;
            if seen {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn is_credential_in(&self, id: i64, value: &str) -> Result<bool, Error> {
        let limits = self.decode_limits();
        let reader = self.reader();
        let f = reader.flow(id)?;
        if contains(f.target.as_bytes(), value) && names_credential(f.target.as_bytes(), value) {
            return Ok(true);
        }
        for m in [Some(&f.request), f.response.as_ref()]
            .into_iter()
            .flatten()
        {
            if header_credential(&m.head, value) {
                return Ok(true);
            }
            let raw = reader.body(m.body_hash.as_deref())?;
            let body = oxytalon_http::decode_message(&m.head, &raw, m.body_truncated, &limits).body;
            if names_credential(&body, value) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Refuse an agent's send of something made from another site's answers,
/// whatever it looks like by now: a script can turn a token into anything.
/// `to` is where it goes; none is a place that is not known.
pub(crate) fn may_move<H: AsRef<str>>(
    actor: &Origin,
    origins: &BTreeSet<String>,
    to: &[H],
) -> Result<(), String> {
    if !matches!(actor, Origin::Agent(_)) {
        return Ok(());
    }
    for from in origins.iter().map(|o| site_of(o)) {
        let other = to.iter().map(|t| site_of(t.as_ref())).find(|t| *t != from);
        if other.is_some() || to.is_empty() {
            let other = other.as_deref().unwrap_or("a place that is not known");
            return Err(format!(
                "not sent: it is made from an answer of {from} and goes to {other}, \
                 which an agent may not do unasked"
            ));
        }
    }
    Ok(())
}

fn refused(r: Result<Option<String>, Error>) -> Result<(), String> {
    match r {
        Ok(None) => Ok(()),
        Ok(Some(why)) => Err(format!(
            "not sent: it {why}, which an agent may not do unasked"
        )),
        Err(e) => Err(e.message),
    }
}

/// What agents send that an approval does not list in full.
pub(crate) fn unlisted(action: &Action) -> Vec<u8> {
    let mut out = Vec::new();
    let mut add = |b: &[u8]| {
        out.extend_from_slice(b);
        out.push(b'\n');
    };
    match action {
        Action::FuzzStart(s) => s.sets.iter().for_each(|p| payloads(p, &mut add)),
        Action::RaceStart(s) => s.payloads.iter().for_each(|p| payloads(p, &mut add)),
        Action::ScriptAttackStart(s) => add(s.code.as_bytes()),
        Action::WsReplay(s) => {
            s.handshake.iter().for_each(|h| add(h));
            s.messages.iter().for_each(|m| add(&m.payload));
        }
        Action::ActiveScanStart(s) => raw_target(&s.targets, &mut add),
        Action::SmuggleScanStart(s) => raw_target(&s.targets, &mut add),
        Action::UploadScanStart(s) => raw_target(&s.targets, &mut add),
        Action::MineStart(s) => {
            raw_target(&s.targets, &mut add);
            for l in [&s.params, &s.headers, &s.cookies, &s.values] {
                l.iter().for_each(|w| add(w.as_bytes()));
            }
        }
        Action::DiscoverStart(s) => {
            for l in [&s.words, &s.extensions] {
                l.iter().for_each(|w| add(w.as_bytes()));
            }
        }
        Action::BrowserCrawlStart(s) => {
            s.form_values.iter().for_each(|v| add(v.value.as_bytes()));
        }
        Action::OAuthRedirectStart(s) => {
            add(s.authorize_url.as_bytes());
            s.params.iter().for_each(|(_, v)| add(v.as_bytes()));
            s.redirect_uri.iter().for_each(|v| add(v.as_bytes()));
        }
        Action::GraphqlScanStart(s) => s.words.iter().for_each(|w| add(w.as_bytes())),
        _ => {}
    }
    out
}

fn raw_target(t: &ActiveTargetSel, add: &mut impl FnMut(&[u8])) {
    if let ActiveTargetSel::Raw { request, .. } = t {
        add(request);
    }
}

fn payloads(set: &PayloadSet, add: &mut impl FnMut(&[u8])) {
    for s in &set.sources {
        match s {
            Source::List { items } => items.iter().for_each(|i| add(i)),
            Source::Null { value, .. } => add(value),
            Source::Variants { base, .. } => base.iter().for_each(|i| add(i)),
            Source::Library { params, .. } => add(params.as_bytes()),
            Source::Numbers { .. } | Source::Dates { .. } | Source::BruteForce { .. } => {}
        }
    }
    for p in &set.processors {
        match p {
            Processor::Prefix(b) | Processor::Suffix(b) => add(b),
            Processor::Replace { replacement, .. } => add(replacement),
            _ => {}
        }
    }
}

fn hosts_in(s: &str) -> Hosts {
    let mut out = BTreeSet::new();
    urls_in(s, &mut out);
    out.into_iter().map(|(h, _)| h).collect()
}

/// The texts of an action's arguments with where they go: an address to its
/// own host, anything else to every host of the action.
fn split_args(v: &Value, address: bool, all: &Hosts, out: &mut Vec<Piece>) {
    match v {
        Value::String(s) => {
            if let Ok(inner @ (Value::Object(_) | Value::Array(_))) = serde_json::from_str(s) {
                return split_args(&inner, address, all, out);
            }
            let own = if address && !s.contains(char::is_whitespace) {
                hosts_in(s)
            } else {
                Hosts::new()
            };
            out.push(Piece {
                // An address inside an address (a redirect parameter) goes
                // to the outer one too.
                hosts: if own.len() == 1 { own } else { all.clone() },
                bytes: s.clone().into_bytes(),
                profile: false,
            });
        }
        Value::Array(l) => l.iter().for_each(|v| split_args(v, address, all, out)),
        Value::Object(m) => {
            for (k, v) in m {
                split_args(v, ADDRESS_KEYS.contains(&k.as_str()), all, out);
                // A name can carry a value as well.
                if k.len() >= MIN {
                    out.push(Piece {
                        hosts: all.clone(),
                        bytes: k.clone().into_bytes(),
                        profile: false,
                    });
                }
            }
        }
        _ => {}
    }
}

fn flows_in(v: &Value, flow: bool, out: &mut BTreeSet<i64>) {
    match v {
        Value::Number(n) if flow => out.extend(n.as_i64()),
        Value::Array(l) => l.iter().for_each(|v| flows_in(v, flow, out)),
        Value::Object(m) => {
            for (k, v) in m {
                flows_in(v, FLOW_KEYS.contains(&k.as_str()), out);
            }
        }
        _ => {}
    }
}

pub(crate) fn profiles_in(v: &Value, named: bool, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if named => {
            out.insert(s.clone());
        }
        Value::Array(l) => l.iter().for_each(|v| profiles_in(v, named, out)),
        Value::Object(m) => {
            for (k, v) in m {
                let named = PROFILE_KEYS.contains(&k.as_str())
                    || (named && (k == "profile" || k == "name"));
                profiles_in(v, named, out);
            }
        }
        _ => {}
    }
}

/// The site a host belongs to: its registrable domain by a rule of thumb
/// (two labels, three below `co.uk` and the like), an address as it is.
pub(crate) fn site_of(host: &str) -> String {
    const SECOND: [&str; 12] = [
        "co", "com", "org", "net", "gov", "edu", "ac", "gob", "or", "ne", "go", "gouv",
    ];
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.contains(':') || host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    let keep = if n > 2 && labels[n - 1].len() == 2 && SECOND.contains(&labels[n - 2]) {
        3
    } else {
        2
    };
    labels[n.saturating_sub(keep)..].join(".")
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-_.~+/=%".contains(&b)
}

/// The values in a message that could be tokens; `None`: too many.
fn values_in(bytes: &[u8]) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    collect(bytes, 0, &mut out);
    (out.len() <= MAX_VALUES).then_some(out)
}

fn collect(bytes: &[u8], depth: u32, out: &mut BTreeSet<String>) {
    for run in bytes.split(|b| !token_byte(*b)) {
        if run.len() < MIN || out.len() > MAX_VALUES {
            continue;
        }
        // Only ASCII is left in a run.
        let run = std::str::from_utf8(run).unwrap_or_default();
        add_value(run, out);
        // Also without what it was glued to: a name, a path, `.gif`.
        for part in run.split(['=', '/']) {
            add_value(part, out);
        }
        for part in run.split(|c: char| !c.is_ascii_alphanumeric()) {
            add_value(part, out);
        }
        if depth >= 2 {
            continue;
        }
        if run.contains('%') {
            let plain = oxytalon_active::encode::url_decode(run);
            if plain != run {
                collect(plain.as_bytes(), depth + 1, out);
            }
        }
        // Base64 as the whole run, after a name, or as part of a path.
        let bare = run.trim_end_matches('=');
        let value = bare.rsplit_once('=').map_or("", |(_, v)| v);
        let path = bare.contains('/').then(|| bare.split(['/', '.']));
        for part in [bare, value].into_iter().chain(path.into_iter().flatten()) {
            if let Some(plain) = from_base64(part) {
                collect(&plain, depth + 1, out);
            }
        }
    }
}

/// Some bytes as they are and with their encodings undone, to look for a
/// value of any form in.
fn readings(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![bytes.to_vec()];
    let mut from = 0;
    for _ in 0..3 {
        let upto = out.len();
        for i in from..upto {
            let mut plain = Vec::new();
            if out[i].contains(&b'%') || out[i].contains(&b'+') {
                let text = String::from_utf8_lossy(&out[i]);
                let undone = oxytalon_active::encode::url_decode(&text);
                if undone.as_bytes() != out[i] {
                    plain.push(undone.into_bytes());
                }
            }
            let mut inner = Vec::new();
            for run in out[i].split(|b| !token_byte(*b)) {
                let run = std::str::from_utf8(run).unwrap_or_default();
                let bare = run.trim_end_matches('=');
                let value = bare.rsplit_once('=').map_or("", |(_, v)| v);
                let path = bare.contains('/').then(|| bare.split(['/', '.']));
                for part in [bare, value].into_iter().chain(path.into_iter().flatten()) {
                    if let Some(p) = printable_base64(part, MIN_MATCH) {
                        inner.extend_from_slice(&p);
                        inner.push(b'\n');
                    }
                }
            }
            if !inner.is_empty() {
                plain.push(inner);
            }
            out.extend(plain);
        }
        from = upto;
    }
    out
}

/// Whether bytes in lower case hold a value. A short one has to stand on
/// its own: inside a longer word it is chance.
pub(crate) fn holds(hay: &[u8], value: &str) -> bool {
    if value.len() < MIN {
        contains(hay, value)
    } else {
        find(hay, value.to_ascii_lowercase().as_bytes()).is_some()
    }
}

fn add_value(s: &str, out: &mut BTreeSet<String>) {
    let s = s.trim_matches(['.', '/', '=', '%', '~', '+']);
    let has = |f: fn(&u8) -> bool| s.as_bytes().iter().any(f);
    let mixed = has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase);
    if (MIN..=MAX).contains(&s.len()) && (has(u8::is_ascii_digit) || (mixed && s.len() >= 20)) {
        out.insert(s.to_string());
    }
}

/// Base64 that holds printable text.
fn from_base64(s: &str) -> Option<Vec<u8>> {
    printable_base64(s, MIN)
}

fn printable_base64(s: &str, min: usize) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=').replace('-', "+").replace('_', "/");
    let plain = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(s)
        .ok()?;
    let printable = |b: &u8| matches!(b, b' '..=b'~' | b'\r' | b'\n' | b'\t');
    (plain.len() >= min && plain.iter().all(printable)).then_some(plain)
}

/// How a value can stand in captured bytes.
fn forms(value: &str) -> Vec<String> {
    let mut out = vec![value.to_string()];
    if value.contains(['+', '/', '=']) {
        out.push(
            value
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D"),
        );
    }
    out
}

/// Where a value stands on its own in some bytes (not inside a longer one).
fn positions(hay: &[u8], value: &str) -> Vec<usize> {
    let hay = hay.to_ascii_lowercase();
    let v = value.to_ascii_lowercase().into_bytes();
    let inside = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || b"-_".contains(b));
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = find(&hay[at..], &v) {
        let p = at + i;
        if !inside(p.checked_sub(1).and_then(|i| hay.get(i))) && !inside(hay.get(p + v.len())) {
            out.push(p);
        }
        at = p + 1;
    }
    out
}

fn find(hay: &[u8], v: &[u8]) -> Option<usize> {
    let first = *v.first()?;
    let last = hay.len().checked_sub(v.len())?;
    (0..=last).find(|&i| hay[i] == first && &hay[i..i + v.len()] == v)
}

fn contains(hay: &[u8], value: &str) -> bool {
    !positions(hay, value).is_empty()
}

/// Whether a name is one that credentials go by.
fn credential_name(name: &str) -> bool {
    const WORDS: [&str; 12] = [
        "token", "secret", "session", "sess", "cookie", "csrf", "xsrf", "api-key", "api_key",
        "apikey", "jwt", "passw",
    ];
    let name = name.to_ascii_lowercase();
    WORDS.iter().any(|w| name.contains(w))
        || name.match_indices("auth").any(|(i, _)| {
            let rest = &name[i + 4..];
            !rest.starts_with("or") || rest.starts_with("oriz")
        })
}

/// Whether a head has a value in a header that credentials go in.
fn header_credential(head: &[u8], value: &str) -> bool {
    positions(head, value).into_iter().any(|p| {
        let start = head[..p]
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i + 1);
        let line = String::from_utf8_lossy(&head[start..p]);
        line.trim_start_matches(':')
            .split_once(':')
            .is_some_and(|(n, _)| credential_name(n))
            || secret_at(head, p, value.len())
            || named(head, p)
    })
}

/// Whether some bytes have a value under a name that credentials go by, or
/// one that looks like a credential by itself.
fn names_credential(bytes: &[u8], value: &str) -> bool {
    positions(bytes, value)
        .into_iter()
        .any(|p| named(bytes, p) || secret_at(bytes, p, value.len()))
}

/// The name before a value: a parameter, a JSON key, a form field.
fn named(bytes: &[u8], p: usize) -> bool {
    let from = p.saturating_sub(NAME_REACH);
    let before = &bytes[from..p];
    let start = before
        .iter()
        .rposition(|b| b",&?{;<\n".contains(b))
        .map_or(0, |i| i + 1);
    credential_name(&String::from_utf8_lossy(&before[start..]))
}

fn secret_at(bytes: &[u8], p: usize, len: usize) -> bool {
    let from = p.saturating_sub(NAME_REACH);
    let window = &bytes[from..bytes.len().min(p + len + NAME_REACH)];
    let (a, b) = (p - from, p - from + len);
    let hit = |s: usize, e: usize| s < b && a < e;
    oxytalon_scan::redact::find_jwts(window)
        .into_iter()
        .any(|(s, e)| hit(s, e))
        || oxytalon_scan::redact::find_secrets(window)
            .iter()
            .any(|m| hit(m.start, m.end))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "a81f0c55d2e94b7fb3aa";

    #[test]
    fn values_are_found_however_they_are_wrapped() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(format!("user:{TOKEN}"));
        for text in [
            format!("Cookie: sid={TOKEN}; x=1"),
            format!("GET /log/{TOKEN}/x HTTP/1.1"),
            format!("GET /log/{TOKEN}.gif HTTP/1.1"),
            format!("GET /log-{TOKEN}_1 HTTP/1.1"),
            format!("{{\"q\":\"{TOKEN}\"}}"),
            format!("next=%2Fa%3Ft%3D{TOKEN}%26b"),
            format!("Authorization: Basic {b64}"),
            format!("d={b64}"),
            format!("GET /log/{b64}.gif HTTP/1.1"),
        ] {
            let v = values_in(text.as_bytes()).unwrap();
            assert!(v.contains(TOKEN), "{text}: {v:?}");
        }
        assert!(
            values_in(b"GET /index.html HTTP/1.1\r\nAccept: text/html\r\n")
                .unwrap()
                .is_empty()
        );
        let many: String = (0..3000).map(|i| format!("value-number-{i:08} ")).collect();
        assert!(values_in(many.as_bytes()).is_none());
    }

    #[test]
    fn a_stored_value_is_found_whatever_its_letters() {
        let secret = "p@ss w0rd!";
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let twice = b64(&b64(&format!("me:{secret}")));
        for text in [
            format!("{{\"q\":\"{secret}\"}}"),
            "GET /?q=p%40ss+w0rd%21 HTTP/1.1".to_string(),
            "GET /?q=p%2540ss%2520w0rd%2521 HTTP/1.1".to_string(),
            format!("Authorization: Basic {}", b64(&format!("me:{secret}"))),
            format!("GET /x/{}.gif HTTP/1.1", b64(secret)),
            format!("d={twice}"),
        ] {
            let found = readings(text.as_bytes())
                .iter()
                .any(|r| holds(&r.to_ascii_lowercase(), secret));
            assert!(found, "{text}");
        }
        assert!(!holds(b"the hunter2xx case", "hunter2x"));
    }

    #[test]
    fn a_credential_is_told_by_its_place() {
        for head in [
            format!("GET / HTTP/1.1\r\nCookie: a=1; id={TOKEN}\r\n\r\n"),
            format!("HTTP/1.1 200 OK\r\nSet-Cookie: id={TOKEN}; Path=/\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nX-Api-Key: {TOKEN}\r\n\r\n"),
            format!(":method: GET\r\nauthorization: Bearer {TOKEN}\r\n\r\n"),
            format!("GET /?a=1&reset_token={TOKEN} HTTP/1.1\r\n\r\n"),
        ] {
            assert!(header_credential(head.as_bytes(), TOKEN), "{head}");
        }
        for body in [
            format!("{{\"id\":1,\"access_token\": \"{TOKEN}\"}}"),
            format!("a=1&csrf={TOKEN}"),
            format!("<input type=\"hidden\" name=\"csrf\" value=\"{TOKEN}\">"),
        ] {
            assert!(names_credential(body.as_bytes(), TOKEN), "{body}");
        }
        for other in [
            format!("{{\"author\":\"{TOKEN}\"}}"),
            format!("<a href=\"/static/{TOKEN}.js\">"),
            // Part of a longer value is not the value.
            format!("token={TOKEN}ff"),
            format!("{{\"token\":\"x\",\"build\":\"{TOKEN}\"}}"),
        ] {
            assert!(!names_credential(other.as_bytes(), TOKEN), "{other}");
        }
        assert!(!header_credential(
            b"GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0 AppleWebKit/537.36\r\n\r\n",
            "AppleWebKit/537.36"
        ));
    }

    #[test]
    fn hosts_of_one_domain_are_one_site() {
        assert_eq!(site_of("API.shop.test"), site_of("login.shop.test."));
        assert_eq!(site_of("a.shop.co.uk"), "shop.co.uk");
        assert_ne!(site_of("a.co.uk"), site_of("b.co.uk"));
        assert_ne!(site_of("10.0.0.1"), site_of("10.1.0.1"));
        assert_eq!(site_of("localhost"), "localhost");
    }

    #[test]
    fn an_address_goes_to_its_own_host_and_the_rest_everywhere() {
        let all = Hosts::from(["a.test".to_string(), "b.test".to_string()]);
        let mut out = Vec::new();
        split_args(
            &serde_json::json!({
                "url": "https://a.test/x",
                "payload": "https://a.test/x",
                "params": "{\"seeds\":[\"https://b.test/y\"]}",
                "target": "https://b.test/?to=https://a.test/",
            }),
            false,
            &all,
            &mut out,
        );
        let to = |s: &str| {
            out.iter()
                .filter(|p| p.bytes == s.as_bytes())
                .map(|p| p.hosts.len())
                .collect::<Vec<_>>()
        };
        assert_eq!(to("https://a.test/x"), [2, 1]);
        assert_eq!(to("https://b.test/y"), [1]);
        assert_eq!(to("https://b.test/?to=https://a.test/"), [2]);
    }
}
