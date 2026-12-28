//! The engine's hook stages: match-and-replace rules and the intercept
//! queue. The proxy runs them in that order, after its scope check and
//! before it checks scope again on the result.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::Instant;

use oxytalon_model::{
    CapturedMessage, Error, ErrorCode, HookEvent, NewFlow, NewWsMessage, Origin, WsDirection,
};
use oxytalon_proxy::pipeline::{HeadLines, set_content_length, split_raw};
use oxytalon_proxy::{
    BoxFuture, Direction, Interest, Message, Outcome, Stage, Verdict, WsAction, WsVerdict,
};
use oxytalon_store::{
    MatchKind, MatchReplaceRule, Query, RuleDirection, RulePart, WsMatchReplaceRule,
};
use regex::bytes::{NoExpand, Regex, RegexBuilder};
use serde::Serialize;
use tokio::sync::oneshot;

use crate::rule_transform::{
    CompiledTransform, Decoded, Piece, RestoreStage, Transforms, form_encode, outside_tags,
    percent_decode,
};
use oxytalon_model::Role;

use crate::proxy::{Whose, own_person};
use crate::{Engine, EventKind};

/// Compiled patterns are capped so one rule cannot use unbounded memory.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Whether filter `q` selects a message on its way.
pub(crate) fn in_flight(q: &Query, msg: &Message) -> bool {
    q.matches_flow_of(None, &flow_view(msg), msg.person.as_deref())
}

/// The flow a message belongs to, as far as it is known, for evaluating
/// flow-query filters in memory.
pub(crate) fn flow_view(msg: &Message) -> NewFlow {
    let this = CapturedMessage {
        head: msg.head.clone(),
        body: msg.body.clone().unwrap_or_default(),
        body_truncated: false,
        trailers: Vec::new(),
    };
    let (request, response) = match msg.direction {
        Direction::Request => (this, None),
        Direction::Response => (msg.request.clone().unwrap_or_default(), Some(this)),
    };
    NewFlow {
        origin: Origin::Proxy,
        scheme: msg.scheme,
        host: msg.host.clone(),
        port: msg.port,
        ip: msg.ip,
        http_version: msg.version,
        method: msg.method.clone(),
        target: msg.target.clone(),
        request,
        status: msg.status(),
        response,
        started_ms: 0,
        ttfb_ms: None,
        duration_ms: None,
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

fn direction_of(d: RuleDirection) -> Direction {
    match d {
        RuleDirection::Request => Direction::Request,
        RuleDirection::Response => Direction::Response,
    }
}

// ---------------------------------------------------------------------------
// Match and replace

/// A rule ready to apply.
#[derive(Debug)]
pub(crate) struct CompiledRule {
    name: String,
    direction: Direction,
    part: RulePart,
    header_name: Option<String>,
    regex: Regex,
    literal: bool,
    replacement: Vec<u8>,
    filter: Option<Query>,
    update_content_length: bool,
    /// A header-line rule with an empty pattern: the name of the header it
    /// adds (its replacement line) when the message has none of that name.
    adds_header: Option<Vec<u8>>,
    /// Transform the match instead of replacing it with text.
    transform: Option<CompiledTransform>,
}

pub(crate) fn compile_rule(r: &MatchReplaceRule) -> Result<CompiledRule, Error> {
    let s = &r.spec;
    let pattern = match s.match_kind {
        MatchKind::Literal => regex::escape(&s.pattern),
        MatchKind::Regex => s.pattern.clone(),
    };
    let regex = RegexBuilder::new(&pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| Error::invalid(format!("rule {:?}: invalid pattern: {e}", s.name)))?;
    let filter = s.filter.as_deref().map(Query::parse).transpose()?;
    let transform = s
        .transform
        .as_ref()
        .map(|t| CompiledTransform::new(t, regex.captures_len()))
        .transpose()
        .map_err(|e| Error::invalid(format!("rule {:?}: {e}", s.name)))?;
    Ok(CompiledRule {
        transform,
        name: s.name.clone(),
        direction: direction_of(s.direction),
        part: s.part,
        header_name: s.header_name.clone(),
        regex,
        literal: s.match_kind == MatchKind::Literal,
        replacement: s.replacement.clone().into_bytes(),
        filter,
        update_content_length: s.update_content_length,
        adds_header: (s.pattern.is_empty() && s.part == RulePart::HeaderLine)
            .then(|| oxytalon_store::added_header_name(&s.replacement))
            .flatten()
            .map(|n| n.as_bytes().to_vec()),
    })
}

impl CompiledRule {
    /// A value of the head or the body with every match replaced; `None`
    /// when nothing changes.
    fn replace(&self, input: &[u8], in_head: bool, run: &mut Transforms) -> Option<Vec<u8>> {
        if self.transform.is_some() {
            let mut out = Vec::with_capacity(input.len());
            for p in self.transformed(input, in_head, run)? {
                match p {
                    Piece::Kept(b) => out.extend_from_slice(b),
                    Piece::New(b) => out.extend_from_slice(&b),
                    Piece::Marked { markup, was } => {
                        out.extend_from_slice(&markup);
                        run.mark(in_head, markup, was.to_vec());
                    }
                }
            }
            return (out != input).then_some(out);
        }
        if !self.regex.is_match(input) {
            return None;
        }
        let out = if self.literal {
            self.regex
                .replace_all(input, NoExpand(&self.replacement))
                .into_owned()
        } else {
            self.regex
                .replace_all(input, self.replacement.as_slice())
                .into_owned()
        };
        (out != input).then_some(out)
    }

    /// The input with the transform run on every match (or the match's
    /// group); `None` when it ran on none.
    fn transformed<'a>(
        &self,
        input: &'a [u8],
        in_head: bool,
        run: &mut Transforms,
    ) -> Option<Vec<Piece<'a>>> {
        let t = self.transform.as_ref()?;
        let mut pieces = Vec::new();
        let mut at = 0;
        for c in self.regex.captures_iter(input) {
            let Some(m) = c.get(t.group).filter(|m| !m.is_empty()) else {
                continue;
            };
            match run.one(t, m.as_bytes(), in_head) {
                Ok(p) => {
                    pieces.push(Piece::Kept(&input[at..m.start()]));
                    pieces.push(p);
                    at = m.end();
                }
                Err(why) => run.note(format!("{}: {why}", self.name)),
            }
        }
        (!pieces.is_empty()).then(|| {
            pieces.push(Piece::Kept(&input[at..]));
            pieces
        })
    }

    /// A form-encoded value (as in the message) with the rule applied to
    /// what it decodes to, form-encoded again.
    fn replace_param(&self, raw: &[u8], in_head: bool, run: &mut Transforms) -> Option<Vec<u8>> {
        // Decoded by an earlier rule: the tags encode it, so the text is
        // matched and replaced as it stands.
        if oxytalon_transform::has_tags(raw) && run.decoded_any() {
            return self.replace(raw, in_head, run);
        }
        let Some(t) = &self.transform else {
            let text = percent_decode(raw, false);
            return self.replace(&text, in_head, run).map(|n| form_encode(&n));
        };
        let text = percent_decode(raw, t.keeps_plus);
        let pieces = self.transformed(&text, in_head, run)?;
        let mut out = Vec::with_capacity(raw.len());
        for p in pieces {
            match p {
                Piece::Kept(b) => out.extend_from_slice(&form_encode(b)),
                Piece::New(b) => out.extend_from_slice(&form_encode(&b)),
                Piece::Marked { markup, was } => {
                    let markup = oxytalon_transform::wrap("urlencode_plus", &[], &markup);
                    out.extend_from_slice(&markup);
                    // The whole value goes back exactly as it was written.
                    let was = if was.len() == text.len() {
                        raw.to_vec()
                    } else {
                        form_encode(was)
                    };
                    run.mark(in_head, markup, was);
                }
            }
        }
        (out != raw).then_some(out)
    }

    /// Apply to a head (and body). Returns whether anything changed.
    fn apply(
        &self,
        h2: bool,
        head: &mut Vec<u8>,
        body: &mut Option<Vec<u8>>,
        run: &mut Transforms,
    ) -> bool {
        match self.part {
            RulePart::Body => {
                let Some(b) = body.as_mut() else {
                    return false;
                };
                match self.replace(b, false, run) {
                    Some(new) => {
                        *b = new;
                        true
                    }
                    None => false,
                }
            }
            RulePart::Head => {
                let (_, rest) = split_raw(head);
                let (text, end) = strip_end(&head[..head.len() - rest.len()]);
                match self.replace(text, true, run) {
                    Some(mut new) => {
                        new.extend_from_slice(end);
                        new.extend_from_slice(&rest);
                        *head = new;
                        true
                    }
                    None => false,
                }
            }
            RulePart::ParamName | RulePart::ParamValue => self.apply_params(h2, head, body, run),
            RulePart::HeaderLine if self.adds_header.is_some() => self.add_header(h2, head),
            RulePart::StartLine | RulePart::Header | RulePart::HeaderLine => {
                let mut lines = HeadLines::parse(head);
                let mut changed = false;
                let mut keep = Vec::with_capacity(lines.lines.len());
                for (i, line) in lines.lines.iter().enumerate() {
                    let start = if h2 {
                        line.first() == Some(&b':')
                    } else {
                        i == 0
                    };
                    let new = match self.part {
                        RulePart::StartLine if start => self.replace(line, true, run),
                        RulePart::HeaderLine if !start => self.replace(line, true, run),
                        RulePart::Header if !start => self.replace_value(line, run),
                        _ => None,
                    };
                    match new {
                        // An emptied header line is removed.
                        Some(n) if n.is_empty() && self.part == RulePart::HeaderLine => {
                            changed = true;
                        }
                        Some(n) => {
                            changed = true;
                            keep.push(n);
                        }
                        None => keep.push(line.clone()),
                    }
                }
                if changed {
                    lines.lines = keep;
                    *head = lines.render();
                }
                changed
            }
        }
    }

    /// An empty-pattern header-line rule: append the replacement as a header
    /// line unless one of that name is there (HTTP/2 heads get the name in
    /// lower case).
    fn add_header(&self, h2: bool, head: &mut Vec<u8>) -> bool {
        let Some(name) = self.adds_header.as_deref() else {
            return false;
        };
        let mut lines = HeadLines::parse(head);
        let present = lines.lines.iter().enumerate().any(|(i, line)| {
            let start = if h2 {
                line.first() == Some(&b':')
            } else {
                i == 0
            };
            !start
                && HeadLines::name(line)
                    .trim_ascii()
                    .eq_ignore_ascii_case(name)
        });
        if present || lines.lines.is_empty() {
            return false;
        }
        let mut line = self.replacement.clone();
        if h2 {
            line[..name.len()].make_ascii_lowercase();
        }
        lines.lines.push(line);
        *head = lines.render();
        true
    }

    /// Parameter parts: the query of the request target and, when the body
    /// is `application/x-www-form-urlencoded`, the form parameters.
    fn apply_params(
        &self,
        h2: bool,
        head: &mut Vec<u8>,
        body: &mut Option<Vec<u8>>,
        run: &mut Transforms,
    ) -> bool {
        let mut lines = HeadLines::parse(head);
        let mut changed = false;
        let mut form = false;
        for (i, line) in lines.lines.iter_mut().enumerate() {
            let target = if h2 {
                line.starts_with(b":path:")
            } else {
                i == 0
            };
            if target {
                if let Some(new) = self.rewrite_target_line(h2, line, run) {
                    *line = new;
                    changed = true;
                }
                continue;
            }
            let name = HeadLines::name(line);
            if !(h2 && i == 0 && line.first() == Some(&b':'))
                && name.trim_ascii().eq_ignore_ascii_case(b"content-type")
                && line[name.len()..]
                    .to_ascii_lowercase()
                    .windows(33)
                    .any(|w| w == b"application/x-www-form-urlencoded")
            {
                form = true;
            }
        }
        if changed {
            *head = lines.render();
        }
        if form
            && let Some(b) = body.as_mut()
            && let Some(new) = self.rewrite_params(b, false, run)
        {
            *b = new;
            changed = true;
        }
        changed
    }

    /// The start line (`METHOD target VERSION`) or `:path: target` with the
    /// target's query rewritten.
    fn rewrite_target_line(&self, h2: bool, line: &[u8], run: &mut Transforms) -> Option<Vec<u8>> {
        let (from, to) = if h2 {
            let mut at = b":path:".len();
            while matches!(line.get(at), Some(b' ' | b'\t')) {
                at += 1;
            }
            (at, line.len())
        } else {
            let a = line.iter().position(|b| *b == b' ')? + 1;
            let len = outside_tags(&line[a..])
                .find(|(_, b)| *b == b' ')
                .map_or(line.len() - a, |(i, _)| i);
            (a, a + len)
        };
        let target = &line[from..to];
        let q = target.iter().position(|b| *b == b'?')? + 1;
        let end = outside_tags(&target[q..])
            .find(|(_, b)| *b == b'#')
            .map_or(target.len(), |(i, _)| q + i);
        let query = self.rewrite_params(&target[q..end], true, run)?;
        let mut out = line[..from + q].to_vec();
        out.extend_from_slice(&query);
        out.extend_from_slice(&line[from + end..]);
        Some(out)
    }

    /// `name=value&...` with the matching names or values replaced (decoded
    /// for the match, form-encoded again); untouched pairs keep their bytes.
    fn rewrite_params(&self, raw: &[u8], in_head: bool, run: &mut Transforms) -> Option<Vec<u8>> {
        let mut changed = false;
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut from = 0;
        let ends: Vec<usize> = outside_tags(raw)
            .filter(|(_, b)| *b == b'&')
            .map(|(i, _)| i)
            .chain([raw.len()])
            .collect();
        for end in ends {
            let pair = &raw[from..end];
            from = end + 1;
            let (name, value) = match pair.iter().position(|b| *b == b'=') {
                Some(i) => (&pair[..i], Some(&pair[i + 1..])),
                None => (pair, None),
            };
            let new = match self.part {
                RulePart::ParamName if !pair.is_empty() => {
                    self.replace_param(name, in_head, run).map(|mut p| {
                        if p.is_empty() {
                            return p;
                        }
                        if let Some(v) = value {
                            p.push(b'=');
                            p.extend_from_slice(v);
                        }
                        p
                    })
                }
                RulePart::ParamValue => value.and_then(|v| {
                    self.replace_param(v, in_head, run)
                        .map(|n| [name, b"=", &n].concat())
                }),
                _ => None,
            };
            match new {
                // A name replaced by nothing removes the parameter.
                Some(p) if p.is_empty() => changed = true,
                Some(p) => {
                    changed = true;
                    out.push(p);
                }
                None => out.push(pair.to_vec()),
            }
        }
        changed.then(|| out.join(&b'&'))
    }

    /// For [`RulePart::Header`]: replace in the value of a matching line.
    fn replace_value(&self, line: &[u8], run: &mut Transforms) -> Option<Vec<u8>> {
        let name = HeadLines::name(line);
        let wanted = self.header_name.as_deref().unwrap_or_default();
        if name.len() == line.len() || !name.eq_ignore_ascii_case(wanted.as_bytes()) {
            return None;
        }
        let mut at = name.len() + 1;
        while matches!(line.get(at), Some(b' ' | b'\t')) {
            at += 1;
        }
        let value = self.replace(&line[at..], true, run)?;
        let mut out = line[..at].to_vec();
        out.extend_from_slice(&value);
        Some(out)
    }
}

/// Split the final empty line (and the line ending before it) off a head.
fn strip_end(head: &[u8]) -> (&[u8], &[u8]) {
    for end in [&b"\r\n\r\n"[..], b"\n\r\n", b"\r\n\n", b"\n\n"] {
        if let Some(text) = head.strip_suffix(end) {
            return (text, &head[text.len()..]);
        }
    }
    (head, &[])
}

pub(crate) struct MatchReplaceStage(pub(crate) Weak<Engine>);

impl MatchReplaceStage {
    fn rules(&self) -> Arc<Vec<CompiledRule>> {
        match self.0.upgrade() {
            Some(e) => e.compiled_rules(),
            None => Arc::new(Vec::new()),
        }
    }
}

impl Stage for MatchReplaceStage {
    fn name(&self) -> &'static str {
        "match_replace"
    }

    fn interest(&self, msg: &Message) -> Interest {
        self.rules()
            .iter()
            .filter(|r| r.direction == msg.direction)
            .map(|r| {
                if r.part == RulePart::Body
                    || r.part.is_param()
                    || r.update_content_length
                    || r.filter.as_ref().is_some_and(Query::needs_body)
                {
                    Interest::Body
                } else {
                    Interest::Head
                }
            })
            .max()
            .unwrap_or(Interest::None)
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        let rules = self.rules();
        let limits = self.limits();
        let mut workflows = None;
        for r in rules.iter().filter(|r| r.direction == msg.direction) {
            if let Some(t) = &r.transform {
                workflows = Some(workflows.unwrap_or(false) || t.workflows().next().is_some());
            }
        }
        let Some(workflows) = workflows else {
            let mut run = Transforms::new(Default::default(), None);
            return Box::pin(std::future::ready(
                apply_rules(&rules, msg, &limits, &mut run).verdict(msg, run),
            ));
        };
        let mut run = match self.0.upgrade() {
            Some(e) => e.transforms(workflows),
            None => return Box::pin(std::future::ready(Verdict::pass())),
        };
        // A workflow's script may take a while: not on the proxy's threads.
        let msg = msg.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                apply_rules(&rules, &msg, &limits, &mut run).verdict(&msg, run)
            })
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "match-and-replace rules failed");
                Verdict::pass()
            })
        })
    }
}

/// What the rules made of a message.
struct Applied {
    /// The names of the rules that changed it.
    rules: Vec<String>,
    head: Vec<u8>,
    /// The body, when a rule changed it.
    body: Option<Vec<u8>>,
    detail: String,
    /// Round trips were all the rules did.
    only_decoded: bool,
}

/// Run the rules for `msg`'s direction, in order.
fn apply_rules(
    rules: &[CompiledRule],
    msg: &Message,
    limits: &oxytalon_http::DecodeLimits,
    run: &mut Transforms,
) -> Applied {
    let view = flow_view(msg);
    let rules: Vec<&CompiledRule> = rules
        .iter()
        .filter(|r| {
            r.direction == msg.direction
                && r.filter
                    .as_ref()
                    .is_none_or(|q| q.matches_flow_of(None, &view, msg.person.as_deref()))
        })
        .collect();
    let mut head = msg.head.clone();
    // Body rules see the decoded body when the message has chunked
    // framing or a content coding that can be undone completely.
    // Only decode when a body rule applies to this message.
    let has_body_rule = rules
        .iter()
        .any(|r| r.part == RulePart::Body || r.part.is_param());
    let decoded = match (&msg.body, has_body_rule) {
        (Some(b), true) => {
            let d = oxytalon_http::decode_message(&msg.head, b, false, limits);
            if d.changed() && d.complete && d.remaining.is_empty() {
                Ok(d)
            } else {
                Err(d)
            }
        }
        _ => Err(oxytalon_http::Decoded::default()),
    };
    let start = match &decoded {
        Ok(d) => Some(d.body.clone()),
        Err(_) => msg.body.clone(),
    };
    let restores = |r: &CompiledRule| r.transform.as_ref().is_some_and(|t| t.restores());
    run.begin(&head, start.as_deref(), rules.iter().any(|r| restores(r)));
    let mut body = start.clone();
    let mut applied = Vec::new();
    let mut only_decoded = true;
    for r in rules {
        let before = body.as_ref().map(Vec::len);
        if r.apply(msg.is_h2(), &mut head, &mut body, run) {
            // A parameter rule re-encodes form bodies: their length follows,
            // as it does for text that is encoded again later.
            let grown = (r.part.is_param() || restores(r)) && body.as_ref().map(Vec::len) != before;
            if (r.update_content_length || grown)
                && decoded.is_err()
                && let Some(b) = &body
            {
                head = set_content_length(&head, b.len());
            }
            only_decoded &= restores(r);
            applied.push(r.name.clone());
        }
    }
    // What the flow's hook event says beyond the rule names.
    let mut detail = format!("rules: {}", applied.join(", "));
    let body_changed = body != start;
    let body = match (&decoded, body_changed) {
        (_, false) => None,
        (Err(d), true) => {
            if !d.remaining.is_empty() || !d.notes.is_empty() {
                detail.push_str(&format!(
                    "; body rules applied to the body as received: {}",
                    d.summary()
                ));
            }
            body
        }
        (Ok(d), true) => {
            let b = body.unwrap_or_default();
            head = without_codings(&head, msg.is_h2(), b.len());
            detail.push_str(&format!(
                "; body decoded ({}) to apply rules, sent without {}, Content-Length: {}",
                d.undone.join(", "),
                if msg.is_h2() {
                    "Content-Encoding"
                } else {
                    "Content-Encoding and Transfer-Encoding"
                },
                b.len()
            ));
            Some(b)
        }
    };
    Applied {
        rules: applied,
        head,
        body,
        detail,
        only_decoded,
    }
}

impl Applied {
    /// The verdict for `msg`; what the rules decoded is left for
    /// [`RestoreStage`].
    fn verdict(self, msg: &Message, run: Transforms) -> Verdict {
        let notes = run.notes();
        let event = |action: &str, detail: String| {
            Some(HookEvent {
                stage: "match_replace".into(),
                action: action.into(),
                direction: msg.direction.as_str().into(),
                actor: None,
                detail: Some(detail),
            })
        };
        if self.rules.is_empty() {
            return Verdict {
                outcome: Outcome::Pass,
                event: notes.and_then(|n| event("not_transformed", n)),
            };
        }
        let mut detail = self.detail.clone();
        if let Some(d) = self.decoded(msg, run) {
            detail.push_str(&format!(
                "; {} value{} decoded, encoded again before sending",
                d.len(),
                if d.len() == 1 { "" } else { "s" }
            ));
            msg.handoff.set(d);
        }
        if let Some(n) = notes {
            detail.push_str("; not transformed: ");
            detail.push_str(&n);
        }
        Verdict {
            outcome: Outcome::Replace {
                head: self.head,
                body: self.body,
            },
            event: event("modified", detail),
        }
    }

    fn decoded(&self, msg: &Message, run: Transforms) -> Option<Decoded> {
        run.finish(self.only_decoded.then(|| {
            (
                (
                    self.head.clone(),
                    self.body.clone().or_else(|| msg.body.clone()),
                ),
                (msg.head.clone(), msg.body.clone()),
            )
        }))
    }
}

impl MatchReplaceStage {
    fn limits(&self) -> oxytalon_http::DecodeLimits {
        self.0
            .upgrade()
            .map(|e| e.decode_limits())
            .unwrap_or_default()
    }
}

/// A head for a decoded body: `Content-Encoding` removed (and, for
/// HTTP/1.x, `Transfer-Encoding`), `Content-Length` set to `len`.
pub(crate) fn without_codings(head: &[u8], h2: bool, len: usize) -> Vec<u8> {
    let mut lines = HeadLines::parse(head);
    let mut keep = Vec::with_capacity(lines.lines.len());
    for (i, line) in lines.lines.iter().enumerate() {
        let start = if h2 {
            line.first() == Some(&b':')
        } else {
            i == 0
        };
        let name = HeadLines::name(line);
        let drop = !start
            && (name.trim_ascii().eq_ignore_ascii_case(b"content-encoding")
                || (!h2 && name.trim_ascii().eq_ignore_ascii_case(b"transfer-encoding")));
        if !drop {
            keep.push(line.clone());
        }
    }
    lines.lines = keep;
    let mut out = set_content_length(&lines.render(), len);
    if len == 0
        && !h2
        && !HeadLines::parse(&out).lines.iter().any(|l| {
            HeadLines::name(l)
                .trim_ascii()
                .eq_ignore_ascii_case(b"content-length")
        })
    {
        // `set_content_length` adds no header for an empty body; a response
        // without one would be read until the connection closes.
        let mut l = HeadLines::parse(&out);
        l.lines.push(b"Content-Length: 0".to_vec());
        out = l.render();
    }
    out
}

// ---------------------------------------------------------------------------
// Intercept

/// Intercept settings. Off when the engine starts, unless the interception
/// rules say `on_start: restore` (the last settings are kept in the setting
/// `intercept.last`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct InterceptSettings {
    pub enabled: bool,
    /// Hold only messages of flows matching this query (all when unset).
    pub filter: Option<String>,
    /// Hold responses too, not only requests.
    pub responses: bool,
    /// Hold WebSocket text and binary messages too: client-to-server ones,
    /// and server-to-client ones with `responses`. The filter matches the
    /// connection's handshake flow.
    pub websockets: bool,
}

/// A held message.
#[derive(Debug, Clone, Serialize)]
pub struct HeldItem {
    pub id: u64,
    /// `request` or `response`; for WebSocket messages `to_server` or
    /// `to_client`.
    pub direction: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub target: String,
    /// `HTTP/1.1` or `HTTP/2` (whose heads are rendered header blocks).
    pub http_version: String,
    /// For responses: the status.
    pub status: Option<u16>,
    /// Unix milliseconds when it was held.
    pub held_ms: i64,
    /// Head and body, exactly as they would be forwarded.
    #[serde(skip)]
    pub raw: Vec<u8>,
    pub raw_len: u64,
    /// With a decoded view: the head as held and the body with chunked
    /// framing and content codings undone.
    #[serde(skip)]
    pub decoded_raw: Option<Vec<u8>>,
    /// With a decoded view: what was undone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoding: Option<oxytalon_http::DecodeInfo>,
    /// A WebSocket message: `raw` is its payload (decompressed), `method`
    /// its opcode, `target` the handshake path and `http_version`
    /// `WebSocket`.
    pub websocket: bool,
    /// Whose queue it is in: the person whose listener it came through;
    /// `None` for the shared one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
}

/// What became of several held messages released at once.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReleasedMany {
    pub released: Vec<u64>,
    /// No longer held when their turn came.
    pub gone: Vec<u64>,
}

/// What to do with a held message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterceptDecision {
    Forward,
    /// Forward these bytes (head and body) instead. With
    /// `update_content_length`, `Content-Length` is set to the new body length.
    /// With `decoded`, the body is decoded (as in [`HeldItem::decoded_raw`]):
    /// `Content-Encoding` (and for HTTP/1.x `Transfer-Encoding`) is removed
    /// and `Content-Length` set, as body rules do.
    ForwardEdited {
        raw: Vec<u8>,
        update_content_length: bool,
        decoded: bool,
    },
    Drop,
}

/// How a held message is forwarded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardOptions {
    /// These bytes (head and body) instead of the held ones.
    pub edited: Option<Vec<u8>>,
    /// See [`InterceptDecision::ForwardEdited`].
    pub update_content_length: bool,
    pub decoded: bool,
    /// Hold the response to this request too, whatever the settings, the
    /// filter and the rules say about responses.
    pub hold_response: bool,
}

/// The note on a request whose response is to be held; the response stage
/// reads it from there, so it goes with that one exchange.
const HOLD_RESPONSE: &str = "its response is held next";

/// Whether the request of response `msg` was forwarded with
/// [`ForwardOptions::hold_response`].
fn response_asked_for(msg: &Message) -> bool {
    msg.direction == Direction::Response
        && msg.request_hooks.iter().any(|h| {
            h.stage == "intercept"
                && h.detail
                    .as_deref()
                    .is_some_and(|d| d.ends_with(HOLD_RESPONSE))
        })
}

/// What a person or agent decided about a held message.
struct Decided {
    decision: InterceptDecision,
    actor: Origin,
    hold_response: bool,
}

struct Entry {
    item: HeldItem,
    tx: oneshot::Sender<Decided>,
}

/// One Intercept switch. Everybody on the project's list has their own; the
/// daemon's owner and agents use the one of the shared listeners.
#[derive(Default)]
struct Desk {
    settings: InterceptSettings,
    filter: Option<Query>,
    /// Released with "forward" whose flows are not recorded yet.
    in_flight: usize,
}

#[derive(Default)]
pub(crate) struct Intercept {
    shared: Desk,
    /// By name. Nobody without a listener has one.
    people: BTreeMap<String, Desk>,
    /// The interception rule tables (see `crate::intercept_rules`).
    rules: crate::intercept_rules::CompiledRules,
    /// Everybody's; [`HeldItem::person`] says whose.
    queue: BTreeMap<u64, Entry>,
    next_id: u64,
}

impl Intercept {
    fn desk(&self, person: Option<&str>) -> Option<&Desk> {
        match person {
            None => Some(&self.shared),
            Some(p) => self.people.get(p),
        }
    }

    fn desk_mut(&mut self, person: Option<&str>) -> Option<&mut Desk> {
        match person {
            None => Some(&mut self.shared),
            Some(p) => self.people.get_mut(p),
        }
    }

    pub(crate) fn settings(&self, person: Option<&str>) -> InterceptSettings {
        self.desk(person)
            .map(|d| d.settings.clone())
            .unwrap_or_default()
    }

    pub(crate) fn set(
        &mut self,
        person: Option<&str>,
        settings: InterceptSettings,
        filter: Option<Query>,
    ) {
        let desk = match person {
            None => &mut self.shared,
            Some(p) => self.people.entry(p.to_string()).or_default(),
        };
        desk.settings = settings;
        desk.filter = filter;
    }

    /// Whose switch is on.
    fn switched_on(&self) -> Vec<Option<String>> {
        let people = self.people.iter().map(|(p, d)| (Some(p.clone()), d));
        std::iter::once((None, &self.shared))
            .chain(people)
            .filter(|(_, d)| d.settings.enabled)
            .map(|(p, _)| p)
            .collect()
    }

    /// Released messages of `people` on their way still.
    pub(crate) fn on_their_way(&self, people: &[Option<String>]) -> usize {
        people
            .iter()
            .filter_map(|p| self.desk(p.as_deref()))
            .map(|d| d.in_flight)
            .sum()
    }

    fn all_on_their_way(&self) -> usize {
        self.shared.in_flight + self.people.values().map(|d| d.in_flight).sum::<usize>()
    }

    pub(crate) fn set_rules(&mut self, rules: crate::intercept_rules::CompiledRules) {
        self.rules = rules;
    }

    pub(crate) fn items(&self) -> Vec<HeldItem> {
        self.queue.values().map(|e| e.item.clone()).collect()
    }

    pub(crate) fn item(&self, id: u64) -> Result<HeldItem, Error> {
        self.queue
            .get(&id)
            .map(|e| e.item.clone())
            .ok_or_else(|| not_held(id))
    }

    /// Take an item out of the queue and send it its decision.
    pub(crate) fn decide(
        &mut self,
        id: u64,
        decision: InterceptDecision,
        actor: &Origin,
        hold_response: bool,
    ) -> Result<HeldItem, Error> {
        let entry = self.queue.remove(&id).ok_or_else(|| not_held(id))?;
        // A released WebSocket message is sent at once; no flow to wait for.
        if decision != InterceptDecision::Drop
            && !entry.item.websocket
            && let Some(d) = self.desk_mut(entry.item.person.as_deref())
        {
            d.in_flight += 1;
        }
        // The receiver is gone only if the client left; the item is gone either way.
        let _ = entry.tx.send(Decided {
            decision,
            actor: actor.clone(),
            hold_response,
        });
        Ok(entry.item)
    }

    fn ids(&self) -> Vec<u64> {
        self.queue.keys().copied().collect()
    }

    /// The switch that holds `msg`, if one may.
    fn wants(&self, msg: &Message) -> Option<&Desk> {
        self.desk(msg.person.as_deref()).filter(|d| {
            d.settings.enabled
                && (msg.direction == Direction::Request
                    || d.settings.responses
                    || response_asked_for(msg))
        })
    }

    /// Whether `msg` is held.
    fn holds(&self, msg: &Message) -> bool {
        self.wants(msg).is_some_and(|d| {
            response_asked_for(msg)
                || self.rules.holds(msg) && d.filter.as_ref().is_none_or(|q| in_flight(q, msg))
        })
    }

    /// Whether WebSocket messages going `direction` on the connection whose
    /// handshake is `flow`, through a listener of `person`, are held.
    pub(crate) fn holds_ws(
        &self,
        direction: WsDirection,
        flow: &NewFlow,
        person: Option<&str>,
    ) -> bool {
        self.desk(person).is_some_and(|d| {
            d.settings.enabled
                && d.settings.websockets
                && (direction == WsDirection::ToServer || d.settings.responses)
                && d.filter
                    .as_ref()
                    .is_none_or(|q| q.matches_flow_of(None, flow, person))
        })
    }
}

/// Hold a WebSocket message of the connection whose handshake is `flow`,
/// through a listener of `person`, if intercept holds it; the future resolves with the decision.
pub(crate) fn hold_ws(
    weak: &Weak<Engine>,
    flow: &NewFlow,
    person: Option<&str>,
    m: &NewWsMessage,
) -> BoxFuture<'static, WsVerdict> {
    let forward =
        || -> BoxFuture<'static, WsVerdict> { Box::pin(std::future::ready(WsVerdict::forward())) };
    let Some(engine) = weak.upgrade() else {
        return forward();
    };
    let held = {
        let mut state = engine.intercept();
        state.holds_ws(m.direction, flow, person).then(|| {
            state.next_id += 1;
            let id = state.next_id;
            let item = HeldItem {
                id,
                direction: m.direction.as_str().into(),
                scheme: flow.scheme.as_str().into(),
                host: flow.host.clone(),
                port: flow.port,
                method: m.opcode.as_str().into(),
                target: flow.target.clone(),
                http_version: "WebSocket".into(),
                status: None,
                held_ms: crate::now_ms(),
                raw_len: m.payload.len() as u64,
                raw: m.payload.clone(),
                decoded_raw: None,
                decoding: None,
                websocket: true,
                person: person.map(str::to_string),
            };
            let (tx, rx) = oneshot::channel();
            state.queue.insert(
                id,
                Entry {
                    item: item.clone(),
                    tx,
                },
            );
            (item, rx)
        })
    };
    let Some((item, rx)) = held else {
        // Not held: match-and-replace rules still apply, synchronously.
        let rules = engine.compiled_ws_rules();
        if rules.is_empty() {
            return forward();
        }
        let (payload, names) = apply_ws_rules(&rules, flow, person, m.direction, &m.payload);
        if names.is_empty() {
            return forward();
        }
        let note = format!("match_replace: {}", names.join(", "));
        return Box::pin(std::future::ready(WsVerdict {
            action: WsAction::Replace(payload),
            note: Some(note),
        }));
    };
    engine.publish(
        &Origin::Proxy,
        EventKind::InterceptHeld {
            id: item.id,
            direction: item.direction.clone(),
            method: item.method.clone(),
            host: item.host.clone(),
            port: item.port,
            target: item.target.clone(),
            http_version: item.http_version.clone(),
            person: item.person.clone(),
        },
    );
    let guard = Abandon {
        engine: weak.clone(),
        id: item.id,
        armed: true,
    };
    let started = Instant::now();
    Box::pin(async move {
        // Owned by the future: dropping it before a decision abandons the item.
        let mut guard = guard;
        let Ok(Decided {
            decision, actor, ..
        }) = rx.await
        else {
            return WsVerdict::forward();
        };
        guard.armed = false;
        let note = |action: &str| {
            Some(format!(
                "intercept: {action} by {actor} (item {}, held {} ms)",
                guard.id,
                started.elapsed().as_millis()
            ))
        };
        match decision {
            InterceptDecision::Forward => WsVerdict {
                action: WsAction::Forward,
                note: note("forwarded"),
            },
            InterceptDecision::ForwardEdited { raw, .. } => WsVerdict {
                action: WsAction::Replace(raw),
                note: note("forwarded_edited"),
            },
            InterceptDecision::Drop => WsVerdict {
                action: WsAction::Drop,
                note: note("dropped"),
            },
        }
    })
}

fn not_held(id: u64) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("no held message {id} (it may have been released or its client left)"),
    )
}

pub(crate) struct InterceptStage(pub(crate) Weak<Engine>);

/// Removes an item whose client went away before a decision.
struct Abandon {
    engine: Weak<Engine>,
    id: u64,
    armed: bool,
}

impl Drop for Abandon {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(engine) = self.engine.upgrade() {
            let removed = engine.intercept().queue.remove(&self.id);
            if let Some(entry) = removed {
                engine.publish(
                    &Origin::Proxy,
                    EventKind::InterceptReleased {
                        id: self.id,
                        action: "abandoned".into(),
                        person: entry.item.person,
                    },
                );
            }
        }
    }
}

impl Stage for InterceptStage {
    fn name(&self) -> &'static str {
        "intercept"
    }

    fn interest(&self, msg: &Message) -> Interest {
        match self.0.upgrade() {
            Some(e) if e.intercept().wants(msg).is_some() => Interest::Body,
            _ => Interest::None,
        }
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        let Some(engine) = self.0.upgrade() else {
            return Box::pin(std::future::ready(Verdict::pass()));
        };
        let held = {
            let mut state = engine.intercept();
            state.holds(msg).then(|| {
                state.next_id += 1;
                let id = state.next_id;
                let raw = msg.raw();
                let item = HeldItem {
                    id,
                    direction: msg.direction.as_str().into(),
                    scheme: msg.scheme.as_str().into(),
                    host: msg.host.clone(),
                    port: msg.port,
                    method: msg.method.clone(),
                    target: msg.target.clone(),
                    http_version: msg.version.as_str().into(),
                    status: msg.status(),
                    held_ms: crate::now_ms(),
                    raw_len: raw.len() as u64,
                    raw,
                    decoded_raw: None,
                    decoding: None,
                    websocket: false,
                    person: msg.person.as_deref().map(str::to_string),
                };
                let (tx, rx) = oneshot::channel();
                state.queue.insert(
                    id,
                    Entry {
                        item: item.clone(),
                        tx,
                    },
                );
                (item, rx)
            })
        };
        let Some((item, rx)) = held else {
            return Box::pin(std::future::ready(Verdict::pass()));
        };
        engine.publish(
            &Origin::Proxy,
            EventKind::InterceptHeld {
                id: item.id,
                direction: item.direction.clone(),
                method: item.method.clone(),
                host: item.host.clone(),
                port: item.port,
                target: item.target.clone(),
                http_version: item.http_version.clone(),
                person: item.person.clone(),
            },
        );
        let direction = msg.direction;
        let h2 = msg.is_h2();
        let original_body_len = split_raw(&item.raw).1.len();
        let fixes = engine.intercept().rules.fixes;
        let guard = Abandon {
            engine: self.0.clone(),
            id: item.id,
            armed: true,
        };
        let started = Instant::now();
        let decided = async move {
            // Owned by the future: dropping it before a decision abandons the item.
            let mut guard = guard;
            let Ok(Decided {
                decision,
                actor,
                hold_response,
            }) = rx.await
            else {
                return Verdict::pass();
            };
            guard.armed = false;
            let detail = Some(format!(
                "item {}, held {} ms",
                guard.id,
                started.elapsed().as_millis()
            ));
            let event = |action: &str| {
                Some(HookEvent {
                    stage: "intercept".into(),
                    action: action.into(),
                    direction: direction.as_str().into(),
                    actor: Some(actor.clone()),
                    detail: detail.clone(),
                })
            };
            let mut verdict = match decision {
                InterceptDecision::Forward => Verdict {
                    outcome: Outcome::Pass,
                    event: event("forwarded"),
                },
                InterceptDecision::ForwardEdited {
                    raw,
                    update_content_length,
                    decoded,
                } => {
                    let (mut head, body, notes) =
                        fix_edit(&raw, direction, original_body_len, fixes);
                    let mut event = event("forwarded_edited");
                    if !notes.is_empty()
                        && let Some(e) = event.as_mut()
                    {
                        e.detail = Some(format!(
                            "{}; {}",
                            e.detail.as_deref().unwrap_or_default(),
                            notes.join(", ")
                        ));
                    }
                    if decoded {
                        head = without_codings(&head, h2, body.len());
                        if let Some(e) = event.as_mut() {
                            e.detail = Some(format!(
                                "{}; edited decoded, sent without {}, Content-Length: {}",
                                e.detail.as_deref().unwrap_or_default(),
                                if h2 {
                                    "Content-Encoding"
                                } else {
                                    "Content-Encoding and Transfer-Encoding"
                                },
                                body.len()
                            ));
                        }
                    } else if update_content_length {
                        head = set_content_length(&head, body.len());
                    }
                    Verdict {
                        outcome: Outcome::Replace {
                            head,
                            body: Some(body),
                        },
                        event,
                    }
                }
                InterceptDecision::Drop => Verdict {
                    outcome: Outcome::Drop {
                        reason: format!("{} dropped by intercept ({actor})", direction.as_str()),
                    },
                    event: event("dropped"),
                },
            };
            if hold_response && let Some(e) = verdict.event.as_mut() {
                e.detail = Some(format!(
                    "{}; {HOLD_RESPONSE}",
                    e.detail.as_deref().unwrap_or_default()
                ));
            }
            verdict
        };
        Box::pin(std::future::ready(Verdict {
            outcome: Outcome::Hold(Box::pin(decided)),
            event: None,
        }))
    }
}

/// Apply the queue edit fixes to an edited message before it is forwarded;
/// returns the head, the body and a note for each fix applied.
///
/// - `fix_newlines`: a message with no empty line after its head gets one
///   (the whole edit is then the head), and a request whose body is only
///   CR/LF bytes while it declares no body (no `Transfer-Encoding`, no
///   `Content-Length` or `Content-Length: 0`) is sent without them.
/// - `update_content_length`: when the body length differs from the held
///   message's and the head has no `Transfer-Encoding`, `Content-Length` is
///   set to it (added when missing and the body is not empty).
pub(crate) fn fix_edit(
    raw: &[u8],
    direction: Direction,
    original_body_len: usize,
    fixes: crate::intercept_rules::EditFixes,
) -> (Vec<u8>, Vec<u8>, Vec<&'static str>) {
    let mut notes = Vec::new();
    let has_end = raw_has_empty_line(raw);
    let (mut head, mut body) = if fixes.fix_newlines && !has_end {
        let trimmed = raw.trim_ascii_end();
        let eol: &[u8] = if trimmed.contains(&b'\n') && !trimmed.windows(2).any(|w| w == b"\r\n") {
            b"\n"
        } else {
            b"\r\n"
        };
        let mut head = trimmed.to_vec();
        head.extend_from_slice(eol);
        head.extend_from_slice(eol);
        notes.push("added the empty line that ends the head");
        (head, Vec::new())
    } else {
        split_raw(raw)
    };
    let header = |head: &[u8], name: &[u8]| -> Option<Vec<u8>> {
        let h2 = head.first() == Some(&b':');
        HeadLines::parse(head)
            .lines
            .iter()
            .enumerate()
            .filter(|(i, _)| h2 || *i > 0)
            .find(|(_, l)| HeadLines::name(l).trim_ascii().eq_ignore_ascii_case(name))
            .map(|(_, l)| {
                l[HeadLines::name(l).len()..]
                    .iter()
                    .skip(1)
                    .copied()
                    .collect::<Vec<u8>>()
            })
    };
    let te = header(&head, b"transfer-encoding").is_some();
    if fixes.fix_newlines
        && direction == Direction::Request
        && !body.is_empty()
        && body.iter().all(|b| matches!(b, b'\r' | b'\n'))
        && !te
        && header(&head, b"content-length").is_none_or(|v| v.trim_ascii() == b"0")
    {
        body.clear();
        notes.push("removed stray newlines after the head");
    }
    if fixes.update_content_length && !te && body.len() != original_body_len {
        head = set_content_length(&head, body.len());
        notes.push("Content-Length updated");
    }
    (head, body, notes)
}

/// Whether the bytes hold the empty line that ends a head (what
/// [`split_raw`] splits at).
fn raw_has_empty_line(raw: &[u8]) -> bool {
    let mut lines = raw.split(|b| *b == b'\n');
    // The part after the last `\n` is not a line.
    let _ = lines.next_back();
    lines.any(|l| l.is_empty() || l == b"\r")
}

/// Compile every stored rule that is enabled, in order.
pub(crate) fn compile_all(rules: &[MatchReplaceRule]) -> Vec<CompiledRule> {
    rules
        .iter()
        .filter(|r| r.spec.enabled)
        .filter_map(|r| match compile_rule(r) {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!(id = r.id, error = %e.message, "match-and-replace rule skipped");
                None
            }
        })
        .collect()
}

pub(crate) fn decision_action(d: &InterceptDecision) -> &'static str {
    match d {
        InterceptDecision::Forward => "forwarded",
        InterceptDecision::ForwardEdited { .. } => "forwarded_edited",
        InterceptDecision::Drop => "dropped",
    }
}

pub(crate) fn hold_filter(settings: &InterceptSettings) -> Result<Option<Query>, Error> {
    match settings.filter.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(f) => Ok(Some(Query::parse(f)?)),
    }
}

pub(crate) type SharedRules = Arc<Vec<CompiledRule>>;

/// A compiled WebSocket match-and-replace rule.
#[derive(Debug)]
pub(crate) struct CompiledWsRule {
    name: String,
    direction: WsDirection,
    regex: Regex,
    literal: bool,
    replacement: Vec<u8>,
    filter: Option<Query>,
}

pub(crate) fn compile_ws_rule(r: &WsMatchReplaceRule) -> Result<CompiledWsRule, Error> {
    let s = &r.spec;
    let pattern = match s.match_kind {
        MatchKind::Literal => regex::escape(&s.pattern),
        MatchKind::Regex => s.pattern.clone(),
    };
    let regex = RegexBuilder::new(&pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| Error::invalid(format!("rule {:?}: invalid pattern: {e}", s.name)))?;
    let filter = s.filter.as_deref().map(Query::parse).transpose()?;
    Ok(CompiledWsRule {
        name: s.name.clone(),
        direction: match s.direction {
            oxytalon_store::WsRuleDirection::ToServer => WsDirection::ToServer,
            oxytalon_store::WsRuleDirection::ToClient => WsDirection::ToClient,
        },
        regex,
        literal: s.match_kind == MatchKind::Literal,
        replacement: s.replacement.clone().into_bytes(),
        filter,
    })
}

impl CompiledWsRule {
    /// Rewrite a message payload; `None` when it does not match or the
    /// replacement is the same bytes.
    fn apply(&self, payload: &[u8]) -> Option<Vec<u8>> {
        if !self.regex.is_match(payload) {
            return None;
        }
        let out = if self.literal {
            self.regex
                .replace_all(payload, NoExpand(&self.replacement))
                .into_owned()
        } else {
            self.regex
                .replace_all(payload, self.replacement.as_slice())
                .into_owned()
        };
        (out != payload).then_some(out)
    }
}

/// Apply the engine's WebSocket rules to a message: returns the new payload
/// and the rule names that changed it.
fn apply_ws_rules(
    rules: &[CompiledWsRule],
    flow: &NewFlow,
    person: Option<&str>,
    direction: WsDirection,
    payload: &[u8],
) -> (Vec<u8>, Vec<String>) {
    let mut out = payload.to_vec();
    let mut names = Vec::new();
    for r in rules {
        if r.direction != direction {
            continue;
        }
        if r.filter
            .as_ref()
            .is_some_and(|q| !q.matches_flow_of(None, flow, person))
        {
            continue;
        }
        if let Some(new) = r.apply(&out) {
            out = new;
            names.push(r.name.clone());
        }
    }
    (out, names)
}

pub(crate) fn compile_ws_all(rules: &[WsMatchReplaceRule]) -> Vec<CompiledWsRule> {
    rules
        .iter()
        .filter(|r| r.spec.enabled)
        .filter_map(|r| match compile_ws_rule(r) {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!(id = r.id, error = %e.message, "WebSocket rule skipped");
                None
            }
        })
        .collect()
}

pub(crate) type SharedWsRules = Arc<Vec<CompiledWsRule>>;

// ---------------------------------------------------------------------------
// The engine's API for both stages

/// How long a stopping daemon waits for released messages to complete.
pub const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl Engine {
    pub(crate) fn compiled_rules(&self) -> SharedRules {
        self.rules.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub(crate) fn intercept(&self) -> std::sync::MutexGuard<'_, Intercept> {
        self.intercept.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The stages the proxy runs, in order, for a listener of `person`.
    pub(crate) fn stages(self: &Arc<Self>, person: Option<&str>) -> oxytalon_proxy::Pipeline {
        oxytalon_proxy::Pipeline::new(vec![
            // Before every other, so they see the stored message and not the
            // page load it takes the place of.
            Arc::new(crate::browser_open::OpenStage(Arc::downgrade(self))),
            // So early that no other stage (and no queue) sees PwnFox's header.
            Arc::new(crate::pwnfox::PwnFoxStage(Arc::downgrade(self))),
            Arc::new(MatchReplaceStage(Arc::downgrade(self))),
            // After match-and-replace, before intercept: the tester sees and
            // can edit the injected trust headers in the queue.
            Arc::new(crate::collab_everywhere::CollabEverywhereStage(
                Arc::downgrade(self),
            )),
            Arc::new(crate::response_mods::ResponseModStage(Arc::downgrade(self))),
            Arc::new(crate::ext_hooks::ExtHookStage(Arc::downgrade(self))),
            Arc::new(InterceptStage(Arc::downgrade(self))),
            // After everything that works on the text the rules decoded.
            Arc::new(RestoreStage(Arc::downgrade(self))),
            // Last, so the queue shows the message as the client sent it.
            Arc::new(crate::connection::ConnectionStage(Arc::downgrade(self))),
            // After every edit, so a re-signed request's signature holds.
            Arc::new(crate::resign::ResignStage(Arc::downgrade(self))),
        ])
        .of(person)
    }

    fn reload_rules(&self) -> Result<(), Error> {
        let rules = compile_all(&self.store().match_replace_rules()?);
        *self.rules.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(rules);
        Ok(())
    }

    /// Match-and-replace rules in the order they apply.
    pub fn match_replace_rules(&self) -> Result<Vec<MatchReplaceRule>, Error> {
        self.store().match_replace_rules()
    }

    /// Add a rule at the end of the list.
    pub fn add_match_replace_rule(
        &self,
        actor: &Origin,
        spec: oxytalon_store::RuleSpec,
    ) -> Result<MatchReplaceRule, Error> {
        self.check_rule_here(&spec)?;
        let rule = self.store().add_match_replace_rule(actor, spec)?;
        self.rules_changed(actor)?;
        Ok(rule)
    }

    /// Replace a rule's settings (including enabled); its position stays.
    pub fn update_match_replace_rule(
        &self,
        actor: &Origin,
        id: i64,
        spec: oxytalon_store::RuleSpec,
    ) -> Result<MatchReplaceRule, Error> {
        self.check_rule_here(&spec)?;
        let rule = self.store().update_match_replace_rule(actor, id, spec)?;
        self.rules_changed(actor)?;
        Ok(rule)
    }

    /// Move a rule to a 1-based position. Returns the rules in their new order.
    pub fn move_match_replace_rule(
        &self,
        actor: &Origin,
        id: i64,
        position: u32,
    ) -> Result<Vec<MatchReplaceRule>, Error> {
        self.store().move_match_replace_rule(actor, id, position)?;
        self.rules_changed(actor)?;
        self.match_replace_rules()
    }

    pub fn delete_match_replace_rule(&self, actor: &Origin, id: i64) -> Result<(), Error> {
        self.store().delete_match_replace_rule(actor, id)?;
        self.rules_changed(actor)
    }

    /// [`check_rule`], and what only this project can tell: transforms are
    /// on, and the workflows a transform names exist and run offline.
    fn check_rule_here(&self, spec: &oxytalon_store::RuleSpec) -> Result<(), Error> {
        let rule = compile_spec(spec)?;
        if let Some(t) = &rule.transform {
            self.require_module(crate::transform::MODULE)?;
            for name in t.workflows() {
                self.check_workflow_transform(name)?;
            }
        }
        Ok(())
    }

    /// What the transforms of one message run with.
    fn transforms(&self, workflows: bool) -> Transforms {
        let off = self
            .require_module(crate::transform::MODULE)
            .err()
            .map(|e| e.message);
        Transforms::new(self.transform_options(workflows), off)
    }

    /// Run a rule that need not be saved (or switched on) on a stored flow's
    /// request or response as received: what the later stages would see and
    /// what would go out. A read: nothing is sent, stored or audited.
    pub fn test_match_replace_rule(
        &self,
        spec: &oxytalon_store::RuleSpec,
        flow_id: i64,
    ) -> Result<RuleTest, Error> {
        self.check_rule_here(spec)?;
        let rule = compile_spec(spec)?;
        let (msg, cut) = self.stored_message(rule.direction, flow_id)?;
        let selected = rule.filter.as_ref().is_none_or(|q| in_flight(q, &msg));
        let mut run = self.transforms(true);
        let applied = apply_rules(
            std::slice::from_ref(&rule),
            &msg,
            &self.decode_limits(),
            &mut run,
        );
        let mut notes: Vec<String> = run.notes().into_iter().collect();
        if !selected {
            notes.push("the rule's filter does not select this flow".into());
        }
        if cut {
            notes.push("the body was cut when it was captured".into());
        }
        let mut test = RuleTest {
            flow_id,
            direction: msg.direction.as_str(),
            changed: !applied.rules.is_empty(),
            decoded: 0,
            encodes_the_same: None,
            head: applied.head.clone(),
            body: applied
                .body
                .clone()
                .or_else(|| msg.body.clone())
                .unwrap_or_default(),
            notes,
        };
        if let Some(d) = applied.decoded(&msg, run) {
            test.decoded = d.len();
            let options = self.transform_options(true);
            match d.encodes_the_same(&test.head, Some(&test.body), &options) {
                Ok(same) => {
                    test.encodes_the_same = Some(same);
                    if !same {
                        test.notes.push(
                            "encoding the text again gives other bytes than were received; \
                             values nobody changes still go out as received"
                                .into(),
                        );
                    }
                }
                Err(e) => test
                    .notes
                    .push(format!("the text cannot be encoded again: {e}")),
            }
        }
        Ok(test)
    }

    /// A stored flow's request or response as received, as the pipeline saw
    /// it, and whether its body was cut at capture.
    fn stored_message(&self, direction: Direction, flow_id: i64) -> Result<(Message, bool), Error> {
        let reader = self.reader();
        let flow = reader.flow(flow_id)?;
        let captured = |m: &oxytalon_store::StoredMessage| -> Result<CapturedMessage, Error> {
            Ok(CapturedMessage {
                head: m.head.clone(),
                body: reader.body(m.body_hash.as_deref())?,
                body_truncated: m.body_truncated,
                trailers: Vec::new(),
            })
        };
        let (stored, request) = match direction {
            Direction::Request => (
                flow.original_request.as_ref().unwrap_or(&flow.request),
                None,
            ),
            Direction::Response => (
                flow.original_response
                    .as_ref()
                    .or(flow.response.as_ref())
                    .ok_or_else(|| Error::invalid(format!("flow {flow_id} has no response")))?,
                Some(captured(&flow.request)?),
            ),
        };
        let m = captured(stored)?;
        let cut = m.body_truncated;
        Ok((
            Message {
                direction,
                version: flow.http_version,
                scheme: flow.scheme,
                host: flow.host.clone(),
                port: flow.port,
                ip: flow.ip,
                person: flow.person.as_deref().map(Arc::from),
                method: flow.method.clone(),
                target: flow.target.clone(),
                request,
                head: m.head,
                body: Some(m.body),
                request_hooks: Vec::new(),
                request_modified: false,
                handoff: Default::default(),
            },
            cut,
        ))
    }

    fn rules_changed(&self, actor: &Origin) -> Result<(), Error> {
        self.reload_rules()?;
        self.publish(actor, EventKind::MatchReplaceChanged);
        Ok(())
    }

    pub(crate) fn compiled_ws_rules(&self) -> SharedWsRules {
        self.ws_rules
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn reload_ws_rules(&self) -> Result<(), Error> {
        let rules = compile_ws_all(&self.store().ws_match_replace_rules()?);
        *self.ws_rules.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(rules);
        Ok(())
    }

    /// WebSocket match-and-replace rules in the order they apply.
    pub fn ws_match_replace_rules(&self) -> Result<Vec<WsMatchReplaceRule>, Error> {
        self.store().ws_match_replace_rules()
    }

    /// Add a WebSocket rule at the end of the list.
    pub fn add_ws_match_replace_rule(
        &self,
        actor: &Origin,
        spec: oxytalon_store::WsRuleSpec,
    ) -> Result<WsMatchReplaceRule, Error> {
        check_ws_rule(&spec)?;
        let rule = self.store().add_ws_match_replace_rule(actor, spec)?;
        self.ws_rules_changed(actor)?;
        Ok(rule)
    }

    /// Replace a WebSocket rule's settings (including enabled); its position
    /// stays.
    pub fn update_ws_match_replace_rule(
        &self,
        actor: &Origin,
        id: i64,
        spec: oxytalon_store::WsRuleSpec,
    ) -> Result<WsMatchReplaceRule, Error> {
        check_ws_rule(&spec)?;
        let rule = self.store().update_ws_match_replace_rule(actor, id, spec)?;
        self.ws_rules_changed(actor)?;
        Ok(rule)
    }

    /// Move a WebSocket rule to a 1-based position. Returns the rules in
    /// their new order.
    pub fn move_ws_match_replace_rule(
        &self,
        actor: &Origin,
        id: i64,
        position: u32,
    ) -> Result<Vec<WsMatchReplaceRule>, Error> {
        self.store()
            .move_ws_match_replace_rule(actor, id, position)?;
        self.ws_rules_changed(actor)?;
        self.ws_match_replace_rules()
    }

    pub fn delete_ws_match_replace_rule(&self, actor: &Origin, id: i64) -> Result<(), Error> {
        self.store().delete_ws_match_replace_rule(actor, id)?;
        self.ws_rules_changed(actor)
    }

    fn ws_rules_changed(&self, actor: &Origin) -> Result<(), Error> {
        self.reload_ws_rules()?;
        self.publish(actor, EventKind::WsMatchReplaceChanged);
        Ok(())
    }

    /// The Intercept switch of the shared listeners.
    pub fn intercept_settings(&self) -> InterceptSettings {
        self.intercept().settings(None)
    }

    /// Whose Intercept `of` means when `actor` says it: a name on the
    /// project's list, or `None` for the shared one.
    fn whose_intercept(&self, actor: &Origin, of: Whose<'_>) -> Result<Option<String>, Error> {
        match of {
            Whose::Caller => Ok(own_person(actor).map(str::to_string)),
            Whose::Shared => Ok(None),
            Whose::Person(p) => self.may_have_listener(p).map(Some),
        }
    }

    /// Whether `actor` may switch the Intercept of `person` and decide what
    /// becomes of the messages it holds: it is their own, or they are a lead.
    /// An agent has that of its person, and the shared one without a person.
    pub(crate) fn may_intercept(actor: &Origin, person: Option<&str>) -> Result<(), Error> {
        let what = "change what Intercept holds";
        if matches!(actor, Origin::Member { .. }) {
            crate::agent::person_only(actor, Role::Tester, what)?;
        }
        if own_person(actor) != person {
            crate::agent::human_only(actor, &format!("{what} for others"))?;
        }
        Ok(())
    }

    /// Somebody's Intercept switch, and whose it is. Everybody may look.
    pub fn intercept_settings_of(
        &self,
        actor: &Origin,
        of: Whose<'_>,
    ) -> Result<(Option<String>, InterceptSettings), Error> {
        let person = self.whose_intercept(actor, of)?;
        let settings = self.intercept().settings(person.as_deref());
        Ok((person, settings))
    }

    /// Change the caller's intercept settings. Turning intercept off forwards
    /// everything it holds, unchanged.
    pub fn set_intercept(
        &self,
        actor: &Origin,
        settings: InterceptSettings,
    ) -> Result<InterceptSettings, Error> {
        self.set_intercept_of(actor, Whose::Caller, settings)
            .map(|(_, s)| s)
    }

    /// [`set_intercept`](Self::set_intercept) for one person or the shared
    /// listeners; that of others is for a lead.
    pub fn set_intercept_of(
        &self,
        actor: &Origin,
        of: Whose<'_>,
        mut settings: InterceptSettings,
    ) -> Result<(Option<String>, InterceptSettings), Error> {
        let person = self.whose_intercept(actor, of)?;
        Self::may_intercept(actor, person.as_deref())?;
        let filter = hold_filter(&settings)?;
        if filter.is_none() {
            settings.filter = None;
        }
        {
            let mut i = self.intercept();
            // Under this lock, as somebody taken off the list loses their
            // switch under it afterwards.
            if let Some(p) = &person {
                self.may_have_listener(p)?;
            }
            i.set(person.as_deref(), settings.clone(), filter);
        }
        self.keep_last_intercept(actor, person.as_deref(), &settings)?;
        self.intercept_changed(actor, person.clone(), &settings);
        if !settings.enabled {
            self.release_held(actor, person.as_deref(), "intercept was turned off");
        }
        Ok((person, settings))
    }

    fn intercept_changed(&self, actor: &Origin, person: Option<String>, s: &InterceptSettings) {
        self.publish(
            actor,
            EventKind::InterceptChanged {
                enabled: s.enabled,
                filter: s.filter.clone(),
                responses: s.responses,
                websockets: s.websockets,
                person,
            },
        );
    }

    /// Whoever may not have a listener any more loses their Intercept too.
    /// What it holds is dropped: nothing they were about to send goes out.
    pub(crate) fn drop_intercept_of_gone(&self, actor: &Origin) {
        let gone = |p: &str| self.may_have_listener(p).is_err();
        let ids: Vec<u64> = {
            let mut i = self.intercept();
            i.people.retain(|p, _| !gone(p));
            i.queue
                .values()
                .filter(|e| e.item.person.as_deref().is_some_and(gone))
                .map(|e| e.item.id)
                .collect()
        };
        for id in ids {
            // Not held any more when its client left meanwhile.
            let _ = self.drop_intercepted(actor, id);
        }
        if let Err(e) = self.forget_last_intercept(actor, gone) {
            tracing::warn!(error = %e, "the last intercept settings of somebody gone are kept");
        }
    }

    /// Forward everything one Intercept holds, unchanged. Returns how many
    /// were held.
    pub(crate) fn release_held(&self, actor: &Origin, person: Option<&str>, why: &str) -> usize {
        let mut n = 0;
        for id in self.held_ids(person) {
            if self.forward_intercepted(actor, id, None, false).is_ok() {
                n += 1;
            }
        }
        if n > 0 {
            tracing::info!(n, why, "held messages forwarded unchanged");
        }
        n
    }

    fn held_ids(&self, person: Option<&str>) -> Vec<u64> {
        self.intercept()
            .queue
            .values()
            .filter(|e| e.item.person.as_deref() == person)
            .map(|e| e.item.id)
            .collect()
    }

    /// Messages one Intercept holds now, oldest first, without their bytes.
    /// Everybody may look.
    pub fn intercepted_of(&self, actor: &Origin, of: Whose<'_>) -> Result<Vec<HeldItem>, Error> {
        let person = self.whose_intercept(actor, of)?;
        let mut items = self.intercepted();
        items.retain(|i| i.person == person);
        Ok(items)
    }

    /// A held message that `agent` asks to decide on: of the Intercept of the
    /// person it works for, or of the shared one. With any other there is
    /// nothing to approve.
    pub(crate) fn agents_item(&self, agent: &Origin, id: u64) -> Result<HeldItem, Error> {
        let item = self.intercepted_item(id)?;
        if item.person.as_deref() == own_person(agent) {
            return Ok(item);
        }
        let (held, own) = match (&item.person, own_person(agent)) {
            (Some(p), None) => (format!("the Intercept of {p}"), "the shared one".into()),
            (Some(p), Some(o)) => (format!("the Intercept of {p}"), format!("that of {o}")),
            (None, o) => (
                "the shared Intercept".into(),
                format!("that of {}", o.unwrap_or_default()),
            ),
        };
        Err(Error::permission_denied(format!(
            "message {id} is held in {held}; this agent decides on {own} only"
        )))
    }

    /// Messages held now for anybody, oldest first (without their bytes; see
    /// [`Self::intercepted_item`]).
    pub fn intercepted(&self) -> Vec<HeldItem> {
        let mut items = self.intercept().items();
        for i in &mut items {
            i.raw = Vec::new();
        }
        items
    }

    /// One held message with its raw bytes.
    pub fn intercepted_item(&self, id: u64) -> Result<HeldItem, Error> {
        self.intercept().item(id)
    }

    /// A held message with, when `decoded`, its body decoded: `decoded_raw`
    /// is the head as held followed by the body with chunked framing and
    /// content codings undone. Edit that and forward it with `decoded` set.
    pub fn intercepted_item_view(&self, id: u64, decoded: bool) -> Result<HeldItem, Error> {
        let mut item = self.intercept().item(id)?;
        // A WebSocket payload is already decompressed.
        if decoded && !item.websocket {
            let (head, body) = split_raw(&item.raw);
            let d = oxytalon_http::decode_message(&head, &body, false, &self.decode_limits());
            let mut raw = head;
            raw.extend_from_slice(&d.body);
            item.decoded_raw = Some(raw);
            item.decoding = Some(d.info());
        }
        Ok(item)
    }

    /// Release a held message: unchanged, or as `edited` raw bytes (head and
    /// body). An edited forward is recorded on its flow (the original is
    /// kept) and in the audit log as `intercept.forward_edited`, with the
    /// flow id, once the flow is stored.
    pub fn forward_intercepted(
        &self,
        actor: &Origin,
        id: u64,
        edited: Option<Vec<u8>>,
        update_content_length: bool,
    ) -> Result<HeldItem, Error> {
        self.forward_intercepted_as(actor, id, edited, update_content_length, false)
    }

    /// [`Self::forward_intercepted`]; with `decoded`, `edited` holds a
    /// decoded body (see [`Self::intercepted_item_view`]) and is sent without
    /// `Content-Encoding` (or `Transfer-Encoding`) and with `Content-Length` set.
    pub fn forward_intercepted_as(
        &self,
        actor: &Origin,
        id: u64,
        edited: Option<Vec<u8>>,
        update_content_length: bool,
        decoded: bool,
    ) -> Result<HeldItem, Error> {
        self.forward_intercepted_with(
            actor,
            id,
            ForwardOptions {
                edited,
                update_content_length,
                decoded,
                hold_response: false,
            },
        )
    }

    /// Release a held message as `opts` say.
    pub fn forward_intercepted_with(
        &self,
        actor: &Origin,
        id: u64,
        opts: ForwardOptions,
    ) -> Result<HeldItem, Error> {
        let ForwardOptions {
            edited,
            update_content_length,
            decoded,
            hold_response,
        } = opts;
        if hold_response {
            self.can_hold_response(id)?;
        }
        if decoded && edited.is_none() {
            return Err(Error::invalid(
                "forwarding decoded needs the edited message (head and decoded body)",
            ));
        }
        if decoded && self.intercept().item(id)?.websocket {
            return Err(Error::invalid(
                "a WebSocket message is held decompressed; forward the edited payload without decoded",
            ));
        }
        let decision = match edited {
            Some(raw) => InterceptDecision::ForwardEdited {
                raw,
                update_content_length,
                decoded,
            },
            None => InterceptDecision::Forward,
        };
        self.decide(actor, id, decision, hold_response)
    }

    /// Refuses unless held message `id` is a request that gets a response.
    pub(crate) fn can_hold_response(&self, id: u64) -> Result<(), Error> {
        let item = self.intercept().item(id)?;
        if item.websocket || item.direction != Direction::Request.as_str() {
            return Err(Error::invalid(format!(
                "message {id} is not an HTTP request, so it has no response to hold"
            )));
        }
        Ok(())
    }

    /// Drop a held message: the proxy answers the client itself.
    pub fn drop_intercepted(&self, actor: &Origin, id: u64) -> Result<HeldItem, Error> {
        self.decide(actor, id, InterceptDecision::Drop, false)
    }

    /// Forward (unchanged) or drop several held messages, oldest first, each
    /// with an audit entry of its own. One that somebody else released
    /// meanwhile is listed as gone; it stops nothing.
    pub fn release_intercepted(
        &self,
        actor: &Origin,
        ids: &[u64],
        drop: bool,
    ) -> Result<ReleasedMany, Error> {
        // One that is not theirs refuses all, before any is decided.
        for id in ids {
            let whose = self
                .intercept()
                .queue
                .get(id)
                .map(|e| e.item.person.clone());
            if let Some(person) = whose {
                Self::may_intercept(actor, person.as_deref())?;
            }
        }
        let mut out = ReleasedMany::default();
        for id in std::collections::BTreeSet::from_iter(ids) {
            let r = match drop {
                true => self.drop_intercepted(actor, *id),
                false => self.forward_intercepted(actor, *id, None, false),
            };
            match r {
                Ok(_) => out.released.push(*id),
                Err(e) if e.code == ErrorCode::NotFound => out.gone.push(*id),
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    fn decide(
        &self,
        actor: &Origin,
        id: u64,
        decision: InterceptDecision,
        hold_response: bool,
    ) -> Result<HeldItem, Error> {
        let action = decision_action(&decision);
        let whose = self.intercept().item(id)?.person;
        Self::may_intercept(actor, whose.as_deref())?;
        let mut item = self
            .intercept()
            .decide(id, decision, actor, hold_response)?;
        item.raw = Vec::new();
        // An edited HTTP forward is audited with its flow, when the flow is
        // stored; a WebSocket message has no flow of its own.
        if action != "forwarded_edited" || item.websocket {
            let mut args = serde_json::json!({
                "item": id,
                "direction": item.direction,
                "host": item.host,
                "target": item.target,
                "websocket": item.websocket,
            });
            if hold_response {
                args["hold_response"] = true.into();
            }
            if let Some(p) = &item.person {
                args["person"] = p.as_str().into();
            }
            self.store().append_audit(
                actor,
                match action {
                    "dropped" => "intercept.drop",
                    "forwarded_edited" => "intercept.forward_edited",
                    _ => "intercept.forward",
                },
                &args,
                "ok",
            )?;
        }
        self.publish(
            actor,
            EventKind::InterceptReleased {
                id,
                action: action.into(),
                person: item.person.clone(),
            },
        );
        Ok(item)
    }

    /// Turn every Intercept off, forward everything held unchanged, and wait
    /// (at most [`DRAIN_TIMEOUT`]) for those exchanges to complete. Called
    /// when the daemon stops, before the proxy closes its connections. What
    /// `on_start: restore` brings back stays as people set it.
    pub async fn drain_intercept(&self, actor: &Origin) {
        let off = InterceptSettings::default();
        let on = self.intercept().switched_on();
        for person in on {
            self.intercept().set(person.as_deref(), off.clone(), None);
            self.intercept_changed(actor, person, &off);
        }
        self.release_all_held("the daemon is stopping");
        let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
        while self.intercept().all_on_their_way() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// Forward everything held for anybody, unchanged, as the daemon stops.
    pub(crate) fn release_all_held(&self, why: &str) {
        let ids = self.intercept().ids();
        let mut n = 0;
        for id in ids {
            n += usize::from(
                self.forward_intercepted(&Origin::System, id, None, false)
                    .is_ok(),
            );
        }
        if n > 0 {
            tracing::info!(n, why, "held messages forwarded unchanged");
        }
    }

    /// Bookkeeping when a flow is stored (or, with history logging, not
    /// stored: `flow` is `None`): audit edited forwards with the flow id, and
    /// count released messages of `person`'s Intercept as done.
    pub(crate) fn after_hooks(&self, flow: Option<i64>, f: &NewFlow, person: Option<&str>) {
        let forwards = f
            .hooks
            .iter()
            .filter(|h| h.stage == "intercept" && h.action.starts_with("forwarded"))
            .count();
        if forwards > 0
            && let Some(d) = self.intercept().desk_mut(person)
        {
            d.in_flight = d.in_flight.saturating_sub(forwards);
        }
        for h in &f.hooks {
            if h.stage == "intercept" && h.action == "forwarded_edited" {
                let actor = h.actor.clone().unwrap_or(Origin::System);
                let _ = self.store().append_audit(
                    &actor,
                    "intercept.forward_edited",
                    &serde_json::json!({
                        "flow": flow,
                        "direction": h.direction,
                        "host": f.host,
                        "target": f.target,
                        "detail": h.detail,
                    }),
                    "ok",
                );
            }
        }
    }
}

/// Checks the store cannot do: the pattern compiles.
pub(crate) fn check_rule(spec: &oxytalon_store::RuleSpec) -> Result<(), Error> {
    compile_spec(spec).map(|_| ())
}

fn compile_spec(spec: &oxytalon_store::RuleSpec) -> Result<CompiledRule, Error> {
    compile_rule(&MatchReplaceRule {
        id: 0,
        position: 0,
        spec: spec.clone(),
    })
}

/// What a rule does to a stored flow ([`Engine::test_match_replace_rule`]).
#[derive(Debug, Clone, Serialize)]
pub struct RuleTest {
    pub flow_id: i64,
    /// `request` or `response`.
    pub direction: &'static str,
    /// Whether the rule changed the message.
    pub changed: bool,
    /// Values decoded for a round trip.
    pub decoded: usize,
    /// For a round trip: whether encoding the decoded text again gives the
    /// bytes received (`None` when nothing was decoded or it fails).
    pub encodes_the_same: Option<bool>,
    /// The message after the rule: what Intercept would hold.
    #[serde(skip)]
    pub head: Vec<u8>,
    #[serde(skip)]
    pub body: Vec<u8>,
    /// Why something was left alone, and anything else worth knowing.
    pub notes: Vec<String>,
}

/// Checks the store cannot do: the pattern compiles.
pub(crate) fn check_ws_rule(spec: &oxytalon_store::WsRuleSpec) -> Result<(), Error> {
    compile_ws_rule(&WsMatchReplaceRule {
        id: 0,
        position: 0,
        spec: spec.clone(),
    })
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{HttpVersion, Scheme};
    use oxytalon_store::RuleSpec;

    fn fixed(raw: &[u8], dir: Direction, orig: usize, cl: bool, nl: bool) -> (String, String) {
        let fixes = crate::intercept_rules::EditFixes {
            update_content_length: cl,
            fix_newlines: nl,
        };
        let (h, b, _) = fix_edit(raw, dir, orig, fixes);
        (String::from_utf8(h).unwrap(), String::from_utf8(b).unwrap())
    }

    #[test]
    fn edit_fixes_set_content_length_when_the_body_length_changed() {
        let raw = b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabcdef";
        let (h, b) = fixed(raw, Direction::Request, 3, true, true);
        assert!(h.contains("Content-Length: 6\r\n"), "{h}");
        assert_eq!(b, "abcdef");
        // Switched off: untouched, so a wrong length can be sent on purpose.
        let (h, _) = fixed(raw, Direction::Request, 3, false, true);
        assert!(h.contains("Content-Length: 3\r\n"), "{h}");
        // Same length as held: the head is left byte for byte.
        let same = b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\nabc";
        let (h, _) = fixed(same, Direction::Request, 3, true, true);
        assert!(h.contains("Content-Length: 9\r\n"), "{h}");
        // A HEAD response keeps its length for the body it would have had.
        let head_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nX-A: b\r\n\r\n";
        let (h, _) = fixed(head_resp, Direction::Response, 0, true, true);
        assert!(h.contains("Content-Length: 1234\r\n"), "{h}");
        // Chunked bodies are framed by themselves.
        let chunked = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let (h, _) = fixed(chunked, Direction::Request, 5, true, true);
        assert!(!h.to_ascii_lowercase().contains("content-length"), "{h}");
        // A body added to a message without one gets the header.
        let grown = b"POST / HTTP/1.1\r\nHost: x\r\n\r\na=1";
        let (h, _) = fixed(grown, Direction::Request, 0, true, true);
        assert!(h.ends_with("Content-Length: 3\r\n\r\n"), "{h}");
    }

    #[test]
    fn edit_fixes_end_the_head_and_drop_stray_newlines() {
        // No empty line: one is added, with the head's line endings.
        let (h, b) = fixed(
            b"GET / HTTP/1.1\r\nHost: x",
            Direction::Request,
            0,
            true,
            true,
        );
        assert_eq!(h, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(b, "");
        let (h, _) = fixed(
            b"GET / HTTP/1.1\r\nHost: x\r\n",
            Direction::Request,
            0,
            true,
            true,
        );
        assert_eq!(h, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        let (h, _) = fixed(
            b"GET / HTTP/1.1\nHost: x\n",
            Direction::Request,
            0,
            true,
            true,
        );
        assert_eq!(h, "GET / HTTP/1.1\nHost: x\n\n");
        // Newlines after the head of a request without a body are removed.
        let (h, b) = fixed(
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n\r\n\r\n",
            Direction::Request,
            0,
            true,
            true,
        );
        assert_eq!(h, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(b, "");
        // A body that declares itself is kept, newlines and all.
        let declared = b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n\r\n";
        let (h, b) = fixed(declared, Direction::Request, 2, true, true);
        assert_eq!(b, "\r\n");
        assert!(h.contains("Content-Length: 2"));
        // Responses keep their body.
        let (_, b) = fixed(
            b"HTTP/1.1 200 OK\r\n\r\n\r\n",
            Direction::Response,
            2,
            true,
            true,
        );
        assert_eq!(b, "\r\n");
        // Switched off: the edit goes as typed.
        let (h, b) = fixed(
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n\r\n",
            Direction::Request,
            2,
            false,
            false,
        );
        assert_eq!(
            (h.as_str(), b.as_str()),
            ("GET / HTTP/1.1\r\nHost: x\r\n\r\n", "\r\n")
        );
        let (h, _) = fixed(b"GET / HTTP/1.1", Direction::Request, 0, false, false);
        assert_eq!(h, "GET / HTTP/1.1");
    }

    fn rule(part: RulePart, kind: MatchKind, pattern: &str, replacement: &str) -> CompiledRule {
        compile_rule(&MatchReplaceRule {
            id: 1,
            position: 1,
            spec: RuleSpec {
                enabled: true,
                name: "r".into(),
                direction: RuleDirection::Request,
                part,
                header_name: (part == RulePart::Header).then(|| "user-agent".into()),
                match_kind: kind,
                pattern: pattern.into(),
                replacement: replacement.into(),
                filter: None,
                update_content_length: false,
                transform: None,
            },
        })
        .unwrap()
    }

    fn run(r: &CompiledRule, head: &str, body: Option<&str>) -> (String, Option<String>, bool) {
        let mut h = head.as_bytes().to_vec();
        let mut b = body.map(|b| b.as_bytes().to_vec());
        let changed = r.apply(
            head.starts_with(':'),
            &mut h,
            &mut b,
            &mut Transforms::new(Default::default(), None),
        );
        (
            String::from_utf8(h).unwrap(),
            b.map(|b| String::from_utf8(b).unwrap()),
            changed,
        )
    }

    const HEAD: &str =
        "GET /a?x=1 HTTP/1.1\r\nHost: a.test\r\nUser-Agent: curl/8\r\nX-Drop: me\r\n\r\n";

    #[test]
    fn parts_and_kinds() {
        use MatchKind::*;
        use RulePart::*;
        let r = rule(StartLine, Literal, "/a?x=1", "/b");
        assert_eq!(run(&r, HEAD, None).0, HEAD.replace("GET /a?x=1", "GET /b"));
        let r = rule(Header, Regex, r"^curl/(\d+)$", "oxy/$1");
        assert_eq!(run(&r, HEAD, None).0, HEAD.replace("curl/8", "oxy/8"));
        // A header rule only looks at values of that header.
        let r = rule(Header, Literal, "a.test", "b.test");
        assert!(!run(&r, HEAD, None).2);
        let r = rule(HeaderLine, Regex, r"(?i)^x-drop:.*$", "");
        assert_eq!(run(&r, HEAD, None).0, HEAD.replace("X-Drop: me\r\n", ""));
        let r = rule(Head, Regex, "$", "\r\nX-Added: 1");
        assert_eq!(
            run(&r, HEAD, None).0,
            HEAD.replace("me\r\n\r\n", "me\r\nX-Added: 1\r\n\r\n")
        );
        let r = rule(Body, Literal, "$1", "x");
        assert_eq!(run(&r, HEAD, Some("a$1b")).1.unwrap(), "axb");
        assert!(!run(&r, HEAD, None).2, "no body buffered");
        let r = rule(Body, Regex, "(a)(b)", "$2$1");
        assert_eq!(run(&r, HEAD, Some("abab")).1.unwrap(), "baba");
        // HTTP/2: the start line is the pseudo-header lines.
        let r = rule(StartLine, Regex, "^:path: /old", ":path: /new");
        let h2 = ":method: GET\r\n:path: /old\r\nuser-agent: x\r\n\r\n";
        assert_eq!(run(&r, h2, None).0, h2.replace("/old", "/new"));
        let r = rule(Header, Literal, "x", "y");
        assert_eq!(run(&r, h2, None).0, h2.replace("agent: x", "agent: y"));
        // Unchanged messages keep their exact bytes.
        let odd = "GET / HTTP/1.1\nHost: a\r\n\r\n";
        let r = rule(Header, Literal, "zzz", "y");
        assert_eq!(run(&r, odd, None), (odd.to_string(), None, false));
    }

    #[test]
    fn parameter_rules_match_decoded_and_re_encode() {
        use MatchKind::*;
        use RulePart::*;
        let head = "GET /s?q=a%20b&debug=0&x HTTP/1.1\r\nHost: a\r\n\r\n";
        // Values are matched decoded and encoded again; other pairs keep their bytes.
        let r = rule(ParamValue, Literal, "a b", "c&d");
        assert_eq!(run(&r, head, None).0, head.replace("q=a%20b", "q=c%26d"));
        let r = rule(ParamValue, Regex, "^0$", "1");
        assert_eq!(run(&r, head, None).0, head.replace("debug=0", "debug=1"));
        // Names: renamed, or removed when replaced by nothing.
        let r = rule(ParamName, Literal, "debug", "dbg");
        assert_eq!(run(&r, head, None).0, head.replace("debug=0", "dbg=0"));
        let r = rule(ParamName, Regex, "^debug$", "");
        assert_eq!(run(&r, head, None).0, head.replace("&debug=0", ""));
        // A name never matches a value and the path is not a parameter.
        let r = rule(ParamName, Literal, "s", "t");
        assert!(!run(&r, head, None).2);
        // Form bodies too, only when the body says it is a form.
        let form = "POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n";
        let r = rule(ParamValue, Literal, "admin", "root user");
        let (_, b, changed) = run(&r, form, Some("user=admin&p=1"));
        assert!(changed);
        assert_eq!(b.unwrap(), "user=root+user&p=1");
        let json = form.replace("x-www-form-urlencoded", "json");
        assert!(!run(&r, &json, Some("user=admin")).2);
        // HTTP/2: the :path line.
        let h2 = ":method: GET\r\n:path: /s?q=1\r\n\r\n";
        let r = rule(ParamValue, Literal, "1", "2");
        assert_eq!(run(&r, h2, None).0, h2.replace("q=1", "q=2"));
        // No query, nothing to do.
        assert!(!run(&r, "GET / HTTP/1.1\r\n\r\n", None).2);
    }

    #[test]
    fn presets_do_what_they_say() {
        let req = "GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: curl/8\r\nIf-None-Match: \"x\"\r\n\
                   if-modified-since: Mon\r\nAccept-Encoding: gzip\r\n\r\n";
        let resp = "HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\r\n\
                    Content-Security-Policy-Report-Only: x\r\nStrict-Transport-Security: max-age=1\r\n\
                    Content-Type: text/html\r\n\r\n";
        let applied = |id: &str| {
            let p = crate::presets::presets()
                .into_iter()
                .find(|p| p.id == id)
                .unwrap();
            let r = compile_rule(&MatchReplaceRule {
                id: 1,
                position: 1,
                spec: p.rule,
            })
            .unwrap();
            let head = if r.direction == Direction::Request {
                req
            } else {
                resp
            };
            run(&r, head, None).0
        };
        assert_eq!(
            applied("no-conditional-requests"),
            "GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: curl/8\r\nAccept-Encoding: gzip\r\n\r\n"
        );
        let ua = applied("mobile-user-agent");
        assert!(ua.contains("\r\nUser-Agent: Mozilla/5.0 (iPhone;"), "{ua}");
        assert!(!ua.contains("curl"));
        assert!(!applied("no-accept-encoding").contains("Accept-Encoding"));
        assert!(
            applied("x-forwarded-for-localhost")
                .ends_with("gzip\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n")
        );
        assert_eq!(
            applied("strip-csp"),
            "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1\r\nContent-Type: text/html\r\n\r\n"
        );
        assert!(!applied("strip-hsts").contains("Strict-Transport"));
    }

    #[test]
    fn an_empty_header_line_pattern_adds_a_header_when_absent() {
        let r = rule(
            RulePart::HeaderLine,
            MatchKind::Literal,
            "",
            "X-Forwarded-For: 127.0.0.1",
        );
        let (h, _, changed) = run(&r, HEAD, None);
        assert!(changed);
        assert_eq!(
            h,
            HEAD.replace("me\r\n\r\n", "me\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n")
        );
        // Already there (any case): left alone, exact bytes.
        let with = HEAD.replace("X-Drop: me", "x-forwarded-for: 10.0.0.1");
        assert_eq!(run(&r, &with, None), (with.clone(), None, false));
        // HTTP/2 heads get the name in lower case.
        let h2 = ":method: GET\r\n:path: /\r\nuser-agent: x\r\n\r\n";
        assert_eq!(
            run(&r, h2, None).0,
            h2.replace("x\r\n\r\n", "x\r\nx-forwarded-for: 127.0.0.1\r\n\r\n")
        );
        // A pseudo-header never counts as the header being present.
        let h2p = ":method: GET\r\n:path: /\r\n\r\n";
        assert!(run(&r, h2p, None).2);
    }

    #[test]
    fn invalid_patterns_are_refused() {
        let mut r = MatchReplaceRule {
            id: 1,
            position: 1,
            spec: RuleSpec {
                enabled: true,
                name: "bad".into(),
                direction: RuleDirection::Request,
                part: RulePart::Body,
                header_name: None,
                match_kind: MatchKind::Regex,
                pattern: "(".into(),
                replacement: String::new(),
                filter: None,
                update_content_length: false,
                transform: None,
            },
        };
        assert_eq!(
            compile_rule(&r).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        r.spec.match_kind = MatchKind::Literal;
        assert!(compile_rule(&r).is_ok(), "a literal ( is fine");
    }

    #[test]
    fn filters_see_the_flow() {
        let msg = Message {
            direction: Direction::Response,
            version: HttpVersion::Http11,
            scheme: Scheme::Https,
            host: "api.acme.test".into(),
            port: 443,
            ip: None,
            person: None,
            method: "GET".into(),
            target: "/x".into(),
            request: Some(CapturedMessage {
                head: b"GET /x HTTP/1.1\r\nHost: api.acme.test\r\n\r\n".to_vec(),
                ..Default::default()
            }),
            head: b"HTTP/1.1 500 Oops\r\n\r\n".to_vec(),
            body: Some(b"stack trace".to_vec()),
            request_hooks: Vec::new(),
            request_modified: false,
            handoff: Default::default(),
        };
        let v = flow_view(&msg);
        let q = |s: &str| Query::parse(s).unwrap().matches_flow(None, &v);
        assert!(q("host:*.acme.test status>=500 resp.body~stack path:/x"));
        assert!(!q("status<500"));
    }
}
