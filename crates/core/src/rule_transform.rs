//! Match-and-replace rules that transform their match (de-obfuscating API
//! traffic): a chain of transform tags, or a workflow of the project's own,
//! runs on what a rule matched.
//!
//! **One way**: the result takes the match's place, as replaced text does.
//!
//! **Round trip** (`restore`): the match is decoded and put back wrapped in
//! the tags that encode it again, `<@base64>{"role":"user"}</@base64>`. The
//! rules after it, the extension hooks and the Intercept queue work on the
//! plain text; [`RestoreStage`], right after Intercept, puts back the
//! original bytes of everything nobody changed and encodes the rest. A
//! message nobody changed goes out byte for byte as received.
//!
//! What cannot be decoded is left alone with a hook note. What cannot be
//! encoded again is not sent: the target must never see the tags. Tag
//! syntax that was in the message as received is never run: such a message
//! gets no round trips, and a decoded value holding any is left as it was.

use std::sync::Weak;
use std::time::{Duration, Instant};

use oxytalon_model::HookEvent;
use oxytalon_proxy::pipeline::{HeadLines, set_content_length};
use oxytalon_proxy::{BoxFuture, Interest, Message, Outcome, Stage, Verdict};
use oxytalon_store::RuleTransform;
use oxytalon_transform::{Chain, Options, has_tags};

use crate::Engine;

/// Most matches transformed in one message; the rest stay as they are.
const MAX_TRANSFORMS: usize = 200;
/// Longest the transforms of one message may take together. Checked between
/// matches; one workflow step has a limit of its own.
const MAX_TIME: Duration = Duration::from_secs(5);
/// Notes kept per message; further ones are counted.
const MAX_NOTES: usize = 5;

/// A rule's transform, ready to run.
#[derive(Debug)]
pub(crate) struct CompiledTransform {
    chain: Chain,
    pub(crate) group: usize,
    /// How to encode again, for a round trip.
    back: Option<Chain>,
    /// Base64 in a query: a bare `+` is the character, not a space.
    pub(crate) keeps_plus: bool,
}

impl CompiledTransform {
    pub(crate) fn new(t: &RuleTransform, groups: usize) -> Result<Self, String> {
        let chain = Chain::parse(&t.steps).map_err(|e| format!("transform: {e}"))?;
        let group = t.group as usize;
        if group >= groups {
            return Err(format!(
                "transform: the pattern has no capture group {group}"
            ));
        }
        let back = match (t.restore, t.back.is_empty()) {
            (false, _) => None,
            (true, true) => Some(
                chain
                    .inverse()
                    .map_err(|e| format!("transform: cannot encode again by itself: {e}"))?,
            ),
            (true, false) => {
                Some(Chain::parse(&t.back).map_err(|e| format!("encoding again: {e}"))?)
            }
        };
        Ok(Self {
            keeps_plus: t.steps[0] == "d_base64",
            chain,
            group,
            back,
        })
    }

    pub(crate) fn restores(&self) -> bool {
        self.back.is_some()
    }

    /// The workflows it runs.
    pub(crate) fn workflows(&self) -> impl Iterator<Item = &str> {
        self.chain
            .workflows()
            .chain(self.back.iter().flat_map(Chain::workflows))
    }
}

/// A part of a rewritten value.
pub(crate) enum Piece<'a> {
    /// As it was.
    Kept(&'a [u8]),
    /// Transformed, one way.
    New(Vec<u8>),
    /// Decoded, inside the tags that encode it again; what it was.
    Marked { markup: Vec<u8>, was: &'a [u8] },
}

/// A decoded value in a message and the bytes it stands for.
#[derive(Debug, Clone)]
struct Region {
    in_head: bool,
    markup: Vec<u8>,
    was: Vec<u8>,
}

type HeadAndBody = (Vec<u8>, Option<Vec<u8>>);

/// What the rules leave for [`RestoreStage`] on a message.
#[derive(Debug)]
pub(crate) struct Decoded {
    regions: Vec<Region>,
    /// When round trips were all the rules did: the message after them and
    /// before them, so an untouched one goes out exactly as received.
    pub(crate) untouched: Option<(HeadAndBody, HeadAndBody)>,
}

/// The transforms of one message.
pub(crate) struct Transforms {
    options: Options,
    /// Why no transform can run (the module is off).
    off: Option<String>,
    /// The message as received holds tag syntax.
    tagged: bool,
    /// A round trip applies to this message.
    restoring: bool,
    left: usize,
    until: Instant,
    notes: Vec<String>,
    more_notes: usize,
    regions: Vec<Region>,
}

impl Transforms {
    pub(crate) fn new(options: Options, off: Option<String>) -> Self {
        Self {
            options,
            off,
            tagged: false,
            restoring: false,
            left: MAX_TRANSFORMS,
            until: Instant::now() + MAX_TIME,
            notes: Vec::new(),
            more_notes: 0,
            regions: Vec::new(),
        }
    }

    /// Say what the message is before its rules run.
    pub(crate) fn begin(&mut self, head: &[u8], body: Option<&[u8]>, restoring: bool) {
        self.restoring = restoring;
        self.tagged = restoring && (has_tags(head) || body.is_some_and(has_tags));
    }

    /// Transform one matched value; `Err` says why it stays as it is.
    pub(crate) fn one<'a>(
        &mut self,
        t: &CompiledTransform,
        input: &'a [u8],
        in_head: bool,
    ) -> Result<Piece<'a>, String> {
        if let Some(why) = &self.off {
            return Err(why.clone());
        }
        if self.left == 0 {
            return Err(format!(
                "more than {MAX_TRANSFORMS} matches in one message; the rest are left alone"
            ));
        }
        if Instant::now() > self.until {
            return Err(format!(
                "the transforms took more than {} s; the rest are left alone",
                MAX_TIME.as_secs()
            ));
        }
        self.left -= 1;
        if t.restores() {
            if self.tagged {
                return Err("the message itself holds <@ or </@, so nothing is decoded".into());
            }
            if has_tags(input) {
                return Err("already decoded by another rule".into());
            }
        }
        let out = t
            .chain
            .run(input, &self.options)
            .map_err(|e| e.to_string())?
            .bytes;
        if in_head && out.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err("the result has line breaks or NUL bytes, which a head cannot hold".into());
        }
        match &t.back {
            Some(back) => Ok(Piece::Marked {
                markup: back.wrap(&out).map_err(|e| e.to_string())?,
                was: input,
            }),
            // It would be taken for a round trip's tags and run.
            None if self.restoring && has_tags(&out) => {
                Err("the result holds <@ or </@, which a decoding rule on this message uses".into())
            }
            None => Ok(Piece::New(out)),
        }
    }

    pub(crate) fn note(&mut self, note: String) {
        if self.notes.contains(&note) {
            return;
        }
        if self.notes.len() < MAX_NOTES {
            self.notes.push(note);
        } else {
            self.more_notes += 1;
        }
    }

    /// Remember a decoded value that is now in the message.
    pub(crate) fn mark(&mut self, in_head: bool, markup: Vec<u8>, was: Vec<u8>) {
        self.regions.push(Region {
            in_head,
            markup,
            was,
        });
    }

    /// Whether a value in the message is decoded by now.
    pub(crate) fn decoded_any(&self) -> bool {
        !self.regions.is_empty()
    }

    pub(crate) fn notes(&self) -> Option<String> {
        if self.notes.is_empty() {
            return None;
        }
        let mut out = self.notes.join("; ");
        if self.more_notes > 0 {
            out.push_str(&format!("; and {} more", self.more_notes));
        }
        Some(out)
    }

    /// How many values were decoded, and what the restoring stage needs.
    pub(crate) fn finish(self, untouched: Option<(HeadAndBody, HeadAndBody)>) -> Option<Decoded> {
        (!self.regions.is_empty()).then_some(Decoded {
            regions: self.regions,
            untouched,
        })
    }
}

/// A message with its decoded values encoded again.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Restored {
    pub(crate) head: Vec<u8>,
    pub(crate) body: Option<Vec<u8>>,
    /// Values nobody changed, back to their original bytes.
    pub(crate) kept: usize,
    /// Tags run for the ones somebody changed.
    pub(crate) encoded: usize,
}

impl Restored {
    fn summary(&self) -> String {
        let count = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
        let mut parts = Vec::new();
        if self.kept > 0 {
            parts.push(format!("{} unchanged", count(self.kept, "decoded value")));
        }
        if self.encoded > 0 {
            parts.push(format!(
                "changed text encoded again ({})",
                count(self.encoded, "tag")
            ));
        }
        if parts.is_empty() {
            parts.push("nothing left to encode".into());
        }
        parts.join(", ")
    }
}

impl Decoded {
    pub(crate) fn len(&self) -> usize {
        self.regions.len()
    }

    /// Put the original bytes back for what is unchanged and encode the
    /// rest. A `Content-Length` that gave the length of the body holding the
    /// plain text gives that of the encoded one.
    pub(crate) fn restore(
        &self,
        head: &[u8],
        body: Option<&[u8]>,
        options: &Options,
    ) -> Result<Restored, String> {
        if let Some((after, before)) = &self.untouched
            && after.0 == head
            && after.1.as_deref() == body
        {
            return Ok(Restored {
                head: before.0.clone(),
                body: before.1.clone(),
                kept: self.regions.len(),
                encoded: 0,
            });
        }
        let mut new_head = head.to_vec();
        let mut new_body = body.map(<[u8]>::to_vec);
        let mut kept = 0;
        // Last first: a value decoded inside another one was decoded after it.
        for r in self.regions.iter().rev() {
            let text = match (r.in_head, new_body.as_mut()) {
                (true, _) => &mut new_head,
                (false, Some(b)) => b,
                (false, None) => continue,
            };
            if let Some(at) = rfind(text, &r.markup) {
                text.splice(at..at + r.markup.len(), r.was.iter().copied());
                kept += 1;
            }
        }
        let (new_head, new_body, encoded) = encode(new_head, new_body, options)?;
        Ok(Restored {
            head: follow_length(head, body, new_head, new_body.as_deref()),
            body: new_body,
            kept,
            encoded,
        })
    }

    /// Encode every decoded value from its text, as if all were changed, to
    /// see whether that gives the bytes received.
    pub(crate) fn encodes_the_same(
        &self,
        head: &[u8],
        body: Option<&[u8]>,
        options: &Options,
    ) -> Result<bool, String> {
        let (h, b, _) = encode(head.to_vec(), body.map(<[u8]>::to_vec), options)?;
        let mut was = (head.to_vec(), body.map(<[u8]>::to_vec));
        for r in self.regions.iter().rev() {
            let text = match (r.in_head, was.1.as_mut()) {
                (true, _) => &mut was.0,
                (false, Some(b)) => b,
                (false, None) => continue,
            };
            if let Some(at) = rfind(text, &r.markup) {
                text.splice(at..at + r.markup.len(), r.was.iter().copied());
            }
        }
        Ok(h == was.0 && b == was.1)
    }
}

/// A head and a body, and how many tags were run in them.
type Encoded = (Vec<u8>, Option<Vec<u8>>, usize);

/// Run the tags left in a head and a body.
fn encode(head: Vec<u8>, body: Option<Vec<u8>>, options: &Options) -> Result<Encoded, String> {
    let mut tags = 0;
    let mut run = |input: Vec<u8>, part: &str| {
        if !has_tags(&input) {
            return Ok(input);
        }
        let out =
            oxytalon_transform::expand(&input, options).map_err(|e| format!("{part}: {e}"))?;
        tags += out.tags;
        Ok::<_, String>(out.bytes)
    };
    let lines = |h: &[u8]| h.iter().filter(|b| matches!(b, b'\r' | b'\n')).count();
    let before = lines(&head);
    let head = run(head, "head")?;
    if lines(&head) != before {
        return Err("head: a value encoded to text with line breaks".into());
    }
    let body = body.map(|b| run(b, "body")).transpose()?;
    Ok((head, body, tags))
}

/// `new_head` with `Content-Length` following the body, when `head` gave
/// the length of `body`.
fn follow_length(
    head: &[u8],
    body: Option<&[u8]>,
    new_head: Vec<u8>,
    new_body: Option<&[u8]>,
) -> Vec<u8> {
    let (Some(body), Some(new_body)) = (body, new_body) else {
        return new_head;
    };
    let declared = HeadLines::parse(head).lines.iter().any(|l| {
        let name = HeadLines::name(l);
        name.trim_ascii().eq_ignore_ascii_case(b"content-length")
            && l[name.len()..].strip_prefix(b":").map(<[u8]>::trim_ascii)
                == Some(body.len().to_string().as_bytes())
    });
    if declared && body.len() != new_body.len() {
        set_content_length(&new_head, new_body.len())
    } else {
        new_head
    }
}

fn rfind(text: &[u8], what: &[u8]) -> Option<usize> {
    if what.is_empty() || what.len() > text.len() {
        return None;
    }
    text.windows(what.len()).rposition(|w| w == what)
}

/// Positions of `text` outside tags, with their bytes, so that a `&` or a
/// space inside a decoded value does not end it.
pub(crate) fn outside_tags(text: &[u8]) -> impl Iterator<Item = (usize, u8)> + '_ {
    let mut depth = 0usize;
    text.iter().enumerate().filter_map(move |(i, b)| {
        if text[i..].starts_with(b"</@") {
            depth = depth.saturating_sub(1);
        } else if text[i..].starts_with(b"<@") {
            depth += 1;
        }
        (depth == 0).then_some((i, *b))
    })
}

/// `%XX` to its byte and, unless `keep_plus`, `+` to a space.
pub(crate) fn percent_decode(raw: &[u8], keep_plus: bool) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match (raw[i], hex(raw.get(i + 1)), hex(raw.get(i + 2))) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 3;
                continue;
            }
            (b'+', _, _) if !keep_plus => out.push(b' '),
            (b, _, _) => out.push(b),
        }
        i += 1;
    }
    out
}

/// Form-encode bytes, text or not.
pub(crate) fn form_encode(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for b in raw {
        match b {
            b'*' | b'-' | b'.' | b'_' => out.push(*b),
            b if b.is_ascii_alphanumeric() => out.push(*b),
            b' ' => out.push(b'+'),
            b => out.extend_from_slice(format!("%{b:02X}").as_bytes()),
        }
    }
    out
}

/// Encodes again what the match-and-replace rules decoded, after everything
/// that may have changed it.
pub(crate) struct RestoreStage(pub(crate) Weak<Engine>);

impl Stage for RestoreStage {
    fn name(&self) -> &'static str {
        "match_replace"
    }

    fn interest(&self, msg: &Message) -> Interest {
        match (msg.handoff.get::<Decoded>(), &msg.body) {
            (None, _) => Interest::None,
            (Some(_), Some(_)) => Interest::Body,
            (Some(_), None) => Interest::Head,
        }
    }

    fn process<'a>(&'a self, msg: &'a Message) -> BoxFuture<'a, Verdict> {
        Box::pin(async move {
            let Some(decoded) = msg.handoff.get::<Decoded>() else {
                return Verdict::pass();
            };
            let event = |action: &str, detail: String| {
                Some(HookEvent {
                    stage: "match_replace".into(),
                    action: action.into(),
                    direction: msg.direction.as_str().into(),
                    actor: None,
                    detail: Some(detail),
                })
            };
            let options = match self.0.upgrade() {
                Some(e) => e.transform_options(true),
                None => Options::default(),
            };
            let (head, body) = (msg.head.clone(), msg.body.clone());
            let result = tokio::task::spawn_blocking(move || {
                decoded.restore(&head, body.as_deref(), &options)
            })
            .await
            .unwrap_or_else(|e| Err(format!("encoding failed: {e}")));
            match result {
                Ok(r) => Verdict {
                    event: event("restored", r.summary()),
                    outcome: Outcome::Replace {
                        head: r.head,
                        body: r.body,
                    },
                },
                Err(why) => Verdict {
                    event: event("not_restored", why.clone()),
                    outcome: Outcome::Drop {
                        reason: format!(
                            "a decoded value could not be encoded again, so the {} was not sent on: {why}",
                            msg.direction.as_str()
                        ),
                    },
                },
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steps(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }

    fn round_trip(l: &[&str]) -> CompiledTransform {
        CompiledTransform::new(
            &RuleTransform {
                steps: steps(l),
                group: 0,
                restore: true,
                back: Vec::new(),
            },
            1,
        )
        .unwrap()
    }

    /// Decode `value` inside `body`, as a body rule does.
    fn decoded(value: &str, l: &[&str]) -> (Vec<u8>, Decoded) {
        let mut run = Transforms::new(Options::default(), None);
        run.begin(b"", Some(value.as_bytes()), true);
        let Piece::Marked { markup, was } =
            run.one(&round_trip(l), value.as_bytes(), false).unwrap()
        else {
            panic!("a round trip marks its value");
        };
        let body = [b"v=", markup.as_slice(), b"!"].concat();
        run.mark(false, markup, was.to_vec());
        (body, run.finish(None).unwrap())
    }

    #[test]
    fn unchanged_values_get_their_bytes_back_and_changed_ones_are_encoded() {
        // Not what the encoder writes: no padding.
        let (body, d) = decoded("eyJhIjoxfQ", &["d_base64"]);
        assert_eq!(body, b"v=<@base64>{\"a\":1}</@base64>!");
        let head = b"POST / HTTP/1.1\r\nContent-Length: 29\r\n\r\n";
        assert_eq!(body.len(), 29);
        let r = d.restore(head, Some(&body), &Options::default()).unwrap();
        assert_eq!(r.body.as_deref(), Some(&b"v=eyJhIjoxfQ!"[..]));
        assert_eq!((r.kept, r.encoded), (1, 0));
        assert!(
            String::from_utf8(r.head)
                .unwrap()
                .contains("Content-Length: 13\r\n")
        );
        // Encoding it again would give other bytes, and the test says so.
        assert!(
            !d.encodes_the_same(b"", Some(&body), &Options::default())
                .unwrap()
        );

        let edited = String::from_utf8(body).unwrap().replace("1}", "2}");
        // A length somebody set on purpose is left alone.
        let odd = b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n";
        let r = d
            .restore(odd, Some(edited.as_bytes()), &Options::default())
            .unwrap();
        assert_eq!(r.body.as_deref(), Some(&b"v=eyJhIjoyfQ==!"[..]));
        assert_eq!((r.kept, r.encoded), (0, 1));
        assert_eq!(r.head, odd);
    }

    #[test]
    fn what_cannot_be_encoded_again_is_an_error() {
        let (_, d) = decoded("eyJhIjoxfQ==", &["d_base64"]);
        for broken in ["v=<@base64>x", "v=<@nope>x</@nope>"] {
            assert!(
                d.restore(b"", Some(broken.as_bytes()), &Options::default())
                    .is_err(),
                "{broken}"
            );
        }
        // A head value must not turn into further lines.
        let head = b"GET / HTTP/1.1\r\nX: <@d_hex>0d0a</@d_hex>\r\n\r\n";
        let e = d.restore(head, None, &Options::default()).unwrap_err();
        assert!(e.contains("line breaks"), "{e}");
    }

    #[test]
    fn a_message_with_tags_of_its_own_is_not_decoded() {
        let mut run = Transforms::new(Options::default(), None);
        run.begin(b"", Some(b"<@random_int/> YQ=="), true);
        assert!(run.one(&round_trip(&["d_base64"]), b"YQ==", false).is_err());
        // Tags hidden in the encoded value are left encoded.
        let mut run = Transforms::new(Options::default(), None);
        run.begin(b"", Some(b"PEB1cHBlcj5hPC9AdXBwZXI+"), true);
        assert!(
            run.one(
                &round_trip(&["d_base64"]),
                b"PEB1cHBlcj5hPC9AdXBwZXI+",
                false
            )
            .is_err()
        );
    }

    #[test]
    fn transforms_are_checked_when_compiled() {
        let t = |steps_: &[&str], group, restore, back: &[&str]| {
            CompiledTransform::new(
                &RuleTransform {
                    steps: steps(steps_),
                    group,
                    restore,
                    back: steps(back),
                },
                2,
            )
        };
        assert!(t(&["d_base64"], 1, true, &[]).is_ok());
        assert!(
            t(&["d_base64"], 2, true, &[])
                .unwrap_err()
                .contains("group 2")
        );
        assert!(t(&["nope"], 0, false, &[]).is_err());
        assert!(
            t(&["workflow(x)"], 0, true, &[])
                .unwrap_err()
                .contains("workflow")
        );
        assert!(t(&["workflow(x)"], 0, true, &["workflow(y)"]).is_ok());
    }

    #[test]
    fn bytes_inside_tags_do_not_split() {
        let text = b"a=<@x>1&2<@y> </@y></@x>&b=2";
        let at: Vec<usize> = outside_tags(text)
            .filter(|(_, b)| *b == b'&')
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at, [24]);
        assert_eq!(text[24], b'&');
    }

    #[test]
    fn form_encoding_keeps_bytes_that_are_not_text() {
        assert_eq!(percent_decode(b"a%ff+%2B%zz", false), b"a\xff +%zz");
        assert_eq!(percent_decode(b"a+b", true), b"a+b");
        assert_eq!(form_encode(b"a\xff +"), b"a%FF+%2B");
    }
}
