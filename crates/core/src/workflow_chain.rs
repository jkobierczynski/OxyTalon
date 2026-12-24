//! Chains from captured flows: read the flows, write each request the way
//! a workflow sends it (HTTP/1.1, decoded body) and let
//! `oxytalon_workflow::chain` link the values. A read: nothing is sent,
//! stored or audited; a client saves the definition as any workflow.

use oxytalon_model::Error;
use oxytalon_workflow::chain::{Captured, Chain, Reading, from_captured, reading};
use serde::Deserialize;

use crate::Engine;
use crate::replay::ReplaySource;
use crate::workflows::url_of;

/// Which flows, in the order they are to be sent.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainReq {
    pub flows: Vec<i64>,
    /// The workflow's name (default `chain`).
    #[serde(default)]
    pub name: String,
}

/// A value in a flow's answer.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadingReq {
    pub flow: i64,
    pub value: String,
}

impl Engine {
    /// The `extract` step that reads `value` from the flow's answer. A read.
    pub fn chain_reading(&self, req: &ReadingReq) -> Result<Reading, Error> {
        let answer = self
            .decoded_response(req.flow)?
            .ok_or_else(|| Error::invalid(format!("flow {} has no answer", req.flow)))?;
        reading(&answer, &req.value)
    }

    pub fn chain_from_flows(&self, req: &ChainReq) -> Result<Chain, Error> {
        if req.flows.len() > oxytalon_workflow::chain::MAX_REQUESTS {
            return Err(Error::invalid(format!(
                "{} flows; a chain takes at most {}",
                req.flows.len(),
                oxytalon_workflow::chain::MAX_REQUESTS
            )));
        }
        let mut notes = Vec::new();
        let mut captured = Vec::new();
        for id in &req.flows {
            captured.push(self.captured(*id, &mut notes)?);
        }
        let name = match req.name.trim() {
            "" => "chain",
            n => n,
        };
        let mut chain = from_captured(name, &captured)?;
        notes.append(&mut chain.notes);
        chain.notes = notes;
        Ok(chain)
    }

    fn captured(&self, id: i64, notes: &mut Vec<String>) -> Result<Captured, Error> {
        let (target, raw, _, _) = self.replay_source(ReplaySource::Flow(id))?;
        if self.reader().flow(id)?.request.body_truncated {
            return Err(Error::invalid(format!(
                "flow {id}: its request body was cut when it was captured, so it cannot be sent again whole"
            )));
        }
        let end = oxytalon_session::message::Message::parse(&raw).head().len();
        let (head, body) = raw.split_at(end);
        let d = oxytalon_http::decode_message(head, body, false, &self.decode_limits());
        if !d.complete {
            return Err(Error::invalid(format!(
                "flow {id}: its request body cannot be decoded ({})",
                d.notes.join("; ")
            )));
        }
        let h2 = head.starts_with(b":");
        let mut head = if d.undone.is_empty() {
            head.to_vec()
        } else {
            crate::hooks::without_codings(head, h2, d.body.len())
        };
        if h2 {
            head = http1_head(&head, d.body.len());
            notes.push(format!(
                "flow {id} was HTTP/2; the chain sends it as HTTP/1.1"
            ));
        }
        Ok(Captured {
            flow: id,
            target: url_of(&target),
            request: [origin_form(&head), d.body].concat(),
            response: self.decoded_response(id)?,
        })
    }
}

/// A rendered HTTP/2 head as an HTTP/1.1 one.
fn http1_head(head: &[u8], body_len: usize) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let (mut method, mut path, mut host) = ("GET", "/", None);
    let mut lines = Vec::new();
    let mut cookies = Vec::new();
    let mut has_length = false;
    for line in text.lines().filter(|l| !l.is_empty()) {
        // A pseudo-header's name starts with the colon that would split it.
        let at = line[1..].find(':').map_or(line.len(), |p| p + 1);
        let (name, value) = (&line[..at], line.get(at + 1..).unwrap_or("").trim());
        match name {
            ":method" => method = value,
            ":path" => path = value,
            ":authority" => host = Some(value),
            _ if name.starts_with(':') => {}
            // HTTP/2 may split a cookie header; HTTP/1.1 allows one.
            "cookie" => cookies.push(value),
            "host" => host = host.or(Some(value)),
            _ => {
                has_length |= name == "content-length";
                lines.push(format!("{name}: {value}\r\n"));
            }
        }
    }
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(h) = host {
        out.push_str(&format!("Host: {h}\r\n"));
    }
    out.push_str(&lines.concat());
    if !cookies.is_empty() {
        out.push_str(&format!("cookie: {}\r\n", cookies.join("; ")));
    }
    if body_len > 0 && !has_length {
        out.push_str(&format!("content-length: {body_len}\r\n"));
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// `GET http://host/x` (as a proxy gets it) as `GET /x`.
fn origin_form(head: &[u8]) -> Vec<u8> {
    let m = oxytalon_session::message::Message::parse(head);
    let Some(span) = m.target_span() else {
        return head.to_vec();
    };
    let target = &head[span.clone()];
    let Some(at) = target
        .windows(3)
        .position(|w| w == b"://")
        .filter(|p| *p <= 5 && !target.starts_with(b"/"))
    else {
        return head.to_vec();
    };
    let rest = &target[at + 3..];
    let path = rest
        .iter()
        .position(|b| matches!(b, b'/' | b'?'))
        .map_or(&b""[..], |p| &rest[p..]);
    let slash: &[u8] = if path.starts_with(b"/") { b"" } else { b"/" };
    [&head[..span.start], slash, path, &head[span.end..]].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http2_heads_become_http1() {
        let head = b":method: POST\r\n:scheme: https\r\n:authority: a.test\r\n:path: /x?u=http://b\r\ncookie: a=1\r\naccept: */*\r\ncookie: b=2\r\n\r\n";
        assert_eq!(
            String::from_utf8(origin_form(&http1_head(head, 3))).unwrap(),
            "POST /x?u=http://b HTTP/1.1\r\nHost: a.test\r\naccept: */*\r\ncookie: a=1; b=2\r\ncontent-length: 3\r\n\r\n"
        );
    }

    #[test]
    fn absolute_targets_become_paths() {
        for (from, to) in [
            ("http://a:81/x?y", "/x?y"),
            ("http://a", "/"),
            ("http://a?q=1", "/?q=1"),
            ("/r?u=http://b/", "/r?u=http://b/"),
            ("*", "*"),
        ] {
            let got = origin_form(format!("GET {from} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes());
            assert_eq!(
                String::from_utf8(got).unwrap(),
                format!("GET {to} HTTP/1.1\r\nHost: a\r\n\r\n")
            );
        }
    }
}
