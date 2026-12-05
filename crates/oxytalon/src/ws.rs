//! `oxytalon ws`: WebSocket connections the proxy captured and their
//! messages.

use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, st};

#[derive(Subcommand)]
pub(crate) enum WsCmd {
    /// WebSocket connections, newest first: the handshake flow id, target and
    /// message counts.
    List {
        /// At most this many (default 200, at most 5000).
        #[arg(long, default_value_t = 0)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// The messages of one connection, by its handshake flow id, in order.
    Show {
        /// The handshake flow id (see `ws list`).
        flow: i64,
        /// Only one direction.
        #[arg(long, value_parser = ["to_server", "to_client"])]
        direction: Option<String>,
        /// Only one kind of message.
        #[arg(long, value_parser = ["text", "binary", "close", "ping", "pong"])]
        opcode: Option<String>,
        /// Only messages whose payload contains this text.
        #[arg(long)]
        grep: Option<String>,
        /// Only messages after this sequence number.
        #[arg(long)]
        after: Option<i64>,
        /// At most this many (default 200, at most 5000).
        #[arg(long, default_value_t = 0)]
        limit: u32,
        /// Print whole payloads instead of one clipped line each.
        #[arg(long)]
        full: bool,
        /// Keep printing new messages as they arrive (Ctrl-C to stop).
        #[arg(long)]
        follow: bool,
    },
}

pub(crate) async fn ws(cmd: WsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        WsCmd::List { limit, offset } => {
            let r = c
                .list_ws_connections(pb::ListWsConnectionsRequest { limit, offset })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || human_connections(&r.connections));
        }
        WsCmd::Show {
            flow,
            direction,
            opcode,
            grep,
            after,
            limit,
            full,
            follow,
        } => {
            let mut req = pb::ListWsMessagesRequest {
                flow_id: flow,
                direction: direction.unwrap_or_default(),
                opcode: opcode.unwrap_or_default(),
                contains: grep.map(String::into_bytes).unwrap_or_default(),
                after_seq: after,
                limit,
            };
            let mut start: Option<i64> = None;
            loop {
                let r = c
                    .list_ws_messages(req.clone())
                    .await
                    .map_err(st)?
                    .into_inner();
                if let Some(first) = r.messages.first() {
                    start.get_or_insert(first.at_ms);
                }
                if !r.messages.is_empty() || !follow {
                    let t0 = start.unwrap_or(0);
                    out.ok(&r, || human_messages(&r.messages, t0, full, !follow));
                }
                if !follow {
                    break;
                }
                if let Some(last) = r.messages.last() {
                    req.after_seq = Some(last.seq);
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    Ok(())
}

fn human_connections(conns: &[pb::WsConnection]) -> String {
    if conns.is_empty() {
        return "no WebSocket connections captured yet".into();
    }
    let mut lines = vec![format!(
        "{:>7}  {:<48}  {:>6}  {:>6}  {:>6}",
        "FLOW", "TARGET", "MSGS", "OUT", "IN"
    )];
    for c in conns {
        let scheme = if c.scheme == "https" { "wss" } else { "ws" };
        let target = format!("{scheme}://{}:{}{}", c.host, c.port, c.path);
        lines.push(format!(
            "{:>7}  {:<48}  {:>6}  {:>6}  {:>6}",
            c.flow_id,
            clip(&target, 48),
            c.messages,
            c.to_server,
            c.to_client
        ));
    }
    lines.push(String::new());
    lines.push("read one with `oxytalon ws show FLOW`".into());
    lines.join("\n")
}

/// Bytes as hex pairs.
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A payload on one line: binary messages (and text that is not UTF-8) as
/// hex, text as is with only control characters escaped.
pub(crate) fn one_line(opcode: &str, bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) if opcode != "binary" => s
            .chars()
            .map(|c| match c {
                '\n' => "\\n".to_string(),
                '\r' => "\\r".to_string(),
                '\t' => "\\t".to_string(),
                c if c.is_control() => format!("\\x{:02x}", c as u32),
                c => c.to_string(),
            })
            .collect(),
        _ => hex(bytes),
    }
}

fn human_messages(msgs: &[pb::WsMessage], t0: i64, full: bool, footer: bool) -> String {
    if msgs.is_empty() {
        return "no messages".into();
    }
    let mut lines = Vec::new();
    for m in msgs {
        let arrow = if m.direction == "to_server" {
            "→"
        } else {
            "←"
        };
        let kind = if m.compressed {
            format!("{}+z", m.opcode)
        } else {
            m.opcode.clone()
        };
        let body = if m.opcode == "close" && m.payload.len() >= 2 {
            let code = u16::from_be_bytes([m.payload[0], m.payload[1]]);
            format!("code {code} {}", String::from_utf8_lossy(&m.payload[2..]))
        } else if full && m.opcode != "binary" && std::str::from_utf8(&m.payload).is_ok() {
            String::from_utf8_lossy(&m.payload).into_owned()
        } else if full {
            one_line(&m.opcode, &m.payload)
        } else {
            clip(&one_line(&m.opcode, &m.payload), 160)
        };
        let mut note = String::new();
        if m.truncated {
            note.push_str(&format!(
                " [first {} of {} bytes]",
                m.payload.len(),
                m.length
            ));
        }
        if let Some(e) = &m.decode_error {
            note.push_str(&format!(" [not decoded: {e}]"));
        }
        if let Some(h) = &m.hook {
            note.push_str(&format!(" [{h}]"));
        }
        if let Some(o) = &m.original {
            note.push_str(&format!(" [was: {}]", clip(&one_line(&m.opcode, o), 80)));
        }
        let secs = (m.at_ms - t0) as f64 / 1000.0;
        lines.push(format!(
            "#{:<5} +{secs:>8.3}s {arrow} {kind:<9} {:>7} B  {body}{note}",
            m.seq, m.length
        ));
    }
    if footer && msgs.len() >= 200 {
        let last = msgs.last().map_or(0, |m| m.seq);
        lines.push(format!("\nmore may follow: add `--after {last}`"));
    }
    lines.join("\n")
}
