//! WebSocket messages captured on an upgraded connection. Each belongs to the
//! flow of its handshake (the `101 Switching Protocols` exchange).

use serde::{Deserialize, Serialize};

/// Which way a message went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    /// Sent by the client (browser) to the server.
    ToServer,
    /// Sent by the server to the client.
    ToClient,
}

impl WsDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            WsDirection::ToServer => "to_server",
            WsDirection::ToClient => "to_client",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "to_server" | "client" | "out" | ">" => Some(WsDirection::ToServer),
            "to_client" | "server" | "in" | "<" => Some(WsDirection::ToClient),
            _ => None,
        }
    }
}

/// The kind of a message (the opcode of its first frame).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsOpcode {
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl WsOpcode {
    pub fn as_str(self) -> &'static str {
        match self {
            WsOpcode::Text => "text",
            WsOpcode::Binary => "binary",
            WsOpcode::Close => "close",
            WsOpcode::Ping => "ping",
            WsOpcode::Pong => "pong",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "text" => WsOpcode::Text,
            "binary" => WsOpcode::Binary,
            "close" => WsOpcode::Close,
            "ping" => WsOpcode::Ping,
            "pong" => WsOpcode::Pong,
            _ => return None,
        })
    }

    /// The RFC 6455 opcode number.
    pub fn wire(self) -> u8 {
        match self {
            WsOpcode::Text => 1,
            WsOpcode::Binary => 2,
            WsOpcode::Close => 8,
            WsOpcode::Ping => 9,
            WsOpcode::Pong => 10,
        }
    }

    /// Text or binary: a message that carries data (not a control frame).
    pub fn is_data(self) -> bool {
        matches!(self, WsOpcode::Text | WsOpcode::Binary)
    }

    /// The RFC 6455 opcode.
    pub fn from_wire(op: u8) -> Option<Self> {
        Some(match op {
            1 => WsOpcode::Text,
            2 => WsOpcode::Binary,
            8 => WsOpcode::Close,
            9 => WsOpcode::Ping,
            10 => WsOpcode::Pong,
            _ => return None,
        })
    }
}

/// A whole message as captured: fragments joined, unmasked and, when the
/// connection negotiated permessage-deflate, decompressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewWsMessage {
    pub direction: WsDirection,
    pub opcode: WsOpcode,
    /// The payload, up to the capture limit.
    pub payload: Vec<u8>,
    /// The full payload length (after decompression).
    pub length: u64,
    /// `payload` holds only the first part of the message.
    pub truncated: bool,
    /// The message was sent compressed (permessage-deflate).
    pub compressed: bool,
    /// Set when a compressed message could not be decompressed: `payload`
    /// then holds the compressed bytes.
    pub decode_error: Option<String>,
    pub at_ms: i64,
    /// What intercept did with it, when it was held: `forwarded`,
    /// `forwarded_edited` or `dropped`, by whom, and how long it was held.
    #[serde(default)]
    pub hook: Option<String>,
    /// For an edited message: the payload as the sender sent it (`payload`
    /// is what was forwarded).
    #[serde(default)]
    pub original: Option<Vec<u8>>,
}
