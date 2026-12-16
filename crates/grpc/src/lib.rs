//! gRPC and Protocol Buffers for OxyTalon (no I/O).
//!
//! - [`frame`]: the 5-byte message framing, `gzip`/`deflate` message
//!   compression, gRPC-Web (binary and base64 text, with trailers in the
//!   body) and the status a call ends with.
//! - [`raw`]: a wire decoder that needs no schema, like
//!   `protoc --decode_raw`, keeping each value's byte range, and an encoder
//!   that writes the fields back with their lengths fixed.
//! - [`schema`]: `.proto` files compiled at run time (`protox`) or a binary
//!   `FileDescriptorSet`, held as a `prost-reflect` descriptor pool, which
//!   names services and methods (and which are marked `NO_SIDE_EFFECTS`).
//! - [`json`]: the proto3 JSON mapping between dynamic messages and JSON,
//!   well-known types included.
//! - [`model`]: schemas as an API model (one operation per method).
//! - [`reflection`]: the server reflection messages and a stepper that
//!   fetches a server's files one request at a time.
//! - [`body`]: whole captured bodies read into messages, trailers and status,
//!   and JSON messages framed back into a body.

pub mod body;
pub mod frame;
pub mod json;
pub mod model;
pub mod raw;
pub mod reflection;
pub mod schema;

pub use body::{DecodeOptions, Decoded, Message, decode, encode};
pub use frame::{ContentType, Status, Wire};
pub use json::JsonOptions;
pub use schema::{Idempotency, MethodInfo, ProtoFile, Schemas, ServiceInfo};

/// Bounds on what one body may make the decoders do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest message, as carried and after decompression.
    pub max_message: usize,
    /// Most messages read from one body.
    pub max_messages: usize,
    /// Deepest nesting the raw decoder follows.
    pub max_depth: usize,
    /// Most fields the raw decoder reads from one message, nested ones included.
    pub max_fields: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_message: 16 << 20,
            max_messages: 1000,
            max_depth: 32,
            max_fields: 100_000,
        }
    }
}

#[cfg(test)]
mod tests;
