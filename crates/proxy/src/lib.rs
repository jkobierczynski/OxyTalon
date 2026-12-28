//! Proxy engine: per-project CA, TLS interception (HTTP/1.1 and HTTP/2),
//! listeners, and the hook pipeline.
//!
//! The proxy depends only on the scope-checked connector and a [`FlowSink`];
//! `oxytalon-core` owns it and stores what it captures.

pub mod ca;
mod ca_der;
pub mod ca_page;
mod http2;
pub mod open;
pub mod pipeline;
pub mod server;
pub mod socks5;
pub mod tls;
pub mod ws;

pub use ca::{CaHandle, CaInfo, CaParts, CertificateAuthority};
pub use open::{OPEN_PATH, OpenLinks};
pub use pipeline::{
    BODY_LIMIT, BoxFuture, Direction, Handoff, Interest, Message, Outcome, Pipeline, Stage, Verdict,
};
pub use server::{FlowSink, PAGE_LABEL, Proxy, ProxyConfig, bind};
pub use ws::{WS_CAPTURE_LIMIT, WS_HOLD_LIMIT, WsAction, WsSink, WsVerdict};
