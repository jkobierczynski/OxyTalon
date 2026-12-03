//! Proxy engine: per-project CA, TLS interception (HTTP/1.1 and HTTP/2), listeners.
//!
//! The proxy depends only on the scope-checked connector and a [`FlowSink`];
//! `oxytalon-core` owns it and stores what it captures.

pub mod ca;
mod http2;
pub mod server;
pub mod socks5;
pub mod tls;

pub use ca::CertificateAuthority;
pub use server::{FlowSink, Proxy, ProxyConfig, bind};
