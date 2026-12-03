//! Proxy engine: per-project CA, TLS interception, listeners.
//!
//! The proxy depends only on the scope-checked connector and a [`FlowSink`];
//! `oxytalon-core` owns it and stores what it captures.

pub mod ca;
pub mod server;
pub mod socks5;
pub mod tls;

pub use ca::CertificateAuthority;
pub use server::{FlowSink, Proxy, ProxyConfig, bind};
