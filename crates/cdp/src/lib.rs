//! Chromium-family browsers for OxyTalon: finding one, giving it a
//! throwaway marked profile and a command line that sends everything through
//! an OxyTalon proxy, and driving a headless one over the Chrome DevTools
//! Protocol.
//!
//! The finding, profile and command-line parts are shared by the managed
//! browser (`oxytalon-browser`, client side) and the daemon's browser
//! crawler. The protocol client talks to the browser over
//! `--remote-debugging-pipe`, never a TCP port, so no other local process
//! can attach to a browser OxyTalon drives (see [`launch`]). The managed
//! browser is linked over the same kind of pipe ([`Piped`]).
//!
//! The browser is never a way around scope: its network is either an
//! OxyTalon proxy listener, which checks every request, or nothing
//! ([`Network`]). The protocol pipe itself is a local channel to a child
//! process, not a connection to a target.
//!
//! [`isolate`] puts a second sandbox, the operating system's, around the
//! managed browser when a target may attack it.
//!
//! No `unsafe` here: placing the pipe on fds 3 and 4 is done by `/bin/sh`
//! on Unix, and the Windows handle passing is in `oxytalon-winsec`.

pub mod args;
mod conn;
pub mod discover;
pub mod framing;
pub mod isolate;
pub mod launch;
mod piped;
mod process;
pub mod profile;
pub mod snapshot;

pub use conn::{CdpError, Connection, DEFAULT_TIMEOUT, Event, Events, MAX_QUEUED_EVENTS};
pub use discover::{BROWSER_ENV, Browser, find};
pub use launch::{Closed, Headless, HeadlessOptions, Network, Page, headless_args};
pub use piped::Piped;
pub use process::no_window;

/// Standard base64 with padding (RFC 4648).
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        for (input, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), want);
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }
}
