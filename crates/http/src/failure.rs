//! Why talking to a target failed, in words an operator or an agent can act
//! on. "The target closed the connection" used to cover a server that
//! crashed, a firewall that reset the connection and a TLS failure alike;
//! [`Failure`] tells them apart from what the socket reported.
//!
//! Every message ends with a stable tag in brackets (`[closed]`, `[reset]`,
//! `[aborted]`, `[timeout]`, `[tls]`, `[invalid]`, `[io]`), so a client can
//! match on it without parsing prose.

use std::fmt;
use std::io;

use crate::HttpError;

/// What happened to the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The peer closed its side cleanly (TCP FIN, or TLS without
    /// close_notify) before the message was complete: usually the server
    /// process ending the connection on purpose, or crashing after accept.
    Closed,
    /// The connection was reset (TCP RST): the server aborted it, or a
    /// device in between (firewall, IPS, load balancer, upstream proxy) did.
    Reset,
    /// The local network stack aborted the connection.
    Aborted,
    /// No answer at the TCP level within the operating system's timeout.
    TimedOut,
    /// The TLS layer failed (an alert from the server, a bad record).
    Tls,
    /// Bytes arrived but are not a valid HTTP message.
    Invalid,
    /// Another I/O error.
    Io,
}

impl Failure {
    /// The stable tag.
    pub fn tag(self) -> &'static str {
        match self {
            Failure::Closed => "closed",
            Failure::Reset => "reset",
            Failure::Aborted => "aborted",
            Failure::TimedOut => "timeout",
            Failure::Tls => "tls",
            Failure::Invalid => "invalid",
            Failure::Io => "io",
        }
    }

    /// Classify an I/O error. A plain TCP read never reports `InvalidData`;
    /// on a TLS stream that is how rustls reports its errors.
    pub fn of_io(e: &io::Error) -> Failure {
        match e.kind() {
            io::ErrorKind::ConnectionReset => Failure::Reset,
            io::ErrorKind::ConnectionAborted => Failure::Aborted,
            io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof => Failure::Closed,
            io::ErrorKind::TimedOut => Failure::TimedOut,
            io::ErrorKind::InvalidData => Failure::Tls,
            _ => Failure::Io,
        }
    }

    /// Classify an error from reading or forwarding a message.
    pub fn of(e: &HttpError) -> Failure {
        match e {
            HttpError::Io(e) => Failure::of_io(e),
            HttpError::UnexpectedEof => Failure::Closed,
            _ => Failure::Invalid,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

/// When a failure happened, for the message.
#[derive(Debug, Clone, Copy, Default)]
pub struct When {
    /// Milliseconds since the request started.
    pub elapsed_ms: Option<u128>,
    /// Response bytes received before it happened.
    pub received: Option<usize>,
}

impl When {
    fn suffix(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ms) = self.elapsed_ms {
            parts.push(format!("after {ms} ms"));
        }
        if let Some(n) = self.received {
            parts.push(format!("{n} response bytes received"));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        }
    }
}

/// The target closed the connection without sending a byte of response.
pub fn no_response(when: When) -> String {
    format!(
        "the target closed the connection (TCP FIN) without sending a response{} [{}]",
        when.suffix(),
        Failure::Closed
    )
}

/// Describe an I/O error while `doing` something ("sending the request").
pub fn io_failure(doing: &str, e: &io::Error, when: When) -> String {
    let kind = Failure::of_io(e);
    format!(
        "{doing}: {}{} [{kind}]",
        explain(kind, &e.to_string()),
        when.suffix()
    )
}

/// Describe an error from reading or forwarding a message while `doing`
/// something ("reading the response").
pub fn failure(doing: &str, e: &HttpError, when: When) -> String {
    let kind = Failure::of(e);
    let detail = match e {
        HttpError::Io(io) => io.to_string(),
        other => other.to_string(),
    };
    format!(
        "{doing}: {}{} [{kind}]",
        explain(kind, &detail),
        when.suffix()
    )
}

fn explain(kind: Failure, detail: &str) -> String {
    match kind {
        Failure::Closed => format!(
            "the target closed the connection (TCP FIN) before the message was complete ({detail})"
        ),
        Failure::Reset => format!(
            "the connection was reset (TCP RST) by the target or a device in between, such as a firewall, IPS or load balancer ({detail})"
        ),
        Failure::Aborted => format!("the connection was aborted locally ({detail})"),
        Failure::TimedOut => format!("the connection timed out at the TCP level ({detail})"),
        Failure::Tls => format!("TLS error ({detail})"),
        Failure::Invalid => format!("invalid response ({detail})"),
        Failure::Io => format!("i/o error ({detail})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_are_told_apart_and_tagged() {
        let io = |k| HttpError::Io(io::Error::new(k, "x"));
        assert_eq!(
            Failure::of(&io(io::ErrorKind::ConnectionReset)),
            Failure::Reset
        );
        assert_eq!(Failure::of(&io(io::ErrorKind::BrokenPipe)), Failure::Closed);
        assert_eq!(Failure::of(&io(io::ErrorKind::TimedOut)), Failure::TimedOut);
        assert_eq!(Failure::of(&io(io::ErrorKind::InvalidData)), Failure::Tls);
        assert_eq!(
            Failure::of(&io(io::ErrorKind::ConnectionAborted)),
            Failure::Aborted
        );
        assert_eq!(Failure::of(&HttpError::UnexpectedEof), Failure::Closed);
        assert_eq!(
            Failure::of(&HttpError::InvalidContentLength),
            Failure::Invalid
        );

        let m = failure(
            "reading the response",
            &io(io::ErrorKind::ConnectionReset),
            When {
                elapsed_ms: Some(12),
                received: Some(0),
            },
        );
        assert!(
            m.starts_with("reading the response: the connection was reset (TCP RST)"),
            "{m}"
        );
        assert!(m.contains("after 12 ms, 0 response bytes received"), "{m}");
        assert!(m.ends_with("[reset]"), "{m}");
        let m = no_response(When::default());
        assert!(m.contains("TCP FIN") && m.ends_with("[closed]"), "{m}");
    }
}
