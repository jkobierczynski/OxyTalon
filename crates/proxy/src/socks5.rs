//! SOCKS5 (RFC 1928) server handshake, CONNECT only, no authentication.
//!
//! The handshake only learns where the client wants to go. The caller then
//! checks scope and connects through the single outbound connector, and
//! reports the outcome with [`reply`]. Name resolution is never done here:
//! domain-name requests are passed on as names so the connector resolves and
//! checks them itself.

use oxytalon_model::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// A DNS name or an IP address literal.
    pub host: String,
    pub port: u16,
}

/// SOCKS5 reply codes the proxy uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Succeeded = 0,
    GeneralFailure = 1,
    /// Used for out-of-scope targets.
    NotAllowed = 2,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    CommandNotSupported = 7,
    AddressTypeNotSupported = 8,
}

fn proto(msg: &str) -> Error {
    Error::invalid(format!("socks5: {msg}"))
}

async fn read_u8<S: AsyncRead + Unpin>(s: &mut S) -> Result<u8, Error> {
    s.read_u8().await.map_err(|e| proto(&e.to_string()))
}

/// Run the server side of the handshake up to the CONNECT request. The
/// version byte must not have been consumed yet.
pub async fn handshake<S>(s: &mut S) -> Result<Request, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if read_u8(s).await? != VERSION {
        return Err(proto("not a SOCKS5 client"));
    }
    let n = read_u8(s).await? as usize;
    let mut methods = vec![0u8; n];
    s.read_exact(&mut methods)
        .await
        .map_err(|e| proto(&e.to_string()))?;
    if !methods.contains(&0) {
        let _ = s.write_all(&[VERSION, 0xff]).await;
        return Err(proto("client does not offer no-authentication"));
    }
    s.write_all(&[VERSION, 0])
        .await
        .map_err(|e| proto(&e.to_string()))?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head)
        .await
        .map_err(|e| proto(&e.to_string()))?;
    let [ver, cmd, _rsv, atyp] = head;
    if ver != VERSION {
        return Err(proto("bad version in request"));
    }
    let host = match atyp {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a)
                .await
                .map_err(|e| proto(&e.to_string()))?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let len = read_u8(s).await? as usize;
            let mut name = vec![0u8; len];
            s.read_exact(&mut name)
                .await
                .map_err(|e| proto(&e.to_string()))?;
            String::from_utf8(name).map_err(|_| proto("domain name is not UTF-8"))?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a)
                .await
                .map_err(|e| proto(&e.to_string()))?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            let _ = reply(s, Reply::AddressTypeNotSupported).await;
            return Err(proto("unsupported address type"));
        }
    };
    let port = s.read_u16().await.map_err(|e| proto(&e.to_string()))?;
    if cmd != 1 {
        let _ = reply(s, Reply::CommandNotSupported).await;
        return Err(proto("only CONNECT is supported"));
    }
    if host.is_empty() || port == 0 {
        let _ = reply(s, Reply::GeneralFailure).await;
        return Err(proto("empty host or port 0"));
    }
    Ok(Request { host, port })
}

/// Send the reply to a CONNECT request. The bound address is reported as
/// 0.0.0.0:0, which clients ignore for CONNECT.
pub async fn reply<S: AsyncWrite + Unpin>(s: &mut S, code: Reply) -> Result<(), Error> {
    s.write_all(&[VERSION, code as u8, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| proto(&e.to_string()))?;
    s.flush().await.map_err(|e| proto(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn run(client_bytes: &[u8]) -> (Result<Request, Error>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(client_bytes).await.unwrap();
        let result = handshake(&mut server).await;
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        (result, out)
    }

    #[tokio::test]
    async fn domain_ipv4_and_ipv6_requests() {
        let mut domain = vec![5, 1, 0, 5, 1, 0, 3, 11];
        domain.extend_from_slice(b"example.com");
        domain.extend_from_slice(&443u16.to_be_bytes());
        let (r, out) = run(&domain).await;
        assert_eq!(
            r.unwrap(),
            Request {
                host: "example.com".into(),
                port: 443
            }
        );
        assert_eq!(out, [5, 0]);

        let (r, _) = run(&[5, 1, 0, 5, 1, 0, 1, 10, 0, 0, 1, 0, 80]).await;
        assert_eq!(
            r.unwrap(),
            Request {
                host: "10.0.0.1".into(),
                port: 80
            }
        );

        let mut v6 = vec![5, 1, 0, 5, 1, 0, 4];
        v6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&8080u16.to_be_bytes());
        assert_eq!(
            run(&v6).await.0.unwrap(),
            Request {
                host: "::1".into(),
                port: 8080
            }
        );
    }

    #[tokio::test]
    async fn refuses_auth_only_clients_and_non_connect() {
        let (r, out) = run(&[5, 1, 2]).await;
        assert!(r.is_err());
        assert_eq!(out, [5, 0xff]);
        // BIND (2) is refused with "command not supported".
        let (r, out) = run(&[5, 1, 0, 5, 2, 0, 1, 1, 2, 3, 4, 0, 80]).await;
        assert!(r.is_err());
        assert_eq!(&out[2..4], &[5, Reply::CommandNotSupported as u8]);
    }
}
