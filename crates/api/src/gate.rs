//! The way out for the programs of an agent's account: an HTTP proxy for
//! `CONNECT` alone, to the hosts the project's owner listed for the account.
//!
//! It is served on the account's own entrance ([`crate::doors`]), so the
//! operating system says whose tunnel it is and no other program of the
//! machine can use it. The account's firewall rule (`oxytalon accounts
//! setup`) is what makes it the only way out.
//!
//! These are the hosts an agent works with (its model, a package registry),
//! not targets of the project: they are not in scope and not recorded. The
//! name is looked up once, here, and the address that was checked is the one
//! that is connected to.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use oxytalon_core::accounts::Account;
use oxytalon_model::scope::{HostPattern, normalize_host};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::transport::account::Stream;

const MAX_HEAD: usize = 8 * 1024;
const HEAD: Duration = Duration::from_secs(30);
const CONNECT: Duration = Duration::from_secs(15);

/// Why there is no tunnel: a status and a line for whoever reads it.
type Refusal = (&'static str, String);

/// Serve one tunnel until either side ends it or the host is taken off the
/// account's list.
pub(crate) async fn serve(
    mut stream: Box<dyn Stream>,
    a: Account,
    mut list: watch::Receiver<Vec<Account>>,
) {
    let Ok(Some((head, more))) = tokio::time::timeout(HEAD, read_head(&mut stream)).await else {
        return;
    };
    let opened = match target(&head) {
        Ok((host, port)) => open(&host, port, &a, &mut list)
            .await
            .map(|s| (s, host, port)),
        Err(e) => Err(e),
    };
    let (mut remote, host, port) = match opened {
        Ok(o) => o,
        Err((status, why)) => {
            tracing::info!(account = %a.account, "no tunnel: {why}");
            let body = format!("OxyTalon: {why}\n");
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
            let _ = stream.flush().await;
            return;
        }
    };
    tracing::info!(account = %a.account, host, port, "tunnel");
    if stream
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .is_err()
        || remote.write_all(&more).await.is_err()
    {
        return;
    }
    let (mut from, mut to) = tokio::io::split(stream);
    let (mut back, mut out) = remote.split();
    // A Windows pipe has no end in one direction, so either end is both's.
    tokio::select! {
        _ = tokio::io::copy(&mut from, &mut out) => {}
        _ = async {
            let _ = tokio::io::copy(&mut back, &mut to).await;
            let _ = to.flush().await;
        } => {}
        _ = taken_away(&mut list, &a.id, &host, port) => {
            tracing::info!(account = %a.account, host, port, "tunnel ended: no longer allowed");
        }
    }
}

/// The request's head, and what came after it.
async fn read_head(stream: &mut Box<dyn Stream>) -> Option<(String, Vec<u8>)> {
    let mut got = Vec::new();
    loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let more = got.split_off(end + 4);
            return Some((String::from_utf8_lossy(&got).into_owned(), more));
        }
        if got.len() > MAX_HEAD || stream.read_buf(&mut got).await.ok()? == 0 {
            return None;
        }
    }
}

/// The host and port of a `CONNECT` request.
fn target(head: &str) -> Result<(String, u16), Refusal> {
    let mut line = head.lines().next().unwrap_or_default().split(' ');
    let (method, target) = (line.next(), line.next().unwrap_or_default());
    if method != Some("CONNECT") {
        return Err((
            "405 Method Not Allowed",
            "only https is let through here, and other protocols that ask with CONNECT".into(),
        ));
    }
    let parts = target.rsplit_once(':').and_then(|(h, p)| {
        let plain = !h.starts_with('*') && h.parse::<HostPattern>().is_ok();
        plain.then_some((normalize_host(h), p.parse().ok()?))
    });
    parts.ok_or((
        "400 Bad Request",
        "CONNECT takes a host and a port".to_string(),
    ))
}

/// The account's row as it is now.
fn now(list: &mut watch::Receiver<Vec<Account>>, id: &str) -> Option<Account> {
    list.borrow_and_update()
        .iter()
        .find(|a| a.id == id)
        .cloned()
}

async fn open(
    host: &str,
    port: u16,
    a: &Account,
    list: &mut watch::Receiver<Vec<Account>>,
) -> Result<TcpStream, Refusal> {
    if !now(list, &a.id).is_some_and(|a| a.may_reach(host, port)) {
        return Err((
            "403 Forbidden",
            format!(
                "{host}:{port} is not a host this account may reach. The project's owner can \
                 allow it: oxytalon accounts hosts {} --add {host}:{port}",
                a.account
            ),
        ));
    }
    let failed = |why: String| ("502 Bad Gateway", format!("{host}:{port}: {why}"));
    let tried = tokio::time::timeout(CONNECT, async {
        let mut last = "it has no address that can be used".to_string();
        for addr in addresses(host, port).await? {
            match TcpStream::connect(addr).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    });
    match tried.await {
        Ok(r) => r.map_err(failed),
        Err(_) => Err(failed("no answer".into())),
    }
}

/// An address that is listed is taken as it is. A name must not lead to this
/// machine: whoever runs its DNS would choose which service.
async fn addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let all = tokio::net::lookup_host((host, port)).await;
    let all = all.map_err(|e| e.to_string())?;
    Ok(all.filter(|a| !is_local(a.ip())).collect())
}

fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.octets()[0] == 0
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
        }
    }
}

/// Ends when the account may no longer reach the host.
async fn taken_away(list: &mut watch::Receiver<Vec<Account>>, id: &str, host: &str, port: u16) {
    while list.changed().await.is_ok() {
        if !now(list, id).is_some_and(|a| a.may_reach(host, port)) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_core::accounts::Role;
    use tokio::net::TcpListener;

    fn row(hosts: &[&str]) -> Account {
        Account {
            account: "agent".into(),
            id: "7".into(),
            role: Role::Agent,
            name: "agent".into(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            person: None,
        }
    }

    /// What a program gets that sends `request`.
    async fn ask(hosts: &[&str], request: &str) -> String {
        let (list, live) = watch::channel(vec![row(hosts)]);
        let (mut mine, theirs) = tokio::io::duplex(4096);
        mine.write_all(request.as_bytes()).await.unwrap();
        // The row it connected with does not count, only the list.
        let stale = row(&["127.0.0.1:1", "localhost:1"]);
        serve(Box::new(theirs), stale, live).await;
        drop(list);
        let mut got = String::new();
        mine.read_to_string(&mut got).await.unwrap();
        got
    }

    #[tokio::test]
    async fn only_what_is_listed_gets_a_tunnel() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let by_address = format!("127.0.0.1:{port}");
        let by_name = format!("localhost:{port}");
        let connect = |to: &str| format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n");

        for (hosts, request, status) in [
            (vec![], connect(&by_address), "403"),
            (vec!["127.0.0.1:1"], connect(&by_address), "403"),
            // The name of this machine, however it is listed.
            (vec![by_name.as_str()], connect(&by_name), "502"),
            (vec![by_name.as_str()], connect(&by_address), "403"),
            (
                vec![by_address.as_str()],
                format!("GET http://{by_address}/ HTTP/1.1\r\n\r\n"),
                "405",
            ),
            (vec![by_address.as_str()], connect("*.0.0.1:80"), "400"),
            (vec![by_address.as_str()], connect("127.0.0.1"), "400"),
        ] {
            let got = ask(&hosts, &request).await;
            assert!(
                got.starts_with(&format!("HTTP/1.1 {status} ")),
                "{request}: {got}"
            );
        }
        let reached = tokio::time::timeout(Duration::from_millis(50), origin.accept());
        assert!(reached.await.is_err(), "something was let through");

        let told = ask(&[], &connect("api.a.test:443")).await;
        assert!(
            told.contains("accounts hosts agent --add api.a.test:443"),
            "{told}"
        );
    }

    #[tokio::test]
    async fn a_tunnel_carries_both_ways_and_ends_with_the_permission() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = origin.local_addr().unwrap().to_string();
        let (list, live) = watch::channel(vec![row(&[&to])]);
        let (mut mine, theirs) = tokio::io::duplex(4096);
        let served = tokio::spawn(serve(Box::new(theirs), row(&[]), live));
        // The first bytes may come with the request.
        let ask = format!("CONNECT {to} HTTP/1.1\r\n\r\nhel");
        mine.write_all(ask.as_bytes()).await.unwrap();
        let (mut there, _) = origin.accept().await.unwrap();
        mine.write_all(b"lo").await.unwrap();
        let mut got = [0; 5];
        there.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        there.write_all(b"back").await.unwrap();
        let mut got = vec![0; 39 + 4];
        mine.read_exact(&mut got).await.unwrap();
        assert!(
            got.ends_with(b"\r\n\r\nback"),
            "{}",
            String::from_utf8_lossy(&got)
        );

        // Another host of the list changes nothing for it.
        list.send_replace(vec![row(&[&to, "a.test:443"])]);
        there.write_all(b"more").await.unwrap();
        mine.read_exact(&mut got[..4]).await.unwrap();
        assert!(!served.is_finished());
        list.send_replace(vec![row(&["a.test:443"])]);
        served.await.unwrap();
        assert_eq!(there.read(&mut got).await.unwrap_or(0), 0);
        assert_eq!(mine.read(&mut got).await.unwrap(), 0);
    }

    #[test]
    fn a_name_never_leads_to_this_machine() {
        for local in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "fe80::1",
            "224.0.0.1",
        ] {
            assert!(is_local(local.parse().unwrap()), "{local}");
        }
        for other in ["10.0.0.5", "192.0.2.1", "2001:db8::1", "fd00::1"] {
            assert!(!is_local(other.parse().unwrap()), "{other}");
        }
    }
}
