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
//!
//! A server that answers for many names would take what is sent for another
//! one of them, so a TLS connection must ask for the name that was let
//! through. What is asked for inside TLS cannot be seen here. How much an
//! account sends is counted, and ends at the limit its owner set.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxytalon_core::accounts::Account;
use oxytalon_model::scope::{HostPattern, normalize_host};
use oxytalon_proxy::tls::{SniPeek, peek_sni};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::transport::account::Stream;

const MAX_HEAD: usize = 8 * 1024;
const HEAD: Duration = Duration::from_secs(30);
const CONNECT: Duration = Duration::from_secs(15);

/// A fatal `unrecognized_name` alert: what a TLS client understands.
const NOT_THAT_NAME: &[u8] = &[21, 3, 3, 0, 2, 2, 112];

/// Bytes sent today, by account id and what of its list they went out under.
/// In memory: it starts again with the daemon.
#[derive(Default)]
pub(crate) struct Sent(Mutex<(u64, Counts)>);

type Counts = HashMap<(String, String), u64>;

impl Sent {
    fn with<T>(&self, f: impl FnOnce(&mut Counts) -> T) -> T {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let day = now.map_or(0, |d| d.as_secs() / 86_400);
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // A clock that is set back does not give a new day.
        if day > s.0 {
            *s = (day, HashMap::new());
        }
        f(&mut s.1)
    }

    pub(crate) fn today(&self, id: &str, rule: &str) -> u64 {
        self.with(|m| m.get(&(id.into(), rule.into())).copied().unwrap_or(0))
    }

    /// Count `n` more, unless that is over `most`.
    fn add(&self, id: &str, rule: &str, n: u64, most: Option<u64>) -> bool {
        self.with(|m| {
            let sum = m.entry((id.into(), rule.into())).or_default();
            let fits = most.is_none_or(|most| sum.saturating_add(n) <= most);
            if fits {
                *sum = sum.saturating_add(n);
            }
            fits
        })
    }
}

/// Why there is no tunnel: a status and a line for whoever reads it.
type Refusal = (&'static str, String);

/// Serve one tunnel until either side ends it or the host is taken off the
/// account's list.
pub(crate) async fn serve(
    mut stream: Box<dyn Stream>,
    a: Account,
    mut list: watch::Receiver<Vec<Account>>,
    sent: Arc<Sent>,
) {
    let Ok(Some((head, more))) = tokio::time::timeout(HEAD, read_head(&mut stream)).await else {
        return;
    };
    let opened = match target(&head) {
        Ok((host, port)) => open(&host, port, &a, &mut list, &sent)
            .await
            .map(|s| (s, host, port)),
        Err(e) => Err(e),
    };
    let (remote, host, port) = match opened {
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
    {
        return;
    }
    let (from, mut to) = tokio::io::split(stream);
    let (mut back, out) = remote.into_split();
    let live = list.clone();
    let count = |n: usize| {
        let row = now(&live, &a.id);
        let rule = row.as_ref().and_then(|a| a.rule_for(&host, port));
        let (Some(row), Some(rule)) = (&row, rule) else {
            return false;
        };
        sent.add(&a.id, rule, n as u64, row.limits.get(rule).copied())
    };
    let mut refused = false;
    // A Windows pipe has no end in one direction, so either end is both's.
    tokio::select! {
        end = send(from, more, out, &host, count) => match end {
            End::Done => {}
            End::Limit => {
                tracing::warn!(account = %a.account, host, port, "tunnel ended: the limit for today is reached");
            }
            End::Name(asked) => {
                let asked = asked.as_deref().unwrap_or("no name");
                tracing::warn!(account = %a.account, host, port, "tunnel ended: TLS asked for {asked}");
                refused = true;
            }
        },
        _ = async {
            let _ = tokio::io::copy(&mut back, &mut to).await;
            let _ = to.flush().await;
        } => {}
        _ = taken_away(&mut list, &a.id, &host, port) => {
            tracing::info!(account = %a.account, host, port, "tunnel ended: no longer allowed");
        }
    }
    if refused {
        let _ = to.write_all(NOT_THAT_NAME).await;
        let _ = to.flush().await;
    }
}

/// How the way out ended.
#[derive(Debug, PartialEq)]
enum End {
    Done,
    /// More than may be sent.
    Limit,
    /// TLS for another name, or for none.
    Name(Option<String>),
}

/// Pass on what the program sends, `first` and then the rest. TLS goes out
/// only once it was seen to ask for `host`; an address has no name to ask
/// for. `count` says whether that many bytes more may go.
async fn send(
    mut from: impl AsyncRead + Unpin,
    first: Vec<u8>,
    mut out: impl AsyncWrite + Unpin,
    host: &str,
    count: impl Fn(usize) -> bool,
) -> End {
    let mut held = first;
    let mut seen = host.parse::<IpAddr>().is_ok();
    loop {
        if !seen && !held.is_empty() {
            // Other protocols begin otherwise.
            seen = held[0] != 0x16;
            if !seen && let SniPeek::Done(asked) = peek_sni(&held) {
                if asked.as_deref() != Some(host) {
                    return End::Name(asked);
                }
                seen = true;
            }
        }
        if seen && !held.is_empty() {
            if !count(held.len()) {
                return End::Limit;
            }
            if out.write_all(&held).await.is_err() {
                return End::Done;
            }
            held.clear();
        }
        held.reserve(16 * 1024);
        if !matches!(from.read_buf(&mut held).await, Ok(1..)) {
            return End::Done;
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
fn now(list: &watch::Receiver<Vec<Account>>, id: &str) -> Option<Account> {
    list.borrow().iter().find(|a| a.id == id).cloned()
}

async fn open(
    host: &str,
    port: u16,
    a: &Account,
    list: &mut watch::Receiver<Vec<Account>>,
    sent: &Sent,
) -> Result<TcpStream, Refusal> {
    list.mark_unchanged();
    let row = now(list, &a.id);
    let Some((row, rule)) = row
        .as_ref()
        .and_then(|r| Some((r, r.rule_for(host, port)?)))
    else {
        return Err((
            "403 Forbidden",
            format!(
                "{host}:{port} is not a host this account may reach. The project's owner can \
                 allow it: oxytalon accounts hosts {} --add {host}:{port}",
                a.account
            ),
        ));
    };
    if (row.limits.get(rule)).is_some_and(|most| sent.today(&a.id, rule) >= *most) {
        return Err((
            "403 Forbidden",
            format!(
                "what may be sent to {rule} in a day is used up. The project's owner sets that \
                 limit: oxytalon accounts hosts {} --limit {rule}=SIZE",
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
            limits: Default::default(),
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
        serve(Box::new(theirs), stale, live, Arc::default()).await;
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
        let served = tokio::spawn(serve(Box::new(theirs), row(&[]), live, Arc::default()));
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

    /// A real first message of TLS, for `name`.
    fn hello(name: &str) -> Vec<u8> {
        let roots = rustls::RootCertStore::empty();
        let c = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = name.to_string().try_into().unwrap();
        let mut c = rustls::ClientConnection::new(Arc::new(c), name).unwrap();
        let mut out = Vec::new();
        c.write_tls(&mut out).unwrap();
        out
    }

    #[tokio::test]
    async fn tls_goes_out_only_for_the_name_that_was_let_through() {
        let mut more = hello("api.a.test");
        more.extend_from_slice(b"the rest");
        let cut = more[..200].to_vec();
        let wrong = || End::Name(Some("b.test".into()));
        // By address there is no name.
        let none = hello("192.0.2.1");
        for (host, bytes, end) in [
            ("api.a.test", more.clone(), End::Done),
            ("api.a.test", hello("b.test"), wrong()),
            ("api.a.test", none.clone(), End::Name(None)),
            // Looks like TLS, and is not.
            (
                "api.a.test",
                b"\x16\x03\x01zzzzzzzzzz".to_vec(),
                End::Name(None),
            ),
            // Not TLS, and to an address.
            ("api.a.test", b"SSH-2.0-x\r\n".to_vec(), End::Done),
            ("192.0.2.1", none, End::Done),
        ] {
            // All at once, and byte for byte.
            for first in [bytes.clone(), Vec::new(), bytes[..1].to_vec()] {
                let rest = bytes[first.len()..].iter().map(std::slice::from_ref);
                let mut from = tokio_test_reader(rest);
                let mut out = Vec::new();
                let got = send(&mut from, first, &mut out, host, |_| true).await;
                assert_eq!(got, end, "{host}");
                let want: &[u8] = if end == End::Done { &bytes } else { b"" };
                assert_eq!(out, want, "{host}");
            }
        }
        // What never comes to an end goes nowhere.
        let mut out = Vec::new();
        send(&cut[..], Vec::new(), &mut out, "api.a.test", |_| true).await;
        assert!(out.is_empty());
    }

    /// Gives one piece at a time.
    fn tokio_test_reader<'a>(pieces: impl Iterator<Item = &'a [u8]>) -> impl AsyncRead + Unpin {
        struct Pieces(std::collections::VecDeque<Vec<u8>>);
        impl AsyncRead for Pieces {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if let Some(p) = self.0.pop_front() {
                    buf.put_slice(&p);
                }
                std::task::Poll::Ready(Ok(()))
            }
        }
        Pieces(pieces.map(<[u8]>::to_vec).collect())
    }

    #[tokio::test]
    async fn a_limit_ends_the_tunnel_and_then_lets_none_open() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = origin.local_addr().unwrap().to_string();
        let mut limited = row(&[&to]);
        limited.limits.insert(to.clone(), 10);
        let (list, live) = watch::channel(vec![limited.clone()]);
        let sent = Arc::new(Sent::default());
        let ask = format!("CONNECT {to} HTTP/1.1\r\n\r\n");
        let run = |more: &str| {
            let (live, sent, asked) = (live.clone(), sent.clone(), format!("{ask}{more}"));
            async move {
                let (mut mine, theirs) = tokio::io::duplex(4096);
                mine.write_all(asked.as_bytes()).await.unwrap();
                let served = tokio::spawn(serve(Box::new(theirs), row(&[]), live, sent));
                let mut got = String::new();
                mine.read_to_string(&mut got).await.unwrap();
                served.await.unwrap();
                got
            }
        };
        let arrives = async {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut got = Vec::new();
            if s.read_buf(&mut got).await.unwrap_or(0) > 0 {
                drop(s);
            }
            got
        };
        // Within it, and counted.
        let (_, got) = tokio::join!(run("12345678"), arrives);
        assert_eq!(got, b"12345678");
        assert_eq!(sent.today("7", &to), 8);
        // Over it: none of that leaves.
        let arrives = async {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got).await;
            got
        };
        let (_, got) = tokio::join!(run("abc"), arrives);
        assert_eq!(got, b"");
        // Once it is used up, no tunnel opens.
        assert!(sent.add("7", &to, 2, Some(10)) && !sent.add("7", &to, 1, Some(10)));
        let got = run("").await;
        assert!(
            got.starts_with("HTTP/1.1 403 ") && got.contains("--limit"),
            "{got}"
        );
        // Another account's is its own.
        assert_eq!(sent.today("8", &to), 0);
        drop(list);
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
