//! The self-hosted listener's DNS server: the zone's answers
//! ([`crate::dns`]) over UDP and TCP, recording every query for a known
//! probe id as a [`InteractionKind::Dns`] interaction in the listener's probe
//! table, the same one HTTP callbacks go to.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use oxytalon_model::{Error, ErrorCode};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use super::{Shared, cap_raw, lock};
use crate::config::DnsSettings;
use crate::dns::{self, Outcome, RateLimiter, Zone};
use crate::{Interaction, InteractionKind, Result};

/// TCP connections served at once.
const MAX_TCP: usize = 64;
/// Messages answered per TCP connection.
const MAX_TCP_MESSAGES: usize = 100;
/// A TCP connection is closed after this long without a whole message.
const TCP_IDLE: Duration = Duration::from_secs(10);

/// Counts since the listener started.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DnsCounters {
    /// Queries read (rate-limited ones not included).
    pub queries: u64,
    /// Queries for a known probe id: recorded as interactions.
    pub matched: u64,
    /// Queries for other names in the zone (the apex, `ns1`, unknown ids).
    pub unmatched: u64,
    /// Queries refused: outside the zone, transfers, other classes,
    /// opcodes or EDNS versions.
    pub refused: u64,
    /// UDP queries dropped by the per-source rate limit.
    pub rate_limited: u64,
    /// Packets that could not be read as a query.
    pub malformed: u64,
    /// When the last query arrived.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_query: Option<SystemTime>,
}

/// The DNS listener as it runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsStatus {
    pub zone: String,
    pub udp: SocketAddr,
    pub tcp: SocketAddr,
    pub answers: Vec<IpAddr>,
    pub counters: DnsCounters,
}

pub(super) struct Dns {
    zone: Zone,
    settings: DnsSettings,
    state: Shared,
    counters: Mutex<DnsCounters>,
    limiter: Mutex<RateLimiter>,
    start: Instant,
}

/// The bound sockets, before they serve.
pub(super) struct Bound {
    udp: UdpSocket,
    tcp: TcpListener,
}

fn bind_error(proto: &str, addr: SocketAddr, e: &std::io::Error) -> Error {
    let base = format!("OAST DNS listener: cannot bind {proto} {addr}: {e}");
    match e.kind() {
        std::io::ErrorKind::AddrInUse => Error::new(
            ErrorCode::Conflict,
            format!(
                "{base}. Something already listens there: on Linux systemd-resolved holds 127.0.0.53:53 (bind the public address instead of 0.0.0.0); on Windows, Internet Connection Sharing or Hyper-V's default switch can hold port 53"
            ),
        ),
        std::io::ErrorKind::PermissionDenied => Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "{base}. Port {} needs privileges: on Linux listen on a high port (--dns-listen IP:5353) and redirect port 53 to it (iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5353, and the same for tcp), or give the binary cap_net_bind_service with setcap; never run the daemon as root",
                addr.port()
            ),
        ),
        _ => Error::internal(base),
    }
}

/// Attempts to find a port free for both UDP and TCP when the port is 0.
const PORT_ATTEMPTS: usize = 256;

/// Bind UDP and TCP on the same address. With port 0 the TCP socket takes
/// the port the UDP socket got, tried again with another port when that one
/// is taken for TCP by another program or refused (Windows reserves ranges
/// of TCP ports, error 10013, and hands out UDP ports from inside them).
pub(super) async fn bind(listen: SocketAddr) -> Result<Bound> {
    for attempt in 0..PORT_ATTEMPTS {
        let udp = UdpSocket::bind(listen)
            .await
            .map_err(|e| bind_error("udp", listen, &e))?;
        let addr = udp
            .local_addr()
            .map_err(|e| Error::internal(e.to_string()))?;
        match TcpListener::bind(addr).await {
            Ok(tcp) => return Ok(Bound { udp, tcp }),
            Err(e)
                if listen.port() == 0
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    )
                    && attempt + 1 < PORT_ATTEMPTS =>
            {
                continue;
            }
            Err(e) => return Err(bind_error("tcp", addr, &e)),
        }
    }
    unreachable!("the last attempt returns")
}

impl Bound {
    pub(super) fn udp_addr(&self) -> SocketAddr {
        self.udp.local_addr().expect("bound")
    }

    pub(super) fn tcp_addr(&self) -> SocketAddr {
        self.tcp.local_addr().expect("bound")
    }

    /// Start serving: the UDP and TCP tasks.
    pub(super) fn serve(
        self,
        settings: DnsSettings,
        state: Shared,
    ) -> (Arc<Dns>, Vec<JoinHandle<()>>) {
        let serial = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1);
        let dns = Arc::new(Dns {
            zone: Zone::new(&settings.zone, settings.v4, settings.v6, serial),
            settings,
            state,
            counters: Mutex::new(DnsCounters::default()),
            limiter: Mutex::new(RateLimiter::default()),
            start: Instant::now(),
        });
        let tasks = vec![
            tokio::spawn(serve_udp(self.udp, dns.clone())),
            tokio::spawn(serve_tcp(self.tcp, dns.clone())),
        ];
        (dns, tasks)
    }
}

impl Dns {
    pub(super) fn status(&self, udp: SocketAddr, tcp: SocketAddr) -> DnsStatus {
        DnsStatus {
            zone: self.settings.zone.clone(),
            udp,
            tcp,
            answers: self.settings.answers(),
            counters: self
                .counters
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        }
    }

    /// Answer one message; record it when it names a known probe.
    fn process(&self, packet: &[u8], peer: SocketAddr, tcp: bool) -> Option<Vec<u8>> {
        // TCP sources cannot be spoofed and are capped by connection count.
        if !tcp {
            let now = self.start.elapsed().as_millis() as u64;
            let allowed = self
                .limiter
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .allow(peer.ip(), now);
            if !allowed {
                self.counters
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .rate_limited += 1;
                return None;
            }
        }
        let handled = self.zone.handle(packet, tcp);
        let now = SystemTime::now();
        let recorded = match (&handled.query, &handled.outcome) {
            (Some(q), Some(Outcome::InZone { relative })) => {
                let mut st = lock(&self.state);
                let id = dns::candidate_ids(relative)
                    .find(|c| st.probes.contains_key(*c))
                    .map(str::to_string);
                id.map(|id| {
                    let i = Interaction {
                        kind: InteractionKind::Dns,
                        remote_addr: peer.to_string(),
                        at: now,
                        raw: cap_raw(q.describe(if tcp { "tcp" } else { "udp" })),
                    };
                    st.record(&id, i)
                })
            }
            _ => None,
        };
        let mut c = self.counters.lock().unwrap_or_else(|p| p.into_inner());
        match &handled.outcome {
            None => c.malformed += 1,
            Some(Outcome::InZone { .. }) => {
                c.queries += 1;
                if recorded.is_some() {
                    c.matched += 1;
                } else {
                    c.unmatched += 1;
                }
            }
            Some(_) => {
                c.queries += 1;
                c.refused += 1;
            }
        }
        if handled.outcome.is_some() {
            c.last_query = Some(now);
        }
        drop(c);
        if recorded.is_some() {
            tracing::debug!(%peer, "OAST DNS listener: interaction recorded");
        }
        handled.reply
    }
}

async fn serve_udp(sock: UdpSocket, dns: Arc<Dns>) {
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                // Windows reports an ICMP port unreachable for an earlier
                // answer as a reset on the next receive: not fatal.
                if e.kind() != std::io::ErrorKind::ConnectionReset {
                    tracing::debug!(error = %e, "OAST DNS listener: receive failed");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                continue;
            }
        };
        if let Some(reply) = dns.process(&buf[..n], peer, false) {
            let _ = sock.send_to(&reply, peer).await;
        }
    }
}

async fn serve_tcp(listener: TcpListener, dns: Arc<Dns>) {
    let slots = Arc::new(Semaphore::new(MAX_TCP));
    loop {
        let Ok(permit) = slots.clone().acquire_owned().await else {
            return;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(a) => a,
            Err(e) => {
                tracing::debug!(error = %e, "OAST DNS listener: accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let dns = dns.clone();
        tokio::spawn(async move {
            let _ = tcp_connection(stream, peer, &dns).await;
            drop(permit);
        });
    }
}

async fn tcp_connection(mut s: TcpStream, peer: SocketAddr, dns: &Dns) -> std::io::Result<()> {
    for _ in 0..MAX_TCP_MESSAGES {
        let mut len = [0u8; 2];
        match tokio::time::timeout(TCP_IDLE, s.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
        match tokio::time::timeout(TCP_IDLE, s.read_exact(&mut msg)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        if let Some(reply) = dns.process(&msg, peer, true) {
            s.write_all(&dns::tcp_frame(&reply)).await?;
        }
    }
    Ok(())
}
