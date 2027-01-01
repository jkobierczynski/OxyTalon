//! Entrances for other accounts of this machine.
//!
//! For every account on the project's list (`oxytalon_core::accounts`) the
//! daemon keeps an endpoint that only that account can use. What is served
//! there depends on the account's role. A person of the team gets the API,
//! as far as the role goes (`crate::people`). An agent gets MCP and nothing
//! else, so it never speaks the API that people use. The name either acts
//! under is the owner's choice, whatever the caller says about itself; for an
//! agent it is put on every call here ([`crate::Keys::agent`]).
//!
//! An agent's programs can also ask here for a tunnel to one of the hosts its owner
//! listed for it (`crate::gate`); the first byte of a connection says which
//! of the two it is.
//!
//! Taking an account off the list ends its endpoint and its connections.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use oxytalon_core::Engine;
use oxytalon_core::accounts::{Account, Role, own_id};
use oxytalon_model::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};

use crate::gate::Sent;
use crate::people::People;
pub use crate::transport::account::Stream;
use crate::{Client, Keys, pb, transport};

/// The line that ends an agent's side of a connection. A Windows pipe cannot
/// be closed in one direction only, so the end is said; no message is this.
pub const END: &str = "\u{4}";

/// The first byte of a connection that is a tunnel ([`tunnel`]) and not MCP,
/// where no message starts with it.
const GATE: u8 = 5;

/// Connections one account may have at a time.
pub const MAX_CONNECTIONS: u32 = 16;
/// Tunnels its programs may have open: a browser opens dozens.
const MAX_TUNNELS: u32 = 128;
const MAX_ARRIVING: u32 = 64;
/// How long a connection may take to say what it is.
const FIRST_BYTE: Duration = Duration::from_secs(10);
/// How long an entrance tries to open where the one before it still closes.
/// Shorter than [`Doors::settled`] waits.
const REPLACED: Duration = Duration::from_secs(2);

/// A connection of an agent's account.
pub struct AgentConnection {
    /// Acts as the agent, whatever a call says.
    pub client: Client,
    /// The name the project's owner gave the account.
    pub name: String,
    pub stream: Box<dyn Stream>,
}

/// Serves an agent's connection until it ends. Everything it starts must end
/// with the future: dropping it is how an account is shut out.
pub type ServeAgent =
    Arc<dyn Fn(AgentConnection) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// What serves the connections, by the role of the account.
#[derive(Clone)]
struct Serve {
    agents: ServeAgent,
    people: People,
    sent: Arc<Sent>,
}

/// The state of one entrance, for people to see.
#[derive(Clone, Default)]
struct Door {
    connections: Arc<AtomicU32>,
    /// Those of its programs to the hosts it may reach.
    tunnels: Arc<AtomicU32>,
    /// `None` until it was tried.
    result: Arc<Mutex<Option<Result<(), String>>>>,
}

impl Door {
    fn set(&self, r: Result<(), String>) {
        *self.result.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
    }
}

/// The entrances by account id, each with the task that serves it.
type Open = HashMap<String, (Account, Door, AbortHandle)>;

/// The entrances of a running daemon.
#[derive(Default)]
pub(crate) struct Doors {
    /// Set once this process serves them; a one-shot engine does not.
    open: Mutex<Option<Open>>,
    /// What went out through the gate.
    sent: Arc<Sent>,
}

impl Doors {
    /// Keep the entrances as the list says, until dropped.
    pub(crate) async fn run(
        self: Arc<Self>,
        engine: Arc<Engine>,
        project: PathBuf,
        agents: ServeAgent,
        people: People,
    ) {
        let serve = Serve {
            agents,
            people,
            sent: self.sent.clone(),
        };
        let mut list = engine.watch_accounts();
        let live = list.clone();
        drop(engine);
        let mut tasks = JoinSet::new();
        loop {
            let want = list.borrow_and_update().clone();
            self.follow(&want, &mut tasks, &project, &serve, &live);
            tokio::select! {
                r = list.changed() => if r.is_err() { return },
                Some(_) = tasks.join_next() => {}
            }
        }
    }

    fn follow(
        &self,
        want: &[Account],
        tasks: &mut JoinSet<()>,
        project: &std::path::Path,
        serve: &Serve,
        live: &watch::Receiver<Vec<Account>>,
    ) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let open = open.get_or_insert_default();
        open.retain(|_, (a, _, task)| {
            let stays = want.iter().any(|w| same_entrance(w, a));
            if !stays {
                task.abort();
            }
            stays
        });
        for a in want {
            if !open.contains_key(&a.id) {
                let door = Door::default();
                let task = tasks.spawn(keep(
                    project.to_path_buf(),
                    a.clone(),
                    door.clone(),
                    serve.clone(),
                    live.clone(),
                ));
                open.insert(a.id.clone(), (a.clone(), door, task));
            }
        }
    }

    /// An account as clients see it.
    pub(crate) fn to_pb(&self, project: &std::path::Path, a: &Account) -> pb::Account {
        let mut p = pb::Account {
            account: a.account.clone(),
            id: a.id.clone(),
            role: a.role.as_str().into(),
            name: a.name.clone(),
            hosts: a.hosts.clone(),
            person: a.person.clone().unwrap_or_default(),
            host_use: (a.hosts.iter())
                .map(|h| pb::HostUse {
                    host: h.clone(),
                    sent_today: self.sent.today(&a.id, h),
                    limit_per_day: a.limits.get(h).copied().unwrap_or(0),
                })
                .collect(),
            ..Default::default()
        };
        match own_id() {
            Ok(owner) => p.address = transport::account::address(project, &owner, a),
            Err(e) => p.problem = e.message,
        }
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, door, _)) = open.as_ref().and_then(|o| o.get(&a.id)) {
            p.connections = door.connections.load(Ordering::Relaxed);
            let r = door.result.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(Err(e)) = &*r {
                p.problem = e.clone();
            }
        }
        p
    }

    /// Wait until the entrance of `a` is open, or was found not to open.
    pub(crate) async fn settled(&self, a: &Account) {
        for _ in 0..200 {
            {
                let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(open) = open.as_ref() else { return };
                let tried = open.get(&a.id).is_some_and(|(is, door, _)| {
                    let r = door.result.lock().unwrap_or_else(PoisonError::into_inner);
                    same_entrance(is, a) && r.is_some()
                });
                if tried {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Whether an entrance made for one row serves the other. The hosts are read
/// as they are used, so a change of them ends nobody's connection.
fn same_entrance(a: &Account, b: &Account) -> bool {
    (&a.account, &a.id, a.role, &a.name, &a.person)
        == (&b.account, &b.id, b.role, &b.name, &b.person)
}

/// One less connection when it ends, however it ends.
struct Counted(Arc<AtomicU32>);

impl Counted {
    /// `None` where there are `max` already.
    fn one(count: &Arc<AtomicU32>, max: u32) -> Option<Self> {
        if count.fetch_add(1, Ordering::Relaxed) >= max {
            count.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self(count.clone()))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Keep one entrance open. Dropping this closes it and its connections.
async fn keep(
    project: PathBuf,
    a: Account,
    door: Door,
    serve: Serve,
    list: watch::Receiver<Vec<Account>>,
) {
    let mut live = JoinSet::new();
    let arriving = Arc::default();
    // The entrance that this one replaces, after a change of its role say,
    // may be about to close: on Windows its pipe is gone only once every
    // connection to it is.
    let began = Instant::now();
    loop {
        let bound = own_id().and_then(|o| transport::account::bind(&project, &o, &a));
        let mut listener = match bound {
            Ok(l) => l,
            Err(_) if began.elapsed() < REPLACED => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            Err(e) => {
                tracing::warn!(account = %a.account, error = %e.message, "no entrance");
                door.set(Err(e.message));
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        door.set(Ok(()));
        tracing::info!(account = %a.account, role = a.role.as_str(), "entrance open");
        while listener.alive() {
            let stream = tokio::select! {
                r = listener.accept() => match r {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "entrance");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                },
                Some(_) = live.join_next() => continue,
                // Look whether it is still there.
                _ = tokio::time::sleep(Duration::from_secs(60)) => continue,
            };
            // Those that have not said yet what they are for.
            let Some(new) = Counted::one(&arriving, MAX_ARRIVING) else {
                tracing::warn!(account = %a.account, "too many new connections; refused one");
                continue;
            };
            live.spawn(connection(
                project.clone(),
                a.clone(),
                stream,
                serve.clone(),
                door.clone(),
                list.clone(),
                new,
            ));
        }
    }
}

async fn connection(
    project: PathBuf,
    a: Account,
    mut stream: Box<dyn Stream>,
    serve: Serve,
    door: Door,
    list: watch::Receiver<Vec<Account>>,
    new: Counted,
) {
    if !is_still(&a).await {
        tracing::warn!(account = %a.account, id = %a.id, "refused: the account is another one now");
        return;
    }
    // Only agents have a gate: people have a network of their own. Theirs is
    // not waited for: over ssh the client says nothing until the daemon has,
    // which is how it tells ssh's failures from the project's.
    let mut first = None;
    if a.role == Role::Agent {
        let mut byte = [0];
        let read = stream.read_exact(&mut byte);
        if !matches!(tokio::time::timeout(FIRST_BYTE, read).await, Ok(Ok(_))) {
            return;
        }
        first = Some(byte[0]);
    }
    let tunnel = first == Some(GATE);
    let (count, max) = match tunnel {
        true => (&door.tunnels, MAX_TUNNELS),
        false => (&door.connections, MAX_CONNECTIONS),
    };
    let Some(_counted) = Counted::one(count, max) else {
        tracing::warn!(account = %a.account, tunnel, "too many connections; refused one");
        return;
    };
    drop(new);
    if tunnel {
        return crate::gate::serve(stream, a, list, serve.sent).await;
    }
    let stream = Box::new(Begun {
        first,
        rest: stream,
    });
    tracing::info!(account = %a.account, name = %a.name, "connected");
    if a.role != Role::Agent {
        serve.people.serve(a.caller(), stream).await;
        tracing::info!(account = %a.account, "disconnected");
        return;
    }
    let client = match &a.person {
        None => client(&project, &a.name).await,
        Some(person) => serve.people.agent_client(person, &a.name).await,
    };
    match client {
        Ok(client) => {
            (serve.agents)(AgentConnection {
                client,
                name: a.name,
                stream,
            })
            .await
        }
        Err(e) => tracing::warn!(error = %e.message, "cannot serve a connection"),
    }
    tracing::info!(account = %a.account, "disconnected");
}

/// A stream whose first byte may have been read already.
struct Begun {
    first: Option<u8>,
    rest: Box<dyn Stream>,
}

impl AsyncRead for Begun {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() > 0
            && let Some(b) = self.first.take()
        {
            buf.put_slice(&[b]);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.rest).poll_read(cx, buf)
    }
}

impl AsyncWrite for Begun {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.rest).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.rest).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.rest).poll_shutdown(cx)
    }
}

/// Whether the id is still that of the account the owner named. A Unix
/// system gives the id of a removed account to the next one it makes.
async fn is_still(a: &Account) -> bool {
    if cfg!(windows) {
        return true;
    }
    let (name, id) = (a.account.clone(), a.id.clone());
    let now = tokio::task::spawn_blocking(move || oxytalon_core::accounts::lookup(&name)).await;
    now.is_ok_and(|r| r.is_ok_and(|(now, _)| now == id))
}

async fn client(project: &std::path::Path, name: &str) -> Result<Client, Error> {
    crate::connect_with(project, Keys::agent(name)?).await
}

/// Join this process's standard input and output to the entrance at
/// `address`, until either side ends: `oxytalon agent-connect`, what an
/// agent's MCP configuration starts. It needs no project and no rights.
pub async fn connect_stdio(address: &str) -> Result<(), Error> {
    let mut stream = transport::account::dial(address).await?;
    // MCP it is, also where the first message takes a while.
    let begun = stream.write_all(b"\n").await;
    begun.map_err(|e| Error::internal(format!("connection: {e}")))?;
    // On a line of its own, whatever came before it.
    crate::join_stdio(stream, format!("\n{END}\n").as_bytes()).await
}

/// A connection through the entrance at `address` on which a program can
/// speak to an HTTP proxy that lets it reach its account's hosts.
pub async fn tunnel(address: &str) -> Result<impl Stream + 'static, Error> {
    let mut stream = transport::account::dial(address).await?;
    let asked = stream.write_all(&[GATE]).await;
    asked.map_err(|e| Error::internal(format!("connection: {e}")))?;
    Ok(stream)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The id of an account that was removed can be another one's.
    #[tokio::test]
    async fn an_id_that_went_to_another_account_is_refused() {
        let id = oxytalon_core::accounts::lookup("daemon").unwrap().0;
        let row = |account: &str, id: &str| Account {
            account: account.into(),
            id: id.into(),
            role: Role::Agent,
            name: "sandbox".into(),
            hosts: Vec::new(),
            limits: Default::default(),
            person: None,
        };
        assert!(is_still(&row("daemon", &id)).await);
        assert!(!is_still(&row("daemon", "4242424")).await);
        assert!(!is_still(&row("oxy-no-such-account", &id)).await);
    }
}
