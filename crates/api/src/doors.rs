//! Entrances for other accounts of this machine.
//!
//! For every account on the project's list (`oxytalon_core::accounts`) the
//! daemon keeps an endpoint that only that account can use. What is served
//! there depends on the account's role: an agent gets MCP and nothing else,
//! so it never speaks the API that people use. The name it acts under is the
//! owner's choice, put on every call here ([`crate::Keys::agent`]), whatever
//! it says about itself.
//!
//! Taking an account off the list ends its endpoint and its connections.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use oxytalon_core::Engine;
use oxytalon_core::accounts::{Account, Role, own_id};
use oxytalon_model::Error;
use tokio::task::{AbortHandle, JoinSet};

pub use crate::transport::account::Stream;
use crate::{Client, Keys, pb, transport};

/// The line that ends an agent's side of a connection. A Windows pipe cannot
/// be closed in one direction only, so the end is said; no message is this.
pub const END: &str = "\u{4}";

/// Connections one account may have at a time.
pub const MAX_CONNECTIONS: u32 = 16;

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

/// The state of one entrance, for people to see.
#[derive(Clone, Default)]
struct Door {
    connections: Arc<AtomicU32>,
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
}

impl Doors {
    /// Keep the entrances as the list says, until dropped.
    pub(crate) async fn run(
        self: Arc<Self>,
        engine: Arc<Engine>,
        project: PathBuf,
        serve: ServeAgent,
    ) {
        let mut list = engine.watch_accounts();
        drop(engine);
        let mut tasks = JoinSet::new();
        loop {
            let want = list.borrow_and_update().clone();
            self.follow(&want, &mut tasks, &project, &serve);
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
        serve: &ServeAgent,
    ) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let open = open.get_or_insert_default();
        open.retain(|_, (a, _, task)| {
            let stays = want.contains(a);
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
        for _ in 0..100 {
            {
                let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(open) = open.as_ref() else { return };
                let tried = open.get(&a.id).is_some_and(|(is, door, _)| {
                    let r = door.result.lock().unwrap_or_else(PoisonError::into_inner);
                    is == a && r.is_some()
                });
                if tried {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// One less connection when it ends, however it ends.
struct Counted(Arc<AtomicU32>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Keep one entrance open. Dropping this closes it and its connections.
async fn keep(project: PathBuf, a: Account, door: Door, serve: ServeAgent) {
    let mut live = JoinSet::new();
    loop {
        let bound = own_id().and_then(|o| transport::account::bind(&project, &o, &a));
        let mut listener = match bound {
            Ok(l) => l,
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
            if door.connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                tracing::warn!(account = %a.account, "too many connections; refused one");
                continue;
            }
            door.connections.fetch_add(1, Ordering::Relaxed);
            let counted = Counted(door.connections.clone());
            live.spawn(connection(
                project.clone(),
                a.clone(),
                stream,
                serve.clone(),
                counted,
            ));
        }
    }
}

async fn connection(
    project: PathBuf,
    a: Account,
    stream: Box<dyn Stream>,
    serve: ServeAgent,
    _counted: Counted,
) {
    let Role::Agent = a.role;
    if !is_still(&a).await {
        tracing::warn!(account = %a.account, id = %a.id, "refused: the account is another one now");
        return;
    }
    tracing::info!(account = %a.account, name = %a.name, "connected");
    match client(&project, &a.name).await {
        Ok(client) => {
            serve(AgentConnection {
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
    let stream = transport::account::dial(address).await?;
    // On a line of its own, whatever came before it.
    crate::join_stdio(stream, format!("\n{END}\n").as_bytes()).await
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
        };
        assert!(is_still(&row("daemon", &id)).await);
        assert!(!is_still(&row("daemon", "4242424")).await);
        assert!(!is_still(&row("oxy-no-such-account", &id)).await);
    }
}
