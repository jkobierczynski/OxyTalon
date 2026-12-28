//! `oxytalon agent-run`: start an agent, or any program, in an account whose
//! network is closed, with a proxy that leads to the hosts its owner listed.
//!
//! The proxy listens on this machine for as long as the program runs and
//! passes each connection on, as it is, to the project's entrance for this
//! account. What is let through is decided there. It takes any connection
//! that comes, so another account of this machine can use it as well while
//! it is open, for the same hosts.

use std::io;
use std::process::ExitCode;

use oxytalon_accounts::network::RELAY_PORTS;
use oxytalon_model::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

/// Run `program` and end as it ends.
pub(crate) async fn run(address: String, program: &[String]) -> Result<ExitCode, Error> {
    let (listener, port) = listen().await?;
    // So that a wrong address is told now, and not by the first program that
    // finds no network.
    drop(oxytalon_api::doors::tunnel(&address).await?);
    let relay = tokio::spawn(relay(listener, address));
    let mut child = start(program, port)?;
    let status = loop {
        tokio::select! {
            s = child.wait() => break s,
            // The terminal gives it to the program too, which decides.
            _ = tokio::signal::ctrl_c() => {}
        }
    };
    relay.abort();
    let status = status.map_err(|e| Error::internal(format!("{}: {e}", program[0])))?;
    #[cfg(unix)]
    let by_signal = std::os::unix::process::ExitStatusExt::signal(&status).map(|s| 128 + s);
    #[cfg(windows)]
    let by_signal = None;
    let code = status.code().or(by_signal).unwrap_or(1);
    // Windows has codes that do not fit; they must not turn into success.
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

/// On one of the ports that the account's firewall rule leaves open.
async fn listen() -> Result<(TcpListener, u16), Error> {
    for port in RELAY_PORTS {
        if let Ok(l) = TcpListener::bind(("127.0.0.1", port)).await {
            return Ok((l, port));
        }
    }
    Err(Error::invalid(format!(
        "no port is free between {} and {}: end another agent-run first",
        RELAY_PORTS.start(),
        RELAY_PORTS.end()
    )))
}

async fn relay(listener: TcpListener, address: String) {
    loop {
        match listener.accept().await {
            Ok((from, _)) => {
                tokio::spawn(carry(from, address.clone()));
            }
            // Too many open files, for one: that passes.
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}

async fn carry(mut from: TcpStream, address: String) {
    let to = match oxytalon_api::doors::tunnel(&address).await {
        Ok(t) => t,
        Err(e) => {
            let why = format!(
                "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nOxyTalon: {}\n",
                e.message
            );
            let _ = tokio::io::AsyncWriteExt::write_all(&mut from, why.as_bytes()).await;
            return;
        }
    };
    let (mut to_read, mut to_write) = tokio::io::split(to);
    let (mut from_read, mut from_write) = from.split();
    // Either side's end is both's, as at the entrance.
    tokio::select! {
        _ = tokio::io::copy(&mut from_read, &mut to_write) => {}
        _ = tokio::io::copy(&mut to_read, &mut from_write) => {}
    }
}

/// Start it on this terminal, with the variables that programs read a proxy
/// from.
fn start(program: &[String], port: u16) -> Result<Child, Error> {
    let proxy = format!("http://127.0.0.1:{port}");
    let command = |name: &str| {
        let mut c = Command::new(name);
        c.args(&program[1..]);
        for v in ["https_proxy", "http_proxy"] {
            c.env(v, &proxy).env(v.to_uppercase(), &proxy);
        }
        // On Unix the firewall closes this machine's own ports too, so what is
        // listed there is reached like the rest. Windows leaves them open.
        for v in ["no_proxy", "NO_PROXY"] {
            if cfg!(windows) {
                c.env(v, "localhost,127.0.0.1,::1");
            } else {
                c.env_remove(v);
            }
        }
        // Node reads the others only with this.
        c.env("NODE_USE_ENV_PROXY", "1");
        c
    };
    let started = match command(&program[0]).spawn() {
        // What npm installs is a script there, which has to be named in full.
        Err(e) if cfg!(windows) && e.kind() == io::ErrorKind::NotFound => {
            command(&format!("{}.cmd", program[0])).spawn()
        }
        r => r,
    };
    started.map_err(|e| Error::invalid(format!("{}: {e}", program[0])))
}
