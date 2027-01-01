//! `oxytalon agent-run`: start an agent, or any program, in an account whose
//! network is closed, with a proxy that leads to the hosts its owner listed.
//!
//! The proxy listens on this machine for as long as the program runs and
//! passes each connection on, as it is, to the project's entrance for this
//! account. What is let through is decided there. Any program of this machine
//! can connect to it, so it serves only those that know a word it makes up
//! for each run and gives to the program it starts.
//!
//! Where setup closed the account's network, it starts nothing while that is
//! open, and ends the program when it opens.

use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_accounts::network::RELAY_PORTS;
use oxytalon_model::{Error, ErrorCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

/// How often it looks whether the network is still closed.
const LOOK: Duration = Duration::from_secs(5);
const HEAD: Duration = Duration::from_secs(30);
const MAX_HEAD: usize = 8 * 1024;
const NOT_YOURS: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
    Proxy-Authenticate: Basic realm=\"OxyTalon\"\r\nContent-Length: 0\r\n\
    Connection: close\r\n\r\n";

/// Run `program` and end as it ends.
pub(crate) async fn run(address: String, program: &[String]) -> Result<ExitCode, Error> {
    use oxytalon_accounts::network::closed_by_setup;
    let closed = tokio::task::spawn_blocking(closed_by_setup)
        .await
        .unwrap_or(true);
    if closed && is_open(true).await {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "setup closed the network of this account, and it is open now: nothing was started. \
             The account's owner can close it again with `oxytalon accounts setup`",
        ));
    }
    if !closed {
        eprintln!(
            "OxyTalon: this account's network is open. `oxytalon accounts setup` closes it to all \
             but the hosts on its list"
        );
    }
    let (listener, port) = listen().await?;
    // So that a wrong address is told now, and not by the first program that
    // finds no network.
    drop(oxytalon_api::doors::tunnel(&address).await?);
    let word = oxytalon_core::keys::random_word()?;
    let known = oxytalon_codec::text::base64_encode(format!("agent:{word}").as_bytes(), false);
    let pass = format!("Basic {}", String::from_utf8_lossy(&known));
    let relay = tokio::spawn(relay(listener, address, pass.into()));
    let mut child = start(program, &format!("http://agent:{word}@127.0.0.1:{port}"))?;
    let mut look = tokio::time::interval(LOOK);
    look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    look.reset();
    let status = loop {
        tokio::select! {
            s = child.wait() => break s,
            // The terminal gives it to the program too, which decides.
            _ = tokio::signal::ctrl_c() => {}
            _ = look.tick(), if closed => {
                if is_open(false).await {
                    let _ = child.kill().await;
                    return Err(Error::new(
                        ErrorCode::PermissionDenied,
                        format!("the network of this account is open: {} was ended", program[0]),
                    ));
                }
            }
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

/// Whether the network is open. `out` tries that as well, and not only this
/// machine's own ports.
async fn is_open(out: bool) -> bool {
    use oxytalon_accounts::network::{is_open, reaches_out};
    let tried = tokio::task::spawn_blocking(move || is_open() || (out && reaches_out()));
    tried.await.unwrap_or(true)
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

async fn relay(listener: TcpListener, address: String, pass: Arc<str>) {
    loop {
        match listener.accept().await {
            Ok((from, _)) => {
                tokio::spawn(carry(from, address.clone(), pass.clone()));
            }
            // Too many open files, for one: that passes.
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}

async fn carry(mut from: TcpStream, address: String, pass: Arc<str>) {
    let head = match tokio::time::timeout(HEAD, head(&mut from)).await {
        Ok(Some(h)) => h,
        _ => return,
    };
    let Some(head) = admit(&head, &pass) else {
        let _ = from.write_all(NOT_YOURS).await;
        return;
    };
    let mut to = match oxytalon_api::doors::tunnel(&address).await {
        Ok(t) => t,
        Err(e) => {
            let why = format!(
                "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nOxyTalon: {}\n",
                e.message
            );
            let _ = from.write_all(why.as_bytes()).await;
            return;
        }
    };
    if to.write_all(&head).await.is_err() || to.flush().await.is_err() {
        return;
    }
    let (mut to_read, mut to_write) = tokio::io::split(to);
    let (mut from_read, mut from_write) = from.split();
    // Either side's end is both's, as at the entrance.
    tokio::select! {
        _ = tokio::io::copy(&mut from_read, &mut to_write) => {}
        _ = tokio::io::copy(&mut to_read, &mut from_write) => {}
    }
}

/// Up to the end of a request's head, and what came with it.
async fn head(from: &mut TcpStream) -> Option<Vec<u8>> {
    let mut got = Vec::new();
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        if got.len() > MAX_HEAD || from.read_buf(&mut got).await.ok()? == 0 {
            return None;
        }
    }
    Some(got)
}

/// The request without the line that `pass` is in, when it has one.
fn admit(request: &[u8], pass: &str) -> Option<Vec<u8>> {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n")? + 2;
    let (mut out, mut known) = (Vec::with_capacity(request.len()), false);
    for line in request[..end].split_inclusive(|b| *b == b'\n') {
        let text = String::from_utf8_lossy(line);
        match text.split_once(':') {
            Some((name, value)) if name.eq_ignore_ascii_case("proxy-authorization") => {
                let value = value.trim().as_bytes();
                // In the same time wherever they differ.
                let differ = |(a, b): (&u8, &u8)| a ^ b;
                known |= value.len() == pass.len()
                    && value
                        .iter()
                        .zip(pass.as_bytes())
                        .map(differ)
                        .fold(0, |x, y| x | y)
                        == 0;
            }
            _ => out.extend_from_slice(line),
        }
    }
    out.extend_from_slice(&request[end..]);
    known.then_some(out)
}

/// Start it on this terminal, with the variables that programs read a proxy
/// from.
fn start(program: &[String], proxy: &str) -> Result<Child, Error> {
    let command = |name: &str| {
        let mut c = Command::new(name);
        c.args(&program[1..]);
        for v in ["https_proxy", "http_proxy"] {
            c.env(v, proxy).env(v.to_uppercase(), proxy);
        }
        // The firewall closes this machine's own ports too, so what is listed
        // there is reached like the rest.
        for v in ["no_proxy", "NO_PROXY"] {
            c.env_remove(v);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_who_knows_the_word_is_let_through() {
        let ask = |line: &str| format!("CONNECT a.test:443 HTTP/1.1\r\n{line}Host: a\r\n\r\nmore");
        let plain = ask("").into_bytes();
        let pass = "Basic YWdlbnQ6d29yZA==";
        for name in ["Proxy-Authorization", "proxy-authorization"] {
            let good = ask(&format!("{name}: {pass}\r\n"));
            // And it goes no further.
            assert_eq!(admit(good.as_bytes(), pass), Some(plain.clone()));
        }
        for bad in [
            "",
            "Basic ",
            "Basic YWdlbnQ6d29yZB==",
            "Basic YWdlbnQ6d29yZA==x",
        ] {
            let bad = ask(&format!("Proxy-Authorization: {bad}\r\n"));
            assert_eq!(admit(bad.as_bytes(), pass), None, "{bad}");
        }
        assert_eq!(admit(&plain, pass), None);
        // After the head it counts for nothing.
        let late = format!("GET / HTTP/1.1\r\n\r\nProxy-Authorization: {pass}\r\n\r\n");
        assert_eq!(admit(late.as_bytes(), pass), None);
    }
}
