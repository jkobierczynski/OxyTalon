//! `oxytalon proxy listeners`: the saved proxy listener table (setting
//! `proxy.listeners`), started with the daemon unless a row says otherwise.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ListenersCmd {
    /// List the saved listeners and what runs.
    List,
    /// Add a listener (it starts with the daemon unless --no-autostart).
    Add {
        /// [a-z0-9-], 1 to 32 characters.
        name: String,
        /// ip:port on the daemon's machine (port 0 picks a free one).
        #[arg(long)]
        listen: String,
        /// Allow a non-loopback address. Anyone who can reach it can send
        /// traffic, within scope, through this project.
        #[arg(long)]
        allow_remote: bool,
        /// Do not start it when the daemon starts.
        #[arg(long)]
        no_autostart: bool,
        /// Offer clients only HTTP/1.1 in TLS (no HTTP/2).
        #[arg(long)]
        http1_only: bool,
        /// Do not serve the CA download page (http://oxytalon/) on it.
        #[arg(long)]
        no_ca_page: bool,
        /// Whose it is: a name of `oxytalon accounts list`. What comes
        /// through it is recorded under that name, and that person can start
        /// and stop it.
        #[arg(long, value_name = "NAME")]
        person: Option<String>,
        /// Start it now as well.
        #[arg(long)]
        start: bool,
    },
    /// Change a listener; a running one restarts with the new settings.
    Edit {
        name: String,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long, value_parser = on_off)]
        allow_remote: Option<bool>,
        #[arg(long, value_parser = on_off)]
        autostart: Option<bool>,
        #[arg(long, value_parser = on_off)]
        http1_only: Option<bool>,
        /// Serve the CA download page to loopback clients.
        #[arg(long, value_parser = on_off)]
        ca_page: Option<bool>,
        /// Whose it is; "" makes it a shared one.
        #[arg(long, value_name = "NAME")]
        person: Option<String>,
        /// Rename it.
        #[arg(long)]
        rename: Option<String>,
    },
    /// Remove a listener (stopped if it runs).
    Rm { name: String },
    /// Start a saved listener now.
    Start { name: String },
    /// Stop a saved listener.
    Stop { name: String },
}

pub(crate) fn on_off(s: &str) -> Result<bool, String> {
    match s {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        _ => Err("use on or off".into()),
    }
}

pub(crate) async fn listeners(
    cmd: ListenersCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let current = c
        .get_proxy_listeners(pb::GetProxyListenersRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let mut rows = current.listeners.clone();
    let find = |rows: &[pb::ProxyListener], name: &str| {
        rows.iter()
            .position(|r| r.name == name)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no listener named {name}")))
    };
    let reply = match cmd {
        ListenersCmd::List => current,
        ListenersCmd::Add {
            name,
            listen,
            allow_remote,
            no_autostart,
            http1_only,
            no_ca_page,
            person,
            start,
        } => {
            rows.push(pb::ProxyListener {
                name: name.clone(),
                listen,
                allow_remote,
                start_with_daemon: !no_autostart,
                http1_only,
                ca_page: Some(!no_ca_page),
                running: String::new(),
                person: person.unwrap_or_default(),
            });
            let r = set(c, rows).await?;
            if start {
                c.start_proxy_listener(pb::ProxyListenerName { name })
                    .await
                    .map_err(st)?
                    .into_inner()
            } else {
                r
            }
        }
        ListenersCmd::Edit {
            name,
            listen,
            allow_remote,
            autostart,
            http1_only,
            ca_page,
            person,
            rename,
        } => {
            let i = find(&rows, &name)?;
            let r = &mut rows[i];
            if let Some(v) = listen {
                r.listen = v;
            }
            if let Some(v) = allow_remote {
                r.allow_remote = v;
            }
            if let Some(v) = autostart {
                r.start_with_daemon = v;
            }
            if let Some(v) = http1_only {
                r.http1_only = v;
            }
            if let Some(v) = ca_page {
                r.ca_page = Some(v);
            }
            if let Some(v) = person {
                r.person = v;
            }
            if let Some(v) = rename {
                r.name = v;
            }
            set(c, rows).await?
        }
        ListenersCmd::Rm { name } => {
            let i = find(&rows, &name)?;
            rows.remove(i);
            set(c, rows).await?
        }
        ListenersCmd::Start { name } => c
            .start_proxy_listener(pb::ProxyListenerName { name })
            .await
            .map_err(st)?
            .into_inner(),
        ListenersCmd::Stop { name } => c
            .stop_proxy_listener(pb::ProxyListenerName { name })
            .await
            .map_err(st)?
            .into_inner(),
    };
    out.ok(&reply, || text(&reply));
    Ok(())
}

async fn set(
    c: &mut Client,
    listeners: Vec<pb::ProxyListener>,
) -> Result<pb::ProxyListeners, Error> {
    Ok(
        c.set_proxy_listeners(pb::SetProxyListenersRequest { listeners })
            .await
            .map_err(st)?
            .into_inner(),
    )
}

fn text(r: &pb::ProxyListeners) -> String {
    let mut s: Vec<String> = r
        .listeners
        .iter()
        .map(|l| {
            let mut flags = Vec::new();
            let of = format!("for {}", l.person);
            if !l.person.is_empty() {
                flags.push(of.as_str());
            }
            if l.start_with_daemon {
                flags.push("autostart");
            }
            if l.allow_remote {
                flags.push("remote");
            }
            if l.http1_only {
                flags.push("http/1.1 only");
            }
            if l.ca_page == Some(false) {
                flags.push("no CA page");
            }
            let state = if l.running.is_empty() {
                "stopped".to_string()
            } else {
                format!("listening on {}", l.running)
            };
            format!(
                "{:<16} {:<22} {:<12} {}",
                l.name,
                l.listen,
                state,
                flags.join(", ")
            )
        })
        .collect();
    if s.is_empty() {
        s.push("no saved listeners".into());
    }
    if !r.adhoc_listen.is_empty() {
        s.push(format!("(proxy start) listening on {}", r.adhoc_listen));
    }
    for p in &r.people {
        s.push(format!(
            "(proxy start of {}) listening on {}",
            p.person, p.listen
        ));
    }
    s.join("\n")
}
