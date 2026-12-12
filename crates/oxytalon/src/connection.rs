//! `oxytalon proxy connection`: HTTP version and connection forcing for
//! proxied HTTP/1.x traffic (setting `proxy.connection`): requests to the
//! server as HTTP/1.0, responses to the client as HTTP/1.0, and
//! `Connection: close` on either side.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum ConnectionCmd {
    /// The switches.
    Show,
    /// Change switches; those not named keep their value.
    Set {
        /// Send requests to the server as HTTP/1.0 without keep-alive.
        #[arg(long, value_parser = on_off)]
        http10_requests: Option<bool>,
        /// Answer the client in HTTP/1.0 without keep-alive.
        #[arg(long, value_parser = on_off)]
        http10_responses: Option<bool>,
        /// Set `Connection: close` on requests to the server.
        #[arg(long, value_parser = on_off)]
        close_requests: Option<bool>,
        /// Set `Connection: close` on responses to the client.
        #[arg(long, value_parser = on_off)]
        close_responses: Option<bool>,
    },
    /// Switch everything off.
    Reset,
}

fn on_off(s: &str) -> Result<bool, String> {
    match s {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        _ => Err("on or off".into()),
    }
}

pub(crate) async fn connection(
    cmd: ConnectionCmd,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let current = c
        .get_proxy_connection(pb::GetProxyConnectionRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let reply = match cmd {
        ConnectionCmd::Show => current,
        ConnectionCmd::Set {
            http10_requests,
            http10_responses,
            close_requests,
            close_responses,
        } => {
            let mut s = current.settings.unwrap_or_default();
            if let Some(v) = http10_requests {
                s.http10_requests = v;
            }
            if let Some(v) = http10_responses {
                s.http10_responses = v;
            }
            if let Some(v) = close_requests {
                s.close_requests = v;
            }
            if let Some(v) = close_responses {
                s.close_responses = v;
            }
            set(c, s).await?
        }
        ConnectionCmd::Reset => set(c, pb::ProxyConnectionSettings::default()).await?,
    };
    out.ok(&reply, || text(&reply));
    Ok(())
}

async fn set(c: &mut Client, s: pb::ProxyConnectionSettings) -> Result<pb::ProxyConnection, Error> {
    Ok(c.set_proxy_connection(s).await.map_err(st)?.into_inner())
}

fn text(r: &pb::ProxyConnection) -> String {
    let s = r.settings.unwrap_or_default();
    let row = |on: bool, what: &str| format!("{} {what}", if on { "[x]" } else { "[ ]" });
    let mut lines = vec![
        row(s.http10_requests, "HTTP/1.0 in requests to the server"),
        row(s.http10_responses, "HTTP/1.0 in responses to the client"),
        row(s.close_requests, "Connection: close on requests"),
        row(s.close_responses, "Connection: close on responses"),
    ];
    if r.is_default {
        lines.push("(defaults: everything off)".into());
    }
    lines.join("\n")
}
