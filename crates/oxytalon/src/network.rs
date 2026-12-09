//! `oxytalon network`: the project's network settings, Burp's "Network >
//! Connections" (hostname resolution overrides, ...). Changing them is
//! person-only and audited; none of them widens scope.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum NetworkCmd {
    /// Every network setting.
    Show,
    /// Hostname resolution overrides (a hosts file for this project): a
    /// name resolves to fixed addresses instead of asking DNS. The
    /// addresses are checked against scope like any DNS answer.
    #[command(subcommand)]
    Hosts(HostsCmd),
}

#[derive(Subcommand)]
pub(crate) enum HostsCmd {
    /// The overrides.
    List,
    /// Add or replace the override of a host.
    Set {
        /// A host name (no wildcard, no port).
        host: String,
        /// IPv4 or IPv6 addresses (1 to 16).
        #[arg(required = true)]
        addresses: Vec<String>,
    },
    /// Remove the override of a host.
    Rm { host: String },
    /// Remove every override.
    Clear,
}

fn hosts_json(s: &pb::NetworkSettings) -> Value {
    json!(
        s.hosts
            .iter()
            .map(|h| json!({ "host": h.host, "addresses": h.addresses }))
            .collect::<Vec<_>>()
    )
}

fn hosts_text(s: &pb::NetworkSettings) -> String {
    if s.hosts.is_empty() {
        return "no hostname resolution overrides".into();
    }
    s.hosts
        .iter()
        .map(|h| format!("{}  {}", h.host, h.addresses.join(" ")))
        .collect::<Vec<_>>()
        .join("\n")
}

fn settings_json(s: &pb::NetworkSettings) -> Value {
    json!({ "hosts": hosts_json(s) })
}

pub(crate) async fn network(cmd: NetworkCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let current = c
        .get_network_settings(pb::GetNetworkSettingsRequest {})
        .await
        .map_err(st)?
        .into_inner();
    match cmd {
        NetworkCmd::Show => out.ok(&settings_json(&current), || {
            format!("hostname resolution overrides:\n{}", hosts_text(&current))
        }),
        NetworkCmd::Hosts(HostsCmd::List) => out.ok(&hosts_json(&current), || hosts_text(&current)),
        NetworkCmd::Hosts(cmd) => {
            let mut hosts = current.hosts;
            let norm = |h: &str| h.trim().trim_end_matches('.').to_ascii_lowercase();
            match cmd {
                HostsCmd::Set { host, addresses } => {
                    let name = norm(&host);
                    hosts.retain(|h| h.host != name);
                    hosts.push(pb::HostOverride {
                        host: name,
                        addresses,
                    });
                }
                HostsCmd::Rm { host } => {
                    let name = norm(&host);
                    let before = hosts.len();
                    hosts.retain(|h| h.host != name);
                    if hosts.len() == before {
                        return Err(Error::new(
                            oxytalon_model::ErrorCode::NotFound,
                            format!("{name} has no override"),
                        ));
                    }
                }
                HostsCmd::Clear => hosts.clear(),
                HostsCmd::List => unreachable!(),
            }
            let s = c
                .set_host_overrides(pb::SetHostOverridesRequest { hosts })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&hosts_json(&s), || hosts_text(&s));
        }
    }
    Ok(())
}
