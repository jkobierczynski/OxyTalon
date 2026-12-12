//! `oxytalon network`: the project's network settings, Burp's "Network >
//! Connections" and TLS settings (hostname resolution overrides, upstream
//! proxies, TLS pass-through, client certificates).
//! Changing them is person-only and audited; none of them widens scope.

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
    /// Upstream proxies: send target connections through an HTTP (CONNECT)
    /// or SOCKS5 proxy, per destination host; the first matching rule
    /// wins, no match connects directly. The proxy is asked for a tunnel to
    /// the address that passed scope, never a name.
    #[command(subcommand)]
    Upstream(UpstreamCmd),
    /// TLS pass-through: the proxy relays TLS in CONNECT and SOCKS tunnels
    /// to these destinations, or whose ClientHello names one of them (SNI,
    /// for clients that tunnel to an address), without interception (for
    /// certificate-pinned clients and noisy services). Nothing is recorded;
    /// scope still applies to the tunnel's destination.
    #[command(subcommand)]
    Passthrough(PassthroughCmd),
    /// Client TLS certificates: presented in TLS handshakes with matching
    /// targets (the most specific pattern wins). PEM files; the key is
    /// stored in the project, never shown.
    #[command(subcommand)]
    Certs(CertsCmd),
}

#[derive(Subcommand)]
pub(crate) enum CertsCmd {
    /// The certificates (pattern, leaf SHA-256, chain length).
    List,
    /// Add or replace the certificate for a destination pattern.
    Add {
        /// `host`, `*.suffix` or `*`, optionally `:port`.
        host: String,
        /// PEM file with the certificate chain, leaf first (it may hold the
        /// key too). Convert a .p12 with `openssl pkcs12 -in c.p12 -out c.pem -nodes`.
        #[arg(long)]
        cert: std::path::PathBuf,
        /// PEM file with the private key (default: the --cert file).
        #[arg(long)]
        key: Option<std::path::PathBuf>,
    },
    /// Remove the certificate of a pattern.
    Rm { host: String },
}

#[derive(Subcommand)]
pub(crate) enum PassthroughCmd {
    /// The rules.
    List,
    /// Add rules: `host`, `*.suffix` or `*`, optionally `:port`.
    Add {
        #[arg(required = true)]
        rules: Vec<String>,
    },
    /// Remove a rule, as listed.
    Rm { rule: String },
    /// Remove every rule (intercept everything).
    Clear,
}

#[derive(Subcommand)]
pub(crate) enum UpstreamCmd {
    /// The rules, in order.
    List,
    /// Add a rule.
    Add {
        /// http://[user[:password]@]host:port, socks5://..., or `direct`.
        proxy: String,
        /// Destination hosts: `*`, a name or `*.suffix`.
        #[arg(long, default_value = "*")]
        host: String,
        /// Insert at this position (1 = first); default: last.
        #[arg(long)]
        at: Option<usize>,
        /// Read the proxy password from this environment variable instead
        /// of the URL (keeps it out of the process list).
        #[arg(long, value_name = "VAR")]
        password_env: Option<String>,
    },
    /// Remove the rule at this position (1 = first).
    Rm { position: usize },
    /// Remove every rule (everything connects directly).
    Clear,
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

fn upstream_json(s: &pb::NetworkSettings) -> Value {
    json!(
        s.upstream
            .iter()
            .map(|u| json!({
                "host": u.host,
                "proxy": if u.proxy.is_empty() { Value::Null } else { json!(u.proxy) },
                "has_password": u.has_password,
            }))
            .collect::<Vec<_>>()
    )
}

fn upstream_text(s: &pb::NetworkSettings) -> String {
    if s.upstream.is_empty() {
        return "no upstream proxies (everything connects directly)".into();
    }
    s.upstream
        .iter()
        .enumerate()
        .map(|(i, u)| {
            let via = if u.proxy.is_empty() {
                "direct".to_string()
            } else if u.has_password {
                format!("{} (password set)", u.proxy)
            } else {
                u.proxy.clone()
            };
            format!("{}. {}  ->  {via}", i + 1, u.host)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn passthrough_text(s: &pb::NetworkSettings) -> String {
    if s.passthrough.is_empty() {
        return "no TLS pass-through (every tunnel is intercepted)".into();
    }
    s.passthrough.join("\n")
}

fn certs_json(s: &pb::NetworkSettings) -> Value {
    json!(
        s.client_certs
            .iter()
            .map(|c| json!({ "host": c.host, "sha256": c.sha256, "chain_len": c.chain_len }))
            .collect::<Vec<_>>()
    )
}

fn certs_text(s: &pb::NetworkSettings) -> String {
    if s.client_certs.is_empty() {
        return "no client certificates".into();
    }
    s.client_certs
        .iter()
        .map(|c| {
            format!(
                "{}  sha256:{}  ({} in chain)",
                c.host, c.sha256, c.chain_len
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn settings_json(s: &pb::NetworkSettings) -> Value {
    json!({
        "hosts": hosts_json(s),
        "upstream": upstream_json(s),
        "passthrough": s.passthrough,
        "client_certs": certs_json(s),
    })
}

fn read_pem(path: &std::path::Path) -> Result<String, Error> {
    let meta =
        std::fs::metadata(path).map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
    if meta.len() > 64 * 1024 {
        return Err(Error::invalid(format!(
            "{}: larger than 64 KiB, not a PEM certificate or key",
            path.display()
        )));
    }
    std::fs::read_to_string(path).map_err(|e| Error::invalid(format!("{}: {e}", path.display())))
}

/// Put the password into a proxy URL that has a user and none.
fn with_password(url: &str, password: &str) -> Result<String, Error> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| Error::invalid("--password-env needs a proxy URL with a user"))?;
    let (user, host) = rest
        .rsplit_once('@')
        .ok_or_else(|| Error::invalid("--password-env needs a user in the URL (user@host:port)"))?;
    if user.contains(':') {
        return Err(Error::invalid("the URL already has a password"));
    }
    let enc: String = password
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    Ok(format!("{scheme}://{user}:{enc}@{host}"))
}

pub(crate) async fn network(cmd: NetworkCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let current = c
        .get_network_settings(pb::GetNetworkSettingsRequest {})
        .await
        .map_err(st)?
        .into_inner();
    match cmd {
        NetworkCmd::Show => out.ok(&settings_json(&current), || {
            format!(
                "hostname resolution overrides:\n{}\n\nupstream proxies:\n{}\n\nTLS pass-through:\n{}\n\nclient certificates:\n{}",
                hosts_text(&current),
                upstream_text(&current),
                passthrough_text(&current),
                certs_text(&current)
            )
        }),
        NetworkCmd::Certs(CertsCmd::List) => out.ok(&certs_json(&current), || certs_text(&current)),
        NetworkCmd::Certs(CertsCmd::Add { host, cert, key }) => {
            let cert_pem = read_pem(&cert)?;
            let key_pem = match key {
                Some(k) => read_pem(&k)?,
                None => cert_pem.clone(),
            };
            let s = c
                .add_client_certificate(pb::AddClientCertificateRequest {
                    host,
                    cert_pem,
                    key_pem,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&certs_json(&s), || certs_text(&s));
        }
        NetworkCmd::Certs(CertsCmd::Rm { host }) => {
            let s = c
                .remove_client_certificate(pb::RemoveClientCertificateRequest { host })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&certs_json(&s), || certs_text(&s));
        }
        NetworkCmd::Passthrough(PassthroughCmd::List) => {
            out.ok(&json!(current.passthrough), || passthrough_text(&current))
        }
        NetworkCmd::Passthrough(cmd) => {
            let mut rules = current.passthrough;
            match cmd {
                PassthroughCmd::Add { rules: add } => rules.extend(add),
                PassthroughCmd::Rm { rule } => {
                    let want = rule.trim().to_ascii_lowercase();
                    let before = rules.len();
                    rules.retain(|r| *r != want);
                    if rules.len() == before {
                        return Err(Error::new(
                            oxytalon_model::ErrorCode::NotFound,
                            format!("no TLS pass-through rule {want}"),
                        ));
                    }
                }
                PassthroughCmd::Clear => rules.clear(),
                PassthroughCmd::List => unreachable!(),
            }
            let s = c
                .set_tls_passthrough(pb::SetTlsPassthroughRequest { rules })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&json!(s.passthrough), || passthrough_text(&s));
        }
        NetworkCmd::Upstream(UpstreamCmd::List) => {
            out.ok(&upstream_json(&current), || upstream_text(&current))
        }
        NetworkCmd::Upstream(cmd) => {
            // Existing rules are sent back without passwords: keep them.
            let mut rules: Vec<pb::UpstreamRule> = current
                .upstream
                .into_iter()
                .map(|u| pb::UpstreamRule {
                    keep_password: u.has_password,
                    has_password: false,
                    ..u
                })
                .collect();
            match cmd {
                UpstreamCmd::Add {
                    proxy,
                    host,
                    at,
                    password_env,
                } => {
                    let mut proxy = if proxy.trim() == "direct" {
                        String::new()
                    } else {
                        proxy
                    };
                    if let Some(var) = password_env {
                        let pw = std::env::var(&var).map_err(|_| {
                            Error::invalid(format!("environment variable {var} is not set"))
                        })?;
                        proxy = with_password(&proxy, &pw)?;
                    }
                    let rule = pb::UpstreamRule {
                        host,
                        proxy,
                        has_password: false,
                        keep_password: false,
                    };
                    let at = at.unwrap_or(rules.len() + 1);
                    if at == 0 || at > rules.len() + 1 {
                        return Err(Error::invalid(format!(
                            "--at must be 1 to {}",
                            rules.len() + 1
                        )));
                    }
                    rules.insert(at - 1, rule);
                }
                UpstreamCmd::Rm { position } => {
                    if position == 0 || position > rules.len() {
                        return Err(Error::new(
                            oxytalon_model::ErrorCode::NotFound,
                            format!("no upstream rule {position}"),
                        ));
                    }
                    rules.remove(position - 1);
                }
                UpstreamCmd::Clear => rules.clear(),
                UpstreamCmd::List => unreachable!(),
            }
            let s = c
                .set_upstream_proxies(pb::SetUpstreamProxiesRequest { rules })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&upstream_json(&s), || upstream_text(&s));
        }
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
