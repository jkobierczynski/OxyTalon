//! `oxytalon oast`: configure out-of-band callbacks (OAST), show their
//! state, and test that a callback lands.

use std::time::Duration;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, clip, st};

#[derive(Subcommand)]
pub(crate) enum OastCmd {
    /// Set the project's OAST provider: off (the default), interactsh (a
    /// public or your own interactsh server) or self-hosted (an HTTP
    /// listener the daemon runs, e.g. on a VPS). Person-only; audited.
    Configure {
        #[arg(long, value_parser = ["off", "interactsh", "self-hosted"])]
        provider: String,
        /// Interactsh server (host[:port], http:// or https://), tried in
        /// order; repeat for more [default: ProjectDiscovery's public
        /// servers: oast.fun, oast.pro, oast.live, ...].
        #[arg(long = "server", value_name = "HOST")]
        servers: Vec<String>,
        /// Interactsh server token, for a server that requires one. Stored
        /// in the project, never printed or audited. Configuring again
        /// without it clears it.
        #[arg(long, env = "OXYTALON_OAST_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Self-hosted: the URL payloads carry, which must reach the
        /// listener (http://oast.example.com, http://203.0.113.7:8081).
        #[arg(long, value_name = "URL")]
        public_url: Option<String>,
        /// Self-hosted: where the listener binds (ip:port, on the daemon's
        /// machine). Loopback unless --allow-remote.
        #[arg(long, value_name = "ADDR")]
        listen: Option<String>,
        /// Self-hosted: *.{public host} resolves to the listener, so the id
        /// goes in the host name (needed for host-only payloads); without
        /// it the id goes in the path.
        #[arg(long)]
        wildcard: bool,
        /// Self-hosted: allow a listen address that is not loopback (a
        /// public listener on a VPS).
        #[arg(long)]
        allow_remote: bool,
    },
    /// Provider, servers, listener state and a freshly registered sample
    /// callback URL.
    Status {
        /// Do not start the backend or register a sample.
        #[arg(long)]
        no_sample: bool,
    },
    /// Register a probe, print its callback URL (on stderr, at once) and
    /// poll until a callback lands or the polls run out. Send any request
    /// to the URL (e.g. with curl) to see it arrive.
    Test {
        /// How many times to poll.
        #[arg(long, default_value_t = 15)]
        polls: u32,
        /// Seconds between polls.
        #[arg(long, default_value_t = 2)]
        interval: u64,
    },
}

fn settings_lines(s: &pb::OastSettings) -> Vec<String> {
    let mut lines = vec![format!("provider: {}", s.provider)];
    match s.provider.as_str() {
        "interactsh" => {
            lines.push(format!(
                "servers:  {}",
                if s.servers.is_empty() {
                    oxytalon_core::oast::DEFAULT_SERVERS.join(", ") + " (public defaults)"
                } else {
                    s.servers.join(", ")
                }
            ));
            if s.token_set {
                lines.push("token:    set".into());
            }
        }
        "self-hosted" => {
            lines.push(format!("public:   {}", s.public_url));
            lines.push(format!(
                "listen:   {}{}",
                s.listen,
                if s.allow_remote {
                    " (remote clients allowed)"
                } else {
                    ""
                }
            ));
            lines.push(format!(
                "ids in:   {}",
                if s.wildcard {
                    "the host name (wildcard domain)"
                } else {
                    "the path"
                }
            ));
        }
        _ => {}
    }
    lines
}

pub(crate) async fn oast(cmd: OastCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        OastCmd::Configure {
            provider,
            servers,
            token,
            public_url,
            listen,
            wildcard,
            allow_remote,
        } => {
            // The token is an interactsh setting; one from the environment
            // does not apply to the other providers.
            let token = token.filter(|_| provider == "interactsh");
            let r = c
                .configure_oast(pb::ConfigureOastRequest {
                    provider,
                    servers,
                    token,
                    public_url: public_url.unwrap_or_default(),
                    listen: listen.unwrap_or_default(),
                    wildcard,
                    allow_remote,
                })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let mut lines = settings_lines(&r);
                lines[0] = format!("OAST provider set to {}", r.provider);
                lines.extend(r.note.clone());
                lines.join("\n")
            });
        }
        OastCmd::Status { no_sample } => {
            let r = c
                .oast_status(pb::OastStatusRequest { sample: !no_sample })
                .await
                .map_err(st)?
                .into_inner();
            out.ok(&r, || {
                let settings = r.settings.clone().unwrap_or_default();
                let mut lines = settings_lines(&settings);
                if settings.provider == "off" {
                    lines.push(
                        "OAST is off: oxytalon oast configure --provider interactsh|self-hosted"
                            .into(),
                    );
                    return lines.join("\n");
                }
                lines.push(format!(
                    "backend:  {}",
                    match (&r.backend, r.running) {
                        (Some(b), true) => format!("{b}, running"),
                        _ => "not started (starts on first use)".into(),
                    }
                ));
                if let Some(l) = &r.listening {
                    lines.push(format!("bound:    {l}"));
                }
                if let Some(p) = &r.sample {
                    lines.push(format!("sample:   {}", p.url));
                }
                if let Some(e) = &r.error {
                    lines.push(format!("error:    {}", clip(e, 300)));
                }
                lines.extend(settings.note.clone());
                lines.join("\n")
            });
        }
        OastCmd::Test { polls, interval } => {
            let probe = c
                .oast_register(pb::OastRegisterRequest {})
                .await
                .map_err(st)?
                .into_inner();
            let polls = polls.clamp(1, 1000);
            let interval = Duration::from_secs(interval.clamp(1, 60));
            // At once and on stderr, so it can be used while we poll (the
            // JSON envelope on stdout comes at the end).
            eprintln!(
                "callback URL: {}  (polling {polls}x every {}s; send a request to it, e.g. curl {})",
                probe.url,
                interval.as_secs(),
                probe.url
            );
            let mut interactions = Vec::new();
            for n in 0..polls {
                if n > 0 {
                    tokio::time::sleep(interval).await;
                }
                let r = c
                    .oast_poll(pb::OastPollRequest {
                        id: probe.id.clone(),
                    })
                    .await
                    .map_err(st)?
                    .into_inner();
                if !r.interactions.is_empty() {
                    interactions = r.interactions;
                    break;
                }
            }
            let data = serde_json::json!({
                "probe": probe,
                "interactions": interactions,
            });
            out.ok(&data, || {
                if interactions.is_empty() {
                    return format!("no interactions for {} after {polls} polls", probe.url);
                }
                let mut lines = vec![format!(
                    "{} interaction(s) for {}:",
                    interactions.len(),
                    probe.url
                )];
                for i in &interactions {
                    let first = i.raw.lines().next().unwrap_or("");
                    lines.push(format!(
                        "  {} from {}  {}",
                        i.kind,
                        i.remote_addr,
                        clip(first, 120)
                    ));
                }
                lines.join("\n")
            });
        }
    }
    Ok(())
}
