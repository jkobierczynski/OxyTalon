//! `oxytalon proxy logging`: what the proxy records into History (setting
//! `proxy.logging`): pause, refused requests, static assets, the capture
//! limit, and whether clients hide refused flows by default.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum LoggingCmd {
    /// Show the settings and how many proxied flows were not recorded.
    Show,
    /// Change some settings; the others keep their value.
    Set {
        /// Store requests refused as out of scope (they are refused either way).
        #[arg(long, value_parser = on_off)]
        record_refused: Option<bool>,
        /// Clients hide refused flows in History by default.
        #[arg(long, value_parser = on_off)]
        hide_refused: Option<bool>,
        /// Static assets: record, heads (no bodies) or skip.
        #[arg(long = "static")]
        static_assets: Option<String>,
        /// The extensions that make a static asset, comma-separated
        /// (images, fonts, media and CSS are also known by content type).
        #[arg(long = "static-ext")]
        static_extensions: Option<String>,
        /// Bytes of each body kept (at most 64 MiB).
        #[arg(long)]
        capture_limit: Option<u64>,
    },
    /// Stop recording: the proxy forwards, nothing is stored.
    Pause,
    /// Record again.
    Resume,
    /// Back to the defaults.
    Reset,
}

fn on_off(s: &str) -> Result<bool, String> {
    match s {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        _ => Err("use on or off".into()),
    }
}

pub(crate) async fn logging(cmd: LoggingCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let current = c
        .get_proxy_logging(pb::GetProxyLoggingRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let mut s = current.settings.clone().unwrap_or_default();
    let reply = match cmd {
        LoggingCmd::Show => current,
        LoggingCmd::Set {
            record_refused,
            hide_refused,
            static_assets,
            static_extensions,
            capture_limit,
        } => {
            if let Some(v) = record_refused {
                s.record_refused = v;
            }
            if let Some(v) = hide_refused {
                s.hide_refused = v;
            }
            if let Some(v) = static_assets {
                s.static_assets = v;
            }
            if let Some(v) = static_extensions {
                s.static_extensions = v
                    .split([',', ' '])
                    .map(str::trim)
                    .filter(|e| !e.is_empty())
                    .map(String::from)
                    .collect();
            }
            if let Some(v) = capture_limit {
                s.capture_limit = Some(v);
            }
            set(c, s).await?
        }
        LoggingCmd::Pause => {
            s.paused = true;
            set(c, s).await?
        }
        LoggingCmd::Resume => {
            s.paused = false;
            set(c, s).await?
        }
        LoggingCmd::Reset => set(c, current.defaults.clone().unwrap_or_default()).await?,
    };
    out.ok(&reply, || text(&reply));
    Ok(())
}

async fn set(c: &mut Client, s: pb::ProxyLoggingSettings) -> Result<pb::ProxyLogging, Error> {
    Ok(c.set_proxy_logging(s).await.map_err(st)?.into_inner())
}

fn text(r: &pb::ProxyLogging) -> String {
    let s = r.settings.clone().unwrap_or_default();
    let on = |b: bool| if b { "on" } else { "off" };
    let mut lines = vec![
        format!(
            "recording:        {}",
            if s.paused { "PAUSED" } else { "on" }
        ),
        format!("record refused:   {}", on(s.record_refused)),
        format!("hide refused:     {}", on(s.hide_refused)),
        format!("static assets:    {}", s.static_assets),
        format!("static extensions: {}", s.static_extensions.join(", ")),
        format!(
            "capture limit:    {} bytes",
            s.capture_limit.unwrap_or_default()
        ),
        format!(
            "not recorded:     {} while paused, {} refused, {} static",
            r.not_recorded_paused, r.not_recorded_refused, r.not_recorded_static
        ),
    ];
    if r.is_default {
        lines.push("(defaults)".into());
    }
    lines.join("\n")
}
