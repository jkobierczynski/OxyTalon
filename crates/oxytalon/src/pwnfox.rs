//! `oxytalon proxy pwnfox`: PwnFox support (setting `proxy.pwnfox`). The
//! PwnFox Firefox extension adds `X-PwnFox-Color` to every request a
//! container tab sends; the proxy removes it and highlights the flow with
//! the container's colour. On by default.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum PwnFoxCmd {
    /// Whether it is on.
    Show,
    /// Remove the header and highlight flows by container colour.
    On,
    /// Leave the header alone (it reaches the target) and colour nothing.
    Off,
}

pub(crate) async fn pwnfox(cmd: PwnFoxCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let reply = match cmd {
        PwnFoxCmd::Show => c
            .get_pwn_fox(pb::GetPwnFoxRequest {})
            .await
            .map_err(st)?
            .into_inner(),
        PwnFoxCmd::On | PwnFoxCmd::Off => c
            .set_pwn_fox(pb::PwnFoxSettings {
                enabled: Some(matches!(cmd, PwnFoxCmd::On)),
            })
            .await
            .map_err(st)?
            .into_inner(),
    };
    out.ok(&reply, || text(&reply));
    Ok(())
}

fn text(r: &pb::PwnFox) -> String {
    let on = r.settings.and_then(|s| s.enabled).unwrap_or(true);
    let mut s = if on {
        "PwnFox: on (X-PwnFox-Color removed, flows highlighted by container colour)".to_string()
    } else {
        "PwnFox: off (X-PwnFox-Color passes through)".to_string()
    };
    if r.is_default {
        s.push_str(" (default)");
    }
    s
}
