//! What the command line writes of traffic, notes and findings has its
//! credentials hidden, unless `--include-credentials` asks for them.

use clap::Args;
use oxytalon_api::pb;
use serde_json::Value;

#[derive(Args, Clone, Copy)]
pub(crate) struct Credentials {
    /// Write cookies, tokens, passwords and other credentials as they are.
    /// Without this they are hidden.
    #[arg(long = "include-credentials")]
    pub(crate) include: bool,
}

/// Say on stderr what is missing, so that nobody takes a mark for what was
/// sent.
fn say(credentials: u64, notes: &[String]) {
    if credentials > 0 {
        eprintln!("{credentials} credential(s) hidden; --include-credentials shows them");
    }
    for n in notes {
        eprintln!("note: {n}");
    }
}

pub(crate) fn told(h: Option<&pb::HiddenCredentials>) {
    if let Some(h) = h {
        say(h.credentials, &h.notes);
    }
}

/// The same from a JSON reply's `hidden`.
pub(crate) fn told_json(reply: &Value) {
    let h = &reply["hidden"];
    let notes: Vec<String> = h["notes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str().map(str::to_string))
        .collect();
    say(h["credentials"].as_u64().unwrap_or(0), &notes);
}
