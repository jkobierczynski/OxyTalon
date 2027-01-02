//! `oxytalon secrets`: the secrets a project stores, by name, and forgetting
//! them. No command prints a value.

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::{Output, st};
use crate::session::when;

#[derive(Subcommand)]
pub(crate) enum SecretsCmd {
    /// Every stored secret: its name, what it is, when it was set and last
    /// used and when it expires, where that is known. Never its value.
    List {
        /// Only this kind: upstream-proxy, client-certificate,
        /// session-profile, oast, extension or ca.
        #[arg(long)]
        kind: Option<String>,
        /// Only those that somebody with an older copy of this project, such
        /// as a backup, may be able to read: change them where they are
        /// valid, and here.
        #[arg(long)]
        old_copies: bool,
    },
    /// Forget stored secrets: `secrets forget ID...` as the list names them,
    /// `--kind K`, or `--all --yes`. What uses one (a proxy, a session
    /// profile) stays and has to be given a new one; a client certificate
    /// goes with its key.
    Forget {
        #[arg(required_unless_present_any = ["kind", "all"], conflicts_with_all = ["kind", "all"])]
        ids: Vec<String>,
        /// Every secret of this kind.
        #[arg(long, conflicts_with = "all")]
        kind: Option<String>,
        /// Every secret this project stores.
        #[arg(long)]
        all: bool,
        /// Needed with --all: they cannot be brought back.
        #[arg(long)]
        yes: bool,
        /// Show what would be forgotten and change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Where the key is kept that stored secrets are encrypted with; with a
    /// holder, keep it there from now on.
    Key {
        /// `keychain` (the operating system's, on the daemon's host),
        /// `key-file` (a file outside the project that only you can read) or
        /// `passphrase` (asked for; again after every start of the daemon).
        #[arg(value_parser = ["keychain", "key-file", "passphrase"])]
        holder: Option<String>,
    },
    /// Get the key: give the passphrase it is kept under, or let the keychain
    /// ask its question, which appears on the daemon's host. An encrypted
    /// project takes its recovery key in the place of a passphrase.
    Unlock {
        /// Ask for the recovery key, also where a keychain could be asked.
        #[arg(long)]
        recovery_key: bool,
    },
    /// Make a recovery key for an encrypted project: it opens the project on
    /// any computer when whoever keeps its key is gone. It is shown this once
    /// and stored nowhere, so write it down and keep it apart from the
    /// project.
    RecoveryKey {
        /// The project has one: end it and make another.
        #[arg(long)]
        replace: bool,
    },
    /// A new key, kept where it is now, and every stored secret encrypted
    /// with it. For when somebody may have had the old one.
    RotateKey,
}

fn parse(json: &str) -> Result<Value, Error> {
    serde_json::from_str(json).map_err(|e| Error::internal(e.to_string()))
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// Where a key is, in words that go after "the key is".
pub(crate) fn key_place(holder: &str, place: &str) -> String {
    match holder {
        "key-file" => format!("in the file {place}"),
        "passphrase" => "under a passphrase".into(),
        _ => format!("in {place}"),
    }
}

/// The same from a JSON reply.
fn key_of(v: &Value) -> pb::KeyStatus {
    pb::KeyStatus {
        state: text(v, "state").into(),
        holder: text(v, "holder").into(),
        place: text(v, "place").into(),
        problem: text(v, "problem").into(),
        can_ask: v["can_ask"] == true,
        needs_passphrase: v["needs_passphrase"] == true,
        encrypted: v["encrypted"] == true,
        cipher: text(v, "cipher").into(),
        recovery_key: v["recovery_key"] == true,
        advice: text(v, "advice").into(),
    }
}

/// One line on the key that stored secrets are encrypted with.
pub(crate) fn key_line(k: &pb::KeyStatus) -> String {
    let state = match k.state.as_str() {
        "open" if k.encrypted => format!(
            "encrypted with the whole project ({}), key {}",
            k.cipher,
            key_place(&k.holder, &k.place)
        ),
        "open" => format!("encrypted, key {}", key_place(&k.holder, &k.place)),
        "unused" => format!(
            "none yet; the key would be {}",
            key_place(&k.holder, &k.place)
        ),
        "locked" => "LOCKED: they cannot be read".into(),
        // An older daemon.
        _ => return "unknown".into(),
    };
    // What is wrong goes before what could be better.
    match (k.problem.as_str(), k.advice.as_str()) {
        ("", "") => state,
        ("", more) | (more, _) => format!("{state}\n            {more}"),
    }
}

pub(crate) const SLOW_CIPHER: &str = "This computer's processor has no AES instructions: aegis-256 is much slower on it than chacha20-poly1305.";

/// For a new project whose key has no place: what else there is.
pub(crate) fn without_a_key(mut e: Error) -> Error {
    if e.message.contains("does not give the key") {
        e.message += "\nNo project was made. To keep its key in a file of your own instead, run \
                      this with OXYTALON_KEY_HOLDER=key-file; to leave the project unencrypted, \
                      with --no-encrypt.";
    }
    e
}

/// What `init` says about the key it made; nothing without one.
pub(crate) fn new_key_note(key: &Value) -> String {
    if key["encrypted"] != true {
        return String::new();
    }
    let note = text(key, "note");
    let other = match key["recovery_key"] == true {
        true => "Without that key only the recovery key it had opens the project.",
        false => {
            "Without that key nobody can open the project. Make a recovery key, the only other way\n\
             in, with `oxytalon secrets recovery-key`, and keep it apart from the project."
        }
    };
    format!(
        "\nThe project is encrypted ({}). Its key is {}.\n{other}{}{note}",
        text(key, "cipher"),
        key_place(text(key, "holder"), text(key, "place")),
        if note.is_empty() { "" } else { "\n" },
    )
}

fn human_list(list: &[Value]) -> String {
    if list.is_empty() {
        return "no stored secrets".into();
    }
    let mut lines = Vec::new();
    for s in list {
        let mut line = format!("{}\n    {}", text(s, "id"), text(s, "what"));
        if let Some(o) = s["owner_name"].as_str() {
            line += &format!(" of {o:?}");
        }
        if let Some(ms) = s["set_ms"].as_i64() {
            line += &format!(", set {}", when(ms));
        }
        if let Some(ms) = s["used_ms"].as_i64() {
            line += &format!(", last used {}", when(ms));
        }
        if let Some(ms) = s["expires_ms"].as_i64() {
            line += &format!(", expires {}", when(ms));
        }
        for c in s["old_copies"].as_array().into_iter().flatten() {
            let how = match c["how"].as_str() {
                Some("traffic") => "may be in the recorded traffic of",
                _ => "can be read in",
            };
            let before = when(c["before_ms"].as_i64().unwrap_or_default());
            line += &format!("\n    {how} copies made before {before}");
        }
        if let Some(why) = s["keep"].as_str() {
            line += &format!("\n    cannot be forgotten: {why}");
        }
        lines.push(line);
    }
    lines.join("\n")
}

fn human_forgotten(v: &Value) -> String {
    let done = if v["dry_run"] == true {
        "would forget"
    } else {
        "forgot"
    };
    let mut lines: Vec<String> = v["forgotten"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|id| format!("{done} {}", id.as_str().unwrap_or_default()))
        .collect();
    for k in v["kept"].as_array().into_iter().flatten() {
        lines.push(format!("kept {}: {}", text(k, "id"), text(k, "why")));
    }
    if lines.is_empty() {
        lines.push("nothing to forget".into());
    }
    lines.join("\n")
}

/// How a person is asked for what opens the project.
pub(crate) fn ask_for(recovery_only: bool, k: &pb::KeyStatus) -> &'static str {
    match (k.holder == "passphrase" && !recovery_only, k.recovery_key) {
        (true, true) => "Passphrase of this project, or its recovery key: ",
        (true, false) => "Passphrase of this project: ",
        (false, _) => "Recovery key of this project: ",
    }
}

/// Answer the passphrase lock before asking for another passphrase, so that
/// nobody types one for the other. On standard input the lock's is the first
/// line, when there is a lock.
async fn lock_first(c: &mut Client) -> Result<(), Error> {
    crate::lock::state(c, true).await.map(|_| ())
}

pub(crate) async fn secrets(cmd: SecretsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        SecretsCmd::List { kind, old_copies } => {
            if let Some(k) = &kind {
                k.parse::<oxytalon_core::secrets::SecretKind>()?;
            }
            let r = c
                .list_secrets(pb::SecretsJsonRequest { json: "{}".into() })
                .await
                .map_err(st)?;
            let mut v = parse(&r.into_inner().json)?;
            if let (Some(k), Some(list)) = (kind, v["secrets"].as_array_mut()) {
                list.retain(|s| s["kind"] == k.as_str());
            }
            if let (true, Some(list)) = (old_copies, v["secrets"].as_array_mut()) {
                list.retain(|s| s["old_copies"].is_array());
            }
            out.ok(&v, || {
                let list = human_list(v["secrets"].as_array().map_or(&[], Vec::as_slice));
                match v["key"]["problem"].as_str() {
                    Some(why) => format!("{list}\n\nATTENTION: {why}"),
                    None => list,
                }
            });
        }
        SecretsCmd::Forget {
            ids,
            kind,
            all,
            yes,
            dry_run,
        } => {
            if all && !yes && !dry_run {
                return Err(Error::invalid(
                    "this forgets every secret the project stores and cannot be undone: \
                     look at --dry-run, then add --yes",
                ));
            }
            let r = c
                .forget_secrets(pb::SecretsJsonRequest {
                    json: json!({ "ids": ids, "kind": kind, "all": all, "dry_run": dry_run })
                        .to_string(),
                })
                .await
                .map_err(st)?;
            let v = parse(&r.into_inner().json)?;
            out.ok(&v, || human_forgotten(&v));
        }
        SecretsCmd::Key { holder: None } => {
            let r = c
                .list_secrets(pb::SecretsJsonRequest { json: "{}".into() })
                .await
                .map_err(st)?;
            let v = parse(&r.into_inner().json)?["key"].take();
            out.ok(&v, || key_line(&key_of(&v)));
        }
        SecretsCmd::Key { holder: Some(h) } => {
            let passphrase = if h == "passphrase" {
                lock_first(c).await?;
                Some(crate::lock::new_passphrase()?)
            } else {
                None
            };
            let r = c
                .move_secret_key(pb::SecretsJsonRequest {
                    json: json!({ "holder": h, "passphrase": passphrase }).to_string(),
                })
                .await
                .map_err(st)?;
            let v = parse(&r.into_inner().json)?;
            out.ok(&v, || {
                let line = key_line(&key_of(&v));
                if passphrase.is_none() {
                    return line;
                }
                format!(
                    "{line}\nafter every start of the daemon, give it with `oxytalon secrets unlock`\n\
                     nothing brings a forgotten passphrase back: the secrets are lost with it"
                )
            });
        }
        SecretsCmd::Unlock { recovery_key } => {
            let s = c.status(pb::StatusRequest {}).await.map_err(st)?;
            let k = s.into_inner().keys.unwrap_or_default();
            let passphrase = if recovery_key || k.needs_passphrase {
                lock_first(c).await?;
                Some(crate::lock::given(ask_for(recovery_key, &k))?)
            } else {
                None
            };
            let r = c
                .open_secret_key(pb::SecretsJsonRequest {
                    json: json!({ "passphrase": passphrase }).to_string(),
                })
                .await
                .map_err(st)?;
            let v = parse(&r.into_inner().json)?;
            out.ok(&v, || key_line(&key_of(&v)));
        }
        SecretsCmd::RecoveryKey { replace } => {
            let r = c
                .new_recovery_key(pb::SecretsJsonRequest {
                    json: json!({ "replace": replace }).to_string(),
                })
                .await
                .map_err(st)?;
            let v = parse(&r.into_inner().json)?;
            out.ok(&v, || {
                let old = match replace {
                    true => "\nThe one before no longer opens this project. It still opens copies made earlier.",
                    false => "",
                };
                format!(
                    "Recovery key:\n\n    {}\n\n\
                     It opens this project on any computer, and is not shown again. Write it down and\n\
                     keep it apart from the project: whoever has both can read everything.{old}",
                    text(&v, "recovery_key")
                )
            });
        }
        SecretsCmd::RotateKey => {
            let r = c
                .rotate_secret_key(pb::SecretsJsonRequest { json: "{}".into() })
                .await
                .map_err(st)?;
            let v = parse(&r.into_inner().json)?;
            out.ok(&v, || {
                let mut lines = vec![
                    format!("a new key; {} secret(s) encrypted with it", v["secrets"]),
                    key_line(&key_of(&v["key"])),
                ];
                for id in v["damaged"].as_array().into_iter().flatten() {
                    lines.push(format!(
                        "{} is damaged and was left as it is: forget it and set it again",
                        id.as_str().unwrap_or_default()
                    ));
                }
                lines.join("\n")
            });
        }
    }
    Ok(())
}
