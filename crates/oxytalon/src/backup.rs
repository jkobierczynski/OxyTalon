//! `oxytalon backup` and `oxytalon restore`. The daemon makes the backup,
//! which is encrypted before it leaves it, and this writes the file, so it
//! also works for a project on another computer. Restoring needs no daemon:
//! there is no project yet.

use std::io::Write;
use std::path::PathBuf;

use clap::Args;
use oxytalon_api::{Client, pb};
use oxytalon_core::Cipher;
use oxytalon_core::backup::{RestoreReq, restore as restore_project};
use oxytalon_core::keys::KeyPlace;
use oxytalon_model::{Error, Origin};
use serde_json::{Value, json};

use crate::encrypt::progress;
use crate::modules::CipherArg;
use crate::session::when;
use crate::{Output, create_new_private, lock, secrets, st};

#[derive(Args)]
pub(crate) struct BackupArgs {
    /// The file to write. There must be none of that name yet.
    file: PathBuf,
    /// Ask for a passphrase that opens this backup. Without it, what opens
    /// the project on another computer does: its passphrase or its recovery
    /// key. A project that has neither needs one.
    #[arg(long)]
    passphrase: bool,
}

#[derive(Args)]
pub(crate) struct RestoreArgs {
    /// The backup.
    file: PathBuf,
    /// The directory of the restored project: new, or empty.
    dir: PathBuf,
    /// Who keeps the restored project's key: `keychain`, `key-file` or
    /// `passphrase` (asked for). Without it, the passphrase that the project
    /// had if you open the backup with that, else as for a new project.
    #[arg(long, value_name = "HOLDER", value_parser = ["keychain", "key-file", "passphrase"])]
    key: Option<String>,
    /// chacha20-poly1305 or aegis-256. Without it, the one the project had.
    #[arg(long, value_enum)]
    cipher: Option<CipherArg>,
}

fn names(v: &Value) -> Vec<&str> {
    let list = v.as_array().into_iter().flatten();
    list.filter_map(Value::as_str).collect()
}

/// Write what the daemon sends. The last part says that it was all of it.
async fn receive(
    c: &mut Client,
    req: pb::SecretsJsonRequest,
    to: &std::path::Path,
) -> Result<Value, Error> {
    // Asked first, so that a refusal leaves no file behind.
    if to.exists() {
        return Err(Error::invalid(format!(
            "{} exists already: a backup goes into a new file",
            to.display()
        )));
    }
    let mut parts = c.backup(req).await.map_err(st)?.into_inner();
    let mut file = create_new_private(to)?;
    let all = async {
        let failed = |e: std::io::Error| Error::internal(format!("{}: {e}", to.display()));
        let tell = progress("backup");
        while let Some(part) = parts.message().await.map_err(st)? {
            file.write_all(&part.data).map_err(failed)?;
            if !part.json.is_empty() {
                tell(part.total, part.total);
                file.sync_all().map_err(failed)?;
                return serde_json::from_str(&part.json)
                    .map_err(|e| Error::internal(e.to_string()));
            }
            tell(part.done.min(part.total.saturating_sub(1)), part.total);
        }
        Err(Error::internal(
            "the daemon stopped before the backup was whole",
        ))
    };
    let written = tokio::select! {
        w = all => w,
        _ = tokio::signal::ctrl_c() => Err(Error::invalid("stopped: there is no backup")),
    };
    drop(file);
    if written.is_err() {
        // Ours, and no backup.
        let _ = std::fs::remove_file(to);
    }
    written
}

pub(crate) async fn backup(args: BackupArgs, c: &mut Client, out: &Output) -> Result<(), Error> {
    let req = match args.passphrase {
        true => json!({ "passphrase": lock::new_passphrase()? }),
        false => json!({}),
    };
    let req = pb::SecretsJsonRequest {
        json: req.to_string(),
    };
    let mut v = receive(c, req, &args.file).await?;
    v["file"] = json!(args.file);
    out.ok(&v, || {
        let mib = v["bytes"].as_u64().unwrap_or_default() as f64 / f64::from(1 << 20);
        let mut text = format!(
            "{} ({mib:.1} MiB), encrypted. What opens it: {}.\n\
             Restore it with `oxytalon restore {} DIR`.",
            args.file.display(),
            names(&v["opens_with"]).join(", or "),
            args.file.display()
        );
        for name in names(&v["damaged"]) {
            text += &format!("\nnot in it, since it is damaged in the project: {name}");
        }
        text
    });
    Ok(())
}

pub(crate) async fn restore(args: RestoreArgs, out: &Output) -> Result<(), Error> {
    if !args.file.is_file() {
        return Err(Error::invalid(format!(
            "there is no file {}",
            args.file.display()
        )));
    }
    let passphrase = lock::given("Passphrase of the backup or the project, or its recovery key: ")?;
    let new_passphrase = match args.key.as_deref() {
        Some("passphrase") => Some(lock::new_passphrase()?),
        _ => None,
    };
    let req = RestoreReq {
        passphrase,
        holder: args.key,
        new_passphrase,
        cipher: args.cipher.map(Into::into),
    };
    let me = Origin::User(oxytalon_core::accounts::owner_name());
    let (file, dir) = (args.file, args.dir);
    let done = tokio::task::spawn_blocking(move || {
        let tell = progress("restoring");
        restore_project(&file, &dir, &me, &req, KeyPlace::default(), &tell)
    })
    .await
    .map_err(|e| Error::internal(e.to_string()))??;
    let mut data = json!({
        "project": done.project,
        "backup_of_ms": done.created_ms,
        "bodies": done.bodies,
        "damaged": done.damaged,
        "key": done.keys,
    });
    let slow = Cipher::ALL
        .into_iter()
        .any(|c| data["key"]["cipher"] == c.name() && c.is_slow_here());
    if slow {
        data["key"]["note"] = secrets::SLOW_CIPHER.into();
    }
    out.ok(&data, || {
        let mut text = format!(
            "{} is the project as it was on {}.{}",
            done.project.display(),
            when(done.created_ms),
            secrets::new_key_note(&data["key"])
        );
        for name in &done.damaged {
            text += &format!("\nnot in the backup, since it was damaged: {name}");
        }
        text
    });
    Ok(())
}
