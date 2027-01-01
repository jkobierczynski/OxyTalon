//! `oxytalon encrypt`: encrypt a project that exists, or give an encrypted
//! one a new key. It works on the files and not through a daemon, since
//! every one of them is written again.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use clap::Args;
use oxytalon_core::Cipher;
use oxytalon_core::encrypt::{EncryptReq, encrypt_project, needs};
use oxytalon_core::keys::KeyPlace;
use oxytalon_core::lock::{Owner, file as lock_file, is_on};
use oxytalon_model::{Error, ErrorCode, Origin};

use crate::modules::CipherArg;
use crate::{Output, lock, secrets};

#[derive(Args)]
pub(crate) struct EncryptArgs {
    /// Who keeps the key: `keychain` (the operating system's), `key-file` (a
    /// file outside the project that only you can read) or `passphrase`
    /// (asked for now, and again after every start of the daemon). Without
    /// it, who keeps the key of the stored secrets now.
    #[arg(value_parser = ["keychain", "key-file", "passphrase"])]
    holder: Option<String>,
    /// chacha20-poly1305 (the default) or aegis-256, which is faster on
    /// processors with AES instructions and much slower on others.
    #[arg(long, value_enum)]
    cipher: Option<CipherArg>,
    /// The project is encrypted already: encrypt it again with a new key,
    /// for when somebody may have had the old one.
    #[arg(long)]
    again: bool,
    /// Leave out recorded bodies that are damaged and cannot be read, which
    /// otherwise stop it. The result names them.
    #[arg(long)]
    skip_damaged: bool,
}

/// Progress on a terminal: one line that is written over.
pub(crate) fn progress(what: &'static str) -> impl Fn(u64, u64) + Sync {
    let shown = std::io::stderr().is_terminal();
    let last = Mutex::new(None::<Instant>);
    move |done, of| {
        let mut last = last.lock().unwrap_or_else(|p| p.into_inner());
        let soon = last.is_some_and(|t| t.elapsed() < Duration::from_millis(200));
        if !shown || (soon && done < of) {
            return;
        }
        *last = Some(Instant::now());
        let percent = (done.min(of) * 100).checked_div(of).unwrap_or(100);
        let mib = of >> 20;
        let end = if done >= of { "\n" } else { "" };
        let mut err = std::io::stderr().lock();
        let _ = write!(err, "\r{what}: {percent}% of {mib} MiB{end}");
        let _ = err.flush();
    }
}

pub(crate) async fn encrypt(args: EncryptArgs, project: &Path, out: &Output) -> Result<(), Error> {
    if !oxytalon_core::is_project(project) {
        return Err(Error::new(
            ErrorCode::NotFound,
            format!("{} is not an OxyTalon project", project.display()),
        ));
    }
    if oxytalon_api::connect(project).await.is_ok() {
        return Err(Error::new(
            ErrorCode::Conflict,
            "a daemon runs on this project, and every file of it is about to be written again: \
             stop it first with `oxytalon stop`",
        ));
    }
    let me = Origin::User(oxytalon_core::accounts::owner_name());
    let lock_file = lock_file();
    let given = match is_on(lock_file.as_deref()) {
        true => Some(lock::given("OxyTalon passphrase: ")?),
        false => None,
    };
    let owner = Owner::show(&me, lock_file.as_deref(), given.as_deref())?;
    let asks = needs(project, KeyPlace::default())?;
    let current = match asks.passphrase {
        true if asks.recovery_key => Some(lock::given(
            "Passphrase the project has now, or its recovery key: ",
        )?),
        true => Some(lock::given("Passphrase the project has now: ")?),
        false => None,
    };
    let passphrase = match args.holder.as_deref() {
        Some("passphrase") => Some(lock::new_passphrase()?),
        _ => None,
    };
    let req = EncryptReq {
        cipher: args.cipher.map(Into::into),
        holder: args.holder,
        passphrase,
        current,
        again: args.again,
        skip_damaged: args.skip_damaged,
    };
    let done = {
        let project = project.to_path_buf();
        tokio::task::spawn_blocking(move || {
            encrypt_project(
                &project,
                &owner,
                &req,
                KeyPlace::default(),
                &progress("encrypting"),
            )
        })
        .await
        .map_err(|e| Error::internal(e.to_string()))??
    };
    let mut data = serde_json::json!({
        "project": project,
        "key": done.keys,
        "damaged": done.damaged,
        "recovery_key_ended": done.recovery_key_ended,
        "readable": done.readable,
    });
    let slow = Cipher::ALL
        .into_iter()
        .any(|c| data["key"]["cipher"] == c.name() && c.is_slow_here());
    if slow {
        data["key"]["note"] = secrets::SLOW_CIPHER.into();
    }
    out.ok(&data, || {
        let mut text = secrets::new_key_note(&data["key"]).trim_start().to_string();
        if done.recovery_key_ended {
            text += "\nThe recovery key it had does not open it any more: make a new one.";
        }
        for name in &done.damaged {
            text += &format!("\nleft out, since it was damaged: {name}");
        }
        for name in &done.readable {
            text += &format!("\nnot encrypted, since it is no part of the project: {name}");
        }
        text += "\nCopies made before are as they were: backups and snapshots, and blocks of a \
                 disk that were not written over yet, can still hold the old files. Delete the \
                 ones you can, or encrypt them in the same way (`oxytalon encrypt` in a copy). \
                 `oxytalon secrets list --old-copies` names the secrets that somebody with such \
                 a copy may have: change those.";
        text
    });
    Ok(())
}
