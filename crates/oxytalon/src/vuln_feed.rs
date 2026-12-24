//! `oxytalon vuln feed`: the signed feed of newer vulnerability data, and,
//! for its keeper, the commands that make one (no project needed).

use std::path::PathBuf;

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_core::vuln_publish::{self, Checked, SignOptions};
use oxytalon_market::feed::{Certificate, FileChange};
use oxytalon_market::{PublicKey, SecretKey};
use oxytalon_model::Error;
use serde_json::{Value, json};

use super::ext::registry::{days_left, now_ms};
use super::ext::{plain, read_text};
use super::vuln::read;
use super::{Output, write_new_private};

#[derive(Subcommand)]
pub(crate) enum FeedCmd {
    /// The vulnerability data in use, and the feed that updates it.
    Status,
    /// Use a feed: an https:// address or a folder on the daemon's host.
    /// Without --key nothing is added: it shows the key the feed names, to
    /// compare with the one its keeper gives somewhere you already trust.
    Add {
        location: String,
        /// The feed's root key (ed25519:...).
        #[arg(long)]
        key: Option<String>,
    },
    /// Read the feed now, and take it in when it is newer.
    Refresh,
    /// Read it once a day by itself, or not (off by default).
    Updates {
        #[arg(value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
        daily: bool,
    },
    /// Stop using the feed: back to the data OxyTalon ships.
    Rm,
    /// For a feed's keeper: make a key pair (a root key, or a feed key).
    Keygen {
        /// The new file for the private key.
        #[arg(long)]
        out: PathBuf,
    },
    /// For a feed's keeper, offline: let a feed key sign for a while.
    Certify {
        /// The feed key's public key (ed25519:...).
        feed_key: PublicKey,
        /// The file with the root's private key.
        #[arg(long)]
        root_key: PathBuf,
        /// At most 90.
        #[arg(long, default_value_t = 90)]
        days: u32,
        /// The file to write the certificate to.
        #[arg(long)]
        out: PathBuf,
    },
    /// For a feed's keeper: sign the data files in a directory as the next
    /// feed. Refuses files a client could not use.
    Sign {
        dir: PathBuf,
        /// The file with the feed key's private key.
        #[arg(long)]
        key: PathBuf,
        /// The file with the root key's certificate for it.
        #[arg(long)]
        cert: PathBuf,
        /// Days until clients refuse it, unless a newer one is published.
        #[arg(long, default_value_t = 14)]
        valid_days: u32,
        /// The most advisories a file may lose, in percent.
        #[arg(long, default_value_t = 20)]
        max_drop: u32,
    },
    /// For a feed's keeper: read a directory as a client would, and list what
    /// changed.
    Check {
        dir: PathBuf,
        /// The root key its index must be signed under.
        #[arg(long)]
        key: Option<PublicKey>,
        /// The index to compare with.
        #[arg(long)]
        previous: Option<PathBuf>,
    },
}

impl FeedCmd {
    /// Commands that need no project.
    pub(crate) fn is_local(&self) -> bool {
        matches!(
            self,
            FeedCmd::Keygen { .. }
                | FeedCmd::Certify { .. }
                | FeedCmd::Sign { .. }
                | FeedCmd::Check { .. }
        )
    }
}

pub(crate) async fn run(cmd: FeedCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let body = |json: String| pb::VulnJsonRequest { json };
    let (v, head) = match cmd {
        FeedCmd::Status => (read(c.get_vuln_feed(body(String::new())).await)?, None),
        FeedCmd::Add { location, key } => {
            let req = json!({ "location": location, "key": key }).to_string();
            let v = read(c.add_vuln_feed(body(req)).await)?;
            if v["added"] == false {
                out.ok(&v, || shown_text(&v));
                return Ok(());
            }
            let head = format!("added. {}", compared(&v));
            (v, Some(head))
        }
        FeedCmd::Refresh => {
            let v = read(c.refresh_vuln_feed(body(String::new())).await)?;
            let head = if v["updated"] == true {
                format!("updated. {}", compared(&v))
            } else {
                "nothing new".into()
            };
            (v, Some(head))
        }
        FeedCmd::Updates { daily } => {
            let req = json!({ "daily": daily }).to_string();
            (read(c.set_vuln_feed_updates(body(req)).await)?, None)
        }
        FeedCmd::Rm => {
            let v = read(c.remove_vuln_feed(body(String::new())).await)?;
            let head = format!("removed. {}", compared(&v));
            (v, Some(head))
        }
        cmd => return local(cmd, out),
    };
    out.ok(&v, || match head {
        Some(h) => format!("{h}\n{}", status_text(&v)),
        None => status_text(&v),
    });
    Ok(())
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn compared(v: &Value) -> String {
    format!("{} stored component(s) compared again", v["compared"])
}

fn index_text(i: &Value) -> String {
    format!(
        "{}, serial {}, data of {}: {} advisories, {}",
        text(&i["name"]),
        i["serial"],
        text(&i["date"]),
        i["advisories"],
        days_left(i["expires_ms"].as_i64().unwrap_or_default())
    )
}

fn shown_text(v: &Value) -> String {
    let key = text(&v["key"]);
    plain(&format!(
        "NOT added. This is what the feed shows:\n{}\n  {}\n  key {key}\n  fingerprint {}\n\
         Compare the key with the one its keeper gives somewhere you already trust, then run the \
         same command with --key {key}",
        text(&v["location"]),
        index_text(&v["index"]),
        text(&v["fingerprint"]),
    ))
}

fn status_text(v: &Value) -> String {
    let used = &v["using"];
    let mut t = vec![format!(
        "in use: {}, {} advisories",
        text(&used["name"]),
        used["advisories"]
    )];
    let f = &v["feed"];
    if f.is_null() {
        t.push("no feed: this data is only updated with OxyTalon".into());
        return t.join("\n");
    }
    t.push(format!("feed:   {}", text(&f["location"])));
    if !f["index"].is_null() {
        t.push(format!("  {}", index_text(&f["index"])));
    }
    t.push(format!("  key {}", text(&f["key"])));
    t.push(format!("  fingerprint {}", text(&f["fingerprint"])));
    t.push(format!(
        "  daily updates {}; last read {}",
        if f["daily"] == true { "on" } else { "off" },
        super::session::when(f["checked_ms"].as_i64().unwrap_or_default())
    ));
    if let Some(p) = f["problem"].as_str() {
        t.push(format!("  NOT in use: {p}"));
    }
    if let Some(e) = f["error"].as_str() {
        t.push(format!("  the last update failed: {e}"));
    }
    plain(&t.join("\n"))
}

/// The keeper's commands: no project, no daemon.
pub(crate) fn local(cmd: FeedCmd, out: &Output) -> Result<(), Error> {
    match cmd {
        FeedCmd::Keygen { out: path } => {
            let key = SecretKey::generate()?;
            write_new_private(&path, key.to_pem().as_bytes())?;
            let public = key.public();
            let v = json!({
                "file": path, "key": public, "fingerprint": public.fingerprint(),
            });
            out.ok(&v, || {
                format!(
                    "wrote the private key to {} (keep it secret)\npublic key:  {public}\n\
                     fingerprint: {}",
                    path.display(),
                    public.fingerprint()
                )
            });
        }
        FeedCmd::Certify {
            feed_key,
            root_key,
            days,
            out: path,
        } => {
            let root = SecretKey::from_pem(&read_text(&root_key)?)?;
            let c = Certificate::issue(&root, feed_key, now_ms(), days)?;
            std::fs::write(&path, format!("{c}\n"))
                .map_err(|e| Error::invalid(format!("{}: {e}", path.display())))?;
            let v = json!({
                "file": path, "root": c.root, "key": c.key, "expires_ms": c.expires_ms,
            });
            out.ok(&v, || {
                format!(
                    "wrote {}: {} may sign the feed until {}\nroot key: {}",
                    path.display(),
                    c.key,
                    super::session::when(c.expires_ms),
                    c.root
                )
            });
        }
        FeedCmd::Sign {
            dir,
            key,
            cert,
            valid_days,
            max_drop,
        } => {
            let key = SecretKey::from_pem(&read_text(&key)?)?;
            let cert: Certificate = read_text(&cert)?.trim().parse()?;
            let o = SignOptions {
                valid_days,
                max_drop,
            };
            let c = vuln_publish::sign(&dir, &key, cert, o, now_ms())?;
            out.ok(&checked_json(&c)?, || checked_text(&c));
        }
        FeedCmd::Check { dir, key, previous } => {
            let c = vuln_publish::check(&dir, previous.as_deref(), key, now_ms())?;
            out.ok(&checked_json(&c)?, || checked_text(&c));
        }
        _ => return Err(Error::internal("this command needs a project")),
    }
    Ok(())
}

/// With the text, for a workflow that shows it without a terminal.
fn checked_json(c: &Checked) -> Result<Value, Error> {
    let mut v = serde_json::to_value(c).map_err(|e| Error::internal(e.to_string()))?;
    v["text"] = checked_text(c).into();
    Ok(v)
}

fn change_text(c: &FileChange) -> String {
    format!(
        "{} {}: {} -> {} records",
        c.change, c.path, c.records_before, c.records
    )
}

fn checked_text(c: &Checked) -> String {
    let records: u64 = c.files.iter().map(|f| f.records).sum();
    let mut t = vec![format!(
        "{}, data of {}: {} file(s), {records} records",
        c.name,
        c.date,
        c.files.len()
    )];
    if c.changes.is_empty() {
        t.push("no file changed".into());
    }
    t.extend(c.changes.iter().map(change_text));
    t.push(match (c.serial, c.key, c.expires_ms) {
        (Some(n), Some(k), Some(e)) => {
            format!("signed as serial {n}, {}\nroot key: {k}", days_left(e))
        }
        _ => "not signed yet".into(),
    });
    plain(&t.join("\n"))
}
