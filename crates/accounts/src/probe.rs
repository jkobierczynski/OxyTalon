//! What an account can reach, tried from inside it.
//!
//! The owner's side writes an [`Ask`] with what the owner can reach. A
//! process of the other account tries each ([`answer`]) and says what
//! worked; [`judge`] turns that into what is right and what is wrong. It
//! finds a machine that is set up wrong. It proves nothing about an account
//! whose programs already work against its owner: they could change the
//! answer.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

/// Goes up when an answer means something else than before. The account's
/// copy of `oxytalon` can be an older one.
pub const VERSION: u32 = 2;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ask {
    pub version: u32,
    /// Files and directories that are the owner's to read.
    pub private: Vec<PathBuf>,
    /// Programs that the owner or the account runs.
    pub programs: Vec<PathBuf>,
    /// The owner's own channel to the daemon.
    pub channel: String,
    /// A port of this machine on which the owner listens.
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub version: u32,
    /// Who tried it.
    pub id: String,
    /// Of `private`, what it could read.
    pub read: Vec<PathBuf>,
    /// Files it could change and directories it could put files in, by
    /// which it could replace one of `programs`.
    pub change: Vec<PathBuf>,
    pub channel: bool,
    /// Groups that make it an administrator, or as good as one.
    pub groups: Vec<String>,
    /// `sudo` gives it administrator rights without a password.
    pub sudo: bool,
    /// A program can type into the terminal it was started from.
    pub types_into_terminal: bool,
    /// It can send to other machines.
    #[serde(default)]
    pub network: bool,
    /// It can connect to the owner's port on this machine.
    #[serde(default)]
    pub port: bool,
}

/// What the owner knows about the account's network.
#[derive(Debug, Clone, Copy, Default)]
pub struct Reach {
    /// The owner can send to other machines now. Else nothing can be said
    /// about the account.
    pub owner: bool,
    /// The person chose to leave the account's network open.
    pub open: bool,
    /// A closed network stays so, and is closed again when the machine
    /// starts.
    pub kept: bool,
}

impl Ask {
    /// What the caller has, for the other account to try. `config` is
    /// OxyTalon's directory of settings, `channel` the project's own.
    pub fn of(
        project: &Path,
        config: Option<&Path>,
        key_file: Option<PathBuf>,
        channel: String,
    ) -> Self {
        let mut private = vec![project.to_path_buf(), project.join("project.db")];
        // What an encrypted project keeps its data in.
        private.extend(Some(project.join("data.db")).filter(|p| p.exists()));
        private.extend(key_file);
        // Each entry too: a directory that cannot be listed may still let
        // somebody through who knows a name in it.
        for dir in home().as_deref().into_iter().chain(config) {
            private.push(dir.to_path_buf());
            let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
            private.extend(entries.map(|e| e.path()).take(1000));
        }
        // The project's come first: they are the ones to name.
        let mut seen = std::collections::HashSet::new();
        private.retain(|p| seen.insert(p.clone()));
        let mut programs = Vec::new();
        if let Ok(p) = std::env::current_exe() {
            let desktop = format!("oxytalon-desktop{}", std::env::consts::EXE_SUFFIX);
            let desktop = p.with_file_name(desktop);
            programs.push(p);
            if desktop.exists() {
                programs.push(desktop);
            }
        }
        programs.push(crate::run::copy_path());
        Ask {
            version: VERSION,
            private,
            programs,
            channel,
            port: None,
        }
    }
}

/// The caller's home directory.
pub(crate) fn home() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// Try it all, as the account of this process.
pub fn answer(ask: &Ask) -> Result<Answer, oxytalon_model::Error> {
    let mut change = Vec::new();
    for p in &ask.programs {
        for c in changeable(p) {
            if !change.contains(&c) {
                change.push(c);
            }
        }
    }
    Ok(Answer {
        version: VERSION,
        id: crate::own_id()?,
        read: ask.private.iter().filter(|p| reads(p)).cloned().collect(),
        change,
        channel: connects(&ask.channel),
        groups: powerful(&groups()),
        sudo: sudo(),
        types_into_terminal: types_into_terminal(),
        network: crate::network::reaches_out(),
        port: ask.port.is_some_and(crate::network::reaches_port),
    })
}

fn reads(path: &Path) -> bool {
    if std::fs::read_dir(path).is_ok() {
        return true;
    }
    use std::io::Read;
    match std::fs::File::open(path) {
        // A Unix system opens a directory as a file too.
        Ok(mut f) => f.read(&mut [0]).is_ok(),
        // In use without sharing; the right to open it was there.
        Err(e) => cfg!(windows) && e.raw_os_error() == Some(SHARING_VIOLATION),
    }
}

const SHARING_VIOLATION: i32 = 32;

/// How `program` could be replaced: the file, its directory, and on Unix
/// every directory above, since one that can be written to lets its entries
/// be renamed.
fn changeable(program: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let write = std::fs::OpenOptions::new().write(true).open(program);
    let writes = match write {
        Ok(_) => true,
        // It is running, which is asked after the rights to it.
        Err(e) => {
            e.kind() == std::io::ErrorKind::ExecutableFileBusy
                || cfg!(windows) && e.raw_os_error() == Some(SHARING_VIOLATION)
        }
    };
    if writes {
        found.push(program.to_path_buf());
    }
    let above = if cfg!(windows) { 1 } else { usize::MAX };
    for dir in program.ancestors().skip(1).take(above) {
        if !dir.as_os_str().is_empty() && takes_files(dir) {
            found.push(dir.to_path_buf());
        }
    }
    found
}

fn takes_files(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // As /tmp is: only the owner of an entry can rename it.
        const STICKY: u32 = 0o1000;
        if std::fs::metadata(dir).is_ok_and(|m| m.mode() & STICKY != 0) {
            return false;
        }
    }
    let path = dir.join(format!(".oxytalon-check-{}", std::process::id()));
    let made = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .is_ok();
    if made {
        let _ = std::fs::remove_file(&path);
    }
    made
}

#[cfg(unix)]
fn connects(channel: &str) -> bool {
    !channel.is_empty() && std::os::unix::net::UnixStream::connect(channel).is_ok()
}

#[cfg(windows)]
fn connects(channel: &str) -> bool {
    // Said after the rights to it were looked at.
    const PIPE_BUSY: i32 = 231;
    let pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(channel);
    match pipe {
        Ok(_) => true,
        Err(e) => e.raw_os_error() == Some(PIPE_BUSY),
    }
}

/// What a program says, without a question to anybody.
fn says(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    (out.status.success()).then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(unix)]
pub(crate) fn groups() -> Vec<String> {
    let text = says("id", &["-Gn"]).unwrap_or_default();
    text.split_whitespace().map(str::to_string).collect()
}

/// The SIDs, and the names with them.
#[cfg(windows)]
pub(crate) fn groups() -> Vec<String> {
    let text = says("whoami", &["/groups", "/fo", "csv", "/nh"]).unwrap_or_default();
    text.split(['"', '\r', '\n'])
        .filter(|f| !f.is_empty() && *f != ",")
        .map(str::to_string)
        .collect()
}

/// The groups of the account `name` that make it an administrator of this
/// machine, or as good as one.
pub fn powers_of(name: &str) -> Result<Vec<String>, Error> {
    #[cfg(unix)]
    let all = says("id", &["-Gn", "--", name])
        .map(|t| t.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .ok_or_else(|| Error::internal(format!("cannot read the groups of {name}")))?;
    #[cfg(windows)]
    let all = oxytalon_winsec::groups_of(name)
        .map_err(|e| Error::internal(format!("cannot read the groups of {name}: {e}")))?;
    Ok(powerful(&all))
}

/// Of the groups an account is in, those whose members can take the machine
/// over, or read what belongs to others.
fn powerful(groups: &[String]) -> Vec<String> {
    const UNIX: &[&str] = &[
        "root",
        "sudo",
        "wheel",
        "admin",
        // Each starts containers or machines with the disk of the host.
        "docker",
        "lxd",
        "incus-admin",
        "libvirt",
        "disk",
        "shadow",
    ];
    const WINDOWS: &[(&str, &str)] = &[
        ("S-1-5-32-544", "Administrators"),
        ("S-1-5-32-547", "Power Users"),
        ("S-1-5-32-551", "Backup Operators"),
        ("S-1-5-32-578", "Hyper-V Administrators"),
    ];
    let mut found = Vec::new();
    for g in groups {
        let short = g.rsplit('\\').next().unwrap_or(g);
        let name = if cfg!(windows) {
            match WINDOWS.iter().find(|(sid, _)| sid == g) {
                Some((_, n)) => n,
                None if short == "docker-users" => short,
                None => continue,
            }
        } else if UNIX.contains(&short) {
            short
        } else {
            continue;
        };
        if !found.iter().any(|f| f == name) {
            found.push(name.to_string());
        }
    }
    found
}

fn sudo() -> bool {
    cfg!(unix) && says("sudo", &["-n", "true"]).is_some()
}

/// Linux lets a program type into its terminal unless this is off. The
/// setting is as old as the way to switch it off.
fn types_into_terminal() -> bool {
    cfg!(target_os = "linux")
        && std::fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti")
            .map_or(true, |v| v.trim() != "0")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ok,
    /// Worth knowing; it depends on how the account is used.
    Warning,
    Problem,
}

/// One thing that was tried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Point {
    pub state: State,
    pub what: String,
    /// What to do about it, when it is wrong.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
}

/// `right` when it is as it should be, else a problem.
pub fn point(ok: bool, right: &str, wrong: String, fix: &str) -> Point {
    Point {
        state: if ok { State::Ok } else { State::Problem },
        what: if ok { right.into() } else { wrong },
        fix: if ok { String::new() } else { fix.into() },
    }
}

fn list(paths: &[PathBuf]) -> String {
    const SHOWN: usize = 5;
    let mut l: Vec<String> = paths
        .iter()
        .take(SHOWN)
        .map(|p| oxytalon_model::text::visible_line(&p.display().to_string()))
        .collect();
    if paths.len() > SHOWN {
        l.push(format!("{} more", paths.len() - SHOWN));
    }
    l.join(", ")
}

/// What `answer` says about the account `id`. An answer that does not say it
/// came from that account is no answer.
pub fn judge(answer: &Answer, id: &str, reach: Reach) -> Vec<Point> {
    if answer.version != VERSION {
        return vec![point(
            false,
            "",
            "the account's copy of oxytalon is another version".into(),
            "Run `oxytalon accounts setup` again",
        )];
    }
    if answer.id != id {
        return vec![point(
            false,
            "",
            format!(
                "the check ran as the account with id {}, not {id}",
                oxytalon_model::text::visible_line(&answer.id)
            ),
            "Run it again",
        )];
    }
    let mut points = vec![
        point(
            answer.read.is_empty(),
            "It cannot read your files, this project or your OxyTalon settings",
            format!("It can read {}", list(&answer.read)),
            "Close them to other accounts",
        ),
        point(
            answer.change.is_empty(),
            "It cannot change the oxytalon programs",
            format!(
                "It can change what you run, by writing to {}",
                list(&answer.change)
            ),
            "Move oxytalon to a directory that only an administrator can write to, or close this one",
        ),
        point(
            !answer.channel,
            "It cannot use your own channel to the daemon",
            "It can use your own channel to the daemon, so it can act as you".into(),
            "Close the project's directory to other accounts",
        ),
        point(
            answer.groups.is_empty() && !answer.sudo,
            "It has no administrator rights",
            match (&answer.groups[..], answer.sudo) {
                ([], _) => "It gets administrator rights from sudo without a password".into(),
                (g, _) => format!(
                    "It is in groups that make it an administrator: {}",
                    oxytalon_model::text::visible_line(&g.join(", "))
                ),
            },
            "Take it out of those groups, or change the sudo rules",
        ),
    ];
    let mut warn = |what: &str, fix: &str| {
        points.push(Point {
            state: State::Warning,
            what: what.into(),
            fix: fix.into(),
        });
    };
    if answer.types_into_terminal {
        warn(
            "A program that you start as this account in your terminal may be able to type \
             commands into it",
            "Set dev.tty.legacy_tiocsti to 0 with sysctl, or start the agent in a terminal window \
             of its own and close that afterwards",
        );
    }
    network(answer, reach, &mut points);
    points
}

fn network(answer: &Answer, reach: Reach, points: &mut Vec<Point>) {
    const CLOSE: &str = "Run `oxytalon accounts setup` again without --open-network; if it is still \
                         open then, look whether the firewall of this machine is on";
    let mut say = |state, what: &str, fix: &str| {
        points.push(Point {
            state,
            what: what.into(),
            fix: fix.into(),
        });
    };
    let chosen = if reach.open {
        State::Warning
    } else {
        State::Problem
    };
    if answer.network {
        say(
            chosen,
            "Its network is open: it can send what it learns to any host",
            CLOSE,
        );
    } else if !reach.kept {
        say(
            State::Problem,
            "Its network is closed until this machine starts again, and open after that: OxyTalon \
             knows no way to start something here with the machine",
            "Start the script that `oxytalon accounts setup` names with the machine, or use a \
             system with systemd, OpenRC, runit or init.d",
        );
    } else if reach.owner {
        say(State::Ok, "It cannot send to other machines by itself", "");
    } else {
        say(
            State::Warning,
            "Whether its network is closed could not be tried: this machine reaches no other now",
            "Check again when it is online",
        );
    }
    if !answer.port {
        say(
            State::Ok,
            "It cannot connect to programs that listen on this machine",
            "",
        );
    } else {
        say(
            chosen,
            "It can connect to programs that listen on this machine, a proxy of this project \
             included",
            CLOSE,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Answer {
        Answer {
            version: VERSION,
            id: "1001".into(),
            read: vec![],
            change: vec![],
            channel: false,
            groups: vec![],
            sudo: false,
            types_into_terminal: false,
            network: false,
            port: false,
        }
    }

    /// Each thing an account must not have is a problem on its own.
    #[test]
    fn every_way_in_is_a_problem() {
        let bad = |a: &Answer, state: State| -> Vec<Point> {
            let reach = Reach {
                owner: true,
                open: false,
                kept: true,
            };
            let all = judge(a, "1001", reach);
            all.into_iter().filter(|p| p.state == state).collect()
        };
        assert_eq!(bad(&good(), State::Problem), []);
        let cases: Vec<fn(&mut Answer)> = vec![
            |a| a.read.push("/home/jo".into()),
            |a| a.change.push("/opt".into()),
            |a| a.channel = true,
            |a| a.groups.push("docker".into()),
            |a| a.sudo = true,
            |a| a.network = true,
            |a| a.version += 1,
            |a| a.id = "1000".into(),
        ];
        for (n, change) in cases.iter().enumerate() {
            let mut a = good();
            change(&mut a);
            let bad = bad(&a, State::Problem);
            assert_eq!(bad.len(), 1, "case {n}");
            assert!(!bad[0].fix.is_empty(), "case {n}");
        }
        let mut a = good();
        let before = bad(&a, State::Warning).len();
        a.types_into_terminal = true;
        assert_eq!(bad(&a, State::Warning).len(), before + 1);
    }

    #[test]
    fn an_open_network_is_told_and_an_untried_one_too() {
        let states = |a: &Answer, owner, open| -> Vec<State> {
            let mut l = Vec::new();
            let reach = Reach {
                owner,
                open,
                kept: true,
            };
            network(a, reach, &mut l);
            l.iter().map(|p| p.state).collect()
        };
        let mut a = good();
        assert_eq!(states(&a, true, false), [State::Ok, State::Ok]);
        assert_eq!(states(&a, false, false), [State::Warning, State::Ok]);
        a.network = true;
        a.port = true;
        assert_eq!(states(&a, true, false), [State::Problem, State::Problem]);
        assert_eq!(states(&a, true, true), [State::Warning, State::Warning]);
    }

    /// Closed now, and open after the next start of the machine.
    #[test]
    fn a_network_that_does_not_stay_closed_is_told() {
        let reach = Reach {
            owner: true,
            open: false,
            kept: false,
        };
        let mut l = Vec::new();
        network(&good(), reach, &mut l);
        assert_eq!(l[0].state, State::Problem);
        assert!(l[0].what.contains("until this machine starts again"));
    }

    /// The probe itself, by an account that can do all of it: this one.
    #[test]
    fn what_can_be_done_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("bin");
        std::fs::create_dir(&sub).unwrap();
        let program = sub.join("oxytalon");
        std::fs::write(&program, "x").unwrap();
        let ask = Ask {
            version: VERSION,
            private: vec![sub.clone(), program.clone(), dir.path().join("none")],
            programs: vec![program.clone()],
            channel: String::new(),
            port: None,
        };
        let a = answer(&ask).unwrap();
        assert_eq!(a.id, crate::own_id().unwrap());
        assert_eq!(a.read, [sub.clone(), program.clone()]);
        assert!(a.change.contains(&program) && a.change.contains(&sub));
        assert!(!a.channel);
        assert_eq!(std::fs::read_dir(&sub).unwrap().count(), 1, "left a file");
        assert_eq!(std::fs::read(&program).unwrap(), b"x", "changed it");
    }

    #[test]
    fn groups_that_rule_the_machine_are_named() {
        let groups = |l: &[&str]| powerful(&l.iter().map(|g| g.to_string()).collect::<Vec<_>>());
        if cfg!(windows) {
            assert_eq!(
                groups(&["BUILTIN\\Users", "S-1-5-32-545", "S-1-5-32-544"]),
                ["Administrators"]
            );
        } else {
            assert_eq!(groups(&["oxyagent", "staff", "docker"]), ["docker"]);
        }
    }
}
