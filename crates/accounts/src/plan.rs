//! What to change on a machine, as commands a person can read first.

use std::path::{Path, PathBuf};

use oxytalon_model::Error;

use crate::MARK;
use crate::network::{self, Network};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Mac,
    Windows,
}

impl Os {
    pub fn here() -> Self {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::Mac
        } else {
            Os::Linux
        }
    }
}

/// How a step is done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Do {
    /// A program and its arguments (Unix).
    Program(Vec<String>),
    /// PowerShell statements (Windows). `$password` is the new account's.
    PowerShell(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub what: String,
    /// Needs administrator rights; the others are done as the caller.
    pub admin: bool,
    /// Nothing is wrong when there was nothing to do.
    pub may_fail: bool,
    pub run: Do,
}

/// Stands in a shown command for a password made up on the spot.
pub const RANDOM: &str = "<random>";

impl Step {
    pub(crate) fn program(what: impl Into<String>, admin: bool, argv: &[&str]) -> Self {
        Step {
            what: what.into(),
            admin,
            may_fail: false,
            run: Do::Program(argv.iter().map(|a| a.to_string()).collect()),
        }
    }

    pub(crate) fn powershell(what: impl Into<String>, script: String) -> Self {
        Step {
            what: what.into(),
            admin: true,
            may_fail: false,
            run: Do::PowerShell(script),
        }
    }

    /// The command as a person would type it.
    pub fn command(&self) -> String {
        match &self.run {
            Do::PowerShell(s) => s.clone(),
            Do::Program(argv) => {
                let mut words: Vec<String> = argv.iter().map(|a| sh(a)).collect();
                if self.admin {
                    words.insert(0, "sudo".into());
                }
                words.join(" ")
            }
        }
    }
}

/// One word for a Unix shell.
pub(crate) fn sh(word: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_./=:,+@%".contains(&b);
    if !word.is_empty() && word.bytes().all(plain) {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// A PowerShell string. It takes the typographic quotes for quotes too.
pub(crate) fn ps(text: &str) -> String {
    let mut s = String::from("'");
    for c in text.chars() {
        if matches!(c, '\'' | '\u{2018}'..='\u{201b}') {
            s.push(c);
        }
        s.push(c);
    }
    s.push('\'');
    s
}

/// A name that a new account can have on every system.
pub fn check_new_name(name: &str) -> Result<(), Error> {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-');
    if name.len() > 20
        || !name.starts_with(|c: char| c.is_ascii_lowercase())
        || !name.bytes().all(ok)
    {
        return Err(Error::invalid(format!(
            "{name:?} cannot be the name of a new account: give 1 to 20 of a-z 0-9 _ -, a letter \
             first"
        )));
    }
    Ok(())
}

/// Where the agent's copy of `oxytalon` goes: a place every account can run
/// it from and only an administrator can change.
pub fn program_path(os: Os, program_files: Option<&Path>) -> PathBuf {
    match os {
        Os::Linux | Os::Mac => "/usr/local/lib/oxytalon-agent/oxytalon".into(),
        Os::Windows => program_files
            .unwrap_or(Path::new(r"C:\Program Files"))
            .join("OxyTalon Agent")
            .join("oxytalon.exe"),
    }
}

/// How the machine is now.
#[derive(Debug, Clone, Default)]
pub struct Machine {
    pub exists: bool,
    /// The running program.
    pub program: PathBuf,
    /// Its copy for the agent.
    pub copy: PathBuf,
    /// The copy is there and the same.
    pub copied: bool,
    /// The caller's home directory, when other accounts can look into it.
    pub open_home: Option<PathBuf>,
    pub network: Network,
}

/// What is missing for `name` to be an account an agent can use. Empty when
/// nothing is.
pub fn setup(os: Os, name: &str, m: &Machine) -> Result<Vec<Step>, Error> {
    let mut steps = Vec::new();
    let text = |p: &Path| {
        p.to_str()
            .map(str::to_string)
            .ok_or_else(|| Error::invalid(format!("the path {} is no readable text", p.display())))
    };
    if !m.exists {
        check_new_name(name)?;
        let what = format!("Make the account {name}, an ordinary one without administrator rights");
        match os {
            // Without a password: nobody can log in as it.
            Os::Linux => steps.push(Step::program(
                what,
                true,
                &[
                    "useradd",
                    // No numbers for containers: what runs under those is
                    // another account to the system.
                    "-K",
                    "SUB_UID_COUNT=0",
                    "-K",
                    "SUB_GID_COUNT=0",
                    "--create-home",
                    // Not in a group that the owner is in too.
                    "--user-group",
                    "--comment",
                    MARK,
                    name,
                ],
            )),
            Os::Mac => {
                steps.push(Step::program(
                    format!("{what}, with a password nobody knows"),
                    true,
                    &[
                        "sysadminctl",
                        "-addUser",
                        name,
                        "-fullName",
                        MARK,
                        "-password",
                        RANDOM,
                    ],
                ));
            }
            Os::Windows => steps.push(Step::powershell(
                format!("{what}, with a password you choose"),
                format!(
                    "New-LocalUser -Name {0} -Description {1} -Password $password | Out-Null\n\
                     Add-LocalGroupMember -SID S-1-5-32-545 -Member {0}",
                    ps(name),
                    ps(MARK)
                ),
            )),
        }
    }
    if !m.copied {
        let (from, to) = (text(&m.program)?, text(&m.copy)?);
        let dir = text(m.copy.parent().unwrap_or(&m.copy))?;
        let what = "Put a copy of this oxytalon where the account can run it and not change it";
        match os {
            Os::Linux | Os::Mac => {
                steps.push(Step::program(
                    "Make a directory for its copy of oxytalon",
                    true,
                    &["install", "-d", "-o", "root", "-m", "755", &dir],
                ));
                steps.push(Step::program(
                    what,
                    true,
                    &["install", "-o", "root", "-m", "755", &from, &to],
                ));
            }
            Os::Windows => steps.push(Step::powershell(
                what,
                format!(
                    "New-Item -ItemType Directory -Force -Path {} | Out-Null\n\
                     Copy-Item -Force -LiteralPath {} -Destination {}",
                    ps(&dir),
                    ps(&from),
                    ps(&to)
                ),
            )),
        }
    }
    if m.network.open {
        if m.network.limited {
            steps.push(network::lift(os, name, &m.network));
        }
    } else if !m.network.current {
        steps.extend(network::close(os, name, &m.network)?);
    }
    if let (Some(home), Os::Linux | Os::Mac) = (&m.open_home, os) {
        // Every ordinary account of a Mac is in the group of the home
        // directories.
        let mode = if os == Os::Mac { "go-rwx" } else { "o-rwx" };
        steps.push(Step::program(
            "Close your home directory to other accounts (what is served or shared from it as another \
             account stops working)",
            false,
            &["chmod", mode, &text(home)?],
        ));
    }
    Ok(steps)
}

/// Take the account `name` away: what it runs, the account, and then the rule
/// that closed its network. Its home directory stays.
pub fn delete(os: Os, name: &str, n: &Network) -> Vec<Step> {
    let what = format!("Remove the account {name}; its home directory stays");
    let end = format!("End what {name} still runs");
    let mut steps = match os {
        Os::Linux | Os::Mac => {
            let mut stop = Step::program(end, true, &["pkill", "-KILL", "-U", name]);
            stop.may_fail = true;
            let remove: &[&str] = if os == Os::Mac {
                &["sysadminctl", "-deleteUser", name, "-keepHome"]
            } else {
                &["userdel", name]
            };
            vec![stop, Step::program(what, true, remove)]
        }
        Os::Windows => vec![
            Step::powershell(
                end,
                format!(
                    "Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object {{ \
                     $_.UserName -eq ($env:COMPUTERNAME + '\\' + {}) }} | Stop-Process -Force \
                     -ErrorAction SilentlyContinue",
                    ps(name)
                ),
            ),
            Step::powershell(what, format!("Remove-LocalUser -Name {}", ps(name))),
        ],
    };
    if n.limited {
        steps.push(network::lift(os, name, n));
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Machine {
        Machine {
            exists: false,
            program: "/home/jo/it's/oxytalon".into(),
            copy: program_path(Os::Linux, None),
            copied: false,
            open_home: Some("/home/jo".into()),
            network: Network {
                nft: Some("/usr/sbin/nft".into()),
                ..Network::default()
            },
        }
    }

    fn commands(os: Os, m: &Machine) -> String {
        let steps = setup(os, "oxyagent", m).unwrap();
        let l: Vec<String> = steps.iter().map(Step::command).collect();
        l.join("\n")
    }

    #[test]
    fn a_plan_says_what_it_does_on_every_system() {
        let linux = commands(Os::Linux, &fresh());
        assert!(
            linux.contains("--create-home --user-group --comment 'OxyTalon agent' oxyagent"),
            "{linux}"
        );
        assert!(linux.contains(r"'/home/jo/it'\''s/oxytalon'"), "{linux}");
        // The home directory is the caller's own to change.
        assert!(linux.ends_with("\nchmod o-rwx /home/jo"), "{linux}");
        let mac = commands(Os::Mac, &fresh());
        assert!(
            mac.contains("sysadminctl -addUser oxyagent") && !mac.contains("-admin"),
            "{mac}"
        );
        assert!(mac.contains("chmod go-rwx"), "{mac}");
        let windows = commands(Os::Windows, &fresh());
        assert!(windows.contains("S-1-5-32-545"), "{windows}");
        assert!(windows.contains("'/home/jo/it''s/oxytalon'"), "{windows}");
        assert!(!windows.contains("chmod"), "{windows}");
    }

    #[test]
    fn what_is_done_is_not_done_again() {
        let m = Machine {
            exists: true,
            copied: true,
            open_home: None,
            network: Network {
                current: true,
                ..Network::default()
            },
            ..fresh()
        };
        for os in [Os::Linux, Os::Mac, Os::Windows] {
            assert_eq!(setup(os, "Some One", &m).unwrap(), []);
        }
    }

    #[test]
    fn the_network_is_closed_unless_it_is_to_stay_open() {
        for os in [Os::Linux, Os::Mac, Os::Windows] {
            let mut m = fresh();
            m.network.init = crate::network::Init::Systemd;
            let rules = |m: &Machine| {
                let l = setup(os, "oxyagent", m).unwrap();
                l.iter().filter(|s| s.what.contains("network")).count()
            };
            assert_eq!(rules(&m), 1, "{os:?}");
            m.network.open = true;
            assert_eq!(rules(&m), 0, "{os:?}");
            // One that was closed before is opened.
            m.network.limited = true;
            assert!(commands(os, &m).contains(match os {
                Os::Linux => "nft delete table",
                Os::Mac => "-F rules",
                Os::Windows => "Remove-NetFirewallRule",
            }));
        }
    }

    #[test]
    fn a_new_name_is_one_word_everywhere() {
        for bad in [
            "",
            "-x",
            "1a",
            "a b",
            "A",
            "a;b",
            "a'b",
            "abcdefghijklmnopqrstu",
        ] {
            assert!(check_new_name(bad).is_err(), "{bad}");
            assert!(setup(Os::Linux, bad, &fresh()).is_err(), "{bad}");
        }
        check_new_name(crate::DEFAULT_ACCOUNT).unwrap();
    }

    #[test]
    fn powershell_takes_a_text_as_it_is() {
        assert_eq!(ps("a'b$c"), "'a''b$c'");
        assert_eq!(ps("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
    }

    #[test]
    fn removing_ends_its_programs_first_and_keeps_its_files() {
        for os in [Os::Linux, Os::Mac, Os::Windows] {
            let mut n = Network::default();
            assert_eq!(delete(os, "oxyagent", &n).len(), 2);
            n.limited = true;
            let steps = delete(os, "oxyagent", &n);
            // The account goes before what holds it.
            assert_eq!(steps.len(), 3);
            assert!(steps[2].what.contains("firewall"));
            let all: String = steps.iter().map(Step::command).collect();
            assert!(
                !all.contains("userdel -r") && !all.contains("--remove"),
                "{all}"
            );
        }
    }
}
