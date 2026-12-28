//! An account's network: closed by the system's own firewall, by account.
//!
//! What stays is a small range of ports of the machine itself, where
//! `oxytalon agent-run` listens for the programs it starts and passes what
//! they ask on to the project's entrance. That lets through the hosts on the
//! project's list and nothing else. Windows filters nothing that stays on the
//! machine, so there all of the machine's own ports stay open.

use std::net::{TcpStream, UdpSocket};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::time::Duration;

use oxytalon_model::Error;

use crate::plan::{Os, Step, ps};

/// Where `agent-run` listens, on 127.0.0.1. Below what systems hand out by
/// themselves, so that no other program is there by chance.
pub const RELAY_PORTS: RangeInclusive<u16> = 17100..=17115;

/// How the account's network is now, and how it is to be.
#[derive(Debug, Clone, Default)]
pub struct Network {
    /// Leave it open.
    pub open: bool,
    /// A firewall rule made here is there.
    pub limited: bool,
    /// It is the one that [`close`] would make, and in use.
    pub current: bool,
    /// Linux: the number ranges the account may give to its containers. What
    /// runs in those is not the account to the firewall.
    pub more_ids: Vec<(u64, u64)>,
    /// Linux: where `nft` is.
    pub nft: Option<PathBuf>,
    /// Linux: systemd runs, so rules can be kept over a restart.
    pub systemd: bool,
}

/// `name` as a part of a file's, a service's or a table's name.
fn plain(name: &str) -> String {
    let mut s = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() {
            s.push(char::from(b));
        } else {
            s.push_str(&format!("_{b:02x}"));
        }
    }
    s
}

/// A file of the firewall, and the service that loads it when the machine
/// starts.
pub struct Files {
    pub rules: (PathBuf, String),
    pub service: (PathBuf, String),
    /// The service's own name.
    pub label: String,
}

/// What [`close`] writes on a Unix system. `name` must be one that
/// [`check_name`] accepts.
pub fn files(os: Os, name: &str, n: &Network) -> Files {
    let id = plain(name);
    let (from, to) = (RELAY_PORTS.start(), RELAY_PORTS.end());
    if os == Os::Mac {
        let label = format!("com.oxytalon.agent.{id}");
        let rules = PathBuf::from(format!("/etc/oxytalon/agent-{id}.pf"));
        // Without state: an answer on lo0 goes out too, and would not be
        // taken for one. So a new connection is told by its first packet.
        let text = format!(
            "pass out quick on lo0 proto tcp from any to any port {from}:{to} user \"{name}\" \
             flags any no state\n\
             block return out quick proto tcp from any to any user \"{name}\" flags S/SA\n\
             pass out quick on lo0 proto tcp from any port {from}:{to} to any user \"{name}\" \
             flags any no state\n\
             block return out quick proto {{ tcp udp }} from any to any user \"{name}\"\n"
        );
        let service = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>/sbin/pfctl</string><string>-E</string><string>-a</string><string>{anchor}</string><string>-f</string><string>{rules}</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
"#,
            anchor = anchor(&id),
            rules = rules.display()
        );
        return Files {
            rules: (rules, text),
            service: (
                format!("/Library/LaunchDaemons/{label}.plist").into(),
                service,
            ),
            label,
        };
    }
    let table = format!("oxytalon_agent_{id}");
    let mut who = format!("\"{name}\"");
    for (first, count) in &n.more_ids {
        if *count > 0 {
            who.push_str(&format!(", {first}-{}", first.saturating_add(count - 1)));
        }
    }
    let rules = PathBuf::from(format!("/etc/oxytalon/agent-{id}.nft"));
    let text = format!(
        "table inet {table} {{}}\n\
         delete table inet {table}\n\
         table inet {table} {{\n\
         \tchain out {{\n\
         \t\ttype filter hook output priority filter; policy accept;\n\
         \t\tmeta skuid {{ {who} }} oifname \"lo\" tcp dport {from}-{to} accept\n\
         \t\tmeta skuid {{ {who} }} oifname \"lo\" tcp sport {from}-{to} tcp flags & (syn | ack) \
         != syn accept\n\
         \t\tmeta skuid {{ {who} }} reject with icmpx admin-prohibited\n\
         \t}}\n\
         }}\n"
    );
    let label = format!("oxytalon-agent-{id}.service");
    let nft = n.nft.clone().unwrap_or_else(|| "/usr/sbin/nft".into());
    // The first three can throw away the rules of others when they start.
    let service = format!(
        "[Unit]\n\
         Description=Closed network for the OxyTalon agent account {name}\n\
         After=nftables.service firewalld.service ufw.service\n\
         PartOf=nftables.service\n\
         Before=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         ExecStart={} -f {}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        nft.display(),
        rules.display()
    );
    Files {
        rules: (rules, text),
        service: (format!("/etc/systemd/system/{label}").into(), service),
        label,
    }
}

/// Where Apple's own rules look for more.
fn anchor(id: &str) -> String {
    format!("com.apple/oxytalon-agent-{id}")
}

/// The name of the rule on Windows.
pub(crate) fn rule_name(name: &str) -> String {
    format!("OxyTalonAgent-{}", plain(name))
}

/// The name goes into the firewall's own language.
fn check_name(name: &str) -> Result<(), Error> {
    let bad = |c: char| c.is_control() || matches!(c, '"' | '\\' | '$' | '%');
    if name.is_empty() || name.chars().any(bad) {
        return Err(Error::invalid(format!(
            "no firewall rule can be made for an account named {name:?}: take another account, or \
             leave its network open with --open-network"
        )));
    }
    Ok(())
}

fn write_file(what: &str, file: &(PathBuf, String)) -> Step {
    let script = "umask 022; mkdir -p \"$(dirname \"$2\")\" && printf %s \"$1\" > \"$2\"";
    let path = file.0.to_string_lossy();
    Step::program(what, true, &["sh", "-c", script, "sh", &file.1, &path])
}

/// Close the network of `name`, now and after each start of the machine.
pub(crate) fn close(os: Os, name: &str, n: &Network) -> Result<Vec<Step>, Error> {
    check_name(name)?;
    if os == Os::Windows {
        return Ok(vec![Step::powershell(
            format!("Close the network to {name}, except for this machine's own ports"),
            format!(
                "$sid = (New-Object Security.Principal.NTAccount {0}).Translate(\
                 [Security.Principal.SecurityIdentifier]).Value\n\
                 Remove-NetFirewallRule -Name {1} -ErrorAction SilentlyContinue\n\
                 New-NetFirewallRule -Name {1} -DisplayName {2} -Direction Outbound -Action Block \
                 -LocalUser \"D:(A;;CC;;;$sid)\" | Out-Null",
                ps(name),
                ps(&rule_name(name)),
                ps(&format!("OxyTalon agent {name}: closed network")),
            ),
        )]);
    }
    if os == Os::Linux && n.nft.is_none() {
        return Err(Error::invalid(
            "the network of the account cannot be closed: `nft` (the package nftables) is not \
             installed. Install it, or leave the network open with --open-network",
        ));
    }
    let f = files(os, name, n);
    let (rules, label) = (f.rules.0.to_string_lossy(), &f.label);
    let mut steps = vec![write_file(
        &format!("Write the firewall rule that closes the network to {name}"),
        &f.rules,
    )];
    if os == Os::Mac {
        let service = f.service.0.to_string_lossy();
        steps.push(write_file(
            "Have it loaded whenever the machine starts",
            &f.service,
        ));
        let mut old = Step::program(
            "Unload the one from before, if there is one",
            true,
            &["launchctl", "bootout", &format!("system/{label}")],
        );
        old.may_fail = true;
        if n.limited {
            steps.push(old);
        }
        steps.push(Step::program(
            "Load it now",
            true,
            &["launchctl", "bootstrap", "system", &service],
        ));
    } else if n.systemd {
        steps.push(write_file(
            "Have it loaded whenever the machine starts",
            &f.service,
        ));
        steps.push(Step::program(
            "Load it now",
            true,
            &[
                "sh",
                "-c",
                "systemctl daemon-reload && systemctl enable \"$1\" && systemctl restart \"$1\"",
                "sh",
                label,
            ],
        ));
    } else {
        let nft = n.nft.as_deref().unwrap_or("nft".as_ref()).to_string_lossy();
        steps.push(Step::program(
            "Load it now. This machine has no systemd to load it at the next start: do that \
             yourself then, or run this setup again",
            true,
            &[&nft, "-f", &rules],
        ));
    }
    Ok(steps)
}

/// Take the rule away.
pub(crate) fn lift(os: Os, name: &str, n: &Network) -> Step {
    let what = format!("Take away the firewall rule for {name}");
    if os == Os::Windows {
        return Step::powershell(
            what,
            format!(
                "Remove-NetFirewallRule -Name {} -ErrorAction SilentlyContinue",
                ps(&rule_name(name))
            ),
        );
    }
    let f = files(os, name, n);
    let (rules, service) = (f.rules.0.to_string_lossy(), f.service.0.to_string_lossy());
    let id = plain(name);
    // Each part whether or not the one before had something to do.
    let (script, inside) = if os == Os::Mac {
        (
            "launchctl bootout \"system/$1\"; pfctl -a \"$2\" -F rules; rm -f \"$3\" \"$4\"",
            anchor(&id),
        )
    } else {
        (
            "PATH=$PATH:/usr/sbin:/sbin; systemctl disable --now \"$1\"; nft delete table inet \
             \"$2\"; rm -f \"$3\" \"$4\"; systemctl daemon-reload",
            format!("oxytalon_agent_{id}"),
        )
    };
    let argv = [
        "sh", "-c", script, "sh", &f.label, &inside, &rules, &service,
    ];
    let mut step = Step::program(what, true, &argv);
    step.may_fail = true;
    step
}

/// Whether this process can send something to another machine. The addresses
/// are set aside for documentation: nobody is there.
pub fn reaches_out() -> bool {
    let sends = |from: &str, to: &str| {
        UdpSocket::bind(from)
            .is_ok_and(|s| s.send_to(b"", to).is_ok() || s.send_to(b"x", to).is_ok())
    };
    // macOS and Windows say that a packet was sent also when their firewall
    // dropped it, so there only the connections below tell.
    if cfg!(target_os = "linux")
        && (sends("0.0.0.0:0", "192.0.2.1:9") || sends("[::]:0", "[2001:db8::1]:9"))
    {
        return true;
    }
    // Refused at once by a firewall here; else nobody answers.
    ["192.0.2.1:443", "[2001:db8::1]:443"].iter().any(|to| {
        let to = to.parse().expect("an address");
        match TcpStream::connect_timeout(&to, Duration::from_millis(1500)) {
            Ok(_) => true,
            Err(e) => e.kind() == std::io::ErrorKind::TimedOut,
        }
    })
}

/// Whether this process can connect to a port of the machine itself.
pub fn reaches_port(port: u16) -> bool {
    let to = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&to, Duration::from_secs(3)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> Network {
        Network {
            nft: Some("/usr/sbin/nft".into()),
            systemd: true,
            ..Network::default()
        }
    }

    fn text(steps: &[Step]) -> String {
        let l: Vec<String> = steps.iter().map(Step::command).collect();
        l.join("\n")
    }

    #[test]
    fn the_rule_names_the_account_on_every_system() {
        for os in [Os::Linux, Os::Mac, Os::Windows] {
            let t = text(&close(os, "oxy-agent", &net()).unwrap());
            let wanted: &[&str] = match os {
                Os::Linux => &[
                    "{ \"oxy-agent\" } reject",
                    "systemctl restart",
                    "17100-17115",
                ],
                Os::Mac => &[
                    "block return out quick proto { tcp udp } from any to any user \"oxy-agent\"",
                    "launchctl bootstrap",
                ],
                Os::Windows => &["-Action Block -LocalUser", "NTAccount 'oxy-agent'"],
            };
            for w in wanted {
                assert!(t.contains(w), "{os:?}: no {w} in\n{t}");
            }
        }
    }

    /// A container of the account runs under other numbers.
    #[test]
    fn numbers_for_containers_are_closed_too() {
        let mut n = net();
        n.more_ids = vec![(165536, 65536), (7, 0)];
        let (_, t) = files(Os::Linux, "a", &n).rules;
        assert_eq!(t.matches("{ \"a\", 165536-231071 }").count(), 3, "{t}");
    }

    #[test]
    fn a_name_cannot_write_rules_of_its_own() {
        for bad in ["", "a\" accept #", "a\nb", "a\\"] {
            for os in [Os::Linux, Os::Mac, Os::Windows] {
                assert!(close(os, bad, &net()).is_err(), "{bad:?}");
            }
        }
        // Two names are never one file.
        assert_ne!(plain("a-b"), plain("a_b"));
        assert_ne!(plain("a_2db"), plain("a-b"));
    }

    #[test]
    fn without_a_firewall_nothing_is_promised() {
        let mut n = net();
        n.nft = None;
        let e = close(Os::Linux, "a", &n).unwrap_err();
        assert!(e.message.contains("--open-network"), "{}", e.message);
    }

    #[test]
    fn a_port_of_this_machine_is_found() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(reaches_port(port));
        drop(l);
        assert!(!reaches_port(port));
    }
}
