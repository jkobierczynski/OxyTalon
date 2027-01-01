//! An account's network: closed by the system's own firewall, by account.
//!
//! What stays is a small range of ports of the machine itself, where
//! `oxytalon agent-run` listens for the programs it starts and passes what
//! they ask on to the project's entrance. That lets through the hosts on the
//! project's list and nothing else.
//!
//! On Unix a program of root, the guard, loads the rules before the machine
//! has a network, looks every two seconds whether they are still there, and
//! loads them again when they are not. Where it cannot, it ends what the
//! account runs: **no rules, no agent**. When the guard itself is stopped,
//! the rules stay. Windows keeps its filters itself. `agent-run` looks too
//! ([`is_open`]), wherever setup once closed the network
//! ([`closed_by_setup`]).

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::Duration;

use oxytalon_model::Error;

use crate::plan::{Os, Step, ps, sh};

/// Where `agent-run` listens, on 127.0.0.1. Below what systems hand out by
/// themselves, so that no other program is there by chance.
pub const RELAY_PORTS: RangeInclusive<u16> = 17100..=17115;

/// What starts a Linux machine's services, and keeps them running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Init {
    Systemd,
    OpenRc,
    Runit,
    /// Scripts in `/etc/init.d`.
    SysV,
    /// None that setup knows: a container, or Linux under Windows.
    #[default]
    None,
}

/// How the account's network is now, and how it is to be.
#[derive(Debug, Clone, Default)]
pub struct Network {
    /// Leave it open.
    pub open: bool,
    /// Rules made here are there.
    pub limited: bool,
    /// They are those that [`close`] would make, and in use.
    pub current: bool,
    /// Linux: the number ranges the account may give to its containers. What
    /// runs in those is not the account to the firewall.
    pub more_ids: Vec<(u64, u64)>,
    /// Linux: where `nft` is.
    pub nft: Option<PathBuf>,
    /// Linux: what starts the guard again with the machine.
    pub init: Init,
    /// Windows: the account's copy of oxytalon, which sets the filters.
    pub program: PathBuf,
}

impl Network {
    /// Whether it is closed again after the machine starts, before the
    /// account can run anything.
    pub fn is_kept(&self, os: Os) -> bool {
        self.current && (os != Os::Linux || self.init != Init::None)
    }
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

/// The firewall's rules, the guard that keeps them loaded, and the service
/// that keeps the guard running.
pub struct Files {
    pub rules: (PathBuf, String),
    pub guard: (PathBuf, String),
    /// None where nothing would start it.
    pub service: Option<(PathBuf, String)>,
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
        let guard = (
            PathBuf::from(format!("/etc/oxytalon/agent-{id}.sh")),
            guard(
                &MAC_GUARD
                    .replace("@name@", &sh(name))
                    .replace("@anchor@", &sh(&anchor(&id)))
                    .replace("@rules@", &sh(&rules.to_string_lossy())),
            ),
        );
        let service = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>{}</string><string>watch</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>2</integer>
</dict></plist>
"#,
            guard.0.display()
        );
        return Files {
            rules: (rules, text),
            guard,
            service: Some((
                format!("/Library/LaunchDaemons/{label}.plist").into(),
                service,
            )),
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
    let nft = n.nft.clone().unwrap_or_else(|| "/usr/sbin/nft".into());
    let more: Vec<String> = (n.more_ids.iter().filter(|(_, count)| *count > 0))
        .map(|(first, count)| format!("{first}-{}", first.saturating_add(count - 1)))
        .collect();
    let guard = (
        PathBuf::from(format!("/etc/oxytalon/agent-{id}.sh")),
        guard(
            &LINUX_GUARD
                .replace("@name@", &sh(name))
                .replace("@table@", &sh(&table))
                .replace("@nft@", &sh(&nft.to_string_lossy()))
                .replace("@rules@", &sh(&rules.to_string_lossy()))
                .replace("@more@", &sh(&more.join(" "))),
        ),
    );
    let (label, service) = service(n.init, &id, &guard.0.to_string_lossy());
    Files {
        rules: (rules, text),
        guard,
        service,
        label,
    }
}

/// What both guards do. `shown` prints the rules in use, `load` loads them,
/// `end` ends what the account runs.
fn guard(system: &str) -> String {
    format!(
        r#"#!/bin/sh
# Keeps the network of an OxyTalon agent account closed. Written by
# `oxytalon accounts setup`, which writes it again.
# once: load the rules. watch: keep them loaded.
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin
LC_ALL=C
export PATH LC_ALL
want=
{system}
close() {{
    load && want=$(shown) && [ -n "$want" ]
}}
case "$1" in
once)
    close || {{ end; exit 1; }}
    ;;
watch)
    while :; do
        if [ -z "$want" ] || [ "$(shown)" != "$want" ]; then
            close || {{
                want=
                echo "cannot close the network of $name: ending what it runs" >&2
                end
            }}
        fi
        sleep 2
    done
    ;;
*)
    exit 2
    ;;
esac
"#
    )
}

const LINUX_GUARD: &str = r#"name=@name@
table=@table@
nft=@nft@
rules=@rules@
# Numbers the account may give to its containers.
more=@more@
shown() {
    "$nft" -n list table inet "$table" 2>/dev/null
}
load() {
    "$nft" -f "$rules"
}
end() {
    own=$(id -u "$name") || own=
    grep -s '^Uid:' /proc/[0-9]*/status | awk -F '[/:\t ]+' -v ids="$own $more" '
        BEGIN { n = split(ids, l, " ") }
        { for (i = 1; i <= n; i++) {
            k = split(l[i], r, "-"); last = k > 1 ? r[2] : r[1]
            if (($6 + 0 >= r[1] + 0 && $6 + 0 <= last + 0) ||
                ($7 + 0 >= r[1] + 0 && $7 + 0 <= last + 0)) { print $3; break }
        } }' | while read -r p; do kill -KILL "$p" 2>/dev/null; done
}"#;

/// The anchor counts only while the main rules name Apple's: another program
/// may have put others in their place.
const MAC_GUARD: &str = r#"name=@name@
anchor=@anchor@
rules=@rules@
shown() {
    pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' || return
    pfctl -s rules 2>/dev/null | grep -q '^anchor "com.apple/\*"' || return
    pfctl -a "$anchor" -s rules 2>/dev/null
}
load() {
    pfctl -a "$anchor" -f "$rules" 2>/dev/null || return
    pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' || pfctl -E 2>/dev/null
}
end() {
    pkill -KILL -U "$name"
}"#;

/// The service's name, and its file. `guard` is a path without anything a
/// shell reads.
fn service(init: Init, id: &str, guard: &str) -> (String, Option<(PathBuf, String)>) {
    let label = format!("oxytalon-agent-{id}");
    let (path, text) = match init {
        // Before any network, and not only once the machine is up. Loading
        // the system's own rules throws away ours, so after that.
        Init::Systemd => (
            format!("/etc/systemd/system/{label}.service"),
            format!(
                "[Unit]\n\
                 Description=Closed network for an OxyTalon agent account\n\
                 DefaultDependencies=no\n\
                 After=local-fs.target nftables.service ufw.service\n\
                 Wants=network-pre.target\n\
                 Before=network-pre.target shutdown.target\n\
                 Conflicts=shutdown.target\n\
                 StartLimitIntervalSec=0\n\
                 \n\
                 [Service]\n\
                 ExecStartPre=-/bin/sh {guard} once\n\
                 ExecStart=/bin/sh {guard} watch\n\
                 Restart=always\n\
                 RestartSec=1\n\
                 \n\
                 [Install]\n\
                 WantedBy=sysinit.target\n"
            ),
        ),
        Init::OpenRc => (
            format!("/etc/init.d/{label}"),
            format!(
                "#!/sbin/openrc-run\n\
                 description=\"Closed network for an OxyTalon agent account\"\n\
                 supervisor=supervise-daemon\n\
                 command=/bin/sh\n\
                 command_args=\"{guard} watch\"\n\
                 respawn_delay=1\n\
                 respawn_max=0\n\
                 \n\
                 depend() {{\n\
                 \tneed localmount\n\
                 \tafter nftables iptables\n\
                 \tbefore net\n\
                 }}\n\
                 \n\
                 start_pre() {{\n\
                 \t/bin/sh {guard} once || ewarn \"the rules did not load\"\n\
                 \treturn 0\n\
                 }}\n"
            ),
        ),
        Init::Runit => (
            format!("/etc/sv/{label}/run"),
            format!("#!/bin/sh\nexec 2>&1\nexec /bin/sh {guard} watch\n"),
        ),
        Init::SysV => (
            format!("/etc/init.d/{label}"),
            format!(
                "#!/bin/sh\n\
                 # chkconfig: 2345 08 92\n\
                 # description: Closed network for an OxyTalon agent account\n\
                 ### BEGIN INIT INFO\n\
                 # Provides:          {label}\n\
                 # Required-Start:    $local_fs\n\
                 # Required-Stop:\n\
                 # Should-Start:      nftables\n\
                 # X-Start-Before:    $network networking\n\
                 # Default-Start:     S\n\
                 # Default-Stop:\n\
                 # Short-Description: Closed network for an OxyTalon agent account\n\
                 ### END INIT INFO\n\
                 case \"$1\" in\n\
                 start|restart|force-reload)\n\
                 \tpkill -f \"^/bin/sh {guard} watch\"\n\
                 \t/bin/sh {guard} once\n\
                 \tsetsid /bin/sh {guard} watch </dev/null >/dev/null 2>&1 &\n\
                 \t;;\n\
                 stop)\n\
                 \tpkill -f \"^/bin/sh {guard} watch\"\n\
                 \t;;\n\
                 esac\n\
                 exit 0\n"
            ),
        ),
        Init::None => return (label, None),
    };
    (label, Some((path.into(), text)))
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

fn write_file(what: &str, file: &(PathBuf, String), mode: &str) -> Step {
    let script = "umask 022; mkdir -p \"$(dirname \"$2\")\" && printf %s \"$1\" > \"$2\" && \
                  chmod \"$3\" \"$2\"";
    let path = file.0.to_string_lossy();
    let argv = ["sh", "-c", script, "sh", &file.1, &path, mode];
    Step::program(what, true, &argv)
}

/// Loads the rules with `$1`, then starts the service `$2`, whose file is
/// `$3`.
fn start(os: Os, init: Init) -> &'static str {
    if os == Os::Mac {
        return "/bin/sh \"$1\" once || exit 1; launchctl bootout \"system/$2\" 2>/dev/null; \
                for i in 1 2 3 4 5; do launchctl bootstrap system \"$3\" && exit 0; sleep 1; done; \
                exit 1";
    }
    match init {
        // Also away from where it was hooked in before.
        Init::Systemd => {
            "/bin/sh \"$1\" once && systemctl daemon-reload && systemctl reenable \"$2\" && \
             systemctl restart \"$2\""
        }
        Init::OpenRc => {
            "/bin/sh \"$1\" once && rc-update add \"$2\" boot && rc-service \"$2\" restart"
        }
        Init::Runit => {
            "/bin/sh \"$1\" once || exit 1; for d in /var/service /etc/service \
             /run/runit/service; do if [ -d \"$d\" ]; then ln -sfn \"/etc/sv/$2\" \"$d/$2\" && { \
             sv restart \"$d/$2\" >/dev/null 2>&1; exit 0; }; fi; done; exit 1"
        }
        Init::SysV => {
            "/bin/sh \"$1\" once && { if command -v update-rc.d >/dev/null; then update-rc.d \
             \"$2\" defaults; else chkconfig --add \"$2\"; fi; } && \"$3\" start"
        }
        Init::None => {
            "pkill -f \"^/bin/sh $1 watch\"; /bin/sh \"$1\" once && { setsid /bin/sh \"$1\" \
             watch </dev/null >/dev/null 2>&1 & }"
        }
    }
}

/// Close the network of `name`, now and after each start of the machine.
pub(crate) fn close(os: Os, name: &str, n: &Network) -> Result<Vec<Step>, Error> {
    check_name(name)?;
    if os == Os::Windows {
        return Ok(vec![Step::powershell(
            format!("Close the network to {name}, this machine's own ports included"),
            format!(
                "$said = & {3} agent-network close {0}\n\
                 if ($LASTEXITCODE -ne 0) {{ throw \"the network could not be closed: $said\" }}\n\
                 $sid = (New-Object Security.Principal.NTAccount {0}).Translate(\
                 [Security.Principal.SecurityIdentifier]).Value\n\
                 Remove-NetFirewallRule -Name {1} -ErrorAction SilentlyContinue\n\
                 New-NetFirewallRule -Name {1} -DisplayName {2} -Direction Outbound -Action Block \
                 -LocalUser \"D:(A;;CC;;;$sid)\" | Out-Null",
                ps(name),
                ps(&rule_name(name)),
                ps(&format!("OxyTalon agent {name}: closed network")),
                ps(&n.program.to_string_lossy()),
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
    let mut steps = vec![
        write_file(
            &format!("Write the firewall rule that closes the network to {name}"),
            &f.rules,
            "644",
        ),
        write_file(
            "Write the script that keeps that rule loaded, and ends what the account runs when it \
             cannot",
            &f.guard,
            "644",
        ),
    ];
    let guard = f.guard.0.to_string_lossy();
    let mut service = String::new();
    let what = if let Some(file) = &f.service {
        steps.push(write_file(
            "Have it run from the start of the machine on",
            file,
            // Some are run as they are.
            if os == Os::Linux && n.init != Init::Systemd {
                "755"
            } else {
                "644"
            },
        ));
        service = file.0.to_string_lossy().into_owned();
        "Load it now"
    } else {
        "Load it now. This machine has no service manager that setup knows, so nothing closes the \
         network again after a restart: run this setup again then, before any agent"
    };
    let argv = [
        "sh",
        "-c",
        start(os, n.init),
        "sh",
        &guard,
        &f.label,
        &service,
    ];
    steps.push(Step::program(what, true, &argv));
    Ok(steps)
}

/// Take the rule away.
pub(crate) fn lift(os: Os, name: &str, n: &Network) -> Step {
    let what = format!("Take away the firewall rule for {name}");
    if os == Os::Windows {
        return Step::powershell(
            what,
            // By the number in the marker, as the account may be gone. What
            // an older version closed has none.
            format!(
                "if (Test-Path -LiteralPath {2}) {{\n\
                 $said = & {1} agent-network open {3}\n\
                 if ($LASTEXITCODE -ne 0) {{ throw \"the network is still closed: $said\" }}\n\
                 }}\n\
                 Remove-NetFirewallRule -Name {0} -ErrorAction SilentlyContinue",
                ps(&rule_name(name)),
                ps(&n.program.to_string_lossy()),
                ps(&marker(&n.program, name).to_string_lossy()),
                ps(name),
            ),
        );
    }
    let f = files(os, name, n);
    let id = plain(name);
    // Each part whether or not the one before had something to do. The guard
    // goes first: it would load the rules again.
    let (script, inside) = if os == Os::Mac {
        (
            "launchctl bootout \"system/$1\"; pfctl -a \"$2\" -F rules; shift 2; rm -f \"$@\"",
            anchor(&id),
        )
    } else {
        (
            "PATH=$PATH:/usr/sbin:/sbin; if [ -d /run/systemd/system ]; then systemctl disable \
             --now \"$1.service\"; fi; if command -v rc-update >/dev/null; then rc-service \"$1\" \
             stop; rc-update del \"$1\" boot; fi; for d in /var/service /etc/service \
             /run/runit/service; do if [ -L \"$d/$1\" ]; then sv down \"$d/$1\"; rm -f \"$d/$1\"; \
             fi; done; pkill -f \"^/bin/sh $3 watch\"; nft delete table inet \"$2\"; rm -rf \
             \"/etc/sv/$1\"; rm -f \"$3\" \"$4\" \"/etc/init.d/$1\" \
             \"/etc/systemd/system/$1.service\"; if command -v update-rc.d >/dev/null; then \
             update-rc.d \"$1\" remove; fi; if [ -d /run/systemd/system ]; then systemctl \
             daemon-reload; fi",
            format!("oxytalon_agent_{id}"),
        )
    };
    let (rules, guard) = (f.rules.0.to_string_lossy(), f.guard.0.to_string_lossy());
    let service = (f.service.as_ref()).map_or_else(String::new, |s| s.0.display().to_string());
    let mut argv = vec!["sh", "-c", script, "sh", &f.label, &inside, &guard, &rules];
    if os == Os::Mac {
        argv.push(&service);
    }
    let mut step = Step::program(what, true, &argv);
    step.may_fail = true;
    step
}

/// Windows: says that the network of `name` was closed, and the number of the
/// account it was closed to. Beside the account's copy of oxytalon, where
/// only an administrator writes.
fn marker(program: &Path, name: &str) -> PathBuf {
    program.with_file_name(format!("agent-{}.closed", plain(name)))
}

/// Close the network of `name` with filters, or open it again: what setup
/// has done with administrator rights, by the account's copy of oxytalon.
#[cfg(windows)]
pub fn set_filters(close: bool, name: &str) -> Result<(), Error> {
    check_name(name)?;
    let marker = marker(&crate::run::copy_path(), name);
    let failed =
        |e: std::io::Error| Error::internal(format!("the filters for {name}'s network: {e}"));
    let before = std::fs::read_to_string(&marker).ok();
    if close {
        let (sid, _) = crate::lookup(name)?;
        // An account of that name that is gone.
        if let Some(old) = before.filter(|old| *old != sid) {
            oxytalon_winsec::open_network(&old).map_err(failed)?;
        }
        // First the word that it is to be closed.
        std::fs::write(&marker, &sid).map_err(failed)?;
        return oxytalon_winsec::close_network(&sid, &RELAY_PORTS).map_err(failed);
    }
    if let Some(sid) = before {
        oxytalon_winsec::open_network(&sid).map_err(failed)?;
        std::fs::remove_file(&marker).map_err(failed)?;
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn is_marked(program: &Path, name: &str) -> bool {
    marker(program, name).exists()
}

/// Whether setup closed the network of the account this process runs as,
/// whatever became of that since.
#[cfg(windows)]
pub fn closed_by_setup() -> bool {
    let (Ok(me), Some(dir)) = (
        crate::own_id(),
        crate::run::copy_path().parent().map(Path::to_path_buf),
    ) else {
        return false;
    };
    let Ok(files) = std::fs::read_dir(dir) else {
        return false;
    };
    files.flatten().any(|f| {
        f.path().extension().is_some_and(|e| e == "closed")
            && std::fs::read_to_string(f.path()).is_ok_and(|t| t == me)
    })
}

/// Whether setup closed the network of the account this process runs as,
/// whatever became of that since.
#[cfg(unix)]
pub fn closed_by_setup() -> bool {
    let name = std::process::Command::new("id").arg("-un").output();
    let Ok(name) = name else { return false };
    let name = String::from_utf8_lossy(&name.stdout);
    let f = files(Os::here(), name.trim_end(), &Network::default());
    f.rules.0.exists()
}

/// Whether this process can connect to a port of its own on this machine,
/// which a closed network does not let it. It needs nobody else to tell.
pub fn is_open() -> bool {
    let Ok(l) = TcpListener::bind("127.0.0.1:0") else {
        return false;
    };
    l.local_addr()
        .is_ok_and(|to| TcpStream::connect_timeout(&to, Duration::from_secs(3)).is_ok())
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
            init: Init::Systemd,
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
                Os::Windows => &[
                    "agent-network close 'oxy-agent'",
                    "-Action Block -LocalUser",
                    "NTAccount 'oxy-agent'",
                ],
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

    /// Something loads the rules with the machine and watches them, wherever
    /// setup knows how; where it does not, it says so.
    #[test]
    fn the_guard_runs_from_the_start_of_the_machine() {
        let all = [
            (Init::Systemd, "WantedBy=sysinit.target"),
            (Init::OpenRc, "before net"),
            (Init::Runit, "exec /bin/sh /etc/oxytalon/agent-a.sh watch"),
            (Init::SysV, "X-Start-Before:    $network"),
        ];
        for (init, wanted) in all {
            let n = Network { init, ..net() };
            let f = files(Os::Linux, "a", &n);
            let (_, text) = f.service.unwrap();
            assert!(text.contains(wanted), "{init:?}: {text}");
            assert!(text.contains("agent-a.sh watch"), "{init:?}: {text}");
            assert_eq!(close(Os::Linux, "a", &n).unwrap().len(), 4);
        }
        let n = Network {
            init: Init::None,
            current: true,
            ..net()
        };
        let steps = close(Os::Linux, "a", &n).unwrap();
        assert!(steps[2].what.contains("after a restart"), "{steps:?}");
        assert!(!n.is_kept(Os::Linux) && n.is_kept(Os::Mac));
    }

    /// The guard as it is written, with a firewall of our own in the place of
    /// the system's.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_guard_loads_what_is_gone_and_says_when_it_cannot() {
        use std::process::{Command, Stdio};
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n);
        // `-f` loads, if it may, and everything else lists.
        let fake = format!(
            "#!/bin/sh\ncd {} || exit 1\nif [ \"$1\" = -f ]; then [ -e broken ] && exit 1; \
             echo x >> loads; echo rules > table; else cat table; fi\n",
            sh(&dir.path().to_string_lossy())
        );
        std::fs::write(at("nft"), fake).unwrap();
        let done = Command::new("chmod").arg("755").arg(at("nft")).status();
        assert!(done.unwrap().success());
        let n = Network {
            nft: Some(at("nft")),
            ..net()
        };
        // Nobody has this name, so there is nothing to end.
        let (_, text) = files(Os::Linux, "no such `account`", &n).guard;
        std::fs::write(at("guard.sh"), text).unwrap();
        let guard = |how: &str| {
            let mut c = Command::new("/bin/sh");
            c.arg(at("guard.sh")).arg(how).stderr(Stdio::null());
            c
        };
        std::fs::write(at("broken"), "").unwrap();
        assert!(!guard("once").status().unwrap().success());
        std::fs::remove_file(at("broken")).unwrap();
        assert!(guard("once").status().unwrap().success());

        let mut watch = guard("watch").spawn().unwrap();
        let wait = |what: &dyn Fn() -> bool| {
            (0..200).any(|_| {
                std::thread::sleep(Duration::from_millis(50));
                what()
            })
        };
        let loads = || {
            std::fs::read_to_string(at("loads"))
                .unwrap()
                .lines()
                .count()
        };
        let loaded = wait(&|| loads() == 2);
        // Gone, and changed.
        std::fs::remove_file(at("table")).unwrap();
        let again = wait(&|| loads() == 3);
        std::fs::write(at("table"), "other").unwrap();
        let third = wait(&|| loads() == 4);
        watch.kill().unwrap();
        watch.wait().unwrap();
        assert!(loaded && again && third, "{loaded} {again} {third}");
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
        // A program that another test starts at this moment holds it as well
        // until it runs.
        let gone = || {
            std::thread::sleep(Duration::from_millis(50));
            !reaches_port(port)
        };
        assert!((0..40).any(|_| gone()));
    }
}
