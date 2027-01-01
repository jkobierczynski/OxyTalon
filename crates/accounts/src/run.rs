//! Carrying a plan out, and starting a program as another account.
//!
//! Unix asks for administrator rights with `sudo`, which talks to the
//! person's terminal itself. Windows does all of a plan in one PowerShell:
//! in this process's own when it has the rights, else in a window that
//! Windows asks the person about first.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use oxytalon_model::Error;

use crate::network::{self, Network};
use crate::plan::{self, Machine, Os, Step};
use crate::probe::home;

/// Where the account's copy of `oxytalon` is on this machine.
pub fn copy_path() -> PathBuf {
    let files = std::env::var_os("ProgramFiles").map(PathBuf::from);
    plan::program_path(Os::here(), files.as_deref())
}

/// How the machine is for an account `name`. Refuses the caller's own
/// account and one that can do everything already.
pub fn look(name: &str) -> Result<Machine, Error> {
    let exists = match crate::lookup(name) {
        Ok((id, _)) if id == crate::own_id()? || id == crate::ADMIN_ID => {
            return Err(Error::invalid(format!(
                "{name} is no account for an agent: it can do everything that you can"
            )));
        }
        Ok(_) => true,
        Err(e) if e.code == oxytalon_model::ErrorCode::NotFound => false,
        Err(e) => return Err(e),
    };
    let program = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| Error::internal(format!("own program: {e}")))?;
    let copy = copy_path();
    Ok(Machine {
        exists,
        copied: same_file(&program, &copy),
        program: plain(program),
        copy,
        open_home: open_home(),
        network: look_network(name),
    })
}

/// How the network of `name` is now.
pub fn look_network(name: &str) -> Network {
    sys::look_network(name)
}

/// Without the `\\?\` that Windows puts before a full path.
fn plain(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(s) if !s.starts_with("UNC") => s.into(),
        _ => p,
    }
}

fn same_file(program: &std::path::Path, copy: &std::path::Path) -> bool {
    let (Ok(a), Ok(b)) = (std::fs::metadata(program), std::fs::metadata(copy)) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if b.uid() != 0 {
            return false;
        }
    }
    a.len() == b.len()
        && matches!((std::fs::read(program), std::fs::read(copy)), (Ok(a), Ok(b)) if a == b)
}

/// The caller's home directory, when other accounts can look into it.
fn open_home() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let home = home()?;
        let others = if cfg!(target_os = "macos") {
            0o077
        } else {
            0o007
        };
        (std::fs::metadata(&home).ok()?.mode() & others != 0).then_some(home)
    }
    // Windows closes them.
    #[cfg(windows)]
    {
        let _ = home;
        None
    }
}

/// Whether this process has administrator rights.
pub fn is_admin() -> bool {
    if cfg!(windows) {
        // The integrity levels of an elevated process and of the system.
        let elevated = |g: &String| g == "S-1-16-12288" || g == "S-1-16-16384";
        crate::probe::groups().iter().any(elevated)
    } else {
        crate::own_id().is_ok_and(|id| id == crate::ADMIN_ID)
    }
}

/// Whether [`apply`] needs the new account's password from the caller.
pub fn needs_password(steps: &[Step]) -> bool {
    let sets = |s: &Step| matches!(&s.run, plan::Do::PowerShell(p) if p.contains("$password"));
    steps.iter().any(sets) && is_admin()
}

/// Whether [`as_account`] needs the account's password.
pub const PASSWORD_TO_RUN: bool = cfg!(windows);

/// What a program that ran as the account did.
pub struct Ran {
    pub code: i32,
    pub out: String,
    pub err: String,
}

#[cfg(unix)]
mod sys {
    use std::io::{Read, Write};

    use super::*;
    use crate::network::Init;
    use crate::plan::Do;

    /// Do the steps in order, up to the first that fails.
    pub fn apply(steps: &[Step], _password: Option<&str>) -> Result<(), Error> {
        for step in steps {
            let Do::Program(argv) = &step.run else {
                return Err(Error::internal("not a step for this system"));
            };
            let mut argv = argv.clone();
            for a in argv.iter_mut().filter(|a| *a == plan::RANDOM) {
                *a = random()?;
            }
            if step.admin && !is_admin() {
                argv.insert(0, "sudo".into());
            }
            let status = Command::new(&argv[0])
                .args(&argv[1..])
                .current_dir("/")
                .stdin(Stdio::null())
                // Ours is for the reply.
                .stdout(std::io::stderr())
                .status()
                .map_err(|e| Error::internal(format!("{}: {e}", argv[0])))?;
            if step.may_fail {
                // Programs that were told to end take a moment.
                std::thread::sleep(std::time::Duration::from_secs(1));
            } else if !status.success() {
                return Err(Error::internal(format!(
                    "{} failed ({status}): {}",
                    argv[usize::from(argv[0] == "sudo")],
                    step.what
                )));
            }
        }
        Ok(())
    }

    pub fn look_network(name: &str) -> Network {
        let mut n = Network::default();
        let mac = cfg!(target_os = "macos");
        if !mac {
            n.init = init();
            n.nft = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.exists());
            let id = crate::lookup(name).map(|(id, _)| id).unwrap_or_default();
            for l in std::fs::read_to_string("/etc/subuid")
                .unwrap_or_default()
                .lines()
            {
                let f: Vec<&str> = l.split(':').collect();
                if let [who, first, count] = f[..]
                    && (who == name || who == id)
                    && let (Ok(first), Ok(count)) = (first.parse(), count.parse())
                {
                    n.more_ids.push((first, count));
                }
            }
        }
        let f = network::files(Os::here(), name, &n);
        // By its command line: for those that no service manager answers for.
        let guard = f.guard.0.to_string_lossy().into_owned();
        let watched = || {
            let all = std::fs::read_dir("/proc").into_iter().flatten().flatten();
            let wanted = format!("/bin/sh\0{guard}\0watch\0").into_bytes();
            let mut lines = all.filter_map(|p| std::fs::read(p.path().join("cmdline")).ok());
            lines.any(|l| l == wanted)
        };
        let same = |(path, text): &(PathBuf, String)| {
            std::fs::read_to_string(path).is_ok_and(|t| t == *text)
        };
        n.limited = f.rules.0.exists();
        // Whether it is in use is for administrators to see, but anybody can
        // ask for the service that loaded it.
        let loaded = || {
            if !mac && n.init != Init::Systemd {
                return watched();
            }
            let mut c = if mac {
                let mut c = Command::new("launchctl");
                c.args(["print", &format!("system/{}", f.label)]);
                c
            } else {
                let mut c = Command::new("systemctl");
                c.args(["is-active", "--quiet", &f.label]);
                c
            };
            c.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        n.current =
            same(&f.rules) && same(&f.guard) && f.service.as_ref().is_none_or(same) && loaded();
        n
    }

    /// What started this Linux machine.
    fn init() -> Init {
        let there = |p: &str| std::path::Path::new(p).exists();
        if there("/run/systemd/system") {
            return Init::Systemd;
        }
        if there("/run/openrc") && there("/sbin/openrc-run") {
            return Init::OpenRc;
        }
        let first = std::fs::read_to_string("/proc/1/comm").unwrap_or_default();
        let hooks = [
            "/usr/sbin/update-rc.d",
            "/sbin/chkconfig",
            "/usr/sbin/chkconfig",
        ];
        match first.trim() {
            "runit" => Init::Runit,
            "init" if there("/etc/inittab") && hooks.into_iter().any(there) => Init::SysV,
            _ => Init::None,
        }
    }

    fn random() -> Result<String, Error> {
        let mut b = [0u8; 24];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut b))
            .map_err(|e| Error::internal(format!("/dev/urandom: {e}")))?;
        // Some rules for passwords want each kind of character.
        let hex: String = b.iter().map(|b| format!("{b:02x}")).collect();
        Ok(format!("Aa1-{hex}"))
    }

    /// Run a program as the account `name`, with `input`, until it ends.
    /// With `answered` its input is closed only after it said a line: a
    /// server stops what it is doing when its input ends.
    pub fn as_account(
        name: &str,
        _password: Option<&str>,
        program: &std::path::Path,
        args: &[&str],
        input: &str,
        answered: bool,
    ) -> Result<Ran, Error> {
        let fail = |e: std::io::Error| Error::internal(format!("sudo: {e}"));
        let mut child = Command::new("sudo")
            .args(["-H", "-u", name, "--"])
            .arg(program)
            .args(args)
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(fail)?;
        let mut first = Vec::new();
        if let Some(mut stdin) = child.stdin.take() {
            // It may have ended before it read it; its code says so.
            let _ = stdin.write_all(input.as_bytes());
            if answered && let Some(out) = child.stdout.as_mut() {
                // A byte at a time, so that what follows is left for below.
                let mut b = [0u8];
                while first.last() != Some(&b'\n') && out.read(&mut b).map_err(fail)? == 1 {
                    first.push(b[0]);
                }
            }
        }
        let out = child.wait_with_output().map_err(fail)?;
        first.extend_from_slice(&out.stdout);
        Ok(Ran {
            code: out.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&first).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    /// The description of an account.
    pub fn description(name: &str) -> Result<String, Error> {
        let mut c = if cfg!(target_os = "macos") {
            let mut c = Command::new("id");
            c.args(["-F", name]);
            c
        } else {
            let mut c = Command::new("getent");
            c.args(["passwd", name]);
            c
        };
        let out = c
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Error::internal(format!("description of {name}: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if cfg!(target_os = "macos") {
            return Ok(text);
        }
        let comment = text.split(':').nth(4).unwrap_or_default();
        Ok(comment.split(',').next().unwrap_or_default().to_string())
    }
}

#[cfg(windows)]
mod sys {
    use std::io::Write;
    use std::os::windows::process::CommandExt;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::*;
    use crate::plan::{Do, ps};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// UTF-16 in Base64: no character of it means something to PowerShell or
    /// to a code page.
    fn encoded(text: &str) -> String {
        let b: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        STANDARD.encode(b)
    }

    /// Windows PowerShell running `script`, with `lines` as its input.
    fn powershell(script: &str, input: &str) -> Result<Ran, Error> {
        let fail = |e: std::io::Error| Error::internal(format!("powershell: {e}"));
        let script = format!("$ProgressPreference = 'SilentlyContinue'\n{script}");
        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-OutputFormat", "Text"])
            .args(["-ExecutionPolicy", "Bypass", "-EncodedCommand"])
            .arg(encoded(&script))
            // PowerShell 7's, if it started us: its modules do not load here.
            .env_remove("PSModulePath")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(fail)?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input.as_bytes());
        }
        let out = child.wait_with_output().map_err(fail)?;
        Ok(Ran {
            code: out.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&out.stdout).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    /// Reads a line of our input as text.
    const LINE: &str = "function Line { [Text.Encoding]::Unicode.GetString(\
                        [Convert]::FromBase64String([Console]::In.ReadLine())) }\n\
                        function Secret($t) { $s = New-Object Security.SecureString; \
                        foreach ($c in $t.ToCharArray()) { $s.AppendChar($c) }; $s }\n";

    pub fn apply(steps: &[Step], password: Option<&str>) -> Result<(), Error> {
        let mut body = String::new();
        for step in steps {
            let Do::PowerShell(s) = &step.run else {
                return Err(Error::internal("not a step for this system"));
            };
            body.push_str(s);
            body.push('\n');
        }
        if body.is_empty() {
            return Ok(());
        }
        let ran = if is_admin() {
            let script = format!(
                "{LINE}$password = Secret (Line)\n$ErrorActionPreference = 'Stop'\n\
                 try {{\n{body}}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"
            );
            let line = format!("{}\n", encoded(password.unwrap_or_default()));
            powershell(&script, &line)?
        } else {
            let ask = if body.contains("$password") {
                "$password = Read-Host -AsSecureString 'Password for the new account'\n"
            } else {
                ""
            };
            // Its window closes with it, so it waits for the error to be read.
            let elevated = format!(
                "$ErrorActionPreference = 'Stop'\ntry {{\n{ask}{body}}} catch {{ \
                 Write-Host $_.Exception.Message; [void](Read-Host 'Press Enter'); exit 1 }}"
            );
            let script = format!(
                "$ErrorActionPreference = 'Stop'\ntry {{ $p = Start-Process powershell.exe -Verb \
                 RunAs -Wait -PassThru -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass',\
                 '-EncodedCommand',{} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); \
                 exit 1 }}\nexit $p.ExitCode",
                ps(&encoded(&elevated))
            );
            powershell(&script, "")?
        };
        if ran.code != 0 {
            return Err(Error::internal(format!(
                "Windows did not do it: {}",
                match ran.err.trim() {
                    "" => "the administrator window ended with an error",
                    e => e,
                }
            )));
        }
        Ok(())
    }

    pub fn as_account(
        name: &str,
        password: Option<&str>,
        program: &std::path::Path,
        args: &[&str],
        input: &str,
        answered: bool,
    ) -> Result<Ran, Error> {
        const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
try {
  $i = New-Object System.Diagnostics.ProcessStartInfo
  $i.Domain = $env:COMPUTERNAME
  $i.UserName = Line
  $i.Password = Secret (Line)
  $i.FileName = Line
  $i.Arguments = Line
  $text = Line
  $answered = Line
  $i.WorkingDirectory = $env:SystemRoot
  $i.UseShellExecute = $false
  $i.CreateNoWindow = $true
  $i.RedirectStandardInput = $true
  $i.RedirectStandardOutput = $true
  $i.RedirectStandardError = $true
  $i.StandardOutputEncoding = [Text.Encoding]::UTF8
  # Else its input starts with a byte order mark where the code page is UTF-8.
  [Console]::InputEncoding = New-Object Text.UTF8Encoding $false
  # Windows starts its logon service for this when it is not running. When
  # somebody else has just asked for that too, it says that the service is
  # already running (1056) and starts nothing: try again.
  for ($try = 0; ; $try++) {
    try { $p = [System.Diagnostics.Process]::Start($i); break }
    catch {
      if ($try -ge 20 -or $_.Exception.GetBaseException().NativeErrorCode -ne 1056) { throw }
      Start-Sleep -Milliseconds 250
    }
  }
} catch { [Console]::Error.WriteLine($_.Exception.GetBaseException().Message); exit 1 }
$err = $p.StandardError.ReadToEndAsync()
$b = (New-Object Text.UTF8Encoding $false).GetBytes($text)
try { $p.StandardInput.BaseStream.Write($b, 0, $b.Length); $p.StandardInput.BaseStream.Flush() } catch {}
$first = ''
if ($answered) { $first = [string]$p.StandardOutput.ReadLine() + "`n" }
try { $p.StandardInput.Close() } catch {}
$out = $first + $p.StandardOutput.ReadToEnd()
$p.WaitForExit()
foreach ($t in $out, $err.Result) {
  [Console]::Out.WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)))
}
[Console]::Out.WriteLine($p.ExitCode)
"#;
        let program = program.to_str().unwrap_or_default();
        // No argument given here has a quote in it.
        let line: Vec<String> = args.iter().map(|a| format!("\"{a}\"")).collect();
        let password = password.unwrap_or_default();
        let wait = if answered { "yes" } else { "" };
        let lines: String = [name, password, program, &line.join(" "), input, wait]
            .iter()
            .map(|l| encoded(l) + "\n")
            .collect();
        let ran = powershell(&format!("{LINE}{SCRIPT}"), &lines)?;
        let mut answer = ran.out.lines();
        let mut text = || {
            let b = STANDARD.decode(answer.next()?.trim()).ok()?;
            Some(String::from_utf8_lossy(&b).into_owned())
        };
        let (out, err) = (text(), text());
        let code = answer.next().and_then(|c| c.trim().parse().ok());
        match (out, err, code) {
            (Some(out), Some(err), Some(code)) => Ok(Ran { code, out, err }),
            _ => Err(Error::invalid(format!(
                "cannot start a program as {name}: {}",
                ran.err.trim()
            ))),
        }
    }

    pub fn look_network(name: &str) -> Network {
        // One that was changed by hand is found by trying, not by reading it.
        let script = format!(
            "if (Get-NetFirewallRule -Name {} -ErrorAction SilentlyContinue | Where-Object {{ \
             $_.Enabled -eq 'True' -and $_.Action -eq 'Block' }}) {{ 'yes' }}",
            ps(&network::rule_name(name))
        );
        let there = powershell(&script, "").is_ok_and(|r| r.out.trim() == "yes");
        let program = copy_path();
        let marked = network::is_marked(&program, name);
        // Filters are for a number, and a new account has a new one. Where
        // they cannot be asked for, `check` still tries what they do.
        let filters = crate::lookup(name)
            .is_ok_and(|(sid, _)| oxytalon_winsec::network_is_closed(&sid).unwrap_or(marked));
        Network {
            limited: there || marked,
            current: there && marked && filters,
            program,
            ..Network::default()
        }
    }

    pub fn description(name: &str) -> Result<String, Error> {
        let script = format!("(Get-LocalUser -Name {}).Description", ps(name));
        Ok(powershell(&script, "")?.out.trim().to_string())
    }
}

pub use sys::{apply, as_account};

/// Refuses an account that `accounts setup` did not make.
pub fn made_here(name: &str) -> Result<(), Error> {
    crate::lookup(name)?;
    if sys::description(name)? == crate::MARK {
        return Ok(());
    }
    Err(Error::invalid(format!(
        "{name} was not made by `oxytalon accounts setup`; remove it with your system's own tools"
    )))
}
