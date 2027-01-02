//! `oxytalon accounts`: an agent in an account of its own.
//!
//! These tests run programs as **another account of this machine**, which
//! has to exist: `OXYTALON_AGENT_ACCOUNT` names it (CI makes one on every
//! system; on Windows `OXYTALON_AGENT_PASSWORD` is its password), and on
//! Unix `sudo -n -u ACCOUNT` must work. Without it they are skipped, unless
//! `OXYTALON_REQUIRE_AGENT_ACCOUNT` is set.
//!
//! `setup_makes_an_account_and_check_finds_what_is_wrong` makes and removes
//! an account itself, so it runs only with `OXYTALON_SETUP_ACCOUNT` set to
//! a name that is free, as administrator on Windows.
//! `OXYTALON_NO_SERVICE_MANAGER` says that this machine starts no services,
//! as most containers.
//!
//! What the account is refused is tried from inside it, with the same
//! command that works for the owner.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

struct Lab {
    dir: PathBuf,
    bin: PathBuf,
    project: PathBuf,
    account: String,
}

/// What a program of the other account did.
struct Ran {
    code: i32,
    out: String,
    err: String,
}

impl Lab {
    fn start(tag: &str) -> Option<Lab> {
        let Ok(account) = std::env::var("OXYTALON_AGENT_ACCOUNT") else {
            assert!(
                std::env::var("OXYTALON_REQUIRE_AGENT_ACCOUNT").is_ok_and(|v| v.is_empty())
                    || std::env::var_os("OXYTALON_REQUIRE_AGENT_ACCOUNT").is_none(),
                "OXYTALON_AGENT_ACCOUNT names no account"
            );
            eprintln!("skipped: OXYTALON_AGENT_ACCOUNT is not set");
            return None;
        };
        // Where both accounts can look; the project in it is the owner's.
        let base = if cfg!(windows) {
            PathBuf::from(std::env::var_os("PUBLIC").unwrap())
        } else {
            PathBuf::from("/tmp")
        };
        let dir = base.join(format!("oxyacc-{tag}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let bin = dir.join(format!("oxytalon{}", std::env::consts::EXE_SUFFIX));
        copy_program(Path::new(env!("CARGO_BIN_EXE_oxytalon")), &bin);
        let lab = Lab {
            project: dir.join("p"),
            bin,
            dir,
            account,
        };
        lab.ok(&["init"]);
        Some(lab)
    }

    /// The CLI as the owner.
    fn owner(&self, args: &[&str]) -> (i32, Value) {
        self.owner_at(&self.dir, "", args)
    }

    /// The same with another home directory and with input.
    fn owner_at(&self, home: &Path, input: &str, args: &[&str]) -> (i32, Value) {
        use std::io::Write;
        let mut child = Command::new(&self.bin)
            .arg("--project")
            .arg(&self.project)
            .args(args)
            .env("OXYTALON_LOG", "warn")
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("conf"))
            .env("APPDATA", home.join("conf"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        // Most commands do not read it.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let v = serde_json::from_str(text.lines().last().unwrap_or("null")).unwrap_or(Value::Null);
        (out.status.code().unwrap_or(-1), v)
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (code, v) = self.owner(args);
        assert_eq!(code, 0, "{args:?}: {v}");
        v["data"].clone()
    }

    fn accounts(&self) -> Vec<Value> {
        let v = self.ok(&["accounts", "list"]);
        v["accounts"].as_array().unwrap().clone()
    }

    /// Run a program as the other account: write `lines` to it, and close
    /// its input after `answers` lines came back or its output ended.
    fn other(&self, program: &Path, args: &[&str], lines: &[Value], answers: usize) -> Ran {
        let mut input = String::new();
        for l in lines {
            // A string is sent as it is.
            let l = l.as_str().map_or_else(|| l.to_string(), str::to_string);
            input.push_str(&l);
            input.push('\n');
        }
        run_as(&self.account, &self.dir, program, args, &input, answers)
    }

    fn agent(&self, address: &str, lines: &[Value], answers: usize) -> Ran {
        let mut all = vec![hello()];
        all.extend_from_slice(lines);
        self.other(&self.bin, &["agent-connect", address], &all, answers)
    }

    fn call(id: i64, tool: &str, arguments: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments } })
    }
}

/// Copy a program that is run next. On Unix `cp` does it: a file that this
/// process has open for writing also stays open in every program that another
/// test starts at that moment, until that one is running, and such a file
/// cannot be run ("Text file busy").
fn copy_program(from: &Path, to: &Path) {
    if cfg!(unix) {
        let done = Command::new("cp").arg(from).arg(to).status().unwrap();
        assert!(done.success(), "cp: {done}");
    } else {
        std::fs::copy(from, to).unwrap();
    }
}

/// The first message of an MCP client.
fn hello() -> Value {
    json!({ "jsonrpc": "2.0", "id": "hello", "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": { "name": "somebody-else", "version": "1" },
    } })
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.owner(&["stop"]);
        // The daemon may hold its files for a moment more.
        for _ in 0..50 {
            if std::fs::remove_dir_all(&self.dir).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn run_as(
    account: &str,
    dir: &Path,
    program: &Path,
    args: &[&str],
    input: &str,
    answers: usize,
) -> Ran {
    let password = std::env::var("OXYTALON_AGENT_PASSWORD").unwrap_or_default();
    run_with(account, &password, dir, program, args, input, answers)
}

#[cfg(unix)]
fn run_with(
    account: &str,
    _password: &str,
    _dir: &Path,
    program: &Path,
    args: &[&str],
    input: &str,
    answers: usize,
) -> Ran {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut child = Command::new("sudo")
        .args(["-n", "-u", account, "--"])
        .arg(program)
        .args(args)
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // Some programs are gone before they read it.
    let _ = stdin.write_all(input.as_bytes());
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut out = String::new();
    for _ in 0..answers {
        if stdout.read_line(&mut out).unwrap() == 0 {
            break;
        }
    }
    drop(stdin);
    // Not text: a program may print any bytes.
    let mut end = Vec::new();
    stdout.read_to_end(&mut end).unwrap();
    out.push_str(&String::from_utf8_lossy(&end));
    let rest = child.wait_with_output().unwrap();
    Ran {
        code: rest.status.code().unwrap_or(-1),
        out,
        err: String::from_utf8_lossy(&rest.stderr).into_owned(),
    }
}

/// PowerShell starts the program under the other account's own logon, with
/// its rights only, and does what the Unix version does.
#[cfg(windows)]
fn run_with(
    account: &str,
    password: &str,
    dir: &Path,
    program: &Path,
    args: &[&str],
    input: &str,
    answers: usize,
) -> Ran {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$hung = $false
$i = New-Object System.Diagnostics.ProcessStartInfo
$i.FileName = $env:RA_PROGRAM
$i.Arguments = $env:RA_ARGS
$i.WorkingDirectory = 'C:\'
$i.UserName = $env:RA_ACCOUNT
$i.Domain = $env:COMPUTERNAME
# Not ConvertTo-SecureString: its module does not load when PowerShell 7
# started the tests and left its own module path in the environment.
$i.Password = New-Object System.Security.SecureString
foreach ($c in $env:OXYTALON_AGENT_PASSWORD.ToCharArray()) { $i.Password.AppendChar($c) }
$i.UseShellExecute = $false
$i.LoadUserProfile = $false
$i.EnvironmentVariables.Remove('OXYTALON_AGENT_PASSWORD')
$i.RedirectStandardInput = $true
$i.RedirectStandardOutput = $true
$i.RedirectStandardError = $true
# Else the program's input starts with a byte order mark where the code page
# is UTF-8, and the first request is no JSON.
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false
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
$err = $p.StandardError.ReadToEndAsync()
try { $p.StandardInput.Write([IO.File]::ReadAllText($env:RA_INPUT)); $p.StandardInput.Flush() } catch {}
$out = New-Object System.Text.StringBuilder
for ($n = 0; $n -lt [int]$env:RA_ANSWERS; $n++) {
  # A program that says nothing for this long is stuck: end it and say so,
  # or the test would wait for it for ever.
  $l = $p.StandardOutput.ReadLineAsync()
  if (-not $l.Wait(120000)) { $hung = $true; $p.Kill(); break }
  if ($null -eq $l.Result) { break }
  [void]$out.Append($l.Result + "`n")
}
try { $p.StandardInput.Close() } catch {}
if (-not $hung) {
  $rest = $p.StandardOutput.ReadToEndAsync()
  if ($rest.Wait(120000)) { [void]$out.Append($rest.Result) } else { $hung = $true; $p.Kill() }
}
$p.WaitForExit()
if ($hung) { [IO.File]::WriteAllText($env:RA_INPUT + '.hung', $out.ToString() + ' / ' + $err.Result) }
[IO.File]::WriteAllText($env:RA_INPUT + '.out', $out.ToString())
[IO.File]::WriteAllText($env:RA_INPUT + '.err', $err.Result)
[IO.File]::WriteAllText($env:RA_INPUT + '.code', [string]$p.ExitCode)
"#;
    let n = N.fetch_add(1, Ordering::Relaxed);
    let script = dir.join(format!("run-{n}.ps1"));
    let file = dir.join(format!("input-{n}"));
    std::fs::write(&script, SCRIPT).unwrap();
    std::fs::write(&file, input).unwrap();
    let line: Vec<String> = args.iter().map(|a| format!("\"{a}\"")).collect();
    let out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .env("RA_PROGRAM", program)
        .env("RA_ARGS", line.join(" "))
        .env("RA_ACCOUNT", account)
        .env("OXYTALON_AGENT_PASSWORD", password)
        .env("RA_INPUT", &file)
        .env("RA_ANSWERS", answers.min(1_000_000).to_string())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let read = |ext: &str| {
        std::fs::read_to_string(dir.join(format!("input-{n}.{ext}"))).unwrap_or_else(|e| {
            panic!(
                "running as {account}: {e}: {}",
                String::from_utf8_lossy(&out.stderr)
            )
        })
    };
    if let Ok(said) = std::fs::read_to_string(dir.join(format!("input-{n}.hung"))) {
        panic!("{program:?} {args:?} as {account} did not end; it said: {said}");
    }
    Ran {
        code: read("code").trim().parse().unwrap(),
        out: read("out"),
        err: read("err"),
    }
}

/// The answer with this id.
fn answer(r: &Ran, id: Value) -> Value {
    r.out
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("no answer {id} in {} / {}", r.out, r.err))
}

#[test]
fn an_agents_account_gets_mcp_and_nothing_else() {
    let Some(lab) = Lab::start("mcp") else { return };
    let p = lab.project.to_str().unwrap().to_string();

    // The owner cannot list itself or an account that is not there.
    let me = std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" });
    if let Ok(me) = me {
        assert_ne!(lab.owner(&["accounts", "allow", &me]).0, 0);
    }
    assert_ne!(lab.owner(&["accounts", "allow", "oxy-nobody-here"]).0, 0);

    let a = lab.ok(&["accounts", "allow", &lab.account, "--name", "sandbox"]);
    assert_eq!(a["problem"], Value::Null, "{a}");
    let address = a["address"].as_str().unwrap().to_string();
    assert_eq!(
        a["mcp_config"]["mcpServers"]["oxytalon"]["args"],
        json!(["agent-connect", address])
    );

    // MCP works. What it changes waits for a person, under the name the
    // owner gave. A file is not opened for it: the server has the owner's
    // rights. Another protocol gets an error.
    let wanted = lab.dir.join("p").join("project.db");
    let r = lab.agent(
        &address,
        &[
            Lab::call(1, "status", json!({})),
            Lab::call(
                2,
                "session_create",
                json!({ "name": "wanted", "wait_s": 0 }),
            ),
            Lab::call(3, "api_import", json!({ "path": wanted, "dry_run": true })),
            json!("PRI * HTTP/2.0"),
        ],
        5,
    );
    let hello = answer(&r, json!("hello"));
    assert!(hello["result"]["serverInfo"].is_object(), "{hello}");
    assert_eq!(
        answer(&r, json!(1))["result"]["isError"],
        false,
        "{}",
        r.out
    );
    let file = answer(&r, json!(3));
    assert_eq!(file["result"]["isError"], true, "{file}");
    assert!(
        file.to_string().contains("cannot open your files"),
        "{file}"
    );
    assert!(answer(&r, Value::Null)["error"].is_object(), "{}", r.out);
    let pending = || lab.ok(&["approvals", "list"])["approvals"].clone();
    let held = pending();
    assert_eq!(held.as_array().map(Vec::len), Some(1), "{held}");
    assert_eq!(held[0]["actor"], "agent:sandbox", "{held}");
    let id = held[0]["id"].to_string();

    // The same program, from its shell, on the project itself.
    for args in [
        vec!["--project", &p, "status"],
        vec!["--project", &p, "--no-start", "status"],
        vec!["--project", &p, "--no-start", "approvals", "approve", &id],
        vec!["--project", &p, "--no-start", "accounts", "list"],
        vec!["--project", &p, "--oneshot", "status"],
        vec!["--project", &p, "--no-start", "mcp"],
    ] {
        let r = lab.other(&lab.bin, &args, &[], 0);
        assert_ne!(r.code, 0, "{args:?}: {} {}", r.out, r.err);
    }
    assert_eq!(pending(), held, "the agent decided its own approval");

    // The project's files, and its owner's channel, with the system's tools.
    // Each works for the owner.
    let db = wanted.to_str().unwrap();
    let mut tries: Vec<(&str, Vec<String>)> = Vec::new();
    // What the other account may do with the same programs, so that a
    // refusal below is not just a program that does not start for it.
    let mut may: Vec<(&str, Vec<String>)> = Vec::new();
    let open_to_all = lab.bin.to_str().unwrap();
    #[cfg(unix)]
    {
        may.push(("ls", vec![open_to_all.into()]));
        may.push(("head", vec!["-c1".into(), open_to_all.into()]));
        tries.push(("ls", vec![p.clone()]));
        tries.push(("head", vec!["-c1".into(), db.into()]));
        tries.push(("ls", vec![format!("{p}/run/daemon.sock")]));
    }
    #[cfg(windows)]
    {
        let full = std::fs::canonicalize(&lab.project).unwrap();
        let pipe = oxytalon_api::pipe_name(&full);
        may.push((
            "cmd.exe",
            vec!["/c".into(), "dir".into(), open_to_all.into()],
        ));
        tries.push(("cmd.exe", vec!["/c".into(), "dir".into(), p.clone()]));
        let open = |path: &str, access: &str| {
            let s =
                format!("[IO.File]::Open('{path}','Open','{access}','ReadWrite,Delete').Close()");
            (
                "powershell.exe",
                vec!["-NoProfile".into(), "-Command".into(), s],
            )
        };
        may.push(open(open_to_all, "Read"));
        tries.push(open(db, "Read"));
        let short = pipe.trim_start_matches(r"\\.\pipe\");
        let s = format!(
            "(New-Object IO.Pipes.NamedPipeClientStream('.','{short}','InOut')).Connect(2000)"
        );
        tries.push((
            "powershell.exe",
            vec!["-NoProfile".into(), "-Command".into(), s],
        ));
    }
    for (program, args) in &may {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let r = lab.other(&find(program), &args, &[], 0);
        assert_eq!(r.code, 0, "{program} {args:?}: {}", r.err);
    }
    for (program, args) in &tries {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let own = Command::new(program).args(&args).output().unwrap();
        assert!(own.status.success(), "{program} {args:?} as the owner");
        let program = find(program);
        let r = lab.other(&program, &args, &[], 0);
        assert_ne!(r.code, 0, "{program:?} {args:?}: {}", r.out);
    }

    // Said by the audit log.
    let log = lab.ok(&["audit"]).to_string();
    assert!(log.contains("access.account.allow"), "{log}");
}

/// Open or close a directory to other accounts.
fn open(dir: &Path, open: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if open { 0o755 } else { 0o700 };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        let me = std::env::var("USERNAME").unwrap();
        let mut c = Command::new("icacls");
        c.arg(dir).arg("/inheritance:r").arg("/grant:r");
        c.arg(format!("{me}:(OI)(CI)F"));
        if open {
            c.args(["/grant", "*S-1-5-32-545:(OI)(CI)RX"]);
        } else {
            c.args(["/remove", "*S-1-5-32-545"]);
        }
        assert!(c.output().unwrap().status.success(), "icacls {dir:?}");
    }
}

/// A person of the team in an account of their own: the role on the list
/// decides, the audit log has their name, and nothing but the entrance opens.
#[test]
fn a_persons_account_gets_its_role_and_nothing_else() {
    let Some(lab) = Lab::start("person") else {
        return;
    };
    let p = lab.project.to_str().unwrap().to_string();
    let allow = |role: &str| {
        let a = lab.ok(&[
            "accounts",
            "allow",
            &lab.account,
            "--name",
            "bob",
            "--role",
            role,
        ]);
        assert_eq!(a["problem"], Value::Null, "{a}");
        assert_eq!(a["role"], role, "{a}");
        a["address"].as_str().unwrap().to_string()
    };
    let bob = |address: &str, args: &[&str]| {
        let mut all = vec!["--entrance", address];
        all.extend_from_slice(args);
        lab.other(&lab.bin, &all, &[], 0)
    };
    let refused = |r: &Ran, why: &str| {
        assert_ne!(r.code, 0, "{} {}", r.out, r.err);
        assert!(r.out.contains(why), "{} {}", r.out, r.err);
    };
    let add = ["notes", "add", "found", "--text", "by hand"];
    let policy = ["agent", "policy", "set", "--mode", "auto"];

    // A viewer reads.
    let address = allow("viewer");
    let r = bob(&address, &["status"]);
    assert_eq!(r.code, 0, "{} {}", r.out, r.err);
    refused(&bob(&address, &add), "a viewer cannot do this");
    refused(&bob(&address, &policy), "a viewer cannot do this");
    // MCP is for agents, and an agent's endpoint speaks nothing else.
    let r = lab.agent(&address, &[Lab::call(1, "status", json!({}))], 2);
    assert!(!r.out.contains("serverInfo"), "{}", r.out);

    // A tester works, under the name on the list, whatever it calls itself.
    let address = allow("tester");
    let r = bob(&address, &add);
    assert_eq!(r.code, 0, "{} {}", r.out, r.err);
    let log = lab.ok(&["audit"]);
    let made: Vec<&Value> = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "note.create")
        .map(|e| &e["actor"])
        .collect();
    assert_eq!(made, ["user:bob"], "{log}");
    refused(&bob(&address, &policy), "a tester cannot do this");
    let again = ["accounts", "allow", &lab.account, "--role", "lead"];
    refused(&bob(&address, &again), "a tester cannot do this");
    let r = bob(&address, &["stop"]);
    assert_ne!(r.code, 0, "{} {}", r.out, r.err);

    // Not past the entrance either.
    for args in [
        vec!["--project", &p, "--no-start", "status"],
        vec!["--project", &p, "--oneshot", "status"],
        vec!["--project", &p, "--entrance", &address, "status"],
    ] {
        let r = lab.other(&lab.bin, &args, &[], 0);
        assert_ne!(r.code, 0, "{args:?}: {} {}", r.out, r.err);
    }

    // Their own agent works as theirs, and they decide on what it asks for.
    let mcp = |lines: &[Value]| {
        let mut all = vec![hello()];
        all.extend_from_slice(lines);
        let args = ["--entrance", &address, "mcp", "--agent-name", "claude"];
        lab.other(&lab.bin, &args, &all, all.len())
    };
    let r = mcp(&[
        Lab::call(1, "status", json!({})),
        Lab::call(
            2,
            "note_add",
            json!({ "title": "seen", "text": "by claude" }),
        ),
        Lab::call(3, "note_delete", json!({ "id": 1, "wait_s": 0 })),
        Lab::call(
            4,
            "module_set",
            json!({ "id": "discover", "enabled": true }),
        ),
    ]);
    assert!(r.out.contains("agent:bob/claude"), "{} {}", r.out, r.err);
    assert!(r.out.contains("a tester"), "{} {}", r.out, r.err);
    let waiting = lab.ok(&["approvals", "list"]);
    let waiting = waiting["approvals"].as_array().unwrap();
    assert_eq!(waiting.len(), 1, "{waiting:?} {} {}", r.out, r.err);
    assert_eq!(waiting[0]["actor"], "agent:bob/claude");
    let id = waiting[0]["id"].to_string();
    let r = bob(&address, &["approvals", "approve", &id]);
    assert_eq!(r.code, 0, "{} {}", r.out, r.err);
    let log = lab.ok(&["audit"]);
    let gone = log["entries"].as_array().unwrap().iter();
    let mut gone = gone.filter(|e| e["action"] == "note.delete");
    assert_eq!(gone.next().unwrap()["actor"], "agent:bob/claude", "{log}");

    // A lead decides on agents. The daemon stays the owner's.
    let address = allow("lead");
    let r = bob(&address, &policy);
    assert_eq!(r.code, 0, "{} {}", r.out, r.err);

    // Off the list, nothing is left.
    lab.ok(&["accounts", "rm", &lab.account]);
    let r = bob(&address, &["status"]);
    assert_ne!(r.code, 0, "{} {}", r.out, r.err);
}

/// An agent with an account of its own that works for a person: it has their
/// role behind its own entrance, and leaves with them.
#[test]
fn an_agents_account_can_belong_to_a_person() {
    let Some(lab) = Lab::start("for") else {
        return;
    };
    // An account every machine has, for the person.
    let person = if cfg!(windows) { "Guest" } else { "nobody" };
    let bob_is = |role: &str| {
        lab.ok(&["accounts", "allow", person, "--name", "bob", "--role", role]);
    };
    let agent = ["accounts", "allow", &lab.account, "--name", "claude"];
    let of_bob = [&agent[..], &["--for", "bob"]].concat();
    // Nobody of that name yet.
    let (code, v) = lab.owner(&of_bob);
    assert_ne!(code, 0, "{v}");
    bob_is("tester");
    let (code, v) = lab.owner(&[&of_bob[..], &["--role", "tester"]].concat());
    assert_ne!(code, 0, "{v}");
    let a = lab.ok(&of_bob);
    assert_eq!(a["person"], "bob", "{a}");
    let address = a["address"].as_str().unwrap().to_string();

    let add = |id| Lab::call(id, "note_add", json!({ "title": "n", "text": "x" }));
    let notes = || {
        let v = lab.ok(&["notes", "list"]);
        v["notes"].as_array().unwrap().len()
    };
    let r = lab.agent(&address, &[Lab::call(1, "status", json!({})), add(2)], 3);
    assert!(r.out.contains("agent:bob/claude"), "{} {}", r.out, r.err);
    assert_eq!(notes(), 1, "{} {}", r.out, r.err);
    // Its entrance is for MCP, whoever it works for.
    let r = lab.other(&lab.bin, &["--entrance", &address, "status"], &[], 0);
    assert_ne!(r.code, 0, "{} {}", r.out, r.err);

    bob_is("viewer");
    let r = lab.agent(&address, &[add(1)], 2);
    assert_eq!(notes(), 1, "{} {}", r.out, r.err);
    assert!(r.out.contains("a viewer"), "{} {}", r.out, r.err);

    lab.ok(&["accounts", "rm", person]);
    assert!(lab.accounts().is_empty());
    let r = lab.agent(&address, &[Lab::call(1, "status", json!({}))], 2);
    assert!(!r.out.contains("serverInfo"), "{}", r.out);
}

#[test]
fn setup_makes_an_account_and_check_finds_what_is_wrong() {
    let Ok(name) = std::env::var("OXYTALON_SETUP_ACCOUNT") else {
        eprintln!("skipped: OXYTALON_SETUP_ACCOUNT is not set");
        return;
    };
    let name = name.as_str();
    let Some(lab) = Lab::start("setup") else {
        return;
    };
    open(&lab.dir, true);
    let home = lab.dir.join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::write(home.join("private.txt"), "mine").unwrap();
    // Setup closes it on Unix; on Windows homes are closed as they are made.
    open(&home, cfg!(unix));
    let run = |args: &[&str]| lab.owner_at(&home, "Aa1!correct horse battery\n", args);
    // As in most containers: then the rules are gone after a restart, which
    // setup and check say.
    let unmanaged = std::env::var_os("OXYTALON_NO_SERVICE_MANAGER").is_some();
    let check = || {
        let (code, v) = run(&["accounts", "check", name, "--password-stdin"]);
        let points = v["data"]["check"].as_array().cloned();
        let points = points.unwrap_or_else(|| panic!("no check: {v}"));
        let mut bad: Vec<Value> = points
            .into_iter()
            .filter(|p| p["state"] == "problem")
            .collect();
        assert_eq!(code != 0, !bad.is_empty(), "{bad:?}");
        if unmanaged {
            bad.retain(|p| {
                !p["what"]
                    .to_string()
                    .contains("until this machine starts again")
            });
        }
        bad
    };
    let exists = || run(&["accounts", "delete", name, "--print"]).0 == 0;

    // Nothing changes without a person's yes.
    assert!(!exists(), "{name} is there already");
    let (code, v) = run(&["accounts", "setup", name, "--print"]);
    assert_eq!(code, 0, "{v}");
    assert!(v["data"]["steps"].to_string().contains(name), "{v}");
    assert_ne!(run(&["accounts", "setup", name]).0, 0);
    assert!(!exists());
    assert_eq!(lab.accounts().len(), 0);

    let (code, v) = run(&["accounts", "setup", name, "--yes", "--password-stdin"]);
    // Take it away again whatever follows.
    let tried = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_eq!(code != 0, unmanaged, "{v}");
        let program = v["data"]["mcp_config"]["mcpServers"]["oxytalon"]["command"].clone();
        assert!(Path::new(program.as_str().unwrap()).is_absolute(), "{v}");
        assert!(!v.to_string().contains("correct horse"), "{v}");
        assert_eq!(check(), Vec::<Value>::new());
        // Nothing is left to do.
        let (_, v) = run(&["accounts", "setup", name, "--print"]);
        let left = v["data"]["steps"].as_array().unwrap();
        assert!(left.is_empty(), "{left:?}");
        network(&lab, name, &lab.accounts()[0]);
        #[cfg(target_os = "linux")]
        flushed(&lab, name, &lab.accounts()[0]);

        // Each thing that is wrong is told, and only that.
        let only = |what: &str| {
            let bad = check();
            assert_eq!(bad.len(), 1, "{bad:?}");
            assert!(bad[0]["what"].to_string().contains(what), "{bad:?}");
        };
        open(&home, true);
        only("It can read");
        open(&home, false);
        // Where the owner's program is.
        let bins = lab.dir.join("open");
        std::fs::create_dir(&bins).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bins, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        #[cfg(windows)]
        {
            let mut c = Command::new("icacls");
            c.arg(&bins).args(["/grant", "*S-1-5-32-545:(OI)(CI)M"]);
            assert!(c.output().unwrap().status.success());
        }
        let bin = bins.join(lab.bin.file_name().unwrap());
        copy_program(&lab.bin, &bin);
        let elsewhere = Lab {
            bin,
            dir: lab.dir.clone(),
            project: lab.project.clone(),
            account: name.into(),
        };
        let (code, v) = elsewhere.owner_at(
            &home,
            "Aa1!correct horse battery\n",
            &["accounts", "check", name, "--password-stdin"],
        );
        // Dropping it would remove the directory.
        std::mem::forget(elsewhere);
        assert_ne!(code, 0, "{v}");
        assert!(v.to_string().contains("It can change what you run"), "{v}");
        lab.ok(&["accounts", "rm", name]);
        only("not on this project's list");
        // What an agent may do here is no limit to an account that rules the
        // machine.
        rules_the_machine(name, true);
        let (code, v) = lab.owner(&["accounts", "allow", name]);
        rules_the_machine(name, false);
        assert_ne!(code, 0, "{v}");
        assert!(v.to_string().contains("administrator of"), "{v}");
        assert_eq!(lab.accounts().len(), 0);
        lab.ok(&["accounts", "allow", name]);
        assert_eq!(check(), Vec::<Value>::new());
        // An open network is a problem unless it was asked for, and setup
        // closes it again.
        let again = |more: &[&str]| {
            let mut args = vec!["accounts", "setup", name, "--yes", "--password-stdin"];
            args.extend(more);
            let (code, v) = run(&args);
            assert!(code == 0 || unmanaged, "{v}");
        };
        again(&["--open-network"]);
        let bad = check();
        assert!(!bad.is_empty());
        for b in &bad {
            let what = b["what"].to_string();
            assert!(
                what.contains("network is open") || what.contains("listen on this"),
                "{bad:?}"
            );
        }
        let chosen = ["accounts", "check", name, "--open-network"];
        assert_eq!(run(&[&chosen[..], &["--password-stdin"]].concat()).0, 0);
        again(&[]);
        assert_eq!(check(), Vec::<Value>::new());
    }));
    let (code, v) = run(&["accounts", "delete", name, "--yes"]);
    if let Err(e) = tried {
        std::panic::resume_unwind(e);
    }
    assert_eq!(code, 0, "{v}");
    assert!(!exists());
    assert_eq!(lab.accounts().len(), 0);
    if let Ok(rules) = std::fs::read_dir("/etc/oxytalon") {
        let mut left = rules.map(|f| f.unwrap().file_name());
        assert!(!left.any(|f| f.to_string_lossy().contains(name)));
    }

    // An account that somebody else made is not removed.
    assert_ne!(run(&["accounts", "delete", &lab.account, "--yes"]).0, 0);
    assert!(run(&["accounts", "setup", &lab.account, "--print"]).0 == 0);
}

/// Make `name` an administrator of this machine, or take that away.
fn rules_the_machine(name: &str, yes: bool) {
    let (program, args) = if cfg!(windows) {
        let how = if yes { "/add" } else { "/delete" };
        ("net", vec!["localgroup", "Administrators", name, how])
    } else if cfg!(target_os = "macos") {
        let how = if yes { "-a" } else { "-d" };
        let edit = ["dseditgroup", "-o", "edit", how, name, "-t", "user"];
        ("sudo", [&["-n"], &edit[..], &["admin"]].concat())
    } else {
        let how = if yes { "-a" } else { "-d" };
        ("sudo", vec!["-n", "gpasswd", how, name, "sudo"])
    };
    let done = Command::new(program).args(args).output().unwrap();
    assert!(done.status.success(), "{done:?}");
}

/// A web server that says `body` to everybody, and counts whom it met.
fn origin(body: &'static [u8]) -> (u16, std::sync::Arc<std::sync::atomic::AtomicU32>) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let met = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let count = met.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut got = Vec::new();
            let mut b = [0; 1024];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
                    _ => break,
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(body);
        }
    });
    (port, met)
}

/// The account `name` reaches what is on its list and nothing else, whatever
/// program it takes.
fn network(lab: &Lab, name: &str, a: &Value) {
    use std::sync::atomic::Ordering;
    const PASSWORD: &str = "Aa1!correct horse battery";
    let address = a["address"].as_str().unwrap();
    let curl = find(if cfg!(windows) { "curl.exe" } else { "curl" });
    let other =
        |program: &Path, args: &[&str]| run_with(name, PASSWORD, &lab.dir, program, args, "", 0);
    // More than fits in any buffer on the way.
    static BIG: [u8; 3 << 20] = [b'x'; 3 << 20];
    let (open_port, met) = origin(&BIG);
    let (shut_port, never) = origin(b"secret");
    let url = |port: u16| format!("http://127.0.0.1:{port}/");

    // Straight to a server of the owner: what a proxy or another service of
    // this machine is.
    {
        let direct = ["-sS", "-m", "10", &url(shut_port)];
        let own = Command::new(&curl).args(direct).output().unwrap();
        assert_eq!(own.stdout, b"secret");
        never.store(0, Ordering::Relaxed);
        let r = other(&curl, &direct);
        assert_ne!(r.code, 0, "{}", r.out);
        // Taking the ports that are left open for its own end does not help.
        let mut from = vec!["--local-port", "17100-17115"];
        from.extend(direct);
        assert_ne!(other(&curl, &from).code, 0);
        assert_eq!(never.load(Ordering::Relaxed), 0);

        // UDP too, told by what arrives: a sender may hear of no error.
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let to = udp.local_addr().unwrap().port();
        let (shell, flag, send) = if cfg!(windows) {
            let send = format!(
                "$u = New-Object Net.Sockets.UdpClient; \
                 [void]$u.Send([byte[]](1..6), 6, '127.0.0.1', {to})"
            );
            (find("powershell.exe"), "-Command", send)
        } else {
            let send = format!("echo hello > /dev/udp/127.0.0.1/{to}");
            (find("bash"), "-c", send)
        };
        let mut b = [0; 16];
        let own = Command::new(&shell).args([flag, &send]).status().unwrap();
        assert!(own.success());
        assert_eq!(udp.recv(&mut b).unwrap(), 6);
        other(&shell, &[flag, &send]);
        assert!(udp.recv(&mut b).is_err(), "a UDP packet got out");
    }

    // What agent-run starts is that account's, as the documentation has people
    // test it, and a program's path may have spaces.
    let run = |program: &[&str]| {
        let args = [&["agent-run", address, "--"], program].concat();
        let r = other(&lab.bin, &args);
        assert_eq!(r.code, 0, "{}", r.err);
        r.out.trim().to_lowercase()
    };
    if cfg!(windows) {
        let who = run(&["cmd.exe", "/c", "whoami"]);
        assert!(
            who.ends_with(&format!("\\{}", name.to_lowercase())),
            "{who}"
        );
        let copy = oxytalon_accounts::run::copy_path();
        let copy = copy.to_str().unwrap();
        assert!(copy.contains(' '), "{copy}");
        assert!(run(&[copy, "--version"]).starts_with("oxytalon"));
    } else {
        assert_eq!(run(&["whoami"]), name.to_lowercase());
    }

    // Through agent-run: only once it is listed, and only that.
    let through = |port: u16| {
        let url = url(port);
        let curl = curl.to_str().unwrap();
        let args = [
            "agent-run",
            address,
            "--",
            curl,
            "-sS",
            "-m",
            "30",
            // With CONNECT, and here too for an address of this machine.
            "-p",
            "--noproxy",
            "none.test",
            &url,
        ];
        other(&lab.bin, &args)
    };
    let r = through(open_port);
    assert_ne!(r.code, 0, "{}", r.out);
    assert!(r.err.contains("403"), "{}", r.err);
    assert_eq!(met.load(Ordering::Relaxed), 0);
    let host = format!("127.0.0.1:{open_port}");
    lab.ok(&["accounts", "hosts", name, "--add", &host]);
    let r = through(open_port);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out.len(), BIG.len());

    // While it runs, its port is there for every program of the machine. One
    // that does not know the word of this run gets nowhere.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let slow = silent.local_addr().unwrap().port();
    let held = format!("127.0.0.1:{slow}");
    lab.ok(&["accounts", "hosts", name, "--add", &held]);
    std::thread::scope(|s| {
        let running = s.spawn(|| through(slow));
        // Its own program is through, and waits for an answer.
        let (mut own, _) = silent.accept().unwrap();
        let met_before = met.load(Ordering::Relaxed);
        let asked = (17100..=17115)
            .filter_map(|p| ask_proxy(p, &host))
            .collect::<Vec<_>>();
        assert!(!asked.is_empty());
        for a in &asked {
            assert!(a.starts_with("HTTP/1.1 407 "), "{a}");
        }
        assert_eq!(met.load(Ordering::Relaxed), met_before);
        use std::io::{Read, Write};
        // Closed with something unread, Windows throws the answer away.
        let mut b = [0; 4096];
        assert!(own.read(&mut b).unwrap() > 0);
        let _ =
            own.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        drop(own);
        let r = running.join().unwrap();
        assert!(r.out.ends_with("ok"), "{} {}", r.out, r.err);
    });
    assert_ne!(through(shut_port).code, 0);
    assert_eq!(never.load(Ordering::Relaxed), 0);
    lab.ok(&["accounts", "hosts", name, "--remove", &host]);
    assert_ne!(through(open_port).code, 0);
}

/// What a proxy on `port` says to somebody who asks for `host`.
fn ask_proxy(port: u16, host: &str) -> Option<String> {
    use std::io::{Read, Write};
    // Windows takes two seconds to say that nobody listens on a port.
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = std::net::TcpStream::connect_timeout(&at, Duration::from_millis(500)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(s, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
    let mut b = [0; 256];
    let n = s.read(&mut b).unwrap();
    Some(String::from_utf8_lossy(&b[..n]).into_owned())
}

/// Somebody else's firewall program throws every rule away: the account's is
/// back soon. Where it cannot come back, the agent is ended.
#[cfg(target_os = "linux")]
fn flushed(lab: &Lab, name: &str, a: &Value) {
    let root = |args: &[&str]| {
        let done = Command::new("sudo").arg("-n").args(args).status().unwrap();
        assert!(done.success(), "{args:?}");
    };
    let id: String = name.to_string();
    let table = format!("oxytalon_agent_{id}");
    let there = || {
        let mut c = Command::new("sudo");
        c.args(["-n", "nft", "list", "table", "inet", &table]);
        c.output().unwrap().status.success()
    };
    let soon = |what: &dyn Fn() -> bool| {
        let began = Instant::now();
        while !what() {
            assert!(began.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    assert!(there());
    root(&["nft", "delete", "table", "inet", &table]);
    soon(&there);

    let rules = format!("/etc/oxytalon/agent-{id}.nft");
    let aside = format!("{rules}.aside");
    let run = [
        "agent-run",
        a["address"].as_str().unwrap(),
        "--",
        "sleep",
        "60",
    ];
    let began = Instant::now();
    std::thread::scope(|s| {
        let agent = s.spawn(|| run_with(name, "", &lab.dir, &lab.bin, &run, "", 0));
        let runs = || {
            let found = Command::new("pgrep").args(["-u", name, "sleep"]).output();
            found.unwrap().status.success()
        };
        soon(&runs);
        root(&["mv", &rules, &aside]);
        root(&["nft", "delete", "table", "inet", &table]);
        let ended = agent.join().unwrap();
        assert_ne!(ended.code, 0);
        assert!(began.elapsed() < Duration::from_secs(40));
    });
    root(&["mv", &aside, &rules]);
    soon(&there);
}

/// The full path of a program of the system.
fn find(program: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join(program))
        .find(|p| p.is_file())
        .unwrap()
}

#[test]
fn an_entrance_is_for_its_account_and_ends_with_it() {
    let Some(lab) = Lab::start("door") else {
        return;
    };
    // An entrance for somebody else: this account finds the address and is
    // not let in.
    let somebody = if cfg!(windows) { "Guest" } else { "nobody" };
    let theirs = lab.ok(&["accounts", "allow", somebody]);
    assert_eq!(theirs["problem"], Value::Null, "{theirs}");
    let r = lab.agent(theirs["address"].as_str().unwrap(), &[], 1);
    assert_eq!(r.out, "", "{}", r.err);

    // The owner's own channel is no such address.
    let r = lab.agent(
        lab.project.join("run/daemon.sock").to_str().unwrap(),
        &[],
        1,
    );
    assert_ne!(r.code, 0);
    assert_eq!(r.out, "");

    // Its own, open until it is taken off the list: then it ends at once.
    let mine = lab.ok(&["accounts", "allow", &lab.account]);
    let address = mine["address"].as_str().unwrap();
    assert_eq!(mine["name"], json!(lab.account));
    std::thread::scope(|s| {
        let open = s.spawn(|| lab.agent(address, &[], usize::MAX));
        let connected = || lab.accounts().iter().any(|a| a["connections"] == 1);
        let began = Instant::now();
        while !connected() {
            assert!(began.elapsed() < Duration::from_secs(60), "never connected");
            assert!(!open.is_finished(), "it did not stay connected");
            std::thread::sleep(Duration::from_millis(100));
        }
        lab.ok(&["accounts", "rm", &lab.account]);
        let began = Instant::now();
        while !open.is_finished() {
            assert!(began.elapsed() < Duration::from_secs(30), "still connected");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(open.join().unwrap().out.contains("serverInfo"));
    });
    let r = lab.agent(address, &[], 1);
    assert_ne!(r.code, 0, "{}", r.out);
    assert_eq!(r.out, "");
    assert_eq!(lab.accounts().len(), 1);

    // The list outlives the daemon, and the entrance comes back with it.
    lab.ok(&["accounts", "allow", &lab.account]);
    lab.ok(&["stop"]);
    lab.ok(&["status"]);
    let began = Instant::now();
    loop {
        let r = lab.agent(address, &[], 1);
        if r.out.contains("serverInfo") {
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(30), "{}", r.err);
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A person of the team from another computer: ssh signs them in, and what
/// runs on the server is in their account. The ssh here is a script that
/// starts the remote command as the account that was asked for, which is
/// what sshd does once it has checked the key.
#[cfg(unix)]
#[test]
fn a_person_opens_the_project_over_ssh() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let Some(lab) = Lab::start("ssh") else {
        return;
    };
    let ssh = lab.dir.join("ssh");
    let script = r#"#!/bin/sh
[ "$1" = -V ] && { echo "OpenSSH_9.9p1" >&2; exit 0; }
who=
while [ $# -gt 1 ]; do
  [ "$1" = -W ] && { echo "no -W to an entrance" >&2; exit 1; }
  [ "$1" = -l ] && who=$2
  shift
done
cd / && exec sudo -n -u "$who" -- /bin/sh -c "$1"
"#;
    std::fs::write(&ssh, script).unwrap();
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let command = |url: &str, args: &[&str]| {
        let mut c = Command::new(&lab.bin);
        c.args(["--remote", url, "--ssh"]).arg(&ssh);
        c.arg("--remote-bin").arg(&lab.bin).args(args);
        c.env("HOME", &lab.dir)
            .env("XDG_CONFIG_HOME", lab.dir.join("conf"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    };
    let run = |url: &str, args: &[&str]| {
        let o = command(url, args).output().unwrap();
        // `mcp` keeps its output for the protocol.
        let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&o.stderr));
        (o.status.code().unwrap_or(-1), text)
    };
    let allow = |role: &str| {
        let a = lab.ok(&[
            "accounts",
            "allow",
            &lab.account,
            "--name",
            "bob",
            "--role",
            role,
        ]);
        a["url"].as_str().unwrap().replace("SERVER", "127.0.0.1")
    };
    let add = ["notes", "add", "found", "--text", "from home"];

    let url = allow("viewer");
    assert_eq!(
        lab.accounts()[0]["url"].as_str().unwrap(),
        url.replace("127.0.0.1", "SERVER")
    );
    let (code, out) = run(&url, &["status"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(&url, &add);
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("a viewer cannot do this"), "{out}");

    let url = allow("tester");
    let (code, out) = run(&url, &add);
    assert_eq!(code, 0, "{out}");
    // The name on the list, whatever user the client says it is.
    let log = lab.ok(&["audit"]);
    let entries = log["entries"].as_array().unwrap();
    let made = entries.iter().find(|e| e["action"] == "note.create");
    assert_eq!(made.unwrap()["actor"], "user:bob", "{log}");

    desktop_at_an_entrance(&lab, &ssh, &url);

    // So does their agent, which is recorded as theirs.
    let mut mcp = command(&url, &["mcp", "--agent-name", "claude"])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut to = mcp.stdin.take().unwrap();
    let mut from = BufReader::new(mcp.stdout.take().unwrap()).lines();
    for m in [hello(), Lab::call(1, "status", json!({}))] {
        writeln!(to, "{m}").unwrap();
    }
    let answers: Vec<String> = from.by_ref().take(2).map(Result::unwrap).collect();
    drop(to);
    mcp.wait().unwrap();
    assert!(answers[1].contains("agent:bob/claude"), "{answers:?}");

    // What is the owner's stays the owner's, before ssh is even asked.
    for args in [&["init"][..], &["stop"], &["bridge"], &["lock", "status"]] {
        let (code, out) = run(&url, args);
        assert_ne!(code, 0, "{args:?}: {out}");
        assert!(out.contains("through an entrance"), "{args:?}: {out}");
    }
    let project = format!(
        "ssh://{}@127.0.0.1{}",
        lab.account,
        lab.project.to_str().unwrap()
    );
    let (code, out) = run(&project, &["--ssh-mode", "bridge", "--no-start", "status"]);
    assert_ne!(code, 0, "{out}");

    // Somebody else who answers at such an address is found out.
    let fake = PathBuf::from("/tmp/oxytalon-4294000001");
    std::fs::create_dir_all(&fake).unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let socket = fake.join("ab.sock");
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
    let at = format!("ssh://{}@127.0.0.1{}", lab.account, socket.display());
    let (code, out) = run(&at, &["status"]);
    drop(listener);
    std::fs::remove_dir_all(&fake).unwrap();
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("permission_denied"), "{out}");

    // Taken off the list, the open connection ends, on both sides.
    let mut open = command(&url, &["flows", "tail"]).spawn().unwrap();
    let connected = || lab.accounts().iter().any(|a| a["connections"] != 0);
    let began = Instant::now();
    while !connected() {
        assert!(began.elapsed() < Duration::from_secs(60), "never connected");
        assert!(open.try_wait().unwrap().is_none(), "it did not stay");
        std::thread::sleep(Duration::from_millis(100));
    }
    lab.ok(&["accounts", "rm", &lab.account]);
    let began = Instant::now();
    while open.try_wait().unwrap().is_none() {
        if began.elapsed() > Duration::from_secs(30) {
            let _ = open.kill();
            panic!("still connected");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let (code, out) = run(&url, &["status"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("on its list"), "{out}");

    // A project that is not open is not opened for them either.
    let url = allow("lead");
    lab.ok(&["stop"]);
    let (code, out) = run(&url, &["status"]);
    assert_eq!(code, 3, "{out}");
}

/// The desktop app opens the same address.
#[cfg(unix)]
fn desktop_at_an_entrance(lab: &Lab, ssh: &Path, url: &str) {
    use oxytalon_desktop::client::{Backend, ConnState, Endpoint, Msg, Reply};

    let bin = lab.bin.to_str().unwrap();
    let ep = Endpoint::remote_from(url, Some(bin), |k| {
        (k == "OXYTALON_SSH").then(|| ssh.to_str().unwrap().to_string())
    });
    let b = Backend::new(|| {}).unwrap();
    b.open(ep.unwrap(), true);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match b.rx.recv_timeout(left).expect("no status in time") {
            Msg::Conn(ConnState::Connected) => b.status(),
            Msg::Conn(ConnState::Failed(e)) => panic!("{e}"),
            Msg::Reply(Reply::Status(s)) => {
                // `/tmp` is a link on macOS, and the daemon names the real path.
                let full = std::fs::canonicalize(&lab.project).unwrap();
                assert_eq!(Path::new(&s.project), full);
                break;
            }
            Msg::Error { op, err } => panic!("{op}: {err}"),
            _ => {}
        }
    }
    b.close();
}
