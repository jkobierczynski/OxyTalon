//! Isolation on Linux: the browser runs inside bubblewrap (`bwrap`), in
//! namespaces of its own.
//!
//! It sees an empty home, the system's programs and fonts read-only, its own
//! profile, and nothing else of the machine: no other files, no other
//! processes, no session bus, keyring, sound or devices. Its network
//! namespace has only a loopback of its own, on which [`relay`] listens and
//! passes connections on to the project's proxy through a Unix socket. So a
//! page that takes over the whole browser still reaches the proxy only,
//! where scope is checked, and no other port of this machine.
//!
//! Chromium's own sandbox stays on inside: it needs user namespaces there.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode};

use super::{Command, SOCKET_NAME, Spec};

/// Where the browser finds the proxy inside.
const INSIDE_PROXY: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 18080);
const PROFILE: &str = "/profile";
const HOME: &str = "/home/browser";
const RUN: &str = "/run/browser";
const RELAY: &str = "/run/browser/oxytalon";
const SOCKET: &str = "/run/browser/proxy.sock";
/// Connections one browser may have open at a time.
const MAX_CONNECTIONS: usize = 1024;

/// Configuration a browser reads outside `/usr`; what is not there is left
/// out. Policies are kept: an administrator set them.
const ETC: &[&str] = &[
    "/etc/alternatives",
    "/etc/brave",
    "/etc/chromium",
    "/etc/chromium.d",
    "/etc/fonts",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/opt/chrome",
    "/etc/opt/edge",
];

/// What the isolation of one running browser needs outside of it.
#[derive(Debug)]
pub(super) struct Outside {
    stop: Arc<AtomicBool>,
    socket: PathBuf,
}

impl Drop for Outside {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the thread, which then ends.
        let _ = UnixStream::connect(&self.socket);
    }
}

/// The screen a browser window is drawn on.
#[derive(Debug, PartialEq, Eq)]
enum Screen {
    None,
    Wayland(PathBuf),
    X11 {
        number: String,
        auth: Option<PathBuf>,
    },
}

pub(super) fn check(browser: &Path) -> Result<(), Error> {
    if crate::args::running_as_root() {
        return Err(Error::invalid(
            "an isolated browser keeps Chromium's own sandbox, which does not start as root: \
             run this as an ordinary user",
        ));
    }
    bwrap()?;
    own_directory(browser, home().as_deref())?;
    Ok(())
}

pub(super) fn prepare(spec: &Spec<'_>) -> Result<super::Isolation, Error> {
    let bwrap = bwrap()?;
    let helper = spec.helper.ok_or_else(|| {
        Error::internal("an isolated browser needs the path of the oxytalon program")
    })?;
    let helper = canonical(helper)?;
    let screen = screen(spec.headless, &|n| std::env::var_os(n))?;
    let mut notes = Vec::new();
    if matches!(screen, Screen::X11 { .. }) {
        notes.push(
            "the window is on X11, where every program can watch and control the others' \
             windows and keys, an isolated browser too; a Wayland session does not allow that"
                .to_string(),
        );
    }
    let browser = own_directory(spec.browser, home().as_deref())?;
    let args = arguments(&browser, &helper, spec.profile, &screen);
    let socket = spec.profile.join(SOCKET_NAME);
    let outside = forward(&socket, spec.proxy).map_err(|e| {
        Error::internal(format!(
            "cannot make the isolated browser's way to the proxy at {}: {e}",
            socket.display()
        ))
    })?;
    Ok(super::Isolation {
        by: "bubblewrap",
        notes,
        proxy: INSIDE_PROXY,
        profile: PROFILE.into(),
        command: Command {
            program: bwrap,
            args,
        },
        keeper: super::Keeper::new().map_err(|e| Error::internal(e.to_string()))?,
        _outside: outside,
    })
}

/// What a failed start means, when it is something the person can change.
pub(super) fn explain(output: &str) -> Option<&'static str> {
    const NAMESPACES: &[&str] = &[
        "setting up uid map",
        "No permissions to creat",
        "Creating new namespace failed",
        "SUID sandbox helper",
        "No usable sandbox",
        "Failed to move to new namespace",
    ];
    NAMESPACES.iter().any(|n| output.contains(n)).then_some(
        "this system does not let bubblewrap, or the browser inside it, make user namespaces, \
         which both sandboxes are built on; nothing was started without them. On Ubuntu 23.10 \
         and later an AppArmor profile for bwrap allows it: see \"Isolated browser\" in \
         docs/FEATURES.md",
    )
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

fn bwrap() -> Result<PathBuf, Error> {
    // Not from `PATH`: this program is the wall.
    ["/usr/bin/bwrap", "/usr/local/bin/bwrap", "/bin/bwrap"]
        .iter()
        .map(PathBuf::from)
        .chain(["/run/current-system/sw/bin/bwrap".into()])
        .find(|p| p.is_file())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                "an isolated browser needs bubblewrap, which is not installed: install the \
                 package `bubblewrap` (apt, dnf, pacman and zypper all have it under that name)",
            )
        })
}

fn canonical(p: &Path) -> Result<PathBuf, Error> {
    p.canonicalize()
        .map_err(|e| Error::new(ErrorCode::NotFound, format!("{}: {e}", p.display())))
}

/// The browser's real path, whose directory is what the isolation shows of
/// the machine besides the system: refused when that holds more than a
/// browser.
fn own_directory(browser: &Path, home: Option<&Path>) -> Result<PathBuf, Error> {
    let real = canonical(browser)?;
    if browser.starts_with("/snap") || real.starts_with("/snap") || real.ends_with("bin/snap") {
        return Err(Error::invalid(format!(
            "{} is a snap, which starts only outside another sandbox: install Google Chrome, \
             Chromium, Edge or Brave as an ordinary package, or name one with --browser",
            browser.display()
        )));
    }
    let dir = real.parent().unwrap_or(Path::new("/"));
    let shared =
        |p: &Path| p.starts_with(dir) || p.canonicalize().is_ok_and(|p| p.starts_with(dir));
    if !real.starts_with("/usr")
        && (dir.parent().is_none()
            || dir.parent().is_some_and(|p| p.parent().is_none())
            || home.is_some_and(shared)
            || shared(&std::env::temp_dir()))
    {
        return Err(Error::invalid(format!(
            "{} lies beside other files, which an isolated browser would see: put it in a \
             directory of its own",
            real.display()
        )));
    }
    Ok(real)
}

/// Which screen to give the browser. Wayland first: its programs do not see
/// each other's windows or keys.
fn screen(headless: bool, env: &dyn Fn(&str) -> Option<OsString>) -> Result<Screen, Error> {
    if headless {
        return Ok(Screen::None);
    }
    let env = |n: &str| env(n).filter(|v| !v.is_empty());
    if let Some(w) = env("WAYLAND_DISPLAY") {
        let socket = match env("XDG_RUNTIME_DIR") {
            Some(d) => Path::new(&d).join(&w),
            None => PathBuf::from(&w),
        };
        if socket.is_absolute() && socket.exists() {
            return Ok(Screen::Wayland(socket));
        }
    }
    let Some(display) = env("DISPLAY") else {
        return Err(Error::invalid(
            "there is no screen for the browser (neither WAYLAND_DISPLAY nor DISPLAY is set)",
        ));
    };
    let display = display.to_string_lossy();
    let number = display
        .strip_prefix("unix")
        .unwrap_or(&display)
        .strip_prefix(':')
        .and_then(|d| d.split('.').next())
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| {
            Error::invalid(format!(
                "the display {display:?} is reached over the network, which an isolated \
                 browser has none of"
            ))
        })?;
    let auth = env("XAUTHORITY")
        .map(PathBuf::from)
        .or_else(|| env("HOME").map(|h| Path::new(&h).join(".Xauthority")))
        .filter(|p| p.is_file());
    Ok(Screen::X11 {
        number: number.to_string(),
        auth,
    })
}

/// `bwrap`'s arguments up to and including the browser.
fn arguments(browser: &Path, helper: &Path, profile: &Path, screen: &Screen) -> Vec<OsString> {
    let mut a: Vec<OsString> = Vec::new();
    let mut add = |parts: &[&OsStr]| a.extend(parts.iter().map(|p| p.to_os_string()));
    let s = OsStr::new::<str>;
    for flag in [
        "--unshare-all",
        // When OxyTalon ends, however it ends, so does all of this.
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ] {
        add(&[s(flag)]);
    }
    for (name, value) in [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", HOME),
        ("XDG_RUNTIME_DIR", RUN),
    ] {
        add(&[s("--setenv"), s(name), s(value)]);
    }
    for name in ["LANG", "LANGUAGE", "LC_ALL", "TZ"] {
        if let Some(v) = std::env::var_os(name) {
            add(&[s("--setenv"), s(name), &v]);
        }
    }
    add(&[s("--ro-bind"), s("/usr"), s("/usr")]);
    for dir in ["/bin", "/sbin", "/lib", "/lib32", "/lib64"] {
        if let Ok(to) = std::fs::read_link(dir) {
            add(&[s("--symlink"), to.as_os_str(), s(dir)]);
        } else {
            add(&[s("--ro-bind-try"), s(dir), s(dir)]);
        }
    }
    for dir in ETC.iter().chain(&["/nix/store"]) {
        add(&[s("--ro-bind-try"), s(dir), s(dir)]);
    }
    for part in [
        ["--proc", "/proc"],
        ["--dev", "/dev"],
        ["--tmpfs", "/dev/shm"],
        ["--tmpfs", "/tmp"],
        ["--dir", HOME],
        ["--dir", RUN],
    ] {
        add(&part.map(s));
    }
    if !browser.starts_with("/usr") {
        let dir = browser.parent().unwrap_or(browser).as_os_str();
        add(&[s("--ro-bind"), dir, dir]);
    }
    add(&[s("--bind"), profile.as_os_str(), s(PROFILE)]);
    add(&[s("--ro-bind"), helper.as_os_str(), s(RELAY)]);
    add(&[
        s("--ro-bind"),
        profile.join(SOCKET_NAME).as_os_str(),
        s(SOCKET),
    ]);
    match screen {
        Screen::None => {}
        Screen::Wayland(socket) => {
            let inside = format!("{RUN}/wayland-0");
            add(&[s("--ro-bind"), socket.as_os_str(), s(&inside)]);
            add(&[s("--setenv"), s("WAYLAND_DISPLAY"), s("wayland-0")]);
        }
        Screen::X11 { number, auth } => {
            let socket = format!("/tmp/.X11-unix/X{number}");
            add(&[s("--ro-bind"), s(&socket), s(&socket)]);
            add(&[s("--setenv"), s("DISPLAY"), s(&format!(":{number}"))]);
            if let Some(auth) = auth {
                let inside = format!("{RUN}/xauthority");
                add(&[s("--ro-bind"), auth.as_os_str(), s(&inside)]);
                add(&[s("--setenv"), s("XAUTHORITY"), s(&inside)]);
            }
        }
    }
    add(&[s("--chdir"), s(PROFILE), s("--"), s(RELAY)]);
    add(&[
        s(super::RELAY_COMMAND),
        s(&INSIDE_PROXY.to_string()),
        s(SOCKET),
        browser.as_os_str(),
    ]);
    // No screen card inside: the browser draws with the processor.
    add(&[s("--disable-gpu")]);
    if matches!(screen, Screen::Wayland(_)) {
        add(&[s("--ozone-platform=wayland")]);
    }
    a
}

/// The outside half: whatever connects to `socket` gets a connection to
/// `proxy`, and nothing else. This is OxyTalon's own proxy on loopback, not
/// a target.
fn forward(socket: &Path, proxy: SocketAddr) -> std::io::Result<Outside> {
    let listener = UnixListener::bind(socket)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("oxytalon-isolated-proxy".into())
        .spawn(move || {
            let open = Arc::new(AtomicUsize::new(0));
            while let Ok((from, _)) = accept(|| listener.accept()) {
                if stopped.load(Ordering::SeqCst) {
                    return;
                }
                join(&open, from, move || TcpStream::connect(proxy));
            }
        })?;
    Ok(Outside {
        stop,
        socket: socket.to_path_buf(),
    })
}

/// The inside half, in the browser's own namespaces: listen on `listen`,
/// pass connections to `socket`, run the browser and give its exit code.
/// Everything inside ends when this does. Blocking.
pub fn relay(listen: SocketAddr, socket: &Path, command: &[OsString]) -> Result<i32, Error> {
    let failed = |what: &str, e: std::io::Error| Error::internal(format!("{what}: {e}"));
    let (program, args) = command
        .split_first()
        .ok_or_else(|| Error::invalid("no program to run"))?;
    if !listen.ip().is_loopback() {
        return Err(Error::invalid("the relay listens on loopback only"));
    }
    let listener = TcpListener::bind(listen).map_err(|e| failed("relay", e))?;
    let socket = socket.to_path_buf();
    std::thread::spawn(move || {
        let open = Arc::new(AtomicUsize::new(0));
        while let Ok((from, _)) = accept(|| listener.accept()) {
            let socket = socket.clone();
            join(&open, from, move || UnixStream::connect(socket));
        }
    });
    // The DevTools pipe is on fds 3 and 4 and goes on to the browser.
    let status = std::process::Command::new(program)
        .args(args)
        .status()
        .map_err(|e| failed(&program.to_string_lossy(), e))?;
    Ok(status.code().unwrap_or(1))
}

/// Accept again after an error that passes (too many open files, a client
/// that hung up).
fn accept<T>(mut accept: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut left = 200;
    loop {
        match accept() {
            Err(_) if left > 0 => {
                left -= 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            other => return other,
        }
    }
}

trait Stream: Read + Write + Send + Sized + 'static {
    fn twin(&self) -> std::io::Result<Self>;
    fn close(&self, how: Shutdown);
}

macro_rules! stream {
    ($t:ty) => {
        impl Stream for $t {
            fn twin(&self) -> std::io::Result<Self> {
                self.try_clone()
            }
            fn close(&self, how: Shutdown) {
                let _ = self.shutdown(how);
            }
        }
    };
}
stream!(TcpStream);
stream!(UnixStream);

/// Carry bytes both ways between `from` and what `connect` opens, on
/// threads of their own, until both sides are done.
fn join<A: Stream, B: Stream>(
    open: &Arc<AtomicUsize>,
    from: A,
    connect: impl FnOnce() -> std::io::Result<B> + Send + 'static,
) {
    if open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
        return;
    }
    open.fetch_add(1, Ordering::SeqCst);
    let count = Arc::clone(open);
    std::thread::spawn(move || {
        let _ = (|| {
            let to = connect()?;
            let (from2, to2) = (from.twin()?, to.twin()?);
            let back = std::thread::spawn(move || carry(to2, from2));
            carry(from, to);
            let _ = back.join();
            Ok::<_, std::io::Error>(())
        })();
        count.fetch_sub(1, Ordering::SeqCst);
    });
}

fn carry(mut from: impl Stream, mut to: impl Stream) {
    if std::io::copy(&mut from, &mut to).is_err() {
        // One direction broke: the other has nobody to talk to.
        from.close(Shutdown::Both);
        to.close(Shutdown::Both);
    } else {
        to.close(Shutdown::Write);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(a: &[OsString]) -> String {
        a.iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn only_the_profile_is_writable_and_nothing_personal_is_shown() {
        let a = arguments(
            Path::new("/opt/google/chrome/chrome"),
            Path::new("/home/me/bin/oxytalon"),
            Path::new("/tmp/oxytalon-browser-1"),
            &Screen::X11 {
                number: "7".into(),
                auth: Some("/home/me/.Xauthority".into()),
            },
        );
        let t = text(&a);
        assert!(t.starts_with("--unshare-all --die-with-parent --new-session --clearenv "));
        let writable: Vec<_> = a
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                let s = s.to_string_lossy();
                s.starts_with("--bind") || s.starts_with("--dev-bind")
            })
            .map(|(i, _)| text(&a[i + 1..i + 3]))
            .collect();
        assert_eq!(writable, ["/tmp/oxytalon-browser-1 /profile"]);
        for bad in [
            "--share-net",
            "--no-sandbox",
            "/run/user",
            "dbus",
            "/dev/dri",
        ] {
            assert!(!t.contains(bad), "{bad}");
        }
        // Of the home, the two files named and no directory.
        assert_eq!(t.matches("/home/me").count(), 2, "{t}");
        assert!(t.contains("--ro-bind /opt/google/chrome /opt/google/chrome"));
        assert!(t.contains("--ro-bind /tmp/.X11-unix/X7 /tmp/.X11-unix/X7"));
        assert!(t.contains(" -- /run/browser/oxytalon "));
    }

    #[test]
    fn a_browser_among_other_files_is_refused() {
        let home = tempfile::Builder::new().tempdir_in("/var/tmp").unwrap();
        let place = |p: &str| {
            let p = home.path().join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"").unwrap();
            p
        };
        let own = place("apps/chrome/chrome");
        assert_eq!(
            own_directory(&own, Some(home.path())).unwrap(),
            own.canonicalize().unwrap()
        );
        let loose = place("chrome");
        assert!(own_directory(&loose, Some(home.path())).is_err());
        // Through a link the real place counts.
        let link = home.path().join("apps/link");
        std::os::unix::fs::symlink(&loose, &link).unwrap();
        assert!(own_directory(&link, Some(home.path())).is_err());
        let above = place("chrome2");
        assert!(own_directory(&above, Some(&home.path().join("me"))).is_err());
        assert!(own_directory(Path::new("/no/such/browser"), None).is_err());
    }

    #[test]
    fn wayland_comes_first_and_a_network_display_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("wayland-1"), b"").unwrap();
        let run = dir.path().as_os_str().to_os_string();
        let with = |vars: Vec<(&'static str, OsString)>| {
            screen(false, &move |n| {
                vars.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone())
            })
        };
        assert_eq!(
            with(vec![
                ("WAYLAND_DISPLAY", "wayland-1".into()),
                ("XDG_RUNTIME_DIR", run.clone()),
                ("DISPLAY", ":0".into()),
            ])
            .unwrap(),
            Screen::Wayland(dir.path().join("wayland-1"))
        );
        // A stale name falls back to X11.
        assert_eq!(
            with(vec![
                ("WAYLAND_DISPLAY", "wayland-9".into()),
                ("XDG_RUNTIME_DIR", run),
                ("DISPLAY", ":12.0".into()),
            ])
            .unwrap(),
            Screen::X11 {
                number: "12".into(),
                auth: None
            }
        );
        for bad in ["localhost:10.0", "host:0", ":", ":../../x", ""] {
            assert!(with(vec![("DISPLAY", bad.into())]).is_err(), "{bad:?}");
        }
        assert!(with(vec![]).is_err());
        assert_eq!(screen(true, &|_| None).unwrap(), Screen::None);
    }

    #[test]
    fn a_connection_to_the_socket_reaches_the_proxy_only_while_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = proxy.local_addr().unwrap();
        let echo = std::thread::spawn(move || {
            let (mut c, _) = proxy.accept().unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).unwrap();
            c.write_all(&got).unwrap();
        });
        let path = dir.path().join("s");
        let outside = forward(&path, addr).unwrap();
        let mut c = UnixStream::connect(&path).unwrap();
        c.write_all(b"hello").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut back = String::new();
        c.read_to_string(&mut back).unwrap();
        assert_eq!(back, "hello");
        echo.join().unwrap();
        drop(outside);
        let gone = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(20));
            UnixStream::connect(&path).is_err()
        });
        assert!(gone, "still reachable");
    }

    #[test]
    fn a_missing_permission_is_explained() {
        assert!(explain("bwrap: setting up uid map: Permission denied").is_some());
        assert!(
            explain("The SUID sandbox helper binary was found, but is not configured correctly.")
                .is_some()
        );
        assert!(explain("cannot open shared object file").is_none());
    }
}
