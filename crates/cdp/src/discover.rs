//! Finding a Chromium-family browser: Google Chrome, Chromium, Microsoft
//! Edge, Brave, in that order, in their standard install locations (and on
//! `PATH`). Only the file system is probed; nothing is launched to find out.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use oxytalon_model::{Error, ErrorCode};

/// Environment variable that names the browser to use (`--browser` wins).
pub const BROWSER_ENV: &str = "OXYTALON_BROWSER";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    MacOs,
    Windows,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else {
            Os::Linux
        }
    }
}

/// A browser executable that was found.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Browser {
    /// "Google Chrome", "Chromium", "Microsoft Edge", "Brave" or, for a path
    /// given by the user, the file name.
    pub name: String,
    pub path: PathBuf,
}

/// One place to look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub name: &'static str,
    pub path: PathBuf,
}

/// Executable names on `PATH` (Linux), per browser, in order of preference.
const LINUX_NAMES: &[(&str, &[&str])] = &[
    ("Google Chrome", &["google-chrome-stable", "google-chrome"]),
    ("Chromium", &["chromium", "chromium-browser"]),
    (
        "Microsoft Edge",
        &["microsoft-edge-stable", "microsoft-edge"],
    ),
    ("Brave", &["brave-browser", "brave"]),
];

/// Install locations that are not always on `PATH` (Linux).
const LINUX_FIXED: &[(&str, &str)] = &[
    ("Google Chrome", "/opt/google/chrome/chrome"),
    ("Chromium", "/snap/bin/chromium"),
    ("Microsoft Edge", "/opt/microsoft/msedge/msedge"),
    ("Brave", "/opt/brave.com/brave/brave"),
];

/// Directories searched on Linux even when `PATH` lacks them.
const LINUX_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin", "/snap/bin"];

const MACOS_APPS: &[(&str, &str)] = &[
    (
        "Google Chrome",
        "Google Chrome.app/Contents/MacOS/Google Chrome",
    ),
    ("Chromium", "Chromium.app/Contents/MacOS/Chromium"),
    (
        "Microsoft Edge",
        "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ),
    ("Brave", "Brave Browser.app/Contents/MacOS/Brave Browser"),
];

/// Relative to `%ProgramFiles%`, `%ProgramFiles(x86)%` and `%LOCALAPPDATA%`
/// (per-user installs).
const WINDOWS_APPS: &[(&str, &[&str])] = &[
    (
        "Google Chrome",
        &["Google", "Chrome", "Application", "chrome.exe"],
    ),
    ("Chromium", &["Chromium", "Application", "chrome.exe"]),
    (
        "Microsoft Edge",
        &["Microsoft", "Edge", "Application", "msedge.exe"],
    ),
    (
        "Brave",
        &["BraveSoftware", "Brave-Browser", "Application", "brave.exe"],
    ),
];
const WINDOWS_ROOTS: &[&str] = &[
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "LOCALAPPDATA",
];

/// Split a `PATH`-style list the way `os` does (`;` on Windows, `:`
/// elsewhere), so the result does not depend on the machine running this.
fn split_path_list(os: Os, value: &std::ffi::OsStr) -> Vec<PathBuf> {
    let sep = if os == Os::Windows { ';' } else { ':' };
    value
        .to_string_lossy()
        .split(sep)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn join(root: &Path, parts: &[&str]) -> PathBuf {
    parts.iter().fold(root.to_path_buf(), |p, s| p.join(s))
}

fn push(out: &mut Vec<Candidate>, name: &'static str, path: PathBuf) {
    if !out.iter().any(|c| c.path == path) {
        out.push(Candidate { name, path });
    }
}

/// Every place to look on `os`, in order. `env` reads an environment
/// variable (`PATH`, `HOME`, `ProgramFiles`...).
pub fn candidates(os: Os, env: &dyn Fn(&str) -> Option<OsString>) -> Vec<Candidate> {
    let mut out = Vec::new();
    match os {
        Os::Linux => {
            let mut dirs: Vec<PathBuf> = env("PATH")
                .map(|p| split_path_list(os, &p))
                .unwrap_or_default();
            for d in LINUX_DIRS {
                let d = PathBuf::from(d);
                if !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
            for (name, exes) in LINUX_NAMES {
                for exe in *exes {
                    // Relative entries would depend on the working directory.
                    for d in dirs.iter().filter(|d| d.has_root()) {
                        push(&mut out, name, d.join(exe));
                    }
                }
                for (n, p) in LINUX_FIXED.iter().filter(|(n, _)| n == name) {
                    push(&mut out, n, PathBuf::from(p));
                }
            }
        }
        Os::MacOs => {
            let mut roots = vec![PathBuf::from("/Applications")];
            if let Some(home) = env("HOME") {
                roots.push(Path::new(&home).join("Applications"));
            }
            for (name, app) in MACOS_APPS {
                for r in &roots {
                    push(&mut out, name, r.join(app));
                }
            }
        }
        Os::Windows => {
            let roots: Vec<PathBuf> = WINDOWS_ROOTS
                .iter()
                .filter_map(|v| env(v))
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .collect();
            for (name, parts) in WINDOWS_APPS {
                for r in &roots {
                    push(&mut out, name, join(r, parts));
                }
            }
        }
    }
    out
}

/// Find the browser to launch: `explicit` (`--browser`), else
/// `$OXYTALON_BROWSER`, else the first standard location that exists.
pub fn find(explicit: Option<&Path>) -> Result<Browser, Error> {
    find_with(explicit, Os::current(), &|k| std::env::var_os(k), &|p| {
        p.is_file()
    })
}

/// [`find`] with the platform, environment and file test supplied (tests).
pub fn find_with(
    explicit: Option<&Path>,
    os: Os,
    env: &dyn Fn(&str) -> Option<OsString>,
    is_file: &dyn Fn(&Path) -> bool,
) -> Result<Browser, Error> {
    let from_env = env(BROWSER_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    if let Some((given, source)) = explicit
        .map(|p| (p.to_path_buf(), "--browser"))
        .or(from_env.map(|p| (p, BROWSER_ENV)))
    {
        return given_browser(&given, source, os, env, is_file);
    }
    let all = candidates(os, env);
    if let Some(c) = all.iter().find(|c| is_file(&c.path)) {
        return Ok(Browser {
            name: c.name.to_string(),
            path: c.path.clone(),
        });
    }
    let looked: Vec<String> = all
        .iter()
        .map(|c| format!("  {}", c.path.display()))
        .collect();
    Err(Error::new(
        ErrorCode::NotFound,
        format!(
            "no Chromium-family browser found (Google Chrome, Chromium, Microsoft Edge or Brave). \
             Install one, or pass --browser PATH (or set {BROWSER_ENV}). Looked in:\n{}",
            looked.join("\n")
        ),
    ))
}

/// A browser named by the user: a path, or a bare name looked up on `PATH`.
fn given_browser(
    given: &Path,
    source: &str,
    os: Os,
    env: &dyn Fn(&str) -> Option<OsString>,
    is_file: &dyn Fn(&Path) -> bool,
) -> Result<Browser, Error> {
    let named = |path: PathBuf| Browser {
        name: path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        path,
    };
    if is_file(given) {
        return Ok(named(given.to_path_buf()));
    }
    let bare = given.components().count() == 1 && !given.has_root();
    if bare && let Some(path) = env("PATH") {
        for dir in split_path_list(os, &path) {
            let mut p = dir.join(given);
            if is_file(&p) {
                return Ok(named(p));
            }
            if os == Os::Windows && given.extension().is_none() {
                p.set_extension("exe");
                if is_file(&p) {
                    return Ok(named(p));
                }
            }
        }
    }
    Err(Error::new(
        ErrorCode::NotFound,
        format!(
            "browser {} (from {source}) not found{}",
            given.display(),
            if bare { " as a file or on PATH" } else { "" }
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
        let m: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        move |k| m.get(k).cloned()
    }

    fn files(paths: &[PathBuf]) -> impl Fn(&Path) -> bool + use<> {
        let set: Vec<PathBuf> = paths.to_vec();
        move |p| set.iter().any(|f| f == p)
    }

    #[test]
    fn linux_prefers_chrome_and_searches_path() {
        let e = env(&[("PATH", "/home/t/bin:relative/dir:/usr/bin")]);
        let c = candidates(Os::Linux, &e);
        assert_eq!(c[0].path, PathBuf::from("/home/t/bin/google-chrome-stable"));
        assert!(
            !c.iter().any(|c| c.path.starts_with("relative")),
            "relative PATH entries are skipped"
        );
        assert!(
            c.iter()
                .any(|c| c.path == Path::new("/opt/google/chrome/chrome"))
        );
        assert!(c.iter().any(|c| c.path == Path::new("/snap/bin/chromium")));
        // /usr/bin is listed once even though it is on PATH and in LINUX_DIRS.
        let n = c
            .iter()
            .filter(|c| c.path == Path::new("/usr/bin/chromium"))
            .count();
        assert_eq!(n, 1);

        // Chromium and Brave installed: Chromium wins (Chrome-family order).
        let found = find_with(
            None,
            Os::Linux,
            &e,
            &files(&[
                PathBuf::from("/opt/brave.com/brave/brave"),
                PathBuf::from("/usr/bin/chromium"),
            ]),
        )
        .unwrap();
        assert_eq!(found.name, "Chromium");
        assert_eq!(found.path, PathBuf::from("/usr/bin/chromium"));

        // Only Edge in its own directory.
        let found = find_with(
            None,
            Os::Linux,
            &e,
            &files(&[PathBuf::from("/opt/microsoft/msedge/msedge")]),
        )
        .unwrap();
        assert_eq!(found.name, "Microsoft Edge");
    }

    #[test]
    fn macos_application_bundles() {
        let e = env(&[("HOME", "/Users/t")]);
        let brave =
            PathBuf::from("/Users/t/Applications/Brave Browser.app/Contents/MacOS/Brave Browser");
        let found = find_with(None, Os::MacOs, &e, &files(std::slice::from_ref(&brave))).unwrap();
        assert_eq!(found.name, "Brave");
        assert_eq!(found.path, brave);
        let c = candidates(Os::MacOs, &e);
        assert_eq!(
            c[0].path,
            PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        );
    }

    #[test]
    fn windows_program_files_and_per_user_installs() {
        let e = env(&[
            ("ProgramFiles", r"C:\Program Files"),
            ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            ("LOCALAPPDATA", r"C:\Users\t\AppData\Local"),
        ]);
        let c = candidates(Os::Windows, &e);
        let edge = join(
            Path::new(r"C:\Program Files (x86)"),
            &["Microsoft", "Edge", "Application", "msedge.exe"],
        );
        let user_chrome = join(
            Path::new(r"C:\Users\t\AppData\Local"),
            &["Google", "Chrome", "Application", "chrome.exe"],
        );
        assert!(c.iter().any(|c| c.path == edge));
        let found = find_with(
            None,
            Os::Windows,
            &e,
            &files(&[edge.clone(), user_chrome.clone()]),
        )
        .unwrap();
        assert_eq!(found.name, "Google Chrome", "Chrome before Edge");
        assert_eq!(found.path, user_chrome);
    }

    #[test]
    fn explicit_browser_and_env_override() {
        let custom = PathBuf::from("/srv/cft/chrome");
        let e = env(&[(BROWSER_ENV, "/srv/cft/chrome"), ("PATH", "/usr/bin")]);
        let both = files(&[custom.clone(), PathBuf::from("/usr/bin/chromium")]);
        // The env var wins over discovery.
        let found = find_with(None, Os::Linux, &e, &both).unwrap();
        assert_eq!(found.path, custom);
        assert_eq!(found.name, "chrome");
        // --browser wins over the env var.
        let found = find_with(Some(Path::new("/usr/bin/chromium")), Os::Linux, &e, &both).unwrap();
        assert_eq!(found.path, PathBuf::from("/usr/bin/chromium"));
        // A bare name is looked up on PATH.
        let found = find_with(Some(Path::new("chromium")), Os::Linux, &e, &both).unwrap();
        assert_eq!(found.path, PathBuf::from("/usr/bin/chromium"));
        // On Windows, `.exe` may be left out.
        let we = env(&[("PATH", r"D:\bin;C:\tools")]);
        let exe = Path::new(r"C:\tools").join("thorium.exe");
        let found = find_with(
            Some(Path::new("thorium")),
            Os::Windows,
            &we,
            &files(std::slice::from_ref(&exe)),
        )
        .unwrap();
        assert_eq!(found.path, exe);
        // A missing explicit browser is an error, not a fallback to discovery.
        let err = find_with(Some(Path::new("/nope/chrome")), Os::Linux, &e, &both).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(err.message.contains("/nope/chrome") && err.message.contains("--browser"));
    }

    #[test]
    fn not_found_lists_where_it_looked() {
        let e = env(&[("PATH", "/home/t/bin")]);
        let err = find_with(None, Os::Linux, &e, &|_| false).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        for p in [
            Path::new("/home/t/bin").join("google-chrome"),
            Path::new("/usr/bin").join("chromium"),
            PathBuf::from("/opt/microsoft/msedge/msedge"),
            PathBuf::from("/opt/brave.com/brave/brave"),
        ] {
            let p = p.display().to_string();
            assert!(
                err.message.contains(&p),
                "{p} missing from: {}",
                err.message
            );
        }
        assert!(err.message.contains(BROWSER_ENV));
    }

    /// Real discovery on this machine never panics; with a browser on the
    /// runner it finds one.
    #[test]
    fn real_discovery_runs() {
        match find(None) {
            Ok(b) => assert!(b.path.is_file()),
            Err(e) => assert_eq!(e.code, ErrorCode::NotFound),
        }
    }
}
