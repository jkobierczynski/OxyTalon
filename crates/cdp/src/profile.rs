//! Throwaway browser profiles: a fresh `--user-data-dir` per launch, removed
//! when the browser exits, and stale ones (a crash, a browser left running
//! after `oxytalon browser` returned) removed on a later launch.
//!
//! Only directories this module created are ever removed: the name starts
//! with [`PREFIX`] and the directory holds the [`MARKER`] file.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Name prefix of every profile directory.
pub const PREFIX: &str = "oxytalon-browser-";
/// File written into every profile directory; nothing without it is removed.
pub const MARKER: &str = "oxytalon-profile.txt";
/// A profile younger than this is never swept: its browser may not have
/// taken its lock yet.
pub const SWEEP_MIN_AGE: Duration = Duration::from_secs(60);

/// Preferences written into every new profile (`Default/Preferences`), each
/// with the reason. Command-line switches cannot turn these off, and each
/// would otherwise send the tester's input or traffic to a third party
/// (refused by scope, but noise in history).
pub const PREFERENCES: &[(&str, bool, &str)] = &[
    (
        "signin.allowed",
        false,
        "no browser sign-in or Google account checks",
    ),
    (
        "search.suggest_enabled",
        false,
        "typing in the address bar is not sent to a search engine",
    ),
    (
        "credentials_enable_service",
        false,
        "no password manager prompts",
    ),
    (
        "profile.password_manager_enabled",
        false,
        "no password manager prompts",
    ),
    (
        "profile.password_manager_leak_detection",
        false,
        "submitted test credentials are not checked against a leak service",
    ),
    ("autofill.profile_enabled", false, "no address autofill"),
    ("autofill.credit_card_enabled", false, "no payment autofill"),
    (
        "safebrowsing.enabled",
        false,
        "no Safe Browsing lookups of visited URLs",
    ),
    (
        "translate.enabled",
        false,
        "no translation offers or requests",
    ),
    (
        "alternate_error_pages.enabled",
        false,
        "no navigation-error suggestions service",
    ),
    (
        "spellcheck.use_spelling_service",
        false,
        "typed text is not sent to a spelling service",
    ),
    (
        "url_keyed_anonymized_data_collection.enabled",
        false,
        "visited URLs are not collected",
    ),
    (
        "browser.check_default_browser",
        false,
        "no default-browser prompt",
    ),
];

/// `Default/Preferences` content for [`PREFERENCES`], plus no network
/// prediction (`net.network_prediction_options` 2: no prefetch or preconnect).
pub fn preferences_json() -> String {
    let mut root = serde_json::Map::new();
    let mut set = |path: &str, value: serde_json::Value| {
        let mut node = &mut root;
        let mut parts = path.split('.').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                node.insert(part.to_string(), value.clone());
            } else {
                node = node
                    .entry(part)
                    .or_insert_with(|| serde_json::Value::Object(Default::default()))
                    .as_object_mut()
                    .expect("preference paths do not overlap with values");
            }
        }
    };
    for (path, value, _) in PREFERENCES {
        set(path, serde_json::Value::Bool(*value));
    }
    set("net.network_prediction_options", serde_json::json!(2));
    serde_json::Value::Object(root).to_string()
}

/// A profile directory created for one launch.
#[derive(Debug)]
pub struct Profile {
    dir: PathBuf,
}

impl Profile {
    /// Create a new, empty profile directory under `root` (owner-only on Unix).
    pub fn create(root: &Path) -> std::io::Result<Profile> {
        std::fs::create_dir_all(root)?;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for attempt in 0u32..100 {
            let dir = root.join(format!(
                "{PREFIX}{}-{:x}{attempt}",
                std::process::id(),
                nanos
            ));
            let b = std::fs::DirBuilder::new();
            #[cfg(unix)]
            let b = {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = b;
                b.mode(0o700);
                b
            };
            match b.create(&dir) {
                Ok(()) => {
                    std::fs::write(
                        dir.join(MARKER),
                        "OxyTalon managed-browser profile. Removed when the browser exits, \
                         or by the next `oxytalon browser` if it was left behind.\n",
                    )?;
                    std::fs::create_dir(dir.join("Default"))?;
                    std::fs::write(dir.join("Default").join("Preferences"), preferences_json())?;
                    return Ok(Profile { dir });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::other(
            "could not create a unique profile directory",
        ))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Remove the profile. A browser's helper processes can hold files for a
    /// moment after it exits (Windows), so this retries for a few seconds.
    pub fn remove(&self) -> std::io::Result<()> {
        remove_retrying(&self.dir, Duration::from_secs(5))
    }
}

/// Remove the profile directory `dir`, trying again for `patience` while
/// helper processes of its browser still write to it.
pub fn remove_retrying(dir: &Path, patience: Duration) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + patience;
    loop {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if std::time::Instant::now() >= deadline => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// [`remove_retrying`], then look for `watch` whether `dir` comes back, and
/// remove it again. A helper process that outlives its browser for a moment
/// can write its cache just after the removal, and makes the directory again
/// for it; without [`MARKER`] no later [`sweep`] would take that one away.
pub fn remove_for_good(dir: &Path, patience: Duration, watch: Duration) -> std::io::Result<()> {
    remove_retrying(dir, patience)?;
    let end = std::time::Instant::now() + watch;
    while std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
        if dir.exists() {
            remove_retrying(dir, patience)?;
        }
    }
    Ok(())
}

/// Where profiles go for `browser`: the system temp dir, except for a snap
/// (Ubuntu's Chromium), which sees a private `/tmp`; there they go under
/// `~/snap/<name>/common`, which both the snap and OxyTalon can see.
pub fn root_for(browser: &Path) -> PathBuf {
    if cfg!(target_os = "linux")
        && browser.starts_with("/snap/")
        && let (Some(home), Some(name)) = (std::env::var_os("HOME"), browser.file_name())
    {
        return Path::new(&home)
            .join("snap")
            .join(name)
            .join("common")
            .join("oxytalon");
    }
    std::env::temp_dir()
}

/// Remove profiles under `root` whose browser is gone, if older than
/// `min_age`. Returns the directories removed. Errors are skipped: a profile
/// that cannot be removed now is tried again next time.
pub fn sweep(root: &Path, min_age: Duration) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let ours = entry.file_name().to_string_lossy().starts_with(PREFIX)
            // A real directory, not a link to one.
            && entry.file_type().is_ok_and(|t| t.is_dir())
            && dir.join(MARKER).is_file();
        if !ours {
            continue;
        }
        let age = std::fs::metadata(dir.join(MARKER))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .unwrap_or(Duration::ZERO);
        if age < min_age || in_use(&dir) {
            continue;
        }
        if remove_retrying(&dir, Duration::ZERO).is_ok() {
            removed.push(dir);
        }
    }
    removed
}

/// Whether a browser still runs on this profile, judged by Chromium's own
/// process-singleton lock.
///
/// - Windows: Chromium keeps `lockfile` open without delete sharing while it
///   runs and deletes it on close (also when it crashes, as the OS closes
///   the handle). So: if the file exists and cannot be deleted, it is in use.
/// - Linux and macOS: `SingletonLock` is a symbolic link to `<host>-<pid>`,
///   removed on a clean exit. If it is there, the process is checked.
/// - An isolated browser's process has another number inside than outside,
///   so there the socket of [`crate::isolate`] tells: somebody answers on
///   it while the browser runs.
pub fn in_use(dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let socket = dir.join(crate::isolate::SOCKET_NAME);
        if std::fs::symlink_metadata(&socket).is_ok() {
            return std::os::unix::net::UnixStream::connect(&socket).is_ok();
        }
    }
    let lockfile = dir.join("lockfile");
    if std::fs::symlink_metadata(&lockfile).is_ok() {
        match std::fs::remove_file(&lockfile) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    match std::fs::read_link(dir.join("SingletonLock")) {
        Ok(target) => {
            let target = target.to_string_lossy().into_owned();
            match target
                .rsplit_once('-')
                .and_then(|(_, pid)| pid.parse::<u32>().ok())
            {
                Some(pid) => process_alive(pid),
                // Not a format we know: leave it alone.
                None => true,
            }
        }
        Err(_) => false,
    }
}

/// Whether a process with this id exists (Unix). A recycled id only delays
/// the cleanup.
#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    if Path::new("/proc/self/stat").exists() {
        // Linux. An exited process that is not reaped yet (a zombie) is gone.
        return match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit_once(')')
                .is_none_or(|(_, rest)| !rest.trim_start().starts_with(['Z', 'X'])),
            Err(_) => false,
        };
    }
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        // Cannot tell: assume it runs.
        .unwrap_or(true)
}

/// Windows uses `lockfile`, not `SingletonLock`; if one is there anyway,
/// assume the browser runs.
#[cfg(not(unix))]
fn process_alive(_pid: u32) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_and_remove() {
        let root = tempfile::tempdir().unwrap();
        let a = Profile::create(root.path()).unwrap();
        let b = Profile::create(root.path()).unwrap();
        assert_ne!(a.dir(), b.dir(), "a fresh directory per launch");
        assert!(a.dir().starts_with(root.path()));
        assert!(
            a.dir()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(PREFIX)
        );
        assert!(a.dir().join(MARKER).is_file());
        let prefs: serde_json::Value = serde_json::from_slice(
            &std::fs::read(a.dir().join("Default").join("Preferences")).unwrap(),
        )
        .unwrap();
        assert_eq!(prefs["search"]["suggest_enabled"], false);
        assert_eq!(prefs["profile"]["password_manager_leak_detection"], false);
        assert_eq!(prefs["profile"]["password_manager_enabled"], false);
        assert_eq!(prefs["signin"]["allowed"], false);
        assert_eq!(prefs["net"]["network_prediction_options"], 2);
        for (path, _, why) in PREFERENCES {
            let v = path.split('.').fold(&prefs, |v, k| &v[k]);
            assert_eq!(v, &serde_json::Value::Bool(false), "{path}");
            assert!(!why.is_empty());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(a.dir()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        std::fs::create_dir_all(a.dir().join("Default/Cache")).unwrap();
        std::fs::write(a.dir().join("Default/Cache/x"), b"x").unwrap();
        a.remove().unwrap();
        assert!(!a.dir().exists());
        a.remove().unwrap(); // already gone: fine
        assert!(b.dir().exists());
    }

    /// What a browser's helper writes after the removal goes too.
    #[test]
    fn a_profile_that_comes_back_is_removed_again() {
        let root = tempfile::tempdir().unwrap();
        let p = Profile::create(root.path()).unwrap();
        let dir = p.dir().to_path_buf();
        let late = std::thread::spawn({
            let dir = dir.clone();
            move || {
                while dir.exists() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let cache = dir.join("Default/Cache");
                std::fs::create_dir_all(&cache).unwrap();
                // The removal may already be at it again.
                let _ = std::fs::write(cache.join("index"), b"x");
            }
        });
        remove_for_good(&dir, Duration::from_secs(5), Duration::from_secs(2)).unwrap();
        late.join().unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn sweep_removes_only_our_stale_profiles() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        let stale = Profile::create(r).unwrap();
        // Not ours: the prefix without the marker, and an unrelated dir.
        let lookalike = r.join(format!("{PREFIX}lookalike"));
        std::fs::create_dir(&lookalike).unwrap();
        let other = r.join("someone-else");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join(MARKER), b"").unwrap();
        // A file with the prefix.
        std::fs::write(r.join(format!("{PREFIX}file")), b"").unwrap();

        // Too young: kept.
        assert!(sweep(r, Duration::from_secs(3600)).is_empty());
        assert!(stale.dir().exists());

        let removed = sweep(r, Duration::ZERO);
        assert_eq!(removed, vec![stale.dir().to_path_buf()]);
        assert!(!stale.dir().exists());
        assert!(lookalike.exists() && other.exists());
        assert!(r.join(format!("{PREFIX}file")).exists());
    }

    /// A link named like a profile, pointing at a directory with the
    /// marker, is not followed or removed.
    #[cfg(unix)]
    #[test]
    fn sweep_does_not_follow_links() {
        let root = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::write(target.path().join(MARKER), b"").unwrap();
        std::fs::write(target.path().join("precious"), b"").unwrap();
        let link = root.path().join(format!("{PREFIX}link"));
        std::os::unix::fs::symlink(target.path(), &link).unwrap();
        assert!(sweep(root.path(), Duration::ZERO).is_empty());
        assert!(target.path().join("precious").exists());
    }

    /// Chromium's Unix lock: a link to `<host>-<pid>`.
    #[cfg(unix)]
    #[test]
    fn singleton_lock_of_a_live_or_dead_process() {
        let root = tempfile::tempdir().unwrap();
        let live = Profile::create(root.path()).unwrap();
        std::os::unix::fs::symlink(
            format!("my-host-name-{}", std::process::id()),
            live.dir().join("SingletonLock"),
        )
        .unwrap();
        assert!(in_use(live.dir()));

        // A process that has exited and been reaped.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = child.id();
        child.wait().unwrap();
        assert!(!process_alive(dead_pid));
        // On Linux, an exited process that is not reaped yet counts as gone.
        if cfg!(target_os = "linux") {
            let mut zombie = std::process::Command::new("true").spawn().unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while process_alive(zombie.id()) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "zombie counted as alive"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            zombie.wait().unwrap();
        }
        let dead = Profile::create(root.path()).unwrap();
        std::os::unix::fs::symlink(
            format!("my-host-{dead_pid}"),
            dead.dir().join("SingletonLock"),
        )
        .unwrap();
        assert!(!in_use(dead.dir()));

        let odd = Profile::create(root.path()).unwrap();
        std::os::unix::fs::symlink("no-pid-here", odd.dir().join("SingletonLock")).unwrap();
        assert!(in_use(odd.dir()), "unknown lock format: keep");

        let removed = sweep(root.path(), Duration::ZERO);
        assert_eq!(removed, vec![dead.dir().to_path_buf()]);
        assert!(live.dir().exists() && odd.dir().exists());
    }

    /// Chromium's Windows lock: `lockfile`, left behind only if nothing
    /// holds it (a crash closes the handle). Here nothing does.
    #[test]
    fn leftover_lockfile_is_not_in_use() {
        let root = tempfile::tempdir().unwrap();
        let p = Profile::create(root.path()).unwrap();
        std::fs::write(p.dir().join("lockfile"), b"").unwrap();
        assert!(!in_use(p.dir()));
    }

    /// A lockfile that is held open without delete sharing is in use.
    #[cfg(windows)]
    #[test]
    fn held_lockfile_is_in_use() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = tempfile::tempdir().unwrap();
        let p = Profile::create(root.path()).unwrap();
        const FILE_SHARE_READ: u32 = 1;
        let held = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(FILE_SHARE_READ)
            .open(p.dir().join("lockfile"))
            .unwrap();
        assert!(in_use(p.dir()));
        assert!(sweep(root.path(), Duration::ZERO).is_empty());
        drop(held);
        assert!(!in_use(p.dir()));
    }

    #[test]
    fn temp_root_by_default() {
        assert_eq!(
            root_for(Path::new("/usr/bin/chromium")),
            std::env::temp_dir()
        );
    }
}
