//! The app's own small settings file: recent projects. It lives in the
//! user's config directory, found from environment variables only:
//! `%APPDATA%` on Windows, `~/Library/Application Support` on macOS,
//! `$XDG_CONFIG_HOME` or `~/.config` elsewhere. `OXYTALON_DESKTOP_CONFIG`
//! overrides the file path (tests, portable installs).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_RECENT: usize = 10;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// Most recent first.
    #[serde(default)]
    pub recent_projects: Vec<PathBuf>,
}

impl Config {
    /// Move `project` to the front of the recent list.
    pub fn touch(&mut self, project: &Path) {
        self.recent_projects.retain(|p| p != project);
        self.recent_projects.insert(0, project.to_path_buf());
        self.recent_projects.truncate(MAX_RECENT);
    }

    /// Read the file; a missing or unreadable file is an empty config.
    pub fn load(path: &Path) -> Config {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        // Write then rename, so a crash never leaves half a file.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)
    }
}

/// Where the config file lives, from the given environment lookup.
pub fn config_path_from(env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let get = |k: &str| env(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(p) = get("OXYTALON_DESKTOP_CONFIG") {
        return Some(p);
    }
    let dir = if cfg!(windows) {
        get("APPDATA")?
    } else if cfg!(target_os = "macos") {
        get("HOME")?.join("Library").join("Application Support")
    } else {
        get("XDG_CONFIG_HOME").or_else(|| get("HOME").map(|h| h.join(".config")))?
    };
    Some(dir.join("oxytalon").join("desktop.json"))
}

/// A default path for files the user exports (the CA certificate): in the
/// user's home directory on this machine, else the current directory.
/// Never in a project directory: the daemon may run elsewhere.
pub fn default_export_path(name: &str) -> PathBuf {
    default_export_path_from(name, |k| std::env::var(k).ok())
}

pub fn default_export_path_from(name: &str, env: impl Fn(&str) -> Option<String>) -> PathBuf {
    let home = env("HOME")
        .or_else(|| env("USERPROFILE"))
        .filter(|h| !h.is_empty());
    match home {
        Some(h) => PathBuf::from(h).join(name),
        None => PathBuf::from(name),
    }
}

pub fn config_path() -> Option<PathBuf> {
    config_path_from(|k| std::env::var(k).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_projects_are_unique_and_bounded() {
        let mut c = Config::default();
        for i in 0..12 {
            c.touch(Path::new(&format!("/p{i}")));
        }
        c.touch(Path::new("/p5"));
        assert_eq!(c.recent_projects.len(), MAX_RECENT);
        assert_eq!(c.recent_projects[0], Path::new("/p5"));
        assert_eq!(
            c.recent_projects
                .iter()
                .filter(|p| **p == Path::new("/p5"))
                .count(),
            1
        );
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("desktop.json");
        assert_eq!(Config::load(&path), Config::default());
        let mut c = Config::default();
        c.touch(Path::new("/x/y"));
        c.save(&path).unwrap();
        assert_eq!(Config::load(&path), c);
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(Config::load(&path), Config::default());
    }

    #[test]
    fn export_path_is_in_home() {
        let p = default_export_path_from("ca.pem", |k| (k == "USERPROFILE").then(|| "/u".into()));
        assert_eq!(p, Path::new("/u").join("ca.pem"));
        assert_eq!(
            default_export_path_from("ca.pem", |_| None),
            PathBuf::from("ca.pem")
        );
    }

    #[test]
    fn path_from_environment() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(
            config_path_from(env(&[("OXYTALON_DESKTOP_CONFIG", "/c.json")])),
            Some(PathBuf::from("/c.json"))
        );
        assert_eq!(config_path_from(env(&[])), None);
        if cfg!(all(unix, not(target_os = "macos"))) {
            assert_eq!(
                config_path_from(env(&[("HOME", "/h")])),
                Some(PathBuf::from("/h/.config/oxytalon/desktop.json"))
            );
            assert_eq!(
                config_path_from(env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/x")])),
                Some(PathBuf::from("/x/oxytalon/desktop.json"))
            );
        }
    }
}
