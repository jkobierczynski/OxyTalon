//! The app's own small settings file: recent projects. It lives in the
//! user's config directory, found from environment variables only:
//! `%APPDATA%` on Windows, `~/Library/Application Support` on macOS,
//! `$XDG_CONFIG_HOME` or `~/.config` elsewhere. `OXYTALON_DESKTOP_CONFIG`
//! overrides the file path (tests, portable installs).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_RECENT: usize = 10;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Config {
    /// Most recent first.
    #[serde(default)]
    pub recent_projects: Vec<PathBuf>,
    /// Remote projects (`ssh://` URLs), most recent first.
    #[serde(default)]
    pub recent_remotes: Vec<RecentRemote>,
    /// Whether the project opened last was remote (reopened on start).
    #[serde(default)]
    pub last_was_remote: bool,
    /// History hides flows that scope refused.
    #[serde(default)]
    pub hide_out_of_scope: bool,
    /// The message editors number their lines.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub line_numbers: bool,
    /// The color theme: one of `crate::theme::Theme::as_str()`, or
    /// `custom:<id>` for one of `custom_themes`.
    #[serde(default)]
    pub theme: String,
    /// Text size as a whole-UI zoom percentage (0 or unset means 100%).
    #[serde(default)]
    pub font_scale_pct: u16,
    /// How heavily text is drawn (`crate::theme::TextWeight::as_str`; empty
    /// means the default).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text_weight: String,
    /// Syntax colours in the message editors (`crate::syntax::Scheme::as_str`;
    /// empty means matching the theme).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub syntax: String,
    /// Ctrl+wheel zoom per pane, in percent, by zone key (`crate::panes`);
    /// panes at 100% are left out.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub pane_zoom: std::collections::BTreeMap<String, u16>,
    /// Font and size per kind of text.
    #[serde(
        default,
        skip_serializing_if = "crate::fonts::FontSettings::is_default"
    )]
    pub fonts: crate::fonts::FontSettings,
    /// Colours set over a theme, per theme (`Theme::as_str`), by pane colour.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub theme_colors: BTreeMap<String, crate::theme::Colors>,
    /// The person's own themes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_themes: Vec<crate::theme::CustomTheme>,
    /// Older files: overrides of the theme they were saved with (read only;
    /// moved into `theme_colors`).
    #[serde(default, skip_serializing)]
    pub colors: crate::theme::Colors,
    /// History columns shown, by key; empty means the default set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_columns: Vec<String>,
    /// History header columns (`Server`, `req:Authorization`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_header_columns: Vec<String>,
    /// Extension History columns shown, as `ext/column`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_ext_columns: Vec<String>,
    /// History shows only flows with a highlight or a comment.
    #[serde(default)]
    pub history_marked_only: bool,
    /// History's filter settings (the ⚙ beside the filter field).
    #[serde(
        default,
        skip_serializing_if = "crate::history_filter::HistoryFilter::is_default"
    )]
    pub history_filter: crate::history_filter::HistoryFilter,
    /// Filters applied by hand in History, newest first
    /// (`crate::filter_recent`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_filters_recent: Vec<String>,
    /// The Site map's filter settings (same window, its own values).
    #[serde(
        default,
        skip_serializing_if = "crate::history_filter::HistoryFilter::is_default"
    )]
    pub sitemap_filter: crate::history_filter::HistoryFilter,
    /// The view menu's items: which bar each view is on, their order, size
    /// and style (`crate::menu`); nothing means the default, or the older
    /// `tab_order`, `menu_placement` and `menu_icons`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub menu: Option<crate::menu::Menu>,
    /// How often each view was opened, by view id ("Put my most used on
    /// the top bar").
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub view_opens: BTreeMap<String, u64>,
    /// Older files: the order of the view menu (now in `menu`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tab_order: Vec<String>,
    /// Where History's Diff B shows the diff.
    #[serde(default, skip_serializing_if = "DiffOpens::is_default")]
    pub diff_opens: DiffOpens,
    /// How a flow's request and response are laid out (History, Site map,
    /// Fuzzer).
    #[serde(default, skip_serializing_if = "MessageLayout::is_default")]
    pub message_layout: MessageLayout,
    /// Replay shows the request left and the response right (else the
    /// response below the request).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replay_columns: bool,
    /// Replay does not mark where the request's values come back.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replay_reflections_off: bool,
    /// The Inspector beside them is hidden.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inspector_hidden: bool,
    /// The Findings view leaves out refuted findings (by default they are
    /// listed, greyed out).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub findings_hide_refuted: bool,
    /// The Site map hides hosts out of scope.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sitemap_in_scope_only: bool,
    /// How tightly History's rows are packed (`crate::layout::Density`;
    /// empty means normal).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub history_rows: String,
    /// How tightly the Site map tree's rows are packed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sitemap_rows: String,
    /// Older files: `top` for the view menu as a row on top (now in
    /// `menu`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub menu_placement: String,
    /// The groups of controls in the top bar and in the sidebar, by id
    /// (`crate::toolbars`); both empty means the default arrangement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub toolbar_top: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub toolbar_side: Vec<String>,
    /// Older files: icons before the titles in the view menu (now in
    /// `menu`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub menu_icons: bool,
    /// The managed browser opens isolated, or not at all.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub browser_isolated: bool,
    /// The Render tab lets a page's scripts run.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub render_scripts: bool,
    /// The Render tab loads a page's resources through the project's proxy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub render_resources: bool,
    /// The Command Palette's commands used last, newest first, by id
    /// (`crate::palette::touch`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub palette_recent: Vec<String>,
    /// The person's keyboard shortcuts, where they differ from the defaults:
    /// an action's id and its key, empty for none (`crate::keymap`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub shortcuts: BTreeMap<String, String>,
    /// Settings of a newer version, kept as they are for when it runs again.
    #[serde(flatten)]
    pub newer: BTreeMap<String, serde_json::Value>,
}

/// How a flow's request and response share the detail pane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageLayout {
    /// Request left, response right.
    #[default]
    Columns,
    /// Request above, response below.
    Rows,
    /// One at a time, picked with Request / Response tabs.
    Tabs,
}

impl MessageLayout {
    pub fn is_default(&self) -> bool {
        *self == MessageLayout::Columns
    }
}

/// Where History's Diff B shows the two flows it compares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffOpens {
    /// Replay's Diff tab: the exact bytes of both, side by side.
    #[default]
    Replay,
    /// The Comparer: word and structure diff with dynamic values ignored.
    Comparer,
}

impl DiffOpens {
    pub fn is_default(&self) -> bool {
        *self == DiffOpens::Replay
    }
}

/// A remote project the app opened.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentRemote {
    pub url: String,
    /// The oxytalon binary on the remote host, when not the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_bin: Option<String>,
}

impl Config {
    /// Move `project` to the front of the recent list.
    pub fn touch(&mut self, project: &Path) {
        self.recent_projects.retain(|p| p != project);
        self.recent_projects.insert(0, project.to_path_buf());
        self.recent_projects.truncate(MAX_RECENT);
        self.last_was_remote = false;
    }

    /// Move a remote project to the front of its recent list.
    pub fn touch_remote(&mut self, url: &str, remote_bin: Option<&str>) {
        self.recent_remotes.retain(|r| r.url != url);
        self.recent_remotes.insert(
            0,
            RecentRemote {
                url: url.to_string(),
                remote_bin: remote_bin.map(str::to_string),
            },
        );
        self.recent_remotes.truncate(MAX_RECENT);
        self.last_was_remote = true;
    }

    /// Read the file; a missing one is an empty config. Of a file that this
    /// version cannot read whole, a newer one's say, the settings that it
    /// can read count, and a copy is kept beside it before it is replaced.
    pub fn load(path: &Path) -> Config {
        let Ok(bytes) = std::fs::read(path) else {
            return Config::default();
        };
        if let Ok(c) = serde_json::from_slice(&bytes) {
            return c;
        }
        let _ = std::fs::write(path.with_extension("json.unreadable"), &bytes);
        let all: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap_or_default();
        let fits = |k: &String, v: &serde_json::Value| {
            serde_json::from_value::<Config>(serde_json::json!({ k.as_str(): v })).is_ok()
        };
        let readable = all.into_iter().filter(|(k, v)| fits(k, v)).collect();
        serde_json::from_value(serde_json::Value::Object(readable)).unwrap_or_default()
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
    fn recent_remotes() {
        let mut c = Config::default();
        c.touch(Path::new("/p"));
        assert!(!c.last_was_remote);
        c.touch_remote("ssh://vps/a", None);
        c.touch_remote("ssh://vps/b", Some("/opt/oxytalon"));
        c.touch_remote("ssh://vps/a", None);
        assert!(c.last_was_remote);
        assert_eq!(c.recent_remotes.len(), 2);
        assert_eq!(c.recent_remotes[0].url, "ssh://vps/a");
        assert_eq!(
            c.recent_remotes[1].remote_bin.as_deref(),
            Some("/opt/oxytalon")
        );
        // Old files without the new fields still load.
        let old: Config = serde_json::from_str(r#"{"recent_projects":["/p"]}"#).unwrap();
        assert!(old.recent_remotes.is_empty() && !old.last_was_remote);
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
        let kept = std::fs::read(path.with_extension("json.unreadable")).unwrap();
        assert_eq!(kept, b"not json");
    }

    /// `compat/desktop/` has the settings files of releases, each with
    /// everything set that the release could set.
    #[test]
    fn settings_of_every_release_are_kept() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat/desktop");
        for f in std::fs::read_dir(dir).unwrap() {
            let f = f.unwrap().path();
            let text = std::fs::read_to_string(&f).unwrap();
            let was: serde_json::Value = serde_json::from_str(&text).unwrap();
            let c: Config =
                serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
            assert!(c.newer.is_empty(), "{}: {:?}", f.display(), c.newer);
            let now = serde_json::to_value(&c).unwrap();
            for (k, v) in was.as_object().unwrap() {
                assert_eq!(&now[k], v, "{}: {k}", f.display());
            }
        }
    }

    #[test]
    fn settings_of_a_newer_version_survive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop.json");
        std::fs::write(
            &path,
            r#"{"theme": "nord", "message_layout": "sideways", "later": {"a": 1}}"#,
        )
        .unwrap();
        let c = Config::load(&path);
        assert_eq!(c.theme, "nord");
        assert_eq!(c.message_layout, MessageLayout::default());
        c.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("later"), "{text}");
        let kept = std::fs::read_to_string(path.with_extension("json.unreadable")).unwrap();
        assert!(kept.contains("sideways"));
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

    #[test]
    fn message_layout_and_inspector_are_kept() {
        let old: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(old.message_layout, MessageLayout::Columns);
        assert!(!old.inspector_hidden);
        assert!(!old.replay_columns);
        let json = serde_json::to_string(&old).unwrap();
        assert!(!json.contains("message_layout") && !json.contains("inspector_hidden"));
        let c = Config {
            message_layout: MessageLayout::Tabs,
            inspector_hidden: true,
            replay_columns: true,
            ..Config::default()
        };
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r#""message_layout":"tabs""#), "{json}");
        assert!(json.contains(r#""replay_columns":true"#), "{json}");
        assert_eq!(serde_json::from_str::<Config>(&json).unwrap(), c);
    }

    #[test]
    fn tab_order_and_diff_target_are_kept() {
        // A file from before these settings: the defaults.
        let old: Config = serde_json::from_str(r#"{"theme":"dark"}"#).unwrap();
        assert!(old.tab_order.is_empty());
        assert_eq!(old.diff_opens, DiffOpens::Replay);
        let json = serde_json::to_string(&old).unwrap();
        assert!(!json.contains("tab_order") && !json.contains("diff_opens"));
        let c = Config {
            tab_order: vec!["replay".into(), "history".into()],
            diff_opens: DiffOpens::Comparer,
            ..Config::default()
        };
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains(r#""diff_opens":"comparer""#), "{json}");
        assert_eq!(serde_json::from_str::<Config>(&json).unwrap(), c);
    }
}
