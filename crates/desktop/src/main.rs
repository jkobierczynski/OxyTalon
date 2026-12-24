//! `oxytalon-desktop [--project DIR | --remote URL [--remote-bin PATH]] [--view history|intercept|replay|project|agent|findings|fuzzer|sitemap|decoder|sessions|websockets|imports|crawler|sequencer|comparer|collaborator|logger|organizer|workflows|ext:ID/VIEW] [--appearance] [--shortcuts]`
//!
//! Opens DIR, or the remote project `ssh://[user@]host[:port]/path` (or
//! `$OXYTALON_REMOTE`, `$OXYTALON_PROJECT`, or the most recent project),
//! starting its daemon when none is running (over ssh for a remote one).

// No console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;

use oxytalon_desktop::app::{App, Open, View};

fn main() -> eframe::Result {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    let mut open = env("OXYTALON_REMOTE")
        .map(|u| Open::Remote(u.to_string_lossy().into_owned(), None))
        .or_else(|| env("OXYTALON_PROJECT").map(|p| Open::Local(PathBuf::from(p))));
    let mut remote_bin = None;
    let mut view = View::History;
    let mut ext_view = None;
    let mut appearance = false;
    let mut shortcuts = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--project" | "-p" => open = args.next().map(|p| Open::Local(PathBuf::from(p))),
            "--remote" => open = args.next().map(|u| Open::Remote(u, None)),
            "--remote-bin" => remote_bin = args.next(),
            "--view" => match args.next() {
                // An extension's tool view, by its registry id.
                Some(v) if v.starts_with("ext:") => ext_view = Some(v),
                Some(v) => {
                    if let Some(v) = View::parse(&v) {
                        view = v;
                    }
                }
                None => {}
            },
            "--appearance" => appearance = true,
            "--shortcuts" => shortcuts = true,
            "--version" | "-V" => {
                println!("oxytalon-desktop {}", env!("OXYTALON_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "oxytalon-desktop [--version] [--project DIR | --remote ssh://[user@]host[:port]/path [--remote-bin PATH]] [--view history|intercept|replay|project|agent|findings|fuzzer|sitemap|decoder|sessions|websockets|imports|crawler|sequencer|comparer|collaborator|logger|organizer|workflows|ext:ID/VIEW] [--appearance] [--shortcuts]"
                );
                return Ok(());
            }
            other if other.starts_with("ssh://") => open = Some(Open::Remote(other.into(), None)),
            other if !other.starts_with('-') => open = Some(Open::Local(PathBuf::from(other))),
            other => eprintln!("ignoring unknown argument {other}"),
        }
    }
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1400.0, 850.0])
        .with_min_inner_size([900.0, 600.0])
        .with_title(concat!("OxyTalon ", env!("OXYTALON_VERSION")));
    if let Some(icon) = oxytalon_desktop::logo::window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "oxytalon-desktop",
        options,
        Box::new(move |cc| {
            let open = match (open, remote_bin) {
                (Some(Open::Remote(u, _)), Some(b)) => Some(Open::Remote(u, Some(b))),
                (o, _) => o,
            };
            let mut app = App::new(&cc.egui_ctx, open, view)?;
            if let Some(id) = ext_view {
                app.show_extension_view(id);
            }
            if appearance {
                app.open_appearance();
            }
            if shortcuts {
                app.open_shortcuts();
            }
            Ok(Box::new(app))
        }),
    )
}
