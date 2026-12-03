//! `oxytalon-desktop [--project DIR] [--view history|intercept|replay|project|agent|findings]`
//!
//! Opens DIR (or `$OXYTALON_PROJECT`, or the most recent project), starting
//! its daemon when none is running.

// No console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;

use oxytalon_desktop::app::{App, View};

fn main() -> eframe::Result {
    let mut project = std::env::var_os("OXYTALON_PROJECT")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    let mut view = View::History;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--project" | "-p" => project = args.next().map(PathBuf::from),
            "--view" => {
                if let Some(v) = args.next().as_deref().and_then(View::parse) {
                    view = v;
                }
            }
            "--help" | "-h" => {
                println!(
                    "oxytalon-desktop [--project DIR] [--view history|intercept|replay|project|agent|findings]"
                );
                return Ok(());
            }
            other if !other.starts_with('-') => project = Some(PathBuf::from(other)),
            other => eprintln!("ignoring unknown argument {other}"),
        }
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 850.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title("OxyTalon"),
        ..Default::default()
    };
    eframe::run_native(
        "oxytalon-desktop",
        options,
        Box::new(move |cc| {
            let app = App::new(&cc.egui_ctx, project, view)?;
            Ok(Box::new(app))
        }),
    )
}
