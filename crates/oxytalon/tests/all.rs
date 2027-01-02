//! The integration tests of this crate, one module per file, built as one
//! program: every test program links the whole engine, so one per file made
//! the build of the tests take longer than the tests.
//!
//! Run one file with `cargo test -p oxytalon --test all mcp::`.
//! A new file in this directory needs its `mod` line here.

mod accounts;
mod active;
mod auth;
mod browser;
mod browser_crawl;
mod ca;
mod cli;
mod compare;
mod console;
mod decode;
mod defaults;
mod desktop_start;
mod discover;
mod dom;
mod encrypted;
mod ext;
mod findings;
mod flows;
mod fuzz;
mod highlight;
mod hooks;
mod import;
mod intercept_rules;
mod isolated_browser;
mod js;
mod listeners;
mod lock;
mod logger;
mod mcp;
mod mcp_hostile;
mod mine;
mod notes;
mod oast;
mod one_server;
mod panes;
mod pipe;
mod playbook;
mod remote;
mod replay;
mod search;
mod secrets;
mod sequencer;
mod sessions;
mod smuggle;
mod templates;
mod transform;
mod upload;
mod version;
mod workflow;

/// Cargo no longer finds the files by itself, so one that is not listed
/// above would never run.
#[test]
fn every_test_file_is_listed() {
    let listed: Vec<&str> = include_str!("all.rs")
        .lines()
        .filter_map(|l| l.strip_prefix("mod ")?.strip_suffix(';'))
        .collect();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let missing: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
        .filter(|name| name != "all" && !listed.contains(&name.as_str()))
        .collect();
    assert!(missing.is_empty(), "add to tests/all.rs: {missing:?}");
}

/// Let go of an engine; the answer says whether its project can be opened
/// again. Background workers hold an engine for a moment more, and the
/// project's lock is given back only after the last of them let go: nobody
/// holds an engine a moment before its files are closed.
fn let_go(e: std::sync::Arc<oxytalon_core::Engine>) -> impl Fn() -> bool {
    let project = e.status().unwrap().project;
    let weak = std::sync::Arc::downgrade(&e);
    drop(e);
    move || weak.strong_count() == 0 && !oxytalon_core::is_in_use(&project)
}

/// Let go of an engine and wait until it is gone: its background workers hold
/// it for a moment more, and the project stays locked until the last lets go.
pub(crate) async fn closed(e: std::sync::Arc<oxytalon_core::Engine>) {
    let gone = crate::let_go(e);
    for _ in 0..6000 {
        if gone() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the engine is still in use");
}
