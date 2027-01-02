//! The integration tests of this crate, one module per file, built as one
//! program: every test program links the whole engine, so one per file made
//! the build of the tests take longer than the tests.
//!
//! Run one file with `cargo test -p oxytalon-core --test all hooks::`.
//! A new file in this directory needs its `mod` line here.

mod access_control;
mod accounts;
mod active;
mod active_graphql;
mod active_grpc;
mod active_rules;
mod active_session;
mod active_ssrf;
mod activity;
mod agent_imports;
mod agent_names;
mod agent_people;
mod agent_profiles;
mod agent_tokens;
mod api_authz;
mod api_coverage;
mod api_graphql;
mod api_grpc;
mod api_import;
mod api_infer;
mod api_undocumented;
mod apis;
mod auth;
mod auth_redirect;
mod backup;
mod browser_audit;
mod browser_crawl;
mod browser_open;
mod ca;
mod collab_everywhere;
mod compare;
mod compat;
mod connection;
mod crawl;
mod decoding;
mod defaults;
mod discover;
mod dom_scan;
mod encrypted;
mod ext_commands;
mod ext_hooks;
mod ext_install;
mod ext_registry;
mod ext_rules;
mod ext_settings;
mod ext_trust;
mod ext_views;
mod extensions;
mod flow_search;
mod fuzz_throttle;
mod graphql_scan;
mod grpc_reflect;
mod highlight;
mod hooks;
mod intercept_people;
mod jobs;
mod jschunk_fetch;
mod jsmap_fetch;
mod jsminer;
mod listener_people;
mod listeners;
mod log_table;
mod logging;
mod manual_finding;
mod mine;
mod mine_auto;
mod mine_cache;
mod miner;
mod modules;
mod network;
mod notes;
mod oast;
mod oast_dns;
mod organizer;
mod page_pause;
mod page_state;
mod panes;
mod passive;
mod pipes;
mod playbook;
mod pwnfox;
mod replay_agent;
mod request_source;
mod response_mods;
mod retest;
mod scanner_quality;
mod script;
mod search;
mod secrets;
mod sequencer;
mod session_check;
mod session_credentials;
mod session_signing;
mod sessions;
mod smuggle;
mod suppress;
mod templates;
mod together;
mod transform;
mod upload;
mod vuln;
mod waf;
mod websocket;
mod workflow_chain;
mod workflow_commands;
mod workflow_evidence;
mod workflow_jobs;
mod workflow_library;
mod workflow_menu;
mod workflow_playbooks;
mod workflow_policy;
mod workflow_reads;
mod workflow_tools;
mod workflow_triggers;
mod workflows;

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
pub(crate) fn let_go(e: std::sync::Arc<oxytalon_core::Engine>) -> impl Fn() -> bool {
    let project = e.status().unwrap().project;
    let weak = std::sync::Arc::downgrade(&e);
    drop(e);
    move || weak.strong_count() == 0 && !oxytalon_core::is_in_use(&project)
}
