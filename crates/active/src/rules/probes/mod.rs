//! Page and host probe rules ported from ZAP (`ascanrules` / `ascanrulesBeta`):
//! known files and directories, HTTP method and header tricks, and server
//! CVE checks. Each sends its own requests built from the base request through
//! `Cx::send`, so the engine's scope-checked probe carries them.
//!
//! Not ported: Heartbleed (20015) needs a raw TLS handshake the probe does not
//! expose; HTTPS-as-HTTP (10047) and HTTP-only site (10106) need to resend over
//! the other scheme, which a probe bound to one scheme/host/port cannot do.

pub(crate) mod common;

#[cfg(test)]
pub(crate) mod testkit;

pub mod backup_files;
pub mod cloud_metadata;
pub mod cors;
pub mod cross_domain;
pub mod directory_browsing;
pub mod elmah;
pub mod env_file;
pub mod forbidden_bypass;
pub mod get_for_post;
pub mod git_disclosure;
pub(crate) mod git_metadata;
pub mod hidden_files;
pub mod htaccess;
pub mod insecure_methods;
pub mod rce_cve_2012_1823;
pub mod relative_path_confusion;
pub mod shellshock;
pub mod source_disclosure_cve_2012_1823;
pub mod spring4shell;
pub mod spring_actuator;
pub(crate) mod sqlite_read;
pub mod svn_disclosure;
pub mod trace_axd;
pub mod user_agent;
pub mod web_cache_deception;
pub mod web_inf;
