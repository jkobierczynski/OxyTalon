//! Page and host probe rules ported from ZAP (`ascanrules` / `ascanrulesBeta`):
//! known files and directories, HTTP method and header tricks, and server
//! CVE checks. Each sends its own requests built from the base request through
//! `Cx::send`, so the engine's scope-checked probe carries them.
//!
//! Not ported: Heartbleed (20015) needs a raw TLS handshake the probe does not
//! expose; HTTPS-as-HTTP (10047) and HTTP-only site (10106) need to resend over
//! the other scheme, which a probe bound to one scheme/host/port cannot do.

/// Implements the fixed part of [`crate::rule::ActiveRule`] for a probe rule;
/// `$run` is an `async fn(&Cx)` doing the scan.
macro_rules! probe_rule {
    (
        $ty:ident, $id:literal, $name:literal, zap: $zap:literal, cwe: $cwe:literal, wasc: $wasc:literal,
        $cat:ident, $scope:ident, $alerts:ident, $run:path $(, intrusive: $intr:literal)?
    ) => {
        pub struct $ty;

        impl $crate::rule::ActiveRule for $ty {
            fn id(&self) -> &'static str {
                $id
            }
            fn name(&self) -> &'static str {
                $name
            }
            fn zap_plugin_id(&self) -> u32 {
                $zap
            }
            fn cwe(&self) -> u32 {
                $cwe
            }
            fn wasc(&self) -> u32 {
                $wasc
            }
            fn category(&self) -> $crate::rule::Category {
                $crate::rule::Category::$cat
            }
            fn alerts(&self) -> &'static [&'static $crate::rule::AlertDef] {
                &$alerts
            }
            fn scope(&self) -> $crate::rule::RuleScope {
                $crate::rule::RuleScope::$scope
            }
            fn intrusive(&self) -> bool {
                false $(|| $intr)?
            }
            fn scan<'a>(&'a self, cx: &'a $crate::rule::Cx<'a>) -> $crate::probe::BoxFuture<'a, ()> {
                Box::pin($run(cx))
            }
        }
    };
}

pub mod backup_files;
pub mod cloud_metadata;
pub(crate) mod common;

#[cfg(test)]
pub(crate) mod testkit;

pub mod directory_browsing;
pub mod elmah;
pub mod env_file;
pub mod get_for_post;
pub mod git_disclosure;
pub(crate) mod git_metadata;
pub mod hidden_files;
pub mod htaccess;
pub mod insecure_methods;
pub mod rce_cve_2012_1823;
pub mod relative_path_confusion;
pub mod source_disclosure_cve_2012_1823;
pub mod spring4shell;
pub mod spring_actuator;
pub(crate) mod sqlite_read;
pub mod svn_disclosure;
pub mod trace_axd;
pub mod user_agent;
