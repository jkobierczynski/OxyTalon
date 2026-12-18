//! The built-in active rules, ported from OWASP ZAP's `ascanrules` add-on
//! (Apache-2.0) by way of brainproxy (Apache-2.0). Each rule file names the
//! ZAP class it came from. A second thread ports the rest on top of this
//! interface.

use crate::rule::ActiveRule;

pub mod command_injection;
pub mod path_traversal;
pub mod sqli;
pub mod xss;

#[macro_use]
pub(crate) mod common;
pub mod injection;
pub mod params;
pub mod probes;
pub mod session;

#[cfg(test)]
pub(crate) mod oob_testkit;

/// Every built-in active rule.
pub fn all() -> Vec<Box<dyn ActiveRule>> {
    let mut rules: Vec<Box<dyn ActiveRule>> = vec![
        Box::new(xss::CrossSiteScripting),
        Box::new(sqli::SqlInjection),
        Box::new(path_traversal::PathTraversal),
        Box::new(command_injection::CommandInjection),
        Box::new(injection::backslash::BackslashPowered),
    ];
    // --- ZAP active rule ports (phase6/active-rules) ---
    rules.extend::<Vec<Box<dyn ActiveRule>>>(vec![
        Box::new(injection::sql_timing::SqlInjectionMySqlTiming),
        Box::new(injection::sql_timing::SqlInjectionPostgreSqlTiming),
        Box::new(injection::sql_timing::SqlInjectionOracleTiming),
        Box::new(injection::sql_timing::SqlInjectionMsSqlTiming),
        Box::new(injection::sql_timing::SqlInjectionHypersonicTiming),
        Box::new(injection::sql_timing::SqlInjectionSqLiteTiming),
        Box::new(injection::nosql::MongoDbInjection),
        Box::new(injection::nosql::MongoDbInjectionTiming),
        Box::new(injection::ldap::LdapInjection),
        Box::new(injection::xpath::XpathInjection),
        Box::new(injection::xslt::XsltInjection),
        Box::new(injection::hql::HqlInjection),
        Box::new(injection::code::CodeInjection),
        Box::new(injection::command_injection_timing::CommandInjectionTiming),
        Box::new(injection::ssti::Ssti),
        Box::new(injection::ssti_blind::SstiBlind),
        Box::new(injection::expression_language::ExpressionLanguage),
        Box::new(injection::ssi::ServerSideInclude),
        Box::new(injection::xxe::Xxe),
        Box::new(injection::soap_xml::SoapXmlInjection),
        Box::new(injection::crlf::CrlfInjection),
        Box::new(params::external_redirect::ExternalRedirect),
        Box::new(params::ssrf::Ssrf),
        Box::new(params::remote_file_include::RemoteFileInclude),
        Box::new(params::parameter_tamper::ParameterTamper),
        Box::new(params::format_string::FormatString),
        Box::new(params::buffer_overflow::BufferOverflow),
        Box::new(params::padding_oracle::PaddingOracle),
        Box::new(params::parameter_pollution::ParameterPollution),
        Box::new(probes::directory_browsing::DirectoryBrowsing),
        Box::new(probes::env_file::EnvFile),
        Box::new(probes::htaccess::HtAccess),
        Box::new(probes::trace_axd::TraceAxd),
        Box::new(probes::elmah::Elmah),
        Box::new(probes::hidden_files::HiddenFilesRule),
        Box::new(probes::git_disclosure::GitDisclosure),
        Box::new(probes::svn_disclosure::SvnDisclosure),
        Box::new(probes::backup_files::BackupFiles),
        Box::new(probes::insecure_methods::InsecureMethods),
        Box::new(probes::spring_actuator::SpringActuator),
        Box::new(probes::cloud_metadata::CloudMetadata),
        Box::new(probes::cors::Cors),
        Box::new(probes::cross_domain::CrossDomainPolicy),
        Box::new(probes::web_inf::WebInf),
        Box::new(probes::web_cache_deception::WebCacheDeception),
        Box::new(probes::forbidden_bypass::ForbiddenBypass),
        Box::new(probes::get_for_post::GetForPost),
        Box::new(probes::user_agent::UserAgent),
        Box::new(probes::source_disclosure_cve_2012_1823::SourceDisclosureCve20121823),
        Box::new(probes::rce_cve_2012_1823::RceCve20121823),
        Box::new(probes::spring4shell::Spring4Shell),
        Box::new(probes::relative_path_confusion::RelativePathConfusion),
        Box::new(probes::shellshock::ShellShock),
        Box::new(session::slacker_cookie::SlackerCookie),
        Box::new(session::soap_action_spoofing::SoapActionSpoofing),
        Box::new(session::file_upload::FileUpload),
        Box::new(session::stored_xss::StoredXss),
        Box::new(session::jwt::JwtWeaknesses),
        Box::new(session::host_header::HostHeaderInjection),
        Box::new(session::graphql::GraphqlMisconfiguration),
        Box::new(injection::log4shell::Log4Shell),
        Box::new(injection::text4shell::Text4Shell),
        Box::new(session::httpoxy::HttPoxy),
        Box::new(session::oob_xss::OutOfBandXss),
    ]);
    // --- end ZAP active rule ports ---
    rules
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    #[test]
    fn rule_ids_and_plugins_are_unique() {
        let rules = super::all();
        let mut ids = HashSet::new();
        let mut plugins = HashSet::new();
        for r in &rules {
            assert!(ids.insert(r.id()), "duplicate rule id {}", r.id());
            assert!(
                plugins.insert(r.zap_plugin_id()),
                "duplicate plugin id {}",
                r.zap_plugin_id()
            );
            assert!(!r.alerts().is_empty(), "rule {} lists no alerts", r.id());
            for a in r.alerts() {
                assert!(
                    !a.description.is_empty() && !a.solution.is_empty(),
                    "alert {} lacks text",
                    a.alert_ref
                );
            }
        }
    }
}
