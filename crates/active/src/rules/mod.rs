//! The built-in active rules, ported from OWASP ZAP's `ascanrules` add-on
//! (Apache-2.0) by way of brainproxy (Apache-2.0). Each rule file names the
//! ZAP class it came from. A second thread ports the rest on top of this
//! interface.

use crate::rule::ActiveRule;

pub mod xss;

pub(crate) mod common;
pub mod injection;

/// Every built-in active rule.
pub fn all() -> Vec<Box<dyn ActiveRule>> {
    let mut rules: Vec<Box<dyn ActiveRule>> = vec![Box::new(xss::CrossSiteScripting)];
    // --- ZAP active rule ports (phase6/active-rules) ---
    rules.extend::<Vec<Box<dyn ActiveRule>>>(vec![
        Box::new(injection::sql_timing::SqlInjectionMySqlTiming),
        Box::new(injection::sql_timing::SqlInjectionPostgreSqlTiming),
        Box::new(injection::sql_timing::SqlInjectionOracleTiming),
        Box::new(injection::sql_timing::SqlInjectionMsSqlTiming),
        Box::new(injection::sql_timing::SqlInjectionHypersonicTiming),
        Box::new(injection::sql_timing::SqlInjectionSqLiteTiming),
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
