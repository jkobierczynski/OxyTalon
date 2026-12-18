//! Injection active rules, ported from OWASP ZAP's `ascanrules` and
//! `ascanrulesBeta` add-ons (Apache-2.0) by way of brainproxy (Apache-2.0).
//! Each file names the ZAP class it came from.

pub mod backslash;
pub mod code;
pub mod command_injection_timing;
pub mod crlf;
pub mod expression_language;
pub mod hql;
pub mod ldap;
pub mod log4shell;
pub mod nosql;
pub mod soap_xml;
pub mod sql_timing;
pub mod ssi;
pub mod ssti;
pub mod ssti_blind;
pub mod text4shell;
pub mod xpath;
pub mod xslt;
pub mod xxe;
