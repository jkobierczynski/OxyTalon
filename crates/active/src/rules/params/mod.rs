//! Parameter rules ported from ZAP (`ascanrules` / `ascanrulesBeta`).
//!
//! Log4Shell (40043) is not ported: ZAP's rule only works with an out-of-band
//! callback server, which OxyTalon does not have.

pub mod buffer_overflow;
pub mod external_redirect;
pub mod format_string;
pub mod padding_oracle;
pub mod parameter_pollution;
pub mod parameter_tamper;
pub mod remote_file_include;
pub mod ssrf;
