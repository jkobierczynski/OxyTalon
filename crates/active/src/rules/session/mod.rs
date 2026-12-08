//! Session and authentication rules ported from ZAP (`ascanrules` /
//! `ascanrulesBeta`): session fixation, username enumeration, stored XSS, file
//! upload, cookie slack, host-header attacks, GraphQL, SOAP action spoofing and
//! JWT. Each builds its own requests from the base request and sends them
//! through `Cx::send`.
//!
//! OxyTalon has no logged-in scan session, so rules that in brainproxy use an
//! `--auth` session (cookie slack, session fixation) work from the base
//! request's own cookies only.

#[cfg(test)]
pub(crate) use crate::rules::probes::testkit;

pub mod file_upload;
pub mod graphql;
pub mod host_header;
pub mod httpoxy;
pub mod jwt;
pub(crate) mod jwt_crypto;
pub mod oob_xss;
pub mod slacker_cookie;
pub mod soap_action_spoofing;
pub mod stored_xss;
