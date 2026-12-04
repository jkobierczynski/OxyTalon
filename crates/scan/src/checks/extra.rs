//! OxyTalon logic kept next to a ZAP port, for what the port does not look
//! at (`Port::extra`). Each function gets the issues the ZAP rules raised on
//! the exchange in `out`, may drop or adjust them, and adds its own without
//! repeating one the port raised.

use std::net::{IpAddr, Ipv4Addr};

use oxytalon_model::Issue;

use super::{Def, content, disclosure, headers, url};
use crate::{CheckInfo, Exchange};

/// Run the native check `def` as part of the ported check `info`: same id
/// and de-duplication, its own texts.
fn native(def: &Def, info: &CheckInfo, ex: &Exchange<'_>) -> Vec<Issue> {
    let mut own = super::info(def);
    own.id.clone_from(&info.id);
    own.dedup = info.dedup;
    own.taxonomy = oxytalon_model::Taxonomy {
        zap_alert: None,
        ..info.taxonomy.clone()
    };
    let mut out = Vec::new();
    (def.run)(&own, ex, &mut out);
    out
}

/// `hsts`: ZAP does not judge a short max-age; ours raises it at info.
pub(crate) fn hsts_short(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    out.extend(
        native(&headers::HSTS, info, ex)
            .into_iter()
            .filter(|i| i.title == headers::HSTS_SHORT_TITLE),
    );
}

/// `server-banner`: ZAP's rule reads only `Server`; X-Powered-By and
/// X-AspNet(Mvc)-Version are their own ported checks. Ours adds
/// X-Generator and X-Runtime-Version.
pub(crate) fn banner_headers(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    out.extend(
        native(&disclosure::BANNER, info, ex)
            .into_iter()
            .filter(|i| {
                matches!(
                    i.param.as_deref(),
                    Some("x-generator" | "x-runtime-version")
                )
            }),
    );
}

/// `internal-ip`: nothing when the target itself is private (an internal
/// application naturally shows internal addresses); ZAP reads the body only,
/// ours also the response headers.
pub(crate) fn internal_ip_headers(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let target_private = match ex.ip.map(oxytalon_model::scope::canonical_ip) {
        Some(IpAddr::V4(v4)) => disclosure::private_v4(v4),
        _ => false,
    } || ex
        .host
        .parse::<Ipv4Addr>()
        .is_ok_and(disclosure::private_v4);
    if target_private {
        out.clear();
        return;
    }
    if out.is_empty() {
        out.extend(
            native(&disclosure::INTERNAL_IP, info, ex)
                .into_iter()
                .filter(|i| i.evidence.location == oxytalon_model::Location::ResponseHead),
        );
    }
}

/// `directory-listing`: ours knows listings ZAP's patterns miss; raised
/// only when the port found none.
pub(crate) fn directory_listing(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    if out.is_empty() {
        out.extend(native(&content::LISTING, info, ex));
    }
}

/// `sensitive-url`: ours adds JWT and key values and further credential
/// names. Parameters the port already raised are left out, and so are
/// session ids, which the ported `session-id-in-url` check reports.
pub(crate) fn sensitive_url(info: &CheckInfo, ex: &Exchange<'_>, out: &mut Vec<Issue>) {
    let raised: Vec<String> = out
        .iter()
        .filter_map(|i| i.param.as_deref().map(str::to_ascii_lowercase))
        .collect();
    out.extend(
        native(&url::SENSITIVE_URL, info, ex)
            .into_iter()
            .filter(|i| {
                let p = i.param.as_deref().unwrap_or("");
                !raised.iter().any(|r| r == p) && !url::is_session_name(p)
            }),
    );
}
