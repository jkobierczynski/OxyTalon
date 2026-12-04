//! Generic padding oracle.
//!
//! Ported from OWASP ZAP's `PaddingOracleScanRule` (zap-extensions `ascanrules`,
//! plugin 90024, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/params/padding_oracle.rs` (Apache-2.0).
//!
//! Takes a value that already looks like an encoded ciphertext (hex, base64, or
//! URL-safe base64, at least 16 bytes and mostly non-printable), flips a bit in
//! the last block and looks for a 500 or a padding/crypto error that the
//! original and an empty value do not produce. Uses the crate's in-house
//! base64/hex (see `rules::common`) so it adds no dependency.

use std::sync::LazyLock;

use oxytalon_model::{Confidence, Severity};
use regex::Regex;

use crate::probe::BoxFuture;
use crate::rule::{ActiveRule, AlertDef, Category, Cx, RuleScope};
use crate::rules::common;

static ALERT: AlertDef = AlertDef {
    alert_ref: "90024",
    name: "Generic Padding Oracle",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 209,
    wasc: 20,
    description: "By manipulating the padding on an encrypted string, an attacker is able to generate an error message \
        that indicates a likely 'padding oracle' vulnerability. Such a vulnerability can affect any application or \
        framework that uses encryption improperly, such as some versions of ASP.net, Java Server Faces, and Mono. An \
        attacker may exploit this issue to decrypt data and recover encryption keys, potentially viewing and modifying \
        confidential data.",
    solution: "Update the affected server software, or modify the scripts so that they properly validate encrypted data \
        before attempting decryption.",
    references: &[
        "https://learn.microsoft.com/en-us/security-updates/securitybulletins/2010/ms10-070",
        "https://www.mono-project.com/docs/about-mono/vulnerabilities/",
    ],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const ERROR_PATTERNS: [&str; 7] = [
    "BadPaddingException",
    "padding",
    "runtime",
    "runtime error",
    "server error",
    "cryptographicexception",
    "crypto",
];

static NUMERIC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]+$").unwrap());
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:[a-fA-F0-9]{2})+$").unwrap());
static BASE64URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]+[012]$").unwrap());
static BASE64: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9/+]+={0,2}$").unwrap());

#[derive(Clone, Copy, Debug, PartialEq)]
enum Encoder {
    Hex,
    Base64Url,
    Base64,
}

impl Encoder {
    const ALL: [Encoder; 3] = [Encoder::Hex, Encoder::Base64Url, Encoder::Base64];

    fn encode(self, v: &[u8]) -> String {
        match self {
            Encoder::Hex => common::hex_encode(v),
            Encoder::Base64Url => {
                // ZAP appends the number of padding chars the plain base64 would need.
                let e = common::b64url_encode(v);
                let padding = (4 - e.len() % 4) % 4;
                format!("{e}{padding}")
            }
            Encoder::Base64 => common::b64_encode(v),
        }
    }

    fn decode(self, v: &str) -> Option<Vec<u8>> {
        match self {
            Encoder::Hex => HEX.is_match(v).then(|| common::hex_decode(v)).flatten(),
            Encoder::Base64Url => {
                if !BASE64URL.is_match(v) {
                    return None;
                }
                // The last char is the padding count ZAP appended.
                let last = v.len() - 1;
                (last + v.as_bytes()[last] as usize)
                    .is_multiple_of(4)
                    .then(|| common::b64url_decode(&v[..last]))
                    .flatten()
            }
            Encoder::Base64 => (BASE64.is_match(v) && v.len().is_multiple_of(4))
                .then(|| common::b64_decode(v))
                .flatten(),
        }
    }
}

/// `isEncrypted`: at least 16 bytes, more than a quarter outside printable ASCII.
fn is_encrypted(v: &[u8]) -> bool {
    v.len() >= 16 && v.iter().filter(|&&b| !(0x20..=0x7f).contains(&b)).count() > v.len() / 4
}

pub struct PaddingOracle;

impl ActiveRule for PaddingOracle {
    fn id(&self) -> &'static str {
        "active/padding-oracle"
    }
    fn name(&self) -> &'static str {
        "Generic Padding Oracle"
    }
    fn zap_plugin_id(&self) -> u32 {
        90024
    }
    fn cwe(&self) -> u32 {
        209
    }
    fn wasc(&self) -> u32 {
        20
    }
    fn category(&self) -> Category {
        Category::Injection
    }
    fn alerts(&self) -> &'static [&'static AlertDef] {
        &ALERTS
    }
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let value = cx.point().value.clone();
            // All-numeric values are probably not an encoded ciphertext.
            if cx.stopped() || NUMERIC.is_match(&value) {
                return;
            }
            for encoder in Encoder::ALL {
                if check(cx, &value, encoder).await {
                    break;
                }
            }
        })
    }
}

async fn check(cx: &Cx<'_>, value: &str, encoder: Encoder) -> bool {
    let Some(mut oracle) = encoder.decode(value).filter(|o| is_encrypted(o)) else {
        return false;
    };
    let param = cx.point().label();
    let Ok(control) = cx.send_payload(&encoder.encode(&oracle)).await else {
        return false;
    };
    if control.status != 200 {
        return false;
    }
    let last = oracle.len() - 1;
    oracle[last] ^= 0x1;
    let Ok(resp) = cx.send_payload(&encoder.encode(&oracle)).await else {
        return false;
    };
    if resp.status == 500 {
        let reason = resp
            .status_line
            .splitn(3, ' ')
            .nth(2)
            .unwrap_or("")
            .to_string();
        cx.report(
            ALERT
                .raise(Some(param.clone()), reason)
                .payload(encoder.encode(&oracle)),
            &resp,
        );
        return true;
    }
    let Ok(empty) = cx.send_payload("").await else {
        return false;
    };
    let body = resp.body_str().to_ascii_lowercase();
    let control_body = control.body_str().to_ascii_lowercase();
    let empty_body = empty.body_str().to_ascii_lowercase();
    for pattern in ERROR_PATTERNS {
        if cx.stopped() {
            return true;
        }
        let p = pattern.to_ascii_lowercase();
        if body.contains(&p) && !control_body.contains(&p) && !empty_body.contains(&p) {
            cx.report(
                ALERT
                    .raise(Some(param), pattern)
                    .payload(encoder.encode(&oracle)),
                &resp,
            );
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::points::{PointKind, PointOptions, points};
    use crate::policy::{Strength, Threshold};
    use crate::probe::{FakeProbe, Response};
    use crate::raw::target;

    fn cipher() -> Vec<u8> {
        (0u8..32)
            .map(|i| i.wrapping_mul(37).wrapping_add(200))
            .collect()
    }

    #[test]
    fn encoders_round_trip() {
        let data = cipher();
        assert!(is_encrypted(&data));
        for e in Encoder::ALL {
            assert_eq!(
                e.decode(&e.encode(&data)).as_deref(),
                Some(&data[..]),
                "{e:?}"
            );
        }
        assert!(!is_encrypted(b"plain ascii text here"));
        assert!(!is_encrypted(&data[..8]));
        assert_eq!(Encoder::Hex.decode("xyz"), None);
        assert_eq!(Encoder::Base64.decode("abc"), None);
    }

    async fn scan_rule(
        encoded: String,
        answer: impl Fn(&[u8]) -> Response + Send + Sync + 'static,
    ) -> usize {
        let raw = format!("GET /s?tok={encoded} HTTP/1.1\r\nHost: h\r\n\r\n").into_bytes();
        let point = points(&raw, &PointOptions::default())
            .into_iter()
            .find(|p| p.kind == PointKind::Query && p.name == "tok")
            .unwrap();
        let probe = FakeProbe::new(move |raw| {
            let t = target(raw);
            let v = crate::encode::url_decode(t.split("tok=").nth(1).unwrap_or(""));
            // Decode whatever encoding round-trips to bytes.
            let bytes = Encoder::ALL
                .iter()
                .find_map(|e| e.decode(&v))
                .unwrap_or_default();
            Ok(answer(&bytes))
        });
        let base = Response::new(200, vec![], b"ok".to_vec());
        let cx = Cx::new(
            &probe,
            raw,
            base,
            Some(point),
            Strength::Medium,
            Threshold::Low,
        );
        PaddingOracle.scan(&cx).await;
        cx.take_findings().len()
    }

    #[tokio::test]
    async fn oracle_500_is_found() {
        let good = cipher();
        let encoded = Encoder::Base64.encode(&good);
        let n = scan_rule(encoded, move |bytes| {
            if bytes == good.as_slice() {
                Response::new(200, vec![], b"ok".to_vec())
            } else {
                // A flipped last byte breaks padding.
                Response::new(500, vec![], b"error".to_vec())
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn oracle_error_text_is_found() {
        let good = cipher();
        let encoded = Encoder::Base64.encode(&good);
        let n = scan_rule(encoded, move |bytes| {
            if bytes == good.as_slice() || bytes.is_empty() {
                Response::new(200, vec![], b"ok".to_vec())
            } else {
                Response::new(
                    200,
                    vec![],
                    b"javax.crypto.BadPaddingException: pad block corrupted".to_vec(),
                )
            }
        })
        .await;
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn safe_app_is_quiet() {
        let good = cipher();
        let encoded = Encoder::Base64.encode(&good);
        let n = scan_rule(encoded, |_| Response::new(200, vec![], b"ok".to_vec())).await;
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn non_ciphertext_is_quiet() {
        // A short, printable value is never treated as an oracle.
        let n = scan_rule("12345".into(), |_| {
            Response::new(500, vec![], b"BadPaddingException".to_vec())
        })
        .await;
        assert_eq!(n, 0);
    }
}
