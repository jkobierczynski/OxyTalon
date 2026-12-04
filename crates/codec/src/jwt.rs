//! JSON Web Tokens: decode the header and the payload, and say what they
//! claim. Nothing is verified: the signature is reported, never checked,
//! because the Decoder has no key and must not suggest it vouches for one.

use serde_json::{Map, Value, json};

use crate::text::base64_decode;
use crate::{CodecError, Output};

/// A compact JWS (`header.payload.signature`, base64url) as pretty JSON:
/// `header`, `payload`, and `summary` (alg, times as UTC, whether it has
/// expired at `now_s`, the signature length).
pub fn decode(input: &[u8], now_s: i64) -> Result<Output, CodecError> {
    let text = std::str::from_utf8(input)
        .map_err(|_| CodecError::new("a JWT is ASCII text; this input is not UTF-8"))?
        .trim();
    let text = text
        .strip_prefix("Bearer ")
        .or_else(|| text.strip_prefix("bearer "))
        .unwrap_or(text)
        .trim();
    let parts: Vec<&str> = text.split('.').collect();
    match parts.len() {
        3 => {}
        5 => {
            return Err(CodecError::new(
                "five parts: an encrypted JWT (JWE); its payload cannot be read without the key",
            ));
        }
        n => {
            return Err(CodecError::new(format!(
                "a JWT has three parts separated by '.'; this has {n}"
            )));
        }
    }
    let part = |i: usize, what: &str| -> Result<Value, CodecError> {
        let raw = base64_decode(parts[i].as_bytes(), true)
            .map_err(|e| CodecError::new(format!("{what}: {}", e.message)))?
            .bytes;
        serde_json::from_slice(&raw)
            .map_err(|e| CodecError::new(format!("{what} is not JSON: {e}")))
    };
    let header = part(0, "header")?;
    let payload = part(1, "payload")?;
    // Never verified, so a signature that is not base64url (a tampered or
    // truncated token) is reported, not an error.
    let signature = base64_decode(parts[2].as_bytes(), true).map(|o| o.bytes);
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let mut summary = Map::new();
    summary.insert("alg".into(), json!(alg));
    if let Some(t) = header.get("typ").and_then(Value::as_str) {
        summary.insert("typ".into(), json!(t));
    }
    if let Some(k) = header.get("kid").and_then(Value::as_str) {
        summary.insert("kid".into(), json!(k));
    }
    let mut notes = vec!["signature not verified".to_string()];
    for claim in ["iat", "nbf", "exp"] {
        if let Some(v) = payload.get(claim).and_then(Value::as_i64) {
            summary.insert(claim.into(), json!(utc(v)));
        }
    }
    match payload.get("exp").and_then(Value::as_i64) {
        Some(exp) => {
            let expired = exp <= now_s;
            summary.insert("expired".into(), json!(expired));
            notes.push(if expired {
                format!("expired {} ago", span(now_s - exp))
            } else {
                format!("expires in {}", span(exp - now_s))
            });
        }
        None => notes.push("no exp claim: it does not expire".into()),
    }
    if let Some(nbf) = payload.get("nbf").and_then(Value::as_i64)
        && nbf > now_s
    {
        notes.push(format!("not valid before {}", utc(nbf)));
    }
    if alg.eq_ignore_ascii_case("none") {
        notes.push("alg none: the token is unsigned".into());
    }
    let signature = match signature {
        Ok(b) => format!("{} bytes, not verified", b.len()),
        Err(e) => {
            notes.push(format!("signature is not base64url: {}", e.message));
            format!(
                "not base64url ({} characters), not verified",
                parts[2].len()
            )
        }
    };
    summary.insert("signature".into(), json!(signature));
    let v = json!({ "header": header, "payload": payload, "summary": summary });
    let mut o = Output::new(
        serde_json::to_string_pretty(&v)
            .unwrap_or_default()
            .into_bytes(),
    );
    o.notes = notes;
    Ok(o)
}

fn span(s: i64) -> String {
    match s {
        s if s < 120 => format!("{s} s"),
        s if s < 7200 => format!("{} min", s / 60),
        s if s < 172_800 => format!("{} h", s / 3600),
        s => format!("{} days", s / 86_400),
    }
}

/// `2026-12-03 14:05:09 UTC`.
pub fn utc(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day); Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
