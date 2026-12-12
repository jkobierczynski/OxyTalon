//! The little X.509 reading the CA needs, without an X.509 crate: the
//! subject name (to issue leaves under an imported CA), the public key, the
//! validity, and the basic-constraints, key-usage and subject-key-identifier
//! extensions. Strict DER only; anything unexpected is an error naming it.

use oxytalon_model::Error;
use rcgen::string::{BmpString, Ia5String, PrintableString};
use rcgen::{DistinguishedName, DnType, DnValue};

fn bad(what: impl std::fmt::Display) -> Error {
    Error::invalid(format!("CA certificate: {what}"))
}

/// One DER element: its tag, contents, and the whole encoding.
#[derive(Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    pub raw: &'a [u8],
}

/// Read one element from the front of `b`; returns it and the rest.
pub(crate) fn tlv(b: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (&tag, rest) = b.split_first().ok_or_else(|| bad("truncated"))?;
    if tag & 0x1f == 0x1f {
        return Err(bad("multi-byte tags are not used in certificates"));
    }
    let (&first, rest) = rest.split_first().ok_or_else(|| bad("truncated"))?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return Err(bad("bad length"));
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(bad("truncated"));
    }
    let header = b.len() - rest.len();
    Ok((
        Tlv {
            tag,
            body: &rest[..len],
            raw: &b[..header + len],
        },
        &rest[len..],
    ))
}

/// The elements inside a constructed element, in order.
fn children(body: &[u8]) -> Result<Vec<Tlv<'_>>, Error> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (t, r) = tlv(rest)?;
        out.push(t);
        rest = r;
    }
    Ok(out)
}

fn expect<'a>(t: Tlv<'a>, tag: u8, what: &str) -> Result<Tlv<'a>, Error> {
    if t.tag == tag {
        Ok(t)
    } else {
        Err(bad(format!("expected {what}")))
    }
}

/// The arcs of an OBJECT IDENTIFIER's contents.
pub(crate) fn oid_arcs(body: &[u8]) -> Result<Vec<u64>, Error> {
    let mut arcs = Vec::new();
    let mut v: u64 = 0;
    for (i, b) in body.iter().enumerate() {
        if v > (u64::MAX >> 7) {
            return Err(bad("OID arc too large"));
        }
        v = (v << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (v / 40).min(2);
                arcs.push(first);
                arcs.push(v - first * 40);
            } else {
                arcs.push(v);
            }
            v = 0;
        } else if i + 1 == body.len() {
            return Err(bad("truncated OID"));
        }
    }
    if arcs.is_empty() {
        return Err(bad("empty OID"));
    }
    Ok(arcs)
}

/// What the CA needs from its certificate.
pub(crate) struct CaCert {
    pub subject: DistinguishedName,
    /// The subject as text (`CN=..., O=...`), for display.
    pub subject_text: String,
    /// DER SubjectPublicKeyInfo.
    pub spki: Vec<u8>,
    pub not_before: String,
    pub not_after: String,
    /// Basic constraints say CA (None: no basic-constraints extension).
    pub is_ca: Option<bool>,
    /// Key usage allows signing certificates (None: no key-usage extension).
    pub cert_sign: Option<bool>,
    /// Subject key identifier.
    pub ski: Option<Vec<u8>>,
}

const EXT_SKI: &[u64] = &[2, 5, 29, 14];
const EXT_KEY_USAGE: &[u64] = &[2, 5, 29, 15];
const EXT_BASIC: &[u64] = &[2, 5, 29, 19];

pub(crate) fn parse_cert(der: &[u8]) -> Result<CaCert, Error> {
    let (cert, rest) = tlv(der)?;
    if !rest.is_empty() {
        return Err(bad("bytes after the certificate"));
    }
    let cert = expect(cert, 0x30, "a certificate")?;
    let parts = children(cert.body)?;
    let tbs = expect(
        *parts.first().ok_or_else(|| bad("empty"))?,
        0x30,
        "tbsCertificate",
    )?;
    let fields = children(tbs.body)?;
    let mut i = 0;
    if fields.first().map(|f| f.tag) == Some(0xa0) {
        i = 1; // version
    }
    let get = |n: usize, what: &str| {
        fields
            .get(n)
            .copied()
            .ok_or_else(|| bad(format!("no {what}")))
    };
    let _serial = expect(get(i, "serial")?, 0x02, "serial number")?;
    let _sig = expect(get(i + 1, "signature")?, 0x30, "signature algorithm")?;
    let _issuer = expect(get(i + 2, "issuer")?, 0x30, "issuer")?;
    let validity = expect(get(i + 3, "validity")?, 0x30, "validity")?;
    let subject = expect(get(i + 4, "subject")?, 0x30, "subject")?;
    let spki = expect(get(i + 5, "public key")?, 0x30, "subject public key info")?;
    let times = children(validity.body)?;
    if times.len() != 2 {
        return Err(bad("validity"));
    }
    let time = |t: &Tlv<'_>| -> Result<String, Error> {
        let s = std::str::from_utf8(t.body).map_err(|_| bad("validity"))?;
        Ok(match t.tag {
            // UTCTime YYMMDDHHMMSSZ: 50-99 are 19xx.
            0x17 if s.len() >= 12 => {
                let yy: u32 = s[..2].parse().map_err(|_| bad("validity"))?;
                let century = if yy >= 50 { "19" } else { "20" };
                fmt_time(&format!("{century}{s}"))
            }
            0x18 => fmt_time(s),
            _ => return Err(bad("validity")),
        })
    };
    let (subject_dn, subject_text) = parse_name(subject.body)?;
    let mut out = CaCert {
        subject: subject_dn,
        subject_text,
        spki: spki.raw.to_vec(),
        not_before: time(&times[0])?,
        not_after: time(&times[1])?,
        is_ca: None,
        cert_sign: None,
        ski: None,
    };
    for f in &fields[i + 6..] {
        if f.tag != 0xa3 {
            continue;
        }
        let (exts, _) = tlv(f.body)?;
        for ext in children(expect(exts, 0x30, "extensions")?.body)? {
            let items = children(expect(ext, 0x30, "extension")?.body)?;
            let id = oid_arcs(
                expect(*items.first().ok_or_else(|| bad("extension"))?, 0x06, "OID")?.body,
            )?;
            let value = expect(
                *items.last().ok_or_else(|| bad("extension"))?,
                0x04,
                "extension value",
            )?;
            if id == EXT_SKI {
                let (k, _) = tlv(value.body)?;
                out.ski = Some(expect(k, 0x04, "key identifier")?.body.to_vec());
            } else if id == EXT_BASIC {
                let (seq, _) = tlv(value.body)?;
                let inner = children(expect(seq, 0x30, "basic constraints")?.body)?;
                out.is_ca = Some(
                    matches!(inner.first(), Some(t) if t.tag == 0x01 && t.body.first().is_some_and(|b| *b != 0)),
                );
            } else if id == EXT_KEY_USAGE {
                let (bits, _) = tlv(value.body)?;
                let bits = expect(bits, 0x03, "key usage")?.body;
                // First byte: unused bits; keyCertSign is bit 5 (0x04 of the first byte).
                out.cert_sign = Some(bits.get(1).is_some_and(|b| b & 0x04 != 0));
            }
        }
    }
    Ok(out)
}

fn fmt_time(s: &str) -> String {
    // YYYYMMDDHHMMSSZ -> YYYY-MM-DD HH:MM:SS UTC
    if s.len() >= 14 && s.is_ascii() {
        format!(
            "{}-{}-{} {}:{}:{} UTC",
            &s[..4],
            &s[4..6],
            &s[6..8],
            &s[8..10],
            &s[10..12],
            &s[12..14]
        )
    } else {
        s.to_string()
    }
}

/// A Name as rcgen's distinguished name (one attribute per RDN, each type
/// once, as rcgen writes them) and as text.
fn parse_name(body: &[u8]) -> Result<(DistinguishedName, String), Error> {
    let mut dn = DistinguishedName::new();
    let mut seen: Vec<DnType> = Vec::new();
    let mut text = Vec::new();
    for rdn in children(body)? {
        let attrs = children(expect(rdn, 0x31, "a name component")?.body)?;
        if attrs.len() != 1 {
            return Err(bad("multi-valued name components are not supported"));
        }
        let pair = children(expect(attrs[0], 0x30, "a name attribute")?.body)?;
        if pair.len() != 2 {
            return Err(bad("name attribute"));
        }
        let arcs = oid_arcs(expect(pair[0], 0x06, "OID")?.body)?;
        let (ty, label) = match arcs.as_slice() {
            [2, 5, 4, 3] => (DnType::CommonName, "CN".to_string()),
            [2, 5, 4, 6] => (DnType::CountryName, "C".to_string()),
            [2, 5, 4, 7] => (DnType::LocalityName, "L".to_string()),
            [2, 5, 4, 8] => (DnType::StateOrProvinceName, "ST".to_string()),
            [2, 5, 4, 10] => (DnType::OrganizationName, "O".to_string()),
            [2, 5, 4, 11] => (DnType::OrganizationalUnitName, "OU".to_string()),
            other => (
                DnType::CustomDnType(other.to_vec()),
                other
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join("."),
            ),
        };
        if seen.contains(&ty) {
            return Err(bad(format!(
                "the subject names {label} twice, which cannot be reproduced exactly"
            )));
        }
        let v = pair[1];
        let utf8 = || std::str::from_utf8(v.body).map_err(|_| bad("name value is not text"));
        let (value, shown) = match v.tag {
            0x0c => (
                DnValue::Utf8String(utf8()?.to_string()),
                utf8()?.to_string(),
            ),
            0x13 => (
                DnValue::PrintableString(
                    PrintableString::try_from(utf8()?).map_err(|_| bad("bad PrintableString"))?,
                ),
                utf8()?.to_string(),
            ),
            0x16 => (
                DnValue::Ia5String(Ia5String::try_from(utf8()?).map_err(|_| bad("bad IA5String"))?),
                utf8()?.to_string(),
            ),
            0x1e => {
                let s =
                    BmpString::from_utf16be(v.body.to_vec()).map_err(|_| bad("bad BMPString"))?;
                let shown = char::decode_utf16(
                    v.body
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]])),
                )
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect();
                (DnValue::BmpString(s), shown)
            }
            t => {
                return Err(bad(format!(
                    "name value type 0x{t:02x} is not supported (use UTF8String or PrintableString)"
                )));
            }
        };
        text.push(format!("{label}={shown}"));
        dn.push(ty.clone(), value);
        seen.push(ty);
    }
    Ok((dn, text.join(", ")))
}

/// The subjectPublicKey bits of a DER SubjectPublicKeyInfo.
pub(crate) fn spki_public_key(spki: &[u8]) -> Result<&[u8], Error> {
    let (seq, _) = tlv(spki)?;
    let parts = children(expect(seq, 0x30, "subject public key info")?.body)?;
    let bits = expect(
        *parts.get(1).ok_or_else(|| bad("subject public key info"))?,
        0x03,
        "public key bits",
    )?;
    match bits.body.split_first() {
        Some((0, key)) => Ok(key),
        _ => Err(bad("public key bits")),
    }
}
