//! The per-project certificate authority.
//!
//! Each project gets its own CA, so trusting one engagement's CA in a managed
//! browser never lets another engagement intercept. The CA lives in
//! `<project>/ca/`: `ca.pem` (certificate, safe to export), `ca.key.pem`
//! (private key, owner-only permissions), `ca.name` (the subject name, used
//! to rebuild the issuer without parsing the certificate) and `leaf.key.pem`
//! (the leaf key, owner-only).
//!
//! Leaf certificates are minted on demand for each host and cached. All leaves
//! share one key pair, kept per project: key generation is the expensive step,
//! a leaf key is only as sensitive as the CA that signs it, and a stable key
//! gives a stable SubjectPublicKeyInfo hash ([`CertificateAuthority::leaf_spki_sha256`]).
//! The managed browser trusts exactly that hash, so it accepts OxyTalon's
//! leaves (whose private key never leaves the project) and nothing else.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use oxytalon_model::Error;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;

/// How many minted leaves to keep before the cache is cleared.
const LEAF_CACHE_MAX: usize = 4096;
/// Leaf validity. Some clients refuse longer-lived leaves even from a private root.
const LEAF_DAYS: i64 = 365;
const CA_YEARS: i32 = 10;

pub struct CertificateAuthority {
    dir: PathBuf,
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    leaf_key_der: PrivatePkcs8KeyDer<'static>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

fn io(path: &Path, e: impl std::fmt::Display) -> Error {
    Error::internal(format!("{}: {e}", path.display()))
}

fn tls(e: impl std::fmt::Display) -> Error {
    Error::internal(format!("certificate: {e}"))
}

impl CertificateAuthority {
    /// Load the project's CA, creating it on first use.
    pub fn load_or_create(project: &Path) -> Result<Self, Error> {
        let dir = project.join("ca");
        let (cert_path, key_path, name_path) = paths(&dir);
        if !key_path.exists() {
            create(&dir)?;
        }
        let key_pem = std::fs::read_to_string(&key_path).map_err(|e| io(&key_path, e))?;
        let cert_pem = std::fs::read_to_string(&cert_path).map_err(|e| io(&cert_path, e))?;
        let name = std::fs::read_to_string(&name_path).map_err(|e| io(&name_path, e))?;
        let key = KeyPair::from_pem(&key_pem).map_err(tls)?;
        let cert_der =
            CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| io(&cert_path, e))?;
        let issuer = Issuer::new(ca_params(name.trim())?, key);
        let leaf_key = load_or_create_leaf_key(&dir)?;
        let leaf_key_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        Ok(Self {
            dir,
            cert_pem,
            cert_der,
            issuer,
            leaf_key,
            leaf_key_der,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate in PEM form, for installing in a browser or client.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// SHA-256 of the DER SubjectPublicKeyInfo that every leaf of this
    /// project carries. Stable for the life of the project (the leaf key is
    /// stored next to the CA key). Chromium's
    /// `--ignore-certificate-errors-spki-list` takes it, base64-encoded.
    pub fn leaf_spki_sha256(&self) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(self.leaf_key.subject_public_key_info()).into()
    }

    /// A certificate and key for `host` (a DNS name or an IP address), minted
    /// and cached on first use.
    pub fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, Error> {
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(k) = cache.get(&host) {
            return Ok(k.clone());
        }
        let key = Arc::new(self.mint(&host)?);
        if cache.len() >= LEAF_CACHE_MAX {
            cache.clear();
        }
        cache.insert(host, key.clone());
        Ok(key)
    }

    fn mint(&self, host: &str) -> Result<CertifiedKey, Error> {
        let mut params = CertificateParams::default();
        params.subject_alt_names =
            vec![match host.parse::<IpAddr>() {
                Ok(ip) => SanType::IpAddress(ip),
                Err(_) => SanType::DnsName(host.to_string().try_into().map_err(|_| {
                    Error::invalid(format!("cannot mint a certificate for {host:?}"))
                })?),
            }];
        params.distinguished_name.push(DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = unix_now();
        set_validity(&mut params, now - 86_400, now + LEAF_DAYS * 86_400);
        params.serial_number = Some(random_serial()?);
        let cert = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(tls)?;
        let key = PrivateKeyDer::Pkcs8(self.leaf_key_der.clone_key());
        let signing = rustls::crypto::ring::sign::any_supported_type(&key).map_err(tls)?;
        Ok(CertifiedKey::new(
            vec![cert.der().clone(), self.cert_der.clone()],
            signing,
        ))
    }
}

/// The leaf key, created (owner-only) on first use. Projects made before it
/// was stored get one on their next load.
fn load_or_create_leaf_key(dir: &Path) -> Result<KeyPair, Error> {
    let path = dir.join("leaf.key.pem");
    if !path.exists() {
        let key = KeyPair::generate().map_err(tls)?;
        match write_private(&path, key.serialize_pem().as_bytes()) {
            Ok(()) => return Ok(key),
            // Created concurrently: use that one.
            Err(_) if path.exists() => {}
            Err(e) => return Err(e),
        }
    }
    let pem = std::fs::read_to_string(&path).map_err(|e| io(&path, e))?;
    KeyPair::from_pem(&pem).map_err(tls)
}

fn paths(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (
        dir.join("ca.pem"),
        dir.join("ca.key.pem"),
        dir.join("ca.name"),
    )
}

fn ca_params(name: &str) -> Result<CertificateParams, Error> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params
        .distinguished_name
        .push(DnType::OrganizationName, "OxyTalon");
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    Ok(params)
}

fn create(dir: &Path) -> Result<(), Error> {
    std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| io(dir, e))?;
    }
    // The Windows counterpart: current user and SYSTEM only, inherited by the
    // keys written below.
    #[cfg(windows)]
    oxytalon_winsec::restrict_to_owner(dir, true)
        .map_err(|e| io(dir, format!("cannot make it owner-only: {e}")))?;
    let (cert_path, key_path, name_path) = paths(dir);
    let serial = random_serial()?;
    let id: String = serial.as_ref()[..4]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let name = format!("OxyTalon project CA {id}");
    let mut params = ca_params(&name)?;
    let now = unix_now();
    set_validity(
        &mut params,
        now - 86_400,
        now + i64::from(CA_YEARS) * 365 * 86_400,
    );
    params.serial_number = Some(serial);
    let key = KeyPair::generate().map_err(tls)?;
    let cert = params.self_signed(&key).map_err(tls)?;
    write_private(&key_path, key.serialize_pem().as_bytes())?;
    std::fs::write(&name_path, &name).map_err(|e| io(&name_path, e))?;
    // The certificate last: its presence marks a complete CA.
    std::fs::write(&cert_path, cert.pem()).map_err(|e| io(&cert_path, e))?;
    tracing::info!(%name, "created project CA");
    Ok(())
}

/// Write a file that only the owner can read, created that way (no window
/// where it is world-readable).
fn write_private(path: &Path, data: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| io(path, e))?;
    f.write_all(data).map_err(|e| io(path, e))?;
    f.sync_all().map_err(|e| io(path, e))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Set the validity window from Unix seconds (UTC, day precision is enough).
fn set_validity(params: &mut CertificateParams, from: i64, to: i64) {
    let date = |secs: i64| {
        let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
        rcgen::date_time_ymd(y, m, d)
    };
    params.not_before = date(from);
    params.not_after = date(to);
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month, day).
/// Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let y = (yoe + era * 400 + i64::from(m <= 2)) as i32;
    (y, m, d)
}

fn random_serial() -> Result<rcgen::SerialNumber, Error> {
    let mut bytes = [0u8; 16];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| Error::internal("no secure random source"))?;
    bytes[0] &= 0x7f; // positive
    Ok(rcgen::SerialNumber::from_slice(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn ca_is_created_once_and_key_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let a = CertificateAuthority::load_or_create(dir.path()).unwrap();
        let b = CertificateAuthority::load_or_create(dir.path()).unwrap();
        assert_eq!(a.cert_pem(), b.cert_pem(), "the CA persists");
        assert!(a.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("ca/ca.key.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let other = tempfile::tempdir().unwrap();
        let c = CertificateAuthority::load_or_create(other.path()).unwrap();
        assert_ne!(a.cert_pem(), c.cert_pem(), "each project has its own CA");
    }

    #[test]
    fn leaf_key_is_stored_per_project() {
        let dir = tempfile::tempdir().unwrap();
        let a = CertificateAuthority::load_or_create(dir.path()).unwrap();
        let b = CertificateAuthority::load_or_create(dir.path()).unwrap();
        assert_eq!(
            a.leaf_spki_sha256(),
            b.leaf_spki_sha256(),
            "stable across loads"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("ca/leaf.key.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // An older project without a stored leaf key gets one.
        std::fs::remove_file(dir.path().join("ca/leaf.key.pem")).unwrap();
        let c = CertificateAuthority::load_or_create(dir.path()).unwrap();
        assert_ne!(a.leaf_spki_sha256(), c.leaf_spki_sha256());
        assert_eq!(a.cert_pem(), c.cert_pem(), "the CA is unchanged");
        let other = tempfile::tempdir().unwrap();
        let d = CertificateAuthority::load_or_create(other.path()).unwrap();
        assert_ne!(
            a.leaf_spki_sha256(),
            d.leaf_spki_sha256(),
            "one leaf key per project"
        );
    }

    /// The hash covers the SubjectPublicKeyInfo inside every minted leaf.
    #[test]
    fn leaf_spki_hash_matches_minted_leaves() {
        use sha2::Digest;
        let dir = tempfile::tempdir().unwrap();
        let ca = CertificateAuthority::load_or_create(dir.path()).unwrap();
        let spki = ca.leaf_key.subject_public_key_info();
        for host in ["example.com", "10.0.0.1"] {
            let leaf = ca.leaf(host).unwrap();
            let der = leaf.cert[0].as_ref();
            assert!(
                der.windows(spki.len()).any(|w| w == spki.as_slice()),
                "{host}: leaf carries the stored key's SPKI"
            );
        }
        assert_eq!(
            ca.leaf_spki_sha256(),
            <[u8; 32]>::from(sha2::Sha256::digest(&spki))
        );
    }

    #[test]
    fn leaves_are_cached_per_host() {
        let dir = tempfile::tempdir().unwrap();
        let ca = CertificateAuthority::load_or_create(dir.path()).unwrap();
        let a = ca.leaf("Example.COM").unwrap();
        let b = ca.leaf("example.com").unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(a.cert.len(), 2, "leaf plus CA");
        ca.leaf("10.0.0.1").unwrap();
        ca.leaf("[::1]").unwrap();
    }
}
