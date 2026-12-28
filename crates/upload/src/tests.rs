use oxytalon_active::Strength;
use oxytalon_active::probe::Response;

use crate::{FindingKind, OastTarget, Obs, Options, Step, Technique, UploadScan, techniques};

const BOUNDARY: &str = "oxybound";

/// A multipart upload request with a file field and (optionally) a URL field.
fn base_request(with_url_field: bool) -> Vec<u8> {
    let mut body = String::new();
    body.push_str(&format!("--{BOUNDARY}\r\n"));
    body.push_str("Content-Disposition: form-data; name=\"file\"; filename=\"photo.txt\"\r\n");
    body.push_str("Content-Type: text/plain\r\n\r\n");
    body.push_str("hello\r\n");
    if with_url_field {
        body.push_str(&format!("--{BOUNDARY}\r\n"));
        body.push_str("Content-Disposition: form-data; name=\"avatar_url\"\r\n\r\n");
        body.push_str("http://example.com/me.png\r\n");
    }
    body.push_str(&format!("--{BOUNDARY}--\r\n"));
    format!(
        "POST /upload HTTP/1.1\r\nHost: lab\r\nContent-Type: multipart/form-data; boundary={BOUNDARY}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn method_path(req: &[u8]) -> (String, String) {
    let line = String::from_utf8_lossy(req);
    let first = line.lines().next().unwrap_or("");
    let mut it = first.split_whitespace();
    (
        it.next().unwrap_or("").to_string(),
        it.next().unwrap_or("").to_string(),
    )
}

fn uploaded_filename(req: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(req);
    let i = s.find("filename=\"")? + "filename=\"".len();
    let rest = &s[i..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Drive a scan against a fake server, returning its findings and every probe's
/// bytes (so a test can check what was sent).
fn drive(
    base: &[u8],
    opts: &Options,
    mut server: impl FnMut(&[u8]) -> Option<Response>,
) -> (Vec<crate::UploadFinding>, Vec<Vec<u8>>) {
    let mut scan = UploadScan::new(base, opts).expect("scan builds");
    let mut sent = Vec::new();
    for _ in 0..5000 {
        match scan.step() {
            Step::Probe(p) => {
                sent.push(p.bytes.clone());
                let resp = server(&p.bytes);
                scan.record(p.id, &Obs { response: resp });
            }
            Step::Done => break,
        }
    }
    (scan.report(), sent)
}

fn resp(status: u16, content_type: &str, body: &str) -> Response {
    Response::new(
        status,
        vec![("Content-Type".into(), content_type.into())],
        body.as_bytes().to_vec(),
    )
}

#[test]
fn the_catalogue_names_every_technique() {
    let cat = techniques();
    assert_eq!(cat.len(), Technique::ALL.len());
    assert!(cat.iter().any(|t| t.id == "served-active" && !t.needs_oast));
    assert!(
        cat.iter()
            .any(|t| t.id == "extension-bypass" && t.needs_oast)
    );
    assert!(cat.iter().any(|t| t.id == "ssrf-url" && t.needs_oast));
}

#[test]
fn a_non_multipart_request_is_refused() {
    let req = b"GET /x HTTP/1.1\r\nHost: lab\r\n\r\n";
    let err = match UploadScan::new(req, &Options::default()) {
        Ok(_) => panic!("a non-multipart request should be refused"),
        Err(e) => e,
    };
    assert!(err.contains("multipart"));
}

#[test]
fn an_upload_served_back_as_html_is_high() {
    let opts = Options {
        techniques: vec![Technique::ServedActive],
        strength: Strength::Medium,
        ..Options::default()
    };
    // Vulnerable: stores the file and serves it back under its own content type.
    let (findings, _) = drive(&base_request(false), &opts, |req| {
        let (method, path) = method_path(req);
        if method == "POST" {
            let name = uploaded_filename(req).unwrap_or_default();
            return Some(resp(
                200,
                "text/html",
                &format!("<a href=\"/uploads/{name}\">ok</a>"),
            ));
        }
        // GET /uploads/<name>: serve it rendered, body carries the stem marker.
        let name = path.rsplit('/').next().unwrap_or("");
        let stem = name.split('.').next().unwrap_or("");
        let ct = if name.ends_with(".svg") {
            "image/svg+xml"
        } else if name.ends_with(".txt") {
            "text/plain"
        } else {
            "text/html"
        };
        Some(resp(200, ct, &format!("<html><p>{stem}</p></html>")))
    });
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.kind, FindingKind::ServedActive) && !f.awaiting_oob),
        "served-active should be found: {findings:?}"
    );
    let f = findings
        .iter()
        .find(|f| matches!(f.kind, FindingKind::ServedActive))
        .unwrap();
    assert_eq!(f.severity, oxytalon_model::Severity::High);
    assert!(f.url.is_some());
}

#[test]
fn a_site_that_serves_uploads_as_text_is_quiet() {
    let opts = Options {
        techniques: vec![Technique::ServedActive],
        ..Options::default()
    };
    let (findings, _) = drive(&base_request(false), &opts, |req| {
        let (method, _) = method_path(req);
        if method == "POST" {
            let name = uploaded_filename(req).unwrap_or_default();
            return Some(resp(
                200,
                "text/html",
                &format!("<a href=\"/uploads/{name}\">ok</a>"),
            ));
        }
        // Everything served as plain text: never active content.
        let stem_src = String::from_utf8_lossy(req);
        let _ = stem_src;
        Some(resp(200, "text/plain", "oxyup"))
    });
    assert!(
        findings.is_empty(),
        "text/plain serving is not active content: {findings:?}"
    );
}

#[test]
fn a_bypass_name_that_is_accepted_awaits_an_oast_callback() {
    let opts = Options {
        techniques: vec![Technique::ExtensionBypass],
        oast: Some(OastTarget::Host("abcd.oast.example".into())),
        strength: Strength::Low,
        ..Options::default()
    };
    // Accept whatever is uploaded; link it under /uploads/.
    let (findings, sent) = drive(&base_request(false), &opts, |req| {
        let (method, _) = method_path(req);
        if method == "POST" {
            let name = uploaded_filename(req).unwrap_or_default();
            return Some(resp(
                200,
                "text/html",
                &format!("<a href=\"/uploads/{name}\">ok</a>"),
            ));
        }
        Some(resp(200, "application/octet-stream", "stored"))
    });
    let f = findings
        .iter()
        .find(|f| matches!(f.kind, FindingKind::CodeExecution))
        .expect("an extension-bypass finding");
    assert!(f.awaiting_oob);
    assert!(f.oob_token.is_some());
    assert_eq!(f.severity, oxytalon_model::Severity::Low);
    // The uploaded payload must call the per-variant OAST host.
    let token = f.oob_token.clone().unwrap();
    let needle = format!("{token}.abcd.oast.example");
    assert!(
        sent.iter()
            .any(|b| String::from_utf8_lossy(b).contains(&needle)),
        "an upload should carry the OAST host {needle}"
    );
}

#[test]
fn a_filter_that_rejects_scripts_raises_no_execution_finding() {
    let opts = Options {
        techniques: vec![Technique::ExtensionBypass, Technique::ContentTypeBypass],
        oast: Some(OastTarget::Host("abcd.oast.example".into())),
        strength: Strength::Low,
        ..Options::default()
    };
    let (findings, _) = drive(&base_request(false), &opts, |req| {
        let (method, _) = method_path(req);
        if method == "POST" {
            let name = uploaded_filename(req)
                .unwrap_or_default()
                .to_ascii_lowercase();
            // A strict filter: exactly one dot, a safe extension, and no odd
            // characters — so double extensions, null bytes and %2f are rejected.
            let one_dot = name.matches('.').count() == 1;
            let safe_ext = ["jpg", "jpeg", "png", "gif", "txt"]
                .contains(&name.rsplit('.').next().unwrap_or(""));
            let clean = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.');
            if one_dot && safe_ext && clean {
                return Some(resp(200, "text/html", "ok"));
            }
            return Some(resp(400, "text/plain", "rejected"));
        }
        Some(resp(404, "text/plain", "no"))
    });
    assert!(
        findings.is_empty(),
        "rejected scripts must not be reported: {findings:?}"
    );
}

#[test]
fn a_traversal_filename_that_lands_outside_the_upload_dir_is_found() {
    let opts = Options {
        techniques: vec![Technique::FilenameTraversal],
        strength: Strength::Low,
        ..Options::default()
    };
    let (findings, _) = drive(&base_request(false), &opts, |req| {
        let (method, path) = method_path(req);
        if method == "POST" {
            let name = uploaded_filename(req).unwrap_or_default();
            // Vulnerable: strips the ../ and the dir, landing the file at root,
            // but the response links it under /uploads/ as if normal.
            let base = name.rsplit('/').next().unwrap_or(&name);
            let base = base.trim_start_matches("..%2f").trim_start_matches("..\\");
            return Some(resp(
                200,
                "text/html",
                &format!("<a href=\"/uploads/{base}\">ok</a>"),
            ));
        }
        let name = path.rsplit('/').next().unwrap_or("");
        let stem = name.split('.').next().unwrap_or("");
        // Served at root (one level above /uploads/), not under /uploads/.
        if path.starts_with("/uploads/") {
            return Some(resp(404, "text/plain", "no"));
        }
        Some(resp(200, "text/plain", &format!("file {stem}")))
    });
    assert!(
        findings
            .iter()
            .any(|f| matches!(f.kind, FindingKind::FilenameTraversal) && f.url.is_some()),
        "traversal landing should be found: {findings:?}"
    );
}

#[test]
fn an_ssrf_url_field_is_probed_and_awaits_a_callback() {
    let opts = Options {
        techniques: vec![Technique::SsrfUrl],
        oast: Some(OastTarget::Host("abcd.oast.example".into())),
        ..Options::default()
    };
    let (findings, sent) = drive(&base_request(true), &opts, |_req| {
        Some(resp(200, "text/html", "saved"))
    });
    let f = findings
        .iter()
        .find(|f| matches!(f.kind, FindingKind::Ssrf))
        .expect("an SSRF finding");
    assert!(f.awaiting_oob);
    let token = f.oob_token.clone().unwrap();
    let needle = format!("http://{token}.abcd.oast.example/");
    assert!(
        sent.iter()
            .any(|b| String::from_utf8_lossy(b).contains(&needle)),
        "the URL field should carry the OAST host"
    );
}

#[test]
fn ssrf_is_skipped_when_there_is_no_url_field() {
    let opts = Options {
        techniques: vec![Technique::SsrfUrl],
        oast: Some(OastTarget::Host("abcd.oast.example".into())),
        ..Options::default()
    };
    let (findings, sent) = drive(&base_request(false), &opts, |_req| {
        Some(resp(200, "text/html", "saved"))
    });
    assert!(findings.is_empty());
    assert!(sent.is_empty(), "nothing to probe without a URL field");
}

#[test]
fn oast_techniques_are_skipped_without_an_oast_host() {
    let opts = Options {
        techniques: vec![
            Technique::ExtensionBypass,
            Technique::XxeUpload,
            Technique::SsrfUrl,
        ],
        oast: None,
        ..Options::default()
    };
    let scan = UploadScan::new(&base_request(true), &opts).unwrap();
    assert_eq!(scan.planned(), 0, "no OAST host means no OAST variants");
    assert!(scan.oob_tokens().is_empty());
}

#[test]
fn path_mode_puts_the_token_in_the_url_path() {
    // A self-hosted listener without a wildcard domain: the id is a path
    // segment, so each variant's token goes under `<authority>/<id>/`.
    let opts = Options {
        techniques: vec![
            Technique::ExtensionBypass,
            Technique::XxeUpload,
            Technique::SsrfUrl,
        ],
        oast: Some(OastTarget::Path("203.0.113.7:8081/abcd1234".into())),
        strength: Strength::Low,
        ..Options::default()
    };
    let tokens = UploadScan::new(&base_request(true), &opts)
        .unwrap()
        .oob_tokens();
    assert!(!tokens.is_empty(), "path mode still produces OAST variants");

    // Every out-of-band variant points at `<authority>/<id>/<token>/`, never a
    // subdomain, so the listener correlates on the id (first path segment) and
    // the callback's path names the variant.
    let (_findings, sent) = drive(&base_request(true), &opts, |_req| {
        Some(resp(200, "text/html", "saved"))
    });
    for token in &tokens {
        let needle = format!("http://203.0.113.7:8081/abcd1234/{token}/");
        assert!(
            sent.iter()
                .any(|p| String::from_utf8_lossy(p).contains(&needle)),
            "a probe should carry {needle}"
        );
        assert!(
            !sent
                .iter()
                .any(|p| String::from_utf8_lossy(p).contains(&format!("{token}.203.0.113.7"))),
            "path mode must not use a subdomain label for {token}"
        );
    }
}

#[test]
fn xxe_documents_carry_the_entity_and_await_a_callback() {
    let opts = Options {
        techniques: vec![Technique::XxeUpload],
        oast: Some(OastTarget::Host("abcd.oast.example".into())),
        strength: Strength::High,
        ..Options::default()
    };
    let (findings, sent) = drive(&base_request(false), &opts, |req| {
        let (method, _) = method_path(req);
        if method == "POST" {
            return Some(resp(200, "text/html", "stored"));
        }
        Some(resp(200, "application/octet-stream", "x"))
    });
    assert!(findings.iter().all(|f| matches!(f.kind, FindingKind::Xxe)));
    assert!(!findings.is_empty());
    let f = &findings[0];
    let token = f.oob_token.clone().unwrap();
    let needle = format!("{token}.abcd.oast.example");
    assert!(
        sent.iter()
            .any(|b| String::from_utf8_lossy(b).contains(&needle))
    );
    // High strength includes the office documents.
    assert!(
        findings.iter().any(|f| f.filename.ends_with(".docx")),
        "high strength should include a DOCX probe"
    );
}

#[test]
fn the_probe_budget_is_respected() {
    let opts = Options {
        techniques: vec![Technique::ServedActive],
        strength: Strength::High,
        max_probes: 3,
        ..Options::default()
    };
    let mut scan = UploadScan::new(&base_request(false), &opts).unwrap();
    let mut n = 0;
    while let Step::Probe(p) = scan.step() {
        n += 1;
        scan.record(p.id, &Obs { response: None });
        if n > 50 {
            break;
        }
    }
    assert!(n <= 3, "emitted {n} probes, cap was 3");
}
