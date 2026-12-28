//! The list of stored secrets, and forgetting them. Each test plants values
//! and tries to find one again: in the list, in the audit log, or in the
//! project's files after it was forgotten.

use std::path::Path;
use std::sync::Arc;

use oxytalon_core::network::UpstreamInput;
use oxytalon_core::oast::{OastConfig, OastProvider};
use oxytalon_core::secrets::{ForgetReq, SecretKind, SecretMatch, SecretRef};
use oxytalon_core::session::SessionChange;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};

const PROXY: &str = "planted-proxy-password";
const TOKEN: &str = "planted-session-token";
const VAR: &str = "planted-variable-value";
const OAST: &str = "planted-oast-token";

fn me() -> Origin {
    Origin::User("tester".into())
}

fn open(p: &Path) -> Arc<Engine> {
    Engine::open(
        p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Default::default(),
        "test",
    )
    .unwrap()
}

struct Lab {
    dir: tempfile::TempDir,
    e: Arc<Engine>,
    /// The client certificate's key, and one line of it.
    key: String,
    key_line: String,
}

impl Lab {
    fn new() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        oxytalon_core::create_project(&dir.path().join("p")).unwrap();
        let e = open(&dir.path().join("p"));
        let rule = |host: &str| UpstreamInput {
            host: host.into(),
            proxy: Some(format!("http://me:{PROXY}@127.0.0.1:3128")),
            keep_password: false,
        };
        e.set_upstream_proxies(&me(), vec![rule("a.test"), rule("*")])
            .unwrap();
        let other = tempfile::tempdir().unwrap();
        oxytalon_proxy::CertificateAuthority::load_or_create(other.path()).unwrap();
        let read = |f: &str| std::fs::read_to_string(other.path().join("ca").join(f)).unwrap();
        let key = read("ca.key.pem");
        e.add_client_cert(&me(), "api.acme.test:443", &read("ca.pem"), &key)
            .unwrap();
        for change in [
            SessionChange::Create,
            SessionChange::SetSecret {
                name: "token".into(),
                value: Some(TOKEN.into()),
            },
            SessionChange::SetVariable {
                name: "csrf".into(),
                value: Some(VAR.into()),
            },
        ] {
            e.change_session(&me(), "alice", change).unwrap();
        }
        e.set_module_enabled(&me(), "oast", true).unwrap();
        // Port 9: nothing answers, so no server is asked for anything.
        let server = OastConfig {
            provider: OastProvider::Interactsh,
            servers: vec!["http://127.0.0.1:9".into()],
            ..Default::default()
        };
        e.configure_oast(&me(), server, Some(OAST.into())).unwrap();
        Lab {
            dir,
            e,
            key_line: key.lines().nth(1).unwrap().to_string(),
            key,
        }
    }

    fn values(&self) -> [&str; 5] {
        [PROXY, TOKEN, VAR, OAST, &self.key_line]
    }

    fn ids(&self) -> Vec<String> {
        let list = self.e.stored_secrets().unwrap();
        list.into_iter().map(|s| s.id).collect()
    }

    fn forget(&self, req: serde_json::Value) -> oxytalon_core::secrets::Forgotten {
        let req: ForgetReq = serde_json::from_value(req).unwrap();
        self.e.forget_secrets(&me(), &req).unwrap()
    }

    /// The planted values that some file of the project holds.
    fn on_disk(&self) -> Vec<&str> {
        fn walk(dir: &Path, out: &mut Vec<Vec<u8>>) {
            for f in std::fs::read_dir(dir).unwrap() {
                let p = f.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if let Ok(b) = std::fs::read(&p) {
                    out.push(b);
                }
            }
        }
        let mut files = Vec::new();
        walk(self.dir.path(), &mut files);
        // A key is stored as JSON, where its line breaks are escaped: one
        // line of it is whole.
        let has = |v: &&str| {
            files
                .iter()
                .any(|f| f.windows(v.len()).any(|w| w == v.as_bytes()))
        };
        self.values().into_iter().filter(has).collect()
    }
}

#[test]
fn every_stored_secret_is_listed_and_no_value_is() {
    let lab = Lab::new();
    let mut ids = lab.ids();
    ids.retain(|i| !i.starts_with("ca/"));
    assert_eq!(
        ids,
        [
            "upstream-proxy/http://me@127.0.0.1:3128/password",
            "client-certificate/api.acme.test:443/private_key",
            "session-profile/1/token",
            "session-profile/1/@var:csrf",
            "oast/project/token",
        ]
    );
    for id in &ids {
        let r: SecretRef = id.parse().unwrap();
        assert_eq!(&r.to_string(), id);
    }
    assert!("session-profile/1".parse::<SecretRef>().is_err());
    assert!("nothing/1/token".parse::<SecretRef>().is_err());

    let list = lab.e.stored_secrets().unwrap();
    let token = list.iter().find(|s| s.secret.name == "token").unwrap();
    assert_eq!(token.owner_name.as_deref(), Some("alice"));
    assert!(token.set_ms.is_some());
    let shown = serde_json::to_string(&list).unwrap() + &format!("{list:?}");
    for v in lab.values() {
        assert!(!shown.contains(v), "{v} in {shown}");
    }
}

#[test]
fn a_forgotten_secret_is_in_no_file_and_in_no_audit_entry() {
    let lab = Lab::new();
    assert_eq!(lab.on_disk(), lab.values(), "the test would see them");

    // A trial changes nothing.
    let trial = lab.forget(serde_json::json!({ "all": true, "dry_run": true }));
    assert_eq!(trial.forgotten.len(), 5);
    assert_eq!(lab.on_disk(), lab.values());

    let done = lab.forget(serde_json::json!({ "all": true }));
    assert_eq!(done.forgotten, trial.forgotten);
    assert_eq!(done.kept, trial.kept);
    assert!(lab.ids().iter().all(|i| i.starts_with("ca/")));
    assert_eq!(lab.on_disk(), Vec::<&str>::new());

    // What used them is still there, but for the certificate.
    let net = lab.e.network_settings().unwrap();
    assert_eq!(net.upstream.len(), 2);
    assert!(net.upstream.iter().all(|r| !r.has_password));
    assert_eq!(
        net.upstream[0].proxy.as_deref(),
        Some("http://me@127.0.0.1:3128")
    );
    assert!(net.client_certs.is_empty());
    assert!(!lab.e.oast_settings().unwrap().token_set);
    assert!(lab.e.get_session("alice").is_ok());

    let audit = serde_json::to_string(&lab.e.audit(100).unwrap()).unwrap();
    assert!(audit.contains("secrets.forget"), "{audit}");
    for v in lab.values() {
        assert!(!audit.contains(v));
    }
}

#[test]
fn named_ones_and_one_kind_leave_the_others() {
    let lab = Lab::new();
    let before = lab.ids();
    let id = "session-profile/1/token";
    assert_eq!(
        lab.forget(serde_json::json!({ "ids": [id, id] })).forgotten,
        [id]
    );
    // It works with the module off: a secret must not be stuck there.
    lab.e.set_module_enabled(&me(), "oast", false).unwrap();
    let r = lab.forget(serde_json::json!({ "kind": "oast" }));
    assert_eq!(r.forgotten, ["oast/project/token"]);
    let left: Vec<String> = before
        .into_iter()
        .filter(|i| i != id && i != "oast/project/token")
        .collect();
    assert_eq!(lab.ids(), left);

    // The CA's keys are not forgotten, and say what to do instead.
    drop(oxytalon_proxy::CertificateAuthority::load_or_create(&lab.dir.path().join("p")).unwrap());
    let r = lab.forget(serde_json::json!({ "kind": "ca" }));
    assert!(r.forgotten.is_empty());
    assert_eq!(r.kept.len(), 2);
    assert!(r.kept[0].why.contains("regenerate"), "{:?}", r.kept);
}

#[test]
fn an_agent_forgets_nothing_and_an_unclear_request_neither() {
    let lab = Lab::new();
    let all = ForgetReq {
        all: true,
        ..Default::default()
    };
    let agent = Origin::Agent("bot".into());
    let e = lab.e.forget_secrets(&agent, &all).unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    let both = ForgetReq {
        kind: Some(SecretKind::Oast),
        ..all
    };
    for req in [ForgetReq::default(), both] {
        let e = lab.e.forget_secrets(&me(), &req).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
    }
    // One wrong name: nothing is forgotten, not even the right one.
    let req = ForgetReq {
        ids: vec!["session-profile/1/token".into(), "oast/project/x".into()],
        ..Default::default()
    };
    let e = lab.e.forget_secrets(&me(), &req).unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    assert_eq!(lab.on_disk(), lab.values());
}

#[test]
fn a_text_is_told_to_be_a_stored_secret() {
    let lab = Lab::new();
    let names = |v: &str| match lab.e.stored_secret_of(v) {
        SecretMatch::Yes(refs) => refs.iter().map(SecretRef::to_string).collect(),
        SecretMatch::No => Vec::new(),
        SecretMatch::Unknown => panic!("readable"),
    };
    assert_eq!(names(TOKEN), ["session-profile/1/token"]);
    assert_eq!(
        names(PROXY).len(),
        1,
        "one password, though two rules use it"
    );
    // A key pasted with other line breaks is the same key.
    let key = lab.key.replace('\n', "\r\n");
    assert_eq!(names(&key).len(), 1);
    assert!(names(&TOKEN[1..]).is_empty());
    assert!(names(VAR).is_empty(), "variables are not looked up");
    lab.forget(serde_json::json!({ "kind": "session-profile" }));
    assert!(names(TOKEN).is_empty(), "forgotten at once");

    // Stored twice, named twice; a short one is not worth a match.
    for (name, value) in [
        ("password", TOKEN),
        ("api_key", OAST),
        ("client_secret", "admin"),
    ] {
        let change = SessionChange::SetSecret {
            name: name.into(),
            value: Some(value.into()),
        };
        lab.e.change_session(&me(), "alice", change).unwrap();
    }
    assert_eq!(names(OAST).len(), 2);
    assert!(names("admin").is_empty());

    // What cannot be read is unknown, never "no".
    let ca = lab.dir.path().join("p/ca/ca.key.pem");
    let _ = std::fs::remove_file(&ca);
    std::fs::create_dir_all(&ca).unwrap();
    assert_eq!(
        lab.e.stored_secret_of("anything at all"),
        SecretMatch::Unknown
    );
    std::fs::remove_dir(&ca).unwrap();
}
