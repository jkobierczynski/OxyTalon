//! The engine's OAST session: opt-in configuration, the self-hosted
//! listener started on first use and hit over loopback, reconfiguration and
//! shutdown, and no secret in the audit log.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use oxytalon_core::collaborator::OastPayloadSpec;
use oxytalon_core::oast::{OastConfig, OastProvider, PUBLIC_SERVER_NOTE};
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};
use oxytalon_store::{OastInteractionFilter, OastPayloadFilter};

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    let p = oxytalon_core::create_project_with(
        &dir.join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Default::default(),
        "test",
    )
    .unwrap()
}

fn self_hosted() -> OastConfig {
    OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some("http://oast.example.test:8099".into()),
        listen: Some("127.0.0.1:0".into()),
        ..OastConfig::default()
    }
}

/// Send one HTTP/1.1 request on a blocking socket and read the reply.
fn hit(addr: &str, path: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: oast.example.test\r\nX-Probe: 1\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_by_default_then_self_hosted_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let me = Origin::User("t".into());

    // Off: no backend, and status registers nothing.
    assert!(engine.oast().await.unwrap().is_none());
    let s = engine.oast_status(true).await.unwrap();
    assert_eq!(s.settings.config.provider, OastProvider::Off);
    assert!(!s.running && s.sample.is_none() && s.error.is_none());
    assert_eq!(
        engine.oast_register(&me).await.unwrap_err().code,
        ErrorCode::NotFound
    );

    // Agents cannot configure it.
    let e = engine
        .configure_oast(&Origin::Agent("a".into()), self_hosted(), None)
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    // A public bind needs an explicit opt-in.
    let public = OastConfig {
        listen: Some("0.0.0.0:0".into()),
        ..self_hosted()
    };
    assert_eq!(
        engine.configure_oast(&me, public, None).unwrap_err().code,
        ErrorCode::PermissionDenied
    );
    // A token belongs to interactsh.
    assert!(
        engine
            .configure_oast(&me, self_hosted(), Some("x".into()))
            .is_err()
    );

    let settings = engine.configure_oast(&me, self_hosted(), None).unwrap();
    assert_eq!(settings.note, None, "self-hosted needs no note");
    // Configuring does not start anything; the first use does.
    assert!(!engine.oast_status(false).await.unwrap().running);
    let status = engine.oast_status(true).await.unwrap();
    assert!(status.running, "{status:?}");
    assert_eq!(status.error, None);
    let bound = status.listening.clone().unwrap();
    let sample = status.sample.unwrap();
    assert!(sample.url.starts_with("http://oast.example.test:8099/"));

    let probe = engine.oast_register(&me).await.unwrap();
    assert_ne!(probe.id, sample.id);
    assert!(engine.oast_poll(&probe.id).await.unwrap().is_empty());
    let (b, path) = (bound.clone(), format!("/{}/ssrf?x=1", probe.id));
    let reply = tokio::task::spawn_blocking(move || hit(&b, &path))
        .await
        .unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let got = engine.oast_poll(&probe.id).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].kind, "http");
    assert!(got[0].raw.contains("x-probe: 1"), "{}", got[0].raw);
    // The sample was registered by status, not through oast_register.
    assert_eq!(
        engine.oast_poll(&sample.id).await.unwrap_err().code,
        ErrorCode::NotFound
    );

    // Reconfiguring stops the listener; the payload stays (not live).
    engine.configure_oast(&me, self_hosted(), None).unwrap();
    assert!(!engine.oast_status(false).await.unwrap().running);
    assert!(engine.oast_poll(&probe.id).await.unwrap().is_empty());
    assert!(!engine.oast_payload(&probe.id).unwrap().live);
    let mut closed = false;
    for _ in 0..50 {
        if TcpStream::connect(&bound).is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(closed, "the old listener stopped");

    // Shutdown stops a running session.
    let status = engine.oast_status(true).await.unwrap();
    assert!(status.running);
    engine.close_oast().await;
    engine.shutting_down(&me);
    assert!(!engine.oast_status(false).await.unwrap().running);

    let configures = engine
        .audit(100)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == "oast.configure")
        .count();
    assert_eq!(configures, 2, "refused changes are not recorded");
    engine.verify_audit().unwrap();
}

#[tokio::test]
async fn interactsh_settings_note_and_secret_handling() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let me = Origin::User("t".into());
    let public = OastConfig {
        provider: OastProvider::Interactsh,
        ..OastConfig::default()
    };
    let s = engine
        .configure_oast(&me, public, Some("tok-s3cret".into()))
        .unwrap();
    assert!(s.token_set);
    assert_eq!(s.note, Some(PUBLIC_SERVER_NOTE));
    assert!(!serde_json::to_string(&s).unwrap().contains("s3cret"));

    let own = OastConfig {
        provider: OastProvider::Interactsh,
        servers: vec!["oast.example.test".into()],
        ..OastConfig::default()
    };
    let s = engine.configure_oast(&me, own, None).unwrap();
    assert_eq!(s.note, None, "an own server needs no note");
    assert!(!s.token_set, "configuring again without a token clears it");
    assert!(
        engine
            .configure_oast(
                &me,
                OastConfig {
                    provider: OastProvider::Interactsh,
                    servers: vec!["bad host".into()],
                    ..OastConfig::default()
                },
                None
            )
            .is_err()
    );

    let audit = engine.audit(100).unwrap();
    let entries: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "oast.configure")
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].args["token_set"], true);
    assert_eq!(entries[0].args["provider"], "interactsh");
    assert!(audit.iter().all(|e| !e.args.to_string().contains("s3cret")));
}

/// Wait until `f` is true (the watcher polls every 2 s).
async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn collaborator_payloads_are_watched_associated_and_adopted_again() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let me = Origin::User("t".into());
    let spec = |label: &str| OastPayloadSpec {
        label: Some(label.into()),
        ..Default::default()
    };
    // Off: refused.
    assert_eq!(
        engine
            .oast_new_payload(&me, spec("x"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    // Wildcard mode on a fixed public URL, so a new listener adopts the ids.
    // It binds a free port each time: one that was free a moment ago may be
    // another test's by now.
    let cfg = OastConfig {
        provider: OastProvider::SelfHosted,
        public_url: Some("http://oast.example.test:8099".into()),
        listen: Some("127.0.0.1:0".into()),
        wildcard: true,
        ..OastConfig::default()
    };
    engine.configure_oast(&me, cfg.clone(), None).unwrap();
    // Associations must exist.
    let bad = OastPayloadSpec {
        job_id: Some(999),
        ..Default::default()
    };
    assert_eq!(
        engine.oast_new_payload(&me, bad).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    assert!(engine.oast_new_payload(&me, spec("a\u{7}")).await.is_err());

    let mut events = engine.subscribe();
    let p = engine
        .oast_new_payload(&me, spec("blind xss, profile page"))
        .await
        .unwrap();
    assert!(p.live && p.payload.watched && p.payload.source == "manual");
    assert_eq!(
        p.dns.as_deref(),
        Some(&*format!("{}.oast.example.test", p.payload.id))
    );
    assert_eq!(p.email, None, "the listener receives HTTP only");
    assert_eq!(p.protocols, ["http"]);

    let listening = async || {
        let status = engine.oast_status(false).await.unwrap();
        status.listening.expect("the listener runs")
    };
    let send = |addr: String, host: String| {
        tokio::task::spawn_blocking(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            write!(s, "GET /c?d=1 HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
        })
    };
    send(listening().await, p.payload.host.clone())
        .await
        .unwrap();
    let id = p.payload.id.clone();
    let filter = OastInteractionFilter {
        payload_id: Some(id.clone()),
        limit: 10,
        ..Default::default()
    };
    eventually("the watcher", || {
        engine.oast_interactions(&filter).unwrap().len() == 1
    })
    .await;
    let got = engine.oast_interactions(&filter).unwrap();
    assert_eq!(got[0].kind, "http");
    assert_eq!(got[0].label.as_deref(), Some("blind xss, profile page"));
    assert!(!got[0].late);
    assert!(got[0].raw.starts_with("GET /c?d=1"));
    // Published just after it is stored, so wait for it.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let oxytalon_core::EventKind::OastInteraction { payload_id, .. } =
                events.recv().await.unwrap().kind
                && payload_id == id
            {
                break;
            }
        }
    })
    .await
    .expect("the callback was published");
    let listed = engine
        .oast_payloads(&OastPayloadFilter {
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].payload.interactions, 1);
    // The API poll hands each callback out once.
    assert_eq!(engine.oast_poll(&id).await.unwrap().len(), 1);
    assert!(engine.oast_poll(&id).await.unwrap().is_empty());

    // A restarted listener (same public URL) watches the payload again.
    engine.close_oast().await;
    engine.configure_oast(&me, cfg, None).unwrap();
    assert!(
        engine
            .oast_status(false)
            .await
            .unwrap()
            .settings
            .config
            .wildcard
    );
    engine.oast().await.unwrap().unwrap();
    assert!(engine.oast_payload(&id).unwrap().live, "adopted");
    send(listening().await, p.payload.host.clone())
        .await
        .unwrap();
    eventually("the adopted payload", || {
        engine.oast_interactions(&filter).unwrap().len() == 2
    })
    .await;
    let audited = engine
        .audit(100)
        .unwrap()
        .into_iter()
        .filter(|e| e.action == "oast.payload")
        .count();
    assert_eq!(audited, 1);
}
