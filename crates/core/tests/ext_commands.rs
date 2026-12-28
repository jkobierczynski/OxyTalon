//! Extension commands (M4a): a command's risk decides how an agent's call
//! is treated (read runs, change and send ask, send counts its max_sends
//! against the budget); only a send command reaches a target, through the
//! connector and scope, recorded as flows of component `ext:<id>`; every
//! run is audited; an update between approval and run refuses the run.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use oxytalon_core::agent::{Action, Performed};
use oxytalon_core::extensions::ExtCommandSpec;
use oxytalon_core::modules::Loadable;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_ext::samples;
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin, Scope};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn me() -> Origin {
    Origin::User("tester".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

/// An origin that answers 200 and counts requests to `/ext`.
async fn origin() -> (u16, Arc<AtomicU64>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(AtomicU64::new(0));
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                if buf.starts_with(b"GET /ext ") {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                let _ = c
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

fn engine(dir: &Path, port: u16) -> Arc<Engine> {
    drop(Store::create(dir).unwrap());
    let e = Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap();
    let scope: Scope = serde_json::from_str(&format!(
        r#"{{"allow":[{{"cidr":"127.0.0.1/32","ports":["{port}"]}}]}}"#
    ))
    .unwrap();
    e.new_engagement(&me(), "lab", scope).unwrap();
    e.set_module_loadable(
        &me(),
        Loadable {
            denied: Default::default(),
            allow_unsigned: true,
        },
    )
    .unwrap();
    e
}

fn install(e: &Engine, id: &str, risk: &str, component: String) {
    e.install_extension(
        &me(),
        &samples::sender_manifest(id, risk),
        component.into_bytes(),
        true,
    )
    .unwrap();
    e.set_extension_enabled(&me(), id, true).unwrap();
}

fn spec(id: &str, url: &str) -> ExtCommandSpec {
    ExtCommandSpec {
        id: id.into(),
        command: "ping".into(),
        params: serde_json::to_string(url).unwrap(),
        resolved: None,
        tokens_approved: false,
        origins: Default::default(),
    }
}

fn run_of(p: Performed) -> oxytalon_core::extensions::CommandRun {
    match p {
        Performed::Done(oxytalon_core::agent::Outcome::ExtensionCommand(r)) => *r,
        other => panic!("expected a command run, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_runs_a_send_command_through_scope() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    install(&e, "pinger", "send", samples::sender_command());
    let x = e.extension("pinger").unwrap();
    assert_eq!(x.commands.len(), 1);
    assert_eq!(x.commands[0].max_sends, 2);

    let url = format!("http://127.0.0.1:{port}");
    let r = run_of(
        e.perform(
            &me(),
            Action::ExtensionCommand(Box::new(spec("pinger", &url))),
        )
        .await
        .unwrap(),
    );
    assert_eq!(r.output.as_deref(), Some("\"sent\""), "{r:?}");
    assert_eq!((r.sends, r.flow_ids.len()), (1, 1));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    let trace = e.trace_flow(r.flow_ids[0]).unwrap();
    assert_eq!(trace.request.component.as_deref(), Some("ext:pinger"));
    assert_eq!(trace.request.actor.as_deref(), Some("user:tester"));
    assert_eq!(trace.request.test.as_deref(), Some("ping"));

    // Out of scope (another port): refused before anything leaves; the
    // extension sees the refusal.
    let r = run_of(
        e.perform(
            &me(),
            Action::ExtensionCommand(Box::new(spec("pinger", "http://127.0.0.1:1"))),
        )
        .await
        .unwrap(),
    );
    assert_eq!(r.error.as_deref(), Some("send refused"));
    assert!(r.flow_ids.is_empty());
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    // Unknown commands and bad params are refused before running.
    let mut bad = spec("pinger", &url);
    bad.command = "nope".into();
    let err = e
        .perform(&me(), Action::ExtensionCommand(Box::new(bad)))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    let mut bad = spec("pinger", &url);
    bad.params = "{not json".into();
    let err = e
        .perform(&me(), Action::ExtensionCommand(Box::new(bad)))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    // Every run is audited, refusals by the target included.
    let runs: Vec<_> = e
        .audit(200)
        .unwrap()
        .into_iter()
        .filter(|a| a.action == "extension.command")
        .collect();
    assert_eq!(runs.len(), 2, "{runs:?}");
    assert!(runs.iter().all(|a| a.args["risk"] == "send"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agents_ask_by_risk_and_the_approved_component_runs() {
    let (port, seen) = origin().await;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path(), port);
    install(&e, "pinger", "send", samples::sender_command());
    let url = format!("http://127.0.0.1:{port}");

    let Performed::Pending(a) = e
        .perform(
            &bot(),
            Action::ExtensionCommand(Box::new(spec("pinger", &url))),
        )
        .await
        .unwrap()
    else {
        panic!("held for approval");
    };
    assert_eq!(a.cost, 2, "max_sends is the cost");
    assert!(
        a.summary.contains(
            "run command \"ping\" of extension \"pinger\" (risk send, up to 2 request(s))"
        ),
        "{}",
        a.summary
    );
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "nothing sent before approval"
    );
    let done = e.approve(&me(), a.id).await.unwrap();
    assert!(done.outcome.unwrap().ok);
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    let last = e
        .audit(50)
        .unwrap()
        .into_iter()
        .rfind(|x| x.action == "extension.command")
        .unwrap();
    assert_eq!(last.actor, "agent:bot");

    // An update between the request and the approval refuses the run.
    let Performed::Pending(a) = e
        .perform(
            &bot(),
            Action::ExtensionCommand(Box::new(spec("pinger", &url))),
        )
        .await
        .unwrap()
    else {
        panic!("held for approval");
    };
    install(
        &e,
        "pinger",
        "send",
        format!("{}\n", samples::sender_command()),
    );
    let done = e.approve(&me(), a.id).await.unwrap();
    let o = done.outcome.unwrap();
    assert!(!o.ok && o.message.contains("updated"), "{}", o.message);
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    // Risk change: asked too, and it cannot send.
    install(&e, "quiet", "change", samples::sender_command());
    let Performed::Pending(a) = e
        .perform(
            &bot(),
            Action::ExtensionCommand(Box::new(spec("quiet", &url))),
        )
        .await
        .unwrap()
    else {
        panic!("held for approval");
    };
    assert_eq!(a.cost, 0);
    e.approve(&me(), a.id).await.unwrap();
    assert_eq!(
        seen.load(Ordering::SeqCst),
        1,
        "a change command never sends"
    );

    // Risk read: runs at once, and cannot send either.
    install(&e, "reader", "read", samples::sender_command());
    let r = run_of(
        e.perform(
            &bot(),
            Action::ExtensionCommand(Box::new(spec("reader", &url))),
        )
        .await
        .unwrap(),
    );
    assert_eq!(r.error.as_deref(), Some("send refused"));
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}
