//! `Engine::record_browser_launch`: a client's managed-browser launch is
//! written to the audit log, and malformed reports are refused.

use oxytalon_core::{BrowserLaunch, Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};

fn launch() -> BrowserLaunch {
    BrowserLaunch {
        browser: "/usr/bin/chromium".into(),
        proxy: "127.0.0.1:41000".into(),
        profile_dir: "/tmp/oxytalon-browser-1-ab0".into(),
        url: "https://app.acme.test/".into(),
        pid: 4242,
        linked: true,
        isolation: "bubblewrap".into(),
    }
}

#[test]
fn browser_launch_is_audited() {
    let dir = tempfile::tempdir().unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Default::default(),
        "test",
    )
    .unwrap();
    let me = Origin::User("t".into());
    engine.record_browser_launch(&me, &launch()).unwrap();
    let audit = engine.audit(10).unwrap();
    let e = audit
        .iter()
        .find(|e| e.action == "browser.launch")
        .expect("audited");
    assert_eq!(e.actor, "user:t");
    assert_eq!(e.args["proxy"], "127.0.0.1:41000");
    assert_eq!(e.args["pid"], 4242);
    assert_eq!(e.args["linked"], true);
    assert_eq!(e.args["isolation"], "bubblewrap");
    assert_eq!(e.args["url"], "https://app.acme.test/");

    let mut bad = launch();
    bad.url = "https://a/\r\nX-Injected: 1".into();
    assert_eq!(
        engine.record_browser_launch(&me, &bad).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let mut bad = launch();
    bad.browser = "x".repeat(5000);
    assert!(engine.record_browser_launch(&me, &bad).is_err());
    let mut bad = launch();
    bad.proxy.clear();
    assert!(engine.record_browser_launch(&me, &bad).is_err());
    let n = engine
        .audit(100)
        .unwrap()
        .iter()
        .filter(|e| e.action == "browser.launch")
        .count();
    assert_eq!(n, 1, "refused reports are not recorded");
}
