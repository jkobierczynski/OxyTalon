//! The list of other accounts that may use a project: only a person changes
//! it, each change is audited and kept, and what cannot be read lets nobody
//! in. The entrances themselves are tested in `crates/oxytalon/tests`.

use std::path::Path;

use oxytalon_core::accounts::Role;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{ErrorCode, Origin};
use oxytalon_net::Resolver;
use oxytalon_store::Store;
use serde_json::json;

fn me() -> Origin {
    Origin::User("tester".into())
}

/// An account every machine has, which is not the one running the tests.
const OTHER: &str = if cfg!(windows) { "Guest" } else { "nobody" };

fn open(dir: &Path) -> std::sync::Arc<Engine> {
    Engine::open(
        dir,
        SystemScopeSource::Fixed(SystemScope::Absent),
        Resolver::System,
        "test",
    )
    .unwrap()
}

#[tokio::test]
async fn only_a_person_changes_the_list_and_it_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    drop(Store::create(&p).unwrap());
    let e = open(&p);
    let agent = Origin::Agent("a".into());
    let no = e
        .allow_account(&agent, OTHER, Role::Agent, "x")
        .unwrap_err();
    assert_eq!(no.code, ErrorCode::PermissionDenied);
    assert!(e.accounts().is_empty());

    let a = e.allow_account(&me(), OTHER, Role::Agent, "").unwrap();
    assert_eq!(a.name, OTHER);
    let no = e.remove_account(&agent, OTHER).unwrap_err();
    assert_eq!(no.code, ErrorCode::PermissionDenied);
    // Again: the same entry under another name, not a second one.
    e.allow_account(&me(), OTHER, Role::Agent, "box").unwrap();
    assert_eq!(e.accounts().len(), 1);
    assert_eq!(e.accounts()[0].name, "box");
    // A name that stands for something else, and no account at all.
    for (account, name) in [
        (OTHER, "no-passphrase"),
        ("oxy-nobody-here", ""),
        ("-u", ""),
    ] {
        assert!(e.allow_account(&me(), account, Role::Agent, name).is_err());
    }

    let s = Store::open(&p).unwrap();
    let log = s.audit_entries(100).unwrap();
    let said = log.iter().filter(|l| l.action == "access.account.allow");
    assert_eq!(said.count(), 2);
    assert_eq!(
        s.setting("access.accounts").unwrap().unwrap()[0]["name"],
        "box"
    );
    // By its id too: an account can be gone from the machine by then.
    e.remove_account(&me(), &a.id).unwrap();
    assert!(e.accounts().is_empty());
}

#[tokio::test]
async fn a_list_that_cannot_be_read_lets_nobody_in() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    let mut s = Store::create(&p).unwrap();
    // As a later version, with another role, might leave it.
    let list = json!([
        {"account": "x", "id": "7", "role": "agent", "name": "x"},
        {"account": "y", "id": "8", "role": "owner", "name": "y"},
    ]);
    s.set_setting(&me(), "access.accounts", &list, "test", &json!({}))
        .unwrap();
    drop(s);
    assert!(open(&p).accounts().is_empty());
}

/// The database is readable to whoever can enter the project's directory.
#[cfg(unix)]
#[tokio::test]
async fn other_accounts_cannot_enter_a_project() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    let set = |p: &Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("p");
    std::fs::create_dir(&p).unwrap();
    set(&p, 0o755);
    oxytalon_core::create_project(&p).unwrap();
    assert_eq!(mode(&p), 0o700);
    // One from before, or changed since: when it is opened.
    set(&p, 0o755);
    drop(open(&p));
    assert_eq!(mode(&p), 0o700);
    // A directory everybody shares is not taken from them.
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    set(&shared, 0o1777);
    oxytalon_core::create_project(&shared).unwrap();
    assert_eq!(mode(&shared), 0o1777);
}
