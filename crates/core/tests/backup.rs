//! Backups: each test tries to read one without what opens it, to restore one
//! that was tampered with, or to lose something on the way.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oxytalon_core::backup::{BackedUp, BackupReq, RestoreReq, Restored, restore};
use oxytalon_core::keys::{KEY_FILE, KeyPlace, KeyState, PASSPHRASE};
use oxytalon_core::modules::ModuleChoice;
use oxytalon_core::secrets::SecretMatch;
use oxytalon_core::{Cipher, Engine};
use oxytalon_model::{Error, ErrorCode, Origin};

use crate::encrypted::{
    BODY, HEAD, Lab, NOTE, OTHER, PASS, REPLAY, TOKEN, all_there, closed, files, fill, flow, has,
    me, under,
};

/// The recovery key of the project in the fixture.
const FIXTURE_KEY: &str = "DRTA-GT88-0FMD-KR84-27SV-6Q30-GK4A-4VBX-5V8T";

fn backup(e: &Engine, passphrase: Option<&str>) -> Result<(Vec<u8>, BackedUp), Error> {
    let mut file = Vec::new();
    let req = BackupReq {
        passphrase: passphrase.map(Into::into),
    };
    let done = e.backup(&me(), &req, &mut file, &|done, all| assert!(done <= all))?;
    assert_eq!(done.bytes, file.len() as u64);
    Ok((file, done))
}

/// Restores `file` as the project of a lab of its own, which is another
/// computer: it has no key of the first.
fn restored(file: &[u8], passphrase: &str) -> (Lab, Result<Restored, Error>) {
    restored_as(
        file,
        RestoreReq {
            passphrase: passphrase.into(),
            ..Default::default()
        },
    )
}

fn restored_as(file: &[u8], req: RestoreReq) -> (Lab, Result<Restored, Error>) {
    let lab = Lab::empty();
    let from = lab.dir.path().join("the.backup");
    std::fs::write(&from, file).unwrap();
    let place = KeyPlace::File(lab.file());
    let done = restore(&from, &lab.project(), &me(), &req, place, &|done, all| {
        assert!(done <= all)
    });
    std::fs::remove_file(from).unwrap();
    (lab, done)
}

/// What is in a directory, without the key file that a restore may have made.
fn left(dir: &Path) -> Vec<PathBuf> {
    let all = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path());
    all.filter(|p| !p.ends_with("secret.key")).collect()
}

fn template(project: &Path) -> PathBuf {
    project.join("checks").join("mine").join("a.yaml")
}

fn with_template(e: &Engine, project: &Path) {
    fill(e);
    let t = template(project);
    std::fs::create_dir_all(t.parent().unwrap()).unwrap();
    std::fs::write(t, "id: planted-template").unwrap();
}

fn audit(e: &Engine) -> String {
    format!("{:?}", e.audit(1000).unwrap())
}

#[test]
fn a_backup_is_restored_where_no_key_of_the_project_is() {
    for cipher in Cipher::ALL {
        let lab = Lab::with(cipher);
        let e = lab.opened();
        with_template(&e, &lab.project());
        let key = e.new_recovery_key(&me(), false).unwrap();
        let (file, done) = backup(&e, None).unwrap();
        assert_eq!(done.opens_with, ["recovery key"]);
        assert!(done.bodies > 0 && done.damaged.is_empty(), "{done:?}");
        for planted in [HEAD, BODY, NOTE, REPLAY, TOKEN, "planted-template"] {
            assert!(!has(&file, planted), "{planted}");
        }
        assert!(!has(&file, &key));
        assert!(audit(&e).contains("project.backup"));
        // It goes on as before, and nothing of the backup stays beside it.
        all_there(&e);
        let names = left(&lab.project());
        assert!(
            !names
                .iter()
                .any(|n| n.to_string_lossy().contains(".backup-"))
        );
        let (data, stub) = (
            std::fs::read(lab.project().join("data.db")).unwrap(),
            std::fs::read(lab.project().join("project.db")).unwrap(),
        );
        closed(e);

        let (other, made) = restored(&file, &key);
        let made = made.unwrap();
        assert_eq!(
            (made.bodies, made.keys.holder.as_str()),
            (done.bodies, KEY_FILE)
        );
        assert!(made.keys.recovery_key && made.keys.encrypted);
        assert_eq!(
            std::fs::read_to_string(template(&other.project())).unwrap(),
            "id: planted-template"
        );
        for (path, bytes) in files(&other.project()) {
            for planted in [HEAD, BODY, NOTE, REPLAY, TOKEN] {
                assert!(!has(&bytes, planted), "{planted} in {}", path.display());
            }
            assert_ne!(bytes, data);
            assert_ne!(bytes, stub);
        }
        let e = other.opened();
        all_there(&e);
        let token = e.stored_secret_of(TOKEN);
        assert!(matches!(token, SecretMatch::Yes(_)), "its value is there");
        assert!(audit(&e).contains("project.restore"));
        assert!(e.verify_audit().unwrap() > 0);
        closed(e);
        // The same recovery key opens the new project, the old key file not.
        std::fs::copy(lab.file(), other.file()).unwrap();
        other.refused(KeyPlace::File(other.file()));
    }
}

#[test]
fn a_backup_that_nobody_could_open_is_not_made() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    let no = backup(&e, None).unwrap_err();
    assert_eq!(no.code, ErrorCode::Conflict);
    assert!(no.message.contains("recovery key"), "{no}");
    assert!(backup(&e, Some("short")).is_err());

    let (file, done) = backup(&e, Some(PASS)).unwrap();
    assert_eq!(done.opens_with, ["own passphrase"]);
    assert!(!has(&file, PASS));
    let (wrong, no) = restored(&file, OTHER);
    assert_eq!(no.unwrap_err().code, ErrorCode::PermissionDenied);
    assert!(left(wrong.dir.path()).is_empty());
    let (right, made) = restored(&file, PASS);
    // That passphrase is of the backup, not of the project.
    assert_eq!(made.unwrap().keys.holder, KEY_FILE);
    all_there(&right.opened());
}

#[test]
fn the_passphrase_of_a_project_opens_its_backup_and_stays_its_passphrase() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    e.move_secret_key(&me(), &under(PASS)).unwrap();
    let (file, _) = backup(&e, None).unwrap();
    let (other, made) = restored(&file, PASS);
    assert_eq!(made.unwrap().keys.holder, PASSPHRASE);
    let no = other.refused(KeyPlace::File(other.file()));
    assert!(no.message.contains("passphrase"), "{no}");

    let (_, made) = restored_as(
        &file,
        RestoreReq {
            passphrase: PASS.into(),
            holder: Some(KEY_FILE.into()),
            cipher: Some(Cipher::Aegis),
            ..Default::default()
        },
    );
    let keys = made.unwrap().keys;
    assert_eq!(
        (keys.holder.as_str(), keys.cipher),
        (KEY_FILE, Some("aegis-256"))
    );
    let (_, no) = restored_as(
        &file,
        RestoreReq {
            passphrase: PASS.into(),
            holder: Some(PASSPHRASE.into()),
            ..Default::default()
        },
    );
    assert!(no.is_err());
}

/// An ordinary project can be read by who has its files; a backup of it can't.
#[test]
fn a_project_that_is_not_encrypted_gets_an_encrypted_backup() {
    let lab = Lab::empty();
    oxytalon_core::create_project_with(&lab.project(), &ModuleChoice::Defaults).unwrap();
    let e = lab.opened();
    with_template(&e, &lab.project());
    assert!(backup(&e, None).is_err());
    let (file, _) = backup(&e, Some(PASS)).unwrap();
    for planted in [HEAD, BODY, NOTE, REPLAY, TOKEN, "planted-template"] {
        assert!(!has(&file, planted), "{planted}");
    }
    let (other, made) = restored(&file, PASS);
    assert!(made.unwrap().keys.encrypted);
    let e = other.opened();
    all_there(&e);
    assert_eq!(e.key_status().state, KeyState::Open);
}

/// 16 digits that look like chance.
fn digits(n: usize) -> String {
    let mut x = n as u64 ^ 0x9e37_79b9_7f4a_7c15;
    for _ in 0..3 {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    format!("{x:016x}")
}

#[test]
fn a_damaged_backup_leaves_nothing_behind() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    // Text that does not get smaller, so that there are several pieces.
    let mut text = String::new();
    while text.len() < 4 << 20 {
        text += &digits(text.len());
    }
    e.record_flow(flow(&text)).unwrap();
    let (file, _) = backup(&e, Some(PASS)).unwrap();
    let n = file.len();
    let lines = file.iter().enumerate().filter(|(_, b)| **b == b'\n');
    let start = lines.map(|(n, _)| n + 1).nth(1).unwrap();
    let flipped = |at: usize| {
        let mut f = file.clone();
        f[at] ^= 1;
        f
    };
    let head = String::from_utf8(file[..start].to_vec()).unwrap();
    let other_head = head.replace("\"created_ms\":1", "\"created_ms\":2");
    assert_ne!(head, other_head);
    let size = |at: usize| u32::from_be_bytes(file[at..at + 4].try_into().unwrap()) as usize + 4;
    let second = start + size(start);
    let third = second + size(second);
    assert!(third < n, "the test needs three pieces");
    let swapped = [
        &file[..start],
        &file[second..third],
        &file[start..second],
        &file[third..],
    ];
    for (what, bad) in [
        ("a changed piece", flipped(n / 2)),
        ("a changed end", flipped(n - 1)),
        ("a changed length", flipped(start)),
        ("cut in a piece", file[..n - 1].to_vec()),
        ("cut between pieces", file[..second].to_vec()),
        ("cut after the head", file[..start].to_vec()),
        ("more after the end", [&file[..], b"x"].concat()),
        (
            "another head",
            [other_head.as_bytes(), &file[start..]].concat(),
        ),
        ("swapped pieces", swapped.concat()),
        ("not a backup", b"SQLite format 3\0".to_vec()),
        ("empty", Vec::new()),
    ] {
        let (lab, done) = restored(&bad, PASS);
        assert!(done.is_err(), "{what}");
        assert!(left(lab.dir.path()).is_empty(), "{what}");
    }
    let newer = [b"oxytalon-backup 2\n", &file[18..]].concat();
    let no = restored(&newer, PASS).1.unwrap_err();
    assert!(no.message.contains("newer version"), "{no}");
}

#[test]
fn nothing_is_restored_over_anything() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    let (file, _) = backup(&e, Some(PASS)).unwrap();
    let from = lab.dir.path().join("the.backup");
    std::fs::write(&from, file).unwrap();
    let before = files(&lab.project()).len();
    let req = RestoreReq {
        passphrase: PASS.into(),
        ..Default::default()
    };
    let place = || KeyPlace::File(lab.file());
    let no = restore(&from, &lab.project(), &me(), &req, place(), &|_, _| {}).unwrap_err();
    assert_eq!(no.code, ErrorCode::Conflict);
    assert_eq!(files(&lab.project()).len(), before);
    all_there(&e);
}

#[test]
fn agents_make_no_backup() {
    let lab = Lab::new();
    let e = lab.opened();
    let mut file = Vec::new();
    let req = BackupReq {
        passphrase: Some(PASS.into()),
    };
    let bot = Origin::Agent("bot".into());
    let no = e.backup(&bot, &req, &mut file, &|_, _| {}).unwrap_err();
    assert_eq!(no.code, ErrorCode::PermissionDenied);
    assert!(file.is_empty());
}

/// Flows that arrive while it is made are in it whole or not at all.
#[test]
fn a_backup_of_a_busy_project_is_whole() {
    let lab = Lab::new();
    let e = lab.opened();
    fill(&e);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (e2, stop2) = (e.clone(), stop.clone());
    let busy = std::thread::spawn(move || {
        for n in 0..5000 {
            if stop2.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            e2.record_flow(flow(&format!("body {n} of a busy project")))
                .unwrap();
        }
    });
    let (file, _) = backup(&e, Some(PASS)).unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    busy.join().unwrap();
    let (other, made) = restored(&file, PASS);
    assert!(made.unwrap().damaged.is_empty());
    let e = other.opened();
    let all = e.query_flows("", 10_000, None, false).unwrap().flows;
    assert!(!all.is_empty());
    for f in &all {
        let f = e.get_flow(f.id, 1000, 0).unwrap();
        assert!(!f.response.unwrap().body.data.is_empty());
    }
}

/// A backup that this format's first version wrote opens for good. When this
/// fails, old backups of people no longer open: the code is wrong, not the
/// file.
#[test]
fn a_backup_from_before_opens() {
    let file = include_bytes!("fixtures/backup-1.oxybackup");
    for opens in [PASS, FIXTURE_KEY] {
        let (lab, made) = restored(file, opens);
        assert!(made.unwrap().damaged.is_empty());
        let e = lab.opened();
        all_there(&e);
        assert!(matches!(e.stored_secret_of(TOKEN), SecretMatch::Yes(_)));
    }
}

/// How that file was made: `cargo test -p oxytalon-core --test all
/// write_a_backup -- --ignored --nocapture` prints its recovery key.
#[test]
#[ignore = "writes the fixture of a new format"]
fn write_a_backup() {
    let lab = Lab::new();
    let e = lab.opened();
    with_template(&e, &lab.project());
    let key = e.new_recovery_key(&me(), false).unwrap();
    let (file, done) = backup(&e, Some(PASS)).unwrap();
    println!("{key} {done:?}");
    std::fs::write(std::env::temp_dir().join("new.oxybackup"), file).unwrap();
}
