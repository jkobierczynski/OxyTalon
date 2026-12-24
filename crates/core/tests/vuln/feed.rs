//! The vulnerability feed: every way a wrong one could be taken in is
//! tried, and what a good one changes in a project.

use std::io::Write as _;
use std::path::PathBuf;

use flate2::{Compression, write::GzEncoder};
use oxytalon_core::vuln_feed::{AddFeedReq, FeedUpdatesReq};
use oxytalon_core::vuln_publish::{self, SignOptions};
use oxytalon_market::feed::{Certificate, Feed, INDEX_FILE};
use oxytalon_market::{PublicKey, SecretKey};
use serde_json::json;

use super::*;

const HOUR: i64 = 3_600_000;
const NPM: &str = "data/npm.json.gz";

/// A keeper with both keys, and the folder they publish in.
struct Keeper {
    dir: tempfile::TempDir,
    root: SecretKey,
    key: SecretKey,
    certificate: Certificate,
}

impl Keeper {
    fn new() -> Self {
        let (root, key) = (
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap(),
        );
        let now = oxytalon_store::now_ms();
        let certificate = Certificate::issue(&root, key.public(), now, 90).unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("data")).unwrap();
        Keeper {
            dir,
            root,
            key,
            certificate,
        }
    }

    fn put(&self, file: &str, text: &str) {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(text.as_bytes()).unwrap();
        std::fs::write(self.dir.path().join(file), gz.finish().unwrap()).unwrap();
    }

    /// `titles` become advisories for jQuery below 9.
    fn advisories(&self, date: &str, titles: &[&str]) {
        self.package("npm", "pkg:npm/jquery", date, titles);
    }

    fn package(&self, file: &str, package: &str, date: &str, titles: &[&str]) {
        let about = json!({ "name": "Test feed", "date": date }).to_string();
        std::fs::write(self.dir.path().join("feed.json"), about).unwrap();
        let list: Vec<Value> = titles
            .iter()
            .enumerate()
            .map(|(n, t)| {
                json!({
                    "id": format!("CVE-2099-{}", 10_000 + n),
                    "title": t,
                    "affected": [{
                        "package": package,
                        "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "9.0.0" }] }],
                    }],
                })
            })
            .collect();
        let doc = json!({ "format": 1, "date": date, "sources": ["Test"], "advisories": list });
        self.put(&format!("data/{file}.json.gz"), &doc.to_string());
    }

    fn sign(&self) -> vuln_publish::Checked {
        self.try_sign(SignOptions {
            max_drop: 100,
            ..Default::default()
        })
        .unwrap()
    }

    fn try_sign(&self, o: SignOptions) -> Result<vuln_publish::Checked, oxytalon_model::Error> {
        let now = oxytalon_store::now_ms();
        vuln_publish::sign(self.dir.path(), &self.key, self.certificate.clone(), o, now)
    }

    fn index(&self) -> PathBuf {
        self.dir.path().join(INDEX_FILE)
    }

    /// Sign an index changed by hand, as somebody with the feed key could.
    fn forge(&self, change: impl FnOnce(&mut Feed)) {
        let text = std::fs::read_to_string(self.index()).unwrap();
        let mut feed = Feed::open(&text, &self.root.public()).unwrap();
        change(&mut feed);
        std::fs::write(self.index(), feed.sign(&self.key).unwrap()).unwrap();
    }

    fn add(&self, key: Option<PublicKey>) -> AddFeedReq {
        AddFeedReq {
            location: self.dir.path().display().to_string(),
            key: key.map(|k| k.to_string()),
        }
    }
}

/// An engine that keeps its feed in `dir/feed`, not in the user's directory.
fn with_feed_dir(dir: &Path) -> Arc<Engine> {
    let e = engine(&dir.join("project"));
    e.use_vuln_feed_dir(dir.join("feed"));
    e
}

fn audits(e: &Engine, action: &str) -> Vec<Value> {
    let entries = e.audit(500).unwrap();
    entries
        .into_iter()
        .filter(|a| a.action == action)
        .map(|a| serde_json::to_value(a).unwrap())
        .collect()
}

fn using(e: &Engine) -> String {
    let v = e.vuln_feed_json().unwrap();
    v["using"]["name"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_feed_brings_newer_advisories_and_components_are_compared_again() {
    let dir = tempfile::tempdir().unwrap();
    let e = with_feed_dir(dir.path());
    e.record_flow(script("www.acme.test", "/jquery.js", JQUERY))
        .unwrap();
    scanned(&e).await;
    let before = findings(&e, Some(SOURCE_VULN)).remove(0);
    let shipped = using(&e);
    assert!(shipped.starts_with("baseline "), "{shipped}");

    let k = Keeper::new();
    k.advisories("2099-01-01", &["The first of the feed"]);
    k.sign();
    // Without the key nothing is added; the answer shows the key.
    let v = e.add_vuln_feed(&me(), k.add(None)).await.unwrap();
    assert_eq!(v["added"], false);
    assert_eq!(v["key"], k.root.public().to_string());
    assert!(e.vuln_feed_json().unwrap()["feed"].is_null());

    let root = Some(k.root.public());
    let v = e.add_vuln_feed(&me(), k.add(root)).await.unwrap();
    assert_eq!((&v["added"], &v["compared"]), (&json!(true), &json!(1)));
    assert_eq!(v["feed"]["index"]["serial"], 1);
    assert_eq!(v["feed"]["daily"], false, "off until switched on");
    assert_eq!(using(&e), "feed 1 (2099-01-01)");
    let f = e.finding(before.id).unwrap().finding;
    assert!(f.description.contains("The first of the feed"), "{f:?}");
    assert!(
        f.description
            .contains("Vulnerability data: feed 1 (2099-01-01)")
    );
    assert!(!f.description.contains("CVE-2020-11023"));
    assert_eq!((f.severity, f.tier), (Severity::Low, Tier::Likely));
    assert_eq!(
        e.add_vuln_feed(&me(), k.add(root)).await.unwrap_err().code,
        ErrorCode::Conflict
    );

    // Nothing new: nothing is compared.
    let v = e.refresh_vuln_feed(&me()).await.unwrap();
    assert_eq!((&v["updated"], &v["compared"]), (&json!(false), &json!(0)));

    // Later data says nothing about it: refuted once, however often it is
    // said, and back when it is listed again.
    for title in ["Of another library", "Of another library, reworded"] {
        k.package("npm", "pkg:npm/lodash", "2099-01-02", &[title]);
        k.sign();
        let v = e.refresh_vuln_feed(&me()).await.unwrap();
        assert_eq!((&v["updated"], &v["compared"]), (&json!(true), &json!(1)));
        let d = e.finding(before.id).unwrap();
        assert_eq!((d.finding.tier, d.verifications.len()), (Tier::Refuted, 1));
    }
    k.advisories("2099-01-04", &["Listed again"]);
    k.sign();
    e.refresh_vuln_feed(&me()).await.unwrap();
    let f = e.finding(before.id).unwrap().finding;
    assert_eq!((f.severity, f.tier), (Severity::Low, Tier::Likely));
    assert!(f.description.contains("Listed again"));

    // Another start reads it from disk, without the keeper's folder.
    drop(k);
    closed(e).await;
    let e = open(&dir.path().join("project"));
    e.use_vuln_feed_dir(dir.path().join("feed"));
    assert_eq!(using(&e), "feed 4 (2099-01-04)");

    // How many it compares is not certain: the worker that starts with the
    // engine may have compared with the shipped data before the feed's
    // directory was set above. What the finding says is.
    let v = e.remove_vuln_feed(&me()).await.unwrap();
    assert!(v["feed"].is_null());
    assert_eq!(using(&e), shipped);
    let f = e.finding(before.id).unwrap().finding;
    assert!(f.description.contains("CVE-2020-11023"));
    for (action, n) in [
        ("vuln.feed.add", 1),
        ("vuln.feed.refresh", 3),
        ("vuln.feed.remove", 1),
    ] {
        assert_eq!(audits(&e, action).len(), n, "{action}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_feed_is_refused_and_the_held_one_stays() {
    let dir = tempfile::tempdir().unwrap();
    let e = with_feed_dir(dir.path());
    let k = Keeper::new();
    k.advisories("2099-01-01", &["Held"]);
    k.sign();
    let first = std::fs::read(k.index()).unwrap();
    let first_data = std::fs::read(k.dir.path().join(NPM)).unwrap();

    // A key that is not the feed's root key, its feed key included.
    for key in [SecretKey::generate().unwrap().public(), k.key.public()] {
        let r = e.add_vuln_feed(&me(), k.add(Some(key))).await;
        assert_eq!(r.unwrap_err().code, ErrorCode::PermissionDenied);
        assert!(e.vuln_feed_json().unwrap()["feed"].is_null());
    }
    e.add_vuln_feed(&me(), k.add(Some(k.root.public())))
        .await
        .unwrap();
    k.advisories("2099-01-02", &["Held", "And another"]);
    k.sign();
    e.refresh_vuln_feed(&me()).await.unwrap();
    let good = std::fs::read(k.index()).unwrap();
    let good_data = std::fs::read(k.dir.path().join(NPM)).unwrap();

    let refused = async |what: &str, why: &str| {
        let err = e.refresh_vuln_feed(&me()).await.unwrap_err();
        assert!(err.message.contains(why), "{what}: {err:?}");
        let v = e.vuln_feed_json().unwrap();
        assert_eq!(v["using"]["name"], "feed 2 (2099-01-02)", "{what}");
        assert_eq!(v["feed"]["index"]["serial"], 2, "{what}");
        assert!(v["feed"]["error"].as_str().unwrap().contains(why), "{what}");
        std::fs::write(k.index(), &good).unwrap();
        std::fs::write(k.dir.path().join(NPM), &good_data).unwrap();
    };

    std::fs::write(k.index(), &first).unwrap();
    std::fs::write(k.dir.path().join(NPM), &first_data).unwrap();
    refused("an older index", "older").await;

    k.forge(|f| f.index.name = "Other".into());
    refused("another index with the same serial", "another index").await;

    k.advisories("2099-01-03", &["Signed"]);
    k.sign();
    let mut changed = std::fs::read(k.dir.path().join(NPM)).unwrap();
    *changed.last_mut().unwrap() ^= 1;
    std::fs::write(k.dir.path().join(NPM), changed).unwrap();
    refused("a data file that is not the one listed", "not the file").await;

    let text = String::from_utf8(good.clone()).unwrap();
    std::fs::write(k.index(), text.replace("\"serial\": 2", "\"serial\": 3")).unwrap();
    refused("an index changed by hand", "does not match").await;

    // Signed, but the file unpacks to more than the index says.
    k.advisories("2099-01-03", &[&"x".repeat(5000)]);
    let gz = std::fs::read(k.dir.path().join(NPM)).unwrap();
    k.forge(|f| {
        f.index.serial = 3;
        f.index.files[0].sha256 = oxytalon_market::sha256_hex(&gz);
        f.index.files[0].size = gz.len() as u64;
        f.index.files[0].unpacked = 1000;
    });
    refused("a file that unpacks to more", "unpacks to over").await;

    // Properly signed and listed, but not usable: rules whose pattern grows
    // too large, text that is no advisory.
    let rules = json!({
        "format": 1, "libraries": {}, "unpackaged": [], "cdns": [],
        "products": [{ "name": "Slow", "match": [{
            "in": "header:server", "re": "(?:[\\w$]{1,500}){1,500}{v}", "strength": "strong",
        }]}],
    });
    for (name, kind, content) in [
        ("slow.json.gz", "fingerprints", rules.to_string()),
        ("code.json.gz", "advisories", "alert(1)".to_owned()),
    ] {
        let path = format!("data/{name}");
        k.put(&path, &content);
        let gz = std::fs::read(k.dir.path().join(&path)).unwrap();
        k.forge(|f| {
            f.index.serial = 3;
            let mut file = f.index.files[0].clone();
            file.path = path.clone();
            file.kind = kind.into();
            file.sha256 = oxytalon_market::sha256_hex(&gz);
            file.size = gz.len() as u64;
            file.unpacked = content.len() as u64;
            f.index.files.push(file);
        });
        refused(name, name).await;
        std::fs::remove_file(k.dir.path().join(&path)).unwrap();
    }

    k.forge(|f| {
        f.index.serial = 3;
        f.index.expires_ms = f.index.created_ms + 1;
    });
    tokio::time::sleep(Duration::from_millis(5)).await;
    refused("an expired index", "expired").await;

    std::fs::remove_file(k.index()).unwrap();
    refused("no index", INDEX_FILE).await;
    assert!(!audits(&e, "vuln.feed.refresh").is_empty());

    // What the disk holds is checked again when it is read.
    let data = dir.path().join("feed/data");
    for f in std::fs::read_dir(&data).unwrap() {
        std::fs::write(f.unwrap().path(), "changed").unwrap();
    }
    e.use_vuln_feed_dir(dir.path().join("feed"));
    let v = e.vuln_feed_json().unwrap();
    assert!(v["using"]["name"].as_str().unwrap().starts_with("baseline"));
    assert!(v["feed"]["problem"].is_string(), "{v}");
    // A refresh fetches the broken files again.
    let v = e.refresh_vuln_feed(&me()).await.unwrap();
    assert_eq!(v["using"]["name"], "feed 2 (2099-01-02)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_feed_older_than_what_ships_is_not_used() {
    let dir = tempfile::tempdir().unwrap();
    let e = with_feed_dir(dir.path());
    let k = Keeper::new();
    k.advisories("2020-01-01", &["Long known"]);
    k.sign();
    let v = e
        .add_vuln_feed(&me(), k.add(Some(k.root.public())))
        .await
        .unwrap();
    assert!(v["using"]["name"].as_str().unwrap().starts_with("baseline"));
    let problem = v["feed"]["problem"].as_str().unwrap();
    assert!(problem.contains("newer"), "{problem}");
}

/// Neither the worst score nor being exploited raises a finding; what a feed
/// says an advisory needs does, once it was seen, and only to Medium.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_feed_brings_conditions_and_no_severity() {
    let dir = tempfile::tempdir().unwrap();
    let e = with_feed_dir(dir.path());
    let k = Keeper::new();
    k.advisories("2099-01-01", &[]);
    let worst = json!({ "format": 1, "date": "2099-01-01", "sources": ["Test"], "advisories": [{
        "id": "CVE-2099-10000",
        "title": "The worst",
        "scores": [{ "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "source": "nvd" }],
        "exploited": "2099-01-01",
        "affected": [{
            "package": "pkg:npm/jquery",
            "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "9.0.0" }] }],
        }],
    }] });
    k.put(NPM, &worst.to_string());
    k.sign();
    let root = Some(k.root.public());
    e.add_vuln_feed(&me(), k.add(root)).await.unwrap();
    e.record_flow(script("www.acme.test", "/jquery.js", JQUERY))
        .unwrap();
    scanned(&e).await;
    let f = findings(&e, Some(SOURCE_VULN)).remove(0);
    assert!(f.description.contains("CVSS 10.0"), "{f:?}");
    assert!(f.description.contains("exploited"), "{f:?}");
    assert_eq!((f.severity, f.tier), (Severity::Low, Tier::Likely));

    let rules = |pattern: &str| {
        json!({
            "format": 1,
            "facts": [{ "id": "old-shop", "title": "The shop's old theme",
                "any": [{ "header:x-theme": pattern }] }],
            "conditions": [{ "package": "pkg:npm/jquery", "ids": ["CVE-2099-10000"],
                "needs": [{ "what": "The old theme", "seen": ["old-shop"] }] }],
        })
        .to_string()
    };
    // Rules that cannot be read are not signed.
    k.put("data/conditions.json.gz", &rules("("));
    let e2 = k.try_sign(SignOptions::default()).unwrap_err();
    assert!(e2.message.contains("conditions.json.gz"), "{e2:?}");
    k.put("data/conditions.json.gz", &rules("^old$"));
    k.sign();
    e.refresh_vuln_feed(&me()).await.unwrap();
    assert_eq!(e.finding(f.id).unwrap().finding.severity, Severity::Low);

    e.record_flow(flow("www.acme.test", "/", "X-Theme: old\r\n", "hello"))
        .unwrap();
    scanned(&e).await;
    let f = e.finding(f.id).unwrap().finding;
    assert_eq!((f.severity, f.tier), (Severity::Medium, Tier::Likely));

    // A feed without rules leaves those that ship.
    std::fs::remove_file(k.dir.path().join("data/conditions.json.gz")).unwrap();
    k.sign();
    e.refresh_vuln_feed(&me()).await.unwrap();
    assert_eq!(e.finding(f.id).unwrap().finding.severity, Severity::Low);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agents_read_the_status_and_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let e = with_feed_dir(dir.path());
    let k = Keeper::new();
    k.advisories("2099-01-01", &["Of the feed"]);
    k.sign();
    let agent = Origin::Agent("a".into());
    let on = FeedUpdatesReq { daily: true };
    let req = k.add(Some(k.root.public()));
    let denied = ErrorCode::PermissionDenied;
    for req in [req.clone(), k.add(None)] {
        let r = e.add_vuln_feed(&agent, req).await;
        assert_eq!(r.unwrap_err().code, denied);
    }
    e.add_vuln_feed(&me(), req).await.unwrap();
    let before = e.vuln_feed_json().unwrap();
    assert_eq!(e.refresh_vuln_feed(&agent).await.unwrap_err().code, denied);
    assert_eq!(
        e.set_vuln_feed_updates(&agent, &on).unwrap_err().code,
        denied
    );
    assert_eq!(e.remove_vuln_feed(&agent).await.unwrap_err().code, denied);
    assert_eq!(e.vuln_feed_json().unwrap(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daily_update_is_a_persons_choice() {
    let dir = tempfile::tempdir().unwrap();
    let e = with_feed_dir(dir.path());
    let on = |daily| FeedUpdatesReq { daily };
    let r = e.set_vuln_feed_updates(&me(), &on(true));
    assert_eq!(r.unwrap_err().code, ErrorCode::NotFound);
    let k = Keeper::new();
    k.advisories("2099-01-01", &["Of the feed"]);
    k.sign();
    e.add_vuln_feed(&me(), k.add(Some(k.root.public())))
        .await
        .unwrap();
    k.sign();
    let now = oxytalon_store::now_ms();
    e.update_vuln_feed_if_due(now + 48 * HOUR).await.unwrap();
    assert_eq!(using(&e), "feed 1 (2099-01-01)", "off: nothing is read");

    e.set_vuln_feed_updates(&me(), &on(true)).unwrap();
    assert_eq!(audits(&e, "vuln.feed.updates").len(), 1);
    e.update_vuln_feed_if_due(now + 23 * HOUR).await.unwrap();
    assert_eq!(using(&e), "feed 1 (2099-01-01)", "not due yet");
    e.update_vuln_feed_if_due(now + 25 * HOUR).await.unwrap();
    assert_eq!(using(&e), "feed 2 (2099-01-01)");

    // A second project with the same directory takes over what this one does.
    let other = engine(&dir.path().join("other"));
    other.use_vuln_feed_dir(dir.path().join("feed"));
    assert_eq!(using(&other), "feed 2 (2099-01-01)");
    k.sign();
    e.refresh_vuln_feed(&me()).await.unwrap();
    assert_eq!(using(&other), "feed 2 (2099-01-01)");
    other.update_vuln_feed_if_due(now).await.unwrap();
    assert_eq!(using(&other), "feed 3 (2099-01-01)");
    e.remove_vuln_feed(&me()).await.unwrap();
    other.update_vuln_feed_if_due(now).await.unwrap();
    assert!(using(&other).starts_with("baseline"));
}

#[test]
fn a_keeper_signs_only_what_clients_can_read() {
    let k = Keeper::new();
    let now = oxytalon_store::now_ms();
    k.advisories("2099-01-01", &["x"; 40]);
    let c = vuln_publish::check(k.dir.path(), None, None, now).unwrap();
    assert_eq!((c.serial, c.changes.len()), (None, 1));
    let c = k.sign();
    assert_eq!((c.serial, c.changes[0].change), (Some(1), "added"));
    let first = k.dir.path().join("first.index");
    std::fs::copy(k.index(), &first).unwrap();

    // A source that failed is not news.
    k.advisories("2099-01-02", &["x"; 29]);
    let e = k.try_sign(SignOptions::default()).unwrap_err();
    assert!(e.message.contains("40 records"), "{e:?}");
    std::fs::remove_file(k.dir.path().join(NPM)).unwrap();
    assert!(k.try_sign(SignOptions::default()).is_err());
    k.advisories("2099-01-02", &["x"; 32]);
    let c = k.try_sign(SignOptions::default()).unwrap();
    assert_eq!((c.serial, c.changes[0].records), (Some(2), 32));

    let c = vuln_publish::check(k.dir.path(), Some(&first), None, now).unwrap();
    assert_eq!((c.serial, c.key), (Some(2), Some(k.root.public())));
    assert_eq!(c.changes[0].records_before, 40);
    let wrong = Some(k.key.public());
    assert!(vuln_publish::check(k.dir.path(), None, wrong, now).is_err());

    // Not as signed any more.
    k.advisories("2099-01-02", &["z"]);
    assert!(vuln_publish::check(k.dir.path(), None, None, now).is_err());
    // Nothing but data files.
    std::fs::write(k.dir.path().join("data/run.sh"), "id").unwrap();
    let e = k.try_sign(SignOptions::default()).unwrap_err();
    assert!(e.message.contains("run.sh"), "{e:?}");
}
