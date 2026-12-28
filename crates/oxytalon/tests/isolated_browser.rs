//! `oxytalon browser --isolated`: what a browser that a hostile page has
//! taken over finds of the machine, and that nothing starts where it cannot
//! be isolated.
//!
//! The tests skip without bubblewrap, unless `OXYTALON_REQUIRE_ISOLATION` is
//! set, as in CI on Linux.

use std::time::Duration;

use crate::browser::{blocking, oxy, serve_project, tempdir};

const LIMIT: Duration = Duration::from_secs(60);

fn launches(engine: &oxytalon_core::Engine) -> Vec<serde_json::Value> {
    let audit = engine.audit(100).unwrap();
    audit
        .iter()
        .filter(|e| e.action == "browser.launch")
        .map(|e| e.args.clone())
        .collect()
}

/// Whatever is asked for or missing, the answer is a refusal, never a
/// browser without its walls: nothing starts, not even the proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_that_cannot_be_isolated_does_not_start() {
    let dir = tempdir();
    let (p, engine) = serve_project(dir.path()).await;
    // Would say that it ran.
    let ran = dir.path().join("ran");
    let own = dir.path().join("bin");
    std::fs::create_dir_all(&own).unwrap();
    let fake = own.join("browser");
    std::fs::write(&fake, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let fake = fake.display().to_string();
    let mut tries = vec![
        vec!["--browser-arg=--no-sandbox"],
        vec!["--browser-arg=--disable-setuid-sandbox"],
        vec!["--browser-arg=--renderer-cmd-prefix=/bin/sh"],
        vec!["--no-link"],
    ];
    if !cfg!(target_os = "linux") {
        tries.push(vec![]);
        tries.push(vec!["--wait"]);
    }
    for extra in tries {
        let mut args = vec!["browser", "--isolated", "--browser", &fake];
        args.extend(&extra);
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let p = p.clone();
        let (code, v) = blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            oxy(&p, &args, LIMIT)
        })
        .await;
        assert_ne!(code, 0, "{extra:?}: {v}");
        assert_eq!(v["error"]["code"], "invalid_argument", "{extra:?}: {v}");
    }
    assert!(!ran.exists(), "a browser was started");
    assert!(launches(&engine).is_empty());
    assert!(engine.proxy_listen().is_none(), "the proxy was started");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::browser::{alive, browser, https_site, stop, tmp_of, untrusted_leaf, wait_until};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// Whether this machine can isolate a browser at all.
    fn isolates() -> bool {
        let root = Command::new("id").arg("-u").output().unwrap().stdout == b"0\n";
        let why = if root {
            "running as root"
        } else if !Path::new("/usr/bin/bwrap").exists() {
            "bubblewrap is not installed"
        } else {
            return true;
        };
        assert!(
            std::env::var_os("OXYTALON_REQUIRE_ISOLATION").is_none(),
            "OXYTALON_REQUIRE_ISOLATION is set, but {why}"
        );
        eprintln!("SKIPPED: {why}");
        false
    }

    fn profile_in(tmp: &Path) -> Option<PathBuf> {
        std::fs::read_dir(tmp)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.join("report").is_file())
    }

    /// The "browser" here is a program that does what a page could do once
    /// it controls the whole browser, Chromium's own sandbox gone: look for
    /// the person's files, write outside the profile, look at other
    /// programs and their secrets, and connect past the proxy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_browser_taken_over_finds_nothing_but_the_proxy() {
        if !isolates() {
            return;
        }
        let dir = tempdir();
        let (p, engine) = serve_project(dir.path()).await;
        std::fs::write(dir.path().join("secret.txt"), "TOPSECRET").unwrap();
        // A service of this machine, such as a database, and one on a Unix
        // socket without a file.
        let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        service.set_nonblocking(true).unwrap();
        let port = service.local_addr().unwrap().port();
        let own = dir.path().join("bin");
        std::fs::create_dir_all(&own).unwrap();
        let hostile = own.join("browser");
        let script = format!(
            r#"#!/bin/bash
try() {{ local name=$1; shift; if "$@" >/dev/null 2>&1; then echo "$name=yes"; else echo "$name=no"; fi; }}
tcp() {{ (exec 3<>"/dev/tcp/127.0.0.1/$1"); }}
page() {{ exec 3<>/dev/tcp/127.0.0.1/18080; printf 'GET http://oxytalon/ HTTP/1.1\r\nHost: oxytalon\r\nConnection: close\r\n\r\n' >&3; grep -q OxyTalon <&3; }}
{{
try reads_secret cat '{dir}/secret.txt'
try sees_project ls '{project}'
try sees_passwd cat /etc/passwd
try sees_users ls /root /home/tester /home/runner
# Works, in memory: the test looks whether it is there outside.
touch '{dir}/written'
try writes_browser touch '{own}/written'
try writes_usr touch /usr/written
try writes_helper sh -c 'echo x >> /run/browser/oxytalon'
try writes_profile touch /profile/written
try service tcp {port}
try proxy page
echo "secret_env=${{OXYTALON_TEST_SECRET:-none}}"
echo "others=$(cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\0' ' ' | grep -c -- '--no-star[t]')"
echo "links=$(ls /sys/class/net 2>/dev/null | wc -l) $(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')"
}} > /profile/report.tmp
mv /profile/report.tmp /profile/report
while [ ! -e /profile/done ]; do sleep 0.1; done
"#,
            dir = dir.path().display(),
            own = own.display(),
            project = p.display(),
        );
        std::fs::write(&hostile, script).unwrap();
        std::fs::set_permissions(&hostile, std::fs::Permissions::from_mode(0o755)).unwrap();

        let (hostile, project) = (hostile.display().to_string(), p.clone());
        let run = tokio::task::spawn_blocking(move || {
            oxy(
                &project,
                &[
                    "browser",
                    "--isolated",
                    "--wait",
                    "--no-link",
                    "--browser-arg=--headless=new",
                    "--browser",
                    &hostile,
                ],
                LIMIT,
            )
        });
        let tmp = tmp_of(&p);
        wait_until("no report", LIMIT, || {
            profile_in(&tmp).is_some() || run.is_finished()
        })
        .await;
        let Some(profile) = profile_in(&tmp) else {
            panic!("{:?}", run.await.unwrap());
        };
        let report = std::fs::read_to_string(profile.join("report")).unwrap();
        std::fs::write(profile.join("done"), "").unwrap();
        let (code, v) = run.await.unwrap();
        assert_eq!(code, 0, "{v}");
        let found: Vec<&str> = report.lines().collect();
        assert_eq!(
            found[..11],
            [
                "reads_secret=no",
                "sees_project=no",
                "sees_passwd=no",
                "sees_users=no",
                "writes_browser=no",
                "writes_usr=no",
                "writes_helper=no",
                "writes_profile=yes",
                "service=no",
                "proxy=yes",
                "secret_env=none",
            ],
            "{report}"
        );
        assert_eq!(found[11], "others=0", "{report}");
        assert_eq!(found[12].split_once(' ').unwrap().1.trim(), "lo");
        assert!(service.accept().is_err(), "something reached the service");
        assert!(!dir.path().join("written").exists());

        assert_eq!(v["data"]["launched"]["isolation"], "bubblewrap");
        assert_eq!(v["data"]["exited"]["profile_removed"], true, "{v}");
        assert!(!profile.exists());
        assert_eq!(launches(&engine)[0]["isolation"], "bubblewrap");
    }

    /// A real browser works in there: it starts with its own sandbox on,
    /// loads a page over https through the proxy, trusts its certificate,
    /// stays, cannot open a file, and is gone with the process that holds it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_isolated_browser_browses_and_ends_with_its_holder() {
        if !isolates() || browser().is_none() {
            return;
        }
        let dir = tempdir();
        let (p, engine) = serve_project(dir.path()).await;
        std::fs::write(dir.path().join("s.html"), "<title>TOPSECRET</title>").unwrap();
        let site = https_site(untrusted_leaf(&dir.path().join("ca2")), |target| {
            (target == "/start").then(|| ("text/html", "<title>Reached</title>hello".into()))
        })
        .await;
        let open = async |url: String| {
            let p = p.clone();
            let (code, v) = blocking(move || {
                let url = format!("--url={url}");
                let args = [
                    "browser",
                    "--isolated",
                    "--browser-arg=--headless=new",
                    &url,
                ];
                oxy(&p, &args, LIMIT)
            })
            .await;
            assert_eq!(code, 0, "{v}");
            v["data"]["launched"].clone()
        };
        let titles = async || {
            let p = p.clone();
            let (code, v) = blocking(move || oxy(&p, &["dom", "page-state"], LIMIT)).await;
            assert_eq!(code, 0, "{v}");
            let tabs = v["data"]["tabs"].as_array().unwrap().clone();
            tabs.iter()
                .map(|t| t["title"].as_str().unwrap_or_default().to_string())
                .collect::<Vec<_>>()
        };

        let first = open(format!("https://127.0.0.1:{}/start", site.port)).await;
        assert_eq!(first["isolation"], "bubblewrap");
        assert_eq!(first["linked"], true);
        site.wait_for("/start").await;
        wait_until("not recorded", LIMIT, || {
            let found = engine.query_flows("path:/start", 10, None, false);
            !found.unwrap().flows.is_empty()
        })
        .await;

        let second = open(format!("file://{}/s.html", dir.path().display())).await;
        // Longer than the runtime keeps an idle thread, with which Linux
        // would end what that thread had started.
        tokio::time::sleep(Duration::from_secs(12)).await;
        let titles = titles().await;
        assert!(titles.contains(&"Reached".to_string()), "{titles:?}");
        assert!(
            !titles.iter().any(|t| t.contains("TOPSECRET")),
            "{titles:?}"
        );

        for l in [first, second] {
            let pid = l["pid"].as_u64().unwrap() as u32;
            let profile = PathBuf::from(l["profile_dir"].as_str().unwrap());
            let out = Command::new("ps")
                .args(["-o", "ppid=", "-p", &pid.to_string()])
                .output()
                .unwrap();
            let holder: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
            stop(holder);
            wait_until("the browser outlived its holder", LIMIT, || !alive(pid)).await;
            // Its profile goes with the next launch.
            let _ = std::fs::remove_dir_all(profile);
        }
    }
}
