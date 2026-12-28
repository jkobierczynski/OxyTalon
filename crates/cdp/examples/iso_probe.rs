// TEMPORARY probe: what a real browser tolerates. Removed before review.
#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::io::AsHandle;
    use std::time::Duration;
    let browser = oxytalon_cdp::discover::find(None).unwrap();
    println!("browser {:?}", browser.path);
    let home = std::path::PathBuf::from(std::env::var_os("USERPROFILE").unwrap());
    std::fs::write(home.join("secret.txt"), "TOPSECRET").unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    for headless in [true, false] {
        for (name, restricted, low, ui) in [
            ("none", false, false, false),
            ("job", false, false, true),
            ("low", false, true, true),
            ("restricted", true, false, true),
            ("all", true, true, true),
            ("all-noui", true, true, false),
        ] {
            println!("=== headless={headless} {name}");
            let c = oxytalon_winsec::Confined::with(oxytalon_winsec::Holds {
                restricted,
                low,
                ui,
            })
            .unwrap();
            let dir = std::env::temp_dir().join(format!("isoprobe-{headless}-{name}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("tmp")).unwrap();
            c.give_directory(&dir).unwrap();
            // cmd first
            let (r, w) = std::io::pipe().unwrap();
            let null = std::fs::File::options()
                .read(true)
                .write(true)
                .open("NUL")
                .unwrap();
            let tmp = dir.join("tmp");
            let env: Vec<(&str, Option<&OsStr>)> = vec![
                ("TEMP", Some(tmp.as_os_str())),
                ("TMP", Some(tmp.as_os_str())),
            ];
            let script = format!(
                "type \"{}\" & echo x> \"{}\\made.txt\" && echo madeok & echo y> \"{}\\evil.txt\" && echo evilok",
                home.join("secret.txt").display(),
                dir.display(),
                home.display()
            );
            let p = c.spawn(
                std::path::Path::new(r"C:\Windows\System32\cmd.exe"),
                |_| vec!["/c".into(), script.into()],
                &env,
                [null.as_handle(), w.as_handle(), w.as_handle()],
                &[],
                oxytalon_winsec::CREATE_NO_WINDOW,
            );
            drop(w);
            println!("cmd {p:?}");
            if p.is_ok() {
                let mut s = Vec::new();
                use std::io::Read;
                let mut r = r;
                r.read_to_end(&mut s).unwrap();
                println!("cmd says: {}", String::from_utf8_lossy(&s));
            }
            let (cr, cw) = std::io::pipe().unwrap();
            let (rr, rw) = std::io::pipe().unwrap();
            let err = std::fs::File::create(std::env::temp_dir().join("err.txt")).unwrap();
            let mut args: Vec<OsString> = vec![
                format!("--user-data-dir={}", dir.display()).into(),
                "--no-first-run".into(),
                "--no-default-browser-check".into(),
                "--remote-debugging-pipe".into(),
                "--enable-logging=stderr".into(),
                "--disable-breakpad".into(),
                "--proxy-server=127.0.0.1:9".into(),
            ];
            if headless {
                args.push("--headless".into());
            }
            args.push("about:blank".into());
            let pid = c.spawn(
                &browser.path,
                |h| {
                    args.push(format!("--remote-debugging-io-pipes={},{}", h[0], h[1]).into());
                    args
                },
                &env,
                [null.as_handle(), null.as_handle(), err.as_handle()],
                &[cr.as_handle(), rw.as_handle()],
                oxytalon_winsec::CREATE_NO_WINDOW,
            );
            drop((cr, rw));
            println!("chrome {pid:?}");
            let (conn, _ev) = oxytalon_cdp::Connection::start(Box::new(rr), Box::new(cw));
            rt.block_on(async {
                let v = conn.call_in(None, "Browser.getVersion", serde_json::json!({}), Duration::from_secs(25)).await;
                println!("version {:?}", v.as_ref().map(|v| v["product"].clone()));
                if v.is_err() { return; }
                for url in ["data:text/html,<body>hello<script>document.body.append(6*7)</script>", "chrome://sandbox", "chrome://gpu",
                    &format!("file:///{}", home.join("secret.txt").display().to_string().replace('\\', "/")),
                    &format!("file:///{}", dir.join("Local State").display().to_string().replace('\\', "/"))] {
                    let t = conn.call_in(None, "Target.createTarget", serde_json::json!({"url": url}), Duration::from_secs(10)).await;
                    let Ok(t) = t else { println!("{url}: {t:?}"); continue };
                    let s = conn.call_in(None, "Target.attachToTarget", serde_json::json!({"targetId": t["targetId"], "flatten": true}), Duration::from_secs(10)).await.unwrap();
                    let s = s["sessionId"].as_str().unwrap().to_string();
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    let r = conn.call_in(Some(&s), "Runtime.evaluate", serde_json::json!({"expression":
                        "(function t(n){let s='';if(n.shadowRoot)s+=t(n.shadowRoot);for(const c of n.childNodes){if(c.nodeType==3)s+=c.data+' ';else if(c.nodeType==1&&!['STYLE','SCRIPT'].includes(c.tagName))s+=t(c)}return s})(document.documentElement).replace(/\\s+/g,' ')"}), Duration::from_secs(10)).await;
                    let text = r.map(|r| r["result"]["value"].as_str().unwrap_or("?").chars().take(1500).collect::<String>());
                    println!("{} -> {text:?}", &url[..url.len().min(60)]);
                }
            });
            conn.shutdown();
            c.kill();
            std::thread::sleep(Duration::from_millis(500));
            let e =
                std::fs::read_to_string(std::env::temp_dir().join("err.txt")).unwrap_or_default();
            println!(
                "stderr: {}",
                e.lines().take(12).collect::<Vec<_>>().join("\n        ")
            );
            println!(
                "made {} evil {}",
                dir.join("made.txt").exists(),
                home.join("evil.txt").exists()
            );
            let _ = std::fs::remove_file(home.join("evil.txt"));
            println!("removed {:?}", std::fs::remove_dir_all(&dir));
        }
    }
}
