//! The browser's command line.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::Path;

use oxytalon_model::Error;

/// Switches that keep the browser quiet, so history holds the tester's
/// traffic and not the browser's own. Each with the reason it is there.
/// Requests that still happen go to the proxy, are refused by scope and
/// are stored without their headers.
pub const QUIET_FLAGS: &[(&str, &str)] = &[
    (
        "--no-first-run",
        "no first-run wizard, import or welcome page",
    ),
    ("--no-default-browser-check", "no default-browser prompt"),
    ("--disable-sync", "no sync sign-in or traffic"),
    (
        "--disable-background-networking",
        "no variations, extension update or other background fetches",
    ),
    (
        "--disable-component-update",
        "no component downloads (CRLSets, Widevine, ...)",
    ),
    (
        "--disable-component-extensions-with-background-pages",
        "no built-in extensions running in the background",
    ),
    (
        "--disable-default-apps",
        "no default apps installed into the profile",
    ),
    (
        "--safebrowsing-disable-auto-update",
        "no Safe Browsing list downloads",
    ),
    (
        "--disable-client-side-phishing-detection",
        "no phishing classifier downloads or pings",
    ),
    (
        "--disable-domain-reliability",
        "no Domain Reliability beacons",
    ),
    ("--metrics-recording-only", "metrics are never uploaded"),
    ("--disable-breakpad", "no crash reports uploaded"),
    ("--no-pings", "no hyperlink auditing (<a ping>) beacons"),
    ("--no-service-autorun", "no background services started"),
    (
        "--disable-search-engine-choice-screen",
        "no search engine choice dialog",
    ),
    (
        "--disable-features=Translate,OptimizationHints,OptimizationGuideModelDownloading,MediaRouter,DialMediaRouteProvider,AutofillServerCommunication,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater,PrivacySandboxSettings4,ChromeWhatsNewUI,NetworkTimeServiceQuerying",
        "no translate, optimization hints, Cast discovery, autofill server, feed, CT list updates, privacy-sandbox or what's-new pages, network time queries",
    ),
    (
        "--password-store=basic",
        "Linux: no access to the user's keyring (GNOME Keyring, KWallet)",
    ),
    (
        "--use-mock-keychain",
        "macOS: no access to the user's Keychain",
    ),
    // Everything must go through the proxy, so scope applies to it.
    (
        "--disable-quic",
        "no HTTP/3 over UDP, which a proxy does not carry",
    ),
    (
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "WebRTC does not send UDP around the proxy",
    ),
];

/// Switches a user may not pass with `--browser-arg`: they would undo the
/// profile, the proxy or the certificate handling this module sets up.
const RESERVED: &[&str] = &[
    "--user-data-dir",
    "--proxy-server",
    "--proxy-bypass-list",
    "--proxy-pac-url",
    "--proxy-auto-detect",
    "--no-proxy-server",
    "--ignore-certificate-errors",
    "--ignore-certificate-errors-spki-list",
    "--winhttp-proxy-resolver",
    "--remote-debugging-pipe",
    "--remote-debugging-io-pipes",
];

/// Switches that make the browser print or save one page and exit. A linked
/// browser starts on an empty page, so they would get that one.
const ONE_SHOT: &[&str] = &["--dump-dom", "--screenshot", "--print-to-pdf"];

/// Chromium marks a browser with a DevTools pipe as automated, so pages see
/// `navigator.webdriver`. A person drives this one: pages must behave as
/// they do for any visitor.
const NOT_AUTOMATED: &str = "--disable-blink-features=AutomationControlled";

/// What the browser is started with.
pub struct Launch<'a> {
    pub profile: &'a Path,
    pub proxy: SocketAddr,
    /// SHA-256 of the SubjectPublicKeyInfo of the project's leaf key.
    pub leaf_spki_sha256: &'a [u8; 32],
    /// The page to open. A linked browser starts on an empty page instead,
    /// and is sent here once the link is up, so this load is seen too.
    pub url: &'a str,
    /// Start with the DevTools pipe ([`crate::Piped`]).
    pub linked: bool,
    /// Extra switches from the user, after OxyTalon's.
    pub extra: &'a [OsString],
}

/// Whether this process runs as root on Linux, where Chromium refuses to
/// start its sandbox (containers): the browser then needs `--no-sandbox`.
pub fn running_as_root() -> bool {
    cfg!(target_os = "linux")
        && std::fs::read_to_string("/proc/self/status").is_ok_and(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                == Some("0")
        })
}

/// Check a URL to open: no leading `-` (it would be read as a switch).
pub fn check_url(url: &str) -> Result<(), Error> {
    if url.is_empty() || url.starts_with('-') || url.chars().any(char::is_control) {
        return Err(Error::invalid(format!("not a URL to open: {url:?}")));
    }
    Ok(())
}

/// Check the user's extra switches.
pub fn check_extra(extra: &[OsString]) -> Result<(), Error> {
    for a in extra {
        let s = a.to_string_lossy();
        if !s.starts_with("--") {
            return Err(Error::invalid(format!(
                "browser argument {s:?}: only --switches are accepted (use --url for the page)"
            )));
        }
        let name = s.split('=').next().unwrap_or("");
        if RESERVED.contains(&name) {
            return Err(Error::invalid(format!(
                "browser argument {name} is set by OxyTalon and cannot be overridden"
            )));
        }
    }
    Ok(())
}

/// Whether the user's switches ask for one page and an exit (see
/// [`ONE_SHOT`]), which a linked browser cannot do.
pub fn is_one_shot(extra: &[OsString]) -> bool {
    extra.iter().any(|a| {
        let s = a.to_string_lossy();
        ONE_SHOT.contains(&s.split('=').next().unwrap_or(""))
    })
}

/// Whether the user's switches start the browser without a window.
pub fn is_headless(extra: &[OsString]) -> bool {
    extra
        .iter()
        .any(|a| a.to_string_lossy().split('=').next() == Some("--headless"))
}

/// The full argument list, in order: profile, proxy, certificate, quiet
/// switches, the link's, the user's switches, then the URL.
pub fn build(l: &Launch<'_>) -> Vec<OsString> {
    let mut user_data_dir = OsString::from("--user-data-dir=");
    user_data_dir.push(l.profile.as_os_str());
    let mut args = vec![
        user_data_dir,
        // `http://` on the proxy's one port: Chromium uses CONNECT for https.
        format!("--proxy-server=http://{}", l.proxy).into(),
        // Chromium sends loopback and link-local destinations directly
        // unless told otherwise; `<-loopback>` removes that exception, and
        // an empty list adds no other: everything goes through the proxy.
        "--proxy-bypass-list=<-loopback>".into(),
        // Accept certificates carrying OxyTalon's leaf key, and only those.
        // Chromium matches this against every certificate the server sends,
        // and the handshake proves the server holds the key, which lives
        // only in the project. Takes effect only with --user-data-dir.
        format!(
            "--ignore-certificate-errors-spki-list={}",
            crate::base64(l.leaf_spki_sha256)
        )
        .into(),
    ];
    args.extend(QUIET_FLAGS.iter().map(|(f, _)| OsString::from(f)));
    if l.linked {
        args.push("--remote-debugging-pipe".into());
        // Of two such switches the browser takes the last: the user's wins.
        args.push(NOT_AUTOMATED.into());
    }
    args.extend(l.extra.iter().cloned());
    args.push(if l.linked { "about:blank" } else { l.url }.into());
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch_args(extra: &[OsString]) -> Vec<String> {
        args_of(extra, false)
    }

    fn args_of(extra: &[OsString], linked: bool) -> Vec<String> {
        let key = [7u8; 32];
        build(&Launch {
            profile: Path::new("/tmp/oxytalon-browser-1-ab0"),
            proxy: "127.0.0.1:41234".parse().unwrap(),
            leaf_spki_sha256: &key,
            url: "https://app.acme.test/",
            extra,
            linked,
        })
        .into_iter()
        .map(|a| a.into_string().unwrap())
        .collect()
    }

    #[test]
    fn profile_proxy_and_certificate() {
        let a = launch_args(&[]);
        assert_eq!(a[0], "--user-data-dir=/tmp/oxytalon-browser-1-ab0");
        assert!(a.contains(&"--proxy-server=http://127.0.0.1:41234".to_string()));
        assert!(a.contains(&"--proxy-bypass-list=<-loopback>".to_string()));
        assert!(a.contains(
            &"--ignore-certificate-errors-spki-list=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
                .to_string()
        ));
        assert_eq!(a.last().unwrap(), "https://app.acme.test/");
        // Never the blanket switch that accepts any certificate.
        assert!(
            !a.iter().any(|s| s == "--ignore-certificate-errors"
                || s.starts_with("--ignore-certificate-errors="))
        );
        for (flag, why) in QUIET_FLAGS {
            assert!(a.contains(&flag.to_string()));
            assert!(!why.is_empty());
        }
        let proxy = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 9));
        let ipv6 = build(&Launch {
            profile: Path::new("p"),
            proxy,
            leaf_spki_sha256: &[0; 32],
            url: "about:blank",
            extra: &[],
            linked: false,
        });
        assert!(ipv6.contains(&OsString::from("--proxy-server=http://[::1]:9")));
    }

    #[test]
    fn extra_switches_go_before_the_url() {
        let a = launch_args(&["--headless=new".into(), "--window-size=800,600".into()]);
        let n = a.len();
        assert_eq!(a[n - 3], "--headless=new");
        assert_eq!(a[n - 2], "--window-size=800,600");
        assert_eq!(a[n - 1], "https://app.acme.test/");
    }

    #[test]
    fn a_linked_browser_gets_a_pipe_and_starts_on_an_empty_page() {
        let a = args_of(&["--window-size=800,600".into()], true);
        assert!(a.contains(&"--remote-debugging-pipe".to_string()));
        assert!(!a.iter().any(|s| s.starts_with("--remote-debugging-port")));
        assert!(a.contains(&NOT_AUTOMATED.to_string()));
        assert_eq!(a.last().unwrap(), "about:blank");
        assert!(a.contains(&"--proxy-server=http://127.0.0.1:41234".to_string()));
        assert!(
            !launch_args(&[])
                .iter()
                .any(|s| s.contains("debugging") || s == NOT_AUTOMATED)
        );
        assert!(is_one_shot(&[
            "--headless=new".into(),
            "--screenshot=/tmp/a.png".into()
        ]));
        assert!(!is_one_shot(&["--headless=new".into()]));
    }

    #[test]
    fn reserved_switches_and_bad_urls_are_refused() {
        for bad in [
            "--proxy-server=http://evil:1",
            "--user-data-dir=/home/me/.config/google-chrome",
            "--ignore-certificate-errors",
            "--ignore-certificate-errors-spki-list=AAAA",
            "--no-proxy-server",
            "--proxy-pac-url=http://x/p.pac",
            "--remote-debugging-pipe",
            "--remote-debugging-io-pipes=3,4",
            "https://not-a-switch/",
        ] {
            assert!(check_extra(&[bad.into()]).is_err(), "{bad} accepted");
        }
        check_extra(&[
            "--headless=new".into(),
            "--auto-open-devtools-for-tabs".into(),
        ])
        .unwrap();
        for bad in ["", "--proxy-server=x", "-x", "http://a/\nb"] {
            assert!(check_url(bad).is_err(), "{bad:?} accepted");
        }
        check_url("https://app.acme.test/?a=-b").unwrap();
        check_url("about:blank").unwrap();
    }
}
