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
];

/// What the browser is started with.
pub struct Launch<'a> {
    pub profile: &'a Path,
    pub proxy: SocketAddr,
    /// SHA-256 of the SubjectPublicKeyInfo of the project's leaf key.
    pub leaf_spki_sha256: &'a [u8; 32],
    pub url: &'a str,
    /// Extra switches from the user, after OxyTalon's.
    pub extra: &'a [OsString],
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

/// The full argument list, in order: profile, proxy, certificate, quiet
/// switches, the user's switches, then the URL.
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
    args.extend(l.extra.iter().cloned());
    args.push(l.url.into());
    args
}

/// Quote one argument for a Windows command line (the rules of
/// `CommandLineToArgvW`, which Chromium follows).
pub fn quote_windows(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// A PowerShell single-quoted string literal. PowerShell also treats the
/// typographic quotes as single quotes, so those are doubled too.
pub fn quote_powershell(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch_args(extra: &[OsString]) -> Vec<String> {
        let key = [7u8; 32];
        build(&Launch {
            profile: Path::new("/tmp/oxytalon-browser-1-ab0"),
            proxy: "127.0.0.1:41234".parse().unwrap(),
            leaf_spki_sha256: &key,
            url: "https://app.acme.test/",
            extra,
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
    fn reserved_switches_and_bad_urls_are_refused() {
        for bad in [
            "--proxy-server=http://evil:1",
            "--user-data-dir=/home/me/.config/google-chrome",
            "--ignore-certificate-errors",
            "--ignore-certificate-errors-spki-list=AAAA",
            "--no-proxy-server",
            "--proxy-pac-url=http://x/p.pac",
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

    #[test]
    fn windows_quoting() {
        assert_eq!(quote_windows("--no-first-run"), "--no-first-run");
        assert_eq!(quote_windows(""), "\"\"");
        assert_eq!(
            quote_windows(
                r"--user-data-dir=C:\Users\Jo Smith\AppData\Local\Temp\oxytalon-browser-1"
            ),
            r#""--user-data-dir=C:\Users\Jo Smith\AppData\Local\Temp\oxytalon-browser-1""#
        );
        // Backslashes are literal except before a quote or at the end of a quoted arg.
        assert_eq!(quote_windows(r"a b\"), r#""a b\\""#);
        assert_eq!(quote_windows(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_windows(r#"a\"b"#), r#""a\\\"b""#);
    }

    #[test]
    fn powershell_quoting() {
        assert_eq!(quote_powershell("C:\\a b\\c.exe"), "'C:\\a b\\c.exe'");
        assert_eq!(quote_powershell("O'Brien"), "'O''Brien'");
        assert_eq!(
            quote_powershell("O\u{2019}Brien"),
            "'O\u{2019}\u{2019}Brien'"
        );
        assert_eq!(quote_powershell("$(rm x)"), "'$(rm x)'");
    }
}
