//! Rendering a response body as a webpage: a headless run of the same
//! Chromium-family browser the managed browser uses, writing a PNG of the
//! page that the desktop app shows in its Render tab.
//!
//! **Nothing leaves by default.** The page is written to a file in a fresh
//! profile directory and opened from there, with:
//!
//! - a `Content-Security-Policy` `<meta>` placed first in its `<head>`:
//!   `script-src 'none'` unless scripts were asked for, and, offline,
//!   `default-src 'none'` with inline styles and `data:` images and fonts
//!   only, so the page cannot load anything (not even other local files);
//! - offline, a proxy whose name cannot resolve (`--proxy-server` to an
//!   `.invalid` host, `--host-resolver-rules=MAP * ~NOTFOUND`, no loopback
//!   bypass), so a load the policy let through still goes nowhere.
//!
//! With [`Network::Proxy`] the page's images, styles and fonts load through
//! the project's proxy, exactly as the managed browser's traffic does: the
//! scope is checked by the daemon, refused hosts get nothing, the loads are
//! recorded as proxy flows, and only certificates with the project's leaf
//! key are accepted.
//!
//! The profile (page, screenshot and all) is removed after each run. Like
//! the managed browser's, it carries the marker file, so one left behind by
//! a crash is removed by a later sweep.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use oxytalon_model::Error;

use crate::profile::{self, Profile};

/// Where the page's own requests go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Nowhere: the page is drawn from its own bytes.
    Offline,
    /// Through the project's proxy at `addr`, trusting only the project's
    /// leaf key.
    Proxy {
        addr: SocketAddr,
        leaf_spki_sha256: [u8; 32],
    },
}

/// What to render and how.
#[derive(Debug, Clone)]
pub struct Options {
    /// The browser executable.
    pub browser: PathBuf,
    /// Viewport width in CSS pixels.
    pub width: u32,
    /// Viewport (and screenshot) height in CSS pixels: the page is drawn
    /// down to this, and the uniform rows under its end can be cut with
    /// [`content_rows`].
    pub height: u32,
    /// Device pixels per CSS pixel (the screen's scale, so text is sharp).
    pub scale: f32,
    /// Let the page's scripts run (still without network when offline).
    pub scripts: bool,
    pub network: Network,
    /// How long the browser may take before it is stopped.
    pub timeout: Duration,
}

/// The body to render.
#[derive(Debug, Clone, Copy)]
pub struct Page<'a> {
    pub body: &'a [u8],
    /// The response's URL: relative links and resources resolve against it.
    pub base_url: Option<&'a str>,
    /// The charset from the response's `Content-Type`, which a page opened
    /// from a file would otherwise lose.
    pub charset: Option<&'a str>,
    /// An XHTML document (`application/xhtml+xml`), opened as such.
    pub xhtml: bool,
}

/// A rendered page as PNG bytes.
pub type Png = Vec<u8>;

/// The policy put first in the page.
pub fn csp(scripts: bool, network: Network) -> String {
    let script_src = if scripts {
        "script-src 'unsafe-inline' 'unsafe-eval'"
    } else {
        "script-src 'none'"
    };
    match network {
        Network::Offline => format!(
            "default-src 'none'; {script_src}; style-src 'unsafe-inline'; \
             img-src data:; font-src data:; media-src data:; form-action 'none'"
        ),
        Network::Proxy { .. } if !scripts => format!("{script_src}; object-src 'none'"),
        Network::Proxy { .. } => "object-src 'none'".into(),
    }
}

/// The page as written to the file: `<meta charset>` (when the response
/// named one), the policy and `<base href>` inserted right after the
/// opening `<head>` tag (or `<html>`, or the doctype, or at the start).
/// Every other byte is the body's.
pub fn prepare(page: &Page<'_>, scripts: bool, network: Network) -> Vec<u8> {
    let mut inject = String::new();
    if let Some(c) = page.charset.filter(|c| is_token(c)) {
        inject.push_str(&format!("<meta charset=\"{c}\">"));
    }
    inject.push_str(&format!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{}\">",
        csp(scripts, network)
    ));
    if let Some(b) = page.base_url {
        inject.push_str(&format!("<base href=\"{}\">", attr_escape(b)));
    }
    if page.xhtml {
        // XHTML is XML: void elements must be closed.
        inject = inject.replace("\">", "\"/>");
    }
    let at = insert_at(page.body);
    let mut out = Vec::with_capacity(page.body.len() + inject.len());
    out.extend_from_slice(&page.body[..at]);
    out.extend_from_slice(inject.as_bytes());
    out.extend_from_slice(&page.body[at..]);
    out
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

fn attr_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Where the injected tags go: after the first `<head>` tag, else after
/// `<html>`, else after a leading doctype (and any `<?xml ...?>`), else 0.
/// Only the first 64 KiB are looked at.
fn insert_at(body: &[u8]) -> usize {
    let window = &body[..body.len().min(64 * 1024)];
    let lower = window.to_ascii_lowercase();
    for tag in [&b"<head"[..], &b"<html"[..]] {
        let mut from = 0;
        while let Some(i) = find(&lower[from..], tag) {
            let start = from + i;
            let after = start + tag.len();
            match lower.get(after) {
                Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r') | Some(b'/') => {
                    if let Some(end) = find(&lower[after..], b">") {
                        return after + end + 1;
                    }
                    return 0;
                }
                // `<header>`, `<html5...>`: not it.
                _ => from = after,
            }
        }
    }
    let mut at = 0;
    loop {
        let rest = &lower[at..];
        let skip = rest
            .iter()
            .take_while(|b| b.is_ascii_whitespace() || **b == 0xef || **b == 0xbb || **b == 0xbf)
            .count();
        let rest = &rest[skip..];
        if rest.starts_with(b"<!doctype") || rest.starts_with(b"<?xml") {
            match find(rest, b">") {
                Some(end) => at += skip + end + 1,
                None => return at,
            }
        } else {
            return at;
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A `file://` URL for a local path.
pub fn file_url(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    let mut out = String::from("file://");
    if !s.starts_with('/') {
        // `C:/...` on Windows.
        out.push('/');
    }
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~:".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The browser's command line for one screenshot.
pub fn args(profile: &Path, page: &Path, out: &Path, opts: &Options) -> Vec<OsString> {
    let mut user_data_dir = OsString::from("--user-data-dir=");
    user_data_dir.push(profile.as_os_str());
    let mut screenshot = OsString::from("--screenshot=");
    screenshot.push(out.as_os_str());
    let mut a: Vec<OsString> = vec![
        "--headless".into(),
        user_data_dir,
        screenshot,
        format!("--window-size={},{}", opts.width.max(1), opts.height.max(1)).into(),
        format!("--force-device-scale-factor={}", opts.scale.clamp(0.5, 4.0)).into(),
        "--hide-scrollbars".into(),
        "--mute-audio".into(),
        // Stop loading after this long and take the picture anyway.
        format!(
            "--timeout={}",
            opts.timeout
                .saturating_sub(Duration::from_secs(2))
                .as_millis()
                .max(1000)
        )
        .into(),
    ];
    match opts.network {
        Network::Offline => {
            // Everything (loopback too) goes to a proxy that cannot be
            // resolved, and nothing resolves: no request reaches anything.
            a.push("--proxy-server=http://oxytalon-offline.invalid:9".into());
            a.push("--proxy-bypass-list=<-loopback>".into());
            a.push("--host-resolver-rules=MAP * ~NOTFOUND".into());
        }
        Network::Proxy {
            addr,
            leaf_spki_sha256,
        } => {
            a.push(format!("--proxy-server=http://{addr}").into());
            a.push("--proxy-bypass-list=<-loopback>".into());
            a.push(
                format!(
                    "--ignore-certificate-errors-spki-list={}",
                    crate::base64(&leaf_spki_sha256)
                )
                .into(),
            );
        }
    }
    a.extend(
        crate::args::QUIET_FLAGS
            .iter()
            .map(|(f, _)| OsString::from(f)),
    );
    if running_as_root() {
        // Chromium refuses to start its sandbox as root (containers).
        a.push("--no-sandbox".into());
    }
    a.push(file_url(page).into());
    a
}

fn running_as_root() -> bool {
    cfg!(target_os = "linux")
        && std::fs::read_to_string("/proc/self/status").is_ok_and(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                == Some("0")
        })
}

/// Render `page` and return the screenshot. Blocking: run it off the UI
/// thread. The profile is removed before this returns.
pub fn render(page: &Page<'_>, opts: &Options) -> Result<Png, Error> {
    let root = profile::root_for(&opts.browser);
    let profile = Profile::create(&root).map_err(|e| {
        Error::internal(format!(
            "cannot create a profile in {}: {e}",
            root.display()
        ))
    })?;
    let result = render_in(&profile, page, opts);
    let _ = profile.remove();
    result
}

fn render_in(profile: &Profile, page: &Page<'_>, opts: &Options) -> Result<Png, Error> {
    let file = profile.dir().join(if page.xhtml {
        "page.xhtml"
    } else {
        "page.html"
    });
    let out = profile.dir().join("render.png");
    std::fs::write(&file, prepare(page, opts.scripts, opts.network))
        .map_err(|e| Error::internal(format!("cannot write {}: {e}", file.display())))?;
    let argv = args(profile.dir(), &file, &out, opts);
    // A short-lived child that is always waited for (or killed), so std's
    // spawn is enough here; see `crate::spawn` for long-lived ones.
    let mut child = Command::new(&opts.browser)
        .args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::internal(format!("cannot start {}: {e}", opts.browser.display())))?;
    let deadline = Instant::now() + opts.timeout + Duration::from_secs(3);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(Error::internal(format!("waiting for the browser: {e}"))),
        }
    };
    match std::fs::read(&out) {
        Ok(png) if !png.is_empty() => Ok(png),
        _ => Err(Error::internal(match status {
            None => format!(
                "the browser did not finish within {} s",
                opts.timeout.as_secs() + 3
            ),
            Some(s) => format!(
                "{} wrote no picture of the page (exit status {s})",
                opts.browser.display()
            ),
        })),
    }
}

/// How many rows of an RGBA picture (`width` pixels wide) to keep: up to
/// the last row that differs from the bottom row, plus a small margin, and
/// at least `min_rows`. The browser draws the page in a tall viewport; the
/// rows under the page's end are all its background.
pub fn content_rows(rgba: &[u8], width: usize, min_rows: usize) -> usize {
    let stride = width * 4;
    if stride == 0 {
        return 0;
    }
    let rows = rgba.len() / stride;
    if rows == 0 {
        return 0;
    }
    let bottom = &rgba[(rows - 1) * stride..rows * stride];
    let last = (0..rows)
        .rev()
        .find(|&r| &rgba[r * stride..(r + 1) * stride] != bottom)
        .map_or(0, |r| r + 1);
    (last + 16).max(min_rows).min(rows)
}

/// Whether a response is drawn as a page: an HTML or XHTML content type, or
/// none with a body that starts like HTML.
pub fn renders_as_page(content_type: Option<&str>, body: &[u8]) -> bool {
    match content_type.map(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    }) {
        Some(t) if !t.is_empty() => t == "text/html" || t == "application/xhtml+xml",
        _ => {
            let start = &body[..body.len().min(512)];
            let lower = String::from_utf8_lossy(start).to_ascii_lowercase();
            let t = lower.trim_start_matches('\u{feff}').trim_start();
            t.starts_with("<!doctype html") || t.starts_with("<html") || t.starts_with("<head")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(body: &[u8]) -> Page<'_> {
        Page {
            body,
            base_url: Some("https://app.test/a/b?x=1&y=\"2\""),
            charset: None,
            xhtml: false,
        }
    }

    fn s(b: Vec<u8>) -> String {
        String::from_utf8(b).unwrap()
    }

    #[test]
    fn the_policy_goes_right_after_the_head_tag() {
        let out = s(prepare(
            &page(b"<!DOCTYPE html><html lang=en><head data-x=1><title>t</title></head></html>"),
            false,
            Network::Offline,
        ));
        assert!(
            out.starts_with(
                "<!DOCTYPE html><html lang=en><head data-x=1><meta http-equiv=\"Content-Security-Policy\""
            ),
            "{out}"
        );
        assert!(
            out.contains("default-src 'none'; script-src 'none';"),
            "{out}"
        );
        assert!(
            out.contains("<base href=\"https://app.test/a/b?x=1&amp;y=&quot;2&quot;\">"),
            "{out}"
        );
        assert!(out.ends_with("<title>t</title></head></html>"));
    }

    #[test]
    fn without_a_head_after_html_or_the_doctype_or_first() {
        let o = s(prepare(
            &page(b"<header>x</header>"),
            false,
            Network::Offline,
        ));
        assert!(o.starts_with("<meta http-equiv"), "{o}");
        let o = s(prepare(&page(b"<HTML><body>x"), false, Network::Offline));
        assert!(o.starts_with("<HTML><meta http-equiv"), "{o}");
        let o = s(prepare(
            &page(b"\n<!doctype html>\n<p>x"),
            false,
            Network::Offline,
        ));
        assert!(o.starts_with("\n<!doctype html><meta http-equiv"), "{o}");
        let o = s(prepare(&page(b"<p>x"), false, Network::Offline));
        assert!(
            o.starts_with("<meta http-equiv") && o.ends_with("<p>x"),
            "{o}"
        );
    }

    #[test]
    fn every_byte_of_the_body_is_kept() {
        let body = b"<html><head>\xff\xfe\x00 caf\xc3\xa9</head></html>";
        let out = prepare(&page(body), true, Network::Offline);
        let at = b"<html><head>".len();
        let tail = &out[out.len() - (body.len() - at)..];
        assert_eq!(tail, &body[at..]);
        assert_eq!(&out[..at], &body[..at]);
    }

    #[test]
    fn charset_is_added_only_when_named_and_sane() {
        let mut p = page(b"<head></head>");
        p.charset = Some("iso-8859-1");
        assert!(
            s(prepare(&p, false, Network::Offline))
                .starts_with("<head><meta charset=\"iso-8859-1\">")
        );
        p.charset = Some("x\"><script>");
        assert!(!s(prepare(&p, false, Network::Offline)).contains("charset"));
    }

    #[test]
    fn policies() {
        let proxy = Network::Proxy {
            addr: "127.0.0.1:8080".parse().unwrap(),
            leaf_spki_sha256: [1; 32],
        };
        assert!(csp(false, Network::Offline).starts_with("default-src 'none'; script-src 'none';"));
        assert!(csp(true, Network::Offline).contains("script-src 'unsafe-inline'"));
        assert!(csp(true, Network::Offline).starts_with("default-src 'none'"));
        assert_eq!(csp(false, proxy), "script-src 'none'; object-src 'none'");
        assert_eq!(csp(true, proxy), "object-src 'none'");
    }

    #[test]
    fn xhtml_tags_are_closed() {
        let mut p = page(b"<?xml version=\"1.0\"?><html xmlns=\"http://www.w3.org/1999/xhtml\"><head></head></html>");
        p.xhtml = true;
        let o = s(prepare(&p, false, Network::Offline));
        assert!(o.contains("<head><meta http-equiv=\"Content-Security-Policy\" content=\""));
        assert!(
            o.contains("'none'\"/><base href=") && o.ends_with("\"/></head></html>"),
            "{o}"
        );
    }

    fn opts(network: Network) -> Options {
        Options {
            browser: "chrome".into(),
            width: 800,
            height: 4000,
            scale: 2.0,
            scripts: false,
            network,
            timeout: Duration::from_secs(10),
        }
    }

    fn argv(o: &Options) -> Vec<String> {
        args(
            Path::new("/tmp/p"),
            Path::new("/tmp/p/page.html"),
            Path::new("/tmp/p/render.png"),
            o,
        )
        .into_iter()
        .map(|a| a.into_string().unwrap())
        .collect()
    }

    #[test]
    fn offline_nothing_can_be_reached() {
        let a = argv(&opts(Network::Offline));
        assert!(a.contains(&"--headless".into()));
        assert!(a.contains(&"--window-size=800,4000".into()));
        assert!(a.contains(&"--force-device-scale-factor=2".into()));
        assert!(a.contains(&"--proxy-server=http://oxytalon-offline.invalid:9".into()));
        assert!(a.contains(&"--proxy-bypass-list=<-loopback>".into()));
        assert!(a.contains(&"--host-resolver-rules=MAP * ~NOTFOUND".into()));
        assert!(
            !a.iter()
                .any(|s| s.starts_with("--ignore-certificate-errors"))
        );
        assert_eq!(a.last().unwrap(), "file:///tmp/p/page.html");
    }

    #[test]
    fn through_the_proxy_with_the_leaf_key_only() {
        let a = argv(&opts(Network::Proxy {
            addr: "127.0.0.1:41234".parse().unwrap(),
            leaf_spki_sha256: [7; 32],
        }));
        assert!(a.contains(&"--proxy-server=http://127.0.0.1:41234".into()));
        assert!(a.contains(&"--proxy-bypass-list=<-loopback>".into()));
        assert!(a.contains(
            &"--ignore-certificate-errors-spki-list=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
                .into()
        ));
        assert!(!a.iter().any(|s| s == "--ignore-certificate-errors"));
        assert!(!a.iter().any(|s| s.starts_with("--host-resolver-rules")));
    }

    #[test]
    fn file_urls() {
        assert_eq!(
            file_url(Path::new("/tmp/a b/page.html")),
            "file:///tmp/a%20b/page.html"
        );
        assert_eq!(
            file_url(Path::new(r"C:\Users\x\AppData\Local\Temp\p\page.html")),
            "file:///C:/Users/x/AppData/Local/Temp/p/page.html"
        );
    }

    #[test]
    fn rows_under_the_page_are_cut() {
        let w = 3;
        let mut rgba = vec![255u8; w * 4 * 100];
        // Content on row 10.
        rgba[10 * w * 4] = 0;
        assert_eq!(content_rows(&rgba, w, 5), 27);
        assert_eq!(content_rows(&rgba, w, 50), 50);
        // Content to the end: everything kept.
        rgba[99 * w * 4 + 4] = 0;
        assert_eq!(content_rows(&rgba, w, 5), 100);
        assert_eq!(content_rows(&[], w, 5), 0);
    }

    #[test]
    fn what_renders_as_a_page() {
        assert!(renders_as_page(Some("text/html; charset=utf-8"), b""));
        assert!(renders_as_page(Some("application/xhtml+xml"), b""));
        assert!(!renders_as_page(Some("application/json"), b"<html>"));
        assert!(renders_as_page(None, b"\xef\xbb\xbf  <!DOCTYPE html><p>"));
        assert!(!renders_as_page(None, b"{\"a\":1}"));
    }

    /// A real browser draws a page, offline, with scripts off.
    #[test]
    fn a_real_browser_draws_the_page() {
        let Ok(b) = crate::find(None) else {
            if std::env::var_os("OXYTALON_REQUIRE_BROWSER").is_some() {
                panic!("no browser found");
            }
            eprintln!("skipped: no browser");
            return;
        };
        let body = b"<html><head><style>body{margin:0;background:#fff}div{height:300px;background:#f00}</style></head>\
            <body><div></div><script>document.body.style.background='#00f'</script>\
            <img src=\"https://example.invalid/x.png\"></body></html>";
        let mut o = opts(Network::Offline);
        o.browser = b.path;
        o.width = 200;
        o.height = 1000;
        o.scale = 1.0;
        let png = render(
            &Page {
                body,
                base_url: Some("https://example.invalid/"),
                charset: Some("utf-8"),
                xhtml: false,
            },
            &o,
        )
        .unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        // Width and height from the IHDR chunk.
        let w = u32::from_be_bytes(png[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(png[20..24].try_into().unwrap());
        assert_eq!((w, h), (200, 1000));
    }
}
