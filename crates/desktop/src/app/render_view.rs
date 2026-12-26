//! The Render tab of a response: the page as a browser draws it.
//!
//! A headless run of the Chromium-family browser the managed browser uses
//! (`oxytalon_browser::snapshot`) draws the body at the pane's width and
//! the pane shows the picture, scrolling down the page. By default nothing
//! leaves this machine: scripts are off and every load is blocked (inline
//! styles and `data:` images only). **Scripts** lets the page's inline
//! scripts run; **Load resources** loads images, styles and fonts through
//! the project's proxy, so scope applies and the loads show in History.
//! Without a browser, or for bodies that are not HTML, the old text view
//! is shown.

use std::path::Path;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use egui::{RichText, TextureHandle};
use oxytalon_api::pb;
use oxytalon_browser::snapshot;

use super::{AMBER, render_html};
use crate::client::{Backend, RenderJob, Rendered};

/// The tallest picture asked for, in device pixels (a texture limit).
const MAX_DEVICE_HEIGHT: f32 = 8192.0;
/// At most this many device pixels per picture (memory).
const MAX_DEVICE_PIXELS: f32 = 24_000_000.0;
/// The tallest viewport asked for, in CSS pixels.
const MAX_CSS_HEIGHT: f32 = 6000.0;
/// A new width is rendered once it has held this long (window resizing).
const SETTLE: Duration = Duration::from_millis(300);
/// How long the browser may take.
const TIMEOUT: Duration = Duration::from_secs(15);

/// What the client gives the Render tab.
pub(super) struct RenderEnv<'a> {
    pub backend: &'a Backend,
    /// The browser to use (`None`: none found).
    pub browser: Option<&'a Path>,
    pub daemon_is_local: bool,
    /// Let the page's scripts run.
    pub scripts: &'a mut bool,
    /// Load resources through the project's proxy.
    pub resources: &'a mut bool,
    /// Offer the gRPC tab (the `api` module is on).
    pub grpc: bool,
    /// The view showing the flow, for the message panes (`history`,
    /// `sitemap`, `fuzzer`).
    pub location: &'static str,
    /// Changes when the message panes are saved: run them again.
    pub panes_gen: u64,
    /// Beside what sent a request.
    pub offers: super::sent_by::Offers,
}

impl RenderEnv<'_> {
    /// The same environment for one more call.
    pub fn reborrow(&mut self) -> RenderEnv<'_> {
        RenderEnv {
            backend: self.backend,
            browser: self.browser,
            daemon_is_local: self.daemon_is_local,
            scripts: self.scripts,
            resources: self.resources,
            grpc: self.grpc,
            location: self.location,
            panes_gen: self.panes_gen,
            offers: self.offers,
        }
    }
}

/// What a picture was made from.
#[derive(Debug, Clone, PartialEq)]
struct Key {
    flow: i64,
    original: bool,
    offset: u64,
    scripts: bool,
    resources: bool,
    /// Width in points and pixels per point (zoom included), rounded.
    width: u32,
    scale_milli: u32,
    generation: u32,
}

/// The Render tab's state, one per response pane.
#[derive(Default)]
pub(super) struct RenderView {
    /// Show the old text view instead of the page.
    pub text: bool,
    shown: Option<(Key, TextureHandle, egui::Vec2, bool)>,
    pending: Option<(Key, Receiver<Result<Rendered, String>>)>,
    error: Option<(Key, String)>,
    /// A width seen and since when (for resizing).
    seen_width: Option<(u32, Instant)>,
    /// Bumped by the reload button.
    generation: u32,
}

/// The value of header `name` in a stored head (HTTP/1.x or the rendered
/// HTTP/2 form).
pub(super) fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(head).ok()?;
    text.lines().skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// The `charset` parameter of a `Content-Type` value.
pub(super) fn charset(content_type: &str) -> Option<&str> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| v.trim().trim_matches('"'))
    })
}

/// The URL a response came from, for relative links and resources.
pub(super) fn base_url(f: &pb::Flow) -> String {
    if f.target.starts_with("http://") || f.target.starts_with("https://") {
        return f.target.clone();
    }
    let host = if f.host.contains(':') && !f.host.starts_with('[') {
        format!("[{}]", f.host)
    } else {
        f.host.clone()
    };
    let default = matches!((f.scheme.as_str(), f.port), ("http", 80) | ("https", 443));
    let port = if default {
        String::new()
    } else {
        format!(":{}", f.port)
    };
    let path = if f.target.starts_with('/') {
        f.target.as_str()
    } else {
        "/"
    };
    format!("{}://{host}{port}{path}", f.scheme)
}

impl RenderView {
    /// Draw the tab for response `m` of flow `f`.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        f: &pb::Flow,
        m: &pb::FlowMessage,
        original: bool,
        offset: u64,
        env: RenderEnv<'_>,
    ) {
        let head = m.head.as_ref().map(|p| p.data.as_slice()).unwrap_or(&[]);
        let body = m.body.as_ref().map(|p| p.data.as_slice()).unwrap_or(&[]);
        let content_type = header(head, "content-type");
        let page = snapshot::renders_as_page(content_type, body);

        let mut reload = false;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.text, false, "Page")
                .on_hover_text("The page as a browser draws it");
            ui.selectable_value(&mut self.text, true, "Text")
                .on_hover_text("The HTML body as readable text (no scripts, nothing loaded)");
            if self.text {
                return;
            }
            ui.separator();
            ui.checkbox(env.scripts, "Scripts").on_hover_text(
                "Let the page's inline scripts run while it is drawn (still without network unless resources load)",
            );
            ui.checkbox(env.resources, "Load resources").on_hover_text(
                "Load the page's images, styles, fonts (and, with Scripts, script files) through \
                 this project's proxy: scope is checked and the loads are recorded in History. \
                 Off: nothing leaves this machine.",
            );
            if ui
                .small_button("↻")
                .on_hover_text("Draw the page again")
                .clicked()
            {
                reload = true;
            }
            if self.pending.is_some() {
                ui.spinner();
                ui.label(RichText::new("drawing…").weak());
            }
        });
        if reload {
            self.generation = self.generation.wrapping_add(1);
        }
        if self.text || !page {
            if !page && !self.text {
                ui.label(
                    RichText::new(format!(
                        "Not an HTML page ({}): shown as text",
                        content_type.unwrap_or("no content type")
                    ))
                    .weak(),
                );
            }
            render_html(ui, body);
            return;
        }
        let Some(browser) = env.browser else {
            ui.label(
                RichText::new(
                    "No Chrome, Chromium, Edge or Brave found to draw the page (set \
                     $OXYTALON_BROWSER): shown as text",
                )
                .color(AMBER),
            );
            render_html(ui, body);
            return;
        };

        let zoom = crate::panes::scale();
        let ppp = ui.ctx().pixels_per_point();
        let width = ui.available_width().max(100.0).round() as u32;
        let now = Instant::now();
        match self.seen_width {
            Some((w, _)) if w == width => {}
            _ => self.seen_width = Some((width, now)),
        }
        let key = Key {
            flow: f.id,
            original,
            offset,
            scripts: *env.scripts,
            resources: *env.resources,
            width,
            scale_milli: (ppp * zoom * 1000.0).round() as u32,
            generation: self.generation,
        };
        self.poll(ui.ctx());

        let have = |k: &Option<Key>| k.as_ref().is_some_and(|k| same_but_width(k, &key));
        let shown_key = self.shown.as_ref().map(|s| s.0.clone());
        let pending_key = self.pending.as_ref().map(|p| p.0.clone());
        let error_key = self.error.as_ref().map(|e| e.0.clone());
        let settled = self
            .seen_width
            .is_some_and(|(_, since)| now.duration_since(since) >= SETTLE);
        let current = [&shown_key, &pending_key, &error_key]
            .into_iter()
            .any(|k| k.as_ref() == Some(&key));
        // Something else (another flow, a switch): draw at once; only a
        // new width waits until resizing stops.
        let start = !current
            && pending_key.is_none()
            && (!have(&shown_key) && !have(&error_key) || settled);
        if start {
            // CSS pixels: the pane's width at this zoom; the picture's
            // pixels are the screen's.
            let css_w = width as f32 / zoom;
            let scale = ppp * zoom;
            let max_side = ui.ctx().input(|i| i.max_texture_side);
            // Rounded down: the browser's picture is the viewport times
            // the scale, and one pixel over the limit is a crash.
            let max_h = (MAX_DEVICE_HEIGHT.min(max_side as f32) / scale)
                .min(MAX_DEVICE_PIXELS / (css_w * scale * scale))
                .min(MAX_CSS_HEIGHT);
            let view_h = ui.available_height().max(100.0) / zoom;
            let job = RenderJob {
                body: body.to_vec(),
                base_url: base_url(f),
                charset: content_type.and_then(charset).map(str::to_string),
                xhtml: content_type.is_some_and(|c| {
                    c.trim()
                        .to_ascii_lowercase()
                        .starts_with("application/xhtml+xml")
                }),
                options: snapshot::Options {
                    browser: browser.to_path_buf(),
                    width: css_w.round() as u32,
                    height: max_h.max(view_h).floor() as u32,
                    scale,
                    scripts: *env.scripts,
                    network: snapshot::Network::Offline,
                    timeout: TIMEOUT,
                },
                resources: *env.resources,
                daemon_is_local: env.daemon_is_local,
                min_rows: (view_h * scale).round() as usize,
                max_side,
            };
            self.pending = Some((key.clone(), env.backend.render_page(job)));
        } else if !current && !settled {
            ui.ctx().request_repaint_after(SETTLE);
        }

        if let Some((k, e)) = &self.error
            && same_but_width(k, &key)
        {
            ui.label(RichText::new(format!("⚠ {e}")).color(AMBER));
            if self.shown.is_none() {
                render_html(ui, body);
                return;
            }
        }
        match &self.shown {
            Some((k, tex, size, cut)) if same_but_width(k, &key) => {
                if *cut {
                    ui.label(
                        RichText::new("the page is longer than the picture: its end is cut").weak(),
                    );
                }
                egui::ScrollArea::both()
                    .id_salt("render-page")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add(egui::Image::new((tex.id(), *size)));
                    });
            }
            _ => {
                if self.pending.is_none() && self.error.is_none() {
                    ui.ctx().request_repaint_after(SETTLE);
                }
                ui.add_space(crate::panes::z(8.0));
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("Drawing the page…").weak());
                });
            }
        }
    }

    /// Take a finished picture.
    fn poll(&mut self, ctx: &egui::Context) {
        let Some((key, rx)) = &self.pending else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(r))
                if r.size
                    .iter()
                    .any(|&s| s > ctx.input(|i| i.max_texture_side)) =>
            {
                self.error = Some((key.clone(), "the picture is too large to show".into()));
                self.pending = None;
            }
            Ok(Ok(r)) => {
                let image = egui::ColorImage::from_rgba_unmultiplied(r.size, &r.rgba);
                let tex = ctx.load_texture("render-page", image, egui::TextureOptions::LINEAR);
                let scale = key.scale_milli as f32 / 1000.0;
                let zoom = crate::panes::scale();
                // Picture pixels shown as points: device pixels / (ppp).
                let size = egui::vec2(r.size[0] as f32, r.size[1] as f32) * zoom / scale;
                self.shown = Some((key.clone(), tex, size, r.cut));
                self.error = None;
                self.pending = None;
            }
            Ok(Err(e)) => {
                self.error = Some((key.clone(), e));
                self.pending = None;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.error = Some((key.clone(), "the renderer stopped".into()));
                self.pending = None;
            }
        }
    }
}

/// The same picture but for the width: shown while a new width settles.
fn same_but_width(a: &Key, b: &Key) -> bool {
    Key {
        width: b.width,
        ..a.clone()
    } == *b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_and_charsets() {
        let h1 = b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=\"ISO-8859-1\"\r\n\r\n";
        let ct = header(h1, "content-type").unwrap();
        assert_eq!(ct, "text/html; charset=\"ISO-8859-1\"");
        assert_eq!(charset(ct), Some("ISO-8859-1"));
        let h2 = b":status: 200\r\ncontent-type: text/html\r\n";
        assert_eq!(header(h2, "Content-Type"), Some("text/html"));
        assert_eq!(charset("text/html"), None);
        assert_eq!(
            header(b"HTTP/1.1 204 No Content\r\n\r\n", "content-type"),
            None
        );
    }

    #[test]
    fn base_urls() {
        let mut f = pb::Flow {
            scheme: "https".into(),
            host: "app.test".into(),
            port: 443,
            target: "/a/b?c=1".into(),
            ..Default::default()
        };
        assert_eq!(base_url(&f), "https://app.test/a/b?c=1");
        f.port = 8443;
        assert_eq!(base_url(&f), "https://app.test:8443/a/b?c=1");
        f.host = "::1".into();
        assert_eq!(base_url(&f), "https://[::1]:8443/a/b?c=1");
        f.target = "http://x.test/y".into();
        assert_eq!(base_url(&f), "http://x.test/y");
        f.target = "*".into();
        assert_eq!(base_url(&f), "https://[::1]:8443/");
    }

    #[test]
    fn only_the_width_may_differ_while_resizing() {
        let a = Key {
            flow: 1,
            original: false,
            offset: 0,
            scripts: false,
            resources: false,
            width: 500,
            scale_milli: 1000,
            generation: 0,
        };
        let b = Key {
            width: 700,
            ..a.clone()
        };
        assert!(same_but_width(&a, &b));
        let c = Key {
            scripts: true,
            ..b.clone()
        };
        assert!(!same_but_width(&a, &c));
    }
}
