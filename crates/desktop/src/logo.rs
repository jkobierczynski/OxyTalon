//! The OxyTalon logo: the falcon at the left of the top bar and the window
//! icon.
//!
//! The images are PNGs rendered from `docs/oxytalon-logo.svg` by
//! `scripts/desktop/render-logo.sh` (the build does not render SVG) and
//! decoded with eframe's own PNG loader. The top-bar falcon is white and is
//! tinted with the theme's strong text colour, so it reads on every theme;
//! its eye keeps the logo's blue.

use std::sync::Arc;

use egui::{Color32, ColorImage, Rect, TextureHandle, TextureOptions, pos2, vec2};

const BODY: &[u8] = include_bytes!("../assets/logo-mark-body.png");
const EYE: &[u8] = include_bytes!("../assets/logo-mark-eye.png");
const ICON: &[u8] = include_bytes!("../assets/icon-256.png");

/// The window and taskbar icon (a light falcon on a navy tile), or `None`
/// if it does not decode (then the platform's default icon is used).
pub fn window_icon() -> Option<Arc<egui::IconData>> {
    eframe::icon_data::from_png_bytes(ICON).ok().map(Arc::new)
}

fn image(png: &[u8]) -> Option<ColorImage> {
    let icon = eframe::icon_data::from_png_bytes(png).ok()?;
    Some(ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    ))
}

/// The falcon's textures, uploaded on first use.
#[derive(Default)]
pub struct Logo {
    textures: Option<Option<(TextureHandle, TextureHandle)>>,
}

impl Logo {
    /// Draws the falcon `height` points high at the cursor; nothing if the
    /// images do not decode.
    pub fn show(&mut self, ui: &mut egui::Ui, height: f32) -> Option<egui::Response> {
        let (body, eye) = self
            .textures
            .get_or_insert_with(|| {
                // Drawn far smaller than rendered: mipmaps keep the edges
                // smooth instead of shimmering.
                let opts = TextureOptions {
                    mipmap_mode: Some(egui::TextureFilter::Linear),
                    ..TextureOptions::LINEAR
                };
                let ctx = ui.ctx();
                Some((
                    ctx.load_texture("oxytalon-logo-body", image(BODY)?, opts),
                    ctx.load_texture("oxytalon-logo-eye", image(EYE)?, opts),
                ))
            })
            .as_ref()?;
        let [w, h] = body.resolution();
        let size = vec2(height * w as f32 / h as f32, height);
        let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
        let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
        let painter = ui.painter_at(rect);
        let tint = ui.visuals().strong_text_color();
        painter.image(body.id(), rect, uv, tint);
        painter.image(eye.id(), rect, uv, Color32::WHITE);
        Some(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_logo_images_decode() {
        let body = image(BODY).expect("body");
        let eye = image(EYE).expect("eye");
        // One crop for both, so the eye sits where it belongs.
        assert_eq!(body.resolution(), eye.resolution());
        assert_eq!(body.resolution()[1], 128);
        // The falcon is white (tinted at draw time) on transparent.
        assert!(body.pixels().iter().any(|p| p.a() == 0));
        assert!(
            body.pixels()
                .iter()
                .filter(|p| p.a() == 255)
                .all(|p| p.r() == 255 && p.g() == 255 && p.b() == 255)
        );
        // The eye is the only thing in its image, and small.
        let eye_px = eye.pixels().iter().filter(|p| p.a() > 0).count();
        assert!(eye_px > 0 && eye_px < eye.pixels().len() / 50, "{eye_px}");
        let icon = window_icon().expect("icon");
        assert_eq!((icon.width, icon.height), (256, 256));
    }
}
