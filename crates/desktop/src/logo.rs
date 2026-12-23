//! The OxyTalon window and taskbar icon: the falcon from
//! `docs/oxytalon-logo.svg` in near-white with a navy eye, on a rounded
//! bright blue tile.
//!
//! The `.exe` (Windows, MSVC) and the macOS app bundle carry the same icon
//! from `assets/icon.ico` and `assets/OxyTalon.icns` (`build.rs`,
//! `scripts/release/package.sh`). All are rendered by `scripts/desktop/render-logo.sh` (the build does
//! not render SVG) and decoded with eframe's own PNG loader.

use std::sync::Arc;

const ICON: &[u8] = include_bytes!("../assets/icon-256.png");

/// The window icon, or `None` if it does not decode (then the platform's
/// default icon is used).
pub fn window_icon() -> Option<Arc<egui::IconData>> {
    eframe::icon_data::from_png_bytes(ICON).ok().map(Arc::new)
}

// The build script's .ico to .res conversion, tested here.
#[cfg(test)]
#[path = "../build/winres.rs"]
mod winres;

#[cfg(test)]
mod tests {
    use super::winres;

    #[test]
    fn the_icon_decodes() {
        let icon = super::window_icon().expect("icon");
        assert_eq!((icon.width, icon.height), (256, 256));
        // Opaque in the middle (the tile), transparent in the corners.
        let px = |x: u32, y: u32| icon.rgba[((y * 256 + x) * 4 + 3) as usize];
        assert_eq!(px(128, 20), 255);
        assert_eq!(px(0, 0), 0);
    }

    #[test]
    fn the_exe_icon_becomes_a_resource() {
        let ico = include_bytes!("../assets/icon.ico");
        let res = winres::ico_to_res(ico).expect("res");
        // Entries: the empty one, seven images, the group.
        let mut at = 0;
        let mut kinds = Vec::new();
        while at < res.len() {
            let n = |i: usize| u32::from_le_bytes(res[at + i..at + i + 4].try_into().unwrap());
            let (size, head) = (n(0) as usize, n(4) as usize);
            assert_eq!(head, 32);
            kinds.push(u16::from_le_bytes([res[at + 10], res[at + 11]]));
            if kinds.last() == Some(&3) {
                assert_eq!(&res[at + 33..at + 36], b"PNG");
            }
            at += (head + size).div_ceil(4) * 4;
        }
        assert_eq!(at, res.len());
        assert_eq!(kinds, [0, 3, 3, 3, 3, 3, 3, 3, 14]);
        assert!(winres::ico_to_res(b"not an icon").is_err());
        assert!(winres::ico_to_res(&ico[..40]).is_err());
    }

    #[test]
    fn the_app_bundle_icon_is_an_icns_of_pngs() {
        let icns = include_bytes!("../assets/OxyTalon.icns");
        assert_eq!(&icns[..4], b"icns");
        let len = |i: usize| u32::from_be_bytes(icns[i..i + 4].try_into().unwrap()) as usize;
        assert_eq!(len(4), icns.len());
        let mut at = 8;
        let mut types = Vec::new();
        while at < icns.len() {
            types.push(String::from_utf8_lossy(&icns[at..at + 4]).into_owned());
            assert_eq!(&icns[at + 9..at + 12], b"PNG");
            at += len(at + 4);
        }
        assert_eq!(at, icns.len());
        assert!(types.iter().any(|t| t == "ic10"), "{types:?}"); // 1024 px
    }
}
