//! Title bar colours for the desktop app's windows (Windows only).
//!
//! egui sets only the window's light/dark preference (winit's `set_theme`,
//! the `DWMWA_USE_IMMERSIVE_DARK_MODE` attribute), and Windows does not
//! repaint the title bar after that attribute changes: the old colours stay
//! until the window is minimized and restored. [`style_title_bars`] sets the
//! attribute, the caption, text and border colours (Windows 11 build 22000
//! and later; older versions ignore those three), and repaints the frame at
//! once.

use std::mem::size_of;

use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DwmSetWindowAttribute,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DefWindowProcW, EnumThreadWindows, GW_OWNER, GetForegroundWindow, GetWindow, IsWindowVisible,
    SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SetWindowPos,
    WM_NCACTIVATE,
};

use crate::{TitleBar, colorref};

/// Colour the title bar of every visible top-level window of the calling
/// thread (the UI thread owns the app's windows) and repaint it. Returns how
/// many windows were styled: 0 before the window is first shown, so the
/// caller tries again on a later frame.
pub fn style_title_bars(bar: &TitleBar) -> usize {
    let mut windows: Vec<HWND> = Vec::new();
    // SAFETY: `collect` only pushes into the vector whose address is passed
    // as `LPARAM`; the vector outlives the call, which is synchronous.
    unsafe {
        EnumThreadWindows(
            GetCurrentThreadId(),
            Some(collect),
            &mut windows as *mut Vec<HWND> as LPARAM,
        );
    }
    let mut styled = 0;
    for hwnd in windows {
        // SAFETY: plain queries on a window handle of this thread; a handle
        // that went away in between makes them return 0 / null.
        let top_level =
            unsafe { IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() };
        if top_level {
            style(hwnd, bar);
            styled += 1;
        }
    }
    styled
}

/// `EnumThreadWindows` callback: collect every window.
unsafe extern "system" fn collect(hwnd: HWND, lparam: LPARAM) -> i32 {
    // SAFETY: `lparam` is the `&mut Vec<HWND>` passed by `style_title_bars`,
    // alive and not otherwise borrowed during the enumeration.
    let windows = unsafe { &mut *(lparam as *mut Vec<HWND>) };
    windows.push(hwnd);
    1 // continue
}

/// Set one DWM attribute; failures (older Windows) are ignored.
fn set_attribute(hwnd: HWND, attribute: i32, value: &u32) {
    // SAFETY: `value` points to a live `u32` (also the size of `BOOL` and
    // `COLORREF`) and the size passed matches it.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            attribute as u32,
            (value as *const u32).cast(),
            size_of::<u32>() as u32,
        );
    }
}

fn style(hwnd: HWND, bar: &TitleBar) {
    let caption = colorref(bar.caption);
    set_attribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &u32::from(bar.dark));
    set_attribute(hwnd, DWMWA_CAPTION_COLOR, &caption);
    set_attribute(hwnd, DWMWA_BORDER_COLOR, &caption);
    set_attribute(hwnd, DWMWA_TEXT_COLOR, &colorref(bar.text));
    // SAFETY: `hwnd` is a window of this thread. SWP_FRAMECHANGED recomputes
    // and redraws the frame without moving, sizing, reordering or
    // activating it. `DefWindowProcW` with WM_NCACTIVATE and the window's
    // current activation state repaints the caption (which is what picks up
    // the dark-mode attribute on Windows 10); it bypasses the app's window
    // procedure, so the app sees no focus change.
    unsafe {
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
        let active = GetForegroundWindow() == hwnd;
        DefWindowProcW(hwnd, WM_NCACTIVATE, usize::from(active), 0);
    }
}
