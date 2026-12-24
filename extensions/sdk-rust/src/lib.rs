//! OxyTalon extension SDK (Rust).
//!
//! An OxyTalon extension is a WebAssembly **component** that implements the
//! `oxytalon:extension@0.1.0` interface. This crate gives a Rust author the
//! pieces that are the same for every extension, so the extension itself is
//! only its logic:
//!
//! * [`runtime!`] — a `no_std` global allocator, `cabi_realloc` and a panic
//!   handler, so the component needs no WASI and imports nothing it was not
//!   granted.
//! * [`wit_bindgen`] — re-exported, so the extension generates its bindings
//!   for exactly the exports it implements.
//! * [`json`] — a small JSON value, parser and writer for reading a render
//!   context or command parameters and building a reply.
//! * [`ui`] — builders for the host's widget vocabulary.
//!
//! A minimal extension looks like:
//!
//! ```ignore
//! #![no_std]
//! extern crate alloc;
//! oxytalon_extension_sdk::runtime!();
//! oxytalon_extension_sdk::wit_bindgen::generate!({
//!     path: "../../wit",
//!     inline: "package local:ext;
//!              world ext { export oxytalon:extension/command@0.1.0; }",
//!     generate_all,
//! });
//! struct Ext;
//! impl exports::oxytalon::extension::command::Guest for Ext {
//!     fn run(name: String, params: String) -> Result<String, String> { Ok(params) }
//! }
//! export!(Ext);
//! ```
//!
//! Build it with the pinned toolchain for `wasm32-wasip2`; the component
//! linker produces a component with no WASI imports:
//!
//! ```text
//! cargo +1.97.0 build --release --target wasm32-wasip2
//! ```

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub use wit_bindgen;

pub mod json;
pub mod ui;

/// Define the component runtime in the calling crate: a bump global
/// allocator that reclaims when every allocation is freed (so a view that
/// re-renders does not leak) and takes back the newest one at once, `cabi_realloc`, and a panic handler that
/// traps. Call it once, at the crate root, in a `#![no_std]` extension.
#[macro_export]
macro_rules! runtime {
    () => {
        mod __oxytalon_rt {
            use core::alloc::{GlobalAlloc, Layout};

            struct Bump;
            static mut NEXT: usize = 0;
            static mut LIVE: usize = 0;

            unsafe extern "C" {
                static __heap_base: u8;
            }

            unsafe impl GlobalAlloc for Bump {
                unsafe fn alloc(&self, l: Layout) -> *mut u8 {
                    unsafe {
                        let base = core::ptr::addr_of!(__heap_base) as usize;
                        if NEXT == 0 {
                            NEXT = base;
                        }
                        let start = (NEXT + l.align() - 1) & !(l.align() - 1);
                        let end = start + l.size();
                        let have = core::arch::wasm32::memory_size(0) * 65536;
                        if end > have {
                            let pages = (end - have).div_ceil(65536);
                            if core::arch::wasm32::memory_grow(0, pages) == usize::MAX {
                                return core::ptr::null_mut();
                            }
                        }
                        NEXT = end;
                        LIVE += 1;
                        start as *mut u8
                    }
                }
                unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
                    unsafe {
                        // The newest allocation goes back at once, so a
                        // command that handles many responses in turn does
                        // not run out of memory.
                        if p as usize + l.size() == NEXT {
                            NEXT = p as usize;
                        }
                        if LIVE > 0 {
                            LIVE -= 1;
                        }
                        if LIVE == 0 {
                            // Everything is freed: reclaim the arena.
                            NEXT = core::ptr::addr_of!(__heap_base) as usize;
                        }
                    }
                }
            }

            #[global_allocator]
            static ALLOC: Bump = Bump;

            #[panic_handler]
            fn panic(_: &core::panic::PanicInfo) -> ! {
                core::arch::wasm32::unreachable()
            }
        }

        /// `no_std` on wasm does not always pull in `memcmp` (byte-slice and
        /// string comparisons need it); provide it.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
            let mut i = 0;
            while i < n {
                let x = unsafe { *a.add(i) };
                let y = unsafe { *b.add(i) };
                if x != y {
                    return x as i32 - y as i32;
                }
                i += 1;
            }
            0
        }

        /// The canonical ABI reallocation hook the component exports.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn cabi_realloc(
            old: *mut u8,
            old_size: usize,
            align: usize,
            new_size: usize,
        ) -> *mut u8 {
            unsafe {
                use ::core::alloc::Layout;
                extern crate alloc as __alloc;
                if old.is_null() || old_size == 0 {
                    if new_size == 0 {
                        return align as *mut u8;
                    }
                    __alloc::alloc::alloc(Layout::from_size_align_unchecked(new_size, align))
                } else {
                    __alloc::alloc::realloc(
                        old,
                        Layout::from_size_align_unchecked(old_size, align),
                        new_size,
                    )
                }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::json::{self, Json};
    use crate::ui;

    #[test]
    fn round_trips_and_escapes() {
        let v = json::parse(r#"{"a":1,"b":"he\"llo\n","c":[true,null,-2.5],"d":{}}"#).unwrap();
        assert_eq!(v.get_str("b"), Some("he\"llo\n"));
        assert_eq!(v.get("a").and_then(Json::as_f64), Some(1.0));
        assert_eq!(v.get("c").unwrap().as_array().unwrap().len(), 3);
        // Whole numbers serialise without ".0"; strings are re-escaped.
        let s = v.to_string();
        assert!(s.contains("\"a\":1"), "{s}");
        assert!(s.contains(r#""he\"llo\n""#), "{s}");
    }

    #[test]
    fn parses_unicode_escapes_and_surrogates() {
        let v = json::parse(r#""é😀""#).unwrap();
        assert_eq!(v.as_str(), Some("é😀"));
    }

    #[test]
    fn rejects_trailing_and_truncated() {
        assert!(json::parse("{} junk").is_err());
        assert!(json::parse(r#"{"a":"#).is_err());
        assert!(json::parse(r#""unterminated"#).is_err());
    }

    #[test]
    fn ui_builds_the_expected_shape() {
        let tree = ui::column(alloc::vec![
            ui::heading("Title"),
            ui::input("q", "Query", "hi"),
            ui::button(
                "Go",
                "echo",
                Some(Json::obj(alloc::vec![("n", Json::Num(1.0))]))
            ),
        ]);
        let s = tree.to_string();
        assert!(s.starts_with(r#"{"type":"column""#), "{s}");
        assert!(s.contains(r#"{"type":"heading","text":"Title"}"#), "{s}");
        assert!(s.contains(r#""command":"echo""#), "{s}");
        assert!(s.contains(r#""params":{"n":1}"#), "{s}");
        // It parses back as valid JSON.
        json::parse(&s).unwrap();
    }
}
