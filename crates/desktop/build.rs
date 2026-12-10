// Sets OXYTALON_VERSION (same string as the CLI: crates/oxytalon/build.rs)
// and, for Windows MSVC builds, embeds assets/icon.ico in the .exe as its
// icon (build/winres.rs writes the .res the linker takes as it is). GNU
// Windows builds get no embedded icon; the window icon is set at run time
// on every platform (src/logo.rs).

#[allow(dead_code)]
mod version {
    include!("../oxytalon/build.rs");
}
#[path = "build/winres.rs"]
mod winres;

fn main() {
    version::set_version();
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=build/winres.rs");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" && env == "msvc" {
        let ico = std::fs::read("assets/icon.ico").expect("assets/icon.ico");
        let res = winres::ico_to_res(&ico).expect("assets/icon.ico");
        let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"))
            .join("oxytalon-desktop.res");
        std::fs::write(&out, res).expect("write the icon resource");
        println!("cargo:rustc-link-arg-bins={}", out.display());
    }
}
