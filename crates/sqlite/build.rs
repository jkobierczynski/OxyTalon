//! Compiles SQLite3 Multiple Ciphers (SQLite with encryption, one C file)
//! with the options that libsqlite3-sys gives its own copy of SQLite.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=musl");
    let dir = sqlite3mc_src::source_dir();
    let mut cc = cc::Build::new();
    cc.file(dir.join(sqlite3mc_src::SOURCE_FILE))
        .include(dir)
        .warnings(false)
        .define("SQLITE_CORE", None)
        .define("SQLITE_DEFAULT_FOREIGN_KEYS", "1")
        .define("SQLITE_ENABLE_API_ARMOR", None)
        .define("SQLITE_ENABLE_COLUMN_METADATA", None)
        .define("SQLITE_ENABLE_DBSTAT_VTAB", None)
        .define("SQLITE_ENABLE_FTS3", None)
        .define("SQLITE_ENABLE_FTS3_PARENTHESIS", None)
        .define("SQLITE_ENABLE_FTS5", None)
        .define("SQLITE_ENABLE_LOAD_EXTENSION", "1")
        .define("SQLITE_ENABLE_RTREE", None)
        .define("SQLITE_ENABLE_STAT4", None)
        .define("SQLITE_SOUNDEX", None)
        .define("SQLITE_THREADSAFE", "1")
        .define("SQLITE_USE_URI", None)
        .define("HAVE_USLEEP", "1")
        .define("HAVE_ISNAN", None)
        // Temporary files are not encrypted: keep them in memory, unless a
        // connection to an ordinary database asks for files.
        .define("SQLITE_TEMP_STORE", "2");
    // Every cipher stays in: the library does not compile with only ours, and
    // upstream tests it whole.
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        cc.define("_POSIX_THREAD_SAFE_FUNCTIONS", None)
            .define("HAVE_LOCALTIME_R", None);
    }
    // The release's static program for Linux: see the header in there.
    if std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "musl") {
        cc.include("musl");
    }
    // Without optimisation, encryption alone makes tests ten times slower.
    if std::env::var("OPT_LEVEL").is_ok_and(|l| l == "0") {
        cc.opt_level(2);
    }
    // Whole, because the linker meets this library before libsqlite3-sys,
    // the one that uses it.
    cc.link_lib_modifier("+whole-archive")
        .compile("oxytalon_sqlite3mc");
}
