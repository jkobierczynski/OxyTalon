//! Chunks: the script files an application loads later. A bundler cuts an
//! application into files, and the one that runs first knows the names of
//! the others (an admin page, a settings dialog), whether or not anybody
//! ever opened them. They come out as [`ItemKind::Chunk`] items whose value
//! is the file's URL:
//!
//! * **webpack and rspack**: the runtime has a function that turns a chunk
//!   id into a file name (`r.u=e=>"js/"+e+"."+{12:"ab",34:"cd"}[e]+".js"`).
//!   It is read into a small expression ([`expr`]) and worked out for every
//!   id it names. A function that names none (`e+".js"`) comes out once with
//!   `{id}` in the URL (`open` in the extras), and the ids scripts load
//!   (`r.e(12)`) are in [`Report::chunk_ids`], so that the two can be put
//!   together across the files of one site ([`fill`]).
//! * **Vite, Rollup, esbuild and native modules**: `import("./x.js")`,
//!   static imports, `System.import`, and Vite's list of preloads.
//! * **Next.js**: `static/chunks/...` paths in the build manifest and in the
//!   data a page carries, and the build manifest itself.
//! * workers, service workers and the lists they cache, and module
//!   federation's `remoteEntry.js`.
//!
//! Nothing runs: what this reader does not understand gives no chunk.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::json;

use crate::{Collector, Cx, ItemKind, Report, extra, lex, resolve_url};

mod expr;

/// Most chunk ids kept per asset.
const MAX_IDS: usize = 5_000;
/// What stands for the chunk id in the URL of an open name.
pub const PLACEHOLDER: &str = "{id}";

static NEXT_CHUNK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"((?:https?:)?/[^\s"'\\<>]*?/_next/|/_next/)?static/chunks/[^\s"'\\<>,]+?\.js\b"#)
        .expect("a valid regex")
});
static NEXT_BASE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'=]((?:https?:/|/)?/?[^\s"'\\<>]*?/_next/)static/"#).expect("a valid regex")
});
static NEXT_BUILD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""b":"([A-Za-z0-9_-]{6,64})""#).expect("a valid regex"));

/// Is this the path or URL of a script file?
pub fn is_script(url: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or("");
    let file = path.rsplit('/').next().unwrap_or("");
    [".js", ".mjs", ".cjs"]
        .iter()
        .any(|e| file.len() > e.len() && file.ends_with(e))
}

/// The URL of an open name (`https://h/js/{id}.js`) for one chunk id.
pub fn fill(open: &str, id: &str) -> String {
    open.replace(PLACEHOLDER, id)
}

/// Where a bundler's runtime says its files are.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Public {
    /// Written in the script.
    At(String),
    /// Beside the script that runs, some directories up (`../../`).
    Script(String),
    /// Set at run time, or relative to the page.
    Unknown,
}

/// The base of Next.js files in a page (`/_next/`, or below a path or on
/// another host), read from its script tags.
pub(crate) fn next_base(html: &str) -> Option<String> {
    NEXT_BASE.captures(html).map(|c| c[1].to_string())
}

/// `page`: the script is inline in an HTML page, whose URL `url` is.
pub(crate) fn run(
    url: &str,
    page: Option<&str>,
    cx: &Cx<'_>,
    c: &mut Collector<'_>,
    r: &mut Report,
) {
    let mut out = Out {
        url,
        inline: page.is_some(),
        c,
    };
    let ids = loaded_ids(cx);
    runtime(cx, &ids, &mut out);
    modules(cx, &mut out);
    vite(cx, &mut out);
    next(cx, page, &mut out);
    workers(cx, &mut out);
    for id in ids {
        if r.chunk_ids.len() >= MAX_IDS {
            break;
        }
        if !r.chunk_ids.contains(&id) {
            r.chunk_ids.push(id);
        }
    }
}

struct Out<'a, 'b, 'c> {
    url: &'a str,
    inline: bool,
    c: &'b mut Collector<'c>,
}

impl Out<'_, '_, '_> {
    fn add(&mut self, url: &str, from: &str, id: Option<&str>, offset: usize) {
        let own = self.url.split(['?', '#']).next().unwrap_or("");
        if !is_script(url) || url == own || url.contains(char::is_whitespace) {
            return;
        }
        let mut e = extra([("from", json!(from))]);
        if let Some(id) = id {
            e.insert("id".into(), json!(id));
        } else if url.contains(PLACEHOLDER) {
            e.insert("open".into(), json!(true));
        }
        self.c.add(ItemKind::Chunk, url, offset, e);
    }

    /// The URL of a file the bundler names relative to its public path.
    fn place(&self, path: &str, public: &Public) -> String {
        if path.starts_with('/') || path.contains("://") {
            return resolve_url(self.url, path);
        }
        match public {
            Public::At(base) if base.starts_with('/') || base.contains("://") => {
                resolve_url(self.url, &format!("{base}{path}"))
            }
            // A minifier may keep the steps up in a variable, so the
            // script's own directory decides first.
            Public::Script(up) if !self.inline => match self.same_directory(path) {
                Some(url) if up.is_empty() => url,
                _ => resolve_url(self.url, &format!("{up}{path}")),
            },
            _ => self.beside(path),
        }
    }

    /// A path relative to an unknown base: what comes before the script's
    /// own directory if that is the same; a bare file name is beside the
    /// script, anything else below the root.
    fn beside(&self, path: &str) -> String {
        let path = path.strip_prefix("./").unwrap_or(path);
        if !path.contains('/') {
            return resolve_url(self.url, path);
        }
        self.same_directory(path)
            .unwrap_or_else(|| resolve_url(self.url, &format!("/{path}")))
    }

    /// `assets/x.js` for a script in `/app/assets/` is `/app/assets/x.js`.
    fn same_directory(&self, path: &str) -> Option<String> {
        let own = self.url.split(['?', '#']).next()?;
        let (dir, _) = path.rsplit_once('/')?;
        let start = own.find("://").map_or(0, |i| i + 3);
        let at = own[start..].rfind(&format!("/{dir}/"))?;
        Some(format!("{}/{path}", &own[..start + at]))
    }
}

/// The ids of the chunks this script asks the webpack runtime for:
/// `r.e(12)`, `r.e("admin")`.
fn loaded_ids(cx: &Cx<'_>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for i in 1..cx.len() {
        if !(cx.ident(i, "e")
            && cx.is(i - 1, ".")
            && i >= 2
            && cx.kind(i - 2) == Some(lex::Kind::Ident)
            && cx.is(i + 1, "(")
            && cx.is(i + 3, ")"))
        {
            continue;
        }
        let id = match cx.kind(i + 2) {
            Some(lex::Kind::Num) => expr::number(cx.text(i + 2)),
            Some(lex::Kind::Str) => cx.literal(i + 2).map(str::to_string),
            _ => None,
        };
        if let Some(id) = id
            && !id.is_empty()
            && id.len() <= 200
            && !id.contains(['{', '}', '?', '#', '\\'])
            && !id.contains(char::is_whitespace)
            && !id.contains("..")
            && seen.insert(id.clone())
            && out.len() < MAX_IDS
        {
            out.push(id);
        }
    }
    out
}

/// The webpack and rspack runtime: its public path and its file name
/// functions (`r.u=`, webpack 4's `script.src=function(e){...}` and
/// `jsonpScriptSrc`).
fn runtime(cx: &Cx<'_>, ids: &[String], out: &mut Out<'_, '_, '_>) {
    let mut names = Vec::new();
    for i in 1..cx.len() {
        if cx.is(i - 1, ".") && cx.is(i + 1, "=") && (cx.ident(i, "u") || cx.ident(i, "src")) {
            names.push(i + 2);
        } else if cx.ident(i, "jsonpScriptSrc") && cx.ident(i - 1, "function") {
            names.push(i - 1);
        }
    }
    if names.is_empty() {
        return;
    }
    let mut public = None;
    let mut full_hash = None;
    for at in names {
        // The rest of the script is parsed only as far as the function goes.
        let offset = cx.offset(at);
        let Some(f) = cx.lx.src.get(offset..).and_then(expr::function) else {
            continue;
        };
        let hash = full_hash
            .get_or_insert_with(|| compilation_hash(cx))
            .clone();
        let mut named = f.ids();
        let open = f.name(PLACEHOLDER, hash.as_deref());
        if open.is_some() {
            named.extend(ids.iter().cloned());
        }
        let public = public.get_or_insert_with(|| public_path(cx));
        if let Some(path) = open.filter(|p| p.contains(PLACEHOLDER)) {
            let url = out.place(&path, public);
            out.add(&url, "webpack", None, offset);
        }
        for id in named {
            if let Some(path) = f.name(&id, hash.as_deref()) {
                let url = out.place(&path, public);
                out.add(&url, "webpack", Some(&id), offset);
            }
        }
    }
}

/// `r.p="/assets/"`, or worked out from the script's own address.
fn public_path(cx: &Cx<'_>) -> Public {
    let mut found = Public::Unknown;
    for i in 1..cx.len() {
        if !(cx.ident(i, "p") && cx.is(i - 1, ".") && cx.is(i + 1, "=")) {
            continue;
        }
        let end = |j: usize| cx.is(j, ",") || cx.is(j, ";") || cx.is(j, "}") || j >= cx.len();
        if let Some(v) = cx.literal(i + 2) {
            let path = v.is_empty() || v.ends_with('/');
            if path && !v.contains(['{', ' ']) && (end(i + 3) || !cx.is(i + 3, "+")) {
                return Public::At(v.to_string());
            }
            continue;
        }
        // `r.p=a.replace(...)...`, `r.p=a+"../../"`.
        let (mut up, mut own, mut j) = (String::new(), false, i + 2);
        while !end(j) && j < i + 60 {
            if cx.ident(j, "replace") {
                own = true;
            }
            if let Some(v) = cx.literal(j)
                && v.starts_with("../")
                && cx.is(j - 1, "+")
            {
                own = true;
                up = v.to_string();
            }
            j = cx.close(j).map_or(j + 1, |c| c + 1);
        }
        if own && found == Public::Unknown {
            found = Public::Script(up);
        }
    }
    found
}

/// `r.h=()=>"0a1b2c"`: the hash of the whole build, used in file names.
fn compilation_hash(cx: &Cx<'_>) -> Option<String> {
    (1..cx.len())
        .filter(|&i| cx.ident(i, "h") && cx.is(i - 1, ".") && cx.is(i + 1, "="))
        .find_map(|i| {
            let mut j = i + 2;
            while j < i + 12 {
                if let Some(v) = cx.literal(j) {
                    let hex = v.len() >= 6 && v.bytes().all(|b| b.is_ascii_alphanumeric());
                    return hex.then(|| v.to_string());
                }
                let call = ["(", ")", "=>", "{"].iter().any(|p| cx.is(j, p));
                if !(call || cx.ident(j, "function") || cx.ident(j, "return")) {
                    return None;
                }
                j += 1;
            }
            None
        })
}

/// `import("./x.js")`, `import x from "./x.js"`, `export * from "./x.js"`,
/// `System.import`, `new URL("x.js", import.meta.url)`.
fn modules(cx: &Cx<'_>, out: &mut Out<'_, '_, '_>) {
    for i in 0..cx.len() {
        let at = if cx.ident(i, "import") && cx.is(i + 1, "(") {
            i + 2
        } else if cx.ident(i, "from") || cx.ident(i, "import") {
            i + 1
        } else if cx.ident(i, "URL")
            && cx.is(i + 1, "(")
            && cx.is(i + 3, ",")
            && cx.ident(i + 4, "import")
            && cx.ident(i + 6, "meta")
        {
            if let Some(v) = cx.literal(i + 2).filter(|v| plain(v)) {
                let url = resolve_url(out.url, v);
                out.add(&url, "url", None, cx.offset(i + 2));
            }
            continue;
        } else {
            continue;
        };
        if let Some(v) = cx.literal(at)
            && plain(v)
            && (v.starts_with("./")
                || v.starts_with("../")
                || v.starts_with('/')
                || v.starts_with("http://")
                || v.starts_with("https://"))
        {
            let url = resolve_url(out.url, v);
            out.add(&url, "import", None, cx.offset(at));
        }
    }
}

/// Vite's preload list: `m.f=["assets/admin-B2q.js", ...]`, earlier
/// `__vite__mapDeps.viteFileDeps=[...]`.
fn vite(cx: &Cx<'_>, out: &mut Out<'_, '_, '_>) {
    if !cx.lx.src.contains("__vite__mapDeps") {
        return;
    }
    for i in 0..cx.len() {
        if !((cx.ident(i, "f") || cx.ident(i, "viteFileDeps"))
            && cx.is(i + 1, "=")
            && cx.is(i + 2, "["))
        {
            continue;
        }
        for (from, _) in cx.args(i + 2) {
            let Some(v) = cx.literal(from).filter(|v| plain(v)) else {
                continue;
            };
            let url = if v.starts_with("./") || v.starts_with("../") {
                resolve_url(out.url, v)
            } else {
                out.place(v, &Public::Unknown)
            };
            out.add(&url, "vite", None, cx.offset(from));
        }
    }
}

/// `static/chunks/...` in any string of a Next.js application, and the
/// build manifest a page's data names the build of.
fn next(cx: &Cx<'_>, page: Option<&str>, out: &mut Out<'_, '_, '_>) {
    let own = out.url.find("/_next/").map(|i| &out.url[..i + 7]);
    let base = own.or(page).unwrap_or("/_next/").to_string();
    for i in 0..cx.len() {
        let Some(v) = cx.literal(i) else { continue };
        if v.contains("static/chunks/") {
            for m in NEXT_CHUNK.captures_iter(v) {
                let url = match m.get(1) {
                    Some(_) => resolve_url(out.url, &m[0]),
                    None => resolve_url(out.url, &format!("{base}{}", &m[0])),
                };
                if plain(&url) {
                    out.add(&url, "next", None, cx.offset(i));
                }
            }
        }
        if page.is_some()
            && v.contains("\"b\":\"")
            && i >= 6
            && cx.lx.src.contains("__next_f")
            && let Some(m) = NEXT_BUILD.captures(v)
        {
            let url = resolve_url(
                out.url,
                &format!("{base}static/{}/_buildManifest.js", &m[1]),
            );
            out.add(&url, "next", None, cx.offset(i));
        }
    }
}

/// Workers, service workers, the files a service worker caches
/// (`{url:"x.js",revision:"1"}`), and module federation's remotes.
fn workers(cx: &Cx<'_>, out: &mut Out<'_, '_, '_>) {
    for i in 0..cx.len() {
        if cx.kind(i) == Some(lex::Kind::Str) {
            // `shop@https://shop.example.com/remoteEntry.js`
            let v = cx.literal(i).unwrap_or("");
            if v.contains("/remoteEntry") && plain(v) {
                let v = match v.split_once('@') {
                    Some((name, u)) if !name.contains('/') => u,
                    _ => v,
                };
                if v.starts_with("http://") || v.starts_with("https://") || v.starts_with('/') {
                    let url = resolve_url(out.url, v);
                    out.add(&url, "federation", None, cx.offset(i));
                }
            }
        }
        if (cx.ident(i, "revision") || cx.literal(i) == Some("revision")) && cx.is(i + 1, ":") {
            let from = i.saturating_sub(12);
            let open = (from..i)
                .rev()
                .find(|&j| cx.is(j, "{") && cx.close(j).is_some_and(|c| c > i));
            for (key, _, (at, _)) in open.map(|o| cx.object_keys(o)).unwrap_or_default() {
                if key == "url"
                    && let Some(v) = cx.literal(at).filter(|v| plain(v))
                {
                    let url = resolve_url(out.url, v);
                    out.add(&url, "precache", None, cx.offset(at));
                }
            }
        }
        if cx.kind(i) != Some(lex::Kind::Ident) || !cx.is(i + 1, "(") {
            continue;
        }
        let worker =
            matches!(cx.text(i), "Worker" | "SharedWorker") && i > 0 && cx.ident(i - 1, "new");
        let service = cx.ident(i, "register") && i >= 2 && cx.ident(i - 2, "serviceWorker");
        let scripts = cx.ident(i, "importScripts");
        if !(worker || service || scripts) {
            continue;
        }
        for (from, to) in cx.args(i + 1) {
            if let Some(v) = cx.literal(from).filter(|v| plain(v))
                && to == from + 1
            {
                // `importScripts` counts from the script, the others from
                // the page, which for a script is not known.
                let url = if scripts || out.inline {
                    resolve_url(out.url, v)
                } else {
                    resolve_url(out.url, &format!("/{}", v.trim_start_matches(['.', '/'])))
                };
                let url = if v.contains("://") {
                    v.to_string()
                } else {
                    url
                };
                out.add(&url, "worker", None, cx.offset(from));
            }
            if !scripts {
                break;
            }
        }
    }
}

/// A script's file name with nothing left to fill in.
fn plain(v: &str) -> bool {
    is_script(v) && !v.contains(['{', '}', '<', '>', '*', '`']) && !v.contains(char::is_whitespace)
}
