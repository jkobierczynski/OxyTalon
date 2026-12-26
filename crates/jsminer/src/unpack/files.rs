//! File names for the modules of a bundle. The names a bundle gives its
//! modules are the target's words, so a path made of them is built from
//! nothing but plain characters and never leaves its directory.

use std::collections::HashSet;

use super::Module;

/// Longest part of a path, and most parts.
const MAX_PART: usize = 80;
const MAX_PARTS: usize = 12;
/// Endings that say a file is a script.
const SCRIPT: [&str; 7] = [".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts"];
/// Names Windows keeps for devices, whatever their ending.
const DEVICES: [&str; 4] = ["con", "prn", "aux", "nul"];

/// A relative path with `/` for each module, in order: every one another
/// file, also where case does not count, and none the directory of another.
pub fn file_names(modules: &[Module]) -> Vec<String> {
    let mut files: HashSet<String> = HashSet::new();
    let mut dirs: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(modules.len());
    for m in modules {
        let path = plain(m.name.as_deref().unwrap_or(&m.id));
        let mut n = 1;
        let mut name = path.clone();
        loop {
            let key = name.to_ascii_lowercase();
            let above = parents(&key);
            if !files.contains(&key)
                && !dirs.contains(&key)
                && !above.iter().any(|d| files.contains(*d))
            {
                dirs.extend(above.into_iter().map(str::to_string));
                files.insert(key);
                break;
            }
            n += 1;
            name = format!("{n}_{path}");
        }
        out.push(name);
    }
    out
}

/// The directories a path goes through.
fn parents(path: &str) -> Vec<&str> {
    path.match_indices('/').map(|(i, _)| &path[..i]).collect()
}

fn plain(name: &str) -> String {
    let parts: Vec<String> = name
        .split(['/', '\\'])
        .map(plain_part)
        .filter(|p| !p.is_empty())
        .collect();
    // Of a path that is too deep, its end says the most.
    let mut path = parts[parts.len().saturating_sub(MAX_PARTS)..].join("/");
    if path.is_empty() {
        path.push_str("module");
    }
    let lower = path.to_ascii_lowercase();
    if !SCRIPT.iter().any(|e| lower.ends_with(e)) {
        path.push_str(".js");
    }
    path
}

fn plain_part(part: &str) -> String {
    let mut s: String = part
        .chars()
        .take(MAX_PART)
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' | '@' | '+' => c,
            _ => '_',
        })
        .collect();
    // No `.` or `..`, no hidden files, and no ending that Windows drops.
    s = s.trim_matches('.').to_string();
    let stem = s.split('.').next().unwrap_or("").to_ascii_lowercase();
    let port = |p: &str| {
        stem.strip_prefix(p)
            .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
    };
    if DEVICES.contains(&stem.as_str()) || port("com") || port("lpt") {
        s.insert(0, '_');
    }
    s
}
