//! Not-found fingerprints: whether an answer looks like a host's answer to a
//! name that does not exist (a soft 404 or a catch-all page).
//!
//! Shared by content discovery and the active scanner's probe rules, so a
//! path that answers 200 to everything is judged the same way by both. The
//! answer to a random name is the fingerprint; a candidate's answer with the
//! same status whose body, once dynamic values ([`Masker`]) and the requested
//! path and name are masked, is at least [`SIMILARITY`] alike, is "not found".

use crate::Masker;

/// Word similarity at or above which an answer looks like "not found".
pub const SIMILARITY: f64 = 0.9;
/// Body bytes compared.
pub const COMPARE_BODY: usize = 64 << 10;

/// `body` (its first [`COMPARE_BODY`] bytes) as text with every name of at
/// least 4 bytes in `names` replaced and dynamic values masked.
pub fn mask_body<S: AsRef<str>>(masker: &Masker, body: &[u8], names: &[S]) -> String {
    let mut text = String::from_utf8_lossy(&body[..body.len().min(COMPARE_BODY)]).into_owned();
    let mut names: Vec<&str> = names
        .iter()
        .map(AsRef::as_ref)
        .filter(|n| n.len() >= 4)
        .collect();
    // Longest first, so a path is masked before the name inside it.
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    for n in names {
        text = text.replace(n, "⟪name⟫");
    }
    masker.mask(&text).text
}

/// Whether two masked bodies are alike: equal, or within a factor of two in
/// length and at least [`SIMILARITY`] alike word for word.
pub fn alike(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (la, lb) = (a.len().max(1) as f64, b.len().max(1) as f64);
    if la / lb > 2.0 || lb / la > 2.0 {
        return false;
    }
    crate::words::diff(a, b).similarity >= SIMILARITY
}

/// A `Location` with the requested path and name masked, so redirects of
/// unknown names (`/login?next=/xyz`) compare equal.
pub fn norm_location(loc: &str, path: &str, name: &str) -> String {
    let mut l = loc.to_string();
    let rel = path.trim_start_matches('/');
    for p in [
        rel.replace('/', "%2F"),
        rel.replace('/', "%2f"),
        rel.to_string(),
    ] {
        if p.len() >= 2 {
            l = l.replace(&p, "⟪path⟫");
        }
    }
    let name = name.trim_end_matches('/');
    if name.len() >= 2 {
        l = l.replace(name, "⟪name⟫");
    }
    l
}

/// The names a request target is masked by: the path without its query,
/// the path relative to the root, and its last segment.
pub fn target_names(target: &str) -> Vec<String> {
    let path = target.split(['?', '#']).next().unwrap_or("");
    let rel = path.trim_start_matches('/');
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let mut out = vec![path.to_string(), rel.to_string(), last.to_string()];
    out.retain(|n| !n.is_empty());
    out.dedup();
    out
}

/// Groups of alike masked bodies, greedily by the first member of each
/// group, in order. Members are indexes into `bodies`.
pub fn groups(bodies: &[String]) -> Vec<Vec<usize>> {
    let mut out: Vec<Vec<usize>> = Vec::new();
    for (i, b) in bodies.iter().enumerate() {
        match out.iter_mut().find(|g| alike(&bodies[g[0]], b)) {
            Some(g) => g.push(i),
            None => out.push(vec![i]),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker() -> Masker {
        Masker::new(true, &[], &[]).unwrap()
    }

    #[test]
    fn a_page_echoing_the_name_is_alike_once_masked() {
        let m = masker();
        let a = mask_body(
            &m,
            b"<html><h1>Topic zap12345678 does not exist</h1><p>Create it?</p></html>",
            &target_names("/twiki/bin/view/zap12345678"),
        );
        let b = mask_body(
            &m,
            b"<html><h1>Topic .git/config does not exist</h1><p>Create it?</p></html>",
            &target_names("/twiki/bin/view/.git/config"),
        );
        assert!(alike(&a, &b), "{a} / {b}");
    }

    #[test]
    fn different_pages_are_not_alike() {
        let m = masker();
        let a = mask_body::<&str>(&m, b"<html><p>Welcome to the shop</p></html>", &[]);
        let b = mask_body::<&str>(&m, b"[core]\n\trepositoryformatversion = 0\n", &[]);
        assert!(!alike(&a, &b));
    }

    #[test]
    fn short_names_are_not_masked() {
        let m = masker();
        assert_eq!(mask_body(&m, b"a cat", &["cat"]), "a cat");
    }

    #[test]
    fn target_names_cover_path_and_last_segment() {
        assert_eq!(
            target_names("/a/b.php?x=1"),
            vec!["/a/b.php", "a/b.php", "b.php"]
        );
    }

    #[test]
    fn groups_cluster_alike_bodies() {
        let bodies = [
            "one two three four",
            "one two three four",
            "something else entirely here",
        ]
        .map(String::from);
        assert_eq!(groups(&bodies), vec![vec![0, 1], vec![2]]);
    }
}
