//! Response clustering: group many responses (a fuzz job's) into kinds, so
//! the few that answer differently stand out.
//!
//! Responses with the same status and the same body once dynamic values are
//! masked are one group without comparing. Groups then join a cluster when
//! their status matches the cluster's and their masked bodies are at least
//! `similarity` alike by words (a reflected payload changes a word or two,
//! not the kind of response). Each cluster's representative is then
//! compared in full with a reference (the baseline response, else the
//! representative of the largest cluster), so a cluster says how it differs.
//!
//! Slow responses are found apart from the clusters: those far above the
//! median time (for time-based blind injection).

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};

use crate::{Aspect, Comparer, Response, Verdict, words};

/// Word similarity at or above which two responses are the same kind.
pub const DEFAULT_SIMILARITY: f64 = 0.9;
/// Most clusters; responses that fit none after that are left unclustered.
pub const MAX_CLUSTERS: usize = 100;
/// A slow response is at least this many times the median time.
pub const SLOW_FACTOR: f64 = 3.0;

/// One response to cluster, under the caller's key (a result's index).
#[derive(Debug, Clone, Copy)]
pub struct Item<'a> {
    pub key: u64,
    pub response: Response<'a>,
}

/// How a cluster's representative differs from the reference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VsReference {
    pub verdict: Verdict,
    pub differs: Vec<Aspect>,
    pub similarity: f64,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cluster {
    /// 1-based, largest cluster first.
    pub id: usize,
    pub status: Option<u16>,
    /// The first response of the cluster.
    pub representative: u64,
    /// Every response's key, in input order.
    pub members: Vec<u64>,
    /// Shortest and longest body.
    pub length_min: usize,
    pub length_max: usize,
    /// Members over all clustered responses, 0 to 1.
    pub share: f64,
    /// The reference is in this cluster.
    pub reference: bool,
    /// Against the reference (`None` for the reference's own cluster).
    pub vs_reference: Option<VsReference>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Clustering {
    pub clusters: Vec<Cluster>,
    /// Responses that fit no cluster once [`MAX_CLUSTERS`] existed.
    pub unclustered: Vec<u64>,
    /// The reference response's key.
    pub reference: Option<u64>,
    pub similarity: f64,
}

/// A group of responses with the same status and masked body.
struct Group {
    status: Option<u16>,
    masked: String,
    words: usize,
    first: usize,
    members: Vec<usize>,
}

fn word_count(s: &str) -> usize {
    words::tokenize(s)
        .iter()
        .filter(|t| t.chars().next().is_some_and(char::is_alphanumeric) || t.starts_with('⟪'))
        .count()
}

/// Cluster `items`. `reference`: the key of the response to compare the
/// clusters with (a baseline); `None` uses the largest cluster's.
pub fn cluster(
    comparer: &Comparer,
    items: &[Item<'_>],
    reference: Option<u64>,
    similarity: f64,
) -> Clustering {
    let similarity = if similarity > 0.0 && similarity <= 1.0 {
        similarity
    } else {
        DEFAULT_SIMILARITY
    };
    // Group by status and masked body.
    let mut groups: Vec<Group> = Vec::new();
    let mut by_hash: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, it) in items.iter().enumerate() {
        let masked = comparer
            .masker
            .mask(&String::from_utf8_lossy(it.response.body))
            .text;
        let mut h = DefaultHasher::new();
        it.response.status.hash(&mut h);
        masked.hash(&mut h);
        let candidates = by_hash.entry(h.finish()).or_default();
        match candidates
            .iter()
            .copied()
            .find(|&g| groups[g].status == it.response.status && groups[g].masked == masked)
        {
            Some(g) => groups[g].members.push(i),
            None => {
                candidates.push(groups.len());
                groups.push(Group {
                    status: it.response.status,
                    words: word_count(&masked),
                    masked,
                    first: i,
                    members: vec![i],
                });
            }
        }
    }

    // Join groups into clusters by status and word similarity.
    let mut clusters: Vec<Vec<usize>> = Vec::new();
    let mut unclustered = Vec::new();
    for g in 0..groups.len() {
        let best = clusters
            .iter()
            .enumerate()
            .filter_map(|(c, members)| {
                let rep = &groups[members[0]];
                let me = &groups[g];
                if rep.status != me.status {
                    return None;
                }
                // Similarity is at most 2·min/(a+b): skip what cannot reach it.
                let (lo, hi) = (rep.words.min(me.words), rep.words.max(me.words));
                if lo + hi > 0 && (2 * lo) as f64 / ((lo + hi) as f64) < similarity {
                    return None;
                }
                let s = words::diff(&rep.masked, &me.masked).similarity;
                (s >= similarity).then_some((c, s))
            })
            .max_by(|a, b| a.1.total_cmp(&b.1));
        match best {
            Some((c, _)) => clusters[c].push(g),
            None if clusters.len() < MAX_CLUSTERS => clusters.push(vec![g]),
            None => unclustered.extend(groups[g].members.iter().map(|&i| items[i].key)),
        }
    }

    let total: usize = clusters
        .iter()
        .map(|c| c.iter().map(|&g| groups[g].members.len()).sum::<usize>())
        .sum();
    let mut out: Vec<Cluster> = clusters
        .iter()
        .map(|c| {
            let mut idx: Vec<usize> = c
                .iter()
                .flat_map(|&g| groups[g].members.iter().copied())
                .collect();
            idx.sort_unstable();
            let lens = idx.iter().map(|&i| items[i].response.body.len());
            Cluster {
                id: 0,
                status: groups[c[0]].status,
                representative: items[groups[c[0]].first].key,
                length_min: lens.clone().min().unwrap_or(0),
                length_max: lens.max().unwrap_or(0),
                share: idx.len() as f64 / total.max(1) as f64,
                members: idx.iter().map(|&i| items[i].key).collect(),
                reference: false,
                vs_reference: None,
            }
        })
        .collect();
    // Largest first; ties in input order.
    out.sort_by(|a, b| {
        b.members
            .len()
            .cmp(&a.members.len())
            .then(a.representative.cmp(&b.representative))
    });
    for (i, c) in out.iter_mut().enumerate() {
        c.id = i + 1;
    }

    let reference = reference
        .filter(|k| items.iter().any(|it| it.key == *k))
        .or_else(|| out.first().map(|c| c.representative));
    let item = |k: u64| items.iter().find(|it| it.key == k);
    if let Some(r) = reference.and_then(item) {
        for c in &mut out {
            if c.members.contains(&r.key) {
                c.reference = true;
                continue;
            }
            if let Some(rep) = item(c.representative) {
                let cmp = comparer.compare(&r.response, &rep.response);
                c.vs_reference = Some(VsReference {
                    verdict: cmp.verdict,
                    differs: cmp.differs,
                    similarity: cmp.similarity,
                    summary: cmp.summary,
                });
            }
        }
    }
    Clustering {
        clusters: out,
        unclustered,
        reference,
        similarity,
    }
}

/// The keys of slow responses: at least [`SLOW_FACTOR`] times the median
/// time and `min_ms` above it. `times`: `(key, ms)`.
pub fn slow(times: &[(u64, i64)], min_ms: u64) -> (Option<i64>, Vec<u64>) {
    let mut t: Vec<i64> = times.iter().map(|x| x.1).collect();
    if t.len() < 3 {
        return (None, Vec::new());
    }
    t.sort_unstable();
    let median = t[t.len() / 2];
    let floor = (median as f64 * SLOW_FACTOR).max((median + min_ms as i64) as f64);
    (
        Some(median),
        times
            .iter()
            .filter(|(_, ms)| *ms as f64 >= floor && *ms - median >= min_ms as i64)
            .map(|x| x.0)
            .collect(),
    )
}
