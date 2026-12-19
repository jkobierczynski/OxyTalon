//! Attack types: which payload goes in which point for request `k`.
//!
//! Every request is computed from its index alone, so the total is known
//! before anything is sent (for caps, budgets and approvals) and workers
//! can take indices in any order.
//!
//! | Attack | Sets | Requests | Request `k` |
//! | --- | --- | --- | --- |
//! | sniper | 1 | points x payloads | point `k / n` gets payload `k % n`; the others keep their default |
//! | battering ram | 1 | payloads | every point gets payload `k` |
//! | pitchfork | 1 per point (or 1 for all) | the shortest set | point `i` gets payload `k` of set `i` |
//! | cluster bomb | 1 per point (or 1 for all) | the product | every combination; the last point changes fastest |

use oxytalon_model::Error;
use serde::{Deserialize, Serialize};

use crate::payload::PayloadSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Attack {
    #[default]
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl Attack {
    pub fn as_str(self) -> &'static str {
        match self {
            Attack::Sniper => "sniper",
            Attack::BatteringRam => "battering_ram",
            Attack::Pitchfork => "pitchfork",
            Attack::ClusterBomb => "cluster_bomb",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.replace('-', "_").as_str() {
            "sniper" => Ok(Attack::Sniper),
            "battering_ram" | "ram" => Ok(Attack::BatteringRam),
            "pitchfork" => Ok(Attack::Pitchfork),
            "cluster_bomb" | "cluster" => Ok(Attack::ClusterBomb),
            _ => Err(Error::invalid(format!(
                "unknown attack type {s:?}; use sniper, battering_ram, pitchfork or cluster_bomb"
            ))),
        }
    }
}

/// An attack over a template's points.
#[derive(Debug, Clone)]
pub struct Plan {
    pub attack: Attack,
    pub points: usize,
    pub sets: Vec<PayloadSet>,
}

/// One request: for each point, `(set, payload index)`, or `None` for the default.
pub type Assignment = Vec<Option<(usize, u64)>>;

impl Plan {
    pub fn new(attack: Attack, points: usize, sets: Vec<PayloadSet>) -> Result<Self, Error> {
        if points == 0 {
            return Err(Error::invalid(
                "the request has no insertion points: mark them (§value§) or choose automatic points",
            ));
        }
        if sets.is_empty() {
            return Err(Error::invalid("give at least one payload set"));
        }
        for s in &sets {
            s.validate()?;
        }
        match attack {
            Attack::Sniper | Attack::BatteringRam if sets.len() != 1 => {
                return Err(Error::invalid(format!(
                    "{} uses one payload set; {} given",
                    attack.as_str(),
                    sets.len()
                )));
            }
            Attack::Pitchfork | Attack::ClusterBomb if sets.len() != 1 && sets.len() != points => {
                return Err(Error::invalid(format!(
                    "{} needs one payload set per insertion point ({points}), or one for all; {} given",
                    attack.as_str(),
                    sets.len()
                )));
            }
            _ => {}
        }
        Ok(Self {
            attack,
            points,
            sets,
        })
    }

    fn set_of(&self, point: usize) -> usize {
        if self.sets.len() == 1 { 0 } else { point }
    }

    fn len_of(&self, point: usize) -> u64 {
        self.sets[self.set_of(point)].len()
    }

    /// How many requests the attack makes (saturating at `u64::MAX`).
    pub fn count(&self) -> u64 {
        match self.attack {
            Attack::Sniper => (self.points as u64).saturating_mul(self.sets[0].len()),
            Attack::BatteringRam => self.sets[0].len(),
            Attack::Pitchfork => (0..self.points).map(|p| self.len_of(p)).min().unwrap_or(0),
            Attack::ClusterBomb => (0..self.points)
                .map(|p| self.len_of(p))
                .fold(1u64, u64::saturating_mul),
        }
    }

    /// Which payload goes where in request `k` (`k < count()`).
    pub fn assignment(&self, k: u64) -> Assignment {
        let mut out = vec![None; self.points];
        match self.attack {
            Attack::Sniper => {
                let n = self.sets[0].len();
                out[(k / n) as usize] = Some((0, k % n));
            }
            Attack::BatteringRam => out.fill(Some((0, k))),
            Attack::Pitchfork => {
                for (p, slot) in out.iter_mut().enumerate() {
                    *slot = Some((self.set_of(p), k));
                }
            }
            Attack::ClusterBomb => {
                let mut rest = k;
                for p in (0..self.points).rev() {
                    let n = self.len_of(p);
                    out[p] = Some((self.set_of(p), rest % n));
                    rest /= n;
                }
            }
        }
        out
    }

    /// The processed payloads of request `k`, per point, or why a
    /// processor left one out (the request is not sent).
    pub fn payloads(&self, k: u64) -> Result<Vec<Option<Vec<u8>>>, String> {
        self.assignment(k)
            .into_iter()
            .map(|a| a.map(|(set, i)| self.sets[set].get(i)).transpose())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> PayloadSet {
        PayloadSet::list(items.iter().map(|s| s.as_bytes().to_vec()))
    }

    fn all(plan: &Plan) -> Vec<Vec<Option<String>>> {
        (0..plan.count())
            .map(|k| {
                plan.payloads(k)
                    .unwrap()
                    .into_iter()
                    .map(|p| p.map(|b| String::from_utf8(b).unwrap()))
                    .collect()
            })
            .collect()
    }

    fn s(v: &str) -> Option<String> {
        Some(v.to_string())
    }

    #[test]
    fn sniper() {
        let p = Plan::new(Attack::Sniper, 2, vec![set(&["a", "b", "c"])]).unwrap();
        assert_eq!(p.count(), 6);
        assert_eq!(
            all(&p),
            [
                [s("a"), None],
                [s("b"), None],
                [s("c"), None],
                [None, s("a")],
                [None, s("b")],
                [None, s("c")],
            ]
        );
    }

    #[test]
    fn battering_ram() {
        let p = Plan::new(Attack::BatteringRam, 3, vec![set(&["x", "y"])]).unwrap();
        assert_eq!(
            all(&p),
            [[s("x"), s("x"), s("x")], [s("y"), s("y"), s("y")]]
        );
    }

    #[test]
    fn pitchfork() {
        let p = Plan::new(
            Attack::Pitchfork,
            2,
            vec![set(&["u1", "u2", "u3"]), set(&["p1", "p2"])],
        )
        .unwrap();
        assert_eq!(p.count(), 2);
        assert_eq!(all(&p), [[s("u1"), s("p1")], [s("u2"), s("p2")]]);
        // One set for every point.
        let p = Plan::new(Attack::Pitchfork, 2, vec![set(&["a", "b"])]).unwrap();
        assert_eq!(all(&p), [[s("a"), s("a")], [s("b"), s("b")]]);
    }

    #[test]
    fn cluster_bomb() {
        let p = Plan::new(
            Attack::ClusterBomb,
            3,
            vec![set(&["a", "b"]), set(&["1"]), set(&["x", "y", "z"])],
        )
        .unwrap();
        assert_eq!(p.count(), 6);
        assert_eq!(
            all(&p),
            [
                [s("a"), s("1"), s("x")],
                [s("a"), s("1"), s("y")],
                [s("a"), s("1"), s("z")],
                [s("b"), s("1"), s("x")],
                [s("b"), s("1"), s("y")],
                [s("b"), s("1"), s("z")],
            ]
        );
        // The count saturates instead of overflowing.
        let big = PayloadSet {
            sources: vec![crate::Source::Numbers {
                from: 0,
                to: 9_999_999,
                step: 1,
                width: 0,
                hex: false,
            }],
            processors: vec![],
        };
        let p = Plan::new(Attack::ClusterBomb, 64, vec![big]).unwrap();
        assert_eq!(p.count(), u64::MAX);
    }

    #[test]
    fn shapes_are_checked() {
        assert!(Plan::new(Attack::Sniper, 0, vec![set(&["a"])]).is_err());
        assert!(Plan::new(Attack::Sniper, 1, vec![]).is_err());
        assert!(Plan::new(Attack::Sniper, 2, vec![set(&["a"]), set(&["b"])]).is_err());
        assert!(Plan::new(Attack::ClusterBomb, 3, vec![set(&["a"]), set(&["b"])]).is_err());
        assert_eq!(
            Plan::new(Attack::Sniper, 2, vec![set(&[])])
                .unwrap()
                .count(),
            0
        );
        for a in [
            Attack::Sniper,
            Attack::BatteringRam,
            Attack::Pitchfork,
            Attack::ClusterBomb,
        ] {
            assert_eq!(Attack::parse(a.as_str()).unwrap(), a);
        }
        assert_eq!(Attack::parse("cluster-bomb").unwrap(), Attack::ClusterBomb);
    }
}
