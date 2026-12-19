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
//!
//! A point may instead **copy** another point's payload (Burp's "copy
//! other payload"): it draws from no set and places the bytes that the
//! copied point received in the same request. Copying points add no
//! dimension to the count; it needs one set per point (pitchfork or
//! cluster bomb).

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
    /// Per point: `Some(q)` makes the point copy the payload placed at
    /// point `q` (Burp's "copy other payload"); `None` draws from its set.
    pub copies: Vec<Option<usize>>,
}

/// What one point gets in a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// No payload: the point keeps its own bytes.
    Default,
    /// Payload `index` of `set`.
    Set { set: usize, index: u64 },
    /// The bytes placed at insertion point `point` in the same request.
    Copy { point: usize },
}

/// One request: what each point gets.
pub type Assignment = Vec<Slot>;

impl Plan {
    pub fn new(attack: Attack, points: usize, sets: Vec<PayloadSet>) -> Result<Self, Error> {
        Self::with_copies(attack, points, sets, Vec::new())
    }

    /// A plan whose points may copy one another. `copies` is empty (no
    /// copies) or one entry per point; `Some(q)` makes a point copy point
    /// `q`. Copying needs one set per point (pitchfork or cluster bomb).
    pub fn with_copies(
        attack: Attack,
        points: usize,
        sets: Vec<PayloadSet>,
        mut copies: Vec<Option<usize>>,
    ) -> Result<Self, Error> {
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
        if copies.is_empty() {
            copies = vec![None; points];
        } else if copies.len() != points {
            return Err(Error::invalid(format!(
                "copy table has {} entries for {points} insertion point(s)",
                copies.len()
            )));
        }
        let any_copy = copies.iter().any(Option::is_some);
        if any_copy {
            if !matches!(attack, Attack::Pitchfork | Attack::ClusterBomb) {
                return Err(Error::invalid(
                    "copy other payload needs pitchfork or cluster bomb",
                ));
            }
            if sets.len() != points {
                return Err(Error::invalid(format!(
                    "copy other payload needs one payload set per insertion point ({points}); {} given",
                    sets.len()
                )));
            }
            for (p, c) in copies.iter().enumerate() {
                if let Some(q) = *c {
                    if q >= points {
                        return Err(Error::invalid(format!(
                            "point {p} copies point {q}, which does not exist"
                        )));
                    }
                    if q == p {
                        return Err(Error::invalid(format!("point {p} cannot copy itself")));
                    }
                    if copies[q].is_some() {
                        return Err(Error::invalid(format!(
                            "point {p} copies point {q}, which itself copies another point"
                        )));
                    }
                }
            }
            if copies.iter().all(Option::is_some) {
                return Err(Error::invalid(
                    "every insertion point copies another: at least one must draw from a set",
                ));
            }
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
            copies,
        })
    }

    fn is_copy(&self, point: usize) -> bool {
        self.copies.get(point).copied().flatten().is_some()
    }

    fn set_of(&self, point: usize) -> usize {
        if self.sets.len() == 1 { 0 } else { point }
    }

    fn len_of(&self, point: usize) -> u64 {
        self.sets[self.set_of(point)].len()
    }

    /// Points that draw from a set (not copies): these size the attack.
    fn driving(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.points).filter(|p| !self.is_copy(*p))
    }

    /// How many requests the attack makes (saturating at `u64::MAX`).
    pub fn count(&self) -> u64 {
        match self.attack {
            Attack::Sniper => (self.points as u64).saturating_mul(self.sets[0].len()),
            Attack::BatteringRam => self.sets[0].len(),
            Attack::Pitchfork => self.driving().map(|p| self.len_of(p)).min().unwrap_or(0),
            Attack::ClusterBomb => self
                .driving()
                .map(|p| self.len_of(p))
                .fold(1u64, u64::saturating_mul),
        }
    }

    /// Which payload goes where in request `k` (`k < count()`).
    pub fn assignment(&self, k: u64) -> Assignment {
        let mut out = vec![Slot::Default; self.points];
        match self.attack {
            Attack::Sniper => {
                let n = self.sets[0].len();
                out[(k / n) as usize] = Slot::Set {
                    set: 0,
                    index: k % n,
                };
            }
            Attack::BatteringRam => out.fill(Slot::Set { set: 0, index: k }),
            Attack::Pitchfork => {
                for (p, slot) in out.iter_mut().enumerate() {
                    *slot = match self.copies[p] {
                        Some(q) => Slot::Copy { point: q },
                        None => Slot::Set {
                            set: self.set_of(p),
                            index: k,
                        },
                    };
                }
            }
            Attack::ClusterBomb => {
                let mut rest = k;
                for p in (0..self.points).rev() {
                    out[p] = match self.copies[p] {
                        Some(q) => Slot::Copy { point: q },
                        None => {
                            let n = self.len_of(p);
                            let index = rest % n;
                            rest /= n;
                            Slot::Set {
                                set: self.set_of(p),
                                index,
                            }
                        }
                    };
                }
            }
        }
        out
    }

    /// The processed payloads of request `k`, per point, or why a
    /// processor left one out (the request is not sent). A copying point
    /// takes the bytes placed at the point it copies, then runs its own
    /// processors over them.
    pub fn payloads(&self, k: u64) -> Result<Vec<Option<Vec<u8>>>, String> {
        let assignment = self.assignment(k);
        // Resolve the drawing points first, then the copies (a copy only
        // ever points at a drawing point, so one pass settles them). A
        // skipped drawing payload returns `Err` here, so every `Set` slot
        // is `Some` by the time the copies read it.
        let mut out: Vec<Option<Vec<u8>>> = Vec::with_capacity(assignment.len());
        for slot in &assignment {
            out.push(match slot {
                Slot::Default | Slot::Copy { .. } => None,
                Slot::Set { set, index } => Some(self.sets[*set].get(*index)?),
            });
        }
        for (p, slot) in assignment.iter().enumerate() {
            if let Slot::Copy { point } = slot {
                let bytes = out[*point].clone().unwrap_or_default();
                out[p] = Some(self.sets[self.set_of(p)].process(bytes)?);
            }
        }
        Ok(out)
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

    fn copy_plan(attack: Attack, sets: Vec<PayloadSet>, copies: Vec<Option<usize>>) -> Plan {
        Plan::with_copies(attack, sets.len(), sets, copies).unwrap()
    }

    #[test]
    fn copy_other_payload() {
        // Point 1 copies point 0: a pitchfork of pairs, both points equal.
        let p = copy_plan(
            Attack::Pitchfork,
            vec![set(&["a", "b"]), set(&["ignored"])],
            vec![None, Some(0)],
        );
        assert_eq!(p.count(), 2);
        assert_eq!(all(&p), [[s("a"), s("a")], [s("b"), s("b")]]);

        // Cluster bomb: point 2 copies point 0, so it adds no dimension.
        let p = copy_plan(
            Attack::ClusterBomb,
            vec![set(&["a", "b"]), set(&["1", "2"]), set(&["x"])],
            vec![None, None, Some(0)],
        );
        assert_eq!(p.count(), 4);
        assert_eq!(
            all(&p),
            [
                [s("a"), s("1"), s("a")],
                [s("a"), s("2"), s("a")],
                [s("b"), s("1"), s("b")],
                [s("b"), s("2"), s("b")],
            ]
        );
    }

    #[test]
    fn a_copy_runs_its_own_processors() {
        let upper = PayloadSet {
            sources: Vec::new(),
            processors: vec![crate::Processor::parse("title").unwrap()],
        };
        let p = copy_plan(
            Attack::Pitchfork,
            vec![set(&["alice", "bob"]), upper],
            vec![None, Some(0)],
        );
        assert_eq!(all(&p), [[s("alice"), s("Alice")], [s("bob"), s("Bob")]]);
    }

    #[test]
    fn copies_are_checked() {
        let two = || vec![set(&["a"]), set(&["b"])];
        // Needs pitchfork or cluster bomb.
        assert!(Plan::with_copies(Attack::Sniper, 1, vec![set(&["a"])], vec![Some(0)]).is_err());
        // One set per point.
        assert!(
            Plan::with_copies(Attack::Pitchfork, 2, vec![set(&["a"])], vec![None, Some(0)])
                .is_err()
        );
        // A copy may not point at itself or out of range.
        assert!(Plan::with_copies(Attack::Pitchfork, 2, two(), vec![None, Some(1)]).is_err());
        assert!(Plan::with_copies(Attack::Pitchfork, 2, two(), vec![None, Some(5)]).is_err());
        // No chains: a copy may not point at another copy.
        assert!(
            Plan::with_copies(
                Attack::ClusterBomb,
                3,
                vec![set(&["a"]), set(&["b"]), set(&["c"])],
                vec![None, Some(0), Some(1)],
            )
            .is_err()
        );
        // At least one point must draw from a set.
        assert!(Plan::with_copies(Attack::Pitchfork, 2, two(), vec![Some(1), Some(0)]).is_err());
        // The copy table must match the point count.
        assert!(Plan::with_copies(Attack::Pitchfork, 2, two(), vec![None]).is_err());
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
