//! Resource pools: a shared concurrency and rate budget that several jobs
//! draw from at once (Burp's "resource pool").
//!
//! A pool names a ceiling on requests in flight (`max_concurrency`) and a pace
//! to the target (`rate_per_s`). A job assigned to a pool uses the pool's
//! shared budget ([`crate::fuzz_run::PoolBudget`]) instead of its own
//! `limits.concurrency` and `limits.rate_per_s`, so every job on the pool
//! competes for the same slots and the same rate. A job that names no pool
//! keeps a private budget of its own (a pool of one).
//!
//! One pool can be the **default** (`default`): what every job that names no
//! pool stays under together, so several people testing at once do not send
//! several times the rate that was agreed. It is a limit on top of a job's
//! own: a job that asked for less keeps its lower rate. The rate holds for
//! every tool that runs as a job, for workflows and for access checks; the slots only for the
//! tools that send several requests at once. Not under it: races (sent
//! together by design), requests sent by hand, and what a session profile
//! sends besides (macros, checks, tokens).
//!
//! Pools are the project setting `resource.pools` (absent = no pools).
//! Changing the table is person-only and audited (`resource.pools.set`); a
//! change retunes any live budget at once, so jobs already running on a pool
//! feel the new ceiling. The live budgets live in the engine, keyed by pool
//! name, and are shared by every job on the pool for as long as one runs.
//!
//! Fuzz jobs (ordinary and recursive-grep) draw from a pool through the
//! fuzzer's [`Reliability`]; the active scanner, template scans, parameter
//! mining and the smuggler draw from the same shared budget through
//! [`Engine::job_budget`], competing for the pool's slots and rate with every
//! other job on it.

use std::sync::Arc;

use oxytalon_model::{Error, Origin};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::fuzz_run::{PoolBudget, Reliability};
use crate::jobs::{Control, JobLimits, MAX_CONCURRENCY, MAX_RATE};
use crate::{Engine, EventKind};

pub(crate) const SETTING: &str = "resource.pools";
/// At most this many saved pools.
pub const MAX_POOLS: usize = 32;
const MAX_NAME: usize = 32;

/// One resource pool: a shared ceiling on concurrency and rate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcePool {
    /// `[a-z0-9-]`, 1 to 32 characters, unique.
    pub name: String,
    /// Requests in flight at most, across every job on the pool.
    pub max_concurrency: u32,
    /// Requests per second to the target host at most, across the pool.
    pub rate_per_s: f64,
    /// A note for people (never used for scheduling).
    #[serde(default)]
    pub description: String,
    /// Jobs that name no pool stay under this one. At most one pool has it.
    #[serde(default)]
    pub default: bool,
}

/// A pool and, when one or more jobs are running on it, a read of its live
/// shared budget.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResourcePoolView {
    pub pool: ResourcePool,
    /// Requests in flight on the pool now.
    pub in_flight: u32,
    /// The ceiling in flight now (the adaptive controller may hold it below
    /// `max_concurrency` after throttling).
    pub concurrency: u32,
    /// The pace the pool is sending at now (adaptive).
    pub rate_per_s: f64,
    /// Jobs running on the pool now.
    pub jobs: u32,
}

/// The pool table with live reads.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResourcePools {
    pub pools: Vec<ResourcePoolView>,
}

pub(crate) fn check(list: &[ResourcePool]) -> Result<(), Error> {
    if list.len() > MAX_POOLS {
        return Err(Error::invalid(format!(
            "at most {MAX_POOLS} resource pools"
        )));
    }
    for (i, p) in list.iter().enumerate() {
        if p.name.is_empty()
            || p.name.len() > MAX_NAME
            || !p
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Error::invalid(format!(
                "pool name {:?}: use 1 to {MAX_NAME} of a-z, 0-9 and -",
                p.name
            )));
        }
        if p.max_concurrency == 0 || p.max_concurrency > MAX_CONCURRENCY {
            return Err(Error::invalid(format!(
                "pool {}: concurrency must be 1 to {MAX_CONCURRENCY}",
                p.name
            )));
        }
        if !(p.rate_per_s > 0.0 && p.rate_per_s <= MAX_RATE) {
            return Err(Error::invalid(format!(
                "pool {}: the rate must be above 0 and at most {MAX_RATE} requests per second",
                p.name
            )));
        }
        if list[..i].iter().any(|o| o.name == p.name) {
            return Err(Error::invalid(format!("pool {} is named twice", p.name)));
        }
        if p.default
            && let Some(o) = list[..i].iter().find(|o| o.default)
        {
            return Err(Error::invalid(format!(
                "pools {} and {} are both the default; only one can be",
                o.name, p.name
            )));
        }
    }
    Ok(())
}

impl Engine {
    /// The saved pool table (no live reads), as stored.
    pub(crate) fn saved_pools(&self) -> Result<Vec<ResourcePool>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(Vec::new()),
            Some(v) => {
                serde_json::from_value(v).map_err(|e| Error::internal(format!("{SETTING}: {e}")))
            }
        }
    }

    /// A saved pool by name.
    pub(crate) fn pool(&self, name: &str) -> Result<ResourcePool, Error> {
        self.saved_pools()?
            .into_iter()
            .find(|p| p.name == name)
            .ok_or_else(|| Error::invalid(format!("no resource pool named {name:?}")))
    }

    /// The pool table with live reads of the budgets that are in use.
    pub fn resource_pools(&self) -> Result<ResourcePools, Error> {
        let saved = self.saved_pools()?;
        let live = self.pool_budgets.lock().unwrap_or_else(|p| p.into_inner());
        let pools = saved
            .into_iter()
            .map(|pool| {
                let (in_flight, concurrency, rate_per_s, jobs) = match live.get(&pool.name) {
                    Some(b) => {
                        let s = b.snapshot();
                        // One Arc is the map's, and the default pool has one
                        // more; the rest are running jobs.
                        let jobs = (Arc::strong_count(b) as u32).saturating_sub(1);
                        let jobs = if self.team.is(b) {
                            jobs.saturating_sub(1) + self.team.jobs()
                        } else {
                            jobs
                        };
                        (s.in_flight, s.concurrency, s.rate_per_s, jobs)
                    }
                    None => (0, pool.max_concurrency, pool.rate_per_s, 0),
                };
                ResourcePoolView {
                    in_flight,
                    concurrency,
                    rate_per_s,
                    jobs,
                    pool,
                }
            })
            .collect();
        Ok(ResourcePools { pools })
    }

    /// Replace the pool table (person-only, audited `resource.pools.set`).
    /// A live budget whose pool stays is retuned to its new ceiling at once;
    /// one whose pool is removed is dropped from the live map (jobs already
    /// running on it keep their budget until they end).
    pub fn set_resource_pools(
        &self,
        actor: &Origin,
        list: Vec<ResourcePool>,
    ) -> Result<ResourcePools, Error> {
        crate::agent::human_only(actor, "change the resource pools")?;
        check(&list)?;
        self.store().set_setting(
            actor,
            SETTING,
            &serde_json::to_value(&list).map_err(|e| Error::internal(e.to_string()))?,
            "resource.pools.set",
            &serde_json::json!({ "pools": list }),
        )?;
        {
            let mut live = self.pool_budgets.lock().unwrap_or_else(|p| p.into_inner());
            live.retain(|name, budget| match list.iter().find(|p| &p.name == name) {
                Some(p) => {
                    budget.retune(p.max_concurrency, p.rate_per_s);
                    true
                }
                None => false,
            });
        }
        self.use_default_pool(&list);
        self.publish(actor, EventKind::ResourcePoolsChanged);
        self.resource_pools()
    }

    /// Take up the saved default pool when the project opens.
    pub(crate) fn load_default_pool(&self) -> Result<(), Error> {
        self.use_default_pool(&self.saved_pools()?);
        Ok(())
    }

    /// Put jobs without a pool, the running ones too, under the default pool
    /// of `list`, or under none.
    fn use_default_pool(&self, list: &[ResourcePool]) {
        self.team.set(
            list.iter()
                .find(|p| p.default)
                .map(|p| self.shared_budget(p)),
        );
    }

    /// Wait until the default pool lets one more request go, for jobs that
    /// keep their own rate. `false` when the job was cancelled meanwhile.
    pub(crate) async fn team_turn(&self, ctl: &watch::Receiver<Control>) -> bool {
        let stop = || *ctl.borrow() == Control::Cancel;
        self.team.pace(&stop).await;
        !stop()
    }

    /// The live budget of a saved pool, made on first use.
    fn shared_budget(&self, cfg: &ResourcePool) -> Arc<PoolBudget> {
        let mut live = self.pool_budgets.lock().unwrap_or_else(|p| p.into_inner());
        live.entry(cfg.name.clone())
            .or_insert_with(|| {
                PoolBudget::new(cfg.max_concurrency, cfg.rate_per_s, None, true, None)
            })
            .clone()
    }

    /// The shared budget for a named pool (created from its configuration on
    /// first use and kept for the pool's life), or a private budget sized
    /// from `limits` when the pool is unknown — so a job whose pool was
    /// deleted after it started still runs, unpooled.
    fn pool_budget_for(&self, name: &str, limits: &JobLimits) -> Arc<PoolBudget> {
        let Ok(cfg) = self.pool(name) else {
            return PoolBudget::from_limits(limits, self.team.clone());
        };
        self.shared_budget(&cfg)
    }

    /// The concurrency and rate budget for a job that is not the fuzzer: the
    /// shared pool's when `pool` names a saved one, or a private budget sized
    /// from the job's own `concurrency` and `rate_per_s` otherwise (a pool of
    /// one, exactly as before). A `pool` that is not saved falls back to the
    /// private budget too, so a job whose pool was deleted after it started
    /// still runs, unpooled. Unlike the fuzzer, these jobs do not drive the
    /// adaptive controller; a shared pool's one is still driven by any fuzz
    /// job on the same pool, which the scanners then feel through the gate.
    pub(crate) fn job_budget(
        &self,
        pool: Option<&str>,
        concurrency: u32,
        rate_per_s: f64,
    ) -> Arc<PoolBudget> {
        if let Some(name) = pool
            && let Ok(cfg) = self.pool(name)
        {
            return self.shared_budget(&cfg);
        }
        PoolBudget::new(
            concurrency.max(1),
            rate_per_s,
            None,
            false,
            Some(self.team.clone()),
        )
    }

    /// A fuzz job's reliability state over the right budget: a shared pool's
    /// when `pool` names one, or the job's own otherwise.
    pub(crate) fn fuzz_reliability(
        self: &Arc<Self>,
        host_key: String,
        limits: &JobLimits,
        pool: Option<&str>,
    ) -> Arc<Reliability> {
        match pool {
            None => Reliability::new(self.clone(), host_key, limits),
            Some(name) => {
                let budget = self.pool_budget_for(name, limits);
                Reliability::with_budget(self.clone(), host_key, limits, budget)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, c: u32, rate: f64) -> ResourcePool {
        ResourcePool {
            name: name.into(),
            max_concurrency: c,
            rate_per_s: rate,
            description: String::new(),
            default: false,
        }
    }

    #[test]
    fn check_accepts_a_sane_table_and_refuses_the_rest() {
        assert!(check(&[p("one", 1, 1.0), p("two", 64, 1000.0)]).is_ok());
        assert!(check(&[]).is_ok());

        // Name shape.
        assert!(check(&[p("", 1, 1.0)]).is_err());
        assert!(check(&[p("Bad", 1, 1.0)]).is_err());
        assert!(check(&[p("a b", 1, 1.0)]).is_err());
        assert!(check(&[p(&"x".repeat(MAX_NAME + 1), 1, 1.0)]).is_err());
        // Duplicates.
        assert!(check(&[p("dup", 1, 1.0), p("dup", 2, 1.0)]).is_err());
        // One default at most.
        let default = |name| ResourcePool {
            default: true,
            ..p(name, 1, 1.0)
        };
        assert!(check(&[default("a"), p("b", 1, 1.0)]).is_ok());
        let e = check(&[default("a"), p("b", 1, 1.0), default("c")]).unwrap_err();
        assert!(e.to_string().contains("pools a and c"), "{e}");
        // Concurrency bounds.
        assert!(check(&[p("z", 0, 1.0)]).is_err());
        assert!(check(&[p("z", MAX_CONCURRENCY + 1, 1.0)]).is_err());
        // Rate bounds.
        assert!(check(&[p("z", 1, 0.0)]).is_err());
        assert!(check(&[p("z", 1, MAX_RATE + 1.0)]).is_err());
        // Table size.
        let big: Vec<_> = (0..=MAX_POOLS)
            .map(|i| p(&format!("p{i}"), 1, 1.0))
            .collect();
        assert!(check(&big).is_err());
    }
}
