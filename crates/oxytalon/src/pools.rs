//! `oxytalon pools`: the resource pool table (setting `resource.pools`). A
//! pool is a shared concurrency and rate budget that jobs draw from when they
//! name it (`fuzz start --pool`).

use clap::Subcommand;
use oxytalon_api::{Client, pb};
use oxytalon_model::{Error, ErrorCode};

use super::{Output, st};

#[derive(Subcommand)]
pub(crate) enum PoolsCmd {
    /// List the pools and, for ones in use, their live budget.
    List,
    /// Add a pool.
    Add {
        /// [a-z0-9-], 1 to 32 characters.
        name: String,
        /// Requests in flight at most, across every job on the pool.
        #[arg(long, default_value_t = 4)]
        concurrency: u32,
        /// Requests per second to the target at most, across the pool.
        #[arg(long, default_value_t = 10.0)]
        rate: f64,
        /// A note for people.
        #[arg(long, default_value = "")]
        description: String,
        /// Make it the default: every job that names no pool stays under it,
        /// on top of its own limits. Takes the place of the default before.
        #[arg(long)]
        default: bool,
    },
    /// Change a pool; a pool in use is retuned to its new ceiling at once.
    Edit {
        name: String,
        #[arg(long)]
        concurrency: Option<u32>,
        #[arg(long)]
        rate: Option<f64>,
        #[arg(long)]
        description: Option<String>,
        /// Rename it.
        #[arg(long)]
        rename: Option<String>,
        /// Make it the default pool, or no longer.
        #[arg(long, value_name = "on|off", value_parser = crate::listeners::on_off)]
        default: Option<bool>,
    },
    /// Remove a pool.
    Rm { name: String },
}

pub(crate) async fn pools(cmd: PoolsCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    let current = c
        .get_resource_pools(pb::GetResourcePoolsRequest {})
        .await
        .map_err(st)?
        .into_inner();
    let mut rows: Vec<pb::ResourcePool> = current
        .pools
        .iter()
        .filter_map(|v| v.pool.clone())
        .collect();
    let find = |rows: &[pb::ResourcePool], name: &str| {
        rows.iter()
            .position(|r| r.name == name)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no pool named {name}")))
    };
    let reply = match cmd {
        PoolsCmd::List => current,
        PoolsCmd::Add {
            name,
            concurrency,
            rate,
            description,
            default,
        } => {
            if default {
                no_default(&mut rows);
            }
            rows.push(pb::ResourcePool {
                name,
                max_concurrency: concurrency,
                rate_per_s: rate,
                description,
                default_pool: default,
            });
            set(c, rows).await?
        }
        PoolsCmd::Edit {
            name,
            concurrency,
            rate,
            description,
            rename,
            default,
        } => {
            let i = find(&rows, &name)?;
            if default == Some(true) {
                no_default(&mut rows);
            }
            let r = &mut rows[i];
            if let Some(v) = concurrency {
                r.max_concurrency = v;
            }
            if let Some(v) = rate {
                r.rate_per_s = v;
            }
            if let Some(v) = description {
                r.description = v;
            }
            if let Some(v) = rename {
                r.name = v;
            }
            if let Some(v) = default {
                r.default_pool = v;
            }
            set(c, rows).await?
        }
        PoolsCmd::Rm { name } => {
            let i = find(&rows, &name)?;
            rows.remove(i);
            set(c, rows).await?
        }
    };
    out.ok(&reply, || text(&reply));
    Ok(())
}

/// Only one pool is the default, so the one before makes way.
fn no_default(rows: &mut [pb::ResourcePool]) {
    for r in rows {
        r.default_pool = false;
    }
}

async fn set(c: &mut Client, pools: Vec<pb::ResourcePool>) -> Result<pb::ResourcePools, Error> {
    Ok(c.set_resource_pools(pb::SetResourcePoolsRequest { pools })
        .await
        .map_err(st)?
        .into_inner())
}

fn text(r: &pb::ResourcePools) -> String {
    if r.pools.is_empty() {
        return "no resource pools".into();
    }
    r.pools
        .iter()
        .map(|v| {
            let p = v.pool.clone().unwrap_or_default();
            let use_ = if v.jobs > 0 {
                format!(
                    "{} job(s), {} in flight, now {}/s at concurrency {}",
                    v.jobs, v.in_flight, v.rate_per_s, v.concurrency
                )
            } else {
                "idle".to_string()
            };
            let note = if p.description.is_empty() {
                String::new()
            } else {
                format!("  — {}", p.description)
            };
            let default = if p.default_pool {
                "default for every job without a pool, "
            } else {
                ""
            };
            format!(
                "{:<16} concurrency {:<4} {:>6}/s  {}{}{}",
                p.name, p.max_concurrency, p.rate_per_s, default, use_, note
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
