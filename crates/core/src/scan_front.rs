//! Tells a target's own answers from those of something in front of it, for
//! the jobs that are not active scans (template scans, parameter mining).
//!
//! [`crate::scan_waf`] does this for the active scanner, which has the
//! target's ordinary answer from the start. Here it is asked for when the
//! first suspicious answer comes, so a target with nothing in front of it
//! gets no extra requests. What counts, the notes and the summary (`waf`)
//! are the same.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use oxytalon_fuzz::waf::{self, Interference, Kind};
use oxytalon_model::{NewFlow, Origin};
use oxytalon_replay::SendOptions;
use oxytalon_store::FlowSource;

use crate::Engine;
use crate::fuzz_run::PoolBudget;
use crate::scan_waf::{
    BLOCKED_IN_A_ROW, GIVEN_UP_IN_A_ROW, Page, RECHECK_AFTER, Tally, WafState, filter_requests,
    retries, wait_after,
};
use crate::session::SessionUse;

/// How a job sends, for the few requests that find out what stands in front
/// of a target.
pub(crate) struct Line<'a> {
    pub engine: &'a Arc<Engine>,
    pub job: i64,
    /// The flow component of the job's requests.
    pub component: &'a str,
    pub identity: Option<String>,
    pub actor: &'a Origin,
    pub target: &'a oxytalon_replay::Target,
    pub opts: &'a SendOptions,
    pub session: Option<&'a SessionUse>,
    pub budget: &'a PoolBudget,
    /// Reserve one request of the job's budget; false when none is left.
    pub spend: &'a (dyn Fn() -> bool + Sync),
    /// Whether the job must send nothing more.
    pub stop: &'a (dyn Fn() -> bool + Sync),
    pub waf: &'a WafState,
}

/// One answer: status, head and decoded body.
pub(crate) struct Answer {
    status: u16,
    head: Vec<u8>,
    body: Vec<u8>,
}

impl Answer {
    /// The answer in `flow`, if there is one.
    pub fn of(flow: &NewFlow, limits: &oxytalon_http::DecodeLimits) -> Option<Self> {
        let resp = flow.response.as_ref()?;
        let (status, _, body) = crate::crawl::response_parts(flow, limits);
        Some(Answer {
            status,
            head: resp.head.clone(),
            body,
        })
    }

    fn interference(&self) -> Option<Interference> {
        waf::interference(self.status, &self.head, &self.body, SystemTime::now())
    }

    pub fn is_rate_limit(&self) -> bool {
        self.interference()
            .is_some_and(|i| i.kind == Kind::Throttled)
    }
}

/// Whose answer it was, and what to do with the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Judged {
    /// The target's own.
    Answer,
    /// Not the target's, and it may pass: send it again (the job's pace has
    /// been slowed and holds the next request back).
    Again,
    /// Not the target's: the request tested nothing.
    Lost(String),
}

impl Line<'_> {
    async fn ask(&self, raw: &[u8], what: &str) -> Option<Answer> {
        if (self.stop)() || !(self.spend)() {
            return None;
        }
        self.budget.pace(&self.target.host, self.stop).await;
        if (self.stop)() {
            return None;
        }
        let sent = match self.session {
            Some(u) => self
                .engine
                .session_send(u, self.actor, self.target, raw, self.opts, true)
                .await
                .map(|s| s.sent),
            None => {
                oxytalon_replay::send(self.engine.connector(), self.target, raw, self.opts).await
            }
        }
        .ok()?;
        if sent.refusal.is_some() {
            return None;
        }
        let source = FlowSource {
            component: self.component.into(),
            job_id: Some(self.job),
            identity: self.identity.clone(),
            test: Some(what.into()),
            person: None,
        };
        if let Err(e) = self.engine.store_flow_as(&sent.flow, source) {
            tracing::warn!(job = self.job, error = %e.message, "flow not stored");
        }
        Answer::of(&sent.flow, &self.engine.decode_limits())
    }
}

/// What is known of a target, once it was asked.
#[derive(Default)]
struct Known {
    ordinary: Option<Page>,
    /// The page of a filter without a name; the inner `None`: tried, none.
    filter: Option<Option<Page>>,
}

#[derive(Default)]
struct Rows {
    given_up: u32,
    blocked: u32,
    closed: Option<String>,
}

/// What stands in front of one target of a job.
pub(crate) struct Front {
    /// `host:port`, for the summary.
    name: String,
    /// The target's ordinary request.
    ordinary: Vec<u8>,
    /// Held while the target is asked, so it is asked once.
    known: tokio::sync::Mutex<Known>,
    rows: Mutex<Rows>,
}

impl Front {
    pub fn new(host: &str, port: u16, ordinary: Vec<u8>) -> Self {
        Front {
            name: format!("{host}:{port}"),
            ordinary,
            known: Default::default(),
            rows: Default::default(),
        }
    }

    fn rows(&self) -> std::sync::MutexGuard<'_, Rows> {
        self.rows.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Why nothing more goes to this target, when nothing would be tested.
    pub fn closed(&self) -> Option<String> {
        self.rows().closed.clone()
    }

    fn close(&self, line: &Line<'_>, why: String) {
        line.waf.stop(format!("stopped: {}: {why}", self.name));
        self.rows().closed.get_or_insert(why);
    }

    /// Judge the answer to a request that was sent `attempt` times before.
    /// Counts it in `tally`.
    pub async fn judge(
        &self,
        line: &Line<'_>,
        a: &Answer,
        attempt: u32,
        tally: &Mutex<Tally>,
    ) -> Judged {
        let tally = || tally.lock().unwrap_or_else(|p| p.into_inner());
        let found = a.interference();
        let theirs = match found {
            None if !waf::blocking_status(a.status) => None,
            Some(i) if i.kind == Kind::Throttled => Some(i),
            found => self.settle(line, a, found).await,
        };
        let Some(i) = theirs else {
            let mut r = self.rows();
            (r.given_up, r.blocked) = (0, 0);
            drop(r);
            line.budget.answered();
            tally().answer();
            return Judged::Answer;
        };
        if self.closed().is_none() && attempt < retries(i.kind) && !(line.stop)() {
            let slower = line
                .budget
                .slow_down(&line.target.host, wait_after(&i, attempt));
            line.waf.count_retry(&i, slower);
            return Judged::Again;
        }
        line.waf.count_lost(&i);
        tally().lose(&i);
        self.lost(line, &i).await;
        Judged::Lost(format!("not tested: {}", i.reason))
    }

    /// Whether this is the target at `host` and `port`.
    pub fn is_at(&self, host: &str, port: u16) -> bool {
        self.name == format!("{host}:{port}")
    }

    /// Whether a refusal is the target's own, by what it answers otherwise.
    async fn settle(
        &self,
        line: &Line<'_>,
        a: &Answer,
        found: Option<Interference>,
    ) -> Option<Interference> {
        let mut known = self.known.lock().await;
        if known.ordinary.is_none() {
            let Some(o) = line
                .ask(
                    &self.ordinary,
                    "ordinary request, to compare a refusal with",
                )
                .await
            else {
                return found;
            };
            match o.interference() {
                Some(i) if i.kind == Kind::Throttled => return found,
                Some(i) => {
                    self.close(
                        line,
                        format!("the ordinary request does not get through ({})", i.reason),
                    );
                    return Some(found.unwrap_or(i));
                }
                None => known.ordinary = Some(Page::new(o.status, &o.body)),
            }
        }
        let ordinary = known.ordinary.as_ref()?;
        if ordinary.is(a.status, &a.body) {
            return None;
        }
        if found.is_some() || waf::blocking_status(ordinary.status) {
            return found;
        }
        if known.filter.is_none() {
            let page = self.try_filter(line).await;
            if let Some(p) = &page {
                line.waf.found_filter(&self.name, p);
            }
            known.filter = Some(page);
        }
        let page = known.filter.as_ref()?.as_ref()?;
        page.is(a.status, &a.body).then(|| page.blocked())
    }

    async fn try_filter(&self, line: &Line<'_>) -> Option<Page> {
        let [attack, harmless] = filter_requests(&self.ordinary)?;
        let attack = line.ask(&attack, "an attack nobody reads").await?;
        let harmless = line.ask(&harmless, "a harmless word nobody reads").await?;
        Page::of_filter((attack.status, &attack.body), harmless.status)
    }

    /// After a request that tested nothing: stop when none would.
    async fn lost(&self, line: &Line<'_>, i: &Interference) {
        let throttled = i.kind == Kind::Throttled;
        {
            let mut r = self.rows();
            if throttled {
                r.given_up += 1;
            } else {
                r.blocked += 1;
            }
            if r.closed.is_some()
                || (throttled && r.given_up < GIVEN_UP_IN_A_ROW)
                || (!throttled && r.blocked < BLOCKED_IN_A_ROW)
            {
                return;
            }
        }
        if throttled {
            self.close(
                line,
                format!(
                    "{GIVEN_UP_IN_A_ROW} requests in a row were refused each time they were \
                     sent again ({}); scan at a lower rate",
                    i.reason
                ),
            );
            return;
        }
        // Many blocks in a row: does the ordinary request still get through?
        let known = self.known.lock().await;
        if self.rows().blocked < BLOCKED_IN_A_ROW || self.closed().is_some() {
            return;
        }
        for round in 0..2 {
            if round > 0 {
                let until = Instant::now() + RECHECK_AFTER;
                while Instant::now() < until && !(line.stop)() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            let Some(o) = line
                .ask(&self.ordinary, "ordinary request, after many blocks")
                .await
            else {
                return;
            };
            let filtered = known
                .filter
                .iter()
                .flatten()
                .any(|p| p.is(o.status, &o.body));
            if o.interference().is_none() && !filtered {
                self.rows().blocked = 0;
                return;
            }
        }
        drop(known);
        self.close(
            line,
            format!(
                "even the ordinary request does not get through any more ({}), so the scanner \
                 itself is probably blocked",
                i.reason
            ),
        );
    }
}
