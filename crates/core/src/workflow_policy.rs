//! Enforcing a workflow's execution policy ([`oxytalon_workflow::Policy`])
//! on every request a run sends: methods and hosts (refused and counted,
//! or the run stopped with `stop_on_refusal`), the per-run request budget,
//! the rate, the wall clock and the daily cap of all runs together.
//!
//! Scope is still checked by the connector on every request; the policy
//! only narrows what scope allows.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use oxytalon_store::now_ms;
use oxytalon_workflow::{HostError, Policy, policy::request_method};

use crate::Engine;

/// Flows a workflow sends are tagged with this component.
const COMPONENT: &str = "workflow";
const DAY_MS: i64 = 86_400_000;

/// Requests sent today per workflow name: the UTC day and the count,
/// seeded from the stored flows the first time a day is used, so a
/// restarted daemon keeps counting.
pub(crate) type DailyCounts = HashMap<String, (i64, u64)>;

/// One run's view of its policy.
pub(crate) struct Guard {
    pub(crate) policy: Policy,
    workflow: String,
    sent: u32,
    refused: u32,
    last: Option<Instant>,
    deadline: Option<Instant>,
}

impl Guard {
    pub(crate) fn new(workflow: &str, policy: Policy) -> Guard {
        Guard {
            policy,
            workflow: workflow.to_string(),
            sent: 0,
            refused: 0,
            last: None,
            deadline: None,
        }
    }

    /// Start the wall clock (jobs do; a debugger's pauses do not count).
    pub(crate) fn start_clock(&mut self) {
        self.deadline =
            Some(Instant::now() + Duration::from_secs(u64::from(self.policy.max_minutes) * 60));
    }

    /// Why the run must stop now (its time is up), if it must.
    pub(crate) fn expired(&self) -> Option<String> {
        match self.deadline {
            Some(d) if Instant::now() >= d => Some(format!(
                "the policy's {} minute(s) are up",
                self.policy.max_minutes
            )),
            _ => None,
        }
    }

    /// Requests the policy refused so far.
    pub(crate) fn refused(&self) -> u32 {
        self.refused
    }

    /// The workflow's name (its daily cap is counted under it).
    pub(crate) fn workflow(&self) -> &str {
        &self.workflow
    }

    /// Requests left of the per-run budget.
    pub(crate) fn remaining(&self) -> u32 {
        self.policy.max_requests.saturating_sub(self.sent)
    }

    /// Count requests a job of the run sent against the budget.
    pub(crate) fn charge(&mut self, n: u32) {
        self.sent = self.sent.saturating_add(n);
    }

    /// Time left on the wall clock, when it runs.
    pub(crate) fn time_left(&self) -> Option<Duration> {
        self.deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
    }

    /// Count a refusal the run did not send for (a job step the policy
    /// does not allow, or a target outside its hosts).
    pub(crate) fn note_refusal(&mut self) {
        self.refused += 1;
    }

    /// Admit one request with this method and target host, waiting for the
    /// rate. Refusals of method or host are [`HostError::Refused`] (or
    /// [`HostError::Stopped`] with `stop_on_refusal`); a used budget, a
    /// reached daily cap or the end of the wall clock stop the run.
    pub(crate) async fn admit(
        &mut self,
        engine: &Engine,
        raw: &[u8],
        host: &str,
    ) -> Result<(), HostError> {
        if let Some(why) = self.expired() {
            return Err(HostError::Stopped(why));
        }
        let method = request_method(raw).unwrap_or_default();
        if let Err(r) = self.policy.allows(&method, host) {
            self.refused += 1;
            let why = if method.is_empty() {
                "the request has no method".to_string()
            } else {
                r.to_string()
            };
            return Err(if self.policy.stop_on_refusal {
                HostError::Stopped(format!("refused by policy (stop_on_refusal): {why}"))
            } else {
                HostError::Refused(why)
            });
        }
        if self.sent >= self.policy.max_requests {
            return Err(HostError::Stopped(format!(
                "the policy's budget of {} request(s) is used",
                self.policy.max_requests
            )));
        }
        if let Some(last) = self.last {
            let gap = Duration::from_secs_f64(1.0 / self.policy.rate);
            let wait = (last + gap).saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                if let Some(d) = self.deadline
                    && Instant::now() + wait >= d
                {
                    return Err(HostError::Stopped(format!(
                        "the policy's {} minute(s) are up",
                        self.policy.max_minutes
                    )));
                }
                tokio::time::sleep(wait).await;
            }
        }
        let deadline = self.deadline;
        engine
            .team
            .pace(&|| deadline.is_some_and(|d| Instant::now() >= d))
            .await;
        if let Some(why) = self.expired() {
            return Err(HostError::Stopped(why));
        }
        engine
            .reserve_workflow_daily(&self.workflow, self.policy.daily_cap)
            .map_err(HostError::Stopped)?;
        self.sent += 1;
        self.last = Some(Instant::now());
        Ok(())
    }
}

impl Engine {
    /// Count one request against a workflow's daily cap, or say why not.
    pub(crate) fn reserve_workflow_daily(&self, workflow: &str, cap: u32) -> Result<(), String> {
        self.reserve_workflow_daily_n(workflow, cap, 1).map(|_| ())
    }

    /// Set aside up to `n` requests of a workflow's daily cap (for a job a
    /// run starts) and say how many; none left is an error.
    pub(crate) fn reserve_workflow_daily_n(
        &self,
        workflow: &str,
        cap: u32,
        n: u64,
    ) -> Result<u64, String> {
        let now = now_ms();
        let day = now - now.rem_euclid(DAY_MS);
        let mut counts = self
            .workflow_daily
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let entry = match counts.get_mut(workflow) {
            Some(e) if e.0 == day => e,
            _ => {
                let seen = self
                    .reader()
                    .count_component_flows(COMPONENT, &format!("{workflow} "), day)
                    .unwrap_or(0);
                counts.insert(workflow.to_string(), (day, seen));
                counts.get_mut(workflow).expect("just inserted")
            }
        };
        let left = u64::from(cap).saturating_sub(entry.1);
        if left == 0 || n == 0 {
            return Err(format!(
                "the policy's daily cap of {cap} request(s) for workflow {workflow:?} is reached (UTC day)"
            ));
        }
        let got = n.min(left);
        entry.1 += got;
        Ok(got)
    }

    /// Give back daily requests set aside and not used.
    pub(crate) fn refund_workflow_daily(&self, workflow: &str, n: u64) {
        let mut counts = self
            .workflow_daily
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(e) = counts.get_mut(workflow) {
            e.1 = e.1.saturating_sub(n);
        }
    }

    /// Requests a workflow sent today (UTC), as counted for its daily cap.
    pub fn workflow_sent_today(&self, workflow: &str) -> u64 {
        let now = now_ms();
        let day = now - now.rem_euclid(DAY_MS);
        let counts = self
            .workflow_daily
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match counts.get(workflow) {
            Some((d, n)) if *d == day => *n,
            _ => self
                .reader()
                .count_component_flows(COMPONENT, &format!("{workflow} "), day)
                .unwrap_or(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wall_clock_ends_a_run() {
        let mut g = Guard::new("w", Policy::default());
        assert_eq!(g.expired(), None, "no clock until a job starts it");
        g.start_clock();
        assert_eq!(g.expired(), None);
        g.deadline = Some(Instant::now() - Duration::from_millis(1));
        assert!(g.expired().unwrap().contains("30 minute(s)"));
    }
}
