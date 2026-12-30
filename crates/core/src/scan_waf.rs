//! What an active scan does when something in front of the target answers in
//! its place: a web application firewall that blocks a payload, a browser
//! challenge, a rate limit.
//!
//! Such an answer says nothing about the target. It is never handed to a rule
//! (no finding from a block page, no clean result either); a rate limit or a
//! challenge makes the scan slow down and ask again; and what was not really
//! tested is counted per rule and insertion point and told in the job's
//! summary (`waf`). Which answers are such answers is decided by
//! [`oxytalon_fuzz::waf`], and here by comparing with the target's own
//! ordinary answer.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::Ordering;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use oxytalon_active as av;
use oxytalon_compare::{Masker, notfound};
use oxytalon_fuzz::throttle::{self, Throttle};
use oxytalon_fuzz::waf::{self, Interference, Kind};
use oxytalon_model::NewFlow;
use serde_json::{Value, json};

use crate::active::ActiveProbe;

/// The rule that is about getting past a refusal, so a refused target is its
/// subject.
pub(crate) const FORBIDDEN_BYPASS: &str = "active/forbidden-bypass";

/// Times a probe is sent again after a rate limit, and after a challenge
/// (which waiting seldom lifts).
const THROTTLE_RETRIES: u32 = 3;
const CHALLENGE_RETRIES: u32 = 1;
/// Rate limited probes given up in a row, each after all its retries and with
/// no ordinary answer between them, after which the scan stops.
pub(crate) const GIVEN_UP_IN_A_ROW: u32 = 3;
/// Blocked or challenged probes in a row after which the ordinary request is sent, to see
/// whether the scanner itself is blocked by now.
pub(crate) const BLOCKED_IN_A_ROW: u32 = 10;
/// How long the scan waits before it asks again whether it is blocked.
pub(crate) const RECHECK_AFTER: Duration = Duration::from_secs(5);
/// Rows of the summary's list of what was not tested.
const MAX_UNTESTED: usize = 200;
/// Answers kept as evidence (flows and job results) in one scan.
const MAX_SAMPLES: u64 = 10;

/// What a target answers to its ordinary request.
#[derive(Clone)]
pub(crate) struct Ordinary {
    pub request: Vec<u8>,
    pub status: u16,
    pub body: Vec<u8>,
}

/// How the probes of one unit (a rule on an insertion point) were answered.
#[derive(Default, Clone)]
pub(crate) struct Tally {
    answered: u64,
    blocked: u64,
    challenged: u64,
    throttled: u64,
    reason: String,
}

impl Tally {
    /// Probes something in front of the target answered.
    pub fn lost(&self) -> u64 {
        self.blocked + self.challenged + self.throttled
    }

    /// A rate limit did not let a probe through.
    pub fn gave_up(&self) -> bool {
        self.throttled > 0
    }

    /// No probe came to an answer, whoever gave it.
    pub fn is_empty(&self) -> bool {
        self.answered + self.lost() == 0
    }

    /// Why the last of them was not answered by the target.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn answer(&mut self) {
        self.answered += 1;
    }

    pub fn lose(&mut self, i: &Interference) {
        match i.kind {
            Kind::Blocked => self.blocked += 1,
            Kind::Challenged => self.challenged += 1,
            Kind::Throttled => self.throttled += 1,
        }
        self.reason = i.reason.clone();
    }
}

/// An answer kept as evidence of what stood in the way.
pub(crate) struct Kept {
    pub flow: NewFlow,
    pub reason: String,
}

/// A unit whose probes did not all reach the application.
struct Untested {
    rule: String,
    target: String,
    point: Option<String>,
    tally: Tally,
}

/// The page a filter answers with, learned by trying it.
#[derive(Clone)]
pub(crate) struct Page {
    pub status: u16,
    body: String,
}

impl Page {
    pub fn new(status: u16, body: &[u8]) -> Self {
        Page {
            status,
            body: masked(body),
        }
    }

    /// Whether an answer is this page.
    pub fn is(&self, status: u16, body: &[u8]) -> bool {
        status == self.status && notfound::alike(&masked(body), &self.body)
    }

    /// The answer to an attack in a parameter nobody reads, when it shows a
    /// filter: refused, while a harmless value there is not.
    pub fn of_filter(attack: (u16, &[u8]), harmless: u16) -> Option<Self> {
        (waf::blocking_status(attack.0) && harmless != attack.0)
            .then(|| Page::new(attack.0, attack.1))
    }

    /// Why an answer that is this filter's page says nothing.
    pub fn blocked(&self) -> Interference {
        Interference {
            kind: Kind::Blocked,
            product: None,
            reason: format!(
                "a filter answers attack payloads with this {} page",
                self.status
            ),
            retry_after: None,
        }
    }
}

/// The ordinary request with a parameter nobody reads, holding an attack and
/// then a harmless word: an application ignores it whatever it holds, a
/// filter refuses the first. `None` when the request has no place for it.
pub(crate) fn filter_requests(ordinary: &[u8]) -> Option<[Vec<u8>; 2]> {
    const HARMLESS: &str = "hello";
    const ATTACK: &str =
        "<script>alert(1)</script>' OR 1=1 UNION SELECT NULL-- ../../../../etc/passwd";
    let point = av::InsertionPoint::added(av::PointKind::Query, "oxwaf", "")?;
    let both = [ATTACK, HARMLESS].map(|v| av::points::inject(ordinary, &point, v, true));
    both.iter().all(|r| r != ordinary).then_some(both)
}

#[derive(Default)]
struct Inner {
    products: BTreeSet<&'static str>,
    blocked: u64,
    challenged: u64,
    throttled: u64,
    retries: u64,
    slowdowns: u64,
    samples: u64,
    given_up_row: u32,
    blocked_row: u32,
    last_reason: String,
    not_tested: u64,
    partly_tested: u64,
    skipped: u64,
    untested: Vec<Untested>,
    filters: Vec<String>,
    stop: Option<String>,
}

/// One scan's record of what stood in its way.
#[derive(Default)]
pub(crate) struct WafState {
    inner: Mutex<Inner>,
    /// Per `host:port`: the page of a filter in front of it, `None` when a
    /// check showed none. Held during the check, so each host is checked once.
    pages: tokio::sync::Mutex<HashMap<String, Option<Page>>>,
    /// Held while the scan asks whether it is blocked altogether.
    recheck: tokio::sync::Mutex<()>,
}

impl WafState {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Why the scan was stopped for what stands in front of the target.
    pub fn stop_reason(&self) -> Option<String> {
        self.lock().stop.clone()
    }

    /// Note whose answer it was.
    pub fn saw(&self, i: &Interference) {
        if let Some(p) = i.product {
            self.lock().products.insert(p);
        }
    }

    /// Count a probe that something else answered for good.
    pub fn count_lost(&self, i: &Interference) {
        let mut s = self.lock();
        match i.kind {
            Kind::Blocked => s.blocked += 1,
            Kind::Challenged => s.challenged += 1,
            Kind::Throttled => s.throttled += 1,
        }
        s.products.extend(i.product);
        s.last_reason = i.reason.clone();
    }

    /// Count a probe that is sent again.
    pub fn count_retry(&self, i: &Interference, slower: bool) {
        let mut s = self.lock();
        s.retries += 1;
        s.slowdowns += u64::from(slower);
        s.products.extend(i.product);
    }

    /// Note a filter that names no product.
    pub fn found_filter(&self, host: &str, page: &Page) {
        self.lock().filters.push(format!(
            "{host}: an attack payload in an unknown parameter is answered with {}, a harmless value is not",
            page.status
        ));
    }

    /// Note why nothing more is sent (the first reason is kept).
    pub fn stop(&self, why: String) {
        self.lock().stop.get_or_insert(why);
    }

    /// Count units that were not run because their target's ordinary request
    /// is blocked.
    pub fn skip(&self) {
        self.lock().skipped += 1;
    }

    /// Note how a unit's probes were answered, once its rule is done.
    pub fn unit_done(&self, rule: &str, target: &str, point: Option<String>, tally: Tally) {
        if tally.lost() == 0 {
            return;
        }
        let mut s = self.lock();
        if tally.answered == 0 {
            s.not_tested += 1;
        } else {
            s.partly_tested += 1;
        }
        if s.untested.len() < MAX_UNTESTED {
            s.untested.push(Untested {
                rule: rule.to_string(),
                target: target.to_string(),
                point,
                tally,
            });
        }
    }

    /// The summary's `waf` section, or null when nothing stood in the way.
    pub fn summary(&self) -> Value {
        let s = self.lock();
        let lost = s.blocked + s.challenged + s.throttled;
        if lost + s.retries + s.skipped == 0 {
            return Value::Null;
        }
        // What was not tested at all comes first.
        let mut rows: Vec<&Untested> = s.untested.iter().collect();
        rows.sort_by_key(|u| {
            (
                u.tally.answered > 0,
                u.target.clone(),
                u.rule.clone(),
                u.point.clone(),
            )
        });
        json!({
            "products": s.products,
            "filters": s.filters,
            "blocked": s.blocked,
            "challenged": s.challenged,
            "throttled": s.throttled,
            "retries": s.retries,
            "slowdowns": s.slowdowns,
            "not_tested": s.not_tested,
            "partly_tested": s.partly_tested,
            "skipped": s.skipped,
            "stopped": s.stop,
            "untested": rows.iter().map(|u| json!({
                "rule": u.rule,
                "target": u.target,
                "point": u.point,
                "tested": if u.tally.answered == 0 { "no" } else { "partly" },
                "answered": u.tally.answered,
                "blocked": u.tally.blocked,
                "challenged": u.tally.challenged,
                "throttled": u.tally.throttled,
                "reason": u.tally.reason,
            })).collect::<Vec<_>>(),
            "note": note(&s),
        })
    }
}

/// One line for people, the same in every client.
fn note(s: &Inner) -> String {
    let mut parts = Vec::new();
    let by = if s.products.is_empty() {
        "Something in front of the target".to_string()
    } else {
        s.products.iter().copied().collect::<Vec<_>>().join(", ")
    };
    let lost: Vec<String> = [
        (s.blocked, "blocked"),
        (s.challenged, "challenged"),
        (s.throttled, "rate limited"),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{what} {n}"))
    .collect();
    if lost.is_empty() {
        parts.push(format!(
            "{by} slowed the scan down; every probe got through in the end."
        ));
    } else {
        parts.push(format!("{by} {} of the probes.", lost.join(", ")));
    }
    if s.not_tested + s.partly_tested > 0 {
        parts.push(format!(
            "{} checks were not tested and {} only partly, so no finding there does not mean safe.",
            s.not_tested, s.partly_tested
        ));
    }
    if s.skipped > 0 {
        parts.push(format!(
            "{} checks were left out because the target does not let the scan through.",
            s.skipped
        ));
    }
    parts.join(" ")
}

fn masked(body: &[u8]) -> String {
    static MASKER: LazyLock<Masker> =
        LazyLock::new(|| Masker::new(true, &[], &[]).expect("the built-in masks compile"));
    notfound::mask_body(&MASKER, &body[..body.len().min(64 * 1024)], &[] as &[&str])
}

/// Whether an answer to the ordinary request came from something in front of
/// the application.
pub(crate) fn judge(flow: &NewFlow, resp: &av::Response) -> Option<Interference> {
    let head = flow.response.as_ref().map(|r| r.head.as_slice());
    waf::interference(
        resp.status,
        head.unwrap_or_default(),
        &resp.body,
        SystemTime::now(),
    )
}

/// How long to wait after a refusal that waiting may lift.
pub(crate) fn wait_after(i: &Interference, attempt: u32) -> Duration {
    let t = Throttle {
        retry_after: i.retry_after,
        waf: i.product,
        reason: i.reason.clone(),
    };
    throttle::wait_after(&t, attempt, rand::random())
}

/// The most times something is asked again after this answer.
pub(crate) fn retries(kind: Kind) -> u32 {
    match kind {
        Kind::Throttled => THROTTLE_RETRIES,
        Kind::Challenged => CHALLENGE_RETRIES,
        Kind::Blocked => 0,
    }
}

impl ActiveProbe {
    fn page_key(&self) -> String {
        format!("{}:{}", self.target.host, self.target.port)
    }

    /// Whether an answer is not the application's. One like the target's
    /// ordinary answer always is.
    pub(crate) async fn interference(
        &self,
        flow: &NewFlow,
        resp: &av::Response,
    ) -> Option<Interference> {
        let found = judge(flow, resp);
        if found.is_none() && !waf::blocking_status(resp.status) {
            return None;
        }
        let ordinary = Page::new(self.ordinary.status, &self.ordinary.body);
        if ordinary.is(resp.status, &resp.body) {
            return None;
        }
        if found.is_some() || waf::blocking_status(self.ordinary.status) {
            return found;
        }
        let page = self.filter_page().await?;
        page.is(resp.status, &resp.body).then(|| page.blocked())
    }

    /// The page of an unnamed filter in front of this host, found with
    /// [`filter_requests`].
    async fn filter_page(&self) -> Option<Page> {
        let mut pages = self.shared.waf.pages.lock().await;
        if let Some(known) = pages.get(&self.page_key()) {
            return known.clone();
        }
        let page = self.try_filter().await;
        if let Some(p) = &page {
            self.shared.waf.found_filter(&self.page_key(), p);
        }
        pages.insert(self.page_key(), page.clone());
        page
    }

    async fn try_filter(&self) -> Option<Page> {
        let mut answers = Vec::new();
        for raw in filter_requests(&self.ordinary.request)? {
            let sent = self.transmit(&raw, &self.shared.opts).await.ok()?;
            sent.flow.response.as_ref()?;
            let limits = self.shared.engine.decode_limits();
            answers.push(crate::active::response_from_flow(&sent.flow, &limits));
        }
        let (attack, harmless) = (&answers[0], &answers[1]);
        Page::of_filter((attack.status, &attack.body), harmless.status)
    }

    /// An ordinary answer: the target can be reached at this pace.
    pub(crate) fn note_answered(&self) {
        {
            let mut s = self.shared.waf.lock();
            s.given_up_row = 0;
            s.blocked_row = 0;
        }
        self.shared.budget.answered();
        self.tally().answer();
    }

    fn tally(&self) -> std::sync::MutexGuard<'_, Tally> {
        self.tally.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// How the probes were answered so far.
    pub(crate) fn tally_so_far(&self) -> Tally {
        self.tally().clone()
    }

    /// Slow down for this host before a probe is sent again.
    pub(crate) fn slow_down(&self, i: &Interference, attempt: u32) {
        let wait = wait_after(i, attempt);
        let slower = self.shared.budget.slow_down(&self.host, wait);
        self.shared.waf.count_retry(i, slower);
    }

    /// Give a probe up: it counts as not tested, and the rule gets an error.
    pub(crate) async fn give_up(&self, i: Interference, flow: NewFlow) -> av::ProbeError {
        let (ask, keep) = {
            self.shared.waf.count_lost(&i);
            let mut s = self.shared.waf.lock();
            // A rate limit is about the scan's pace; the others can be about
            // the payload, which the ordinary request tells apart.
            if i.kind == Kind::Throttled {
                s.given_up_row += 1;
            } else {
                s.blocked_row += 1;
            }
            if s.given_up_row >= GIVEN_UP_IN_A_ROW && s.stop.is_none() {
                s.stop = Some(format!(
                    "stopped: {GIVEN_UP_IN_A_ROW} probes in a row were refused each time \
                     they were sent again ({}); scan at a lower rate",
                    i.reason
                ));
                self.shared.stopped.store(true, Ordering::SeqCst);
            }
            let keep = s.samples < MAX_SAMPLES;
            s.samples += u64::from(keep);
            (
                i.kind != Kind::Throttled && s.blocked_row >= BLOCKED_IN_A_ROW,
                keep,
            )
        };
        self.tally().lose(&i);
        if keep || self.record_all {
            self.kept
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(Kept {
                    flow,
                    reason: i.reason.clone(),
                });
        }
        if ask {
            self.ask_whether_blocked().await;
        }
        av::ProbeError::Failed(format!("not tested: {}", i.reason))
    }

    /// Many blocks or challenges in a row: see whether the ordinary request still gets
    /// through, and stop the scan when it does not, because nothing after it
    /// would be tested.
    async fn ask_whether_blocked(&self) {
        let _one = self.shared.waf.recheck.lock().await;
        if self.shared.waf.lock().blocked_row < BLOCKED_IN_A_ROW {
            return;
        }
        for round in 0..2 {
            if round > 0 {
                let until = Instant::now() + RECHECK_AFTER;
                while Instant::now() < until && !self.shared.is_stopped() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            let Ok(sent) = self
                .transmit(&self.ordinary.request, &self.shared.opts)
                .await
            else {
                return;
            };
            if sent.flow.response.is_none() {
                // A dropped connection is told apart from a block elsewhere.
                return;
            }
            let limits = self.shared.engine.decode_limits();
            let resp = crate::active::response_from_flow(&sent.flow, &limits);
            if self.interference(&sent.flow, &resp).await.is_none() {
                self.shared.waf.lock().blocked_row = 0;
                return;
            }
        }
        let mut s = self.shared.waf.lock();
        if s.stop.is_none() {
            let reason = s.last_reason.clone();
            s.stop = Some(format!(
                "stopped: even the ordinary request does not get through any more ({reason}), \
                 so the scanner itself is probably blocked"
            ));
        }
        self.shared.stopped.store(true, Ordering::SeqCst);
    }
}
