//! The active rule interface. A rule declares what it is (id, ZAP plugin id,
//! CWE, WASC, category, whether it is intrusive) and runs its attack through a
//! [`Cx`], which carries the request under attack, the chosen insertion point,
//! the scan strength and a [`Probe`] to send with. Rules do no I/O of their own.

use std::sync::Mutex;

use oxytalon_model::{Confidence, Location, Severity};
use serde::Serialize;

use crate::oast::{Oast, OastProbe};
use crate::points::{self, InsertionPoint};
use crate::policy::{Strength, Threshold};
use crate::probe::{BoxFuture, Probe, ProbeError, Response};
use oxytalon_verify::{Differential, Proof, Seen};

/// What one invocation of a rule covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleScope {
    /// Once per insertion point of each target request (ZAP AbstractAppParamPlugin).
    Param,
    /// Once per target request (ZAP AbstractAppPlugin).
    Page,
    /// Once per scheme://host:port (ZAP AbstractHostPlugin).
    Host,
}

/// The family a rule belongs to, for per-category policy switches.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Xss,
    Injection,
    Traversal,
    Disclosure,
    Misconfiguration,
    Dos,
    Other,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::Xss,
        Category::Injection,
        Category::Traversal,
        Category::Disclosure,
        Category::Misconfiguration,
        Category::Dos,
        Category::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Xss => "xss",
            Category::Injection => "injection",
            Category::Traversal => "traversal",
            Category::Disclosure => "disclosure",
            Category::Misconfiguration => "misconfiguration",
            Category::Dos => "dos",
            Category::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|c| c.as_str() == s.trim().to_ascii_lowercase())
    }
}

/// Static description of one alert a rule can raise (ZAP "alert ref").
#[derive(Debug)]
pub struct AlertDef {
    /// The ZAP alert reference: the plugin id (`40012`) or a sub-alert (`6-1`).
    pub alert_ref: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    /// The confidence findings of this alert carry unless a rule overrides it.
    pub confidence: Confidence,
    pub cwe: u32,
    pub wasc: u32,
    pub description: &'static str,
    pub solution: &'static str,
    pub references: &'static [&'static str],
}

impl AlertDef {
    /// Begin a finding for this alert at an insertion point, with the matched
    /// evidence. Fill in the payload and other fields with the builder.
    pub fn raise(
        &'static self,
        param: impl Into<Option<String>>,
        evidence: impl Into<String>,
    ) -> Finding {
        Finding {
            alert: self,
            confidence: self.confidence,
            param: param.into(),
            payload: String::new(),
            evidence: evidence.into(),
            location: Location::ResponseBody,
            other_info: None,
            evidence_flow_ids: Vec::new(),
            attack_request: Vec::new(),
            proof: None,
            proof_raw: false,
        }
    }
}

/// One detected issue, before it is turned into a store `Issue` by the engine.
#[derive(Debug, Clone)]
pub struct Finding {
    pub alert: &'static AlertDef,
    pub confidence: Confidence,
    /// The insertion point label (`query:id`), or None for a page/host finding.
    pub param: Option<String>,
    /// The payload that triggered it.
    pub payload: String,
    pub evidence: String,
    pub location: Location,
    pub other_info: Option<String>,
    /// Flows that back the finding (the attack exchanges), set by [`Cx::report`].
    pub evidence_flow_ids: Vec<i64>,
    /// The attacking request as sent, set by [`Cx::report`].
    pub attack_request: Vec<u8>,
    /// How the finding is re-tested (see `oxytalon-verify`). A finding
    /// without one gets a generic proof: the attack again, and the original
    /// value as the control.
    pub proof: Option<Proof>,
    /// The proof's values go in unescaped (the rule used `send_payload_raw`).
    pub proof_raw: bool,
}

impl Finding {
    pub fn payload(mut self, s: impl Into<String>) -> Self {
        self.payload = s.into();
        self
    }

    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }

    pub fn other_info(mut self, s: impl Into<String>) -> Self {
        let s = s.into();
        self.other_info = (!s.is_empty()).then_some(s);
        self
    }

    pub fn location(mut self, l: Location) -> Self {
        self.location = l;
        self
    }

    /// How to re-test this finding; values are escaped for the insertion
    /// point, as [`Cx::send_payload`] does.
    pub fn proof(mut self, p: Proof) -> Self {
        self.proof = Some(p);
        self.proof_raw = false;
        self
    }

    /// Like [`Finding::proof`], with values inserted unescaped, as
    /// [`Cx::send_payload_raw`] does.
    pub fn proof_raw(mut self, p: Proof) -> Self {
        self.proof = Some(p);
        self.proof_raw = true;
        self
    }
}

/// An active rule. See the module docs for the contract.
pub trait ActiveRule: Send + Sync {
    /// OxyTalon rule id, stable and used as the finding's `check_id`.
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    /// The ZAP ascanrule plugin id this rule ports.
    fn zap_plugin_id(&self) -> u32;
    fn cwe(&self) -> u32;
    fn wasc(&self) -> u32;
    fn category(&self) -> Category;
    /// Every alert this rule can raise (for listings).
    fn alerts(&self) -> &'static [&'static AlertDef];
    fn scope(&self) -> RuleScope {
        RuleScope::Param
    }
    /// Whether the rule changes server state or sends heavy traffic (stored
    /// XSS, file upload, DoS-like or long-timing payloads). Intrusive rules are
    /// off in the default policy and need an explicit opt-in.
    fn intrusive(&self) -> bool {
        false
    }
    /// Whether the rule needs an out-of-band callback backend (OAST). A scan
    /// starts OAST only when at least one of its rules says yes; when the
    /// project has no OAST configured, [`Cx::oast`] is `None` and the rule skips
    /// its out-of-band checks.
    fn needs_oast(&self) -> bool {
        false
    }
    /// The most requests one unit of this rule sends, when the rule knows
    /// (extension rules declare it); the estimate then uses it.
    fn max_requests(&self) -> Option<u64> {
        None
    }
    /// Run the rule for one unit of work (one insertion point, for `Param`).
    fn scan<'a>(&'a self, cx: &'a Cx<'a>) -> BoxFuture<'a, ()>;
}

impl std::fmt::Debug for dyn ActiveRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}({})", self.name(), self.id())
    }
}

/// Everything a rule needs for one unit of work.
pub struct Cx<'a> {
    base_request: Vec<u8>,
    base_response: Response,
    point: Option<InsertionPoint>,
    strength: Strength,
    threshold: Threshold,
    probe: &'a dyn Probe,
    oast: Option<&'a dyn Oast>,
    findings: Mutex<Vec<Finding>>,
    below_threshold: Mutex<usize>,
    /// Probes whose callback may arrive after the rule finishes, each with the
    /// finding to raise then. The engine sweeps these at the end of the scan.
    oob_watches: Mutex<Vec<(OastProbe, Finding)>>,
}

impl<'a> Cx<'a> {
    /// Build a context for one unit of work.
    pub fn new(
        probe: &'a dyn Probe,
        base_request: Vec<u8>,
        base_response: Response,
        point: Option<InsertionPoint>,
        strength: Strength,
        threshold: Threshold,
    ) -> Self {
        Self {
            base_request,
            base_response,
            point,
            strength,
            threshold,
            probe,
            oast: None,
            findings: Mutex::new(Vec::new()),
            below_threshold: Mutex::new(0),
            oob_watches: Mutex::new(Vec::new()),
        }
    }

    /// Attach an out-of-band callback backend, used by rules that need it.
    /// Absent by default (and when the project has no OAST configured).
    pub fn with_oast(mut self, oast: Option<&'a dyn Oast>) -> Self {
        self.oast = oast;
        self
    }

    /// The out-of-band callback backend, or `None` when OAST is off. A rule that
    /// needs it should skip its out-of-band checks silently when this is `None`.
    pub fn oast(&self) -> Option<&'a dyn Oast> {
        self.oast
    }

    /// Record a finding to raise if `probe` gets a callback after the rule has
    /// finished sending. The engine polls watched probes once at the end of the
    /// scan. `resp` is the exchange that carried the payload, so the finding is
    /// linked to that flow. A finding below the scan threshold is counted, not
    /// watched.
    pub fn watch_oast(&self, probe: OastProbe, mut finding: Finding, resp: &Response) {
        if !self.threshold.passes(finding.confidence) {
            *self.below_threshold.lock().unwrap() += 1;
            return;
        }
        if let Some(id) = resp.flow_id
            && !finding.evidence_flow_ids.contains(&id)
        {
            finding.evidence_flow_ids.push(id);
        }
        if finding.attack_request.is_empty() {
            finding.attack_request = resp.request.clone();
        }
        self.oob_watches.lock().unwrap().push((probe, finding));
    }

    /// Take the probes to sweep for late callbacks, with the finding to raise
    /// for each.
    pub fn take_oob_watches(&self) -> Vec<(OastProbe, Finding)> {
        std::mem::take(&mut self.oob_watches.lock().unwrap())
    }

    pub fn base_request(&self) -> &[u8] {
        &self.base_request
    }

    pub fn base_response(&self) -> &Response {
        &self.base_response
    }

    /// The insertion point under attack (Param-scoped rules only).
    pub fn point(&self) -> &InsertionPoint {
        self.point
            .as_ref()
            .expect("point() is only for Param-scoped rules")
    }

    /// The insertion point, when the unit has one (rules of scope param).
    pub fn point_opt(&self) -> Option<&InsertionPoint> {
        self.point.as_ref()
    }

    pub fn strength(&self) -> Strength {
        self.strength
    }

    /// True once the scan was asked to stop or ran out of time.
    pub fn stopped(&self) -> bool {
        self.probe.stopped()
    }

    /// Send a raw request to the target.
    pub async fn send(&self, request: Vec<u8>) -> Result<Response, ProbeError> {
        self.probe.send(&request).await
    }

    /// Send the base request with the insertion point set to `value`, escaped
    /// for its context.
    pub async fn send_payload(&self, value: &str) -> Result<Response, ProbeError> {
        let req = points::inject(&self.base_request, self.point(), value, true);
        self.probe.send(&req).await
    }

    /// Like [`Cx::send_payload`] but `value` is inserted without escaping.
    pub async fn send_payload_raw(&self, value: &str) -> Result<Response, ProbeError> {
        let req = points::inject(&self.base_request, self.point(), value, false);
        self.probe.send(&req).await
    }

    /// How long to wait for a probe that deliberately pauses the server for
    /// `delay`: the delay itself, plus a headroom covering a normal response
    /// time (twice the baseline, at least three seconds). Without this a
    /// time-based payload races the scan's ordinary read timeout and its pause
    /// is misread as a dead connection.
    fn delayed_timeout(&self, delay: std::time::Duration) -> std::time::Duration {
        let headroom = self
            .base_response()
            .duration
            .saturating_mul(2)
            .max(std::time::Duration::from_secs(5));
        delay + headroom
    }

    /// Send a raw request, waiting long enough for a server paused by `delay`.
    pub async fn send_delayed(
        &self,
        request: Vec<u8>,
        delay: std::time::Duration,
    ) -> Result<Response, ProbeError> {
        self.probe
            .send_within(&request, self.delayed_timeout(delay))
            .await
    }

    /// Send the base request with the insertion point set to `value` (escaped),
    /// waiting long enough for a server paused by `delay`. Use this for the
    /// *slow* probe of a time-based check; the control stays on [`send_payload`].
    pub async fn send_payload_delayed(
        &self,
        value: &str,
        delay: std::time::Duration,
    ) -> Result<Response, ProbeError> {
        let req = points::inject(&self.base_request, self.point(), value, true);
        self.probe
            .send_within(&req, self.delayed_timeout(delay))
            .await
    }

    /// Like [`Cx::send_payload_delayed`] but `value` is inserted without
    /// escaping.
    pub async fn send_payload_raw_delayed(
        &self,
        value: &str,
        delay: std::time::Duration,
    ) -> Result<Response, ProbeError> {
        let req = points::inject(&self.base_request, self.point(), value, false);
        self.probe
            .send_within(&req, self.delayed_timeout(delay))
            .await
    }

    /// Raise `finding`, backed by `resp`. A finding whose confidence is below
    /// the scan threshold is counted, not raised.
    pub fn report(&self, mut finding: Finding, resp: &Response) {
        if !self.threshold.passes(finding.confidence) {
            *self.below_threshold.lock().unwrap() += 1;
            return;
        }
        if let Some(id) = resp.flow_id
            && !finding.evidence_flow_ids.contains(&id)
        {
            finding.evidence_flow_ids.push(id);
        }
        if finding.attack_request.is_empty() {
            finding.attack_request = resp.request.clone();
        }
        self.findings.lock().unwrap().push(finding);
    }

    /// Whether anything has been raised in this unit yet.
    pub fn has_findings(&self) -> bool {
        !self.findings.lock().unwrap().is_empty()
    }

    /// Take the findings raised in this unit.
    pub fn take_findings(&self) -> Vec<Finding> {
        std::mem::take(&mut self.findings.lock().unwrap())
    }

    /// Whether two answers are the same page (masked comparison, status
    /// included; see `oxytalon_verify::Differential`). `a_sent` and `b_sent`
    /// are the values each request carried, masked out of its own answer.
    pub fn same_answer(&self, a: &Response, a_sent: &str, b: &Response, b_sent: &str) -> bool {
        let d = Differential::new();
        let (a, b) = (seen(a), seen(b));
        d.same(&a, &b, &[a_sent, b_sent])
    }

    /// Whether two answers clearly differ (another status, or well below the
    /// similarity of [`Cx::same_answer`]). Neither "same" nor "differs" is
    /// possible: in between, nothing can be concluded.
    pub fn different_answer(&self, a: &Response, a_sent: &str, b: &Response, b_sent: &str) -> bool {
        let d = Differential::new();
        let (a, b) = (seen(a), seen(b));
        d.differs(&a, &b, &[a_sent, b_sent])
    }

    /// How many findings were below the threshold and so not raised.
    pub fn below_threshold(&self) -> usize {
        *self.below_threshold.lock().unwrap()
    }
}

/// A response as the verifiers see it.
pub fn seen(r: &Response) -> Seen {
    let mut head = r.status_line.clone();
    head.push_str("\r\n");
    for (k, v) in &r.headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    Seen {
        status: Some(r.status),
        head,
        body: String::from_utf8_lossy(&r.body[..r.body.len().min(oxytalon_verify::KEEP_BODY)])
            .into_owned(),
        elapsed_ms: r.duration.as_millis() as u64,
        ..Seen::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Strength, Threshold};
    use crate::probe::{BoxFuture, ProbeError};
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    /// A probe that records the `at_least` of each `send_within` call, so a
    /// test can check a time-based rule asks for a long-enough timeout.
    struct TimeoutCapture {
        within: StdMutex<Vec<Duration>>,
        plain: StdMutex<usize>,
    }

    impl Probe for TimeoutCapture {
        fn send<'a>(&'a self, raw: &'a [u8]) -> BoxFuture<'a, Result<Response, ProbeError>> {
            *self.plain.lock().unwrap() += 1;
            let mut r = Response::new(200, Vec::new(), b"ok".to_vec());
            r.request = raw.to_vec();
            r.duration = Duration::from_millis(40);
            Box::pin(async move { Ok(r) })
        }

        fn send_within<'a>(
            &'a self,
            raw: &'a [u8],
            at_least: Duration,
        ) -> BoxFuture<'a, Result<Response, ProbeError>> {
            self.within.lock().unwrap().push(at_least);
            self.send(raw)
        }
    }

    #[tokio::test]
    async fn a_delayed_send_asks_for_the_delay_plus_headroom() {
        let probe = TimeoutCapture {
            within: StdMutex::new(Vec::new()),
            plain: StdMutex::new(0),
        };
        let base = {
            let mut r = Response::new(200, Vec::new(), b"ok".to_vec());
            r.duration = Duration::from_millis(50);
            r
        };
        let cx = Cx::new(
            &probe,
            b"GET /?id=1 HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(),
            base,
            None,
            Strength::Low,
            Threshold::Low,
        );
        let delay = Duration::from_secs(10);
        cx.send_delayed(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(), delay)
            .await
            .unwrap();
        let asked = {
            let within = probe.within.lock().unwrap();
            assert_eq!(within.len(), 1, "the delayed send goes through send_within");
            within[0]
        };
        // 10 s delay + at least a 5 s headroom floor.
        assert!(
            asked >= delay + Duration::from_secs(5),
            "a {delay:?} delay must wait well past it, got {asked:?}"
        );
        // The ordinary send still uses the plain, un-extended path.
        cx.send(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec())
            .await
            .unwrap();
        assert_eq!(*probe.plain.lock().unwrap(), 2);
    }
}
