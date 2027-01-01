//! Access-control comparison: replay captured flows under other identities
//! (session profiles) and flag the ones where a different identity is served
//! the same protected resource.
//!
//! You browse the app as a privileged identity so its requests are recorded,
//! then run an access scan naming one or more **test profiles** — a
//! lower-privilege user, or the built-in `unauthenticated` identity (no
//! session, credential headers stripped). For every selected flow the
//! engine replays the request under each test profile and compares the reply to
//! the flow's original (baseline) response. When the test identity is served an
//! equivalent response, access control is not enforced for that request, which
//! is reported.
//!
//! The verdict is a heuristic (statuses and body similarity): it cannot tell a
//! page the test identity must not see from one every identity may see (a
//! shared page, or users of the same role). So a match is only High when the
//! person says the test identities should be denied ([`AccessSpec::expect_denied`],
//! [`VerticalSpec::expect_denied`]); without that expectation it is Low, low
//! confidence, for a person to confirm. This is the rule the API authorization
//! matrix applies without a saved policy. Findings carry the numbers. This module
//! holds the pure comparison; the job that selects flows, replays and records
//! lives in [`crate::jobs`].

/// A response reduced to what the comparison needs.
#[derive(Debug, Clone, Copy)]
pub struct RespView<'a> {
    pub status: u16,
    pub body: &'a [u8],
}

/// What replaying one flow under one test identity showed.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccessVerdict {
    /// The test identity got an equivalent response: access control is not
    /// enforced for this request. Reported. Carries the body similarity.
    SameResource { similarity: f64 },
    /// The test identity was denied or redirected, or got a different status
    /// class: access control appears to be enforced.
    Enforced,
    /// Same status but different content — e.g. each identity's own data. Not a
    /// finding.
    Different { similarity: f64 },
    /// The baseline was not a 2xx success, so there is nothing protected to
    /// compare; skipped.
    BaselineNotProtected,
    /// The replay could not be sent (scope refusal, connection error).
    TestError,
}

/// Default body-similarity at or above which two 2xx responses are treated as
/// the same resource.
pub const DEFAULT_SIMILARITY: f64 = 0.90;

/// The built-in unauthenticated test identity. A reserved profile name: the
/// request is replayed without any session, with its credential headers
/// (`Cookie`, `Authorization`) stripped, so a scan can test the anonymous
/// user without a profile for one. Custom token headers need a real session
/// profile.
pub const UNAUTHENTICATED: &str = "unauthenticated";

/// Credential headers the built-in unauthenticated identity strips.
const CREDENTIAL_HEADERS: [&str; 2] = ["cookie", "authorization"];

/// The request with its credential header lines removed: what the built-in
/// [`UNAUTHENTICATED`] identity sends. Everything else, down to the byte
/// order and line endings, is left as it was.
pub fn strip_credentials(request: &[u8]) -> Vec<u8> {
    strip_headers(request, &CREDENTIAL_HEADERS)
}

/// The request with every header line named in `names` (lower case)
/// removed; everything else is left byte for byte.
pub fn strip_headers(request: &[u8], names: &[&str]) -> Vec<u8> {
    use oxytalon_session::Message;
    let m = Message::parse(request);
    let drop: Vec<std::ops::Range<usize>> = m
        .headers()
        .iter()
        .filter(|h| {
            let name = String::from_utf8_lossy(&m.raw[h.name.clone()]).to_ascii_lowercase();
            names.contains(&name.as_str())
        })
        .map(|h| h.line.clone())
        .collect();
    if drop.is_empty() {
        return request.to_vec();
    }
    let mut out = Vec::with_capacity(request.len());
    let mut pos = 0;
    for r in &drop {
        out.extend_from_slice(&m.raw[pos..r.start]);
        pos = r.end;
        if m.raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if m.raw[pos..].starts_with(b"\n") {
            pos += 1;
        }
    }
    out.extend_from_slice(&m.raw[pos..]);
    out
}

/// Split into lowercase word tokens, capped so a huge body cannot blow up the
/// comparison.
fn tokens(body: &[u8]) -> std::collections::HashSet<String> {
    const MAX: usize = 20_000;
    String::from_utf8_lossy(body)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .take(MAX)
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

/// Jaccard similarity of the two bodies' word sets, in `[0, 1]`. Two empty
/// bodies are identical.
pub fn body_similarity(a: &[u8], b: &[u8]) -> f64 {
    let (ta, tb) = (tokens(a), tokens(b));
    if ta.is_empty() && tb.is_empty() {
        return 1.0;
    }
    let inter = ta.intersection(&tb).count();
    let union = ta.union(&tb).count();
    if union == 0 {
        1.0
    } else {
        inter as f64 / union as f64
    }
}

/// True for statuses that mean "access control stepped in": unauthorized,
/// forbidden, or a redirect (typically to a login page).
fn is_denied(status: u16) -> bool {
    status == 401 || status == 403 || (300..=399).contains(&status)
}

/// Classify one replay. `threshold` is the similarity at or above which two 2xx
/// bodies count as the same resource (see [`DEFAULT_SIMILARITY`]).
pub fn classify(baseline: RespView, test: Option<RespView>, threshold: f64) -> AccessVerdict {
    if !(200..=299).contains(&baseline.status) {
        return AccessVerdict::BaselineNotProtected;
    }
    let Some(test) = test else {
        return AccessVerdict::TestError;
    };
    if is_denied(test.status) {
        return AccessVerdict::Enforced;
    }
    // A different status class (e.g. a 5xx, or a 2xx vs a 4xx that is not a
    // plain deny) is not the same resource.
    if test.status / 100 != baseline.status / 100 {
        return AccessVerdict::Enforced;
    }
    let similarity = body_similarity(baseline.body, test.body);
    if test.status == baseline.status && similarity >= threshold {
        AccessVerdict::SameResource { similarity }
    } else {
        AccessVerdict::Different { similarity }
    }
}

/// What one access scan should do: replay these flows under these test
/// profiles and compare each reply to the flow's baseline.
#[derive(Debug, Clone)]
pub struct AccessSpec {
    /// Stored flows to replay. Each is sent as-is for the baseline, then once
    /// per test profile.
    pub flows: Vec<i64>,
    /// Test identities (session profile names) to replay each flow under.
    /// The reserved name `unauthenticated` is the built-in anonymous
    /// identity: the request goes out without a session and without its
    /// `Cookie` and `Authorization` headers.
    pub profiles: Vec<String>,
    /// Profile to establish the baseline under. `None` replays the recorded
    /// request as-is (the identity it was captured with).
    pub baseline_profile: Option<String>,
    /// Body similarity at or above which two 2xx replies are the same resource.
    pub similarity: f64,
    /// The person states the test identities should be denied these
    /// resources (a role model). A same-resource match is then High; without
    /// it, Low (equal identities may legitimately see the same page).
    pub expect_denied: bool,
}

/// One flow replayed under one test profile, and how it compared.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AccessComparison {
    pub flow_id: i64,
    pub profile: String,
    pub verdict: AccessVerdict,
    pub baseline_status: u16,
    pub test_status: Option<u16>,
    /// The replayed flow, when it was recorded.
    pub test_flow_id: Option<i64>,
}

/// The result of an access scan.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AccessReport {
    pub comparisons: Vec<AccessComparison>,
    /// New broken-access-control findings raised.
    pub findings: u64,
}

const CHECK_ID: &str = "access/broken-access-control";

/// One identity whose own object ids are swapped into the victim request.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IdSwap {
    /// Session profile to replay under. `unauthenticated` is the built-in
    /// anonymous identity.
    pub profile: String,
    /// Flows captured with that identity; their requests are mined for the
    /// ids to try.
    pub source_flows: Vec<i64>,
}

/// What one horizontal IDOR check should do: take one request, find its
/// object-id slots, and replay it as each other identity with that
/// identity's own ids in the matching slots.
#[derive(Debug, Clone)]
pub struct HorizontalSpec {
    /// The flow whose request is tested.
    pub flow_id: i64,
    /// One entry per test identity, each with that identity's own flows.
    pub swaps: Vec<IdSwap>,
    /// Body similarity at or above which two 2xx replies are the same resource.
    pub similarity: f64,
}

/// One slot swap replayed under one identity, and how it compared.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HorizontalComparison {
    pub flow_id: i64,
    pub profile: String,
    /// Where the id sits (`query user_id`).
    pub slot: String,
    /// The request's own id.
    pub was: String,
    /// The other identity's id that was put in its place.
    pub with: String,
    pub verdict: AccessVerdict,
    pub baseline_status: u16,
    pub test_status: Option<u16>,
    pub test_flow_id: Option<i64>,
}

/// The result of a horizontal scan.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct HorizontalReport {
    pub comparisons: Vec<HorizontalComparison>,
    pub findings: u64,
}

/// What one vertical privilege check should do: replay an admin (or any
/// higher-privilege) request as a lower identity as-is, then with each other
/// HTTP method, and flag any reply that serves the same resource.
#[derive(Debug, Clone)]
pub struct VerticalSpec {
    /// The flow whose request is tested.
    pub flow_id: i64,
    /// Lower-privilege identities to replay under.
    pub profiles: Vec<String>,
    /// Methods to swap to (the request's own method is skipped). Empty tries
    /// the common verbs: GET, POST, PUT, PATCH, DELETE.
    pub methods: Vec<String>,
    pub similarity: f64,
    /// The person states the identities are of lower privilege and should be
    /// denied the request. A same-resource match is then High; without it,
    /// Low (identities of equal privilege see the same page).
    pub expect_denied: bool,
}

/// One vertical variant replayed under one identity, and how it compared.
#[derive(Debug, Clone, serde::Serialize)]
pub struct VerticalComparison {
    pub flow_id: i64,
    pub profile: String,
    /// The method used (`route` for the unmodified replay).
    pub method: String,
    pub verdict: AccessVerdict,
    pub baseline_status: u16,
    pub test_status: Option<u16>,
    pub test_flow_id: Option<i64>,
}

/// The result of a vertical scan.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct VerticalReport {
    pub comparisons: Vec<VerticalComparison>,
    pub findings: u64,
}

/// Shown when the kill switch stops an agent's synchronous scan mid-run.
const KILLED: &str = "agents were stopped (kill switch)";
const IDOR_CHECK_ID: &str = "access/horizontal-idor";
const VERTICAL_CHECK_ID: &str = "access/vertical-escalation";
/// Methods a vertical scan swaps to when none are named.
const COMMON_METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

impl crate::Engine {
    /// Replay each flow under each test profile and flag the replays served the
    /// same protected resource as the baseline (broken access control). Pure
    /// comparison in [`classify`]; this does the replaying and recording.
    pub async fn access_scan(
        self: &std::sync::Arc<Self>,
        actor: &oxytalon_model::Origin,
        spec: AccessSpec,
    ) -> Result<AccessReport, oxytalon_model::Error> {
        use oxytalon_model::Error;
        if spec.flows.is_empty() {
            return Err(Error::invalid("name at least one flow to replay"));
        }
        if spec.profiles.is_empty() {
            return Err(Error::invalid("name at least one test profile"));
        }
        let threshold = if spec.similarity > 0.0 {
            spec.similarity
        } else {
            DEFAULT_SIMILARITY
        };
        let limits = self.decode_limits();
        let opts = oxytalon_replay::SendOptions::new(actor.clone());
        // The kill switch: stop an agent's scan at once. Checked before each
        // send and while pacing, so a stopped scan cannot keep hammering.
        let agent = matches!(actor, oxytalon_model::Origin::Agent(_));
        let stop = || agent && self.agents_stopped();

        let mut report = AccessReport::default();
        for &flow_id in &spec.flows {
            if stop() {
                return Err(Error::permission_denied(KILLED));
            }
            let (target, request, _, _) =
                self.replay_source(crate::replay::ReplaySource::Flow(flow_id))?;
            let send_target = crate::active::target_for(&target);

            // Baseline: as-is, or under the named baseline profile.
            self.team.pace(&stop).await;
            let baseline_flow = match &spec.baseline_profile {
                Some(name) => {
                    let u = self.session_use(&crate::session::SessionSel::named(name.clone()))?;
                    self.session_send(&u, actor, &send_target, &request, &opts, true)
                        .await?
                        .sent
                        .flow
                }
                None => {
                    oxytalon_replay::send(self.connector(), &send_target, &request, &opts)
                        .await?
                        .flow
                }
            };
            let base_resp = crate::active::response_from_flow(&baseline_flow, &limits);
            let baseline_status = base_resp.status;
            // Record the baseline exchange so a finding's evidence can point at
            // the resource that was shared.
            let _ = self.store_flow_as(
                &baseline_flow,
                oxytalon_store::FlowSource::new("access")
                    .identity(spec.baseline_profile.as_deref())
                    .test(Some("baseline")),
            );

            let path = {
                let full =
                    oxytalon_store::path_of(&crate::active::request_target(&request)).to_string();
                full.split(';').next().unwrap_or("/").to_string()
            };

            for profile in &spec.profiles {
                if stop() {
                    return Err(Error::permission_denied(KILLED));
                }
                // The built-in unauthenticated identity sends the request
                // without a session and without credential headers.
                self.team.pace(&stop).await;
                let outcome = if profile == UNAUTHENTICATED {
                    let stripped = strip_credentials(&request);
                    oxytalon_replay::send(self.connector(), &send_target, &stripped, &opts).await
                } else {
                    let u =
                        self.session_use(&crate::session::SessionSel::named(profile.clone()))?;
                    self.session_send(&u, actor, &send_target, &request, &opts, true)
                        .await
                        .map(|r| r.sent)
                };
                let (verdict, test_status, test_flow_id) = match outcome {
                    Ok(s) if s.refusal.is_none() && s.flow.response.is_some() => {
                        let flow = s.flow;
                        let test_resp = crate::active::response_from_flow(&flow, &limits);
                        let status = test_resp.status;
                        let verdict = classify(
                            RespView {
                                status: baseline_status,
                                body: &base_resp.body,
                            },
                            Some(RespView {
                                status,
                                body: &test_resp.body,
                            }),
                            threshold,
                        );
                        let fid = self
                            .store_flow_as(
                                &flow,
                                oxytalon_store::FlowSource::new("access").identity(Some(profile)),
                            )
                            .ok();
                        (verdict, Some(status), fid)
                    }
                    _ => (
                        classify(
                            RespView {
                                status: baseline_status,
                                body: &base_resp.body,
                            },
                            None,
                            threshold,
                        ),
                        None,
                        None,
                    ),
                };

                if let AccessVerdict::SameResource { similarity } = verdict
                    && let Some(fid) = test_flow_id
                {
                    let issue = access_issue(
                        profile,
                        &path,
                        baseline_status,
                        similarity,
                        spec.expect_denied,
                    );
                    let recorded = self.store().record_access_issues(
                        &oxytalon_store::FindingFlow {
                            id: fid,
                            scheme: target.scheme,
                            host: &target.host,
                            port: target.port,
                            path: &path,
                            started_ms: oxytalon_store::now_ms(),
                        },
                        std::slice::from_ref(&issue),
                        &[Some(profile.clone())],
                        actor,
                    )?;
                    for rec in &recorded {
                        report.findings += u64::from(rec.new);
                        expectation_note(
                            self,
                            rec.finding_id,
                            actor,
                            fid,
                            spec.expect_denied,
                            similarity,
                        );
                    }
                }

                report.comparisons.push(AccessComparison {
                    flow_id,
                    profile: profile.clone(),
                    verdict,
                    baseline_status,
                    test_status,
                    test_flow_id,
                });
            }
        }
        Ok(report)
    }
}

impl crate::Engine {
    /// The replays a horizontal scan will send, per swap: `(profile, count)`,
    /// counted exactly as [`Self::horizontal_scan`]'s loop picks candidate ids,
    /// so the agent budget matches what the scan actually sends. A read (it
    /// only resolves the stored requests, sends nothing).
    pub(crate) fn horizontal_candidates(
        &self,
        spec: &HorizontalSpec,
    ) -> Result<Vec<(String, u64)>, oxytalon_model::Error> {
        let (_, request, _, _) =
            self.replay_source(crate::replay::ReplaySource::Flow(spec.flow_id))?;
        let slots = discover_ids(&request);
        let mut out = Vec::with_capacity(spec.swaps.len());
        for swap in &spec.swaps {
            let mut source_ids: Vec<DiscoveredId> = Vec::new();
            for &src in &swap.source_flows {
                let (_, src_request, _, _) =
                    self.replay_source(crate::replay::ReplaySource::Flow(src))?;
                source_ids.extend(discover_ids(&src_request));
            }
            let mut n: u64 = 0;
            for slot in &slots {
                for id in source_ids
                    .iter()
                    .filter(|id| {
                        id.slot.group == slot.slot.group && id.slot.param == slot.slot.param
                    })
                    .filter(|id| {
                        id.value != slot_value(&request, &slot.slot).as_deref().unwrap_or("")
                    })
                {
                    if apply_id(&request, &slot.slot, &id.value).is_some() {
                        n += 1;
                    }
                }
            }
            out.push((swap.profile.clone(), n));
        }
        Ok(out)
    }

    /// Send `request` as `profile` (the built-in unauthenticated identity
    /// strips credentials; anything else is a session profile). The recorded
    /// flow, when the send produced a response.
    pub(crate) async fn send_under(
        self: &std::sync::Arc<Self>,
        actor: &oxytalon_model::Origin,
        send_target: &oxytalon_replay::Target,
        request: &[u8],
        profile: &str,
        opts: &oxytalon_replay::SendOptions,
        job: Option<i64>,
    ) -> Result<Option<oxytalon_replay::Sent>, oxytalon_model::Error> {
        // A job has waited for its turn already. A synchronous scan (no job)
        // paces with the kill switch, so its wait ends the moment an agent is
        // stopped; the scan loops also check before every call here.
        if job.is_none() {
            let agent = matches!(actor, oxytalon_model::Origin::Agent(_));
            let stop = || agent && self.agents_stopped();
            self.team.pace(&stop).await;
        }
        let outcome = if profile == UNAUTHENTICATED {
            let stripped = strip_credentials(request);
            oxytalon_replay::send(self.connector(), send_target, &stripped, opts).await
        } else {
            let u = self.session_use(&crate::session::SessionSel::named(profile.to_string()))?;
            if let Some(id) = job {
                u.of_job(id);
            }
            self.session_send(&u, actor, send_target, request, opts, true)
                .await
                .map(|r| r.sent)
        };
        Ok(match outcome {
            Ok(s) if s.refusal.is_none() && s.flow.response.is_some() => Some(s),
            _ => None,
        })
    }

    /// Compare a replay against the baseline and record a finding when the
    /// same protected resource came back. Returns the comparison parts.
    #[allow(clippy::too_many_arguments)]
    fn grade(
        &self,
        base: &RespView<'_>,
        sent: Option<oxytalon_replay::Sent>,
        threshold: f64,
        identity: &str,
    ) -> (AccessVerdict, Option<u16>, Option<i64>) {
        let limits = self.decode_limits();
        match sent {
            Some(s) => {
                let flow = s.flow;
                let resp = crate::active::response_from_flow(&flow, &limits);
                let status = resp.status;
                let verdict = classify(
                    RespView {
                        status: base.status,
                        body: base.body,
                    },
                    Some(RespView {
                        status,
                        body: &resp.body,
                    }),
                    threshold,
                );
                let fid = self
                    .store_flow_as(
                        &flow,
                        oxytalon_store::FlowSource::new("access").identity(Some(identity)),
                    )
                    .ok();
                (verdict, Some(status), fid)
            }
            None => (
                classify(
                    RespView {
                        status: base.status,
                        body: base.body,
                    },
                    None,
                    threshold,
                ),
                None,
                None,
            ),
        }
    }

    /// Horizontal IDOR: replay `flow_id`'s request as each other identity
    /// with that identity's own object ids in the matching slots, and flag
    /// the replies served the same protected resource.
    pub async fn horizontal_scan(
        self: &std::sync::Arc<Self>,
        actor: &oxytalon_model::Origin,
        spec: HorizontalSpec,
    ) -> Result<HorizontalReport, oxytalon_model::Error> {
        use oxytalon_model::Error;
        if spec.swaps.is_empty() {
            return Err(Error::invalid(
                "name at least one identity and its flows to swap ids from",
            ));
        }
        for sw in &spec.swaps {
            if sw.source_flows.is_empty() {
                return Err(Error::invalid(format!(
                    "identity \"{}\" has no flows to take ids from",
                    sw.profile
                )));
            }
        }
        let threshold = if spec.similarity > 0.0 {
            spec.similarity
        } else {
            DEFAULT_SIMILARITY
        };
        let (target, request, _, _) =
            self.replay_source(crate::replay::ReplaySource::Flow(spec.flow_id))?;
        let send_target = crate::active::target_for(&target);
        let opts = oxytalon_replay::SendOptions::new(actor.clone());
        let limits = self.decode_limits();
        // The kill switch: stop an agent's scan at once.
        let agent = matches!(actor, oxytalon_model::Origin::Agent(_));
        let stop = || agent && self.agents_stopped();

        if stop() {
            return Err(Error::permission_denied(KILLED));
        }
        self.team.pace(&stop).await;
        let baseline_flow = oxytalon_replay::send(self.connector(), &send_target, &request, &opts)
            .await?
            .flow;
        let base_resp = crate::active::response_from_flow(&baseline_flow, &limits);
        let base = RespView {
            status: base_resp.status,
            body: &base_resp.body,
        };
        let _ = self.store_flow_as(
            &baseline_flow,
            oxytalon_store::FlowSource::new("access").test(Some("baseline")),
        );

        let path = {
            let full =
                oxytalon_store::path_of(&crate::active::request_target(&request)).to_string();
            full.split(';').next().unwrap_or("/").to_string()
        };
        let slots = discover_ids(&request);
        if slots.is_empty() {
            return Err(Error::invalid(
                "the request has no object ids to swap (no path segments, query parameters or JSON fields shaped like ids)",
            ));
        }

        let mut report = HorizontalReport::default();
        for swap in &spec.swaps {
            let mut source_ids: Vec<DiscoveredId> = Vec::new();
            for &src in &swap.source_flows {
                let (_, src_request, _, _) =
                    self.replay_source(crate::replay::ReplaySource::Flow(src))?;
                source_ids.extend(discover_ids(&src_request));
            }
            for slot in &slots {
                for id in source_ids
                    .iter()
                    .filter(|id| {
                        id.slot.group == slot.slot.group && id.slot.param == slot.slot.param
                    })
                    .filter(|id| {
                        id.value != slot_value(&request, &slot.slot).as_deref().unwrap_or("")
                    })
                {
                    let Some(modified) = apply_id(&request, &slot.slot, &id.value) else {
                        continue;
                    };
                    if stop() {
                        return Err(Error::permission_denied(KILLED));
                    }
                    let flow = self
                        .send_under(actor, &send_target, &modified, &swap.profile, &opts, None)
                        .await?;
                    let (verdict, test_status, test_flow_id) =
                        self.grade(&base, flow, threshold, &swap.profile);
                    if let AccessVerdict::SameResource { similarity } = verdict
                        && let Some(fid) = test_flow_id
                    {
                        let issue = idor_issue(
                            &swap.profile,
                            &path,
                            &slot.slot.label,
                            &slot_value(&request, &slot.slot).unwrap_or_default(),
                            &id.value,
                            base.status,
                            similarity,
                        );
                        let recorded = self.store().record_access_issues(
                            &oxytalon_store::FindingFlow {
                                id: fid,
                                scheme: target.scheme,
                                host: &target.host,
                                port: target.port,
                                path: &path,
                                started_ms: oxytalon_store::now_ms(),
                            },
                            std::slice::from_ref(&issue),
                            &[Some(swap.profile.clone())],
                            actor,
                        )?;
                        for rec in &recorded {
                            report.findings += u64::from(rec.new);
                        }
                    }
                    report.comparisons.push(HorizontalComparison {
                        flow_id: spec.flow_id,
                        profile: swap.profile.clone(),
                        slot: slot.slot.label.clone(),
                        was: slot_value(&request, &slot.slot).unwrap_or_default(),
                        with: id.value.clone(),
                        verdict,
                        baseline_status: base.status,
                        test_status,
                        test_flow_id,
                    });
                }
            }
        }
        Ok(report)
    }

    /// Vertical privilege checks: replay `flow_id`'s request as each lower
    /// identity (as-is, and with each other verb) and flag the replies
    /// served the same protected resource.
    pub async fn vertical_scan(
        self: &std::sync::Arc<Self>,
        actor: &oxytalon_model::Origin,
        spec: VerticalSpec,
    ) -> Result<VerticalReport, oxytalon_model::Error> {
        use oxytalon_model::Error;
        if spec.profiles.is_empty() {
            return Err(Error::invalid(
                "name at least one lower identity to replay as",
            ));
        }
        let threshold = if spec.similarity > 0.0 {
            spec.similarity
        } else {
            DEFAULT_SIMILARITY
        };
        let (target, request, _, _) =
            self.replay_source(crate::replay::ReplaySource::Flow(spec.flow_id))?;
        let send_target = crate::active::target_for(&target);
        let opts = oxytalon_replay::SendOptions::new(actor.clone());
        let limits = self.decode_limits();
        // The kill switch: stop an agent's scan at once.
        let agent = matches!(actor, oxytalon_model::Origin::Agent(_));
        let stop = || agent && self.agents_stopped();

        if stop() {
            return Err(Error::permission_denied(KILLED));
        }
        self.team.pace(&stop).await;
        let baseline_flow = oxytalon_replay::send(self.connector(), &send_target, &request, &opts)
            .await?
            .flow;
        let base_resp = crate::active::response_from_flow(&baseline_flow, &limits);
        let base = RespView {
            status: base_resp.status,
            body: &base_resp.body,
        };
        let _ = self.store_flow_as(
            &baseline_flow,
            oxytalon_store::FlowSource::new("access").test(Some("baseline")),
        );

        let path = {
            let full =
                oxytalon_store::path_of(&crate::active::request_target(&request)).to_string();
            full.split(';').next().unwrap_or("/").to_string()
        };
        let own = request_method(&request);
        let mut methods: Vec<String> = if spec.methods.is_empty() {
            COMMON_METHODS.iter().map(|s| s.to_string()).collect()
        } else {
            spec.methods.clone()
        };
        methods.retain(|m| !m.eq_ignore_ascii_case(&own));

        let mut report = VerticalReport::default();
        for profile in &spec.profiles {
            // The route itself, as the lower identity: the verb is unchanged.
            let mut variants: Vec<(String, Vec<u8>)> = vec![("route".to_string(), request.clone())];
            for m in &methods {
                variants.push((m.clone(), apply_method(&request, m)));
            }
            for (method, modified) in variants {
                if stop() {
                    return Err(Error::permission_denied(KILLED));
                }
                let flow = self
                    .send_under(actor, &send_target, &modified, profile, &opts, None)
                    .await?;
                let (verdict, test_status, test_flow_id) =
                    self.grade(&base, flow, threshold, profile);
                if let AccessVerdict::SameResource { similarity } = verdict
                    && let Some(fid) = test_flow_id
                {
                    let issue = vertical_issue(
                        profile,
                        &path,
                        &method,
                        base.status,
                        similarity,
                        spec.expect_denied,
                    );
                    let recorded = self.store().record_access_issues(
                        &oxytalon_store::FindingFlow {
                            id: fid,
                            scheme: target.scheme,
                            host: &target.host,
                            port: target.port,
                            path: &path,
                            started_ms: oxytalon_store::now_ms(),
                        },
                        std::slice::from_ref(&issue),
                        &[Some(profile.clone())],
                        actor,
                    )?;
                    for rec in &recorded {
                        report.findings += u64::from(rec.new);
                        expectation_note(
                            self,
                            rec.finding_id,
                            actor,
                            fid,
                            spec.expect_denied,
                            similarity,
                        );
                    }
                }
                report.comparisons.push(VerticalComparison {
                    flow_id: spec.flow_id,
                    profile: profile.clone(),
                    method,
                    verdict,
                    baseline_status: base.status,
                    test_status,
                    test_flow_id,
                });
            }
        }
        Ok(report)
    }
}

/// The value currently in a request's id slot.
fn slot_value(request: &[u8], slot: &IdSlot) -> Option<String> {
    discover_ids(request)
        .into_iter()
        .find(|d| &d.slot == slot)
        .map(|d| d.value)
}

/// Build the finding for another identity's object id served to the test
/// identity.
#[allow(clippy::too_many_arguments)]
fn idor_issue(
    profile: &str,
    path: &str,
    slot: &str,
    was: &str,
    with: &str,
    status: u16,
    similarity: f64,
) -> oxytalon_model::Issue {
    use oxytalon_model::{Confidence, Dedup, Evidence, Issue, Location, Severity, Taxonomy};
    Issue {
        check_id: IDOR_CHECK_ID.to_string(),
        title: "Insecure direct object reference".to_string(),
        severity: Severity::High,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        param: Some(profile.to_string()),
        description: format!(
            "Replaying this request as the identity \"{profile}\" with another identity's \
             object id in the {slot} (replacing {was} with {with}) returned HTTP {status} with a \
             response {:.0}% similar to the owner's. The object is served to an identity that \
             does not own it, so the reference is not authorized per identity.",
            similarity * 100.0
        ),
        remediation: "Check server-side that the object referenced by the id belongs to the \
             authenticated identity (or that the identity may see it) before serving it."
            .to_string(),
        evidence: Evidence {
            flow_id: None,
            location: Location::ResponseBody,
            start: None,
            end: None,
            excerpt: format!(
                "{path}: identity \"{profile}\" served HTTP {status} with {with} in the {slot} ({:.0}% similar to the owner's reply)",
                similarity * 100.0
            ),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: Some(639),
            wasc: Some(2),
            references: vec![
                "https://owasp.org/Top10/A01_2021-Broken_Access_Control/".to_string(),
                "https://portswigger.net/web-security/access-control".to_string(),
            ],
        },
    }
}

/// Build the finding for a higher-privilege route or verb served to a lower
/// identity.
fn vertical_issue(
    profile: &str,
    path: &str,
    method: &str,
    status: u16,
    similarity: f64,
    expect_denied: bool,
) -> oxytalon_model::Issue {
    use oxytalon_model::{Dedup, Evidence, Issue, Location, Taxonomy};
    let (severity, confidence, title, basis) =
        grading(expect_denied, "Vertical privilege escalation");
    let how = if method == "route" {
        "with its original method".to_string()
    } else {
        format!("with the method swapped to {method}")
    };
    Issue {
        check_id: VERTICAL_CHECK_ID.to_string(),
        title,
        severity,
        confidence,
        dedup: Dedup::Path,
        param: Some(profile.to_string()),
        description: format!(
            "Replaying this request as the lower identity \"{profile}\" {how} returned \
             HTTP {status} with a response {:.0}% similar to the original. The server serves a \
             higher-privilege request to an identity that should not have it.{basis}",
            similarity * 100.0
        ),
        remediation: "Enforce role checks server-side on this route and method, not only on \
             the pages that link to it."
            .to_string(),
        evidence: Evidence {
            flow_id: None,
            location: Location::ResponseBody,
            start: None,
            end: None,
            excerpt: format!(
                "{path}: identity \"{profile}\" served HTTP {status} {how} ({:.0}% similar)",
                similarity * 100.0
            ),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: Some(285),
            wasc: Some(2),
            references: vec![
                "https://owasp.org/Top10/A01_2021-Broken_Access_Control/".to_string(),
                "https://portswigger.net/web-security/access-control".to_string(),
            ],
        },
    }
}

/// Severity, confidence, title and a sentence on the basis of a same-resource
/// match. High only when the person said the identity should be denied;
/// otherwise Low and low confidence, since identities of the same role (or a
/// shared page) are served the same resource by design.
/// What an access scan knows about a same-resource match, as a
/// verification: an identity the scan was told should be denied was served
/// the same page (reproduced: likely); with no expectation, identities of
/// equal privilege see the same page, so it stays tentative and says how
/// to settle it.
fn expectation_note(
    engine: &crate::Engine,
    finding_id: i64,
    actor: &oxytalon_model::Origin,
    flow_id: i64,
    expect_denied: bool,
    similarity: f64,
) {
    let (outcome, note) = if expect_denied {
        (
            oxytalon_store::VerifyOutcome::Reproduced,
            format!(
                "served the same page ({:.0}% alike) to an identity the scan was told should be denied",
                similarity * 100.0
            ),
        )
    } else {
        (
            oxytalon_store::VerifyOutcome::Inconclusive,
            "no expectation given: identities of equal privilege see the same page; \
             scan again with expect_denied when the identity should be refused"
                .to_string(),
        )
    };
    crate::scan_verify::note_verification(
        engine,
        finding_id,
        actor,
        None,
        "access-expectation",
        outcome,
        &[flow_id],
        &note,
    );
}

fn grading(
    expect_denied: bool,
    title: &str,
) -> (
    oxytalon_model::Severity,
    oxytalon_model::Confidence,
    String,
    &'static str,
) {
    use oxytalon_model::{Confidence, Severity};
    if expect_denied {
        (
            Severity::High,
            Confidence::Medium,
            title.to_string(),
            " The scan was told this identity should be denied the request.",
        )
    } else {
        (
            Severity::Low,
            Confidence::Low,
            format!("{title} (unconfirmed)"),
            " The scan was not told that this identity should be denied, so this may be a \
             page every identity may see, or identities of equal privilege: confirm that it \
             should be denied, then run the scan again with the expectation set (CLI \
             --expect-denied) to rate it High.",
        )
    }
}

/// Build the finding for a resource served to a test identity it should not be.
fn access_issue(
    profile: &str,
    path: &str,
    status: u16,
    similarity: f64,
    expect_denied: bool,
) -> oxytalon_model::Issue {
    use oxytalon_model::{Dedup, Evidence, Issue, Location, Taxonomy};
    let (severity, confidence, title, basis) = grading(expect_denied, "Broken access control");
    Issue {
        check_id: CHECK_ID.to_string(),
        title,
        severity,
        confidence,
        dedup: Dedup::Path,
        param: Some(profile.to_string()),
        description: format!(
            "Replaying this request as the test identity \"{profile}\" returned \
             HTTP {status} with a response {:.0}% similar to the baseline identity's. \
             The resource appears to be served regardless of who asks, so access \
             control is not enforced for this request.{basis}",
            similarity * 100.0
        ),
        remediation: "Enforce an authorization check on this request server-side, \
             keyed to the authenticated identity and its permissions, not only to \
             the presence of a session."
            .to_string(),
        evidence: Evidence {
            flow_id: None,
            location: Location::ResponseBody,
            start: None,
            end: None,
            excerpt: format!(
                "{path}: test identity \"{profile}\" served HTTP {status}, {:.0}% similar to baseline",
                similarity * 100.0
            ),
        },
        taxonomy: Taxonomy {
            zap_alert: None,
            cwe: Some(285),
            wasc: Some(2),
            references: vec![
                "https://owasp.org/Top10/A01_2021-Broken_Access_Control/".to_string(),
                "https://portswigger.net/web-security/access-control".to_string(),
            ],
        },
    }
}

/// One place in a request where an object id sits.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct IdSlot {
    /// Human label: `path segment 3`, `query user_id`, `body order.id`.
    pub label: String,
    pub group: IdGroup,
    /// Parameter name for a query or JSON slot; `None` for a path segment.
    pub param: Option<String>,
    /// Path segment index (over the non-empty segments), for a path slot.
    pub segment: Option<usize>,
    /// JSON key path (`["order", "id"]`), for a JSON slot.
    pub keys: Option<Vec<String>>,
}

/// Which part of a request an id slot lives in. Source and victim slots are
/// paired by group (and parameter name, where there is one).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdGroup {
    Path,
    Query,
    Json,
}

/// One object id found in a request.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DiscoveredId {
    pub slot: IdSlot,
    pub value: String,
}

/// An id-shaped value: all digits (at least one, and the segment is not a
/// single small counter), or a UUID.
fn id_shaped(v: &str) -> bool {
    if v.is_empty() {
        return false;
    }
    if v.chars().all(|c| c.is_ascii_digit()) {
        return v.len() >= 3 || (v.len() > 1 && v != "0" && v != "1");
    }
    uuid_shaped(v)
}

/// 8-4-4-4-12 hex digits, lowercase or uppercase, with dashes.
fn uuid_shaped(v: &str) -> bool {
    let parts: Vec<&str> = v.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            == [
                parts[0].len(),
                parts[1].len(),
                parts[2].len(),
                parts[3].len(),
                parts[4].len(),
            ]
        && v.chars().all(|c| c == '-' || c.is_ascii_hexdigit())
}

fn id_param_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "id"
        || n == "uuid"
        || n == "guid"
        || n.ends_with("_id")
        || n.ends_with("id_")
        || n.ends_with("Id")
        || n == "key"
}

/// Split a stored request into its head bytes and body bytes. Handles LF
/// only heads too (HTTP/2 rendered heads use CRLF, but be lenient).
fn split_request(request: &[u8]) -> (&[u8], &[u8]) {
    if let Some(i) = find(request, b"\r\n\r\n") {
        return (&request[..i + 4], &request[i + 4..]);
    }
    if let Some(i) = find(request, b"\n\n") {
        return (&request[..i + 2], &request[i + 2..]);
    }
    (request, &[])
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// First line of the head (method SP target SP version for HTTP/1.x).
fn first_line(head: &[u8]) -> &[u8] {
    let end = find(head, b"\r\n")
        .or_else(|| find(head, b"\n"))
        .unwrap_or(head.len());
    &head[..end]
}

/// The request's method and target (path?query) as strings.
pub fn request_line(request: &[u8]) -> (String, String) {
    let (head, _) = split_request(request);
    let line = String::from_utf8_lossy(first_line(head));
    if line.starts_with(':') {
        // HTTP/2 rendered head: ":method: GET" and ":path: /x" lines.
        let mut method = String::new();
        let mut path = String::new();
        for l in std::str::from_utf8(head).unwrap_or("").lines() {
            if let Some(m) = l.strip_prefix(":method: ") {
                method = m.trim().to_string();
            }
            if let Some(p) = l.strip_prefix(":path: ") {
                path = p.trim().to_string();
            }
        }
        return (method, path);
    }
    let mut it = line.split_whitespace();
    (
        it.next().unwrap_or("GET").to_string(),
        it.next().unwrap_or("/").to_string(),
    )
}

/// Replace the first line of an HTTP/1.x head, or the `:method:`/`:path:`
/// lines of a rendered HTTP/2 head. The rest of the head is kept verbatim.
fn rewrite_line(request: &[u8], method: Option<&str>, target: Option<&str>) -> Vec<u8> {
    let (head, body) = split_request(request);
    let line = first_line(head);
    let rest = &head[line.len()..];
    if line.starts_with(b":") {
        let mut out = Vec::with_capacity(request.len() + 16);
        for l in std::str::from_utf8(head).unwrap_or("").lines() {
            let l = if let Some(m) = method
                && l.starts_with(":method: ")
            {
                format!(":method: {m}")
            } else if let Some(t) = target
                && l.starts_with(":path: ")
            {
                format!(":path: {t}")
            } else {
                l.to_string()
            };
            out.extend_from_slice(l.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        // `lines()` kept the head's blank line, so the head ends CRLF CRLF.
        out.extend_from_slice(body);
        return out;
    }
    let text = String::from_utf8_lossy(line);
    let mut it = text.splitn(3, ' ');
    let old_method = it.next().unwrap_or("GET");
    let old_target = it.next().unwrap_or("/");
    let version = it.next().unwrap_or("HTTP/1.1");
    let m = method.unwrap_or(old_method);
    let t = target.unwrap_or(old_target);
    let mut out = Vec::with_capacity(request.len() + 16);
    out.extend_from_slice(format!("{m} {t} {version}").as_bytes());
    out.extend_from_slice(rest);
    out.extend_from_slice(body);
    out
}

/// Set `Content-Length` on an HTTP/1.x request whose body was replaced.
fn set_content_length(request: &[u8]) -> Vec<u8> {
    let (head, body) = split_request(request);
    if head.first() == Some(&b':') {
        // HTTP/2: no Content-Length rewriting here; h2 rejects mismatched
        // lengths itself and sends are not byte-exact anyway.
        let mut out = head.to_vec();
        out.extend_from_slice(body);
        return out;
    }
    let line = first_line(head);
    let rest = &head[line.len()..];
    let mut out = Vec::with_capacity(request.len() + 32);
    out.extend_from_slice(line);
    out.extend_from_slice(rest);
    // Rebuild the remaining header lines without the old Content-Length.
    let text = String::from_utf8_lossy(rest).into_owned();
    let mut kept = String::new();
    for l in text.lines() {
        if l.is_empty() {
            break;
        }
        if l.split_once(':')
            .is_some_and(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        {
            continue;
        }
        kept.push_str(l);
        kept.push_str("\r\n");
    }
    kept.push_str(&format!("content-length: {}\r\n", body.len()));
    out.truncate(out.len() - rest.len());
    out.extend_from_slice(kept.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Object ids in a request: path segments, query parameters named like ids
/// and JSON fields named like ids, all with id-shaped values.
pub fn discover_ids(request: &[u8]) -> Vec<DiscoveredId> {
    let mut out = Vec::new();
    let (head, body) = split_request(request);
    let (method, target) = request_line(request);
    let _ = method;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target.as_str(), None),
    };
    for (i, seg) in path.split('/').filter(|s| !s.is_empty()).enumerate() {
        let decoded = pct_decode(seg);
        if id_shaped(&decoded) {
            out.push(DiscoveredId {
                slot: IdSlot {
                    label: format!("path segment {}", i + 1),
                    group: IdGroup::Path,
                    param: None,
                    segment: Some(i),
                    keys: None,
                },
                value: decoded,
            });
        }
    }
    if let Some(q) = query {
        for pair in q.split('&') {
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let (n, v) = (pct_decode(name), pct_decode(value));
            if id_param_name(&n) || id_shaped(&v) {
                out.push(DiscoveredId {
                    slot: IdSlot {
                        label: format!("query {n}"),
                        group: IdGroup::Query,
                        param: Some(n),
                        segment: None,
                        keys: None,
                    },
                    value: v,
                });
            }
        }
    }
    if head.first() == Some(&b':') || body.is_empty() {
        return out;
    }
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        let mut stack = vec![(String::new(), Vec::<String>::new(), v)];
        let mut guard = 0;
        while let Some((prefix, keys, node)) = stack.pop() {
            guard += 1;
            if guard > 10_000 {
                break;
            }
            match node {
                serde_json::Value::Object(map) => {
                    for (k, val) in map {
                        let mut kk = keys.clone();
                        kk.push(k.clone());
                        let label = if prefix.is_empty() {
                            k.clone()
                        } else {
                            format!("{prefix}.{k}")
                        };
                        match val {
                            serde_json::Value::String(s) if id_param_name(&k) || id_shaped(&s) => {
                                out.push(DiscoveredId {
                                    slot: IdSlot {
                                        label: format!("body {label}"),
                                        group: IdGroup::Json,
                                        param: Some(k.clone()),
                                        segment: None,
                                        keys: Some(kk),
                                    },
                                    value: s,
                                });
                            }
                            serde_json::Value::Number(n) if id_param_name(&k) => {
                                out.push(DiscoveredId {
                                    slot: IdSlot {
                                        label: format!("body {label}"),
                                        group: IdGroup::Json,
                                        param: Some(k.clone()),
                                        segment: None,
                                        keys: Some(kk),
                                    },
                                    value: n.to_string(),
                                });
                            }
                            serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                                stack.push((label, kk, val));
                            }
                            _ => {}
                        }
                    }
                }
                serde_json::Value::Array(items) => {
                    for val in items {
                        if matches!(
                            val,
                            serde_json::Value::Object(_) | serde_json::Value::Array(_)
                        ) {
                            stack.push((prefix.clone(), keys.clone(), val));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// Minimal percent-decoding, enough for id values.
fn pct_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok());
            if let Some(h) = hex
                && let Ok(n) = u8::from_str_radix(h, 16)
            {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Put `value` into the slot an id was discovered in. Query and path swaps
/// rewrite the target; a JSON swap rewrites the body (compact) and sets
/// `Content-Length` on HTTP/1.x. Returns `None` when the slot no longer fits.
pub fn apply_id(request: &[u8], slot: &IdSlot, value: &str) -> Option<Vec<u8>> {
    let (_, target) = request_line(request);
    match slot.group {
        IdGroup::Path => {
            let (path, query) = match target.split_once('?') {
                Some((p, q)) => (p.to_string(), Some(q.to_string())),
                None => (target.clone(), None),
            };
            let mut segs: Vec<String> = path.split('/').map(str::to_string).collect();
            let idx = slot.segment?;
            let mut seen = 0usize;
            let mut byte_idx = None;
            for (i, s) in segs.iter().enumerate() {
                if !s.is_empty() {
                    if seen == idx {
                        byte_idx = Some(i);
                        break;
                    }
                    seen += 1;
                }
            }
            let i = byte_idx?;
            segs[i] = value.to_string();
            let mut t = segs.join("/");
            if let Some(q) = query {
                t.push('?');
                t.push_str(&q);
            }
            Some(rewrite_line(request, None, Some(&t)))
        }
        IdGroup::Query => {
            let name = slot.param.as_ref()?;
            let (path, query) = target.split_once('?')?;
            let mut pairs: Vec<String> = Vec::new();
            for pair in query.split('&') {
                match pair.split_once('=') {
                    Some((n, _)) if pct_decode(n) == *name => {
                        pairs.push(format!("{n}={}", pct_encode(value)));
                    }
                    _ => pairs.push(pair.to_string()),
                }
            }
            let t = format!("{path}?{}", pairs.join("&"));
            Some(rewrite_line(request, None, Some(&t)))
        }
        IdGroup::Json => {
            let keys = slot.keys.as_ref()?;
            let (head, body) = split_request(request);
            let mut v: serde_json::Value = serde_json::from_slice(body).ok()?;
            let mut node = &mut v;
            for (i, k) in keys.iter().enumerate() {
                if i + 1 == keys.len() {
                    *node.get_mut(k)? = serde_json::Value::String(value.to_string());
                } else {
                    node = node.get_mut(k)?;
                }
            }
            let new_body = serde_json::to_vec(&v).ok()?;
            let mut out = head.to_vec();
            out.extend_from_slice(&new_body);
            Some(set_content_length(&out))
        }
    }
}

fn pct_encode(v: &str) -> String {
    let mut out = String::new();
    for b in v.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The method an HTTP/1.x or rendered HTTP/2 request uses.
pub fn request_method(request: &[u8]) -> String {
    request_line(request).0
}

/// A different verb for the same request.
pub fn apply_method(request: &[u8], method: &str) -> Vec<u8> {
    rewrite_line(request, Some(method), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(status: u16, body: &str) -> RespView<'_> {
        RespView {
            status,
            body: body.as_bytes(),
        }
    }

    #[test]
    fn identical_protected_response_is_flagged() {
        let base = r(200, "<h1>Admin</h1><p>secret dashboard for carlos</p>");
        let test = r(200, "<h1>Admin</h1><p>secret dashboard for carlos</p>");
        match classify(base, Some(test), DEFAULT_SIMILARITY) {
            AccessVerdict::SameResource { similarity } => assert!(similarity >= 0.99),
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn a_forbidden_reply_is_enforced() {
        let base = r(200, "<h1>Admin</h1>");
        assert_eq!(
            classify(base, Some(r(403, "Forbidden")), DEFAULT_SIMILARITY),
            AccessVerdict::Enforced
        );
    }

    #[test]
    fn a_login_redirect_is_enforced() {
        let base = r(200, "<h1>Admin</h1>");
        assert_eq!(
            classify(base, Some(r(302, "")), DEFAULT_SIMILARITY),
            AccessVerdict::Enforced
        );
    }

    #[test]
    fn each_identitys_own_data_is_not_flagged() {
        // Same template, different account data: lower similarity, not flagged.
        let base = r(
            200,
            "<h1>Account</h1><p>Name: Alice</p><p>Email: alice@site.test</p><p>Balance: 4211</p>",
        );
        let test = r(
            200,
            "<h1>Account</h1><p>Name: Bob</p><p>Email: bob@other.test</p><p>Balance: 7</p>",
        );
        match classify(base, Some(test), DEFAULT_SIMILARITY) {
            AccessVerdict::Different { .. } => {}
            v => panic!("expected Different, got {v:?}"),
        }
    }

    #[test]
    fn an_unsuccessful_baseline_is_skipped() {
        let base = r(404, "not found");
        assert_eq!(
            classify(base, Some(r(404, "not found")), DEFAULT_SIMILARITY),
            AccessVerdict::BaselineNotProtected
        );
    }

    #[test]
    fn a_failed_replay_is_an_error() {
        let base = r(200, "<h1>Admin</h1>");
        assert_eq!(
            classify(base, None, DEFAULT_SIMILARITY),
            AccessVerdict::TestError
        );
    }

    #[test]
    fn similarity_is_symmetric_and_bounded() {
        assert_eq!(body_similarity(b"", b""), 1.0);
        assert_eq!(body_similarity(b"a b c", b"a b c"), 1.0);
        assert!(body_similarity(b"a b c d", b"a b") > 0.4);
        assert_eq!(body_similarity(b"a b c", b"x y z"), 0.0);
    }
}
