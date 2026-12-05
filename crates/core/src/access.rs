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
//! The verdict is a heuristic (statuses and body similarity), so findings are
//! Medium confidence and carry the numbers for a person to confirm. This module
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
    use oxytalon_session::Message;
    let m = Message::parse(request);
    let drop: Vec<std::ops::Range<usize>> = m
        .headers()
        .iter()
        .filter(|h| {
            let name = String::from_utf8_lossy(&m.raw[h.name.clone()]).to_ascii_lowercase();
            CREDENTIAL_HEADERS.contains(&name.as_str())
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

        let mut report = AccessReport::default();
        for &flow_id in &spec.flows {
            let (target, request, _, _) =
                self.replay_source(crate::replay::ReplaySource::Flow(flow_id))?;
            let send_target = crate::active::target_for(&target);

            // Baseline: as-is, or under the named baseline profile.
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
            let _ = self.store().insert_flow(&baseline_flow);

            let path = {
                let full =
                    oxytalon_store::path_of(&crate::active::request_target(&request)).to_string();
                full.split(';').next().unwrap_or("/").to_string()
            };

            for profile in &spec.profiles {
                // The built-in unauthenticated identity sends the request
                // without a session and without credential headers.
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
                        let fid = self.store().insert_flow(&flow).ok().map(|f| f.0);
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
                    let issue = access_issue(profile, &path, baseline_status, similarity);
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

/// Build the finding for a resource served to a test identity it should not be.
fn access_issue(profile: &str, path: &str, status: u16, similarity: f64) -> oxytalon_model::Issue {
    use oxytalon_model::{Confidence, Dedup, Evidence, Issue, Location, Severity, Taxonomy};
    Issue {
        check_id: CHECK_ID.to_string(),
        title: "Broken access control".to_string(),
        severity: Severity::High,
        confidence: Confidence::Medium,
        dedup: Dedup::Path,
        param: Some(profile.to_string()),
        description: format!(
            "Replaying this request as the test identity \"{profile}\" returned \
             HTTP {status} with a response {:.0}% similar to the baseline identity's. \
             The resource appears to be served regardless of who asks, so access \
             control is not enforced for this request.",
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
