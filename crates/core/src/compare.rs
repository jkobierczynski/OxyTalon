//! The Comparer: compare responses with [`oxytalon_compare`], either stored
//! flows (sends nothing) or one request replayed under several identities
//! (session profiles, the built-in `unauthenticated` one, the request as
//! captured), each optionally several times for timing.
//!
//! Both give a [`CompareReport`]: the baseline row first, then one row per
//! other response with its comparison against the baseline: verdict,
//! what differs (status, headers, body, structure, timing), word diff,
//! structural paths and bytes, dynamic values (timestamps, request ids,
//! CSRF tokens) ignored.

use std::sync::Arc;

use oxytalon_model::{Error, Origin};
use oxytalon_replay::SendOptions;
use serde::Serialize;

pub use oxytalon_compare::{
    Comparison, Options as CompareOptions, Report as CompareReport, Row as CompareRow, Verdict,
};

use crate::Engine;
use crate::access::{UNAUTHENTICATED, strip_credentials};
use crate::jobs::JobSource;

/// Most flows compared at once.
pub const MAX_FLOWS: usize = 50;
/// Most identities, besides the baseline.
pub const MAX_IDENTITIES: usize = 10;
/// Most sends per identity.
pub const MAX_REPEAT: u32 = 10;
/// Most results a job's clustering reads (the first ones, by index).
pub const MAX_CLUSTERED: usize = 2000;
/// Bytes of each response body that clustering looks at.
pub const CLUSTER_BODY_BYTES: usize = 32 * 1024;
/// Example results listed per cluster.
pub const CLUSTER_EXAMPLES: usize = 5;

/// The baseline label when the request is sent as captured.
pub const AS_CAPTURED: &str = "as captured";

/// Replay one request under several identities and compare.
#[derive(Debug, Clone)]
pub struct IdentitySpec {
    pub source: JobSource,
    /// Session profile names; `unauthenticated` is the built-in anonymous
    /// identity (no session, no `Cookie` or `Authorization` header).
    pub identities: Vec<String>,
    /// The baseline's identity; `None` sends the request as captured.
    pub baseline: Option<String>,
    /// Sends per identity (the first response's content is compared; the
    /// median time is used for timing).
    pub repeat: u32,
    pub options: CompareOptions,
}

impl IdentitySpec {
    pub fn validate(&self) -> Result<(), Error> {
        if self.identities.is_empty() {
            return Err(Error::invalid(
                "name at least one identity to compare with (a session profile or unauthenticated)",
            ));
        }
        if self.identities.len() > MAX_IDENTITIES {
            return Err(Error::invalid(format!(
                "at most {MAX_IDENTITIES} identities at once"
            )));
        }
        if self.repeat == 0 || self.repeat > MAX_REPEAT {
            return Err(Error::invalid(format!("repeat must be 1 to {MAX_REPEAT}")));
        }
        oxytalon_compare::Comparer::new(self.options.clone()).map_err(Error::invalid)?;
        Ok(())
    }

    /// Requests it sends.
    pub fn requests(&self) -> u64 {
        (self.identities.len() as u64 + 1) * u64::from(self.repeat)
    }
}

/// Cluster a job's results, as asked for.
#[derive(Debug, Clone, Default)]
pub struct ClusterSpec {
    /// Word similarity for the same kind of response (0: the default, 0.9).
    pub similarity: f64,
    /// The result to compare clusters with; `None`: the baseline (result
    /// 0) if the job sent one, else the largest cluster.
    pub reference: Option<u64>,
    pub options: CompareOptions,
}

/// A result shown as an example of its cluster.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ClusterExample {
    pub seq: u64,
    pub flow_id: Option<i64>,
    /// The payload in each insertion point (`null`: the default).
    pub payloads: Vec<Option<String>>,
    pub time_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JobCluster {
    #[serde(flatten)]
    pub cluster: oxytalon_compare::Cluster,
    /// The first few members.
    pub examples: Vec<ClusterExample>,
}

/// A job's responses grouped by kind, and its slow responses.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct JobClusters {
    pub job_id: i64,
    pub kind: String,
    /// Results with a response, clustered.
    pub analyzed: usize,
    /// Results without one (refused, failed).
    pub skipped: usize,
    /// More than [`MAX_CLUSTERED`] results: only the first were read.
    pub truncated: bool,
    pub similarity: f64,
    /// The result clusters are compared with.
    pub reference: Option<u64>,
    /// Largest first: the usual response, then the rarer kinds.
    pub clusters: Vec<JobCluster>,
    /// Results that fit no cluster once there were too many kinds.
    pub unclustered: Vec<u64>,
    pub median_ms: Option<i64>,
    /// Far slower than the median (3× and the timing threshold above it).
    pub slow: Vec<ClusterExample>,
}

/// A response's parts for comparing.
struct Loaded {
    status: Option<u16>,
    head: Vec<u8>,
    body: Vec<u8>,
    time_ms: Option<i64>,
}

/// A response to compare: label, flows, the response (if any), each send's
/// time, and why there is no response.
type Sent = (String, Vec<i64>, Option<Loaded>, Vec<i64>, Option<String>);

fn median(v: &[i64]) -> Option<i64> {
    let mut s = v.to_vec();
    s.sort_unstable();
    match s.len() {
        0 => None,
        n if n % 2 == 1 => Some(s[n / 2]),
        n => Some((s[n / 2 - 1] + s[n / 2]) / 2),
    }
}

fn compare_rows(comparer: &oxytalon_compare::Comparer, loaded: &[Sent]) -> Vec<CompareRow> {
    fn view(l: &Loaded, med: Option<i64>) -> oxytalon_compare::Response<'_> {
        oxytalon_compare::Response {
            status: l.status,
            head: &l.head,
            body: &l.body,
            time_ms: med.or(l.time_ms),
        }
    }
    let empty = Loaded {
        status: None,
        head: Vec::new(),
        body: Vec::new(),
        time_ms: None,
    };
    let base = loaded.first().and_then(|r| r.2.as_ref()).unwrap_or(&empty);
    let base_med = loaded.first().and_then(|r| median(&r.3));
    loaded
        .iter()
        .enumerate()
        .map(|(i, (label, ids, l, times, error))| {
            let med = median(times);
            CompareRow {
                label: label.clone(),
                flow_ids: ids.clone(),
                status: l.as_ref().and_then(|l| l.status),
                length: l.as_ref().map(|l| l.body.len()),
                times_ms: times.clone(),
                median_ms: med,
                error: error.clone(),
                comparison: (i > 0).then(|| {
                    comparer.compare(
                        &view(base, base_med),
                        &view(l.as_ref().unwrap_or(&empty), med),
                    )
                }),
            }
        })
        .collect()
}

impl Engine {
    /// The response of stored flow `id`, body decoded.
    fn load_response(&self, id: i64) -> Result<(String, Loaded), Error> {
        let reader = self.reader();
        let f = reader.flow(id)?;
        // The request target with its query (absolute-form as it is).
        let target = if f.target.starts_with('/') {
            format!(
                "{} {}://{}:{}{}",
                f.method,
                f.scheme.as_str(),
                f.host,
                f.port,
                f.target
            )
        } else {
            format!("{} {}", f.method, f.target)
        };
        let loaded = match &f.response {
            Some(m) => {
                let raw = reader.body(m.body_hash.as_deref())?;
                let body = oxytalon_http::decode_message(
                    &m.head,
                    &raw,
                    m.body_truncated,
                    &self.decode_limits(),
                )
                .body;
                Loaded {
                    status: f.status,
                    head: m.head.clone(),
                    body,
                    time_ms: f.duration_ms,
                }
            }
            None => Loaded {
                status: None,
                head: Vec::new(),
                body: Vec::new(),
                time_ms: f.duration_ms,
            },
        };
        Ok((target, loaded))
    }

    /// Group a fuzz or race job's responses by kind and find its slow
    /// responses. Reads stored flows; sends nothing.
    pub fn cluster_job(&self, job_id: i64, spec: ClusterSpec) -> Result<JobClusters, Error> {
        self.require_module("compare")?;
        let job = self.get_job(job_id)?;
        if !matches!(job.kind.as_str(), "fuzz" | "race") {
            return Err(Error::invalid(format!(
                "job {job_id} is a {} job; clustering reads fuzz and race results",
                job.kind
            )));
        }
        if !job.config["websocket"].is_null() {
            return Err(Error::invalid(
                "a WebSocket fuzz job's flows are handshakes; its replies cannot be clustered",
            ));
        }
        let comparer =
            oxytalon_compare::Comparer::new(spec.options.clone()).map_err(Error::invalid)?;
        let mut results = Vec::new();
        let mut truncated = false;
        loop {
            // The reader is a lock: hold it per page only (loading the
            // responses below takes it again).
            let page = self.reader().job_results(
                job_id,
                &crate::jobs::JobResultQuery {
                    offset: results.len() as u64,
                    limit: crate::jobs::MAX_RESULT_LIMIT,
                    ..Default::default()
                },
            )?;
            let n = page.results.len();
            results.extend(page.results);
            if results.len() > MAX_CLUSTERED {
                results.truncate(MAX_CLUSTERED);
                truncated = true;
                break;
            }
            if n < crate::jobs::MAX_RESULT_LIMIT {
                break;
            }
        }
        results.sort_by_key(|r| r.seq);

        let mut loaded = Vec::new();
        let mut skipped = 0;
        for r in &results {
            let Some(id) = r.flow_id.filter(|_| r.status.is_some()) else {
                skipped += 1;
                continue;
            };
            let (_, mut l) = self.load_response(id)?;
            l.body.truncate(CLUSTER_BODY_BYTES);
            loaded.push((r.seq, l));
        }
        let items: Vec<oxytalon_compare::ClusterItem<'_>> = loaded
            .iter()
            .map(|(seq, l)| oxytalon_compare::ClusterItem {
                key: *seq,
                response: oxytalon_compare::Response {
                    status: l.status,
                    head: &l.head,
                    body: &l.body,
                    time_ms: l.time_ms,
                },
            })
            .collect();
        let baseline = job.config["baseline"].as_bool() == Some(true);
        let reference = spec.reference.or(baseline.then_some(0));
        let c = oxytalon_compare::cluster::cluster(&comparer, &items, reference, spec.similarity);

        let by_seq: std::collections::HashMap<u64, &oxytalon_store::JobResult> =
            results.iter().map(|r| (r.seq, r)).collect();
        let example = |seq: u64| {
            let r = by_seq.get(&seq);
            ClusterExample {
                seq,
                flow_id: r.and_then(|r| r.flow_id),
                payloads: r.map(|r| r.payloads.clone()).unwrap_or_default(),
                time_ms: r.and_then(|r| r.time_ms),
            }
        };
        let times: Vec<(u64, i64)> = loaded
            .iter()
            .filter_map(|(seq, l)| l.time_ms.map(|t| (*seq, t)))
            .collect();
        let (median_ms, slow) = oxytalon_compare::cluster::slow(&times, spec.options.timing_ms);
        Ok(JobClusters {
            job_id,
            kind: job.kind,
            analyzed: loaded.len(),
            skipped,
            truncated,
            similarity: c.similarity,
            reference: c.reference,
            clusters: c
                .clusters
                .into_iter()
                .map(|cluster| JobCluster {
                    examples: cluster
                        .members
                        .iter()
                        .take(CLUSTER_EXAMPLES)
                        .map(|&s| example(s))
                        .collect(),
                    cluster,
                })
                .collect(),
            unclustered: c.unclustered,
            median_ms,
            slow: slow.into_iter().map(example).collect(),
        })
    }

    /// Compare stored flows' responses: each against the first. Sends nothing.
    pub fn compare_flows(
        &self,
        ids: &[i64],
        options: CompareOptions,
    ) -> Result<CompareReport, Error> {
        self.require_module("compare")?;
        if ids.len() < 2 {
            return Err(Error::invalid(
                "give at least two flows: a baseline and one to compare",
            ));
        }
        if ids.len() > MAX_FLOWS {
            return Err(Error::invalid(format!("at most {MAX_FLOWS} flows at once")));
        }
        let comparer = oxytalon_compare::Comparer::new(options.clone()).map_err(Error::invalid)?;
        let mut target = String::new();
        let mut loaded = Vec::new();
        for &id in ids {
            let (t, l) = self.load_response(id)?;
            if target.is_empty() {
                target = t;
            }
            let times = l.time_ms.into_iter().collect();
            let error = l.status.is_none().then(|| "no response".to_string());
            loaded.push((format!("flow #{id}"), vec![id], Some(l), times, error));
        }
        Ok(CompareReport {
            mode: "flows".into(),
            target,
            rows: compare_rows(&comparer, &loaded),
            options,
        })
    }

    /// Replay a request under the baseline and each identity, `repeat`
    /// times each, record the exchanges, and compare each identity's
    /// response with the baseline's.
    pub async fn compare_identities(
        self: &Arc<Self>,
        actor: &Origin,
        spec: IdentitySpec,
    ) -> Result<CompareReport, Error> {
        self.require_module("compare")?;
        spec.validate()?;
        let comparer =
            oxytalon_compare::Comparer::new(spec.options.clone()).map_err(Error::invalid)?;
        let (target_s, request) = self.resolve_job_source(&spec.source)?;
        let target = crate::replay::target_of(&target_s);
        let (method, path) = crate::access::request_line(&request);
        let label = format!(
            "{method} {}://{}:{}{path}",
            target_s.scheme.as_str(),
            target_s.host,
            target_s.port
        );
        let opts = SendOptions::new(actor.clone());
        let limits = self.decode_limits();

        let mut who: Vec<(String, Option<String>)> = vec![(
            spec.baseline.clone().unwrap_or_else(|| AS_CAPTURED.into()),
            spec.baseline.clone(),
        )];
        who.extend(spec.identities.iter().map(|i| (i.clone(), Some(i.clone()))));

        let mut loaded = Vec::new();
        for (name, identity) in who {
            let session = match identity.as_deref() {
                Some(p) if p != UNAUTHENTICATED => {
                    Some(self.session_use(&crate::session::SessionSel::named(p.to_string()))?)
                }
                _ => None,
            };
            let stripped;
            let body: &[u8] = if identity.as_deref() == Some(UNAUTHENTICATED) {
                stripped = strip_credentials(&request);
                &stripped
            } else {
                &request
            };
            let (mut ids, mut times, mut first, mut error) = (Vec::new(), Vec::new(), None, None);
            for _ in 0..spec.repeat {
                if matches!(actor, Origin::Agent(_)) && self.agents_stopped() {
                    return Err(Error::new(
                        oxytalon_model::ErrorCode::PermissionDenied,
                        "agents are stopped (kill switch)",
                    ));
                }
                let sent = match &session {
                    Some(u) => self
                        .session_send(u, actor, &target, body, &opts, true)
                        .await
                        .map(|s| s.sent),
                    None => oxytalon_replay::send(self.connector(), &target, body, &opts).await,
                };
                match sent {
                    Err(e) => error = Some(e.message),
                    Ok(s) => {
                        if let Some(r) = &s.refusal {
                            error = Some(format!("refused by scope: {}", r.message));
                            break;
                        }
                        let flow = s.flow;
                        let src = oxytalon_store::FlowSource::new("compare").identity(Some(&name));
                        if let Ok(id) = self.store_flow_as(&flow, src) {
                            ids.push(id);
                        }
                        if let Some(ms) = flow.duration_ms {
                            times.push(ms);
                        }
                        match &flow.response {
                            Some(resp) if first.is_none() => {
                                let decoded = oxytalon_http::decode_message(
                                    &resp.head,
                                    &resp.body,
                                    resp.body_truncated,
                                    &limits,
                                );
                                first = Some(Loaded {
                                    status: flow.status,
                                    head: resp.head.clone(),
                                    body: decoded.body,
                                    time_ms: flow.duration_ms,
                                });
                            }
                            Some(_) => {}
                            None => error = flow.error.clone().or(Some("no response".into())),
                        }
                    }
                }
            }
            if first.is_some() {
                error = None;
            }
            loaded.push((name, ids, first, times, error));
        }
        Ok(CompareReport {
            mode: "identities".into(),
            target: label,
            rows: compare_rows(&comparer, &loaded),
            options: spec.options,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::median;

    #[test]
    fn medians() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[5, 1, 9]), Some(5));
        assert_eq!(median(&[4, 1, 9, 2]), Some(3));
    }
}
