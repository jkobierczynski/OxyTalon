use super::*;
use crate::flows::Page;
use crate::{FLOW_COMPONENTS, FlowSource, Query, SessionFlowLink, Store};
use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme};

const MIN: i64 = 60_000;

fn me() -> Origin {
    Origin::User("t".into())
}

fn bot() -> Origin {
    Origin::Agent("bot".into())
}

struct Lab {
    _dir: tempfile::TempDir,
    s: Store,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::create(dir.path()).unwrap();
        Self { _dir: dir, s }
    }

    fn sent(&mut self, who: Origin, component: &str, host: &str, at: i64) -> i64 {
        self.sent_with(who, FlowSource::new(component), host, at, Some(200))
    }

    fn sent_with(
        &mut self,
        who: Origin,
        source: FlowSource,
        host: &str,
        at: i64,
        status: Option<u16>,
    ) -> i64 {
        let empty = |head: Vec<u8>| CapturedMessage {
            head,
            body: vec![],
            body_truncated: false,
            trailers: vec![],
        };
        let id = self
            .s
            .insert_flow(&NewFlow {
                origin: who,
                scheme: Scheme::Https,
                host: host.into(),
                port: 443,
                ip: None,
                http_version: HttpVersion::Http11,
                method: "GET".into(),
                target: format!("/{at}"),
                request: empty(b"GET / HTTP/1.1\r\n\r\n".to_vec()),
                response: status.map(|s| empty(format!("HTTP/1.1 {s} X\r\n\r\n").into_bytes())),
                status,
                started_ms: at,
                ttfb_ms: None,
                duration_ms: Some(1),
                tls: None,
                error: status.is_none().then(|| "out of scope: no".into()),
                original_request: None,
                original_response: None,
                hooks: vec![],
            })
            .unwrap()
            .0;
        self.s.tag_flow(id, &source).unwrap();
        id
    }

    fn job(&mut self, kind: &str) -> i64 {
        let none = serde_json::json!({});
        self.s
            .create_job(&me(), kind, "https://a.test", b"", &none, 1, "x", &none)
            .unwrap()
            .id
    }

    fn page(&self, f: &SendFilter) -> SendPage {
        self.s.flow_reader().unwrap().sends(f).unwrap()
    }

    fn runs(&self) -> Vec<SendRun> {
        self.page(&SendFilter::default()).runs
    }

    fn select(&self, query: &str) -> Vec<i64> {
        let page = Page {
            after: None,
            limit: 1000,
            oldest_first: true,
        };
        self.s
            .flow_reader()
            .unwrap()
            .query(&Query::parse(query).unwrap(), page)
            .unwrap()
            .iter()
            .map(|f| f.id)
            .collect()
    }
}

/// A component added later has to be put on one side or the other here:
/// left out of [`NOT_SENDS`], its requests outside jobs are listed.
#[test]
fn every_component_is_a_send_or_known_not_to_be() {
    let sends: Vec<&str> = FLOW_COMPONENTS
        .iter()
        .copied()
        .filter(|c| !NOT_SENDS.contains(c))
        .collect();
    assert_eq!(
        sends,
        [
            "replay",
            "access",
            "compare",
            "websocket",
            "macro",
            "workflow"
        ]
    );
}

#[test]
fn requests_that_follow_each_other_are_one_run() {
    let mut l = Lab::new();
    let a = l.sent(bot(), "replay", "a.test", 0);
    let named = FlowSource::new("replay").test(Some("login"));
    let b = l.sent_with(bot(), named, "a.test", 5 * MIN, None);
    // Somebody else, another host, another tool, and the same again later.
    l.sent(me(), "replay", "a.test", 5 * MIN);
    l.sent(bot(), "replay", "b.test", 5 * MIN);
    l.sent(bot(), "ext:probe", "a.test", 5 * MIN);
    let c = l.sent(bot(), "replay", "a.test", 14 * MIN);
    let later = l.sent(bot(), "replay", "a.test", 60 * MIN);
    let runs = l.runs();
    assert_eq!(runs.len(), 5, "{runs:#?}");
    assert_eq!(l.select(&runs[0].query), [later]);
    let run = &runs[1];
    assert_eq!(
        (run.kind.as_str(), run.actor.as_str()),
        ("replay", "agent:bot")
    );
    assert_eq!((run.first_ms, run.last_ms, run.requests), (0, 14 * MIN, 3));
    assert_eq!(run.results["2xx"], 2);
    assert_eq!(run.results["refused"], 1);
    assert_eq!(run.labels, ["login"]);
    assert_eq!((run.last_flow, run.last_path.as_str()), (c, "/840000"));
    assert_eq!(l.select(&run.query), [a, b, c]);
}

#[test]
fn jobs_browsers_and_imports_are_left_out() {
    let mut l = Lab::new();
    let job = l.job("workflow_run");
    let of_job = |c: &str| FlowSource {
        job_id: Some(job),
        ..FlowSource::new(c)
    };
    let step = l.sent_with(me(), of_job("workflow"), "a.test", 0, Some(200));
    // Sent for the job's request, though stored without the job.
    let token = l.sent(me(), "session-token", "a.test", 0);
    l.sent(Origin::Proxy, "", "a.test", 0);
    l.sent(me(), "import", "a.test", 0);
    l.s.link_session_flows(&[link(token, Some(step))]).unwrap();
    assert_eq!(l.runs(), []);
    assert_eq!(l.select(&format!("job={job}")), [step, token]);

    let debugged = l.sent(me(), "workflow", "a.test", 0);
    let runs = l.runs();
    assert_eq!(runs.len(), 1);
    assert_eq!(l.select(&runs[0].query), [debugged]);
}

fn link(flow_id: i64, main_flow_id: Option<i64>) -> SessionFlowLink {
    SessionFlowLink {
        flow_id,
        main_flow_id,
        profile_id: 1,
        profile: "admin".into(),
        macro_name: Some("login".into()),
        step: Some(1),
        role: "macro".into(),
    }
}

#[test]
fn a_macro_counts_with_the_request_it_was_sent_for() {
    let mut l = Lab::new();
    let login = l.sent(me(), "macro", "a.test", 0);
    let main = l.sent(me(), "replay", "a.test", 10);
    let by_hand = l.sent(me(), "macro", "a.test", 20);
    l.s.link_session_flows(&[link(login, Some(main)), link(by_hand, None)])
        .unwrap();
    let runs = l.runs();
    let kinds: Vec<_> = runs.iter().map(|r| (r.kind.as_str(), r.requests)).collect();
    assert_eq!(kinds, [("macro", 1), ("replay", 2)]);
    assert_eq!(l.select(&runs[1].query), [login, main]);
}

#[test]
fn filters_and_pages() {
    let mut l = Lab::new();
    for i in 0..6 {
        l.sent(me(), "replay", "a.test", i * MIN);
        l.sent(bot(), "compare", "www.b.test", i * MIN);
    }
    let count = |f: SendFilter| {
        let runs = l.page(&f).runs;
        runs.iter().map(|r| r.requests).sum::<u64>()
    };
    let d = SendFilter::default;
    assert_eq!(count(d()), 12);
    assert_eq!(
        count(SendFilter {
            origin: Some("agent".into()),
            ..d()
        }),
        6
    );
    assert_eq!(
        count(SendFilter {
            origin: Some("agent:other".into()),
            ..d()
        }),
        0
    );
    assert_eq!(
        count(SendFilter {
            kinds: vec!["replay".into()],
            ..d()
        }),
        6
    );
    assert_eq!(
        count(SendFilter {
            host: Some("B.TEST".into()),
            ..d()
        }),
        6
    );
    assert_eq!(
        count(SendFilter {
            since_ms: Some(4 * MIN),
            ..d()
        }),
        4
    );
    assert_eq!(
        count(SendFilter {
            until_ms: Some(0),
            ..d()
        }),
        2
    );

    let (mut seen, mut before) = (0, None);
    for _ in 0..3 {
        let page = l.page(&SendFilter {
            flows: 5,
            before,
            ..d()
        });
        seen += page.runs.iter().map(|r| r.requests).sum::<u64>();
        before = page.next;
    }
    assert_eq!((seen, before), (12, None));
}

/// Requests of two senders in turn give a run with a gap at every id.
#[test]
fn a_long_run_is_still_selected_by_its_query() {
    let mut l = Lab::new();
    let mut mine = Vec::new();
    for i in 0..MAX_RANGES as i64 + 5 {
        mine.push(l.sent(me(), "replay", "a.test", i));
        l.sent(bot(), "replay", "a.test", i);
    }
    let run = l.runs().into_iter().find(|r| r.actor == "user:t").unwrap();
    assert!(run.query.len() < 200, "{}", run.query);
    assert_eq!(l.select(&run.query), mine);
}
