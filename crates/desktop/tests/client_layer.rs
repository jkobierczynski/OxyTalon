//! The app's client layer against a real engine: the engine runs in this
//! process (`oxytalon_api::in_process`) with its proxy on loopback, a small
//! origin server answers, and traffic goes through the proxy over plain
//! sockets. Everything the app does goes through `Backend` and the state
//! types, exactly as the UI drives them.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxytalon_api::pb;
use oxytalon_core::SystemScopeSource;
use oxytalon_desktop::bytes::ByteBuffer;
use oxytalon_desktop::client::{Backend, ConnState, FlowPurpose, Msg, Reply};
use oxytalon_desktop::state::{History, InterceptQueue};
use oxytalon_model::scope::SystemScope;

/// An origin that records each request and answers `ok PATH`.
fn origin() -> (u16, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let seen = s2.clone();
            std::thread::spawn(move || {
                let Some(req) = read_message(&mut s) else {
                    return;
                };
                let head = String::from_utf8_lossy(&req).to_string();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                seen.lock().unwrap().push(req);
                let body = format!("ok {path}");
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });
    (port, seen)
}

/// Read one HTTP/1.1 message framed by Content-Length (or none).
fn read_message(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap_or(0));
            if buf.len() >= end + 4 + len {
                buf.truncate(end + 4 + len);
                return Some(buf);
            }
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// GET through the proxy; returns the response bytes.
fn get(proxy: &str, origin: u16, path: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        s,
        "GET http://127.0.0.1:{origin}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    read_message(&mut s).unwrap_or_default()
}

struct Harness {
    backend: Backend,
    history: History,
    queue: InterceptQueue,
}

impl Harness {
    /// Process messages (applying events to the states, and posting the
    /// history's page requests) until `pick` returns something.
    fn wait<T>(&mut self, what: &str, mut pick: impl FnMut(&mut Self, &Msg) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            while self.backend.is_connected()
                && let Some(req) = self.history.poll()
            {
                self.backend.query(req);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let msg = self
                .backend
                .rx
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
            match &msg {
                Msg::Event(e) => match &e.kind {
                    Some(pb::event::Kind::FlowRecorded(f)) => self.history.on_flow_recorded(f.id),
                    Some(pb::event::Kind::InterceptHeld(h)) => self.queue.on_held(h),
                    Some(pb::event::Kind::InterceptReleased(r)) => self.queue.on_released(r.id),
                    _ => {}
                },
                Msg::Reply(Reply::Page(req, reply)) => self.history.on_page(req, reply.clone()),
                Msg::Reply(Reply::PageError(req, err)) => {
                    self.history
                        .on_error(req.generation, err.clone(), req.newer)
                }
                Msg::Error { op, err } if !what.contains("error") => {
                    panic!("{op} failed while waiting for {what}: {err}")
                }
                _ => {}
            }
            if let Some(t) = pick(self, &msg) {
                return t;
            }
        }
    }

    fn reply<T>(&mut self, what: &str, mut pick: impl FnMut(&Reply) -> Option<T>) -> T {
        self.wait(what, |_, m| match m {
            Msg::Reply(r) => pick(r),
            _ => None,
        })
    }

    fn ids(&self) -> Vec<i64> {
        self.history.rows.iter().map(|r| r.id).collect()
    }
}

#[test]
fn history_intercept_and_replay_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    let mut raw_client = one.client.clone();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // Setup through the API: loopback in scope, proxy on a free port.
    h.backend
        .block_on(raw_client.new_engagement(pb::NewEngagementRequest {
            name: "desktop-test".into(),
            scope: Some(pb::Scope {
                allow: vec![pb::Rule {
                    cidr: Some("127.0.0.1/32".into()),
                    ..Default::default()
                }],
                deny: vec![],
            }),
        }))
        .unwrap();
    h.backend.start_proxy("127.0.0.1:0".into());
    let proxy = h.reply("proxy", |r| match r {
        Reply::Proxy(p) if p.running => Some(p.listen.clone()),
        _ => None,
    });
    let (port, seen) = origin();

    // History paging: 5 flows, pages of 2, newest first.
    for i in 1..=5 {
        let r = get(&proxy, port, &format!("/page/{i}"));
        assert!(String::from_utf8_lossy(&r).ends_with(&format!("ok /page/{i}")));
    }
    // Let the five FlowRecorded events arrive before listing.
    let mut recorded = 0;
    h.wait("five flows recorded", |_, m| {
        if let Msg::Event(pb::Event {
            kind: Some(pb::event::Kind::FlowRecorded(_)),
            ..
        }) = m
        {
            recorded += 1;
        }
        (recorded == 5).then_some(())
    });
    h.history.page_size = 2;
    h.history.reset("", false);
    h.wait("first page", |h, _| (h.history.len() == 2).then_some(()));
    assert!(!h.history.at_end());
    h.history.want_more = true;
    h.wait("all pages", |h, _| h.history.at_end().then_some(()));
    let all = h.ids();
    assert_eq!(all.len(), 5);
    assert!(all.windows(2).all(|w| w[0] > w[1]), "newest first: {all:?}");
    let paths: Vec<String> = h.history.rows.iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths[0], "/page/5");
    assert_eq!(h.history.rows[0].http_version, "HTTP/1.1");
    assert_eq!(h.history.rows[0].status, Some(200));

    // A filter syntax error comes back with its position.
    h.history.reset("status:>>", false);
    h.wait("filter error", |h, _| h.history.filter_error.clone());
    let e = h.history.filter_error.clone().unwrap();
    assert_eq!(e.code, "invalid_argument");
    assert!(e.query_position().is_some(), "{e}");

    // Live: a new flow matching the filter appears at the top; one that
    // does not match is not shown.
    h.history.reset("path:/live*", false);
    h.wait("filtered listing", |h, _| {
        (!h.history.is_loading()).then_some(())
    });
    assert!(h.history.is_empty());
    std::thread::spawn({
        let proxy = proxy.clone();
        move || {
            get(&proxy, port, "/other");
            get(&proxy, port, "/live/1");
        }
    });
    h.wait("live flow", |h, _| (h.history.len() == 1).then_some(()));
    assert_eq!(h.history.rows[0].path, "/live/1");

    // Intercept: hold a request, edit its bytes, forward edited.
    h.backend.set_intercept(pb::InterceptSettings {
        enabled: true,
        filter: Some("path:/held".into()),
        responses: false,
    });
    h.reply("intercept on", |r| match r {
        Reply::Intercept(s) if s.enabled => Some(()),
        _ => None,
    });
    let client = std::thread::spawn({
        let proxy = proxy.clone();
        move || get(&proxy, port, "/held")
    });
    let held = h.wait("held", |h, _| h.queue.items.first().map(|i| i.id));
    h.backend.get_intercepted(held);
    let item = h.reply("held item", |r| match r {
        Reply::InterceptItem(i) => Some(i.clone()),
        _ => None,
    });
    assert!(item.raw.starts_with(b"GET "), "{:?}", item.raw);
    // Type into the editor's text: "/held" -> "/held-edited", plus a body.
    let mut buf = ByteBuffer::new(item.raw.clone());
    let text = buf.text().to_string();
    let at = text.find("/held").unwrap() + "/held".len();
    let mut edited: String = text.clone();
    edited.insert_str(at, "-edited");
    buf.apply_edit(&edited, at + 7, true);
    // Change the method too, and append a body with a CR and a NUL.
    let mut raw = buf.bytes().to_vec();
    raw.splice(0..3, b"POST".iter().copied());
    raw.extend_from_slice(b"a\rb\x00");
    h.backend.forward(held, Some(raw), true);
    h.reply("forwarded", |r| match r {
        Reply::Released(i, "forwarded_edited") if i.id == held => Some(()),
        _ => None,
    });
    let resp = client.join().unwrap();
    assert!(String::from_utf8_lossy(&resp).ends_with("ok /held-edited"));
    h.wait("released event", |h, _| {
        (!h.queue.contains(held)).then_some(())
    });
    let at_origin = seen.lock().unwrap().last().cloned().unwrap();
    assert!(at_origin.starts_with(b"POST /held-edited HTTP/1.1\r\n"));
    assert!(at_origin.ends_with(b"\r\n\r\na\rb\x00"), "{at_origin:?}");
    assert!(
        String::from_utf8_lossy(&at_origin).contains("Content-Length: 4"),
        "update Content-Length: {}",
        String::from_utf8_lossy(&at_origin)
    );
    h.backend.set_intercept(pb::InterceptSettings::default());

    // The stored flow keeps the original next to what was sent.
    h.history.reset("path:/held*", false);
    let flow_id = h.wait("edited flow listed", |h, _| {
        h.history.rows.front().map(|r| r.id)
    });
    h.backend.get_flow(flow_id, 0, 65536, FlowPurpose::Detail);
    let flow = h.reply("flow", |r| match r {
        Reply::Flow(FlowPurpose::Detail, f) => Some(f.clone()),
        _ => None,
    });
    let orig = flow.original_request.as_ref().expect("original request");
    assert!(orig.head.as_ref().unwrap().data.starts_with(b"GET /held "));
    assert!(flow.hooks.iter().any(|k| k.action == "forwarded_edited"));

    // Replay: a session from the flow, edited and sent twice, then a diff.
    h.backend.create_replay(flow_id);
    let session = h.reply("session", |r| match r {
        Reply::ReplayCreated(s) => Some(s.clone()),
        _ => None,
    });
    let mut sends = Vec::new();
    for path in ["/replay/a", "/replay/bb"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        h.backend
            .send_replay(session.id, Some(req.into_bytes()), true, 5000);
        let sent = h.reply("sent", |r| match r {
            Reply::ReplaySent(s) => Some(s.clone()),
            _ => None,
        });
        let body = sent.response.as_ref().unwrap().body.as_ref().unwrap();
        assert_eq!(body.data, format!("ok {path}").into_bytes());
        sends.push(sent.flow.unwrap().id);
    }
    h.backend.get_replay(session.id);
    let detail = h.reply("session detail", |r| match r {
        Reply::ReplaySession(s) => Some(s.clone()),
        _ => None,
    });
    assert_eq!(detail.sends.len(), 2);
    assert!(
        detail
            .session
            .unwrap()
            .request
            .starts_with(b"GET /replay/bb ")
    );
    h.backend.diff(sends[0], sends[1], false);
    let d = h.reply("diff", |r| match r {
        Reply::Diff(d) => Some(d.clone()),
        _ => None,
    });
    assert!(!d.identical);
    let rows = oxytalon_desktop::diff::rows(&d);
    assert!(
        rows.iter()
            .any(|r| r.kind == oxytalon_desktop::diff::Kind::Changed)
    );

    // Out of scope: the error reaches the app with its code.
    h.backend
        .block_on(
            raw_client.update_replay_session(pb::UpdateReplaySessionRequest {
                session: session.id.to_string(),
                url: Some("http://10.255.255.1:80".into()),
                ..Default::default()
            }),
        )
        .unwrap();
    h.backend.send_replay(session.id, None, false, 2000);
    let err = h.wait("out_of_scope error", |_, m| match m {
        Msg::Error {
            op: "SendReplay",
            err,
        } => Some(err.clone()),
        _ => None,
    });
    assert_eq!(err.code, "out_of_scope", "{err}");

    h.backend.close();
    h.backend.block_on(one.finish());
}

/// The Agent view's calls: an agent's send waits in the queue, the app
/// sees it live with its exact bytes, approves it (the send happens as the
/// agent), rejects another with a reason, changes the policy and uses the
/// kill switch.
#[test]
fn agent_approvals_through_the_client_layer() {
    use oxytalon_desktop::state::Agents;

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    let mut raw = one.client.clone();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let (port, seen) = origin();
    h.backend
        .block_on(raw.new_engagement(pb::NewEngagementRequest {
            name: "agents".into(),
            scope: Some(pb::Scope {
                allow: vec![pb::Rule {
                    cidr: Some("127.0.0.1/32".into()),
                    ..Default::default()
                }],
                deny: vec![],
            }),
        }))
        .unwrap();
    fn as_agent<T>(m: T) -> tonic::Request<T> {
        let mut r = tonic::Request::new(m);
        r.metadata_mut()
            .insert(oxytalon_api::ACTOR_KEY, "agent:helper".parse().unwrap());
        r
    }
    let request = format!("GET /from-agent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    h.backend
        .block_on(
            raw.create_replay_session(as_agent(pb::CreateReplaySessionRequest {
                name: "probe".into(),
                source: Some(pb::create_replay_session_request::Source::Raw(
                    pb::RawReplaySource {
                        url: format!("http://127.0.0.1:{port}"),
                        request: request.clone().into_bytes(),
                        sni: None,
                        http_version: None,
                    },
                )),
            })),
        )
        .unwrap();
    let send = |raw: &mut oxytalon_api::Client, h: &Harness| {
        let s = h
            .backend
            .block_on(raw.send_replay(as_agent(pb::SendReplayRequest {
                session: "probe".into(),
                ..Default::default()
            })))
            .unwrap_err();
        assert_eq!(
            oxytalon_api::from_status(&s).code.as_str(),
            "pending_approval"
        );
        oxytalon_api::approval_id(&s).expect("approval id")
    };
    let mut agents = Agents::default();

    // The agent asks; the app hears it and lists it.
    let first = send(&mut raw, &h);
    h.wait("approval requested", |_, m| match m {
        Msg::Event(pb::Event {
            kind: Some(pb::event::Kind::ApprovalRequested(r)),
            actor,
            ..
        }) if r.id == first => {
            assert_eq!(actor, "agent:helper");
            Some(())
        }
        _ => None,
    });
    h.backend.list_approvals();
    let list = h.reply("approvals", |r| match r {
        Reply::Approvals(l) => Some(l.clone()),
        _ => None,
    });
    agents.on_list(list);
    assert_eq!(agents.pending_count(), 1);
    assert!(
        agents.approvals[0].request.is_empty(),
        "no bytes in listings"
    );
    h.backend.get_approval(first);
    let a = h.reply("approval", |r| match r {
        Reply::Approval(a) => Some(a.clone()),
        _ => None,
    });
    assert_eq!(a.request, request.as_bytes(), "the exact bytes");
    assert_eq!(a.action, "replay.send");
    assert!(seen.lock().unwrap().is_empty());

    // Approve: the send happens, as the agent.
    h.backend.approve(first);
    let done = h.reply("approved", |r| match r {
        Reply::Decided(a) => Some(a.clone()),
        _ => None,
    });
    assert_eq!(done.state, "approved");
    let outcome = done.outcome.clone().unwrap();
    assert!(outcome.ok, "{outcome:?}");
    agents.on_approval(*done);
    assert_eq!(agents.pending_count(), 0);
    assert_eq!(seen.lock().unwrap().len(), 1);
    h.backend.agent_feed();
    let (flows, audit) = h.reply("feed", |r| match r {
        Reply::AgentFeed(f, a) => Some((f.clone(), a.clone())),
        _ => None,
    });
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].origin, "agent:helper");
    assert_eq!(Some(flows[0].id), outcome.flow_id);
    agents.set_feed(&flows, &audit);
    assert!(agents.feed.iter().any(|e| e.flow_id == outcome.flow_id));
    assert!(
        agents
            .feed
            .iter()
            .any(|e| e.text.starts_with("approval.approve"))
    );

    // Reject with a reason.
    let second = send(&mut raw, &h);
    h.backend.reject(second, "not now".into());
    let rej = h.reply("rejected", |r| match r {
        Reply::Decided(a) => Some(a.clone()),
        _ => None,
    });
    assert_eq!(
        (rej.state.as_str(), rej.reason.as_deref()),
        ("rejected", Some("not now"))
    );
    // Deciding twice is an error with its code.
    h.backend.approve(second);
    let err = h.wait("conflict error", |_, m| match m {
        Msg::Error { op: "Approve", err } => Some(err.clone()),
        _ => None,
    });
    assert_eq!(err.code, "conflict");

    // Policy and kill switch.
    h.backend.set_agent_policy(Some("auto".into()), Some(5));
    let p = h.reply("policy", |r| match r {
        Reply::AgentPolicy(p) => Some(p.clone()),
        _ => None,
    });
    assert_eq!((p.mode.as_str(), p.max_requests_per_hour), ("auto", 5));
    assert_eq!(p.usage[0].requests_last_hour, 1);
    let third = h
        .backend
        .block_on(raw.send_replay(as_agent(pb::SendReplayRequest {
            session: "probe".into(),
            ..Default::default()
        })));
    assert!(third.is_ok(), "auto: sent without asking");
    h.backend.stop_agents("checking something".into());
    let p = h.reply("stopped", |r| match r {
        Reply::AgentPolicy(p) if p.stopped => Some(p.clone()),
        _ => None,
    });
    assert_eq!(p.stop_reason.as_deref(), Some("checking something"));
    let s = h
        .backend
        .block_on(raw.status(as_agent(pb::StatusRequest {})))
        .unwrap_err();
    assert_eq!(
        oxytalon_api::from_status(&s).code.as_str(),
        "permission_denied"
    );
    h.backend.resume_agents();
    h.reply("resumed", |r| match r {
        Reply::AgentPolicy(p) if !p.stopped => Some(()),
        _ => None,
    });
    assert!(
        h.backend
            .block_on(raw.status(as_agent(pb::StatusRequest {})))
            .is_ok()
    );

    h.backend.close();
    h.backend.block_on(one.finish());
}
