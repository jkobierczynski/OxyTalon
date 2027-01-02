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
use oxytalon_desktop::client::{Backend, ConnState, CopyAs, DomKind, FlowPurpose, Msg, Reply};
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

    // History paging: 5 flows, pages of 2, newest first. Flows are stored
    // off the proxy's workers, so wait for each one to be recorded before
    // sending the next: ids then follow the request order.
    for i in 1..=5 {
        let r = get(&proxy, port, &format!("/page/{i}"));
        assert!(String::from_utf8_lossy(&r).ends_with(&format!("ok /page/{i}")));
        h.wait("flow recorded", |_, m| {
            matches!(
                m,
                Msg::Event(pb::Event {
                    kind: Some(pb::event::Kind::FlowRecorded(_)),
                    ..
                })
            )
            .then_some(())
        });
    }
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
        websockets: false,
        person: None,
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
    h.backend.forward(held, Some(raw), true, false);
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

    // Several at once, one of them gone already.
    let clients: Vec<_> = (0..2)
        .map(|_| {
            let proxy = proxy.clone();
            std::thread::spawn(move || get(&proxy, port, "/held"))
        })
        .collect();
    let mut ids = h.wait("two held", |h, _| {
        let ids: Vec<u64> = h.queue.items.iter().map(|i| i.id).collect();
        (ids.len() == 2).then_some(ids)
    });
    ids.push(held);
    h.backend.release_held(ids, false);
    h.reply("released together", |r| match r {
        Reply::ReleasedMany(2, 1, false) => Some(()),
        _ => None,
    });
    for c in clients {
        let resp = c.join().unwrap();
        assert!(String::from_utf8_lossy(&resp).ends_with("ok /held"));
    }
    h.backend.set_intercept(pb::InterceptSettings::default());

    // A pasted curl command becomes a session; what it cannot carry is said.
    h.backend
        .create_replay_text("curl http://127.0.0.1/pasted -H 'X-A: 1' --compressed -k".into());
    h.reply("pasted", |r| match r {
        Reply::ReplayPasted(s, _) => {
            assert!(s.request.starts_with(b"GET /pasted "));
            Some(())
        }
        _ => None,
    });

    // The stored flow keeps the original next to what was sent.
    h.history.reset("path:/held-edited", false);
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

    // A deleted session is listed as closed and opens again.
    h.backend.delete_replay(session.id);
    h.reply("session deleted", |r| match r {
        Reply::ReplayDeleted(id) if *id == session.id => Some(()),
        _ => None,
    });
    h.backend.list_replay();
    let closed = h.reply("closed sessions", |r| match r {
        Reply::ReplayClosed(l) if !l.is_empty() => Some(l.clone()),
        _ => None,
    });
    assert_eq!(closed[0].id, session.id);
    assert!(closed[0].closed_ms.is_some());
    h.backend.reopen_replay(session.id);
    let again = h.reply("session opened again", |r| match r {
        Reply::ReplayCreated(s) => Some(s.clone()),
        _ => None,
    });
    assert_eq!((again.id, &again.name), (session.id, &session.name));

    h.backend.close();
    h.backend.block_on(one.finish());
}

/// An origin answering every request with a gzip-encoded text body.
fn gzip_origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                if read_message(&mut s).is_none() {
                    return;
                }
                let body = oxytalon_http::stored::gzip(b"decoded for the desktop");
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                resp.extend_from_slice(&body);
                let _ = s.write_all(&resp);
            });
        }
    });
    port
}

/// The flow detail's "Decoded" toggle and the intercept editor's decoded
/// view get their bytes from the daemon through the client layer.
#[test]
fn decoded_bodies_through_the_client_layer() {
    use oxytalon_desktop::state::{decoded_message, decoding_label, held_bytes};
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
    h.backend
        .block_on(raw_client.new_engagement(pb::NewEngagementRequest {
            name: "decoded".into(),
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
    let port = gzip_origin();
    let resp = get(&proxy, port, "/gz");
    // The client gets the gzip stream as the origin sent it.
    let resp_text = String::from_utf8_lossy(&resp);
    assert!(resp_text.contains("Content-Encoding: gzip"), "{resp_text}");
    assert!(resp.windows(2).any(|w| w == b"\x1f\x8b"));

    h.history.reset("path:/gz", false);
    let id = h.wait("flow listed", |h, _| h.history.rows.front().map(|r| r.id));
    h.backend.get_flow(id, 0, 65536, FlowPurpose::Detail);
    let flow = h.reply("flow", |r| match r {
        Reply::Flow(FlowPurpose::Detail, f) => Some(f.clone()),
        _ => None,
    });
    let m = flow.response.unwrap();
    // Raw by default: the stored gzip bytes.
    assert!(m.body.as_ref().unwrap().data.starts_with(b"\x1f\x8b"));
    let d = m
        .decoding
        .clone()
        .expect("the detail view asks for decoding");
    assert_eq!(d.undone, ["gzip"]);
    assert_eq!(decoding_label(&d), "decoded: gzip undone");
    let shown = decoded_message(m);
    assert_eq!(shown.body.unwrap().data, b"decoded for the desktop");

    // Intercept a response and switch the editor to the decoded view.
    h.backend.set_intercept(pb::InterceptSettings {
        enabled: true,
        filter: Some("path:/held-gz".into()),
        responses: true,
        websockets: false,
        person: None,
    });
    h.reply("intercept on", |r| match r {
        Reply::Intercept(s) if s.enabled => Some(()),
        _ => None,
    });
    let client = std::thread::spawn({
        let proxy = proxy.clone();
        move || get(&proxy, port, "/held-gz")
    });
    let req = h.wait("request held", |h, _| h.queue.items.first().map(|i| i.id));
    h.backend.forward(req, None, false, false);
    let held = h.wait("response held", |h, _| {
        h.queue.items.iter().find(|i| i.id != req).map(|i| i.id)
    });
    h.backend.get_intercepted(held);
    let item = h.reply("held item", |r| match r {
        Reply::InterceptItem(i) if i.id == held => Some(i.clone()),
        _ => None,
    });
    assert!(held_bytes(&item, false).ends_with(&item.raw[item.raw.len() - 8..]));
    let decoded = held_bytes(&item, true).to_vec();
    assert!(decoded.ends_with(b"\r\n\r\ndecoded for the desktop"));
    let mut edited = decoded.clone();
    edited.truncate(edited.len() - "the desktop".len());
    edited.extend_from_slice(b"an edit");
    h.backend.forward(held, Some(edited), false, true);
    h.reply("forwarded", |r| match r {
        Reply::Released(i, "forwarded_edited") if i.id == held => Some(()),
        _ => None,
    });
    let resp = String::from_utf8(client.join().unwrap()).unwrap();
    assert!(resp.ends_with("\r\n\r\ndecoded for an edit"), "{resp}");
    assert!(!resp.contains("Content-Encoding"), "{resp}");
    h.backend.set_intercept(pb::InterceptSettings::default());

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
    // Set the session up as a person: agent create now waits for approval
    // (it is governed), and this test's subject is the agent's *send*.
    h.backend
        .block_on(
            raw.create_replay_session(tonic::Request::new(pb::CreateReplaySessionRequest {
                name: "probe".into(),
                source: Some(pb::create_replay_session_request::Source::Raw(
                    pb::RawReplaySource {
                        url: format!("http://127.0.0.1:{port}"),
                        request: request.clone().into_bytes(),
                        sni: None,
                        http_version: None,
                    },
                )),
                ..Default::default()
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
    let (flows, audit, calls) = h.reply("feed", |r| match r {
        Reply::AgentFeed(f, a, c) => Some((f.clone(), a.clone(), c.clone())),
        _ => None,
    });
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].origin, "agent:helper");
    assert_eq!(Some(flows[0].id), outcome.flow_id);
    agents.set_feed(&flows, &audit, &calls);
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

#[test]
fn fuzz_and_race_through_the_client_layer() {
    use oxytalon_desktop::app::fuzzer::{Form, Results, SetForm, SetKind, timing};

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
            name: "fuzz".into(),
            scope: Some(pb::Scope {
                allow: vec![pb::Rule {
                    cidr: Some("127.0.0.1/32".into()),
                    ..Default::default()
                }],
                deny: vec![],
            }),
        }))
        .unwrap();

    // The base request as the editor holds it, one point marked.
    let base = format!("GET /item/\u{a7}1\u{a7} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    let mut form = Form {
        url: format!("http://127.0.0.1:{port}"),
        rate: "100".into(),
        grep: "ok /item/b".into(),
        sets: vec![
            SetForm {
                list: "a\nb".into(),
                ..SetForm::default()
            },
            SetForm {
                kind: SetKind::Range,
                from: "7".into(),
                to: "8".into(),
                ..SetForm::default()
            },
        ],
        attack: "pitchfork".into(),
        ..Form::default()
    };
    let no_files = |_: &str| Err(std::io::Error::other("no files"));

    // Preview: counted, nothing sent.
    let two = base.replace(" HTTP/1.1", "?n=\u{a7}0\u{a7} HTTP/1.1");
    h.backend.start_fuzz(
        form.fuzz_request(two.into_bytes(), true, &no_files)
            .unwrap(),
    );
    let preview = h.reply("preview", |r| match r {
        Reply::JobStarted(j) => Some(j.clone()),
        _ => None,
    });
    assert_eq!((preview.id, preview.state.as_str()), (0, "preview"));
    // Pitchfork over two points: the shorter set (2), plus the baseline.
    assert_eq!(preview.total, 3);
    assert!(seen.lock().unwrap().is_empty());

    // Start: updates arrive as events until the job is done.
    form.attack = "sniper".into();
    form.sets.truncate(1);
    h.backend.start_fuzz(
        form.fuzz_request(base.clone().into_bytes(), false, &no_files)
            .unwrap(),
    );
    let job = h.reply("started", |r| match r {
        Reply::JobStarted(j) => Some(j.clone()),
        _ => None,
    });
    assert_eq!((job.kind.as_str(), job.total), ("fuzz", 3));
    h.wait("job done", |_, m| match m {
        Msg::Event(pb::Event {
            kind: Some(pb::event::Kind::JobUpdated(u)),
            ..
        }) if u.id == job.id && u.state == "done" => Some(()),
        _ => None,
    });
    let mut got: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect();
    got.sort();
    let want: Vec<String> = ["1", "a", "b"]
        .iter()
        .map(|p| format!("GET /item/{p} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"))
        .collect();
    assert_eq!(got, want, "exact bytes, payload in place");

    // Results: paged and sorted by the daemon, as the table asks.
    let mut results = Results {
        sort: "seq".into(),
        descending: true,
        ..Results::default()
    };
    let (at, req) = results.reset(Some(job.id)).unwrap();
    h.backend.list_job_results(at, req.clone());
    let page = h.reply("results", |r| match r {
        Reply::JobResults(a, p) if *a == at => Some(p.clone()),
        _ => None,
    });
    assert!(results.on_page(at, req.limit, page));
    assert!(results.complete);
    let seqs: Vec<u64> = results.rows.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, [2, 1, 0]);
    assert!(results.rows.iter().all(|r| r.status == Some(200)));
    // Seq 2 sent "b"; the others do not match.
    assert_eq!(
        results.rows[0].matches[0].value.as_deref(),
        Some("ok /item/b")
    );
    assert_eq!(results.rows[1].matches[0].value, None);
    // The flow of a row, shown in the view.
    let fid = results.rows[0].flow_id.expect("a flow");
    h.backend.get_flow(fid, 0, 1 << 16, FlowPurpose::JobResult);
    let flow = h.reply("result flow", |r| match r {
        Reply::Flow(FlowPurpose::JobResult, f) => Some(f.clone()),
        _ => None,
    });
    // The job's actor: the person running the app (`user:<OS user>`).
    assert!(job.actor.starts_with("user:"), "{}", job.actor);
    assert_eq!(flow.origin, job.actor, "flows carry the job's actor");
    // A filter syntax error is the filter's.
    results.filter = "status>>".into();
    let (at, req) = results.reset(Some(job.id)).unwrap();
    h.backend.list_job_results(at, req);
    let err = h.wait("filter error", |_, m| match m {
        Msg::Error {
            op: "ListJobResults",
            err,
        } => Some(err.clone()),
        _ => None,
    });
    results.on_error(&err);
    assert!(results.filter_error.is_some());

    // A flow becomes a base request the way replay takes it.
    h.backend.fuzz_base_from_flow(fid);
    let fb = h.reply("fuzz base", |r| match r {
        Reply::FuzzBase(b) => Some(b.clone()),
        _ => None,
    });
    assert_eq!(fb.url, format!("http://127.0.0.1:{port}"));
    assert_eq!(fb.http_version, "HTTP/1.1");
    assert!(fb.request.starts_with(b"GET /item/b HTTP/1.1\r\n"));
    // A site map node's query gives its newest flow; an empty one says so.
    h.backend.fuzz_base_from_query("path:/item/b".into());
    let fb = h.reply("fuzz base from query", |r| match r {
        Reply::FuzzBase(b) => Some(b.clone()),
        _ => None,
    });
    assert!(fb.request.starts_with(b"GET /item/b HTTP/1.1\r\n"));
    h.backend.fuzz_base_from_query("path:/nothing-here".into());
    let err = h.wait("no flow error", |_, m| match m {
        Msg::Error {
            op: "QueryFlows",
            err,
        } => Some(err.clone()),
        _ => None,
    });
    assert!(err.message.contains("no recorded request"), "{err:?}");

    // Race: copies, with per-request timing.
    seen.lock().unwrap().clear();
    form.race_count = "4".into();
    h.backend.start_race(
        form.race_request(
            b"GET /race HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
            false,
            &no_files,
        )
        .unwrap(),
    );
    let race = h.reply("race started", |r| match r {
        Reply::JobStarted(j) => Some(j.clone()),
        _ => None,
    });
    h.wait("race done", |_, m| match m {
        Msg::Event(pb::Event {
            kind: Some(pb::event::Kind::JobUpdated(u)),
            ..
        }) if u.id == race.id && !matches!(u.state.as_str(), "queued" | "running") => {
            assert_eq!(u.state, "done", "{u:?}");
            Some(())
        }
        _ => None,
    });
    assert_eq!(seen.lock().unwrap().len(), 4);
    h.backend.get_job(race.id);
    let race = h.reply("race job", |r| match r {
        Reply::Job(j) => Some(j.clone()),
        _ => None,
    });
    let summary: serde_json::Value =
        serde_json::from_str(race.summary_json.as_deref().unwrap()).unwrap();
    assert_eq!(summary["mode"], "last_byte");
    let mut results = Results {
        sort: "seq".into(),
        ..Results::default()
    };
    let (at, req) = results.reset(Some(race.id)).unwrap();
    h.backend.list_job_results(at, req.clone());
    let page = h.reply("race results", |r| match r {
        Reply::JobResults(a, p) if *a == at => Some(p.clone()),
        _ => None,
    });
    results.on_page(at, req.limit, page);
    assert_eq!(results.rows.len(), 4);
    assert!(results.rows.iter().all(|r| timing(r).ttfb_us.is_some()));

    // Script attack: a Turbo Intruder-style script drives the sending; it
    // substitutes each payload into the §…§ marker of the base request.
    seen.lock().unwrap().clear();
    h.backend.start_script_attack(pb::StartScriptAttackRequest {
        source: Some(pb::JobSource {
            source: Some(pb::job_source::Source::Raw(pb::RawReplaySource {
                url: form.url.clone(),
                request: base.clone().into_bytes(),
                sni: None,
                http_version: Some("HTTP/1.1".into()),
            })),
        }),
        code: "engine({concurrency:1, maxRequests:10});\n\
               function handleResponse(req, resp){ return resp.status != 404; }\n\
               queue('a'); queue('b');"
            .into(),
        pool: None,
        session_profile: None,
        timeout_ms: 0,
        max_duration_ms: 0,
        dry_run: false,
    });
    let script = h.reply("script started", |r| match r {
        Reply::JobStarted(j) => Some(j.clone()),
        _ => None,
    });
    assert_eq!(script.kind, "script_attack");
    h.wait("script done", |_, m| match m {
        Msg::Event(pb::Event {
            kind: Some(pb::event::Kind::JobUpdated(u)),
            ..
        }) if u.id == script.id && !matches!(u.state.as_str(), "queued" | "running") => {
            assert_eq!(u.state, "done", "{u:?}");
            Some(())
        }
        _ => None,
    });
    assert_eq!(seen.lock().unwrap().len(), 2);

    // Jobs list, and control of a finished job is a conflict.
    h.backend.list_jobs();
    let jobs = h.reply("jobs", |r| match r {
        Reply::Jobs(j) => Some(j.clone()),
        _ => None,
    });
    assert_eq!(jobs.len(), 3);
    h.backend.control_job(job.id, "cancel");
    let err = h.wait("control error", |_, m| match m {
        Msg::Error {
            op: "ControlJob",
            err,
        } => Some(err.clone()),
        _ => None,
    });
    assert_eq!(err.code, "conflict");

    // Remove one finished job, then every finished job.
    h.backend.delete_jobs(vec![job.id], false);
    let r = h.reply("jobs deleted", |r| match r {
        Reply::JobsDeleted(d) => Some(d.clone()),
        _ => None,
    });
    assert_eq!(r.deleted, vec![job.id]);
    h.backend.delete_jobs(Vec::new(), true);
    let r = h.reply("all deleted", |r| match r {
        Reply::JobsDeleted(d) => Some(d.clone()),
        _ => None,
    });
    assert_eq!(r.deleted.len(), 2);
    h.backend.list_jobs();
    let jobs = h.reply("jobs", |r| match r {
        Reply::Jobs(j) => Some(j.clone()),
        _ => None,
    });
    assert!(jobs.is_empty());

    h.backend.close();
    h.backend.block_on(one.finish());
}

/// Scope editing as the Project view and the scope actions drive it:
/// drafts validated before anything is sent, the working scope narrowing
/// only, advice from `CheckScope` per layer, a new engagement as the only
/// way to widen, and the site map over proxied and refused flows.
#[test]
fn scope_editing_and_site_map_through_the_client_layer() {
    use oxytalon_desktop::client::CheckFor;
    use oxytalon_desktop::scope::{Advice, RuleDraft, ScopeDraft, scope_change};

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

    // Validation happens before anything is sent, row by row, with the
    // daemon's own parser.
    let mut bad = ScopeDraft::default();
    bad.allow.push(RuleDraft::host("a b.test"));
    bad.allow.push(RuleDraft {
        cidr: "10.0.0/8x".into(),
        ..Default::default()
    });
    bad.allow.push(RuleDraft {
        ports: "443".into(),
        ..Default::default()
    });
    bad.deny.push(RuleDraft {
        host: "x.test".into(),
        ports: "99999".into(),
        ..Default::default()
    });
    bad.deny.push(RuleDraft {
        host: "x.test".into(),
        path: "admin".into(),
        ..Default::default()
    });
    bad.allow.push(RuleDraft::default());
    let errs = bad.errors();
    let rows: Vec<(bool, usize)> = errs.iter().map(|e| (e.allow, e.row)).collect();
    assert_eq!(
        rows,
        [(true, 0), (true, 1), (true, 2), (false, 0), (false, 1)]
    );
    assert!(
        errs[2].message.contains("needs a host or a cidr"),
        "{}",
        errs[2].message
    );
    assert!(errs[4].message.contains("start with /"));
    assert!(bad.validate().is_err());
    assert!(
        ScopeDraft::default()
            .validate()
            .unwrap_err()
            .contains("allow rule")
    );
    // Blank rows are dropped; ports split on commas and spaces.
    let mut ok = ScopeDraft::default();
    ok.allow.push(RuleDraft {
        host: " *.Lab.test ".into(),
        ports: "443, 8000-8100 8443".into(),
        ..Default::default()
    });
    ok.allow.push(RuleDraft::default());
    let s = ok.validate().unwrap();
    assert_eq!(s.allow.len(), 1);
    assert_eq!(s.allow[0].ports, ["443", "8000-8100", "8443"]);

    // No engagement yet: the daemon refuses a working scope, and every
    // address is refused by the engagement layer.
    h.backend.set_working_scope(Some(s));
    let err = h.wait("working scope error", |_, m| match m {
        Msg::Error {
            op: "SetWorkingScope",
            err,
        } => Some(err.clone()),
        _ => None,
    });
    assert!(err.message.contains("open an engagement"), "{err}");
    let check = |h: &mut Harness, host: &str| -> Advice {
        h.backend
            .check_scope(CheckFor::Host, host.into(), 443, None);
        let host = host.to_string();
        h.reply("scope check", |r| match r {
            Reply::ScopeChecked(c) if c.host == host => Some(c.result.clone()),
            _ => None,
        })
        .map(|r| Advice::from_check(&r))
        .unwrap()
    };
    assert!(matches!(
        check(&mut h, "127.0.0.1"),
        Advice::NewEngagement { .. }
    ));

    // Open the engagement the way the dialog does: loopback by cidr.
    let mut eng = ScopeDraft::default();
    eng.allow_host("127.0.0.0/8");
    // A cidr typed as a host is not a host pattern.
    assert!(eng.validate().is_err());
    let mut eng = ScopeDraft::default();
    eng.allow.push(RuleDraft {
        cidr: "127.0.0.0/8".into(),
        ..Default::default()
    });
    h.backend
        .new_engagement("labs".into(), eng.validate().unwrap());
    let e = h.reply("engagement", |r| match r {
        Reply::EngagementOpened(e) => Some(e.clone()),
        _ => None,
    });
    assert_eq!(e.name, "labs");
    assert!(matches!(check(&mut h, "127.0.0.2"), Advice::InScope));
    assert!(matches!(
        check(&mut h, "10.1.2.3"),
        Advice::NewEngagement { .. }
    ));

    // Narrow with a working scope: 127.0.0.2 is now refused by the working
    // layer, so the advice is to add it there.
    let mut w = ScopeDraft::default();
    assert!(w.allow_host("127.0.0.1"));
    assert_eq!(w.allow[0].cidr, "127.0.0.1/32");
    assert!(!w.allow_host("127.0.0.1"), "no duplicate rule");
    h.backend.set_working_scope(Some(w.validate().unwrap()));
    h.reply("working set", |r| {
        matches!(r, Reply::WorkingScopeSet(Some(_))).then_some(())
    });
    assert!(matches!(check(&mut h, "127.0.0.1"), Advice::InScope));
    assert!(matches!(
        check(&mut h, "127.0.0.2"),
        Advice::AddToWorking { .. }
    ));
    // "Add host to working scope".
    w.allow_host("127.0.0.2");
    h.backend.set_working_scope(Some(w.validate().unwrap()));
    h.reply("working set", |r| {
        matches!(r, Reply::WorkingScopeSet(Some(_))).then_some(())
    });
    assert!(matches!(check(&mut h, "127.0.0.2"), Advice::InScope));
    // "Exclude from working scope": deny wins.
    assert!(w.deny_host("127.0.0.2"));
    h.backend.set_working_scope(Some(w.validate().unwrap()));
    h.reply("working set", |r| {
        matches!(r, Reply::WorkingScopeSet(Some(_))).then_some(())
    });
    assert!(matches!(
        check(&mut h, "127.0.0.2"),
        Advice::AddToWorking { .. }
    ));
    // Allowing it again drops the deny rule that names it.
    assert!(w.allow_host("127.0.0.2"));
    assert!(w.deny.is_empty());

    // A working scope never widens: allowing 10.0.0.0/8 there leaves
    // 10.1.2.3 refused by the engagement.
    let mut wide = w.clone();
    wide.allow.push(RuleDraft {
        cidr: "10.0.0.0/8".into(),
        ..Default::default()
    });
    h.backend.set_working_scope(Some(wide.validate().unwrap()));
    h.reply("working set", |r| {
        matches!(r, Reply::WorkingScopeSet(Some(_))).then_some(())
    });
    assert!(matches!(
        check(&mut h, "10.1.2.3"),
        Advice::NewEngagement { .. }
    ));

    // "New engagement with this host added": prefilled from the current
    // engagement, the change shown, then confirmed.
    h.backend.status();
    let status = h.reply("status", |r| match r {
        Reply::Status(s) => Some(s.clone()),
        _ => None,
    });
    let current = status.scope.as_ref().unwrap().engagement.clone();
    let mut next = ScopeDraft::from_pb(current.as_ref());
    next.allow_host("10.1.2.3");
    let next = next.validate().unwrap();
    assert_eq!(
        scope_change(current.as_ref(), &next),
        ["+ allow 10.1.2.3/32"]
    );
    h.backend.new_engagement("labs + 10.1.2.3".into(), next);
    h.reply("engagement", |r| {
        matches!(r, Reply::EngagementOpened(e) if e.name == "labs + 10.1.2.3").then_some(())
    });
    // The engagement allows it now; the working scope (10.0.0.0/8) too.
    assert!(matches!(check(&mut h, "10.1.2.3"), Advice::InScope));
    h.backend.set_working_scope(None);
    h.reply("working cleared", |r| {
        matches!(r, Reply::WorkingScopeSet(None)).then_some(())
    });

    // Every change is on the record.
    let audit = h
        .backend
        .block_on(raw_client.audit(pb::AuditRequest {
            limit: 100,
            verify: true,
        }))
        .unwrap()
        .into_inner();
    let actions: Vec<&str> = audit.entries.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(
        actions.iter().filter(|a| **a == "engagement.new").count(),
        2
    );
    assert!(
        actions
            .iter()
            .filter(|a| **a == "scope.working.set")
            .count()
            >= 5
    );

    // The site map over proxied flows: three paths on 127.0.0.1 and one
    // refused host.
    let mut w = ScopeDraft::default();
    w.allow_host("127.0.0.1");
    h.backend.set_working_scope(Some(w.validate().unwrap()));
    h.reply("working set", |r| {
        matches!(r, Reply::WorkingScopeSet(Some(_))).then_some(())
    });
    h.backend.start_proxy("127.0.0.1:0".into());
    let proxy = h.reply("proxy", |r| match r {
        Reply::Proxy(p) if p.running => Some(p.listen.clone()),
        _ => None,
    });
    let (port, _) = origin();
    for path in ["/a/1", "/a/2?x=1", "/b", "/b"] {
        get(&proxy, port, path);
    }
    // Refused by the working scope before anything is sent.
    let mut s = TcpStream::connect(&proxy).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        s,
        "GET http://127.0.0.2:{port}/secret HTTP/1.1\r\nHost: 127.0.0.2:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let _ = read_message(&mut s);
    let mut recorded = 0;
    h.wait("five flows", |_, m| {
        if matches!(
            m,
            Msg::Event(pb::Event {
                kind: Some(pb::event::Kind::FlowRecorded(_)),
                ..
            })
        ) {
            recorded += 1;
        }
        (recorded == 5).then_some(())
    });
    let key = |host: Option<&str>, under: &str| oxytalon_desktop::client::SiteMapKey {
        generation: 1,
        host: host.map(str::to_string),
        under: under.into(),
        after: None,
    };
    let site = |h: &mut Harness, k: oxytalon_desktop::client::SiteMapKey, filter: &str| {
        h.backend.site_map(k.clone(), filter.into(), 1, 0);
        h.reply("site map", |r| match r {
            Reply::SiteMap(got, page) if *got == k => Some((**page).clone()),
            _ => None,
        })
    };
    let hosts = site(&mut h, key(None, ""), "").unwrap();
    let names: Vec<&str> = hosts.nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["127.0.0.1", "127.0.0.2"]);
    assert_eq!(hosts.nodes[0].flows, 4);
    assert_eq!(hosts.nodes[0].status_2xx, 4);
    assert_eq!((hosts.nodes[1].flows, hosts.nodes[1].refused), (1, 1));
    let top = site(&mut h, key(Some("127.0.0.1"), ""), "").unwrap();
    let names: Vec<(&str, u64, bool)> = top
        .nodes
        .iter()
        .map(|n| (n.name.as_str(), n.flows, n.has_children))
        .collect();
    assert_eq!(names, [("a", 2, true), ("b", 2, false)]);
    // A node's query is what the History filter gets.
    h.history.reset(&top.nodes[0].query, false);
    h.wait("node flows", |h, _| (h.history.len() == 2).then_some(()));
    let a = site(&mut h, key(Some("127.0.0.1"), "/a"), "").unwrap();
    assert_eq!(
        a.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        ["1", "2"]
    );
    // A body search is not a site map filter: the error comes back with
    // the request it answers.
    let err = site(&mut h, key(None, ""), "resp.body~ok").unwrap_err();
    assert_eq!(err.code, "invalid_argument");
}

#[test]
fn workflows_through_the_client_layer() {
    use oxytalon_desktop::client::WorkflowReply;

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let reply = |h: &mut Harness, what: &str| {
        h.wait(what, |_, m| match m {
            Msg::Reply(Reply::Workflow(r)) => Some(Ok(r.clone())),
            Msg::Error { op, err } if op.starts_with("Workflow") => {
                Some(Err(format!("{op}: {}", err.message)))
            }
            _ => None,
        })
    };

    // A bad definition: the check names the step.
    h.backend.workflow_check(
        r#"{"name":"bad","steps":[{"op":"set","var":"a","value":"{{nope}}"}]}"#.into(),
    );
    let e = reply(&mut h, "check error").unwrap_err();
    assert!(e.contains("step 1"), "{e}");

    let def = r#"{"name":"echo","steps":[
        {"op":"codec","input":"{{payload}}","ops":["base64 encode"],"into":"b"},
        {"op":"output","value":"{{b}}"}]}"#;
    h.backend.workflow_check(def.into());
    let Ok(WorkflowReply::Checked(v)) = reply(&mut h, "check") else {
        panic!("not checked")
    };
    assert_eq!(v["sends"], false, "{v}");
    h.backend.workflow_save(def.into());
    assert!(matches!(reply(&mut h, "save"), Ok(WorkflowReply::Saved(_))));
    h.backend.workflow_list();
    let Ok(WorkflowReply::List(list)) = reply(&mut h, "list") else {
        panic!("no list")
    };
    assert_eq!(list[0]["name"], "echo");

    // The starter library: list the built-ins and copy one into the project.
    h.backend.workflow_builtins();
    let Ok(WorkflowReply::Builtins(b)) = reply(&mut h, "builtins") else {
        panic!("no builtins")
    };
    assert!(b.len() >= 10, "{b:?}");
    assert!(b.iter().any(|w| w["name"] == "verb-tampering"), "{b:?}");

    // The typed data-port catalogue (DP3), for the graph editor's data ports.
    h.backend.workflow_ports();
    let Ok(WorkflowReply::Ports(p)) = reply(&mut h, "ports") else {
        panic!("no ports")
    };
    let cat = oxytalon_desktop::workflow_data::Catalogue::parse(&p);
    assert!(!cat.is_empty());
    // `each` has a `list` input and an `item` output; one-directional types.
    assert!(cat.inputs("each").iter().any(|d| d.name == "list"), "{p}");
    assert!(cat.outputs("each").iter().any(|d| d.name == "item"), "{p}");
    assert!(cat.assignable("url", "string"));
    assert!(!cat.assignable("string", "url"));

    // The right-click menu catalogue: starters with a menu block are pinned.
    h.backend.workflow_menu();
    let Ok(WorkflowReply::Menu(menu)) = reply(&mut h, "menu") else {
        panic!("no menu")
    };
    assert!(
        menu.iter()
            .any(|e| e["name"] == "test-authorization" && e["pinned"] == serde_json::json!(true)),
        "{menu:?}"
    );
    assert!(menu.iter().any(|e| e["name"] == "inspect-jwt"), "{menu:?}");

    h.backend.workflow_copy("error-stack-trace".into(), None);
    assert!(
        matches!(reply(&mut h, "copy"), Ok(WorkflowReply::Copied(v)) if v["name"] == "error-stack-trace")
    );
    h.backend.workflow_delete("error-stack-trace".into());
    assert!(matches!(
        reply(&mut h, "del copy"),
        Ok(WorkflowReply::Deleted(_))
    ));

    // A run without a flow or URL: the payload goes in, the output comes out.
    h.backend
        .workflow_run(serde_json::json!({"workflow": "echo", "payload": "hi"}));
    let Ok(WorkflowReply::Ran(r)) = reply(&mut h, "run") else {
        panic!("not run")
    };
    assert_eq!(r["report"]["status"]["state"], "completed", "{r}");
    assert_eq!(r["report"]["output"], "aGk=", "{r}");

    // Hooks: set, read back, and the hooked workflow cannot be deleted.
    h.backend.workflow_hooks_set(vec![
        serde_json::json!({"workflow": "echo", "filter": "host:a.test"}),
    ]);
    let Ok(WorkflowReply::Hooks(hooks)) = reply(&mut h, "hooks set") else {
        panic!("no hooks")
    };
    assert_eq!(hooks[0]["filter"], "host:a.test");
    h.backend.workflow_delete("echo".into());
    assert!(reply(&mut h, "delete error").is_err());
    h.backend.workflow_hooks_set(Vec::new());
    assert!(matches!(reply(&mut h, "hooks cleared"), Ok(WorkflowReply::Hooks(h)) if h.is_empty()));
    h.backend.workflow_delete("echo".into());
    assert!(matches!(reply(&mut h, "delete"), Ok(WorkflowReply::Deleted(n)) if n == "echo"));
}

#[test]
fn auth_through_the_client_layer() {
    use oxytalon_desktop::client::AuthKind;

    // The canonical jwt.io HS256 token (secret "your-256-bit-secret").
    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
         eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.\
         SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let reply = |h: &mut Harness, what: &str| {
        h.wait(what, |_, m| match m {
            Msg::Reply(Reply::Auth(kind, v)) => Some(Ok((*kind, (**v).clone()))),
            Msg::Error { op, err } if op.starts_with("Auth") => {
                Some(Err(format!("{op}: {}", err.message)))
            }
            _ => None,
        })
    };

    // Inspect and verify the jwt.io token.
    h.backend.auth_inspect_token(serde_json::json!({
        "token": JWT, "verify_key": "your-256-bit-secret",
    }));
    let (kind, v) = reply(&mut h, "inspect").unwrap();
    assert_eq!(kind, AuthKind::InspectToken);
    assert_eq!(v["alg"], "HS256", "{v}");
    assert_eq!(v["verified"], true, "{v}");

    // PKCE RFC 7636 appendix B vector.
    h.backend.auth_check_pkce(serde_json::json!({
        "verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        "challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "method": "S256",
    }));
    let (kind, v) = reply(&mut h, "pkce").unwrap();
    assert_eq!(kind, AuthKind::Pkce);
    assert_eq!(
        v["computed_challenge"], "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "{v}"
    );
    assert_eq!(v["check"]["matches"], true, "{v}");

    // Redirect-URI candidates carry the attacker host.
    h.backend.auth_redirect_mutations(serde_json::json!({
        "registered": "https://app.test/callback",
        "attacker_host": "evil.test",
    }));
    let (kind, v) = reply(&mut h, "redirect").unwrap();
    assert_eq!(kind, AuthKind::Redirect);
    let muts = v["mutations"].as_array().cloned().unwrap_or_default();
    assert!(
        muts.iter().any(|m| m["redirect_uri"]
            .as_str()
            .unwrap_or_default()
            .contains("evil.test")),
        "{v}"
    );

    // A redirect-scan preview (dry run): the job is state "preview", id 0,
    // nothing sent.
    h.backend
        .oauth_redirect_scan(pb::StartOAuthRedirectRequest {
            authorize_url: "https://app.test/authorize?response_type=code\
            &client_id=x&redirect_uri=https://app.test/callback"
                .into(),
            redirect_uri: None,
            attacker_host: "evil.test".into(),
            rate_per_s: 0.0,
            max_requests: 0,
            timeout_ms: 0,
            max_duration_ms: 0,
            session_profile: None,
            dry_run: true,
        });
    let job = h.wait("scan preview", |_, m| match m {
        Msg::Reply(Reply::AuthRedirectScan(j)) => Some(Ok((**j).clone())),
        Msg::Error { op, err } if *op == "StartOAuthRedirect" => Some(Err(err.message.clone())),
        _ => None,
    });
    let job = job.unwrap();
    assert_eq!(job.state, "preview", "{}", job.state);
    assert_eq!(job.id, 0);
    assert!(job.total > 0);
}

#[test]
fn modules_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    h.backend.get_modules();
    let list = h.wait("modules", |_, m| match m {
        Msg::Reply(Reply::Modules(l)) => Some(l.clone()),
        _ => None,
    });
    let mut mods = oxytalon_desktop::modules::Modules::default();
    // Before the daemon answers, everything is shown.
    assert!(mods.has_action("active.scan_flows") && mods.shows("workflows"));
    mods.set(list);
    let tabs: Vec<String> = mods.tabs().into_iter().map(|t| t.id).collect();
    assert_eq!(
        tabs.first().map(String::as_str),
        Some("history"),
        "{tabs:?}"
    );
    for v in ["workflows", "playbooks", "access", "findings", "comparer"] {
        assert!(tabs.iter().any(|t| t == v), "{v} missing from {tabs:?}");
    }
    // A new project: OAST, discovery and the active scanner are off.
    assert!(!mods.shows("collaborator") && !mods.shows("discovery"));
    assert!(!mods.has_action("active.scan_node"));

    // Switching one on brings its view and actions.
    for id in ["scanner.active", "oast"] {
        h.backend.set_module_enabled(id.into(), true);
        let list = h.wait("modules after enable", |_, m| match m {
            Msg::Reply(Reply::Modules(l)) => Some(l.clone()),
            _ => None,
        });
        mods.set(list);
    }
    assert!(mods.has_action("active.scan_node") && mods.shows("collaborator"));

    // The loadable list round-trips.
    h.backend
        .set_module_loadable(oxytalon_api::pb::ModuleLoadable {
            denied: vec!["oast".into()],
            allow_unsigned: false,
        });
    let l = h.wait("loadable", |_, m| match m {
        Msg::Reply(Reply::ModuleLoadable(l)) => Some(l.clone()),
        _ => None,
    });
    assert_eq!(l.denied, vec!["oast".to_string()]);
    assert!(!mods.has_action("no.such.action"));
}

#[test]
fn network_settings_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    h.backend.get_network_settings();
    let s = h.reply("network settings", |r| match r {
        Reply::Network(s) => Some(s.clone()),
        _ => None,
    });
    assert!(s.hosts.is_empty());
    h.backend.set_host_overrides(vec![pb::HostOverride {
        host: "App.Lab.test".into(),
        addresses: vec!["10.0.0.7".into()],
    }]);
    let s = h.reply("overrides set", |r| match r {
        Reply::Network(s) => Some(s.clone()),
        _ => None,
    });
    assert_eq!(s.hosts.len(), 1);
    assert_eq!(s.hosts[0].host, "app.lab.test");
    h.backend.set_upstream_proxies(vec![pb::UpstreamRule {
        host: "*".into(),
        proxy: "socks5://me:pw@127.0.0.1:1080".into(),
        has_password: false,
        keep_password: false,
    }]);
    let s = h.reply("upstream set", |r| match r {
        Reply::Network(s) => Some(s.clone()),
        _ => None,
    });
    assert_eq!(s.upstream[0].proxy, "socks5://me@127.0.0.1:1080");
    assert!(s.upstream[0].has_password);
    h.backend
        .set_tls_passthrough(vec!["*.Pinned.test:443".into()]);
    let s = h.reply("passthrough set", |r| match r {
        Reply::Network(s) => Some(s.clone()),
        _ => None,
    });
    assert_eq!(s.passthrough, vec!["*.pinned.test:443".to_string()]);
    // A client certificate from PEM files on this machine.
    let ca = tempfile::tempdir().unwrap();
    oxytalon_proxy::CertificateAuthority::load_or_create(ca.path()).unwrap();
    h.backend.add_client_certificate(
        "mtls.test".into(),
        ca.path().join("ca/ca.pem"),
        Some(ca.path().join("ca/ca.key.pem")),
    );
    let s = h.reply("certificate added", |r| match r {
        Reply::Network(s) => Some(s.clone()),
        _ => None,
    });
    assert_eq!(s.client_certs.len(), 1);
    assert_eq!(s.client_certs[0].host, "mtls.test");
    h.backend.remove_client_certificate("mtls.test".into());
    let s = h.reply("certificate removed", |r| match r {
        Reply::Network(s) => Some(s.clone()),
        _ => None,
    });
    assert!(s.client_certs.is_empty());
    // The project CA: read, export with the key, import, regenerate.
    h.backend.ca_info();
    let first = h.reply("ca info", |r| match r {
        Reply::CaInfo(i, false) => Some(i.clone()),
        _ => None,
    });
    assert!(!first.imported);
    let cert_out = dir.path().join("exp.pem");
    let key_out = dir.path().join("exp.key.pem");
    h.backend.export_ca_key(cert_out.clone(), key_out.clone());
    h.reply("ca exported", |r| match r {
        Reply::Info(t) if t.contains("private key") => Some(()),
        _ => None,
    });
    assert!(
        std::fs::read_to_string(&key_out)
            .unwrap()
            .starts_with("-----BEGIN PRIVATE KEY-----")
    );
    h.backend
        .import_ca(ca.path().join("ca/ca.pem"), ca.path().join("ca/ca.key.pem"));
    let imported = h.reply("ca imported", |r| match r {
        Reply::CaInfo(i, true) => Some(i.clone()),
        _ => None,
    });
    assert!(imported.imported);
    assert_ne!(imported.sha256, first.sha256);
    h.backend.regenerate_ca();
    let fresh = h.reply("ca regenerated", |r| match r {
        Reply::CaInfo(i, true) => Some(i.clone()),
        _ => None,
    });
    assert!(!fresh.imported);
    assert_ne!(fresh.sha256, imported.sha256);
    // Proxy listeners: save a row, start and stop it by name.
    h.backend.set_proxy_listeners(vec![pb::ProxyListener {
        name: "side".into(),
        listen: "127.0.0.1:0".into(),
        start_with_daemon: false,
        http1_only: true,
        ..Default::default()
    }]);
    let l = h.reply("listeners saved", |r| match r {
        Reply::ProxyListeners(l) => Some(l.clone()),
        _ => None,
    });
    assert_eq!(l.listeners.len(), 1);
    assert!(l.listeners[0].http1_only && l.listeners[0].running.is_empty());
    h.backend.run_proxy_listener("side".into(), true);
    let l = h.reply("listener started", |r| match r {
        Reply::ProxyListeners(l) if !l.listeners[0].running.is_empty() => Some(l.clone()),
        _ => None,
    });
    assert!(l.listeners[0].running.starts_with("127.0.0.1:"));
    h.backend.run_proxy_listener("side".into(), false);
    h.reply("listener stopped", |r| match r {
        Reply::ProxyListeners(l) if l.listeners[0].running.is_empty() => Some(()),
        _ => None,
    });
    // The menu's proxy button: with no row that starts with the daemon it
    // starts one on the address given, with one it starts that row.
    let proxy_is = |h: &mut Harness, what: &str, running: bool| {
        h.reply(what, |r| match r {
            Reply::Proxy(p) if p.running == running => Some(p.clone()),
            _ => None,
        })
    };
    h.backend.start_proxy_as_saved("127.0.0.1:0".into());
    proxy_is(&mut h, "an unsaved listener started", true);
    h.backend.proxy_listeners();
    h.reply("the saved row stays off", |r| match r {
        Reply::ProxyListeners(l) if !l.adhoc_listen.is_empty() => {
            assert!(l.listeners[0].running.is_empty());
            Some(())
        }
        _ => None,
    });
    h.backend.stop_proxy();
    proxy_is(&mut h, "all stopped", false);
    h.backend.set_proxy_listeners(vec![pb::ProxyListener {
        start_with_daemon: true,
        ..l.listeners[0].clone()
    }]);
    h.reply("row starts with the daemon", |r| match r {
        Reply::ProxyListeners(l) if l.listeners[0].start_with_daemon => Some(()),
        _ => None,
    });
    h.backend.start_proxy_as_saved(String::new());
    proxy_is(&mut h, "the saved row started", true);
    h.backend.proxy_listeners();
    h.reply("only the saved row runs", |r| match r {
        Reply::ProxyListeners(l) if !l.listeners[0].running.is_empty() => {
            assert!(l.adhoc_listen.is_empty());
            Some(())
        }
        _ => None,
    });
    h.backend.stop_proxy();
    proxy_is(&mut h, "stopped again", false);
    // History logging: read, pause, and the reply says so.
    h.backend.proxy_logging();
    let lg = h.reply("logging read", |r| match r {
        Reply::ProxyLogging(l) => Some(l.clone()),
        _ => None,
    });
    assert!(lg.is_default);
    let mut s = lg.settings.clone().unwrap();
    s.paused = true;
    h.backend.set_proxy_logging(s);
    h.reply("recording paused", |r| match r {
        Reply::ProxyLogging(l) if l.settings.as_ref().is_some_and(|s| s.paused) => Some(()),
        _ => None,
    });
    // Response modification: read, then a risky toggle refused without
    // the confirmation and saved with it.
    h.backend.response_mods();
    let rm = h.reply("response mods read", |r| match r {
        Reply::ResponseMods(m) => Some(m.clone()),
        _ => None,
    });
    assert!(
        rm.is_default
            && rm
                .catalogue
                .iter()
                .any(|i| i.id == "remove-secure" && i.risky)
    );
    let mut mods = rm.mods.clone();
    mods.iter_mut()
        .find(|m| m.id == "remove-secure")
        .unwrap()
        .enabled = true;
    h.backend.set_response_mods(mods.clone(), false);
    let code = h.wait("risky refused with an error", |_, m| match m {
        Msg::Error { op, err } if *op == "SetResponseMods" => Some(err.code.clone()),
        _ => None,
    });
    assert_eq!(code, "invalid_argument");
    h.backend.set_response_mods(mods, true);
    h.reply("risky confirmed", |r| match r {
        Reply::ResponseMods(m) if m.mods.iter().any(|m| m.id == "remove-secure" && m.enabled) => {
            Some(())
        }
        _ => None,
    });
    // HTTP version and connections: read (all off), then saved.
    h.backend.proxy_connection();
    let pc = h.reply("connection settings read", |r| match r {
        Reply::ProxyConnection(c) => Some(*c),
        _ => None,
    });
    assert!(pc.is_default && !pc.settings.unwrap().http10_requests);
    h.backend.set_proxy_connection(pb::ProxyConnectionSettings {
        http10_requests: true,
        ..Default::default()
    });
    h.reply("connection settings saved", |r| match r {
        Reply::ProxyConnection(c) if c.settings.is_some_and(|s| s.http10_requests) => Some(()),
        _ => None,
    });
    // PwnFox: on by default, switched off.
    h.backend.pwnfox();
    let pf = h.reply("pwnfox read", |r| match r {
        Reply::PwnFox(p) => Some(*p),
        _ => None,
    });
    assert!(pf.is_default && pf.settings.and_then(|s| s.enabled) == Some(true));
    h.backend.set_pwnfox(false);
    h.reply("pwnfox switched off", |r| match r {
        Reply::PwnFox(p) if p.settings.and_then(|s| s.enabled) == Some(false) => Some(()),
        _ => None,
    });
    // Collaborator Everywhere: read the defaults, then narrow the headers and
    // host globs and read them back.
    h.backend.collab_everywhere();
    let ce = h.reply("collab everywhere read", |r| match r {
        Reply::CollabEverywhere(c) => Some(c.clone()),
        _ => None,
    });
    assert!(ce.is_default && !ce.default_headers.is_empty());
    assert!(
        ce.settings
            .as_ref()
            .is_some_and(|s| s.headers == ce.default_headers)
    );
    h.backend.set_collab_everywhere(
        vec!["X-Forwarded-Host".into(), "Referer".into()],
        vec!["*.example.com".into()],
    );
    h.reply("collab everywhere saved", |r| match r {
        Reply::CollabEverywhere(c) if !c.is_default => {
            let s = c.settings.as_ref()?;
            (s.headers == ["X-Forwarded-Host", "Referer"] && s.hosts == ["*.example.com"])
                .then_some(())
        }
        _ => None,
    });
    // Defaults for new projects: a read (the file is the user's own, so
    // nothing is saved here), and an unknown section refused.
    h.backend.project_defaults();
    h.reply("defaults read", |r| match r {
        Reply::ProjectDefaults(_) => Some(()),
        _ => None,
    });
    h.backend.clear_project_defaults(vec!["scope".into()]);
    let code = h.wait("unknown section refused with an error", |_, m| match m {
        Msg::Error { op, err } if *op == "ClearProjectDefaults" => Some(err.code.clone()),
        _ => None,
    });
    assert_eq!(code, "invalid_argument");
    // A refusal comes back as an error with its code.
    h.backend.set_host_overrides(vec![pb::HostOverride {
        host: "*.lab.test".into(),
        addresses: vec!["10.0.0.7".into()],
    }]);
    let code = h.wait("refused with an error", |_, m| match m {
        Msg::Error { op, err } if *op == "SetHostOverrides" => Some(err.code.clone()),
        _ => None,
    });
    assert_eq!(code, "invalid_argument");
}

/// As the Marketplace view does it: show a registry's key, add it with that
/// key, search, review, trust, install what was reviewed, pin and go back.
#[test]
fn the_marketplace_through_the_client_layer() {
    use oxytalon_desktop::client::{MarketCall, PublisherCall};
    use oxytalon_market::index::{Candidate, INDEX_FILE, Publisher, Release, Withdraw, build};
    use oxytalon_market::{SecretKey, sha256_hex, sign};
    use serde_json::{Value, json};

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let files = dir.path().join("registry");
    let (root, acme) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    let put = |version: &str| {
        let text = oxytalon_ext::samples::manifest("loud", &["payload-generator"], &["log"])
            .replace("0.1.0", version);
        let body = oxytalon_ext::samples::logging_generator();
        let path = format!("loud/{version}");
        let at = files.join(&path);
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join("oxytalon-extension.toml"), &text).unwrap();
        std::fs::write(at.join("loud.wat"), &body).unwrap();
        let sig = sign(&acme, "Acme", "loud", version, &text, body.as_bytes()).unwrap();
        std::fs::write(at.join("oxytalon-extension.sig"), sig.to_text()).unwrap();
        Candidate {
            id: "loud".into(),
            name: "Loud".into(),
            description: "Makes noise".into(),
            categories: vec!["fuzzing".into()],
            publisher: Publisher {
                name: "Acme".into(),
                key: acme.public(),
            },
            release: Release {
                version: version.into(),
                path,
                component: "loud.wat".into(),
                manifest_sha256: sha256_hex(text.as_bytes()),
                sha256: sha256_hex(body.as_bytes()),
                size: body.len() as u64,
                permissions: vec!["log".into()],
                provides: vec!["payload-generator".into()],
                requires: Default::default(),
                released_ms: 0,
                withdrawn: None,
            },
        }
    };
    let all = vec![put("1.0.0"), put("1.1.0")];
    let index = build(None, "Lab", all, &[], oxytalon_store::now_ms(), 30).unwrap();
    std::fs::write(files.join(INDEX_FILE), index.sign(&root).unwrap()).unwrap();

    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let deadline = Instant::now() + Duration::from_secs(20);
    while !backend.is_connected() {
        assert!(Instant::now() < deadline, "not connected");
        std::thread::sleep(Duration::from_millis(10));
    }
    let wait = Duration::from_secs(30);
    let ask = |call: MarketCall, r: Value| backend.market_json(call, r).recv_timeout(wait).unwrap();

    let mut add = json!({ "name": "lab", "location": files.to_str().unwrap() });
    let v = ask(MarketCall::AddRegistry, add.clone()).unwrap();
    assert_eq!(v["added"], false, "{v}");
    add["key"] = v["registry"]["key"].clone();
    let v = ask(MarketCall::AddRegistry, add).unwrap();
    assert_eq!(v["added"], true, "{v}");
    let v = ask(MarketCall::Search, json!({ "query": "noise" })).unwrap();
    assert_eq!(v["extensions"][0]["latest"]["version"], "1.1.0", "{v}");
    let v = ask(MarketCall::Get, json!({ "id": "loud" })).unwrap();
    assert_eq!(v["extensions"][0]["versions"][1]["version"], "1.0.0", "{v}");

    // Listed is not trusted.
    let old = json!({ "id": "loud", "registry": "lab", "version": "1.0.0" });
    let v = ask(MarketCall::Review, old.clone()).unwrap();
    assert!(v["items"][0]["refused"].is_string(), "{v}");
    let mut install = old.clone();
    install["confirm"] = v["confirm"].clone();
    assert!(ask(MarketCall::Install, install.clone()).is_err());
    let key = acme.public().to_string();
    let name = "Acme".to_owned();
    backend
        .extension_publishers(PublisherCall::Trust { name, key })
        .recv_timeout(wait)
        .unwrap()
        .unwrap();
    let v = ask(MarketCall::Review, old).unwrap();
    install["confirm"] = v["confirm"].clone();
    let v = ask(MarketCall::Install, install).unwrap();
    // Neither granted nor switched on: nobody asked for it.
    assert_eq!(v["installed"][0]["enabled"], false, "{v}");
    let v = ask(MarketCall::Search, json!({ "installed": true })).unwrap();
    assert_eq!(v["extensions"][0]["installed"]["update"], true, "{v}");

    let new = json!({ "id": "loud", "registry": "lab" });
    let v = ask(MarketCall::Review, new.clone()).unwrap();
    assert_eq!(v["items"][0]["change"], "update", "{v}");
    let mut install = new;
    install["confirm"] = v["confirm"].clone();
    install["grant"] = true.into();
    install["enable"] = true.into();
    let pin = |on: bool| {
        let r = backend.pin_extension("loud".into(), on);
        r.recv_timeout(wait).unwrap().unwrap()
    };
    assert!(pin(true).pinned);
    assert!(ask(MarketCall::Install, install.clone()).is_err());
    pin(false);
    let v = ask(MarketCall::Install, install).unwrap();
    assert_eq!(v["installed"][0]["loaded"], true, "{v}");
    let x = backend
        .roll_back_extension("loud".into(), "1.0.0".into(), false)
        .recv_timeout(wait)
        .unwrap()
        .unwrap();
    assert_eq!((&*x.version, &*x.previous_version), ("1.0.0", "1.1.0"));

    let v = ask(MarketCall::Refresh, json!({ "name": null })).unwrap();
    assert_eq!(v["results"][0]["state"], "unchanged", "{v}");

    // The news behind the tab's count, and its two switches.
    let v = ask(MarketCall::Updates, json!({})).unwrap();
    assert_eq!(v["updates"][0]["version"], "1.1.0", "{v}");
    assert_eq!((&v["daily"], &v["attention"]), (&json!(false), &json!(1)));
    let v = ask(MarketCall::CheckDaily, json!({ "daily": true })).unwrap();
    assert_eq!(v["daily"], true, "{v}");
    let gone = Withdraw {
        id: "loud".into(),
        version: "1.0.0".into(),
        reason: "leaks tokens".into(),
    };
    let all = vec![put("1.0.0"), put("1.1.0")];
    let next = build(
        Some(&index),
        "Lab",
        all,
        &[gone],
        oxytalon_store::now_ms(),
        30,
    )
    .unwrap();
    std::fs::write(files.join(INDEX_FILE), next.sign(&root).unwrap()).unwrap();
    ask(MarketCall::Refresh, json!({ "name": "lab" })).unwrap();
    let v = ask(MarketCall::Updates, json!({})).unwrap();
    assert_eq!(v["withdrawn"][0]["reason"], "leaks tokens", "{v}");
    let run = json!({ "id": "loud", "version": "1.0.0", "allow": true });
    let v = ask(MarketCall::AllowWithdrawn, run).unwrap();
    assert_eq!(v["withdrawn"][0]["allowed"], true, "{v}");

    // An extension without settings has an empty form, and takes nothing.
    let v = ask(MarketCall::Settings, json!({ "id": "loud" })).unwrap();
    assert_eq!(v["settings"], json!([]), "{v}");
    let r = json!({ "id": "loud", "values": { "nope": 1 } });
    assert!(ask(MarketCall::SetSettings, r).is_err());

    ask(MarketCall::RemoveRegistry, json!({ "name": "lab" })).unwrap();
    let v = ask(MarketCall::Search, json!({})).unwrap();
    assert_eq!(v["registries"], json!([]), "{v}");
}

#[test]
fn extensions_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let bundle = dir.path().join("bundle");
    std::fs::create_dir(&bundle).unwrap();
    std::fs::write(
        bundle.join("oxytalon-extension.toml"),
        oxytalon_ext::samples::manifest("loud", &["payload-generator"], &["log"]),
    )
    .unwrap();
    std::fs::write(
        bundle.join("loud.wat"),
        oxytalon_ext::samples::logging_generator(),
    )
    .unwrap();
    let cmd_bundle = dir.path().join("cmd");
    std::fs::create_dir(&cmd_bundle).unwrap();
    std::fs::write(
        cmd_bundle.join("oxytalon-extension.toml"),
        oxytalon_ext::samples::sender_manifest("reader", "read"),
    )
    .unwrap();
    std::fs::write(
        cmd_bundle.join("reader.wat"),
        oxytalon_ext::samples::sender_command(),
    )
    .unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let list = |h: &mut Harness, what: &str| {
        h.wait(what, |_, m| match m {
            Msg::Reply(Reply::Extensions(l)) => Some(l.clone()),
            _ => None,
        })
    };
    h.backend.list_extensions();
    assert!(list(&mut h, "empty list").is_empty());
    // As the Project view installs: review the directory, then send the
    // bytes reviewed.
    use oxytalon_desktop::client::{BundleSource, PublisherCall};
    let wait = Duration::from_secs(30);
    let review = |h: &Harness, dir: &std::path::Path| {
        h.backend
            .review_extension(BundleSource::Directory(dir.to_path_buf()))
            .recv_timeout(wait)
            .unwrap()
            .unwrap()
    };
    let install = |h: &Harness, dir: &std::path::Path, grant: bool| {
        let (b, _) = review(h, dir);
        let r = h.backend.install_extension(b, grant, None);
        r.recv_timeout(wait).unwrap().map(|_| ())
    };
    let (_, v) = review(&h, &bundle);
    assert_eq!(v["permissions"][0]["capability"], "log", "{v}");
    assert!(v["refused"].is_string(), "unsigned: {v}");
    assert!(install(&h, &bundle, true).is_err());

    h.backend
        .set_module_loadable(oxytalon_api::pb::ModuleLoadable {
            denied: vec![],
            allow_unsigned: true,
        });
    h.wait("loadable", |_, m| {
        matches!(m, Msg::Reply(Reply::ModuleLoadable(_))).then_some(())
    });
    install(&h, &bundle, false).unwrap();
    h.backend.list_extensions();
    let l = list(&mut h, "installed");
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, "loud");
    assert_eq!(l[0].missing_grants, vec!["log".to_string()]);

    h.backend.grant_extension("loud".into(), vec!["log".into()]);
    assert!(list(&mut h, "granted")[0].missing_grants.is_empty());
    h.backend.set_extension_enabled("loud".into(), true);
    let l = list(&mut h, "enabled");
    assert!(l[0].enabled && l[0].loaded, "{l:?}");

    // A command (risk read: it cannot send) through the client layer.
    install(&h, &cmd_bundle, true).unwrap();
    h.backend.list_extensions();
    let l = list(&mut h, "command extension installed");
    let x = l.iter().find(|x| x.id == "reader").unwrap();
    assert_eq!(x.commands[0].risk, "read");
    h.backend.set_extension_enabled("reader".into(), true);
    list(&mut h, "command extension enabled");
    h.backend.run_extension_command(
        "reader".into(),
        "ping".into(),
        "\"http://127.0.0.1:1\"".into(),
    );
    let r = h.wait("command run", |_, m| match m {
        Msg::Reply(Reply::ExtensionCommand(r)) => Some(r.clone()),
        _ => None,
    });
    assert_eq!(r.error, "send refused");

    h.backend.extension_log("loud".into());
    let (id, lines) = h.wait("log", |_, m| match m {
        Msg::Reply(Reply::ExtensionLog(id, lines)) => Some((id.clone(), lines.clone())),
        _ => None,
    });
    assert_eq!(id, "loud");
    // Loading runs nothing, so the log may be empty; it must still answer.
    assert!(lines.len() <= 200);

    h.backend.uninstall_extension("loud".into(), true);
    assert_eq!(list(&mut h, "removed").len(), 1);

    // Signed: not trusted at first, allowed once its key is, and what gets
    // installed is what was reviewed even if the files change in between.
    let signer = oxytalon_market::SecretKey::generate().unwrap();
    let manifest = std::fs::read_to_string(bundle.join("oxytalon-extension.toml")).unwrap();
    let component = std::fs::read(bundle.join("loud.wat")).unwrap();
    let sig = oxytalon_market::sign(&signer, "Acme Labs", "loud", "0.1.0", &manifest, &component)
        .unwrap();
    std::fs::write(bundle.join("oxytalon-extension.sig"), sig.to_text()).unwrap();
    let (_, v) = review(&h, &bundle);
    assert_eq!(v["signature"]["trusted"], false, "{v}");
    let trusted = h
        .backend
        .extension_publishers(PublisherCall::Trust {
            name: "Acme".into(),
            key: v["signature"]["key"].as_str().unwrap().into(),
        })
        .recv_timeout(wait)
        .unwrap()
        .unwrap();
    assert_eq!(trusted[0].name, "Acme");
    let (b, v) = review(&h, &bundle);
    assert_eq!(v["signature"]["publisher"], "Acme", "{v}");
    std::fs::write(bundle.join("loud.wat"), "changed").unwrap();
    let x = h.backend.install_extension(b, false, None);
    let x = x.recv_timeout(wait).unwrap().unwrap();
    assert!(x.signature.unwrap().trusted);
    assert_eq!(x.missing_grants, vec!["log".to_string()]);
    let left = h
        .backend
        .extension_publishers(PublisherCall::Remove("Acme".into()))
        .recv_timeout(wait)
        .unwrap()
        .unwrap();
    assert!(left.is_empty());
    h.backend.uninstall_extension("loud".into(), true);
    assert_eq!(list(&mut h, "signed one removed").len(), 1);

    // A view (M5): rendered, then a button's command and the render
    // again with its result, as the app does.
    use oxytalon_desktop::app::ext_views::{ExtViews, ViewTarget, key};
    let view_bundle = dir.path().join("views");
    std::fs::create_dir(&view_bundle).unwrap();
    std::fs::write(
        view_bundle.join("oxytalon-extension.toml"),
        oxytalon_ext::samples::view_manifest("echo", None),
    )
    .unwrap();
    std::fs::write(
        view_bundle.join("echo.wat"),
        oxytalon_ext::samples::view_sample(),
    )
    .unwrap();
    install(&h, &view_bundle, true).unwrap();
    h.backend.list_extensions();
    let l = list(&mut h, "view extension installed");
    let x = l.iter().find(|x| x.id == "echo").unwrap();
    assert_eq!(x.views.len(), 5);
    assert_eq!(x.views[0].view_id, "ext:echo/main");
    // A settings view is listed with kind "settings" (the Project view
    // draws it in the extension's own section, not the tab bar).
    assert!(
        x.views
            .iter()
            .any(|v| v.name == "settings" && v.kind == "settings")
    );
    // Its context actions surface with their command and target.
    assert_eq!(x.actions.len(), 2);
    let flow = x.actions.iter().find(|a| a.name == "on-flow").unwrap();
    assert_eq!(flow.action_id, "ext:echo/on-flow");
    assert_eq!(
        (flow.command.as_str(), flow.target.as_str()),
        ("echo", "flows")
    );
    // Its Decoder transforms surface with their command.
    assert_eq!(x.transforms.len(), 1);
    let t = &x.transforms[0];
    assert_eq!(
        (t.name.as_str(), t.transform_id.as_str(), t.command.as_str()),
        ("echo-bytes", "ext:echo/echo-bytes", "echo")
    );
    // Its History column and status item surface with their command.
    assert_eq!(x.columns.len(), 1);
    assert_eq!(
        (x.columns[0].name.as_str(), x.columns[0].command.as_str()),
        ("echo-col", "echo")
    );
    assert_eq!(x.statuses.len(), 1);
    assert_eq!(x.statuses[0].status_id, "ext:echo/echo-stat");
    h.backend.set_extension_enabled("echo".into(), true);
    list(&mut h, "view extension enabled");

    // Filling a status item (no flow) runs its read command: the reply
    // carries the same key and the command's text (echo returns `{}`).
    use oxytalon_desktop::client::ExtCellKey;
    let stat_key = ExtCellKey {
        ext: "echo".into(),
        name: "echo-stat".into(),
        flow: None,
    };
    h.backend.fill_ext_cell(stat_key.clone());
    let (cell_key, result) = h.wait("status item filled", |_, m| match m {
        Msg::Reply(Reply::ExtCell(k, r)) => Some((k.clone(), r.clone())),
        _ => None,
    });
    assert_eq!(cell_key, stat_key);
    assert_eq!(result.unwrap(), "{}");
    // The module list carries the action so menus can offer it.
    h.backend.get_modules();
    let mods = h.wait("modules with ext actions", |_, m| match m {
        Msg::Reply(Reply::Modules(l)) => Some(l.clone()),
        _ => None,
    });
    let m = mods.iter().find(|m| m.id == "ext:echo").unwrap();
    assert!(
        m.actions
            .iter()
            .any(|a| a.id == "ext:echo/on-flow" && a.command == "echo" && a.target == "flows")
    );
    let req = pb::RenderExtensionViewRequest {
        id: "echo".into(),
        view: "main".into(),
        ..Default::default()
    };
    let k = key("echo", "main", ViewTarget::None);
    let mut views = ExtViews::default();
    h.backend.render_ext_view(k.clone(), req.clone(), None);
    let r = h.wait("view rendered", |_, m| match m {
        Msg::Reply(Reply::ExtView(r)) => Some(r.clone()),
        _ => None,
    });
    views.on_reply(*r);
    let st = &views.states[&k];
    assert_eq!(st.title, "Echo");
    assert!(st.tree.is_some() && st.error.is_none());
    assert_eq!(st.form["q"], "hi");

    let params = serde_json::json!({"form": {"q": "typed"}}).to_string();
    h.backend
        .render_ext_view(k.clone(), req.clone(), Some(("echo".into(), params)));
    let r = h.wait("button ran", |_, m| match m {
        Msg::Reply(Reply::ExtView(r)) => Some(r.clone()),
        _ => None,
    });
    assert!(r.ran.as_ref().is_some_and(|x| x.error.is_empty()));
    let rendered = r.rendered.clone().unwrap();
    assert!(rendered.text.contains("typed"), "{}", rendered.text);
    views.on_reply(*r);
    assert_eq!(views.states[&k].last_run, Some((true, "echo ran".into())));

    // A view outside the vocabulary shows its error in place.
    let broken = key("echo", "broken", ViewTarget::None);
    h.backend.render_ext_view(
        broken.clone(),
        pb::RenderExtensionViewRequest {
            view: "broken".into(),
            ..req
        },
        None,
    );
    let r = h.wait("broken view", |_, m| match m {
        Msg::Reply(Reply::ExtView(r)) => Some(r.clone()),
        _ => None,
    });
    views.on_reply(*r);
    assert!(
        views.states[&broken]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("does not declare")),
        "{:?}",
        views.states[&broken].error
    );
}

#[test]
fn js_miner_through_the_client_layer() {
    use oxytalon_desktop::client::{CodeOf, JsKind};

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let reply = |h: &mut Harness, what: &str| {
        h.wait(what, |_, m| match m {
            Msg::Reply(Reply::Js(kind, v)) => Some(Ok((*kind, (**v).clone()))),
            Msg::Reply(Reply::JsMapFetch(j)) => Some(Err(format!("unexpected job {}", j.state))),
            Msg::Error { op, err } if op.contains("Js") => {
                Some(Err(format!("{op}: {}", err.message)))
            }
            _ => None,
        })
    };

    // Nothing captured yet.
    h.backend
        .js_json(JsKind::Assets, serde_json::json!({ "limit": 10 }));
    let (kind, v) = reply(&mut h, "assets").unwrap();
    assert_eq!(kind, JsKind::Assets);
    assert_eq!(v["total_assets"], 0, "{v}");
    h.backend.js_json(JsKind::Items, serde_json::json!({}));
    let (kind, v) = reply(&mut h, "items").unwrap();
    assert_eq!(kind, JsKind::Items);
    assert_eq!(v["items"].as_array().map(Vec::len), Some(0), "{v}");

    // An analysis on demand finds the endpoint and its parameter.
    h.backend.js_json(
        JsKind::Analyze,
        serde_json::json!({
            "script": "fetch('/api/v2/users?role=admin', {method: 'POST'});",
            "url": "https://app.test/app.js",
        }),
    );
    let (kind, v) = reply(&mut h, "analyze").unwrap();
    assert_eq!(kind, JsKind::Analyze);
    let items = v["report"]["items"].as_array().cloned().unwrap_or_default();
    assert!(
        items.iter().any(|i| i["kind"] == "endpoint"
            && i["value"].as_str().unwrap_or("").contains("/api/v2/users")),
        "{v}"
    );
    assert!(
        items
            .iter()
            .any(|i| i["kind"] == "param" && i["value"] == "role"),
        "{v}"
    );

    // The window of a script the flow detail asks for: no such flow here.
    let rx = h.backend.beautify_js(7, false, 0, 100);
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(got.unwrap_err().contains('7'));

    // A script taken apart: the view's own answer, and a flow that is not
    // there.
    let script = "(self.webpackChunka=self.webpackChunka||[]).push([[1],\
                  {7:(e,t,n)=>{t.go=()=>fetch('/api/x')}}]);";
    let rx = h.backend.unpack_js(serde_json::json!({ "script": script }));
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
    assert_eq!(got["modules"][0]["id"], "7", "{got}");
    let rx = h.backend.unpack_js(serde_json::json!({ "flow": 7 }));
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(got.unwrap_err().contains('7'));

    // Nor the code that sent it.
    let rx = h.backend.request_code(CodeOf::Flow(7), 0, false);
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(got.unwrap_err().contains('7'));
    let rx = h.backend.request_code(CodeOf::Lead(8), 0, false);
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(got.unwrap_err().contains('8'));

    // What pages did with outside text: none yet, and none to clear.
    let rx = h.backend.dom_leads(false, serde_json::json!({"text": "x"}));
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
    assert_eq!(got["total"], 0, "{got}");
    let rx = h.backend.dom_leads(true, serde_json::json!({}));
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
    assert_eq!(got["cleared"], 0, "{got}");

    // What an open page holds: no linked browser, so nothing to show.
    let rx = h.backend.page_state(serde_json::json!({}));
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
    assert!(
        got["shown"].is_null() && got["browsers"] == serde_json::json!([]),
        "{got}"
    );
    let entry = serde_json::json!({ "area": "cookie", "of": "a.test", "path": "/", "name": "sid" });
    let rx = h
        .backend
        .page_value(serde_json::json!({ "tab": 1, "entry": entry }));
    let got = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(got.is_err());

    // Nor a stored message to open in one.
    let req = serde_json::json!({ "flow": 7, "what": "request", "link_only": true });
    h.backend.open_in_browser(req, None);
    h.wait("the error for a link to nothing", |_, m| match m {
        Msg::Reply(Reply::OpenInBrowser(v)) => panic!("{v}"),
        Msg::Error { op, err } if *op == "OpenInBrowser" => {
            assert_eq!(err.code, "not_found", "{err:?}");
            Some(())
        }
        _ => None,
    });

    // Nor is there a page to pause.
    let got = h.backend.page_pauses();
    let got = got.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
    assert!(
        got["stops"] == serde_json::json!([]) && got["points"] == serde_json::json!([]),
        "{got}"
    );
    let at = serde_json::json!({ "on": "request", "contains": "/api" });
    for rx in [
        h.backend
            .set_page_pause(serde_json::json!({ "do": "pause", "at": at })),
        h.backend.paused_values(serde_json::json!({})),
    ] {
        let got = rx.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(got.unwrap_err().contains("no "));
    }

    // An unknown kind is refused by name.
    h.backend
        .js_json(JsKind::Items, serde_json::json!({ "kind": "nope" }));
    let err = reply(&mut h, "bad kind error").unwrap_err();
    assert!(err.contains("ListJsItems"), "{err}");

    // A source-map fetch with nothing referenced has nothing to fetch.
    h.backend
        .js_map_fetch(oxytalon_api::pb::StartJsMapFetchRequest {
            dry_run: true,
            ..Default::default()
        });
    let err = h.wait("fetch error", |_, m| match m {
        Msg::Error { op, err } if *op == "StartJsMapFetch" => Some(err.message.clone()),
        Msg::Reply(Reply::JsMapFetch(j)) => Some(format!("unexpected job {}", j.state)),
        _ => None,
    });
    assert!(err.contains("source map"), "{err}");

    // Nor does a fetch of scripts loaded later when no script names any.
    h.backend
        .js_chunk_fetch(oxytalon_api::pb::StartJsChunkFetchRequest {
            dry_run: true,
            ..Default::default()
        });
    let err = h.wait("chunk fetch error", |_, m| match m {
        Msg::Error { op, err } if *op == "StartJsChunkFetch" => Some(err.message.clone()),
        Msg::Reply(Reply::JsChunkFetch(j)) => Some(format!("unexpected job {}", j.state)),
        _ => None,
    });
    assert!(err.contains("loads later"), "{err}");
}

#[test]
fn smuggler_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    // The smuggler module is off by default; enable every module.
    let project = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // The technique catalogue: CL.TE, TE.CL and the TE.TE obfuscations.
    h.backend.smuggle_techniques();
    let techs = h.wait("techniques", |_, m| match m {
        Msg::Reply(Reply::SmuggleTechniques(t)) => Some(t.clone()),
        Msg::Error { op, err } if op.contains("Smuggle") => {
            panic!("{op}: {}", err.message)
        }
        _ => None,
    });
    assert!(techs.iter().any(|t| t.id == "cl.te"), "{techs:?}");
    assert!(techs.iter().any(|t| t.id == "te.cl"), "{techs:?}");
    assert!(techs.iter().any(|t| t.id == "cl.0"), "{techs:?}");
    assert!(techs.iter().any(|t| t.id == "0.cl"), "{techs:?}");
    assert!(techs.iter().any(|t| t.id == "client-desync"), "{techs:?}");
    assert!(techs.iter().any(|t| t.id == "conn-state"), "{techs:?}");
    assert!(techs.iter().any(|t| t.id == "h2.cl"), "{techs:?}");
    assert!(techs.iter().all(|t| t.cwe == 444), "{techs:?}");

    // Preview a raw scan: state "preview", id 0, nothing sent.
    h.backend.start_smuggle_scan(pb::StartSmuggleScanRequest {
        targets: Some(pb::start_smuggle_scan_request::Targets::Raw(
            pb::RawTarget {
                url: "http://127.0.0.1".into(),
                request: b"POST /search HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"
                    .to_vec(),
                sni: None,
                http_version: String::new(),
            },
        )),
        techniques: vec!["cl.te".into()],
        dry_run: true,
        ..Default::default()
    });
    let job = h
        .wait("preview", |_, m| match m {
            Msg::Reply(Reply::SmuggleScan(j)) => Some(Ok((**j).clone())),
            Msg::Error { op, err } if op.contains("Smuggle") => {
                Some(Err(format!("{op}: {}", err.message)))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(job.state, "preview", "{job:?}");
    assert_eq!(job.id, 0, "{job:?}");
    assert_eq!(job.kind, "smuggle_scan", "{job:?}");
}

#[test]
fn upload_scanner_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    // The upload module is off by default; enable every module.
    let project = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // The technique catalogue: a response-based one and an OAST-confirmed one.
    h.backend.upload_techniques();
    let techs = h.wait("techniques", |_, m| match m {
        Msg::Reply(Reply::UploadTechniques(t)) => Some(t.clone()),
        Msg::Error { op, err } if op.contains("Upload") => {
            panic!("{op}: {}", err.message)
        }
        _ => None,
    });
    assert!(techs.iter().any(|t| t.id == "served-active"), "{techs:?}");
    assert!(
        techs
            .iter()
            .any(|t| t.id == "extension-bypass" && t.needs_oast),
        "{techs:?}"
    );

    // Preview a raw scan of a multipart upload: state "preview", id 0.
    let body = "--b\r\nContent-Disposition: form-data; name=\"file\"; \
                filename=\"p.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nJFIForiginal\r\n--b--\r\n";
    let request = format!(
        "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; \
         boundary=b\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    h.backend.start_upload_scan(pb::StartUploadScanRequest {
        targets: Some(pb::start_upload_scan_request::Targets::Raw(pb::RawTarget {
            url: "http://127.0.0.1/upload".into(),
            request: request.into_bytes(),
            sni: None,
            http_version: String::new(),
        })),
        techniques: vec!["served-active".into()],
        dry_run: true,
        ..Default::default()
    });
    let job = h
        .wait("preview", |_, m| match m {
            Msg::Reply(Reply::UploadScan(j)) => Some(Ok((**j).clone())),
            Msg::Error { op, err } if op.contains("Upload") => {
                Some(Err(format!("{op}: {}", err.message)))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(job.state, "preview", "{job:?}");
    assert_eq!(job.id, 0, "{job:?}");
    assert_eq!(job.kind, "upload_scan", "{job:?}");
}

#[test]
fn dom_scan_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    // The dom module is off by default; enable every module.
    let project = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // Preview a DOM scan: state "preview", id 0, nothing sent, no browser.
    h.backend.start_dom_scan(pb::StartDomScanRequest {
        urls: vec!["http://127.0.0.1/page#x".into()],
        max_pages: 3,
        dry_run: true,
        ..Default::default()
    });
    let job = h
        .wait("preview", |_, m| match m {
            Msg::Reply(Reply::DomScan(j)) => Some(Ok((**j).clone())),
            Msg::Error { op, err } if op.contains("Dom") => {
                Some(Err(format!("{op}: {}", err.message)))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(job.state, "preview", "{job:?}");
    assert_eq!(job.id, 0, "{job:?}");
    assert_eq!(job.kind, "dom_scan", "{job:?}");

    // The snapshot reads: a scan that captured nothing reads back as an empty
    // set of structures (no browser needed — this exercises the read wiring;
    // a real-browser consolidation test lives in crates/core).
    h.backend
        .dom_json(DomKind::Shapes, serde_json::json!({ "job": 1 }));
    let shapes = h
        .wait("shapes", |_, m| match m {
            Msg::Reply(Reply::Dom(DomKind::Shapes, v)) => Some(Ok((**v).clone())),
            Msg::Error { op, err } if op.contains("Dom") => {
                Some(Err(format!("{op}: {}", err.message)))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(shapes["structures"].as_u64(), Some(0), "{shapes:?}");
    assert_eq!(shapes["pages"].as_u64(), Some(0), "{shapes:?}");
    assert!(
        shapes["groups"].as_array().is_some_and(|g| g.is_empty()),
        "{shapes:?}"
    );

    // A missing snapshot id is a not-found error, not a crash.
    h.backend
        .dom_json(DomKind::Snapshot, serde_json::json!({ "id": 999 }));
    let err = h
        .wait("missing error", |_, m| match m {
            Msg::Reply(Reply::Dom(DomKind::Snapshot, v)) => Some(Err(format!("got {v:?}"))),
            Msg::Error { op, err } if *op == "DomSnapshot" => Some(Ok(err.message.clone())),
            _ => None,
        })
        .unwrap();
    assert!(err.contains("999"), "{err}");
}

#[test]
fn transform_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // The catalogue the Transform view lists.
    h.backend.transform_tags();
    let tags = h.wait("tags", |_, m| match m {
        Msg::Reply(Reply::TransformTags(t)) => Some(t.clone()),
        Msg::Error { op, err } if op.contains("Transform") => panic!("{op}: {}", err.message),
        _ => None,
    });
    assert!(tags.iter().any(|t| t.name == "base64"), "{tags:?}");
    assert!(tags.iter().any(|t| t.name == "d_url"), "{tags:?}");

    // A nested preview: inside out, the reply carries its sequence number.
    h.backend.transform_expand(
        7,
        pb::ExpandTransformRequest {
            input: b"<@base64><@urlencode>a b</@urlencode></@base64>".to_vec(),
            ..Default::default()
        },
    );
    let (seq, r) = h.wait("expand", |_, m| match m {
        Msg::Reply(Reply::TransformExpanded(seq, r)) => Some((*seq, (**r).clone())),
        Msg::Error { op, err } if op.contains("Transform") => panic!("{op}: {}", err.message),
        _ => None,
    });
    assert_eq!(seq, 7);
    assert_eq!(r.output, b"YSUyMGI=", "{r:?}");
    assert_eq!(r.tags, 2);
    assert!(r.error.is_none(), "{r:?}");

    // A tag error comes back in the reply with its byte, not as a failure.
    h.backend.transform_expand(
        8,
        pb::ExpandTransformRequest {
            input: b"ab<@nosuchtag>x</@nosuchtag>".to_vec(),
            ..Default::default()
        },
    );
    let r = h.wait("error", |_, m| match m {
        Msg::Reply(Reply::TransformExpanded(8, r)) => Some((**r).clone()),
        Msg::Error { op, err } if op.contains("Transform") => panic!("{op}: {}", err.message),
        _ => None,
    });
    assert!(r.error.is_some(), "{r:?}");
    assert_eq!(r.error_position, Some(2), "{r:?}");
}

#[test]
fn match_replace_presets_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    h.backend.rule_presets();
    let presets = h.wait("presets", |_, m| match m {
        Msg::Reply(Reply::RulePresets(p)) => Some(p.clone()),
        Msg::Error { op, err } if op.contains("Preset") => panic!("{op}: {}", err.message),
        _ => None,
    });
    let csp = presets
        .iter()
        .find(|p| p.id == "strip-csp")
        .expect("strip-csp");
    let spec = csp.rule.clone().unwrap();
    assert!(!spec.enabled);
    assert_eq!(spec.direction, "response");

    // A preset is added like any rule (what the dialog's Save does).
    h.backend.add_rule(spec);
    h.wait("added", |_, m| {
        matches!(m, Msg::Reply(Reply::RuleDone("added"))).then_some(())
    });
    h.backend.list_rules();
    let rules = h.wait("rules", |_, m| match m {
        Msg::Reply(Reply::Rules(r)) => Some(r.clone()),
        _ => None,
    });
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].spec.as_ref().unwrap().part, "header_line");

    // The dialog's test: polled, and an unknown flow is an answer.
    let rx = h.backend.test_rule(rules[0].spec.clone().unwrap(), 1);
    let e = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("an answer")
        .unwrap_err();
    assert!(e.contains('1'), "{e}");
}

/// The Render tab: a real headless browser draws a page. Offline (the
/// default) nothing reaches the network even with scripts on; with
/// resources on, they load through the project's proxy.
#[test]
fn the_render_tab_draws_pages_through_the_client_layer() {
    use oxytalon_browser::snapshot::{Network, Options};
    use oxytalon_desktop::client::{RenderJob, Rendered};

    let browser = match oxytalon_browser::find(None) {
        Ok(b) => b.path,
        Err(_) if std::env::var_os("OXYTALON_REQUIRE_BROWSER").is_some() => {
            panic!("no browser found")
        }
        Err(_) => {
            eprintln!("skipped: no browser");
            return;
        }
    };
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
    h.backend
        .block_on(raw_client.new_engagement(pb::NewEngagementRequest {
            name: "render-test".into(),
            scope: Some(pb::Scope {
                allow: vec![pb::Rule {
                    cidr: Some("127.0.0.1/32".into()),
                    ..Default::default()
                }],
                deny: vec![],
            }),
        }))
        .unwrap();
    let (port, seen) = origin();
    let page = format!(
        "<!DOCTYPE html><html><head><link rel=stylesheet href=\"/style.css\">\
         <style>body{{margin:0;background:#ffffff}}#top{{height:100px;background:#ff0000}}</style></head>\
         <body><div id=top></div><img src=\"http://127.0.0.1:{port}/img.png\">\
         <script>document.body.style.background='#0000ff';\
         fetch('http://127.0.0.1:{port}/script-fetch').catch(()=>{{}});\
         new Image().src='/beacon';</script></body></html>"
    );
    let render = |h: &Harness, scripts: bool, resources: bool| -> Rendered {
        let rx = h.backend.render_page(RenderJob {
            body: page.clone().into_bytes(),
            base_url: format!("http://127.0.0.1:{port}/app/page"),
            charset: Some("utf-8".into()),
            xhtml: false,
            options: Options {
                browser: browser.clone(),
                width: 300,
                height: 600,
                scale: 1.0,
                scripts,
                network: Network::Offline,
                timeout: Duration::from_secs(15),
            },
            resources,
            daemon_is_local: true,
            min_rows: 400,
            max_side: 8192,
        });
        rx.recv_timeout(Duration::from_secs(40))
            .expect("render finished")
            .unwrap_or_else(|e| panic!("render failed: {e}"))
    };
    let pixel = |r: &Rendered, x: usize, y: usize| -> [u8; 3] {
        let i = (y * r.size[0] + x) * 4;
        [r.rgba[i], r.rgba[i + 1], r.rgba[i + 2]]
    };

    // Offline, scripts off: the page as written, nothing sent anywhere.
    let r = render(&h, false, false);
    assert_eq!(r.size[0], 300);
    assert!(r.size[1] >= 400 && r.size[1] <= 600, "{:?}", r.size);
    assert_eq!(pixel(&r, 10, 50), [255, 0, 0]);
    assert_eq!(pixel(&r, 10, 300), [255, 255, 255], "scripts must not run");

    // Offline with scripts on: they run, but still reach nothing.
    let r = render(&h, true, false);
    assert_eq!(pixel(&r, 10, 300), [0, 0, 255], "scripts ran");
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        seen.lock().unwrap().is_empty(),
        "offline rendering sent requests: {:?}",
        seen.lock()
            .unwrap()
            .iter()
            .map(|r| String::from_utf8_lossy(r)
                .lines()
                .next()
                .unwrap_or("")
                .to_string())
            .collect::<Vec<_>>()
    );

    // Resources on: they load through the project's proxy (started for it).
    let r = render(&h, false, true);
    assert_eq!(pixel(&r, 10, 50), [255, 0, 0]);
    std::thread::sleep(Duration::from_millis(300));
    let lines: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| {
            String::from_utf8_lossy(r)
                .lines()
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect();
    assert!(
        lines.iter().any(|l| l.starts_with("GET /style.css ")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("GET /img.png ")),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("script-fetch") || l.contains("beacon")),
        "{lines:?}"
    );
    let status = h
        .backend
        .block_on(raw_client.proxy_status(pb::ProxyStatusRequest {}))
        .unwrap()
        .into_inner();
    assert!(status.running, "the proxy was started for the resources");
}

#[test]
fn browser_crawler_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    // The browser crawler is off by default; enable every module.
    let project = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let settings = |h: &mut Harness| {
        h.wait("settings", |_, m| match m {
            Msg::Reply(Reply::BrowserCrawlSettings(s)) => Some(s.clone()),
            Msg::Error { op, err } if op.contains("BrowserCrawl") => {
                panic!("{op}: {}", err.message)
            }
            _ => None,
        })
    };

    // The do-not-click list: the defaults, a change, back to the defaults.
    h.backend.browser_crawl_settings();
    let s = settings(&mut h);
    assert!(s.do_not_click.iter().any(|w| w == "logout"), "{s:?}");
    h.backend
        .set_browser_crawl_settings(Some(vec!["archive".into(), "logout".into()]));
    let s = settings(&mut h);
    assert_eq!(s.do_not_click, ["archive", "logout"]);
    h.backend.set_browser_crawl_settings(None);
    let s = settings(&mut h);
    assert_eq!(s.do_not_click.len(), s.default_do_not_click.len());

    // A preview: state "preview", id 0, no browser started.
    h.backend.start_browser_crawl(pb::StartBrowserCrawlRequest {
        seeds: vec!["http://127.0.0.1:9/app/".into()],
        same_host: true,
        fill_forms: true,
        dry_run: true,
        ..Default::default()
    });
    let job = h
        .wait("preview", |_, m| match m {
            Msg::Reply(Reply::CrawlStarted(j)) => Some(Ok((**j).clone())),
            Msg::Error { op, err } if op.contains("BrowserCrawl") => {
                Some(Err(format!("{op}: {}", err.message)))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(job.state, "preview", "{job:?}");
    assert_eq!(job.id, 0, "{job:?}");
    assert_eq!(job.kind, "browser_crawl", "{job:?}");
}

#[test]
fn oast_dns_zone_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    // OAST is off by default; enable every module.
    let project = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // The Collaborator form's settings, with a DNS zone.
    h.backend.configure_oast(pb::ConfigureOastRequest {
        provider: "self-hosted".into(),
        public_url: "http://oast.test".into(),
        listen: "127.0.0.1:0".into(),
        dns_domain: "oast.test".into(),
        dns_listen: "127.0.0.1:0".into(),
        ..Default::default()
    });
    let s = h.wait("configured", |_, m| match m {
        Msg::Reply(Reply::OastConfigured(s)) => Some(s.clone()),
        Msg::Error { op, err } if op.contains("Oast") => panic!("{op}: {}", err.message),
        _ => None,
    });
    assert_eq!(s.dns_domain, "oast.test");
    assert_eq!(s.dns_listen, "127.0.0.1:0");

    // A payload starts the listener; then the status names the zone.
    h.backend
        .oast_new_payload(pb::OastNewPayloadRequest::default());
    let p = h.wait("minted", |_, m| match m {
        Msg::Reply(Reply::OastMinted(v)) => Some((**v).clone()),
        Msg::Error { op, err } if op.contains("Oast") => panic!("{op}: {}", err.message),
        _ => None,
    });
    assert!(p.to_string().contains(".oast.test"), "{p}");
    h.backend.oast_status();
    let st = h.wait("status", |_, m| match m {
        Msg::Reply(Reply::OastStatus(r)) => Some((**r).clone()),
        Msg::Error { op, err } if op.contains("Oast") => panic!("{op}: {}", err.message),
        _ => None,
    });
    let dns = st.dns.expect("dns status");
    assert_eq!(dns.zone, "oast.test");
    assert!(!dns.udp.is_empty() && !dns.tcp.is_empty(), "{dns:?}");
    assert_eq!(st.protocols, vec!["dns".to_string(), "http".to_string()]);
}

#[test]
fn api_workbench_through_the_client_layer() {
    use oxytalon_desktop::client::ApiKind;

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let reply = |h: &mut Harness, what: &str| {
        h.wait(what, |_, m| match m {
            Msg::Reply(Reply::Api(kind, v)) => Some(Ok((*kind, (**v).clone()))),
            Msg::Reply(Reply::Imported(r)) => Some(Ok((
                ApiKind::List,
                serde_json::json!({ "imported": r.api_id }),
            ))),
            Msg::Error { op, err } => Some(Err(format!("{op}: {}", err.message))),
            _ => None,
        })
    };

    // No models yet.
    h.backend.api_json(ApiKind::List, serde_json::json!({}));
    let (kind, v) = reply(&mut h, "list").unwrap();
    assert_eq!(kind, ApiKind::List);
    assert_eq!(v["apis"], serde_json::json!([]), "{v}");

    // Import a small description: its model is stored.
    let spec = dir.path().join("pets.json");
    std::fs::write(
        &spec,
        serde_json::json!({
            "openapi": "3.0.3",
            "info": {"title": "Pets", "version": "1"},
            "servers": [{"url": "https://api.pets.test/v1"}],
            "paths": {
                "/pets": {"get": {"operationId": "listPets", "responses": {"200": {"description": "ok"}}}},
                "/pets/{id}": {"get": {
                    "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
                    "responses": {"200": {"description": "ok"}}
                }}
            }
        })
        .to_string(),
    )
    .unwrap();
    h.backend
        .import_api(spec, "pets.json".into(), None, false, false, None);
    let (_, v) = reply(&mut h, "import").unwrap();
    let api = v["imported"].as_i64().expect("a model id");

    h.backend.api_json(ApiKind::List, serde_json::json!({}));
    let (_, v) = reply(&mut h, "list").unwrap();
    assert_eq!(v["apis"][0]["api"]["id"], api, "{v}");
    assert_eq!(v["apis"][0]["api"]["operations"], 2);

    // Coverage: both untested; nothing undocumented; the model's schema.
    h.backend.api_json(
        ApiKind::Coverage,
        serde_json::json!({ "id": api, "untested_only": true }),
    );
    let (kind, v) = reply(&mut h, "coverage").unwrap();
    assert_eq!(kind, ApiKind::Coverage);
    assert_eq!(v["totals"]["untested"], 2, "{v}");
    h.backend
        .api_json(ApiKind::Unmatched, serde_json::json!({ "id": api }));
    let (_, v) = reply(&mut h, "unmatched").unwrap();
    assert_eq!(v["unmatched"], serde_json::json!([]), "{v}");
    h.backend.api_json(
        ApiKind::Get,
        serde_json::json!({ "id": api, "model": true }),
    );
    let (_, v) = reply(&mut h, "model").unwrap();
    assert_eq!(v["model"]["title"], "Pets", "{v}");

    // A flow that matched nothing; an unknown model is refused by name.
    h.backend
        .api_json(ApiKind::Flow, serde_json::json!({ "flow": 1 }));
    let (kind, v) = reply(&mut h, "flow").unwrap();
    assert_eq!(kind, ApiKind::Flow);
    assert!(v["matches"].is_array(), "{v}");
    h.backend
        .api_json(ApiKind::Coverage, serde_json::json!({ "id": 999 }));
    let err = reply(&mut h, "unknown model error").unwrap_err();
    assert!(err.contains("ApiCoverage"), "{err}");

    // D2: the Authorization tab's calls. No policy yet; save one with an
    // identity and a mark, and the expected cell follows; a preview plans
    // the cells and sends nothing; clearing makes it unsaved again.
    h.backend
        .api_json(ApiKind::AuthzPolicy, serde_json::json!({ "api": api }));
    let (kind, v) = reply(&mut h, "authz policy").unwrap();
    assert_eq!(kind, ApiKind::AuthzPolicy);
    assert_eq!(v["saved"], false, "{v}");
    assert_eq!(v["operations"].as_array().map(Vec::len), Some(2), "{v}");
    h.backend.api_json(
        ApiKind::AuthzPolicySet,
        serde_json::json!({ "api": api, "policy": {
            "identities": [{"name": "unauthenticated"}],
            "marks": [{"operation": "GET /pets", "identity": "unauthenticated", "allow": false}]
        }}),
    );
    let (kind, v) = reply(&mut h, "authz policy set").unwrap();
    assert_eq!(kind, ApiKind::AuthzPolicySet);
    assert_eq!(v["saved"], true, "{v}");
    let cell = v["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["key"] == "GET /pets")
        .map(|o| o["expected"]["unauthenticated"].clone())
        .unwrap();
    assert_eq!(cell["expect"], "deny", "{v}");
    assert_eq!(cell["source"], "mark", "{v}");
    h.backend.api_json(
        ApiKind::AuthzStart,
        serde_json::json!({ "api": api, "dry_run": true }),
    );
    let (kind, v) = reply(&mut h, "authz preview").unwrap();
    assert_eq!(kind, ApiKind::AuthzStart);
    assert_eq!(v["state"], "preview", "{v}");
    assert_eq!(v["id"], 0, "{v}");
    assert_eq!(v["kind"], "api_authz", "{v}");
    h.backend
        .api_json(ApiKind::AuthzMatrix, serde_json::json!({ "job": 999 }));
    let err = reply(&mut h, "unknown job error").unwrap_err();
    assert!(err.contains("ApiAuthzMatrix"), "{err}");
    h.backend.api_json(
        ApiKind::AuthzPolicySet,
        serde_json::json!({ "api": api, "policy": null }),
    );
    let (_, v) = reply(&mut h, "authz policy clear").unwrap();
    assert_eq!(v["saved"], false, "{v}");

    // Delete it.
    h.backend
        .api_json(ApiKind::Delete, serde_json::json!({ "id": api }));
    let (kind, _) = reply(&mut h, "delete").unwrap();
    assert_eq!(kind, ApiKind::Delete);
}

/// E3: the Sessions view's credential, signer and secret editors go through
/// the client layer as ordinary profile changes; secrets come back by name
/// only, and a token can be fetched only for an OAuth 2 credential.
#[test]
fn session_credentials_through_the_client_layer() {
    use pb::update_session_profile_request::Change;

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let saved = |h: &mut Harness, what: &str| {
        h.wait(what, |_, m| match m {
            Msg::Reply(Reply::SessionSaved(p)) => Some(Ok((**p).clone())),
            Msg::Error { op, err } => Some(Err(format!("{op}: {}", err.message))),
            _ => None,
        })
    };

    h.backend.create_session("api".into());
    saved(&mut h, "create").unwrap();

    let bearer = r#"{"type":"bearer"}"#.to_string();
    h.backend.update_session(
        "api".into(),
        Change::SetCredential(pb::SetSessionCredential { json: bearer }),
    );
    let p = saved(&mut h, "credential").unwrap();
    assert!(
        p.credential_json.contains("bearer"),
        "{}",
        p.credential_json
    );

    h.backend.update_session(
        "api".into(),
        Change::SetSecret(pb::SetSessionSecret {
            name: "token".into(),
            value: Some("s3cr3t-value".into()),
        }),
    );
    let p = saved(&mut h, "secret").unwrap();
    assert_eq!(p.secrets, vec!["token".to_string()]);
    assert!(!format!("{p:?}").contains("s3cr3t-value"), "secret leaked");

    let hmac = r#"{"type":"hmac","algorithm":"sha256","header":"X-Signature"}"#.to_string();
    h.backend.update_session(
        "api".into(),
        Change::SetSigner(pb::SetSessionSigner { json: hmac }),
    );
    let p = saved(&mut h, "signer").unwrap();
    assert!(p.signer_json.contains("hmac"), "{}", p.signer_json);

    h.backend.update_session(
        "api".into(),
        Change::SetResignHosts(pb::SessionHosts {
            hosts: vec!["api.example.test".into()],
        }),
    );
    let p = saved(&mut h, "resign hosts").unwrap();
    assert_eq!(p.resign_hosts, vec!["api.example.test".to_string()]);

    // A bearer credential has no token endpoint to ask.
    h.backend.fetch_session_token("api".into());
    let err = saved(&mut h, "fetch token error").unwrap_err();
    assert!(err.starts_with("FetchSessionToken"), "{err}");

    // Removing the signer clears the re-sign hosts.
    h.backend.update_session(
        "api".into(),
        Change::SetSigner(pb::SetSessionSigner {
            json: String::new(),
        }),
    );
    let p = saved(&mut h, "signer removed").unwrap();
    assert!(p.signer_json.is_empty() && p.resign_hosts.is_empty());
}

#[test]
fn graphql_through_the_client_layer() {
    use oxytalon_desktop::client::ApiKind;

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // An SDL import stores a GraphQL model.
    let sdl = dir.path().join("schema.graphql");
    std::fs::write(
        &sdl,
        "type Query { user(id: ID!): User  now: String }\n\
         type Mutation { deleteUser(id: ID!): Boolean }\n\
         type User { id: ID! name: String }\n",
    )
    .unwrap();
    h.backend.import_api(
        sdl,
        "schema.graphql".into(),
        Some("http://127.0.0.1:1/graphql".into()),
        false,
        false,
        None,
    );
    let api = h.wait("import", |_, m| match m {
        Msg::Reply(Reply::Imported(r)) => Some(r.api_id.expect("a model id")),
        Msg::Error { op, err } => panic!("{op}: {}", err.message),
        _ => None,
    });
    assert!(api > 0);

    // The model carries the schema; the GraphQL tab's coverage has its own
    // kind and lists the root fields as operations.
    h.backend.api_json(
        ApiKind::Get,
        serde_json::json!({ "id": api, "model": true }),
    );
    let v = h.wait("model", |_, m| match m {
        Msg::Reply(Reply::Api(ApiKind::Get, v)) => Some((**v).clone()),
        Msg::Error { op, err } => panic!("{op}: {}", err.message),
        _ => None,
    });
    assert_eq!(v["model"]["graphql"]["query_type"], "Query", "{v}");
    assert!(v["model"]["graphql"]["types"]["User"].is_object());
    h.backend
        .api_json(ApiKind::GraphqlCoverage, serde_json::json!({ "id": api }));
    let v = h.wait("coverage", |_, m| match m {
        Msg::Reply(Reply::Api(ApiKind::GraphqlCoverage, v)) => Some((**v).clone()),
        Msg::Error { op, err } => panic!("{op}: {}", err.message),
        _ => None,
    });
    let keys: Vec<&str> = v["operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["key"].as_str())
        .collect();
    assert!(
        keys.contains(&"query user") && keys.contains(&"mutation deleteUser"),
        "{keys:?}"
    );

    // A scan preview for the model: id 0, state preview, nothing sent.
    h.backend.graphql_scan(serde_json::json!({
        "api": api, "mutation_authz": true, "dry_run": true
    }));
    let j = h.wait("preview", |_, m| match m {
        Msg::Reply(Reply::GraphqlScan(j)) => Some((**j).clone()),
        Msg::Error { op, err } => panic!("{op}: {}", err.message),
        _ => None,
    });
    assert_eq!(
        (j.id, j.state.as_str(), j.kind.as_str()),
        (0, "preview", "graphql_scan")
    );
    assert!(
        j.message.as_deref().unwrap_or("").contains("deleteUser"),
        "{:?}",
        j.message
    );

    // A bad check is refused.
    h.backend.graphql_scan(serde_json::json!({
        "api": api, "checks": ["nope"], "dry_run": true
    }));
    let op = h.wait("refused (error)", |_, m| match m {
        Msg::Error { op, .. } => Some(*op),
        Msg::Reply(Reply::GraphqlScan(_)) => panic!("a bad check was accepted"),
        _ => None,
    });
    assert_eq!(op, "StartGraphqlScan");
}

/// gRPC through the client layer: a `.proto` import's schemas listed and
/// an example message, a body decoded as the gRPC tab and Edit as JSON
/// read it, the JSON encoded back with the `<@grpc(type)>` tag as Apply
/// does, and a reflection preview with nothing sent.
#[test]
fn grpc_through_the_client_layer() {
    use oxytalon_desktop::client::GrpcCall;

    fn answer<T>(rx: std::sync::mpsc::Receiver<Result<T, String>>) -> T {
        rx.recv_timeout(Duration::from_secs(30))
            .expect("an answer")
            .unwrap_or_else(|e| panic!("{e}"))
    }

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    let proto = dir.path().join("shop.proto");
    std::fs::write(
        &proto,
        "syntax = \"proto3\";\npackage shop;\n\
         message Item { string name = 1; int32 count = 2; }\n\
         service Shop { rpc Buy(Item) returns (Item); }\n",
    )
    .unwrap();
    h.backend.import_api(
        proto,
        "shop.proto".into(),
        Some("http://127.0.0.1:1".into()),
        false,
        false,
        None,
    );
    let api = h.wait("import", |_, m| match m {
        Msg::Reply(Reply::Imported(r)) => Some(r.api_id.expect("a model id")),
        Msg::Error { op, err } => panic!("{op}: {}", err.message),
        _ => None,
    });

    // The gRPC tab of the API view: services and messages, an example.
    let v = answer(
        h.backend
            .grpc_json(GrpcCall::Schemas, serde_json::json!({ "api": api })),
    );
    assert_eq!(v["services"][0]["name"], "shop.Shop", "{v}");
    assert_eq!(v["services"][0]["methods"][0]["path"], "/shop.Shop/Buy");
    let ex = answer(h.backend.grpc_json(
        GrpcCall::Schemas,
        serde_json::json!({ "api": api, "message": "shop.Item" }),
    ));
    assert!(ex["example"].is_object(), "{ex}");

    // A captured body (Item{name:"a", count:7}) decoded with the schema.
    let d = answer(h.backend.grpc_json(
        GrpcCall::Decode,
        serde_json::json!({
            "body": "AAAAAAUKAWEQBw==",
            "content_type": "application/grpc",
            "path": "/shop.Shop/Buy",
            "request": true,
        }),
    ));
    assert_eq!(d["type_name"], "shop.Item", "{d}");
    assert_eq!(d["messages"][0]["json"]["name"], "a");
    assert_eq!(d["messages"][0]["json"]["count"], 7);
    assert_eq!(d["api"], api);

    // Apply: the edited JSON back through the tag, byte for byte.
    let r = answer(h.backend.expand_polled(
        b"<@grpc(shop.Item)><@raw>{\"name\": \"a\", \"count\": 7}</@raw></@grpc>".to_vec(),
    ));
    assert_eq!(r.error, None);
    assert_eq!(r.output, b"\x00\x00\x00\x00\x05\x0a\x01a\x10\x07");
    // An unknown type is a tag error, not a failed call.
    let r = answer(
        h.backend
            .expand_polled(b"<@grpc(shop.Nope)>{}</@grpc>".to_vec()),
    );
    assert!(r.error.is_some());

    // Reflection: a preview sends nothing.
    let j = answer(h.backend.grpc_reflect(serde_json::json!({
        "url": "http://127.0.0.1:1", "dry_run": true,
    })));
    assert_eq!(j.id, 0);
    assert_eq!(j.state, "preview");
    assert_eq!(j.kind, "grpc_reflect");
}

/// The Findings view's verification panel through the client layer: how to
/// reproduce a finding, "suppress similar", testing and saving the rules
/// (the finding listed refuted, then given its tier back), and a retest
/// preview that sends nothing.
#[test]
fn finding_verification_through_the_client_layer() {
    use oxytalon_desktop::client::FindingsCall;
    use oxytalon_model::{
        CapturedMessage, Confidence, Dedup, Evidence, HttpVersion, Issue, Location, NewFlow,
        Origin, Scheme, Severity, Taxonomy,
    };

    fn answer<T>(rx: std::sync::mpsc::Receiver<Result<T, String>>) -> T {
        rx.recv_timeout(Duration::from_secs(30))
            .expect("an answer")
            .unwrap_or_else(|e| panic!("{e}"))
    }

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    // A stored flow and a finding on it, written before the daemon opens.
    let id = {
        let mut s = oxytalon_store::Store::open(&project).unwrap();
        let flow = s
            .insert_flow(&NewFlow {
                origin: Origin::Proxy,
                scheme: Scheme::Https,
                host: "www.acme.test".into(),
                port: 443,
                ip: Some("93.184.216.34".parse().unwrap()),
                http_version: HttpVersion::Http11,
                method: "GET".into(),
                target: "/page?q=1".into(),
                request: CapturedMessage {
                    head: b"GET /page?q=1 HTTP/1.1\r\nHost: www.acme.test\r\nCookie: sid=secret\r\n\r\n"
                        .to_vec(),
                    body: Vec::new(),
                    body_truncated: false,
                    trailers: Vec::new(),
                },
                response: Some(CapturedMessage {
                    head: b"HTTP/1.1 200 OK\r\nX-Powered-By: Old/1.0\r\nContent-Length: 0\r\n\r\n"
                        .to_vec(),
                    body: Vec::new(),
                    body_truncated: false,
                    trailers: Vec::new(),
                }),
                status: Some(200),
                started_ms: oxytalon_store::now_ms(),
                ttfb_ms: Some(1),
                duration_ms: Some(2),
                tls: None,
                error: None,
                original_request: None,
                original_response: None,
                hooks: Vec::new(),
            })
            .unwrap();
        let issue = Issue {
            check_id: "x-powered-by".into(),
            title: "Server leaks its software".into(),
            severity: Severity::Low,
            confidence: Confidence::High,
            dedup: Dedup::Path,
            param: None,
            description: "d".into(),
            remediation: "r".into(),
            evidence: Evidence {
                flow_id: Some(flow.0),
                location: Location::ResponseHead,
                start: None,
                end: None,
                excerpt: "X-Powered-By: Old/1.0".into(),
            },
            taxonomy: Taxonomy::default(),
        };
        let rec = s
            .record_issues(
                &oxytalon_store::FindingFlow {
                    id: flow.0,
                    scheme: Scheme::Https,
                    host: "www.acme.test",
                    port: 443,
                    path: "/page",
                    started_ms: oxytalon_store::now_ms(),
                },
                &[issue],
                &Origin::System,
            )
            .unwrap();
        rec[0].finding_id
    };

    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // How to reproduce: the request that showed it, credentials hidden
    // unless they are asked for.
    let p = answer(
        h.backend
            .findings_json(FindingsCall::Proof, serde_json::json!({ "finding_id": id })),
    );
    assert_eq!(p["kind"], "evidence", "{p}");
    assert_eq!(p["request"]["method"], "GET");
    let raw = p["request"]["raw"].as_str().unwrap();
    assert!(raw.starts_with("GET /page?q=1"), "{raw}");
    assert!(!raw.contains("secret"), "{raw}");
    assert!(p["request"]["curl"].as_str().unwrap().contains("curl"));

    // So with a copied command: it says so, and has them when asked.
    let flow = p["request"]["flow_id"].as_i64().unwrap();
    for include in [false, true] {
        h.backend.flow_copy(vec![flow], CopyAs::Curl, include);
        let (text, what) = h.reply("copied", |r| match r {
            Reply::Copy(text, what) => Some((text.clone(), what.clone())),
            _ => None,
        });
        assert!(text.starts_with("curl"), "{text}");
        assert_eq!(text.contains("secret"), include, "{text}");
        assert_eq!(what.contains("hidden"), !include, "{what}");
    }

    // Suppress similar: a rule for the check on the host, nothing saved.
    let s = answer(h.backend.findings_json(
        FindingsCall::SuppressSuggest,
        serde_json::json!({ "finding_id": id }),
    ));
    assert_eq!(s["rule"]["check"], "x-powered-by", "{s}");
    let empty = answer(
        h.backend
            .findings_json(FindingsCall::SuppressGet, serde_json::json!({})),
    );
    assert!(
        oxytalon_desktop::app::verification::rules_from(&empty).is_empty(),
        "{empty}"
    );

    // The editor tests and saves its drafts.
    let rule = oxytalon_desktop::app::verification::RuleDraft::from_json(&s["rule"]);
    let rules = oxytalon_desktop::app::verification::rules_json(std::slice::from_ref(&rule));
    let t = answer(
        h.backend
            .findings_json(FindingsCall::SuppressTest, rules.clone()),
    );
    assert_eq!(t["tests"][0]["matches"], 1, "{t}");
    let saved = answer(h.backend.findings_json(FindingsCall::SuppressSet, rules));
    assert_eq!(saved["applied"]["suppressed"], 1, "{saved}");
    let listed = |h: &mut Harness, tiers: Vec<String>| {
        h.backend.list_findings(pb::FindingFilter {
            tiers,
            ..Default::default()
        });
        h.wait("findings", |_, m| match m {
            Msg::Reply(Reply::Findings(f)) => Some(f.findings.clone()),
            _ => None,
        })
    };
    let all = listed(&mut h, Vec::new());
    let f = all.iter().find(|f| f.id == id).expect("still listed");
    assert_eq!(f.tier, "refuted");
    assert_eq!(f.suppressed_by.as_deref(), Some(rule.id.as_str()));
    assert!(listed(&mut h, vec!["likely".into(), "confirmed".into()]).is_empty());

    // Removing the rule gives the finding its tier back.
    let cleared = answer(h.backend.findings_json(
        FindingsCall::SuppressSet,
        serde_json::json!({ "rules": [] }),
    ));
    assert_eq!(cleared["applied"]["restored"], 1, "{cleared}");
    let f = listed(&mut h, Vec::new())
        .into_iter()
        .find(|f| f.id == id)
        .unwrap();
    assert_ne!(f.tier, "refuted");
    assert_eq!(f.suppressed_by, None);

    // A retest preview: the plan, nothing sent.
    let j = answer(h.backend.retest_preview(pb::StartRetestRequest {
        finding_ids: vec![id],
        ..Default::default()
    }));
    assert_eq!(
        (j.id, j.state.as_str(), j.kind.as_str()),
        (0, "preview", "retest")
    );
    assert_eq!(j.total, 1, "{:?}", j.message);
    assert_eq!(j.sent, 0);
    // One written by hand from the same flow, then changed.
    let f = answer(h.backend.save_finding(
        false,
        serde_json::json!({ "flow": 1, "title": "Old software", "severity": "medium",
            "evidence": "Old/1.0", "steps": ["Open the page"] }),
    ));
    assert_eq!(
        (f.source.as_str(), f.tier.as_str()),
        ("manual", "confirmed")
    );
    let g = answer(
        h.backend
            .save_finding(true, serde_json::json!({ "id": f.id, "severity": "high" })),
    );
    assert_eq!((g.id, g.severity.as_str()), (f.id, "high"));
    let p = answer(h.backend.findings_json(
        FindingsCall::Proof,
        serde_json::json!({ "finding_id": f.id }),
    ));
    assert_eq!(p["steps"], serde_json::json!(["Open the page"]), "{p}");
    let e = h
        .backend
        .save_finding(true, serde_json::json!({ "id": id, "severity": "high" }))
        .recv_timeout(Duration::from_secs(30))
        .expect("an answer");
    assert!(e.is_err(), "a scanner's finding is not one to edit");

    h.backend.block_on(one.finish());
}

fn polled<T>(rx: std::sync::mpsc::Receiver<Result<T, String>>) -> T {
    rx.recv_timeout(Duration::from_secs(30))
        .expect("an answer")
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Store a captured request for `https://www.acme.test/page?q=1`.
fn page_flow(project: &std::path::Path) -> i64 {
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme};
    let mut s = oxytalon_store::Store::open(project).unwrap();
    s.insert_flow(&NewFlow {
        origin: Origin::Proxy,
        scheme: Scheme::Https,
        host: "www.acme.test".into(),
        port: 443,
        ip: Some("93.184.216.34".parse().unwrap()),
        http_version: HttpVersion::Http11,
        method: "GET".into(),
        target: "/page?q=1".into(),
        request: CapturedMessage {
            head: b"GET /page?q=1 HTTP/1.1\r\nHost: www.acme.test\r\nCookie: sid=secret\r\n\r\n"
                .to_vec(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        },
        response: Some(CapturedMessage {
            head: b"HTTP/1.1 200 OK\r\nX-Powered-By: Old/1.0\r\nContent-Length: 0\r\n\r\n".to_vec(),
            body: Vec::new(),
            body_truncated: false,
            trailers: Vec::new(),
        }),
        status: Some(200),
        started_ms: oxytalon_store::now_ms(),
        ttfb_ms: Some(1),
        duration_ms: Some(2),
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    })
    .unwrap()
    .0
}

/// The Logger's request table through the client layer: the views, a page,
/// following, a view saved and named in a filter, a CSV export, a refusal.
#[test]
fn the_request_table_through_the_client_layer() {
    use oxytalon_desktop::client::LoggerCall;

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let flow = page_flow(&project);
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    let table = |req| polled(h.backend.logger_json(LoggerCall::Table, req));
    let views = polled(
        h.backend
            .logger_json(LoggerCall::Views, serde_json::json!({})),
    );
    assert_eq!(views["views"][0]["name"], "traffic", "{views}");
    let page = table(serde_json::json!({"columns": ["id", "method"], "limit": 200}));
    assert_eq!(
        page["rows"][0]["cells"],
        serde_json::json!([flow, "GET"]),
        "{page}"
    );
    // The Dashboard's list of sends leaves out what a browser sent.
    let sends = polled(
        h.backend
            .logger_json(LoggerCall::Sends, serde_json::json!({"flows": 5000})),
    );
    assert_eq!(sends["runs"], serde_json::json!([]), "{sends}");
    // Following: nothing newer than the newest row.
    let newer = table(serde_json::json!({"after": flow, "oldest_first": true}));
    assert_eq!(newer["rows"], serde_json::json!([]), "{newer}");

    let saved = polled(h.backend.logger_json(
        LoggerCall::SetView,
        serde_json::json!({"save": {"name": "gets", "query": "method=GET", "columns": ["id"]}}),
    ));
    assert_eq!(saved["is_default"], false, "{saved}");
    let csv = polled(h.backend.logger_json(
        LoggerCall::Export,
        serde_json::json!({"query": "#gets", "columns": ["id", "method"], "format": "csv"}),
    ));
    assert_eq!(
        csv["content"],
        format!("#,Method\r\n{flow},GET\r\n"),
        "{csv}"
    );
    let refused = h
        .backend
        .logger_json(LoggerCall::Table, serde_json::json!({"query": "#nope"}))
        .recv_timeout(Duration::from_secs(30))
        .unwrap();
    assert!(refused.unwrap_err().contains("no saved view named"));
}

/// The stored secrets through the client layer: listed by name (Project
/// view), one forgotten, a second time refused.
#[test]
fn stored_secrets_through_the_client_layer() {
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    let mut c = one.client.clone();
    backend
        .block_on(async move {
            c.create_session_profile(pb::CreateSessionProfileRequest {
                name: "alice".into(),
            })
            .await?;
            let set = pb::SetSessionSecret {
                name: "token".into(),
                value: Some("planted-session-token".into()),
            };
            c.update_session_profile(pb::UpdateSessionProfileRequest {
                profile: "alice".into(),
                change: Some(pb::update_session_profile_request::Change::SetSecret(set)),
            })
            .await
        })
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let wait = Duration::from_secs(30);
    let id = "session-profile/1/token";
    let list = h
        .backend
        .list_secrets()
        .recv_timeout(wait)
        .unwrap()
        .unwrap();
    assert_eq!(list["secrets"][0]["id"], id, "{list}");
    assert!(!list.to_string().contains("planted-session-token"));
    let keep = |holder: &str| {
        let r = h.backend.move_secret_key(holder, None);
        r.recv_timeout(wait).unwrap()
    };
    assert_eq!(keep("key-file").unwrap()["holder"], "key-file");
    assert!(keep("pocket").is_err());
    let open = |p: Option<&str>| {
        let r = h.backend.open_secret_key(p.map(str::to_string));
        r.recv_timeout(wait).unwrap()
    };
    assert_eq!(open(None).unwrap()["state"], "open");
    let rotated = h.backend.rotate_secret_key().recv_timeout(wait).unwrap();
    // The token and the profile itself.
    assert_eq!(rotated.unwrap()["secrets"], 2);
    let long = "a long enough passphrase";
    let r = h.backend.move_secret_key("passphrase", Some(long.into()));
    let r = r.recv_timeout(wait).unwrap().unwrap();
    assert_eq!(
        (&r["holder"], &r["state"]),
        (&"passphrase".into(), &"open".into())
    );
    assert!(!r.to_string().contains(long));
    let forget = || {
        h.backend
            .forget_secrets(serde_json::json!({ "ids": [id] }))
            .recv_timeout(wait)
            .unwrap()
    };
    assert_eq!(forget().unwrap()["forgotten"][0], id);
    assert!(forget().unwrap_err().contains(id));
}

/// The accounts for AI agents through the client layer, as the Project view
/// shows and changes them.
#[test]
fn agent_accounts_through_the_client_layer() {
    use oxytalon_desktop::client::AccountCall;

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let wait = Duration::from_secs(30);
    let list = || {
        h.backend
            .list_accounts()
            .recv_timeout(wait)
            .unwrap()
            .unwrap()
    };
    let change = |c| h.backend.change_account(c).recv_timeout(wait).unwrap();
    assert!(list().is_empty());

    let allow = |account: &str| AccountCall::Allow {
        account: account.into(),
        name: "sandbox".into(),
        role: "agent".into(),
        person: String::new(),
    };
    assert!(change(allow("no-such-account-here")).is_err());
    // An account that every such system has.
    let account = if cfg!(windows) { "Guest" } else { "nobody" };
    let a = change(allow(account)).unwrap();
    assert_eq!(a.name, "sandbox");
    let hosts = |add: &[&str], remove: &[&str]| AccountCall::Hosts {
        account: a.id.clone(),
        add: add.iter().map(ToString::to_string).collect(),
        remove: remove.iter().map(ToString::to_string).collect(),
        limits: Default::default(),
    };
    assert!(change(hosts(&["*"], &[])).is_err());
    change(hosts(&["api.example.com"], &[])).unwrap();
    assert_eq!(list()[0].hosts, ["api.example.com:443"]);
    change(AccountCall::Hosts {
        account: a.id.clone(),
        add: Vec::new(),
        remove: Vec::new(),
        limits: [("api.example.com".to_string(), 1 << 20)].into(),
    })
    .unwrap();
    let u = list()[0].host_use[0].clone();
    assert_eq!((u.sent_today, u.limit_per_day), (0, 1 << 20));
    change(hosts(&[], &["api.example.com:443"])).unwrap();
    assert!(list()[0].hosts.is_empty());

    // The Team section: the account of a person, whose role changes and who
    // keeps their name. An agent can only work for somebody of the list.
    let person = |role: &str, person: &str| AccountCall::Allow {
        account: account.into(),
        name: "anna".into(),
        role: role.into(),
        person: person.into(),
    };
    assert!(change(person("agent", "tom")).is_err());
    for role in ["viewer", "tester", "lead"] {
        change(person(role, "")).unwrap();
        let l = list();
        assert_eq!((l.len(), l[0].role.as_str()), (1, role));
        assert_eq!(l[0].name, "anna");
    }
    for role in ["owner", "root"] {
        assert!(change(person(role, "")).is_err(), "{role}");
    }
    change(AccountCall::Remove(a.id.clone())).unwrap();
    assert!(list().is_empty());
}

/// External tools through the client layer: saved and allowed (Proxy >
/// Settings), then run on a message as Replay's right-click menu does.
#[test]
fn external_tools_through_the_client_layer() {
    use oxytalon_desktop::client::PipesCall;

    fn answer<T>(rx: std::sync::mpsc::Receiver<Result<T, String>>) -> T {
        rx.recv_timeout(Duration::from_secs(30))
            .expect("an answer")
            .unwrap_or_else(|e| panic!("{e}"))
    }

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    let call = |h: &Harness, c, v| answer(h.backend.pipes_json(c, v));
    let got = call(&h, PipesCall::Get, serde_json::json!({}));
    assert_eq!(got["allowed"], false, "{got}");
    let saved = call(
        &h,
        PipesCall::Set,
        serde_json::json!({"tools": [{"id": "echo", "title": "Echo", "command": "echo piped"}]}),
    );
    assert_eq!(saved["tools"][0]["timeout_s"], 10, "{saved}");
    let on = call(&h, PipesCall::Set, serde_json::json!({"allow": true}));
    assert_eq!(on["allowed"], true, "{on}");
    assert_eq!(on["tools"][0]["id"], "echo", "the tools stay: {on}");
    let raw = b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi";
    let run = call(
        &h,
        PipesCall::Run,
        serde_json::json!({
            "tool": "echo",
            "message": String::from_utf8(oxytalon_codec::text::base64_encode(raw, false)).unwrap(),
        }),
    );
    assert_eq!(
        run["text"], "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\npiped",
        "{run}"
    );
}

/// Message panes through the client layer: the defaults read, a pane saved
/// (the desktop's Proxy > Settings editor), run on request bytes sent with
/// the call (as Replay and Intercept do), and reset.
#[test]
fn message_panes_through_the_client_layer() {
    use oxytalon_desktop::client::PanesCall;

    fn answer<T>(rx: std::sync::mpsc::Receiver<Result<T, String>>) -> T {
        rx.recv_timeout(Duration::from_secs(30))
            .expect("an answer")
            .unwrap_or_else(|e| panic!("{e}"))
    }

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    let got = answer(h.backend.panes_json(PanesCall::Get, serde_json::json!({})));
    assert_eq!(got["is_default"], true, "{got}");

    let saved = answer(h.backend.panes_json(
        PanesCall::Set,
        serde_json::json!({"panes": [{
            "id": "q", "title": "Query", "input": "request_head",
            "steps": [{"op": "regex", "pattern": "\\?q=([^ ]+)", "group": 1},
                      {"op": "decode", "codec": "url"}]
        }]}),
    ));
    assert_eq!(saved["is_default"], false, "{saved}");

    let raw = b"GET /s?q=a%20b HTTP/1.1\r\nHost: x.test\r\n\r\n";
    let run = answer(h.backend.panes_json(
        PanesCall::Run,
        serde_json::json!({
            "request": String::from_utf8(oxytalon_codec::text::base64_encode(raw, false)).unwrap(),
            "location": "replay",
        }),
    ));
    assert_eq!(run["panes"][0]["text"], "a b", "{run}");

    let reset = answer(
        h.backend
            .panes_json(PanesCall::Set, serde_json::json!({"reset": true})),
    );
    assert_eq!(reset["is_default"], true, "{reset}");
}

#[test]
fn console_through_the_client_layer() {
    use serde_json::json;

    fn answer<T>(rx: std::sync::mpsc::Receiver<Result<T, String>>) -> T {
        rx.recv_timeout(Duration::from_secs(30))
            .expect("an answer")
            .unwrap_or_else(|e| panic!("{e}"))
    }

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // Off by default.
    let got = answer(h.backend.console("list", json!({})));
    assert_eq!(got["shell_enabled"], false, "{got}");

    // Switch on, run a command, see the console listed.
    let on = answer(h.backend.console("shell", json!({"enabled": true})));
    assert_eq!(on["shell_enabled"], true, "{on}");
    let started = answer(
        h.backend
            .console("start", json!({"command": "echo client-hi"})),
    );
    assert_eq!(started["command"], "echo client-hi", "{started}");
    let id = started["id"].as_u64().expect("an id");

    let listed = answer(h.backend.console("list", json!({})));
    let consoles = listed["consoles"].as_array().unwrap();
    assert!(consoles.iter().any(|c| c["id"] == id), "{listed}");

    // Poll the output: a chunk must carry its text in a `text` string field
    // (what the desktop and CLI read), or the output pane stays empty.
    let start = std::time::Instant::now();
    let mut seen = String::new();
    loop {
        let out = answer(h.backend.console("get", json!({"id": id, "after": 0})));
        if let Some(chunks) = out["chunks"].as_array() {
            for c in chunks {
                assert!(c["text"].is_string(), "chunk has no text string: {c}");
                seen.push_str(c["text"].as_str().unwrap_or(""));
            }
        }
        if out["info"]["state"] != "running" {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "console never ended"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        seen.contains("client-hi"),
        "output not seen through text field: {seen:?}"
    );

    // Switch off again.
    let off = answer(h.backend.console("shell", json!({"enabled": false})));
    assert_eq!(off["shell_enabled"], false, "{off}");
}

#[test]
fn project_search_through_the_client_layer() {
    use oxytalon_desktop::client::SearchCall;
    use serde_json::json;

    fn answer<T>(rx: std::sync::mpsc::Receiver<Result<T, String>>) -> T {
        rx.recv_timeout(Duration::from_secs(30))
            .expect("an answer")
            .unwrap_or_else(|e| panic!("{e}"))
    }

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // Something to find: a saved workflow.
    answer(
        h.backend
            .search_json(SearchCall::Find, json!({"search": {"text": "x"}})),
    );
    h.backend.workflow_save(
        json!({
            "name": "w1", "description": "the needle",
            "steps": [{"op": "output", "value": "x"}]
        })
        .to_string(),
    );
    let found = (0..100)
        .find_map(|_| {
            let v = answer(h.backend.search_json(
                SearchCall::Find,
                json!({"search": {"text": "NEEDLE"}, "no_history": true}),
            ));
            if v["counts"]["workflow"] == 1 {
                return Some(v);
            }
            std::thread::sleep(Duration::from_millis(50));
            None
        })
        .expect("the workflow is found");
    assert_eq!(found["items"][0]["target"]["name"], "w1", "{found}");

    let past = answer(h.backend.search_json(SearchCall::History, json!({})));
    assert_eq!(past["history"].as_array().unwrap().len(), 1, "{past}");
    // Listed without a text, looked at again from its marks, exported.
    let all = json!({"kinds": ["workflow"], "group": true});
    let listed = answer(
        h.backend
            .search_json(SearchCall::Find, json!({"search": all, "no_history": true})),
    );
    assert_eq!(listed["counts"]["workflow"], 1, "{listed}");
    let later = answer(h.backend.search_json(
        SearchCall::Find,
        json!({"search": all, "since": listed["marks"]}),
    ));
    assert_eq!(later["items"], json!([]), "{later}");
    let csv = answer(
        h.backend
            .search_json(SearchCall::Export, json!({"search": all})),
    );
    assert_eq!((&csv["rows"], &csv["complete"]), (&json!(1), &json!(true)));
    assert!(csv["content"].as_str().unwrap().contains("w1"), "{csv}");
    let saved = answer(h.backend.search_json(
        SearchCall::Save,
        json!({"name": "n", "search": {"text": "needle"}, "alert": true}),
    ));
    let list = answer(h.backend.search_json(SearchCall::Saved, json!({})));
    assert_eq!(list["saved"][0]["alert"], true, "{list}");
    // Nothing new since it was saved.
    let alerts = answer(
        h.backend
            .search_json(SearchCall::Alerts, json!({"search_id": null})),
    );
    assert_eq!(alerts["alerts"], json!([]), "{alerts}");
    let done = answer(h.backend.search_json(
        SearchCall::ResolveAlerts,
        json!({"search_id": saved["id"], "delete": false}),
    ));
    assert_eq!(done["changed"], 0, "{done}");
    answer(
        h.backend
            .search_json(SearchCall::Delete, json!({"id": saved["id"]})),
    );
    answer(h.backend.search_json(SearchCall::ClearHistory, json!({})));
    let bad = h
        .backend
        .search_json(
            SearchCall::Find,
            json!({"search": {"text": "((", "mode": "regex"}}),
        )
        .recv_timeout(Duration::from_secs(30))
        .unwrap();
    assert!(bad.unwrap_err().contains("invalid"));
}

#[test]
fn a_stepper_chain_through_the_client_layer() {
    use oxytalon_desktop::client::StepperCall;
    use oxytalon_desktop::stepper::{Chain, Outcome, Read};
    use serde_json::json;

    fn answer<T>(rx: std::sync::mpsc::Receiver<Result<T, String>>) -> T {
        rx.recv_timeout(Duration::from_secs(30))
            .expect("an answer")
            .unwrap_or_else(|e| panic!("{e}"))
    }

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
    let (port, seen) = origin();
    h.backend
        .block_on(raw_client.new_engagement(pb::NewEngagementRequest {
            name: "stepper".into(),
            scope: Some(pb::Scope {
                allow: vec![pb::Rule {
                    cidr: Some("127.0.0.1/32".into()),
                    ports: vec![port.to_string()],
                    ..Default::default()
                }],
                deny: vec![],
            }),
        }))
        .unwrap();

    // Run the first request alone and point at a value in its answer.
    let target = format!("http://127.0.0.1:{port}");
    let mut chain = Chain::default();
    chain.add(
        &target,
        &format!("GET /first HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    chain.name = "two-steps".into();
    let run = |h: &Harness, c: &Chain, n: usize| {
        Outcome::from_run(&answer(
            h.backend
                .stepper(StepperCall::Run, json!({ "definition": c.part(n) })),
        ))
    };
    let first = run(&h, &chain, 1);
    assert_eq!(first.ended, None);
    let flow = first.sent("step1").unwrap().flow.expect("a flow");
    let (text, _) = answer(h.backend.answer_polled(flow, 1024));
    let text = String::from_utf8(text).unwrap();
    assert!(text.ends_with("ok /first"), "{text}");
    let v = answer(h.backend.stepper(
        StepperCall::Reading,
        json!({ "flow": flow, "value": "/first" }),
    ));
    let mut read = Read::from_step(&v["extract"]).unwrap();
    read.var = chain.free_var(v["name"].as_str().unwrap());
    let var = read.var.clone();
    chain.steps[0].reads.push(read);

    // The next request uses it.
    chain.add(
        &target,
        &format!("GET /second?v={{{{{var}|url}}}} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(chain.problems(1).is_empty(), "{:?}", chain.problems(1));
    let both = run(&h, &chain, 2);
    assert_eq!(both.ended, None);
    assert_eq!(both.value(&var), Some("/first"));
    assert_eq!(both.sent("step2").unwrap().status, Some(200));
    let last = seen.lock().unwrap().last().cloned().unwrap();
    assert!(
        last.starts_with(b"GET /second?v=%2Ffirst "),
        "{}",
        String::from_utf8_lossy(&last)
    );

    // Saved, listed and read back as the same chain; then deleted.
    let saved = answer(h.backend.stepper(StepperCall::Save, chain.definition()));
    assert_eq!(saved["name"], "two-steps");
    let list = answer(h.backend.stepper(StepperCall::List, json!({})));
    let back = Chain::from_definition(&list[0]["definition"]).unwrap();
    assert_eq!(back.definition(), list[0]["definition"]);
    for (b, c) in back.steps.iter().zip(&chain.steps) {
        assert_eq!(
            (&b.id, &b.target, &b.request),
            (&c.id, &c.target, &c.request)
        );
        assert_eq!(b.reads, c.reads);
    }
    assert_eq!(back.steps.len(), chain.steps.len());

    // The two captured requests make a chain of their own.
    let flows: Vec<i64> = both.sent.iter().filter_map(|(_, s)| s.flow).collect();
    let v = answer(
        h.backend
            .stepper(StepperCall::FromFlows, json!({ "flows": flows })),
    );
    assert_eq!(
        Chain::from_definition(&v["workflow"]).unwrap().steps.len(),
        2,
        "{v}"
    );

    answer(
        h.backend
            .stepper(StepperCall::Delete, json!({ "name": "two-steps" })),
    );
    assert_eq!(
        answer(h.backend.stepper(StepperCall::List, json!({}))),
        json!([])
    );
}

/// Notes, what is noted about a request, and Replay's collections and notes.
#[test]
fn notes_and_collections_through_the_client_layer() {
    use oxytalon_desktop::client::NotesCall;
    use oxytalon_desktop::notebook::Ref;
    use serde_json::json;

    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let flow = page_flow(&project);
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    // The markup the app writes is what the daemon links.
    let body = format!("Odd answer {}", Ref::flow(flow).markup());
    let note = polled(h.backend.notes_json(
        NotesCall::Save,
        json!({ "title": "", "folder": "auth", "body": body }),
    ));
    let id = note["id"].as_i64().unwrap();
    h.wait("the note's event", |_, m| match m {
        Msg::Event(e) => match &e.kind {
            Some(pb::event::Kind::NotesChanged(n)) if n.id == id => Some(()),
            _ => None,
        },
        _ => None,
    });
    let got = polled(h.backend.notes_json(NotesCall::Get, json!({ "id": id })));
    assert_eq!(got["refs"][0]["id"], flow, "{got}");
    assert_eq!(got["revision"], note["revision"]);
    let (marks, about) = polled(h.backend.notes_about("flow", flow, Some(flow)));
    assert_eq!(marks.unwrap().id, flow);
    assert_eq!(about["notes"][0]["id"], id, "{about}");
    // A text written over another one is refused by a code the app reads.
    let req = json!({ "id": id, "body": "x", "revision": 0 });
    let refused = h.backend.notes_json(NotesCall::Save, req);
    let refused = refused.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(refused.unwrap_err().starts_with("conflict"));
    let list = polled(h.backend.notes_json(NotesCall::List, json!({ "text": "" })));
    assert_eq!(list["folders"], json!(["auth"]));

    // A pasted picture is kept, read back as it was and exported beside the
    // notes.
    let red = egui::Color32::from_rgb(200, 10, 20);
    let mut image = egui::ColorImage::filled([3, 2], egui::Color32::WHITE);
    image[(2, 1)] = red;
    let picture = polled(h.backend.add_note_picture(image.into()));
    let shown = polled(h.backend.note_picture(picture, 1024));
    assert_eq!((shown.size, shown.cut), ([3, 2], false));
    assert_eq!(shown.rgba[20..], [200, 10, 20, 255]);
    let req = json!({ "id": id, "append": Ref::picture(picture).markup() });
    polled(h.backend.notes_json(NotesCall::Save, req));
    let out = dir.path().join("notes.md");
    let written = polled(h.backend.export_notes(json!({}), out.clone()));
    assert_eq!(
        (&written["notes"], &written["pictures"]),
        (&json!(1), &json!(1))
    );
    let pictures = std::path::PathBuf::from(written["directory"].as_str().unwrap());
    assert_eq!(std::fs::read_dir(pictures).unwrap().count(), 1);
    assert!(std::fs::read_to_string(&out).unwrap().contains("!["));
    let none = h.backend.note_picture(picture + 1, 1024);
    let none = none.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(none.err().unwrap().starts_with("not_found"));

    h.backend.create_replay(flow);
    let s = h.reply("a session", |r| match r {
        Reply::ReplayCreated(s) => Some(s.clone()),
        _ => None,
    });
    let req = json!({ "sessions": [s.id], "to": "login" });
    let moved = polled(h.backend.notes_json(NotesCall::Move, req));
    assert_eq!(moved["moved"], 1);
    h.backend.set_replay_note(s.id, "needs a token".into());
    let s = h.reply("the session's note", |r| match r {
        Reply::ReplayNote(s) => Some(s.clone()),
        _ => None,
    });
    assert_eq!((&*s.collection, &*s.note), ("login", "needs a token"));

    polled(h.backend.notes_json(NotesCall::Delete, json!({ "id": id })));
    let gone = h.backend.notes_json(NotesCall::Get, json!({ "id": id }));
    let gone = gone.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(gone.unwrap_err().starts_with("not_found"));
}

/// The passphrase lock as the app uses it: set, lock now, a question when a
/// call needs it (which ends when the app goes away), remove.
#[test]
fn the_passphrase_lock_through_the_client_layer() {
    const PASS: &str = "correct horse battery";
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process_with(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
            backend.new_keys(),
        ))
        .unwrap();
    // Never the lock of whoever runs this.
    let file = dir.path().join("lock.json");
    one.use_lock_file(&file, 1000).unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let lock = |m: &Msg| match m {
        Msg::Reply(Reply::Lock(s)) => Some((s.on, s.unlocked)),
        _ => None,
    };
    let long = Duration::from_secs(20);
    h.backend.lock_status();
    assert_eq!(h.wait("off", |_, m| lock(m)), (false, true));

    let r = h.backend.set_lock(None, "short".into());
    assert!(r.recv_timeout(long).unwrap().is_err());
    let r = h.backend.set_lock(None, PASS.into());
    r.recv_timeout(long).unwrap().unwrap();
    h.backend.lock_status();
    assert_eq!(h.wait("set", |_, m| lock(m)), (true, true));
    // Setting it was enough: nothing asks.
    h.backend.set_agent_policy(Some("auto".into()), None);
    h.wait("policy", |_, m| match m {
        Msg::Reply(Reply::AgentPolicy(_)) => Some(()),
        Msg::Passphrase { .. } => panic!("asked while unlocked"),
        _ => None,
    });

    h.backend.lock_now();
    assert_eq!(h.wait("locked", |_, m| lock(m)), (true, false));
    let question = |_: &mut Harness, m: &Msg| match m {
        Msg::Passphrase { wrong, answer } => Some((*wrong, answer.clone())),
        Msg::Reply(Reply::AgentPolicy(_)) => panic!("done without the passphrase"),
        _ => None,
    };
    // Said no: the call is refused. The next one asks again.
    h.backend.set_agent_policy(Some("ask".into()), None);
    let (_, answer) = h.wait("the question", question);
    answer.send(None).unwrap();
    let code = h.wait("the refusal's error", |_, m| match m {
        Msg::Error { err, .. } => Some(err.code.clone()),
        _ => None,
    });
    assert_eq!(code, "locked");
    h.backend.set_agent_policy(Some("ask".into()), None);
    let (wrong, answer) = h.wait("another question", question);
    assert!(!wrong);
    answer.send(Some("not this one".into())).unwrap();
    let (wrong, answer) = h.wait("asked again", question);
    assert!(wrong);
    answer.send(Some(PASS.into())).unwrap();
    let mode = h.wait("the change", |_, m| match m {
        Msg::Reply(Reply::AgentPolicy(p)) => Some(p.mode.clone()),
        _ => None,
    });
    assert_eq!(mode, "ask");

    let r = h.backend.remove_lock("not this one".into());
    assert!(r.recv_timeout(long).unwrap().is_err());
    let r = h.backend.remove_lock(PASS.into());
    r.recv_timeout(long).unwrap().unwrap();
    h.backend.lock_status();
    assert_eq!(h.wait("removed", |_, m| lock(m)), (false, true));

    // Closing the app does not wait for an answer.
    let r = h.backend.set_lock(None, PASS.into());
    r.recv_timeout(long).unwrap().unwrap();
    h.backend.lock_now();
    assert_eq!(h.wait("locked", |_, m| lock(m)), (true, false));
    h.backend.unlock();
    let _open = h.wait("a last question", question);
    let start = Instant::now();
    drop(h);
    assert!(start.elapsed() < Duration::from_secs(5));
}

/// Somebody else changes what is being edited here: the app is told, its save
/// is refused, and "Keep mine" saves it over that change.
#[test]
fn a_newer_version_through_the_client_layer() {
    const HOSTS: &str = "network.hosts";
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let backend = Backend::new(|| {}).unwrap();
    let one = backend
        .block_on(oxytalon_api::in_process_with(
            &project,
            SystemScopeSource::Fixed(SystemScope::Absent),
            backend.keys(),
        ))
        .unwrap();
    backend.attach(one.client.clone());
    let mut h = Harness {
        backend,
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });
    let hosts = |name: &str| {
        vec![pb::HostOverride {
            host: name.into(),
            addresses: vec!["127.0.0.1".into()],
        }]
    };
    let shown = |_: &mut Harness, m: &Msg| match m {
        Msg::Reply(Reply::Network(s)) => {
            Some(s.hosts.iter().map(|h| h.host.clone()).collect::<Vec<_>>())
        }
        _ => None,
    };
    h.backend.get_network_settings();
    assert!(h.wait("the settings", shown).is_empty());
    let keys = h.backend.keys();
    keys.hold(HOSTS);

    let ann = oxytalon_model::Origin::Member {
        name: "ann".into(),
        role: oxytalon_model::Role::Lead,
    };
    let theirs = vec![oxytalon_core::network::HostOverride {
        host: "ann.test".into(),
        addresses: vec!["127.0.0.1".parse().unwrap()],
    }];
    one.engine().set_host_overrides(&ann, theirs).unwrap();
    let change = h.wait("the event", |_, m| match m {
        Msg::Event(e) => match &e.kind {
            Some(pb::event::Kind::Saved(s)) if s.thing == HOSTS => {
                assert_eq!(e.actor, "user:ann");
                Some(s.change)
            }
            _ => None,
        },
        _ => None,
    });
    assert!(change > keys.held(HOSTS).unwrap());
    assert!(!keys.is_own(HOSTS, change));

    h.backend.set_host_overrides(hosts("mine.test"));
    let code = h.wait("the error of the save", |_, m| match m {
        Msg::Error { err, .. } => Some(err.code.clone()),
        _ => None,
    });
    assert_eq!(code, "conflict");
    assert_eq!(keys.refused(HOSTS), Some(change));
    h.backend.get_network_settings();
    assert_eq!(h.wait("theirs", shown), ["ann.test"]);

    keys.save_over(HOSTS, change);
    h.backend.set_host_overrides(hosts("mine.test"));
    assert_eq!(h.wait("mine", shown), ["mine.test"]);

    h.backend.set_open("w".into(), vec![HOSTS.into()]);
    h.wait("it is open", |_, m| match m {
        Msg::Event(e) => matches!(e.kind, Some(pb::event::Kind::OpenChanged(_))).then_some(()),
        _ => None,
    });
    let open = h.backend.list_open();
    let open = open.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
    assert_eq!(open[0].things, [HOSTS]);
}

/// An encrypted project in the app: its server waits for the passphrase, the
/// app unlocks it over the connection it has, makes the recovery key and
/// writes a backup.
#[test]
fn an_encrypted_project_is_unlocked_and_backed_up_through_the_client_layer() {
    use oxytalon_core::encrypt::{EncryptReq, encrypt_project};
    use oxytalon_core::keys::{KeyPlace, PASSPHRASE};
    use oxytalon_desktop::client::{BackupRun, Endpoint};

    const PASS: &str = "correct horse battery";
    let dir = tempfile::tempdir().unwrap();
    let project = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let me = oxytalon_model::Origin::User("me".into());
    let owner = oxytalon_core::lock::Owner::show(&me, None, None).unwrap();
    let req = EncryptReq {
        holder: Some(PASSPHRASE.into()),
        passphrase: Some(PASS.into()),
        ..Default::default()
    };
    let file = KeyPlace::File(dir.path().join("secret.key"));
    encrypt_project(&project, &owner, &req, file, &|_, _| {}).unwrap();

    let at = project.clone();
    let server = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let system = SystemScopeSource::Fixed(SystemScope::Absent);
        rt.block_on(oxytalon_api::serve(&at, system))
    });
    let mut h = Harness {
        backend: Backend::new(|| {}).unwrap(),
        history: History::default(),
        queue: InterceptQueue::default(),
    };
    h.backend.open(Endpoint::local(&project), false);
    let keys = h.wait("locked", |_, m| match m {
        Msg::Conn(ConnState::Locked(k)) => Some(k.clone()),
        Msg::Conn(ConnState::Connected) => panic!("open without the passphrase"),
        _ => None,
    });
    assert!(keys.needs_passphrase && keys.holder == PASSPHRASE);
    // Nothing else is asked of a server that waits.
    assert!(!h.backend.is_connected());
    let wait = Duration::from_secs(60);
    assert!(
        h.backend
            .list_secrets()
            .recv_timeout(wait)
            .unwrap()
            .is_err()
    );

    let open = |h: &Harness, p: &str| {
        let r = h.backend.open_secret_key(Some(p.into()));
        r.recv_timeout(wait).unwrap()
    };
    assert!(open(&h, "a wrong passphrase").is_err());
    assert_eq!(open(&h, PASS).unwrap()["state"], "open");
    h.wait("connected", |_, m| {
        matches!(m, Msg::Conn(ConnState::Connected)).then_some(())
    });

    let recovery = |replace| {
        let r = h.backend.new_recovery_key(replace);
        r.recv_timeout(wait).unwrap()
    };
    let code = recovery(false).unwrap()["recovery_key"].clone();
    let code = code.as_str().unwrap();
    assert!(recovery(false).is_err(), "one is replaced only when asked");

    let to = dir.path().join("p.oxybackup");
    let backup = |run: Arc<BackupRun>| {
        let r = h.backend.backup(to.clone(), None, run);
        r.recv_timeout(wait).unwrap()
    };
    let stopped = Arc::<BackupRun>::default();
    stopped
        .stop
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(backup(stopped).is_err() && !to.exists(), "no half a file");
    let done = backup(Arc::default()).unwrap();
    let bytes = std::fs::read(&to).unwrap();
    assert_eq!(done["bytes"], bytes.len());
    assert!(!done.to_string().contains(code));
    assert!(backup(Arc::default()).unwrap_err().contains("exists"));
    assert_eq!(std::fs::read(&to).unwrap(), bytes);

    h.backend
        .block_on(async {
            let mut c = oxytalon_api::connect(&project).await.unwrap();
            c.shutdown(pb::ShutdownRequest {}).await
        })
        .unwrap();
    server.join().unwrap().unwrap();
}
