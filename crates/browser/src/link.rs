//! The link to a running managed browser, over its DevTools pipe.
//!
//! The link attaches to every page, frame and worker the browser opens and
//! gives each http(s) request a label of its own: a header with a random
//! part per launch and a number. The project's proxy takes the header out as
//! the request arrives, so it tells OxyTalon which of the browser's requests
//! a flow is, and no target ever sees it. What in the page sent each request
//! is told to the daemon by that label ([`crate::source`]), and so is what
//! pages do with text from outside them ([`crate::live`]). What a page holds
//! is told when the daemon asks ([`crate::state`]).
//!
//! **A label must never reach a target**, so a request gets one only when
//! the proxy that will carry it is known to take it out: not when the daemon
//! does not say that its proxy does (an older daemon), not when the daemon
//! cannot be asked, and not on https requests to hosts the project relays
//! without interception (TLS pass-through). What the daemon said is used for
//! [`FRESH`] at most.
//!
//! Chromium sends a request whose headers were given to it in alphabetical
//! order. A request that gets no label is continued untouched and keeps the
//! browser's own order.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use oxytalon_api::{Client, pb};
use oxytalon_cdp::{CdpError, Connection, Event, Events};
use oxytalon_model::{DomLead, Error};
use oxytalon_net::DestPattern;
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::live::{self, Heard, Made, Pages};
use crate::pause::{Do, Pauser};
use crate::source::{self, Requests};
use crate::state::{self, HasTabs, Tabs};

/// How long the daemon's answer about labels is used before it is asked
/// again.
const FRESH: Duration = Duration::from_secs(1);
/// How long a request waits for that answer before it goes without a label.
const ASK_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the browser may take to show its first page.
const FIRST_PAGE: Duration = Duration::from_secs(20);
/// How long one command may take.
const COMMAND: Duration = Duration::from_secs(30);
/// How many earlier tasks a call stack goes back.
const ASYNC_DEPTH: u32 = 16;
/// After how many logged messages the browser is told to let go of them.
const RELEASE_LOGGED: u32 = 200;

/// The browser's own developer tools windows: not pages under test.
pub(crate) fn is_devtools(url: &str) -> bool {
    url.starts_with("devtools://")
}

/// What the daemon says about labels.
#[derive(Debug, Clone, Default)]
struct Policy {
    /// The header its proxy takes out; `None`: no request gets a label.
    header: Option<String>,
    /// Hosts whose TLS the proxy relays unread. `None`: not known, so every
    /// https host is taken for one.
    passthrough: Option<Vec<DestPattern>>,
}

impl Policy {
    fn read(status: pb::ProxyStatusReply, network: pb::NetworkSettings) -> Policy {
        Policy {
            header: Some(status.page_label).filter(|h| !h.is_empty()),
            passthrough: network.passthrough.iter().map(|p| p.parse().ok()).collect(),
        }
    }

    /// The header to label a request to `url` with, if it may get one.
    fn header_for(&self, url: &str) -> Option<&str> {
        let header = self.header.as_deref()?;
        let (tls, host, port) = origin_of(url)?;
        if tls
            && self
                .passthrough
                .as_ref()?
                .iter()
                .any(|p| p.matches(&host, port))
        {
            return None;
        }
        Some(header)
    }
}

/// Whether an http(s) URL is https, its host and its port.
fn origin_of(url: &str) -> Option<(bool, String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let tls = match scheme {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, port) = v6.split_once(']')?;
            (host, port.strip_prefix(':'))
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(p) => p.parse().ok()?,
        None if tls => 443,
        None => 80,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some((tls, host, port))
}

/// The header list a request goes on with, or `None` to leave its headers
/// alone. `drop` is the label header's name, whoever set it (a page may try,
/// and a service worker's request comes by twice).
fn relabel(headers: &Value, drop: Option<&str>, label: Option<(&str, &str)>) -> Option<Value> {
    let is_label = |name: &str| drop.is_some_and(|d| name.eq_ignore_ascii_case(d));
    let own = headers.as_object()?;
    if label.is_none() && !own.keys().any(|k| is_label(k)) {
        return None;
    }
    let mut list: Vec<Value> = own
        .iter()
        .filter(|(name, _)| !is_label(name))
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();
    if let Some((name, value)) = label {
        list.push(json!({ "name": name, "value": value }));
    }
    Some(Value::Array(list))
}

struct Labels {
    client: Client,
    /// Random per launch, so a page cannot guess another request's label.
    token: String,
    next: AtomicU64,
    policy: Mutex<Option<(Instant, Arc<Policy>)>>,
    requests: std::sync::Mutex<Requests>,
    reports: mpsc::Sender<pb::SourceReport>,
    pages: std::sync::Mutex<Pages>,
    leads: mpsc::Sender<pb::DomLead>,
    tabs: std::sync::Mutex<Tabs>,
    pauses: Pauser,
}

impl HasTabs for Labels {
    fn with<T>(&self, f: impl FnOnce(&Tabs) -> T) -> T {
        f(&self.tabs.lock().unwrap_or_else(|p| p.into_inner()))
    }

    fn pauses(&self) -> &Pauser {
        &self.pauses
    }
}

impl Labels {
    fn new(client: Client) -> Labels {
        let (reports, unsent) = mpsc::channel(source::MAX_UNSENT);
        let mut c = client.clone();
        tokio::spawn(source::report(unsent, async move |reports| {
            c.report_request_sources(pb::ReportRequestSourcesRequest { reports })
                .await
        }));
        let (leads, unsent) = mpsc::channel(source::MAX_UNSENT);
        let mut c = client.clone();
        tokio::spawn(source::report(unsent, async move |leads| {
            c.report_dom_leads(pb::ReportDomLeadsRequest { leads })
                .await
        }));
        Labels {
            client,
            pages: Default::default(),
            tabs: Default::default(),
            pauses: Default::default(),
            leads,
            requests: Default::default(),
            reports,
            token: format!("{:016x}", RandomState::new().build_hasher().finish()),
            next: AtomicU64::new(0),
            policy: Mutex::new(None),
        }
    }

    /// What the daemon says, asked again once [`FRESH`] has passed. Requests
    /// that need it at the same time share one question.
    async fn policy(&self) -> Arc<Policy> {
        let mut held = self.policy.lock().await;
        if let Some((at, p)) = held.as_ref()
            && at.elapsed() < FRESH
        {
            return p.clone();
        }
        let (mut a, mut b) = (self.client.clone(), self.client.clone());
        // Counted from before the question: the answer may be older than
        // its arrival.
        let asked = Instant::now();
        let answers = tokio::time::timeout(ASK_TIMEOUT, async {
            tokio::try_join!(
                a.proxy_status(pb::ProxyStatusRequest {}),
                b.get_network_settings(pb::GetNetworkSettingsRequest {}),
            )
        })
        .await;
        let policy = Arc::new(match answers {
            Ok(Ok((status, network))) => Policy::read(status.into_inner(), network.into_inner()),
            _ => Policy::default(),
        });
        *held = Some((asked, policy.clone()));
        policy
    }

    fn requests(&self) -> std::sync::MutexGuard<'_, Requests> {
        self.requests.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn report(&self, reports: impl IntoIterator<Item = pb::SourceReport>) {
        for r in reports {
            // Full: the daemon does not keep up, and the page goes first.
            let _ = self.reports.try_send(r);
        }
    }

    fn pages(&self) -> std::sync::MutexGuard<'_, Pages> {
        self.pages.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lead(&self, session: &str, l: DomLead) {
        let tab = self.requests().tab(Some(session));
        let _ = self.leads.try_send(live::lead(tab, l));
    }

    /// Keep what a tab's console shows, and which tabs there are.
    fn tab_event(&self, ev: &Event) {
        let session = match ev.method.as_str() {
            "Target.attachedToTarget" => ev.params["sessionId"].as_str(),
            _ => ev.session_id.as_deref(),
        };
        let tab = self.requests().tab(session);
        let mut tabs = self.tabs.lock().unwrap_or_else(|p| p.into_inner());
        tabs.event(ev, tab);
    }

    /// Whether a page stopped, and what to do about it.
    fn pause_event(&self, ev: &Event) -> Option<Do> {
        let tab = self.requests().tab(ev.session_id.as_deref());
        self.pauses.held().event(ev, tab, state::now_ms())
    }

    /// Read the code a page made and see what outside text is in it.
    async fn read_code(&self, conn: &Connection, made: Made) {
        let session = made.session.clone();
        let script = json!({ "scriptId": made.script });
        let source = conn
            .call_in(Some(&session), "Debugger.getScriptSource", script, COMMAND)
            .await;
        // Gone already: the page was left.
        let Ok(source) = source else {
            return;
        };
        let code = source["scriptSource"].as_str().unwrap_or("");
        let lead = self.pages().code(made, code);
        if let Some(l) = lead {
            self.lead(&session, l);
        }
    }

    /// Send a paused request on its way, labelled when it may be.
    async fn release(&self, conn: &Connection, ev: &Event) {
        let request = &ev.params["request"];
        let session = ev.session_id.as_deref();
        let policy = self.policy().await;
        let value = policy
            .header_for(request["url"].as_str().unwrap_or(""))
            .map(|name| {
                let n = self.next.fetch_add(1, Ordering::Relaxed) + 1;
                (name, format!("{}-{n}", self.token))
            });
        let headers = relabel(
            &request["headers"],
            policy.header.as_deref(),
            value.as_ref().map(|(name, v)| (*name, v.as_str())),
        );
        if let (Some((_, label)), Some(id)) = (&value, ev.params["networkId"].as_str()) {
            let redirected = !ev.params["redirectedRequestId"].is_null();
            let told = self.requests().labelled(id, label.clone(), redirected);
            self.report(told);
        }
        let id = &ev.params["requestId"];
        let mut params = json!({ "requestId": id });
        let changed = headers.is_some();
        if let Some(h) = headers {
            params["headers"] = h;
        }
        let sent = conn
            .call_in(session, "Fetch.continueRequest", params, COMMAND)
            .await;
        // A header list the browser does not take must not hang the page.
        if changed && matches!(sent, Err(CdpError::Protocol { .. })) {
            let _ = conn
                .call_in(
                    session,
                    "Fetch.continueRequest",
                    json!({ "requestId": id }),
                    COMMAND,
                )
                .await;
        }
    }
}

fn auto_attach() -> Value {
    json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true })
}

/// Set up a page, frame or worker the browser just opened, then let it run.
/// The commands are sent in this order without waiting in between: some are
/// answered only once the target runs.
async fn attach(conn: &Connection, pauses: &Pauser, session: &str, watch: bool, document: bool) {
    let run = conn.call_in(
        Some(session),
        "Runtime.runIfWaitingForDebugger",
        json!({}),
        COMMAND,
    );
    if !watch {
        let _ = run.await;
        return;
    }
    let set =
        |method: &'static str, params: Value| conn.call_in(Some(session), method, params, COMMAND);
    let script = async {
        if document {
            let [page, binding, script] = live::setup().map(|(m, p)| set(m, p));
            let _ = tokio::join!(biased; page, binding, script);
        }
    };
    // Not every target has every domain (a dedicated worker has no Fetch:
    // its requests come by in its page's session), so errors are expected.
    let _ = tokio::join!(
        biased;
        // What sends each request; the browser need not keep the bodies.
        set(
            "Network.enable",
            json!({ "maxTotalBufferSize": 0, "maxResourceBufferSize": 0, "maxPostDataSize": 0 }),
        ),
        // Without this a call stack has its first line only.
        set("Runtime.enable", json!({})),
        // What the browser itself writes to the console.
        set("Log.enable", json!({})),
        // Call stacks through `await` and timers need the debugger. It never
        // stops the page (a `debugger` line in it is passed over) unless a
        // person asked for a pause.
        set("Debugger.enable", json!({ "maxScriptsCacheSize": 0 })),
        set("Debugger.setSkipAllPauses", json!({ "skip": true })),
        set("Debugger.setAsyncCallStackDepth", json!({ "maxDepth": ASYNC_DEPTH })),
        conn.call_in(
            Some(session),
            "Fetch.enable",
            json!({ "patterns": [{ "urlPattern": "http://*" }, { "urlPattern": "https://*" }] }),
            COMMAND,
        ),
        conn.call_in(Some(session), "Target.setAutoAttach", auto_attach(), COMMAND),
        script,
        pauses.prepare(conn, session),
        run,
    );
    pauses.ready(conn, session).await;
}

/// Link to a browser that was started on an empty page: attach to it, keep
/// attaching to what it opens for as long as it runs, and open `url` in its
/// first page. Returns once the page was told to load.
pub(crate) async fn start(
    conn: &Connection,
    mut events: Events,
    client: Client,
    url: &str,
) -> Result<(), Error> {
    let labels = Arc::new(Labels::new(client));
    let (page_tx, page_rx) = oneshot::channel::<String>();
    let c = conn.clone();
    tokio::spawn(async move {
        let mut first = Some(page_tx);
        let mut logged = 0u32;
        let state = state::serve(c.clone(), labels.clone(), labels.client.clone());
        let state = tokio::spawn(state);
        while let Some(ev) = events.recv().await {
            let told = labels.requests().event(&ev);
            labels.report(told);
            labels.tab_event(&ev);
            if let Some(what) = labels.pause_event(&ev) {
                let (c, labels) = (c.clone(), labels.clone());
                tokio::spawn(async move { labels.pauses.act(&c, what).await });
            }
            let heard = labels.pages().event(&ev);
            match heard {
                Some(Heard::Lead(session, l)) => labels.lead(&session, l),
                Some(Heard::Made(made)) => {
                    let (c, labels) = (c.clone(), labels.clone());
                    tokio::spawn(async move { labels.read_code(&c, made).await });
                }
                None => {}
            }
            match ev.method.as_str() {
                // The browser keeps what a page logs for as long as a client
                // may ask about it. What is needed is kept as text.
                "Runtime.consoleAPICalled" | "Runtime.exceptionThrown" => {
                    logged += 1;
                    if logged >= RELEASE_LOGGED {
                        logged = 0;
                        let c = c.clone();
                        tokio::spawn(async move {
                            let group = json!({ "objectGroup": "console" });
                            let session = ev.session_id.as_deref();
                            let _ = c
                                .call_in(session, "Runtime.releaseObjectGroup", group, COMMAND)
                                .await;
                        });
                    }
                }
                "Target.attachedToTarget" => {
                    let Some(session) = ev.params["sessionId"].as_str().map(str::to_string) else {
                        continue;
                    };
                    let info = &ev.params["targetInfo"];
                    let watch = !is_devtools(info["url"].as_str().unwrap_or(""));
                    let page = (watch && info["type"] == "page")
                        .then(|| first.take())
                        .flatten();
                    let document = live::has_document(info["type"].as_str().unwrap_or(""));
                    let (c, labels) = (c.clone(), labels.clone());
                    tokio::spawn(async move {
                        attach(&c, &labels.pauses, &session, watch, document).await;
                        if let Some(tx) = page {
                            let _ = tx.send(session);
                        }
                    });
                }
                "Fetch.requestPaused" => {
                    let (c, labels) = (c.clone(), labels.clone());
                    tokio::spawn(async move { labels.release(&c, &ev).await });
                }
                _ => {}
            }
        }
        // The browser is gone, and the daemon should know at once.
        state.abort();
    });
    conn.call("Target.setAutoAttach", auto_attach()).await?;
    let session = tokio::time::timeout(FIRST_PAGE, page_rx)
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| Error::internal("the browser opened no page to link to"))?;
    if url != crate::DEFAULT_URL {
        // A page that does not load shows its error in the browser, as it
        // would when opened by hand; the answer comes when the server does,
        // so it is not waited for.
        let (c, params) = (conn.clone(), json!({ "url": url }));
        tokio::spawn(async move {
            let _ = c
                .call_in(Some(&session), "Page.navigate", params, COMMAND)
                .await;
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LABEL: &str = "x-oxytalon-page";

    fn policy(label: &str, passthrough: &[&str]) -> Policy {
        Policy::read(
            pb::ProxyStatusReply {
                page_label: label.into(),
                ..Default::default()
            },
            pb::NetworkSettings {
                passthrough: passthrough.iter().map(|p| p.to_string()).collect(),
                ..Default::default()
            },
        )
    }

    #[test]
    fn only_requests_the_proxy_will_read_get_a_label() {
        let p = policy(LABEL, &["*.bank.test", "api.test:8443", "10.0.0.5"]);
        for yes in [
            "https://app.test/a?b#c",
            "https://api.test/",
            "http://www.bank.test/",
            "https://bank.test.evil.test/",
            "http://[::1]:8080/x",
        ] {
            assert_eq!(p.header_for(yes), Some(LABEL), "{yes}");
        }
        for no in [
            "https://www.bank.test/",
            "https://WWW.BANK.TEST.:443/",
            "https://user:pw@www.bank.test/",
            "https://www.bank.test?x=http://a",
            "https://api.test:8443/",
            "https://10.0.0.5/",
            "data:text/html,x",
            "about:blank",
            "https://",
            "https://a.test:notaport/",
        ] {
            assert_eq!(p.header_for(no), None, "{no}");
        }
        // Everything relayed, a rule this version cannot read, a daemon that
        // does not take labels out, and one that did not answer.
        assert_eq!(policy(LABEL, &["*"]).header_for("https://a.test/"), None);
        let odd = policy(LABEL, &["a b:c:d"]);
        assert_eq!(odd.header_for("https://a.test/"), None);
        assert_eq!(odd.header_for("http://a.test/"), Some(LABEL));
        for none in [policy("", &[]), Policy::default()] {
            assert_eq!(none.header_for("http://a.test/"), None);
        }
    }

    #[test]
    fn headers_change_only_for_a_label() {
        let own = json!({ "Accept": "*/*", "Cookie": "a=1; b=2" });
        assert_eq!(relabel(&own, Some(LABEL), None), None);
        assert_eq!(relabel(&own, None, None), None);
        assert_eq!(
            relabel(&own, Some(LABEL), Some((LABEL, "t-1"))).unwrap(),
            json!([
                { "name": "Accept", "value": "*/*" },
                { "name": "Cookie", "value": "a=1; b=2" },
                { "name": LABEL, "value": "t-1" },
            ])
        );
        // One already there is replaced, and taken out where none may go.
        let forged = json!({ "Accept": "*/*", "X-OxyTalon-Page": "forged" });
        assert_eq!(
            relabel(&forged, Some(LABEL), Some((LABEL, "t-2"))).unwrap(),
            json!([{ "name": "Accept", "value": "*/*" }, { "name": LABEL, "value": "t-2" }])
        );
        assert_eq!(
            relabel(&forged, Some(LABEL), None).unwrap(),
            json!([{ "name": "Accept", "value": "*/*" }])
        );
    }

    #[test]
    fn developer_tools_windows_are_left_alone() {
        assert!(is_devtools("devtools://devtools/bundled/devtools_app.html"));
        assert!(!is_devtools("https://a.test/?devtools://"));
    }
}
