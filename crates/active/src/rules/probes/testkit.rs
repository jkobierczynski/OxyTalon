//! Test harness for page/host probe rules: a fake target answering by method,
//! path and the raw request, and a runner returning the findings.

use crate::policy::{Strength, Threshold};
use crate::probe::{FakeProbe, Response};
use crate::raw::{method, target};
use crate::rule::{ActiveRule, Cx, Finding};

pub(crate) fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> Response {
    let headers = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let mut r = Response::new(status, headers, body.as_bytes().to_vec());
    r.status_line = format!(
        "HTTP/1.1 {status} {}",
        if status == 200 { "OK" } else { "Status" }
    );
    r
}

pub(crate) fn html(status: u16, body: &str) -> Response {
    resp(status, &[("Content-Type", "text/html")], body)
}

pub(crate) fn text(status: u16, body: &str) -> Response {
    resp(status, &[("Content-Type", "text/plain")], body)
}

pub(crate) fn not_found() -> Response {
    html(404, "<html><body>Not Found</body></html>")
}

/// A GET for `path_query` on host `h`.
pub(crate) fn get(path_query: &str) -> Vec<u8> {
    format!("GET {path_query} HTTP/1.1\r\nHost: h\r\nUser-Agent: test\r\n\r\n").into_bytes()
}

/// What a fake target sees: method, target (path and query), raw request.
pub(crate) struct Req<'a> {
    pub method: String,
    pub target: String,
    pub raw: &'a [u8],
}

impl Req<'_> {
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }
    pub fn header(&self, name: &str) -> Option<String> {
        crate::raw::header(self.raw, name)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(self.raw).into_owned()
    }
}

/// Run `rule` once (page/host scope) against a fake target.
pub(crate) async fn run_with(
    rule: &dyn ActiveRule,
    base: Vec<u8>,
    base_resp: Response,
    strength: Strength,
    answer: impl Fn(&Req) -> Response + Send + Sync + 'static,
) -> (Vec<Finding>, Vec<String>) {
    let probe = FakeProbe::new(move |raw| {
        let r = Req {
            method: method(raw),
            target: target(raw),
            raw,
        };
        Ok(answer(&r))
    });
    let cx = Cx::new(&probe, base, base_resp, None, strength, Threshold::Low);
    rule.scan(&cx).await;
    (cx.take_findings(), probe.sent_strings())
}

/// Run `rule` for `GET path_query` whose base response is a plain 200 page.
pub(crate) async fn scan_page(
    rule: &dyn ActiveRule,
    path_query: &str,
    answer: impl Fn(&Req) -> Response + Send + Sync + 'static,
) -> Vec<Finding> {
    run_with(
        rule,
        get(path_query),
        html(200, "<html><body>home</body></html>"),
        Strength::Medium,
        answer,
    )
    .await
    .0
}
