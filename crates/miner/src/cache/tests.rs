//! Cache-key analysis driven against in-memory caches. No sockets: a test
//! closure plays the part of a shared cache in front of an origin, so the
//! stepper's write/read-back dance can be checked exactly.

use std::collections::HashMap;

use super::*;
use crate::request::Location;

type Resp = (u16, Vec<(String, String)>, Vec<u8>);

/// Drive the stepper to completion, answering each probe with `answer`.
fn run(
    raw: &[u8],
    found: &[Candidate],
    seed: u64,
    max: usize,
    mut answer: impl FnMut(&[u8]) -> Resp,
) -> CacheReport {
    let mut c = Cache::new(raw, found, seed, max).unwrap();
    let mut guard = 0;
    loop {
        guard += 1;
        assert!(guard < 10_000, "stepper did not terminate");
        match c.step() {
            CacheStep::Done => break,
            CacheStep::Wait => panic!("Wait with no probe in flight"),
            CacheStep::Send(p) => {
                let (status, headers, body) = answer(&p.raw);
                let obs = CacheObs {
                    status: Some(status),
                    headers: &headers,
                    body: &body,
                    elapsed_ms: 2,
                };
                c.record(p.id, &obs);
            }
        }
    }
    c.report()
}

/// The URL from a raw HTTP/1.x request line (`GET /x?y HTTP/1.1`).
fn url_of(raw: &[u8]) -> String {
    let head = String::from_utf8_lossy(raw);
    let line = head.lines().next().unwrap_or("");
    line.split(' ').nth(1).unwrap_or("/").to_string()
}

fn header_of(raw: &[u8], name: &str) -> Option<String> {
    let head = String::from_utf8_lossy(raw);
    for line in head.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((n, v)) = line.split_once(':')
            && n.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// An origin that reflects `X-Forwarded-Host` into an absolute link in the
/// body, in front of a shared cache. `key_on_xfh` decides whether the cache
/// keys on that header (safe) or not (poisonable). The cache keys on the
/// full URL always.
struct Proxy {
    store: HashMap<String, Resp>,
    key_on_xfh: bool,
}

impl Proxy {
    fn new(key_on_xfh: bool) -> Proxy {
        Proxy {
            store: HashMap::new(),
            key_on_xfh,
        }
    }

    fn answer(&mut self, raw: &[u8]) -> Resp {
        let url = url_of(raw);
        let xfh = header_of(raw, "X-Forwarded-Host");
        let mut key = url.clone();
        if self.key_on_xfh {
            key.push('\u{1f}');
            key.push_str(xfh.as_deref().unwrap_or(""));
        }
        if let Some(stored) = self.store.get(&key) {
            // Served from the cache: the body is whatever first populated it.
            let mut headers = stored.1.clone();
            set(&mut headers, "X-Cache", "HIT");
            set(&mut headers, "Age", "17");
            return (stored.0, headers, stored.2.clone());
        }
        // Origin: reflect the forwarded host into a link.
        let host = xfh.unwrap_or_else(|| "origin.example".into());
        let body = format!("<link href=\"https://{host}/app.css\"> hello").into_bytes();
        let headers = vec![
            ("Content-Type".into(), "text/html".into()),
            ("Cache-Control".into(), "public, max-age=60".into()),
            ("X-Cache".into(), "MISS".into()),
            ("Age".into(), "0".into()),
        ];
        let resp: Resp = (200, headers, body);
        self.store.insert(key, resp.clone());
        resp
    }
}

fn set(headers: &mut Vec<(String, String)>, name: &str, val: &str) {
    if let Some(h) = headers
        .iter_mut()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        h.1 = val.to_string();
    } else {
        headers.push((name.to_string(), val.to_string()));
    }
}

const REQ: &[u8] = b"GET /page HTTP/1.1\r\nHost: shop.example\r\n\r\n";

#[test]
fn an_unkeyed_header_is_caught_as_poisonable() {
    let mut proxy = Proxy::new(false);
    let report = run(REQ, &[], 42, 500, |raw| proxy.answer(raw));
    assert!(report.cached, "the endpoint should be judged cached");
    assert!(report.buster.is_some(), "a cache buster should be found");
    let f = report
        .findings
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case("X-Forwarded-Host"))
        .expect("X-Forwarded-Host should be flagged unkeyed");
    assert_eq!(f.signal, "reflected");
    assert_eq!(f.location, "header");
}

#[test]
fn a_cache_that_keys_on_the_header_is_quiet() {
    let mut proxy = Proxy::new(true);
    let report = run(REQ, &[], 42, 500, |raw| proxy.answer(raw));
    assert!(report.cached);
    assert!(
        report.findings.is_empty(),
        "a correctly keyed cache has no unkeyed inputs: {:?}",
        report.findings
    );
}

#[test]
fn an_uncached_endpoint_stops_after_detection() {
    // Never cached: every response is a fresh miss, no shared storage.
    let report = run(REQ, &[], 7, 500, |raw| {
        let host = header_of(raw, "X-Forwarded-Host").unwrap_or_else(|| "o.example".into());
        (
            200,
            vec![
                ("Content-Type".into(), "text/html".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            format!("<p>{host}</p>").into_bytes(),
        )
    });
    assert!(!report.cached, "no-store means not cached");
    assert!(report.findings.is_empty());
    // Two detection probes, no more.
    assert_eq!(report.requests, 2, "detection stops a non-cached endpoint");
}

#[test]
fn a_named_candidate_is_tested_and_the_buster_is_reported() {
    let mut proxy = Proxy::new(false);
    let found = vec![Candidate {
        location: Location::Header,
        name: "X-Forwarded-Host".into(),
    }];
    let report = run(REQ, &found, 99, 500, |raw| proxy.answer(raw));
    assert!(report.cached);
    assert_eq!(report.buster.as_deref(), Some("query oxycb"));
    assert_eq!(report.findings.len(), 1, "no duplicate of the suspect");
    assert_eq!(report.findings[0].name, "X-Forwarded-Host");
}

#[test]
fn the_request_budget_is_honoured() {
    let mut proxy = Proxy::new(false);
    let report = run(REQ, &[], 42, 4, |raw| proxy.answer(raw));
    assert!(report.requests <= 4);
    assert!(report.stopped.is_some());
}

#[test]
fn every_probe_carries_a_fresh_buster_so_the_bare_url_is_never_written() {
    // Collect every URL the stepper sends. After the two detection probes
    // (the bare URL), no write to the cache ever reuses the bare URL: each
    // test uses its own random buster value.
    let mut proxy = Proxy::new(false);
    let mut urls: Vec<String> = Vec::new();
    run(REQ, &[], 123, 500, |raw| {
        urls.push(url_of(raw));
        proxy.answer(raw)
    });
    let bare = urls.iter().filter(|u| u.as_str() == "/page").count();
    // Only the two detection probes hit the bare URL; tests all carry oxycb=.
    assert_eq!(bare, 2, "only detection touches the bare URL: {urls:?}");
    assert!(
        urls.iter().skip(2).all(|u| u.contains("oxycb=")),
        "every test probe carries a cache buster: {urls:?}"
    );
}

/// Drive a cache in front of a filter that refuses `X-Forwarded-Host`;
/// `keeps` says whether the cache stores the refusal.
fn run_refusing(keeps: bool) -> CacheReport {
    let raw = b"GET /page HTTP/1.1\r\nHost: lab.test\r\n\r\n";
    let mut c = Cache::new(raw, &[], 7, 200).unwrap();
    let mut store: HashMap<String, Resp> = HashMap::new();
    while let CacheStep::Send(p) = c.step() {
        let url = url_of(&p.raw);
        let refused = header_of(&p.raw, "X-Forwarded-Host").is_some();
        let hit = store.get(&url).cloned();
        let (mut resp, mark) = match hit {
            Some(r) => (r, "HIT"),
            None if refused => ((403, vec![], b"blocked".to_vec()), "MISS"),
            None => ((200, vec![], b"a page".to_vec()), "MISS"),
        };
        if resp.0 == 200 || keeps {
            store.entry(url).or_insert_with(|| resp.clone());
        }
        resp.1 = vec![("X-Cache".into(), mark.into())];
        let obs = CacheObs {
            status: Some(resp.0),
            headers: &resp.1,
            body: &resp.2,
            elapsed_ms: 1,
        };
        if resp.0 == 403 {
            c.refused(p.id, &obs);
        } else {
            c.record(p.id, &obs);
        }
    }
    c.report()
}

#[test]
fn a_refused_input_is_not_tested_unless_the_cache_keeps_the_refusal() {
    let r = run_refusing(false);
    assert!(r.cached && r.findings.is_empty(), "{r:?}");
    assert_eq!(r.refused.len(), 1, "{r:?}");
    assert!(r.refused[0].to_lowercase().contains("x-forwarded-host"));

    let r = run_refusing(true);
    assert_eq!(r.findings.len(), 1, "{r:?}");
    assert!(r.findings[0].name.eq_ignore_ascii_case("x-forwarded-host"));
}
