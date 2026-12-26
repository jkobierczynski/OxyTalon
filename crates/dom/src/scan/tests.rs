use super::*;
use crate::record::{MessageHit, PollutionHit, ProofHit, SinkHit};

/// A tiny fake page. Each named source either flows into `Element.innerHTML`
/// (optionally HTML-escaping the markup characters, as a safe app would) or
/// leads nowhere. The driver loop below asks it to answer each probe.
struct Page {
    /// Sources that reach innerHTML, and whether the app escapes `< > " '`.
    html: Vec<(Source, String, bool)>,
    /// Sources that reach a navigation sink (`location.assign`), and whether
    /// the source sets the destination directly (true: an absolute or
    /// scheme-relative value steers it off-origin — an open redirect) or only
    /// fills a same-origin path (false: the host stays the app's own).
    nav: Vec<(Source, String, bool)>,
    /// Sources whose pollution payload a gadget merges into `Object.prototype`
    /// (so the poison key appears as a prototype property).
    pollutes: Vec<Source>,
    /// The page has a `message` listener; the bool is whether its handler
    /// validates the origin. `None`: no message listener at all.
    message_listener: Option<bool>,
}

/// The confirmation-marker host the operator table steers navigation to; it
/// matches `REDIR_MARKER` in the instrumentation. Never contacted.
const REDIR_HOST: &str = "oxy-redirect.invalid";

impl Page {
    fn html(html: Vec<(Source, String, bool)>) -> Self {
        Page {
            html,
            nav: Vec::new(),
            pollutes: Vec::new(),
            message_listener: None,
        }
    }

    /// The poison key a pollution payload carries: the first tracer-prefixed
    /// alphanumeric run in the planted value (`__proto__[oxsrcp1]=…` → `oxsrcp1`).
    fn poison_key(value: &str) -> Option<String> {
        let start = value.find(crate::TRACER_PREFIX)?;
        let key: String = value[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        Some(key)
    }

    fn reaches(&self, p: &Plant) -> Option<bool> {
        self.html
            .iter()
            .find(|(s, n, _)| *s == p.source && *n == p.name)
            .map(|(_, _, esc)| *esc)
    }

    fn navigates(&self, p: &Plant) -> Option<bool> {
        self.nav
            .iter()
            .find(|(s, n, _)| *s == p.source && *n == p.name)
            .map(|(_, _, direct)| *direct)
    }

    /// Echo a planted value into an innerHTML argument, escaping if the app does.
    fn echo(planted: &str, escape: bool) -> (String, u32) {
        let shown = if escape {
            planted
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&#39;")
        } else {
            planted.to_string()
        };
        let value = format!("<div>{shown}</div>");
        let offset = value.find(&shown).unwrap_or(0) as u32;
        (value, offset)
    }

    fn answer(&self, probe: &Probe) -> Vec<Signal> {
        let mut out = Vec::new();
        for pl in &probe.plants {
            if let Some(escape) = self.reaches(pl) {
                let (value, offset) = Self::echo(&pl.value, escape);
                match probe.phase {
                    Phase::Reach | Phase::Survive => out.push(Signal::Sink(SinkHit {
                        source: pl.source,
                        source_name: pl.name.clone(),
                        tracer: String::new(),
                        sink: Sink::Html,
                        sink_name: "Element.innerHTML".into(),
                        value,
                        offset,
                        stack: vec!["at render (app.js:7)".into()],
                        url: "https://app.test/p".into(),
                    })),
                    // A benign marker that was not escaped parsed as an element:
                    // the instrumentation observes it and reports a proof.
                    Phase::Confirm if !escape && pl.value.contains('<') => {
                        out.push(Signal::Proof(ProofHit {
                            sink: Sink::Html,
                            sink_name: "Element.innerHTML".into(),
                            source: pl.source,
                            source_name: pl.name.clone(),
                            marker: pl.value.clone(),
                            url: "https://app.test/p".into(),
                        }));
                    }
                    Phase::Confirm => {}
                    Phase::Pollute => {}
                }
            }
            if let Some(direct) = self.navigates(pl) {
                // The value the page feeds to the navigation sink: the source
                // bytes directly, or buried in a same-origin path.
                let value = if direct {
                    pl.value.clone()
                } else {
                    format!("/go?next={}", pl.value)
                };
                match probe.phase {
                    // Open redirect skips the survive phase.
                    Phase::Reach => out.push(Signal::Sink(SinkHit {
                        source: pl.source,
                        source_name: pl.name.clone(),
                        tracer: String::new(),
                        sink: Sink::Navigation,
                        sink_name: "location.assign".into(),
                        value,
                        offset: 0,
                        stack: vec!["at go (app.js:3)".into()],
                        url: "https://app.test/p".into(),
                    })),
                    // The marker steered the navigation off-origin: a proof.
                    // A same-origin page keeps its own host, so no proof.
                    Phase::Confirm if direct && pl.value.contains(REDIR_HOST) => {
                        out.push(Signal::Proof(ProofHit {
                            sink: Sink::Navigation,
                            sink_name: "location.assign".into(),
                            source: pl.source,
                            source_name: pl.name.clone(),
                            marker: pl.value.clone(),
                            url: "https://app.test/p".into(),
                        }));
                    }
                    Phase::Survive | Phase::Confirm | Phase::Pollute => {}
                }
            }
            // A web message the driver posted: if the page has a message
            // listener, report whether it validated the origin.
            if pl.source == Source::Message
                && let Some(checked) = self.message_listener
            {
                out.push(Signal::Message(MessageHit {
                    direction: "received".into(),
                    origin: "https://attacker.test".into(),
                    origin_checked: checked,
                    data: pl.value.clone(),
                    url: "https://app.test/p".into(),
                }));
            }
            if probe.phase == Phase::Pollute
                && self.pollutes.contains(&pl.source)
                && let Some(key) = Self::poison_key(&pl.value)
            {
                // The gadget merged the payload: Object.prototype now carries
                // a property named with the poison key.
                out.push(Signal::Pollution(PollutionHit {
                    property: key,
                    source: Source::Other,
                    source_name: String::new(),
                    url: "https://app.test/p".into(),
                }));
            }
        }
        out
    }
}

fn drive(scan: &mut DomScan, page: &Page) {
    for _ in 0..1000 {
        match scan.step() {
            Step::Probe(p) => {
                let sigs = page.answer(&p);
                scan.record(p.id, &sigs);
            }
            Step::Done => return,
        }
    }
    panic!("scan did not finish");
}

fn source(source: Source, name: &str, tracer: &str) -> SeedSource {
    SeedSource {
        source,
        name: name.into(),
        tracer: tracer.into(),
    }
}

#[test]
fn a_reflected_fragment_is_found_and_confirmed() {
    let page = Page::html(vec![(Source::Fragment, String::new(), false)]);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Fragment, "", "oxsrcf1")],
            markers: vec![Marker {
                class: Class::Xss,
                value: "<oxy-proof-1>".into(),
            }],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].class, Class::Xss);
    assert_eq!(f[0].source, Source::Fragment);
    assert_eq!(f[0].sink, Sink::Html);
    assert!(f[0].survived.contains('<') && f[0].survived.contains('>'));
    assert!(f[0].confirmed, "the marker parsed as an element: confirmed");
}

#[test]
fn an_escaping_page_reaches_but_does_not_confirm() {
    let page = Page::html(vec![(Source::Query, "q".into(), true)]);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Query, "q", "oxsrcq1")],
            markers: vec![Marker {
                class: Class::Xss,
                value: "<oxy-proof-1>".into(),
            }],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    assert_eq!(f.len(), 1, "the tracer reaches the sink (as escaped text)");
    assert!(!f[0].confirmed, "escaped: nothing parsed as markup");
    assert!(
        !breaks_out(&f[0].survived),
        "the angle brackets did not survive: {:?}",
        f[0].survived
    );
    // No confirm probe should have run for an escaping page.
    assert!(f[0].survived.contains(';') || f[0].survived.is_empty());
}

#[test]
fn a_page_with_no_sink_yields_nothing() {
    let page = Page::html(vec![]);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Fragment, "", "oxsrcf1")],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    assert!(scan.report().is_empty());
}

#[test]
fn without_markers_a_reach_is_found_but_not_confirmed() {
    let page = Page::html(vec![(Source::Fragment, String::new(), false)]);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Fragment, "", "oxsrcf1")],
            markers: Vec::new(),
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    assert_eq!(f.len(), 1);
    assert!(
        breaks_out(&f[0].survived),
        "survive still runs without markers"
    );
    assert!(!f[0].confirmed);
}

#[test]
fn each_source_is_attributed_separately() {
    let page = Page::html(vec![
        (Source::Fragment, String::new(), false),
        (Source::Query, "q".into(), true),
    ]);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![
                source(Source::Fragment, "", "oxsrcf1"),
                source(Source::Query, "q", "oxsrcq1"),
            ],
            markers: Vec::new(),
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    assert_eq!(f.len(), 2);
    let frag = f.iter().find(|c| c.source == Source::Fragment).unwrap();
    let query = f.iter().find(|c| c.source == Source::Query).unwrap();
    assert!(breaks_out(&frag.survived), "fragment flows in raw");
    assert!(!breaks_out(&query.survived), "query is escaped");
}

#[test]
fn the_probe_count_is_bounded() {
    let sources: Vec<_> = (0..10)
        .map(|i| source(Source::Query, &format!("q{i}"), &format!("oxsrcq{i}")))
        .collect();
    let opts = Options {
        sources,
        markers: vec![Marker {
            class: Class::Xss,
            value: "<oxy-proof-1>".into(),
        }],
        max_probes: 5,
        ..Options::default()
    };
    // reach (1) + at most max_probes follow-ups.
    assert_eq!(DomScan::planned(&opts), 1 + 5);
    let page = Page::html(
        (0..10)
            .map(|i| (Source::Query, format!("q{i}"), false))
            .collect(),
    );
    let mut scan = DomScan::new("https://app.test/p", opts);
    let mut probes = 0;
    for _ in 0..1000 {
        match scan.step() {
            Step::Probe(p) => {
                probes += 1;
                let sigs = page.answer(&p);
                scan.record(p.id, &sigs);
            }
            Step::Done => break,
        }
    }
    // 1 reach + at most 5 follow-ups.
    assert!(probes <= 1 + 5, "made {probes} probes, cap is 6");
}

#[test]
fn a_fragment_to_a_navigation_sink_is_a_confirmed_open_redirect() {
    let mut page = Page::html(vec![]);
    // The fragment sets the navigation destination directly.
    page.nav = vec![(Source::Fragment, String::new(), true)];
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Fragment, "", "oxsrcf1")],
            markers: vec![Marker {
                class: Class::OpenRedirect,
                value: format!("https://{REDIR_HOST}/"),
            }],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].class, Class::OpenRedirect);
    assert_eq!(f[0].sink, Sink::Navigation);
    assert_eq!(f[0].source, Source::Fragment);
    // Open redirect skips the survive phase: nothing to break out of.
    assert!(f[0].survived.is_empty(), "no survive phase for navigation");
    assert!(
        f[0].confirmed,
        "the marker steered the navigation off-origin: confirmed"
    );
}

#[test]
fn a_same_origin_redirect_reaches_but_is_not_confirmed() {
    let mut page = Page::html(vec![]);
    // The query only fills a same-origin path, so the host is never attacker
    // controlled: a reach, but no open redirect.
    page.nav = vec![(Source::Query, "url".into(), false)];
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Query, "url", "oxsrcq1")],
            markers: vec![Marker {
                class: Class::OpenRedirect,
                value: format!("https://{REDIR_HOST}/"),
            }],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].class, Class::OpenRedirect);
    assert!(
        !f[0].confirmed,
        "the destination stayed same-origin: not confirmed"
    );
}

#[test]
fn a_source_that_pollutes_the_prototype_is_a_confirmed_finding() {
    let mut page = Page::html(vec![]);
    // A gadget merges the query into an object, polluting Object.prototype.
    page.pollutes = vec![Source::Query];
    let mut scan = DomScan::new(
        "https://app.test/p?a=1",
        Options {
            sources: vec![source(Source::Query, "a", "oxsrcq1")],
            pollution: vec![
                "__proto__[{k}]={v}".into(),
                "constructor[prototype][{k}]={v}".into(),
            ],
            pollution_sources: vec![Source::Query, Source::Fragment],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    let poll: Vec<_> = f
        .iter()
        .filter(|x| x.class == Class::PrototypePollution)
        .collect();
    assert_eq!(poll.len(), 1, "one confirmed prototype pollution");
    assert_eq!(poll[0].source, Source::Query);
    assert_eq!(poll[0].sink_name, "Object.prototype");
    assert!(poll[0].confirmed);
}

#[test]
fn a_page_that_does_not_pollute_raises_no_pollution_finding() {
    // No source is pollutable, so the payloads change nothing.
    let page = Page::html(vec![]);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Fragment, "", "oxsrcf1")],
            pollution: vec!["__proto__[{k}]={v}".into()],
            pollution_sources: vec![Source::Query, Source::Fragment],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    assert!(
        scan.report().is_empty(),
        "a payload that changed nothing is not a finding"
    );
}

#[test]
fn pollution_probes_count_towards_the_plan_and_the_cap() {
    let opts = Options {
        sources: vec![source(Source::Query, "a", "oxsrcq1")],
        markers: Vec::new(),
        pollution: vec![
            "__proto__[{k}]={v}".into(),
            "constructor[prototype][{k}]={v}".into(),
        ],
        pollution_sources: vec![Source::Query, Source::Fragment],
        max_probes: 64,
        ..Options::default()
    };
    // reach(1) + survive(1 source) + pollute(2 sources x 2 templates = 4).
    assert_eq!(DomScan::planned(&opts), 1 + 1 + 4);
}

#[test]
fn a_message_to_a_sink_without_an_origin_check_is_xss_and_a_postmessage_finding() {
    // The page has a message listener that does not check the origin and feeds
    // the message straight into innerHTML.
    let mut page = Page::html(vec![(Source::Message, String::new(), false)]);
    page.message_listener = Some(false);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Message, "", "oxsrcm1")],
            markers: vec![Marker {
                class: Class::Xss,
                value: "<oxy-proof-1>".into(),
            }],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    let xss = f
        .iter()
        .find(|c| c.class == Class::Xss)
        .expect("a DOM XSS from the message");
    assert_eq!(xss.source, Source::Message);
    assert!(xss.confirmed, "the marker posted as a message parsed");
    let pm = f
        .iter()
        .find(|c| c.class == Class::PostMessage)
        .expect("a postMessage-origin finding");
    assert!(
        pm.confirmed,
        "the unchecked message also reached a sink: confirmed"
    );
}

#[test]
fn a_listener_without_an_origin_check_is_a_postmessage_finding_even_with_no_sink() {
    // A message listener with no origin check, but the message reaches no sink.
    let mut page = Page::html(vec![]);
    page.message_listener = Some(false);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Message, "", "oxsrcm1")],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    let f = scan.report();
    assert_eq!(f.len(), 1, "only the postMessage-origin finding");
    assert_eq!(f[0].class, Class::PostMessage);
    assert!(
        !f[0].confirmed,
        "no sink was reached, so it is not confirmed"
    );
}

#[test]
fn a_listener_that_checks_the_origin_raises_no_postmessage_finding() {
    let mut page = Page::html(vec![]);
    page.message_listener = Some(true);
    let mut scan = DomScan::new(
        "https://app.test/p",
        Options {
            sources: vec![source(Source::Message, "", "oxsrcm1")],
            ..Options::default()
        },
    );
    drive(&mut scan, &page);
    assert!(
        scan.report().is_empty(),
        "a handler that validates the origin is not a finding"
    );
}

#[test]
fn break_out_needs_both_angle_brackets() {
    assert!(breaks_out("<>"));
    assert!(breaks_out("a<b>c"));
    assert!(!breaks_out("<"));
    assert!(!breaks_out(">"));
    assert!(!breaks_out("\"';"));
    assert!(!breaks_out(""));
}

#[test]
fn a_path_segment_is_seeded_in_a_load_of_its_own() {
    let seed = |source, tracer: &str| SeedSource {
        source,
        name: String::new(),
        tracer: format!("{}{tracer}", crate::TRACER_PREFIX),
    };
    let opts = Options {
        sources: vec![
            seed(Source::Fragment, "a"),
            seed(Source::Path, "b"),
            seed(Source::Message, "c"),
        ],
        ..Default::default()
    };
    let planned = DomScan::planned(&opts);
    let mut scan = DomScan::new("https://app.test/p", opts);
    let mut loads = Vec::new();
    while let Step::Probe(p) = scan.step() {
        assert_eq!(p.phase, Phase::Reach);
        loads.push(p.plants.iter().map(|p| p.source).collect::<Vec<_>>());
        scan.record(p.id, &[]);
    }
    assert_eq!(
        loads,
        [vec![Source::Fragment, Source::Message], vec![Source::Path]]
    );
    assert_eq!(planned, 2 + 3);
}
