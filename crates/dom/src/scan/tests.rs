use super::*;
use crate::record::{ProofHit, SinkHit};

/// A tiny fake page. Each named source either flows into `Element.innerHTML`
/// (optionally HTML-escaping the markup characters, as a safe app would) or
/// leads nowhere. The driver loop below asks it to answer each probe.
struct Page {
    /// Sources that reach innerHTML, and whether the app escapes `< > " '`.
    html: Vec<(Source, String, bool)>,
}

impl Page {
    fn reaches(&self, p: &Plant) -> Option<bool> {
        self.html
            .iter()
            .find(|(s, n, _)| *s == p.source && *n == p.name)
            .map(|(_, _, esc)| *esc)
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
            let Some(escape) = self.reaches(pl) else {
                continue;
            };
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
    let page = Page {
        html: vec![(Source::Fragment, String::new(), false)],
    };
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
    let page = Page {
        html: vec![(Source::Query, "q".into(), true)],
    };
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
    let page = Page { html: vec![] };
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
    let page = Page {
        html: vec![(Source::Fragment, String::new(), false)],
    };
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
    let page = Page {
        html: vec![
            (Source::Fragment, String::new(), false),
            (Source::Query, "q".into(), true),
        ],
    };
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
    let page = Page {
        html: (0..10)
            .map(|i| (Source::Query, format!("q{i}"), false))
            .collect(),
    };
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
fn break_out_needs_both_angle_brackets() {
    assert!(breaks_out("<>"));
    assert!(breaks_out("a<b>c"));
    assert!(!breaks_out("<"));
    assert!(!breaks_out(">"));
    assert!(!breaks_out("\"';"));
    assert!(!breaks_out(""));
}
