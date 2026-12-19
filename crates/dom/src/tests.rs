use super::*;

fn sink(json: &str) -> Signal {
    serde_json::from_str(json).unwrap()
}

#[test]
fn a_sink_signal_deserializes() {
    let sig = sink(
        r#"{"kind":"sink","source":"fragment","source_name":"","tracer":"oxsrc1a",
            "sink":"html","sink_name":"Element.innerHTML",
            "value":"<b>oxsrc1a</b>","offset":3,"stack":["at render (app.js:4)"],
            "url":"https://t/#oxsrc1a"}"#,
    );
    let Signal::Sink(h) = sig else {
        panic!("expected a sink signal")
    };
    assert_eq!(h.source, Source::Fragment);
    assert_eq!(h.sink, Sink::Html);
    assert_eq!(h.tracer, "oxsrc1a");
    assert_eq!(h.offset, 3);
    assert_eq!(h.stack, vec!["at render (app.js:4)"]);
}

#[test]
fn an_unknown_source_or_sink_falls_back_to_other() {
    let Signal::Sink(h) =
        sink(r#"{"kind":"sink","source":"somewhere","sink":"whatever","tracer":"oxsrcff"}"#)
    else {
        panic!("expected a sink signal")
    };
    assert_eq!(h.source, Source::Other);
    assert_eq!(h.sink, Sink::Other);
}

#[test]
fn sinks_map_to_classes() {
    assert_eq!(Sink::Html.class(), Class::Xss);
    assert_eq!(Sink::Code.class(), Class::Xss);
    assert_eq!(Sink::Library.class(), Class::Xss);
    assert_eq!(Sink::Navigation.class(), Class::OpenRedirect);
    assert_eq!(Class::Xss.check_id(), "dom/xss");
    assert_eq!(Class::OpenRedirect.check_id(), "dom/open-redirect");
}

fn hit(source: Source, name: &str, s: Sink, sink_name: &str, url: &str) -> Signal {
    Signal::Sink(SinkHit {
        source,
        source_name: name.into(),
        tracer: "oxsrc1".into(),
        sink: s,
        sink_name: sink_name.into(),
        value: "x oxsrc1 y".into(),
        offset: 2,
        stack: vec!["at f (a.js:1)".into()],
        url: url.into(),
    })
}

#[test]
fn repeated_hits_of_one_source_and_sink_make_one_candidate() {
    let sigs = vec![
        hit(
            Source::Query,
            "q",
            Sink::Html,
            "Element.innerHTML",
            "https://t/p",
        ),
        hit(
            Source::Query,
            "q",
            Sink::Html,
            "document.write",
            "https://t/p",
        ),
    ];
    let c = interpret(&sigs);
    assert_eq!(c.len(), 1, "same source + sink category = one candidate");
    assert_eq!(c[0].class, Class::Xss);
    assert_eq!(c[0].source, Source::Query);
    assert_eq!(c[0].hits, 2);
    assert!(!c[0].confirmed);
    assert_eq!(
        c[0].sink_name, "Element.innerHTML",
        "keeps the first hit's evidence"
    );
}

#[test]
fn different_sinks_or_sources_are_separate_candidates() {
    let sigs = vec![
        hit(
            Source::Query,
            "q",
            Sink::Html,
            "Element.innerHTML",
            "https://t/p",
        ),
        hit(
            Source::Query,
            "q",
            Sink::Navigation,
            "a.href",
            "https://t/p",
        ),
        hit(
            Source::Fragment,
            "",
            Sink::Html,
            "Element.innerHTML",
            "https://t/p",
        ),
    ];
    let c = interpret(&sigs);
    assert_eq!(c.len(), 3);
    assert_eq!(c[0].class, Class::Xss);
    assert_eq!(c[1].class, Class::OpenRedirect);
    assert_eq!(c[2].source, Source::Fragment);
}

#[test]
fn a_proof_confirms_its_candidate() {
    let sigs = vec![
        hit(
            Source::Query,
            "q",
            Sink::Html,
            "Element.innerHTML",
            "https://t/p",
        ),
        Signal::Proof(ProofHit {
            sink: Sink::Html,
            sink_name: "Element.innerHTML".into(),
            source: Source::Query,
            source_name: "q".into(),
            marker: "«proof-marker»".into(),
            url: "https://t/p".into(),
        }),
    ];
    let c = interpret(&sigs);
    assert_eq!(c.len(), 1);
    assert!(c[0].confirmed, "the proof marks the reach confirmed");
}

#[test]
fn a_proof_without_a_prior_hit_stands_up_a_confirmed_candidate() {
    let sigs = vec![Signal::Proof(ProofHit {
        sink: Sink::Code,
        sink_name: "eval".into(),
        source: Source::Fragment,
        source_name: String::new(),
        marker: "«proof-marker»".into(),
        url: "https://t/#x".into(),
    })];
    let c = interpret(&sigs);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].class, Class::Xss);
    assert!(c[0].confirmed);
    assert_eq!(c[0].hits, 0);
}

#[test]
fn message_and_pollution_signals_round_trip() {
    // Not interpreted yet (later PRs), but the format must be stable.
    let m = Signal::Message(MessageHit {
        direction: "received".into(),
        origin: "https://evil.example".into(),
        origin_checked: false,
        data: "oxsrc9".into(),
        url: "https://t/".into(),
    });
    let p = Signal::Pollution(PollutionHit {
        property: "oxsrcpolluted".into(),
        source: Source::Query,
        source_name: "__proto__".into(),
        url: "https://t/".into(),
    });
    for sig in [m, p] {
        let text = serde_json::to_string(&sig).unwrap();
        assert_eq!(serde_json::from_str::<Signal>(&text).unwrap(), sig);
    }
    assert!(
        interpret(&[
            Signal::Message(MessageHit::default()),
            Signal::Pollution(PollutionHit::default()),
        ])
        .is_empty()
    );
}

#[test]
fn surviving_keeps_the_delimiters_that_arrived() {
    assert_eq!(surviving("<>\"'", "a<b'c"), "<'");
    assert_eq!(surviving("<>\"'", "all escaped: &lt;&gt;&quot;"), "");
    // duplicates in the planted run are reported once, in first-seen order
    assert_eq!(surviving("<<>>", "<>"), "<>");
    assert_eq!(surviving("", "anything"), "");
}

#[test]
fn the_instrumentation_script_is_observe_only_and_names_its_pieces() {
    let js = INSTRUMENT_JS;
    assert!(!js.is_empty());
    assert!(js.contains(BINDING), "calls the reporting binding");
    assert!(js.contains(TRACER_PREFIX), "looks for the tracer prefix");
    // the sources it seeds and the sinks it wraps
    for needle in [
        "fragment",
        "query",
        "referrer",
        "window_name",
        "storage",
        "cookie",
        "innerHTML",
        "document.write",
        "eval",
        "a.href",
        "location.",
        "scanSources",
        "origin_checked",
        "wrapMessage",
    ] {
        assert!(js.contains(needle), "script should mention {needle}");
    }
    // it carries no confirmation/break-out strings: the proof markers live
    // outside this crate (the operator table), so the script never runs code.
    assert!(
        !js.contains("alert("),
        "no payload strings in the instrumentation"
    );
    assert!(
        !js.contains("<script"),
        "no markup payloads in the instrumentation"
    );
}
