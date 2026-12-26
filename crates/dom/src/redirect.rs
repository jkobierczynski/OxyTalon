//! A page that sends itself elsewhere: `location.assign`, `location.replace`
//! and writing to `location`.
//!
//! The in-page script cannot watch these: browsers let nobody replace what is
//! on `location`. The browser tells of such a navigation as it asks for the new
//! address, whether that is then refused or not, and [`redirects`] reads from
//! it what the script would have reported.

use crate::{Plant, ProofHit, REDIRECT_HOST, Signal, Sink, SinkHit, Source, TRACER_PREFIX};

/// The sink these navigations are reported as.
const SINK: &str = "location";

/// A page's own code sent the page elsewhere.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Navigation {
    /// The page's address.
    pub page: String,
    /// The address asked for, with its fragment.
    pub url: String,
    /// The calls that did it, newest first.
    pub stack: Vec<String>,
}

/// What a navigation says about the values planted for this load: a planted
/// tracer decided a part of the new address, or the marker's host is where the
/// page went.
pub fn redirects(plants: &[Plant], nav: &Navigation) -> Vec<Signal> {
    if host(&nav.url).is_some_and(|h| h.eq_ignore_ascii_case(REDIRECT_HOST)) {
        return vec![Signal::Proof(ProofHit {
            sink: Sink::Navigation,
            sink_name: SINK.into(),
            source: Source::Other,
            source_name: String::new(),
            marker: REDIRECT_HOST.into(),
            url: nav.page.clone(),
        })];
    }
    // A page that loads itself again, with other parameters or without, takes
    // its own address along: nobody chose where it goes.
    if resource(&nav.page) == resource(&nav.url) {
        return Vec::new();
    }
    plants
        .iter()
        .filter(|p| !p.raw && p.value.starts_with(TRACER_PREFIX))
        .filter_map(|p| {
            let at = find_whole(&nav.url, &p.value)?;
            Some(Signal::Sink(SinkHit {
                source: p.source,
                source_name: p.name.clone(),
                tracer: p.value.clone(),
                sink: Sink::Navigation,
                sink_name: SINK.into(),
                value: nav.url.clone(),
                offset: u32::try_from(at).ok()?,
                stack: nav.stack.clone(),
                url: nav.page.clone(),
            }))
        })
        .collect()
}

/// Where `tracer` is in `url`, not as the start of a longer one (`oxsrc1` in
/// `oxsrc12`).
fn find_whole(url: &str, tracer: &str) -> Option<usize> {
    url.match_indices(tracer).map(|(at, _)| at).find(|at| {
        !url[at + tracer.len()..]
            .starts_with(|c: char| c.is_ascii_digit() || c.is_ascii_lowercase())
    })
}

/// An address without its query and fragment.
fn resource(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or(url)
}

/// The host of an address as the browser writes it.
fn host(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    Some(host.split(':').next().unwrap_or(host))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plant(source: Source, name: &str, value: &str) -> Plant {
        Plant {
            source,
            name: name.into(),
            value: value.into(),
            raw: false,
        }
    }

    fn went(page: &str, url: &str) -> Navigation {
        Navigation {
            page: page.into(),
            url: url.into(),
            stack: vec!["at go (https://a.test/a.js:1:2)".into()],
        }
    }

    #[test]
    fn a_planted_value_in_the_new_address_is_a_reach() {
        let plants = [
            plant(Source::Query, "x", "oxsrc1"),
            plant(Source::Query, "next", "oxsrc12"),
        ];
        let nav = went(
            "https://a.test/p?x=oxsrc1&next=oxsrc12",
            "https://a.test/oxsrc12",
        );
        let got = redirects(&plants, &nav);
        let [Signal::Sink(h)] = got.as_slice() else {
            panic!("{got:?}");
        };
        assert_eq!((h.source, h.source_name.as_str()), (Source::Query, "next"));
        assert_eq!((h.sink, h.sink_name.as_str()), (Sink::Navigation, SINK));
        assert_eq!((h.offset, h.url.as_str()), (15, nav.page.as_str()));
        assert_eq!(h.stack, nav.stack);
    }

    #[test]
    fn a_page_that_loads_itself_again_or_goes_to_a_fixed_place_is_quiet() {
        let plants = [plant(Source::Query, "next", "oxsrc1")];
        let page = "https://a.test/p?next=oxsrc1";
        for url in [
            page,
            "https://a.test/p?next=oxsrc1&lang=en",
            "https://a.test/p#oxsrc1",
            "https://a.test/home",
            "https://a.test/oxsrc12",
        ] {
            assert_eq!(redirects(&plants, &went(page, url)), [], "{url}");
        }
    }

    #[test]
    fn only_the_markers_own_host_is_a_proof() {
        let page = "https://a.test/p";
        for url in [
            "https://oxy-redirect.invalid/",
            "https://OXY-redirect.invalid:8443/a?b#c",
            "https://a.test@oxy-redirect.invalid/",
        ] {
            let got = redirects(&[], &went(page, url));
            assert!(
                matches!(got.as_slice(), [Signal::Proof(p)] if p.sink == Sink::Navigation && p.url == page),
                "{url}: {got:?}"
            );
        }
        for url in [
            "https://a.test/?to=https://oxy-redirect.invalid/",
            "https://a.test/oxy-redirect.invalid",
            "https://oxy-redirect.invalid.a.test/",
            "https://oxy-redirect.invalid@a.test/",
            "about:blank",
        ] {
            assert_eq!(redirects(&[], &went(page, url)), [], "{url}");
        }
    }

    #[test]
    fn the_script_looks_for_the_same_host() {
        assert!(crate::INSTRUMENT_JS.contains(&format!("'{REDIRECT_HOST}'")));
    }
}
