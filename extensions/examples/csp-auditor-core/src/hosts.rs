//! Hosts that make a script allowlist weaker than it looks.
//!
//! An allowlist trusts everything a host serves. These hosts are known to
//! serve something an attacker can use: a JSONP endpoint that answers with
//! a function call of the caller's choice, an old AngularJS that runs code
//! from markup, or files that anybody can publish.
//!
//! The JSONP and AngularJS host names are a selection from the lists of
//! Google's CSP Evaluator (`allowlist_bypasses/jsonp.ts` and `angular.ts`,
//! version 1.1.8, Apache License 2.0; see NOTICE). Endpoints come and go, so
//! a match is a lead to check by hand.

/// Why a host is a problem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Jsonp,
    Angular,
    Publish,
}

impl Reason {
    pub fn text(self) -> &'static str {
        match self {
            Reason::Jsonp => {
                "is known to have served JSONP endpoints, which answer with a function call the \
                 attacker names"
            }
            Reason::Angular => {
                "serves old AngularJS versions, which run code found in the page's markup"
            }
            Reason::Publish => "serves files or tags that anybody can publish there",
        }
    }
}

/// Exact host names.
const HOSTS: &[(&str, Reason)] = &[
    ("accounts.google.com", Reason::Jsonp),
    ("cse.google.com", Reason::Jsonp),
    ("dev.virtualearth.net", Reason::Jsonp),
    ("fast.wistia.com", Reason::Jsonp),
    ("googleads.g.doubleclick.net", Reason::Jsonp),
    ("graph.facebook.com", Reason::Jsonp),
    ("gum.criteo.com", Reason::Jsonp),
    ("ib.adnxs.com", Reason::Jsonp),
    ("links.services.disqus.com", Reason::Jsonp),
    ("maps.google.com", Reason::Jsonp),
    ("maps.googleapis.com", Reason::Jsonp),
    ("mc.yandex.ru", Reason::Jsonp),
    ("nominatim.openstreetmap.org", Reason::Jsonp),
    ("pagead2.googlesyndication.com", Reason::Jsonp),
    ("pubsub.pubnub.com", Reason::Jsonp),
    ("publish.twitter.com", Reason::Jsonp),
    ("securepubads.g.doubleclick.net", Reason::Jsonp),
    ("ssl.google-analytics.com", Reason::Jsonp),
    ("suggest.taobao.com", Reason::Jsonp),
    ("syndication.twitter.com", Reason::Jsonp),
    ("translate.google.com", Reason::Jsonp),
    ("translate.googleapis.com", Reason::Jsonp),
    ("vimeo.com", Reason::Jsonp),
    ("widgets.pinterest.com", Reason::Jsonp),
    ("www.blogger.com", Reason::Jsonp),
    ("www.google-analytics.com", Reason::Jsonp),
    ("www.google.com", Reason::Jsonp),
    ("www.googleadservices.com", Reason::Jsonp),
    ("www.googleapis.com", Reason::Jsonp),
    ("www.youtube.com", Reason::Jsonp),
    ("ajax.googleapis.com", Reason::Angular),
    ("cdn.bootcss.com", Reason::Angular),
    ("cdnjs.cloudflare.com", Reason::Angular),
    ("code.angularjs.org", Reason::Angular),
    ("oss.maxcdn.com", Reason::Angular),
    ("www.gstatic.com", Reason::Angular),
    ("yastatic.net", Reason::Angular),
    ("cdn.jsdelivr.net", Reason::Publish),
    ("cdn.shopify.com", Reason::Publish),
    ("cdn.statically.io", Reason::Publish),
    ("esm.sh", Reason::Publish),
    ("raw.githack.com", Reason::Publish),
    ("rawcdn.githack.com", Reason::Publish),
    ("s3.amazonaws.com", Reason::Publish),
    ("storage.googleapis.com", Reason::Publish),
    ("unpkg.com", Reason::Publish),
    ("www.googletagmanager.com", Reason::Publish),
];

/// Domains whose subdomains belong to whoever asks for one. Naming one
/// subdomain is fine; a wildcard over them is not.
const SHARED: &[&str] = &[
    "amazonaws.com",
    "azureedge.net",
    "azurewebsites.net",
    "blob.core.windows.net",
    "cloudfront.net",
    "firebaseapp.com",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "netlify.app",
    "ngrok-free.app",
    "ngrok.io",
    "onrender.com",
    "pages.dev",
    "r2.dev",
    "vercel.app",
    "web.app",
    "workers.dev",
];

/// Whether `suffix` is `domain` or a domain below it.
fn below(suffix: &str, domain: &str) -> bool {
    suffix
        .strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// The weak host an allowlist entry's host part (lower case, maybe
/// `*.domain`) lets in, and why.
pub fn weakness(host: &str) -> Option<(&'static str, Reason)> {
    match host.strip_prefix("*.") {
        None => HOSTS.iter().find(|(h, _)| *h == host).copied(),
        Some(domain) => SHARED
            .iter()
            .find(|s| below(domain, s))
            .map(|s| (*s, Reason::Publish))
            .or_else(|| {
                HOSTS
                    .iter()
                    .find(|(h, _)| *h != domain && below(h, domain))
                    .copied()
            }),
    }
}

/// Whether a host is one that only makes sense while developing.
pub fn is_local(host: &str) -> bool {
    let h = host.strip_prefix("*.").unwrap_or(host);
    let private_172 = h
        .strip_prefix("172.")
        .and_then(|r| r.split('.').next())
        .and_then(|n| n.parse::<u8>().ok())
        .is_some_and(|n| (16..32).contains(&n));
    let is_ip = !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || (is_ip
            && (h.starts_with("127.")
                || h.starts_with("10.")
                || h.starts_with("192.168.")
                || private_172))
}
