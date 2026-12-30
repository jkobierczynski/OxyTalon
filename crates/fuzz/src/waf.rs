//! When something in front of the application answered instead of it: a web
//! application firewall's block page, a browser challenge, or a rate limit.
//!
//! Such an answer says nothing about the application. It is neither a sign
//! of a vulnerability (a block page may well say "SQL syntax") nor of its
//! absence (the application never saw the payload), so a scanner must not
//! judge it. [`interference`] recognises the three kinds from one answer.
//! What it cannot know from one answer (a bare 403 may be the application's
//! own) is for the caller to find out by comparing answers.
//!
//! **Only what a product's own page says counts.** A header that merely
//! shows a CDN in front ([`crate::throttle::waf`]) is on every page of a
//! site, and words such as "captcha" are on ordinary login pages.

use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::throttle::{self, header, header_lines, lower};

/// What answered in the application's place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The request was refused for what is in it (or for who sent it).
    Blocked,
    /// A page that asks for a browser or a person first.
    Challenged,
    /// Too many requests: the same one may pass later.
    Throttled,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Blocked => "blocked",
            Kind::Challenged => "challenged",
            Kind::Throttled => "throttled",
        }
    }

    /// Sending the same request again later can bring an answer.
    pub fn passes_later(self) -> bool {
        self != Kind::Blocked
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interference {
    pub kind: Kind,
    /// The product whose page it was, when recognised.
    pub product: Option<&'static str>,
    /// What gave it away, for people.
    pub reason: String,
    #[serde(skip)]
    pub retry_after: Option<Duration>,
}

/// One product's page. It counts when the status fits, one of the header
/// prefixes is there or no header is asked for, and every word group has a
/// word in the body.
struct Page {
    kind: Kind,
    product: &'static str,
    /// Header lines, lower case, as `name: value` prefixes; any of them.
    headers: &'static [&'static str],
    /// Body text, lower case: one of each group.
    words: &'static [&'static [&'static str]],
    status: Status,
}

#[derive(Clone, Copy, PartialEq)]
enum Status {
    /// 400 and up.
    Error,
    /// Any, with a small page: some products answer 200.
    AnySmall,
    /// Any: the header alone is the product saying it.
    Any,
}

/// A block or challenge page answered with 200 is no larger than this.
const SMALL_PAGE: usize = 20 * 1024;
const BODY_SCAN: usize = 64 * 1024;

const PAGES: &[Page] = &[
    // Challenges first: some products use one frame for both.
    Page {
        kind: Kind::Challenged,
        product: "cloudflare",
        headers: &["cf-mitigated: challenge"],
        words: &[],
        status: Status::Any,
    },
    Page {
        // `/cdn-cgi/challenge-platform/` alone is in ordinary pages too.
        kind: Kind::Challenged,
        product: "cloudflare",
        headers: &[],
        words: &[&[
            "<title>just a moment...</title>",
            "_cf_chl_opt",
            "checking your browser before accessing",
        ]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Challenged,
        product: "aws-waf",
        headers: &["x-amzn-waf-action: challenge", "x-amzn-waf-action: captcha"],
        words: &[],
        status: Status::Any,
    },
    Page {
        kind: Kind::Challenged,
        product: "imperva",
        headers: &[],
        words: &[&["_incapsula_resource"], &["incident_id", "incident id"]],
        status: Status::AnySmall,
    },
    Page {
        kind: Kind::Challenged,
        product: "akamai",
        headers: &[],
        words: &[&["sec-if-cpt-container", "bm-verify="]],
        status: Status::AnySmall,
    },
    Page {
        kind: Kind::Challenged,
        product: "datadome",
        headers: &["x-datadome:", "x-dd-b:"],
        words: &[&["captcha-delivery.com"]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Challenged,
        product: "perimeterx",
        headers: &[],
        words: &[&["px-captcha", "window._pxappid"], &["captcha"]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Challenged,
        product: "vercel",
        headers: &["x-vercel-mitigated: challenge"],
        words: &[],
        status: Status::Any,
    },
    Page {
        kind: Kind::Challenged,
        product: "sucuri",
        headers: &[],
        words: &[&["sucuri_cloudproxy_js"]],
        status: Status::AnySmall,
    },
    // Blocks.
    Page {
        kind: Kind::Blocked,
        product: "cloudflare",
        headers: &[],
        words: &[&[
            "<title>attention required! | cloudflare</title>",
            "sorry, you have been blocked",
            "used cloudflare to restrict access",
        ]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "imperva",
        headers: &[],
        words: &[&["incapsula incident id", "powered by incapsula"]],
        status: Status::AnySmall,
    },
    Page {
        kind: Kind::Blocked,
        product: "f5-asm",
        headers: &[],
        words: &[&["the requested url was rejected. please consult with your administrator"]],
        status: Status::AnySmall,
    },
    Page {
        kind: Kind::Blocked,
        product: "modsecurity",
        headers: &[],
        words: &[&["generated by mod_security", "generated by modsecurity"]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "akamai",
        headers: &[],
        words: &[
            &["access denied"],
            &["reference&#32;&#35;", "reference #", "errors.edgesuite.net"],
        ],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "aws-waf",
        headers: &[],
        words: &[&["request blocked."], &["generated by cloudfront"]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "azure-front-door",
        headers: &["x-azure-ref:"],
        words: &[&["the request is blocked."]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "sucuri",
        headers: &["x-sucuri-block:"],
        words: &[],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "sucuri",
        headers: &[],
        words: &[&["sucuri website firewall"]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "barracuda",
        headers: &[],
        words: &[&["barracuda"], &["blocked", "denied"]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "fortiweb",
        headers: &[],
        words: &[
            &["web page blocked", "server unavailable!", "attack id"],
            &["fortiweb", "fortigate", "fortiguard", "attack id"],
        ],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "wordfence",
        headers: &[],
        words: &[&["generated by wordfence", "blocked by wordfence"]],
        status: Status::Error,
    },
    Page {
        kind: Kind::Blocked,
        product: "aliyun",
        headers: &[],
        words: &[&["errors.aliyun.com"]],
        status: Status::Error,
    },
];

/// What a filter without a name says on its page.
const BLOCK_WORDS: [&str; 14] = [
    "request blocked",
    "request was blocked",
    "request has been blocked",
    "request is blocked",
    "request rejected",
    "request was rejected",
    "request has been rejected",
    "access has been blocked",
    "blocked by the security",
    "blocked for security reasons",
    "web application firewall",
    "attack detected",
    "malicious request",
    "violates our security policy",
];

/// Statuses filters refuse with. Not 404 or 500: those are the
/// application's to give.
pub fn blocking_status(status: u16) -> bool {
    matches!(
        status,
        400 | 403 | 405 | 406 | 418 | 444 | 451 | 493 | 501 | 503 | 999
    )
}

/// Whether something in front of the application answered in its place.
/// `None` for what may be the application's own answer. `body` is the
/// decoded body.
pub fn interference(
    status: u16,
    head: &[u8],
    body: &[u8],
    now: SystemTime,
) -> Option<Interference> {
    let lines = header_lines(head);
    let text = lower(body, BODY_SCAN);
    let page = |kind: Kind| {
        PAGES.iter().filter(|p| p.kind == kind).find(|p| {
            let fits = match p.status {
                Status::Error => status >= 400,
                Status::AnySmall => status >= 400 || body.len() <= SMALL_PAGE,
                Status::Any => true,
            };
            fits && (p.headers.is_empty()
                || lines
                    .iter()
                    .any(|l| p.headers.iter().any(|h| l.starts_with(h))))
                && p.words.iter().all(|g| g.iter().any(|w| text.contains(w)))
        })
    };
    if let Some(p) = page(Kind::Challenged) {
        return Some(Interference {
            kind: Kind::Challenged,
            product: Some(p.product),
            reason: format!("{status}, a browser challenge from {}", p.product),
            retry_after: None,
        });
    }
    // Stricter than for the fuzzer: an error page of the application behind
    // a CDN that says "try again later" is an answer to judge.
    let retry = header(&lines, "retry-after").is_some();
    if (matches!(status, 403 | 429)
        || (status == 503 && (retry || throttle::says_rate_limit(&text))))
        && let Some(t) = throttle::classify(status, head, body, now)
    {
        return Some(Interference {
            kind: Kind::Throttled,
            product: t.waf,
            reason: t.reason,
            retry_after: t.retry_after,
        });
    }
    if let Some(p) = page(Kind::Blocked) {
        return Some(Interference {
            kind: Kind::Blocked,
            product: Some(p.product),
            reason: format!("{status}, a block page of {}", p.product),
            retry_after: None,
        });
    }
    if blocking_status(status)
        && let Some(w) = BLOCK_WORDS.iter().find(|w| text.contains(*w))
    {
        return Some(Interference {
            kind: Kind::Blocked,
            product: throttle::waf(head, body),
            reason: format!("{status} saying {w:?}"),
            retry_after: None,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn see(status: u16, headers: &str, body: &str) -> Option<(Kind, Option<&'static str>)> {
        let head = format!("HTTP/1.1 {status} X\r\n{headers}\r\n");
        interference(
            status,
            head.as_bytes(),
            body.as_bytes(),
            SystemTime::UNIX_EPOCH,
        )
        .map(|i| (i.kind, i.product))
    }

    #[test]
    fn challenges_are_told_from_blocks() {
        use Kind::Challenged as C;
        for (status, h, b, product) in [
            (403, "cf-mitigated: challenge\r\n", "", "cloudflare"),
            (
                503,
                "Server: cloudflare\r\n",
                "<html><title>Just a moment...</title>",
                "cloudflare",
            ),
            (202, "x-amzn-waf-action: challenge\r\n", "", "aws-waf"),
            (405, "x-amzn-waf-action: captcha\r\n", "", "aws-waf"),
            (
                200,
                "",
                "<iframe src=\"/_Incapsula_Resource?x=1&incident_id=12-3\"></iframe>",
                "imperva",
            ),
            (
                403,
                "X-DataDome: protected\r\n",
                "<script src=\"https://ct.captcha-delivery.com/c.js\">",
                "datadome",
            ),
            (429, "x-vercel-mitigated: challenge\r\n", "", "vercel"),
        ] {
            assert_eq!(see(status, h, b), Some((C, Some(product))), "{h}{b}");
        }
    }

    #[test]
    fn block_pages_are_named() {
        use Kind::Blocked as B;
        for (status, h, b, product) in [
            (
                403,
                "",
                "<title>Attention Required! | Cloudflare</title>",
                Some("cloudflare"),
            ),
            (
                200,
                "",
                "<html>The requested URL was rejected. Please consult with your administrator.<br>Your support ID is: 1",
                Some("f5-asm"),
            ),
            (
                406,
                "",
                "<h1>Not Acceptable!</h1> This error was generated by Mod_Security.",
                Some("modsecurity"),
            ),
            (
                403,
                "",
                "<TITLE>Access Denied</TITLE> Reference&#32;&#35;18&#46;1",
                Some("akamai"),
            ),
            (
                403,
                "x-cache: Error from cloudfront\r\n",
                "Request blocked. We can't connect. Generated by cloudfront (CloudFront)",
                Some("aws-waf"),
            ),
            (
                403,
                "x-azure-ref: 0abc\r\n",
                "The request is blocked.",
                Some("azure-front-door"),
            ),
            (
                403,
                "",
                "Request blocked: SQL syntax is not permitted in parameters.",
                None,
            ),
        ] {
            assert_eq!(see(status, h, b), Some((B, product)), "{h}{b}");
        }
    }

    #[test]
    fn rate_limits_are_throttling() {
        assert_eq!(see(429, "", "").unwrap().0, Kind::Throttled);
        assert_eq!(
            see(503, "Retry-After: 5\r\n", "").unwrap().0,
            Kind::Throttled
        );
        assert_eq!(
            see(403, "server: cloudflare\r\n", "error 1015: rate limited").unwrap(),
            (Kind::Throttled, Some("cloudflare"))
        );
    }

    #[test]
    fn the_applications_own_answers_are_left_alone() {
        for (status, h, b) in [
            // Behind a CDN, which says so on every page.
            (200, "Server: cloudflare\r\nCF-RAY: 1\r\n", "<h1>Shop</h1>"),
            (403, "Server: cloudflare\r\n", "<h1>Forbidden</h1>"),
            (503, "Server: cloudflare\r\n", "Service unavailable"),
            (
                500,
                "Server: cloudflare\r\n",
                "You have an error in your SQL syntax. Please try again later.",
            ),
            // The challenge script Cloudflare puts in ordinary pages.
            (
                200,
                "",
                "<p>hi</p><script src=\"/cdn-cgi/challenge-platform/h/b/scripts/jsd/main.js\">",
            ),
            (200, "", "<form><div class=\"g-recaptcha\"></div>captcha"),
            (403, "", "You are not allowed to see this invoice."),
            (404, "", "Not found: your request was rejected"),
            (
                200,
                "",
                "<p>Our web application firewall says: request blocked</p>",
            ),
            (401, "", "Access denied"),
            (500, "", "ORA-00933: SQL command not properly ended"),
        ] {
            assert_eq!(see(status, h, b), None, "{status} {h}{b}");
        }
        // A long article about block pages is not one.
        let long = format!(
            "{} powered by incapsula, incapsula incident id",
            "x".repeat(30_000)
        );
        assert_eq!(see(200, "", &long), None);
    }
}
