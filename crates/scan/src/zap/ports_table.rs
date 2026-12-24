//! Which ZAP rules make which OxyTalon check. `zap-sync.json` lists the
//! same ports with their upstream paths; a test keeps the two in step.

use oxytalon_model::Dedup::{Host, Path};

use super::Port;
use crate::checks::extra;

macro_rules! port {
    ($id:literal, [$($zap:literal),+], $dedup:ident, $docs:literal) => {
        Port { id: $id, zap: &[$($zap),+], dedup: $dedup, docs: $docs, extra: None }
    };
    ($id:literal, [$($zap:literal),+], $dedup:ident, $docs:literal, $extra:path) => {
        Port { id: $id, zap: &[$($zap),+], dedup: $dedup, docs: $docs, extra: Some($extra) }
    };
}

/// Every ported check, in listing order.
pub const PORTS: &[Port] = &[
    // Security headers (one finding per host).
    port!(
        "hsts",
        [10035],
        Host,
        "HTTPS responses: Strict-Transport-Security missing, sent more than once, with max-age=0 (disables HSTS), without max-age, with a quoted directive, or with non-printable characters; on any response, HSTS set in a META tag (ignored by browsers). 304 responses and redirects that stay on the same HTTPS host and port (or are relative) are not reported as missing the header; redirects to another host are. OxyTalon adds an info issue when max-age is below 180 days. One finding per host and alert.",
        extra::hsts_short
    ),
    port!(
        "csp",
        [10038, 10055],
        Host,
        "HTML responses: no Content-Security-Policy header or META policy (redirects and bodies without markup skipped), a Report-Only policy, the obsolete X-Content-Security-Policy and X-WebKit-CSP headers, and weaknesses of the effective policy (headers and META policies intersected): unset form-action, frame-ancestors or base-uri (no fallback), wildcard or unset fetch directives, 'unsafe-inline' for scripts or styles, 'unsafe-eval', 'unsafe-hashes', non-ASCII (malformed) policies, parser notices, and META policies that use frame-ancestors, report-uri or sandbox. One finding per host and alert."
    ),
    port!(
        "x-content-type-options",
        [10021],
        Host,
        "Responses with a body: X-Content-Type-Options missing or not `nosniff`. Redirects, 304 and (at the default threshold) client and server errors are skipped. One finding per host."
    ),
    port!(
        "frame-protection",
        [10020],
        Host,
        "HTML responses with a body (not redirects or client or server errors) and no CSP frame-ancestors: X-Frame-Options missing (clickjacking), sent more than once, set in a META tag (ignored), or without DENY or SAMEORIGIN. One finding per host and alert."
    ),
    port!(
        "permissions-policy",
        [10063],
        Host,
        "HTML and JavaScript responses without a Permissions-Policy header, or with the deprecated Feature-Policy. One finding per host and alert."
    ),
    port!(
        "site-isolation",
        [90004],
        Host,
        "Successful responses with a body: Cross-Origin-Resource-Policy missing or not same-origin/cross-origin (not checked on responses with Access-Control-Allow-* headers), and HTML or XML documents without Cross-Origin-Embedder-Policy (require-corp or credentialless) or Cross-Origin-Opener-Policy (same-origin), which leaves them open to Spectre-style side channels across sites. One finding per host, alert and header."
    ),
    // Cookies (one finding per host and cookie).
    port!(
        "cookie-secure",
        [10011],
        Host,
        "HTTPS responses: Set-Cookie without the Secure flag. Cookies being deleted (Max-Age 0 or an Expires in the past) are skipped. One finding per host and cookie name."
    ),
    port!(
        "cookie-httponly",
        [10010],
        Host,
        "Set-Cookie without the HttpOnly flag, so scripts can read the cookie. Cookies being deleted are skipped. One finding per host and cookie name."
    ),
    port!(
        "cookie-samesite",
        [10054],
        Host,
        "Set-Cookie without a SameSite attribute, with SameSite=None, or with an invalid value. Cookies being deleted are skipped. One finding per host, cookie name and alert."
    ),
    port!(
        "cookie-loosely-scoped",
        [90033],
        Host,
        "Set-Cookie with a Domain attribute wider than the host that set it (a parent domain), so sibling hosts receive the cookie. The cookie names are listed in the finding. One finding per host."
    ),
    // Information leaks in headers.
    port!(
        "server-banner",
        [10036],
        Host,
        "The Server header when it contains a version number (low). A Server header naming the product only is not raised. OxyTalon adds X-Generator and X-Runtime-Version headers: low with a version, info without. One finding per host and header.",
        extra::banner_headers
    ),
    port!(
        "x-powered-by",
        [10037],
        Host,
        "X-Powered-By response headers (any header whose name starts with it), which name frameworks and often versions. One finding per host."
    ),
    port!(
        "x-aspnet-version",
        [10061],
        Host,
        "X-AspNet-Version or X-AspNetMvc-Version response headers. One finding per host."
    ),
    port!(
        "x-backend-server",
        [10039],
        Host,
        "X-Backend-Server response headers, which name internal hosts. One finding per host."
    ),
    port!(
        "x-chromelogger-data",
        [10052],
        Host,
        "X-ChromeLogger-Data or X-ChromePhp-Data response headers, which carry server-side debug logs; the evidence includes the decoded data. One finding per host."
    ),
    port!(
        "x-debug-token",
        [10056],
        Host,
        "X-Debug-Token or X-Debug-Token-Link response headers of the Symfony profiler, which link to detailed request data. One finding per host."
    ),
    port!(
        "heartbleed",
        [10034],
        Host,
        "Server headers naming an OpenSSL version vulnerable to Heartbleed (CVE-2014-0160: 1.0.1 to 1.0.1f, and the 1.0.1 and 1.0.2 betas). Low severity: only the version is read, Heartbleed itself is not tested. One finding per host."
    ),
    port!(
        "server-version-vulnerable",
        [20020],
        Host,
        "PHP/, Apache/ and nginx/ version tokens in any response header (X-Powered-By, Server, ...) whose version has known vulnerabilities in ZAP's advisory data (`crates/scan/data/{php,apache,nginx}-known-vulnerabilities.json`). The issue names the product, version, header and CVEs by severity. Only the version is compared, so the finding is low severity whatever the CVEs are rated, and informational when the version is followed by a distribution (which may have backported fixes), when every match is only assumed, or when the version is partial (`PHP/8.1`, a \"possible\" alert). Not raised for versions without known vulnerabilities or names without a version. One finding per host, technology and version. While the `vuln` module is on, components are compared with its larger data instead and this check is skipped."
    ),
    port!(
        "weak-authentication",
        [10105],
        Host,
        "Basic or Digest authentication (WWW-Authenticate or Authorization) over plain HTTP, where credentials can be read or replayed. One finding per host and alert."
    ),
    // Caching.
    port!(
        "cache-control",
        [10015],
        Host,
        "HTTPS responses that are not POST, redirects or errors, with a text body (HTML, XML, JSON, plain text; not images, scripts or style sheets), whose Cache-Control is missing or lacks any of `no-store`, `no-cache` and `must-revalidate`. Informational, low confidence: review which content should not be cached. One finding per host."
    ),
    port!(
        "retrieved-from-cache",
        [10050],
        Path,
        "Responses served by a shared cache (an X-Cache header with HIT, or an Age header), so their content may be served to other users. One finding per path and alert."
    ),
    // Content of responses.
    port!(
        "application-error",
        [90022],
        Path,
        "Responses containing error messages of databases, frameworks and servers: ZAP's application error list (`crates/scan/data/application_errors.xml`) plus further signatures (from brainproxy's port) for SQLite, MySQL, MongoDB and Sequelize errors and Spring Boot's error page. Stack traces and framework debug pages are left to the `stack-trace` and `debug-page` checks. An HTTP 500 with a body and no specific message is raised at low. 404s, JavaScript, CSS, source maps, WebAssembly and bodies with control characters are skipped. One finding per path."
    ),
    port!(
        "source-code-disclosure",
        [10099],
        Path,
        "Responses containing application source code, matched by ZAP's signatures for PHP, JSP, servlets, Java, ASP, ASP.NET, C#, VB.NET, SQL, Perl, Objective C, C, C++, shell, Node.js, Python, Ruby, ColdFusion, ActiveVFP, Pascal, LaTeX and ActionScript (the first signature that matches names the language). Any status. Not raised for CSS, JavaScript, images, fonts or bodies with control characters. One finding per path."
    ),
    port!(
        "debug-error-message",
        [10023],
        Path,
        "Responses containing debug error messages from ZAP's list (`crates/scan/data/debug-error-messages.txt`), such as `Error Occurred While Processing Request`. One finding per path."
    ),
    port!(
        "in-page-banner",
        [10009],
        Path,
        "Error responses (4xx and 5xx) whose body names a server product and version (Tomcat, Apache, nginx, Jetty, Squid or Express). One finding per path."
    ),
    port!(
        "internal-ip",
        [2],
        Path,
        "Text responses containing private (RFC 1918) IPv4 addresses or AWS EC2 private host names (ip-10-…) other than the requested host, skipping CIDR ranges. OxyTalon also reads the response headers when the body has none, and raises nothing when the target itself is at a private address. One finding per path.",
        extra::internal_ip_headers
    ),
    port!(
        "directory-listing",
        [10033],
        Path,
        "Responses that look like a directory listing of Apache, nginx, IIS, Express (serve-index), Python's http.server, Tomcat or Go's net/http. When none match, OxyTalon looks in successful responses for looser markers (`Index of /`, `Directory listing for /`, `[To Parent Directory]`, `Directory Listing For`). One finding per path.",
        extra::directory_listing
    ),
    port!(
        "suspicious-comments",
        [10027],
        Path,
        "Comments in HTML pages, their scripts and JavaScript files containing the words TODO, FIXME, BUG(S), XXX, QUERY, DB, ADMIN(ISTRATOR), USER(NAME), SELECT, WHERE, FROM, LATER or DEBUG. Informational: review the comment. One finding per path."
    ),
    port!(
        "pii",
        [10062],
        Path,
        "HTML, JSON and XML responses (not PDF) containing credit card numbers (Luhn-checked, with the card type), excluding numbers that are part of decimals, scientific notation or identifiers with underscores. High when a card label is near the number, otherwise medium at low confidence. One finding per path."
    ),
    port!(
        "timestamp-disclosure",
        [10096],
        Path,
        "Unix timestamps (seconds) in response headers and bodies within ten years of now (up to 2038), which may reveal server time or internal state. Cache, rate-limit and similar headers, numbers in URLs, and JavaScript, CSS and font bodies are skipped. Low risk, low confidence. One finding per path and header (the body counts as one)."
    ),
    port!(
        "hash-disclosure",
        [10097],
        Path,
        "Requests (headers and body) and text responses (not JavaScript) containing password hashes in crypt formats: LanMan/DES, Kerberos AFS, OpenBSD Blowfish, MD5, SHA-256 and SHA-512 crypt, bcrypt and NTLM. Bare hex digests are not reported. One finding per path and hash type."
    ),
    port!(
        "viewstate",
        [10032],
        Path,
        "ASP.NET __VIEWSTATE fields: without MAC protection, with an old (1.x) format, holding email or IP addresses, or split over several fields. One finding per path and alert."
    ),
    port!(
        "insecure-jsf-viewstate",
        [90001],
        Path,
        "JavaServer Faces javax.faces.ViewState fields that are not encrypted (serialised Java objects readable and possibly changeable by the client). One finding per path."
    ),
    port!(
        "java-serialization",
        [90002],
        Path,
        "Serialised Java objects (magic bytes `ac ed 00 05`, or their base64 `rO0AB`) in request headers or bodies or in responses: deserialising client data can lead to code execution. One finding per path."
    ),
    port!(
        "charset-mismatch",
        [90011],
        Path,
        "HTML and XML responses whose charset in Content-Type differs from the one in a META charset, a META content-type, or the XML declaration, so browsers may decode content differently than intended. Nothing is raised when only one of them declares a charset. One finding per path and alert."
    ),
    port!(
        "content-type-missing",
        [10019],
        Path,
        "Responses with a body but no Content-Type header, or an empty one, so browsers sniff the type. One finding per path and alert."
    ),
    port!(
        "modern-web-app",
        [10109],
        Host,
        "HTML pages that look like a modern single-page application (links with an empty or `#` href or `target=\"_self\"`, scripts and no links, or a `<noscript>` element), a hint to use the AJAX spider or a browser for crawling. Informational. One finding per host."
    ),
    // Scripts and links in pages.
    port!(
        "cross-domain-script",
        [10017],
        Path,
        "HTML pages that include scripts from another domain without `integrity`, so that domain controls the page. One finding per path and script URL."
    ),
    port!(
        "sri-missing",
        [90003],
        Path,
        "HTML `<link>` elements (stylesheet, preload, modulepreload) loading resources from another host without an `integrity` attribute (Sub Resource Integrity). Scripts from other hosts are reported by cross-domain-script. One finding per path."
    ),
    port!(
        "polyfill-cdn",
        [10115],
        Path,
        "Pages that load scripts from polyfill.io and the related domains taken over in 2024 (polyfill.io, bootcss.com, bootcdn.net, staticfile.net/org, unionadjs.com, xhsbpza.com, union.macoms.la, newcrbpc.com), or, when none does, reference them in inline scripts. One finding per path and script URL, and one per path for inline references."
    ),
    port!(
        "vulnerable-js-library",
        [10003],
        Path,
        "JavaScript libraries with known vulnerabilities, identified by file name, URL, content and hash using Retire.js's repository (`crates/scan/data/jsrepository.json`, the copy ZAP's retire add-on ships). The issue names the library, version, CVEs and the most severe advisory's rating. Only the version is compared, so the finding is low severity. One finding per path and library. While the `vuln` module is on, components are compared with its larger data instead and this check reports only libraries without an npm package."
    ),
    port!(
        "dangerous-js-functions",
        [10110],
        Path,
        "JavaScript and inline scripts calling functions that are often unsafe with untrusted data (`eval`, `bypassSecurityTrust...` and others from ZAP's list, `crates/scan/data/js-function-list.txt`). Low confidence. One finding per path."
    ),
    port!(
        "reverse-tabnabbing",
        [10108],
        Path,
        "Links (`<a>`, `<area>`) to other hosts that have a `target` and explicitly opt in with `rel=\"opener\"` (without `noopener`), letting the opened page navigate the opener. Links without rel are not raised, since browsers now imply noopener. One finding per path."
    ),
    port!(
        "mixed-content",
        [10040],
        Path,
        "HTTPS HTML pages that load resources (scripts, frames, images, styles, forms and others) over plain HTTP; medium when a script is among them. One finding per path."
    ),
    port!(
        "insecure-form-load",
        [10041],
        Path,
        "Plain-HTTP HTML pages (status 200) containing forms that post to HTTPS: the form itself can be changed in transit. One finding per path."
    ),
    port!(
        "insecure-form-post",
        [10042],
        Path,
        "HTTPS HTML pages (status 200) containing forms that post to plain HTTP. One finding per path."
    ),
    port!(
        "csrf-token-missing",
        [10202],
        Path,
        "HTML forms with a method other than GET that have no input whose name or id is in ZAP's default anti-CSRF token list (anticsrf, CSRFToken, __RequestVerificationToken, csrfmiddlewaretoken, authenticity_token, OWASP_CSRFTOKEN, csrf_token, _csrf, CSRF, _token and others; case ignored). Low confidence. One finding per path."
    ),
    // Parameters reflected in the response (possible injection points).
    port!(
        "user-controlled-html-attribute",
        [10031],
        Path,
        "Request parameter values that appear at the start of an HTML attribute value in the response (possible XSS sink). Informational, a lead for active testing. One finding per path and parameter."
    ),
    port!(
        "user-controlled-js-event",
        [10043],
        Path,
        "Request parameter values that appear inside an HTML event handler attribute (`onclick` and others) in the response (possible XSS). Informational. One finding per path and parameter."
    ),
    port!(
        "user-controlled-charset",
        [10030],
        Path,
        "Request parameter values that control the charset of the response (Content-Type, META or XML declaration). Informational. One finding per path and parameter."
    ),
    port!(
        "cookie-poisoning",
        [10029],
        Path,
        "Request parameter values that appear in a Set-Cookie header of the response, so a user can control cookies. Informational. One finding per path and parameter."
    ),
    port!(
        "off-site-redirect",
        [10028],
        Path,
        "Redirects (3xx) whose absolute Location points to another host named by, or contained in, a request parameter: a possible open redirect. One finding per path and parameter."
    ),
    port!(
        "parameter-override",
        [10026],
        Path,
        "HTML pages served by a Java servlet container (JSESSIONID, a .jsp/.jspx/.do/.action path, or Servlet/JSP in X-Powered-By) with a form that has no or an empty action, which can let query parameters override form fields (HTTP parameter pollution). Low confidence. One finding per path."
    ),
    // Sensitive data in URLs and requests.
    port!(
        "sensitive-url",
        [10024],
        Path,
        "The request URL: parameter names that suggest credentials (user, pass, session, token and others, from ZAP's list `crates/scan/data/URL-information-disclosure-messages.txt`), email addresses, credit card and US social security numbers in values. OxyTalon adds parameters whose value is a JWT or a key format and further credential names. One finding per path and parameter.",
        extra::sensitive_url
    ),
    port!(
        "sensitive-referrer",
        [10025],
        Path,
        "A Referer request header from another domain carrying sensitive data: strings from ZAP's list anywhere in the URL, email addresses, credit card (Luhn-checked) and US social security numbers. One finding per path."
    ),
    port!(
        "session-id-in-url",
        [3],
        Path,
        "Session ids (JSESSIONID, PHPSESSID, ASPSESSIONID, sid and other names ZAP knows, values longer than 8 characters; Engine.IO's sid skipped) in the query or URL path, and links to other sites in such pages, where the session id leaks in the Referer. One finding per path, alert and parameter."
    ),
    port!(
        "big-redirect",
        [10044],
        Path,
        "Redirects whose body is much larger than a redirect needs (more than about 300 bytes beyond the Location length) or holds several links: the page may be served to everyone before the redirect. One finding per path and alert."
    ),
    port!(
        "cors",
        [10098],
        Path,
        "Access-Control-Allow-Origin `*` on responses other than fonts, images, style sheets and media, which lets any site read them; and, with Access-Control-Allow-Credentials true, the origin `null` (medium) or the request's own cross-site Origin reflected (medium, low confidence: it may be an allow-listed origin; replay with another Origin to tell). One finding per path."
    ),
];
