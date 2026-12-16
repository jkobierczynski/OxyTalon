//! History's filter settings (the ⚙ next to the filter field), window-free.
//!
//! A [`HistoryFilter`] is a set of ticks and fields, like Burp's HTTP
//! history filter in settings mode, that [`HistoryFilter::query`] turns into
//! a flow query (`oxytalon_store::query`), so nobody has to remember the
//! field names. History runs it together with what is typed in the filter
//! field (`AND`). "Convert to query" moves it into the field, where it can be
//! edited by hand, as Burp's "Convert to script" turns the settings into a
//! script.
//!
//! The default value narrows nothing, so its query is empty.

use serde::{Deserialize, Serialize};

/// Response media types, as History's filter groups them. Each one is a
/// flow query over `content_type`; a flow without a content type is in none
/// of them, so unticking a group never hides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mime {
    Html,
    Script,
    Xml,
    Css,
    OtherText,
    Images,
    Media,
    OtherBinary,
}

impl Mime {
    pub const ALL: [Mime; 8] = [
        Mime::Html,
        Mime::Script,
        Mime::Xml,
        Mime::Css,
        Mime::OtherText,
        Mime::Images,
        Mime::Media,
        Mime::OtherBinary,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Mime::Html => "HTML",
            Mime::Script => "Script (JS, JSON)",
            Mime::Xml => "XML",
            Mime::Css => "CSS",
            Mime::OtherText => "Other text",
            Mime::Images => "Images",
            Mime::Media => "Fonts and media",
            Mime::OtherBinary => "Other binary",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Mime::Html => "text/html, application/xhtml+xml",
            Mime::Script => "content types naming javascript, ecmascript or json",
            Mime::Xml => "content types naming xml (not XHTML)",
            Mime::Css => "text/css",
            Mime::OtherText => "text/* that is none of the above",
            Mime::Images => "image/*",
            Mime::Media => "font/*, audio/*, video/*, other font types, Flash",
            Mime::OtherBinary => "every other content type",
        }
    }

    /// The flow query that selects this group.
    pub fn expr(self) -> &'static str {
        match self {
            Mime::Html => "(content_type=text/html OR content_type=application/xhtml+xml)",
            Mime::Script => {
                "(content_type~javascript OR content_type~ecmascript OR content_type~json)"
            }
            Mime::Xml => "(content_type~xml AND content_type!=application/xhtml+xml)",
            Mime::Css => "content_type=text/css",
            Mime::Images => "content_type:image/*",
            Mime::Media => {
                "(content_type:font/* OR content_type:audio/* OR content_type:video/* \
                 OR content_type~font OR content_type=application/x-shockwave-flash)"
            }
            Mime::OtherText => {
                "(content_type:text/* AND NOT (content_type=text/html OR content_type=application/xhtml+xml \
                 OR content_type~javascript OR content_type~ecmascript OR content_type~json \
                 OR content_type~xml OR content_type=text/css))"
            }
            Mime::OtherBinary => {
                "(content_type:* AND NOT (content_type:text/* OR content_type=application/xhtml+xml \
                 OR content_type~javascript OR content_type~ecmascript OR content_type~json \
                 OR content_type~xml OR content_type:image/* OR content_type:font/* \
                 OR content_type:audio/* OR content_type:video/* OR content_type~font \
                 OR content_type=application/x-shockwave-flash))"
            }
        }
    }
}

/// Status classes, as History's filter shows them.
pub const STATUS: [(&str, &str, &str); 4] = [
    ("2xx", "success", "200-299"),
    ("3xx", "redirection", "300-399"),
    ("4xx", "request error", "400-499"),
    ("5xx", "server error", "500-599"),
];

/// Request methods with a checkbox of their own; every other method is
/// "Other", the last checkbox.
pub const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/// Where the settings apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    History,
    SiteMap,
}

/// Why the site map refuses a setting.
pub const SITE_MAP_CONTENT: &str = "The site map can filter on fields only, not on what requests \
     and responses contain: clear the search term and \"parameterized\"";

/// Default extension lists, shown (not applied) until the person ticks them.
pub const DEFAULT_SHOW_ONLY: &str = "asp,aspx,jsp,php";
pub const DEFAULT_HIDE: &str = "png,jpg,jpeg,gif,ico,svg,webp,css,woff,woff2,ttf,eot";

/// History's filter settings. Kept in `desktop.json` (`history_filter`);
/// "in scope only" is the existing `hide_out_of_scope` setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HistoryFilter {
    /// Hide flows that got no response (refused, failed, dropped).
    pub with_response_only: bool,
    /// Only requests with a query string or a form, multipart or JSON body.
    pub parameterized_only: bool,
    /// Media type groups shown, in the order of [`Mime::ALL`].
    pub mime: [bool; 8],
    /// Status classes shown, in the order of [`STATUS`].
    pub status: [bool; 4],
    /// Request methods shown, in the order of [`METHODS`], then "Other".
    pub methods: [bool; 8],
    /// Text searched in both heads and both bodies (decoded).
    pub search: String,
    pub regex: bool,
    pub case_sensitive: bool,
    /// Hide the flows the search term matches instead.
    pub negative: bool,
    pub show_only_ext_on: bool,
    pub show_only_ext: String,
    pub hide_ext_on: bool,
    pub hide_ext: String,
    /// Only flows with a comment.
    pub notes_only: bool,
    /// Only flows with a highlight, set by hand or by a Highlighter rule.
    pub highlighted_only: bool,
    /// Only traffic that came through the proxy (no replay, scanner or
    /// agent requests).
    pub proxy_only: bool,
    /// Target ports, in the query language's list syntax (`443,8000-8100`).
    pub ports: String,
}

impl Default for HistoryFilter {
    fn default() -> Self {
        HistoryFilter {
            with_response_only: false,
            parameterized_only: false,
            mime: [true; 8],
            status: [true; 4],
            methods: [true; 8],
            search: String::new(),
            regex: false,
            case_sensitive: false,
            negative: false,
            show_only_ext_on: false,
            show_only_ext: DEFAULT_SHOW_ONLY.to_string(),
            hide_ext_on: false,
            hide_ext: DEFAULT_HIDE.to_string(),
            notes_only: false,
            highlighted_only: false,
            proxy_only: false,
            ports: String::new(),
        }
    }
}

/// Requests with parameters: a query string, or a form, multipart or JSON
/// body (by the request's `Content-Type`).
const PARAMETERIZED: &str = r#"(target~"?" OR req.head~~"(?im)^content-type:[ \t]*(application/x-www-form-urlencoded|multipart/form-data|application/([a-z0-9.+-]*\+)?json)")"#;

impl HistoryFilter {
    pub fn is_default(&self) -> bool {
        *self == HistoryFilter::default()
    }

    /// Whether it narrows History at all.
    pub fn is_active(&self) -> bool {
        self.query().is_ok_and(|q| !q.is_empty())
    }

    /// Every group and class ticked, nothing else narrowing; the extension
    /// lists are kept (only their switches go off).
    pub fn show_all(&mut self) {
        *self = HistoryFilter {
            show_only_ext: std::mem::take(&mut self.show_only_ext),
            hide_ext: std::mem::take(&mut self.hide_ext),
            ..HistoryFilter::default()
        };
    }

    /// Every media type group, status class and method unticked.
    pub fn hide_all(&mut self) {
        self.mime = [false; 8];
        self.status = [false; 4];
        self.methods = [false; 8];
    }

    /// The flow query these settings stand for in History (empty when they
    /// narrow nothing), or what is wrong with a field.
    pub fn query(&self) -> Result<String, String> {
        self.query_for(Target::History)
    }

    /// The flow query for `target`. The site map takes only filters SQL
    /// decides on its own, so there the search term and "parameterized" are
    /// refused and extensions are matched with globs instead of a regex.
    pub fn query_for(&self, target: Target) -> Result<String, String> {
        let site_map = target == Target::SiteMap;
        let mut parts: Vec<String> = Vec::new();
        if self.with_response_only {
            parts.push("status>=100".into());
        }
        if site_map && self.parameterized_only {
            return Err(SITE_MAP_CONTENT.into());
        }
        if self.parameterized_only {
            parts.push(PARAMETERIZED.into());
        }
        if !self.mime.iter().all(|&m| m) {
            for (m, on) in Mime::ALL.iter().zip(self.mime) {
                if !on {
                    parts.push(format!("NOT {}", paren(m.expr())));
                }
            }
        }
        for ((_, _, range), on) in STATUS.iter().zip(self.status) {
            if !on {
                parts.push(format!("status!={range}"));
            }
        }
        for (method, on) in METHODS.iter().zip(self.methods) {
            if !on {
                parts.push(format!("method!={method}"));
            }
        }
        if !self.methods[METHODS.len()] {
            let listed: Vec<String> = METHODS.iter().map(|m| format!("method={m}")).collect();
            parts.push(format!("({})", listed.join(" OR ")));
        }
        if site_map && !self.search.trim().is_empty() {
            return Err(SITE_MAP_CONTENT.into());
        }
        if let Some(s) = self.search_expr()? {
            parts.push(s);
        }
        if self.show_only_ext_on {
            let exts = ext_list(&self.show_only_ext).map_err(|e| format!("Show only: {e}"))?;
            parts.push(if site_map {
                ext_globs(&exts)
            } else {
                format!("path~~{}", quote_regex(&ext_regex(&exts)))
            });
        }
        if self.hide_ext_on {
            let exts = ext_list(&self.hide_ext).map_err(|e| format!("Hide: {e}"))?;
            parts.push(if site_map {
                format!("NOT {}", ext_globs(&exts))
            } else {
                format!("path!~~{}", quote_regex(&ext_regex(&exts)))
            });
        }
        if self.notes_only {
            parts.push("comment:*".into());
        }
        if self.highlighted_only {
            parts.push("(highlight:* OR auto_highlight:*)".into());
        }
        if self.proxy_only {
            parts.push("component=proxy".into());
        }
        let ports = self.ports.trim();
        if !ports.is_empty() {
            parts.push(format!("port={}", port_list(ports)?));
        }
        Ok(parts.join(" AND "))
    }

    fn search_expr(&self) -> Result<Option<String>, String> {
        let term = self.search.as_str();
        if term.trim().is_empty() {
            return Ok(None);
        }
        let any = if self.regex || self.case_sensitive {
            let mut re = if self.regex {
                term.to_string()
            } else {
                regex::escape(term)
            };
            if !self.case_sensitive {
                re = format!("(?i){re}");
            }
            regex::bytes::Regex::new(&re).map_err(|e| format!("Search regex: {e}"))?;
            let v = quote_regex(&re);
            format!("(req.head~~{v} OR req.body~~{v} OR resp.head~~{v} OR resp.body~~{v})")
        } else {
            let v = quote(term);
            format!("(req.head~{v} OR req.body~{v} OR resp.head~{v} OR resp.body~{v})")
        };
        Ok(Some(if self.negative {
            format!("NOT {any}")
        } else {
            any
        }))
    }
}

/// `expr` in parentheses unless it already is one group.
fn paren(expr: &str) -> String {
    if expr.starts_with('(') {
        expr.to_string()
    } else {
        format!("({expr})")
    }
}

/// A quoted value for `:`, `=` and `~`: `\` and `"` escaped.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// A quoted value for `~~`: verbatim, a quote written twice.
pub fn quote_regex(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// `asp, .PHP jsp` → `["asp", "php", "jsp"]`.
fn ext_list(list: &str) -> Result<Vec<String>, String> {
    let mut exts: Vec<String> = Vec::new();
    for e in list.split(|c: char| c == ',' || c.is_whitespace()) {
        let e = e.trim().trim_start_matches('.');
        if e.is_empty() {
            continue;
        }
        if !e
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!("\"{e}\" is not a file extension"));
        }
        let e = e.to_ascii_lowercase();
        if !exts.contains(&e) {
            exts.push(e);
        }
    }
    if exts.is_empty() {
        return Err("no extensions given".into());
    }
    Ok(exts)
}

/// `["asp", "php"]` → `(?i)\.(asp|php)$`.
fn ext_regex(exts: &[String]) -> String {
    let alts: Vec<String> = exts.iter().map(|e| regex::escape(e)).collect();
    format!(r"(?i)\.({})$", alts.join("|"))
}

/// `["php"]` → `(path:*.php OR path:*.PHP)`: globs SQL decides alone (the
/// site map's filters must be), in lower and upper case.
fn ext_globs(exts: &[String]) -> String {
    let mut alts: Vec<String> = Vec::new();
    for e in exts {
        alts.push(format!("path:*.{e}"));
        let up = e.to_ascii_uppercase();
        if up != *e {
            alts.push(format!("path:*.{up}"));
        }
    }
    format!("({})", alts.join(" OR "))
}

/// `443, 8000-8100` → `443,8000-8100`, checked.
fn port_list(s: &str) -> Result<String, String> {
    let mut items = Vec::new();
    for item in s.split(|c: char| c == ',' || c.is_whitespace()) {
        if item.is_empty() {
            continue;
        }
        let ok = item.split_once('-').map_or_else(
            || item.parse::<u16>().is_ok(),
            |(a, b)| matches!((a.parse::<u16>(), b.parse::<u16>()), (Ok(a), Ok(b)) if a <= b),
        );
        if !ok {
            return Err(format!(
                "Port: \"{item}\" is not a port or a range like 8000-8100"
            ));
        }
        items.push(item);
    }
    if items.is_empty() {
        return Err("Port: no ports given".into());
    }
    Ok(items.join(","))
}

/// `filter` (typed by hand) and `extra` (the settings' query) as one query.
pub fn combine(filter: &str, extra: &str) -> String {
    let (f, e) = (filter.trim(), extra.trim());
    match (f.is_empty(), e.is_empty()) {
        (_, true) => f.to_string(),
        (true, false) => e.to_string(),
        (false, false) => format!("({f}) AND {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Origin, Scheme};
    use oxytalon_store::query::Query;

    fn flow(
        target: &str,
        req_head: &str,
        req_body: &str,
        resp: Option<(u16, String, String)>,
    ) -> NewFlow {
        let msg = |head: &str, body: &str| CapturedMessage {
            head: head.as_bytes().to_vec(),
            body: body.as_bytes().to_vec(),
            body_truncated: false,
            trailers: Vec::new(),
        };
        NewFlow {
            origin: Origin::Proxy,
            scheme: Scheme::Https,
            host: "acme.test".into(),
            port: 443,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: target.into(),
            request: msg(req_head, req_body),
            status: resp.as_ref().map(|r| r.0),
            response: resp.map(|(_, h, b)| msg(&h, &b)),
            started_ms: 0,
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: None,
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        }
    }

    fn get(target: &str, status: u16, ct: &str, body: &str) -> NewFlow {
        flow(
            target,
            &format!("GET {target} HTTP/1.1\r\nHost: acme.test\r\n\r\n"),
            "",
            Some((
                status,
                format!("HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\n\r\n"),
                body.to_string(),
            )),
        )
    }

    fn ok() -> Option<(u16, String, String)> {
        Some((200, "HTTP/1.1 200 OK\r\n\r\n".into(), String::new()))
    }

    fn matches(f: &HistoryFilter, flow: &NewFlow) -> bool {
        let q = f.query().unwrap();
        Query::parse(&q)
            .unwrap_or_else(|e| panic!("{q}: {e}"))
            .matches_flow(None, flow)
    }

    #[test]
    fn the_default_narrows_nothing() {
        let f = HistoryFilter::default();
        assert!(f.is_default());
        assert_eq!(f.query().unwrap(), "");
        assert!(!f.is_active());
        // A stored file without the field, or with only part of it.
        let partial: HistoryFilter = serde_json::from_str(r#"{"notes_only":true}"#).unwrap();
        assert_eq!(partial.mime, [true; 8]);
        assert!(partial.notes_only);
    }

    #[test]
    fn every_setting_gives_a_query_the_store_parses() {
        let f = HistoryFilter {
            with_response_only: true,
            parameterized_only: true,
            mime: [false; 8],
            status: [false; 4],
            methods: [false, true, false, true, false, false, false, false],
            search: r#"a "quoted" \ term"#.into(),
            show_only_ext_on: true,
            hide_ext_on: true,
            notes_only: true,
            highlighted_only: true,
            proxy_only: true,
            ports: "443, 8000-8100".into(),
            ..HistoryFilter::default()
        };
        for (regex, case, neg) in [
            (false, false, false),
            (false, true, true),
            (true, false, false),
            (true, true, true),
        ] {
            let f = HistoryFilter {
                regex,
                case_sensitive: case,
                negative: neg,
                search: if regex {
                    r#"t[ae]"rm\d+"#.into()
                } else {
                    f.search.clone()
                },
                ..f.clone()
            };
            let q = f.query().unwrap();
            Query::parse(&q).unwrap_or_else(|e| panic!("{q}: {e}"));
            Query::parse(&combine("host:acme.test OR status=500", &q)).unwrap();
        }
    }

    #[test]
    fn media_types_and_status_classes_hide_what_is_unticked() {
        let html = get("/", 200, "text/html; charset=utf-8", "<p>");
        let js = get("/app.js", 200, "application/javascript", "x");
        let json = get("/api", 404, "application/json", "{}");
        let xml = get("/feed", 200, "application/rss+xml", "<rss/>");
        let xhtml = get("/x", 200, "application/xhtml+xml", "<p/>");
        let css = get("/a.css", 200, "text/css", "a{}");
        let txt = get("/r.txt", 200, "text/plain", "hi");
        let png = get("/a.png", 200, "image/png", "\u{1}");
        let font = get("/f.woff2", 200, "font/woff2", "\u{1}");
        let bin = get("/d", 500, "application/octet-stream", "\u{1}");
        let all = [
            &html, &js, &json, &xml, &xhtml, &css, &txt, &png, &font, &bin,
        ];
        let groups = [
            (Mime::Html, vec![&html, &xhtml]),
            (Mime::Script, vec![&js, &json]),
            (Mime::Xml, vec![&xml]),
            (Mime::Css, vec![&css]),
            (Mime::OtherText, vec![&txt]),
            (Mime::Images, vec![&png]),
            (Mime::Media, vec![&font]),
            (Mime::OtherBinary, vec![&bin]),
        ];
        for (i, (m, members)) in groups.iter().enumerate() {
            let mut f = HistoryFilter::default();
            f.mime[i] = false;
            for fl in all {
                let hidden = members.iter().any(|x| std::ptr::eq(*x, fl));
                assert_eq!(matches(&f, fl), !hidden, "{m:?} {}", fl.target);
            }
        }
        // Each flow is in exactly one group.
        for fl in all {
            let n = Mime::ALL
                .iter()
                .filter(|m| Query::parse(m.expr()).unwrap().matches_flow(None, fl))
                .count();
            assert_eq!(n, 1, "{}", fl.target);
        }
        // A flow with no response is in no group: unticking never hides it.
        let refused = flow("/", "GET / HTTP/1.1\r\n\r\n", "", None);
        let mut f = HistoryFilter::default();
        f.hide_all();
        f.methods = [true; 8];
        assert!(!matches(&f, &html));
        assert!(matches(&f, &refused));
        f.show_all();
        f.status[2] = false;
        assert!(!matches(&f, &json));
        assert!(matches(&f, &bin));
        f.with_response_only = true;
        assert!(!matches(&f, &refused));
    }

    #[test]
    fn methods_hide_what_is_unticked_and_other_is_the_rest() {
        let with = |method: &str| {
            let mut fl = get("/", 200, "text/html", "");
            fl.method = method.into();
            fl
        };
        let (get_, post, put, propfind) =
            (with("GET"), with("POST"), with("PUT"), with("PROPFIND"));
        let mut f = HistoryFilter::default();
        f.methods[0] = false;
        assert_eq!(f.query().unwrap(), "method!=GET");
        assert!(!matches(&f, &get_));
        assert!(matches(&f, &post));
        assert!(matches(&f, &propfind));
        f.methods[0] = true;
        f.methods[METHODS.len()] = false;
        assert!(matches(&f, &get_));
        assert!(matches(&f, &put));
        assert!(!matches(&f, &propfind));
        f.hide_all();
        f.mime = [true; 8];
        f.status = [true; 4];
        f.methods[1] = true;
        assert!(matches(&f, &post));
        assert!(!matches(&f, &get_));
        assert!(!matches(&f, &propfind));
    }

    #[test]
    fn search_terms_extensions_and_parameters() {
        let page = get("/login.php", 200, "text/html", "Welcome Admin");
        let other = get("/index.aspx", 200, "text/html", "nothing here");
        let mut f = HistoryFilter {
            search: "admin".into(),
            ..HistoryFilter::default()
        };
        assert!(matches(&f, &page) && !matches(&f, &other));
        f.case_sensitive = true;
        assert!(!matches(&f, &page));
        f.search = "Admin".into();
        assert!(matches(&f, &page));
        f.negative = true;
        assert!(!matches(&f, &page) && matches(&f, &other));
        f.negative = false;
        f.regex = true;
        f.case_sensitive = false;
        f.search = r"wel+come\s+ADMIN".into();
        assert!(matches(&f, &page) && !matches(&f, &other));
        f.search = "(".into();
        assert!(f.query().unwrap_err().contains("regex"));

        let mut f = HistoryFilter {
            show_only_ext_on: true,
            show_only_ext: ".PHP, jsp".into(),
            ..HistoryFilter::default()
        };
        assert!(matches(&f, &page) && !matches(&f, &other));
        f.show_only_ext_on = false;
        f.hide_ext_on = true;
        f.hide_ext = "aspx".into();
        assert!(matches(&f, &page) && !matches(&f, &other));
        f.hide_ext = "a/b".into();
        assert!(f.query().is_err());
        f.hide_ext = " , ".into();
        assert!(f.query().is_err());

        let f = HistoryFilter {
            parameterized_only: true,
            ..HistoryFilter::default()
        };
        let query = get("/s?q=1", 200, "text/html", "");
        let form = flow(
            "/login",
            "POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n",
            "u=a",
            ok(),
        );
        let json = flow(
            "/api",
            "POST /api HTTP/1.1\r\ncontent-type: application/vnd.api+json\r\n\r\n",
            "{}",
            ok(),
        );
        let accept = flow(
            "/api",
            "GET /api HTTP/1.1\r\nAccept: application/json\r\n\r\n",
            "",
            ok(),
        );
        assert!(matches(&f, &query) && matches(&f, &form) && matches(&f, &json));
        assert!(!matches(&f, &page) && !matches(&f, &accept));
    }

    #[test]
    fn ports_are_checked_and_the_filter_field_is_kept_apart() {
        let mut f = HistoryFilter {
            ports: "443 8000-8100".into(),
            ..HistoryFilter::default()
        };
        assert_eq!(f.query().unwrap(), "port=443,8000-8100");
        for bad in ["http", "70000", "9-1"] {
            f.ports = bad.into();
            assert!(f.query().is_err(), "{bad}");
        }
        assert_eq!(combine("", ""), "");
        assert_eq!(combine(" a ", ""), "a");
        assert_eq!(combine("", "b"), "b");
        assert_eq!(combine("a OR c", "b"), "(a OR c) AND b");
        assert_eq!(quote(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(quote_regex(r#"a"\d"#), r#""a""\d""#);
    }

    #[test]
    fn site_map_queries_are_decided_by_sql_alone() {
        let mut f = HistoryFilter {
            with_response_only: true,
            mime: [false, true, false, true, false, true, false, true],
            status: [true, false, true, false],
            methods: [true, false, true, true, true, true, true, false],
            show_only_ext_on: true,
            show_only_ext: "php, ASPX".into(),
            hide_ext_on: true,
            hide_ext: "png".into(),
            notes_only: true,
            highlighted_only: true,
            proxy_only: true,
            ports: "443,8000-8100".into(),
            ..HistoryFilter::default()
        };
        let q = f.query_for(Target::SiteMap).unwrap();
        assert!(Query::parse(&q).unwrap().is_exact(), "{q}");
        // The History form of the same settings is not (regex on the path).
        assert!(!Query::parse(&f.query().unwrap()).unwrap().is_exact());

        let site = |f: &HistoryFilter, fl: &NewFlow| {
            let q = f.query_for(Target::SiteMap).unwrap();
            Query::parse(&q).unwrap().matches_flow(None, fl)
        };
        let g = HistoryFilter {
            show_only_ext_on: true,
            show_only_ext: "php".into(),
            ..HistoryFilter::default()
        };
        assert!(site(&g, &get("/a/login.php", 200, "text/html", "")));
        assert!(site(&g, &get("/a/LOGIN.PHP", 200, "text/html", "")));
        assert!(!site(&g, &get("/a/login.phpx", 200, "text/html", "")));
        let h = HistoryFilter {
            hide_ext_on: true,
            hide_ext: "png".into(),
            ..HistoryFilter::default()
        };
        assert!(!site(&h, &get("/logo.png", 200, "image/png", "")));
        assert!(site(&h, &get("/", 200, "text/html", "")));

        // Content searches are refused, not dropped.
        f.search = "admin".into();
        assert!(f.query_for(Target::SiteMap).is_err());
        f.search.clear();
        f.parameterized_only = true;
        assert!(f.query_for(Target::SiteMap).is_err());
    }
}
