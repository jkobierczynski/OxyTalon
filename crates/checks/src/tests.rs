//! Parser, matcher, extractor and runtime tests. Some cases are adapted from
//! brainproxy's `crates/core/src/checks/tests.rs` (Apache-2.0).

use std::sync::Mutex;
use std::time::Duration;

use super::*;

fn template(yaml: &str) -> Template {
    parse_str(yaml).unwrap_or_else(|e| panic!("does not load: {e}"))
}

fn unsupported(yaml: &str) -> String {
    match parse_str(yaml) {
        Err(e) if e.starts_with("unsupported: ") => e["unsupported: ".len()..].to_string(),
        Err(e) => panic!("expected unsupported, got invalid: {e}"),
        Ok(_) => panic!("expected unsupported, got a template"),
    }
}

fn invalid(yaml: &str) -> String {
    match parse_str(yaml) {
        Err(e) if e.starts_with("unsupported: ") => panic!("expected invalid, got {e}"),
        Err(e) => e,
        Ok(_) => panic!("expected invalid, got a template"),
    }
}

const HEAD: &str = "id: t\ninfo: {name: t, severity: low}\n";

/// A one-block template: `{HEAD}http:\n  - <block>`.
fn block(body: &str) -> String {
    format!("{HEAD}http:\n  - {}\n", body.trim_start())
}

type Handler = dyn Fn(&Request) -> Result<Response, SendError> + Send + Sync;

/// A transport that answers from a function and logs every request.
struct Fake {
    handler: Box<Handler>,
    log: Mutex<Vec<Request>>,
}

impl Fake {
    fn new(f: impl Fn(&Request) -> Result<Response, SendError> + Send + Sync + 'static) -> Self {
        Fake {
            handler: Box::new(f),
            log: Mutex::new(Vec::new()),
        }
    }

    fn sent(&self) -> Vec<Request> {
        self.log.lock().unwrap().clone()
    }

    fn texts(&self) -> Vec<String> {
        self.sent()
            .iter()
            .map(|r| String::from_utf8_lossy(&r.bytes).into_owned())
            .collect()
    }
}

impl Transport for Fake {
    fn send(
        &self,
        req: &Request,
    ) -> impl std::future::Future<Output = Result<Response, SendError>> + Send {
        self.log.lock().unwrap().push(req.clone());
        std::future::ready((self.handler)(req))
    }
}

fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> Response {
    let mut head = format!("HTTP/1.1 {status} X\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    Response::new(
        head.as_bytes(),
        body.as_bytes().to_vec(),
        Duration::from_millis(5),
        Some(7),
    )
}

fn path_of(r: &Request) -> String {
    let t = String::from_utf8_lossy(&r.bytes).into_owned();
    t.split(' ').nth(1).unwrap_or("").to_string()
}

fn target() -> Target {
    Target::parse("http://app.test:8080/base").unwrap()
}

async fn run_on(t: &Template, f: &Fake) -> RunReport {
    run::run(t, &target(), f).await
}

// ---- parsing ----------------------------------------------------------------

const GIT_CONFIG: &str = r#"
id: git-config
info:
  name: Git Config - Detect
  author: someone, other
  severity: medium
  description: Git configuration was detected.
  reference: https://example.com/git
  classification:
    cve-id: cve-2020-0001
    cwe-id: CWE-200,CWE-538
    cvss-score: 5.3
    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
  tags: config,git,exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/.git/config"
    matchers-condition: and
    matchers:
      - type: word
        words: ["[core]"]
      - type: status
        status: [200]
    extractors:
      - type: regex
        group: 1
        regex: ['url = (\S+)']
"#;

#[test]
fn parses_info_and_classification() {
    let t = template(GIT_CONFIG);
    assert_eq!(t.id, "git-config");
    assert_eq!(t.severity, Severity::Medium);
    assert_eq!(t.authors, ["someone", "other"]);
    assert_eq!(t.tags, ["config", "git", "exposure"]);
    assert_eq!(t.references, ["https://example.com/git"]);
    assert_eq!(t.classification.cve_ids, ["CVE-2020-0001"]);
    assert_eq!(t.classification.cwe_ids, [200, 538]);
    assert_eq!(t.classification.cvss_score, Some(5.3));
    assert!(
        t.classification
            .cvss_metrics
            .as_deref()
            .unwrap()
            .starts_with("CVSS:3.1")
    );
    assert_eq!(t.requests, 1);
    assert_eq!(t.methods, ["GET"]);
    // The legacy `requests:` key is the same as `http:`.
    let legacy = template(&GIT_CONFIG.replace("\nhttp:", "\nrequests:"));
    assert_eq!(legacy.requests, 1);
    // `unknown` severity counts as info.
    assert_eq!(
        template(&GIT_CONFIG.replace("medium", "unknown")).severity,
        Severity::Info
    );
}

#[test]
fn unsupported_features_are_named() {
    let ok_block = "path: ['{{BaseURL}}/']\n    matchers: [{type: status, status: [200]}]";
    let with = |extra: &str| format!("{}{extra}", block(ok_block));
    let top = |key: &str| format!("{HEAD}{key}:\n  - name: x\n");
    assert_eq!(
        unsupported(&top("dns")),
        "protocol dns (only http is supported)"
    );
    assert_eq!(
        unsupported(&top("network")),
        "protocol network (only http is supported)"
    );
    assert_eq!(
        unsupported(&top("tcp")),
        "protocol network (only http is supported)"
    );
    assert_eq!(
        unsupported(&top("file")),
        "protocol file (only http is supported)"
    );
    assert_eq!(
        unsupported(&top("ssl")),
        "protocol ssl (only http is supported)"
    );
    assert_eq!(
        unsupported(&top("websocket")),
        "protocol websocket (only http is supported)"
    );
    assert_eq!(
        unsupported(&top("headless")),
        "headless (browser) templates"
    );
    assert_eq!(unsupported(&top("code")), "code templates");
    assert_eq!(unsupported(&top("javascript")), "javascript templates");
    assert_eq!(unsupported(&top("workflows")), "workflows");
    assert_eq!(unsupported(&with("flow: http(1)\n")), "flow");
    assert_eq!(
        unsupported(&with("signature: abc\n")),
        "signed code (signature)"
    );
    assert_eq!(
        unsupported(&with("self-contained: true\n")),
        "self-contained requests"
    );
    assert_eq!(unsupported(&with("other: 1\n")), "top-level `other`");
    assert_eq!(
        unsupported(&format!("{HEAD}info2: x\n")),
        "top-level `info2`"
    );
    assert_eq!(unsupported(HEAD), "no http requests");
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/?x={{interactsh-url}}']\n    matchers: [{type: status, status: [200]}]"
        )),
        "interactsh (out-of-band, OAST)"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/']\n    matchers: [{type: word, part: interactsh_protocol, words: [dns]}]"
        )),
        "interactsh (out-of-band, OAST)"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/']\n    matchers: [{type: dsl, dsl: ['contains(interactsh_protocol, \"dns\")']}]"
        )),
        "interactsh (out-of-band, OAST)"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/']\n    matchers: [{type: dsl, dsl: ['date_time(\"%Y\") == \"x\"']}]"
        )),
        "DSL function `date_time`"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/{{md5(Host)}}']\n    matchers: [{type: status, status: [200]}]"
        )),
        "DSL function `md5` (needs a hash or cipher crate that is not approved)"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/{{username}}']\n    matchers: [{type: status, status: [200]}]"
        )),
        "template inputs without a value: username"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/']\n    fuzzing: [{part: query}]\n    matchers: [{type: status, status: [200]}]"
        )),
        "fuzzing (DAST) rules"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/']\n    race: true\n    matchers: [{type: status, status: [200]}]"
        )),
        "race requests"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/']\n    matchers: [{type: xpath, xpath: ['/a']}]"
        )),
        "xpath matchers"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/']\n    matchers: [{type: regex, regex: ['a(?=b)']}]"
        )),
        "regex syntax (lookaround/backreference)"
    );
    assert_eq!(
        unsupported(&block(
            "path: ['{{BaseURL}}/']\n    extractors: [{type: json, json: ['.a | select(.b)']}]"
        )),
        "json extractor query (beyond .a.b[0][] paths)"
    );
    assert_eq!(
        unsupported(&block(
            "raw:\n      - |\n        @Host: https://other.test\n        GET / HTTP/1.1\n    matchers: [{type: status, status: [200]}]"
        )),
        "raw request annotation @Host"
    );
    let many: Vec<String> = (0..40).map(|i| i.to_string()).collect();
    let list = many.join(", ");
    assert_eq!(
        unsupported(&block(&format!(
            "path: ['{{{{BaseURL}}}}/?a={{{{a}}}}&b={{{{b}}}}']\n    attack: clusterbomb\n    payloads:\n      a: [{list}]\n      b: [{list}]\n    matchers: [{{type: status, status: [200]}}]"
        ))),
        "more than 1000 payload combinations"
    );
    assert_eq!(
        unsupported("just: yaml\n"),
        "not a template (no id or info)"
    );
}

#[test]
fn invalid_templates() {
    assert_eq!(invalid("info: {name: x}\nhttp: []\n"), "missing id");
    assert_eq!(invalid("id: 'a b'\ninfo: {}\nhttp: []\n"), "bad id");
    assert_eq!(
        invalid(&GIT_CONFIG.replace("severity: medium", "severity: bad")),
        "unknown severity \"bad\""
    );
    assert_eq!(
        invalid(&block("path: ['{{BaseURL}}/']")),
        "no matchers or extractors"
    );
    assert_eq!(
        invalid(&block("matchers: [{type: status, status: [200]}]")),
        "request block without path or raw"
    );
    assert_eq!(
        invalid(&block(
            "path: ['/']\n    headers: {\"X-A\": \"a\\r\\nX-B: b\"}\n    matchers: [{type: status, status: [200]}]"
        )),
        "bad header"
    );
    assert_eq!(
        invalid(&block(
            "path: ['/']\n    matchers: [{type: regex, regex: ['.*']}]"
        )),
        "regex \".*\" matches the empty string, so it matches every response"
    );
    assert_eq!(
        invalid(&block(
            "path: ['/']\n    matchers: [{type: word, words: ['']}]"
        )),
        "an empty word matches every response"
    );
    assert_eq!(
        invalid(&block("path: ['/']\n    matchers: [{type: word}]")),
        "matcher without values"
    );
    assert_eq!(
        invalid(&block("path: ['/']\n    matchers: [{words: [a]}]")),
        "matcher without type"
    );
    assert!(
        invalid(&block(
            "path: ['/']\n    matchers: [{type: dsl, dsl: ['contains(body']}]"
        ))
        .starts_with("dsl: ")
    );
    assert!(
        invalid(&block(
            "path: ['/']\n    matchers: [{type: regex, regex: ['a(']}]"
        ))
        .contains("does not compile")
    );
    // YAML errors carry their line.
    let e = invalid("id: x\ninfo:\n  name: [unclosed\n");
    assert!(e.starts_with("line "), "{e}");
    assert!(e.contains("YAML"), "{e}");
}

#[test]
fn parse_errors_have_file_and_line_in_load() {
    let dir = tempdir();
    std::fs::write(dir.join("ok.yaml"), GIT_CONFIG).unwrap();
    std::fs::write(
        dir.join("broken.yaml"),
        "id: x\ninfo:\n  name: a\n  tags: [b\nhttp: 1\n",
    )
    .unwrap();
    std::fs::write(dir.join("dns.yml"), format!("{HEAD}dns:\n  - name: x\n")).unwrap();
    std::fs::write(dir.join("dup.yaml"), GIT_CONFIG).unwrap();
    std::fs::write(dir.join("notes.txt"), "not yaml").unwrap();
    std::fs::create_dir(dir.join(".hidden")).unwrap();
    std::fs::write(dir.join(".hidden/x.yaml"), GIT_CONFIG).unwrap();
    let l = load(std::slice::from_ref(&dir)).unwrap();
    assert_eq!(l.files, 4);
    assert_eq!(l.templates.len(), 1);
    assert_eq!(l.skipped.len(), 1);
    assert_eq!(l.skipped[0].reason, "protocol dns (only http is supported)");
    assert_eq!(l.errors.len(), 2);
    let broken = l
        .errors
        .iter()
        .find(|e| e.file.ends_with("broken.yaml"))
        .unwrap();
    assert!(broken.line.is_some_and(|l| l >= 4), "{broken:?}");
    let dup = l
        .errors
        .iter()
        .find(|e| e.file.ends_with("ok.yaml") || e.file.ends_with("dup.yaml"))
        .unwrap();
    assert!(dup.message.starts_with("duplicate id"));
    assert_eq!(
        l.reasons(),
        [("protocol dns (only http is supported)".to_string(), 1)]
    );
    assert!(load(&[dir.join("missing")]).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

fn tempdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("oxytalon-checks-{}", dsl::rand_u64()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn json_paths() {
    let doc: serde_json::Value =
        serde_json::from_str(r#"{"a":{"b":[{"slug":"x"},{"slug":"y"}],"n":1,"k-v":"z"}}"#).unwrap();
    let q = |s: &str| parse::json_path(&doc, &parse::compile_json_path(s).unwrap());
    assert_eq!(q(".a.b[0].slug"), ["x"]);
    assert_eq!(q(".a.b[] | .slug"), ["x", "y"]);
    assert_eq!(q(".a.n"), ["1"]);
    assert_eq!(q(".a[\"k-v\"]"), ["z"]);
    assert_eq!(q(".a.missing"), Vec::<String>::new());
    assert!(parse::compile_json_path("a.b").is_none());
    assert!(parse::compile_json_path(".a | select(.b)").is_none());
}

// ---- filters ------------------------------------------------------------------

fn tagged(id: &str, tags: &str, severity: &str, author: &str) -> Template {
    template(&format!(
        "id: {id}\ninfo: {{name: x, severity: {severity}, author: '{author}', tags: '{tags}'}}\nhttp:\n  - path: ['{{{{BaseURL}}}}/']\n    matchers: [{{type: status, status: [200]}}]\n"
    ))
}

#[test]
fn filters() {
    let plain = tagged("a", "cve,exposure", "high", "alice");
    let dos = tagged("b", "dos,cve", "critical", "bob");
    let intrusive = tagged("c", "intrusive", "low", "alice,carol");
    let all = Filter::default();
    assert!(all.keep(&plain));
    assert_eq!(
        all.check(&dos).unwrap_err(),
        "tag `dos` excluded by default (opt in with include_tags)"
    );
    assert!(!all.keep(&intrusive));
    assert_eq!(
        all.default_exclusions(),
        ["dos", "intrusive", "fuzz", "bruteforce"]
    );
    let opt_in = Filter {
        include_tags: vec!["DOS".into()],
        ..Default::default()
    };
    assert!(opt_in.keep(&dos));
    assert!(!opt_in.keep(&intrusive));
    assert_eq!(opt_in.opted_in(), ["dos"]);
    // Asking for a tag by name opts in to it.
    let by_tag = Filter {
        tags: vec!["intrusive".into()],
        ..Default::default()
    };
    assert!(by_tag.keep(&intrusive));
    assert!(!by_tag.keep(&plain));
    let f = Filter {
        exclude_tags: vec!["exposure".into()],
        ..Default::default()
    };
    assert_eq!(f.check(&plain).unwrap_err(), "tag `exposure` excluded");
    let f = Filter {
        ids: vec!["a".into()],
        ..Default::default()
    };
    assert!(f.keep(&plain) && !f.keep(&tagged("z", "x", "high", "a")));
    let f = Filter {
        severities: vec![Severity::High, Severity::Critical],
        include_tags: DEFAULT_EXCLUDED_TAGS
            .iter()
            .map(|s| s.to_string())
            .collect(),
        ..Default::default()
    };
    assert!(f.keep(&plain) && f.keep(&dos) && !f.keep(&intrusive));
    let f = Filter {
        authors: vec!["CAROL".into()],
        include_tags: vec!["intrusive".into()],
        ..Default::default()
    };
    assert!(f.keep(&intrusive) && !f.keep(&plain));
    assert_eq!(split_list(&["a, b", "", "c"]), ["a", "b", "c"]);
}

// ---- matchers -----------------------------------------------------------------

async fn hits(matchers: &str, r: Response) -> bool {
    let t = template(&block(&format!(
        "path: ['{{{{BaseURL}}}}/']\n    {matchers}"
    )));
    let f = Fake::new(move |_| Ok(r.clone()));
    !run_on(&t, &f).await.matches.is_empty()
}

#[tokio::test]
async fn word_matchers() {
    let r = || {
        resp(
            200,
            &[("Server", "Apache/2.4"), ("Content-Type", "text/html")],
            "Hello World",
        )
    };
    assert!(hits("matchers: [{type: word, words: [World]}]", r()).await);
    assert!(!hits("matchers: [{type: word, words: [world]}]", r()).await);
    assert!(
        hits(
            "matchers: [{type: word, words: [world], case-insensitive: true}]",
            r()
        )
        .await
    );
    assert!(hits("matchers: [{type: word, words: [nope, Hello]}]", r()).await);
    assert!(
        !hits(
            "matchers: [{type: word, words: [nope, Hello], condition: and}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, words: [Hello, World], condition: and}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, words: [nope], negative: true}]",
            r()
        )
        .await
    );
    assert!(
        !hits(
            "matchers: [{type: word, words: [Hello], negative: true}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, part: header, words: ['Apache/2']}]",
            r()
        )
        .await
    );
    assert!(
        !hits(
            "matchers: [{type: word, part: body, words: ['Apache/2']}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, part: server, words: ['Apache']}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, part: content_type, words: ['text/html']}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, part: all, words: ['Apache', 'World'], condition: and}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, part: status_code, words: ['200']}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, part: request, words: ['GET /base/ HTTP/1.1']}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: word, encoding: hex, words: ['48656c6c6f']}]",
            r()
        )
        .await
    );
}

#[tokio::test]
async fn regex_status_size_binary_and_dsl_matchers() {
    let r = || resp(404, &[("X-Id", "abc-123")], "id=42; version 1.2.3");
    assert!(hits("matchers: [{type: regex, regex: ['id=\\d+']}]", r()).await);
    assert!(!hits("matchers: [{type: regex, regex: ['^id=x']}]", r()).await);
    assert!(
        hits(
            "matchers: [{type: regex, regex: ['nope', 'version [0-9.]+']}]",
            r()
        )
        .await
    );
    assert!(
        !hits(
            "matchers: [{type: regex, condition: and, regex: ['nope', 'version']}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: regex, part: header, regex: ['X-Id: [a-z]+-\\d+']}]",
            r()
        )
        .await
    );
    assert!(hits("matchers: [{type: status, status: [200, 404]}]", r()).await);
    assert!(!hits("matchers: [{type: status, status: [200]}]", r()).await);
    assert!(
        hits(
            "matchers: [{type: status, status: [200], negative: true}]",
            r()
        )
        .await
    );
    assert!(hits("matchers: [{type: size, size: [20]}]", r()).await);
    assert!(!hits("matchers: [{type: size, size: [3]}]", r()).await);
    assert!(hits("matchers: [{type: binary, binary: ['69643d3432']}]", r()).await);
    assert!(!hits("matchers: [{type: binary, binary: ['ffff']}]", r()).await);
    assert!(
        hits(
            "matchers: [{type: dsl, dsl: ['status_code == 404 && contains(body, \"42\")']}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: dsl, dsl: ['x_id == \"abc-123\"', 'false'], condition: or}]",
            r()
        )
        .await
    );
    assert!(
        !hits(
            "matchers: [{type: dsl, dsl: ['x_id == \"abc-123\"', 'false'], condition: and}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: dsl, dsl: ['len(body) == content_length && duration < 10']}]",
            r()
        )
        .await
    );
    assert!(
        hits(
            "matchers: [{type: dsl, dsl: ['compare_versions(\"1.2.3\", \"< 2\")']}]",
            r()
        )
        .await
    );
    // A header that is not there makes the expression fail, not match.
    assert!(
        !hits(
            "matchers: [{type: dsl, dsl: ['contains(server, \"x\")']}]",
            r()
        )
        .await
    );
}

#[tokio::test]
async fn matchers_condition_and_internal_matchers() {
    let r = || resp(200, &[], "Hello");
    assert!(hits("matchers-condition: and\n    matchers: [{type: word, words: [Hello]}, {type: status, status: [200]}]", r()).await);
    assert!(!hits("matchers-condition: and\n    matchers: [{type: word, words: [Hello]}, {type: status, status: [500]}]", r()).await);
    assert!(hits("matchers-condition: or\n    matchers: [{type: word, words: [nope]}, {type: status, status: [200]}]", r()).await);
    // Only internal matchers: it holds, but there is nothing to report.
    assert!(
        !hits(
            "matchers: [{type: word, words: [Hello], internal: true}]",
            r()
        )
        .await
    );
}

/// A match that needs `compare_versions` to hold says so; one that something
/// else in the response carries does not.
#[tokio::test]
async fn matches_that_only_compare_versions_say_so() {
    let version_only = |matchers: &'static str| async move {
        let t = template(&format!(
            "id: x\ninfo: {{name: X, author: a, severity: high}}\nhttp:\n  - path: ['{{{{BaseURL}}}}/readme.txt']\n    {matchers}\n"
        ));
        let f = Fake::new(|_| Ok(resp(200, &[], "Stable tag: 1.2.3")));
        let r = run_on(&t, &f).await;
        assert_eq!(r.matches.len(), 1, "{matchers}");
        r.matches[0].version_only
    };
    for (matchers, expected) in [
        (
            r#"matchers: [{type: dsl, dsl: ['compare_versions("1.2.3", "< 2")', 'contains(body, "Stable")'], condition: and}]"#,
            true,
        ),
        (
            r#"matchers: [{type: dsl, dsl: ['contains(body, "Stable") && compare_versions("1.2.3", "< 2")']}]"#,
            true,
        ),
        (
            r#"matchers-condition: and
    matchers: [{type: dsl, dsl: ['compare_versions("1.2.3", "< 2")']}, {type: word, words: [Stable]}]"#,
            true,
        ),
        (
            r#"matchers: [{type: dsl, dsl: ['compare_versions("1.2.3", "< 2")', 'contains(body, "nothing")'], condition: or}]"#,
            true,
        ),
        (
            r#"matchers: [{type: dsl, dsl: ['compare_versions("1.2.3", "< 2")', 'contains(body, "Stable")'], condition: or}]"#,
            false,
        ),
        (
            r#"matchers: [{type: dsl, dsl: ['compare_versions("1.2.3", "< 2")']}, {type: word, words: [Stable]}]"#,
            false,
        ),
        (r#"matchers: [{type: word, words: [Stable]}]"#, false),
    ] {
        assert_eq!(version_only(matchers).await, expected, "{matchers}");
    }
}

#[tokio::test]
async fn matches_carry_names_evidence_and_extracted_values() {
    let t = template(&block(
        "path: ['{{BaseURL}}/']\n    matchers:\n      - {type: word, name: panel, words: ['Admin Panel']}\n      - {type: word, name: other, words: [nope]}\n    extractors:\n      - {type: regex, group: 1, regex: ['version ([0-9.]+)']}",
    ));
    let f = Fake::new(|_| Ok(resp(200, &[], "<h1>Admin Panel</h1> version 4.2")));
    let r = run_on(&t, &f).await;
    assert_eq!(r.matches.len(), 1);
    let m = &r.matches[0];
    assert_eq!(m.matcher_names, ["panel"]);
    assert_eq!(m.extracted, ["4.2"]);
    let ev = m.evidence.as_ref().unwrap();
    assert_eq!(
        (ev.part.as_str(), ev.text.as_str()),
        ("body", "Admin Panel")
    );
    assert_eq!(m.flow_id, Some(7));
    assert_eq!(m.request.url, "http://app.test:8080/base/");
    assert_eq!(m.status, 200);
}

// ---- extractors ---------------------------------------------------------------

#[tokio::test]
async fn extractors_of_each_kind() {
    let t = template(&block(
        r#"path: ['{{BaseURL}}/']
    extractors:
      - {type: regex, regex: ['tok-[a-z]+']}
      - {type: kval, kval: [x_powered_by, sid]}
      - {type: json, json: ['.user.name', '.items[] | .id']}
      - {type: dsl, dsl: ['to_upper(x_powered_by)', 'status_code * 2']}"#,
    ));
    let f = Fake::new(|_| {
        Ok(resp(
            200,
            &[
                ("X-Powered-By", "php"),
                ("Set-Cookie", "sid=s3cr3t; Path=/"),
            ],
            r#"{"user":{"name":"tok-abc"},"items":[{"id":1},{"id":2}]}"#,
        ))
    });
    let r = run_on(&t, &f).await;
    // No matchers: a template with extracted values matches.
    assert_eq!(r.matches.len(), 1);
    // Each value once, in extractor order.
    assert_eq!(
        r.matches[0].extracted,
        ["tok-abc", "php", "s3cr3t", "1", "2", "PHP", "400"]
    );
}

#[tokio::test]
async fn internal_extractors_feed_later_requests_and_are_not_reported() {
    let t = template(
        r#"
id: chain
info: {name: chain, severity: high}
http:
  - raw:
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}

        user=a
      - |
        GET /admin?key={{session}} HTTP/1.1
        Host: {{Hostname}}
    extractors:
      - type: regex
        name: session
        internal: true
        group: 1
        regex: ['"key":"([a-z0-9]+)"']
    matchers:
      - type: dsl
        dsl:
          - 'status_code_1 == 200 && contains(body_1, "{{session}}")'
          - 'contains(body_2, "Welcome")'
        condition: and
"#,
    );
    let f = Fake::new(|r| {
        Ok(match path_of(r).as_str() {
            "/login" => resp(200, &[], r#"{"key":"k123"}"#),
            "/admin?key=k123" => resp(200, &[], "Welcome admin"),
            _ => resp(404, &[], "no"),
        })
    });
    let r = run_on(&t, &f).await;
    assert_eq!(f.texts().len(), 2);
    assert!(f.texts()[1].starts_with("GET /admin?key=k123 HTTP/1.1\r\n"));
    assert_eq!(r.matches.len(), 1, "{r:?}");
    assert!(r.matches[0].extracted.is_empty());
    assert_eq!(
        r.matches[0].request.url,
        "http://app.test:8080/admin?key=k123"
    );
    // Without the extracted value the second request is not sent.
    let f = Fake::new(|r| {
        Ok(if path_of(r) == "/login" {
            resp(200, &[], "{}")
        } else {
            resp(200, &[], "Welcome")
        })
    });
    let r = run_on(&t, &f).await;
    assert_eq!((f.sent().len(), r.unbuilt, r.matches.len()), (1, 1, 0));
}

#[tokio::test]
async fn named_extractors_carry_over_to_the_next_block() {
    let t = template(
        r#"
id: two-blocks
info: {name: x, severity: info}
http:
  - path: ['{{BaseURL}}/version']
    extractors:
      - {type: regex, name: ver, internal: true, group: 1, regex: ['v=([0-9]+)']}
  - path: ['{{BaseURL}}/release/{{ver}}']
    matchers: [{type: word, words: [vulnerable]}]
"#,
    );
    let f = Fake::new(|r| {
        Ok(match path_of(r).as_str() {
            "/base/version" => resp(200, &[], "v=7"),
            "/base/release/7" => resp(200, &[], "vulnerable"),
            _ => resp(404, &[], ""),
        })
    });
    let r = run_on(&t, &f).await;
    assert_eq!(r.matches.len(), 1);
    assert_eq!(r.matches[0].block, 1);
}

// ---- payloads -----------------------------------------------------------------

async fn payload_paths(attack: &str) -> Vec<String> {
    let t = template(&block(&format!(
        "path: ['{{{{BaseURL}}}}/?u={{{{user}}}}&p={{{{pass}}}}']\n    attack: {attack}\n    payloads:\n      user: [a, b]\n      pass: ['1', '2', '3']\n    matchers: [{{type: status, status: [500]}}]"
    )));
    let f = Fake::new(|_| Ok(resp(200, &[], "")));
    run_on(&t, &f).await;
    f.sent().iter().map(path_of).collect()
}

#[tokio::test]
async fn payload_attacks() {
    assert_eq!(
        payload_paths("clusterbomb").await,
        // Payload names are taken in sorted order (pass, then user).
        [
            "/base/?u=a&p=1",
            "/base/?u=b&p=1",
            "/base/?u=a&p=2",
            "/base/?u=b&p=2",
            "/base/?u=a&p=3",
            "/base/?u=b&p=3"
        ]
    );
    assert_eq!(
        payload_paths("pitchfork").await,
        ["/base/?u=a&p=1", "/base/?u=b&p=2"]
    );
    // Battering ram with several payloads walks them together, like pitchfork.
    assert_eq!(
        payload_paths("batteringram").await,
        ["/base/?u=a&p=1", "/base/?u=b&p=2"]
    );
    let t = template(&block(
        "path: ['{{BaseURL}}/{{x}}/{{x}}']\n    payloads:\n      x: [a, b]\n    matchers: [{type: status, status: [500]}]",
    ));
    assert_eq!(t.requests, 2);
    let f = Fake::new(|_| Ok(resp(200, &[], "")));
    run_on(&t, &f).await;
    assert_eq!(
        f.sent().iter().map(path_of).collect::<Vec<_>>(),
        ["/base/a/a", "/base/b/b"]
    );
}

#[tokio::test]
async fn payload_values_are_reported_and_stop_at_first_match_stops() {
    let t = template(&block(
        "path: ['{{BaseURL}}/?p={{pass}}']\n    payloads:\n      pass: [x, secret, y, secret2]\n    stop-at-first-match: true\n    matchers: [{type: word, words: [welcome]}]",
    ));
    let f = Fake::new(|r| {
        Ok(resp(
            200,
            &[],
            if path_of(r).contains("secret") {
                "welcome"
            } else {
                "no"
            },
        ))
    });
    let r = run_on(&t, &f).await;
    assert_eq!(f.sent().len(), 2);
    assert_eq!(r.matches.len(), 1);
    assert_eq!(
        r.matches[0].payloads,
        [("pass".to_string(), "secret".to_string())]
    );
}

// ---- requests -----------------------------------------------------------------

#[tokio::test]
async fn path_requests_have_headers_body_and_content_length() {
    let t = template(&block(
        "method: post\n    path: ['{{RootURL}}/api?q=1', '{{BaseURL}}/x']\n    headers:\n      Content-Type: application/json\n      User-Agent: custom\n    body: '{\"host\":\"{{Host}}\"}'\n    matchers: [{type: status, status: [500]}]",
    ));
    assert_eq!(t.methods, ["POST"]);
    let f = Fake::new(|_| Ok(resp(200, &[], "")));
    let r = run_on(&t, &f).await;
    assert_eq!(r.sent, 2);
    let texts = f.texts();
    let body = r#"{"host":"app.test"}"#;
    assert_eq!(
        texts[0],
        format!(
            "POST /api?q=1 HTTP/1.1\r\nHost: app.test:8080\r\nAccept: */*\r\nConnection: close\r\nContent-Type: application/json\r\nUser-Agent: custom\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    );
    assert!(texts[1].starts_with("POST /base/x HTTP/1.1\r\n"));
    assert_eq!(
        f.sent()[0].target,
        Target::parse("http://app.test:8080").unwrap()
    );
}

#[tokio::test]
async fn raw_requests_are_normalised_unless_unsafe() {
    let raw = "raw:\n      - |\n        POST /a HTTP/1.1\n        Host: {{Hostname}}\n        Content-Length: 999\n\n        x=1\n\n    matchers: [{type: status, status: [500]}]";
    let t = template(&block(raw));
    let f = Fake::new(|_| Ok(resp(200, &[], "")));
    run_on(&t, &f).await;
    assert_eq!(
        f.texts()[0],
        "POST /a HTTP/1.1\r\nHost: app.test:8080\r\nContent-Length: 3\r\n\r\nx=1"
    );
    let t = template(&block(&raw.replace("raw:", "unsafe: true\n    raw:")));
    let f = Fake::new(|_| Ok(resp(200, &[], "")));
    run_on(&t, &f).await;
    assert_eq!(
        f.texts()[0],
        "POST /a HTTP/1.1\r\nHost: app.test:8080\r\nContent-Length: 999\r\n\r\nx=1\n"
    );
    // An absolute-form target picks the origin; a missing Host is added.
    let t = template(&block(
        "raw:\n      - |\n        GET https://other.test/p?q HTTP/1.1\n\n    matchers: [{type: status, status: [500]}]",
    ));
    let f = Fake::new(|_| Ok(resp(200, &[], "")));
    run_on(&t, &f).await;
    assert_eq!(
        f.texts()[0],
        "GET /p?q HTTP/1.1\r\nHost: other.test\r\n\r\n"
    );
    assert_eq!(f.sent()[0].target.host, "other.test");
    assert_eq!(f.sent()[0].target.port, 443);
}

#[tokio::test]
async fn variables_builtins_and_randstr() {
    let t = template(
        r#"
id: vars
info: {name: x, severity: info}
variables:
  path: "{{to_lower('ABC')}}-{{zmarker}}"
  zmarker: "{{randstr}}"
http:
  - path: ['{{BaseURL}}/{{path}}?h={{Hostname}}&p={{Port}}&s={{Scheme}}&r={{base64(zmarker)}}']
    matchers:
      - type: word
        words: ['{{zmarker}}']
"#,
    );
    let f = Fake::new(|r| Ok(resp(200, &[], &path_of(r))));
    let r = run_on(&t, &f).await;
    let p = path_of(&f.sent()[0]);
    let marker = p
        .split("abc-")
        .nth(1)
        .unwrap()
        .split('?')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(marker.len(), 27);
    assert!(p.starts_with(&format!(
        "/base/abc-{marker}?h=app.test:8080&p=8080&s=http&r="
    )));
    assert_eq!(r.matches.len(), 1, "the matcher sees the same randstr");
}

// ---- redirects and cookies ------------------------------------------------------

fn redirecting(r: &Request) -> Result<Response, SendError> {
    let host = r.target.host.clone();
    Ok(match (host.as_str(), path_of(r).as_str()) {
        ("app.test", "/base/start") => resp(302, &[("Location", "/next")], ""),
        ("app.test", "/next") => resp(301, &[("Location", "http://evil.test/steal")], ""),
        ("evil.test", _) => return Err(SendError::Refused("out of scope".into())),
        _ => resp(200, &[], "landed"),
    })
}

#[tokio::test]
async fn redirects_are_followed_only_when_asked_and_refusals_end_the_chain() {
    let no = template(&block(
        "path: ['{{BaseURL}}/start']\n    matchers: [{type: status, status: [302]}]",
    ));
    let f = Fake::new(redirecting);
    let r = run_on(&no, &f).await;
    assert_eq!((f.sent().len(), r.matches.len()), (1, 1));

    let yes = template(&block(
        "path: ['{{BaseURL}}/start']\n    redirects: true\n    matchers: [{type: status, status: [301]}]",
    ));
    let f = Fake::new(redirecting);
    let r = run_on(&yes, &f).await;
    // The off-scope hop was asked for, refused by the transport, and the
    // chain ended there: the 301 is what the matchers see.
    let hosts: Vec<String> = f.sent().iter().map(|r| r.target.host.clone()).collect();
    assert_eq!(hosts, ["app.test", "app.test", "evil.test"]);
    assert_eq!((r.sent, r.refused, r.matches.len()), (2, 1, 1));

    // host-redirects: other hosts are not even asked for.
    let host_only = template(&block(
        "path: ['{{BaseURL}}/start']\n    host-redirects: true\n    matchers: [{type: status, status: [301]}]",
    ));
    let f = Fake::new(redirecting);
    let r = run_on(&host_only, &f).await;
    assert_eq!((f.sent().len(), r.refused, r.matches.len()), (2, 0, 1));

    let capped = template(&block(
        "path: ['{{BaseURL}}/start']\n    redirects: true\n    max-redirects: 1\n    matchers: [{type: status, status: [301]}]",
    ));
    let f = Fake::new(redirecting);
    run_on(&capped, &f).await;
    assert_eq!(f.sent().len(), 2);
}

#[tokio::test]
async fn cookies_are_reused_unless_disabled() {
    let two =
        "path: ['{{BaseURL}}/a', '{{BaseURL}}/b']\n    matchers: [{type: status, status: [500]}]";
    let f = Fake::new(|r| {
        Ok(resp(
            200,
            &[("Set-Cookie", &format!("s{}=1; Path=/", path_of(r).len()))],
            "",
        ))
    });
    run_on(&template(&block(two)), &f).await;
    let texts = f.texts();
    assert!(!texts[0].contains("Cookie:"));
    assert!(texts[1].contains("\r\nCookie: s7=1\r\n"), "{}", texts[1]);
    let f = Fake::new(|_| Ok(resp(200, &[("Set-Cookie", "s=1")], "")));
    run_on(
        &template(&block(&format!("disable-cookie: true\n    {two}"))),
        &f,
    )
    .await;
    assert!(!f.texts()[1].contains("Cookie:"));
}

#[tokio::test]
async fn a_stopped_transport_ends_the_run() {
    let t = template(&block(
        "path: ['{{BaseURL}}/a', '{{BaseURL}}/b', '{{BaseURL}}/c']\n    matchers: [{type: status, status: [200]}]",
    ));
    let f = Fake::new(|r| {
        if path_of(r) == "/base/b" {
            Err(SendError::Stopped)
        } else {
            Ok(resp(200, &[], ""))
        }
    });
    let r = run_on(&t, &f).await;
    assert!(r.stopped);
    assert_eq!((f.sent().len(), r.sent, r.matches.len()), (2, 1, 1));
    let f = Fake::new(|_| Err(SendError::Failed("timeout".into())));
    let r = run_on(&t, &f).await;
    assert_eq!((r.sent, r.failed, r.stopped), (0, 3, false));
}

#[tokio::test]
async fn regexes_with_placeholders_are_filled_at_run_time() {
    let t = template(&block(
        "path: ['{{BaseURL}}/{{randstr}}']\n    matchers: [{type: regex, regex: ['echo:{{randstr}}[0-9]+']}]",
    ));
    let f = Fake::new(|r| Ok(resp(200, &[], &format!("echo:{}42", &path_of(r)[6..]))));
    assert_eq!(run_on(&t, &f).await.matches.len(), 1);
    let f = Fake::new(|_| Ok(resp(200, &[], "echo:other42")));
    assert_eq!(run_on(&t, &f).await.matches.len(), 0);
}

// ---- real templates -------------------------------------------------------------

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nuclei-templates")
}

/// Real templates from nuclei-templates (see `tests/fixtures/nuclei-templates/SOURCE.md`):
/// each one runs (`None`) or is skipped for the reason given.
const REAL: &[(&str, Option<&str>)] = &[
    ("http/exposures/configs/git-config.yaml", None),
    ("http/cves/2026/CVE-2026-62850.yaml", None),
    ("http/default-logins/goip-default-login.yaml", None),
    (
        "http/vulnerabilities/weaver/weaver-login-sessionkey.yaml",
        None,
    ),
    ("http/vulnerabilities/weaver/weaver-ebridge-lfi.yaml", None),
    (
        "http/exposures/configs/sonicwall-sslvpn-config-exposure.yaml",
        Some("json extractor query (beyond .a.b[0][] paths)"),
    ),
    ("http/takeovers/hubspot-takeover.yaml", None),
    ("http/technologies/kong-detect.yaml", None),
    (
        "http/technologies/citrix-xenmobile-version.yaml",
        Some("flow"),
    ),
    (
        "dns/aaaa-fingerprint.yaml",
        Some("protocol dns (only http is supported)"),
    ),
    (
        "headless/cookie-consent-detection.yaml",
        Some("headless (browser) templates"),
    ),
    ("code/cves/2014/CVE-2014-0160.yaml", Some("code templates")),
    (
        "http/cves/2021/CVE-2021-26295.yaml",
        Some("interactsh (out-of-band, OAST)"),
    ),
    ("workflows/74cms-workflow.yaml", Some("workflows")),
    (
        "http/technologies/honeypot-detect.yaml",
        Some("DSL function `md5` (needs a hash or cipher crate that is not approved)"),
    ),
    (
        "network/detection/activemq-openwire-transport-detect.yaml",
        Some("protocol network (only http is supported)"),
    ),
    (
        "file/keys/adafruit-key.yaml",
        Some("protocol file (only http is supported)"),
    ),
    (
        "javascript/detection/ajp-protocol-detect.yaml",
        Some("javascript templates"),
    ),
    (
        "http/credential-stuffing/cloud/github-login-check.yaml",
        Some("flow"),
    ),
    (
        "http/cves/2011/CVE-2011-4640.yaml",
        Some("template inputs without a value: password, username"),
    ),
];

#[test]
fn real_templates() {
    let l = load(&[fixtures()]).unwrap();
    assert!(l.errors.is_empty(), "{:?}", l.errors);
    assert_eq!(l.files, REAL.len());
    for (file, want) in REAL {
        let path = fixtures().join(file);
        let loaded = l.templates.iter().find(|t| t.file == path);
        let skipped = l.skipped.iter().find(|s| s.file == path);
        match want {
            None => assert!(loaded.is_some(), "{file} should load, skipped: {skipped:?}"),
            Some(reason) => assert_eq!(skipped.map(|s| s.reason.as_str()), Some(*reason), "{file}"),
        }
    }
    let by_id = |id: &str| l.templates.iter().find(|t| t.id == id).unwrap();
    let git = by_id("git-config");
    assert_eq!(git.severity, Severity::Medium);
    assert_eq!(git.classification.cwe_ids, [200]);
    assert_eq!(git.classification.cvss_score, Some(5.3));
    assert_eq!(
        by_id("CVE-2026-62850").classification.cve_ids,
        ["CVE-2026-62850"]
    );
    assert_eq!(by_id("CVE-2026-62850").requests, 2);
    assert_eq!(by_id("goip-default-login").requests, 12);
    // Intrusive templates load, and the default filter leaves them out.
    assert!(!Filter::default().keep(by_id("weaver-ebridge-lfi")));
    assert!(Filter::default().keep(git));
}

#[tokio::test]
async fn real_git_config_matches_a_planted_file_only() {
    let l = load(&[fixtures().join("http/exposures/configs/git-config.yaml")]).unwrap();
    let t = &l.templates[0];
    let planted = Fake::new(|r| {
        Ok(if path_of(r) == "/base/.git/config" {
            resp(
                200,
                &[],
                "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://user:pw@git.test/x.git\n",
            )
        } else {
            resp(404, &[], "")
        })
    });
    let r = run_on(t, &planted).await;
    assert_eq!(r.matches.len(), 1);
    assert_eq!(r.matches[0].extracted, ["user:pw"]);
    let html = Fake::new(|_| Ok(resp(200, &[], "<html><body>[core]</body></html>")));
    assert!(run_on(t, &html).await.matches.is_empty());
}

/// Loads a whole template library and prints what loaded:
/// `OXYTALON_TEMPLATES_DIR=... cargo test -p oxytalon-checks --release library -- --ignored --nocapture`.
#[test]
#[ignore]
fn library() {
    let Ok(dir) = std::env::var("OXYTALON_TEMPLATES_DIR") else {
        return;
    };
    let t0 = std::time::Instant::now();
    let l = load(&[PathBuf::from(dir)]).unwrap();
    println!(
        "{} files, {} loaded, {} skipped, {} errors in {:?}",
        l.files,
        l.templates.len(),
        l.skipped.len(),
        l.errors.len(),
        t0.elapsed()
    );
    for (r, n) in l.reasons().iter().take(40) {
        println!("{n:6} {r}");
    }
    for e in l.errors.iter().take(40) {
        println!("error {}:{:?} {}", e.file.display(), e.line, e.message);
    }
}
