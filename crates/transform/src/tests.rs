use std::collections::BTreeMap;

use super::*;

const NOW_MS: i64 = 1_797_051_600_000; // 2026-12-12 05:00:00 UTC

/// Test schemas for the protobuf tags.
struct Proto(oxytalon_grpc::Schemas);

impl MessageEncoder for Proto {
    fn encode(&self, type_name: &str, json: &[u8]) -> Result<Vec<u8>, String> {
        let value: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| format!("not JSON: {e}"))?;
        self.0.encode(type_name, &value).map_err(|e| e.message)
    }
}

fn proto() -> Messages {
    let schemas = oxytalon_grpc::Schemas::compile(&[oxytalon_grpc::ProtoFile {
        name: "hello.proto".into(),
        source:
            "syntax = \"proto3\";\npackage pkg;\nmessage Hello { string name = 1; int64 id = 2; }\n"
                .into(),
    }])
    .expect("schema");
    Messages(std::sync::Arc::new(Proto(schemas)))
}

/// One workflow, `app-encode`, that turns its payload around.
struct AppEncode;

impl WorkflowRunner for AppEncode {
    fn run(&self, name: &str, input: &[u8]) -> Result<Vec<u8>, String> {
        match name {
            "app-encode" => Ok(input.iter().rev().copied().collect()),
            _ => Err(format!("no workflow {name:?}")),
        }
    }
}

fn opts() -> Options {
    Options {
        vars: BTreeMap::from([("id".to_string(), b"42".to_vec())]),
        now_ms: Some(NOW_MS),
        seed: Some(7),
        limits: Limits::default(),
        messages: Some(proto()),
        workflows: Some(Workflows(std::sync::Arc::new(AppEncode))),
    }
}

fn x(input: &str) -> String {
    let e = expand(input.as_bytes(), &opts()).unwrap_or_else(|e| panic!("{input}: {e}"));
    String::from_utf8(e.bytes).expect("utf-8")
}

fn err(input: &str) -> TagError {
    expand(input.as_bytes(), &opts()).expect_err(input)
}

#[test]
fn every_documented_example_gives_its_output() {
    for tag in TAGS {
        let got = x(tag.example);
        let random = tag.category == Category::Generate
            && !matches!(tag.name, "timestamp" | "timestamp_ms" | "date" | "range")
            || tag.name == "random_case";
        if random {
            assert_eq!(got.len(), tag.example_output.len(), "{}: {got}", tag.name);
        } else {
            assert_eq!(got, tag.example_output, "{}", tag.name);
        }
        assert!(
            tag.example.contains(&format!("<@{}", tag.name)),
            "{} example uses it",
            tag.name
        );
    }
}

#[test]
fn tag_names_are_unique_and_lower_case() {
    let mut seen = std::collections::BTreeSet::new();
    for t in TAGS {
        assert!(seen.insert(t.name), "{} twice", t.name);
        assert_eq!(t.name, t.name.to_ascii_lowercase());
        assert!(info(t.name).is_some());
    }
}

#[test]
fn layers_nest_inside_out() {
    assert_eq!(
        x("<@urlencode><@base64><@hex>ab</@hex></@base64></@urlencode>"),
        "NjE2Mg%3D%3D"
    );
    // And come back off in reverse.
    assert_eq!(
        x("<@d_hex><@d_base64><@d_url>NjE2Mg%3D%3D</@d_url></@d_base64></@d_hex>"),
        "ab"
    );
    assert_eq!(
        x("<@html_entities><@urlencode><script></@urlencode></@html_entities>"),
        "%3Cscript%3E"
    );
}

#[test]
fn text_around_tags_is_kept_exactly() {
    assert_eq!(x("a<@base64>b</@base64>c"), "aYg==c");
    assert_eq!(x("no tags <here> @ < @ <@ x"), "no tags <here> @ < @ <@ x");
    assert_eq!(x("1 <@ 2 </@ 3 <@x"), "1 <@ 2 </@ 3 <@x");
    assert_eq!(
        x("<@raw><@nonsense>x</@nonsense></@raw>"),
        "<@nonsense>x</@nonsense>"
    );
}

#[test]
fn binary_content_survives() {
    let input = b"<@d_hex>00ff1f8b</@d_hex>";
    let out = expand(input, &opts()).expect("expand");
    assert_eq!(out.bytes, vec![0, 0xff, 0x1f, 0x8b]);
    let round = expand(b"<@hex><@d_base64>AP8fiw==</@d_base64></@hex>", &opts()).expect("expand");
    assert_eq!(round.bytes, b"00ff1f8b");
    let mut raw = b"<@base64>".to_vec();
    raw.extend_from_slice(&[0, 0xc3, 0x28, 0xff]);
    raw.extend_from_slice(b"</@base64>");
    assert_eq!(expand(&raw, &opts()).expect("expand").bytes, b"AMMo/w==");
}

#[test]
fn arguments_bare_and_quoted() {
    assert_eq!(x("<@replace(a, 'b,c')>aa</@replace>"), "b,cb,c");
    assert_eq!(x(r#"<@replace("'", "\"")>it's</@replace>"#), "it\"s");
    assert_eq!(x(r"<@replace('\'', '\\')>it's</@replace>"), r"it\s");
    assert_eq!(
        x(r"<@regex_replace('\s+', '/**/')>a  b</@regex_replace>"),
        "a/**/b"
    );
    assert_eq!(x("<@substring(-2)>abcd</@substring>"), "cd");
    assert_eq!(x("<@substring(1)>héllo</@substring>"), "éllo");
    assert_eq!(x("<@sql_char(oracle)>ab</@sql_char>"), "CHR(97)||CHR(98)");
    assert_eq!(x("<@sql_char>ab</@sql_char>"), "CHAR(97,98)");
}

#[test]
fn variables_flow_in_document_order() {
    assert_eq!(
        x("<@let(t)>tok</@let>a=<@get(t)/>&b=<@base64><@get(t)/></@base64>"),
        "a=tok&b=dG9r"
    );
    assert_eq!(
        x("<@set(v)><@uppercase>x</@uppercase></@set>-<@get(v)/>"),
        "X-X"
    );
    assert_eq!(x("<@get(id)/>"), "42");
    let e = err("<@get(nope)/>");
    assert!(e.message.contains("not set"), "{e}");
    let out = expand(b"<@let(a)>1</@let>", &opts()).expect("expand");
    assert_eq!(out.vars.get("a").map(Vec::as_slice), Some(&b"1"[..]));
}

#[test]
fn generated_values_follow_the_seed_and_the_clock() {
    let a = x("<@random_alnum(16)/> <@uuid/>");
    assert_eq!(
        a,
        x("<@random_alnum(16)/> <@uuid/>"),
        "same seed, same output"
    );
    let uuid = a.split(' ').nth(1).expect("uuid");
    assert_eq!(uuid.len(), 36);
    assert_eq!(&uuid[14..15], "4");
    assert!(
        x("<@random_hex(32)/>")
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    );
    assert!(x("<@random_num(32)/>").bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(x("<@date/>"), "2026-12-12T05:00:00Z");
    assert_eq!(x("<@date('%s %% %H')/>"), "1797051600 % 05");
    assert_eq!(x("<@range(3,1,'|')/>"), "3|2|1");
    // Without a seed, two runs differ.
    let free = Options::default();
    let r1 = expand(b"<@random_alnum(24)/>", &free)
        .expect("expand")
        .bytes;
    std::thread::sleep(std::time::Duration::from_millis(2));
    let r2 = expand(b"<@random_alnum(24)/>", &free)
        .expect("expand")
        .bytes;
    assert_ne!(r1, r2);
}

#[test]
fn mistakes_are_errors_with_positions() {
    let e = err("ab<@base46>x</@base46>");
    assert_eq!(e.position, Some(2));
    assert!(e.message.contains("not a tag"), "{e}");
    assert!(err("<@md5>x</@md5>").message.contains("not approved"));
    let e = err("x<@base64>y");
    assert_eq!(e.position, Some(1));
    assert!(e.message.contains("not closed"), "{e}");
    let e = err("<@base64>y</@hex>");
    assert!(e.message.contains("was expected"), "{e}");
    assert!(err("y</@hex>").message.contains("closes no open tag"));
    assert!(err("<@base64/>").message.contains("needs content"));
    assert!(err("<@uuid>x</@uuid>").message.contains("takes no content"));
    assert!(
        err("<@repeat>x</@repeat>")
            .message
            .contains("takes (count)")
    );
    assert!(
        err("<@base64(1)>x</@base64>")
            .message
            .contains("no arguments")
    );
    assert!(
        err("<@repeat(x)>x</@repeat>")
            .message
            .contains("whole number")
    );
    assert!(err("<@repeat(1>x</@repeat>").message.contains("not closed"));
    assert!(err("<@d_base64>!!!</@d_base64>").tag.as_deref() == Some("d_base64"));
    assert!(err("<@raw>x").message.contains("</@raw>"));
    let e = err("<@sql_char(db2)>a</@sql_char>");
    assert!(e.message.contains("dialect"), "{e}");
}

#[test]
fn protobuf_tags_encode_json_with_the_schemas_given() {
    // Payloads and other tags go inside the JSON.
    assert_eq!(
        x(
            "<@hex><@protobuf(pkg.Hello)>{\"name\":\"<@d_base64>YWI=</@d_base64>\",\"id\":\"<@get(id)/>\"}</@protobuf></@hex>"
        ),
        "0a026162102a"
    );
    assert_eq!(
        x("<@hex><@grpc(.pkg.Hello)>{}</@grpc></@hex>"),
        "0000000000"
    );
    let e = err("<@grpc(pkg.Nope)>{}</@grpc>");
    assert_eq!(e.tag.as_deref(), Some("grpc"));
    assert!(e.message.contains("pkg.Nope"), "{e}");
    let e = err("<@protobuf(pkg.Hello)>{\"name\":</@protobuf>");
    assert!(e.message.contains("not JSON"), "{e}");
    let e = err("<@grpc('')>{}</@grpc>");
    assert!(e.message.contains("message type"), "{e}");
    // Without schemas the tag says where they come from.
    let bare = Options {
        messages: None,
        ..opts()
    };
    let e = expand(b"<@grpc(pkg.Hello)>{}</@grpc>", &bare).expect_err("no schemas");
    assert!(e.message.contains("grpc schema add"), "{e}");
    // Checking needs no schemas.
    assert_eq!(
        check(b"<@grpc(pkg.Hello)>{}</@grpc>", &Limits::default()),
        Ok(1)
    );
}

#[test]
fn limits_hold() {
    let small = Options {
        limits: Limits {
            max_output: 1000,
            max_depth: 3,
            max_tags: 5,
        },
        ..opts()
    };
    assert!(expand(b"<@repeat(2000)>a</@repeat>", &small).is_err());
    assert!(
        expand(
            b"<@repeat(10)><@repeat(10)><@repeat(11)>a</@repeat></@repeat></@repeat>",
            &small
        )
        .is_err()
    );
    assert!(
        expand(
            b"<@trim><@trim><@trim><@trim>a</@trim></@trim></@trim></@trim>",
            &small
        )
        .expect_err("depth")
        .message
        .contains("deeper")
    );
    let many = "<@trim>a</@trim>".repeat(6);
    assert!(
        expand(many.as_bytes(), &small)
            .expect_err("count")
            .message
            .contains("more than 5")
    );
    assert!(expand(b"<@random_num(99999999)/>", &opts()).is_err());
    assert!(expand(b"<@range(1,1000000)/>", &opts()).is_err());
    assert!(
        expand(
            b"<@regex_replace('a{1000}{1000}', x)>a</@regex_replace>",
            &opts()
        )
        .is_err()
    );
}

#[test]
fn check_counts_tags_without_running_them() {
    assert_eq!(
        check(b"<@base64><@get(never)/></@base64>", &Limits::default()),
        Ok(2)
    );
    assert!(check(b"<@nope/>", &Limits::default()).is_err());
    assert!(has_tags(b"a<@b"));
    assert!(!has_tags(b"a<b@"));
}

#[test]
fn requests_get_their_content_length_fixed() {
    let raw = b"POST /login HTTP/1.1\r\nHost: <@lowercase>EXAMPLE.test</@lowercase>\r\nContent-Length: 31\r\n\r\nuser=<@base64>admin</@base64>&x=1";
    let out = expand_request(raw, &opts(), true).expect("expand");
    let s = String::from_utf8(out.bytes).expect("utf-8");
    assert_eq!(
        s,
        "POST /login HTTP/1.1\r\nHost: example.test\r\nContent-Length: 17\r\n\r\nuser=YWRtaW4=&x=1"
    );
    assert!(
        out.notes.iter().any(|n| n.contains("set to 17")),
        "{:?}",
        out.notes
    );
    // Left alone when asked, or when the body is chunked.
    let kept = expand_request(raw, &opts(), false).expect("expand");
    assert!(String::from_utf8_lossy(&kept.bytes).contains("Content-Length: 31"));
    let chunked = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n<@base64>a</@base64>";
    let c = expand_request(chunked, &opts(), true).expect("expand");
    assert!(String::from_utf8_lossy(&c.bytes).contains("Content-Length: 3\r\n"));
    // Variables set in the head reach the body; errors in the body point into the request.
    let v = expand_request(
        b"GET /?t=<@set(t)>x</@set> HTTP/1.1\n\n<@get(t)/>",
        &opts(),
        true,
    )
    .expect("expand");
    assert!(v.bytes.ends_with(b"\n\nx"));
    let e = expand_request(b"GET / HTTP/1.1\r\n\r\n<@nope/>", &opts(), true).expect_err("bad");
    assert_eq!(e.position, Some(18));
    // HTTP/2 rendered heads too.
    let h2 = b":method: POST\r\n:path: /\r\ncontent-length: 1\r\n\r\n<@repeat(3)>a</@repeat>";
    let h = expand_request(h2, &opts(), true).expect("expand");
    assert!(String::from_utf8_lossy(&h.bytes).contains("content-length: 3\r\n\r\naaa"));
}

#[test]
fn wrap_builds_tags_that_parse() {
    assert_eq!(wrap("base64", &[], b"x"), b"<@base64>x</@base64>");
    assert_eq!(
        wrap("replace", &["a b", "it's"], b"x"),
        b"<@replace('a b','it\\'s')>x</@replace>"
    );
    assert_eq!(wrap("uuid", &[], b""), b"<@uuid/>");
    assert_eq!(
        x(std::str::from_utf8(&wrap("replace", &["a b", "it's"], b"a b")).expect("utf-8")),
        "it's"
    );
}

fn chain(steps: &[&str]) -> Chain {
    let steps: Vec<String> = steps.iter().map(|s| s.to_string()).collect();
    Chain::parse(&steps).unwrap_or_else(|e| panic!("{steps:?}: {e}"))
}

#[test]
fn chains_run_in_order_and_wrap_expands_to_the_same() {
    let decode = chain(&["d_url", "d_base64", "workflow(app-encode)"]);
    assert_eq!(decode.to_string(), "d_url, d_base64, workflow(app-encode)");
    let e = decode.run(b"%%%", &opts()).expect_err("not base64");
    assert_eq!(e.tag.as_deref(), Some("d_base64"));
    assert_eq!(decode.run(b"%59%32Jh", &opts()).unwrap().bytes, b"abc");
    assert_eq!(decode.workflows().collect::<Vec<_>>(), ["app-encode"]);

    let back = chain(&["workflow(app-encode)", "base64", "hex(' ')"]);
    let tagged = back.wrap(b"abc").unwrap();
    assert_eq!(
        String::from_utf8_lossy(&tagged),
        "<@hex(' ')><@base64><@workflow(app-encode)>abc</@workflow></@base64></@hex>"
    );
    assert_eq!(
        expand(&tagged, &opts()).unwrap().bytes,
        back.run(b"abc", &opts()).unwrap().bytes
    );
    // Text that is itself tags must not run when it is expanded.
    assert!(back.wrap(b"a<@sha256>b</@sha256>").is_err());
    assert!(back.wrap(b"</@base64>").is_err());
}

#[test]
fn every_opposite_undoes_its_step() {
    for (step, encoded) in [
        ("d_base64", "aSA8Mz4mIQ=="),
        ("d_base64url", "aSA8Mz4mIQ"),
        ("d_url", "i%20%3C3%3E%26%21"),
        ("d_url_plus", "i+%3C3%3E%26%21"),
        ("d_hex", "69203c333e2621"),
        ("d_octal_escape", "\\151\\040"),
        ("d_html", "i &lt;3&gt;&amp;!"),
        ("d_binary", "01101001 00100000"),
        ("from_charcodes", "105,32"),
        ("hex2dec", "ff"),
        ("reverse", "abc"),
    ] {
        let c = chain(&[step]);
        let plain = c.run(encoded.as_bytes(), &opts()).unwrap().bytes;
        let again = c.inverse().unwrap().run(&plain, &opts()).unwrap().bytes;
        assert_eq!(String::from_utf8_lossy(&again), encoded, "{step}");
    }
    let gz = chain(&["gzip", "base64"]);
    let packed = gz.run(b"abc", &opts()).unwrap().bytes;
    let un = gz.inverse().unwrap();
    assert_eq!(un.to_string(), "d_base64, d_gzip");
    assert_eq!(un.run(&packed, &opts()).unwrap().bytes, b"abc");
    for step in ["auto_decode", "sha256", "workflow(app-encode)"] {
        assert!(chain(&[step]).inverse().is_err(), "{step}");
    }
}

#[test]
fn chain_steps_are_checked() {
    let bad = |s: &str| Chain::parse(&[s.to_string()]).expect_err(s).to_string();
    assert!(bad("d_base46").contains("is not a tag"));
    assert!(bad("d_base64><@x").contains("not a transform"));
    assert!(bad("").contains("not a transform"));
    assert!(bad("uuid").contains("does not transform"));
    assert!(bad("set(a)").contains("does not transform"));
    assert!(bad("raw").contains("does not transform"));
    assert!(bad("workflow").contains("takes (name)"));
    assert!(Chain::parse(&[]).is_err());
    assert!(Chain::parse(&vec!["reverse".into(); MAX_STEPS + 1]).is_err());
}

#[test]
fn the_catalogue_serialises() {
    let v = serde_json::to_value(TAGS).expect("json");
    assert_eq!(v[0]["name"], "base64");
    assert_eq!(v[0]["category"], "encode");
    assert_eq!(v[0]["form"], "wrap");
}

/// The tag table in docs/TRANSFORM.md. `OXYTALON_BLESS=1 cargo test -p
/// oxytalon-transform catalog` rewrites it.
fn catalog_table() -> String {
    let cell = |s: &str| s.replace('|', "\\|");
    let mut out = String::from(
        "<!-- tags:start -->\n<!-- Generated from the code: OXYTALON_BLESS=1 cargo test -p oxytalon-transform catalog -->\n",
    );
    for c in Category::ALL {
        out.push_str(&format!("\n### {}\n\n| Tag | Arguments | What it does | Example | Gives |\n|---|---|---|---|---|\n", c.name()));
        for t in TAGS.iter().filter(|t| t.category == c) {
            let args: Vec<String> = t
                .args
                .iter()
                .map(|a| {
                    if a.required {
                        a.name.to_string()
                    } else {
                        if a.default.is_empty() {
                            format!("[{}]", a.name)
                        } else {
                            format!("[{}] = `'{}'`", a.name, a.default)
                        }
                    }
                })
                .collect();
            out.push_str(&format!(
                "| `{}` | {} | {} | `{}` | `{}` |\n",
                t.name,
                cell(&args.join(", ")),
                cell(&t.summary.replace('&', "&amp;").replace('<', "&lt;")),
                cell(t.example),
                cell(t.example_output)
            ));
        }
    }
    out.push_str("<!-- tags:end -->");
    out
}

#[test]
fn catalog_doc_is_current() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/TRANSFORM.md");
    let doc = std::fs::read_to_string(&path).expect("docs/TRANSFORM.md");
    let start = doc.find("<!-- tags:start -->").expect("start marker");
    let end = doc.find("<!-- tags:end -->").expect("end marker") + "<!-- tags:end -->".len();
    let want = format!("{}{}{}", &doc[..start], catalog_table(), &doc[end..]);
    if std::env::var_os("OXYTALON_BLESS").is_some() {
        std::fs::write(&path, want).expect("write");
        return;
    }
    assert!(
        doc == want,
        "docs/TRANSFORM.md is out of date: run OXYTALON_BLESS=1 cargo test -p oxytalon-transform catalog"
    );
}
