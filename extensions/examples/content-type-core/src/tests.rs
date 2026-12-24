use super::*;

fn body(text: &str, opts: &Options) -> Converted {
    convert(text, opts).unwrap()
}

fn to(format: Format, text: &str) -> String {
    body(text, &Options::to(format)).text
}

const DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

const DOC: &str = r#"{"user":{"name":"A & B","tags":["x","y"],"id":12345678901234567890}}"#;

#[test]
fn json_becomes_every_other_format() {
    assert_eq!(
        to(Format::Xml, DOC),
        format!(
            "{DECL}<user><name>A &amp; B</name><tags>x</tags><tags>y</tags>\
             <id>12345678901234567890</id></user>"
        )
    );
    assert_eq!(
        to(Format::Form, DOC),
        "user%5Bname%5D=A+%26+B&user%5Btags%5D%5B%5D=x&user%5Btags%5D%5B%5D=y\
         &user%5Bid%5D=12345678901234567890"
    );
    let c = body(
        r#"{"a":"1","b":[{"c":null}]}"#,
        &Options::to(Format::Multipart),
    );
    assert_eq!(
        c.content_type,
        "multipart/form-data; boundary=----OxyTalonFormBoundary"
    );
    assert_eq!(
        c.text,
        "------OxyTalonFormBoundary\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n\
         ------OxyTalonFormBoundary\r\nContent-Disposition: form-data; name=\"b[0][c]\"\r\n\r\n\r\n\
         ------OxyTalonFormBoundary--\r\n"
    );
    assert_eq!(c.notes, ["null became an empty value."]);
}

#[test]
fn forms_and_multipart_read_back_what_was_written() {
    let doc = r#"{"q":"é +&=\"\r\n","user":{"tags":["x","y"],"list":[{"a":"1"},{"a":"2"}]}}"#;
    for f in [Format::Form, Format::Multipart] {
        assert_eq!(to(Format::Json, &to(f, doc)), doc, "{f:?}");
    }
    // Between each other too.
    let form = to(Format::Form, doc);
    assert_eq!(to(Format::Form, &to(Format::Multipart, &form)), form);
}

#[test]
fn xml_reads_back_what_was_written() {
    let doc = r##"{"u":{"@id":"7 \"<","name":"a < b","item":["1","2"],"#text":"hi","e":""}}"##;
    let xml = to(Format::Xml, doc);
    assert_eq!(
        xml,
        format!(
            "{DECL}<u id=\"7 &quot;&lt;\"><name>a &lt; b</name><item>1</item><item>2</item>hi\
             <e/></u>"
        )
    );
    // Text beside elements is read last.
    let back = r##"{"u":{"@id":"7 \"<","name":"a < b","item":["1","2"],"e":"","#text":"hi"}}"##;
    assert_eq!(to(Format::Json, &xml), back);
}

#[test]
fn xml_details() {
    let mut notes = Vec::new();
    let v = xml::parse(
        "\u{feff}<?xml version='1.0'?>\n<!DOCTYPE a [<!-- it's > ] --><!ENTITY x \"]>é\">]>\n\
         <!-- c --><s:a xmlns:s='u'>\n <b><![CDATA[<&]]>&#65;&#x42;&x;&</b><?p ?> </s:a> ",
        &mut notes,
    )
    .unwrap();
    assert_eq!(
        json::write(&v, false).unwrap(),
        r#"{"s:a":{"@xmlns:s":"u","b":"<&AB&x;&"}}"#
    );
    assert_eq!(notes.len(), 2, "{notes:?}");

    for bad in [
        "<a>",
        "<a></b>",
        "<a b></a>",
        "<a b=1></a>",
        "<a/><b/>",
        "<a><!-- </a>",
        "<",
        "<a",
        "<!DOCTYPE a [",
        "<a b='",
        "</a>",
    ] {
        let e = convert(bad, &Options::to(Format::Json)).unwrap_err();
        assert!(e.contains("not valid XML"), "{bad}: {e}");
    }
}

#[test]
fn the_root_element_can_be_named_and_dropped() {
    let mut o = Options::to(Format::Xml);
    assert_eq!(
        body(r#"{"a":1,"b":2}"#, &o).text,
        format!("{DECL}<root><a>1</a><b>2</b></root>")
    );
    assert_eq!(
        body(r#"[1,[2]]"#, &o).text,
        format!("{DECL}<root><item>1</item><item><item>2</item></item></root>")
    );
    o.root = "order".into();
    assert_eq!(
        body(r#"{"a":{"b":2}}"#, &o).text,
        format!("{DECL}<order><a><b>2</b></a></order>")
    );
    let mut o = Options::to(Format::Json);
    o.drop_root = true;
    assert_eq!(
        body("<o><a><b>1</b></a></o>", &o).text,
        r#"{"a":{"b":"1"}}"#
    );
    // A root with text only has no other name for it.
    assert_eq!(body("<o>1</o>", &o).text, r#"{"o":"1"}"#);
}

#[test]
fn names_xml_does_not_allow_are_replaced_and_said() {
    let c = body(r#"{"1 a":"x","é":"\u0001y"}"#, &Options::to(Format::Xml));
    assert_eq!(c.text, format!("{DECL}<root><_1_a>x</_1_a><é>y</é></root>"));
    assert_eq!(c.notes.len(), 2, "{:?}", c.notes);
    // A payload in a name cannot leave its element.
    let c = body(r#"{"a><b c=\"":"x","@d e":"y"}"#, &Options::to(Format::Xml));
    assert_eq!(
        c.text,
        format!("{DECL}<root d_e=\"y\"><a__b_c__>x</a__b_c__></root>")
    );
}

#[test]
fn text_becomes_numbers_only_when_asked() {
    let form = "a=1&b=-2.5e3&c=true&d=007&e=null&f=&g=1.";
    assert_eq!(
        to(Format::Json, form),
        r#"{"a":"1","b":"-2.5e3","c":"true","d":"007","e":"null","f":"","g":"1."}"#
    );
    let mut o = Options::to(Format::Json);
    o.typed = true;
    assert_eq!(
        body(form, &o).text,
        r#"{"a":1,"b":-2.5e3,"c":true,"d":"007","e":"null","f":"","g":"1."}"#
    );
}

#[test]
fn form_names() {
    for (form, json) in [
        ("a=1&a=2", r#"{"a":["1","2"]}"#),
        ("a[]=1&a[]=2", r#"{"a":["1","2"]}"#),
        ("a[0]=1&a[1]=2", r#"{"a":["1","2"]}"#),
        ("a[5]=1&a[]=2", r#"{"a":{"5":"1","6":"2"}}"#),
        ("a[b][c]=1&a[b][d]=2", r#"{"a":{"b":{"c":"1","d":"2"}}}"#),
        ("0=x&1=y", r#"{"0":"x","1":"y"}"#),
        ("a[b=1&[c]=2&d]=3", r#"{"a[b":"1","[c]":"2","d]":"3"}"#),
        ("a=1&a[b]=2", r#"{"a":"1","a[b]":"2"}"#),
        ("a[b]=2&a=1", r#"{"a[b]":"2","a":"1"}"#),
        ("x&a=%zz%41+b\r\n", r#"{"x":"","a":"%zzA b"}"#),
        (
            "a[99999999999999999999999]=1&a[]=2",
            r#"{"a":{"99999999999999999999999":"1","0":"2"}}"#,
        ),
        (
            "a[18446744073709551615]=1&a[]=2",
            r#"{"a":{"18446744073709551615":["1","2"]}}"#,
        ),
    ] {
        assert_eq!(to(Format::Json, form), json, "{form}");
    }
    let e = convert("a=%ff", &Options::to(Format::Json)).unwrap_err();
    assert!(e.contains("not text"), "{e}");
}

#[test]
fn a_request_gets_the_right_type_and_length() {
    let raw = "POST /a?b=1 HTTP/1.1\r\nHost: x\r\nX-Fold: a\r\n b\r\ncontent-type: application/json; charset=utf-8\r\nContent-Length: 9\r\nCookie: s=1\r\n\r\n{\"a\":\"é\"}";
    let c = body(raw, &Options::to(Format::Form));
    assert!(c.is_request);
    assert_eq!(c.from, Some(Format::Json));
    assert_eq!(
        c.text,
        "POST /a?b=1 HTTP/1.1\r\nHost: x\r\nX-Fold: a\r\n b\r\ncontent-type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\nCookie: s=1\r\n\r\na=%C3%A9"
    );

    // Both headers are added when missing, with line feeds alone too.
    assert_eq!(
        to(Format::Json, "PUT / HTTP/1.1\nHost: x\n\na=1"),
        "PUT / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":\"1\"}"
    );

    // An HTTP/2 head stays one.
    assert_eq!(
        to(
            Format::Json,
            ":method: POST\r\n:path: /\r\n:authority: x\r\n\r\na=1"
        ),
        ":method: POST\r\n:path: /\r\n:authority: x\r\ncontent-type: application/json\r\n\r\n{\"a\":\"1\"}"
    );
}

#[test]
fn chunked_and_compressed_bodies() {
    let chunked = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\na=\r\n1;x\r\n1\r\n0\r\n\r\n";
    let want = "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":\"1\"}";
    assert_eq!(to(Format::Json, chunked), want);
    let mut o = Options::to(Format::Json);
    let gzip = "POST / HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\na=1";
    assert!(convert(gzip, &o).unwrap_err().contains("compressed"));
    // History shows it decoded.
    o.captured = true;
    assert_eq!(body(gzip, &o).text, want);
}

#[test]
fn only_the_header_changes_when_asked() {
    let raw =
        "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
    assert_eq!(
        to(Format::Text, raw),
        raw.replace("application/json", "text/plain")
    );
    let mut o = Options::to(Format::Xml);
    o.header_only = true;
    assert_eq!(
        body(raw, &o).text,
        raw.replace("application/json", "application/xml")
    );
}

#[test]
fn the_format_is_recognised() {
    let req = |t: &str, b: &str| format!("POST / HTTP/1.1\r\nContent-Type: {t}\r\n\r\n{b}");
    for (t, b, want) in [
        ("application/vnd.api+json", "{}", Some(Format::Json)),
        (
            "application/soap+xml; charset=utf-8",
            "<a/>",
            Some(Format::Xml),
        ),
        ("text/xml", "<a/>", Some(Format::Xml)),
        (
            "application/x-www-form-urlencoded",
            "a=1",
            Some(Format::Form),
        ),
        (
            "application/x-www-form-urlencoded",
            "{\"a\":1}",
            Some(Format::Json),
        ),
        ("text/plain", " [1]", Some(Format::Json)),
        ("text/plain", "hello", None),
    ] {
        assert_eq!(format_of(&req(t, b), false).unwrap(), want, "{t} {b}");
    }
    let c = body(
        &req("application/x-www-form-urlencoded", "{\"a\":1}"),
        &Options::to(Format::Xml),
    );
    assert!(c.notes[0].contains("although"), "{:?}", c.notes);

    let xml = Options::to(Format::Xml);
    for (text, why) in [
        ("", "no body"),
        ("GET / HTTP/1.1\r\nHost: x\r\n\r\n", "no body"),
        ("<a/>", "already is xml"),
        ("hello", "not JSON, XML"),
        ("{\"a\":}", "not valid JSON"),
        ("{\"a\":\"\u{fffd}\"}", "not text"),
    ] {
        let e = convert(text, &xml).unwrap_err();
        assert!(e.contains(why), "{text}: {e}");
    }
}

#[test]
fn multipart_details() {
    let raw = "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; x=1; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\nContent-Disposition: form-data; name=\"f%22\"; filename=\"a;b.txt\"\r\n\r\nx --b y\r\nz\r\n--b\r\nContent-Disposition: form-data; filename=c; name=e\r\n\r\n\r\n--b--\r\n";
    let c = body(raw, &Options::to(Format::Json));
    assert!(
        c.text.ends_with(r#"{"f\"":"x --b y\r\nz","e":""}"#),
        "{}",
        c.text
    );
    assert_eq!(c.notes.len(), 2, "{:?}", c.notes);
    assert!(convert(&raw.replace("--b--", "--b"), &Options::to(Format::Json)).is_err());

    // A value cannot end its own part.
    let c = body(
        r#"{"a":"------OxyTalonFormBoundary--"}"#,
        &Options::to(Format::Multipart),
    );
    assert!(c.content_type.ends_with("Boundaryx"));
    assert_eq!(
        to(Format::Json, &c.text),
        r#"{"a":"------OxyTalonFormBoundary--"}"#
    );
}

#[test]
fn json_is_read_strictly() {
    let v = json::parse(r#" {"a":"\ud83d\ude00\u00e9\/\b","b":[true,null,-0.5E+1]} "#).unwrap();
    assert_eq!(
        json::write(&v, false).unwrap(),
        "{\"a\":\"😀é/\\u0008\",\"b\":[true,null,-0.5E+1]}"
    );
    for bad in [
        "{",
        "[1,]",
        "{\"a\":1,}",
        "[1 2]",
        "[01]",
        "[+1]",
        "[NaN]",
        "[\"a]",
        "[\"\\x\"]",
        "[\"\\ud800\"]",
        "[\"\\ud800\\u0041\"]",
        "[\"\\u12\"]",
        "[1]]",
        "{a:1}",
        "[\"\\",
    ] {
        assert!(json::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn hostile_bodies_are_bounded() {
    let deep = |open: &str, close: &str| format!("{}1{}", open.repeat(5000), close.repeat(5000));
    let xml = Options::to(Format::Xml);
    let json = Options::to(Format::Json);
    assert!(
        convert(&deep("[", "]"), &xml)
            .unwrap_err()
            .contains("deeper")
    );
    assert!(
        convert(&deep("<a>", "</a>"), &json)
            .unwrap_err()
            .contains("deeper")
    );
    // Too deep for a name, so it is one.
    let name = format!("a{}=1", "[b]".repeat(5000));
    assert!(to(Format::Json, &name).starts_with("{\"a[b][b]"));
    assert!(
        convert(&"a=1&".repeat(3000), &json)
            .unwrap_err()
            .contains("fields")
    );
    let many = format!("<a>{}</a>", "<b/>".repeat(3000));
    assert!(convert(&many, &json).unwrap_err().contains("elements"));
    // A long name with many entries is written for each of them.
    let long = format!("{{\"{}\":[{}1]}}", "n".repeat(20_000), "1,".repeat(2000));
    for f in [Format::Xml, Format::Form, Format::Multipart] {
        let e = convert(&long, &Options::to(f)).unwrap_err();
        assert!(e.contains("over 192 KB"), "{e}");
    }
}

#[test]
fn base64() {
    assert_eq!(base64_decode("").unwrap(), b"");
    assert_eq!(base64_decode("eyJhIjoxfQ==").unwrap(), b"{\"a\":1}");
    assert_eq!(base64_decode("+/8=").unwrap(), [0xfb, 0xff]);
    assert!(base64_decode("a b").is_none());
}
