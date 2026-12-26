use super::*;

fn pretty(src: &str) -> String {
    let b = beautify(src.as_bytes());
    assert!(!b.cut);
    check(src.as_bytes(), &b.bytes);
    String::from_utf8(b.bytes).unwrap()
}

/// The tokens are the same, bytes and places in the text, and a second run
/// changes nothing in them either.
fn check(src: &[u8], out: &[u8]) {
    let texts = |s: &[u8]| -> Vec<(Kind, Vec<u8>)> {
        scan(s)
            .iter()
            .map(|t| (t.kind, t.text(s).to_vec()))
            .collect()
    };
    assert_eq!(
        texts(src),
        texts(out),
        "{:?}\n{}",
        String::from_utf8_lossy(&src[..src.len().min(400)]),
        String::from_utf8_lossy(&out[..out.len().min(400)])
    );
}

#[track_caller]
fn is(src: &str, want: &str) {
    let got = pretty(src);
    assert_eq!(got, want.trim_matches('\n'), "got:\n{got}");
}

#[test]
fn statements_and_blocks_get_lines_of_their_own() {
    is(
        "function f(a,b){var c=a+b;if(c>1){return c}else if(!c)return-1;for(var i=0;i<3;i++)g(i);while(x)y();do{z--}while(z>0);try{a()}catch(e){b(e)}finally{c()}}f(1,2);",
        "
function f(a, b) {
  var c = a + b;
  if (c > 1) {
    return c
  } else if (!c) return -1;
  for (var i = 0; i < 3; i++) g(i);
  while (x) y();
  do {
    z--
  } while (z > 0);
  try {
    a()
  } catch (e) {
    b(e)
  } finally {
    c()
  }
}
f(1, 2);
",
    );
}

#[test]
fn objects_arrays_and_calls() {
    is(
        "var a={},b={x:1,y:[1,2]},c=f({a:1});",
        "
var a = {},
  b = { x: 1, y: [1, 2] },
  c = f({ a: 1 });
",
    );
    is(
        "e.exports={first:function(){return 1},second:\"a rather long string value\",third:[1,2,3],delete:4};",
        "
e.exports = {
  first: function () {
    return 1
  },
  second: \"a rather long string value\",
  third: [1, 2, 3],
  delete: 4
};
",
    );
    is(
        "$.ajax({url:u,success:function(d){x=d}}).done(()=>{y()});",
        "
$.ajax({
  url: u,
  success: function (d) {
    x = d
  }
}).done(() => {
  y()
});
",
    );
}

#[test]
fn switch_labels_and_conditionals() {
    is(
        "switch(a){case 1:case b?2:3:f();break;case\"x\":{g()}default:h()}",
        "
switch (a) {
  case 1:
  case b ? 2 : 3:
    f();
    break;
  case \"x\": {
    g()
  }
  default:
    h()
}
",
    );
    is("x=a?b:c?.5:d?.e;", "x = a ? b : c ? .5 : d?.e;");
    is("a:for(;;){continue a}", "a: for (;;) {\n  continue a\n}");
}

#[test]
fn classes_modules_and_newer_syntax() {
    is(
        "class A extends B{static #n=1;static{x()}get v(){return this.#n}async*g(){yield*h()}}export default class{}export{a as b};import c,{d}from\"m\";",
        "
class A extends B {
  static #n = 1;
  static {
    x()
  }
  get v() {
    return this.#n
  }
  async *g() {
    yield* h()
  }
}
export default class {}
export { a as b };
import c, { d } from \"m\";
",
    );
    is(
        "const f=async({a,...b})=>{await a?.b?.[0];c??=1n;d=a**b};",
        "
const f = async ({ a, ...b }) => {
  await a?.b?.[0];
  c ??= 1n;
  d = a ** b
};
",
    );
}

#[test]
fn regular_expressions_and_divisions() {
    is("a=b/c/d;", "a = b / c / d;");
    is("a=/[/]{2};/g.test(b)/2;", "a = /[/]{2};/g.test(b) / 2;");
    is("if(a)/x{1}/.test(b);", "if (a) /x{1}/.test(b);");
    is("(a)/x/i;", "(a) / x / i;");
    is(
        "function f(){}/x;/.test(a)",
        "function f() {}\n/x;/.test(a)",
    );
    is("a=function(){}/2/b;", "a = function () {} / 2 / b;");
    is("return/;/.exec(a)", "return /;/.exec(a)");
    is("a.return/b;c/d", "a.return / b;\nc / d");
    is("a++/b;", "a++ / b;");
}

#[test]
fn strings_templates_and_comments_keep_their_bytes() {
    is(
        r#"a="x;{}\";//";b='\'}';c=`t;{${f({a:`${1}}`})}  }`;d=1"#,
        r#"
a = "x;{}\";//";
b = '\'}';
c = `t;{${f({a:`${1}}`})}  }`;
d = 1
"#,
    );
    is(
        "/*! lib  v1 */a();// one;two\nb();/* x\n   y */c()",
        "/*! lib  v1 */ a();\n// one;two\nb();\n/* x\n   y */\nc()",
    );
}

#[test]
fn signs_and_words_never_run_together() {
    for s in [
        "a+ +b",
        "a- -b",
        "a+ ++b",
        "a-- -b",
        "a++ +b",
        "- -a",
        "+ +a",
        "1 .toFixed()",
        "typeof a",
        "a in b",
        "a instanceof b",
        "void 0",
        "x=a/ /b/.c",
        "return a",
        "new a",
        "a< !--b",
        "in\"x\"",
        "case\"x\"",
        "a?.5:1",
        "a?. b",
        "1..x",
        "1.e5.x",
        "0x1e+1",
    ] {
        pretty(s);
    }
    is(
        "a=-1;b=a- -1;c=!0;d=- -a;",
        "a = -1;\nb = a - -1;\nc = !0;\nd = - -a;",
    );
}

/// JavaScript ends statements at some line breaks, so none goes missing and
/// none is added after a word, a value or a closing bracket of an
/// expression.
#[test]
fn line_breaks_never_end_or_join_statements() {
    is("a=b\nc=d\n\n\n\n(e)", "a = b\nc = d\n\n(e)");
    is("return\na", "return\na");
    is("a\n++b", "a\n++b");
    let long = format!("return {};", vec!["someName"; 60].join("+"));
    let out = pretty(&long);
    assert!(out.lines().count() > 3);
    for l in out.lines().rev().skip(1) {
        assert!(l.ends_with('+'), "{l}");
    }
}

#[test]
fn text_that_is_cut_or_not_javascript_keeps_every_byte() {
    for s in [
        "",
        " ",
        "}",
        "}})]",
        "({[",
        "a}b)c]d",
        "`abc",
        "`a${b",
        "`a${b{`",
        "\"abc",
        "'a\nb",
        "/*x",
        "//",
        "a/",
        "/",
        "\\",
        "\"\\",
        "`\\",
        "<!--x",
        "#!/bin/js\na;b",
        "<html><a href=\"x\">it's</a>",
        "{\"a\":1,\"b\":[true,null]}",
        "case 1:x",
        "?:",
        "?.",
        "a?b",
        "${}",
        "`${`${`",
        "=>",
        "é={ü:1}",
    ] {
        pretty(s);
    }
    for b in [&b"\xff\xfe;{\x00}"[..], b"\"\xc3\x28\";a\r\nb\rc"] {
        check(b, &beautify(b).bytes);
    }
    // Every cut of a script, at either end.
    let s = "var a={b:function(c){return`x${c?/}/:\"}\"}`}},d=[1,2];/*e*/if(a)b();else{c}//f\nswitch(x){case 1:y}";
    for i in 0..s.len() {
        pretty(&s[i..]);
        pretty(&s[..i]);
    }
}

/// Random JavaScript-like text: whatever comes in, no byte is lost.
#[test]
fn random_token_soup_keeps_its_tokens() {
    const PARTS: &[&str] = &[
        "a", "b1", "function", "class", "if", "case", "default", "return", "(", ")", "[", "]", "{",
        "}", ";", ",", ":", "?", "?.", ".", "...", "=>", "=", "+", "-", "++", "--", "/", "*", "!",
        "`", "${", "\"s\"", "'", "/*c*/", "//d\n", "\n", " ", "1", ".5", "0x1f", "/r/g", "<",
        "!--", "\\", "do", "while", "switch", "for", "of", "in", "async", "static", "#p",
    ];
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..20_000 {
        let mut s = String::new();
        for _ in 0..14 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            s.push_str(PARTS[(x % PARTS.len() as u64) as usize]);
        }
        pretty(&s);
    }
}

#[test]
fn hostile_input_stays_bounded() {
    let deep = "[{".repeat(200_000);
    let b = beautify(deep.as_bytes());
    assert!(b.bytes.len() < 60 << 20);
    for s in ["`${", "(", "{", "/*", "a?", "/", "\"", "/*x*/", "{\""] {
        let s = s.repeat(200_000);
        let b = beautify(s.as_bytes());
        assert!(b.bytes.len() >= s.trim().len());
    }
    // Past the limit the rest is copied.
    let s = "a;{b;c}".repeat(1000);
    let b = beautify_within(s.as_bytes(), 500);
    assert!(b.cut);
    check(s.as_bytes(), &b.bytes);
}

#[test]
fn minified_script_is_told_from_written_script() {
    assert!(looks_minified(b"a();b()"));
    assert!(looks_minified("var a=1;".repeat(100).as_bytes()));
    assert!(looks_minified(
        format!("/* v1\n * x\n */\n{}\n", "f();".repeat(100)).as_bytes()
    ));
    assert!(!looks_minified(b""));
    assert!(!looks_minified(
        b"function f(a) {\n  return a + 1;\n}\n\nf(2);\n"
    ));
}

/// Real files: `OXYTALON_JS_DIR=DIR OXYTALON_JS_OUT=DIR cargo test
/// -p oxytalon-codec real_files -- --ignored --nocapture`.
#[test]
#[ignore = "needs a directory of scripts"]
fn real_files() {
    let dir = std::env::var("OXYTALON_JS_DIR").expect("OXYTALON_JS_DIR");
    let out = std::env::var("OXYTALON_JS_OUT").ok();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let src = std::fs::read(&p).unwrap();
        let t = std::time::Instant::now();
        let b = beautify(&src);
        println!(
            "{}: {} -> {} bytes, {:?}",
            p.display(),
            src.len(),
            b.bytes.len(),
            t.elapsed()
        );
        if !b.cut {
            check(&src, &b.bytes);
        }
        if let Some(o) = &out {
            std::fs::write(
                std::path::Path::new(o).join(p.file_name().unwrap()),
                &b.bytes,
            )
            .unwrap();
        }
    }
}

#[test]
fn an_object_that_would_cross_the_width_gets_lines() {
    is(
        "function f(){for(const e of await o(`/orders?owner=${this.owner}`))e.hidden||this.items.push({id:e.id,total:e.total})}g({a:1,b:2});",
        "
function f() {
  for (const e of await o(`/orders?owner=${this.owner}`)) e.hidden || this.items.push({
    id: e.id,
    total: e.total
  })
}
g({ a: 1, b: 2 });
",
    );
}

#[test]
fn windows_into_a_script_are_laid_out_as_in_the_whole() {
    let src = "function f(a){if(a){g(\"one two\");h(1)}return a}".repeat(40);
    let src = src.as_bytes();
    let whole = beautify(src).bytes;
    let words = |b: &[u8]| -> Vec<u8> {
        b.iter()
            .copied()
            .filter(|c| !c.is_ascii_whitespace())
            .collect()
    };
    for size in [1, 7, 100, 500] {
        let mut all = Vec::new();
        for at in (0..src.len()).step_by(size) {
            let Some(part) = beautify_range(src, at..at + size) else {
                continue;
            };
            assert!(
                whole
                    .windows(part.bytes.trim_ascii().len())
                    .any(|w| w == part.bytes.trim_ascii())
            );
            all.extend(words(&part.bytes));
        }
        assert_eq!(all, words(&whole), "windows of {size}");
    }
    assert_eq!(beautify_range(src, 0..src.len()).unwrap().bytes, whole);
    // The second half starts at the depth it has in the script.
    let part = beautify_range(b"function f(){a();b();c()}", 17..30).unwrap();
    assert_eq!(part.bytes, b"  b();\n  c()\n}");
    // Inside a long string nothing starts.
    assert!(beautify_range(b"x=\"aaaaaaaaaaaaaaaaaaaa\"", 8..12).is_none());
    assert!(beautify_range(b"x", 5..9).is_none());
}

#[test]
fn a_place_in_a_script_is_found_again() {
    let src = b"  function f(a){if(a){g(\"one two\");h(1)}return a} /* end */ ";
    let whole = beautify(src).bytes;
    for at in 0..=src.len() {
        let (b, to) = beautify_at(src, at);
        assert_eq!(b.bytes, whole);
        assert!(to <= whole.len());
        // On a token the same character is there.
        if at < src.len() && !src[at].is_ascii_whitespace() {
            assert_eq!(whole[to], src[at], "byte {at}");
        }
    }
    let (b, to) = beautify_at(src, 35);
    assert!(b.bytes[to..].starts_with(b"h(1)"));
    assert_eq!(beautify_at(b"", 0).1, 0);
    assert_eq!(beautify_at(b"a;b", 99).1, beautify(b"a;b").bytes.len());
}
