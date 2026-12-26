use super::*;

/// Unpack files of your own and write the parts out:
/// `OXYTALON_JS_FILES=a.js:b.js OXYTALON_JS_OUT=dir cargo test -p
/// oxytalon-jsminer real_bundles -- --ignored --nocapture`
#[test]
#[ignore = "reads files of your own"]
fn real_bundles() {
    let out = std::env::var("OXYTALON_JS_OUT").ok();
    for file in std::env::var("OXYTALON_JS_FILES").unwrap().split(':') {
        let src = String::from_utf8_lossy(&std::fs::read(file).unwrap()).into_owned();
        let start = std::time::Instant::now();
        let u = unpack(&src);
        println!(
            "{file}: {} KiB, {} ms, {:?}, {} parts, {} strings in {} places, {} layers {:?}",
            src.len() / 1024,
            start.elapsed().as_millis(),
            u.format,
            u.modules.len(),
            u.strings.len(),
            u.decoded,
            u.evaluated,
            u.notes
        );
        let Some(out) = &out else { continue };
        let name = file.replace(['/', '.'], "_");
        let mut all = String::new();
        for m in &u.modules {
            all.push_str(&format!(
                "//////// {} {:?} {:?} requires {:?} exports {:?} hint {:?}\n{}\n",
                m.id, m.name, m.kind, m.requires, m.exports, m.hint, m.code
            ));
        }
        std::fs::write(format!("{out}/{name}.js"), all).unwrap();
    }
}

fn part<'a>(u: &'a Unpacked, id: &str) -> &'a Module {
    u.modules
        .iter()
        .find(|m| m.id == id)
        .unwrap_or_else(|| panic!("no part {id} in {:?}", ids(u)))
}

fn ids(u: &Unpacked) -> Vec<&str> {
    u.modules.iter().map(|m| m.id.as_str()).collect()
}

fn whole(src: &str) -> String {
    let u = unpack(src);
    assert_eq!(u.format, None, "{src}");
    assert_eq!(u.modules.len(), 1, "{src}");
    assert_eq!(u.modules[0].kind, ModuleKind::Script);
    u.modules[0].code.clone()
}

/// One script of our own, run through javascript-obfuscator 0.28, 4 and 5
/// with other settings each time.
#[test]
fn strings_of_an_obfuscator_are_written_back() {
    for (name, src) in [
        ("v0 rotated array", include_str!("samples/v0-default.js")),
        ("base64", include_str!("samples/v4-b64.js")),
        ("rc4 with a key per call", include_str!("samples/v4-rc4.js")),
        ("wrapper functions", include_str!("samples/v4-wrapfn.js")),
        ("split strings", include_str!("samples/v5-transform.js")),
    ] {
        let u = unpack(src);
        assert!(u.decoded > 5, "{name}: {}", u.decoded);
        assert!(u.notes.is_empty(), "{name}: {:?}", u.notes);
        let text = u.text.as_deref().unwrap();
        for want in [
            "https://internal-api.example.test",
            "/v3/",
            "X-Api-Key",
            "session_token",
            "hidden/accounts?limit=100",
            "last-login",
            "not allowed: é 日本",
            ".innerHTML",
        ] {
            assert!(text.contains(want), "{name}: {want} is not in\n{text}");
        }
    }
}

#[test]
fn a_plain_script_stays_as_it_is() {
    for src in [
        "const a = ['x', 'y'];\nfunction f(i) { return a[i]; }\nshow(f(n), f);\n",
        "// eval('a')\nlet s = \"eval('b')\", t = `x${eval}`;\n",
        "obj.eval('x = 1'); eval(code); new Function('a', 'return a')(2);",
        "a = x[0]; b = x['not a name']; c = 'webpackChunk';",
    ] {
        let u = unpack(src);
        assert_eq!(u.modules[0].code, src);
        assert_eq!((u.decoded, u.evaluated, u.text), (0, 0, None), "{src}");
    }
}

#[test]
fn an_array_that_changes_is_not_read() {
    // What `f(0)` gives depends on what ran before.
    for src in [
        "var a=['one','two'];function f(i){return a[i-0]}a[0]=g();h(f(0),f(1));",
        "var a=['one','two'];function f(i){return a[i-0]}a=g();h(f(0),f(1));",
        "var a=['one','two'];function f(i){return a[i-0]}g(a);h(f(0),f(1));",
    ] {
        let u = unpack(src);
        assert_eq!(u.decoded, 0, "{src} became {}", u.modules[0].code);
    }
}

#[test]
fn code_in_strings_takes_the_place_of_its_call() {
    let packed = r#"eval(function(p,a,c,k,e,d){e=function(c){return c};while(c--){if(k[c]){p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c])}}return p}('0("/1/2");',3,3,'fetch|api|users'.split('|'),0,{}))"#;
    let u = unpack(packed);
    assert_eq!(u.evaluated, 1);
    assert_eq!(u.text.unwrap().trim(), r#"fetch("/api/users");"#);

    let nested = r#"eval("eval(\"send('\\/deep')\")")"#;
    let u = unpack(nested);
    assert_eq!(u.evaluated, 2);
    assert!(u.modules[0].code.contains("send('/deep')"));

    assert_eq!(whole("Function(\"go('/x')\")();").trim(), "go('/x')\n;");
    // The value of the call is used, or the code gets arguments.
    for src in ["x=eval('1+a')", "Function('a','return a')(1)"] {
        assert_eq!(whole(src), src);
    }
}

#[test]
fn generated_shorthand_is_written_out() {
    for (src, want) in [
        ("a(!0,!1,void 0)", "a(true,false,undefined)"),
        ("return!0", "return true"),
        ("a[\"b\"](c['d-e'])", "a.b(c['d-e'])"),
        ("a[\"b\"]instanceof c", "a.b instanceof c"),
        ("x={[\"y\"]:1}", "x={y:1}"),
        ("s=\"\\x68\\u0069\"", "s=\"hi\""),
        // These mean something else.
        ("if(a)[\"b\"].map(c)", "if(a)[\"b\"].map(c)"),
        ("x={[\"__proto__\"]:1}", "x={[\"__proto__\"]:1}"),
        ("5[\"a\"]", "5[\"a\"]"),
        ("a[\"class name\"]", "a[\"class name\"]"),
    ] {
        assert_eq!(whole(src), want);
    }
}

#[test]
fn webpack_modules_get_their_names_back() {
    let src = r#"(()=>{var e={384:(e,t,n)=>{n.d(t,{login:()=>r});const o=n(12);function r(e){a:for(;;){break a}return o.post("/login",{e:e})}},12(e,t){t.post=(e,t)=>fetch(e,t)}},t={};function n(r){var o=t[r];if(void 0!==o)return o.exports;var i=t[r]={exports:{}};return e[r](i,i.exports,n),i.exports}n.d=(e,t)=>{for(var r in t)n.o(t,r)&&Object.defineProperty(e,r,{get:t[r]})},n.o=(e,t)=>Object.prototype.hasOwnProperty.call(e,t);var r=n(384);r.login("me")})();"#;
    // The start has no function of its own here.
    let u = unpack(src);
    assert_eq!(u.format, Some("webpack"));
    assert_eq!(ids(&u), ["384", "12", "runtime"]);
    let m = part(&u, "384");
    assert_eq!(m.requires, ["12"]);
    assert_eq!(m.exports, ["login"]);
    assert!(m.code.contains("require(12)"), "{}", m.code);
    // The label has the name of a parameter and is none.
    assert!(m.code.contains("a:for(;;){break a}"), "{}", m.code);
    let m = part(&u, "12");
    assert_eq!(m.exports, ["post"]);
    assert!(m.code.contains("exports.post="), "{}", m.code);
    let runtime = part(&u, "runtime");
    assert_eq!(runtime.requires, ["384"]);
    assert!(!runtime.code.contains("/login"));
    assert_eq!(u.text, None);

    let u = unpack(&src.replace(
        "var r=n(384);r.login(\"me\")",
        "(()=>{n(384).login(\"me\")})()",
    ));
    let entry = part(&u, "entry");
    assert_eq!(entry.kind, ModuleKind::Entry);
    assert_eq!(entry.requires, ["384"]);
    assert!(entry.code.contains("require(384)"), "{}", entry.code);
}

#[test]
fn a_webpack_chunk_and_eval_modules() {
    let chunk = r#""use strict";(self.webpackChunkshop=self.webpackChunkshop||[]).push([[447],{447:(e,t,n)=>{n.r(t);t.open=()=>fetch("/admin")}}]);"#;
    let u = unpack(chunk);
    assert_eq!(u.format, Some("webpack"));
    assert!(part(&u, "447").code.contains("/admin"));

    let dev = "(self.webpackChunkshop=self.webpackChunkshop||[]).push([[\"admin\"],{\n\"./src/admin.js\":\n((module, exports, __webpack_require__) => {\neval(\"exports.open = () => fetch('/admin');\\n\\n//# sourceURL=webpack:///./src/admin.js?\");\n})\n}]);";
    let u = unpack(dev);
    assert_eq!(u.evaluated, 1);
    let m = part(&u, "./src/admin.js");
    assert!(m.code.contains("fetch('/admin')"), "{}", m.code);
    assert!(!m.code.contains("eval("), "{}", m.code);
}

#[test]
fn browserify_modules_know_what_they_require() {
    let src = r#"(function(){function r(e,n,t){function o(i,f){if(!n[i]){var p=n[i]={exports:{}};e[i][0].call(p.exports,function(r){return o(e[i][1][r]||r)},p,p.exports,r,e,n,t)}return n[i].exports}for(var i=0;i<t.length;i++)o(t[i]);return o}return r})()({1:[function(require,module,exports){
exports.key = 'k';
},{}],2:[function(require,module,exports){
var c = require('./config'); send(c.key);
},{"./config":1}]},{},[2]);"#;
    let u = unpack(src);
    assert_eq!(u.format, Some("Browserify"));
    assert_eq!(part(&u, "2").requires, ["1"]);
    assert_eq!(part(&u, "1").exports, ["key"]);
}

#[test]
fn esbuild_files_come_apart() {
    let src = r#"(() => {
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __commonJS = (cb, mod) => function __require() {
    return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
  };

  // src/legacy.cjs
  var require_legacy = __commonJS({
    "src/legacy.cjs"(exports, module) {
      exports.render = function(e) { return e; };
    }
  });

  // src/config.js
  var API = "https://api.example.test";

  // src/index.js
  var legacy = require_legacy();
  legacy.render(API);
})();
"#;
    let u = unpack(src);
    assert_eq!(u.format, Some("esbuild or Rolldown"));
    let index = part(&u, "src/index.js");
    assert_eq!(index.requires, ["src/legacy.cjs", "src/config.js"]);
    assert!(!index.code.contains("})()"), "{}", index.code);
    assert!(part(&u, "src/config.js").code.contains("api.example.test"));
}

#[test]
fn hostile_input_ends() {
    let deep = "(".repeat(200_000);
    let arrays = "[".repeat(50_000) + &"]".repeat(50_000);
    let functions = "function a(){".repeat(20_000) + &"}".repeat(20_000);
    let calls = format!("var s='{}';{}", "x".repeat(10_000), "s=s+s;".repeat(200));
    let grow = "eval('a'['repeat'](1e9));eval(Array(1e9).join('x'))".to_string();
    let endless = "var a=['p','q'];(function(b,n){while(!![]){try{if(parseInt(f(0))===n)break;else b.push(b.shift())}catch(e){b.push(b.shift())}}})(a,1);function f(i){return a[i-0]}g(f(0));".to_string();
    let cut = r#"(()=>{var e={384:(e,t,n)=>{n.d(t,{"#.to_string();
    for src in [deep, arrays, functions, calls, grow, endless, cut] {
        let start = std::time::Instant::now();
        let u = unpack(&src);
        assert!(!u.modules.is_empty());
        assert!(start.elapsed().as_secs() < 20, "{}", &src[..60]);
    }
}

#[test]
fn a_script_can_be_decoded_without_being_split() {
    let src = include_str!("samples/v4-b64.js");
    assert_eq!(decoded(src), unpack(src).text);
    assert_eq!(decoded("var a = 'plain'; fetch('/api')"), None);
}

#[test]
fn parts_with_one_id_are_told_apart() {
    let part = |id: &str| Module {
        id: id.into(),
        name: None,
        kind: ModuleKind::Module,
        requires: Vec::new(),
        exports: Vec::new(),
        hint: None,
        code: String::new(),
    };
    // Names come from the target: none may point out of the directory, and
    // no two may be one file, on Windows and macOS too.
    let names = [
        "./src/app.js",
        "src/App.js",
        "../../etc/passwd",
        "/abs/x.ts",
        "C:\\Windows\\win.ini",
        "..",
        "",
        "a.js",
        "a.js/b.js",
        "con",
        "LPT1.js",
        "x.vue?type=script\0\n",
        "384",
    ];
    let files = file_names(&names.map(part));
    assert_eq!(
        files,
        [
            "src/app.js",
            "2_src/App.js",
            "etc/passwd.js",
            "abs/x.ts",
            "C_/Windows/win.ini.js",
            "module.js",
            "2_module.js",
            "a.js",
            "2_a.js/b.js",
            "_con.js",
            "_LPT1.js",
            "x.vue_type_script__.js",
            "384.js",
        ]
    );
}
