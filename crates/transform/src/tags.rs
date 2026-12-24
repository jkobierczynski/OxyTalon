//! The tags: what each one is, its arguments, and what it does.
//!
//! Names follow Hackvertor's where one exists (`base64`, `d_base64`,
//! `urlencode`, `hex`, `html_entities`, `fromcharcode` ...), so tags people
//! already know work unchanged. Decoding tags start with `d_`.

use std::io::Write;

use oxytalon_codec::{Codec, Op, text};
use serde::Serialize;
use sha2::Digest;

use crate::{Cx, TagError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Encode,
    Decode,
    Convert,
    String,
    Hash,
    Compress,
    Generate,
    Variables,
}

impl Category {
    pub const ALL: [Category; 8] = [
        Category::Encode,
        Category::Decode,
        Category::Convert,
        Category::String,
        Category::Hash,
        Category::Compress,
        Category::Generate,
        Category::Variables,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Category::Encode => "encode",
            Category::Decode => "decode",
            Category::Convert => "convert",
            Category::String => "string",
            Category::Hash => "hash",
            Category::Compress => "compress",
            Category::Generate => "generate",
            Category::Variables => "variables",
        }
    }
}

/// Whether a tag takes content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Form {
    /// `<@tag>content</@tag>`.
    Wrap,
    /// `<@tag/>`: produces its output from arguments alone.
    Empty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ArgSpec {
    pub name: &'static str,
    pub required: bool,
    /// What an optional argument is when left out.
    pub default: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TagInfo {
    pub name: &'static str,
    pub category: Category,
    pub form: Form,
    pub args: &'static [ArgSpec],
    pub summary: &'static str,
    /// An example and what it gives.
    pub example: &'static str,
    pub example_output: &'static str,
}

const fn req(name: &'static str) -> ArgSpec {
    ArgSpec {
        name,
        required: true,
        default: "",
    }
}

const fn opt(name: &'static str, default: &'static str) -> ArgSpec {
    ArgSpec {
        name,
        required: false,
        default,
    }
}

const fn t(
    name: &'static str,
    category: Category,
    form: Form,
    args: &'static [ArgSpec],
    summary: &'static str,
    example: &'static str,
    example_output: &'static str,
) -> TagInfo {
    TagInfo {
        name,
        category,
        form,
        args,
        summary,
        example,
        example_output,
    }
}

use Category as C;
use Form::{Empty, Wrap};

/// Every tag, in menu order.
pub static TAGS: &[TagInfo] = &[
    // ---- encode
    t(
        "base64",
        C::Encode,
        Wrap,
        &[],
        "base64 (+/ alphabet, padded)",
        "<@base64>admin</@base64>",
        "YWRtaW4=",
    ),
    t(
        "base64url",
        C::Encode,
        Wrap,
        &[],
        "base64url (-_ alphabet, no padding)",
        "<@base64url>?>?</@base64url>",
        "Pz4_",
    ),
    t(
        "urlencode",
        C::Encode,
        Wrap,
        &[],
        "URL-encode all but A-Z a-z 0-9 - . _ ~",
        "<@urlencode>a b&c</@urlencode>",
        "a%20b%26c",
    ),
    t(
        "urlencode_plus",
        C::Encode,
        Wrap,
        &[],
        "form encoding: space as +, the rest as urlencode",
        "<@urlencode_plus>a b&c</@urlencode_plus>",
        "a+b%26c",
    ),
    t(
        "urlencode_all",
        C::Encode,
        Wrap,
        &[],
        "every byte as %XX",
        "<@urlencode_all>ab</@urlencode_all>",
        "%61%62",
    ),
    t(
        "urlencode_unicode",
        C::Encode,
        Wrap,
        &[],
        "every character as %uXXXX (IIS style)",
        "<@urlencode_unicode><a</@urlencode_unicode>",
        "%u003c%u0061",
    ),
    t(
        "hex",
        C::Encode,
        Wrap,
        &[opt("separator", "")],
        "ASCII hex, two lower-case digits per byte",
        "<@hex(' ')>ab</@hex>",
        "61 62",
    ),
    t(
        "hex_escape",
        C::Encode,
        Wrap,
        &[],
        "every byte as \\xNN",
        "<@hex_escape>ab</@hex_escape>",
        "\\x61\\x62",
    ),
    t(
        "octal_escape",
        C::Encode,
        Wrap,
        &[],
        "every byte as \\NNN",
        "<@octal_escape>ab</@octal_escape>",
        "\\141\\142",
    ),
    t(
        "unicode_escape",
        C::Encode,
        Wrap,
        &[],
        "every character as \\uXXXX",
        "<@unicode_escape>ab</@unicode_escape>",
        "\\u0061\\u0062",
    ),
    t(
        "js_string",
        C::Encode,
        Wrap,
        &[],
        "JavaScript string escapes, only where needed",
        "<@js_string>it's</@js_string>",
        "it\\'s",
    ),
    t(
        "html_entities",
        C::Encode,
        Wrap,
        &[],
        "& < > \" ' as entities",
        "<@html_entities><b></@html_entities>",
        "&lt;b&gt;",
    ),
    t(
        "html_hex_entities",
        C::Encode,
        Wrap,
        &[],
        "every character as &#xNN;",
        "<@html_hex_entities><a</@html_hex_entities>",
        "&#x3c;&#x61;",
    ),
    t(
        "html_dec_entities",
        C::Encode,
        Wrap,
        &[],
        "every character as &#NN;",
        "<@html_dec_entities><a</@html_dec_entities>",
        "&#60;&#97;",
    ),
    t(
        "css_escape",
        C::Encode,
        Wrap,
        &[],
        "every character as a CSS escape \\HH followed by a space",
        "<@css_escape>ab</@css_escape>",
        "\\61 \\62 ",
    ),
    t(
        "binary",
        C::Encode,
        Wrap,
        &[opt("separator", " ")],
        "every byte as eight binary digits",
        "<@binary>ab</@binary>",
        "01100001 01100010",
    ),
    t(
        "protobuf",
        C::Encode,
        Wrap,
        &[req("type")],
        "JSON to a protobuf message of a stored gRPC schema's type",
        "<@hex><@protobuf(pkg.Hello)>{\"name\":\"a\"}</@protobuf></@hex>",
        "0a0161",
    ),
    t(
        "grpc",
        C::Encode,
        Wrap,
        &[req("type")],
        "JSON to a framed gRPC message (5-byte prefix, uncompressed) of a stored schema's type",
        "<@hex><@grpc(pkg.Hello)>{\"name\":\"a\"}</@grpc></@hex>",
        "00000000030a0161",
    ),
    // ---- decode
    t(
        "d_base64",
        C::Decode,
        Wrap,
        &[],
        "decode base64 (either alphabet, padding optional)",
        "<@d_base64>YWRtaW4=</@d_base64>",
        "admin",
    ),
    t(
        "d_base64url",
        C::Decode,
        Wrap,
        &[],
        "decode base64url",
        "<@d_base64url>Pz4_</@d_base64url>",
        "?>?",
    ),
    t(
        "d_url",
        C::Decode,
        Wrap,
        &[],
        "decode %XX (+ stays +)",
        "<@d_url>a%20b</@d_url>",
        "a b",
    ),
    t(
        "d_url_plus",
        C::Decode,
        Wrap,
        &[],
        "decode form encoding (+ is a space)",
        "<@d_url_plus>a+b%21</@d_url_plus>",
        "a b!",
    ),
    t(
        "d_hex",
        C::Decode,
        Wrap,
        &[],
        "decode ASCII hex (whitespace, 0x and separators , : - skipped)",
        "<@d_hex>61 62</@d_hex>",
        "ab",
    ),
    t(
        "d_js",
        C::Decode,
        Wrap,
        &[],
        "decode JavaScript escapes: \\xNN \\uXXXX \\u{...} \\n ...",
        "<@d_js>\\x61\\u0062</@d_js>",
        "ab",
    ),
    t(
        "d_octal_escape",
        C::Decode,
        Wrap,
        &[],
        "decode \\NNN octal escapes",
        "<@d_octal_escape>\\141\\142</@d_octal_escape>",
        "ab",
    ),
    t(
        "d_html",
        C::Decode,
        Wrap,
        &[],
        "decode HTML entities",
        "<@d_html>&lt;&#x61;</@d_html>",
        "<a",
    ),
    t(
        "d_css_escape",
        C::Decode,
        Wrap,
        &[],
        "decode CSS \\HH escapes",
        "<@d_css_escape>\\61 \\62 </@d_css_escape>",
        "ab",
    ),
    t(
        "d_binary",
        C::Decode,
        Wrap,
        &[],
        "decode groups of eight binary digits",
        "<@d_binary>01100001 01100010</@d_binary>",
        "ab",
    ),
    t(
        "auto_decode",
        C::Decode,
        Wrap,
        &[opt("max_steps", "10")],
        "peel off layers of encoding as the Decoder's smart decode guesses them",
        "<@auto_decode>JTNDYQ==</@auto_decode>",
        "<a",
    ),
    // ---- convert
    t(
        "uppercase",
        C::Convert,
        Wrap,
        &[],
        "upper case (ASCII and Unicode)",
        "<@uppercase>select</@uppercase>",
        "SELECT",
    ),
    t(
        "lowercase",
        C::Convert,
        Wrap,
        &[],
        "lower case",
        "<@lowercase>SELECT</@lowercase>",
        "select",
    ),
    t(
        "random_case",
        C::Convert,
        Wrap,
        &[],
        "each letter upper or lower case at random",
        "<@random_case>select</@random_case>",
        "sElEcT",
    ),
    t(
        "reverse",
        C::Convert,
        Wrap,
        &[],
        "characters in reverse order",
        "<@reverse>abc</@reverse>",
        "cba",
    ),
    t(
        "length",
        C::Convert,
        Wrap,
        &[],
        "the content's length in bytes",
        "<@length>abc</@length>",
        "3",
    ),
    t(
        "dec2hex",
        C::Convert,
        Wrap,
        &[],
        "a decimal number in hex",
        "<@dec2hex>255</@dec2hex>",
        "ff",
    ),
    t(
        "hex2dec",
        C::Convert,
        Wrap,
        &[],
        "a hex number in decimal",
        "<@hex2dec>ff</@hex2dec>",
        "255",
    ),
    t(
        "to_charcodes",
        C::Convert,
        Wrap,
        &[opt("separator", ",")],
        "each character's code point in decimal",
        "<@to_charcodes>ab</@to_charcodes>",
        "97,98",
    ),
    t(
        "from_charcodes",
        C::Convert,
        Wrap,
        &[],
        "decimal code points (any separator) to text",
        "<@from_charcodes>97,98</@from_charcodes>",
        "ab",
    ),
    t(
        "fromcharcode",
        C::Convert,
        Wrap,
        &[],
        "a JavaScript String.fromCharCode(...) expression",
        "<@fromcharcode>ab</@fromcharcode>",
        "String.fromCharCode(97,98)",
    ),
    t(
        "sql_char",
        C::Convert,
        Wrap,
        &[opt("dialect", "mysql")],
        "the text as a SQL character expression: mysql, mssql, oracle, postgres or sqlite",
        "<@sql_char(mssql)>ab</@sql_char>",
        "CHAR(97)+CHAR(98)",
    ),
    t(
        "workflow",
        C::Convert,
        Wrap,
        &[req("name")],
        "run a saved workflow on the content (its payload) and take its output: for an application's own encoding; it must not send or run commands",
        "<@workflow(app-encode)>abc</@workflow>",
        "cba",
    ),
    // ---- string
    t(
        "repeat",
        C::String,
        Wrap,
        &[req("count")],
        "the content repeated",
        "<@repeat(3)>a</@repeat>",
        "aaa",
    ),
    t(
        "substring",
        C::String,
        Wrap,
        &[req("start"), opt("end", "")],
        "characters from start up to end (counted from 0; negative counts from the end)",
        "<@substring(1,3)>abcd</@substring>",
        "bc",
    ),
    t(
        "replace",
        C::String,
        Wrap,
        &[req("find"), req("with")],
        "every occurrence of find replaced",
        "<@replace(' ','/**/')>a b</@replace>",
        "a/**/b",
    ),
    t(
        "regex_replace",
        C::String,
        Wrap,
        &[req("pattern"), req("with")],
        "every regex match replaced ($1 for groups)",
        "<@regex_replace('(\\d+)','[$1]')>a12</@regex_replace>",
        "a[12]",
    ),
    t(
        "trim",
        C::String,
        Wrap,
        &[],
        "white space removed from both ends",
        "<@trim> a </@trim>",
        "a",
    ),
    // ---- hash
    t(
        "sha224",
        C::Hash,
        Wrap,
        &[],
        "SHA-224, hex",
        "<@sha224>a</@sha224>",
        "abd37534c7d9a2efb9465de931cd7055ffdb8879563ae98078d6d6d5",
    ),
    t(
        "sha256",
        C::Hash,
        Wrap,
        &[],
        "SHA-256, hex",
        "<@sha256>a</@sha256>",
        "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
    ),
    t(
        "sha384",
        C::Hash,
        Wrap,
        &[],
        "SHA-384, hex",
        "<@sha384>a</@sha384>",
        "54a59b9f22b0b80880d8427e548b7c23abd873486e1f035dce9cd697e85175033caa88e6d57bc35efae0b5afd3145f31",
    ),
    t(
        "sha512",
        C::Hash,
        Wrap,
        &[],
        "SHA-512, hex",
        "<@sha512>a</@sha512>",
        "1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f5302860c652bf08d560252aa5e74210546f369fbbbce8c12cfc7957b2652fe9a75",
    ),
    t(
        "hmac_sha256",
        C::Hash,
        Wrap,
        &[req("key")],
        "HMAC-SHA256 with key, hex",
        "<@hmac_sha256('key')>msg</@hmac_sha256>",
        "2d93cbc1be167bcb1637a4a23cbff01a7878f0c50ee833954ea5221bb1b8c628",
    ),
    t(
        "hmac_sha512",
        C::Hash,
        Wrap,
        &[req("key")],
        "HMAC-SHA512 with key, hex",
        "<@hmac_sha512('key')>msg</@hmac_sha512>",
        "1e4b55b925ccc28ed90d9d18fc2393fcbe164c0d84e67e173cc5aa486b7afc106633c66bdc309076f5f8d9fdbbb62456f894f2c23377fbcc12f4ab2940eb6d70",
    ),
    // ---- compress
    t(
        "gzip",
        C::Compress,
        Wrap,
        &[],
        "gzip (binary; wrap in base64 or hex to send as text)",
        "<@base64><@gzip>a</@gzip></@base64>",
        "H4sIAAAAAAAA/0sEAEO+t+gBAAAA",
    ),
    t(
        "d_gzip",
        C::Compress,
        Wrap,
        &[],
        "gunzip",
        "<@d_gzip><@d_base64>H4sIAAAAAAAA/0sEAEO+t+gBAAAA</@d_base64></@d_gzip>",
        "a",
    ),
    t(
        "deflate",
        C::Compress,
        Wrap,
        &[],
        "zlib deflate (binary)",
        "<@base64><@deflate>a</@deflate></@base64>",
        "eJxLBAAAYgBi",
    ),
    t(
        "d_deflate",
        C::Compress,
        Wrap,
        &[],
        "inflate (zlib or raw deflate)",
        "<@d_deflate><@d_base64>eJxLBAAAYgBi</@d_base64></@d_deflate>",
        "a",
    ),
    // ---- generate
    t(
        "random_num",
        C::Generate,
        Empty,
        &[req("length")],
        "random decimal digits",
        "<@random_num(4)/>",
        "4821",
    ),
    t(
        "random_alpha",
        C::Generate,
        Empty,
        &[req("length")],
        "random letters",
        "<@random_alpha(4)/>",
        "kQzE",
    ),
    t(
        "random_alnum",
        C::Generate,
        Empty,
        &[req("length")],
        "random letters and digits",
        "<@random_alnum(4)/>",
        "a9Xq",
    ),
    t(
        "random_hex",
        C::Generate,
        Empty,
        &[req("length")],
        "random lower-case hex digits",
        "<@random_hex(4)/>",
        "3fa0",
    ),
    t(
        "random_from",
        C::Generate,
        Empty,
        &[req("characters"), req("length")],
        "random characters from the ones given",
        "<@random_from('ab',4)/>",
        "abba",
    ),
    t(
        "uuid",
        C::Generate,
        Empty,
        &[],
        "a random version 4 UUID (not for secrets)",
        "<@uuid/>",
        "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
    ),
    t(
        "timestamp",
        C::Generate,
        Empty,
        &[],
        "now, in seconds since 1970",
        "<@timestamp/>",
        "1797051600",
    ),
    t(
        "timestamp_ms",
        C::Generate,
        Empty,
        &[],
        "now, in milliseconds since 1970",
        "<@timestamp_ms/>",
        "1797051600000",
    ),
    t(
        "date",
        C::Generate,
        Empty,
        &[opt("format", "%Y-%m-%dT%H:%M:%SZ")],
        "now in UTC: %Y %m %d %H %M %S %s (epoch) %%",
        "<@date('%Y-%m-%d')/>",
        "2026-12-12",
    ),
    t(
        "range",
        C::Generate,
        Empty,
        &[req("from"), req("to"), opt("separator", ",")],
        "the numbers from..to (at most 100 000)",
        "<@range(1,3)/>",
        "1,2,3",
    ),
    // ---- variables
    t(
        "set",
        C::Variables,
        Wrap,
        &[req("name")],
        "store the content in a variable and output it",
        "<@set(id)>42</@set>",
        "42",
    ),
    t(
        "let",
        C::Variables,
        Wrap,
        &[req("name")],
        "store the content in a variable, output nothing",
        "<@let(id)>42</@let><@get(id)/>",
        "42",
    ),
    t(
        "get",
        C::Variables,
        Empty,
        &[req("name")],
        "a variable's value",
        "<@get(id)/>",
        "42",
    ),
    t(
        "raw",
        C::Variables,
        Wrap,
        &[],
        "the content as written, tags not evaluated",
        "<@raw><@base64>x</@base64></@raw>",
        "<@base64>x</@base64>",
    ),
];

/// A tag by name (lower case).
pub fn info(name: &str) -> Option<&'static TagInfo> {
    TAGS.iter().find(|t| t.name == name)
}

/// The error for a name that is not a tag, with a hint.
pub(crate) fn unknown(name: &str) -> TagError {
    let hint = match name {
        "md5" | "sha1" | "hmac_md5" | "hmac_sha1" => {
            return TagError::new(format!(
                "<@{name}> is not available (MD5 and SHA-1 need a dependency that is not approved); use sha256"
            ));
        }
        "urldecode" | "d_urlencode" => " (decode with d_url)".to_string(),
        "ascii2hex" | "ascii_hex" => " (use hex)".to_string(),
        "hex2ascii" | "d_ascii_hex" => " (use d_hex)".to_string(),
        _ => {
            let close: Vec<&str> = TAGS
                .iter()
                .map(|t| t.name)
                .filter(|t| t.contains(name) || name.contains(t))
                .take(4)
                .collect();
            if close.is_empty() {
                String::new()
            } else {
                format!(" (did you mean {}?)", close.join(", "))
            }
        }
    };
    TagError::new(format!(
        "<@{name}> is not a tag{hint}; `oxytalon transform tags` lists them"
    ))
}

pub(crate) fn check_args(info: &TagInfo, args: &[String]) -> Result<(), String> {
    let min = info.args.iter().filter(|a| a.required).count();
    let max = info.args.len();
    if args.len() < min || args.len() > max {
        let names: Vec<String> = info
            .args
            .iter()
            .map(|a| {
                if a.required {
                    a.name.to_string()
                } else {
                    format!("[{}]", a.name)
                }
            })
            .collect();
        return Err(if max == 0 {
            "takes no arguments".to_string()
        } else {
            format!("takes ({}), {} given", names.join(", "), args.len())
        });
    }
    Ok(())
}

fn num(args: &[String], i: usize, what: &str) -> Result<i64, String> {
    let a = args.get(i).map(|s| s.trim()).unwrap_or("");
    a.parse::<i64>()
        .map_err(|_| format!("{what} must be a whole number, not {a:?}"))
}

fn count(args: &[String], i: usize, what: &str, max: usize) -> Result<usize, String> {
    let n = num(args, i, what)?;
    if n < 0 || n as u64 > max as u64 {
        return Err(format!("{what} must be between 0 and {max}"));
    }
    Ok(n as usize)
}

fn utf8(input: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(input).map_err(|e| {
        format!(
            "needs text, and the content is not UTF-8 at byte {}",
            e.valid_up_to()
        )
    })
}

/// Characters of valid UTF-8, single bytes otherwise, so binary input
/// still gets an escape per byte.
enum Unit {
    Char(char),
    Byte(u8),
}

fn units(input: &[u8]) -> Vec<Unit> {
    let mut out = Vec::new();
    for chunk in input.utf8_chunks() {
        out.extend(chunk.valid().chars().map(Unit::Char));
        out.extend(chunk.invalid().iter().map(|&b| Unit::Byte(b)));
    }
    out
}

fn code(u: &Unit) -> u32 {
    match u {
        Unit::Char(c) => *c as u32,
        Unit::Byte(b) => u32::from(*b),
    }
}

fn each_unit(input: &[u8], f: impl Fn(u32) -> String) -> Vec<u8> {
    units(input)
        .iter()
        .map(|u| f(code(u)))
        .collect::<String>()
        .into_bytes()
}

fn codec(op: Op, input: &[u8], cx: &mut Cx) -> Result<Vec<u8>, String> {
    let out = oxytalon_codec::run(op, input).map_err(|e| e.to_string())?;
    cx.notes.extend(
        out.notes
            .into_iter()
            .map(|n| format!("{}: {n}", op.label())),
    );
    Ok(out.bytes)
}

fn hmac<D: Digest>(key: &[u8], msg: &[u8], block: usize) -> Vec<u8> {
    let mut k = if key.len() > block {
        D::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = D::new();
    inner.update(&ipad);
    inner.update(msg);
    let ih = inner.finalize();
    let mut outer = D::new();
    outer.update(&opad);
    outer.update(&ih[..]);
    outer.finalize().to_vec()
}

fn random(cx: &mut Cx, alphabet: &[u8], n: usize) -> Vec<u8> {
    (0..n)
        .map(|_| alphabet[(cx.next_u64() % alphabet.len() as u64) as usize])
        .collect()
}

/// `input` (JSON) as a message of `type_name`, through the schemas the
/// caller supplied.
fn protobuf(cx: &Cx, type_name: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    let type_name = type_name.trim();
    if type_name.is_empty() {
        return Err("needs a message type, such as <@grpc(pkg.HelloRequest)>".into());
    }
    let Some(messages) = &cx.messages else {
        return Err(format!(
            "no gRPC schemas to encode {type_name} with (store one with `oxytalon grpc schema add`, and keep the api module on)"
        ));
    };
    messages.0.encode(type_name, input)
}

/// Most characters a generating tag makes.
const MAX_GENERATED: usize = 1024 * 1024;

pub(crate) fn apply(
    name: &str,
    args: &[String],
    input: &[u8],
    cx: &mut Cx,
) -> Result<Vec<u8>, String> {
    let a = |i: usize| args.get(i).map(String::as_str);
    Ok(match name {
        // ---- encode
        "base64" => text::base64_encode(input, false),
        "base64url" => text::base64_encode(input, true),
        "urlencode" => text::url_encode_component(input),
        "urlencode_plus" => {
            let mut out = Vec::with_capacity(input.len());
            for part in input.split(|&b| b == b' ').enumerate() {
                if part.0 > 0 {
                    out.push(b'+');
                }
                out.extend(text::url_encode_component(part.1));
            }
            out
        }
        "urlencode_all" => input
            .iter()
            .map(|b| format!("%{b:02X}"))
            .collect::<String>()
            .into_bytes(),
        "urlencode_unicode" => each_unit(input, |c| {
            if c > 0xffff {
                let mut units = [0u16; 2];
                char::from_u32(c)
                    .map(|ch| {
                        ch.encode_utf16(&mut units)
                            .iter()
                            .map(|u| format!("%u{u:04x}"))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                format!("%u{c:04x}")
            }
        }),
        "hex" => {
            let sep = a(0).unwrap_or("");
            input
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(sep)
                .into_bytes()
        }
        "hex_escape" => text::js_encode(input, text::JsStyle::AllBytes),
        "octal_escape" => input
            .iter()
            .map(|b| format!("\\{b:03o}"))
            .collect::<String>()
            .into_bytes(),
        "unicode_escape" => text::js_encode(input, text::JsStyle::AllUnicode),
        "js_string" => text::js_encode(input, text::JsStyle::Minimal),
        "html_entities" => text::html_encode(input),
        "html_hex_entities" => each_unit(input, |c| format!("&#x{c:x};")),
        "html_dec_entities" => each_unit(input, |c| format!("&#{c};")),
        "css_escape" => each_unit(input, |c| format!("\\{c:x} ")),
        "binary" => {
            let sep = a(0).unwrap_or(" ");
            input
                .iter()
                .map(|b| format!("{b:08b}"))
                .collect::<Vec<_>>()
                .join(sep)
                .into_bytes()
        }
        "workflow" => {
            let name = a(0).unwrap_or("");
            let Some(w) = &cx.workflows else {
                return Err("no saved workflows to run here".into());
            };
            w.0.run(name, input)?
        }
        "protobuf" => protobuf(cx, a(0).unwrap_or(""), input)?,
        "grpc" => {
            let message = protobuf(cx, a(0).unwrap_or(""), input)?;
            let len = u32::try_from(message.len())
                .map_err(|_| "the message is too large for a gRPC frame".to_string())?;
            let mut out = Vec::with_capacity(message.len() + 5);
            out.push(0);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&message);
            out
        }
        // ---- decode
        "d_base64" => {
            let url = input.iter().any(|b| matches!(b, b'-' | b'_'));
            let c = if url { Codec::Base64Url } else { Codec::Base64 };
            codec(Op::decode(c), input, cx)?
        }
        "d_base64url" => codec(Op::decode(Codec::Base64Url), input, cx)?,
        "d_url" => codec(Op::decode(Codec::Url), input, cx)?,
        "d_url_plus" => {
            let spaced: Vec<u8> = input
                .iter()
                .map(|&b| if b == b'+' { b' ' } else { b })
                .collect();
            codec(Op::decode(Codec::Url), &spaced, cx)?
        }
        "d_hex" => {
            let clean: Vec<u8> = input
                .iter()
                .copied()
                .filter(|b| !matches!(b, b',' | b':' | b'-'))
                .collect();
            codec(Op::decode(Codec::Hex), &clean, cx)?
        }
        "d_js" => codec(Op::decode(Codec::Js), input, cx)?,
        "d_octal_escape" => d_octal(input)?,
        "d_html" => codec(Op::decode(Codec::Html), input, cx)?,
        "d_css_escape" => d_css(input)?,
        "d_binary" => d_binary(input)?,
        "auto_decode" => {
            let max = match a(0) {
                Some(_) => count(args, 0, "max_steps", 50)?,
                None => 10,
            };
            let steps = oxytalon_codec::smart_chain(input, max);
            if steps.is_empty() {
                cx.notes.push("auto_decode: nothing to decode".into());
                input.to_vec()
            } else {
                let labels: Vec<String> = steps.iter().map(|(g, _)| g.op.label()).collect();
                cx.notes
                    .push(format!("auto_decode: {}", labels.join(" → ")));
                steps
                    .last()
                    .map(|(_, o)| o.bytes.clone())
                    .unwrap_or_default()
            }
        }
        // ---- convert
        "uppercase" => case(input, char::to_uppercase),
        "lowercase" => case(input, char::to_lowercase),
        "random_case" => {
            let mut out = Vec::with_capacity(input.len());
            for &b in input {
                out.push(if b.is_ascii_alphabetic() {
                    if cx.next_u64() & 1 == 1 {
                        b.to_ascii_uppercase()
                    } else {
                        b.to_ascii_lowercase()
                    }
                } else {
                    b
                });
            }
            out
        }
        "reverse" => {
            let mut us = units(input);
            us.reverse();
            let mut out = Vec::with_capacity(input.len());
            for u in us {
                match u {
                    Unit::Char(c) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
                    Unit::Byte(b) => out.push(b),
                }
            }
            out
        }
        "length" => input.len().to_string().into_bytes(),
        "dec2hex" => {
            let s = utf8(input)?.trim();
            let n: u128 = s
                .parse()
                .map_err(|_| format!("{s:?} is not a decimal number"))?;
            format!("{n:x}").into_bytes()
        }
        "hex2dec" => {
            let s = utf8(input)?.trim();
            let s = s
                .strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .unwrap_or(s);
            let n =
                u128::from_str_radix(s, 16).map_err(|_| format!("{s:?} is not a hex number"))?;
            n.to_string().into_bytes()
        }
        "to_charcodes" => {
            let sep = a(0).unwrap_or(",");
            units(input)
                .iter()
                .map(|u| code(u).to_string())
                .collect::<Vec<_>>()
                .join(sep)
                .into_bytes()
        }
        "from_charcodes" => {
            let s = utf8(input)?;
            let mut out = String::new();
            for n in s
                .split(|c: char| !c.is_ascii_digit())
                .filter(|p| !p.is_empty())
            {
                let v: u32 = n.parse().map_err(|_| format!("{n} is too large"))?;
                out.push(char::from_u32(v).ok_or_else(|| format!("{v} is not a character"))?);
            }
            out.into_bytes()
        }
        "fromcharcode" => {
            let codes: Vec<String> = utf8(input)?.encode_utf16().map(|u| u.to_string()).collect();
            format!("String.fromCharCode({})", codes.join(",")).into_bytes()
        }
        "sql_char" => {
            let codes: Vec<u32> = units(input).iter().map(code).collect();
            let each = |f: &dyn Fn(u32) -> String, sep: &str| {
                codes.iter().map(|&c| f(c)).collect::<Vec<_>>().join(sep)
            };
            let list = codes
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            match a(0).unwrap_or("mysql").to_ascii_lowercase().as_str() {
                "mysql" => format!("CHAR({list})"),
                "sqlite" => format!("char({list})"),
                "mssql" => each(
                    &|c| {
                        if c > 255 {
                            format!("NCHAR({c})")
                        } else {
                            format!("CHAR({c})")
                        }
                    },
                    "+",
                ),
                "oracle" | "postgres" | "postgresql" => each(&|c| format!("CHR({c})"), "||"),
                d => {
                    return Err(format!(
                        "unknown dialect {d:?}; one of mysql, mssql, oracle, postgres, sqlite"
                    ));
                }
            }
            .into_bytes()
        }
        // ---- string
        "repeat" => {
            let n = count(args, 0, "count", cx.limits.max_output)?;
            if input.len().saturating_mul(n) > cx.limits.max_output {
                return Err(format!(
                    "the output would be larger than {} bytes",
                    cx.limits.max_output
                ));
            }
            input.repeat(n)
        }
        "substring" => {
            let us = units(input);
            let len = us.len() as i64;
            let fix = |v: i64| if v < 0 { (len + v).max(0) } else { v.min(len) };
            let start = fix(num(args, 0, "start")?);
            let end = match a(1) {
                Some(_) => fix(num(args, 1, "end")?),
                None => len,
            };
            let mut out = Vec::new();
            for u in us.iter().take(end.max(start) as usize).skip(start as usize) {
                match u {
                    Unit::Char(c) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
                    Unit::Byte(b) => out.push(*b),
                }
            }
            out
        }
        "replace" => {
            let find = a(0).unwrap_or("").as_bytes();
            let with = a(1).unwrap_or("").as_bytes();
            if find.is_empty() {
                return Err("find must not be empty".into());
            }
            let mut out = Vec::with_capacity(input.len());
            let mut i = 0;
            while i < input.len() {
                if input[i..].starts_with(find) {
                    out.extend_from_slice(with);
                    i += find.len();
                } else {
                    out.push(input[i]);
                    i += 1;
                }
            }
            out
        }
        "regex_replace" => {
            let re = regex::bytes::RegexBuilder::new(a(0).unwrap_or(""))
                .size_limit(1 << 20)
                .build()
                .map_err(|e| format!("bad pattern: {e}"))?;
            re.replace_all(input, a(1).unwrap_or("").as_bytes())
                .into_owned()
        }
        "trim" => input.trim_ascii().to_vec(),
        // ---- hash
        "sha224" => text::hex_encode(&sha2::Sha224::digest(input)),
        "sha256" => text::hex_encode(&sha2::Sha256::digest(input)),
        "sha384" => text::hex_encode(&sha2::Sha384::digest(input)),
        "sha512" => text::hex_encode(&sha2::Sha512::digest(input)),
        "hmac_sha256" => text::hex_encode(&hmac::<sha2::Sha256>(
            a(0).unwrap_or("").as_bytes(),
            input,
            64,
        )),
        "hmac_sha512" => text::hex_encode(&hmac::<sha2::Sha512>(
            a(0).unwrap_or("").as_bytes(),
            input,
            128,
        )),
        // ---- compress
        "gzip" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(input)
                .and_then(|_| e.finish())
                .map_err(|e| e.to_string())?
        }
        "deflate" => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(input)
                .and_then(|_| e.finish())
                .map_err(|e| e.to_string())?
        }
        "d_gzip" => codec(Op::decode(Codec::Gzip), input, cx)?,
        "d_deflate" => codec(Op::decode(Codec::Deflate), input, cx)?,
        // ---- generate
        "random_num" => random(cx, b"0123456789", count(args, 0, "length", MAX_GENERATED)?),
        "random_alpha" => random(
            cx,
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            count(args, 0, "length", MAX_GENERATED)?,
        ),
        "random_alnum" => random(
            cx,
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            count(args, 0, "length", MAX_GENERATED)?,
        ),
        "random_hex" => random(
            cx,
            b"0123456789abcdef",
            count(args, 0, "length", MAX_GENERATED)?,
        ),
        "random_from" => {
            let chars: Vec<char> = a(0).unwrap_or("").chars().collect();
            if chars.is_empty() {
                return Err("characters must not be empty".into());
            }
            let n = count(args, 1, "length", MAX_GENERATED)?;
            (0..n)
                .map(|_| chars[(cx.next_u64() % chars.len() as u64) as usize])
                .collect::<String>()
                .into_bytes()
        }
        "uuid" => {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&cx.next_u64().to_be_bytes());
            b[8..].copy_from_slice(&cx.next_u64().to_be_bytes());
            b[6] = (b[6] & 0x0f) | 0x40;
            b[8] = (b[8] & 0x3f) | 0x80;
            let h = String::from_utf8(text::hex_encode(&b)).unwrap_or_default();
            format!(
                "{}-{}-{}-{}-{}",
                &h[..8],
                &h[8..12],
                &h[12..16],
                &h[16..20],
                &h[20..]
            )
            .into_bytes()
        }
        "timestamp" => cx.now_ms.div_euclid(1000).to_string().into_bytes(),
        "timestamp_ms" => cx.now_ms.to_string().into_bytes(),
        "date" => date(
            a(0).unwrap_or("%Y-%m-%dT%H:%M:%SZ"),
            cx.now_ms.div_euclid(1000),
        )?
        .into_bytes(),
        "range" => {
            let (from, to) = (num(args, 0, "from")?, num(args, 1, "to")?);
            let sep = a(2).unwrap_or(",");
            let n = (to - from).unsigned_abs() + 1;
            if n > 100_000 {
                return Err("a range holds at most 100 000 numbers".into());
            }
            let step = if to >= from { 1 } else { -1 };
            (0..n as i64)
                .map(|i| (from + i * step).to_string())
                .collect::<Vec<_>>()
                .join(sep)
                .into_bytes()
        }
        // ---- variables
        "set" | "let" => {
            let var = var_name(a(0).unwrap_or(""))?;
            cx.vars.insert(var, input.to_vec());
            if name == "set" {
                input.to_vec()
            } else {
                Vec::new()
            }
        }
        "get" => {
            let var = var_name(a(0).unwrap_or(""))?;
            cx.vars
                .get(&var)
                .cloned()
                .ok_or_else(|| format!("variable {var:?} is not set (set it earlier with <@set({var})> or <@let({var})>)"))?
        }
        "raw" => input.to_vec(),
        other => return Err(format!("{other} has no implementation")),
    })
}

fn var_name(s: &str) -> Result<String, String> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if ok {
        Ok(s.to_string())
    } else {
        Err(format!(
            "{s:?} is not a variable name (letters, digits, _ and -)"
        ))
    }
}

fn case<I: Iterator<Item = char>>(input: &[u8], f: impl Fn(char) -> I) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.utf8_chunks() {
        for c in chunk.valid().chars() {
            for u in f(c) {
                out.extend_from_slice(u.encode_utf8(&mut [0; 4]).as_bytes());
            }
        }
        out.extend_from_slice(chunk.invalid());
    }
    out
}

fn d_octal(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\' {
            let digits = input[i + 1..]
                .iter()
                .take(3)
                .take_while(|b| (b'0'..=b'7').contains(b))
                .count();
            if digits > 0 {
                let v = input[i + 1..i + 1 + digits]
                    .iter()
                    .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
                if v > 255 {
                    return Err(format!(
                        "\\{} at byte {i} is above 255",
                        String::from_utf8_lossy(&input[i + 1..i + 1 + digits])
                    ));
                }
                out.push(v as u8);
                i += 1 + digits;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    Ok(out)
}

fn d_css(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    let s = String::from_utf8_lossy(input);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            let digits = b[i + 1..]
                .iter()
                .take(6)
                .take_while(|c| c.is_ascii_hexdigit())
                .count();
            if digits > 0 {
                let hex = &s[i + 1..i + 1 + digits];
                let v = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
                i += 1 + digits;
                if b.get(i) == Some(&b' ') {
                    i += 1;
                }
                continue;
            }
            if let Some(c) = s[i + 1..].chars().next() {
                out.push(c);
                i += 1 + c.len_utf8();
                continue;
            }
        }
        let c = s[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(c);
        i += c.len_utf8();
    }
    Ok(out.into_bytes())
}

fn d_binary(input: &[u8]) -> Result<Vec<u8>, String> {
    let bits: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace() && *b != b',')
        .collect();
    if let Some(p) = bits.iter().position(|b| !matches!(b, b'0' | b'1')) {
        return Err(format!("{:?} is not a binary digit", bits[p] as char));
    }
    if !bits.len().is_multiple_of(8) {
        return Err(format!(
            "{} binary digits is not a whole number of bytes",
            bits.len()
        ));
    }
    Ok(bits
        .chunks(8)
        .map(|c| c.iter().fold(0u8, |acc, b| acc << 1 | (b - b'0')))
        .collect())
}

/// Days since 1970-01-01 to (year, month, day); Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn date(format: &str, secs: i64) -> Result<String, String> {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    let mut out = String::new();
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str(&format!("{y:04}")),
            Some('m') => out.push_str(&format!("{m:02}")),
            Some('d') => out.push_str(&format!("{d:02}")),
            Some('H') => out.push_str(&format!("{:02}", rem / 3600)),
            Some('M') => out.push_str(&format!("{:02}", rem % 3600 / 60)),
            Some('S') => out.push_str(&format!("{:02}", rem % 60)),
            Some('s') => out.push_str(&secs.to_string()),
            Some('%') => out.push('%'),
            Some(o) => {
                return Err(format!(
                    "%{o} is not a date field; use %Y %m %d %H %M %S %s %%"
                ));
            }
            None => return Err("the format ends with %".into()),
        }
    }
    Ok(out)
}
