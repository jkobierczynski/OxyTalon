# Transform tags

Hackvertor-style tags that transform the text they wrap, written straight
into a request. Tags nest and run inside out, so layers of URL, base64, HTML
and hex encoding read in the order they are peeled off:

```text
POST /api HTTP/1.1
Host: shop.test
Content-Length: 0

data=<@urlencode><@base64>{"user":"<@d_hex>61646d696e</@d_hex>","n":"<@random_num(6)/>"}</@base64></@urlencode>
```

The tag engine is `crates/transform` (`oxytalon-transform`, pure, no I/O).
Tag names follow Hackvertor's where one exists, so tags people already know
work as written.

## Where tags are expanded

Opt-in per send: Replay (`transform` on a send), the Fuzzer (`transform` on a
job: payloads are placed first, so `<@base64>§x§</@base64>` encodes each
payload) and races (each copy on its own). Tags run before a session
profile prepares the request and before scope is checked, so scope is judged
on what actually goes out. The flow keeps the request as written in
`original_request` and a hook note `transform expanded` with the tag count.
A tag error sends nothing. The `transform` module (on by default) switches it
off for a project.

How to ask for it:

| Client | Send with tags | Preview | Tag list |
| --- | --- | --- | --- |
| API | `transform` on `SendReplay`, `StartFuzz`, `StartRace` | `ExpandTransform` | `ListTransformTags` |
| CLI | `replay send --transform`, `fuzz start --transform`, `race --transform` | `oxytalon transform expand TEXT [--in FILE] [--request] [--check] [--var NAME=VALUE] [--seed N] [--raw]` | `oxytalon transform tags [NAME] [--category C]` |
| MCP | `transform` on `replay_send`, `fuzz_start`, `race_start` | `transform_expand` | `transform_tags_list` |
| Desktop | Replay's **expand tags** switch, the Fuzzer's **Expand transform tags** (fuzz and race) | the **Transform** view | the Transform view's tag list; **Tags ▾** in the Replay and Fuzzer editors |

The preview is a read: nothing is sent, stored or audited. With `--request`
(`request` in the API) it expands a raw request exactly as a send does, head
and body apart with `Content-Length` following the body. A tag error comes
back with its byte offset (`error`, `error_position`, `error_tag`; the CLI
exits 2 with the message).

In the desktop app, the **Transform** view (`--view transform`) has an input
editor and its expansion below it, previewed as you type (or with **Expand**),
as text or as a raw request, with variables and a seed for the generators. A
tag error names its byte and **Go to** selects it. The tag list on the right,
by category with a filter and each tag's example on hover, wraps the input's
selection in the tag clicked. The Replay and Fuzzer request editors have a
**Tags ▾** menu that does the same; required arguments are inserted as their
names, to be replaced.

![The Transform view](screenshots/desktop/transform.png)

## gRPC messages as JSON

`<@grpc(pkg.HelloRequest)>{"name":"x"}</@grpc>` turns JSON into a framed gRPC
message (the 5-byte prefix, uncompressed) of that type, and
`<@protobuf(type)>` into the bare protobuf message. The JSON is the proto3
mapping (`oxytalon grpc schema show ID --message TYPE` prints an example), and
payloads and other tags go inside it, so the Fuzzer and the active scanner
can work on readable fields. The type comes from the project's stored gRPC
models (`oxytalon grpc schema add`, `oxytalon grpc reflect`): the first model
that has it encodes it. Without one, or with the `api` module off, the tag
fails and says so; `--check` needs no schema. A payload that leaves the JSON
invalid is a tag error, so that request is not sent.

## Syntax

- `<@name>content</@name>`: a tag around content, which may hold more tags.
- `<@name(1, 'a b', "c")>`: arguments, bare or quoted. In a quoted argument,
  a backslash before the quote or before another backslash stands for that
  character; every other backslash is kept, so regexes stay as written.
- `<@name/>`, `<@name(args)/>`: a tag that takes no content (generators, `get`).
- `<@raw>content</@raw>`: the content as written; tags in it are not run.
- Everything works on bytes: binary content (`<@d_hex>00ff</@d_hex>`) stays exact.
- `<@` that is not followed by a name and `>`, `/>` or `(` is ordinary text.
  A well-formed tag with an unknown name, a closing tag that does not match,
  a tag left open, or a wrong argument is an error that names the byte
  offset: a typo never goes out as literal text.
- Variables: `<@set(name)>v</@set>` stores and outputs `v`, `<@let(name)>v</@let>`
  stores without output, `<@get(name)/>` reads. They are evaluated in
  document order; reading a variable that is not set is an error.
- In a request (`expand_request`) the head and the body are expanded
  separately (a tag cannot span the blank line; variables set in the head are
  seen in the body), and `Content-Length` follows the body unless the request
  is chunked or the caller asks to keep it.
- Bounds: 16 MiB of output, 64 levels of nesting, 10 000 tags per input.
- MD5 and SHA-1 are not available (their crates are not approved); `sha*`
  and `hmac_sha*` are.

## Tags

<!-- tags:start -->
<!-- Generated from the code: OXYTALON_BLESS=1 cargo test -p oxytalon-transform catalog -->

### encode

| Tag | Arguments | What it does | Example | Gives |
|---|---|---|---|---|
| `base64` |  | base64 (+/ alphabet, padded) | `<@base64>admin</@base64>` | `YWRtaW4=` |
| `base64url` |  | base64url (-_ alphabet, no padding) | `<@base64url>?>?</@base64url>` | `Pz4_` |
| `urlencode` |  | URL-encode all but A-Z a-z 0-9 - . _ ~ | `<@urlencode>a b&c</@urlencode>` | `a%20b%26c` |
| `urlencode_plus` |  | form encoding: space as +, the rest as urlencode | `<@urlencode_plus>a b&c</@urlencode_plus>` | `a+b%26c` |
| `urlencode_all` |  | every byte as %XX | `<@urlencode_all>ab</@urlencode_all>` | `%61%62` |
| `urlencode_unicode` |  | every character as %uXXXX (IIS style) | `<@urlencode_unicode><a</@urlencode_unicode>` | `%u003c%u0061` |
| `hex` | [separator] | ASCII hex, two lower-case digits per byte | `<@hex(' ')>ab</@hex>` | `61 62` |
| `hex_escape` |  | every byte as \xNN | `<@hex_escape>ab</@hex_escape>` | `\x61\x62` |
| `octal_escape` |  | every byte as \NNN | `<@octal_escape>ab</@octal_escape>` | `\141\142` |
| `unicode_escape` |  | every character as \uXXXX | `<@unicode_escape>ab</@unicode_escape>` | `\u0061\u0062` |
| `js_string` |  | JavaScript string escapes, only where needed | `<@js_string>it's</@js_string>` | `it\'s` |
| `html_entities` |  | &amp; &lt; > " ' as entities | `<@html_entities><b></@html_entities>` | `&lt;b&gt;` |
| `html_hex_entities` |  | every character as &amp;#xNN; | `<@html_hex_entities><a</@html_hex_entities>` | `&#x3c;&#x61;` |
| `html_dec_entities` |  | every character as &amp;#NN; | `<@html_dec_entities><a</@html_dec_entities>` | `&#60;&#97;` |
| `css_escape` |  | every character as a CSS escape \HH followed by a space | `<@css_escape>ab</@css_escape>` | `\61 \62 ` |
| `binary` | [separator] = `' '` | every byte as eight binary digits | `<@binary>ab</@binary>` | `01100001 01100010` |
| `protobuf` | type | JSON to a protobuf message of a stored gRPC schema's type | `<@hex><@protobuf(pkg.Hello)>{"name":"a"}</@protobuf></@hex>` | `0a0161` |
| `grpc` | type | JSON to a framed gRPC message (5-byte prefix, uncompressed) of a stored schema's type | `<@hex><@grpc(pkg.Hello)>{"name":"a"}</@grpc></@hex>` | `00000000030a0161` |

### decode

| Tag | Arguments | What it does | Example | Gives |
|---|---|---|---|---|
| `d_base64` |  | decode base64 (either alphabet, padding optional) | `<@d_base64>YWRtaW4=</@d_base64>` | `admin` |
| `d_base64url` |  | decode base64url | `<@d_base64url>Pz4_</@d_base64url>` | `?>?` |
| `d_url` |  | decode %XX (+ stays +) | `<@d_url>a%20b</@d_url>` | `a b` |
| `d_url_plus` |  | decode form encoding (+ is a space) | `<@d_url_plus>a+b%21</@d_url_plus>` | `a b!` |
| `d_hex` |  | decode ASCII hex (whitespace, 0x and separators , : - skipped) | `<@d_hex>61 62</@d_hex>` | `ab` |
| `d_js` |  | decode JavaScript escapes: \xNN \uXXXX \u{...} \n ... | `<@d_js>\x61\u0062</@d_js>` | `ab` |
| `d_octal_escape` |  | decode \NNN octal escapes | `<@d_octal_escape>\141\142</@d_octal_escape>` | `ab` |
| `d_html` |  | decode HTML entities | `<@d_html>&lt;&#x61;</@d_html>` | `<a` |
| `d_css_escape` |  | decode CSS \HH escapes | `<@d_css_escape>\61 \62 </@d_css_escape>` | `ab` |
| `d_binary` |  | decode groups of eight binary digits | `<@d_binary>01100001 01100010</@d_binary>` | `ab` |
| `auto_decode` | [max_steps] = `'10'` | peel off layers of encoding as the Decoder's smart decode guesses them | `<@auto_decode>JTNDYQ==</@auto_decode>` | `<a` |

### convert

| Tag | Arguments | What it does | Example | Gives |
|---|---|---|---|---|
| `uppercase` |  | upper case (ASCII and Unicode) | `<@uppercase>select</@uppercase>` | `SELECT` |
| `lowercase` |  | lower case | `<@lowercase>SELECT</@lowercase>` | `select` |
| `random_case` |  | each letter upper or lower case at random | `<@random_case>select</@random_case>` | `sElEcT` |
| `reverse` |  | characters in reverse order | `<@reverse>abc</@reverse>` | `cba` |
| `length` |  | the content's length in bytes | `<@length>abc</@length>` | `3` |
| `dec2hex` |  | a decimal number in hex | `<@dec2hex>255</@dec2hex>` | `ff` |
| `hex2dec` |  | a hex number in decimal | `<@hex2dec>ff</@hex2dec>` | `255` |
| `to_charcodes` | [separator] = `','` | each character's code point in decimal | `<@to_charcodes>ab</@to_charcodes>` | `97,98` |
| `from_charcodes` |  | decimal code points (any separator) to text | `<@from_charcodes>97,98</@from_charcodes>` | `ab` |
| `fromcharcode` |  | a JavaScript String.fromCharCode(...) expression | `<@fromcharcode>ab</@fromcharcode>` | `String.fromCharCode(97,98)` |
| `sql_char` | [dialect] = `'mysql'` | the text as a SQL character expression: mysql, mssql, oracle, postgres or sqlite | `<@sql_char(mssql)>ab</@sql_char>` | `CHAR(97)+CHAR(98)` |
| `workflow` | name | run a saved workflow on the content (its payload) and take its output: for an application's own encoding; it must not send or run commands | `<@workflow(app-encode)>abc</@workflow>` | `cba` |

### string

| Tag | Arguments | What it does | Example | Gives |
|---|---|---|---|---|
| `repeat` | count | the content repeated | `<@repeat(3)>a</@repeat>` | `aaa` |
| `substring` | start, [end] | characters from start up to end (counted from 0; negative counts from the end) | `<@substring(1,3)>abcd</@substring>` | `bc` |
| `replace` | find, with | every occurrence of find replaced | `<@replace(' ','/**/')>a b</@replace>` | `a/**/b` |
| `regex_replace` | pattern, with | every regex match replaced ($1 for groups) | `<@regex_replace('(\d+)','[$1]')>a12</@regex_replace>` | `a[12]` |
| `trim` |  | white space removed from both ends | `<@trim> a </@trim>` | `a` |

### hash

| Tag | Arguments | What it does | Example | Gives |
|---|---|---|---|---|
| `sha224` |  | SHA-224, hex | `<@sha224>a</@sha224>` | `abd37534c7d9a2efb9465de931cd7055ffdb8879563ae98078d6d6d5` |
| `sha256` |  | SHA-256, hex | `<@sha256>a</@sha256>` | `ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb` |
| `sha384` |  | SHA-384, hex | `<@sha384>a</@sha384>` | `54a59b9f22b0b80880d8427e548b7c23abd873486e1f035dce9cd697e85175033caa88e6d57bc35efae0b5afd3145f31` |
| `sha512` |  | SHA-512, hex | `<@sha512>a</@sha512>` | `1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f5302860c652bf08d560252aa5e74210546f369fbbbce8c12cfc7957b2652fe9a75` |
| `hmac_sha256` | key | HMAC-SHA256 with key, hex | `<@hmac_sha256('key')>msg</@hmac_sha256>` | `2d93cbc1be167bcb1637a4a23cbff01a7878f0c50ee833954ea5221bb1b8c628` |
| `hmac_sha512` | key | HMAC-SHA512 with key, hex | `<@hmac_sha512('key')>msg</@hmac_sha512>` | `1e4b55b925ccc28ed90d9d18fc2393fcbe164c0d84e67e173cc5aa486b7afc106633c66bdc309076f5f8d9fdbbb62456f894f2c23377fbcc12f4ab2940eb6d70` |

### compress

| Tag | Arguments | What it does | Example | Gives |
|---|---|---|---|---|
| `gzip` |  | gzip (binary; wrap in base64 or hex to send as text) | `<@base64><@gzip>a</@gzip></@base64>` | `H4sIAAAAAAAA/0sEAEO+t+gBAAAA` |
| `d_gzip` |  | gunzip | `<@d_gzip><@d_base64>H4sIAAAAAAAA/0sEAEO+t+gBAAAA</@d_base64></@d_gzip>` | `a` |
| `deflate` |  | zlib deflate (binary) | `<@base64><@deflate>a</@deflate></@base64>` | `eJxLBAAAYgBi` |
| `d_deflate` |  | inflate (zlib or raw deflate) | `<@d_deflate><@d_base64>eJxLBAAAYgBi</@d_base64></@d_deflate>` | `a` |

### generate

| Tag | Arguments | What it does | Example | Gives |
|---|---|---|---|---|
| `random_num` | length | random decimal digits | `<@random_num(4)/>` | `4821` |
| `random_alpha` | length | random letters | `<@random_alpha(4)/>` | `kQzE` |
| `random_alnum` | length | random letters and digits | `<@random_alnum(4)/>` | `a9Xq` |
| `random_hex` | length | random lower-case hex digits | `<@random_hex(4)/>` | `3fa0` |
| `random_from` | characters, length | random characters from the ones given | `<@random_from('ab',4)/>` | `abba` |
| `uuid` |  | a random version 4 UUID (not for secrets) | `<@uuid/>` | `1b4e28ba-2fa1-41d2-883f-0016d3cca427` |
| `timestamp` |  | now, in seconds since 1970 | `<@timestamp/>` | `1797051600` |
| `timestamp_ms` |  | now, in milliseconds since 1970 | `<@timestamp_ms/>` | `1797051600000` |
| `date` | [format] = `'%Y-%m-%dT%H:%M:%SZ'` | now in UTC: %Y %m %d %H %M %S %s (epoch) %% | `<@date('%Y-%m-%d')/>` | `2026-12-12` |
| `range` | from, to, [separator] = `','` | the numbers from..to (at most 100 000) | `<@range(1,3)/>` | `1,2,3` |

### variables

| Tag | Arguments | What it does | Example | Gives |
|---|---|---|---|---|
| `set` | name | store the content in a variable and output it | `<@set(id)>42</@set>` | `42` |
| `let` | name | store the content in a variable, output nothing | `<@let(id)>42</@let><@get(id)/>` | `42` |
| `get` | name | a variable's value | `<@get(id)/>` | `42` |
| `raw` |  | the content as written, tags not evaluated | `<@raw><@base64>x</@base64></@raw>` | `<@base64>x</@base64>` |
<!-- tags:end -->
