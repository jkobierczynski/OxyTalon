//! A WSDL request builder for OxyTalon.
//!
//! It loads a WSDL with the documents it imports, lists its SOAP operations
//! and writes the request for one, with example values that fit its schema:
//! a start for Replay and the Intruder. It adds a **WSDL tab** to load,
//! build and send, and a **WSDL tab** on every captured flow whose response
//! holds one.
//!
//! A WSDL is often larger than a command's parameters may be, so the
//! commands keep it in the project's `storage` and name it by its id. The
//! reading and writing is in [`wsdl_core`].

#![no_std]
extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::OnceCell;

oxytalon_extension_sdk::runtime!();
oxytalon_extension_sdk::wit_bindgen::generate!({
    runtime_path: "oxytalon_extension_sdk::wit_bindgen::rt",
    path: "../../wit",
    inline: "
        package local:wsdl;
        world wsdl {
            import oxytalon:extension/storage@0.1.0;
            import oxytalon:extension/http-send@0.1.0;
            export oxytalon:extension/command@0.1.0;
            export oxytalon:extension/ui@0.1.0;
        }
    ",
    with: {
        "oxytalon:extension/storage@0.1.0": generate,
        "oxytalon:extension/http-send@0.1.0": generate,
        "oxytalon:extension/command@0.1.0": generate,
        "oxytalon:extension/ui@0.1.0": generate,
    },
});

use oxytalon::extension::{http_send, storage};
use oxytalon_extension_sdk::json::{self, Json};
use oxytalon_extension_sdk::ui;
use wsdl_core::{Doc, MARK, Options, Service, url};

/// The manifest's `max_sends` of `fetch`.
const MAX_FETCHES: usize = 25;
/// The host cuts a response body here, and a cut document is not XML.
const MAX_DOCUMENT: usize = 1 << 20;
/// Text of one WSDL and its imports: building reads all of it, within the
/// work the host allows one call.
const MAX_TOTAL: usize = 1 << 20;
const MAX_LOADED: usize = 20;
/// The host takes 64 KiB of parameters, and a button sends the whole form.
const MAX_FORM_TEXT: usize = 56 << 10;
/// Options in a choice.
const MAX_CHOICES: usize = 100;
const MAX_SHOWN_BODY: usize = 64 << 10;

/// Where the namespaces that everybody imports are described: known here,
/// and never the target's.
const KNOWN: [&str; 2] = ["://schemas.xmlsoap.org/", "://www.w3.org/"];

struct Ext;

// ---- helpers ---------------------------------------------------------------

/// A parameter: from the view's `form` object, else given directly.
fn param<'a>(params: &'a Json, name: &str) -> Option<&'a Json> {
    params
        .get("form")
        .and_then(|f| f.get(name))
        .or_else(|| params.get(name))
}

fn text<'a>(params: &'a Json, name: &str) -> &'a str {
    param(params, name).and_then(Json::as_str).unwrap_or("")
}

fn flag(params: &Json, name: &str) -> bool {
    param(params, name).and_then(Json::as_bool).unwrap_or(false)
}

fn strings(items: &[String]) -> Json {
    Json::Arr(items.iter().map(|s| Json::str(s.as_str())).collect())
}

fn num(n: usize) -> Json {
    Json::Num(n as f64)
}

/// `text` cut to at most `max` bytes, between characters.
fn cut(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

// ---- the loaded WSDLs ------------------------------------------------------

fn stored(key: &str) -> Option<String> {
    String::from_utf8(storage::get(key)?).ok()
}

/// The list of loaded WSDLs, or of one's operations.
fn stored_list(key: &str) -> Vec<Json> {
    match stored(key).and_then(|t| json::parse(&t).ok()) {
        Some(Json::Arr(items)) => items,
        _ => Vec::new(),
    }
}

fn id_of(entry: &Json) -> usize {
    entry.get("id").and_then(Json::as_f64).unwrap_or(0.0) as usize
}

fn label(entry: &Json) -> String {
    let s = |k| entry.get_str(k).unwrap_or("");
    let from = if s("url").is_empty() {
        "pasted"
    } else {
        s("url")
    };
    format!("{}: {} ({})", id_of(entry), s("title"), cut(from, 200))
}

/// The WSDL `source` names, by id or by its label; the newest without one.
fn find<'j>(index: &'j [Json], source: &str) -> Result<&'j Json, String> {
    let wanted = source.split(':').next().unwrap_or("").trim();
    if wanted.is_empty() {
        return index.last().ok_or("no WSDL is loaded".to_string());
    }
    index
        .iter()
        .find(|e| id_of(e).to_string() == wanted)
        .ok_or_else(|| format!("no loaded WSDL has the id {wanted:?}"))
}

fn forget(entry: &Json) {
    let id = id_of(entry);
    for n in 0..entry.get("documents").and_then(Json::as_f64).unwrap_or(0.0) as usize {
        storage::delete(&format!("doc/{id}/{n}"));
    }
    storage::delete(&format!("ops/{id}"));
}

/// Keep a WSDL (`docs`: the address and content of each document, the WSDL
/// first, and `texts` the same as text) and say what it offers.
fn keep(docs: &[(&str, Doc)], texts: &[&str], problems: &[String]) -> Result<Json, String> {
    let (title, ops) = {
        let service = Service::new(docs)?;
        let ops: Vec<Json> = service
            .operations()
            .iter()
            .map(|o| {
                Json::obj(vec![
                    ("id", Json::str(o.id.as_str())),
                    ("soap", Json::str(o.soap)),
                    ("address", Json::str(o.address)),
                ])
            })
            .collect();
        (service.title().to_string(), ops)
    };
    if ops.is_empty() {
        let why = problems.first().map(|p| format!(" ({p})"));
        return Err(format!(
            "this WSDL has no SOAP operations{}",
            why.unwrap_or_default()
        ));
    }

    let mut index = stored_list("index");
    let from = docs[0].0;
    // The same address again is the same WSDL, read anew.
    if let Some(i) = index
        .iter()
        .position(|e| !from.is_empty() && e.get_str("url") == Some(from))
    {
        forget(&index.remove(i));
    }
    if index.len() >= MAX_LOADED {
        return Err(format!("{MAX_LOADED} WSDLs are loaded; remove one first"));
    }
    let id = index.iter().map(id_of).max().unwrap_or(0) + 1;
    for (n, ((address, _), text)) in docs.iter().zip(texts).enumerate() {
        storage::set(
            &format!("doc/{id}/{n}"),
            format!("{address}\n{text}").as_bytes(),
        )?;
    }
    let count = ops.len();
    let ops = Json::Arr(ops);
    storage::set(&format!("ops/{id}"), ops.to_string().as_bytes())?;
    index.push(Json::obj(vec![
        ("id", num(id)),
        ("title", Json::str(cut(&title, 100))),
        ("url", Json::str(from)),
        ("operations", num(count)),
        ("documents", num(docs.len())),
        ("problems", strings(problems)),
    ]));
    storage::set("index", Json::Arr(index).to_string().as_bytes())?;
    Ok(Json::obj(vec![
        ("source", Json::str(id.to_string())),
        ("title", Json::str(title)),
        ("documents", num(docs.len())),
        ("problems", strings(problems)),
        ("operations", ops),
    ]))
}

// ---- commands --------------------------------------------------------------

/// Fetch one document, following redirects. Gives the address it was found
/// at and its text.
fn fetch_one(
    address: &str,
    own: &str,
    headers: &[String],
    left: &mut usize,
) -> Result<(String, String), String> {
    let mut at = address.to_string();
    for _ in 0..4 {
        if *left == 0 {
            return Err(format!("not read: {MAX_FETCHES} requests were sent"));
        }
        // Cookies and tokens are for the WSDL's own server.
        let same = url::origin(&at) == url::origin(own);
        let raw = wsdl_core::get(&at, if same { headers } else { &[] })?;
        *left -= 1;
        let r = http_send::send(&at, raw.as_bytes())?;
        if (300..400).contains(&r.status) {
            let head = String::from_utf8_lossy(&r.head);
            let to = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("location"));
            if let Some((_, to)) = to {
                at = url::join(&at, to.trim());
                continue;
            }
        }
        if r.status != 200 {
            return Err(format!("the server answered {}", r.status));
        }
        if r.body.len() >= MAX_DOCUMENT {
            return Err("it is over 1 MiB, the most an extension is given".to_string());
        }
        let text = match String::from_utf8(r.body) {
            Ok(t) => t,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        };
        return Ok((at, text));
    }
    Err("too many redirects".to_string())
}

fn fetch(p: &Json) -> Result<Json, String> {
    let address = text(p, "wsdl_url").trim();
    if address.is_empty() {
        return Err("give the URL of the WSDL".to_string());
    }
    let headers = wsdl_core::header_lines(text(p, "headers"))?;
    let mut left = MAX_FETCHES;
    // Each document is read once: `docs` borrow the texts kept here.
    let read: [OnceCell<(String, String)>; MAX_FETCHES] = Default::default();
    let main = fetch_one(address, address, &headers, &mut left)
        .map_err(|e| format!("cannot read {address}: {e}"))?;
    let (own, main) = read[0].get_or_init(|| main);
    let mut places = read[1..].iter();
    let doc = Doc::parse(main)?;
    let mut total = main.len();
    let mut wanted = wsdl_core::imports(own, &doc);
    let mut docs = vec![(own.as_str(), doc)];
    let mut texts = vec![main.as_str()];
    let mut problems = Vec::new();
    let mut next = 0;
    while next < wanted.len() {
        let address = wanted[next].clone();
        next += 1;
        if KNOWN.iter().any(|k| address.contains(k)) {
            continue;
        }
        let got = fetch_one(&address, own, &headers, &mut left).and_then(|(_, text)| {
            if total + text.len() > MAX_TOTAL {
                return Err("not read: over 1 MiB with the documents before it".to_string());
            }
            total += text.len();
            let place = places.next().ok_or("too many documents")?;
            let (address, text) = place.get_or_init(|| (address.clone(), text));
            docs.push((address, Doc::parse(text)?));
            texts.push(text);
            Ok(())
        });
        if let Err(e) = got {
            problems.push(format!("{address}: {e}"));
            continue;
        }
        let (address, doc) = &docs[docs.len() - 1];
        for f in wsdl_core::imports(address, doc) {
            if f != *own && !wanted.contains(&f) {
                wanted.push(f);
            }
        }
    }
    keep(&docs, &texts, &problems)
}

fn load(p: &Json) -> Result<Json, String> {
    let wsdl = text(p, "wsdl").trim();
    if wsdl.is_empty() {
        return Err("paste a WSDL first".to_string());
    }
    let address = text(p, "wsdl_url").trim();
    let docs = [(address, Doc::parse(wsdl)?)];
    let missing: Vec<String> = wsdl_core::imports(address, &docs[0].1)
        .into_iter()
        .filter(|i| !KNOWN.iter().any(|k| i.contains(k)))
        .map(|i| format!("{i}: imported, not read"))
        .collect();
    keep(&docs, &[wsdl], &missing)
}

/// The operations of one WSDL whose id contains `filter`, any case.
fn operations(id: usize, filter: &str) -> Vec<Json> {
    let filter = filter.trim().to_lowercase();
    let mut ops = stored_list(&format!("ops/{id}"));
    ops.retain(|o| {
        o.get_str("id")
            .unwrap_or("")
            .to_lowercase()
            .contains(&filter)
    });
    ops
}

fn list(p: &Json) -> Result<Json, String> {
    let index = stored_list("index");
    if index.is_empty() {
        return Ok(Json::obj(vec![
            ("loaded", Json::Arr(Vec::new())),
            ("operations", Json::Arr(Vec::new())),
        ]));
    }
    let id = id_of(find(&index, text(p, "source"))?);
    Ok(Json::obj(vec![
        ("source", Json::str(id.to_string())),
        ("operations", Json::Arr(operations(id, text(p, "filter")))),
        ("loaded", Json::Arr(index)),
    ]))
}

fn build(p: &Json) -> Result<Json, String> {
    let index = stored_list("index");
    let entry = find(&index, text(p, "source"))?;
    let id = id_of(entry);
    let count = entry.get("documents").and_then(Json::as_f64).unwrap_or(0.0) as usize;
    let docs: Vec<String> = (0..count)
        .filter_map(|n| stored(&format!("doc/{id}/{n}")))
        .collect();
    let parsed = docs
        .iter()
        .filter_map(|d| d.split_once('\n'))
        .map(|(address, text)| Ok((address, Doc::parse(text)?)))
        .collect::<Result<Vec<_>, String>>()?;
    let service = Service::new(&parsed)?;
    let ops = service.operations();
    let wanted = text(p, "operation").trim();
    let op = ops
        .iter()
        .find(|o| o.id == wanted)
        .or_else(|| ops.iter().find(|o| o.name == wanted))
        .ok_or_else(|| format!("this WSDL has no operation {wanted:?}"))?;
    let endpoint = text(p, "endpoint").trim();
    let mut built = service.build(
        op,
        &Options {
            endpoint,
            headers: text(p, "headers"),
            optional: flag(p, "optional"),
            marked: flag(p, "marked"),
        },
    )?;
    // A WSDL often names an internal or another server.
    let from = entry.get_str("url").unwrap_or("");
    if let (Some((_, a, _)), Some((_, b, _))) = (url::split(from), url::split(&built.url))
        && endpoint.is_empty()
        && !a.eq_ignore_ascii_case(b)
    {
        built.notes.insert(
            0,
            format!("the WSDL came from {a} but names the endpoint {b}; give another endpoint if that is not the one to test"),
        );
    }
    Ok(Json::obj(vec![
        ("operation", Json::str(op.id.as_str())),
        ("soap", Json::str(op.soap)),
        ("url", Json::Str(built.url)),
        ("raw", Json::Str(built.raw)),
        ("notes", strings(&built.notes)),
    ]))
}

fn send(p: &Json) -> Result<Json, String> {
    let to = text(p, "url").trim();
    let raw = text(p, "raw");
    if to.is_empty() || raw.trim().is_empty() {
        return Err("build a request first".to_string());
    }
    if raw.contains(MARK) {
        return Err(format!(
            "the request holds {MARK} markers, which are for the Intruder; build it without them to send it"
        ));
    }
    let raw = wsdl_core::on_the_wire(raw)?;
    let r = http_send::send(to, raw.as_bytes())?;
    let body = String::from_utf8_lossy(&r.body);
    let shown = cut(&body, MAX_SHOWN_BODY);
    Ok(Json::obj(vec![
        ("status", num(usize::from(r.status))),
        ("head", Json::str(String::from_utf8_lossy(&r.head))),
        ("body", Json::str(shown)),
        ("body_cut", Json::Bool(shown.len() < body.len())),
        ("flow", Json::Num(r.flow_id as f64)),
    ]))
}

fn remove(p: &Json) -> Result<Json, String> {
    let mut index = stored_list("index");
    let source = text(p, "source");
    if source.is_empty() {
        return Err("name the WSDL to remove".to_string());
    }
    let id = id_of(find(&index, source)?);
    index.retain(|e| {
        let gone = id_of(e) == id;
        if gone {
            forget(e);
        }
        !gone
    });
    storage::set("index", Json::Arr(index).to_string().as_bytes())?;
    Ok(Json::obj(vec![("removed", Json::str(id.to_string()))]))
}

impl exports::oxytalon::extension::command::Guest for Ext {
    fn run(name: String, params: String) -> Result<String, String> {
        let p = json::parse(&params).unwrap_or(Json::Null);
        let run = match name.as_str() {
            "fetch" => fetch,
            "load" => load,
            "list" => list,
            "build" => build,
            "send" => send,
            "remove" => remove,
            other => return Err(format!("unknown command: {other}")),
        };
        run(&p).map(|o| o.to_string())
    }
}

// ---- views -----------------------------------------------------------------

impl exports::oxytalon::extension::ui::Guest for Ext {
    fn render(view: String, context: String) -> Result<String, String> {
        let ctx = json::parse(&context).unwrap_or(Json::Null);
        match view.as_str() {
            "workbench" => Ok(workbench(&ctx).to_string()),
            "flow" => Ok(flow(&ctx).to_string()),
            other => Err(format!("unknown view: {other}")),
        }
    }
}

/// What the last command gave, when it was one of `commands`.
fn output<'a>(ctx: &'a Json, commands: &[&str]) -> Option<&'a Json> {
    let r = ctx.get("result")?;
    r.get("output")
        .filter(|_| commands.contains(&r.get_str("command").unwrap_or("")))
        .filter(|_| r.get("ok") == Some(&Json::Bool(true)))
}

fn error(ctx: &Json) -> Option<Json> {
    let r = ctx.get("result")?;
    (r.get("ok") == Some(&Json::Bool(false))).then(|| {
        let e = r.get_str("error").unwrap_or("the command failed");
        ui::text_styled(format!("Error: {e}"), "error")
    })
}

fn muted_list(o: &Json, key: &str) -> Vec<Json> {
    let items = o.get(key).and_then(Json::as_array).unwrap_or(&[]);
    items
        .iter()
        .filter_map(Json::as_str)
        .map(|s| ui::text_styled(format!("• {s}"), "muted"))
        .collect()
}

fn workbench(ctx: &Json) -> Json {
    let index = stored_list("index");
    let loaded = output(ctx, &["fetch", "load"]);
    let mut nodes = vec![ui::heading("WSDL request builder")];
    nodes.extend(error(ctx));
    if let Some(o) = loaded {
        let n = |k: &str| o.get(k).and_then(Json::as_array).map_or(0, <[Json]>::len);
        nodes.push(ui::text_styled(
            format!(
                "Loaded {}: {} operations.",
                o.get_str("title").unwrap_or(""),
                n("operations")
            ),
            "strong",
        ));
        if n("problems") > 0 {
            nodes.push(ui::text(
                "These documents are missing, so requests may be incomplete:",
            ));
            nodes.extend(muted_list(o, "problems"));
        }
    }
    if !index.is_empty() {
        nodes.extend(building(ctx, &index, loaded));
        nodes.push(ui::separator());
    }

    // What was just loaded needs no pasted text any more.
    let pasted = if loaded.is_some() {
        ""
    } else {
        text(ctx, "wsdl")
    };
    let mut loading = vec![ui::input("wsdl_url", "WSDL URL", text(ctx, "wsdl_url"))];
    if index.is_empty() {
        loading.push(headers(ctx));
    }
    loading.extend([
        ui::text_styled(
            "The extra headers, such as a Cookie, are sent to the WSDL's own server only, and are written into the requests built.",
            "muted",
        ),
        ui::button("Fetch the WSDL and its imports", "fetch", None),
        ui::separator(),
        ui::text_styled(
            "Or paste it, up to about 60 KB. Documents it imports are not read; fetch it by URL for those.",
            "muted",
        ),
        ui::editor("wsdl", "", pasted),
        ui::button("Load the pasted WSDL", "load", None),
    ]);
    let title = if index.is_empty() {
        "Load a WSDL"
    } else {
        "Load another WSDL"
    };
    nodes.push(ui::group(title, loading));
    ui::column(nodes)
}

fn headers(ctx: &Json) -> Json {
    ui::textarea("headers", "Extra headers", text(ctx, "headers"))
}

/// Pick an operation, build its request and send it.
fn building(ctx: &Json, index: &[Json], loaded: Option<&Json>) -> Vec<Json> {
    let mut nodes = Vec::new();
    let source = match loaded {
        Some(o) => o.get_str("source").unwrap_or(""),
        None => text(ctx, "source"),
    };
    let Some(entry) = find(index, source).ok().or(index.last()) else {
        return nodes;
    };
    let labels: Vec<String> = index.iter().map(label).collect();
    let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
    nodes.push(ui::row(vec![
        ui::choice("source", "WSDL", &labels, label(entry)),
        ui::button("Show its operations", "list", None),
        ui::button("Remove it", "remove", None),
    ]));

    let filter = if loaded.is_some() {
        ""
    } else {
        text(ctx, "filter")
    };
    nodes.push(ui::input("filter", "Only operations with", filter));
    let ops = operations(id_of(entry), filter);
    if ops.is_empty() {
        nodes.push(ui::text_styled("No operation has that text.", "muted"));
        return nodes;
    }
    if ops.len() > MAX_CHOICES {
        nodes.push(ui::text_styled(
            format!(
                "The first {MAX_CHOICES} of {} are listed; fill in a text above and press Show its operations for the others.",
                ops.len()
            ),
            "muted",
        ));
    }
    let names: Vec<&str> = ops
        .iter()
        .take(MAX_CHOICES)
        .filter_map(|o| o.get_str("id"))
        .collect();
    let chosen = match text(ctx, "operation") {
        o if names.contains(&o) => o,
        _ => names[0],
    };
    nodes.push(ui::choice("operation", "Operation", &names, chosen));
    nodes.push(ui::input(
        "endpoint",
        "Endpoint (blank: the one in the WSDL)",
        text(ctx, "endpoint"),
    ));
    nodes.push(headers(ctx));
    nodes.push(ui::checkbox(
        "optional",
        "Also write optional elements and attributes",
        flag(ctx, "optional"),
    ));
    nodes.push(ui::checkbox(
        "marked",
        &format!("Put {MARK} markers around the values, for the Intruder"),
        flag(ctx, "marked"),
    ));
    nodes.push(ui::button("Build the request", "build", None));

    let built = output(ctx, &["build"]);
    let from = |k: &str| built.map_or(text(ctx, k), |o| o.get_str(k).unwrap_or(""));
    let (to, raw) = (from("url"), from("raw"));
    if !raw.is_empty() {
        nodes.push(ui::separator());
        nodes.extend(built.map_or(Vec::new(), |o| muted_list(o, "notes")));
        nodes.push(ui::input("url", "Send to", to));
        if Json::str(raw).to_string().len() > MAX_FORM_TEXT {
            nodes.push(ui::text_styled(
                "This request is too large to edit and send here. Copy it into Replay.",
                "error",
            ));
            nodes.push(ui::code(cut(raw, 250 << 10)));
            return nodes;
        }
        nodes.push(ui::editor("raw", "Request", raw));
        nodes.push(ui::button("Send", "send", None));
    }
    if let Some(o) = output(ctx, &["send"]) {
        let n = |k: &str| o.get(k).and_then(Json::as_f64).unwrap_or(0.0) as i64;
        nodes.push(ui::text_styled(
            format!("Status {} (flow {} in History)", n("status"), n("flow")),
            "strong",
        ));
        nodes.push(ui::code(format!(
            "{}{}",
            o.get_str("head").unwrap_or(""),
            o.get_str("body").unwrap_or("")
        )));
        if o.get("body_cut") == Some(&Json::Bool(true)) {
            nodes.push(ui::text_styled("The rest is in History.", "muted"));
        }
    }
    nodes
}

fn flow(ctx: &Json) -> Json {
    let nothing = Json::Null;
    let flow = ctx.get("flow").unwrap_or(&nothing);
    let address = flow.get_str("url").unwrap_or("");
    let side = |k: &str| flow.get(k).unwrap_or(&nothing);
    let body = side("response").get_str("body").unwrap_or("");
    let whole = side("response").get("body_cut") != Some(&Json::Bool(true));

    let mut nodes = Vec::new();
    nodes.extend(error(ctx));
    if let Some(o) = output(ctx, &["fetch", "load"]) {
        nodes.push(ui::text_styled(
            format!(
                "Loaded {}. Open the WSDL tab of the main window to build its requests.",
                o.get_str("title").unwrap_or("")
            ),
            "strong",
        ));
        nodes.extend(muted_list(o, "problems"));
    }

    // Again as the browser fetched it, with its session.
    let head = side("request").get_str("head").unwrap_or("");
    let session: Vec<&str> = head
        .lines()
        .filter(|l| {
            let name = l.split(':').next().unwrap_or("").trim();
            name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("authorization")
        })
        .collect();
    let again = ui::button(
        "Fetch it with its imports",
        "fetch",
        Some(Json::obj(vec![
            ("wsdl_url", Json::str(address)),
            ("headers", Json::str(session.join("\n"))),
        ])),
    );
    if !whole {
        nodes.push(ui::text(
            "This WSDL is too large to read from the flow; fetch it again to use it.",
        ));
        nodes.push(again);
        return ui::column(nodes);
    }
    let docs = match Doc::parse(body.trim()) {
        Ok(d) => [(address, d)],
        Err(e) => {
            nodes.push(ui::text_styled(format!("Not a WSDL: {e}."), "muted"));
            return ui::column(nodes);
        }
    };
    let service = match Service::new(&docs) {
        Ok(s) => s,
        Err(e) => {
            nodes.push(ui::text_styled(format!("Cannot use this: {e}."), "muted"));
            return ui::column(nodes);
        }
    };
    let ops = service.operations();
    let imports = wsdl_core::imports(address, &docs[0].1);
    nodes.push(ui::text(format!(
        "{}: {} SOAP operations, {} imported documents.",
        service.title(),
        ops.len(),
        imports.len()
    )));
    let mut buttons = Vec::new();
    if !ops.is_empty() && Json::str(body).to_string().len() < MAX_FORM_TEXT {
        buttons.push(ui::button(
            "Load it as it is (sends nothing)",
            "load",
            Some(Json::obj(vec![
                ("wsdl_url", Json::str(address)),
                ("wsdl", Json::str(body)),
            ])),
        ));
    }
    buttons.push(again);
    nodes.push(ui::row(buttons));
    if !ops.is_empty() {
        let rows: Vec<(&str, &str)> = ops
            .iter()
            .take(500)
            .map(|o| (o.id.as_str(), o.address))
            .collect();
        nodes.push(ui::kv(&rows));
    }
    ui::column(nodes)
}

export!(Ext);
