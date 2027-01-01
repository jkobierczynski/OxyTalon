//! What people, scripts and programs rely on in OxyTalon: the calls and
//! fields of the API, the commands and options of the command line, the MCP
//! tools and their inputs, the names used in queries, rules and workflows,
//! and the extension interface.
//!
//! `compat/contract/` holds the list as the release named in each file had
//! it. Within a major version nothing may go away and nothing may become
//! required. A new release is added with
//! `OXYTALON_BLESS=1 cargo test -p oxytalon --bin oxytalon contract`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use clap::{ArgAction, CommandFactory};
use serde_json::Value;

/// One line: `has`, the owner and what it has, or `needs`, the owner and
/// what a caller must give.
type Facts = BTreeSet<String>;

fn has(f: &mut Facts, owner: &str, what: impl std::fmt::Display) {
    f.insert(format!("has\t{owner}\t{what}"));
}

fn needs(f: &mut Facts, owner: &str, what: impl std::fmt::Display) {
    f.insert(format!("needs\t{owner}\t{what}"));
}

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

// --- The five lists -------------------------------------------------------

fn api() -> Facts {
    use prost_types::field_descriptor_proto::Label;
    let fds = protox::compile(
        ["oxytalon/v1/oxytalon.proto"],
        [repo("crates/api/proto").as_path()],
    )
    .unwrap();
    fn message(f: &mut Facts, scope: &str, m: &prost_types::DescriptorProto) {
        let owner = format!("{scope}{}", m.name());
        has(f, &owner, "message");
        for d in &m.field {
            let kind = match d.type_name() {
                "" => d.r#type().as_str_name().replace("TYPE_", "").to_lowercase(),
                name => name.trim_start_matches('.').to_owned(),
            };
            let label = match d.label() {
                Label::Repeated => "repeated ",
                _ if d.proto3_optional() => "optional ",
                _ => "",
            };
            let of = match d.oneof_index {
                Some(i) if !d.proto3_optional() => {
                    format!(" in {}", m.oneof_decl[i as usize].name())
                }
                _ => String::new(),
            };
            let what = format!("{} {label}{kind} {}{of}", d.number(), d.name());
            has(f, &owner, what);
        }
        let inner = format!("{owner}.");
        m.nested_type.iter().for_each(|n| message(f, &inner, n));
        m.enum_type.iter().for_each(|e| list(f, &inner, e));
    }
    fn list(f: &mut Facts, scope: &str, e: &prost_types::EnumDescriptorProto) {
        for v in &e.value {
            let owner = format!("{scope}{}", e.name());
            has(f, &owner, format!("{} {}", v.number(), v.name()));
        }
    }
    let mut f = Facts::new();
    for file in fds.file.iter().filter(|x| x.package() == "oxytalon.v1") {
        file.message_type
            .iter()
            .for_each(|m| message(&mut f, "", m));
        file.enum_type.iter().for_each(|e| list(&mut f, "", e));
        for s in &file.service {
            for m in &s.method {
                let stream = |on: bool| if on { "stream " } else { "" };
                let what = format!(
                    "{} ({}{}) returns ({}{})",
                    m.name(),
                    stream(m.client_streaming()),
                    m.input_type(),
                    stream(m.server_streaming()),
                    m.output_type()
                );
                has(&mut f, s.name(), what);
            }
        }
    }
    f
}

fn cli() -> Facts {
    fn command(f: &mut Facts, path: &str, c: &clap::Command, root: bool) {
        has(f, path, "command");
        c.get_all_aliases()
            .for_each(|a| has(f, path, format!("alias {a}")));
        let args = c.get_arguments().filter(|a| root || !a.is_global_set());
        for a in args {
            let name = match (a.get_long(), a.get_short(), a.get_index()) {
                (Some(l), _, _) => format!("--{l}"),
                (None, Some(s), _) => format!("-{s}"),
                (None, None, i) => format!("argument {}", i.unwrap_or_default()),
            };
            let takes = a.get_action().takes_values();
            let kind = if takes { "value" } else { "switch" };
            has(f, path, format!("{name} ({kind})"));
            for l in a.get_all_aliases().unwrap_or_default() {
                has(f, path, format!("{name} or --{l}"));
            }
            if let (Some(_), Some(s)) = (a.get_long(), a.get_short()) {
                has(f, path, format!("{name} or -{s}"));
            }
            if let Some(e) = a.get_env() {
                has(f, path, format!("{name} from {}", e.to_string_lossy()));
            }
            let many = a.get_num_args().is_some_and(|n| n.max_values() > 1);
            if many || matches!(a.get_action(), ArgAction::Append | ArgAction::Count) {
                has(f, path, format!("{name} several times"));
            }
            if takes {
                if a.get_num_args().is_some_and(|n| n.min_values() == 0) {
                    has(f, path, format!("{name} without a value"));
                }
                for v in a.get_possible_values() {
                    for n in v.get_name_and_aliases() {
                        has(f, path, format!("{name} {n}"));
                    }
                }
            }
            if a.is_required_set() {
                needs(f, path, &name);
            }
        }
        for s in c.get_subcommands().filter(|s| s.get_name() != "help") {
            command(f, &format!("{path} {}", s.get_name()), s, false);
        }
    }
    let mut c = super::Cli::command();
    c.build();
    let mut f = Facts::new();
    command(&mut f, "oxytalon", &c, true);
    use oxytalon_model::ErrorCode::*;
    for code in [
        Internal,
        InvalidArgument,
        NotFound,
        OutOfScope,
        PermissionDenied,
        Conflict,
        PendingApproval,
        Locked,
    ] {
        let what = format!("{} is exit code {}", code.as_str(), code.exit_code());
        has(&mut f, "errors", what);
    }
    f
}

fn mcp() -> Facts {
    fn input(f: &mut Facts, tool: &str, path: &str, schema: &Value) {
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        let name = if path.is_empty() { "input" } else { path };
        match &schema["type"] {
            Value::String(t) => has(f, tool, format!("{name}: {t}")),
            t => {
                for t in list(t) {
                    has(f, tool, format!("{name}: {}", t.as_str().unwrap()));
                }
            }
        }
        for v in list(&schema["enum"]) {
            has(f, tool, format!("{name} = {v}"));
        }
        for v in list(&schema["required"]) {
            needs(f, tool, format!("{path}.{}", v.as_str().unwrap()));
        }
        for (k, v) in schema["properties"].as_object().into_iter().flatten() {
            has(f, tool, format!("{path}.{k}"));
            input(f, tool, &format!("{path}.{k}"), v);
        }
        if schema["items"].is_object() {
            input(f, tool, &format!("{path}[]"), &schema["items"]);
        }
        for k in ["oneOf", "anyOf", "allOf"] {
            for v in list(&schema[k]) {
                input(f, tool, path, &v);
            }
        }
    }
    let mut f = Facts::new();
    for t in oxytalon_mcp::tools::tools() {
        has(&mut f, t.name, "tool");
        if t.read_only {
            has(&mut f, t.name, "reads only");
        }
        input(&mut f, t.name, "", &t.input_schema);
    }
    f
}

fn names() -> Facts {
    use oxytalon_core::modules::ModuleChoice;
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("p");
    oxytalon_core::create_project_with(&project, &ModuleChoice::All).unwrap();
    let scope = oxytalon_core::SystemScopeSource::Fixed(oxytalon_model::SystemScope::Absent);
    let e = oxytalon_core::Engine::open(&project, scope, Default::default(), "test").unwrap();

    let mut f = Facts::new();
    let mut all = |owner: &str, names: Vec<String>| {
        assert!(!names.is_empty(), "{owner}");
        names.iter().for_each(|n| has(&mut f, owner, n));
    };
    // The list of fields is in what the parser says about an unknown one.
    let unknown = oxytalon_core::Query::parse("nosuchfield:1").unwrap_err();
    let unknown = unknown.to_string();
    let fields = unknown.split("(fields: ").nth(1).unwrap();
    let fields = fields.split(';').next().unwrap();
    all(
        "query field",
        fields.split(", ").map(str::to_owned).collect(),
    );
    for m in e.modules() {
        all("module", vec![m.id]);
        for v in m.views {
            all("view", vec![v.id]);
        }
    }
    all(
        "check",
        e.checks()
            .into_iter()
            .map(|c| c.info.id.to_string())
            .collect(),
    );
    let rules = e.active_rules().unwrap();
    all("active rule", rules.into_iter().map(|r| r.id).collect());
    all(
        "finding source",
        oxytalon_api::convert::FINDING_SOURCES
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    all(
        "codec",
        oxytalon_codec::Codec::ALL
            .iter()
            .map(|c| c.name().to_owned())
            .collect(),
    );
    let tags = e.transform_tags(None).unwrap();
    all(
        "transform tag",
        tags.iter().map(|t| t.name.to_string()).collect(),
    );
    let ids = |v: &Value, key: &str| -> Vec<String> {
        let rows = v.as_array().unwrap().iter();
        rows.map(|r| r[key].as_str().unwrap().to_owned()).collect()
    };
    all(
        "payload group",
        ids(&e.payload_groups().unwrap()["groups"], "id"),
    );
    all("workflow step", ids(&e.workflow_ports()["ops"], "op"));
    all(
        "log column",
        oxytalon_core::log_table::FIELDS
            .iter()
            .map(|c| c.0.to_string())
            .collect(),
    );
    f
}

fn extension() -> Facts {
    let wit = std::fs::read_to_string(repo("crates/ext/wit/extension.wit")).unwrap();
    let text: Vec<&str> = wit.lines().map(|l| l.split("//").next().unwrap()).collect();
    let text = text.join(" ");
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let (package, body) = text.split_once(';').unwrap();
    let mut f = Facts::new();
    has(&mut f, "package", package);
    // A component is checked against whole types and signatures, so each
    // stays exactly as it was; an interface that components export may not
    // get another function either, since older ones lack it.
    let exported: Vec<&str> = body
        .split("export ")
        .skip(1)
        .map(|s| s.split(';').next().unwrap())
        .collect();
    let (mut depth, mut owner, mut item) = (0, String::new(), String::new());
    for c in body.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth == 1 && c == '{' {
            owner = std::mem::take(&mut item).trim().to_owned();
            has(&mut f, &owner, "declared");
            continue;
        }
        if depth == 0 && c == '}' {
            item.clear();
            continue;
        }
        item.push(c);
        if depth == 1 && (c == ';' || c == '}') {
            let what = std::mem::take(&mut item).trim().to_owned();
            if what == ";" {
                continue;
            }
            let name = owner.strip_prefix("interface ").unwrap_or_default();
            if exported.contains(&name) && what.contains(": func(") {
                needs(&mut f, &owner, &what);
            }
            has(&mut f, &owner, what);
        }
    }
    f
}

// --- Comparing ------------------------------------------------------------

/// What `now` no longer gives to somebody who relied on `before`.
fn broken(before: &Facts, now: &Facts) -> Vec<String> {
    let owner = |l: &str| l.split('\t').nth(1).unwrap_or_default().to_owned();
    let owners: BTreeSet<String> = before.iter().map(|l| owner(l)).collect();
    let gone = before
        .iter()
        .filter(|l| l.starts_with("has\t") && !now.contains(*l))
        .map(|l| format!("gone\t{}", &l["has\t".len()..]));
    let needed = now
        .iter()
        .filter(|l| l.starts_with("needs\t") && !before.contains(*l))
        .filter(|l| owners.contains(&owner(l)))
        .map(|l| format!("needed\t{}", &l["needs\t".len()..]));
    gone.chain(needed).collect()
}

fn major(version: &str) -> &str {
    version.split('.').next().unwrap()
}

/// Lines of a file without comments and empty ones.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
}

/// Hold one list to the release before, or write it for a new release.
fn hold(name: &str, now: Facts) {
    let version = env!("CARGO_PKG_VERSION");
    let path = repo(&format!("compat/contract/{name}.txt"));
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let released = text
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("# OxyTalon "))
        .unwrap_or_default();
    if major(released) == major(version) {
        let before: Facts = lines(&text).map(str::to_owned).collect();
        let allowed = std::fs::read_to_string(repo("compat/allowed-breaks.txt")).unwrap();
        let allowed: BTreeSet<&str> = lines(&allowed).collect();
        let mut broken = broken(&before, &now);
        broken.retain(|b| !allowed.contains(format!("{name}\t{b}").as_str()));
        let list: Vec<String> = broken.iter().map(|b| format!("{name}\t{b}")).collect();
        assert!(
            broken.is_empty(),
            "this breaks what people and programs use since OxyTalon {released}. Keep the old \
             form beside the new one (docs/RELEASES.md, \"Compatibility\"). Where it must \
             break, for a security fix say, add these lines with the reason to \
             compat/allowed-breaks.txt:\n{}",
            list.join("\n")
        );
    }
    if released == version {
        return;
    }
    assert!(
        std::env::var_os("OXYTALON_BLESS").is_some(),
        "{} is of OxyTalon {released:?} and this is {version}: a new version records what it \
         promises with scripts/compat/release.sh",
        path.display()
    );
    let all: Vec<&str> = now.iter().map(String::as_str).collect();
    let text = format!("# OxyTalon {version}\n{}\n", all.join("\n"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
}

#[test]
fn the_api_keeps_what_it_has() {
    hold("api", api());
}

#[test]
fn the_command_line_keeps_what_it_has() {
    // The command tree is deeper than a test thread's stack in a debug build.
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(|| hold("cli", cli()))
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn the_mcp_tools_keep_what_they_have() {
    hold("mcp", mcp());
}

#[test]
fn names_stay() {
    hold("names", names());
}

#[test]
fn the_extension_interface_keeps_what_it_has() {
    hold("extension", extension());
}

#[test]
fn a_break_is_told_from_an_addition() {
    let facts = |l: &[&str]| -> Facts { l.iter().map(|s| s.to_string()).collect() };
    let before = facts(&[
        "has\tsend\tcommand",
        "has\tsend\t--to (value)",
        "needs\tsend\t--to",
    ]);
    let mut now = before.clone();
    now.extend(facts(&[
        "has\tsend\t--cc (value)",
        "has\tnew\tcommand",
        "needs\tnew\t--x",
    ]));
    assert!(broken(&before, &now).is_empty());
    // No longer required is no break either.
    now.remove("needs\tsend\t--to");
    assert!(broken(&before, &now).is_empty());

    now.insert("needs\tsend\t--cc".into());
    now.remove("has\tsend\t--to (value)");
    assert_eq!(
        broken(&before, &now),
        ["gone\tsend\t--to (value)", "needed\tsend\t--cc"]
    );
}

#[test]
fn the_lists_say_something() {
    let f = extension();
    assert!(
        f.contains("needs\tinterface passive-check\tcheck: func(ex: exchange) -> list<issue>;")
    );
    assert!(f.contains("has\tinterface settings\tget: func(name: string) -> option<string>;"));
    let f = mcp();
    assert!(f.contains("needs\tflow_get\t.id"), "{f:?}");
    let f = api();
    assert!(f.contains(
        "has\tOxyTalon\tStatus (.oxytalon.v1.StatusRequest) returns (.oxytalon.v1.StatusReply)"
    ));
}
