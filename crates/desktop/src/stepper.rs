//! The Stepper view's chain: a workflow of requests sent one after the
//! other, each followed by the values read from its answer. Window-free:
//! a definition is read into a [`Chain`] and written back with everything
//! the view does not show (policy limits, menu, parameters) kept.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

/// Variables every run has.
const INPUTS: [&str; 4] = ["request", "response", "target", "payload"];

/// Where a value is read from an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Json,
    Header,
    Cookie,
    Form,
    Meta,
    Regex,
}

impl Place {
    pub const ALL: [Place; 6] = [
        Place::Json,
        Place::Header,
        Place::Cookie,
        Place::Form,
        Place::Meta,
        Place::Regex,
    ];

    /// The step's field.
    fn key(self) -> &'static str {
        match self {
            Place::Json => "json",
            Place::Header => "header",
            Place::Cookie => "cookie",
            Place::Form => "form",
            Place::Meta => "meta",
            Place::Regex => "regex",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Place::Json => "JSON field",
            Place::Header => "Header",
            Place::Cookie => "Set-Cookie",
            Place::Form => "Form field",
            Place::Meta => "Meta tag",
            Place::Regex => "Regex",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Place::Json => "data.token",
            Place::Header => "X-Token",
            Place::Cookie => "sid",
            Place::Form => "csrf",
            Place::Meta => "csrf-token",
            Place::Regex => "id=([0-9]+)",
        }
    }
}

/// A value read from a step's answer (an `extract` step).
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    pub var: String,
    pub place: Place,
    /// The header, field, path or regex.
    pub at: String,
    /// For a header: a regex on its value, its group 1 the value.
    pub narrow: String,
    raw: Map<String, Value>,
}

impl Read {
    pub fn new(var: String) -> Read {
        Read {
            var,
            place: Place::Json,
            at: String::new(),
            narrow: String::new(),
            raw: Map::new(),
        }
    }

    /// From an `extract` step (also the one `WorkflowReading` answers).
    pub fn from_step(v: &Value) -> Option<Read> {
        let raw = v.as_object()?;
        let text = |k: &str| raw.get(k).and_then(Value::as_str);
        let place = Place::ALL.into_iter().find(|p| text(p.key()).is_some())?;
        let narrow = (place != Place::Regex)
            .then(|| text("regex"))
            .flatten()
            .unwrap_or_default();
        Some(Read {
            var: text("into").unwrap_or_default().into(),
            place,
            at: text(place.key()).unwrap_or_default().into(),
            narrow: narrow.into(),
            raw: raw.clone(),
        })
    }

    fn step(&self, from: &str) -> Value {
        let mut m = self.raw.clone();
        for p in Place::ALL {
            m.remove(p.key());
        }
        m.insert("op".into(), json!("extract"));
        m.insert("from".into(), json!(from));
        m.insert("into".into(), json!(self.var));
        m.insert(self.place.key().into(), json!(self.at));
        if self.place != Place::Regex && !self.narrow.is_empty() {
            m.insert("regex".into(), json!(self.narrow));
        }
        // The daemon takes the regex's first group by itself; a group chosen
        // for another regex may not exist in this one.
        if m.get("regex") != self.raw.get("regex") {
            m.remove("group");
        }
        if !m.contains_key("regex") || self.place != Place::Regex {
            m.remove("part");
        }
        Value::Object(m)
    }
}

/// One request of the chain (a `send` step) and the values read from its
/// answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub id: String,
    /// `https://host[:port]`.
    pub target: String,
    /// The request, with `{{name}}` where a value goes.
    pub request: String,
    pub reads: Vec<Read>,
    raw: Map<String, Value>,
}

impl Step {
    /// The variable that holds the answer.
    fn answer_var(&self) -> &str {
        self.raw
            .get("into")
            .and_then(Value::as_str)
            .unwrap_or(&self.id)
    }

    /// `GET /path`, for the step list.
    pub fn title(&self) -> String {
        let line = self.request.lines().next().unwrap_or_default();
        let line = line.rsplit_once(" HTTP/").map_or(line, |(l, _)| l).trim();
        if line.is_empty() {
            "(empty request)".into()
        } else {
            line.into()
        }
    }
}

/// A chain being edited.
#[derive(Debug, Clone, PartialEq)]
pub struct Chain {
    pub name: String,
    pub description: String,
    /// Cookies the answers set go into the later requests.
    pub cookies: bool,
    pub steps: Vec<Step>,
    base: Map<String, Value>,
}

impl Default for Chain {
    fn default() -> Chain {
        Chain {
            name: String::new(),
            description: String::new(),
            cookies: true,
            steps: Vec::new(),
            base: Map::new(),
        }
    }
}

impl Chain {
    /// Read a workflow definition. An error says why it is not a chain
    /// (it has branches, loops or other steps): the Workflows view edits
    /// those.
    pub fn from_definition(v: &Value) -> Result<Chain, String> {
        let mut base = v.as_object().cloned().ok_or("not a workflow")?;
        if v["connections"].as_array().is_some_and(|c| !c.is_empty()) {
            return Err("it has data connections".into());
        }
        let list = v["steps"].as_array().cloned().unwrap_or_default();
        let mut steps: Vec<Step> = Vec::new();
        for (i, s) in list.iter().enumerate() {
            let n = i + 1;
            let raw = s.as_object().ok_or("not a workflow")?;
            if raw.contains_key("if") || raw.contains_key("next") {
                return Err(format!("step {n} has a condition or a jump"));
            }
            let text = |k: &str| raw.get(k).and_then(Value::as_str).unwrap_or_default();
            match text("op") {
                "send" => steps.push(Step {
                    id: match text("id") {
                        "" => text("into").into(),
                        id => id.into(),
                    },
                    target: text("target").into(),
                    request: text("request").into(),
                    reads: Vec::new(),
                    raw: raw.clone(),
                }),
                "extract" => {
                    let last = steps
                        .last_mut()
                        .filter(|l| l.answer_var() == text("from"))
                        .ok_or(format!(
                            "step {n} reads something else than the answer before it"
                        ))?;
                    last.reads
                        .push(Read::from_step(s).ok_or(format!("step {n} reads nothing"))?);
                }
                op => return Err(format!("step {n} is a {op:?} step")),
            }
        }
        if steps.is_empty() {
            return Err("it sends no request".into());
        }
        base.remove("steps");
        Ok(Chain {
            name: v["name"].as_str().unwrap_or_default().into(),
            description: v["description"].as_str().unwrap_or_default().into(),
            cookies: v["cookies"].as_bool().unwrap_or(false),
            steps,
            base,
        })
    }

    /// The definition to save or run.
    pub fn definition(&self) -> Value {
        self.part(self.steps.len())
    }

    /// The definition of the first `count` steps ("run to here").
    pub fn part(&self, count: usize) -> Value {
        let steps = &self.steps[..count.min(self.steps.len())];
        let mut m = self.base.clone();
        let mut put = |k: &str, v: Value, keep: bool| {
            if keep {
                m.insert(k.into(), v);
            } else {
                m.remove(k);
            }
        };
        put("name", json!(self.name.trim()), true);
        let d = self.description.trim();
        put("description", json!(d), !d.is_empty());
        put("cookies", json!(true), self.cookies);
        put("max_sends", json!(steps.len()), true);
        if let Some(policy) = self.policy(steps) {
            put("policy", policy, true);
        }
        let mut out = Vec::new();
        for s in steps {
            let mut raw = s.raw.clone();
            let into = s.answer_var().to_string();
            raw.insert("op".into(), json!("send"));
            raw.insert("id".into(), json!(s.id));
            raw.insert("into".into(), json!(into));
            raw.insert("request".into(), json!(s.request));
            if s.target.trim().is_empty() {
                raw.remove("target");
            } else {
                raw.insert("target".into(), json!(s.target.trim()));
            }
            out.push(Value::Object(raw));
            out.extend(s.reads.iter().map(|r| r.step(&into)));
        }
        m.insert("steps".into(), Value::Array(out));
        Value::Object(m)
    }

    /// The policy, with the methods the requests use allowed. The default
    /// policy allows reads only; a person who writes a `POST` into a chain
    /// means it to be sent.
    fn policy(&self, steps: &[Step]) -> Option<Value> {
        let policy = self.base.get("policy").filter(|p| p.is_object());
        let mut allowed: Vec<String> = match policy.and_then(|p| p["methods"].as_array()) {
            Some(m) => m
                .iter()
                .filter_map(|v| Some(v.as_str()?.to_string()))
                .collect(),
            None => ["GET", "HEAD", "OPTIONS"].map(String::from).to_vec(),
        };
        let had = allowed.len();
        for s in steps {
            let method = s
                .request
                .split([' ', '\r', '\n'])
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase();
            if !method.is_empty()
                && method.bytes().all(|b| b.is_ascii_alphabetic())
                && !allowed.contains(&method)
            {
                allowed.push(method);
            }
        }
        if allowed.len() == had {
            return policy.cloned();
        }
        let mut p = policy.cloned().unwrap_or_else(|| json!({}));
        p["methods"] = json!(allowed);
        Some(p)
    }

    /// A step id no step has.
    fn free_id(&self) -> String {
        let taken: BTreeSet<&str> = self
            .steps
            .iter()
            .flat_map(|s| [s.id.as_str(), s.answer_var()])
            .chain(self.reads())
            .collect();
        (1..)
            .map(|n| format!("step{n}"))
            .find(|n| !taken.contains(n.as_str()))
            .unwrap_or_default()
    }

    fn reads(&self) -> impl Iterator<Item = &str> {
        self.steps
            .iter()
            .flat_map(|s| s.reads.iter().map(|r| r.var.as_str()))
    }

    /// A variable name no step uses, from `hint`.
    pub fn free_var(&self, hint: &str) -> String {
        let taken: BTreeSet<&str> = self
            .reads()
            .chain(self.steps.iter().map(Step::answer_var))
            .chain(INPUTS)
            .collect();
        if !taken.contains(hint) {
            return hint.into();
        }
        (2..)
            .map(|n| format!("{hint}_{n}"))
            .find(|n| !taken.contains(n.as_str()))
            .unwrap_or_default()
    }

    /// Add a request after the last one; its index.
    pub fn add(&mut self, target: &str, request: &str) -> usize {
        let id = self.free_id();
        self.steps.push(Step {
            raw: Map::new(),
            id,
            target: target.into(),
            request: request.into(),
            reads: Vec::new(),
        });
        self.steps.len() - 1
    }

    /// Copy a step after itself, without its reads (their names are taken).
    pub fn duplicate(&mut self, i: usize) {
        let mut s = self.steps[i].clone();
        s.id = self.free_id();
        s.raw.remove("into");
        s.raw.remove("pos");
        s.reads.clear();
        self.steps.insert(i + 1, s);
    }

    /// Append another chain (requests sent from History), its step and
    /// variable names changed where this one has them.
    pub fn append(&mut self, other: Chain) {
        if self.steps.is_empty() {
            let name = std::mem::take(&mut self.name);
            *self = other;
            if !name.is_empty() {
                self.name = name;
            }
            return;
        }
        self.cookies |= other.cookies;
        if let Some(Value::Object(params)) = other.base.get("params") {
            let mine = self.base.entry("params").or_insert_with(|| json!({}));
            for (k, v) in params {
                if mine.get(k).is_none() {
                    mine[k] = v.clone();
                }
            }
        }
        let mut names: Vec<(String, String)> = Vec::new();
        for mut s in other.steps {
            let old = s.answer_var().to_string();
            for (from, to) in &names {
                s.request = rename(&s.request, from, to);
            }
            s.id = self.free_id();
            s.raw.remove("into");
            s.raw.remove("pos");
            names.push((old, s.id.clone()));
            let reads = std::mem::take(&mut s.reads);
            self.steps.push(s);
            let at = self.steps.len() - 1;
            for mut r in reads {
                let var = self.free_var(&r.var);
                if var != r.var {
                    names.push((r.var.clone(), var.clone()));
                    r.var = var;
                }
                self.steps[at].reads.push(r);
            }
        }
    }

    /// Rename a value and every place the requests use it.
    pub fn rename_read(&mut self, step: usize, read: usize, to: &str) {
        let from = std::mem::replace(&mut self.steps[step].reads[read].var, to.into());
        // Another read keeps the old name: the requests may mean that one.
        if from.is_empty() || self.reads().any(|r| r == from) {
            return;
        }
        for s in &mut self.steps[step + 1..] {
            s.request = rename(&s.request, &from, to);
            s.target = rename(&s.target, &from, to);
        }
    }

    /// The values step `i` can use: read from the answers before it.
    pub fn values_before(&self, i: usize) -> Vec<&str> {
        self.steps[..i.min(self.steps.len())]
            .iter()
            .flat_map(|s| s.reads.iter().map(|r| r.var.as_str()))
            .filter(|v| !v.is_empty())
            .collect()
    }

    /// What is wrong with step `i`, in words the view shows. The daemon
    /// checks the whole definition again. Nothing for a step that is gone.
    pub fn problems(&self, i: usize) -> Vec<String> {
        let Some(s) = self.steps.get(i) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if s.target.trim().is_empty() {
            out.push("no target (https://host)".into());
        }
        let mut known: BTreeSet<&str> = self.values_before(i).into_iter().collect();
        known.extend(INPUTS);
        known.extend(self.steps[..i].iter().map(Step::answer_var));
        if let Some(Value::Object(p)) = self.base.get("params") {
            known.extend(p.keys().map(String::as_str));
        }
        for v in used(&s.request).into_iter().chain(used(&s.target)) {
            if !known.contains(v) {
                let p = format!("{{{{{v}}}}} is not read from an answer before this step");
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        for r in &s.reads {
            if r.var.is_empty() || r.at.is_empty() {
                out.push("a value has no name or no place".into());
            } else if !r.var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                out.push(format!("{:?}: use letters, digits and _ in a name", r.var));
            } else if self.reads().filter(|v| *v == r.var).count() > 1 {
                out.push(format!("{} is read twice", r.var));
            }
        }
        out
    }
}

/// The variables a text inserts (base names).
fn used(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else { break };
        out.push(base_name(&after[..close]));
        rest = &after[close + 2..];
    }
    out
}

fn base_name(inner: &str) -> &str {
    inner.split(['|', '.']).next().unwrap_or_default().trim()
}

fn rename(text: &str, from: &str, to: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else { break };
        let inner = &after[..close];
        out.push_str(&rest[..open + 2]);
        if base_name(inner) == from {
            out.push_str(&inner.replacen(from, to, 1));
        } else {
            out.push_str(inner);
        }
        out.push_str("}}");
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

/// How a step's request went in the last run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Sent {
    pub flow: Option<i64>,
    pub status: Option<u16>,
    pub error: Option<String>,
}

/// The last run, as the view shows it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Outcome {
    /// `None` when every step ran, else the step that ended it and why.
    pub ended: Option<(String, String)>,
    /// By step id.
    pub sent: Vec<(String, Sent)>,
    /// The values read (cut as the daemon cuts them).
    pub vars: Vec<(String, String)>,
}

impl Outcome {
    /// From a `WorkflowRun`.
    pub fn from_run(v: &Value) -> Outcome {
        let r = &v["report"];
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let st = &r["status"];
        let ended = (st["state"] != "completed").then(|| {
            let why = if st["error"].is_string() {
                &st["error"]
            } else {
                &st["reason"]
            };
            (text(&st["step"]), text(why))
        });
        Outcome {
            ended,
            sent: r["sends"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| {
                    (
                        text(&s["step"]),
                        Sent {
                            flow: s["flow_id"].as_i64(),
                            status: s["status"].as_u64().and_then(|s| u16::try_from(s).ok()),
                            error: s["error"].as_str().map(str::to_string),
                        },
                    )
                })
                .collect(),
            vars: r["vars"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, v)| (k.clone(), text(v)))
                .collect(),
        }
    }

    pub fn sent(&self, step: &str) -> Option<&Sent> {
        self.sent.iter().find(|(s, _)| s == step).map(|(_, x)| x)
    }

    pub fn value(&self, var: &str) -> Option<&str> {
        self.vars
            .iter()
            .find(|(k, _)| k == var)
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login() -> Value {
        json!({
            "name": "login",
            "description": "log in, then read",
            "format": 1,
            "max_sends": 2,
            "cookies": true,
            "params": { "user": "ann" },
            "policy": { "rate": 2.0, "methods": ["GET"] },
            "menu": { "on": ["request"] },
            "steps": [
                { "id": "step1", "op": "send", "target": "https://a.test", "into": "step1",
                  "request": "GET /form HTTP/1.1\r\nHost: a.test\r\n\r\n", "pos": [1.0, 2.0] },
                { "op": "extract", "from": "step1", "into": "csrf", "form": "csrf" },
                { "op": "extract", "from": "step1", "into": "state", "header": "location",
                  "regex": "state=(\\w+)", "group": 1 },
                { "id": "step2", "op": "send", "target": "https://a.test", "into": "step2",
                  "request": "GET /go?c={{csrf|url}}&s={{state}} HTTP/1.1\r\nHost: a.test\r\n\r\n" },
            ],
        })
    }

    #[test]
    fn a_definition_comes_back_as_it_was() {
        let d = login();
        let c = Chain::from_definition(&d).unwrap();
        assert_eq!(c.steps.len(), 2);
        assert_eq!(c.steps[0].title(), "GET /form");
        assert_eq!(c.steps[0].reads[1].narrow, "state=(\\w+)");
        assert_eq!(c.definition(), d);
        assert!(c.problems(0).is_empty() && c.problems(1).is_empty());
    }

    #[test]
    fn other_workflows_are_left_to_the_workflows_view() {
        let with = |steps: Value| {
            let mut d = login();
            d["steps"] = steps;
            Chain::from_definition(&d).unwrap_err()
        };
        assert!(with(json!([])).contains("no request"));
        assert!(with(json!([{ "op": "log", "message": "x" }])).contains("\"log\""));
        assert!(with(json!([{ "op": "send", "into": "a", "if": {} }])).contains("condition"));
        assert!(
            with(json!([{ "op": "extract", "from": "response", "into": "a", "json": "b" }]))
                .contains("something else")
        );
    }

    #[test]
    fn run_to_here_sends_the_first_steps_only() {
        let c = Chain::from_definition(&login()).unwrap();
        let d = c.part(1);
        assert_eq!(d["max_sends"], 1);
        // The answer's values are read too, so they show.
        assert_eq!(d["steps"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn a_post_written_into_a_chain_is_allowed_by_its_policy() {
        let mut c = Chain::from_definition(&login()).unwrap();
        c.steps[1].request = "POST /go HTTP/1.1\r\n\r\n".into();
        let p = &c.definition()["policy"];
        assert_eq!(p["methods"], json!(["GET", "POST"]));
        assert_eq!(p["rate"], 2.0, "the other limits stay");
        // Without a policy, one only when a request needs it.
        let mut c = Chain::default();
        c.add("https://a.test", "GET / HTTP/1.1\r\n\r\n");
        assert!(c.definition().get("policy").is_none());
        c.add("https://a.test", "delete / HTTP/1.1\r\n\r\n");
        assert_eq!(
            c.definition()["policy"]["methods"],
            json!(["GET", "HEAD", "OPTIONS", "DELETE"])
        );
    }

    #[test]
    fn steps_and_values_get_names_of_their_own() {
        let mut c = Chain::from_definition(&login()).unwrap();
        c.duplicate(0);
        assert_eq!(c.steps[1].id, "step3");
        assert!(c.steps[1].reads.is_empty());
        assert_eq!(c.definition()["steps"][3]["into"], "step3");
        assert_eq!(c.free_var("csrf"), "csrf_2");
        assert_eq!(c.free_var("request"), "request_2");

        // The same requests sent to a chain that has them already.
        let mut c = Chain::from_definition(&login()).unwrap();
        c.append(Chain::from_definition(&login()).unwrap());
        let ids: Vec<_> = c.steps.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["step1", "step2", "step3", "step4"]);
        assert_eq!(c.steps[2].reads[0].var, "csrf_2");
        assert!(
            c.steps[3]
                .request
                .starts_with("GET /go?c={{csrf_2|url}}&s={{state_2}}"),
            "{}",
            c.steps[3].request
        );
        assert!((0..4).all(|i| c.problems(i).is_empty()));
        // An empty chain takes the other one whole, keeping its own name.
        let mut c = Chain {
            name: "mine".into(),
            ..Chain::default()
        };
        c.append(Chain::from_definition(&login()).unwrap());
        assert_eq!((c.name.as_str(), c.steps.len()), ("mine", 2));
    }

    #[test]
    fn renaming_a_value_follows_into_the_requests() {
        let mut c = Chain::from_definition(&login()).unwrap();
        c.rename_read(0, 0, "token");
        assert!(c.steps[1].request.contains("c={{token|url}}&s={{state}}"));
        // A name typed over another one's leaves that one's uses alone.
        c.rename_read(0, 0, "state");
        assert!(!c.problems(0).is_empty());
        let before = c.steps[1].request.clone();
        c.rename_read(0, 0, "x");
        assert_eq!(c.steps[1].request, before);
    }

    #[test]
    fn problems_name_what_is_missing() {
        let mut c = Chain::from_definition(&login()).unwrap();
        c.steps.swap(0, 1);
        let p = c.problems(0);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[0].contains("{{csrf}}"), "{p:?}");
        c.steps[1].reads.push(Read::new(String::new()));
        c.steps[1].target.clear();
        assert_eq!(c.problems(1).len(), 2);
        // Parameters and inputs are known.
        c.steps[1].reads.clear();
        c.steps[1].target = "{{target}}".into();
        c.steps[1].request = "GET /{{user}} HTTP/1.1".into();
        assert!(c.problems(1).is_empty());
    }

    #[test]
    fn a_read_keeps_one_place() {
        let mut r = Read::from_step(&json!({
            "op": "extract", "from": "a", "into": "b", "regex": "x=(.)", "group": 1, "part": "body"
        }))
        .unwrap();
        assert_eq!(r.place, Place::Regex);
        r.place = Place::Json;
        r.at = "a.b".into();
        assert_eq!(
            r.step("a"),
            json!({ "op": "extract", "from": "a", "into": "b", "json": "a.b" })
        );
        // The group chosen for one regex does not go to another.
        r.place = Place::Regex;
        r.at = "x=(.)".into();
        assert_eq!(r.step("a")["group"], 1);
        r.at = "[0-9]+".into();
        assert!(r.step("a").get("group").is_none());
    }

    #[test]
    fn a_run_is_read_by_step() {
        let o = Outcome::from_run(&json!({
            "report": {
                "status": { "state": "failed", "step": "step2", "error": "csrf is not set" },
                "sends": [{ "step": "step1", "target": "https://a.test", "flow_id": 7,
                            "status": 200, "error": null }],
                "vars": { "state": "ab" },
            }
        }));
        assert_eq!(o.ended, Some(("step2".into(), "csrf is not set".into())));
        assert_eq!(o.sent("step1").unwrap().flow, Some(7));
        assert_eq!(o.sent("step1").unwrap().status, Some(200));
        assert!(o.sent("step2").is_none());
        assert_eq!(o.value("state"), Some("ab"));
        let done = Outcome::from_run(&json!({ "report": { "status": { "state": "completed" } } }));
        assert_eq!(done.ended, None);
    }
}
