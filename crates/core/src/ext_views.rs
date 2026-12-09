//! Extension views (phase 7, M5): the declarative UI of extensions.
//!
//! A view is named in the manifest (`[[view]]`, kind `tool`, `message` or
//! `finding`) and drawn from a tree its `render` returns
//! ([`oxytalon_ext::ui`]). The engine builds the render context (form
//! values, the last command's result, for a message view the flow with
//! decoded bodies, for a finding view the finding), runs the
//! render on the extension's instance, checks the tree against the fixed
//! vocabulary and the manifest's commands, and hands it to the clients,
//! which draw it (desktop) or print it as text (CLI, MCP). Rendering is a
//! read: it is not audited and an agent may do it. A view's buttons run the
//! extension's commands through the normal command path
//! ([`Engine::run_extension_command`], audited, approval for agents).

use oxytalon_ext::manifest::{Risk, ViewDef, ViewKind};
use oxytalon_ext::ui::{self, Node};
use oxytalon_ext::{Export, Manifest};
use oxytalon_model::Error;
use oxytalon_store::Query;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::Engine;
use crate::extensions::MODULE_PREFIX;

/// Where extension tool tabs go in the tab bar: after the built-ins.
pub const VIEW_ORDER: u32 = 10_000;
/// Largest form and result a render takes, together.
pub const MAX_CONTEXT_INPUT: usize = 1 << 20;
/// Bodies of a message view's flow are cut here.
pub const MAX_CONTEXT_BODY: usize = 256 << 10;

/// The registry id of a view: `ext:<extension>/<view>`.
pub fn view_id(ext: &str, view: &str) -> String {
    format!("{MODULE_PREFIX}{ext}/{view}")
}

/// Split a registry view id into extension and view.
pub fn parse_view_id(id: &str) -> Option<(&str, &str)> {
    id.strip_prefix(MODULE_PREFIX)?.split_once('/')
}

/// A render asked for.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ViewRequest {
    pub extension: String,
    pub view: String,
    /// For a message view: the flow it is shown on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<i64>,
    /// For a finding view: the finding it is shown on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<i64>,
    /// The current form values (input id to value).
    #[serde(default)]
    pub form: Map<String, Value>,
    /// The result of the command a button ran, as the clients got it
    /// (`{"command", "ok", "output" | "error"}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

/// A rendered view.
#[derive(Debug, Clone, Serialize)]
pub struct RenderedView {
    pub extension: String,
    pub view: String,
    pub title: String,
    pub kind: ViewKind,
    pub tree: Node,
    /// The tree as plain text.
    pub text: String,
    /// The tree's inputs with their values.
    pub form: Map<String, Value>,
}

/// A cell to fill: a History column (with a flow) or a status item.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CellRequest {
    pub extension: String,
    /// The column or status item's name.
    pub name: String,
    /// For a History column, the flow it is filled for; a status item has
    /// none (it is filled with `{}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<i64>,
}

/// Longest text a filled cell shows.
pub const MAX_CELL_TEXT: usize = 240;

/// A message view that applies to a flow.
#[derive(Debug, Clone, Serialize)]
pub struct FlowView {
    pub extension: String,
    pub view: String,
    pub title: String,
    pub description: String,
}

/// Whether finding view `v` applies to a finding with check id `check`.
/// `when` is a glob over the check id, where `*` matches any run of
/// characters; without one the view applies to every finding.
fn finding_applies(v: &ViewDef, check: &str) -> bool {
    match &v.when {
        None => true,
        Some(w) => glob_match(w, check),
    }
}

/// A minimal glob: `*` matches any sequence (including empty); every other
/// character matches itself. No other metacharacters.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    // Classic two-pointer backtracking match.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark): (Option<usize>, usize) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// A filled cell's text from a command's output. The command returns
/// `{"text": "..."}`; anything else is shown as its raw output. Control
/// characters become spaces and the result is cut to [`MAX_CELL_TEXT`]
/// characters, so a cell is always one short line.
fn cell_text(output: &str) -> String {
    let text = match serde_json::from_str::<Value>(output) {
        Ok(Value::Object(o)) => match o.get("text") {
            Some(Value::String(s)) => s.clone(),
            _ => output.to_string(),
        },
        _ => output.to_string(),
    };
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_CELL_TEXT)
        .collect();
    out.truncate(out.trim_end().len());
    out
}

fn lossy_cut(b: &[u8]) -> (String, bool) {
    let cut = b.len() > MAX_CONTEXT_BODY;
    let b = &b[..b.len().min(MAX_CONTEXT_BODY)];
    (String::from_utf8_lossy(b).into_owned(), cut)
}

impl Engine {
    fn view_manifest(&self, ext: &str) -> Result<Manifest, Error> {
        let stored = self.store().extension(ext)?;
        Manifest::parse_value(&stored.manifest)
    }

    fn view_def(&self, ext: &str, view: &str) -> Result<(Manifest, ViewDef), Error> {
        let m = self.view_manifest(ext)?;
        let v = m.view(view).cloned().ok_or_else(|| {
            Error::new(
                oxytalon_model::ErrorCode::NotFound,
                format!("extension {ext} has no view {view:?}"),
            )
        })?;
        Ok((m, v))
    }

    /// Whether message view `v` applies to flow `id`.
    fn view_applies(&self, v: &ViewDef, id: i64) -> Result<bool, Error> {
        match &v.when {
            None => Ok(true),
            Some(w) => self.reader().matches(&Query::parse(w)?, id),
        }
    }

    /// The finding views of loaded extensions that apply to finding `id`.
    pub fn extension_views_for_finding(&self, id: i64) -> Result<Vec<FlowView>, Error> {
        let check = self.finding(id)?.finding.check_id;
        let mut out = Vec::new();
        for x in self.extensions()? {
            if !x.loaded {
                continue;
            }
            for v in x.views.iter().filter(|v| v.kind == ViewKind::Finding) {
                if finding_applies(v, &check) {
                    out.push(FlowView {
                        extension: x.stored.id.clone(),
                        view: v.name.clone(),
                        title: v.title.clone(),
                        description: v.description.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    /// The finding as a finding view's context gets it: the whole stored
    /// finding (evidence and payload are already redacted in the store).
    fn view_finding(&self, id: i64) -> Result<Value, Error> {
        let d = self.finding(id)?;
        serde_json::to_value(&d.finding)
            .map_err(|e| Error::new(oxytalon_model::ErrorCode::Internal, e.to_string()))
    }

    /// The message views of loaded extensions that apply to flow `id`.
    pub fn extension_views_for_flow(&self, id: i64) -> Result<Vec<FlowView>, Error> {
        self.reader().flow(id)?;
        let mut out = Vec::new();
        for x in self.extensions()? {
            if !x.loaded {
                continue;
            }
            for v in x.views.iter().filter(|v| v.kind == ViewKind::Message) {
                if self.view_applies(v, id).unwrap_or(false) {
                    out.push(FlowView {
                        extension: x.stored.id.clone(),
                        view: v.name.clone(),
                        title: v.title.clone(),
                        description: v.description.clone(),
                    });
                }
            }
        }
        Ok(out)
    }

    /// The flow as a message view's context gets it: request and response
    /// heads and decoded bodies as text (lossy UTF-8, bodies cut at
    /// [`MAX_CONTEXT_BODY`]).
    fn view_flow(&self, id: i64) -> Result<Value, Error> {
        let reader = self.reader();
        let f = reader.flow(id)?;
        let limits = self.decode_limits();
        let msg = |m: &oxytalon_store::StoredMessage| -> Result<Value, Error> {
            let body = reader.body(m.body_hash.as_deref())?;
            let d = oxytalon_http::decode_message(&m.head, &body, m.body_truncated, &limits);
            let (body, cut) = lossy_cut(&d.body);
            Ok(json!({
                "head": String::from_utf8_lossy(&m.head),
                "body": body,
                "body_cut": cut,
            }))
        };
        let port = match (f.scheme.as_str(), f.port) {
            ("https", 443) | ("http", 80) => String::new(),
            (_, p) => format!(":{p}"),
        };
        Ok(json!({
            "id": f.id,
            "method": f.method,
            "url": format!("{}://{}{port}{}", f.scheme.as_str(), f.host, f.target),
            "status": f.status,
            "request": msg(&f.request)?,
            "response": f.response.as_ref().map(msg).transpose()?,
        }))
    }

    /// Fill a History column (with a flow) or a status item (without one).
    /// Runs the backing read command on the extension's instance, with the
    /// flow in `{"flow": {...}}` for a column or `{}` for a status item, and
    /// returns the command's `{"text": "..."}` cut to [`MAX_CELL_TEXT`]. Like
    /// a render, this is a read: not audited, no sender, no approval. Blocks
    /// while the extension runs.
    pub fn fill_extension_cell(&self, req: &CellRequest) -> Result<String, Error> {
        let m = self.view_manifest(&req.extension)?;
        let (command, params) = match req.flow {
            Some(id) => {
                let col = m.column(&req.name).ok_or_else(|| {
                    Error::new(
                        oxytalon_model::ErrorCode::NotFound,
                        format!("extension {} has no column {:?}", req.extension, req.name),
                    )
                })?;
                (col.command.clone(), json!({ "flow": self.view_flow(id)? }))
            }
            None => {
                let st = m.status_item(&req.name).ok_or_else(|| {
                    Error::new(
                        oxytalon_model::ErrorCode::NotFound,
                        format!(
                            "extension {} has no status item {:?}",
                            req.extension, req.name
                        ),
                    )
                })?;
                (st.command.clone(), json!({}))
            }
        };
        // The manifest guarantees a read command, but the instance could be
        // an older version; refuse anything that could send or change.
        match m.command(&command) {
            Some(c) if c.risk == Risk::Read => {}
            _ => {
                return Err(Error::invalid(format!(
                    "extension {}: {:?} must be filled by a read command",
                    req.extension, req.name
                )));
            }
        }
        let live = self.ext_live(&req.extension)?;
        let out = {
            let mut l = live.lock().unwrap_or_else(|p| p.into_inner());
            if !l.provides.contains(&Export::Command) {
                return Err(Error::invalid(format!("{} has no commands", req.extension)));
            }
            l.ext.run_command(&command, &params.to_string(), None)
        };
        let fail = |msg: String| {
            self.ext_log_line(&req.extension, "warn", &format!("cell {}: {msg}", req.name));
            Error::invalid(format!("extension {}: {}: {msg}", req.extension, req.name))
        };
        match out {
            Ok(o) => match o.result {
                Ok(text) => Ok(cell_text(&text)),
                Err(e) => Err(fail(format!("the extension reported: {e}"))),
            },
            Err(e) => {
                self.ext_log_line(
                    &req.extension,
                    "error",
                    &format!("cell {}: {}", req.name, e.message),
                );
                Err(e)
            }
        }
    }

    /// Render a view. Blocks while the extension runs.
    pub fn render_extension_view(&self, req: &ViewRequest) -> Result<RenderedView, Error> {
        let (m, v) = self.view_def(&req.extension, &req.view)?;
        let input = Value::Object(req.form.clone()).to_string().len()
            + req.result.as_ref().map_or(0, |r| r.to_string().len());
        if input > MAX_CONTEXT_INPUT {
            return Err(Error::invalid(format!(
                "form and result are {input} bytes; at most {MAX_CONTEXT_INPUT}"
            )));
        }
        // Each view kind takes exactly its own context object: a message
        // view a flow, a finding view a finding, a tool view neither.
        if v.kind != ViewKind::Message && req.flow.is_some() {
            return Err(Error::invalid(format!(
                "view {} of {} is not a message view: it takes no flow",
                v.name, m.id
            )));
        }
        if v.kind != ViewKind::Finding && req.finding.is_some() {
            return Err(Error::invalid(format!(
                "view {} of {} is not a finding view: it takes no finding",
                v.name, m.id
            )));
        }
        let flow = match v.kind {
            ViewKind::Message => match req.flow {
                Some(id) => {
                    if !self.view_applies(&v, id)? {
                        return Err(Error::invalid(format!(
                            "view {} of {} does not apply to flow {id}",
                            v.name, m.id
                        )));
                    }
                    Some(self.view_flow(id)?)
                }
                None => {
                    return Err(Error::invalid(format!(
                        "view {} of {} is a message view: name a flow",
                        v.name, m.id
                    )));
                }
            },
            _ => None,
        };
        let finding = match v.kind {
            ViewKind::Finding => match req.finding {
                Some(id) => {
                    let check = self.finding(id)?.finding.check_id;
                    if !finding_applies(&v, &check) {
                        return Err(Error::invalid(format!(
                            "view {} of {} does not apply to finding {id}",
                            v.name, m.id
                        )));
                    }
                    Some(self.view_finding(id)?)
                }
                None => {
                    return Err(Error::invalid(format!(
                        "view {} of {} is a finding view: name a finding",
                        v.name, m.id
                    )));
                }
            },
            _ => None,
        };
        let mut ctx = json!({
            "ui": ui::UI_VERSION,
            "view": v.name,
            "form": req.form,
        });
        if let Some(r) = &req.result {
            ctx["result"] = r.clone();
        }
        if let Some(f) = flow {
            ctx["flow"] = f;
        }
        if let Some(f) = finding {
            ctx["finding"] = f;
        }
        let live = self.ext_live(&m.id)?;
        let out = {
            let mut l = live.lock().unwrap_or_else(|p| p.into_inner());
            if !l.provides.contains(&Export::Ui) {
                return Err(Error::invalid(format!("{} has no views", m.id)));
            }
            l.ext.render(&v.name, &ctx.to_string())
        };
        let fail = |msg: String| {
            self.ext_log_line(&m.id, "warn", &format!("view {}: {msg}", v.name));
            Error::invalid(format!("extension {}: view {}: {msg}", m.id, v.name))
        };
        let tree = match out {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => return Err(fail(format!("the extension reported: {e}"))),
            Err(e) => {
                self.ext_log_line(&m.id, "error", &format!("view {}: {}", v.name, e.message));
                return Err(e);
            }
        };
        let commands: Vec<&str> = m.commands.iter().map(|c| c.name.as_str()).collect();
        let tree = ui::check(&tree, &commands).map_err(|e| fail(e.message))?;
        Ok(RenderedView {
            extension: m.id.clone(),
            view: v.name.clone(),
            title: v.title.clone(),
            kind: v.kind,
            text: ui::to_text(&tree),
            form: ui::form_values(&tree),
            tree,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_CELL_TEXT, cell_text, glob_match};

    #[test]
    fn cell_text_reads_the_text_field_and_stays_one_line() {
        assert_eq!(cell_text(r#"{"text":"HS256"}"#), "HS256");
        // A non-text object is shown as its raw output.
        assert_eq!(cell_text(r#"{"alg":"none"}"#), r#"{"alg":"none"}"#);
        // A bare string output.
        assert_eq!(cell_text("plain"), "plain");
        // Control characters become spaces (one line), trailing trimmed.
        assert_eq!(cell_text(r#"{"text":"a\nb "}"#), "a b");
        // Cut to the limit.
        let long = format!(r#"{{"text":"{}"}}"#, "x".repeat(400));
        assert_eq!(cell_text(&long).chars().count(), MAX_CELL_TEXT);
    }

    #[test]
    fn glob_matches() {
        assert!(glob_match("ext:jwt", "ext:jwt"));
        assert!(!glob_match("ext:jwt", "ext:saml"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("", ""));
        assert!(!glob_match("", "x"));
        assert!(glob_match("active/*", "active/sqli"));
        assert!(!glob_match("active/*", "passive/foo"));
        assert!(glob_match("*jwt*", "ext:jwt/decode"));
        assert!(glob_match("ext:*/token", "ext:jwt/token"));
        assert!(!glob_match("ext:*/token", "ext:jwt/editor"));
        assert!(glob_match("a*b*c", "axxbxxc"));
        assert!(!glob_match("a*b*c", "axxbxx"));
        // A trailing run of stars matches the rest.
        assert!(glob_match("ext:jwt**", "ext:jwt"));
    }
}
