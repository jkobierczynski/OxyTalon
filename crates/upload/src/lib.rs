//! OxyTalon Upload Scanner (pure, no I/O).
//!
//! Given one captured multipart file-upload request, the scanner builds upload
//! variants that probe a file-upload endpoint for:
//!
//! - **served-active**: the site serves an uploaded `.html`/`.svg` back rendered
//!   (stored XSS surface) — judged from the response, like the existing
//!   `active/file-upload` rule;
//! - **extension-bypass** and **content-type-bypass**: a script file slips past
//!   the filter under a bypass name or a spoofed MIME/magic-byte;
//! - **filename-traversal**: a `../` in the filename lands the file outside the
//!   upload directory;
//! - **xxe-upload**: an SVG, XML or OOXML (DOCX/XLSX) document carries an
//!   external-entity DTD;
//! - **ssrf-url**: a non-file form field that holds a URL is pointed at the OAST
//!   host so the server fetches it.
//!
//! **A filter bypass that lands a file is not proven execution.** The
//! extension-, content-type-, XXE- and SSRF-variants carry a per-variant OAST
//! token and are reported as *awaiting an out-of-band callback*; only a callback
//! keyed to that token confirms server-side execution, XXE or SSRF. The engine
//! wires the callbacks (U2); this crate only builds the probes and judges what
//! the responses alone can show (served-active and filename-traversal).
//!
//! Like the other scanner crates (`smuggle`, `dom`), this is a pure stepper:
//! [`UploadScan::step`] hands out a [`Probe`], [`UploadScan::record`] takes the
//! answer, and [`UploadScan::report`] returns the findings. No network, no I/O.

use std::collections::{HashMap, VecDeque};

use oxytalon_active::Strength;
use oxytalon_active::points::{
    MultipartPart, multipart_parts, replace_field_value, replace_file_part,
};
use oxytalon_active::probe::Response;
use oxytalon_active::raw::header;
use oxytalon_active::upload_locate::{candidates, renders_active};
use oxytalon_model::{Confidence, Severity};
use serde::Serialize;

mod payloads;
#[cfg(test)]
mod tests;

use payloads::{DISGUISES, LANGS, MARKERS, Office};

/// The techniques the Upload Scanner can run.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Technique {
    ServedActive,
    ExtensionBypass,
    ContentTypeBypass,
    FilenameTraversal,
    XxeUpload,
    SsrfUrl,
}

impl Technique {
    pub const ALL: [Technique; 6] = [
        Technique::ServedActive,
        Technique::ExtensionBypass,
        Technique::ContentTypeBypass,
        Technique::FilenameTraversal,
        Technique::XxeUpload,
        Technique::SsrfUrl,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Technique::ServedActive => "served-active",
            Technique::ExtensionBypass => "extension-bypass",
            Technique::ContentTypeBypass => "content-type-bypass",
            Technique::FilenameTraversal => "filename-traversal",
            Technique::XxeUpload => "xxe-upload",
            Technique::SsrfUrl => "ssrf-url",
        }
    }

    pub fn from_id(s: &str) -> Option<Technique> {
        Technique::ALL.into_iter().find(|t| t.id() == s)
    }

    pub fn title(self) -> &'static str {
        match self {
            Technique::ServedActive => "Active content served back",
            Technique::ExtensionBypass => "Executable extension bypass",
            Technique::ContentTypeBypass => "Content-type / magic-byte bypass",
            Technique::FilenameTraversal => "Filename path traversal",
            Technique::XxeUpload => "XXE via uploaded document",
            Technique::SsrfUrl => "SSRF via a URL field",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Technique::ServedActive => {
                "Uploads a harmless HTML/SVG marker and checks whether the site serves it back rendered, which would let an attacker store active content (stored XSS)."
            }
            Technique::ExtensionBypass => {
                "Tries bypass filenames (.phtml, double extensions, trailing dot, null byte) for a script file. Confirmed only by an out-of-band callback when the server executes it."
            }
            Technique::ContentTypeBypass => {
                "Keeps an executable extension but spoofs the Content-Type and magic bytes to pass a MIME filter. Confirmed only by an out-of-band callback."
            }
            Technique::FilenameTraversal => {
                "Puts ../ in the filename so the file lands outside the upload directory, then checks whether it is reachable there."
            }
            Technique::XxeUpload => {
                "Uploads an SVG, XML or OOXML document carrying an external-entity DTD. Confirmed only by an out-of-band callback when the server's XML parser resolves it."
            }
            Technique::SsrfUrl => {
                "Points a non-file URL field at the OAST host so the server fetches it. Confirmed only by an out-of-band callback."
            }
        }
    }

    /// Whether this technique is confirmed by an out-of-band callback rather than
    /// by the response alone.
    pub fn needs_oast(self) -> bool {
        matches!(
            self,
            Technique::ExtensionBypass
                | Technique::ContentTypeBypass
                | Technique::XxeUpload
                | Technique::SsrfUrl
        )
    }
}

/// A row for the technique catalogue (`ListUploadTechniques`).
#[derive(Clone, Serialize)]
pub struct TechniqueInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub needs_oast: bool,
}

/// The whole technique catalogue.
pub fn techniques() -> Vec<TechniqueInfo> {
    Technique::ALL
        .into_iter()
        .map(|t| TechniqueInfo {
            id: t.id(),
            title: t.title(),
            description: t.description(),
            needs_oast: t.needs_oast(),
        })
        .collect()
}

/// Where out-of-band callbacks land, and how a per-variant token is woven in so
/// one backend probe catches every variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OastTarget {
    /// A wildcard/subdomain backend (the id is in the callback host): each
    /// variant's token is a subdomain label, `<token>.<host>`, so the callback
    /// host names the variant. `host` is the probe host, which already carries
    /// the correlation id.
    Host(String),
    /// A path-mode self-hosted listener (no wildcard domain; the id is in the
    /// URL path): each variant's token is a path segment under the correlation
    /// path, `<authority>/<id>/<token>`. The listener correlates on the first
    /// path segment (the probe id) and the token names the variant. `prefix` is
    /// `<authority>/<id>` with no scheme (the payload builders add `http://`).
    Path(String),
}

impl OastTarget {
    /// The host-and-path a variant's payload points at for `token`; the payload
    /// builders prepend `http://` and append `/`.
    fn oob(&self, token: &str) -> String {
        match self {
            OastTarget::Host(host) => format!("{token}.{host}"),
            OastTarget::Path(prefix) => format!("{prefix}/{token}"),
        }
    }
}

/// What to scan and how hard.
#[derive(Clone)]
pub struct Options {
    /// The multipart field to attack. `None` = the first field with a filename.
    pub field: Option<String>,
    /// Techniques to run; empty = all.
    pub techniques: Vec<Technique>,
    /// Where OAST callbacks land and how each variant's token is encoded (a
    /// subdomain with a wildcard backend, a path segment with a path-mode
    /// self-hosted listener). When `None`, the OAST techniques are skipped
    /// (nothing to confirm them).
    pub oast: Option<OastTarget>,
    pub strength: Strength,
    /// Hard cap on probes emitted (uploads + retrievals).
    pub max_probes: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            field: None,
            techniques: Vec::new(),
            oast: None,
            strength: Strength::Medium,
            max_probes: 300,
        }
    }
}

impl Options {
    fn enabled(&self) -> Vec<Technique> {
        let chosen: Vec<Technique> = if self.techniques.is_empty() {
            Technique::ALL.to_vec()
        } else {
            self.techniques.clone()
        };
        // Drop OAST techniques when there is no OAST target to confirm them.
        chosen
            .into_iter()
            .filter(|t| self.oast.is_some() || !t.needs_oast())
            .collect()
    }

    /// The out-of-band target for one variant's `token`. Empty when no OAST
    /// target is set (the OAST techniques are filtered out by [`enabled`] then).
    fn oob(&self, token: &str) -> String {
        match &self.oast {
            Some(t) => t.oob(token),
            None => token.to_string(),
        }
    }
}

/// A probe the engine should send: the full raw request in `bytes`.
pub struct Probe {
    pub id: u64,
    pub bytes: Vec<u8>,
    pub label: String,
}

pub enum Step {
    Probe(Probe),
    Done,
}

/// The answer to a probe. `response` is `None` when the request failed, timed out
/// or was refused by scope.
pub struct Obs {
    pub response: Option<Response>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Retrieve {
    /// GET the located file and check it is served rendered (served-active).
    Served,
    /// GET parent paths and check the marker landed there (traversal).
    Traversal,
    /// GET the file to trigger execution/parse; the OAST callback is the proof.
    Trigger,
    /// Nothing to retrieve; the server acted during the upload (SSRF).
    No,
}

enum Build {
    /// Replace the file part with this filename/content-type/body.
    File {
        filename: String,
        content_type: String,
        body: Vec<u8>,
    },
    /// Replace a non-file field's value (SSRF).
    FieldValue { value: Vec<u8> },
}

struct Variant {
    technique: Technique,
    label: String,
    /// The random stem used to locate the served file.
    marker: String,
    /// The name to locate the file by (the plain name, without `../` for traversal).
    stem: String,
    build: Build,
    retrieve: Retrieve,
    oob_token: Option<String>,
}

#[derive(Default)]
struct VarState {
    upload_id: Option<u64>,
    answered: bool,
    accepted: bool,
    located: Option<String>,
    served_active: bool,
    traversal_landed: bool,
    evidence_id: Option<u64>,
    retrieves_enqueued: bool,
}

enum Role {
    Upload,
    Get(String),
}

struct Work {
    var: usize,
    role: Role,
}

/// The finding the scanner produces.
#[derive(Clone, Debug, Serialize)]
pub struct UploadFinding {
    pub technique: &'static str,
    pub kind: FindingKind,
    pub severity: Severity,
    pub confidence: Confidence,
    pub field: String,
    pub filename: String,
    pub content_type: String,
    pub url: Option<String>,
    /// The OAST token the engine should watch for; a callback confirms it.
    pub oob_token: Option<String>,
    pub awaiting_oob: bool,
    pub detail: String,
    pub label: String,
    /// The upload probe id (evidence).
    pub upload_id: Option<u64>,
    /// The retrieval probe id that showed the file served/landed.
    pub evidence_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    ServedActive,
    FilenameTraversal,
    CodeExecution,
    Xxe,
    Ssrf,
}

/// The upload-scan stepper.
pub struct UploadScan {
    base: Vec<u8>,
    file_part: MultipartPart,
    url_part: Option<MultipartPart>,
    variants: Vec<Variant>,
    states: Vec<VarState>,
    queue: VecDeque<Work>,
    pending: HashMap<u64, Work>,
    next_id: u64,
    emitted: usize,
    max_probes: usize,
}

impl UploadScan {
    /// Build a scan from one multipart upload request. Fails if the request has
    /// no multipart file field (or none matching `opts.field`).
    pub fn new(base_request: &[u8], opts: &Options) -> Result<UploadScan, String> {
        let base = base_request.to_vec();
        let parts = multipart_parts(&base);
        if parts.is_empty() {
            return Err("the request is not a multipart/form-data upload".into());
        }
        let file_part = match &opts.field {
            Some(name) => parts
                .iter()
                .find(|p| &p.name == name)
                .cloned()
                .ok_or_else(|| format!("no multipart field named {name:?}"))?,
            None => parts
                .iter()
                .find(|p| p.filename.is_some())
                .cloned()
                .ok_or_else(|| {
                    "the request has no file field (a part with a filename)".to_string()
                })?,
        };
        let url_part = parts
            .iter()
            .find(|p| p.filename.is_none() && looks_like_url(&base[p.value.clone()]))
            .cloned();

        let mut scan = UploadScan {
            base,
            file_part,
            url_part,
            variants: Vec::new(),
            states: Vec::new(),
            queue: VecDeque::new(),
            pending: HashMap::new(),
            next_id: 1,
            emitted: 0,
            max_probes: opts.max_probes.max(1),
        };
        scan.build_variants(opts);
        for i in 0..scan.variants.len() {
            scan.states.push(VarState::default());
            scan.queue.push_back(Work {
                var: i,
                role: Role::Upload,
            });
        }
        Ok(scan)
    }

    fn build_variants(&mut self, opts: &Options) {
        let s = opts.strength;
        let mut seq: u32 = 0;
        let mut token = || {
            seq += 1;
            format!("oxyup{seq:x}")
        };
        for t in opts.enabled() {
            match t {
                Technique::ServedActive => {
                    let n = s.pick([1usize, 2, 3, MARKERS.len()]).min(MARKERS.len());
                    for m in &MARKERS[..n] {
                        let marker = token();
                        let filename = format!("{marker}.{}", m.ext);
                        let body = payloads::marker_body(m.ext, &marker);
                        self.variants.push(Variant {
                            technique: t,
                            label: format!("served-active {filename}"),
                            stem: filename.clone(),
                            marker,
                            build: Build::File {
                                filename,
                                content_type: m.content_type.into(),
                                body,
                            },
                            retrieve: Retrieve::Served,
                            oob_token: None,
                        });
                    }
                }
                Technique::ExtensionBypass => {
                    let langs = s.pick([1usize, 1, 3, LANGS.len()]).min(LANGS.len());
                    let exts = s.pick([2usize, 4, 8, usize::MAX]);
                    for lang in &LANGS[..langs] {
                        let take = exts.min(lang.exts.len());
                        for ext in &lang.exts[..take] {
                            let marker = token();
                            let oob = opts.oob(&marker);
                            let filename = format!("{marker}.{ext}");
                            let stem = filename.clone();
                            self.variants.push(Variant {
                                technique: t,
                                label: format!("extension-bypass {} {filename}", lang.id),
                                stem,
                                marker: marker.clone(),
                                build: Build::File {
                                    filename,
                                    content_type: lang.content_type.into(),
                                    body: (lang.body)(&oob),
                                },
                                retrieve: Retrieve::Trigger,
                                oob_token: Some(marker),
                            });
                        }
                    }
                }
                Technique::ContentTypeBypass => {
                    let n = s.pick([1usize, 2, 3, DISGUISES.len()]).min(DISGUISES.len());
                    for d in &DISGUISES[..n] {
                        let marker = token();
                        let oob = opts.oob(&marker);
                        let filename = format!("{marker}.php");
                        self.variants.push(Variant {
                            technique: t,
                            label: format!("content-type-bypass {} php", d.id),
                            stem: filename.clone(),
                            marker: marker.clone(),
                            build: Build::File {
                                filename,
                                content_type: d.content_type.into(),
                                body: payloads::disguised_php(d.prefix, &oob),
                            },
                            retrieve: Retrieve::Trigger,
                            oob_token: Some(marker),
                        });
                    }
                }
                Technique::FilenameTraversal => {
                    let forms: &[&str] = match s {
                        Strength::Low => &["../{m}.txt"],
                        Strength::Medium => &["../{m}.txt", "../../{m}.txt", "..%2f{m}.txt"],
                        _ => &[
                            "../{m}.txt",
                            "../../{m}.txt",
                            "../../../{m}.txt",
                            "..%2f{m}.txt",
                            "..\\{m}.txt",
                        ],
                    };
                    for form in forms {
                        let marker = token();
                        let plain = format!("{marker}.txt");
                        let filename = form.replace("{m}", &marker);
                        self.variants.push(Variant {
                            technique: t,
                            label: format!("traversal {filename}"),
                            stem: plain,
                            marker: marker.clone(),
                            build: Build::File {
                                filename,
                                content_type: "text/plain".into(),
                                body: payloads::marker_body("txt", &marker),
                            },
                            retrieve: Retrieve::Traversal,
                            oob_token: None,
                        });
                    }
                }
                Technique::XxeUpload => {
                    enum Xkind {
                        Svg,
                        Xml,
                        Docx,
                        Xlsx,
                    }
                    let kinds: &[Xkind] = match s {
                        Strength::Low => &[Xkind::Svg],
                        Strength::Medium => &[Xkind::Svg, Xkind::Xml],
                        _ => &[Xkind::Svg, Xkind::Xml, Xkind::Docx, Xkind::Xlsx],
                    };
                    for k in kinds {
                        let marker = token();
                        let oob = opts.oob(&marker);
                        let (ext, ct, body): (&str, &str, Vec<u8>) = match k {
                            Xkind::Svg => ("svg", "image/svg+xml", payloads::svg_xxe(&oob)),
                            Xkind::Xml => ("xml", "application/xml", payloads::xml_xxe(&oob)),
                            Xkind::Docx => (
                                "docx",
                                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                payloads::office_xxe(&Office::Docx, &oob),
                            ),
                            Xkind::Xlsx => (
                                "xlsx",
                                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                payloads::office_xxe(&Office::Xlsx, &oob),
                            ),
                        };
                        let filename = format!("{marker}.{ext}");
                        self.variants.push(Variant {
                            technique: t,
                            label: format!("xxe {filename}"),
                            stem: filename.clone(),
                            marker: marker.clone(),
                            build: Build::File {
                                filename,
                                content_type: ct.into(),
                                body,
                            },
                            retrieve: Retrieve::Trigger,
                            oob_token: Some(marker),
                        });
                    }
                }
                Technique::SsrfUrl => {
                    if self.url_part.is_none() {
                        continue;
                    }
                    let marker = token();
                    let oob = opts.oob(&marker);
                    self.variants.push(Variant {
                        technique: t,
                        label: "ssrf url field".into(),
                        stem: String::new(),
                        marker: marker.clone(),
                        build: Build::FieldValue {
                            value: format!("http://{oob}/").into_bytes(),
                        },
                        retrieve: Retrieve::No,
                        oob_token: Some(marker),
                    });
                }
            }
        }
    }

    /// The most probes this scan may emit, for budgeting and approval cost.
    pub fn planned(&self) -> usize {
        let total: usize = self
            .variants
            .iter()
            .map(|v| {
                1 + match v.retrieve {
                    Retrieve::Served => 7,
                    Retrieve::Traversal => 7,
                    Retrieve::Trigger => 3,
                    Retrieve::No => 0,
                }
            })
            .sum();
        total.min(self.max_probes)
    }

    /// The OAST tokens the engine should watch for callbacks on.
    pub fn oob_tokens(&self) -> Vec<String> {
        self.variants
            .iter()
            .filter_map(|v| v.oob_token.clone())
            .collect()
    }

    fn build_upload(&self, v: &Variant) -> Vec<u8> {
        match &v.build {
            Build::File {
                filename,
                content_type,
                body,
            } => replace_file_part(&self.base, &self.file_part, filename, content_type, body),
            Build::FieldValue { value } => {
                let part = self.url_part.as_ref().unwrap_or(&self.file_part);
                replace_field_value(&self.base, part, value)
            }
        }
    }

    pub fn step(&mut self) -> Step {
        if self.emitted >= self.max_probes {
            return Step::Done;
        }
        let Some(work) = self.queue.pop_front() else {
            return Step::Done;
        };
        let v = &self.variants[work.var];
        let (bytes, label) = match &work.role {
            Role::Upload => (self.build_upload(v), format!("upload {}", v.label)),
            Role::Get(path) => (get_request(&self.base, path), format!("get {path}")),
        };
        let id = self.next_id;
        self.next_id += 1;
        self.emitted += 1;
        self.pending.insert(id, work);
        Step::Probe(Probe { id, bytes, label })
    }

    pub fn record(&mut self, id: u64, obs: &Obs) {
        let Some(work) = self.pending.remove(&id) else {
            return;
        };
        match work.role {
            Role::Upload => self.record_upload(work.var, id, obs),
            Role::Get(path) => self.record_get(work.var, id, &path, obs),
        }
    }

    fn record_upload(&mut self, var: usize, id: u64, obs: &Obs) {
        let accepted;
        {
            let st = &mut self.states[var];
            st.upload_id = Some(id);
            if let Some(resp) = &obs.response {
                st.answered = true;
                st.accepted = (200..400).contains(&resp.status);
            }
            accepted = st.accepted;
        }
        if self.states[var].retrieves_enqueued {
            return;
        }
        let Some(resp) = &obs.response else { return };
        let v = &self.variants[var];
        let want = match v.retrieve {
            Retrieve::No => false,
            // Execution/XXE need the file stored; a rejected upload is not stored.
            Retrieve::Trigger => accepted,
            Retrieve::Served | Retrieve::Traversal => accepted,
        };
        if !want {
            return;
        }
        let mut paths = candidates(&self.base, resp, &v.stem);
        if v.retrieve == Retrieve::Traversal {
            paths = parent_paths(&paths);
        } else if v.retrieve == Retrieve::Trigger {
            paths.truncate(3);
        }
        self.states[var].retrieves_enqueued = true;
        for p in paths {
            self.queue.push_back(Work {
                var,
                role: Role::Get(p),
            });
        }
    }

    fn record_get(&mut self, var: usize, id: u64, path: &str, obs: &Obs) {
        let Some(resp) = &obs.response else { return };
        let retrieve = self.variants[var].retrieve;
        let marker = self.variants[var].marker.clone();
        let st = &mut self.states[var];
        match retrieve {
            Retrieve::Served => {
                if resp.status == 200 && resp.body_str().contains(&marker) {
                    st.located = Some(path.to_string());
                    st.evidence_id = Some(id);
                    if renders_active(resp) {
                        st.served_active = true;
                    }
                }
            }
            Retrieve::Traversal => {
                if resp.status == 200 && resp.body_str().contains(&marker) {
                    st.traversal_landed = true;
                    st.located = Some(path.to_string());
                    st.evidence_id = Some(id);
                }
            }
            Retrieve::Trigger => {
                // Best-effort evidence URL; the OAST callback is the proof.
                if resp.status < 500 && st.located.is_none() {
                    st.located = Some(path.to_string());
                    st.evidence_id = Some(id);
                }
            }
            Retrieve::No => {}
        }
    }

    pub fn report(&self) -> Vec<UploadFinding> {
        let mut out = Vec::new();
        for (i, v) in self.variants.iter().enumerate() {
            let st = &self.states[i];
            let (filename, content_type) = match &v.build {
                Build::File {
                    filename,
                    content_type,
                    ..
                } => (filename.clone(), content_type.clone()),
                Build::FieldValue { .. } => (String::new(), String::new()),
            };
            let base = |kind, severity, confidence, awaiting, detail: String| UploadFinding {
                technique: v.technique.id(),
                kind,
                severity,
                confidence,
                field: self.file_part.name.clone(),
                filename: filename.clone(),
                content_type: content_type.clone(),
                url: st.located.clone(),
                oob_token: v.oob_token.clone(),
                awaiting_oob: awaiting,
                detail,
                label: v.label.clone(),
                upload_id: st.upload_id,
                evidence_id: st.evidence_id,
            };
            match v.technique {
                Technique::ServedActive => {
                    if st.served_active {
                        out.push(base(
                            FindingKind::ServedActive,
                            Severity::High,
                            Confidence::Medium,
                            false,
                            "the uploaded file is served back as active content (stored XSS surface)".into(),
                        ));
                    }
                }
                Technique::FilenameTraversal => {
                    if st.traversal_landed {
                        out.push(base(
                            FindingKind::FilenameTraversal,
                            Severity::High,
                            Confidence::Medium,
                            false,
                            "a ../ in the filename placed the file outside the upload directory"
                                .into(),
                        ));
                    }
                }
                Technique::ExtensionBypass | Technique::ContentTypeBypass => {
                    if st.accepted {
                        out.push(base(
                            FindingKind::CodeExecution,
                            Severity::Low,
                            Confidence::Low,
                            true,
                            "an executable file was accepted; awaiting an out-of-band callback to confirm server-side execution".into(),
                        ));
                    }
                }
                Technique::XxeUpload => {
                    if st.answered {
                        out.push(base(
                            FindingKind::Xxe,
                            Severity::Low,
                            Confidence::Low,
                            true,
                            "a document with an external-entity DTD was uploaded; awaiting an out-of-band callback to confirm XXE".into(),
                        ));
                    }
                }
                Technique::SsrfUrl => {
                    if st.answered {
                        out.push(base(
                            FindingKind::Ssrf,
                            Severity::Low,
                            Confidence::Low,
                            true,
                            "a URL field was pointed at the OAST host; awaiting an out-of-band callback to confirm SSRF".into(),
                        ));
                    }
                }
            }
        }
        out
    }
}

/// Whether a field value looks like an http(s) URL (for the SSRF technique).
fn looks_like_url(value: &[u8]) -> bool {
    let s = String::from_utf8_lossy(value);
    let s = s.trim();
    s.starts_with("http://") || s.starts_with("https://")
}

/// Drop the deepest directory from each candidate, so a traversed file is looked
/// for one level above the upload directory.
fn parent_paths(paths: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for p in paths {
        let (prefix, rest) = split_scheme(p);
        // rest is like "/uploads/name.txt"; drop the "uploads/" segment.
        if let Some(slash) = rest.rfind('/') {
            let dir = &rest[..slash];
            let name = &rest[slash + 1..];
            if let Some(parent_slash) = dir.rfind('/') {
                let out_path = format!("{prefix}{}/{name}", &dir[..parent_slash]);
                if !out.contains(&out_path) {
                    out.push(out_path);
                }
            } else {
                let out_path = format!("{prefix}/{name}");
                if !out.contains(&out_path) {
                    out.push(out_path);
                }
            }
        }
    }
    out
}

fn split_scheme(url: &str) -> (&str, &str) {
    for scheme in ["http://", "https://"] {
        if let Some(rest) = url.strip_prefix(scheme) {
            if let Some(slash) = rest.find('/') {
                return (&url[..scheme.len() + slash], &rest[slash..]);
            }
            return (url, "/");
        }
    }
    ("", url)
}

/// Build a bare GET request for a candidate path or absolute URL, carrying the
/// base request's Host.
fn get_request(base: &[u8], candidate: &str) -> Vec<u8> {
    let (host, path) = if candidate.starts_with("http://") || candidate.starts_with("https://") {
        let (prefix, rest) = split_scheme(candidate);
        let h = prefix
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        (h.to_string(), rest.to_string())
    } else {
        let h = header(base, "host")
            .or_else(|| header(base, ":authority"))
            .unwrap_or_default();
        let p = if candidate.starts_with('/') {
            candidate.to_string()
        } else {
            format!("/{candidate}")
        };
        (h, p)
    };
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n\r\n")
        .into_bytes()
}
