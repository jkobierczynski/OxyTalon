//! gRPC server reflection, the client side (no I/O): the messages of
//! `grpc.reflection.v1` (and `v1alpha`, the same messages under another
//! package) and a stepper, [`Reflect`], that asks a server for its services
//! and the files that define them, one request at a time, until every file
//! and every file those import is known.
//!
//! The reflection RPC is a bidirectional stream; the stepper sends one
//! request per call (the stream half-closed after it), which servers answer
//! with one response, so each step is an ordinary HTTP/2 request a job can
//! send through the scope-checked connector and record as a flow.
//!
//! Order: `list_services` on `v1` (then `v1alpha` when `v1` is not served),
//! then `file_containing_symbol` for each service (the reflection service
//! itself left out), then `file_by_filename` for each import not yet seen
//! (the standard `google/protobuf/` files are supplied locally when the
//! server does not send them). Bounded by [`Options::max_requests`]. The
//! files become [`Schemas`] with [`Reflected::schemas`].

use std::collections::{BTreeSet, VecDeque};

use prost::Message as _;
use prost_types::FileDescriptorProto;
use serde::Serialize;

use crate::frame::{self, Status};
use crate::{Limits, Schemas};

/// The `v1` reflection method's path.
pub const V1: &str = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo";
/// The `v1alpha` reflection method's path (older servers).
pub const V1ALPHA: &str = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";
/// Default most requests one reflection run sends.
pub const DEFAULT_MAX_REQUESTS: u32 = 200;
/// The hard cap on requests.
pub const MAX_REQUESTS: u32 = 2_000;
/// Most files kept.
pub const MAX_FILES: usize = 1_000;

/// `ServerReflectionRequest`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ServerReflectionRequest {
    #[prost(string, tag = "1")]
    pub host: String,
    #[prost(oneof = "request::MessageRequest", tags = "3, 4, 5, 6, 7")]
    pub message_request: Option<request::MessageRequest>,
}

pub mod request {
    /// What a reflection request asks.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum MessageRequest {
        #[prost(string, tag = "3")]
        FileByFilename(String),
        #[prost(string, tag = "4")]
        FileContainingSymbol(String),
        #[prost(message, tag = "5")]
        FileContainingExtension(super::ExtensionRequest),
        #[prost(string, tag = "6")]
        AllExtensionNumbersOfType(String),
        #[prost(string, tag = "7")]
        ListServices(String),
    }
}

/// `ExtensionRequest`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ExtensionRequest {
    #[prost(string, tag = "1")]
    pub containing_type: String,
    #[prost(int32, tag = "2")]
    pub extension_number: i32,
}

/// `ServerReflectionResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ServerReflectionResponse {
    #[prost(string, tag = "1")]
    pub valid_host: String,
    #[prost(message, optional, tag = "2")]
    pub original_request: Option<ServerReflectionRequest>,
    #[prost(oneof = "response::MessageResponse", tags = "4, 5, 6, 7")]
    pub message_response: Option<response::MessageResponse>,
}

pub mod response {
    /// What a reflection response carries.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum MessageResponse {
        #[prost(message, tag = "4")]
        FileDescriptorResponse(super::FileDescriptorResponse),
        #[prost(message, tag = "5")]
        AllExtensionNumbersResponse(super::ExtensionNumberResponse),
        #[prost(message, tag = "6")]
        ListServicesResponse(super::ListServiceResponse),
        #[prost(message, tag = "7")]
        ErrorResponse(super::ErrorResponse),
    }
}

/// `FileDescriptorResponse`: serialized `FileDescriptorProto`s.
#[derive(Clone, PartialEq, prost::Message)]
pub struct FileDescriptorResponse {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub file_descriptor_proto: Vec<Vec<u8>>,
}

/// `ExtensionNumberResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ExtensionNumberResponse {
    #[prost(string, tag = "1")]
    pub base_type_name: String,
    #[prost(int32, repeated, tag = "2")]
    pub extension_number: Vec<i32>,
}

/// `ListServiceResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ListServiceResponse {
    #[prost(message, repeated, tag = "1")]
    pub service: Vec<ServiceResponse>,
}

/// `ServiceResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ServiceResponse {
    #[prost(string, tag = "1")]
    pub name: String,
}

/// `ErrorResponse`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ErrorResponse {
    #[prost(int32, tag = "1")]
    pub error_code: i32,
    #[prost(string, tag = "2")]
    pub error_message: String,
}

/// One question to the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "query", content = "name", rename_all = "snake_case")]
pub enum Query {
    ListServices,
    FileContainingSymbol(String),
    FileByFilename(String),
}

impl Query {
    /// The request message for it.
    pub fn encode(&self, host: &str) -> Vec<u8> {
        use request::MessageRequest as M;
        let message_request = Some(match self {
            Query::ListServices => M::ListServices(String::new()),
            Query::FileContainingSymbol(s) => M::FileContainingSymbol(s.clone()),
            Query::FileByFilename(f) => M::FileByFilename(f.clone()),
        });
        ServerReflectionRequest {
            host: host.to_string(),
            message_request,
        }
        .encode_to_vec()
    }

    /// Short text for logs and flow labels.
    pub fn note(&self) -> String {
        match self {
            Query::ListServices => "list services".into(),
            Query::FileContainingSymbol(s) => format!("file containing {s}"),
            Query::FileByFilename(f) => format!("file {f}"),
        }
    }
}

/// What came back for one request.
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// The response messages (unframed and decompressed).
    Messages(Vec<Vec<u8>>),
    /// No usable answer: not gRPC, a status other than `OK`, a failed send.
    Failed(String),
}

impl Reply {
    /// Reads an answer: the response headers, its body and its HTTP/2
    /// trailers. A status other than `OK` (in the trailers, or in the
    /// headers of a trailers-only answer) is a failure; so is an answer
    /// that is not `application/grpc`.
    pub fn read(
        http_status: u16,
        headers: &[(String, String)],
        body: &[u8],
        trailers: &[(String, String)],
    ) -> Reply {
        let status: Option<Status> = frame::status(trailers).or_else(|| frame::status(headers));
        if let Some(s) = &status
            && s.code != 0
        {
            return Reply::Failed(match &s.message {
                Some(m) if !m.is_empty() => format!("{} ({}): {m}", s.name, s.code),
                _ => format!("{} ({})", s.name, s.code),
            });
        }
        let ct = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let grpc = ct.to_ascii_lowercase().starts_with("application/grpc");
        if !grpc {
            return Reply::Failed(if http_status == 0 {
                "no answer".into()
            } else {
                format!("not a gRPC answer (HTTP {http_status}, content-type {ct:?})")
            });
        }
        let encoding = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("grpc-encoding"))
            .map(|(_, v)| v.trim().to_ascii_lowercase());
        let limits = Limits::default();
        let frames = frame::split_frames(body, &limits);
        let mut out = Vec::new();
        for f in frames.frames {
            if f.trailer() {
                continue;
            }
            if f.compressed() {
                let Some(enc) = encoding.as_deref().filter(|e| *e != "identity") else {
                    return Reply::Failed("a compressed message without grpc-encoding".into());
                };
                match frame::decompress(&f.data, enc, limits.max_message) {
                    Ok(d) => out.push(d),
                    Err(e) => return Reply::Failed(e),
                }
            } else {
                out.push(f.data);
            }
        }
        Reply::Messages(out)
    }
}

/// The run's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The `host` field of each request (the server may serve several
    /// virtual hosts; empty is the default one).
    pub host: String,
    /// Most requests (default [`DEFAULT_MAX_REQUESTS`], at most
    /// [`MAX_REQUESTS`]).
    pub max_requests: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            host: String::new(),
            max_requests: DEFAULT_MAX_REQUESTS,
        }
    }
}

/// One request to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub id: u32,
    /// The method path ([`V1`] or [`V1ALPHA`]).
    pub path: &'static str,
    pub query: Query,
    /// The request message (unframed).
    pub message: Vec<u8>,
}

/// What to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Send(Probe),
    Done,
}

/// The result.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reflected {
    /// `v1` or `v1alpha`; `None` when the server answered neither.
    pub version: Option<&'static str>,
    /// Every service the server listed (the reflection service included).
    pub services: Vec<String>,
    /// The files received, in order.
    pub files: Vec<FileDescriptorProto>,
    pub requests: u32,
    /// Why the run ended early, if it did.
    pub stopped: Option<String>,
    /// Symbols and files the server could not give.
    pub missing: Vec<String>,
    pub notes: Vec<String>,
}

impl Reflected {
    /// The files as schemas (the standard imports supplied when missing).
    pub fn schemas(&self) -> Result<Schemas, oxytalon_model::Error> {
        if self.files.is_empty() {
            return Err(oxytalon_model::Error::invalid(
                "server reflection returned no files",
            ));
        }
        Schemas::from_files(self.files.clone())
    }

    /// The names of the files received (the standard ones left out).
    pub fn file_names(&self) -> Vec<String> {
        self.files
            .iter()
            .filter_map(|f| f.name.clone())
            .filter(|n| !n.starts_with("google/protobuf/"))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Listing services with the version at this index of `VERSIONS`.
    List(usize),
    Files,
    Done,
}

const VERSIONS: [(&str, &str); 2] = [("v1", V1), ("v1alpha", V1ALPHA)];

/// The stepper.
#[derive(Debug)]
pub struct Reflect {
    opts: Options,
    phase: Phase,
    version: usize,
    queue: VecDeque<Query>,
    /// Symbols and files asked for (so each is asked once).
    asked: BTreeSet<String>,
    /// File names received.
    have: BTreeSet<String>,
    outstanding: Option<(u32, Query)>,
    next_id: u32,
    out: Reflected,
}

impl Reflect {
    pub fn new(mut opts: Options) -> Reflect {
        if opts.max_requests == 0 {
            opts.max_requests = DEFAULT_MAX_REQUESTS;
        }
        opts.max_requests = opts.max_requests.min(MAX_REQUESTS);
        Reflect {
            opts,
            phase: Phase::List(0),
            version: 0,
            queue: VecDeque::new(),
            asked: BTreeSet::new(),
            have: BTreeSet::new(),
            outstanding: None,
            next_id: 0,
            out: Reflected::default(),
        }
    }

    /// The next request, or `Done`. While a request is outstanding, the
    /// same probe is not handed out again: record it first.
    pub fn step(&mut self) -> Step {
        if self.outstanding.is_some() || self.phase == Phase::Done {
            return Step::Done;
        }
        let query = match self.phase {
            Phase::List(_) => Query::ListServices,
            Phase::Files => match self.queue.pop_front() {
                Some(q) => q,
                None => {
                    self.phase = Phase::Done;
                    return Step::Done;
                }
            },
            Phase::Done => return Step::Done,
        };
        if self.out.requests >= self.opts.max_requests {
            self.out.stopped = Some(format!(
                "request budget reached ({}); {} question(s) left",
                self.opts.max_requests,
                self.queue.len() + 1
            ));
            self.phase = Phase::Done;
            return Step::Done;
        }
        self.next_id += 1;
        self.out.requests += 1;
        let id = self.next_id;
        let message = query.encode(&self.opts.host);
        self.outstanding = Some((id, query.clone()));
        Step::Send(Probe {
            id,
            path: VERSIONS[self.version].1,
            query,
            message,
        })
    }

    /// Takes the answer to probe `id`.
    pub fn record(&mut self, id: u32, reply: &Reply) {
        let Some((want, query)) = self.outstanding.take() else {
            return;
        };
        if want != id {
            self.outstanding = Some((want, query));
            return;
        }
        let messages = match reply {
            Reply::Messages(m) => m,
            Reply::Failed(why) => {
                self.failed(&query, why);
                return;
            }
        };
        let mut answered = false;
        for m in messages {
            let r = match ServerReflectionResponse::decode(m.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    self.out
                        .notes
                        .push(format!("{}: not a reflection response: {e}", query.note()));
                    continue;
                }
            };
            use response::MessageResponse as R;
            match r.message_response {
                Some(R::ListServicesResponse(l)) => {
                    answered = true;
                    self.services(l);
                }
                Some(R::FileDescriptorResponse(f)) => {
                    answered = true;
                    self.files(&query, f);
                }
                Some(R::ErrorResponse(e)) => {
                    answered = true;
                    let why = format!(
                        "{} ({}): {}",
                        frame::code_name(e.error_code.max(0) as u32),
                        e.error_code,
                        e.error_message
                    );
                    self.failed(&query, &why);
                }
                Some(R::AllExtensionNumbersResponse(_)) | None => {}
            }
        }
        if !answered {
            self.failed(&query, "no reflection response in the answer");
        }
    }

    fn failed(&mut self, query: &Query, why: &str) {
        match self.phase {
            Phase::List(i) => {
                self.out
                    .notes
                    .push(format!("{}: {} {why}", VERSIONS[i].0, query.note()));
                if i + 1 < VERSIONS.len() {
                    self.phase = Phase::List(i + 1);
                    self.version = i + 1;
                } else {
                    self.out.stopped = Some("the server does not offer reflection".into());
                    self.phase = Phase::Done;
                }
            }
            _ => {
                let name = match query {
                    Query::FileContainingSymbol(s) | Query::FileByFilename(s) => s.clone(),
                    Query::ListServices => String::new(),
                };
                self.out.missing.push(name.clone());
                self.out.notes.push(format!("{}: {why}", query.note()));
            }
        }
    }

    fn services(&mut self, l: ListServiceResponse) {
        if let Phase::List(i) = self.phase {
            self.out.version = Some(VERSIONS[i].0);
            self.phase = Phase::Files;
        }
        for s in l.service {
            let name = s.name.trim().to_string();
            if name.is_empty() || self.out.services.contains(&name) {
                continue;
            }
            self.out.services.push(name.clone());
            if name.starts_with("grpc.reflection.") {
                continue;
            }
            if self.asked.insert(format!("symbol:{name}")) {
                self.queue.push_back(Query::FileContainingSymbol(name));
            }
        }
        if self.queue.is_empty() {
            self.out
                .notes
                .push("the server lists no services but reflection".into());
        }
    }

    fn files(&mut self, query: &Query, f: FileDescriptorResponse) {
        for bytes in f.file_descriptor_proto {
            let file = match FileDescriptorProto::decode(bytes.as_slice()) {
                Ok(file) => file,
                Err(e) => {
                    self.out.notes.push(format!(
                        "{}: a file that does not decode: {e}",
                        query.note()
                    ));
                    continue;
                }
            };
            let Some(name) = file.name.clone().filter(|n| !n.is_empty()) else {
                self.out
                    .notes
                    .push(format!("{}: a file without a name", query.note()));
                continue;
            };
            if !self.have.insert(name.clone()) {
                continue;
            }
            if self.out.files.len() >= MAX_FILES {
                self.out.stopped = Some(format!("more than {MAX_FILES} files"));
                self.phase = Phase::Done;
                return;
            }
            for dep in &file.dependency {
                if self.have.contains(dep) || dep.starts_with("google/protobuf/") {
                    continue;
                }
                if self.asked.insert(format!("file:{dep}")) {
                    self.queue.push_back(Query::FileByFilename(dep.clone()));
                }
            }
            self.out.files.push(file);
        }
        // An import that arrived with another file needs no question.
        self.queue.retain(|q| match q {
            Query::FileByFilename(n) => !self.have.contains(n),
            _ => true,
        });
    }

    /// The result so far.
    pub fn report(&self) -> Reflected {
        self.out.clone()
    }
}
