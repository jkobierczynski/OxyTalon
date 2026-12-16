//! Whole bodies: a captured gRPC or gRPC-Web request or response read into
//! its messages (each as JSON with a schema, or as raw fields without one),
//! its gRPC-Web trailers and the call's status; and JSON messages framed
//! back into a body.

use oxytalon_model::Error;
use serde::Serialize;
use serde_json::Value;

use crate::Limits;
use crate::frame::{self, ContentType, Status, Wire};
use crate::json::JsonOptions;
use crate::raw;
use crate::schema::{MethodInfo, Schemas};

/// What to read a body with.
#[derive(Debug, Clone, Default)]
pub struct DecodeOptions<'a> {
    pub schemas: Option<&'a Schemas>,
    /// The call's `:path`, which names the method and so the message type.
    pub path: Option<&'a str>,
    /// A request body (the method's input type) or a response (its output).
    pub request: bool,
    /// A message type to use instead of the method's.
    pub type_name: Option<&'a str>,
    /// The `grpc-encoding` header, for compressed messages.
    pub encoding: Option<&'a str>,
    /// The HTTP trailers (or, for a trailers-only answer, the headers) as
    /// name/value pairs, for the status of a plain gRPC call.
    pub http_trailers: &'a [(String, String)],
    pub json: JsonOptions,
    pub limits: Limits,
}

/// One message of a body.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Message {
    pub index: usize,
    /// Offset of its frame in the framed bytes.
    pub offset: usize,
    pub compressed: bool,
    /// Payload size as carried, and after decompression.
    pub size: usize,
    pub decoded_size: usize,
    /// With a schema: the message as JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
    /// Without one (or when it did not fit): the fields read without a schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Vec<raw::Field>>,
    /// The same in `protoc --decode_raw` text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The decompressed payload.
    #[serde(skip)]
    pub payload: Vec<u8>,
}

/// A body read as gRPC.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Decoded {
    pub wire: Wire,
    pub codec: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<MethodInfo>,
    /// The message type used, when there was one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    pub messages: Vec<Message>,
    /// gRPC-Web trailers carried in the body.
    pub trailers: Vec<(String, String)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    pub leftover: usize,
    pub notes: Vec<String>,
}

/// Reads a body whose `Content-Type` is `content_type`. Fails only when the
/// content type is not gRPC; everything else is reported in the result.
pub fn decode(content_type: &str, body: &[u8], opts: &DecodeOptions<'_>) -> Result<Decoded, Error> {
    let ct = ContentType::parse(content_type)
        .ok_or_else(|| Error::invalid(format!("{content_type:?} is not a gRPC content type")))?;
    let mut notes = Vec::new();
    let framed;
    let bytes = if ct.wire == Wire::GrpcWebText {
        match frame::decode_web_text(body) {
            Ok(b) => {
                framed = b;
                framed.as_slice()
            }
            Err(e) => {
                notes.push(e);
                &[][..]
            }
        }
    } else {
        body
    };
    let frames = frame::split_frames(bytes, &opts.limits);
    notes.extend(frames.notes.iter().cloned());
    let method = match (opts.schemas, opts.path) {
        (Some(s), Some(p)) => s.method(p),
        _ => None,
    };
    if opts.schemas.is_some() && opts.path.is_some() && method.is_none() && opts.type_name.is_none()
    {
        notes.push(format!(
            "the schema has no method {}",
            opts.path.unwrap_or_default()
        ));
    }
    let type_name = opts.type_name.map(str::to_string).or_else(|| {
        method.as_ref().map(|m| {
            if opts.request {
                m.input.clone()
            } else {
                m.output.clone()
            }
        })
    });
    let mut messages = Vec::new();
    let mut trailers = Vec::new();
    for f in &frames.frames {
        if f.trailer() && ct.wire != Wire::Grpc {
            trailers.extend(frame::parse_trailers(&f.data));
            continue;
        }
        let mut m = Message {
            index: messages.len(),
            offset: f.offset,
            compressed: f.compressed(),
            size: f.len,
            decoded_size: f.len,
            json: None,
            raw: None,
            raw_text: None,
            error: None,
            payload: Vec::new(),
        };
        let payload = if f.compressed() {
            match opts.encoding {
                Some(enc) => match frame::decompress(&f.data, enc, opts.limits.max_message) {
                    Ok(p) => p,
                    Err(e) => {
                        m.error = Some(e);
                        messages.push(m);
                        continue;
                    }
                },
                None => {
                    m.error = Some("compressed, but no grpc-encoding was given".into());
                    messages.push(m);
                    continue;
                }
            }
        } else {
            f.data.clone()
        };
        m.decoded_size = payload.len();
        if !ct.is_proto() {
            match serde_json::from_slice::<Value>(&payload) {
                Ok(v) => m.json = Some(v),
                Err(_) => m.error = Some(format!("codec {} is not read", ct.codec)),
            }
        } else {
            if let (Some(s), Some(t)) = (opts.schemas, type_name.as_deref()) {
                match s.decode(t, &payload, &opts.json) {
                    Ok(v) => m.json = Some(v),
                    Err(e) => m.error = Some(e.message),
                }
            }
            if m.json.is_none() {
                match raw::decode(&payload, &opts.limits) {
                    Ok(fields) => {
                        m.raw_text = Some(raw::to_text(&fields));
                        m.raw = Some(fields);
                    }
                    Err(e) => {
                        let msg = format!("not a protobuf message: {e}");
                        m.error = Some(match m.error.take() {
                            Some(prev) => format!("{prev}; {msg}"),
                            None => msg,
                        });
                    }
                }
            }
        }
        m.payload = payload;
        messages.push(m);
    }
    let status = frame::status(&trailers).or_else(|| frame::status(opts.http_trailers));
    Ok(Decoded {
        wire: ct.wire,
        codec: ct.codec,
        method,
        type_name,
        messages,
        trailers,
        status,
        leftover: frames.leftover,
        notes,
    })
}

/// Encodes JSON messages of `type_name` and frames them as a `wire` body
/// (compressed with `encoding` when given).
pub fn encode(
    schemas: &Schemas,
    type_name: &str,
    wire: Wire,
    messages: &[Value],
    encoding: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let encoded = messages
        .iter()
        .enumerate()
        .map(|(i, v)| {
            schemas.encode(type_name, v).map_err(|e| {
                if messages.len() > 1 {
                    Error::invalid(format!("message {i}: {}", e.message))
                } else {
                    e
                }
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    frame::encode_body(wire, &encoded, encoding, None).map_err(Error::invalid)
}
