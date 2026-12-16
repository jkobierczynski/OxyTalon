use serde_json::{Value, json};

use crate::frame::{self, ContentType, Wire};
use crate::raw::{self, RawValue, WireType};
use crate::{DecodeOptions, JsonOptions, Limits, ProtoFile, Schemas};

const COMMON: &str = r#"
syntax = "proto3";
package acme.common;

message Money {
  string currency = 1;
  int64 units = 2;
}
"#;

const SHOP: &str = r#"
syntax = "proto3";
package acme.shop.v1;

import "acme/common.proto";
import "google/protobuf/timestamp.proto";
import "google/protobuf/duration.proto";
import "google/protobuf/wrappers.proto";
import "google/protobuf/struct.proto";
import "google/protobuf/any.proto";
import "google/protobuf/field_mask.proto";

enum Status {
  STATUS_UNSPECIFIED = 0;
  STATUS_OPEN = 1;
  STATUS_CLOSED = 2;
}

message Order {
  string id = 1;
  int64 user_id = 2;
  repeated string tags = 3;
  map<string, int32> counts = 4;
  acme.common.Money total = 5;
  Status status = 6;
  bytes blob = 7;
  google.protobuf.Timestamp created_at = 8;
  google.protobuf.Duration ttl = 9;
  google.protobuf.StringValue note = 10;
  google.protobuf.Struct meta = 11;
  google.protobuf.Any extra = 12;
  google.protobuf.FieldMask mask = 13;
  oneof contact {
    string email = 14;
    string phone = 15;
  }
  double score = 16;
  uint64 big = 17;
  sint32 delta = 18;
}

message GetOrderRequest { string id = 1; }

service Orders {
  rpc GetOrder(GetOrderRequest) returns (Order) {
    option idempotency_level = NO_SIDE_EFFECTS;
  }
  rpc PutOrder(Order) returns (Order) {
    option idempotency_level = IDEMPOTENT;
  }
  rpc DeleteOrder(GetOrderRequest) returns (Order) {
    option deprecated = true;
  }
  rpc Watch(GetOrderRequest) returns (stream Order);
}
"#;

fn schemas() -> Schemas {
    Schemas::compile(&[
        ProtoFile {
            name: "acme/shop/v1/shop.proto".into(),
            source: SHOP.into(),
        },
        ProtoFile {
            name: "acme/common.proto".into(),
            source: COMMON.into(),
        },
    ])
    .expect("compiles")
}

fn order_json() -> Value {
    json!({
        "id": "o-1",
        "userId": "9007199254740993",
        "tags": ["a", "b"],
        "counts": {"x": 1, "y": 2},
        "total": {"currency": "EUR", "units": "12"},
        "status": "STATUS_OPEN",
        "blob": "AAEC/w==",
        "createdAt": "2026-12-16T11:22:33.123Z",
        "ttl": "1.500s",
        "note": "hello",
        "meta": {"k": [1.0, "two", true, null, {"n": 3.0}]},
        "extra": {"@type": "type.googleapis.com/acme.common.Money", "currency": "USD", "units": "5"},
        "mask": "userId,total.currency",
        "email": "a@example.test",
        "score": 1.25,
        "big": "18446744073709551615",
        "delta": -7
    })
}

// ---------------------------------------------------------------- framing

#[test]
fn content_types_are_recognised() {
    let ct = ContentType::parse("application/grpc").unwrap();
    assert_eq!((ct.wire, ct.codec.as_str()), (Wire::Grpc, "proto"));
    let ct = ContentType::parse("Application/GRPC-Web-Text+proto; charset=x").unwrap();
    assert_eq!(ct.wire, Wire::GrpcWebText);
    assert!(ct.is_proto());
    let ct = ContentType::parse("application/grpc+json").unwrap();
    assert!(!ct.is_proto());
    assert_eq!(
        ContentType::parse("application/grpc-web").unwrap().wire,
        Wire::GrpcWeb
    );
    assert!(ContentType::parse("application/json").is_none());
    assert!(ContentType::parse("application/grpcx").is_none());
}

#[test]
fn frames_split_and_join() {
    let body = frame::encode_body(
        Wire::Grpc,
        &[b"one".to_vec(), Vec::new(), b"three".to_vec()],
        None,
        None,
    )
    .unwrap();
    assert_eq!(&body[..8], &[0, 0, 0, 0, 3, b'o', b'n', b'e']);
    let f = frame::split_frames(&body, &Limits::default());
    assert_eq!(f.frames.len(), 3);
    assert_eq!(f.frames[2].data, b"three");
    assert_eq!(f.frames[2].offset, 13);
    assert_eq!(f.leftover, 0);
    assert!(f.notes.is_empty());
}

#[test]
fn cut_and_oversized_frames_are_reported() {
    let mut body = frame::frame(0, b"hello");
    body.truncate(7);
    let f = frame::split_frames(&body, &Limits::default());
    assert!(f.frames.is_empty());
    assert_eq!(f.leftover, 7);
    assert!(f.notes[0].contains("cut"), "{:?}", f.notes);

    let huge = [0u8, 0x7f, 0xff, 0xff, 0xff];
    let f = frame::split_frames(&huge, &Limits::default());
    assert!(f.notes[0].contains("limit"));

    let limits = Limits {
        max_messages: 2,
        ..Limits::default()
    };
    let three: Vec<u8> = (0..3).flat_map(|_| frame::frame(0, b"x")).collect();
    let f = frame::split_frames(&three, &limits);
    assert_eq!(f.frames.len(), 2);
    assert_eq!(f.leftover, 6);
}

#[test]
fn compressed_messages_round_trip_and_are_bounded() {
    let data = vec![b'a'; 10_000];
    for enc in ["gzip", "deflate"] {
        let c = frame::compress(&data, enc).unwrap();
        assert!(c.len() < 200);
        assert_eq!(frame::decompress(&c, enc, 20_000).unwrap(), data);
        assert!(
            frame::decompress(&c, enc, 9_999)
                .unwrap_err()
                .contains("limit")
        );
    }
    assert!(frame::compress(&data, "snappy").is_err());
    assert!(frame::decompress(b"junk", "gzip", 100).is_err());
}

#[test]
fn grpc_web_text_with_several_padded_chunks() {
    let first = frame::encode_body(Wire::GrpcWebText, &[b"ab".to_vec()], None, None).unwrap();
    let second = frame::encode_body(
        Wire::GrpcWebText,
        &[],
        None,
        Some(&[("grpc-status".into(), "0".into())]),
    )
    .unwrap();
    let mut body = first.clone();
    body.extend_from_slice(b"\r\n");
    body.extend(second);
    let bytes = frame::decode_web_text(&body).unwrap();
    let f = frame::split_frames(&bytes, &Limits::default());
    assert_eq!(f.frames.len(), 2);
    assert_eq!(f.frames[0].data, b"ab");
    assert!(f.frames[1].trailer());
    assert!(frame::decode_web_text(b"!!!!").is_err());
}

#[test]
fn status_comes_from_trailers() {
    let t = frame::parse_trailers(
        b"Grpc-Status: 7\r\ngrpc-message: no%20access%3A%20%E2%9C%93\r\nbogus\r\n",
    );
    let s = frame::status(&t).unwrap();
    assert_eq!(s.code, 7);
    assert_eq!(s.name, "PERMISSION_DENIED");
    assert_eq!(s.message.as_deref(), Some("no access: \u{2713}"));
    assert!(!s.details);
    assert_eq!(frame::code_name(99), "UNKNOWN_CODE");
    assert!(frame::status(&[("grpc-status".into(), "x".into())]).is_none());
    assert_eq!(frame::percent_decode("100%"), "100%");
    assert_eq!(frame::percent_decode("%zz%4"), "%zz%4");
}

// ---------------------------------------------------------------- raw

#[test]
fn raw_decoding_reads_every_wire_type() {
    // 1: 150, 2: "testing", 3 { 1: 1 }, 4: fixed64, 5: fixed32, 6: packed bytes
    let mut b = vec![0x08, 0x96, 0x01];
    b.extend([0x12, 0x07]);
    b.extend(b"testing");
    b.extend([0x1a, 0x02, 0x08, 0x01]);
    b.push(0x21);
    b.extend(1.5f64.to_le_bytes());
    b.push(0x2d);
    b.extend(2.5f32.to_le_bytes());
    b.extend([0x32, 0x04, 0x01, 0x96, 0x01, 0xff]); // not text, not a message
    let fields = raw::decode(&b, &Limits::default()).unwrap();
    assert_eq!(fields.len(), 6);
    assert!(matches!(
        fields[0].value,
        RawValue::Varint { value: 150, .. }
    ));
    assert_eq!((fields[0].at, fields[0].len), (1, 2));
    assert!(matches!(&fields[1].value, RawValue::String { value } if value == "testing"));
    assert_eq!((fields[1].at, fields[1].len), (5, 7));
    match &fields[2].value {
        RawValue::Message { fields: inner } => {
            assert_eq!(inner[0].number, 1);
            assert_eq!(inner[0].at, 15, "nested ranges are in the outer bytes");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(fields[3].value, RawValue::I64 { double, .. } if double == 1.5));
    assert!(matches!(fields[4].value, RawValue::I32 { float, .. } if float == 2.5));
    assert_eq!(fields[4].wire, WireType::I32);
    match &fields[5].value {
        RawValue::Bytes { value, packed } => {
            assert_eq!(value, &[0x01, 0x96, 0x01, 0xff]);
            assert!(packed.is_none(), "ends inside a varint");
        }
        other => panic!("{other:?}"),
    }
    let text = raw::to_text(&fields);
    assert!(
        text.starts_with("1: 150\n2: \"testing\"\n3 {\n  1: 1\n}\n"),
        "{text}"
    );
    assert!(text.contains("6: \"\\001\\226\\001\\377\""), "{text}");
    assert_eq!(raw::encode(&fields), b, "re-encoding gives the same bytes");
}

#[test]
fn raw_varints_show_signed_and_zigzag() {
    // -1 as int64 (10 bytes) and zigzag 3 => -2
    let mut b = vec![0x08];
    b.extend([0xff; 9]);
    b.push(0x01);
    b.extend([0x10, 0x03]);
    let fields = raw::decode(&b, &Limits::default()).unwrap();
    assert!(matches!(
        fields[0].value,
        RawValue::Varint { signed: -1, .. }
    ));
    assert!(matches!(
        fields[1].value,
        RawValue::Varint { zigzag: -2, .. }
    ));
}

#[test]
fn raw_packed_and_groups() {
    // field 4 packed [3, 270, 86942]
    let b = [0x22, 0x06, 0x03, 0x8e, 0x02, 0x9e, 0xa7, 0x05];
    let fields = raw::decode(&b, &Limits::default()).unwrap();
    match &fields[0].value {
        RawValue::Bytes { packed, .. } => assert_eq!(packed.as_deref(), Some(&[3, 270, 86942][..])),
        // A run of varints can also read as a message; either guess is shown.
        RawValue::Message { .. } => {}
        other => panic!("{other:?}"),
    }
    // group 1 { 2: 5 }
    let g = [0x0b, 0x10, 0x05, 0x0c];
    let fields = raw::decode(&g, &Limits::default()).unwrap();
    assert!(matches!(&fields[0].value, RawValue::Group { fields } if fields.len() == 1));
    assert_eq!(raw::encode(&fields), g);
}

#[test]
fn raw_refuses_what_is_not_a_message() {
    let limits = Limits::default();
    assert!(
        raw::decode(&[0x08], &limits)
            .unwrap_err()
            .reason
            .contains("truncated")
    );
    assert!(
        raw::decode(&[0x0e], &limits)
            .unwrap_err()
            .reason
            .contains("wire type")
    );
    assert!(
        raw::decode(&[0x00, 0x01], &limits)
            .unwrap_err()
            .reason
            .contains("field number")
    );
    assert!(
        raw::decode(&[0x12, 0x05, 0x01], &limits)
            .unwrap_err()
            .reason
            .contains("past the end")
    );
    assert!(
        raw::decode(&[0x0b, 0x10, 0x05], &limits)
            .unwrap_err()
            .reason
            .contains("not ended")
    );
    assert!(
        raw::decode(&[0x0c], &limits)
            .unwrap_err()
            .reason
            .contains("end of group")
    );
    let many: Vec<u8> = (0..20).flat_map(|_| [0x08, 0x01]).collect();
    let small = Limits {
        max_fields: 10,
        ..limits
    };
    assert!(
        raw::decode(&many, &small)
            .unwrap_err()
            .reason
            .contains("too many")
    );
    // Deep nesting stops being read as messages, never recurses without end.
    let mut deep = vec![0x08, 0x01];
    for _ in 0..100 {
        let mut outer = vec![0x0a];
        raw::put_varint(deep.len() as u64, &mut outer);
        outer.extend(deep);
        deep = outer;
    }
    assert!(raw::decode(&deep, &limits).is_ok());
}

// ---------------------------------------------------------------- schemas

#[test]
fn proto_files_compile_with_imports_and_name_their_methods() {
    let s = schemas();
    let services = s.services();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].name, "acme.shop.v1.Orders");
    assert_eq!(services[0].file, "acme/shop/v1/shop.proto");
    let get = s.method("/acme.shop.v1.Orders/GetOrder").unwrap();
    assert_eq!(get.input, "acme.shop.v1.GetOrderRequest");
    assert_eq!(get.output, "acme.shop.v1.Order");
    assert!(get.safe);
    let put = s.method("/acme.shop.v1.Orders/PutOrder").unwrap();
    assert!(!put.safe);
    assert_eq!(put.idempotency, crate::Idempotency::Idempotent);
    assert!(
        s.method("/acme.shop.v1.Orders/DeleteOrder")
            .unwrap()
            .deprecated
    );
    let watch = s.method("/acme.shop.v1.Orders/Watch").unwrap();
    assert!(watch.server_streaming && !watch.client_streaming);
    assert!(s.method("/acme.shop.v1.Orders/Nope").is_none());
    assert!(s.method("nonsense").is_none());
    assert!(s.message_names().contains(&"acme.common.Money".to_string()));
    assert!(
        s.files()
            .contains(&"google/protobuf/timestamp.proto".to_string())
    );
}

#[test]
fn bad_proto_input_is_refused_with_the_file_named() {
    let one = |name: &str, src: &str| {
        Schemas::compile(&[ProtoFile {
            name: name.into(),
            source: src.into(),
        }])
        .unwrap_err()
        .message
    };
    assert!(one("a.proto", "syntax = \"proto3\"; message {").contains("a.proto"));
    assert!(
        one("a.proto", "syntax = \"proto3\"; import \"missing.proto\";").contains("missing.proto")
    );
    assert!(one("../a.proto", "").contains("relative"));
    assert!(one("/etc/a.proto", "").contains("relative"));
    assert!(Schemas::compile(&[]).is_err());
    let twice = Schemas::compile(&[
        ProtoFile {
            name: "a.proto".into(),
            source: "syntax = \"proto3\";".into(),
        },
        ProtoFile {
            name: "./a.proto".into(),
            source: "syntax = \"proto3\";".into(),
        },
    ]);
    assert!(twice.unwrap_err().message.contains("twice"));
    assert!(Schemas::from_descriptor_set(b"\xff\xff").is_err());
}

#[test]
fn json_round_trips_through_the_wire_format() {
    let s = schemas();
    let bytes = s.encode("acme.shop.v1.Order", &order_json()).unwrap();
    let back = s
        .decode("acme.shop.v1.Order", &bytes, &JsonOptions::default())
        .unwrap();
    assert_eq!(back, order_json(), "{back:#}");
    // The raw decoder agrees on the field numbers.
    let fields = raw::decode(&bytes, &Limits::default()).unwrap();
    assert!(fields.iter().any(|f| f.number == 14));
}

#[test]
fn json_input_takes_original_names_numbers_and_strings() {
    let s = schemas();
    let v = json!({
        "user_id": 5,
        "status": 2,
        "delta": "-3",
        "score": "NaN",
        "blob": "AAEC_w",
        "created_at": "2026-12-16T12:00:00+01:00",
        "phone": "1"
    });
    let bytes = s.encode("acme.shop.v1.Order", &v).unwrap();
    let back = s
        .decode("acme.shop.v1.Order", &bytes, &JsonOptions::default())
        .unwrap();
    assert_eq!(back["userId"], "5");
    assert_eq!(back["status"], "STATUS_CLOSED");
    assert_eq!(back["delta"], -3);
    assert_eq!(back["score"], "NaN");
    assert_eq!(back["blob"], "AAEC/w==");
    assert_eq!(back["createdAt"], "2026-12-16T11:00:00Z");
    assert_eq!(back["phone"], "1");
    let numbers = s
        .decode(
            "acme.shop.v1.Order",
            &bytes,
            &JsonOptions {
                enums_as_numbers: true,
                emit_defaults: true,
            },
        )
        .unwrap();
    assert_eq!(numbers["status"], 2);
    assert_eq!(numbers["id"], "", "defaults are written when asked");
}

#[test]
fn json_errors_name_the_path() {
    let s = schemas();
    let e = |v: Value| s.encode("acme.shop.v1.Order", &v).unwrap_err().message;
    assert!(e(json!({"nope": 1})).contains("has no field nope"));
    assert!(e(json!({"total": {"units": "x"}})).contains("$.total.units"));
    assert!(e(json!({"tags": "a"})).contains("$.tags: a repeated field"));
    assert!(e(json!({"tags": ["a", 1]})).contains("$.tags[1]"));
    assert!(e(json!({"delta": 1.5})).contains("not an integer"));
    assert!(e(json!({"delta": 3_000_000_000_u64})).contains("out of range"));
    assert!(e(json!({"status": "STATUS_NOPE"})).contains("not a value"));
    assert!(e(json!({"createdAt": "yesterday"})).contains("RFC 3339"));
    assert!(e(json!({"ttl": "5m"})).contains("duration"));
    assert!(e(json!({"extra": {"@type": "x/acme.Nope"}})).contains("unknown type"));
    assert!(e(json!([])).contains("JSON object"));
    let nf = s.encode("acme.Missing", &json!({})).unwrap_err();
    assert_eq!(nf.code, oxytalon_model::ErrorCode::NotFound);
}

#[test]
fn unknown_fields_come_out_raw() {
    let s = schemas();
    // GetOrderRequest has field 1 only; add field 9 = 42.
    let mut bytes = s
        .encode("acme.shop.v1.GetOrderRequest", &json!({"id": "x"}))
        .unwrap();
    bytes.extend([0x48, 0x2a]);
    let v = s
        .decode(
            "acme.shop.v1.GetOrderRequest",
            &bytes,
            &JsonOptions::default(),
        )
        .unwrap();
    assert_eq!(v["id"], "x");
    assert_eq!(v["@unknown"][0]["number"], 9);
    assert_eq!(v["@unknown"][0]["value"]["value"], 42);
    // @unknown is ignored on the way back.
    assert!(s.encode("acme.shop.v1.GetOrderRequest", &v).is_ok());
}

#[test]
fn timestamps_and_durations_follow_the_mapping() {
    use crate::json::{format_duration, format_timestamp, parse_duration, parse_timestamp};
    assert_eq!(format_timestamp(0, 0), "1970-01-01T00:00:00Z");
    assert_eq!(format_timestamp(-1, 0), "1969-12-31T23:59:59Z");
    assert_eq!(
        format_timestamp(951_782_400, 1_000),
        "2000-02-29T00:00:00.000001Z"
    );
    assert_eq!(
        parse_timestamp("2000-02-29T00:00:00.000001Z").unwrap(),
        (951_782_400, 1_000)
    );
    assert_eq!(
        parse_timestamp("1970-01-01T01:00:00+01:00").unwrap(),
        (0, 0)
    );
    assert!(parse_timestamp("1970-13-01T00:00:00Z").is_err());
    assert_eq!(format_duration(1, 500_000_000), "1.500s");
    assert_eq!(format_duration(0, -10_000_000), "-0.010s");
    assert_eq!(parse_duration("-0.010s").unwrap(), (0, -10_000_000));
    assert_eq!(parse_duration("3s").unwrap(), (3, 0));
    assert!(parse_duration("s").is_err());
}

#[test]
fn descriptor_sets_round_trip_and_files_load_in_any_order() {
    let s = schemas();
    let set = s.descriptor_set();
    let again = Schemas::from_descriptor_set(&set).unwrap();
    assert_eq!(again.services(), s.services());

    // Reflection hands files over in any order and may leave out the
    // standard imports.
    use prost::Message as _;
    let decoded = prost_types::FileDescriptorSet::decode(set.as_slice()).unwrap();
    let mut files: Vec<_> = decoded
        .file
        .into_iter()
        .filter(|f| !f.name().starts_with("google/"))
        .collect();
    files.reverse();
    let loaded = Schemas::from_files(files).unwrap();
    assert!(loaded.method("/acme.shop.v1.Orders/GetOrder").is_some());

    let lonely = prost_types::FileDescriptorProto {
        name: Some("x.proto".into()),
        dependency: vec!["other.proto".into()],
        ..Default::default()
    };
    assert!(
        Schemas::from_files(vec![lonely])
            .unwrap_err()
            .message
            .contains("other.proto")
    );
}

#[test]
fn examples_encode() {
    let s = schemas();
    let ex = s.example("acme.shop.v1.Order").unwrap();
    // Placeholders are not default values, so they are written.
    assert_eq!(ex["status"], "STATUS_OPEN");
    assert_eq!(ex["total"]["units"], "1");
    assert_eq!(ex["id"], "example");
    let bytes = s.encode("acme.shop.v1.Order", &ex).unwrap();
    let back = s
        .decode("acme.shop.v1.Order", &bytes, &JsonOptions::default())
        .unwrap();
    assert_eq!(back["id"], "example");
    assert_eq!(back["total"]["units"], "1");
}

// ---------------------------------------------------------------- bodies

#[test]
fn a_grpc_call_is_read_with_its_schema_and_status() {
    let s = schemas();
    let path = "/acme.shop.v1.Orders/GetOrder";
    let req = crate::encode(
        &s,
        "acme.shop.v1.GetOrderRequest",
        Wire::Grpc,
        &[json!({"id": "o-1"})],
        None,
    )
    .unwrap();
    let d = crate::decode(
        "application/grpc",
        &req,
        &DecodeOptions {
            schemas: Some(&s),
            path: Some(path),
            request: true,
            ..DecodeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(d.type_name.as_deref(), Some("acme.shop.v1.GetOrderRequest"));
    assert_eq!(d.messages[0].json, Some(json!({"id": "o-1"})));
    assert!(d.method.unwrap().safe);

    let resp = crate::encode(
        &s,
        "acme.shop.v1.Order",
        Wire::Grpc,
        &[order_json(), json!({})],
        Some("gzip"),
    )
    .unwrap();
    let trailers = vec![("grpc-status".to_string(), "0".to_string())];
    let d = crate::decode(
        "application/grpc+proto",
        &resp,
        &DecodeOptions {
            schemas: Some(&s),
            path: Some(path),
            encoding: Some("gzip"),
            http_trailers: &trailers,
            ..DecodeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(d.messages.len(), 2);
    assert!(d.messages[0].compressed);
    assert_eq!(d.messages[0].json.as_ref(), Some(&order_json()));
    assert_eq!(d.status.unwrap().name, "OK");

    let d = crate::decode(
        "application/grpc",
        &resp,
        &DecodeOptions {
            schemas: Some(&s),
            path: Some(path),
            ..DecodeOptions::default()
        },
    )
    .unwrap();
    assert!(
        d.messages[0]
            .error
            .as_deref()
            .unwrap()
            .contains("grpc-encoding")
    );
}

#[test]
fn without_a_schema_messages_are_read_raw() {
    let s = schemas();
    let body = crate::encode(
        &s,
        "acme.shop.v1.GetOrderRequest",
        Wire::GrpcWeb,
        &[json!({"id": "abc"})],
        None,
    )
    .unwrap();
    let d = crate::decode(
        "application/grpc-web+proto",
        &body,
        &DecodeOptions::default(),
    )
    .unwrap();
    let m = &d.messages[0];
    assert!(m.json.is_none());
    assert_eq!(m.raw_text.as_deref(), Some("1: \"abc\"\n"));
    assert_eq!(m.payload, [0x0a, 0x03, b'a', b'b', b'c']);

    // A method the schema lacks: noted, and read raw.
    let d = crate::decode(
        "application/grpc",
        &body,
        &DecodeOptions {
            schemas: Some(&s),
            path: Some("/x.Y/Z"),
            request: true,
            ..DecodeOptions::default()
        },
    )
    .unwrap();
    assert!(d.notes.iter().any(|n| n.contains("no method")));
    assert!(d.messages[0].raw.is_some());

    // A type that does not fit: the error and the raw reading.
    let d = crate::decode(
        "application/grpc",
        &frame::frame(0, &[0x08, 0x96, 0x01]),
        &DecodeOptions {
            schemas: Some(&s),
            type_name: Some("acme.shop.v1.GetOrderRequest"),
            ..DecodeOptions::default()
        },
    )
    .unwrap();
    assert!(d.messages[0].error.is_some());
    assert!(d.messages[0].raw.is_some());

    assert!(crate::decode("text/html", &body, &DecodeOptions::default()).is_err());
}

#[test]
fn grpc_web_text_responses_carry_their_trailers() {
    let s = schemas();
    let msg = s
        .encode("acme.shop.v1.Order", &json!({"id": "o-9"}))
        .unwrap();
    let body = frame::encode_body(
        Wire::GrpcWebText,
        &[msg],
        None,
        Some(&[
            ("grpc-status".into(), "5".into()),
            ("grpc-message".into(), "order%20gone".into()),
        ]),
    )
    .unwrap();
    let d = crate::decode(
        "application/grpc-web-text",
        &body,
        &DecodeOptions {
            schemas: Some(&s),
            path: Some("/acme.shop.v1.Orders/GetOrder"),
            ..DecodeOptions::default()
        },
    )
    .unwrap();
    assert_eq!(d.messages.len(), 1);
    assert_eq!(d.messages[0].json, Some(json!({"id": "o-9"})));
    assert_eq!(d.trailers.len(), 2);
    let st = d.status.unwrap();
    assert_eq!((st.code, st.name), (5, "NOT_FOUND"));
    assert_eq!(st.message.as_deref(), Some("order gone"));
    assert!(
        serde_json::to_value(&d.messages[0])
            .unwrap()
            .get("payload")
            .is_none()
    );
}

#[test]
fn schemas_become_an_api_model() {
    use oxytalon_apimodel::{ApiKind, ParamLoc, Server, Type};
    let s = schemas();
    let server = Server {
        scheme: "https".into(),
        host: "shop.example".into(),
        port: 443,
        base_path: String::new(),
    };
    let c = crate::model::to_api(
        &s,
        "Shop",
        vec![server],
        "proto",
        vec!["acme/shop/v1/shop.proto".into()],
    )
    .expect("model");
    let api = c.api;
    assert_eq!(api.kind, ApiKind::Grpc);
    let keys: Vec<&str> = api.operations.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "POST /acme.shop.v1.Orders/GetOrder",
            "POST /acme.shop.v1.Orders/PutOrder",
            "POST /acme.shop.v1.Orders/DeleteOrder",
            "POST /acme.shop.v1.Orders/Watch",
        ]
    );
    let get = &api.operations[0];
    assert!(get.safe, "NO_SIDE_EFFECTS is safe");
    assert!(!api.operations[1].safe, "IDEMPOTENT is not safe");
    assert!(api.operations[2].deprecated);
    assert!(
        api.operations[3]
            .tags
            .contains(&"server-streaming".to_string())
    );
    assert_eq!(get.params.len(), 1);
    assert_eq!(get.params[0].name, "id");
    assert_eq!(get.params[0].location, ParamLoc::Field);
    // PutOrder's fields by JSON name, with their JSON shapes.
    let put = &api.operations[1];
    let p = |n: &str| &put.params.iter().find(|p| p.name == n).expect(n).schema;
    assert_eq!(p("userId").types, [Type::String, Type::Integer]);
    assert_eq!(p("tags").types, [Type::Array]);
    assert_eq!(p("counts").types, [Type::Object]);
    assert_eq!(p("createdAt").format.as_deref(), Some("date-time"));
    assert!(p("note").nullable);
    assert_eq!(p("total").reference.as_deref(), Some("acme.common.Money"));
    assert!(p("status").enumeration.contains(&json!("STATUS_OPEN")));
    // Named schemas for the messages reached, nothing for well-known types.
    for n in [
        "acme.shop.v1.Order",
        "acme.shop.v1.GetOrderRequest",
        "acme.common.Money",
    ] {
        assert!(api.schemas.contains_key(n), "{n}");
    }
    assert!(!api.schemas.contains_key("google.protobuf.Timestamp"));
    // The router finds the method's path.
    let r = api.router();
    assert!(matches!(
        r.route("POST", "/acme.shop.v1.Orders/GetOrder"),
        oxytalon_apimodel::Match::Operation { index: 0, .. }
    ));
    // The stored descriptor set gives the schemas back.
    let back = crate::model::from_model(api.grpc.as_ref().expect("grpc")).expect("loads");
    assert_eq!(back.services().len(), 1);
    assert_eq!(
        back.method("/acme.shop.v1.Orders/GetOrder").map(|m| m.safe),
        Some(true)
    );
}

mod reflection {
    use prost::Message as _;
    use prost_types::FileDescriptorProto;

    use crate::reflection::{
        ErrorResponse, FileDescriptorResponse, ListServiceResponse, Options, Query, Reflect, Reply,
        ServerReflectionRequest, ServerReflectionResponse, ServiceResponse, Step, V1, V1ALPHA,
        request, response,
    };

    /// The files of the test schema (standard ones left out, as most
    /// servers send only their own).
    fn files() -> Vec<FileDescriptorProto> {
        let set = super::schemas().descriptor_set();
        prost_types::FileDescriptorSet::decode(set.as_slice())
            .unwrap()
            .file
            .into_iter()
            .filter(|f| !f.name().starts_with("google/"))
            .collect()
    }

    /// A reflection server: `paths` it serves, its files, and whether it
    /// sends a file's imports along with it.
    struct Fake {
        paths: Vec<&'static str>,
        files: Vec<FileDescriptorProto>,
        with_imports: bool,
        asked: Vec<(String, Query)>,
    }

    impl Fake {
        fn answer(&mut self, path: &str, message: &[u8]) -> Reply {
            let req = ServerReflectionRequest::decode(message).expect("a request");
            use request::MessageRequest as M;
            let q = match req.message_request.clone().expect("a question") {
                M::ListServices(_) => Query::ListServices,
                M::FileContainingSymbol(s) => Query::FileContainingSymbol(s),
                M::FileByFilename(f) => Query::FileByFilename(f),
                other => panic!("unexpected {other:?}"),
            };
            self.asked.push((path.to_string(), q.clone()));
            if !self.paths.contains(&path) {
                return Reply::Failed("UNIMPLEMENTED (12)".into());
            }
            use response::MessageResponse as R;
            let resp = match q {
                Query::ListServices => R::ListServicesResponse(ListServiceResponse {
                    service: ["acme.shop.v1.Orders", "grpc.reflection.v1.ServerReflection"]
                        .iter()
                        .map(|n| ServiceResponse {
                            name: n.to_string(),
                        })
                        .collect(),
                }),
                Query::FileContainingSymbol(s) => {
                    let pkg = s.rsplit_once('.').map(|(p, _)| p).unwrap_or("");
                    match self.files.iter().find(|f| f.package() == pkg) {
                        Some(f) => {
                            let mut out = vec![f.encode_to_vec()];
                            if self.with_imports {
                                for d in &f.dependency {
                                    if let Some(i) = self.files.iter().find(|x| x.name() == d) {
                                        out.push(i.encode_to_vec());
                                    }
                                }
                            }
                            R::FileDescriptorResponse(FileDescriptorResponse {
                                file_descriptor_proto: out,
                            })
                        }
                        None => R::ErrorResponse(ErrorResponse {
                            error_code: 5,
                            error_message: "symbol not found".into(),
                        }),
                    }
                }
                Query::FileByFilename(n) => match self.files.iter().find(|f| f.name() == n) {
                    Some(f) => R::FileDescriptorResponse(FileDescriptorResponse {
                        file_descriptor_proto: vec![f.encode_to_vec()],
                    }),
                    None => R::ErrorResponse(ErrorResponse {
                        error_code: 5,
                        error_message: "file not found".into(),
                    }),
                },
            };
            Reply::Messages(vec![
                ServerReflectionResponse {
                    valid_host: String::new(),
                    original_request: Some(req),
                    message_response: Some(resp),
                }
                .encode_to_vec(),
            ])
        }
    }

    fn drive(fake: &mut Fake, opts: Options) -> crate::reflection::Reflected {
        let mut r = Reflect::new(opts);
        while let Step::Send(p) = r.step() {
            let reply = fake.answer(p.path, &p.message);
            r.record(p.id, &reply);
        }
        r.report()
    }

    #[test]
    fn a_server_is_asked_for_its_services_and_every_import() {
        let mut fake = Fake {
            paths: vec![V1],
            files: files(),
            with_imports: false,
            asked: Vec::new(),
        };
        let got = drive(&mut fake, Options::default());
        assert_eq!(got.version, Some("v1"));
        assert_eq!(
            got.services,
            ["acme.shop.v1.Orders", "grpc.reflection.v1.ServerReflection"]
        );
        // list, the service's file, then its import by name; the
        // reflection service itself is not asked about.
        assert_eq!(
            fake.asked
                .iter()
                .map(|(_, q)| q.clone())
                .collect::<Vec<_>>(),
            vec![
                Query::ListServices,
                Query::FileContainingSymbol("acme.shop.v1.Orders".into()),
                Query::FileByFilename("acme/common.proto".into()),
            ]
        );
        assert_eq!(got.requests, 3);
        assert!(got.stopped.is_none() && got.missing.is_empty(), "{got:?}");
        assert_eq!(
            got.file_names(),
            ["acme/shop/v1/shop.proto", "acme/common.proto"]
        );
        let schemas = got.schemas().unwrap();
        assert!(schemas.method("/acme.shop.v1.Orders/GetOrder").is_some());
    }

    #[test]
    fn imports_sent_along_are_not_asked_again() {
        let mut fake = Fake {
            paths: vec![V1],
            files: files(),
            with_imports: true,
            asked: Vec::new(),
        };
        let got = drive(&mut fake, Options::default());
        assert_eq!(got.requests, 2);
        assert_eq!(got.files.len(), 2);
        assert!(got.schemas().is_ok());
    }

    #[test]
    fn an_older_server_is_asked_on_v1alpha() {
        let mut fake = Fake {
            paths: vec![V1ALPHA],
            files: files(),
            with_imports: true,
            asked: Vec::new(),
        };
        let got = drive(&mut fake, Options::default());
        assert_eq!(got.version, Some("v1alpha"));
        assert_eq!(fake.asked[0].0, V1);
        assert!(fake.asked[1..].iter().all(|(p, _)| p == V1ALPHA));
        assert!(got.schemas().is_ok());
    }

    #[test]
    fn no_reflection_stops_after_both_versions() {
        let mut fake = Fake {
            paths: vec![],
            files: files(),
            with_imports: true,
            asked: Vec::new(),
        };
        let got = drive(&mut fake, Options::default());
        assert_eq!(got.requests, 2);
        assert_eq!(got.version, None);
        assert_eq!(
            got.stopped.as_deref(),
            Some("the server does not offer reflection")
        );
        assert!(got.schemas().is_err());
    }

    #[test]
    fn a_missing_import_is_named_and_the_budget_holds() {
        let mut only_shop = files();
        only_shop.retain(|f| f.name() != "acme/common.proto");
        let mut fake = Fake {
            paths: vec![V1],
            files: only_shop,
            with_imports: false,
            asked: Vec::new(),
        };
        let got = drive(&mut fake, Options::default());
        assert_eq!(got.missing, ["acme/common.proto"]);
        assert!(
            got.schemas()
                .unwrap_err()
                .message
                .contains("acme/common.proto")
        );

        let mut fake = Fake {
            paths: vec![V1],
            files: files(),
            with_imports: false,
            asked: Vec::new(),
        };
        let got = drive(
            &mut fake,
            Options {
                max_requests: 2,
                ..Default::default()
            },
        );
        assert_eq!(got.requests, 2);
        assert!(got.stopped.unwrap().contains("budget"));
    }

    #[test]
    fn answers_are_read_from_status_content_type_and_frames() {
        let ok = vec![("content-type".to_string(), "application/grpc".to_string())];
        let fine = vec![("grpc-status".to_string(), "0".to_string())];
        let body = crate::frame::frame(0, b"abc");
        assert_eq!(
            Reply::read(200, &ok, &body, &fine),
            Reply::Messages(vec![b"abc".to_vec()])
        );
        let gz = crate::frame::compress(b"abc", "gzip").unwrap();
        let mut zipped = ok.clone();
        zipped.push(("grpc-encoding".into(), "gzip".into()));
        assert_eq!(
            Reply::read(200, &zipped, &crate::frame::frame(1, &gz), &fine),
            Reply::Messages(vec![b"abc".to_vec()])
        );
        let mut only = ok.clone();
        only.push(("grpc-status".into(), "12".into()));
        only.push(("grpc-message".into(), "unknown%20service".into()));
        assert_eq!(
            Reply::read(200, &only, b"", &[]),
            Reply::Failed("UNIMPLEMENTED (12): unknown service".into())
        );
        let html = vec![("content-type".to_string(), "text/html".to_string())];
        assert!(
            matches!(Reply::read(404, &html, b"<p>", &[]), Reply::Failed(m) if m.contains("HTTP 404"))
        );
    }
}
