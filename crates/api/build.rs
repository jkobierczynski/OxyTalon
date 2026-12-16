// Compile the API schema with protox (pure Rust), so building needs no system protoc.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    let fds = protox::compile(["oxytalon/v1/oxytalon.proto"], ["proto"])?;
    tonic_prost_build::configure()
        .type_attribute(
            ".",
            "#[derive(serde::Serialize)] #[serde(rename_all = \"snake_case\")]",
        )
        // Raw bytes print as text when they are UTF-8, otherwise as base64.
        .field_attribute(
            ".oxytalon.v1.WsMessage.payload",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.FlowMessage.trailers",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.WsStep.payload",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.ReplayWebSocketRequest.handshake",
            "#[serde(serialize_with = \"crate::convert::serialize_opt_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.WsMessage.original",
            "#[serde(serialize_with = \"crate::convert::serialize_opt_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.ListWsMessagesRequest.contains",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.Part.data",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.InterceptedItem.raw",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.Approval.request",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.InterceptedItem.decoded_raw",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.ReplaySession.request",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.Job.request",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.SessionMacroStep.request",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.ApprovalRequest.request",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.BodyMatch.matched",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.BodyMatch.before",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.BodyMatch.after",
            "#[serde(serialize_with = \"crate::convert::serialize_bytes\")]",
        )
        .field_attribute(
            ".oxytalon.v1.BodyMatch.group",
            "#[serde(serialize_with = \"crate::convert::serialize_opt_bytes\")]",
        )
        .compile_fds(fds)?;
    Ok(())
}
