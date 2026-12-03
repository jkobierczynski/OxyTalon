// Compile the API schema with protox (pure Rust), so building needs no system protoc.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    let fds = protox::compile(["oxytalon/v1/oxytalon.proto"], ["proto"])?;
    tonic_prost_build::configure()
        .type_attribute(
            ".",
            "#[derive(serde::Serialize)] #[serde(rename_all = \"snake_case\")]",
        )
        .compile_fds(fds)?;
    Ok(())
}
